/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package readonlyroot_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/containerd/containerd/v2/core/readonlyroot"
)

func policyTestTable(t *testing.T) *readonlyroot.Table {
	t.Helper()
	table, err := readonlyroot.NewTable([]readonlyroot.MountEntry{
		{
			Mountpoint:   "/",
			ReadOnly:     true,
			AllowedPaths: []string{"/var/log", "/tmp/whitelisted"},
		},
		{Mountpoint: "/tmp", ReadOnly: false, Type: "tmpfs"},
		{Mountpoint: "/run", ReadOnly: false, Type: "tmpfs"},
		{Mountpoint: "/etc", ReadOnly: true},
	})
	require.NoError(t, err)
	return table
}

func TestTableDecideBoundaries(t *testing.T) {
	table := policyTestTable(t)

	tests := []struct {
		name          string
		path          string
		wantAllowed   bool
		wantReason    string
		wantMount     string
		wantWhitelist string
	}{
		{
			name:          "whitelist directory write",
			path:          "/var/log/containerd/audit.log",
			wantAllowed:   true,
			wantReason:    readonlyroot.ReasonWhitelist,
			wantMount:     "/",
			wantWhitelist: "/var/log",
		},
		{
			name:          "whitelist path exact",
			path:          "/var/log",
			wantAllowed:   true,
			wantReason:    readonlyroot.ReasonWhitelist,
			wantMount:     "/",
			wantWhitelist: "/var/log",
		},
		{
			name:        "outside whitelist on readonly root",
			path:        "/opt/application/data",
			wantAllowed: false,
			wantReason:  readonlyroot.ReasonReadOnlyMount,
			wantMount:   "/",
		},
		{
			name:        "sibling prefix does not match whitelist",
			path:        "/var/log-evil/file",
			wantAllowed: false,
			wantReason:  readonlyroot.ReasonReadOnlyMount,
			wantMount:   "/",
		},
		{
			name:        "writable tmpfs mount",
			path:        "/tmp/application/cache",
			wantAllowed: true,
			wantReason:  readonlyroot.ReasonWritableMount,
			wantMount:   "/tmp",
		},
		{
			name:        "writable tmpfs mount point exact",
			path:        "/tmp",
			wantAllowed: true,
			wantReason:  readonlyroot.ReasonWritableMount,
			wantMount:   "/tmp",
		},
		{
			name:        "nested readonly mount",
			path:        "/etc/hosts",
			wantAllowed: false,
			wantReason:  readonlyroot.ReasonReadOnlyMount,
			wantMount:   "/etc",
		},
		{
			name:        "dot dot lexical traversal is cleaned",
			path:        "/var/log/../../etc/passwd",
			wantAllowed: false,
			wantReason:  readonlyroot.ReasonReadOnlyMount,
			wantMount:   "/etc",
		},
		{
			name:        "repeated separators are cleaned",
			path:        "//etc//passwd",
			wantAllowed: false,
			wantReason:  readonlyroot.ReasonReadOnlyMount,
			wantMount:   "/etc",
		},
		{
			name:        "run tmpfs write",
			path:        "/run/containerd/state",
			wantAllowed: true,
			wantReason:  readonlyroot.ReasonWritableMount,
			wantMount:   "/run",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision := table.Decide(tc.path)
			assert.Equal(t, tc.wantAllowed, decision.Allowed)
			assert.Equal(t, tc.wantReason, decision.Reason)
			assert.Equal(t, tc.wantMount, decision.Mountpoint)
			assert.Equal(t, tc.wantWhitelist, decision.WhitelistPath)
		})
	}
}

func TestTableFailClosedForUnknownMount(t *testing.T) {
	table, err := readonlyroot.NewTable([]readonlyroot.MountEntry{
		{Mountpoint: "/mnt/data", ReadOnly: true},
	})
	require.NoError(t, err)

	decision := table.Decide("/etc/passwd")
	assert.False(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonNoMountEntry, decision.Reason)

	permissive, err := readonlyroot.NewTable(
		[]readonlyroot.MountEntry{{Mountpoint: "/mnt/data", ReadOnly: true}},
		readonlyroot.WithTableDefaultAllow(),
	)
	require.NoError(t, err)
	decision = permissive.Decide("/etc/passwd")
	assert.True(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonDefaultAllow, decision.Reason)
}

func TestTableValidation(t *testing.T) {
	tests := []struct {
		name    string
		entries []readonlyroot.MountEntry
	}{
		{
			name:    "relative mount point",
			entries: []readonlyroot.MountEntry{{Mountpoint: "relative"}},
		},
		{
			name: "duplicate mount points",
			entries: []readonlyroot.MountEntry{
				{Mountpoint: "/data"},
				{Mountpoint: "/data/"},
			},
		},
		{
			name: "relative whitelist",
			entries: []readonlyroot.MountEntry{
				{Mountpoint: "/", AllowedPaths: []string{"relative/log"}},
			},
		},
		{
			name:    "empty mount point",
			entries: []readonlyroot.MountEntry{{Mountpoint: ""}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readonlyroot.NewTable(tc.entries)
			require.Error(t, err)
		})
	}
}

func TestTableEntriesAreDefensiveCopies(t *testing.T) {
	table, err := readonlyroot.NewTable([]readonlyroot.MountEntry{
		{Mountpoint: "/", ReadOnly: true, AllowedPaths: []string{"/var/log"}},
	})
	require.NoError(t, err)

	entries := table.Entries()
	require.Len(t, entries, 1)
	entries[0].Mountpoint = "/changed"
	entries[0].AllowedPaths[0] = "/changed"

	again := table.Entries()
	assert.Equal(t, "/", again[0].Mountpoint)
	assert.Equal(t, []string{"/var/log"}, again[0].AllowedPaths)
}
