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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/readonlyroot"
	"github.com/containerd/containerd/v2/core/snapshots"
)

type fakeSnapshotter struct {
	snapshots.Snapshotter
	mounts []mount.Mount
}

func (f *fakeSnapshotter) Prepare(context.Context, string, string, ...snapshots.Opt) ([]mount.Mount, error) {
	return f.mounts, nil
}

func (f *fakeSnapshotter) View(context.Context, string, string, ...snapshots.Opt) ([]mount.Mount, error) {
	return f.mounts, nil
}

func (f *fakeSnapshotter) Mounts(context.Context, string) ([]mount.Mount, error) {
	return f.mounts, nil
}

var _ snapshots.Snapshotter = (*readonlyroot.Snapshotter)(nil)

func TestSnapshotterWrapperCompatibleAndBuildsTable(t *testing.T) {
	root := t.TempDir()
	expectedMounts := []mount.Mount{
		{
			Type:    "overlay",
			Source:  "overlay",
			Options: []string{"lowerdir=/layers/lower", "upperdir=/snapshots/active/fs"},
		},
		{Type: "tmpfs", Target: "tmp", Options: []string{"rw", "nosuid"}},
		{Type: "bind", Source: "/etc/readonly", Target: "etc", Options: []string{"bind", "ro"}},
	}

	recorder := readonlyroot.NewMemoryRecorder()
	guard := readonlyroot.NewGuard(mustTestTable(t), readonlyroot.WithRecorder(recorder))
	wrapper := readonlyroot.NewSnapshotter(
		&fakeSnapshotter{mounts: expectedMounts},
		readonlyroot.WithSnapshotterGuard(guard),
		readonlyroot.WithSnapshotterConfig(readonlyroot.MountPolicyConfig{
			Root:         root,
			RootReadOnly: true,
			Whitelist:    []string{"/var/log", "/tmp/cache", "/etc/hostname"},
		}),
	)

	var _ snapshots.Snapshotter = wrapper

	ctx := context.Background()
	prepared, err := wrapper.Prepare(ctx, "container-root", "image-chain")
	require.NoError(t, err)
	assert.Equal(t, expectedMounts, prepared)

	viewed, err := wrapper.View(ctx, "container-view", "image-chain")
	require.NoError(t, err)
	assert.Equal(t, expectedMounts, viewed)

	mounts, err := wrapper.Mounts(ctx, "container-root")
	require.NoError(t, err)
	assert.Equal(t, expectedMounts, mounts)

	table := wrapper.Table()
	entries := table.Entries()
	require.Len(t, entries, 3)

	entriesByMountpoint := make(map[string]readonlyroot.MountEntry, len(entries))
	for _, entry := range entries {
		entriesByMountpoint[entry.Mountpoint] = entry
	}

	rootEntry := entriesByMountpoint[root]
	assert.True(t, rootEntry.ReadOnly, "OCI Root.Readonly must force the root row read-only")
	assert.Contains(t, rootEntry.AllowedPaths, root+"/var/log")

	tmpEntry := entriesByMountpoint[root+"/tmp"]
	assert.False(t, tmpEntry.ReadOnly, "a writable tmpfs child mount keeps its RW attribute")
	assert.Contains(t, tmpEntry.AllowedPaths, root+"/tmp/cache")

	etcEntry := entriesByMountpoint[root+"/etc"]
	assert.True(t, etcEntry.ReadOnly)
	assert.Contains(t, etcEntry.AllowedPaths, root+"/etc/hostname")

	assert.True(t, table.Decide(root+"/var/log/app.log").Allowed)
	assert.Equal(t, readonlyroot.ReasonWhitelist, table.Decide(root+"/var/log/app.log").Reason)
	assert.True(t, table.Decide(root+"/tmp/cache/data").Allowed)
	assert.True(t, table.Decide(root+"/etc/hostname").Allowed)
	assert.False(t, table.Decide(root+"/etc/passwd").Allowed)
}

func TestTableFromMountsRejectsEmptyMountSet(t *testing.T) {
	_, err := readonlyroot.TableFromMounts(nil, readonlyroot.MountPolicyConfig{})
	require.Error(t, err)
}

func mustTestTable(t *testing.T) *readonlyroot.Table {
	t.Helper()
	table, err := readonlyroot.NewTable(nil, readonlyroot.WithTableDefaultAllow())
	require.NoError(t, err)
	return table
}
