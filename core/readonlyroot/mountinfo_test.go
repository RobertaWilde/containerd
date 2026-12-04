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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/containerd/containerd/v2/core/readonlyroot"
)

const sampleMountInfo = `1 2 0:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,discard
2 1 0:25 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=1048576k
3 2 0:26 / /mnt/ro\040dir ro,relatime - tmpfs tmpfs ro,size=65536k
4 1 0:3 / /etc ro,bind - none bind ro
`

func TestParseMountInfo(t *testing.T) {
	entries, err := readonlyroot.ParseMountInfo(strings.NewReader(sampleMountInfo))
	require.NoError(t, err)
	require.Len(t, entries, 4)

	assert.Equal(t, "/", entries[0].Mountpoint)
	assert.False(t, entries[0].ReadOnly)
	assert.Equal(t, "ext4", entries[0].Type)

	assert.Equal(t, "/tmp", entries[1].Mountpoint)
	assert.False(t, entries[1].ReadOnly)
	assert.Equal(t, "tmpfs", entries[1].Type)

	assert.Equal(t, "/mnt/ro dir", entries[2].Mountpoint)
	assert.True(t, entries[2].ReadOnly)
	assert.Equal(t, "tmpfs", entries[2].Type)

	assert.Equal(t, "/etc", entries[3].Mountpoint)
	assert.True(t, entries[3].ReadOnly)
}

func TestMountInfoTableDecidesEscapedAndRemountedPaths(t *testing.T) {
	entries, err := readonlyroot.ParseMountInfo(strings.NewReader(sampleMountInfo))
	require.NoError(t, err)
	table, err := readonlyroot.NewTable(entries)
	require.NoError(t, err)

	decision := table.Decide("/mnt/ro dir/file")
	assert.False(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonReadOnlyMount, decision.Reason)

	decision = table.Decide("/tmp/cache/file")
	assert.True(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonWritableMount, decision.Reason)
}

func TestParseMountInfoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mountinfo")
	require.NoError(t, os.WriteFile(path, []byte(sampleMountInfo), 0o600))

	table, err := readonlyroot.LoadMountInfoTable(path)
	require.NoError(t, err)
	assert.NotNil(t, table.LookupMount("/etc"))
}
