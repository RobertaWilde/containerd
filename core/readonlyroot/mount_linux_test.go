//go:build linux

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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/core/readonlyroot"
	"github.com/containerd/errdefs"
)

const (
	realMountHelperEnv = "READONLYROOT_REAL_MOUNT_HELPER"
	realMountDirEnv    = "READONLYROOT_REAL_MOUNT_DIR"
)

func TestLinuxRealTmpfsRemountBoundary(t *testing.T) {
	if os.Getenv(realMountHelperEnv) == "1" {
		runRealTmpfsRemountHelper(t)
		return
	}

	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not available")
	}
	if output, err := exec.Command("unshare", "-Urm", "true").CombinedOutput(); err != nil {
		t.Skipf("user and mount namespaces are unavailable: %v: %s", err, output)
	}

	executable, err := os.Executable()
	require.NoError(t, err)
	rootDir := t.TempDir()
	cmd := exec.Command("unshare", "-Urm", executable,
		"-test.run=^TestLinuxRealTmpfsRemountBoundary$", "-test.v")
	cmd.Env = append(os.Environ(),
		realMountHelperEnv+"=1",
		realMountDirEnv+"="+rootDir,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("real tmpfs remount helper failed: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}

func runRealTmpfsRemountHelper(t *testing.T) {
	rootDir := os.Getenv(realMountDirEnv)
	require.NotEmpty(t, rootDir)
	mountDir := filepath.Join(rootDir, "tmpfs")
	require.NoError(t, os.MkdirAll(mountDir, 0o755))

	if err := unix.Mount("tmpfs", mountDir, "tmpfs", 0, ""); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("tmpfs mount inside user/mount namespace is unavailable: %v", err)
		}
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_ = unix.Unmount(mountDir, unix.MNT_DETACH)
	})

	recorder := readonlyroot.NewMemoryRecorder()
	table, err := readonlyroot.LoadHostMountTable()
	require.NoError(t, err)
	guard := readonlyroot.NewGuard(table,
		readonlyroot.WithRecorder(recorder),
		readonlyroot.WithScope("real-mount-boundary"),
	)

	writePath := filepath.Join(mountDir, "write.txt")
	decision := guard.CheckWrite(writePath)
	require.True(t, decision.Allowed, "writable tmpfs should allow write: %+v", decision)

	file, err := guard.OpenFile(writePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	require.NoError(t, err)
	_, err = file.WriteString("allowed\n")
	require.NoError(t, err)
	require.NoError(t, file.Close())
	content, err := os.ReadFile(writePath)
	require.NoError(t, err)
	require.Equal(t, "allowed\n", string(content))

	require.NoError(t, unix.Mount("", mountDir, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))
	require.NoError(t, guard.ReloadHostMountTable())

	entry := guard.Table().LookupMount(mountDir)
	require.NotNil(t, entry)
	require.True(t, entry.ReadOnly, "mountinfo must report remounted tmpfs read-only: %+v", entry)

	blockedPath := filepath.Join(mountDir, "blocked.txt")
	decision = guard.CheckWrite(blockedPath)
	require.False(t, decision.Allowed)
	require.Equal(t, readonlyroot.ReasonReadOnlyMount, decision.Reason)

	_, err = guard.OpenFile(blockedPath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.ErrorIs(t, err, errdefs.ErrPermissionDenied)
	_, err = os.Stat(blockedPath)
	require.ErrorIs(t, err, os.ErrNotExist)

	err = os.WriteFile(filepath.Join(mountDir, "kernel.txt"), []byte("kernel"), 0o600)
	require.ErrorIs(t, err, unix.EROFS)

	blockedEvents := recorder.BlockedEvents()
	require.Len(t, blockedEvents, 2)
	require.Equal(t, blockedPath, blockedEvents[len(blockedEvents)-1].Path)
}
