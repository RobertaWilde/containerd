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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/containerd/containerd/v2/core/readonlyroot"
	"github.com/containerd/errdefs"
)

func writableRootGuard(t *testing.T, recorder readonlyroot.Recorder, opts ...readonlyroot.GuardOption) (*readonlyroot.Guard, string) {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "writable"), 0o755))

	allOpts := []readonlyroot.GuardOption{readonlyroot.WithFileSystemRoot(root)}
	if recorder != nil {
		allOpts = append(allOpts, readonlyroot.WithRecorder(recorder))
	}
	allOpts = append(allOpts, opts...)
	guard, err := readonlyroot.NewGuardWithEntries([]readonlyroot.MountEntry{
		{
			Mountpoint:   "/",
			ReadOnly:     true,
			AllowedPaths: []string{"/writable"},
		},
	}, allOpts...)
	require.NoError(t, err)
	return guard, root
}

func TestGuardAllowsWhitelistWriteAndRecordsBlock(t *testing.T) {
	recorder := readonlyroot.NewMemoryRecorder()
	guard, root := writableRootGuard(t, recorder, readonlyroot.WithScope("container-1"))

	require.NoError(t, guard.WriteFile("/writable/app.log", []byte("allowed\n"), 0o600))
	content, err := os.ReadFile(filepath.Join(root, "writable", "app.log"))
	require.NoError(t, err)
	assert.Equal(t, "allowed\n", string(content))

	decision := guard.CheckWrite("/writable/app.log")
	assert.True(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonWhitelist, decision.Reason)

	blockedPath := "/etc/containerd/config.toml"
	err = guard.WriteFile(blockedPath, []byte("blocked"), 0o600)
	require.Error(t, err)
	require.ErrorIs(t, err, errdefs.ErrPermissionDenied)
	var blocked *readonlyroot.BlockedError
	require.True(t, errors.As(err, &blocked))
	assert.Equal(t, readonlyroot.ReasonReadOnlyMount, blocked.Decision.Reason)

	_, statErr := os.Stat(filepath.Join(root, "etc", "containerd", "config.toml"))
	assert.ErrorIs(t, statErr, os.ErrNotExist)

	events := recorder.BlockedEvents()
	require.Len(t, events, 1)
	event := events[0]
	assert.False(t, event.Allowed)
	assert.Equal(t, blockedPath, event.Path)
	assert.Equal(t, "/", event.Mountpoint)
	assert.Equal(t, readonlyroot.ReasonReadOnlyMount, event.Reason)
	assert.Equal(t, "container-1", event.Scope)
	assert.Equal(t, readonlyroot.EventTopicWriteBlocked, event.Topic)
	assert.NotZero(t, event.Sequence)
	assert.WithinDuration(t, time.Now(), event.Time, 5*time.Second)
}

func TestGuardReadOpenBypassesWritePolicy(t *testing.T) {
	recorder := readonlyroot.NewMemoryRecorder()
	guard, _ := writableRootGuard(t, recorder)

	decision := guard.CheckOpen("/etc/passwd", os.O_RDONLY)
	assert.True(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonReadOpen, decision.Reason)
	assert.Empty(t, recorder.Events())

	decision = guard.CheckOpen("/etc/passwd", os.O_RDONLY|os.O_CREATE)
	assert.False(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonReadOnlyMount, decision.Reason)
	assert.Len(t, recorder.BlockedEvents(), 1)
}

func TestGuardRecordsAllowedDecisionsWhenEnabled(t *testing.T) {
	recorder := readonlyroot.NewMemoryRecorder()
	guard, _ := writableRootGuard(t, recorder, readonlyroot.WithRecordAllowed())

	decision := guard.CheckWrite("/writable/data")
	require.True(t, decision.Allowed)
	events := recorder.Events()
	require.Len(t, events, 1)
	assert.True(t, events[0].Allowed)
	assert.Equal(t, readonlyroot.ReasonWhitelist, events[0].Reason)
}

func TestJSONLRecorder(t *testing.T) {
	var output bytes.Buffer
	recorder := readonlyroot.NewJSONLRecorder(&output)
	recorder.RecordEvent(readonlyroot.Event{
		Sequence: 1,
		Time:     time.Unix(0, 0).UTC(),
		Path:     "/etc/passwd",
		Reason:   readonlyroot.ReasonReadOnlyMount,
	})

	var event readonlyroot.Event
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(output.Bytes()), &event))
	assert.Equal(t, uint64(1), event.Sequence)
	assert.Equal(t, "/etc/passwd", event.Path)
	assert.Equal(t, readonlyroot.ReasonReadOnlyMount, event.Reason)
}

func TestGuardConcurrentWritesAndEvents(t *testing.T) {
	recorder := readonlyroot.NewMemoryRecorder()
	guard, root := writableRootGuard(t, recorder)

	const workers = 8
	const iterations = 100
	var wg sync.WaitGroup
	var errorMu sync.Mutex
	var writeErrors []error

	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				name := fmt.Sprintf("file-%d-%d", worker, i)
				if err := guard.WriteFile("/writable/"+name, []byte(name), 0o600); err != nil {
					errorMu.Lock()
					writeErrors = append(writeErrors, err)
					errorMu.Unlock()
				}

				_, err := guard.OpenFile("/outside/"+name, os.O_CREATE|os.O_WRONLY, 0o600)
				if !errors.Is(err, errdefs.ErrPermissionDenied) {
					errorMu.Lock()
					writeErrors = append(writeErrors, fmt.Errorf("blocked open returned %v", err))
					errorMu.Unlock()
				}
			}
		}(worker)
	}
	wg.Wait()

	assert.Empty(t, writeErrors)
	entries, err := os.ReadDir(filepath.Join(root, "writable"))
	require.NoError(t, err)
	assert.Len(t, entries, workers*iterations)
	assert.Len(t, recorder.BlockedEvents(), workers*iterations)
}

func TestGuardConcurrentAppendSameFile(t *testing.T) {
	recorder := readonlyroot.NewMemoryRecorder()
	guard, root := writableRootGuard(t, recorder)
	const workers = 16
	const writesPerWorker = 50

	var wg sync.WaitGroup
	var errorCount atomic.Int64
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < writesPerWorker; i++ {
				file, err := guard.OpenFile("/writable/append.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					errorCount.Add(1)
					continue
				}
				_, err = file.WriteString("x\n")
				if err != nil {
					errorCount.Add(1)
				}
				_ = file.Close()
			}
		}()
	}
	wg.Wait()
	assert.Zero(t, errorCount.Load())

	content, err := os.ReadFile(filepath.Join(root, "writable", "append.log"))
	require.NoError(t, err)
	assert.Len(t, content, workers*writesPerWorker*2)
}

func TestGuardRemountAtomicTableUpdate(t *testing.T) {
	recorder := readonlyroot.NewMemoryRecorder()
	guard, err := readonlyroot.NewGuardWithEntries([]readonlyroot.MountEntry{
		{Mountpoint: "/", ReadOnly: true, AllowedPaths: []string{"/writable"}},
		{Mountpoint: "/tmp", ReadOnly: false, Type: "tmpfs"},
	}, readonlyroot.WithRecorder(recorder))
	require.NoError(t, err)

	require.False(t, guard.CheckWrite("/etc/hosts").Allowed)
	require.True(t, guard.CheckWrite("/writable/app.log").Allowed)
	require.True(t, guard.CheckWrite("/tmp/cache").Allowed)

	require.NoError(t, guard.Update([]readonlyroot.MountEntry{
		{Mountpoint: "/", ReadOnly: false},
		{Mountpoint: "/tmp", ReadOnly: false, Type: "tmpfs"},
	}))
	decision := guard.CheckWrite("/etc/hosts")
	assert.True(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonWritableMount, decision.Reason)

	require.NoError(t, guard.Update([]readonlyroot.MountEntry{
		{Mountpoint: "/", ReadOnly: true, AllowedPaths: []string{"/writable"}},
		{Mountpoint: "/tmp", ReadOnly: true, Type: "tmpfs"},
	}))
	assert.False(t, guard.CheckWrite("/tmp/cache").Allowed)
	decision = guard.CheckWrite("/writable/app.log")
	assert.True(t, decision.Allowed)
	assert.Equal(t, readonlyroot.ReasonWhitelist, decision.Reason)
	assert.Len(t, recorder.BlockedEvents(), 2)
}

func TestGuardConcurrentChecksDuringRemount(t *testing.T) {
	guard, err := readonlyroot.NewGuardWithEntries([]readonlyroot.MountEntry{
		{Mountpoint: "/", ReadOnly: true},
	})
	require.NoError(t, err)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var invalid atomic.Int64
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				decision := guard.CheckWrite("/etc/hosts")
				if decision.Reason == "" || decision.Allowed == decision.MountReadOnly {
					invalid.Add(1)
				}
			}
		}()
	}

	for i := 0; i < 200; i++ {
		if i%2 == 0 {
			require.NoError(t, guard.Update([]readonlyroot.MountEntry{{Mountpoint: "/", ReadOnly: true}}))
		} else {
			require.NoError(t, guard.Update([]readonlyroot.MountEntry{{Mountpoint: "/", ReadOnly: false}}))
		}
	}
	close(stop)
	wg.Wait()
	assert.Zero(t, invalid.Load())
}
