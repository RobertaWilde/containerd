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

package readonlyroot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/containerd/errdefs"
)

// BlockedError is returned when a write open violates the policy table.
type BlockedError struct {
	Decision Decision
}

// Error implements error.
func (e *BlockedError) Error() string {
	return fmt.Sprintf("readonly root write blocked for %q: %s", e.Decision.Path, e.Decision.Reason)
}

// Unwrap maps blocked writes to containerd's permission-denied class.
func (e *BlockedError) Unwrap() error {
	return errdefs.ErrPermissionDenied
}

// Guard evaluates a current policy table before write opens and records
// denied decisions. The table pointer is atomically replaced on remount or
// policy reload, so hot-path checks do not take a mutex.
type Guard struct {
	table         atomic.Pointer[Table]
	recorder      Recorder
	recordAllowed bool
	scope         string
	fileRoot      string
	sequence      atomic.Uint64
	now           func() time.Time
}

// GuardOption configures a Guard.
type GuardOption func(*Guard)

// WithRecorder sets the event recorder. The default discards events.
func WithRecorder(recorder Recorder) GuardOption {
	return func(guard *Guard) {
		if recorder != nil {
			guard.recorder = recorder
		}
	}
}

// WithRecordAllowed records allowed decisions in addition to blocked ones.
func WithRecordAllowed() GuardOption {
	return func(guard *Guard) {
		guard.recordAllowed = true
	}
}

// WithScope adds a stable scope, such as a container or sandbox ID, to events.
func WithScope(scope string) GuardOption {
	return func(guard *Guard) {
		guard.scope = scope
	}
}

// WithFileSystemRoot maps policy-absolute paths to host paths beneath root
// in OpenFile and WriteFile. When empty, paths are opened exactly as given.
func WithFileSystemRoot(root string) GuardOption {
	return func(guard *Guard) {
		guard.fileRoot = filepath.Clean(root)
	}
}

// WithClock overrides event timestamps; it is intended for deterministic tests.
func WithClock(now func() time.Time) GuardOption {
	return func(guard *Guard) {
		if now != nil {
			guard.now = now
		}
	}
}

// NewGuard creates a Guard backed by table.
func NewGuard(table *Table, opts ...GuardOption) *Guard {
	guard := &Guard{
		recorder: NopRecorder{},
		now:      time.Now,
	}
	guard.table.Store(table)
	for _, opt := range opts {
		opt(guard)
	}
	return guard
}

// NewGuardWithEntries builds a table and guard from mount rows.
func NewGuardWithEntries(entries []MountEntry, opts ...GuardOption) (*Guard, error) {
	table, err := NewTable(entries)
	if err != nil {
		return nil, err
	}
	return NewGuard(table, opts...), nil
}

// Table returns the current immutable policy snapshot.
func (g *Guard) Table() *Table {
	if g == nil {
		return nil
	}
	return g.table.Load()
}

// ReplaceTable atomically installs a new policy snapshot.
func (g *Guard) ReplaceTable(table *Table) {
	g.table.Store(table)
}

// Update builds and installs a table from entries.
func (g *Guard) Update(entries []MountEntry, opts ...TableOption) error {
	table, err := NewTable(entries, opts...)
	if err != nil {
		return err
	}
	g.ReplaceTable(table)
	return nil
}

// CheckWrite evaluates a path as a write-open candidate.
func (g *Guard) CheckWrite(path string) Decision {
	return g.check(path, 0)
}

// CheckOpen evaluates path for the supplied os open flags. Read-only opens
// bypass write policy.
func (g *Guard) CheckOpen(path string, flags int) Decision {
	if !IsWriteFlags(flags) {
		return Decision{Allowed: true, Path: path, Reason: ReasonReadOpen, Flags: flags}
	}
	return g.check(path, flags)
}

// Authorize returns a *BlockedError when a write open is not allowed.
func (g *Guard) Authorize(path string, flags int) error {
	decision := g.CheckOpen(path, flags)
	if decision.Allowed {
		return nil
	}
	return &BlockedError{Decision: decision}
}

// OpenFile checks the policy table before calling os.OpenFile.
func (g *Guard) OpenFile(path string, flags int, perm os.FileMode) (*os.File, error) {
	if err := g.Authorize(path, flags); err != nil {
		return nil, err
	}
	return os.OpenFile(g.hostPath(path), flags, perm)
}

// WriteFile checks and creates/truncates path, writes data, and closes it.
func (g *Guard) WriteFile(path string, data []byte, perm os.FileMode) error {
	file, err := g.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func (g *Guard) check(path string, flags int) Decision {
	table := g.Table()
	decision := table.Decide(path)
	decision.Flags = flags
	if !decision.Allowed || g.recordAllowed {
		g.record(decision)
	}
	return decision
}

func (g *Guard) record(decision Decision) {
	event := Event{
		Sequence:      g.sequence.Add(1),
		Time:          g.now().UTC(),
		Scope:         g.scope,
		Topic:         EventTopicWriteBlocked,
		Path:          decision.Path,
		CleanPath:     decision.CleanPath,
		Mountpoint:    decision.Mountpoint,
		MountID:       decision.MountID,
		MountReadOnly: decision.MountReadOnly,
		WhitelistPath: decision.WhitelistPath,
		Allowed:       decision.Allowed,
		Reason:        decision.Reason,
		Flags:         decision.Flags,
	}
	g.recorder.RecordEvent(event)
}

func (g *Guard) hostPath(path string) string {
	if g.fileRoot == "" {
		return path
	}
	return filepath.Join(g.fileRoot, path)
}

// IsWriteFlags reports whether open flags can create, truncate, or write.
func IsWriteFlags(flags int) bool {
	return flags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
}

// AsBlockedError returns the blocked error contained in err, if any.
func AsBlockedError(err error) (*BlockedError, bool) {
	return errors.AsType[*BlockedError](err)
}
