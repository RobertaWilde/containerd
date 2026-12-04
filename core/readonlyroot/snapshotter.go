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
	"context"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/log"
)

var _ snapshots.Snapshotter = (*Snapshotter)(nil)

// Snapshotter decorates an existing snapshots.Snapshotter and keeps its mount
// descriptors synchronized with the readonly-root policy table. All snapshot
// lifecycle methods are delegated unchanged.
type Snapshotter struct {
	snapshots.Snapshotter

	guard  *Guard
	config MountPolicyConfig
}

// SnapshotterOption configures a policy-aware snapshotter decorator.
type SnapshotterOption func(*Snapshotter)

// WithSnapshotterGuard supplies the guard that receives the policy table.
func WithSnapshotterGuard(guard *Guard) SnapshotterOption {
	return func(s *Snapshotter) {
		s.guard = guard
	}
}

// WithSnapshotterConfig supplies mount-to-table conversion settings.
func WithSnapshotterConfig(config MountPolicyConfig) SnapshotterOption {
	return func(s *Snapshotter) {
		s.config = config
	}
}

// NewSnapshotter wraps base without changing its snapshots.Snapshotter API.
// When no guard is supplied, a permissive empty-table guard is used until
// BindMounts or a lifecycle call observes mounts.
func NewSnapshotter(base snapshots.Snapshotter, opts ...SnapshotterOption) *Snapshotter {
	wrapped := &Snapshotter{Snapshotter: base}
	for _, opt := range opts {
		opt(wrapped)
	}
	if wrapped.guard == nil {
		table, _ := NewTable(nil, WithTableDefaultAllow())
		wrapped.guard = NewGuard(table)
	}
	return wrapped
}

// Guard returns the policy guard used by the decorator.
func (s *Snapshotter) Guard() *Guard {
	return s.guard
}

// Table returns the current policy table.
func (s *Snapshotter) Table() *Table {
	return s.guard.Table()
}

// BindMounts converts mounts using the decorator configuration and installs
// the resulting table.
func (s *Snapshotter) BindMounts(mounts []mount.Mount) (*Table, error) {
	table, err := TableFromMounts(mounts, s.config)
	if err != nil {
		return nil, err
	}
	s.guard.ReplaceTable(table)
	return table, nil
}

// Prepare delegates and refreshes the policy table from returned mounts.
func (s *Snapshotter) Prepare(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	mounts, err := s.Snapshotter.Prepare(ctx, key, parent, opts...)
	if err != nil {
		return nil, err
	}
	s.observe(ctx, mounts)
	return mounts, nil
}

// View delegates and refreshes the policy table from returned mounts.
func (s *Snapshotter) View(ctx context.Context, key, parent string, opts ...snapshots.Opt) ([]mount.Mount, error) {
	mounts, err := s.Snapshotter.View(ctx, key, parent, opts...)
	if err != nil {
		return nil, err
	}
	s.observe(ctx, mounts)
	return mounts, nil
}

// Mounts delegates and refreshes the policy table from returned mounts.
func (s *Snapshotter) Mounts(ctx context.Context, key string) ([]mount.Mount, error) {
	mounts, err := s.Snapshotter.Mounts(ctx, key)
	if err != nil {
		return nil, err
	}
	s.observe(ctx, mounts)
	return mounts, nil
}

func (s *Snapshotter) observe(ctx context.Context, mounts []mount.Mount) {
	if _, err := s.BindMounts(mounts); err != nil {
		log.G(ctx).WithError(err).Warn("failed to update readonly-root policy table from snapshot mounts")
	}
}
