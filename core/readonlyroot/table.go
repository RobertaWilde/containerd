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
	"path/filepath"
	"slices"
	"strings"
)

const (
	// ReasonReadOpen means that the open flags do not request write access.
	ReasonReadOpen = "read-open"
	// ReasonWritableMount means that the selected mount is mounted read-write.
	ReasonWritableMount = "writable-mount"
	// ReasonWhitelist means that the path matches an explicit writable path.
	ReasonWhitelist = "whitelist"
	// ReasonReadOnlyMount means that the selected read-only mount has no allow rule.
	ReasonReadOnlyMount = "read-only-mount"
	// ReasonNoMountEntry means that no mount-point row contains the path.
	ReasonNoMountEntry = "no-mount-entry"
	// ReasonInvalidPath means that the candidate path cannot be normalized.
	ReasonInvalidPath = "invalid-path"
	// ReasonDefaultAllow is used when a table is configured to allow unknown paths.
	ReasonDefaultAllow = "default-allow"
)

// MountEntry is one row of the mount-point/read-write/whitelist table.
type MountEntry struct {
	// ID is the stable row identifier. It is assigned when zero by NewTable.
	ID uint64 `json:"id,omitempty"`

	// Mountpoint is the absolute, cleaned mount point path.
	Mountpoint string `json:"mountpoint"`

	// ReadOnly reports the current kernel or descriptor read-only attribute.
	ReadOnly bool `json:"read_only"`

	// Type is the filesystem or mount type, such as overlay, tmpfs, or bind.
	Type string `json:"type,omitempty"`

	// Source is the mount source when available.
	Source string `json:"source,omitempty"`

	// AllowedPaths contains absolute whitelist prefixes for this row.
	// A path equal to or beneath one of these prefixes may write to a
	// read-only mount.
	AllowedPaths []string `json:"allowed_paths,omitempty"`
}

// Decision is the result of evaluating one write-open candidate.
type Decision struct {
	Allowed       bool   `json:"allowed"`
	Path          string `json:"path"`
	CleanPath     string `json:"clean_path,omitempty"`
	Mountpoint    string `json:"mountpoint,omitempty"`
	MountID       uint64 `json:"mount_id,omitempty"`
	MountReadOnly bool   `json:"mount_read_only,omitempty"`
	WhitelistPath string `json:"whitelist_path,omitempty"`
	Reason        string `json:"reason"`
	Flags         int    `json:"flags,omitempty"`
}

type tableConfig struct {
	defaultAllow bool
}

// TableOption configures an immutable policy table.
type TableOption func(*tableConfig)

// WithTableDefaultAllow allows paths that do not match any mount row.
// The secure default is to deny such paths.
func WithTableDefaultAllow() TableOption {
	return func(cfg *tableConfig) {
		cfg.defaultAllow = true
	}
}

// Table is an immutable, concurrency-safe mount policy snapshot.
type Table struct {
	entries      []MountEntry
	mountTrie    *trieNode
	defaultAllow bool
}

type trieNode struct {
	children map[string]*trieNode
	entry    *MountEntry
}

// NewTable validates entries, normalizes paths, and builds the lookup trie.
func NewTable(entries []MountEntry, opts ...TableOption) (*Table, error) {
	cfg := tableConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}

	table := &Table{
		mountTrie:    newTrieNode(),
		defaultAllow: cfg.defaultAllow,
		entries:      make([]MountEntry, 0, len(entries)),
	}
	seenMountpoints := make(map[string]struct{}, len(entries))

	for i, input := range entries {
		entry := input
		mountpoint, err := normalizePolicyPath(entry.Mountpoint)
		if err != nil {
			return nil, fmt.Errorf("mount entry %d: %w", i, err)
		}
		if _, exists := seenMountpoints[mountpoint]; exists {
			return nil, fmt.Errorf("duplicate mount point %q", mountpoint)
		}
		seenMountpoints[mountpoint] = struct{}{}
		entry.Mountpoint = mountpoint

		allowedPaths := make([]string, 0, len(entry.AllowedPaths))
		for j, allowed := range entry.AllowedPaths {
			normalized, err := normalizePolicyPath(allowed)
			if err != nil {
				return nil, fmt.Errorf("mount entry %q whitelist path %d: %w", mountpoint, j, err)
			}
			allowedPaths = append(allowedPaths, normalized)
		}
		entry.AllowedPaths = allowedPaths
		if entry.ID == 0 {
			entry.ID = uint64(i + 1)
		}

		table.entries = append(table.entries, entry)
		stored := &table.entries[len(table.entries)-1]
		node := table.mountTrie
		for segment := range pathSegments(mountpoint) {
			node = node.child(segment)
		}
		node.entry = stored
	}

	return table, nil
}

// Entries returns a defensive copy of the table rows sorted by mount point.
func (t *Table) Entries() []MountEntry {
	if t == nil {
		return nil
	}
	entries := make([]MountEntry, len(t.entries))
	for i, entry := range t.entries {
		entry.AllowedPaths = slices.Clone(entry.AllowedPaths)
		entries[i] = entry
	}
	slices.SortFunc(entries, func(a, b MountEntry) int {
		return strings.Compare(a.Mountpoint, b.Mountpoint)
	})
	return entries
}

// Decide evaluates a write candidate against the table.
func (t *Table) Decide(path string) Decision {
	decision := Decision{Path: path}
	if t == nil {
		decision.Reason = ReasonNoMountEntry
		return decision
	}

	cleanPath, err := normalizePolicyPath(path)
	if err != nil {
		decision.Reason = ReasonInvalidPath
		return decision
	}
	decision.CleanPath = cleanPath

	entry := t.LookupMount(cleanPath)
	if entry == nil {
		if t.defaultAllow {
			decision.Allowed = true
			decision.Reason = ReasonDefaultAllow
			return decision
		}
		decision.Reason = ReasonNoMountEntry
		return decision
	}

	decision.MountID = entry.ID
	decision.Mountpoint = entry.Mountpoint
	decision.MountReadOnly = entry.ReadOnly

	if !entry.ReadOnly {
		decision.Allowed = true
		decision.Reason = ReasonWritableMount
		return decision
	}

	if whitelist := matchPathPrefix(entry.AllowedPaths, cleanPath); whitelist != "" {
		decision.Allowed = true
		decision.WhitelistPath = whitelist
		decision.Reason = ReasonWhitelist
		return decision
	}

	decision.Reason = ReasonReadOnlyMount
	return decision
}

// LookupMount returns the longest mount row containing path.
func (t *Table) LookupMount(path string) *MountEntry {
	if t == nil {
		return nil
	}
	cleanPath, err := normalizePolicyPath(path)
	if err != nil {
		return nil
	}

	node := t.mountTrie
	var match *MountEntry
	if node.entry != nil {
		match = node.entry
	}
	for segment := range pathSegments(cleanPath) {
		next, ok := node.children[segment]
		if !ok {
			break
		}
		node = next
		if node.entry != nil {
			match = node.entry
		}
	}
	return match
}

func newTrieNode() *trieNode {
	return &trieNode{children: make(map[string]*trieNode)}
}

func (n *trieNode) child(segment string) *trieNode {
	child, ok := n.children[segment]
	if !ok {
		child = newTrieNode()
		n.children[segment] = child
	}
	return child
}

func normalizePolicyPath(path string) (string, error) {
	if path == "" {
		return "", errors.New("path is empty")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("path %q must be absolute", path)
	}
	return filepath.Clean(path), nil
}

func matchPathPrefix(prefixes []string, path string) string {
	for _, prefix := range prefixes {
		if path == prefix || prefix == string(filepath.Separator) || strings.HasPrefix(path, prefix+string(filepath.Separator)) {
			return prefix
		}
	}
	return ""
}

// pathSegments yields the slash-separated components of a cleaned absolute
// path without allocating a slice for the common lookup path.
func pathSegments(path string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		start := 0
		for i := 0; i <= len(path); i++ {
			if i == len(path) || path[i] == '/' {
				if i > start {
					if !yield(path[start:i]) {
						return
					}
				}
				start = i + 1
			}
		}
	}
}
