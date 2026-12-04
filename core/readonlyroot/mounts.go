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
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
)

// MountPolicyConfig describes how containerd mount descriptors map into the
// policy table.
type MountPolicyConfig struct {
	// Root is the host directory to which the mount descriptors are attached.
	// It may be empty when the policy namespace uses container-relative paths.
	Root string

	// RootReadOnly declares that the container root is requested read-only,
	// for example from OCI spec.Root.Readonly. The root mount row is forced
	// read-only even when the snapshotter initially returned a writable mount.
	RootReadOnly bool

	// Whitelist contains absolute policy paths or paths relative to Root.
	Whitelist []string
}

// TableFromMounts converts containerd mount descriptors into a policy table.
// Whitelist paths are attached to the longest mount row that contains them.
func TableFromMounts(mounts []mount.Mount, config MountPolicyConfig) (*Table, error) {
	if len(mounts) == 0 {
		return nil, errors.New("cannot build readonly-root table from zero mounts")
	}

	root := filepath.Clean(config.Root)
	entries := make([]MountEntry, 0, len(mounts))
	for i, m := range mounts {
		mountpoint := mountTarget(root, m.Target)
		readOnly := m.ReadOnly()
		if config.RootReadOnly && m.Target == "" {
			readOnly = true
		}
		entries = append(entries, MountEntry{
			ID:         uint64(i + 1),
			Mountpoint: mountpoint,
			ReadOnly:   readOnly,
			Type:       m.Type,
			Source:     m.Source,
		})
	}

	for _, whitelistPath := range config.Whitelist {
		normalized, err := normalizeConfigPath(root, whitelistPath)
		if err != nil {
			return nil, fmt.Errorf("invalid whitelist path %q: %w", whitelistPath, err)
		}
		owner := longestMountForPath(entries, normalized)
		if owner < 0 {
			return nil, fmt.Errorf("whitelist path %q is not beneath any mount point", normalized)
		}
		entries[owner].AllowedPaths = append(entries[owner].AllowedPaths, normalized)
	}

	return NewTable(entries)
}

func mountTarget(root, target string) string {
	if target == "" {
		if root == "" || root == "." {
			return string(filepath.Separator)
		}
		return root
	}
	if root == "" || root == "." {
		return filepath.Clean(string(filepath.Separator) + target)
	}
	return filepath.Join(root, target)
}

func normalizeConfigPath(root, path string) (string, error) {
	if path == "" {
		return "", errors.New("path is empty")
	}
	if root != "" && filepath.IsAbs(path) {
		if relative, err := filepath.Rel(root, path); err == nil &&
			relative != "." && relative != ".." &&
			!strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return filepath.Clean(path), nil
		}
		return filepath.Join(root, path), nil
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	if root == "" || root == "." {
		return filepath.Clean(string(filepath.Separator) + path), nil
	}
	return filepath.Join(root, path), nil
}

func longestMountForPath(entries []MountEntry, path string) int {
	best := -1
	bestLength := -1
	for i := range entries {
		mountpoint := entries[i].Mountpoint
		if path == mountpoint || mountpoint == string(filepath.Separator) || strings.HasPrefix(path, mountpoint+string(filepath.Separator)) {
			if len(mountpoint) > bestLength {
				best = i
				bestLength = len(mountpoint)
			}
		}
	}
	return best
}
