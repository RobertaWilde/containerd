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
	"bufio"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

// ParseMountInfo parses Linux /proc/self/mountinfo content into table rows.
func ParseMountInfo(reader io.Reader) ([]MountEntry, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var entries []MountEntry
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		separator := -1
		for i, field := range fields {
			if field == "-" {
				separator = i
				break
			}
		}
		if separator < 6 || separator+3 >= len(fields) {
			return nil, fmt.Errorf("mountinfo line %d has unsupported format", lineNumber)
		}

		mountOptions := strings.Split(fields[5], ",")
		entries = append(entries, MountEntry{
			Mountpoint: unescapeMountInfoPath(fields[4]),
			ReadOnly:   slices.Contains(mountOptions, "ro"),
			Type:       fields[separator+1],
			Source:     unescapeMountInfoPath(fields[separator+2]),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	return entries, nil
}

// ParseMountInfoFile reads and parses a Linux mountinfo file.
func ParseMountInfoFile(path string) ([]MountEntry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return ParseMountInfo(file)
}

// LoadMountInfoTable parses a mountinfo file and builds a table.
func LoadMountInfoTable(path string) (*Table, error) {
	entries, err := ParseMountInfoFile(path)
	if err != nil {
		return nil, err
	}
	entries = deduplicateMountEntries(entries)
	return NewTable(entries)
}

// deduplicateMountEntries keeps the topmost/last record for mount points
// that are stacked at the same path.
func deduplicateMountEntries(entries []MountEntry) []MountEntry {
	lastIndex := make(map[string]int, len(entries))
	for i, entry := range entries {
		lastIndex[entry.Mountpoint] = i
	}

	deduplicated := make([]MountEntry, 0, len(lastIndex))
	for i, entry := range entries {
		if lastIndex[entry.Mountpoint] == i {
			deduplicated = append(deduplicated, entry)
		}
	}
	return deduplicated
}

func unescapeMountInfoPath(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+3 < len(value) {
			if code, err := strconv.ParseUint(value[i+1:i+4], 8, 8); err == nil {
				builder.WriteByte(byte(code))
				i += 3
				continue
			}
		}
		builder.WriteByte(value[i])
	}
	return builder.String()
}
