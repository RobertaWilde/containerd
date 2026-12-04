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

package readonlyroot

// HostMountInfoPath is the Linux mount information file for the current process.
const HostMountInfoPath = "/proc/self/mountinfo"

// LoadHostMountTable loads the current process mount table.
func LoadHostMountTable() (*Table, error) {
	return LoadMountInfoTable(HostMountInfoPath)
}

// ReloadHostMountTable atomically replaces the guard table from mountinfo.
func (g *Guard) ReloadHostMountTable() error {
	table, err := LoadHostMountTable()
	if err != nil {
		return err
	}
	g.ReplaceTable(table)
	return nil
}
