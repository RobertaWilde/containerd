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

// Package readonlyroot provides a fast mount-point policy table for
// intercepting write opens against a read-only container root filesystem.
//
// The policy table is the source of truth for the relationship between a
// mount point, its read-write attribute, and the paths explicitly allowed
// to be written beneath a read-only mount. A Guard evaluates the table
// before every write open and records blocked decisions through a Recorder.
//
// This package is an in-process enforcement primitive for containerd-owned
// file operations and embeddable snapshotter decorators. The Linux kernel
// mount flags and runtime security mechanisms remain the authoritative
// boundary for writes made by unrelated container processes.
package readonlyroot
