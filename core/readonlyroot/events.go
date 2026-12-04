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
	"encoding/json"
	"io"
	"slices"
	"sync"
	"time"
)

// EventTopicWriteBlocked is the stable topic for a blocked write decision.
const EventTopicWriteBlocked = "/readonly-root/write-blocked"

// Event is an audit record for one write-policy decision.
type Event struct {
	Sequence      uint64    `json:"sequence"`
	Time          time.Time `json:"time"`
	Scope         string    `json:"scope,omitempty"`
	Topic         string    `json:"topic,omitempty"`
	Path          string    `json:"path"`
	CleanPath     string    `json:"clean_path,omitempty"`
	Mountpoint    string    `json:"mountpoint,omitempty"`
	MountID       uint64    `json:"mount_id,omitempty"`
	MountReadOnly bool      `json:"mount_read_only"`
	WhitelistPath string    `json:"whitelist_path,omitempty"`
	Allowed       bool      `json:"allowed"`
	Reason        string    `json:"reason"`
	Flags         int       `json:"flags,omitempty"`
}

// Recorder receives policy events. Recorders must be safe for concurrent use.
type Recorder interface {
	RecordEvent(Event)
}

// RecorderFunc adapts a function to a Recorder.
type RecorderFunc func(Event)

// RecordEvent implements Recorder.
func (f RecorderFunc) RecordEvent(event Event) {
	f(event)
}

// NopRecorder discards events.
type NopRecorder struct{}

// RecordEvent implements Recorder.
func (NopRecorder) RecordEvent(Event) {}

// MemoryRecorder keeps all events in memory and is intended for tests and
// short-lived embedding.
type MemoryRecorder struct {
	mu     sync.RWMutex
	events []Event
}

// NewMemoryRecorder returns an empty in-memory recorder.
func NewMemoryRecorder() *MemoryRecorder {
	return &MemoryRecorder{}
}

// RecordEvent appends an event.
func (r *MemoryRecorder) RecordEvent(event Event) {
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
}

// Events returns a defensive copy of all recorded events.
func (r *MemoryRecorder) Events() []Event {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.events)
}

// BlockedEvents returns a defensive copy of denied events.
func (r *MemoryRecorder) BlockedEvents() []Event {
	r.mu.RLock()
	defer r.mu.RUnlock()
	blocked := make([]Event, 0, len(r.events))
	for _, event := range r.events {
		if !event.Allowed {
			blocked = append(blocked, event)
		}
	}
	return blocked
}

// Len returns the number of recorded events.
func (r *MemoryRecorder) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.events)
}

// JSONLRecorder writes one JSON event per line.
type JSONLRecorder struct {
	mu      sync.Mutex
	encoder *json.Encoder
}

// NewJSONLRecorder returns a JSON Lines recorder. A nil writer discards events.
func NewJSONLRecorder(writer io.Writer) *JSONLRecorder {
	if writer == nil {
		writer = io.Discard
	}
	return &JSONLRecorder{encoder: json.NewEncoder(writer)}
}

// RecordEvent encodes one event as JSON.
func (r *JSONLRecorder) RecordEvent(event Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = r.encoder.Encode(event)
}
