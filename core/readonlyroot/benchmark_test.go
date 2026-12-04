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
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/containerd/containerd/v2/core/readonlyroot"
)

var gatePaths = []string{
	"/etc/hostname",
	"/etc/passwd",
	"/opt/application/config.yaml",
	"/var/log/containerd/audit.log",
	"/var/lib/containerd/snapshot.db",
	"/tmp/containerd/cache.bin",
	"/run/containerd/state.sock",
	"/var/log/containerd/events.jsonl",
}

func throughputGuard(tb testing.TB) *readonlyroot.Guard {
	tb.Helper()
	table, err := readonlyroot.NewTable([]readonlyroot.MountEntry{
		{
			Mountpoint:   "/",
			ReadOnly:     true,
			AllowedPaths: []string{"/var/log", "/var/lib/containerd"},
		},
		{Mountpoint: "/tmp", ReadOnly: false, Type: "tmpfs"},
		{Mountpoint: "/run", ReadOnly: false, Type: "tmpfs"},
		{Mountpoint: "/etc", ReadOnly: true},
	})
	require.NoError(tb, err)
	return readonlyroot.NewGuard(table)
}

// TestWriteDecisionThroughputGate enforces the requirement that 100,000
// write decisions take no more than 300 ms. The best of three full rounds is
// asserted to avoid a transient scheduler stall on a shared host.
func TestWriteDecisionThroughputGate(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("throughput gate is not meaningful under the race detector")
	}

	guard := throughputGuard(t)
	const iterations = 100_000
	const budget = 300 * time.Millisecond
	const rounds = 3

	for i := 0; i < 2_000; i++ {
		_ = guard.CheckWrite(gatePaths[i%len(gatePaths)])
	}
	runtime.GC()

	checksum := 0
	best := time.Duration(1<<63 - 1)
	for round := 1; round <= rounds; round++ {
		start := time.Now()
		for i := 0; i < iterations; i++ {
			decision := guard.CheckWrite(gatePaths[i%len(gatePaths)])
			if decision.Allowed {
				checksum++
			}
			checksum += len(decision.Reason)
		}
		elapsed := time.Since(start)
		if elapsed < best {
			best = elapsed
		}
		t.Logf("round %d: %d decisions in %s (%.0f ns/op)", round, iterations, elapsed,
			float64(elapsed.Nanoseconds())/float64(iterations))
		runtime.GC()
	}

	t.Logf("best round: %s, budget %s, checksum=%d", best, budget, checksum)
	if checksum == 0 {
		t.Fatal("throughput check did not execute decisions")
	}
	if best > budget {
		t.Fatalf("write decision throughput gate missed: best of %d rounds for %d decisions was %s, budget %s",
			rounds, iterations, best, budget)
	}
}

func BenchmarkGuardCheckWrite(b *testing.B) {
	guard := throughputGuard(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = guard.CheckWrite(gatePaths[i%len(gatePaths)])
	}
}

func BenchmarkTableDecide(b *testing.B) {
	table, err := readonlyroot.NewTable([]readonlyroot.MountEntry{
		{Mountpoint: "/", ReadOnly: true, AllowedPaths: []string{"/var/log", "/var/lib/containerd"}},
		{Mountpoint: "/tmp", ReadOnly: false, Type: "tmpfs"},
		{Mountpoint: "/run", ReadOnly: false, Type: "tmpfs"},
		{Mountpoint: "/etc", ReadOnly: true},
	})
	require.NoError(b, err)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = table.Decide(gatePaths[i%len(gatePaths)])
	}
}
