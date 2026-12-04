# Read-only Root Write Policy

`core/readonlyroot` provides a fast, embeddable policy table for containerd
components that open paths under a container root filesystem declared read-only.

The central structure is a mount-point table with one row per mount:

| Field | Meaning |
| --- | --- |
| `Mountpoint` | Absolute, cleaned mount point used for longest-prefix matching |
| `ReadOnly` | Current read-write attribute from an OCI/snapshot mount descriptor or Linux `mountinfo` |
| `AllowedPaths` | Absolute whitelist prefixes that remain writable on a read-only row |
| `Type` / `Source` | Optional filesystem type and mount source for diagnostics |

Every guarded write open calls `Guard.CheckOpen` before the underlying
`os.OpenFile`. Read-only open flags bypass the write policy. A denied decision
is converted to a `*BlockedError` that wraps `errdefs.ErrPermissionDenied` and
is recorded through the configured `Recorder`.

## Basic usage

```go
table, err := readonlyroot.NewTable([]readonlyroot.MountEntry{
    {
        Mountpoint:   "/",
        ReadOnly:     true,
        AllowedPaths: []string{"/var/log", "/tmp"},
    },
    {Mountpoint: "/tmp", ReadOnly: false, Type: "tmpfs"},
})
if err != nil {
    return err
}

recorder := readonlyroot.NewMemoryRecorder()
guard := readonlyroot.NewGuard(table,
    readonlyroot.WithRecorder(recorder),
    readonlyroot.WithScope(containerID),
)

file, err := guard.OpenFile(
    "/var/log/containerd.log",
    os.O_CREATE|os.O_WRONLY|os.O_APPEND,
    0o644,
)
if err != nil {
    if blocked, ok := readonlyroot.AsBlockedError(err); ok {
        log.WithError(err).WithField("reason", blocked.Decision.Reason).Warn("write blocked")
    }
    return err
}
defer file.Close()
```

Use `readonlyroot.NewJSONLRecorder(writer)` to append audit events as JSON
Lines. Each event contains the sequence, timestamp, scope, requested path,
normalized path, selected mount point, mount read-only attribute, matched
whitelist prefix, reason, and open flags.

## Snapshotter compatibility

`readonlyroot.Snapshotter` decorates any existing
[`snapshots.Snapshotter`](../core/snapshots/snapshotter.go) and delegates all
interface methods unchanged. `Prepare`, `View`, and `Mounts` convert the
returned `[]mount.Mount` values into the policy table.

```go
base := client.SnapshotService(snapshotterName)
guard := readonlyroot.NewGuard(initialTable)
policySnapshotter := readonlyroot.NewSnapshotter(base,
    readonlyroot.WithSnapshotterGuard(guard),
    readonlyroot.WithSnapshotterConfig(readonlyroot.MountPolicyConfig{
        Root:         rootfsMountRoot,
        RootReadOnly: true, // Corresponds to OCI spec.Root.Readonly.
        Whitelist:   []string{"/tmp", "/var/log"},
    }),
)

var _ snapshots.Snapshotter = policySnapshotter
mounts, err := policySnapshotter.Prepare(ctx, containerID, chainID)
```

`TableFromMounts` uses `mount.Mount.ReadOnly()` for descriptor-derived
attributes and forces the root row to read-only when `RootReadOnly` is set.
Nested writable `tmpfs`, bind, or volume mounts keep their own read-write
attribute. Whitelist paths are attached to the longest mount row containing
them.

## Remounts and dynamic tables

The table is immutable after construction. `Guard.Update` and
`Guard.ReplaceTable` atomically publish a new snapshot, so concurrent checks
never observe a partially updated table.

On Linux, `Guard.ReloadHostMountTable` parses `/proc/self/mountinfo`, including
the `ro`/`rw` options after a remount. Duplicate mount points caused by stacked
mounts are resolved to the last record.

## Decision semantics

- Paths are lexically cleaned before matching, so `..` and repeated separators
  cannot select a different mount row.
- Mount selection uses segment-boundary trie lookup and the longest matching
  mount point; `/tmp2` does not match `/tmp`.
- A read-write mount allows all writes beneath it.
- A read-only mount allows a write only when the cleaned path equals or is
  beneath one of that row's whitelist prefixes.
- Paths outside every mount row are denied by default. `WithTableDefaultAllow`
  is available only for permissive embedding scenarios.
- Table replacement is safe for concurrent checks and remount loops.

## Performance

The hot path performs a segment-walk trie lookup plus a small prefix check.
`TestWriteDecisionThroughputGate` measures 100,000 decisions and requires the
best of three rounds to complete within 300 ms:

```sh
go test ./core/readonlyroot -run TestWriteDecisionThroughputGate -count=1 -v
go test ./core/readonlyroot -bench BenchmarkGuardCheckWrite -benchtime=100000x
```

The implementation is substantially below the budget on the reference CI-sized
development environment; the gate uses the best round and skips under `-race`,
where instrumentation makes wall-clock thresholds meaningless.

## Validation boundaries

The package tests cover:

- writes inside and outside whitelist paths;
- prefix-boundary and lexical `..`/separator handling;
- writable `tmpfs` mount classification;
- a real Linux `tmpfs` mount, read-only remount, policy reload, blocked open,
  and kernel `EROFS` behavior in an unprivileged user/mount namespace helper;
- concurrent guarded file creation and concurrent appends to one file;
- concurrent checks while tables are atomically replaced during remount;
- event counts and `errdefs.ErrPermissionDenied` mapping;
- delegation and table generation through a `snapshots.Snapshotter` fake.

Run the package tests with:

```sh
go test ./core/readonlyroot -count=1
go test -race ./core/readonlyroot -count=1
```

## Enforcement scope

This package is a policy and audit primitive for containerd-owned open paths
and integrations that call `Guard.OpenFile`. It does not replace the kernel
mount boundary for arbitrary processes inside a container. For production
container isolation, continue to set OCI `Root.Readonly`, let the runtime mount
the root with the correct read-only flags, and provide writable paths through
explicit `tmpfs`, bind, or volume mounts. Stronger interception of every
container syscall requires a kernel/LSM mechanism, seccomp policy, or a
filesystem/FUSE enforcement layer.
