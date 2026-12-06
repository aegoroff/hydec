const std = @import("std");
const Io = std.Io;
const Certificate = std.crypto.Certificate;
const netutil = @import("netutil.zig");

pub fn checkDeadline(io: Io, deadline: i128) error{Timeout}!void {
    if (netutil.monoNow(io) >= deadline) return error.Timeout;
}

/// The operation borrows its arguments. Cancel and join before returning;
/// native calls without an Io cancellation point can still finish late.
pub fn runUntil(io: Io, deadline: i128, comptime operation: anytype, args: std.meta.ArgsTuple(@TypeOf(operation))) !void {
    try checkDeadline(io, deadline);
    const Result = union(enum) {
        operation: @typeInfo(@TypeOf(operation)).@"fn".return_type.?,
        timer: Io.Cancelable!void,
    };
    var results: [2]Result = undefined;
    var select = Io.Select(Result).init(io, &results);
    defer select.cancelDiscard();
    const until: Io.Clock.Timestamp = .{ .raw = .fromNanoseconds(@intCast(deadline)), .clock = .awake };
    try select.concurrent(.timer, Io.Clock.Timestamp.wait, .{ until, io });
    try select.concurrent(.operation, operation, args);
    switch (try select.await()) {
        .operation => |result| {
            try checkDeadline(io, deadline);
            return result;
        },
        .timer => |result| {
            try result;
            return error.Timeout;
        },
    }
}

const CaState = struct {
    mutex: Io.Mutex = .init,
    rw: Io.RwLock = .init,
    bundle: Certificate.Bundle = .empty,
    loaded: bool = false,
    /// Set after the one rescan attempt fails; do not retry for every probe.
    failed: bool = false,
    /// The single process-wide scan. It is never canceled, so a scan slower
    /// than one probe's deadline still fills the cache for later probes.
    loader: ?std.Thread = null,
    done: Io.Event = .unset,
    /// At most one background refresh; probes never wait for it.
    refresher: ?std.Thread = null,
    refreshing: std.atomic.Value(bool) = .init(false),
};

var ca_state: CaState = .{};

pub fn ensureCaBundle(gpa: std.mem.Allocator, io: Io, deadline: i128) !*Certificate.Bundle {
    return ensureWith(Certificate.Bundle.rescan, &ca_state, gpa, io, deadline);
}

fn ensureWith(comptime scan: anytype, state: *CaState, gpa: std.mem.Allocator, io: Io, deadline: i128) !*Certificate.Bundle {
    try checkDeadline(io, deadline);
    {
        // Held only for flag reads and the final swap, never during the scan.
        state.mutex.lockUncancelable(io);
        defer state.mutex.unlock(io);
        if (state.loaded) return &state.bundle;
        if (state.failed) return error.CertificateBundleLoadFailure;
        if (state.loader == null) {
            state.loader = try std.Thread.spawn(.{}, Load(scan).run, .{ state, gpa, io });
        }
    }
    try state.done.waitTimeout(io, .{ .deadline = .{ .raw = .fromNanoseconds(@intCast(deadline)), .clock = .awake } });
    if (state.failed) return error.CertificateBundleLoadFailure;
    return &state.bundle;
}

fn Load(comptime scan: anytype) type {
    return struct {
        fn run(state: *CaState, gpa: std.mem.Allocator, io: Io) void {
            var bundle: Certificate.Bundle = .empty;
            defer bundle.deinit(gpa);
            const result = scan(&bundle, gpa, io, Io.Clock.real.now(io));
            defer state.done.set(io);
            state.mutex.lockUncancelable(io);
            defer state.mutex.unlock(io);
            if (result) |_| {
                std.mem.swap(Certificate.Bundle, &state.bundle, &bundle);
                state.loaded = true;
            } else |_| {
                state.failed = true;
            }
        }
    };
}

/// Free the process-wide CA cache. Call once after all probes finish
/// (DebugAllocator otherwise reports Bundle.rescan allocations as leaks).
pub fn deinitCaBundle(gpa: std.mem.Allocator, io: Io) void {
    deinitState(&ca_state, gpa, io);
}

fn deinitState(state: *CaState, gpa: std.mem.Allocator, io: Io) void {
    // Waits for scans still running after every probe gave up on them.
    if (state.loader) |thread| thread.join();
    if (state.refresher) |thread| thread.join();
    state.refresher = null;
    state.mutex.lockUncancelable(io);
    defer state.mutex.unlock(io);
    // A failed rescan can leave allocations even though `loaded` is false.
    state.bundle.deinit(gpa);
    state.bundle = .empty;
    state.loaded = false;
    state.failed = false;
    state.loader = null;
    state.done.reset();
}

pub fn lock() *Io.RwLock {
    return &ca_state.rw;
}

/// Best-effort refresh after Windows verified a chain using the system store.
/// The Windows rescan is synchronous CryptoAPI work that ignores `io`
/// cancellation, so it runs in the background and the probe returns at once.
pub fn refreshInBackground(gpa: std.mem.Allocator, io: Io) void {
    startRefresh(Certificate.Bundle.rescan, &ca_state, gpa, io);
}

fn startRefresh(comptime scan: anytype, state: *CaState, gpa: std.mem.Allocator, io: Io) void {
    state.mutex.lockUncancelable(io);
    defer state.mutex.unlock(io);
    if (state.refreshing.load(.acquire)) return;
    // The previous refresh has already finished, so this join does not block.
    if (state.refresher) |thread| thread.join();
    state.refreshing.store(true, .release);
    state.refresher = std.Thread.spawn(.{}, Refresh(scan).run, .{ state, gpa, io }) catch blk: {
        state.refreshing.store(false, .release);
        break :blk null;
    };
}

fn Refresh(comptime scan: anytype) type {
    return struct {
        fn run(state: *CaState, gpa: std.mem.Allocator, io: Io) void {
            defer state.refreshing.store(false, .release);
            var bundle: Certificate.Bundle = .empty;
            defer bundle.deinit(gpa);
            scan(&bundle, gpa, io, Io.Clock.real.now(io)) catch return;
            state.rw.lockUncancelable(io);
            defer state.rw.unlock(io);
            std.mem.swap(Certificate.Bundle, &state.bundle, &bundle);
        }
    };
}

/// Windows Trojan verification can replace the shared roots while QUIC is connecting.
pub fn snapshot(gpa: std.mem.Allocator, io: Io, bundle: *const Certificate.Bundle, deadline: i128) !Certificate.Bundle {
    var copy: Certificate.Bundle = .empty;
    errdefer copy.deinit(gpa);
    try runUntil(io, deadline, copyBundle, .{ gpa, io, bundle, &copy });
    return copy;
}

fn copyBundle(gpa: std.mem.Allocator, io: Io, bundle: *const Certificate.Bundle, copy: *Certificate.Bundle) !void {
    const rw = lock();
    try rw.lockShared(io);
    defer rw.unlockShared(io);

    try copy.bytes.appendSlice(gpa, bundle.bytes.items);
    try copy.map.ensureTotalCapacityContext(gpa, bundle.map.count(), .{ .cb = copy });
    var entries = bundle.map.iterator();
    while (entries.next()) |entry| {
        copy.map.putAssumeCapacityNoClobberContext(entry.key_ptr.*, entry.value_ptr.*, .{ .cb = copy });
    }
}

test "CA snapshot keeps certificates and their index after the original is freed" {
    const gpa = std.testing.allocator;
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    try bundle.bytes.appendSlice(gpa, "cert-root");
    try bundle.map.putContext(gpa, .{ .start = 5, .end = 9 }, 0, .{ .cb = &bundle });

    var copy = try snapshot(gpa, std.testing.io, &bundle, netutil.deadlineNs(std.testing.io, 2));
    defer copy.deinit(gpa);
    bundle.deinit(gpa);
    bundle = .empty;

    try std.testing.expectEqualStrings("cert-root", copy.bytes.items);
    try std.testing.expectEqual(@as(?u32, 0), copy.find("root"));
}

test "deinitCaBundle frees a partial failed rescan" {
    // Arrange: rescan can allocate before returning an error, leaving loaded=false.
    const gpa = std.testing.allocator;
    try ca_state.bundle.bytes.append(gpa, 0x01);
    ca_state.loaded = false;

    // Act
    deinitCaBundle(gpa, std.testing.io);

    // Assert
    try std.testing.expectEqual(@as(usize, 0), ca_state.bundle.bytes.items.len);
    try std.testing.expectEqual(@as(usize, 0), ca_state.bundle.bytes.capacity);
    try std.testing.expectEqual(@as(usize, 0), ca_state.bundle.map.count());
}

test "expired deadline rejects even a cached CA bundle" {
    var state: CaState = .{ .loaded = true };
    const io = std.testing.io;
    try std.testing.expectError(error.Timeout, ensureWith(Certificate.Bundle.rescan, &state, std.testing.allocator, io, netutil.monoNow(io)));
}

test "slow CA scan times out the probe but is cached for the next one" {
    const Scans = struct {
        var calls: std.atomic.Value(usize) = .init(0);

        fn slow(bundle: *Certificate.Bundle, gpa: std.mem.Allocator, io: Io, _: Io.Timestamp) (std.mem.Allocator.Error || Io.Cancelable)!void {
            _ = calls.fetchAdd(1, .monotonic);
            try bundle.bytes.append(gpa, 1);
            try io.sleep(.fromMilliseconds(300), .awake);
        }
    };
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var state: CaState = .{};
    defer deinitState(&state, gpa, io);

    const short = netutil.monoNow(io) + 50 * std.time.ns_per_ms;
    try std.testing.expectError(error.Timeout, ensureWith(Scans.slow, &state, gpa, io, short));

    const bundle = try ensureWith(Scans.slow, &state, gpa, io, netutil.deadlineNs(io, 2));
    try std.testing.expectEqualSlices(u8, &.{1}, bundle.bytes.items);
    try std.testing.expectEqual(@as(usize, 1), Scans.calls.load(.monotonic));
}

test "background CA refresh does not wait for the scan and runs one at a time" {
    const Scans = struct {
        var calls: std.atomic.Value(usize) = .init(0);
        var release: Io.Event = .unset;

        fn slow(bundle: *Certificate.Bundle, gpa: std.mem.Allocator, io: Io, _: Io.Timestamp) !void {
            _ = calls.fetchAdd(1, .monotonic);
            release.waitUncancelable(io);
            try bundle.bytes.append(gpa, 7);
        }
    };
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var state: CaState = .{ .loaded = true };
    defer deinitState(&state, gpa, io);
    defer Scans.release.set(io);
    try state.bundle.bytes.append(gpa, 1);

    // Both calls return while the scan is still blocked on `release`.
    startRefresh(Scans.slow, &state, gpa, io);
    startRefresh(Scans.slow, &state, gpa, io);
    try std.testing.expectEqualSlices(u8, &.{1}, state.bundle.bytes.items);

    Scans.release.set(io);
    if (state.refresher) |thread| thread.join();
    state.refresher = null;
    try std.testing.expectEqualSlices(u8, &.{7}, state.bundle.bytes.items);
    try std.testing.expectEqual(@as(usize, 1), Scans.calls.load(.monotonic));
}

test "failed CA scan frees its partial bundle and is not retried" {
    const Scans = struct {
        var calls: std.atomic.Value(usize) = .init(0);

        fn broken(bundle: *Certificate.Bundle, gpa: std.mem.Allocator, _: Io, _: Io.Timestamp) !void {
            _ = calls.fetchAdd(1, .monotonic);
            try bundle.bytes.append(gpa, 1);
            return error.FileNotFound;
        }
    };
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var state: CaState = .{};
    defer deinitState(&state, gpa, io);

    for (0..2) |_| {
        try std.testing.expectError(error.CertificateBundleLoadFailure, ensureWith(Scans.broken, &state, gpa, io, netutil.deadlineNs(io, 2)));
    }
    try std.testing.expectEqual(@as(usize, 1), Scans.calls.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), state.bundle.bytes.items.len);
}

test "ensureCaBundle does not rescan after a previous failure" {
    // Arrange
    const gpa = std.testing.allocator;
    deinitCaBundle(gpa, std.testing.io);
    ca_state.failed = true;
    defer ca_state.failed = false;

    // Act
    const result = ensureCaBundle(gpa, std.testing.io, netutil.deadlineNs(std.testing.io, 2));

    // Assert
    try std.testing.expectError(error.CertificateBundleLoadFailure, result);
    try std.testing.expectEqual(false, ca_state.loaded);
    try std.testing.expectEqual(true, ca_state.failed);
}
