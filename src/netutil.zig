const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;
const util = @import("util.zig");

/// Addresses for one candidate, shared by all its probe attempts.
pub const ProbeAddresses = struct {
    resolved: []Io.net.IpAddress = &.{},
    storage: [MAX_RACED_ADDRESSES]Io.net.IpAddress = undefined,

    pub fn resolve(self: *ProbeAddresses, io: Io, host: []const u8, port: u16, deadline: i128) ![]Io.net.IpAddress {
        if (self.resolved.len == 0) {
            self.resolved = if (Io.net.IpAddress.parse(host, port)) |addr| blk: {
                self.storage[0] = addr;
                break :blk self.storage[0..1];
            } else |_| try resolveAllUntil(io, host, port, deadline, &self.storage);
        }
        return self.resolved;
    }

    fn record(self: *ProbeAddresses, count: *usize, addresses: []const Io.net.IpAddress) void {
        if (count.* > self.storage.len) return;
        if (addresses.len > self.storage.len - count.*) {
            count.* = self.storage.len + 1;
            return;
        }
        @memcpy(self.storage[count.*..][0..addresses.len], addresses);
        count.* += addresses.len;
    }

    // Keep the first dial overlapped with DNS. Cache only a complete answer that
    // is already available, so a successful connection never waits for DNS.
    fn cacheCompletedLookup(
        self: *ProbeAddresses,
        io: Io,
        queue: *Io.Queue(Io.net.HostName.LookupResult),
        future: *Io.Future(Io.net.HostName.LookupError!void),
        initial_count: usize,
        connected: ?Io.net.IpAddress,
    ) void {
        var count = initial_count;
        while (count <= self.storage.len) {
            var results: [8]Io.net.HostName.LookupResult = undefined;
            const n = queue.getUncancelable(io, &results, 0) catch {
                future.await(io) catch return;
                self.resolved = self.storage[0..count];
                if (connected) |peer| promoteWinner(self.resolved, peer);
                return;
            };
            if (n == 0) return;
            for (results[0..n]) |result| {
                if (result == .address) self.record(&count, &.{result.address});
            }
        }
    }
};

/// Dial previously resolved addresses when available.
///
/// Optional bind spec for outbound probe sockets (see `applyBind`).
/// `null` → kernel chooses the source (unchanged behavior). An empty spec is
/// rejected as `error.EmptyInterfaceName`. Otherwise either an IP literal
/// (`bind()` to source IP) or, on Linux, an interface name (`SO_BINDTODEVICE`;
/// needs CAP_NET_RAW).
pub fn connectHostPortWithAddresses(
    io: Io,
    host: []const u8,
    port: u16,
    timeout_secs: u32,
    bind: ?[]const u8,
    addresses: ?*ProbeAddresses,
    dialed: ?*Io.net.IpAddress,
) !Io.net.Stream {
    return connectHostPortUntil(io, host, port, deadlineNs(io, timeout_secs), bind, addresses, dialed);
}

/// Resolve and dial within an existing monotonic deadline.
pub fn connectHostPortUntil(
    io: Io,
    host: []const u8,
    port: u16,
    deadline: i128,
    bind: ?[]const u8,
    addresses: ?*ProbeAddresses,
    dialed: ?*Io.net.IpAddress,
) !Io.net.Stream {
    if (monoNow(io) >= deadline) return error.Timeout;
    if (addresses) |cache| {
        const resolved = cache.resolved;
        if (resolved.len > 0) {
            const stream = try connectAddressesUntil(io, resolved, deadline, bind);
            // promoteAddress left the peer that connected at index 0.
            saveDialed(dialed, resolved[0]);
            return stream;
        }
    }

    // Zig's Threaded Io panics on ConnectOptions.timeout ("TODO"), so IP dials
    // use a non-blocking connect + poll. Hostnames resolve via DNS then use the
    // same timed IP dial against a shared absolute deadline.
    if (Io.net.IpAddress.parse(host, port)) |addr| {
        const stream = try connectIpUntil(io, addr, deadline, bind);
        setTcpNoDelay(stream);
        saveDialed(dialed, addr);
        return stream;
    } else |_| {}

    return connectHostnameUntil(io, host, port, deadline, bind, addresses, dialed);
}

fn saveDialed(dialed: ?*Io.net.IpAddress, address: Io.net.IpAddress) void {
    if (dialed) |slot| slot.* = address;
}

pub const ADDRESS_START_DELAY_NS: i128 = 250 * std.time.ns_per_ms;
const MAX_RACED_ADDRESSES = 32;

fn connectAddressesUntil(
    io: Io,
    addresses: []Io.net.IpAddress,
    deadline: i128,
    bind: ?[]const u8,
) !Io.net.Stream {
    if (addresses.len > MAX_RACED_ADDRESSES) return error.TooManyResolvedAddresses;
    const winner = try connectAddressSourceUntil(io, .{ .resolved = addresses }, deadline, bind);
    promoteWinner(addresses, winner.address);
    return winner.stream;
}

fn connectAddressSourceUntil(io: Io, source: AddressSource, deadline: i128, bind: ?[]const u8) !AddressWinner {
    const winner = if (builtin.target.os.tag == .windows) blk: {
        var race: WindowsAddressRace = .{ .io = io };
        break :blk try raceAddressSource(&race, source, deadline);
    } else blk: {
        var race: PosixAddressRace = .{ .io = io, .bind = bind };
        break :blk try raceAddressSource(&race, source, deadline);
    };
    setTcpNoDelay(winner.stream);
    return winner;
}

fn promoteAddress(addresses: []Io.net.IpAddress, index: usize) void {
    if (index == 0 or index >= addresses.len) return;
    const chosen = addresses[index];
    addresses[index] = addresses[0];
    addresses[0] = chosen;
}

const DNS_POLL_INTERVAL_NS: u64 = 5 * std.time.ns_per_ms;

const LookupAddresses = struct {
    io: Io,
    queue: *Io.Queue(Io.net.HostName.LookupResult),
    cache: ?*ProbeAddresses = null,
    cached_count: usize = 0,
    closed: bool = false,
    saw_address: bool = false,

    fn next(self: *LookupAddresses) ?Io.net.IpAddress {
        if (self.closed) return null;
        while (true) {
            var result: [1]Io.net.HostName.LookupResult = undefined;
            const n = self.queue.getUncancelable(self.io, &result, 0) catch {
                self.closed = true;
                return null;
            };
            if (n == 0) return null;
            if (result[0] == .address) {
                const address = result[0].address;
                self.saw_address = true;
                if (self.cache) |cache| cache.record(&self.cached_count, &.{address});
                return address;
            }
        }
    }
};

const AddressSource = union(enum) {
    resolved: []const Io.net.IpAddress,
    lookup: *LookupAddresses,

    fn exhausted(self: AddressSource) bool {
        return switch (self) {
            .resolved => |addresses| addresses.len == 0,
            .lookup => |lookup| lookup.closed,
        };
    }

    fn next(self: *AddressSource) ?Io.net.IpAddress {
        return switch (self.*) {
            .resolved => |*addresses| if (addresses.len == 0) null else blk: {
                const address = addresses.*[0];
                addresses.* = addresses.*[1..];
                break :blk address;
            },
            .lookup => |lookup| lookup.next(),
        };
    }

    /// Nap until DNS may have queued another address. A resolved list never waits.
    fn wait(self: AddressSource, ns: i128) void {
        switch (self) {
            .resolved => {},
            .lookup => |lookup| lookup.io.sleep(.fromNanoseconds(@intCast(ns)), .awake) catch {},
        }
    }
};

const AddressWinner = struct { stream: Io.net.Stream, address: Io.net.IpAddress };

fn promoteWinner(addresses: []Io.net.IpAddress, peer: Io.net.IpAddress) void {
    for (addresses, 0..) |address, index| {
        if (address.eql(&peer)) {
            promoteAddress(addresses, index);
            return;
        }
    }
}

/// Stagger new attempts without cancelling those already in flight. Read DNS
/// non-blockingly whenever another attempt can start.
fn raceAddressSource(race: anytype, input: AddressSource, deadline: i128) !AddressWinner {
    var source = input;
    var active: [MAX_RACED_ADDRESSES]bool = @splat(false);
    var peers: [MAX_RACED_ADDRESSES]Io.net.IpAddress = undefined;
    var active_count: usize = 0;
    var next_start = race.now();
    var last_err: ?anyerror = null;
    defer for (active, 0..) |is_active, i| {
        if (is_active) race.cancel(i);
    };

    while (true) {
        const now = race.now();
        if (now >= deadline) {
            // Check for a queued candidate or DNS closure without waiting or
            // starting another connect after the deadline.
            if (active_count > 0 or source.next() != null) return error.ConnectTimeout;
            if (!source.exhausted()) return error.Timeout;
            return last_err orelse error.NoAddressReturned;
        }

        if (active_count < active.len and (active_count == 0 or now >= next_start)) {
            if (source.next()) |address| {
                const index = std.mem.indexOfScalar(bool, &active, false).?;
                if (race.start(index, address)) |immediate| {
                    if (immediate) |stream| return .{ .stream = stream, .address = address };
                    active[index] = true;
                    peers[index] = address;
                    active_count += 1;
                    next_start = race.now() + ADDRESS_START_DELAY_NS;
                } else |err| {
                    last_err = err;
                    next_start = race.now();
                }
                continue;
            }
        }

        if (active_count == 0 and source.exhausted()) return last_err orelse error.NoAddressReturned;
        // If DNS hasn't delivered the next address yet, cap the socket wait so
        // that a pending connect cannot hide newly queued results until deadline.
        const wait_until = if (source.exhausted() or active_count == active.len)
            deadline
        else if (active_count > 0 and now < next_start)
            @min(deadline, next_start)
        else
            @min(deadline, now + DNS_POLL_INTERVAL_NS);
        const remaining = wait_until - race.now();
        if (remaining <= 0) continue;
        if (active_count == 0) {
            source.wait(remaining);
            continue;
        }
        const timeout_ms: i32 = @intCast(@min(@divTrunc(remaining, std.time.ns_per_ms), std.math.maxInt(i32)));
        if (try race.wait(&active, timeout_ms)) |index| {
            active[index] = false;
            active_count -= 1;
            if (race.finish(index)) |stream| {
                return .{ .stream = stream, .address = peers[index] };
            } else |err| {
                race.cancel(index);
                last_err = err;
                next_start = race.now();
            }
        }
    }
}

fn connectHostnameUntil(
    io: Io,
    host: []const u8,
    port: u16,
    deadline: i128,
    bind: ?[]const u8,
    cache: ?*ProbeAddresses,
    dialed: ?*Io.net.IpAddress,
) !Io.net.Stream {
    const hostname = try Io.net.HostName.init(host);

    var canonical_name_buffer: [Io.net.HostName.max_len]u8 = undefined;
    // Buffer results while dialing. The resolver closes the queue before returning.
    var lookup_buffer: [32]Io.net.HostName.LookupResult = undefined;
    var lookup_queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&lookup_buffer);

    const lookup_options: Io.net.HostName.LookupOptions = .{
        .port = port,
        .canonical_name_buffer = &canonical_name_buffer,
    };
    // `Io.async` is not enough here: `Io.Threaded.async_limit` defaults to one less
    // than the CPU count, and past that `async` silently runs the task inline, which
    // blocks this thread for as long as DNS takes with no way to honour `deadline` —
    // and `findBest` keeps far more host workers in flight than that limit. No
    // `async` fallback for the same reason: `concurrent` gives up on OOM or a failed
    // spawn, exactly where `async` would hit the same wall and stall inline.
    // `concurrent` is also the only interruptible option: its `cancel` signals the
    // worker (SIGIO) out of a blocking resolver syscall, which a plain `std.Thread`
    // cannot do — a joined lookup thread would stall for the resolver's own timeout.
    // Cost: the Io pool it grows lives until exit, bounded by `MAX_PARALLEL_HOSTS`
    // since each host worker resolves one name at a time; IP-literal lines never
    // reach here. Worst case measured (all 64 hung at once): 129 threads, 44 MB RSS.
    const lookup_args = .{ hostname, io, &lookup_queue, lookup_options };
    var lookup_future = io.concurrent(Io.net.HostName.lookup, lookup_args) catch
        return error.SystemResources;
    defer {
        lookup_future.cancel(io) catch {};
        while (lookup_queue.getOneUncancelable(io)) |_| {} else |_| {}
    }

    var lookup: LookupAddresses = .{ .io = io, .queue = &lookup_queue, .cache = cache };
    var connected: ?Io.net.IpAddress = null;
    defer if (cache) |addresses| addresses.cacheCompletedLookup(io, &lookup_queue, &lookup_future, lookup.cached_count, connected);

    const winner = connectAddressSourceUntil(io, .{ .lookup = &lookup }, deadline, bind) catch |err| {
        // If DNS produced no candidates, report its actual error. Once a TCP
        // attempt has been made, its failure takes precedence over lookup status.
        if (lookup.closed and !lookup.saw_address) try lookup_future.await(io);
        return err;
    };
    connected = winner.address;
    saveDialed(dialed, winner.address);
    return winner.stream;
}

/// Resolve every address of `host` into `out`, giving up at `deadline`.
/// `error.TooManyResolvedAddresses` when the answer does not fit in `out`.
pub fn resolveAllUntil(
    io: Io,
    host: []const u8,
    port: u16,
    deadline: i128,
    out: []Io.net.IpAddress,
) ![]Io.net.IpAddress {
    const hostname = try Io.net.HostName.init(host);
    if (monoNow(io) >= deadline) return error.Timeout;

    // Same reasons as `connectHostnameUntil`: only `concurrent` can be bounded by
    // `deadline` and cancelled. The queue must also be drained while `lookup` runs:
    // it blocks on a full queue whatever its documented capacity guarantee says.
    var lookup_buffer: [32]Io.net.HostName.LookupResult = undefined;
    var lookup_queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&lookup_buffer);
    const lookup_args = .{ hostname, io, &lookup_queue, Io.net.HostName.LookupOptions{ .port = port } };
    var lookup_future = io.concurrent(Io.net.HostName.lookup, lookup_args) catch
        return error.SystemResources;
    defer {
        lookup_future.cancel(io) catch {};
        while (lookup_queue.getOneUncancelable(io)) |_| {} else |_| {}
    }

    var count: usize = 0;
    var truncated = false;
    while (true) {
        var results: [8]Io.net.HostName.LookupResult = undefined;
        const n = lookup_queue.getUncancelable(io, &results, 0) catch |err| switch (err) {
            error.Closed => {
                try lookup_future.await(io);
                if (truncated) return error.TooManyResolvedAddresses;
                if (count == 0) return error.NoAddressReturned;
                return out[0..count];
            },
        };

        if (n == 0) {
            const now = monoNow(io);
            if (now >= deadline) return error.Timeout;
            const nap = @min(DNS_POLL_INTERVAL_NS, @as(u64, @intCast(deadline - now)));
            io.sleep(.fromNanoseconds(nap), .awake) catch {};
            continue;
        }

        for (results[0..n]) |result| switch (result) {
            .canonical_name => {},
            .address => |address| {
                if (count == out.len) {
                    truncated = true;
                } else {
                    out[count] = address;
                    count += 1;
                }
            },
        };
    }
}

test "resolveAllUntil gives up on a passed deadline before resolving" {
    var out: [4]Io.net.IpAddress = undefined;
    const io = std.testing.io;
    try std.testing.expectError(error.Timeout, resolveAllUntil(io, "example.invalid", 443, monoNow(io) - 1, &out));
}

test "resolveAllUntil returns localhost addresses with the port" {
    var out: [32]Io.net.IpAddress = undefined;
    const io = std.testing.io;
    const addresses = try resolveAllUntil(io, "localhost", 8443, deadlineNs(io, 5), &out);
    try std.testing.expect(addresses.len > 0);
    for (addresses) |address| try std.testing.expectEqual(@as(u16, 8443), address.getPort());
}

test "address race keeps the first connect alive after starting the next" {
    const FakeRace = struct {
        now_ns: i128 = 0,
        started: usize = 0,
        cancelled: [MAX_RACED_ADDRESSES]bool = @splat(false),

        fn now(self: *@This()) i128 {
            return self.now_ns;
        }

        fn start(self: *@This(), _: usize, _: Io.net.IpAddress) !?Io.net.Stream {
            self.started += 1;
            return null;
        }

        fn wait(self: *@This(), active: []const bool, timeout_ms: i32) !?usize {
            const first_done = 350 * std.time.ns_per_ms;
            const wait_ns = @as(i128, timeout_ms) * std.time.ns_per_ms;
            if (active[0] and self.now_ns < first_done) {
                self.now_ns += @min(wait_ns, first_done - self.now_ns);
                return if (self.now_ns == first_done) 0 else null;
            }
            self.now_ns += wait_ns;
            return null;
        }

        fn finish(_: *@This(), index: usize) !Io.net.Stream {
            try std.testing.expectEqual(@as(usize, 0), index);
            return undefined;
        }

        fn cancel(self: *@This(), index: usize) void {
            self.cancelled[index] = true;
        }
    };

    var race: FakeRace = .{};
    const addresses = [_]Io.net.IpAddress{
        .{ .ip4 = .loopback(1) },
        .{ .ip4 = .loopback(2) },
    };
    _ = try raceAddressSource(&race, .{ .resolved = &addresses }, 5 * std.time.ns_per_s);

    try std.testing.expectEqual(@as(usize, 2), race.started);
    try std.testing.expectEqual(@as(i128, 350 * std.time.ns_per_ms), race.now_ns);
    try std.testing.expect(!race.cancelled[0]);
    try std.testing.expect(race.cancelled[1]);
}

test "address race returns the last refusal when no attempts remain" {
    const FakeRace = struct {
        now_ns: i128 = 0,
        started: usize = 0,

        fn now(self: *@This()) i128 {
            return self.now_ns;
        }

        fn start(self: *@This(), _: usize, _: Io.net.IpAddress) !?Io.net.Stream {
            self.started += 1;
            return error.ConnectionRefused;
        }

        fn wait(self: *@This(), _: []const bool, timeout_ms: i32) !?usize {
            self.now_ns += @as(i128, timeout_ms) * std.time.ns_per_ms;
            return null;
        }

        fn finish(_: *@This(), _: usize) !Io.net.Stream {
            unreachable;
        }

        fn cancel(_: *@This(), _: usize) void {}
    };

    var race: FakeRace = .{};
    const addresses = [_]Io.net.IpAddress{
        .{ .ip4 = .loopback(1) },
        .{ .ip4 = .loopback(2) },
    };
    try std.testing.expectError(error.ConnectionRefused, raceAddressSource(&race, .{ .resolved = &addresses }, 5 * std.time.ns_per_s));
    try std.testing.expectEqual(@as(usize, 2), race.started);
    try std.testing.expectEqual(@as(i128, 0), race.now_ns);
}

test "address race distinguishes DNS wait from TCP exhaustion at the deadline" {
    const FakeRace = struct {
        now_ns: i128 = 0,
        started: usize = 0,

        fn now(self: *@This()) i128 {
            return self.now_ns;
        }

        fn start(self: *@This(), _: usize, _: Io.net.IpAddress) !?Io.net.Stream {
            self.started += 1;
            self.now_ns = 1;
            return error.ConnectionRefused;
        }

        fn wait(_: *@This(), _: []const bool, _: i32) !?usize {
            unreachable;
        }

        fn finish(_: *@This(), _: usize) !Io.net.Stream {
            unreachable;
        }

        fn cancel(_: *@This(), _: usize) void {
            unreachable;
        }
    };

    const io = std.testing.io;
    const first: Io.net.HostName.LookupResult = .{ .address = .{ .ip4 = .loopback(1) } };
    const second: Io.net.HostName.LookupResult = .{ .address = .{ .ip4 = .loopback(2) } };
    const cases = .{
        .{ false, false, error.Timeout },
        .{ true, false, error.ConnectionRefused },
        .{ true, true, error.ConnectTimeout },
    };
    inline for (cases) |case| {
        var buffer: [2]Io.net.HostName.LookupResult = undefined;
        var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&buffer);
        try queue.putOneUncancelable(io, first);
        if (case[1]) try queue.putOneUncancelable(io, second);
        if (case[0]) queue.close(io);
        var lookup: LookupAddresses = .{ .io = io, .queue = &queue };
        var race: FakeRace = .{};

        try std.testing.expectError(case[2], raceAddressSource(&race, .{ .lookup = &lookup }, 1));
        try std.testing.expectEqual(@as(usize, 1), race.started);
    }
}

test "late DNS address races the first connect under the original deadline" {
    const FakeRace = struct {
        const dns_arrival = 303 * std.time.ns_per_ms;
        const first_ready = 900 * std.time.ns_per_ms;
        const late_ready = 325 * std.time.ns_per_ms;
        const late: Io.net.IpAddress = .{ .ip6 = .loopback(443) };

        queue: *Io.Queue(Io.net.HostName.LookupResult),
        now_ns: i128 = 0,
        late_started_at: ?i128 = null,
        cancelled: [2]bool = @splat(false),

        fn now(self: *@This()) i128 {
            return self.now_ns;
        }

        fn start(self: *@This(), index: usize, address: Io.net.IpAddress) !?Io.net.Stream {
            if (address.eql(&late)) {
                try std.testing.expectEqual(@as(usize, 1), index);
                self.late_started_at = self.now_ns;
            }
            return null;
        }

        fn wait(self: *@This(), active: []const bool, timeout_ms: i32) !?usize {
            try std.testing.expect(active[0]);
            const previous = self.now_ns;
            const ready: i128 = if (active[1]) late_ready else first_ready;
            self.now_ns = @min(ready, previous + @as(i128, timeout_ms) * std.time.ns_per_ms);
            if (previous < dns_arrival and self.now_ns >= dns_arrival) {
                // DNS enqueues a result but cannot wake a socket-only wait.
                try self.queue.putOneUncancelable(std.testing.io, .{ .address = late });
                self.queue.close(std.testing.io);
            }
            return if (self.now_ns == ready) (if (active[1]) 1 else 0) else null;
        }

        fn finish(_: *@This(), index: usize) !Io.net.Stream {
            try std.testing.expectEqual(@as(usize, 1), index);
            return undefined;
        }

        fn cancel(self: *@This(), index: usize) void {
            self.cancelled[index] = true;
        }
    };

    const io = std.testing.io;
    for ([_]i128{ 450 * std.time.ns_per_ms, 310 * std.time.ns_per_ms }) |deadline| {
        var buffer: [2]Io.net.HostName.LookupResult = undefined;
        var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&buffer);
        try queue.putOneUncancelable(io, .{ .address = .{ .ip4 = .loopback(443) } });
        var lookup: LookupAddresses = .{ .io = io, .queue = &queue };
        var race: FakeRace = .{ .queue = &queue };
        const result = raceAddressSource(&race, .{ .lookup = &lookup }, deadline);
        if (deadline > FakeRace.late_ready) {
            const winner = try result;
            try std.testing.expect(winner.address.eql(&FakeRace.late));
            try std.testing.expectEqual(@as(i128, FakeRace.late_ready), race.now_ns);
            try std.testing.expect(!race.cancelled[1]);
        } else {
            try std.testing.expectError(error.ConnectTimeout, result);
            try std.testing.expectEqual(deadline, race.now_ns);
            try std.testing.expect(race.cancelled[1]);
        }
        const started_at = race.late_started_at orelse return error.TestUnexpectedResult;
        try std.testing.expect(started_at >= FakeRace.dns_arrival);
        try std.testing.expect(started_at <= FakeRace.dns_arrival + DNS_POLL_INTERVAL_NS);
        try std.testing.expect(race.cancelled[0]);
    }
}

test "hostname dial connects to a loopback listener and reports the winning peer" {
    const io = std.testing.io;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();
    var dialed: Io.net.IpAddress = undefined;
    const stream = try connectHostPortUntil(io, "localhost", port, deadlineNs(io, 2), null, null, &dialed);
    defer stream.close(io);
    const expected: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    try std.testing.expect(dialed.eql(&expected));
}

test "hostname dial uses supplied addresses without resolving again" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var addresses = [_]Io.net.IpAddress{.{ .ip4 = .loopback(server.socket.address.getPort()) }};
    var cache: ProbeAddresses = .{ .resolved = &addresses };

    const stream = try connectHostPortWithAddresses(io, "not a hostname", 1, 2, null, &cache, null);
    stream.close(io);
    try std.testing.expectEqual(server.socket.address.getPort(), addresses[0].ip4.port);
}

test "dial promotes the address that connected" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var addresses = [_]Io.net.IpAddress{
        .{ .ip4 = .loopback(1) },
        .{ .ip4 = .loopback(server.socket.address.getPort()) },
    };
    var cache: ProbeAddresses = .{ .resolved = &addresses };

    const stream = try connectHostPortWithAddresses(io, "example.com", 9, 2, null, &cache, null);
    stream.close(io);
    try std.testing.expectEqual(server.socket.address.getPort(), addresses[0].ip4.port);
}

test "TCP probe caches the full DNS answer and promotes the connected address" {
    const io = std.testing.io;
    var cache: ProbeAddresses = .{};
    const first: Io.net.IpAddress = .{ .ip4 = .loopback(443) };
    const connected: Io.net.IpAddress = .{ .ip6 = .loopback(443) };
    var queued: [2]Io.net.HostName.LookupResult = undefined;
    var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&queued);
    var future: Io.Future(Io.net.HostName.LookupError!void) = .{ .any_future = null, .result = {} };
    var count: usize = 0;
    cache.record(&count, &.{ first, connected });

    cache.cacheCompletedLookup(io, &queue, &future, count, connected);
    try std.testing.expectEqual(@as(usize, 0), cache.resolved.len);

    const later: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 443 } };
    try queue.putOneUncancelable(io, .{ .address = later });
    queue.close(io);
    cache.cacheCompletedLookup(io, &queue, &future, count, connected);

    try std.testing.expectEqualSlices(Io.net.IpAddress, &.{ connected, first, later }, cache.resolved);
}

test "probe address resolution caches success and leaves errors retryable" {
    const io = std.testing.io;
    var cache: ProbeAddresses = .{};

    try std.testing.expectError(error.Timeout, cache.resolve(io, "localhost", 443, monoNow(io) - 1));
    try std.testing.expectEqual(@as(usize, 0), cache.resolved.len);
    const first = try cache.resolve(io, "localhost", 443, deadlineNs(io, 2));
    const reused = try cache.resolve(io, "not a hostname", 1, monoNow(io) - 1);

    try std.testing.expect(first.len > 0);
    try std.testing.expectEqual(first.ptr, reused.ptr);
    try std.testing.expectEqual(first.len, reused.len);
    try std.testing.expectEqual(@as(u16, 443), reused[0].getPort());
}

test "hostname dial fails fast when no unit of concurrency is available" {
    // `global_single_threaded` sets concurrent_limit = .nothing, so `io.concurrent`
    // reports ConcurrencyUnavailable. That path must not resolve inline: an inline
    // resolver ignores `deadline`, which is the stall this whole dial exists to
    // bound. Returns before touching DNS, so the test needs no network.
    const io = std.Io.Threaded.global_single_threaded.io();
    try std.testing.expectError(
        error.SystemResources,
        connectHostPortWithAddresses(io, "localhost", 1, 3, null, null, null),
    );
}

test "classifyPoll lets the requested event win and splits hangup from error" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;
    const OUT = posix.POLL.OUT;
    const IN = posix.POLL.IN;
    const ERR = posix.POLL.ERR;
    const HUP = posix.POLL.HUP;
    const NVAL = posix.POLL.NVAL;

    // The ready bit decides wherever it is set: a refused connect carries the error
    // bits alongside POLLOUT, and SO_ERROR settles it afterwards.
    try std.testing.expectEqual(PollVerdict.ready, classifyPoll(OUT, OUT));
    try std.testing.expectEqual(PollVerdict.ready, classifyPoll(OUT | ERR | HUP, OUT));
    try std.testing.expectEqual(PollVerdict.ready, classifyPoll(IN | HUP, IN));

    // Each loop asks about its own event, so the other one is never decisive.
    try std.testing.expectEqual(PollVerdict.pending, classifyPoll(IN, OUT));
    try std.testing.expectEqual(PollVerdict.pending, classifyPoll(OUT, IN));

    // The split the two callers need: the read loop returns on a hangup and fails on
    // a broken socket, the connect loop rejects both.
    try std.testing.expectEqual(PollVerdict.hangup, classifyPoll(HUP, IN));
    try std.testing.expectEqual(PollVerdict.failed, classifyPoll(ERR, IN));
    try std.testing.expectEqual(PollVerdict.failed, classifyPoll(NVAL, IN));
    try std.testing.expectEqual(PollVerdict.failed, classifyPoll(ERR | HUP, IN));

    try std.testing.expectEqual(PollVerdict.pending, classifyPoll(0, OUT));
}

test "applyBind treats null as no-op and empty spec as an error" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;
    // Neither touches the (invalid) socket fd: they return before any syscall.
    try applyBind(0, null);
    try std.testing.expectError(error.EmptyInterfaceName, applyBind(0, ""));
}

test "bindToDevice rejects over-long interface name without calling setsockopt" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;
    // 16 chars == IFNAMSIZ: rejected before setsockopt, so a bogus fd is safe.
    try std.testing.expectError(error.InterfaceNameTooLong, bindToDevice(0, "0123456789abcdef"));
}

fn connectIpUntil(
    io: Io,
    address: Io.net.IpAddress,
    deadline: i128,
    bind: ?[]const u8,
) !Io.net.Stream {
    if (builtin.target.os.tag == .windows) {
        return connectIpWindowsUntil(io, address, deadline);
    }

    const family: posix.sa_family_t = switch (address) {
        .ip4 => posix.AF.INET,
        .ip6 => posix.AF.INET6,
    };
    const flags: u32 = posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK;
    const sock = try openSocket(family, flags);
    errdefer _ = posix.system.close(sock);

    try applyBind(sock, bind);
    try startConnect(sock, address);
    try waitConnectedUntil(io, sock, deadline);
    try clearNonblock(sock);

    return .{ .socket = .{ .handle = sock, .address = address } };
}

/// Windows sockets used by `std.Io` are asynchronous AFD handles, not Winsock
/// descriptors. Start an overlapped connect and wait on that handle so the same
/// absolute deadline covers both direct IP dials and resolved hostname addresses.
fn connectIpWindowsUntil(io: Io, address: Io.net.IpAddress, deadline: i128) !Io.net.Stream {
    const windows = std.os.windows;
    const local_address: Io.net.IpAddress = switch (address) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    const socket = try local_address.bind(io, .{ .mode = .stream });
    errdefer socket.close(io);

    const Storage = extern struct {
        Reserved0: [3]usize = @splat(0),
        Address: Io.Threaded.PosixAddress,
    };
    var storage: Storage = .{ .Address = undefined };
    const addr_len = Io.Threaded.addressToPosix(&address, &storage.Address);
    const input = @as([]const u8, @ptrCast(&storage))[0 .. @offsetOf(Storage, "Address") + addr_len];
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    const status = windows.ntdll.NtDeviceIoControlFile(
        socket.handle,
        null,
        null,
        null,
        &iosb,
        windows.IOCTL.AFD.CONNECT,
        input.ptr,
        @intCast(input.len),
        null,
        0,
    );
    if (status != .PENDING) {
        try checkWindowsConnectStatus(status);
        return .{ .socket = socket };
    }

    var pending = true;
    defer if (pending) cancelWindowsConnect(socket.handle, &iosb);

    const now = monoNow(io);
    if (now >= deadline) return error.ConnectTimeout;
    const remaining_100ns = @divTrunc(deadline - now, 100);
    const timeout: windows.LARGE_INTEGER = -@as(i64, @intCast(@min(remaining_100ns, std.math.maxInt(i64))));
    switch (windows.ntdll.NtWaitForSingleObject(socket.handle, .FALSE, &timeout)) {
        .SUCCESS => {
            pending = false;
            try checkWindowsConnectStatus(iosb.u.Status);
            return .{ .socket = socket };
        },
        .TIMEOUT => return error.ConnectTimeout,
        else => |wait_status| return windows.unexpectedStatus(wait_status),
    }
}

fn cancelWindowsConnect(handle: std.os.windows.HANDLE, iosb: *std.os.windows.IO_STATUS_BLOCK) void {
    const windows = std.os.windows;
    var cancel_iosb: windows.IO_STATUS_BLOCK = undefined;
    _ = windows.ntdll.NtCancelIoFileEx(handle, iosb, &cancel_iosb);
    // The status block and input buffer are stack-owned: drain completion even
    // when cancellation loses a race with the connect finishing.
    _ = windows.ntdll.NtWaitForSingleObject(handle, .FALSE, null);
}

fn checkWindowsConnectStatus(status: std.os.windows.NTSTATUS) !void {
    switch (status) {
        .SUCCESS => {},
        .CANCELLED, .IO_TIMEOUT, .LINK_TIMEOUT => return error.ConnectTimeout,
        .CONNECTION_REFUSED => return error.ConnectionRefused,
        .CONNECTION_RESET => return error.ConnectionResetByPeer,
        .NETWORK_UNREACHABLE => return error.NetworkUnreachable,
        .HOST_UNREACHABLE => return error.HostUnreachable,
        .ACCESS_DENIED, .NETWORK_ACCESS_DENIED => return error.AccessDenied,
        .INSUFFICIENT_RESOURCES => return error.SystemResources,
        else => return std.os.windows.unexpectedStatus(status),
    }
}

const WindowsConnectStorage = extern struct {
    Reserved0: [3]usize = @splat(0),
    Address: Io.Threaded.PosixAddress,
};

const WindowsAttempt = struct {
    socket: Io.net.Socket,
    storage: WindowsConnectStorage,
    iosb: std.os.windows.IO_STATUS_BLOCK,
    pending: bool,
};

extern "ntdll" fn NtWaitForMultipleObjects(
    count: std.os.windows.ULONG,
    handles: [*]const std.os.windows.HANDLE,
    wait_type: std.os.windows.ULONG,
    alertable: std.os.windows.BOOLEAN,
    timeout: ?*const std.os.windows.LARGE_INTEGER,
) callconv(.winapi) std.os.windows.NTSTATUS;

const WindowsAddressRace = struct {
    io: Io,
    attempts: [MAX_RACED_ADDRESSES]WindowsAttempt = undefined,

    fn now(self: *@This()) i128 {
        return monoNow(self.io);
    }

    fn start(self: *@This(), index: usize, address: Io.net.IpAddress) !?Io.net.Stream {
        const windows = std.os.windows;
        const local_address: Io.net.IpAddress = switch (address) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        const socket = try local_address.bind(self.io, .{ .mode = .stream });
        errdefer socket.close(self.io);
        self.attempts[index] = .{
            .socket = socket,
            .storage = .{ .Address = undefined },
            .iosb = undefined,
            .pending = false,
        };
        const attempt = &self.attempts[index];
        const addr_len = Io.Threaded.addressToPosix(&address, &attempt.storage.Address);
        const input = @as([]const u8, @ptrCast(&attempt.storage))[0 .. @offsetOf(WindowsConnectStorage, "Address") + addr_len];
        const status = windows.ntdll.NtDeviceIoControlFile(
            socket.handle,
            null,
            null,
            null,
            &attempt.iosb,
            windows.IOCTL.AFD.CONNECT,
            input.ptr,
            @intCast(input.len),
            null,
            0,
        );
        if (status != .PENDING) {
            try checkWindowsConnectStatus(status);
            return .{ .socket = socket };
        }
        attempt.pending = true;
        return null;
    }

    fn wait(self: *@This(), active: []const bool, timeout_ms: i32) !?usize {
        const windows = std.os.windows;
        var handles: [MAX_RACED_ADDRESSES]windows.HANDLE = undefined;
        var indices: [MAX_RACED_ADDRESSES]usize = undefined;
        var count: usize = 0;
        for (active, 0..) |is_active, i| {
            if (!is_active) continue;
            handles[count] = self.attempts[i].socket.handle;
            indices[count] = i;
            count += 1;
        }
        const timeout_100ns = @divTrunc(@as(i128, timeout_ms) * std.time.ns_per_ms, 100);
        const timeout: windows.LARGE_INTEGER = -@as(i64, @intCast(timeout_100ns));
        const status = NtWaitForMultipleObjects(@intCast(count), handles[0..count].ptr, 1, .FALSE, &timeout);
        const status_index = @backingInt(status);
        if (status_index < count) return indices[status_index];
        if (status == .TIMEOUT) return null;
        return windows.unexpectedStatus(status);
    }

    fn finish(self: *@This(), index: usize) !Io.net.Stream {
        const attempt = &self.attempts[index];
        attempt.pending = false;
        try checkWindowsConnectStatus(attempt.iosb.u.Status);
        return .{ .socket = attempt.socket };
    }

    fn cancel(self: *@This(), index: usize) void {
        const attempt = &self.attempts[index];
        if (attempt.pending) cancelWindowsConnect(attempt.socket.handle, &attempt.iosb);
        attempt.pending = false;
        attempt.socket.close(self.io);
    }
};

test "Windows connect completion status preserves socket errors" {
    try checkWindowsConnectStatus(.SUCCESS);
    try std.testing.expectError(error.ConnectTimeout, checkWindowsConnectStatus(.CANCELLED));
    try std.testing.expectError(error.ConnectTimeout, checkWindowsConnectStatus(.IO_TIMEOUT));
    try std.testing.expectError(error.ConnectionRefused, checkWindowsConnectStatus(.CONNECTION_REFUSED));
    try std.testing.expectError(error.ConnectionResetByPeer, checkWindowsConnectStatus(.CONNECTION_RESET));
    try std.testing.expectError(error.NetworkUnreachable, checkWindowsConnectStatus(.NETWORK_UNREACHABLE));
    try std.testing.expectError(error.HostUnreachable, checkWindowsConnectStatus(.HOST_UNREACHABLE));
    try std.testing.expectError(error.AccessDenied, checkWindowsConnectStatus(.ACCESS_DENIED));
    try std.testing.expectError(error.SystemResources, checkWindowsConnectStatus(.INSUFFICIENT_RESOURCES));
}

fn openSocket(family: posix.sa_family_t, flags: u32) !posix.socket_t {
    while (true) {
        const rc = posix.system.socket(family, flags, 0);
        switch (posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOBUFS, .NOMEM => return error.SystemResources,
            .AFNOSUPPORT => return error.AddressFamilyUnsupported,
            else => return error.Unexpected,
        }
    }
}

/// Bind `sock` per `bind` before connecting.
///
/// `null` → no-op (kernel chooses the source). An empty spec is rejected as
/// `error.EmptyInterfaceName`. An IP literal is bound via `bind(2)` to that
/// source address (port 0, works unprivileged). Anything else is treated as an
/// interface name and bound via `SO_BINDTODEVICE` (Linux only, requires
/// `CAP_NET_RAW`). Hostname dials call this per candidate address, so a family
/// mismatch just makes that candidate fail and the next one is tried.
pub fn applyBind(sock: posix.socket_t, bind: ?[]const u8) !void {
    const spec = bind orelse return;
    if (spec.len == 0) return error.EmptyInterfaceName;

    if (Io.net.IpAddress.parse(spec, 0)) |src| {
        return bindSrcIp(sock, src);
    } else |_| {}

    if (builtin.target.os.tag == .linux) {
        return bindToDevice(sock, spec);
    }
    return error.InterfaceBindingUnsupported;
}

/// `bind(2)` the socket to a source IP on port 0.
fn bindSrcIp(sock: posix.socket_t, src: Io.net.IpAddress) !void {
    while (true) {
        const rc = switch (src) {
            .ip4 => |ip4| blk: {
                const sa = posix.sockaddr.in{
                    .port = 0,
                    .addr = @bitCast(ip4.bytes),
                };
                break :blk posix.system.bind(sock, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
            },
            .ip6 => |ip6| blk: {
                const sa = posix.sockaddr.in6{
                    .port = 0,
                    .flowinfo = ip6.flow,
                    .addr = ip6.bytes,
                    .scope_id = ip6.interface.index,
                };
                break :blk posix.system.bind(sock, @ptrCast(&sa), @sizeOf(posix.sockaddr.in6));
            },
        };
        switch (posix.errno(rc)) {
            .SUCCESS => return,
            .INTR => continue,
            .ACCES => return error.AccessDenied,
            .ADDRNOTAVAIL => return error.AddressNotAvailable,
            .AFNOSUPPORT => return error.AddressFamilyUnsupported,
            .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
    }
}

/// `SO_BINDTODEVICE` (Linux). Needs `CAP_NET_RAW`; otherwise `PermissionDenied`.
/// Caller must ensure `name` is non-empty (empty is rejected earlier by `applyBind`).
fn bindToDevice(sock: posix.socket_t, name: []const u8) !void {
    // IFNAMSIZ = 16 including the NUL terminator.
    if (name.len >= 16) return error.InterfaceNameTooLong;
    var buf: [16]u8 = undefined;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    std.posix.setsockopt(
        sock,
        posix.SOL.SOCKET,
        posix.SO.BINDTODEVICE,
        buf[0 .. name.len + 1],
    ) catch |err| switch (err) {
        error.PermissionDenied => return error.AccessDenied,
        error.NoDevice => return error.NoSuchInterface,
        else => |e| return e,
    };
}

/// Kick off the connect. Never retries: the socket is non-blocking, so the call
/// either finishes or leaves the attempt running in the kernel, and
/// `waitConnectedUntil` is what waits for the outcome.
fn startConnect(sock: posix.socket_t, address: Io.net.IpAddress) !void {
    const rc = switch (address) {
        .ip4 => |ip4| blk: {
            const sa = posix.sockaddr.in{
                .port = std.mem.nativeToBig(u16, ip4.port),
                .addr = @bitCast(ip4.bytes),
            };
            break :blk posix.system.connect(sock, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
        },
        .ip6 => |ip6| blk: {
            const sa = posix.sockaddr.in6{
                .port = std.mem.nativeToBig(u16, ip6.port),
                .flowinfo = ip6.flow,
                .addr = ip6.bytes,
                .scope_id = ip6.interface.index,
            };
            break :blk posix.system.connect(sock, @ptrCast(&sa), @sizeOf(posix.sockaddr.in6));
        },
    };
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        // EINTR does not undo the attempt — the kernel keeps connecting. Calling
        // connect(2) again on the same socket answers EALREADY, which would surface
        // as `Unexpected` and lose the real outcome, so treat it like EINPROGRESS
        // and let the poll loop decide.
        .INTR, .INPROGRESS, .AGAIN => return,
        .CONNREFUSED => return error.ConnectionRefused,
        .NETUNREACH => return error.NetworkUnreachable,
        .HOSTUNREACH => return error.HostUnreachable,
        .TIMEDOUT => return error.ConnectTimeout,
        .ADDRNOTAVAIL => return error.AddressNotAvailable,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.Unexpected,
    }
}

/// A dial that runs out of time fails with `ConnectTimeout`, not `Timeout`: the host
/// never answered at all, which the FAIL log names apart from a stalled reply.
fn waitConnectedUntil(io: Io, sock: posix.socket_t, deadline: i128) !void {
    while (true) {
        const now = monoNow(io);
        if (now >= deadline) return error.ConnectTimeout;
        const timeout_ms: i32 = @intCast(@min(@divTrunc(deadline - now, std.time.ns_per_ms), std.math.maxInt(i32)));

        var fds = [_]posix.pollfd{.{
            .fd = sock,
            .events = posix.POLL.OUT,
            .revents = 0,
        }};
        const n = try posix.poll(&fds, timeout_ms);
        if (n == 0) return error.ConnectTimeout;

        switch (classifyPoll(fds[0].revents, posix.POLL.OUT)) {
            .pending => continue,
            .ready => {
                // A failed connect sets POLLERR alongside POLLOUT, so SO_ERROR still
                // decides; clear means the socket is usable.
                try checkSocketError(sock);
                return;
            },
            .hangup, .failed => {
                try checkSocketError(sock);
                // SO_ERROR was clear, so the dial itself did not fail — but without
                // POLLOUT there is no usable socket to hand back. Reporting it beats
                // passing a torn-down socket off as a successful connect.
                return error.ConnectionResetByPeer;
            },
        }
    }
}

const PosixAttempt = struct {
    sock: posix.socket_t,
    address: Io.net.IpAddress,
    revents: i16 = 0,
};

const PosixAddressRace = struct {
    io: Io,
    bind: ?[]const u8,
    attempts: [MAX_RACED_ADDRESSES]PosixAttempt = undefined,

    fn now(self: *@This()) i128 {
        return monoNow(self.io);
    }

    fn start(self: *@This(), index: usize, address: Io.net.IpAddress) !?Io.net.Stream {
        const family: posix.sa_family_t = switch (address) {
            .ip4 => posix.AF.INET,
            .ip6 => posix.AF.INET6,
        };
        const flags: u32 = posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK;
        const sock = try openSocket(family, flags);
        errdefer _ = posix.system.close(sock);
        try applyBind(sock, self.bind);
        try startConnect(sock, address);
        self.attempts[index] = .{ .sock = sock, .address = address };
        return null;
    }

    fn wait(self: *@This(), active: []const bool, timeout_ms: i32) !?usize {
        var fds: [MAX_RACED_ADDRESSES]posix.pollfd = undefined;
        for (active, 0..) |is_active, i| {
            fds[i] = .{
                .fd = if (is_active) self.attempts[i].sock else -1,
                .events = posix.POLL.OUT,
                .revents = 0,
            };
        }
        if (try posix.poll(fds[0..active.len], timeout_ms) == 0) return null;
        for (active, 0..) |is_active, i| {
            if (!is_active) continue;
            self.attempts[i].revents = fds[i].revents;
            if (classifyPoll(fds[i].revents, posix.POLL.OUT) != .pending) return i;
        }
        return null;
    }

    fn finish(self: *@This(), index: usize) !Io.net.Stream {
        const attempt = &self.attempts[index];
        switch (classifyPoll(attempt.revents, posix.POLL.OUT)) {
            .pending => unreachable,
            .ready => {
                try checkSocketError(attempt.sock);
                try clearNonblock(attempt.sock);
                return .{ .socket = .{ .handle = attempt.sock, .address = attempt.address } };
            },
            .hangup, .failed => {
                try checkSocketError(attempt.sock);
                return error.ConnectionResetByPeer;
            },
        }
    }

    fn cancel(self: *@This(), index: usize) void {
        _ = posix.system.close(self.attempts[index].sock);
    }
};

/// What one `poll` wake-up says about a socket, before SO_ERROR is read.
///
/// `hangup` is kept apart from `failed` because the two wait loops disagree about
/// POLLHUP: a half-closed socket is nothing to a reader, which goes on to collect
/// whatever arrived and then EndOfStream, but it is a dead dial for a connect that
/// never saw its ready event.
const PollVerdict = enum {
    /// Nothing decisive yet — keep polling until the deadline.
    pending,
    /// The event the caller asked for fired.
    ready,
    /// POLLHUP with no error pending: the peer tore the connection down.
    hangup,
    /// POLLERR / POLLNVAL: the socket itself is broken.
    failed,
};

/// `ready_bit` is the event the caller waits on — POLL.OUT for a pending connect,
/// POLL.IN for a pending read. It wins wherever it is set, because a failed connect
/// reports POLLERR alongside POLLOUT and SO_ERROR is what settles that case.
fn classifyPoll(revents: i16, ready_bit: i16) PollVerdict {
    if ((revents & ready_bit) != 0) return .ready;
    if ((revents & (posix.POLL.ERR | posix.POLL.NVAL)) != 0) return .failed;
    if ((revents & posix.POLL.HUP) != 0) return .hangup;
    return .pending;
}

fn checkSocketError(sock: posix.socket_t) !void {
    var err_code: i32 = 0;
    var len: posix.socklen_t = @sizeOf(i32);
    const rc = posix.system.getsockopt(
        sock,
        posix.SOL.SOCKET,
        posix.SO.ERROR,
        @ptrCast(&err_code),
        &len,
    );
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
    if (err_code == 0) return;
    switch (@as(posix.E, @fromBackingInt(@intCast(err_code)))) {
        .SUCCESS => {},
        .CONNREFUSED => return error.ConnectionRefused,
        .NETUNREACH => return error.NetworkUnreachable,
        .HOSTUNREACH => return error.HostUnreachable,
        .TIMEDOUT => return error.ConnectTimeout,
        .ADDRNOTAVAIL => return error.AddressNotAvailable,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.Unexpected,
    }
}

fn clearNonblock(sock: posix.socket_t) !void {
    const get_rc = posix.system.fcntl(sock, posix.F.GETFL, @as(usize, 0));
    switch (posix.errno(get_rc)) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
    var flags: posix.O = @bitCast(@as(u32, @truncate(@as(usize, @intCast(get_rc)))));
    flags.NONBLOCK = false;
    const set_rc = posix.system.fcntl(sock, posix.F.SETFL, @as(usize, @as(u32, @bitCast(flags))));
    switch (posix.errno(set_rc)) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
}

/// Disable Nagle — required for timely HTTP/2 preface/SETTINGS exchange.
fn setTcpNoDelay(stream: Io.net.Stream) void {
    if (builtin.target.os.tag == .windows) return;
    const one: c_int = 1;
    std.posix.setsockopt(
        stream.socket.handle,
        std.posix.IPPROTO.TCP,
        std.posix.TCP.NODELAY,
        std.mem.asBytes(&one),
    ) catch {};
}

pub fn monoNow(io: Io) i128 {
    const ts = Io.Clock.awake.now(io);
    return @intCast(ts.nanoseconds);
}

pub fn elapsedMs(start_ns: i128, io: Io) u64 {
    const now = monoNow(io);
    if (now <= start_ns) return 0;
    return @intCast(@divTrunc(now - start_ns, std.time.ns_per_ms));
}

pub fn deadlineNs(io: Io, timeout_secs: u32) i128 {
    return monoNow(io) + @as(i128, timeout_secs) * std.time.ns_per_s;
}

/// Wait until the socket is readable or the absolute deadline passes.
/// Uses poll(2) — safe with Zig Threaded Io (unlike SO_RCVTIMEO).
pub fn waitReadableUntil(stream: Io.net.Stream, io: Io, deadline: i128) !void {
    if (builtin.target.os.tag == .windows) return;

    while (true) {
        const now = monoNow(io);
        if (now >= deadline) return error.Timeout;
        const remain_ms_i128 = @divTrunc(deadline - now, std.time.ns_per_ms);
        const timeout_ms: i32 = @intCast(@min(remain_ms_i128, std.math.maxInt(i32)));

        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const n = try std.posix.poll(&fds, timeout_ms);
        if (n == 0) return error.Timeout;
        switch (classifyPoll(fds[0].revents, std.posix.POLL.IN)) {
            .pending => continue,
            // A hangup still leaves whatever the peer sent before closing, and the
            // read that follows reports EndOfStream on its own.
            .ready, .hangup => return,
            .failed => return error.ConnectionResetByPeer,
        }
    }
}

/// Unblocks a stuck blocking read/write by shutting the socket down after `timeout_ns`.
/// Needed for `std.crypto.tls` which ignores our poll-based deadlines.
/// Caller must keep `done` and `fired` alive until `disarm` returns.
///
/// `done` is set by `disarm` to signal the watchdog to stop without firing.
/// `fired` is set by the watchdog right before calling `shutdown(2)`, so callers
/// can distinguish a timeout-induced I/O error (fired=true) from a genuine
/// server-side close/reset (fired=false).
///
/// Also the only read deadline on Windows, where `waitReadableUntil` does not poll.
pub const DeadlineShutdown = struct {
    // glibc places static TLS, including Zig's alternate signal stack, inside the pthread stack mapping.
    const SIGNAL_STACK_SIZE: usize = if (builtin.target.os.tag == .linux and builtin.target.abi.isGnu())
        @intCast(std.options.signal_stack_size orelse 0)
    else
        0;
    const STACK_SIZE = 64 * 1024 + SIGNAL_STACK_SIZE;

    const State = struct {
        wake: Io.Event = .unset,
        started: Io.Event = .unset,
    };

    io: Io,
    state: *State,
    done: *std.atomic.Value(bool),
    fired: *std.atomic.Value(bool),
    thread: std.Thread,

    pub fn arm(
        io: Io,
        stream: Io.net.Stream,
        timeout_ns: u64,
        done: *std.atomic.Value(bool),
        fired: *std.atomic.Value(bool),
    ) !DeadlineShutdown {
        return armUntil(io, stream, monoNow(io) + timeout_ns, done, fired);
    }

    pub fn armUntil(
        io: Io,
        stream: Io.net.Stream,
        deadline: i128,
        done: *std.atomic.Value(bool),
        fired: *std.atomic.Value(bool),
    ) !DeadlineShutdown {
        if (monoNow(io) >= deadline) return error.Timeout;
        done.* = std.atomic.Value(bool).init(false);
        fired.* = std.atomic.Value(bool).init(false);
        const state = try std.heap.c_allocator.create(State);
        state.* = .{};
        errdefer std.heap.c_allocator.destroy(state);
        const thread = try std.Thread.spawn(.{ .stack_size = STACK_SIZE }, watchdog, .{ io, stream, deadline, done, fired, state });
        return .{ .io = io, .state = state, .done = done, .fired = fired, .thread = thread };
    }

    pub fn disarm(self: *DeadlineShutdown) void {
        self.done.store(true, .release);
        self.state.wake.set(self.io);
        self.thread.join();
        std.heap.c_allocator.destroy(self.state);
    }

    fn watchdog(
        io: Io,
        stream: Io.net.Stream,
        deadline: i128,
        done: *std.atomic.Value(bool),
        fired: *std.atomic.Value(bool),
        state: *State,
    ) void {
        state.started.set(io);
        state.wake.waitTimeout(io, .{ .deadline = .{
            .raw = .fromNanoseconds(@intCast(deadline)),
            .clock = .awake,
        } }) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => unreachable,
        };
        if (!done.load(.acquire)) {
            fired.store(true, .release);
            // Io's shutdown, not posix: it is the one that also exists on Windows.
            // A failure leaves the probe to its own error path; nothing to do here.
            stream.shutdown(io, .both) catch {};
        }
    }
};

pub fn remainingTimeoutNs(start_ns: i128, io: Io, timeout_secs: u32) u64 {
    const budget: i128 = @as(i128, timeout_secs) * std.time.ns_per_s;
    const elapsed = monoNow(io) - start_ns;
    if (elapsed >= budget) return 0;
    return @intCast(budget - elapsed);
}

/// Map I/O errors from a probe under `DeadlineShutdown`.
///
/// Genuine timeouts always become `Timeout`. `shutdown(2)`-induced EOF/reset
/// map to `Timeout` only when the watchdog fired (`fired == true`); otherwise
/// they pass through so callers can distinguish "slow" from "rejected".
///
/// Zig `Io.Writer`/`Io.Reader` collapse socket failures to `WriteFailed`/
/// `ReadFailed`; prefer `classifyIoErr` to unwrap `Stream.Writer.err` /
/// `Stream.Reader.err` first. When still collapsed, map to `Timeout` if fired.
pub fn classifyDeadlineErr(err: anyerror, fired: bool) anyerror {
    return switch (err) {
        error.ConnectionTimedOut,
        error.Timeout,
        => error.Timeout,
        error.WriteFailed,
        error.ReadFailed,
        => if (fired) error.Timeout else err,
        else => if (fired and util.isPeerClosed(err)) error.Timeout else err,
    };
}

/// Prefer socket causes on `Stream.Writer.err` / `Stream.Reader.err` over opaque
/// `WriteFailed` / `ReadFailed`, then apply `classifyDeadlineErr`.
pub fn classifyIoErr(err: anyerror, writer_err: ?anyerror, reader_err: ?anyerror, fired: bool) anyerror {
    const cause: anyerror = if (err == error.WriteFailed)
        (writer_err orelse err)
    else if (err == error.ReadFailed)
        (reader_err orelse err)
    else
        err;
    return classifyDeadlineErr(cause, fired);
}

/// Flush a TLS write all the way to the wire.
///
/// Zig's TLS client only encrypts into the socket writer's buffer — `Client.flush`
/// ends in `output.advance` — so flushing the TLS writer alone leaves the record
/// inside the process while the peer waits for it.
pub fn flushTls(tls_writer: *Io.Writer, socket_writer: *Io.Writer) !void {
    try tls_writer.flush();
    try socket_writer.flush();
}

test "expired dial deadline is not renewed for cached, literal, or unresolved hosts" {
    const io = std.testing.io;
    var cache: ProbeAddresses = .{};
    _ = try cache.resolve(io, "127.0.0.1", 443, deadlineNs(io, 1));
    const expired = monoNow(io);
    try std.testing.expectError(error.Timeout, connectHostPortUntil(io, "localhost", 443, expired, null, &cache, null));
    try std.testing.expectError(error.Timeout, connectHostPortUntil(io, "127.0.0.1", 443, expired, null, null, null));
    try std.testing.expectError(error.Timeout, connectHostPortUntil(io, "localhost", 443, expired, null, null, null));
}

test "DeadlineShutdown disarm interrupts a pending watchdog wait" {
    // Arrange: a watchdog with plenty of time left, known to have reached its wait.
    const io = std.testing.io;
    var done = std.atomic.Value(bool).init(false);
    var fired = std.atomic.Value(bool).init(false);
    var guard = try DeadlineShutdown.arm(io, undefined, 5 * std.time.ns_per_s, &done, &fired);
    try guard.state.started.wait(io);

    // Act: disarm must wake the watchdog instead of waiting out a polling chunk.
    const start = monoNow(io);
    guard.disarm();

    // Assert
    try std.testing.expect(elapsedMs(start, io) < 50);
    try std.testing.expect(!fired.load(.acquire));
}

test "DeadlineShutdown unblocks a blocking read on a silent peer" {
    const io = std.testing.io;
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const stream = try connectHostPortWithAddresses(io, "127.0.0.1", server.socket.address.getPort(), 2, null, null, null);
    defer stream.close(io);
    var rbuf: [16]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    var byte: [1]u8 = undefined;

    const Result = union(enum) {
        accept: Io.net.Server.AcceptError!Io.net.Stream,
        read: Io.Reader.Error!void,
        timeout: Io.Cancelable!void,
    };
    var results: [2]Result = undefined;
    var select = Io.Select(Result).init(io, &results);
    defer while (select.cancel()) |result| switch (result) {
        .accept => |accepted| if (accepted) |conn| conn.close(io) else |_| {},
        .read, .timeout => {},
    };
    // Independent of the watchdog: fail and cancel either blocked operation.
    try select.concurrent(.timeout, Io.sleep, .{ io, .fromSeconds(2), .awake });
    try select.concurrent(.accept, Io.net.Server.accept, .{ &server, io });
    const peer = switch (try select.await()) {
        .accept => |accepted| try accepted,
        .timeout => return error.AcceptTimedOut,
        .read => unreachable,
    };
    defer peer.close(io);

    var done = std.atomic.Value(bool).init(false);
    var fired = std.atomic.Value(bool).init(false);
    const start = monoNow(io);
    const result = blk: {
        var guard = try DeadlineShutdown.armUntil(io, stream, start + 200 * std.time.ns_per_ms, &done, &fired);
        defer guard.disarm();
        try select.concurrent(.read, Io.Reader.readSliceAll, .{ &r.interface, &byte });
        switch (try select.await()) {
            .read => |result| break :blk result,
            .timeout => return error.ReadTimedOut,
            .accept => unreachable,
        }
    };

    // Assert
    try std.testing.expectError(error.EndOfStream, result);
    try std.testing.expect(fired.load(.acquire));
    try std.testing.expect(elapsedMs(start, io) < 1500);
}

test "classifyDeadlineErr: genuine timeouts always map to Timeout" {
    try std.testing.expect(classifyDeadlineErr(error.ConnectionTimedOut, false) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.Timeout, false) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.ConnectionTimedOut, true) == error.Timeout);
}

test "classifyDeadlineErr: shutdown-induced errors map to Timeout only when fired" {
    try std.testing.expect(classifyDeadlineErr(error.EndOfStream, false) == error.EndOfStream);
    try std.testing.expect(classifyDeadlineErr(error.UnexpectedEndOfStream, false) == error.UnexpectedEndOfStream);
    try std.testing.expect(classifyDeadlineErr(error.ConnectionResetByPeer, false) == error.ConnectionResetByPeer);
    try std.testing.expect(classifyDeadlineErr(error.TlsConnectionTruncated, false) == error.TlsConnectionTruncated);
    try std.testing.expect(classifyDeadlineErr(error.BrokenPipe, false) == error.BrokenPipe);
    try std.testing.expect(classifyDeadlineErr(error.WriteFailed, false) == error.WriteFailed);
    try std.testing.expect(classifyDeadlineErr(error.ReadFailed, false) == error.ReadFailed);

    try std.testing.expect(classifyDeadlineErr(error.EndOfStream, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.UnexpectedEndOfStream, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.ConnectionResetByPeer, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.TlsConnectionTruncated, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.BrokenPipe, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.SocketUnconnected, false) == error.SocketUnconnected);
    try std.testing.expect(classifyDeadlineErr(error.SocketUnconnected, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.WriteFailed, true) == error.Timeout);
    try std.testing.expect(classifyDeadlineErr(error.ReadFailed, true) == error.Timeout);
}

test "classifyDeadlineErr: unrelated and protocol errors pass through" {
    try std.testing.expect(classifyDeadlineErr(error.OutOfMemory, false) == error.OutOfMemory);
    try std.testing.expect(classifyDeadlineErr(error.OutOfMemory, true) == error.OutOfMemory);
    try std.testing.expect(classifyDeadlineErr(error.TlsUnexpectedMessage, false) == error.TlsUnexpectedMessage);
    try std.testing.expect(classifyDeadlineErr(error.TlsUnexpectedMessage, true) == error.TlsUnexpectedMessage);
    try std.testing.expect(classifyDeadlineErr(error.AuthenticationFailed, true) == error.AuthenticationFailed);
}

test "classifyIoErr unwraps WriteFailed/ReadFailed before classify" {
    try std.testing.expect(classifyIoErr(error.WriteFailed, error.BrokenPipe, null, false) == error.BrokenPipe);
    try std.testing.expect(classifyIoErr(error.WriteFailed, error.BrokenPipe, null, true) == error.Timeout);
    try std.testing.expect(classifyIoErr(error.ReadFailed, null, error.EndOfStream, false) == error.EndOfStream);
    try std.testing.expect(classifyIoErr(error.ReadFailed, null, error.EndOfStream, true) == error.Timeout);
    // No cause stored: still Timeout when fired.
    try std.testing.expect(classifyIoErr(error.WriteFailed, null, null, true) == error.Timeout);
    try std.testing.expect(classifyIoErr(error.ReadFailed, null, null, false) == error.ReadFailed);
    try std.testing.expect(classifyIoErr(error.AuthenticationFailed, error.BrokenPipe, error.EndOfStream, true) == error.AuthenticationFailed);
}
