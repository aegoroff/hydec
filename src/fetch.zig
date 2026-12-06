const std = @import("std");
const http = std.http;
const Io = std.Io;
const build_options = @import("build_options");
const netutil = @import("netutil.zig");

const DEFAULT_USER_AGENT = std.fmt.comptimePrint("hydec/{s}", .{build_options.version});

/// Waiter/worker handoff for timed fetches. `swap` decides who destroys `FetchCtx`.
const FetchState = enum(u8) {
    running = 0,
    /// Worker finished; waiter joins and frees.
    done = 1,
    /// Waiter timed out; worker frees when it finishes.
    abandoned = 2,
};

const FetchCtx = struct {
    gpa: std.mem.Allocator,
    io: Io,
    /// Owned copy; freed with the context.
    url: []u8,
    body: ?[]u8 = null,
    err: ?anyerror = null,
    /// Monotonic time the worker published its result; the waiter may wake later.
    finished_at: i128 = 0,
    state: std.atomic.Value(FetchState) = .init(.running),
};

fn destroyCtx(ctx: *FetchCtx) void {
    const gpa = ctx.gpa;
    gpa.free(ctx.url);
    if (ctx.body) |b| gpa.free(b);
    gpa.destroy(ctx);
}

fn finishWorker(ctx: *FetchCtx) void {
    // Publish body/err first, then claim `.done`. If the waiter already abandoned,
    // we own cleanup; otherwise the waiter will join and free.
    ctx.finished_at = netutil.monoNow(ctx.io);
    const prev = ctx.state.swap(.done, .acq_rel);
    if (prev == .abandoned) destroyCtx(ctx);
}

fn createFetchCtx(gpa: std.mem.Allocator, io: Io, url: []const u8) !*FetchCtx {
    const url_owned = try gpa.dupe(u8, url);
    errdefer gpa.free(url_owned);
    const ctx = try gpa.create(FetchCtx);
    ctx.* = .{
        .gpa = gpa,
        .io = io,
        .url = url_owned,
    };
    return ctx;
}

fn fetchWorker(ctx: *FetchCtx) void {
    const gpa = ctx.gpa;
    const body = fetchUrlInner(gpa, ctx.io, ctx.url) catch |e| {
        ctx.err = e;
        finishWorker(ctx);
        return;
    };

    ctx.body = body;
    finishWorker(ctx);
}

/// Download URL body before the supplied monotonic deadline.
pub fn fetchUrl(gpa: std.mem.Allocator, io: Io, url: []const u8, deadline: i128) ![]u8 {
    if (netutil.monoNow(io) >= deadline) return error.Timeout;
    const ctx = try createFetchCtx(gpa, io, url);
    const thread = std.Thread.spawn(.{}, fetchWorker, .{ctx}) catch |err| {
        destroyCtx(ctx);
        return err;
    };

    return fetchUrlWait(io, ctx, thread, deadline);
}

/// After join when the download finished first: take body/err and free ctx.
fn takeFinishedResult(ctx: *FetchCtx) ![]u8 {
    const err = ctx.err;
    const body = ctx.body;
    ctx.body = null;
    destroyCtx(ctx);
    if (err) |e| return e;
    return body orelse error.EmptySubscriptionBody;
}

fn fetchUrlWait(io: Io, ctx: *FetchCtx, thread: std.Thread, deadline: i128) ![]u8 {
    while (ctx.state.load(.acquire) != .done) {
        const remaining = deadline - netutil.monoNow(io);
        if (remaining <= 0) {
            // If still running, the worker owns cleanup; std.http has no timed request here.
            if (ctx.state.swap(.abandoned, .acq_rel) != .done) {
                thread.detach();
                return error.Timeout;
            }
            break;
        }
        io.sleep(.fromNanoseconds(@intCast(@min(remaining, 50 * std.time.ns_per_ms))), .awake) catch {};
    }
    thread.join();
    if (ctx.finished_at >= deadline) {
        destroyCtx(ctx);
        return error.Timeout;
    }
    return takeFinishedResult(ctx);
}

fn fetchUrlInner(gpa: std.mem.Allocator, io: Io, url: []const u8) ![]u8 {
    // Own redirect targets so resolve buffers do not alias across iterations.
    var owned_url: ?[]u8 = null;
    defer if (owned_url) |u| gpa.free(u);
    var current_url: []const u8 = url;
    var redirects_left: u16 = 5;

    var client = http.Client{
        .allocator = gpa,
        .io = io,
    };
    defer client.deinit();

    while (true) {
        const uri = try requireHttpsUri(current_url);

        var req = try client.request(.GET, uri, .{
            .headers = .{
                .user_agent = .{ .override = DEFAULT_USER_AGENT },
            },
            // Manual follow so each hop can be re-checked for HTTPS.
            .redirect_behavior = .unhandled,
        });

        req.sendBodiless() catch |err| {
            req.deinit();
            return err;
        };

        var header_buffer: [16 * 1024]u8 = undefined;
        var response = req.receiveHead(&header_buffer) catch |err| {
            req.deinit();
            return err;
        };

        // Copy Location before anything drains the body: the head buffer may be reused.
        const loc_copy: ?[]u8 = if (response.head.location) |l| try gpa.dupe(u8, l) else null;
        defer if (loc_copy) |c| gpa.free(c);

        const hop = decideHop(gpa, uri, response.head.status, loc_copy, &redirects_left) catch |err| {
            req.deinit();
            return err;
        };

        switch (hop) {
            .follow => |next| {
                defer req.deinit();
                errdefer gpa.free(next);

                // Drain the redirect body so the next hop starts on a clean connection.
                const reader = response.reader(&.{});
                _ = reader.discardRemaining() catch |err| switch (err) {
                    error.ReadFailed => return bodyReadError(&response, null),
                };
                if (owned_url) |u| gpa.free(u);
                owned_url = next;
                current_url = next;
                continue;
            },
            .body => {
                defer req.deinit();
                return readSubscriptionBody(gpa, &response);
            },
        }
    }
}

fn readSubscriptionBody(gpa: std.mem.Allocator, response: *http.Client.Response) ![]u8 {
    var transfer_buffer: [8 * 1024]u8 = undefined;
    var decompress_buffer: [std.compress.flate.max_window_len]u8 = undefined;
    // Zig leaves this untouched for an uncompressed body delimited by connection close.
    var decompress: http.Decompress = .{ .none = .ending };
    const body_reader = response.readerDecompressing(&transfer_buffer, &decompress, &decompress_buffer);
    return body_reader.allocRemaining(gpa, .limited(4 * 1024 * 1024)) catch |err| switch (err) {
        error.ReadFailed => return bodyReadError(response, switch (decompress) {
            .flate => |*d| d.err,
            .zstd => |*d| d.err,
            .none => null,
        }),
        else => |e| return e,
    };
}

fn bodyReadError(response: *const http.Client.Response, decompress_err: ?anyerror) anyerror {
    if (response.bodyErr()) |err| return err;
    if (decompress_err) |err| {
        if (err != error.ReadFailed) return err;
    }
    // Only inspect the connection once HTTP and decompression errors are ruled out.
    if (response.request.connection) |connection| {
        return connection.getReadError() orelse error.ReadFailed;
    }
    return error.ReadFailed;
}

/// What to do with one response hop.
const Hop = union(enum) {
    /// A 200: read the body.
    body,
    /// A redirect: follow this owned absolute HTTPS URL.
    follow: []u8,
};

/// Pure per-hop decision: read a 200 body, follow a budget- and HTTPS-checked
/// redirect, or fail. No socket I/O — `location` is the copied Location header
/// (or null) and must outlive the call. The caller drains the body and owns the
/// returned URL.
fn decideHop(
    gpa: std.mem.Allocator,
    base: std.Uri,
    status: std.http.Status,
    location: ?[]const u8,
    redirects_left: *u16,
) !Hop {
    if (status.class() == .redirect) {
        if (redirects_left.* == 0) return error.TooManyHttpRedirects;
        redirects_left.* -= 1;
        const loc = location orelse return error.HttpRedirectLocationMissing;
        return .{ .follow = try resolveHttpsRedirect(gpa, base, loc) };
    }
    if (status != .ok) return error.HttpStatusNotOk;
    return .body;
}

/// Resolve `location` against `base`; only an HTTPS result is kept. Returns an owned
/// absolute URL.
fn resolveHttpsRedirect(gpa: std.mem.Allocator, base: std.Uri, location: []const u8) ![]u8 {
    var resolve_storage: [16 * 1024]u8 = undefined;
    if (location.len > resolve_storage.len) return error.HttpRedirectLocationOversize;
    @memcpy(resolve_storage[0..location.len], location);
    var aux: []u8 = &resolve_storage;
    const new_uri = base.resolveInPlace(location.len, &aux) catch |err| switch (err) {
        error.NoSpaceLeft => return error.HttpRedirectLocationOversize,
        else => return error.HttpRedirectLocationInvalid,
    };

    // Re-apply the HTTPS gate — std client would otherwise allow http:// hops.
    _ = try ensureHttpsScheme(new_uri.scheme);

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    var normalized = new_uri;
    normalized.scheme = "https";
    try normalized.writeToStream(&aw.writer, std.Uri.Format.Flags.all);
    return try aw.toOwnedSlice();
}

/// Subscription bodies embed proxy credentials; only HTTPS is allowed.
/// Scheme is normalized to lowercase `"https"` for `std.http.Client` (case-sensitive).
fn requireHttpsUri(url: []const u8) (std.Uri.ParseError || error{InsecureSubscriptionUrl})!std.Uri {
    var uri = try std.Uri.parse(url);
    try ensureHttpsScheme(uri.scheme);
    uri.scheme = "https";
    return uri;
}

fn ensureHttpsScheme(scheme: []const u8) error{InsecureSubscriptionUrl}!void {
    if (!std.ascii.eqlIgnoreCase(scheme, "https")) return error.InsecureSubscriptionUrl;
}

test "requireHttpsUri rejects plaintext and normalizes scheme case" {
    try std.testing.expectError(error.InsecureSubscriptionUrl, requireHttpsUri("http://example.com/sub"));
    try std.testing.expectError(error.InsecureSubscriptionUrl, requireHttpsUri("ftp://example.com/sub"));
    const uri = try requireHttpsUri("HTTPS://example.com/sub");
    try std.testing.expectEqualStrings("https", uri.scheme);
}

test "subscription body preserves HTTP framing, gzip, and socket errors" {
    const cases = [_]struct {
        head: []const u8,
        input: Io.Reader,
        expected: anyerror,
        socket_err: ?Io.net.Stream.Reader.Error = null,
    }{
        .{
            .head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n",
            .input = .fixed("10\r\n"),
            .expected = error.HttpChunkTruncated,
        },
        .{
            .head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
            .input = .fixed("bad gzip header"),
            .expected = error.BadGzipHeader,
        },
        .{
            .head = "HTTP/1.1 200 OK\r\n\r\n",
            .input = .failing,
            .expected = error.ReadFailed,
        },
        .{
            .head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
            .input = .failing,
            .expected = error.ConnectionResetByPeer,
            .socket_err = error.ConnectionResetByPeer,
        },
    };
    for (cases) |case| {
        var input = case.input;
        var connection: http.Client.Connection = undefined;
        connection.protocol = .plain;
        connection.stream_reader.err = case.socket_err;
        var req: http.Client.Request = undefined;
        req.method = .GET;
        req.connection = if (case.socket_err != null) &connection else null;
        req.reader = .{
            .in = &input,
            .interface = undefined,
            .state = .received_head,
            .max_head_len = 1024,
            .side = .response,
        };
        var response: http.Client.Response = .{
            .request = &req,
            .head = try .parse(case.head),
        };

        try std.testing.expectError(case.expected, readSubscriptionBody(std.testing.allocator, &response));
    }
}

test "resolveHttpsRedirect keeps HTTPS targets and rejects plaintext hops" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc?x=1");

    // Rejected: an absolute plaintext target, in any case.
    try std.testing.expectError(error.InsecureSubscriptionUrl, resolveHttpsRedirect(gpa, base, "http://evil.example/s"));
    try std.testing.expectError(error.InsecureSubscriptionUrl, resolveHttpsRedirect(gpa, base, "HTTP://evil.example/s"));

    // Kept: relative and scheme-relative targets inherit the HTTPS base.
    for ([_][2][]const u8{
        .{ "/s/def", "https://sub.example/s/def" },
        .{ "def", "https://sub.example/s/def" },
        .{ "//other.example/s", "https://other.example/s" },
        .{ "HTTPS://other.example/s", "https://other.example/s" },
    }) |case| {
        const got = try resolveHttpsRedirect(gpa, base, case[0]);
        defer gpa.free(got);
        try std.testing.expectEqualStrings(case[1], got);
    }
}

test "decideHop reads a 200 body without spending redirect budget" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc");
    var left: u16 = 5;
    const hop = try decideHop(gpa, base, .ok, null, &left);
    try std.testing.expect(hop == .body);
    try std.testing.expectEqual(@as(u16, 5), left);
}

test "decideHop rejects a non-OK non-redirect status" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc");
    var left: u16 = 5;
    try std.testing.expectError(error.HttpStatusNotOk, decideHop(gpa, base, .not_found, null, &left));
    try std.testing.expectEqual(@as(u16, 5), left);
}

test "decideHop follows an HTTPS redirect and spends one budget" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc?x=1");
    var left: u16 = 5;
    const hop = try decideHop(gpa, base, .found, "/s/def", &left);
    const next = switch (hop) {
        .follow => |n| n,
        .body => return error.TestUnexpectedResult,
    };
    defer gpa.free(next);
    try std.testing.expectEqualStrings("https://sub.example/s/def", next);
    try std.testing.expectEqual(@as(u16, 4), left);
}

test "decideHop rejects a plaintext redirect target" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc");
    var left: u16 = 5;
    try std.testing.expectError(error.InsecureSubscriptionUrl, decideHop(gpa, base, .found, "http://evil.example/s", &left));
}

test "decideHop rejects a redirect without a Location" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc");
    var left: u16 = 5;
    try std.testing.expectError(error.HttpRedirectLocationMissing, decideHop(gpa, base, .found, null, &left));
}

test "decideHop enforces the redirect budget" {
    const gpa = std.testing.allocator;
    const base = try std.Uri.parse("https://sub.example/s/abc");
    var left: u16 = 0;
    try std.testing.expectError(error.TooManyHttpRedirects, decideHop(gpa, base, .found, "/s/def", &left));
    try std.testing.expectEqual(@as(u16, 0), left);
}

test "ensureHttpsScheme rejects http redirect targets" {
    try ensureHttpsScheme("https");
    try ensureHttpsScheme("HTTPS");
    try std.testing.expectError(error.InsecureSubscriptionUrl, ensureHttpsScheme("http"));
    try std.testing.expectError(error.InsecureSubscriptionUrl, ensureHttpsScheme("HTTP"));
}

const HandoffTestControl = struct {
    started: Io.Event = .unset,
    release: Io.Event = .unset,
    finished: Io.Event = .unset,
    body: []const u8,

    fn complete(ctx: *FetchCtx, control: *HandoffTestControl) void {
        defer control.finished.set(std.testing.io);
        setBody(ctx, control.body);
    }

    fn completeLate(ctx: *FetchCtx, control: *HandoffTestControl) void {
        defer control.finished.set(std.testing.io);
        control.started.set(std.testing.io);
        control.release.waitUncancelable(std.testing.io);
        setBody(ctx, control.body);
    }

    fn setBody(ctx: *FetchCtx, body: []const u8) void {
        ctx.body = ctx.gpa.dupe(u8, body) catch |err| {
            ctx.err = err;
            finishWorker(ctx);
            return;
        };
        finishWorker(ctx);
    }
};

test "fetch handoff joins a completed worker and transfers body ownership" {
    // Arrange: the worker has published its result before the waiter starts.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const ctx = try createFetchCtx(gpa, io, "https://unused.test/sub");
    var control: HandoffTestControl = .{ .body = "completed body" };
    const thread = try std.Thread.spawn(.{}, HandoffTestControl.complete, .{ ctx, &control });
    try control.finished.wait(io);

    const body = try fetchUrlWait(io, ctx, thread, netutil.deadlineNs(io, 2));
    defer gpa.free(body);

    // Assert: the waiter owns only the returned body; ctx and URL were freed.
    try std.testing.expectEqualStrings(control.body, body);
}

test "fetch handoff keeps a body finished before the deadline when the waiter wakes late" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const ctx = try createFetchCtx(gpa, io, "https://unused.test/sub");
    var control: HandoffTestControl = .{ .body = "timely body" };
    const thread = try std.Thread.spawn(.{}, HandoffTestControl.complete, .{ ctx, &control });
    try control.finished.wait(io);
    const deadline = ctx.finished_at + 1;
    while (netutil.monoNow(io) < deadline) {}

    const body = try fetchUrlWait(io, ctx, thread, deadline);
    defer gpa.free(body);
    try std.testing.expectEqualStrings(control.body, body);
}

test "fetch handoff discards a body finished at the deadline" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const ctx = try createFetchCtx(gpa, io, "https://unused.test/sub");
    var control: HandoffTestControl = .{ .body = "late body" };
    const thread = try std.Thread.spawn(.{}, HandoffTestControl.complete, .{ ctx, &control });
    try control.finished.wait(io);

    try std.testing.expectError(error.Timeout, fetchUrlWait(io, ctx, thread, ctx.finished_at));
}

test "fetch handoff abandons on timeout and late worker frees its result" {
    // Arrange: hold the worker until the waiter has abandoned the context.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const ctx = try createFetchCtx(gpa, io, "https://unused.test/sub");
    var control: HandoffTestControl = .{ .body = "late body" };
    const thread = try std.Thread.spawn(.{}, HandoffTestControl.completeLate, .{ ctx, &control });
    try control.started.wait(io);

    // Act: timeout detaches without touching ctx again; then release the worker.
    const result = fetchUrlWait(io, ctx, thread, netutil.monoNow(io));
    control.release.set(io);
    try std.testing.expectError(error.Timeout, result);
    try control.finished.wait(io);

    // Assert: finished is set after finishWorker, so the late body, URL, and ctx
    // have all been freed before the testing allocator checks this test.
}
