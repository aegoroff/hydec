const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

const cli = @import("cli.zig");
const fetch = @import("fetch.zig");
const subscription = @import("subscription.zig");
const proxy_uri = @import("proxy_uri.zig");
const probe = @import("probe.zig");
const util = @import("util.zig");
const ca_bundle = @import("ca_bundle.zig");
const netutil = @import("netutil.zig");

const utf8_console = if (builtin.target.os.tag == .windows)
    @import("utf8_console.zig")
else
    struct {
        pub fn setupConsole() void {}
    };

pub fn main(init: std.process.Init) !void {
    utf8_console.setupConsole();
    const gpa = init.gpa;
    const io = init.io;
    defer ca_bundle.deinitCaBundle(gpa, io);

    const parsed = cli.parse(gpa, io, init.minimal.args) catch |err| switch (err) {
        error.MissingRequiredArgument => {
            std.log.err("missing required argument", .{});
            std.process.exit(2);
        },
        error.InvalidTimeout => {
            std.log.err("invalid --timeout", .{});
            std.process.exit(2);
        },
        error.InvalidStrategy => {
            std.log.err("invalid --strategy (use hydec, fastest, or strict)", .{});
            std.process.exit(2);
        },
        error.EmptyInterfaceName => {
            std.log.err("invalid --interface/-I: empty", .{});
            std.process.exit(2);
        },
        error.UnknownCommand => {
            std.log.err("unknown command (try 'hydec --help')", .{});
            std.process.exit(2);
        },
        // zig-cli already prints a human-readable diagnostic for its own
        // ParseError set, so only fix up the exit code to match the other
        // usage errors instead of printing a second message.
        error.UnknownOption,
        error.MissingOptionValue,
        error.MissingRequiredOption,
        error.InvalidOptionValue,
        error.TooManyArguments,
        => std.process.exit(2),
        else => |e| return e,
    };

    switch (parsed) {
        .help => return,
        .version => {
            try cli.printVersion(io);
            return;
        },
        .run => |opts| {
            defer gpa.free(opts.uri);
            defer if (opts.interface) |i| gpa.free(i);
            if (builtin.target.os.tag == .windows and opts.interface != null) {
                std.log.warn("--interface/-I is not supported on Windows; ignored", .{});
            }
            switch (opts.command) {
                .best => try runBest(gpa, io, opts),
                .ping => try runPing(gpa, io, opts),
            }
        },
    }
}

fn runBest(gpa: std.mem.Allocator, io: Io, opts: cli.Options) !void {
    std.log.info("Downloading subscription...", .{});
    const body = fetch.fetchUrl(gpa, io, opts.uri, netutil.deadlineNs(io, opts.timeout_secs)) catch |err| {
        std.log.err("failed to download subscription: {}", .{err});
        std.process.exit(1);
    };
    defer gpa.free(body);

    const decoded = subscription.decode(gpa, body) catch |err| {
        std.log.err("failed to base64-decode subscription: {}", .{err});
        std.process.exit(1);
    };
    defer gpa.free(decoded);

    if (decoded.len == 0) {
        std.log.err("empty subscription", .{});
        std.process.exit(1);
    }

    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(gpa);

    const Ctx = struct {
        list: *std.ArrayList([]const u8),
        gpa: std.mem.Allocator,
        fn on(self: *@This(), line: []const u8) !void {
            try self.list.append(self.gpa, line);
        }
    };
    var ctx: Ctx = .{ .list = &lines, .gpa = gpa };
    try subscription.iterLines(decoded, Ctx.on, &ctx);

    var stats: probe.Stats = .{};
    var best = try probe.findBest(gpa, io, lines.items, opts.verbose, opts.timeout_secs, opts.interface, opts.strategy, opts.prefer_stable, opts.check_volume, opts.raw_output, &stats);
    defer if (best) |*b| b.deinit(gpa);

    std.log.info("Tested: {d}, passed: {d}, skipped vmess: {d}, skipped other: {d}, parse failed: {d}", .{
        stats.tested,
        stats.passed,
        stats.skipped_vmess,
        stats.skipped_other,
        stats.parse_failed,
    });

    if (best) |b| {
        const name = try proxy_uri.parseName(gpa, b.raw);
        defer if (name) |n| gpa.free(n);
        std.log.info("Best: {d}ms {f}{f}", .{ b.latency_ms, probe.LogText{ .text = b.host }, probe.NameSuffix{ .name = name } });

        var out_buf: [1024]u8 = undefined;
        var file_writer = Io.File.stdout().writerStreaming(io, &out_buf);
        try file_writer.interface.print("{s}\n", .{b.raw});
        try file_writer.interface.flush();
    } else {
        std.log.err("No working proxies found", .{});
        std.process.exit(1);
    }
}

fn runPing(gpa: std.mem.Allocator, io: Io, opts: cli.Options) !void {
    var proxy = proxy_uri.parse(gpa, opts.uri) catch |err| {
        std.log.err("invalid proxy URI: {}", .{err});
        std.process.exit(2);
    };
    defer proxy.deinit(gpa);
    if (proxy.kind == .vmess) {
        std.log.err("invalid proxy URI: vmess is not supported", .{});
        std.process.exit(2);
    }

    var stage: util.Stage = .setup;
    var dialed: ?Io.net.IpAddress = null;
    const latency = probe.probeLatency(gpa, io, proxy, opts.timeout_secs, opts.interface, null, null, opts.check_volume, &stage, &dialed) catch |err| {
        std.log.warn("FAIL: {f}: {f} ({})", .{ probe.HostIdent{ .name = proxy.name, .host = proxy.host }, probe.FailReason{ .err = err, .stage = stage }, err });
        // Parameter errors are bad input. A dead server stays exit 1.
        std.process.exit(if (probe.isProxyInputError(err)) 2 else 1);
    };

    std.log.info("OK: {d}ms {f}{f}", .{ latency.median_ms, probe.LogText{ .text = proxy.host }, probe.NameSuffix{ .name = proxy.name } });
}

test {
    _ = @import("cli.zig");
    _ = @import("util.zig");
    _ = @import("subscription.zig");
    _ = @import("proxy_uri.zig");
    _ = @import("ss.zig");
    _ = @import("vless.zig");
    _ = @import("ws.zig");
    _ = @import("trojan.zig");
    _ = @import("grpc_gun.zig");
    _ = @import("reality.zig");
    _ = @import("probe.zig");
    _ = @import("netutil.zig");
    _ = @import("hy2.zig");
    _ = @import("fetch.zig");
    _ = @import("alpn.zig");
    _ = @import("tls_client.zig");
}
