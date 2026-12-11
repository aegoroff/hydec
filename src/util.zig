const std = @import("std");

pub fn formatIpHost(ip: std.Io.net.IpAddress, bracket_ipv6: bool, buf: *[64]u8) []const u8 {
    const address = switch (ip) {
        .ip4 => ip,
        .ip6 => |ip6| std.Io.net.IpAddress.fromIp6(ip6),
    };
    var writer: std.Io.Writer = .fixed(buf);
    address.format(&writer) catch unreachable;
    const formatted = writer.buffered();
    const port_sep = std.mem.lastIndexOfScalar(u8, formatted, ':').?;
    if (address == .ip6 and !bracket_ipv6) return formatted[1 .. port_sep - 1];
    return formatted[0..port_sep];
}

/// Decode percent-encoding without treating `+` as space (RFC 3986 fragment/userinfo).
pub fn urlDecodeStrict(gpa: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    var i: usize = 0;
    while (i < input.len) {
        const c = input[i];
        if (c == '%' and i + 2 < input.len) {
            const hi = std.fmt.parseInt(u8, input[i + 1 ..][0..1], 16) catch {
                try out.append(gpa, c);
                i += 1;
                continue;
            };
            const lo = std.fmt.parseInt(u8, input[i + 2 ..][0..1], 16) catch {
                try out.append(gpa, c);
                i += 1;
                continue;
            };
            try out.append(gpa, (hi << 4) | lo);
            i += 3;
        } else {
            try out.append(gpa, c);
            i += 1;
        }
    }
    return try out.toOwnedSlice(gpa);
}

const B64_IGNORE_WS = " \t\n\r";

/// Decode into `dest` (standard or URL-safe, padded or not). Returns bytes written.
pub fn decodeBase64UrlInto(dest: []u8, input: []const u8, skip_whitespace: bool) std.base64.Error!usize {
    if (skip_whitespace) {
        const codecs = .{
            std.base64.standard.decoderWithIgnore(B64_IGNORE_WS),
            std.base64.standard_no_pad.decoderWithIgnore(B64_IGNORE_WS),
            std.base64.url_safe.decoderWithIgnore(B64_IGNORE_WS),
            std.base64.url_safe_no_pad.decoderWithIgnore(B64_IGNORE_WS),
        };
        inline for (codecs) |dec| {
            if (dec.calcSizeUpperBound(input.len) > dest.len) return error.NoSpaceLeft;
            if (dec.decode(dest, input)) |n| {
                return n;
            } else |err| switch (err) {
                error.NoSpaceLeft => return err,
                else => {},
            }
        }
    } else {
        const codecs = .{
            std.base64.standard.Decoder,
            std.base64.standard_no_pad.Decoder,
            std.base64.url_safe.Decoder,
            std.base64.url_safe_no_pad.Decoder,
        };
        inline for (codecs) |dec| {
            if (dec.calcSizeForSlice(input)) |need| {
                if (need > dest.len) return error.NoSpaceLeft;
                if (dec.decode(dest[0..need], input)) |_| return need else |_| {}
            } else |_| {}
        }
    }
    return error.InvalidCharacter;
}

/// Decode standard or URL-safe base64 (optional whitespace). Caller owns the result.
pub fn decodeBase64Url(gpa: std.mem.Allocator, input: []const u8, skip_whitespace: bool) ![]u8 {
    const max = input.len / 4 * 3 + 3;
    const buf = try gpa.alloc(u8, max);
    errdefer gpa.free(buf);
    const n = try decodeBase64UrlInto(buf, input, skip_whitespace);
    if (n == buf.len) return buf;
    if (gpa.resize(buf, n)) return buf[0..n];
    const exact = try gpa.dupe(u8, buf[0..n]);
    gpa.free(buf);
    return exact;
}

pub fn getQueryParam(query: []const u8, key: []const u8) ?[]const u8 {
    var iter = std.mem.splitScalar(u8, query, '&');
    while (iter.next()) |pair| {
        if (pair.len == 0) continue;
        if (std.mem.findScalar(u8, pair, '=')) |eq| {
            if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
        } else if (std.mem.eql(u8, pair, key)) {
            return "";
        }
    }
    return null;
}

/// True for bare flag, `1`, `true`, or `yes` (case-insensitive).
pub fn queryParamTruthy(query: []const u8, key: []const u8) bool {
    const v = getQueryParam(query, key) orelse return false;
    if (v.len == 0) return true;
    if (std.mem.eql(u8, v, "1")) return true;
    if (std.ascii.eqlIgnoreCase(v, "true")) return true;
    if (std.ascii.eqlIgnoreCase(v, "yes")) return true;
    return false;
}

const HostPort = struct {
    host: []const u8,
    port: u16,
};

/// Split `host:port` / `[ipv6]:port`. No port → `default_port` (`host` or `[ipv6]`).
/// Bare IPv6 without brackets → error.
pub fn splitHostPortOrDefault(address: []const u8, default_port: u16) error{InvalidAddress}!HostPort {
    if (address.len == 0) return error.InvalidAddress;

    if (address[0] == '[') {
        const close = std.mem.findScalar(u8, address, ']') orelse return error.InvalidAddress;
        if (close < 2) return error.InvalidAddress;
        const host = address[1..close];
        if (close + 1 == address.len) return .{ .host = host, .port = default_port };
        if (address[close + 1] != ':' or close + 2 >= address.len) return error.InvalidAddress;
        const port = std.fmt.parseInt(u16, address[close + 2 ..], 10) catch return error.InvalidAddress;
        return .{ .host = host, .port = port };
    }

    // Bare IPv6 has multiple colons — require brackets.
    if (std.mem.count(u8, address, ":") > 1) return error.InvalidAddress;

    const colon = std.mem.findScalarLast(u8, address, ':') orelse {
        return .{ .host = address, .port = default_port };
    };
    if (colon == 0 or colon + 1 >= address.len) return error.InvalidAddress;
    const port = std.fmt.parseInt(u16, address[colon + 1 ..], 10) catch return error.InvalidAddress;
    return .{ .host = address[0..colon], .port = port };
}

/// SOCKS5 ATYP domain for a fixed well-known host (reachable from most VPS).
pub const PROBE_DOMAIN = "cp.cloudflare.com";
pub const PROBE_HTTP_PORT: u16 = 80;
pub const PROBE_TLS_PORT: u16 = 443;

/// Distinct UAs so Cloudflare `/cdn-cgi/trace` echoes them in `uag=` — proves the
/// steady-state reply is not a duplicate of the warmup response (all probe paths).
pub const PROBE_UA_WARMUP = "hydec-warmup";
pub const PROBE_UA_STEADY = "hydec-steady";

/// Keep-alive so the tunnel stays open for the next request on it.
fn traceRequest(comptime domain: []const u8, comptime uag: []const u8) []const u8 {
    return "GET /cdn-cgi/trace HTTP/1.1\r\nHost: " ++ domain ++ "\r\nUser-Agent: " ++ uag ++ "\r\nConnection: keep-alive\r\n\r\n";
}

pub const PROBE_HTTP = traceRequest(PROBE_DOMAIN, PROBE_UA_WARMUP);

/// Second (steady-state) request — distinct UA from `PROBE_HTTP`.
pub const PROBE_HTTP_STEADY = traceRequest(PROBE_DOMAIN, PROBE_UA_STEADY);

/// Domain that serves both `/cdn-cgi/trace` and a sized download (`--check-volume`).
/// `cp.cloudflare.com` answers `/__down` with 204, and Host-overriding it gets 403.
pub const VOLUME_DOMAIN = "speed.cloudflare.com";
/// Past the ~16–20 KB after which TSPU-style DPI freezes a foreign TLS session.
pub const VOLUME_BYTES: usize = 40000;

/// Room for one probe response, including the `VOLUME_BYTES` download and its headers.
pub const PROBE_HTTP_BUF_LEN: usize = 48 * 1024;

/// Sizes of one complete response: `total` on the wire, `body` the payload alone
/// (chunk sizes summed, without chunked framing or trailers).
pub const HttpLens = struct { total: usize, body: usize };

pub const HttpResponseState = union(enum) {
    incomplete,
    malformed,
    complete: HttpLens,
    /// Offset of the body; the response becomes complete only when the peer closes.
    close_delimited: usize,
};

/// What a reply must look like to count.
pub const ProbeReply = union(enum) {
    /// Cloudflare `/cdn-cgi/trace` echoing this UA (see `looksLikeCloudflareTraceUag`).
    trace: []const u8,
    /// `200` with exactly this many body bytes.
    download: usize,

    /// `resp` is one complete final response, optionally preceded by informational
    /// responses (`httpResponseTotalLen`, or close-delimited).
    /// `VolumeRefused`: the download got a well-formed non-200 (Cloudflare rate limit
    /// or block). The caller may ignore it only after a successful warmup trace.
    pub fn check(self: ProbeReply, resp: []const u8) error{ ProbeResponseMismatch, VolumeRefused }!void {
        const final = finalHttpResponse(resp) orelse return error.ProbeResponseMismatch;
        const status = parseHttpStatus(final) orelse return error.ProbeResponseMismatch;
        switch (self) {
            .trace => |uag| {
                if (status != 200 or !traceResponseMatches(final, uag)) return error.ProbeResponseMismatch;
            },
            .download => |bytes| {
                if (status != 200) return error.VolumeRefused;
                if (!downloadComplete(final, bytes)) return error.ProbeResponseMismatch;
            },
        }
    }

    /// Parse a well-formed HTTP/1.0 or HTTP/1.1 status line prefix and return the
    /// status code. Only 100..599 is a status; `HTTP/1.1 nonsense` and `000` are null.
    fn parseHttpStatus(resp: []const u8) ?u16 {
        const prefix = "HTTP/1.";
        if (!std.mem.startsWith(u8, resp, prefix)) return null;
        // HTTP/1.x SP 3DIGIT (SP | CR)
        const code_start = prefix.len + 2; // '0'/'1' + SP
        const min_len = code_start + 3 + 1;
        if (resp.len < min_len) return null;
        const minor = resp[prefix.len];
        if (minor != '0' and minor != '1') return null;
        if (resp[prefix.len + 1] != ' ') return null;
        const d0 = resp[code_start];
        const d1 = resp[code_start + 1];
        const d2 = resp[code_start + 2];
        if (d0 < '0' or d0 > '9' or d1 < '0' or d1 > '9' or d2 < '0' or d2 > '9') return null;
        const tail = resp[code_start + 3];
        if (tail != ' ' and tail != '\r') return null;
        const status = @as(u16, d0 - '0') * 100 + @as(u16, d1 - '0') * 10 + @as(u16, d2 - '0');
        if (status < 100 or status > 599) return null;
        return status;
    }
};

/// Consume one final response matching `expect`, including any informational prefixes.
/// Buffered bytes after that response are preserved at the front of `buf`.
/// `peer_closed` permits a final close-delimited body; incomplete framed bodies stay pending.
pub fn takeProbeResponse(buf: []u8, len: *usize, expect: ProbeReply, peer_closed: bool) error{ ProbeResponseMismatch, VolumeRefused }!bool {
    const lens = switch (httpResponseState(buf[0..len.*])) {
        .incomplete => return false,
        .malformed => return error.ProbeResponseMismatch,
        .close_delimited => {
            if (!peer_closed) return false;
            try expect.check(buf[0..len.*]);
            len.* = 0;
            return true;
        },
        .complete => |lens| lens,
    };
    try expect.check(buf[0..lens.total]);
    consumeHttpPrefix(buf, len, lens.total);
    return true;
}

/// Strip complete informational responses so status/body checks see only the final one.
fn finalHttpResponse(resp: []const u8) ?[]const u8 {
    var rest = resp;
    while (true) {
        const status = ProbeReply.parseHttpStatus(rest) orelse return null;
        if (status < 100 or status >= 200) return rest;
        const lens = switch (httpResponseStateSingle(rest)) {
            .complete => |lens| lens,
            else => return null,
        };
        rest = rest[lens.total..];
    }
}

fn consumeHttpPrefix(buf: []u8, len: *usize, prefix: usize) void {
    const remain = len.* - prefix;
    if (remain > 0) std.mem.copyForwards(u8, buf[0..remain], buf[prefix..len.*]);
    len.* = remain;
}

/// Where the tunnel goes and which two requests it carries (warmup, then steady).
pub const Target = struct {
    domain: []const u8,
    warmup: []const u8,
    steady: []const u8,
    steady_reply: ProbeReply,
};

/// How far one probe attempt got before it failed. A reset or timeout in `handshake`
/// (TCP up, first flight unanswered) is the DPI signature; in `reply` the tunnel
/// itself was built.
pub const Stage = enum {
    /// URI decoding and side checks, before the dial.
    setup,
    /// TCP connect.
    connect,
    /// First flight sent, waiting for the peer: TLS / REALITY up to Finished, or the
    /// SS server salt.
    handshake,
    /// Inside TLS: WS upgrade, HTTP/2 preface, Vision's inner TLS.
    tunnel,
    /// Test requests sent, reading the replies.
    reply,
};

/// Default probe: two small trace requests, timed.
pub const LATENCY_TARGET: Target = .{
    .domain = PROBE_DOMAIN,
    .warmup = PROBE_HTTP,
    .steady = PROBE_HTTP_STEADY,
    .steady_reply = .{ .trace = PROBE_UA_STEADY },
};

/// `--check-volume`: same warmup, then a `VOLUME_BYTES` download on the same tunnel.
pub const VOLUME_TARGET: Target = .{
    .domain = VOLUME_DOMAIN,
    .warmup = traceRequest(VOLUME_DOMAIN, PROBE_UA_WARMUP),
    .steady = std.fmt.comptimePrint("GET /__down?bytes={d} HTTP/1.1\r\nHost: {s}\r\nUser-Agent: {s}\r\nConnection: keep-alive\r\n\r\n", .{ VOLUME_BYTES, VOLUME_DOMAIN, PROBE_UA_STEADY }),
    .steady_reply = .{ .download = VOLUME_BYTES },
};

/// Response whose body is exactly `bytes` long (status checked by the caller).
fn downloadComplete(resp: []const u8, bytes: usize) bool {
    return switch (httpResponseState(resp)) {
        .complete => |lens| lens.body == bytes,
        .close_delimited => |body_start| resp.len - body_start == bytes,
        else => false,
    };
}

/// True when headers are complete and an unframed body can end at peer close.
/// Truncated CL/chunked bodies must not be treated as ready on peer close alone.
pub fn httpCloseDelimitedReady(buf: []const u8) bool {
    return switch (httpResponseState(buf)) {
        .close_delimited => true,
        else => false,
    };
}

/// If `buf` holds a complete HTTP/1.x response, return its total size; otherwise `null`.
pub fn httpResponseTotalLen(buf: []const u8) ?usize {
    return switch (httpResponseState(buf)) {
        .complete => |lens| lens.total,
        else => null,
    };
}

/// Classify the first final HTTP/1.x response in `buf`, skipping informational replies.
/// `total` includes those prefixes; `body` describes only the final response.
pub fn httpResponseState(buf: []const u8) HttpResponseState {
    var offset: usize = 0;
    while (true) {
        switch (httpResponseStateSingle(buf[offset..])) {
            .incomplete => return .incomplete,
            .malformed => return .malformed,
            .close_delimited => |body_start| return .{ .close_delimited = offset + body_start },
            .complete => |lens| {
                const status = ProbeReply.parseHttpStatus(buf[offset..]) orelse return .malformed;
                if (status >= 100 and status < 200) {
                    offset += lens.total;
                    continue;
                }
                return .{ .complete = .{ .total = offset + lens.total, .body = lens.body } };
            },
        }
    }
}

/// Classify one response without skipping informational replies.
fn httpResponseStateSingle(buf: []const u8) HttpResponseState {
    const sep = std.mem.find(u8, buf, "\r\n\r\n") orelse return .incomplete;
    const headers = buf[0..sep];
    const body_start = sep + 4;

    var transfer_encoding: TransferEncoding = .{};
    var content_len: ?usize = null;
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    _ = lines.next() orelse return .malformed;
    const status_code = ProbeReply.parseHttpStatus(buf) orelse return .malformed;
    while (lines.next()) |line| {
        if (std.ascii.startsWithIgnoreCase(line, "transfer-encoding:")) {
            const v = std.mem.trim(u8, line["transfer-encoding:".len..], " \t");
            addTransferEncoding(v, &transfer_encoding) catch return .malformed;
        } else if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
            const v = std.mem.trim(u8, line["content-length:".len..], " \t");
            const parsed = std.fmt.parseInt(usize, v, 10) catch return .malformed;
            if (content_len) |previous| {
                if (previous != parsed) return .malformed;
            } else {
                content_len = parsed;
            }
        }
    }

    // RFC 7230 §3.3.3: these statuses have no body regardless of framing.
    if ((status_code >= 100 and status_code < 200) or status_code == 204 or status_code == 304) {
        return .{ .complete = .{ .total = body_start, .body = 0 } };
    }

    // Transfer-Encoding overrides Content-Length. A final non-chunked coding makes
    // the body close-delimited; chunked is valid only as the last coding.
    if (transfer_encoding.present) {
        if (transfer_encoding.chunked) return httpChunkedBodyEnd(buf, body_start);
        return .{ .close_delimited = body_start };
    }

    if (content_len) |cl| {
        // `cl` comes straight off the wire, so compare it against the bytes left
        // rather than adding: `body_start + cl` overflows on a hostile length.
        if (cl > buf.len - body_start) return .incomplete;
        return .{ .complete = .{ .total = body_start + cl, .body = cl } };
    }

    return .{ .close_delimited = body_start };
}

const TransferEncoding = struct {
    present: bool = false,
    chunked: bool = false,
};

fn addTransferEncoding(value: []const u8, state: *TransferEncoding) error{InvalidTransferEncoding}!void {
    var codings = std.mem.splitScalar(u8, value, ',');
    while (codings.next()) |coding_with_params| {
        const coding = std.mem.trim(u8, coding_with_params, " \t");
        const token_end = std.mem.findScalar(u8, coding, ';') orelse coding.len;
        const token = std.mem.trim(u8, coding[0..token_end], " \t");
        if (!isHttpToken(token) or state.chunked) return error.InvalidTransferEncoding;
        state.present = true;
        if (std.ascii.eqlIgnoreCase(token, "chunked")) state.chunked = true;
    }
}

fn isHttpToken(token: []const u8) bool {
    if (token.len == 0) return false;
    for (token) |c| switch (c) {
        'a'...'z',
        'A'...'Z',
        '0'...'9',
        '!',
        '#',
        '$',
        '%',
        '&',
        '\'',
        '*',
        '+',
        '-',
        '.',
        '^',
        '_',
        '`',
        '|',
        '~',
        => {},
        else => return false,
    };
    return true;
}

/// Parse chunked body starting at `body_start`.
fn httpChunkedBodyEnd(buf: []const u8, body_start: usize) HttpResponseState {
    var pos = body_start;
    var data: usize = 0;
    while (true) {
        const line_end = std.mem.findPos(u8, buf, pos, "\r\n") orelse return .incomplete;
        const size_line = buf[pos..line_end];
        const size_tok = if (std.mem.findScalar(u8, size_line, ';')) |sc|
            size_line[0..sc]
        else
            size_line;
        const size = std.fmt.parseInt(usize, std.mem.trim(u8, size_tok, " \t"), 16) catch return .malformed;
        pos = line_end + 2;
        if (size == 0) {
            // No trailers: the terminating CRLF follows the last-chunk line directly.
            // Check this before scanning for trailers, otherwise a pipelined next
            // response's own "\r\n\r\n" is mistaken for the trailer terminator and the
            // reported length runs past the end of this response.
            if (pos + 2 <= buf.len and buf[pos] == '\r' and buf[pos + 1] == '\n') return .{ .complete = .{ .total = pos + 2, .body = data } };
            // Optional trailers, then terminating CRLF.
            if (std.mem.findPos(u8, buf, pos, "\r\n\r\n")) |end| return .{ .complete = .{ .total = end + 4, .body = data } };
            return .incomplete;
        }
        // Same reason as `Content-Length` above: `size` is peer-controlled, so the
        // chunk (plus its trailing CRLF) is measured against the remaining bytes
        // instead of being added to `pos`. `pos <= buf.len` holds — it trails a
        // "\r\n" found inside `buf` — so `avail` never underflows, and passing the
        // check bounds `pos + size + 2` by `buf.len`.
        const avail = buf.len - pos;
        if (avail < 2 or size > avail - 2) return .incomplete;
        if (!std.mem.eql(u8, buf[pos + size ..][0..2], "\r\n")) return .malformed;
        pos += size + 2; // chunk data + CRLF
        data += size;
    }
}

const TraceBodyMatcher = struct {
    uag: []const u8,
    line_len: usize = 0,
    has_equals: bool = false,
    uag_candidate: bool = true,
    visit_candidate: bool = true,
    saw_uag: bool = false,
    saw_visit_scheme: bool = false,
    valid: bool = true,

    fn feed(self: *TraceBodyMatcher, bytes: []const u8) void {
        for (bytes) |c| {
            if (!self.valid) return;
            if (c == '\n') {
                self.finishLine();
                continue;
            }
            if (self.uag_candidate) {
                const prefix = "uag=";
                if (self.line_len < prefix.len) {
                    if (c != prefix[self.line_len]) self.uag_candidate = false;
                } else {
                    const value_pos = self.line_len - prefix.len;
                    if (value_pos >= self.uag.len or c != self.uag[value_pos]) self.uag_candidate = false;
                }
            }
            if (self.visit_candidate) {
                const prefix = "visit_scheme=";
                if (self.line_len < prefix.len and c != prefix[self.line_len]) self.visit_candidate = false;
            }
            if (c == '=') {
                if (self.line_len == 0) {
                    self.valid = false;
                    return;
                }
                self.has_equals = true;
            }
            self.line_len += 1;
        }
    }

    fn finishLine(self: *TraceBodyMatcher) void {
        if (self.line_len == 0) return;
        if (!self.has_equals) self.valid = false;
        if (self.uag_candidate and self.line_len == "uag=".len + self.uag.len) self.saw_uag = true;
        if (self.visit_candidate and self.line_len > "visit_scheme=".len) self.saw_visit_scheme = true;
        self.line_len = 0;
        self.has_equals = false;
        self.uag_candidate = true;
        self.visit_candidate = true;
    }

    fn finish(self: *TraceBodyMatcher) bool {
        if (self.line_len > 0) self.finishLine();
        return self.valid and self.saw_uag and self.saw_visit_scheme;
    }
};

/// True for a trace body whose exact `uag=` and `visit_scheme=` lines match.
pub fn looksLikeCloudflareTraceUag(body: []const u8, uag: []const u8) bool {
    var matcher: TraceBodyMatcher = .{ .uag = uag };
    matcher.feed(body);
    return matcher.finish();
}

fn traceResponseMatches(resp: []const u8, uag: []const u8) bool {
    const sep = std.mem.find(u8, resp, "\r\n\r\n") orelse return false;
    const body_start = sep + 4;
    var matcher: TraceBodyMatcher = .{ .uag = uag };
    const lens = switch (httpResponseState(resp)) {
        .complete => |lens| lens,
        .close_delimited => {
            matcher.feed(resp[body_start..]);
            return matcher.finish();
        },
        else => return false,
    };
    if (!responseHasChunkedEncoding(resp[0..sep])) {
        matcher.feed(resp[body_start..lens.total]);
        return matcher.finish();
    }

    var pos = body_start;
    while (true) {
        const line_end = std.mem.findPos(u8, resp, pos, "\r\n") orelse return false;
        const size_line = resp[pos..line_end];
        const size_tok = if (std.mem.findScalar(u8, size_line, ';')) |sc| size_line[0..sc] else size_line;
        const size = std.fmt.parseInt(usize, std.mem.trim(u8, size_tok, " \t"), 16) catch return false;
        pos = line_end + 2;
        if (size == 0) return matcher.finish();
        matcher.feed(resp[pos..][0..size]);
        pos += size + 2;
    }
}

fn responseHasChunkedEncoding(headers: []const u8) bool {
    var transfer_encoding: TransferEncoding = .{};
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (std.ascii.startsWithIgnoreCase(line, "transfer-encoding:")) {
            const value = std.mem.trim(u8, line["transfer-encoding:".len..], " \t");
            addTransferEncoding(value, &transfer_encoding) catch return false;
        }
    }
    return transfer_encoding.chunked;
}

/// True when the peer closed the tunnel (an unframed response may complete at close).
pub fn isPeerClosed(err: anyerror) bool {
    return switch (err) {
        error.EndOfStream,
        error.UnexpectedEndOfStream,
        error.BrokenPipe,
        error.ConnectionResetByPeer,
        error.TlsConnectionTruncated,
        error.SocketUnconnected,
        error.NotOpenForReading,
        error.NotOpenForWriting,
        error.WebSocketClosed,
        => true,
        else => false,
    };
}

pub fn writeSocksAddrDomain(buf: []u8, domain: []const u8, port: u16) error{ BufferTooSmall, DomainTooLong }!usize {
    if (domain.len > 255) return error.DomainTooLong;
    if (buf.len < 1 + 1 + domain.len + 2) return error.BufferTooSmall;
    buf[0] = 0x03;
    buf[1] = @intCast(domain.len);
    @memcpy(buf[2..][0..domain.len], domain);
    std.mem.writeInt(u16, buf[2 + domain.len ..][0..2], port, .big);
    return 1 + 1 + domain.len + 2;
}

test "writeSocksAddrDomain rejects domain longer than 255" {
    var buf: [512]u8 = undefined;
    const long: [256]u8 = @splat('a');
    try std.testing.expectError(error.DomainTooLong, writeSocksAddrDomain(&buf, &long, 80));
}

test "isPeerClosed includes WebSocket Close" {
    try std.testing.expect(isPeerClosed(error.WebSocketClosed));
    try std.testing.expect(!isPeerClosed(error.Timeout));
}

test "looksLikeCloudflareTraceUag matches echoed UA" {
    const body = "fl=1\nvisit_scheme=http\nuag=hydec-steady\n";
    try std.testing.expect(looksLikeCloudflareTraceUag(body, PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag(body, PROBE_UA_WARMUP));
    try std.testing.expect(!looksLikeCloudflareTraceUag("fl=1\nvisit_scheme=http\nuag=curl\n", PROBE_UA_STEADY));
    // Not a Cloudflare trace body (no visit_scheme=).
    try std.testing.expect(!looksLikeCloudflareTraceUag("HTTP/1.1 400 Bad Request\r\n\r\n", PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag("visit_scheme=http\nuag=hydec-steady-extra\n", PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag("visit_scheme=http\nx-uag=hydec-steady\n", PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag("x-visit_scheme=http\nuag=hydec-steady\n", PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag("prefix-visit_scheme=http\nuag=hydec-steady\n", PROBE_UA_STEADY));
    try std.testing.expect(!looksLikeCloudflareTraceUag("visit_scheme=http\nuag=hydec-steady\nnot-a-pair\n", PROBE_UA_STEADY));
}

test "ProbeReply.trace requires status 200 and exact body lines" {
    const body = "fl=1\nvisit_scheme=http\nuag=hydec-steady\n";
    const ok = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const refused = std.fmt.comptimePrint("HTTP/1.1 403 Forbidden\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const reply: ProbeReply = .{ .trace = PROBE_UA_STEADY };
    try reply.check(ok);
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check(refused));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check(
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Trace: visit_scheme=http; uag=hydec-steady\r\n\r\n",
    ));
    const longer_body = "visit_scheme=http\nuag=hydec-steady-extra\n";
    const longer = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ longer_body.len, longer_body });
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check(longer));
}

test "ProbeReply.trace validates lines across chunk boundaries" {
    try ProbeReply.check(.{ .trace = PROBE_UA_STEADY }, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "d\r\nvisit_scheme=\r\n" ++
        "f\r\nhttp\nuag=hydec-\r\n" ++
        "7\r\nsteady\n\r\n" ++
        "0\r\n\r\n");
}

test "takeProbeResponse skips informational replies and preserves buffered bytes" {
    const body = "visit_scheme=http\nuag=hydec-steady\n";
    const final = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const trailing = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
    const wire = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n" ++ final ++ trailing;
    var buf: [512]u8 = undefined;
    @memcpy(buf[0..wire.len], wire);
    var len = wire.len;

    try std.testing.expect(try takeProbeResponse(&buf, &len, .{ .trace = PROBE_UA_STEADY }, false));
    try std.testing.expectEqual(trailing.len, len);
    try std.testing.expectEqualStrings(trailing, buf[0..len]);
    try std.testing.expect(!try takeProbeResponse(&buf, &len, .{ .download = 5 }, false));
    try std.testing.expectEqualStrings(trailing, buf[0..len]);
}

test "shared response state and check validate only the final response" {
    const body = "visit_scheme=http\nuag=hydec-steady\n";
    const informational = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n";
    const final = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const trailing = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const wire = informational ++ final ++ trailing;

    // This is the state/check sequence used by callers that do their own reads.
    const total = httpResponseTotalLen(wire).?;
    try std.testing.expectEqual(informational.len + final.len, total);
    try ProbeReply.check(.{ .trace = PROBE_UA_STEADY }, wire[0..total]);
    try std.testing.expect(httpResponseTotalLen(informational) == null);

    const wrong_final = informational ++ "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Trace: visit_scheme=http; uag=hydec-steady\r\n\r\n";
    const wrong_len = httpResponseTotalLen(wrong_final).?;
    try std.testing.expectError(error.ProbeResponseMismatch, ProbeReply.check(.{ .trace = PROBE_UA_STEADY }, wrong_final[0..wrong_len]));
}

test "takeProbeResponse validates a close-delimited final after informational replies" {
    const wire = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\nConnection: close\r\n\r\n" ++
        "visit_scheme=http\nuag=hydec-steady\n";
    var buf: [256]u8 = undefined;
    @memcpy(buf[0..wire.len], wire);
    var len = wire.len;

    try std.testing.expect(!try takeProbeResponse(&buf, &len, .{ .trace = PROBE_UA_STEADY }, false));
    try std.testing.expect(try takeProbeResponse(&buf, &len, .{ .trace = PROBE_UA_STEADY }, true));
    try std.testing.expectEqual(@as(usize, 0), len);
}

test "ProbeReply.download needs a 200 with the exact body length" {
    const reply: ProbeReply = .{ .download = 3 };
    try reply.check("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
    try std.testing.expectError(error.ProbeResponseMismatch, ProbeReply.check(.{ .download = 4 }, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"));
    // Body still arriving: not a match yet.
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("garbage"));
}

test "ProbeReply.download counts close-delimited bodies" {
    const reply: ProbeReply = .{ .download = 3 };
    try reply.check("HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nabc");
    try reply.check("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc");
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcd"));
}

test "ProbeReply.download counts chunked payload without framing" {
    const reply: ProbeReply = .{ .download = 5 };
    try reply.check("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n");
    try reply.check("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nabcde\r\n0\r\nX-A: 1\r\n\r\n");
    try std.testing.expectError(error.ProbeResponseMismatch, ProbeReply.check(.{ .download = 4 }, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"));
}

test "ProbeReply.download tells a Cloudflare refusal from a broken node" {
    const reply: ProbeReply = .{ .download = 3 };
    try std.testing.expectError(error.VolumeRefused, reply.check("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n"));
    try std.testing.expectError(error.VolumeRefused, reply.check("HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\n\r\nabc"));
    try std.testing.expectError(error.VolumeRefused, reply.check("HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"));
    // Malformed status lines are the node's fault, not a Cloudflare refusal.
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 nonsense\r\n\r\n"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 000 Invalid\r\nContent-Length: 0\r\n\r\n"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 099 Continue\r\n\r\n"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 600 Weird\r\nContent-Length: 0\r\n\r\n"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1 999 Weird\r\nContent-Length: 0\r\n\r\n"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.1  200 OK\r\nContent-Length: 3\r\n\r\nabc"));
    try std.testing.expectError(error.ProbeResponseMismatch, reply.check("HTTP/1.2 200 OK\r\nContent-Length: 3\r\n\r\nabc"));
    // The trace check is unchanged: any mismatch is the node's fault.
    try std.testing.expectError(error.ProbeResponseMismatch, ProbeReply.check(.{ .trace = PROBE_UA_STEADY }, "HTTP/1.1 429 Too Many Requests\r\n\r\n"));
}

test "VOLUME_TARGET fits the probe buffer and asks for VOLUME_BYTES" {
    try std.testing.expect(VOLUME_BYTES + 2048 <= PROBE_HTTP_BUF_LEN);
    try std.testing.expect(std.mem.find(u8, VOLUME_TARGET.steady, "/__down?bytes=40000 ") != null);
    try std.testing.expect(std.mem.find(u8, VOLUME_TARGET.warmup, "Host: speed.cloudflare.com\r\n") != null);
}

test "urlDecodeStrict keeps plus" {
    const gpa = std.testing.allocator;
    const got = try urlDecodeStrict(gpa, "a%20b+c%2Fd");
    defer gpa.free(got);
    try std.testing.expectEqualStrings("a b+c/d", got);
}

test "decodeBase64Url hello and url-safe" {
    const gpa = std.testing.allocator;
    const hello = try decodeBase64Url(gpa, "aGVsbG8=", false);
    defer gpa.free(hello);
    try std.testing.expectEqualStrings("hello", hello);
    // ">>>" as standard base64 is "Pj4+" / url-safe "Pj4-"
    const gt_url = try decodeBase64Url(gpa, "Pj4-", false);
    defer gpa.free(gt_url);
    try std.testing.expectEqualStrings(">>>", gt_url);
    const gt_std = try decodeBase64Url(gpa, "Pj4+", false);
    defer gpa.free(gt_std);
    try std.testing.expectEqualStrings(">>>", gt_std);
    // Unpadded
    const hello_raw = try decodeBase64Url(gpa, "aGVsbG8", false);
    defer gpa.free(hello_raw);
    try std.testing.expectEqualStrings("hello", hello_raw);
}

test "decodeBase64Url skips whitespace" {
    const gpa = std.testing.allocator;
    const got = try decodeBase64Url(gpa, "aGVs\nbG8=", true);
    defer gpa.free(got);
    try std.testing.expectEqualStrings("hello", got);
}

test "getQueryParam" {
    try std.testing.expectEqualStrings("tcp", getQueryParam("type=tcp&sni=x", "type").?);
    try std.testing.expect(getQueryParam("type=tcp", "missing") == null);
}

test "queryParamTruthy" {
    try std.testing.expect(queryParamTruthy("allowInsecure=1", "allowInsecure"));
    try std.testing.expect(queryParamTruthy("allowInsecure=true", "allowInsecure"));
    try std.testing.expect(queryParamTruthy("allowInsecure=YES", "allowInsecure"));
    try std.testing.expect(queryParamTruthy("allowInsecure", "allowInsecure"));
    try std.testing.expect(!queryParamTruthy("allowInsecure=0", "allowInsecure"));
    try std.testing.expect(!queryParamTruthy("allowInsecure=false", "allowInsecure"));
    try std.testing.expect(!queryParamTruthy("type=tcp", "allowInsecure"));
}

test "splitHostPortOrDefault" {
    const with_port = try splitHostPortOrDefault("192.0.2.10:8444", 443);
    try std.testing.expectEqualStrings("192.0.2.10", with_port.host);
    try std.testing.expectEqual(@as(u16, 8444), with_port.port);

    const bare = try splitHostPortOrDefault("example.com", 443);
    try std.testing.expectEqualStrings("example.com", bare.host);
    try std.testing.expectEqual(@as(u16, 443), bare.port);

    const v6 = try splitHostPortOrDefault("[2001:db8::1]:443", 80);
    try std.testing.expectEqualStrings("2001:db8::1", v6.host);
    try std.testing.expectEqual(@as(u16, 443), v6.port);

    const v6_default = try splitHostPortOrDefault("[2001:db8::1]", 443);
    try std.testing.expectEqualStrings("2001:db8::1", v6_default.host);
    try std.testing.expectEqual(@as(u16, 443), v6_default.port);

    try std.testing.expectError(error.InvalidAddress, splitHostPortOrDefault("2001:db8::1", 443));
}

test "httpResponseTotalLen needs Content-Length body" {
    const partial = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
    try std.testing.expect(httpResponseTotalLen(partial) == null);
    const full = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    try std.testing.expectEqual(@as(usize, full.len), httpResponseTotalLen(full).?);
}

test "httpResponseTotalLen accepts bodyless statuses without framing" {
    const empty = "HTTP/1.1 204 No Content\r\n\r\n";
    try std.testing.expectEqual(@as(usize, empty.len), httpResponseTotalLen(empty).?);
    const not_modified = "HTTP/1.1 304 Not Modified\r\nContent-Length: 123\r\n\r\n";
    try std.testing.expectEqual(@as(usize, not_modified.len), httpResponseTotalLen(not_modified).?);
    // Ordinary responses without CL/chunked stay open until peer close.
    try std.testing.expect(httpResponseTotalLen("HTTP/1.0 200 OK\r\n\r\n") == null);
    try std.testing.expect(httpResponseTotalLen("HTTP/1.1 200 OK\r\n\r\n") == null);
}

test "httpCloseDelimitedReady accepts unframed HTTP/1.x responses" {
    try std.testing.expect(httpCloseDelimitedReady("HTTP/1.0 200 OK\r\n\r\nbody"));
    try std.testing.expect(httpCloseDelimitedReady("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n"));
    // Incomplete headers.
    try std.testing.expect(!httpCloseDelimitedReady("HTTP/1.0 200 OK\r\n"));
    // Framed bodies must not treat peer-close as completion while still short.
    try std.testing.expect(!httpCloseDelimitedReady("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nab"));
    try std.testing.expect(!httpCloseDelimitedReady(
        "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    ));
}

test "httpResponseTotalLen chunked body" {
    const partial = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
    try std.testing.expect(httpResponseTotalLen(partial) == null);
    const full = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    try std.testing.expectEqual(@as(usize, full.len), httpResponseTotalLen(full).?);
}

test "httpResponseTotalLen chunked stops at its own terminator" {
    const first = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    // A pipelined second response must not extend the first one's reported length.
    const second = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    try std.testing.expectEqual(@as(usize, first.len), httpResponseTotalLen(first ++ second).?);
    // Trailers are still honoured when present.
    const trailered = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
    try std.testing.expectEqual(@as(usize, trailered.len), httpResponseTotalLen(trailered ++ second).?);
    // Half-written terminator is still incomplete.
    try std.testing.expect(httpResponseTotalLen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n") == null);
}

test "httpResponseState distinguishes malformed framing from incomplete data" {
    const bad_length = "HTTP/1.1 200 OK\r\nContent-Length: nonsense\r\n\r\n";
    try std.testing.expect(std.meta.activeTag(httpResponseState(bad_length)) == .malformed);
    const bad_chunk = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nnope\r\n";
    try std.testing.expect(std.meta.activeTag(httpResponseState(bad_chunk)) == .malformed);
    const bad_chunk_end = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcde\r\n";
    try std.testing.expect(std.meta.activeTag(httpResponseState(bad_chunk_end)) == .malformed);
    const partial = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
    try std.testing.expect(std.meta.activeTag(httpResponseState(partial)) == .incomplete);
}

test "httpResponseState parses exact transfer codings and consistent lengths" {
    const not_chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n\r\nabc";
    try std.testing.expect(std.meta.activeTag(httpResponseState(not_chunked)) == .close_delimited);
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    try std.testing.expectEqual(@as(?usize, chunked.len), httpResponseTotalLen(chunked));

    const same = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc";
    try std.testing.expectEqual(@as(?usize, same.len), httpResponseTotalLen(same));
    const conflict = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc";
    try std.testing.expect(std.meta.activeTag(httpResponseState(conflict)) == .malformed);
}

test "httpResponseState rejects non-final or invalid transfer codings" {
    const invalid = [_][]const u8{
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked, deflate\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,, chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: ,chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked garbage\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n\r\n",
    };
    for (invalid) |response| {
        try std.testing.expect(std.meta.activeTag(httpResponseState(response)) == .malformed);
    }
}

test "httpResponseState combines TE fields and lets TE override Content-Length" {
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    try std.testing.expectEqual(@as(?usize, chunked.len), httpResponseTotalLen(chunked));

    const close_delimited = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc";
    try std.testing.expect(std.meta.activeTag(httpResponseState(close_delimited)) == .close_delimited);
}

test "httpResponseTotalLen survives peer-controlled lengths that would overflow" {
    // Both fields come from the tunnelled peer, so neither may be added to an
    // offset before it is bounded: in a safe build the addition panics, and in
    // ReleaseFast it is UB the optimizer is free to resolve either way.
    const max_cl = std.fmt.comptimePrint("{d}", .{std.math.maxInt(usize)});
    const cl =
        "HTTP/1.1 200 OK\r\nContent-Length: " ++ max_cl ++ "\r\n\r\nhello";
    try std.testing.expectEqual(@as(?usize, null), httpResponseTotalLen(cl));

    // Two chunk sizes that differ in how they wrap: maxInt(usize) - 1 takes
    // `size + 2` to zero, maxInt(usize) takes it to one. Neither may be measured by
    // adding it to `pos`, so both have to be turned away on the space left.
    const wrap_to_zero = std.fmt.comptimePrint("{x}", .{std.math.maxInt(usize) - 1});
    const chunk_zero =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" ++ wrap_to_zero ++ "\r\nAAAA\r\n";
    try std.testing.expectEqual(@as(?usize, null), httpResponseTotalLen(chunk_zero));

    const chunk_one =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nAAAA\r\n";
    try std.testing.expectEqual(@as(?usize, null), httpResponseTotalLen(chunk_one));

    // A chunk-size line with no room left for even the trailing CRLF.
    // Chunk data longer than its size line: the CRLF is not where the size says.
    try std.testing.expect(httpResponseTotalLen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcde\r\n0\r\n\r\n") == null);
    const truncated = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n";
    try std.testing.expectEqual(@as(?usize, null), httpResponseTotalLen(truncated));
}
