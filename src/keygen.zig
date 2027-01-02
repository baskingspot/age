//! `age-keygen`: generate an age identity or convert identities to
//! recipients.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;

const age = @import("age");
const cli = @import("cli");
const stdx = @import("stdx");
const err = stdx.stdio.err;
const out = stdx.stdio.out;

const version = "0.0.0";
const max_text_file = 1 << 20;

const usage_text =
    \\Usage:
    \\    age-keygen [-pq=false] [-o OUTPUT]
    \\    age-keygen -y [-o OUTPUT] [INPUT]
    \\
    \\Options:
    \\    -pq=false           Generate a classic X25519 key pair, instead of a
    \\                        post-quantum hybrid ML-KEM-768 + X25519 one.
    \\    -o, --output PATH   Write the result to PATH.
    \\    -y                  Convert identities to recipients.
    \\    -h, --help          Show this help.
    \\    -V, --version       Print the version.
    \\
;

const KeyKind = enum { hybrid, x25519 };

/// Match the upstream `-pq=false` key type flag. `cli.Args` reads the bare
/// `-pq=false` token as a short-option cluster, so clear its tail here. The
/// long spelling `--pq=false` also works.
fn matchPqFlag(args: *cli.Args, opt: cli.Option) ?KeyKind {
    const is_classic = mem.eql(u8, opt.text, "-pq=false") or
        (opt.isLong("pq") and mem.eql(u8, opt.inline_value orelse "", "false"));
    if (is_classic) {
        _ = args.takeValue(opt);
        return .x25519;
    }
    const is_hybrid = mem.eql(u8, opt.text, "-pq=true") or
        (opt.isLong("pq") and mem.eql(u8, opt.inline_value orelse "", "true"));
    if (is_hybrid) {
        _ = args.takeValue(opt);
        return .hybrid;
    }
    return null;
}

const Generated = struct {
    id_text: []const u8,
    rec_text: []const u8,
};

fn generateKeypair(kind: KeyKind, id_buf: []u8, rec_buf: []u8) !Generated {
    return switch (kind) {
        .hybrid => blk: {
            var identity: age.hybrid.Identity = try .generate();
            defer identity.clear();
            break :blk .{
                .id_text = try identity.encode(id_buf),
                .rec_text = try identity.recipient().encode(rec_buf),
            };
        },
        .x25519 => blk: {
            var identity: age.x25519.Identity = try .generate();
            defer identity.clear();
            break :blk .{
                .id_text = try identity.encode(id_buf),
                .rec_text = try identity.recipient().encode(rec_buf),
            };
        },
    };
}

pub fn main(init: std.process.Init) u8 {
    defer stdx.stdio.flush();
    return run(init) catch |e| {
        err.print("age-keygen: {s}\n", .{@errorName(e)});
        return 1;
    };
}

fn usageFault(comptime fmt: []const u8, args: anytype) u8 {
    err.print("age-keygen: " ++ fmt ++ "\n", args);
    err.writeAll("Run 'age-keygen --help' for usage.\n");
    return 2;
}

fn run(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();

    var args: cli.Args = .init(init.minimal.args);
    defer args.deinit();

    var output: ?[]const u8 = null;
    var convert = false;
    var kind: KeyKind = .hybrid;
    var inputs: std.ArrayList([]const u8) = .empty;
    while (args.next()) |tok| switch (tok) {
        .positional => |p| try inputs.append(arena, p),
        .option => |opt| {
            if (matchPqFlag(&args, opt)) |matched| {
                kind = matched;
            } else if (opt.isSwitch("help", 'h')) {
                out.writeAll(usage_text);
                return 0;
            } else if (opt.isSwitch("version", 'V')) {
                out.print("age-keygen {s}\n", .{version});
                return 0;
            } else if (opt.isSwitch("convert", 'y')) {
                convert = true;
            } else if (opt.is("output", 'o')) {
                output = args.takeValue(opt) orelse
                    return usageFault("option -o requires a path", .{});
            } else {
                return usageFault("unknown option: {s}", .{opt.text});
            }
        },
    };
    if (inputs.items.len > 1) return usageFault("only one input file is supported", .{});
    if (!convert and inputs.items.len > 0)
        return usageFault("an input file is only accepted with -y", .{});

    var content: std.ArrayList(u8) = .empty;
    if (convert) {
        const text = if (inputs.items.len == 1) blk: {
            const path = inputs.items[0];
            break :blk Io.Dir.cwd().readFileAlloc(
                io,
                path,
                arena,
                .limited(max_text_file),
            ) catch |e| {
                err.print("age-keygen: {s}: {s}\n", .{ path, @errorName(e) });
                return 1;
            };
        } else blk: {
            var in_buf: [64 * 1024]u8 = undefined;
            var reader = Io.File.stdin().reader(io, &in_buf);
            break :blk reader.interface.allocRemaining(arena, .limited(max_text_file)) catch |e| {
                err.print("age-keygen: reading stdin: {s}\n", .{@errorName(e)});
                return 1;
            };
        };
        var lines = mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw| {
            const line = mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            const identity = age.Identity.parse(line) catch
                return usageFault("invalid identity: {s}", .{line});
            var rec_buf: [2048]u8 = undefined;
            const recipient = identity.encodeRecipient(&rec_buf) catch
                return usageFault("identity has no recipient", .{});
            try content.appendSlice(arena, recipient);
            try content.append(arena, '\n');
        }
    } else {
        var id_buf: [128]u8 = undefined;
        var rec_buf: [2048]u8 = undefined;
        const generated = try generateKeypair(kind, &id_buf, &rec_buf);
        try content.appendSlice(arena, "# public key: ");
        try content.appendSlice(arena, generated.rec_text);
        try content.append(arena, '\n');
        try content.appendSlice(arena, generated.id_text);
        try content.append(arena, '\n');
        if (output != null) {
            err.print("Public key: {s}\n", .{generated.rec_text});
        }
    }

    if (output) |path| {
        const file = Io.Dir.cwd().createFile(io, path, .{
            .exclusive = true,
            .permissions = @fromBackingInt(@as(std.posix.mode_t, 0o600)),
        }) catch |e| {
            err.print("age-keygen: {s}: {s}\n", .{ path, @errorName(e) });
            return 1;
        };
        defer file.close(io);
        file.writeStreamingAll(io, content.items) catch |e| {
            err.print("age-keygen: {s}: {s}\n", .{ path, @errorName(e) });
            return 1;
        };
    } else {
        out.writeAll(content.items);
    }
    return 0;
}

test "pq flag selects the key kind" {
    var args: cli.Args = .fromSlice(&.{ "-pq=false", "-o", "key.txt" });
    const opt = switch (args.next().?) {
        .option => |value| value,
        .positional => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(KeyKind.x25519, matchPqFlag(&args, opt).?);
    const output = switch (args.next().?) {
        .option => |value| value,
        .positional => return error.TestUnexpectedResult,
    };
    try testing.expectEqualStrings("key.txt", args.takeValue(output).?);

    var long_args: cli.Args = .fromSlice(&.{"--pq=false"});
    const long_opt = switch (long_args.next().?) {
        .option => |value| value,
        .positional => return error.TestUnexpectedResult,
    };
    try testing.expectEqual(KeyKind.x25519, matchPqFlag(&long_args, long_opt).?);
    try testing.expectEqual(@as(?cli.Token, null), long_args.next());
}

test "generated keypairs match their key kind" {
    var id_buf: [128]u8 = undefined;
    var rec_buf: [2048]u8 = undefined;

    const classic = try generateKeypair(.x25519, &id_buf, &rec_buf);
    try testing.expectStringStartsWith(classic.id_text, "AGE-SECRET-KEY-1");
    try testing.expectStringStartsWith(classic.rec_text, "age1");
    try testing.expect(!mem.startsWith(u8, classic.rec_text, "age1pq"));
    var classic_identity: age.Identity = try .parse(classic.id_text);
    defer classic_identity.clear();
    try testing.expect(classic_identity == .x25519);

    var hybrid_id_buf: [128]u8 = undefined;
    var hybrid_rec_buf: [2048]u8 = undefined;
    const hybrid = try generateKeypair(.hybrid, &hybrid_id_buf, &hybrid_rec_buf);
    try testing.expectStringStartsWith(hybrid.id_text, "AGE-SECRET-KEY-PQ-1");
    try testing.expectStringStartsWith(hybrid.rec_text, "age1pq");
    var hybrid_identity: age.Identity = try .parse(hybrid.id_text);
    defer hybrid_identity.clear();
    try testing.expect(hybrid_identity == .hybrid);
}
