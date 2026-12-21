//! `age-keygen`: generate an age identity or convert identities to
//! recipients.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;

const age = @import("age");
const cli = @import("cli");
const stdx = @import("stdx");
const err = stdx.stdio.err;
const out = stdx.stdio.out;

const version = "0.0.0";
const max_text_file = 1 << 20;

const usage_text =
    \\Usage:
    \\    age-keygen [-o OUTPUT]
    \\    age-keygen -y [-o OUTPUT] [INPUT]
    \\
    \\Options:
    \\    -o, --output PATH   Write the result to PATH.
    \\    -y                  Convert identities to recipients.
    \\    -h, --help          Show this help.
    \\    -V, --version       Print the version.
    \\
;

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
    var inputs: std.ArrayList([]const u8) = .empty;
    while (args.next()) |tok| switch (tok) {
        .positional => |p| try inputs.append(arena, p),
        .option => |opt| {
            if (opt.isSwitch("help", 'h')) {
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
        const identity: age.hybrid.Identity = try .generate();
        var id_buf: [128]u8 = undefined;
        const id_text = try identity.encode(&id_buf);
        var rec_buf: [2048]u8 = undefined;
        const rec_text = try identity.recipient().encode(&rec_buf);
        try content.appendSlice(arena, "# public key: ");
        try content.appendSlice(arena, rec_text);
        try content.append(arena, '\n');
        try content.appendSlice(arena, id_text);
        try content.append(arena, '\n');
        if (output != null) {
            err.print("Public key: {s}\n", .{rec_text});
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
