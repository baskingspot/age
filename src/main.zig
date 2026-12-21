//! `age`: encrypt and decrypt age files from the command line.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const posix = std.posix;

const age = @import("age");
const cli = @import("cli");
const stdx = @import("stdx");
const err = stdx.stdio.err;
const out = stdx.stdio.out;

const version = "0.0.0";
const max_text_file = 1 << 20;
const armor_peek = age.armor.max_whitespace + age.armor.begin_line.len;

const usage_text =
    \\Usage:
    \\    age [--encrypt] (-r RECIPIENT | -R PATH)... [--armor] [-o OUTPUT] [INPUT]
    \\    age [--encrypt] --passphrase [--armor] [-o OUTPUT] [INPUT]
    \\    age --decrypt [-i PATH]... [-o OUTPUT] [INPUT]
    \\
    \\Options:
    \\    -e, --encrypt                Encrypt the input (the default).
    \\    -d, --decrypt                Decrypt the input.
    \\    -p, --passphrase             Encrypt with a passphrase.
    \\    -r, --recipient RECIPIENT    Encrypt to the given recipient (repeatable).
    \\    -R, --recipients-file PATH   Encrypt to the recipients listed in PATH.
    \\    -i, --identity PATH          Use the identities listed in PATH to decrypt.
    \\    -a, --armor                  Encrypt to the PEM armored format.
    \\    -o, --output PATH            Write the result to PATH.
    \\    -h, --help                   Show this help.
    \\    -V, --version                Print the version.
    \\
;

const Options = struct {
    decrypt: bool = false,
    encrypt: bool = false,
    passphrase: bool = false,
    armor: bool = false,
    output: ?[]const u8 = null,
    recipients: std.ArrayList(age.Recipient) = .empty,
    recipient_files: std.ArrayList([]const u8) = .empty,
    identity_files: std.ArrayList([]const u8) = .empty,
    files: std.ArrayList([]const u8) = .empty,
};

pub fn main(init: std.process.Init) u8 {
    defer stdx.stdio.flush();
    return run(init) catch |e| {
        err.print("age: {s}\n", .{@errorName(e)});
        return 1;
    };
}

fn usageFault(comptime fmt: []const u8, args: anytype) u8 {
    err.print("age: " ++ fmt ++ "\n", args);
    err.writeAll("Run 'age --help' for usage.\n");
    return 2;
}

fn ioFault(action: []const u8, e: anyerror) u8 {
    err.print("age: {s}: {s}\n", .{ action, @errorName(e) });
    return 1;
}

fn run(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();

    var args: cli.Args = .init(init.minimal.args);
    defer args.deinit();

    var opts: Options = .{};
    while (args.next()) |tok| switch (tok) {
        .positional => |p| try opts.files.append(arena, p),
        .option => |opt| {
            if (opt.isSwitch("help", 'h')) {
                out.writeAll(usage_text);
                return 0;
            } else if (opt.isSwitch("version", 'V')) {
                out.print("age {s}\n", .{version});
                return 0;
            } else if (opt.isSwitch("decrypt", 'd')) {
                opts.decrypt = true;
            } else if (opt.isSwitch("encrypt", 'e')) {
                opts.encrypt = true;
            } else if (opt.isSwitch("passphrase", 'p')) {
                opts.passphrase = true;
            } else if (opt.isSwitch("armor", 'a')) {
                opts.armor = true;
            } else if (opt.is("output", 'o')) {
                opts.output = args.takeValue(opt) orelse
                    return usageFault("option -o requires a path", .{});
            } else if (opt.is("recipient", 'r')) {
                const value = args.takeValue(opt) orelse
                    return usageFault("option -r requires a recipient", .{});
                const recipient = age.Recipient.parse(value) catch
                    return usageFault("invalid recipient: {s}", .{value});
                try opts.recipients.append(arena, recipient);
            } else if (opt.is("recipients-file", 'R')) {
                const value = args.takeValue(opt) orelse
                    return usageFault("option -R requires a path", .{});
                try opts.recipient_files.append(arena, value);
            } else if (opt.is("identity", 'i')) {
                const value = args.takeValue(opt) orelse
                    return usageFault("option -i requires a path", .{});
                try opts.identity_files.append(arena, value);
            } else {
                return usageFault("unknown option: {s}", .{opt.text});
            }
        },
    };

    if (opts.files.items.len > 1) return usageFault("only one input file is supported", .{});
    if (opts.decrypt and opts.encrypt) return usageFault("can't combine -d and -e", .{});
    if (opts.decrypt) return decryptFile(arena, gpa, io, &opts);
    return encryptFile(arena, gpa, io, &opts);
}

fn readTextFile(io: Io, arena: Allocator, path: []const u8) ![]u8 {
    return Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_text_file));
}

fn loadRecipientFile(
    io: Io,
    arena: Allocator,
    opts: *Options,
    path: []const u8,
) !?u8 {
    const text = readTextFile(io, arena, path) catch |e| return ioFault(path, e);
    var lines = mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const recipient = age.Recipient.parse(line) catch
            return usageFault("invalid recipient in {s}: {s}", .{ path, line });
        try opts.recipients.append(arena, recipient);
    }
    return null;
}

fn loadIdentities(
    io: Io,
    arena: Allocator,
    opts: *const Options,
) !std.ArrayList(age.Identity) {
    var identities: std.ArrayList(age.Identity) = .empty;
    for (opts.identity_files.items) |path| {
        const text = try readTextFile(io, arena, path);
        var lines = mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw| {
            const line = mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            const identity = age.Identity.parse(line) catch
                return error.InvalidIdentity;
            try identities.append(arena, identity);
        }
    }
    return identities;
}

fn promptPassphrase(io: Io, arena: Allocator, prompt: []const u8) ![]u8 {
    const tty = Io.Dir.openFileAbsolute(io, "/dev/tty", .{}) catch
        return error.NoTerminal;
    defer tty.close(io);
    const saved = posix.tcgetattr(tty.handle) catch return error.NoTerminal;
    var quiet = saved;
    quiet.lflag.ECHO = false;
    posix.tcsetattr(tty.handle, .NOW, quiet) catch return error.NoTerminal;
    defer posix.tcsetattr(tty.handle, .NOW, saved) catch {};

    err.writeAll(prompt);
    err.flush();

    var tty_buf: [1024]u8 = undefined;
    var reader = tty.reader(io, &tty_buf);
    const line = reader.interface.takeDelimiterExclusive('\n') catch {
        err.writeAll("\n");
        err.flush();
        return error.NoTerminal;
    };
    const trimmed = mem.trimEnd(u8, line, "\r");
    const password = try arena.dupe(u8, trimmed);
    err.writeAll("\n");
    err.flush();
    return password;
}

fn promptEncryptPassphrase(io: Io, arena: Allocator) ![]u8 {
    const first = try promptPassphrase(io, arena, "Enter passphrase: ");
    if (first.len == 0) return error.EmptyPassphrase;
    const second = try promptPassphrase(io, arena, "Confirm passphrase: ");
    if (!mem.eql(u8, first, second)) return error.PassphraseMismatch;
    return first;
}

fn decryptFile(
    arena: Allocator,
    gpa: Allocator,
    io: Io,
    opts: *Options,
) !u8 {
    if (opts.armor)
        return usageFault("-a can't be used with -d; armored input is detected automatically", .{});
    if (opts.passphrase) return usageFault("-p can't be used with -d", .{});
    if (opts.recipients.items.len > 0 or opts.recipient_files.items.len > 0)
        return usageFault("-r and -R can't be used with -d", .{});

    var identities = loadIdentities(io, arena, opts) catch |e| {
        err.print("age: reading identity: {s}\n", .{@errorName(e)});
        return 1;
    };
    if (identities.items.len == 0) {
        const password = promptPassphrase(io, arena, "Enter passphrase: ") catch |e| {
            err.print("age: {s}\n", .{@errorName(e)});
            return 1;
        };
        if (password.len == 0) return usageFault("passphrase can't be empty", .{});
        try identities.append(arena, .{ .scrypt = .{ .password = password } });
    }

    var in_file: ?Io.File = null;
    defer if (in_file) |file| file.close(io);
    const source = if (opts.files.items.len == 1) blk: {
        const file = Io.Dir.cwd().openFile(io, opts.files.items[0], .{}) catch |e|
            return ioFault(opts.files.items[0], e);
        in_file = file;
        break :blk file;
    } else Io.File.stdin();
    var in_buf: [64 * 1024]u8 = undefined;
    var source_reader = source.reader(io, &in_buf);

    var out_file: ?Io.File = null;
    defer if (out_file) |file| file.close(io);
    const dest = if (opts.output) |path| blk: {
        const file = Io.Dir.cwd().createFile(io, path, .{}) catch |e|
            return ioFault(path, e);
        out_file = file;
        break :blk file;
    } else Io.File.stdout();
    var out_buf: [64 * 1024]u8 = undefined;
    var dest_writer: Io.File.Writer = .initStreaming(dest, io, &out_buf);

    const armored = detectArmor(&source_reader.interface) catch |e|
        return ioFault("reading input", e);
    var armor_decoder: age.armor.Decoder = undefined;
    const input: *Io.Reader = if (armored) blk: {
        armor_decoder = age.armor.Decoder.init(&source_reader.interface);
        break :blk armor_decoder.interface();
    } else &source_reader.interface;

    var decryptor: age.Decryptor = undefined;
    decryptor.initInto(gpa, input, identities.items) catch |e| return reportDecryptError(e);
    defer decryptor.deinit();

    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = decryptor.read(&buf) catch |e| {
            err.print("age: decryption failed: {s}\n", .{@errorName(e)});
            return 1;
        };
        if (n == 0) break;
        dest_writer.interface.writeAll(buf[0..n]) catch |e| return ioFault("writing output", e);
    }
    dest_writer.interface.flush() catch |e| return ioFault("writing output", e);
    return 0;
}

fn detectArmor(reader: *Io.Reader) !bool {
    const sampled = reader.peek(armor_peek) catch |e| switch (e) {
        error.EndOfStream => reader.buffer[reader.seek..reader.end],
        error.ReadFailed => return error.ReadFailed,
    };
    const trimmed = mem.trimStart(u8, sampled, &std.ascii.whitespace);
    return mem.startsWith(u8, trimmed, age.armor.begin_line);
}

fn reportDecryptError(e: age.Decryptor.InitError) u8 {
    const message: []const u8 = switch (e) {
        error.InvalidHeader => "invalid header",
        error.InvalidStanza => "invalid recipient stanza",
        error.NoMatch => "no identity matched any recipient stanza",
        error.BadMac => "header authentication failed",
        error.OutOfMemory => "out of memory",
        error.ReadFailed => "read failed",
        error.EmptyPassword => "passphrase can't be empty",
        error.EndOfStream => "unexpected end of file",
        else => @errorName(e),
    };
    err.print("age: {s}\n", .{message});
    return 1;
}

fn encryptFile(
    arena: Allocator,
    gpa: Allocator,
    io: Io,
    opts: *Options,
) !u8 {
    if (opts.identity_files.items.len > 0)
        return usageFault("-i can't be used with encryption", .{});
    if (opts.passphrase and
        (opts.recipients.items.len > 0 or opts.recipient_files.items.len > 0))
        return usageFault("-p can't be combined with -r or -R", .{});
    for (opts.recipient_files.items) |path| {
        if (try loadRecipientFile(io, arena, opts, path)) |code| return code;
    }
    if (opts.passphrase) {
        const password = promptEncryptPassphrase(io, arena) catch |e| {
            err.print("age: {s}\n", .{@errorName(e)});
            return 1;
        };
        try opts.recipients.append(arena, .{ .scrypt = .{ .password = password } });
    }
    if (opts.recipients.items.len == 0)
        return usageFault("missing recipients: use -r, -R, or -p", .{});

    var in_file: ?Io.File = null;
    defer if (in_file) |file| file.close(io);
    const source = if (opts.files.items.len == 1) blk: {
        const file = Io.Dir.cwd().openFile(io, opts.files.items[0], .{}) catch |e|
            return ioFault(opts.files.items[0], e);
        in_file = file;
        break :blk file;
    } else Io.File.stdin();
    var in_buf: [64 * 1024]u8 = undefined;
    var source_reader = source.reader(io, &in_buf);

    var out_file: ?Io.File = null;
    defer if (out_file) |file| file.close(io);
    const dest = if (opts.output) |path| blk: {
        const file = Io.Dir.cwd().createFile(io, path, .{}) catch |e|
            return ioFault(path, e);
        out_file = file;
        break :blk file;
    } else Io.File.stdout();
    var out_buf: [64 * 1024]u8 = undefined;
    var dest_writer: Io.File.Writer = .initStreaming(dest, io, &out_buf);

    var armor_writer: age.armor.Writer = undefined;
    const output: *Io.Writer = if (opts.armor) blk: {
        armor_writer = age.armor.Writer.init(&dest_writer.interface);
        break :blk armor_writer.interface();
    } else &dest_writer.interface;

    var encryptor: age.Encryptor = undefined;
    encryptor.initInto(gpa, output, opts.recipients.items) catch |e| {
        return switch (e) {
            error.NoRecipients => usageFault("no recipients given", .{}),
            error.IncompatibleRecipients => usageFault(
                "can't mix post-quantum and classic recipients, or mix scrypt with others",
                .{},
            ),
            error.EmptyPassword => usageFault("passphrase can't be empty", .{}),
            error.InvalidHeader => usageFault("invalid recipient stanza", .{}),
            else => ioFault("starting encryption", e),
        };
    };
    defer encryptor.deinit();

    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = source_reader.interface.readSliceShort(&buf) catch |e|
            return ioFault("reading input", e);
        if (n == 0) break;
        encryptor.writeAll(buf[0..n]) catch |e| return ioFault("writing output", e);
    }
    encryptor.finish() catch |e| return ioFault("writing output", e);
    if (opts.armor) armor_writer.finish() catch |e| return ioFault("writing output", e);
    dest_writer.interface.flush() catch |e| return ioFault("writing output", e);
    return 0;
}
