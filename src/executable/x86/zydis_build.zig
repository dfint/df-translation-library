//! Builds the C-translated `zydis_c` Zig module from `zydis`, `zycore`, and `zydis_bridge.c`.

const std = @import("std");

/// Creates the `zydis_c` module with all required C sources and static-build flags.
pub fn createModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const zydis = b.dependency("zydis", .{});
    const zycore = b.dependency("zycore", .{});
    const zydis_flags = &.{
        "-DZYDIS_STATIC_BUILD",
        "-DZYCORE_STATIC_BUILD",
        "-DZYAN_NO_LIBC",
    };
    const zycore_flags = &.{
        "-DZYCORE_STATIC_BUILD",
        "-DZYAN_NO_LIBC",
    };

    const translate_zydis = b.addTranslateC(.{
        .root_source_file = b.path("src/executable/x86/zydis_bridge.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const zydis_module = translate_zydis.createModule();
    zydis_module.addIncludePath(zydis.path("include"));
    zydis_module.addIncludePath(zydis.path("src"));
    zydis_module.addIncludePath(zycore.path("include"));
    zydis_module.addIncludePath(zycore.path("src"));

    const zydis_sources = .{
        "src/MetaInfo.c",
        "src/Mnemonic.c",
        "src/Register.c",
        "src/Segment.c",
        "src/SharedData.c",
        "src/String.c",
        "src/Utils.c",
        "src/Zydis.c",
        "src/Decoder.c",
        "src/DecoderData.c",
        "src/Encoder.c",
        "src/EncoderData.c",
        "src/Disassembler.c",
        "src/Formatter.c",
        "src/FormatterBuffer.c",
        "src/FormatterATT.c",
        "src/FormatterBase.c",
        "src/FormatterIntel.c",
    };
    inline for (zydis_sources) |source| {
        zydis_module.addCSourceFile(.{ .file = zydis.path(source), .flags = zydis_flags });
    }

    const zycore_sources = .{
        "src/API/Memory.c",
        "src/API/Process.c",
        "src/API/Synchronization.c",
        "src/API/Terminal.c",
        "src/API/Thread.c",
        "src/Allocator.c",
        "src/ArgParse.c",
        "src/Bitset.c",
        "src/Format.c",
        "src/List.c",
        "src/String.c",
        "src/Vector.c",
        "src/Zycore.c",
    };
    inline for (zycore_sources) |source| {
        zydis_module.addCSourceFile(.{ .file = zycore.path(source), .flags = zycore_flags });
    }

    zydis_module.addCSourceFile(.{
        .file = b.path("src/executable/x86/zydis_bridge.c"),
        .flags = zydis_flags,
    });
    return zydis_module;
}
