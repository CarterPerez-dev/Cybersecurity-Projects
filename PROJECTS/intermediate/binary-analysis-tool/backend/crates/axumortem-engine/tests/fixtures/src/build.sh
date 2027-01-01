#!/usr/bin/env bash
# =============================================================================
# AngelaMos | 2026
# build.sh
# =============================================================================
# Rebuilds every fixture next to this directory but hello_elf and its
# stripped copy, which are plain GCC output.
# Needs clang and upx on PATH; LLD comes with the Rust toolchain.

set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(dirname "$SRC")"
HOST="$(rustc -vV | sed -n 's/^host: //p')"
LLD="$(rustc --print sysroot)/lib/rustlib/$HOST/bin/rust-lld"
OBJ="$(mktemp -d)"
trap 'rm -r "$OBJ"' EXIT

CFLAGS=(-Oz -ffreestanding -fno-stack-protector -c)
PLAIN_C=("-D__declspec(attribute)=")

clang -target x86_64-apple-macos11 "${CFLAGS[@]}" "$SRC/macho_imports.c" -o "$OUT/macho_object"
clang -target x86_64-apple-macos11 "${CFLAGS[@]}" "${PLAIN_C[@]}" "$SRC/exports.c" -o "$OBJ/exports.o"

link_macho() {
  local output="$1" version="$2"
  shift 2
  "$LLD" -flavor darwin -arch x86_64 -platform_version macos "$version" "$version" \
    -no_uuid -o "$OUT/$output" "$@" "$SRC/libSystem.tbd"
}

link_macho macho_dyld_info 11.0 -no_fixup_chains -e _main "$OUT/macho_object"
link_macho macho_chained_fixups 13.0 -fixup_chains -e _main "$OUT/macho_object"
link_macho libexports.dylib 13.0 -dylib -install_name @rpath/libexports.dylib "$OBJ/exports.o"

link_dll() {
  local output="$1" source="$2"
  shift 2
  clang -target x86_64-pc-windows-msvc "${CFLAGS[@]}" "$@" "$SRC/$source" -o "$OBJ/$output.obj"
  "$LLD" -flavor link /dll /entry:DllMain /nodefaultlib /subsystem:windows \
    /timestamp:0x60000000 /noimplib "$OBJ/$output.obj" "/out:$OUT/$output"
}

link_dll exports.dll exports.c
link_dll tls_out_of_range.dll tls_out_of_range.c
link_dll tls_callbacks.dll tls_callbacks.c -DWITH_CALLBACKS
link_dll tls_no_callbacks.dll tls_callbacks.c

link_elf() {
  local output="$1" target="$2" source="$3"
  shift 3
  clang -target "$target" -fPIC "${CFLAGS[@]}" "${PLAIN_C[@]}" "$SRC/$source" -o "$OBJ/$output.o"
  "$LLD" -flavor gnu "$@" -o "$OUT/$output" "$OBJ/$output.o"
}

link_elf libexports.so x86_64-linux-gnu exports.c -shared
link_elf elf_high_addresses x86_64-linux-gnu exports.c -shared -e add_numbers \
  --image-base=0xffffffff81000000
link_elf elf_static_pie x86_64-linux-gnu elf_start.c -pie --no-dynamic-linker -z now
link_elf elf_i386_no_stack_header i386-linux-gnu elf_start.c -z nognustack
link_elf elf_arm_no_stack_header armv7-linux-gnueabi elf_start.c -z nognustack

upx -q --force-overwrite -o "$OUT/hello_elf_upx" "$OUT/hello_elf"
