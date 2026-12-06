#!/usr/bin/env bash
# Build BlueVein release binaries for macOS on a Linux host.
#
# Uses cargo-zigbuild (zig cc as the linker) and needs no Apple SDK.
# Produces in dist/ at the repository root:
#   bluevein-x86_64-apple-darwin   macOS 10.13+, ad-hoc signed
#   bluevein-aarch64-apple-darwin  macOS 11.0+, ad-hoc signed by zig's linker
#   bluevein-universal2-signed     both slices, ad-hoc signed
#   SHA256SUMS
#
# Usage (from anywhere; paths are resolved from this script):
#   tools/build-macos.sh              # build, sign, checksum
#   tools/build-macos.sh --no-build   # reuse existing target/ binaries
#
# Environment overrides:
#   ZIG_DIR    directory containing the zig binary (default: ~/vms/bluevein-macos/tools/zig)
#   CARGO_BIN  directory containing cargo-zigbuild (default: ~/.local/share/cargo/bin)
#   RCODESIGN  path to the rcodesign binary (default: ~/vms/bluevein-macos/notes/tools/rcodesign,
#              then rcodesign from PATH). Without it, binaries are not ad-hoc signed.
#
# Ad-hoc signatures cannot be validated off-macOS (rcodesign verify is buggy for ad-hoc);
# verify on the target Mac with: codesign -dv --verbose=4 <bin> && codesign -v <bin>
set -euo pipefail

WT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$WT_ROOT"

DIST="$WT_ROOT/dist"
NO_BUILD=0

for arg in "$@"; do
    case "$arg" in
        --no-build) NO_BUILD=1 ;;
        -h|--help)
            sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "build-macos.sh: unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

ZIG_DIR="${ZIG_DIR:-$HOME/vms/bluevein-macos/tools/zig}"
CARGO_BIN="${CARGO_BIN:-$HOME/.local/share/cargo/bin}"
export PATH="$CARGO_BIN:$ZIG_DIR:$PATH"
export CARGO_HOME="${CARGO_HOME:-$HOME/.local/share/cargo}"

command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found in PATH" >&2; exit 1; }
command -v zig >/dev/null 2>&1 || { echo "error: zig not found; set ZIG_DIR" >&2; exit 1; }
if ! cargo zigbuild --help >/dev/null 2>&1; then
    echo "error: cargo-zigbuild not found; install it with 'cargo install cargo-zigbuild --locked'" >&2
    exit 1
fi

RCODESIGN="${RCODESIGN:-$HOME/vms/bluevein-macos/notes/tools/rcodesign}"
if [ ! -x "$RCODESIGN" ]; then
    if command -v rcodesign >/dev/null 2>&1; then
        RCODESIGN="$(command -v rcodesign)"
    else
        RCODESIGN=""
    fi
fi

X86_BIN="target/x86_64-apple-darwin/release/bluevein"
ARM_BIN="target/aarch64-apple-darwin/release/bluevein"
U2_BIN="target/universal2-apple-darwin/release/bluevein"

if [ "$NO_BUILD" -eq 0 ]; then
    echo "==> building x86_64-apple-darwin (macOS 10.13+)"
    MACOSX_DEPLOYMENT_TARGET=10.13 cargo zigbuild --release --target x86_64-apple-darwin

    echo "==> building aarch64-apple-darwin (macOS 11.0+)"
    MACOSX_DEPLOYMENT_TARGET=11.0 cargo zigbuild --release --target aarch64-apple-darwin
fi

for bin in "$X86_BIN" "$ARM_BIN"; do
    [ -f "$bin" ] || { echo "error: $bin missing; run without --no-build" >&2; exit 1; }
done

mkdir -p "$DIST"

# x86_64: zig leaves Intel binaries unsigned, sign them ad-hoc (also required in spirit under Rosetta).
if [ -n "$RCODESIGN" ]; then
    echo "==> ad-hoc signing x86_64 slice"
    "$RCODESIGN" sign "$X86_BIN" "$DIST/bluevein-x86_64-apple-darwin"
else
    echo "==> rcodesign not found: copying x86_64 binary unsigned" >&2
    install -m 0755 "$X86_BIN" "$DIST/bluevein-x86_64-apple-darwin"
fi

# arm64: zig already emits an ad-hoc LC_CODE_SIGNATURE for aarch64-macos; copying keeps it valid.
echo "==> copying aarch64 binary (ad-hoc signed by zig)"
install -m 0755 "$ARM_BIN" "$DIST/bluevein-aarch64-apple-darwin"

if [ -n "$RCODESIGN" ]; then
    echo "==> creating universal2 (x86_64 minos 10.13 + arm64 minos 11.0)"
    "$RCODESIGN" macho-universal-create \
        --output "$DIST/bluevein-universal2-unsigned" \
        "$DIST/bluevein-x86_64-apple-darwin" \
        "$DIST/bluevein-aarch64-apple-darwin"
    echo "==> ad-hoc signing universal2"
    "$RCODESIGN" sign --binary-identifier bluevein \
        "$DIST/bluevein-universal2-unsigned" "$DIST/bluevein-universal2-signed"
    rm -f "$DIST/bluevein-universal2-unsigned"
else
    # No rcodesign: cargo-zigbuild can still merge both slices, but with one
    # deployment target (11.0) for both architectures.
    if [ "$NO_BUILD" -eq 0 ]; then
        echo "==> rcodesign not found: building universal2 via cargo-zigbuild (both slices 11.0)" >&2
        MACOSX_DEPLOYMENT_TARGET=11.0 cargo zigbuild --release --target universal2-apple-darwin
    fi
    [ -f "$U2_BIN" ] || { echo "error: $U2_BIN missing; run without --no-build" >&2; exit 1; }
    echo "==> rcodesign not found: copying universal2 binary unsigned" >&2
    install -m 0755 "$U2_BIN" "$DIST/bluevein-universal2-signed"
fi

chmod 0755 "$DIST"/bluevein-*

( cd "$DIST" && sha256sum bluevein-* > SHA256SUMS )

echo
echo "==> artifacts in $DIST"
ls -l "$DIST"/bluevein-* "$DIST/SHA256SUMS"
echo
cat "$DIST/SHA256SUMS"
echo
echo "Note: ad-hoc signing can only be validated on macOS:"
echo "  codesign -dv --verbose=4 <bin> && codesign -v <bin>"
