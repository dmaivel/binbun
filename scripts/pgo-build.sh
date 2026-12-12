#!/bin/bash
# pgo-build.sh [TRAINING...]: a profile-guided release build of the
# `binbun` command, at target/pgo/release/binbun.
#
# Builds an instrumented binbun (target/pgo-generate), decompiles each
# training file with it in both views (default: the executables in
# tests/fixtures), merges the profiles and builds again with them. The
# C is the same as a plain release build's; only the time changes.
#
# Needs llvm-profdata of the LLVM rustc uses (`rustup component add
# llvm-tools`, or one on PATH; LLVM_PROFDATA overrides). CARGO overrides
# the cargo command (a wrapper that takes a build lock, say).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
cargo=${CARGO:-cargo}
profdata=${LLVM_PROFDATA:-}
if [ -z "$profdata" ]; then
  for candidate in "$(rustc --print sysroot)"/lib/rustlib/*/bin/llvm-profdata; do
    [ -x "$candidate" ] && profdata=$candidate
  done
fi
profdata=${profdata:-llvm-profdata}
training=("$@")
if [ ${#training[@]} -eq 0 ]; then
  mapfile -t training < <(find tests/fixtures -maxdepth 1 -type f \
    \( -name '*.elf' -o -name '*.exe' -o -name '*.macho' \) | sort)
fi
profiles=$root/target/pgo-profiles
rm -rf "$profiles"
mkdir -p "$profiles"

RUSTFLAGS="-Cprofile-generate=$profiles" CARGO_TARGET_DIR=target/pgo-generate \
  $cargo build --release -p binbun-cli
for file in "${training[@]}"; do
  for view in exact reading; do
    target/pgo-generate/release/binbun decompile "$file" --view "$view" >/dev/null 2>&1 || true
  done
done
"$profdata" merge -o "$profiles/merged.profdata" "$profiles"
RUSTFLAGS="-Cprofile-use=$profiles/merged.profdata" CARGO_TARGET_DIR=target/pgo \
  $cargo build --release -p binbun-cli
echo "target/pgo/release/binbun"
