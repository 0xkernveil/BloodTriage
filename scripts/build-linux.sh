#!/bin/sh
# Cross-compile the pinned compiler's Linux IR with Clang and Zig's bundled musl.
set -eu

# Blood's generated bootstrap uses CC for both .ll -> .o and final linking.
if [ "${1:-}" = "-c" ] && [ -n "${TRIAGE_LINUX_ARCH:-}" ]; then
  exec "$TRIAGE_CLANG" "$@"
fi
if [ "${1:-}" = "-o" ] && [ -n "${TRIAGE_LINUX_ARCH:-}" ]; then
  exec zig cc -target "$TRIAGE_LINUX_ARCH-linux-musl" -O3 -static -s "$@"
fi

cd "$(dirname "$0")/.."
case "${1:-}" in
  aarch64|x86_64) TRIAGE_LINUX_ARCH=$1 ;;
  *) echo "usage: $0 aarch64|x86_64" >&2; exit 2 ;;
esac
export TRIAGE_LINUX_ARCH
export TRIAGE_CLANG="$(command -v "${BLOOD_CC:-clang}")"
test -x "$TRIAGE_CLANG" || { echo "Set BLOOD_CC to a Clang executable" >&2; exit 1; }
command -v zig >/dev/null || { echo "Zig is required for the Linux static link" >&2; exit 1; }
mkdir -p build
work=$(mktemp -d build/linux.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
"${BLOOD:-.local/toolchain/blood}" --db "$PWD/$work/db" build triage.main --target "$1-unknown-linux-musl" --emit ir -o "$work/ir"
CC="$PWD/scripts/build-linux.sh" JOBS="${JOBS:-4}" sh "$work/ir/bootstrap.sh"
test -x "$work/ir/blood0"
mv -f "$work/ir/blood0" "build/blood-triage-linux-$1"
