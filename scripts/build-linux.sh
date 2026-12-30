#!/bin/bash
# Blood emits GNU Linux IR and native C shims. Use Zig's matching glibc
# headers for the shims and link the exact static archives Blood verified.
set -eu

if [[ -n ${TRIAGE_LINUX_ARCH:-} && ( $1 == -c || $1 == -o ) ]]; then
  if [[ $1 == -c && $2 != -std=c11 ]]; then
    exec "$TRIAGE_CLANG" "$@"
  fi
  args=()
  for arg; do
    case "$arg" in
      --target=*|-march=*) ;; # Zig selects the architecture by target.
      *) args+=("$arg") ;;
    esac
  done
  if [[ $1 == -o ]]; then
    args+=("-L$TRIAGE_AWSLC/lib" -lanomaly_awslc_ssl -lanomaly_awslc_crypto -lanomaly_argon2 -lpthread -ldl -s)
  fi
  exec zig cc -target "$TRIAGE_LINUX_ARCH-linux-gnu" -O2 "${args[@]}"
fi

cd "$(dirname "$0")/.."
case "${1:-}" in
  aarch64) sha=8d3902b923943a9a4cf76be7bf098371cb8715a414f749769859d94f01a56699 ;;
  x86_64) sha=eca8d3abe9fdde789e2a13c6585b7289cbd0a63378c9756216a3efc41cf80597 ;;
  *) echo "usage: $0 aarch64|x86_64" >&2; exit 2 ;;
esac
export TRIAGE_LINUX_ARCH=$1
TRIAGE_CLANG=$(command -v "${BLOOD_CC:-clang}")
export TRIAGE_CLANG
command -v zig >/dev/null || { echo "Zig is required for the Linux link" >&2; exit 1; }
mkdir -p build
work=$(mktemp -d build/linux.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
"${BLOOD:-.local/toolchain/blood}" --db "$PWD/$work/db" build triage.main --target "$1-unknown-linux-gnu" --emit ir -o "$work/ir"
export TRIAGE_AWSLC="${BLOOD_PKG_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/blood/v1/pkgs}/native/$sha"
test "$(cat "$TRIAGE_AWSLC/.archive-sha256")" = "$sha"
CC="$PWD/scripts/build-linux.sh" JOBS="${JOBS:-4}" sh "$work/ir/bootstrap.sh"
test -x "$work/ir/blood0"
mv -f "$work/ir/blood0" "build/blood-triage-linux-$1"
