#!/usr/bin/env bash
# Smoke test for the macOS build: state location, Keychain, single instance,
# and privileged sing-box core start/stop without restarting the app.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE="$(find "$ROOT/build-macos/sing-box-extract" -type f -name sing-box | head -n 1)"
if [[ -z "$CORE" ]]; then
    echo "sing-box core not found; run tools/build_macos.sh first" >&2
    exit 1
fi
mkdir -p "$ROOT/build-macos/smoke"
cd "$ROOT/build-macos/smoke"
qmake "$ROOT/tests/macos_smoke/macos_smoke.pro"
sed -i '' 's/ -framework AGL//g' Makefile
make -j"$(sysctl -n hw.ncpu)"
APP_BIN="$ROOT/bin/VPNOpenWRT.app/Contents/MacOS/VPNOpenWRT"
TIMEOUT=""
if command -v gtimeout >/dev/null 2>&1; then
    TIMEOUT="gtimeout 120"
fi
if [[ -x "$APP_BIN" ]]; then
    $TIMEOUT ./macos_smoke "$CORE" "$APP_BIN"
else
    $TIMEOUT ./macos_smoke "$CORE"
fi
