#!/usr/bin/env bash
# Build VPNOpenWRT for macOS and package it as a .dmg.
# Requirements: Xcode command line tools, Qt 6.8.3 for macOS (qmake + macdeployqt),
# curl, hdiutil, codesign. Set QT_BIN to the Qt bin directory if qmake is not on PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="$(uname -m)"                 # arm64 or x86_64
SING_BOX_VERSION="1.14.12"
BUILD_DIR="$ROOT/build-macos"
APP="$ROOT/bin/VPNOpenWRT.app"
DMG="$ROOT/dist/VPNOpenWRT-1.0.0-macos-${ARCH}.dmg"
STAGE="$BUILD_DIR/dmg-stage"

if [[ -n "${QT_BIN:-}" ]]; then
    export PATH="$QT_BIN:$PATH"
fi
export PATH="$(cd "$(dirname "$(command -v qmake)")" && pwd):$PATH"

QMAKE="$(command -v qmake)"
MACDEPLOYQT="$(dirname "$QMAKE")/macdeployqt"
if [[ ! -x "$MACDEPLOYQT" ]]; then
    MACDEPLOYQT="$(command -v macdeployqt)"
fi

case "$ARCH" in
    arm64)   SB_ARCH="darwin-arm64" ;;
    x86_64)  SB_ARCH="darwin-amd64" ;;
    *)       echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$BUILD_DIR" "$ROOT/bin" "$ROOT/dist"
rm -rf "$APP" "$STAGE"

# 1. sing-box core for macOS
CORE_SRC="${SING_BOX_BIN:-}"
if [[ -z "$CORE_SRC" ]]; then
    SB_ARCHIVE="$BUILD_DIR/sing-box-${SING_BOX_VERSION}-${SB_ARCH}.tar.gz"
    SB_URL="https://github.com/Sagernet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-${SB_ARCH}.tar.gz"
    if [[ ! -f "$SB_ARCHIVE" ]]; then
        echo "Downloading $SB_URL"
        curl -fsSL --retry 3 "$SB_URL" -o "$SB_ARCHIVE"
    fi
    rm -rf "$BUILD_DIR/sing-box-extract"
    mkdir -p "$BUILD_DIR/sing-box-extract"
    tar -xzf "$SB_ARCHIVE" -C "$BUILD_DIR/sing-box-extract"
    CORE_SRC="$(find "$BUILD_DIR/sing-box-extract" -type f -name sing-box | head -n 1)"
fi
if [[ -z "$CORE_SRC" || ! -f "$CORE_SRC" ]]; then
    echo "sing-box core binary not found" >&2
    exit 1
fi

# 2. Configure and compile the Qt application
pushd "$BUILD_DIR" >/dev/null
"$QMAKE" "$ROOT/VPNOpenWRT.pro" CONFIG+=release
# Qt 6.8's macOS mkspec still adds AGL, which was removed in the macOS 26 SDK.
sed -i '' 's/ -framework AGL//g' Makefile
make -j"$(sysctl -n hw.ncpu)"
popd >/dev/null

if [[ ! -d "$APP" ]]; then
    echo "App bundle was not created: $APP" >&2
    exit 1
fi

# 3. Embed the core where AppPaths::bundledCorePath() expects it
mkdir -p "$APP/Contents/MacOS/core"
cp "$CORE_SRC" "$APP/Contents/MacOS/core/sing-box"
chmod +x "$APP/Contents/MacOS/core/sing-box"

# 4. Deploy Qt frameworks and plugins into the bundle
"$MACDEPLOYQT" "$APP" -verbose=1

# Ad-hoc signature is required on Apple Silicon and keeps all deployed
# frameworks consistently signed (no Apple Developer ID is used here).
codesign --force --deep --sign - "$APP"

# 5. Package a drag-to-Applications DMG
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "VPNOpenWRT" -srcfolder "$STAGE" -ov -format UDZO "$DMG"

echo "DMG: $DMG"
echo "Size: $(stat -f%z "$DMG") bytes"
echo "SHA-256: $(shasum -a 256 "$DMG" | awk '{print $1}')"
