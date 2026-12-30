#!/usr/bin/env python3
"""Convert packaging/sfx/app.ico (PNG-compressed ICO) to a macOS .icns bundle."""

import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ICO = ROOT / "packaging" / "sfx" / "app.ico"
ICNS = ROOT / "packaging" / "macos" / "VPNOpenWRT.icns"

# ICNS OSType -> PNG pixel size (PNG payload, supported since macOS 10.7)
ICNS_TYPES = {
    b"ic11": 64,   # 32x32 @2x
    b"ic12": 128,  # 64x64 @2x
    b"ic07": 128,  # 128x128
    b"ic08": 256,  # 256x256
}

def read_ico_pngs(path: Path) -> dict[int, bytes]:
    data = path.read_bytes()
    count = struct.unpack_from("<H", data, 4)[0]
    images: dict[int, bytes] = {}
    for i in range(count):
        w, h, colors, reserved, planes, bpp, size, offset = struct.unpack_from(
            "<BBBBHHII", data, 6 + i * 16
        )
        width, height = w or 256, h or 256
        payload = data[offset : offset + size]
        if width == height and payload.startswith(b"\x89PNG\r\n\x1a\n"):
            images[width] = payload
    return images

def main() -> None:
    images = read_ico_pngs(ICO)
    entries = []
    for ostype, size in ICNS_TYPES.items():
        png = images.get(size)
        if png is None:
            continue
        entries.append(ostype + struct.pack(">I", 8 + len(png)) + png)
    if not entries:
        raise SystemExit("No PNG entries found in app.ico")
    body = b"".join(entries)
    ICNS.parent.mkdir(parents=True, exist_ok=True)
    ICNS.write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + body)
    print(f"Wrote {ICNS} ({ICNS.stat().st_size} bytes, {len(entries)} PNG entries)")

if __name__ == "__main__":
    main()
