#!/usr/bin/env python3
"""
Zero-dependency PNG icon generator for MaskPaste (16x16, 32x32, 48x48, 128x128).
Uses 4x supersampling anti-aliasing with Python's built-in `zlib` and `struct`.
"""
import math
import os
import struct
import zlib


def write_rgba_png(filepath: str, width: int, height: int, rgba_bytes: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        raw_rows.extend(rgba_bytes[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw_rows), level=9)
    png_data = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", compressed)
        + chunk(b"IEND", b"")
    )
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "wb") as f:
        f.write(png_data)


def inside_rounded_rect(nx: float, ny: float, x0: float, y0: float, x1: float, y1: float, r: float) -> bool:
    if nx < x0 or nx > x1 or ny < y0 or ny > y1:
        return False
    cx = min(max(nx, x0 + r), x1 - r)
    cy = min(max(ny, y0 + r), y1 - r)
    return (nx - cx) ** 2 + (ny - cy) ** 2 <= r * r


def inside_shield(nx: float, ny: float) -> bool:
    # Normalized coordinates [0, 1] x [0, 1]
    if ny < 0.18 or ny > 0.85:
        return False
    dx = abs(nx - 0.5)
    if ny <= 0.48:
        # Top roof slopes from (0.5, 0.18) out to (0.5 +/- 0.27, 0.28), then vertical to 0.48
        if ny < 0.28:
            max_dx = 0.27 * ((ny - 0.18) / 0.10)
            return dx <= max_dx
        return dx <= 0.27
    else:
        # Curved shield base from y=0.48 (width 0.27) tapering smoothly to tip at y=0.85
        t = (ny - 0.48) / (0.85 - 0.48)
        max_dx = 0.27 * math.cos(t * math.pi * 0.5) ** 0.78
        return dx <= max_dx


def sample_color(nx: float, ny: float):
    # Outer rounded square background [0.05, 0.95] with radius 0.22
    if not inside_rounded_rect(nx, ny, 0.05, 0.05, 0.95, 0.95, 0.22):
        return (0, 0, 0, 0)

    # Emerald gradient background (#10b981 -> #047857)
    t = (nx + ny) * 0.5
    bg_r = int(16 * (1 - t) + 4 * t)
    bg_g = int(185 * (1 - t) + 120 * t)
    bg_b = int(129 * (1 - t) + 87 * t)

    if inside_shield(nx, ny):
        # Dark emerald redaction mask bar inside the white shield
        if inside_rounded_rect(nx, ny, 0.35, 0.42, 0.65, 0.51, 0.045):
            # Three glowing mint dots inside the mask bar
            for dot_x in (0.42, 0.50, 0.58):
                if (nx - dot_x) ** 2 + (ny - 0.465) ** 2 <= 0.020 ** 2:
                    return (52, 211, 153, 255)
            return (6, 95, 70, 255)

        if inside_rounded_rect(nx, ny, 0.40, 0.56, 0.60, 0.62, 0.03):
            return (5, 150, 105, 215)

        # Subtle vertical shading on white shield
        sh = ny
        sr = int(255 * (1 - 0.08 * sh))
        sg = int(255 * (1 - 0.02 * sh))
        sb = int(255 * (1 - 0.05 * sh))
        return (sr, sg, sb, 255)

    return (bg_r, bg_g, bg_b, 255)


def render_icon(size: int) -> bytes:
    ss = 4  # 4x4 supersampling for crisp edges
    buf = bytearray(size * size * 4)
    idx = 0
    for y in range(size):
        for x in range(size):
            acc_r = acc_g = acc_b = acc_a = 0
            for sy in range(ss):
                ny = (y + (sy + 0.5) / ss) / size
                for sx in range(ss):
                    nx = (x + (sx + 0.5) / ss) / size
                    r, g, b, a = sample_color(nx, ny)
                    # Premultiply alpha for clean edge blending
                    acc_r += r * a
                    acc_g += g * a
                    acc_b += b * a
                    acc_a += a
            samples = ss * ss
            out_a = acc_a // samples
            if out_a > 0:
                out_r = min(255, acc_r // acc_a)
                out_g = min(255, acc_g // acc_a)
                out_b = min(255, acc_b // acc_a)
            else:
                out_r = out_g = out_b = 0
            buf[idx] = out_r
            buf[idx + 1] = out_g
            buf[idx + 2] = out_b
            buf[idx + 3] = out_a
            idx += 4
    return bytes(buf)


def main() -> None:
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    icons_dir = os.path.join(root_dir, "icons")
    for sz in (16, 32, 48, 128):
        out_path = os.path.join(icons_dir, f"icon{sz}.png")
        rgba = render_icon(sz)
        write_rgba_png(out_path, sz, sz, rgba)
        print(f"Generated {out_path} ({len(rgba)} raw bytes)")


if __name__ == "__main__":
    main()
