"""
Run this once to generate the extension icons.
Usage:  python make_icons.py
(Run from the project root folder: Phishing Detection Project)
"""
import struct
import zlib
import os

def make_png(size):
    w = h = size
    rows = []
    for y in range(h):
        row = b'\x00'  # filter: none
        for x in range(w):
            cx = abs(x - w // 2)
            cy = abs(y - h // 2)
            # Red shield shape
            if cx < w * 0.38 and cy < h * 0.44:
                row += b'\xdc\x26\x26\xff'   # red
            elif cx < w * 0.48 and cy < h * 0.5:
                row += b'\x99\x1b\x1b\xff'   # dark red border
            else:
                row += b'\x00\x00\x00\x00'   # transparent
        rows.append(row)
    raw = b''.join(rows)

    def chunk(tag, data):
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', crc)

    ihdr_data = struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0)  # RGBA
    idat_data = zlib.compress(raw, 9)

    return (
        b'\x89PNG\r\n\x1a\n'
        + chunk(b'IHDR', ihdr_data)
        + chunk(b'IDAT', idat_data)
        + chunk(b'IEND', b'')
    )

icon_dir = os.path.join('extension', 'icons')
os.makedirs(icon_dir, exist_ok=True)

for size in [16, 48, 128]:
    out = os.path.join(icon_dir, f'icon{size}.png')
    with open(out, 'wb') as f:
        f.write(make_png(size))
    print(f'Created: {out}')

print('Done! Icons are ready in extension/icons/')
