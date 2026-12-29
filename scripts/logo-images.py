#!/usr/bin/env python3
"""Makes the images from the files that scripts/logo.py wrote; needs Pillow and Playwright with Chromium.

  logo.png           avatar of the project on GitLab
  assets/social.png  preview of links to the repository on GitHub (Settings > General > Social preview)
  assets/cvcli.ico   icon of the Windows program
  assets/cvcli.res   the same as a resource, linked by build.rs
"""
import io
import struct
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent.parent
assets = root / "assets"

SOCIAL = """<style>
body { margin: 0; width: 1280px; height: 640px; background: #0d1117; display: flex; flex-direction: column;
  align-items: center; justify-content: center; gap: 44px; font: 34px Inter, 'Noto Sans', 'DejaVu Sans', sans-serif; color: #b6c2d2 }
svg { height: 210px }
code { font: 28px 'DejaVu Sans Mono', monospace; color: #e6edf3; background: #161b22; border: 1px solid #30363d;
  border-radius: 12px; padding: 20px 32px }
b { color: #4285f4 }
</style>""" + (assets / "logo.svg").read_text() + """
<div>Terminal UI and command line for CertVault</div>
<code><b>&#10095;</b> cvcli cert ensure app.example.com</code>"""

with sync_playwright() as p:
    page = p.chromium.launch().new_page()

    def shoot(html, width, height):
        page.set_viewport_size({"width": width, "height": height})
        page.set_content(html)
        return Image.open(io.BytesIO(page.screenshot(omit_background=True))).convert("RGBA")

    def icon(size):
        name = "icon-small.svg" if size <= 32 else "icon.svg"
        style = f"<style>body {{ margin: 0 }} svg {{ display: block; width: {size}px; height: {size}px }}</style>"
        return shoot(style + (assets / name).read_text(), size, size)

    icon(512).save(root / "logo.png", optimize=True)
    shoot(SOCIAL, 1280, 640).convert("RGB").save(assets / "social.png", optimize=True)
    icons = [icon(s) for s in (16, 20, 24, 32, 40, 48, 64, 256)]


def data(image):
    size = image.width
    if size == 256:
        out = io.BytesIO()
        image.save(out, "PNG", optimize=True)
        return out.getvalue()
    # A bitmap, bottom row first, and an empty mask because the alpha channel is used
    pixels = image.transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes("raw", "BGRA")
    mask = bytes((size + 31) // 32 * 4 * size)
    return struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, len(pixels) + len(mask), 0, 0, 0, 0) + pixels + mask


def resource(kind, name, body, flags):
    head = struct.pack("<HHHHIHHII", 0xFFFF, kind, 0xFFFF, name, 0, flags, 0x409 if kind else 0, 0, 0)
    return struct.pack("<II", len(body), 32) + head + body + bytes(-len(body) % 4)


images = [data(i) for i in icons]
sizes = [struct.pack("<BBBBHHI", i.width % 256, i.width % 256, 0, 0, 1, 32, len(d)) for i, d in zip(icons, images)]
count = struct.pack("<HHH", 0, 1, len(images))

offset = 6 + 16 * len(images)
entries = b""
for size, body in zip(sizes, images):
    entries += size + struct.pack("<I", offset)
    offset += len(body)
(assets / "cvcli.ico").write_bytes(count + entries + b"".join(images))

res = resource(0, 0, b"", 0)
for n, body in enumerate(images, 1):
    res += resource(3, n, body, 0x1010)
group = count + b"".join(size + struct.pack("<H", n) for n, size in enumerate(sizes, 1))
(assets / "cvcli.res").write_bytes(res + resource(14, 1, group, 0x1030))
