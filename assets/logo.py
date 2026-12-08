"""Makes logo.png and aeronix.ico from logo.svg, the one drawing of the Aeronix logo.

Run it after changing logo.svg:  python assets/logo.py
Needs Pillow, and Microsoft Edge to draw the SVG.
"""
import io
import os
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from PIL import Image, ImageFilter

HERE = Path(__file__).resolve().parent
EDGE = next(p for p in (Path(os.environ[v], "Microsoft/Edge/Application/msedge.exe") for v in ("ProgramFiles(x86)", "ProgramFiles")) if p.exists())


def draw(svg, folder, name):
    page, shot = folder / (name + ".svg"), folder / (name + ".png")
    page.write_text(svg.replace('width="512" height="512"', 'width="1024" height="1024"'), encoding="utf-8")
    subprocess.run([str(EDGE), "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={folder / 'profile'}",
                    "--default-background-color=00000000", "--window-size=1024,1024", f"--screenshot={shot}", page.as_uri()],
                   check=True, capture_output=True)
    for _ in range(50):
        if shot.exists():
            break
        time.sleep(0.1)
    time.sleep(0.5)
    with Image.open(shot) as picture:
        return picture.convert("RGBA")


svg = (HERE / "logo.svg").read_text(encoding="utf-8")
# For tiny icons: fills the square more and cuts a wider gap, so it stays readable.
tiny = (svg.replace('viewBox="29 27 460 460"', 'viewBox="38 36 442 442"')
           .replace('stroke-width="28"', 'stroke-width="46"')
           .replace("M40 366C150 258 270 372 478 228C388 420 214 318 40 366Z", "M40 370C150 244 270 358 478 224C388 446 214 340 40 370Z"))

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
    big, small = draw(svg, Path(temp), "main"), draw(tiny, Path(temp), "small")

big.resize((256, 256), Image.LANCZOS).save(HERE / "logo.png", optimize=True)

entries = []
for size in (16, 20, 24, 32, 40, 48, 64, 128, 256):
    picture = (small if size <= 32 else big).resize((size, size), Image.LANCZOS)
    if size <= 32:
        picture = picture.filter(ImageFilter.UnsharpMask(radius=0.6, percent=60, threshold=0))
    data = io.BytesIO()
    picture.save(data, "PNG", optimize=True)
    entries.append((size, data.getvalue()))

head = struct.pack("<HHH", 0, 1, len(entries))
at = 6 + 16 * len(entries)
table, body = b"", b""
for size, data in entries:
    table += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), at)
    at += len(data)
    body += data
(HERE / "aeronix.ico").write_bytes(head + table + body)
print("wrote logo.png and aeronix.ico")
