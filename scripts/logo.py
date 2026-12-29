#!/usr/bin/env python3
"""Writes the logo files in assets/: python3 scripts/logo.py <Logo.svg of CertVault>

The PNG files, the icon of the Windows program and logo.png (avatar on GitLab) are made from these.
"""
import re
import sys
from pathlib import Path

BLUE, SHADE, WHITE = "#4285f4", "#2879ea", "#fff"
HEIGHT = 287.73
SHIELD = (
    "M105.4,0L0,52.75v77.93c-1.09,73.13,44.54,140.27,105.4,157.05,60.84-16.78,105.4-83.92,105.4-157.05V52.75L105.4,0Z"
)


def prompt(x, y, w, h, t):
    return f"M{x},{y}h{t}l{w - t},{h / 2:g}l{t - w},{h / 2:g}h{-t}l{w - t},{-h / 2:g}Z"


def icon(small=False):
    if small:  # up to 32 pixels: larger card, thicker prompt
        x, y, w, h, r = 25, 62, 161, 122, 12
        ribbon = (104, 156, 242, 26)
        lines = prompt(42, 80, 60, 86, 30) + "M106,144h60v22h-60Z"
    else:
        x, y, w, h, r = 34, 68, 143, 112, 12
        ribbon = (108, 152, 238, 22)
        lines = prompt(53, 88, 49, 72, 22) + "M104,144h52v16h-52Z"
    # The shadow falls at 45 degrees from the two corners that the light touches last
    k = r * (1 - 0.5**0.5)
    a, b = (x + w - k, y + k), (x + k, y + h - k)
    shadow = f"M{a[0]:.2f},{a[1]:.2f}l260,260L{b[0] + 260:.2f},{b[1] + 260:.2f}L{b[0]:.2f},{b[1]:.2f}Z"
    left, right, bottom, notch = ribbon
    middle = (left + right) / 2
    card = (
        f"M{x + r},{y}h{w - 2 * r}a{r},{r},0,0,1,{r},{r}v{h - 2 * r}a{r},{r},0,0,1,{-r},{r}H{right}V{bottom}"
        f"L{middle:g},{bottom - notch}L{left},{bottom}V{y + h}H{x + r}a{r},{r},0,0,1,{-r},{-r}v{2 * r - h}"
        f"a{r},{r},0,0,1,{r},{-r}Z"
    )
    return (
        f'  <clipPath id="shield"><path d="{SHIELD}"/></clipPath>\n'
        f'  <path fill="{BLUE}" d="{SHIELD}"/>\n'
        f'  <path fill="{SHADE}" clip-path="url(#shield)" d="{shadow}"/>\n'
        f'  <path fill="{WHITE}" d="{card}"/>\n'
        f'  <path fill="{SHADE}" d="{lines}"/>\n'
    )


def svg(width, height, body, x=0):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{x} 0 {width} {height}" role="img">\n'
        f"  <title>CertVault CLI</title>\n{body}</svg>\n"
    )


out = Path(__file__).parent.parent / "assets"
out.mkdir(exist_ok=True)
side = (HEIGHT - 210.8) / 2
(out / "icon.svg").write_text(svg(HEIGHT, HEIGHT, icon(), f"{-side:.3f}"))
(out / "icon-small.svg").write_text(svg(HEIGHT, HEIGHT, icon(True), f"{-side:.3f}"))

letters = re.findall(r'class="cls-1" d="([^"]+)"', Path(sys.argv[1]).read_text())[1:]
word = "".join(f'  <path fill="{BLUE}" d="{d}"/>\n' for d in letters)
# "CLI": the C of the wordmark, L and I with its cap height and stems
word += f'  <path fill="{BLUE}" transform="translate(866.6)" d="{letters[0]}"/>\n'
word += f'  <path fill="{BLUE}" d="M1270,88.96h23.4v106.92h54.6v20.52h-78ZM1363,88.96h23.4v127.44h-23.4Z"/>\n'
(out / "logo.svg").write_text(svg(1387, HEIGHT, icon() + word))
