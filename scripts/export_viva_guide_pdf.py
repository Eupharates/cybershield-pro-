from __future__ import annotations

from pathlib import Path
from typing import Iterable

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "internship-viva-complete-guide.md"
OUTPUT = ROOT / "internship-viva-complete-guide.pdf"

PAGE_W = 1654
PAGE_H = 2339
MARGIN_X = 120
MARGIN_Y = 110
LINE_GAP = 10


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    normal = [
        "C:/Windows/Fonts/Calibri.ttf",
        "C:/Windows/Fonts/Arial.ttf",
        "C:/Windows/Fonts/SegoeUI.ttf",
    ]
    bolds = [
        "C:/Windows/Fonts/calibrib.ttf",
        "C:/Windows/Fonts/Arialbd.ttf",
        "C:/Windows/Fonts/SegoeUIBold.ttf",
    ]
    for path in (bolds if bold else normal):
        p = Path(path)
        if p.exists():
            return ImageFont.truetype(str(p), size=size)
    return ImageFont.load_default()


FONT_H1 = load_font(34, bold=True)
FONT_H2 = load_font(26, bold=True)
FONT_H3 = load_font(22, bold=True)
FONT_BODY = load_font(20)
FONT_BOLD = load_font(20, bold=True)


def wrap_text(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont, max_width: int) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        probe = f"{current} {word}"
        if draw.textlength(probe, font=font) <= max_width:
            current = probe
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def new_page() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (PAGE_W, PAGE_H), "white")
    draw = ImageDraw.Draw(img)
    return img, draw


def line_height(font: ImageFont.ImageFont) -> int:
    bbox = font.getbbox("Ag")
    return bbox[3] - bbox[1]


def render_markdown(lines: Iterable[str]) -> list[Image.Image]:
    pages: list[Image.Image] = []
    page, draw = new_page()
    y = MARGIN_Y
    max_width = PAGE_W - 2 * MARGIN_X

    def ensure_space(required: int) -> None:
        nonlocal page, draw, y
        if y + required <= PAGE_H - MARGIN_Y:
            return
        pages.append(page)
        page, draw = new_page()
        y = MARGIN_Y

    for raw in lines:
        line = raw.rstrip()
        if not line:
            y += 12
            continue

        if line.startswith("# "):
            font = FONT_H1
            text = line[2:].strip()
            wrapped = wrap_text(draw, text, font, max_width)
            needed = len(wrapped) * (line_height(font) + 8) + 18
            ensure_space(needed)
            for piece in wrapped:
                draw.text((MARGIN_X, y), piece, fill=(24, 35, 58), font=font)
                y += line_height(font) + 8
            y += 10
            continue

        if line.startswith("## "):
            font = FONT_H2
            text = line[3:].strip()
            wrapped = wrap_text(draw, text, font, max_width)
            needed = len(wrapped) * (line_height(font) + 6) + 12
            ensure_space(needed)
            for piece in wrapped:
                draw.text((MARGIN_X, y), piece, fill=(31, 80, 122), font=font)
                y += line_height(font) + 6
            y += 6
            continue

        if line.startswith("### "):
            font = FONT_H3
            text = line[4:].strip()
            wrapped = wrap_text(draw, text, font, max_width)
            needed = len(wrapped) * (line_height(font) + 4) + 8
            ensure_space(needed)
            for piece in wrapped:
                draw.text((MARGIN_X, y), piece, fill=(72, 58, 44), font=font)
                y += line_height(font) + 4
            y += 4
            continue

        if line.startswith("- "):
            font = FONT_BODY
            text = line[2:].strip()
            wrapped = wrap_text(draw, text, font, max_width - 48)
            needed = len(wrapped) * (line_height(font) + LINE_GAP) + 6
            ensure_space(needed)
            for idx, piece in enumerate(wrapped):
                prefix = "• " if idx == 0 else "  "
                draw.text((MARGIN_X, y), prefix, fill=(44, 44, 44), font=FONT_BOLD)
                draw.text((MARGIN_X + 30, y), piece, fill=(35, 35, 35), font=font)
                y += line_height(font) + LINE_GAP
            continue

        if line[:2].isdigit() and ". " in line[:4]:
            font = FONT_BODY
            marker, text = line.split(". ", 1)
            wrapped = wrap_text(draw, text, font, max_width - 56)
            needed = len(wrapped) * (line_height(font) + LINE_GAP) + 6
            ensure_space(needed)
            for idx, piece in enumerate(wrapped):
                prefix = f"{marker}. " if idx == 0 else "   "
                draw.text((MARGIN_X, y), prefix, fill=(44, 44, 44), font=FONT_BOLD)
                draw.text((MARGIN_X + 38, y), piece, fill=(35, 35, 35), font=font)
                y += line_height(font) + LINE_GAP
            continue

        font = FONT_BODY
        wrapped = wrap_text(draw, line, font, max_width)
        needed = len(wrapped) * (line_height(font) + LINE_GAP) + 4
        ensure_space(needed)
        for piece in wrapped:
            draw.text((MARGIN_X, y), piece, fill=(30, 30, 30), font=font)
            y += line_height(font) + LINE_GAP

    pages.append(page)
    return pages


def main() -> None:
    text = SOURCE.read_text(encoding="utf-8").splitlines()
    pages = render_markdown(text)
    rgb_pages = [page.convert("RGB") for page in pages]
    first, rest = rgb_pages[0], rgb_pages[1:]
    first.save(OUTPUT, save_all=True, append_images=rest, resolution=150.0)
    print(f"Saved PDF: {OUTPUT}")


if __name__ == "__main__":
    main()
