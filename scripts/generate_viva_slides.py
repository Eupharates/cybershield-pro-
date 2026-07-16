from __future__ import annotations

from pathlib import Path
from typing import Iterable

from PIL import Image, ImageDraw, ImageFilter, ImageFont


ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
OUTPUT = ASSETS / "viva-slides"
MINI_SCREENSHOTS = [
    Path(r"C:\Users\user\OneDrive\Pictures\Screenshots\Screenshot 2026-04-04 230641.png"),
    Path(r"C:\Users\user\OneDrive\Pictures\Screenshots\Screenshot 2026-04-04 230721.png"),
    Path(r"C:\Users\user\OneDrive\Pictures\Screenshots\Screenshot 2026-04-04 230742.png"),
    Path(r"C:\Users\user\OneDrive\Pictures\Screenshots\Screenshot 2026-04-04 230809.png"),
    Path(r"C:\Users\user\OneDrive\Pictures\Screenshots\Screenshot 2026-04-04 230821.png"),
]
WIDTH = 1920
HEIGHT = 1080

BG_TOP = (5, 10, 24)
BG_BOTTOM = (10, 32, 51)
PANEL = (12, 21, 40, 215)
TEXT = (238, 247, 255)
MUTED = (168, 198, 219)
ACCENT_A = (31, 208, 255)
ACCENT_B = (103, 255, 176)
ACCENT_C = (255, 91, 196)
WARN = (255, 180, 65)
LINE = (74, 114, 149, 160)


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    font_candidates = [
        "C:/Windows/Fonts/SegoeUI.ttf",
        "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/Arial.ttf",
    ]
    bold_candidates = [
        "C:/Windows/Fonts/SegoeUIBold.ttf",
        "C:/Windows/Fonts/segoeuib.ttf",
        "C:/Windows/Fonts/Arialbd.ttf",
    ]
    candidates = bold_candidates if bold else font_candidates
    for path in candidates:
        file = Path(path)
        if file.exists():
            return ImageFont.truetype(str(file), size=size)
    return ImageFont.load_default()


FONT_H1 = load_font(66, bold=True)
FONT_H2 = load_font(42, bold=True)
FONT_H3 = load_font(28, bold=True)
FONT_BODY = load_font(25)
FONT_SMALL = load_font(20)
FONT_CODE = load_font(20)


def ensure_output() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)


def lerp(a: int, b: int, t: float) -> int:
    return int(a + (b - a) * t)


def make_background() -> Image.Image:
    img = Image.new("RGBA", (WIDTH, HEIGHT), BG_TOP)
    px = img.load()
    for y in range(HEIGHT):
        t = y / (HEIGHT - 1)
        row = (
            lerp(BG_TOP[0], BG_BOTTOM[0], t),
            lerp(BG_TOP[1], BG_BOTTOM[1], t),
            lerp(BG_TOP[2], BG_BOTTOM[2], t),
            255,
        )
        for x in range(WIDTH):
            px[x, y] = row

    glow = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse((-140, -120, 760, 660), fill=(*ACCENT_A, 70))
    gdraw.ellipse((1220, 80, 1960, 760), fill=(*ACCENT_B, 55))
    gdraw.ellipse((1080, 720, 1880, 1300), fill=(*ACCENT_C, 35))
    glow = glow.filter(ImageFilter.GaussianBlur(85))
    img.alpha_composite(glow)

    grid = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    g = ImageDraw.Draw(grid)
    for x in range(120, WIDTH, 120):
        g.line((x, 0, x, HEIGHT), fill=(60, 93, 120, 35), width=1)
    for y in range(90, HEIGHT, 90):
        g.line((0, y, WIDTH, y), fill=(60, 93, 120, 25), width=1)
    img.alpha_composite(grid)
    return img


def rounded_panel(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], fill=PANEL, outline=LINE, radius: int = 28) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=2)


def add_header(draw: ImageDraw.ImageDraw, title: str, subtitle: str | None = None) -> None:
    draw.text((90, 68), title, font=FONT_H1, fill=TEXT)
    draw.line((90, 152, 500, 152), fill=ACCENT_A, width=5)
    if subtitle:
        draw.text((90, 175), subtitle, font=FONT_BODY, fill=MUTED)


def bullet_block(draw: ImageDraw.ImageDraw, bullets: Iterable[str], x: int, y: int, width: int, color=TEXT, gap: int = 19) -> int:
    for item in bullets:
        lines = wrap_text(item, FONT_BODY, width - 45)
        draw.ellipse((x, y + 12, x + 12, y + 24), fill=ACCENT_B)
        line_y = y
        for idx, line in enumerate(lines):
            draw.text((x + 26, line_y), line, font=FONT_BODY, fill=color)
            line_y += 34
        y = line_y + gap
    return y


def wrap_text(text: str, font: ImageFont.ImageFont, max_width: int) -> list[str]:
    dummy = ImageDraw.Draw(Image.new("RGB", (10, 10)))
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        probe = f"{current} {word}"
        if dummy.textlength(probe, font=font) <= max_width:
            current = probe
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def paste_centered(base: Image.Image, asset: Image.Image, box: tuple[int, int, int, int]) -> None:
    target_w = box[2] - box[0]
    target_h = box[3] - box[1]
    copy = asset.copy().convert("RGBA")
    copy.thumbnail((target_w, target_h))
    x = box[0] + (target_w - copy.width) // 2
    y = box[1] + (target_h - copy.height) // 2
    base.alpha_composite(copy, (x, y))


def screenshot_panel(base: Image.Image, box: tuple[int, int, int, int], image_path: Path, caption: str, accent: tuple[int, int, int]) -> None:
    draw = ImageDraw.Draw(base)
    x1, y1, x2, y2 = box
    rounded_panel(draw, box, fill=(11, 20, 38, 228), outline=(*accent, 150), radius=26)
    inner = (x1 + 18, y1 + 18, x2 - 18, y2 - 58)
    img = Image.open(image_path).convert("RGBA")
    paste_centered(base, img, inner)
    draw.text((x1 + 22, y2 - 40), caption, font=FONT_SMALL, fill=MUTED)


def metric_card(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, title: str, value: str, accent: tuple[int, int, int]) -> None:
    rounded_panel(draw, (x, y, x + w, y + h), fill=(14, 25, 46, 210), outline=(*accent, 150), radius=24)
    draw.text((x + 24, y + 22), title, font=FONT_SMALL, fill=MUTED)
    draw.text((x + 24, y + 58), value, font=FONT_H2, fill=accent)


def draw_chip(draw: ImageDraw.ImageDraw, x: int, y: int, text: str, accent: tuple[int, int, int]) -> int:
    w = int(ImageDraw.Draw(Image.new("RGB", (10, 10))).textlength(text, font=FONT_SMALL)) + 36
    draw.rounded_rectangle((x, y, x + w, y + 42), radius=18, fill=(15, 24, 44, 235), outline=(*accent, 150), width=2)
    draw.text((x + 18, y + 9), text, font=FONT_SMALL, fill=(242, 248, 255))
    return w


def code_panel(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, title: str, lines: list[str], accent: tuple[int, int, int]) -> None:
    rounded_panel(draw, (x, y, x + w, y + h), fill=(10, 19, 36, 230), outline=(*accent, 150), radius=26)
    if title:
        draw.rounded_rectangle((x + 18, y + 18, x + w - 18, y + 62), radius=16, fill=(18, 31, 55, 240), outline=(80, 108, 145, 100), width=1)
        draw.text((x + 34, y + 28), title, font=FONT_H3, fill=accent)
        line_y = y + 88
    else:
        line_y = y + 34
    for line in lines:
      draw.text((x + 28, line_y), line, font=FONT_CODE, fill=(222, 234, 247))
      line_y += 30


def mini_card(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, title: str, body: list[str], accent: tuple[int, int, int]) -> None:
    rounded_panel(draw, (x, y, x + w, y + h), fill=(248, 243, 237, 235), outline=(226, 209, 190, 180), radius=26)
    draw.text((x + 26, y + 22), title, font=FONT_SMALL, fill=(175, 119, 78))
    line_y = y + 62
    for line in body:
        for wrapped in wrap_text(line, FONT_BODY, w - 52):
            draw.text((x + 26, line_y), wrapped, font=FONT_BODY, fill=(78, 62, 55))
            line_y += 34
        line_y += 10


def progress_bar(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, value: float, label: str, number: str) -> None:
    draw.text((x, y - 8), label, font=FONT_BODY, fill=(88, 69, 60))
    draw.text((x + w - 20, y - 8), number, font=FONT_SMALL, fill=(110, 88, 76))
    draw.rounded_rectangle((x, y + 34, x + w, y + 52), radius=9, fill=(234, 226, 220))
    fill_w = int(w * value)
    draw.rounded_rectangle((x, y + 34, x + fill_w, y + 52), radius=9, fill=(230, 147, 140))


def mini_ui_panel(base: Image.Image, x: int, y: int, w: int, h: int) -> None:
    overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    rounded_panel(draw, (x, y, x + w, y + h), fill=(249, 245, 240, 245), outline=(228, 215, 203, 190), radius=32)
    draw.text((x + 34, y + 38), "VISIONTRACE STUDIO", font=FONT_SMALL, fill=(185, 123, 87))
    title_lines = [
        "Upload one",
        "image and get",
        "a sharper AI",
        "probability report.",
    ]
    title_y = y + 78
    for line in title_lines:
        draw.text((x + 34, title_y), line, font=FONT_H2, fill=(54, 43, 40))
        title_y += 54
    info = [
        "Drop in a photo or illustration, then click analyze",
        "to see AI probability, real-image probability,",
        "confidence level, and a chart breakdown.",
    ]
    info_y = y + 340
    for line in info:
        draw.text((x + 34, info_y), line, font=FONT_SMALL, fill=(118, 97, 86))
        info_y += 31
    chip_x = x + 34
    chip_y = y + 455
    for label in ["Noise and contrast checks", "Texture and edge scoring", "Clear visual reports"]:
        chip_w = int(ImageDraw.Draw(Image.new("RGB", (10, 10))).textlength(label, font=FONT_SMALL)) + 34
        draw.rounded_rectangle((chip_x, chip_y, chip_x + chip_w, chip_y + 40), radius=20, fill=(245, 237, 228), outline=(228, 212, 195), width=2)
        draw.text((chip_x + 16, chip_y + 10), label, font=FONT_SMALL, fill=(146, 114, 90))
        chip_x += chip_w + 16

    right_x = x + w - 430
    draw.rounded_rectangle((right_x, y + 42, right_x + 360, y + 150), radius=26, fill=(250, 247, 243), outline=(231, 211, 194), width=2)
    draw.text((right_x + 118, y + 64), "IMAGE INPUT", font=FONT_SMALL, fill=(185, 123, 87))
    draw.text((right_x + 40, y + 102), "Choose an image or drag it here", font=FONT_BODY, fill=(59, 48, 44))
    draw.text((right_x + 48, y + 136), "PNG, JPG, WEBP and other supported formats", font=FONT_SMALL, fill=(120, 102, 92))
    draw.rounded_rectangle((right_x, y + 180, right_x + 360, y + 384), radius=26, fill=(244, 239, 233), outline=(231, 216, 201), width=2)
    draw.text((right_x + 92, y + 240), "Food options", font=FONT_SMALL, fill=(143, 119, 102))
    for idx, label in enumerate(["South Indian", "Biryani", "Desserts", "Chinese", "Noodles", "Pastry", "Idli", "Salad"]):
        col = idx % 4
        row = idx // 4
        cx = right_x + 50 + col * 76
        cy = y + 268 + row * 68
        draw.ellipse((cx - 22, cy - 22, cx + 22, cy + 22), fill=(220, 200, 180), outline=(191, 171, 151))
        draw.text((cx - 34, cy + 30), label, font=load_font(12), fill=(91, 71, 63))
    draw.rounded_rectangle((right_x, y + 412, right_x + 250, y + 458), radius=23, fill=(228, 149, 126), outline=None)
    draw.text((right_x + 62, y + 425), "Analyze Result", font=FONT_SMALL, fill=(255, 250, 245))
    draw.rounded_rectangle((right_x + 266, y + 412, right_x + 360, y + 458), radius=23, fill=(247, 242, 236), outline=(220, 208, 197), width=2)
    draw.text((right_x + 299, y + 425), "Clear", font=FONT_SMALL, fill=(91, 71, 63))
    draw.text((right_x, y + 482), "Ready to analyze uploaded image and generate chart view.", font=FONT_SMALL, fill=(95, 150, 116))
    base.alpha_composite(overlay)


def ring_panel(base: Image.Image, x: int, y: int, size: int) -> None:
    overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    draw.ellipse((x, y, x + size, y + size), outline=(233, 136, 148), width=20)
    draw.arc((x, y, x + size, y + size), start=180, end=356, fill=(132, 198, 162), width=20)
    draw.text((x + 88, y + 66), "AI SHARE", font=FONT_SMALL, fill=(120, 101, 92))
    draw.text((x + 74, y + 108), "49%", font=load_font(34, bold=True), fill=(110, 88, 76))
    base.alpha_composite(overlay)


def result_summary_panel(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int) -> None:
    rounded_panel(draw, (x, y, x + w, y + h), fill=(248, 243, 237, 235), outline=(226, 209, 190, 180), radius=26)
    draw.text((x + 26, y + 22), "RESULT SUMMARY", font=FONT_SMALL, fill=(175, 119, 78))
    draw.text((x + 26, y + 82), "AI PROBABILITY", font=FONT_SMALL, fill=(115, 96, 88))
    draw.text((x + 330, y + 82), "REAL PROBABILITY", font=FONT_SMALL, fill=(115, 96, 88))
    draw.text((x + 26, y + 128), "49%", font=FONT_H1, fill=(226, 136, 148))
    draw.text((x + 330, y + 128), "51%", font=FONT_H1, fill=(102, 170, 136))
    chip_specs = [("Balanced / Uncertain", 220), ("Confidence 48%", 160)]
    cx = x + 26
    for label, cw in chip_specs:
        draw.rounded_rectangle((cx, y + 252, cx + cw, y + 298), radius=23, fill=(232, 240, 244), outline=(214, 224, 230), width=2)
        draw.text((cx + 16, y + 266), label, font=FONT_SMALL, fill=(85, 122, 140))
        cx += cw + 18
    lines = [
        "This image has mixed signals, so the probability stays close to the middle.",
        "Best-effort probability only. Exact correctness needs a trained image-forensics",
        "model and labeled evaluation data.",
    ]
    ly = y + 342
    for line in lines:
        draw.text((x + 26, ly), line, font=FONT_SMALL, fill=(108, 87, 77))
        ly += 38


def signal_breakdown_panel(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int) -> None:
    rounded_panel(draw, (x, y, x + w, y + h), fill=(248, 243, 237, 235), outline=(226, 209, 190, 180), radius=26)
    draw.text((x + 26, y + 22), "SIGNAL BREAKDOWN", font=FONT_SMALL, fill=(175, 119, 78))
    progress_bar(draw, x + 26, y + 64, 420, 0.29, "Texture Smoothness", "29")
    progress_bar(draw, x + 26, y + 132, 420, 0.16, "Edge Complexity", "16")
    progress_bar(draw, x + 26, y + 200, 420, 0.25, "Natural Noise", "25")


def chart_view_panel(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int) -> None:
    rounded_panel(draw, (x, y, x + w, y + h), fill=(248, 243, 237, 235), outline=(226, 209, 190, 180), radius=26)
    draw.text((x + 26, y + 22), "CHART VIEW", font=FONT_SMALL, fill=(175, 119, 78))
    bar_y = y + h - 74
    for idx, (label, accent) in enumerate([("AI", (230, 147, 140)), ("REAL", (132, 198, 162)), ("CONFIDENCE", (227, 187, 133))]):
        bx = x + 58 + idx * 138
        draw.rounded_rectangle((bx, bar_y, bx + 94, bar_y + 14), radius=7, fill=accent)
        draw.text((bx + 36, bar_y + 22), label, font=load_font(14), fill=(110, 88, 76))


def icon_path(name: str) -> Path:
    return ASSETS / "icons" / name


def load_logo(size: tuple[int, int]) -> Image.Image:
    img = Image.open(ASSETS / "images" / "logo.png").convert("RGBA")
    img.thumbnail(size)
    return img


def draw_warning_badge(base: Image.Image, center: tuple[int, int], scale: int = 1) -> None:
    overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    cx, cy = center
    r = 90 * scale
    pts = [(cx, cy - r), (cx - int(r * 0.86), cy + int(r * 0.62)), (cx + int(r * 0.86), cy + int(r * 0.62))]
    draw.polygon(pts, fill=(*WARN, 70), outline=(*WARN, 220))
    draw.line((cx, cy - 35 * scale, cx, cy + 25 * scale), fill=(255, 244, 220, 255), width=11 * scale)
    draw.ellipse((cx - 6 * scale, cy + 42 * scale, cx + 6 * scale, cy + 54 * scale), fill=(255, 244, 220, 255))
    base.alpha_composite(overlay.filter(ImageFilter.GaussianBlur(8)))
    base.alpha_composite(overlay)


def draw_dashboard_badge(base: Image.Image, box: tuple[int, int, int, int]) -> None:
    overlay = Image.new("RGBA", (WIDTH, HEIGHT), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    x1, y1, x2, y2 = box
    draw.rounded_rectangle(box, radius=28, fill=(*ACCENT_A, 30), outline=(*ACCENT_A, 160), width=3)
    bar_x = x1 + 40
    for idx, height in enumerate([90, 145, 120, 180]):
        left = bar_x + idx * 62
        draw.rounded_rectangle((left, y2 - height - 30, left + 34, y2 - 30), radius=12, fill=(*ACCENT_B, 180))
    draw.line((x1 + 34, y2 - 28, x2 - 34, y2 - 28), fill=(220, 240, 255, 190), width=4)
    draw.line((x1 + 34, y2 - 28, x1 + 34, y1 + 34), fill=(220, 240, 255, 190), width=4)
    draw.line((x1 + 55, y1 + 118, x1 + 145, y1 + 88, x1 + 205, y1 + 136, x1 + 290, y1 + 62), fill=(*ACCENT_C, 220), width=6)
    base.alpha_composite(overlay.filter(ImageFilter.GaussianBlur(6)))
    base.alpha_composite(overlay)


def save_slide(idx: int, image: Image.Image) -> None:
    image.convert("RGB").save(OUTPUT / f"slide-{idx:02d}.png", quality=95)


def slide_1() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    logo = load_logo((680, 680))
    paste_centered(base, logo, (1030, 120, 1860, 900))
    draw.text((90, 120), "CyberShield Pro", font=FONT_H1, fill=TEXT)
    draw.text((90, 210), "Internship Implementation Overview", font=FONT_H2, fill=ACCENT_A)
    body = [
        "AI-assisted cyber fraud detection platform",
        "Focus areas: implementation, internship learning, backend design, and security",
        "Shows how internship knowledge was applied in a real full-stack project",
    ]
    bullet_block(draw, body, 100, 320, 760)
    card_x1, card_y1, card_x2, card_y2 = 90, 760, 850, 900
    draw.rounded_rectangle((card_x1, card_y1, card_x2, card_y2), radius=32, fill=(12, 21, 40, 190), outline=(*ACCENT_B, 130), width=2)
    draw.text((120, 786), "Protect. Detect. Defend.", font=FONT_H2, fill=ACCENT_B)
    subtitle_lines = wrap_text("Full-stack internship project with applied learning and admin analytics", FONT_BODY, 660)
    sub_y = 838
    for line in subtitle_lines:
        draw.text((120, sub_y), line, font=FONT_BODY, fill=MUTED)
        sub_y += 28
    return base


def slide_2() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Problem, Objective, and Internship Context", "Why this project matters and why I built it this way")
    rounded_panel(draw, (80, 250, 920, 930))
    rounded_panel(draw, (990, 250, 1840, 930))
    draw.text((120, 290), "Problem Statement", font=FONT_H2, fill=WARN)
    bullet_block(
        draw,
        [
            "Users receive phishing links, fake UPI requests, scam emails, and OTP fraud messages every day.",
            "Most people cannot easily judge whether a link or message is safe.",
            "Existing tools are fragmented and not beginner-friendly.",
        ],
        125,
        370,
        730,
    )
    draw.text((1030, 290), "Objective + Internship Link", font=FONT_H2, fill=ACCENT_B)
    bullet_block(
        draw,
        [
            "Build one platform that can analyze suspicious digital content.",
            "Generate a risk score, warning level, and safety suggestions.",
            "Store user activity and provide admin monitoring.",
            "Apply backend, detection, and workflow knowledge gained during internship.",
        ],
        1035,
        370,
        730,
    )
    draw_warning_badge(base, (720, 780))
    draw_warning_badge(base, (1630, 780))
    return base


def slide_3() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Technology Stack", "Tools used in implementation")
    cols = [
        ("Frontend", ["HTML", "CSS", "JavaScript"], ACCENT_A, 95),
        ("Backend", ["Node.js", "Express.js", "REST API"], ACCENT_B, 545),
        ("Database", ["MongoDB", "Collections", "Indexes"], ACCENT_C, 995),
        ("Security", ["JWT", "scrypt hashing", "Nodemailer"], WARN, 1445),
    ]
    for title, items, accent, x in cols:
        rounded_panel(draw, (x, 280, x + 380, 860), fill=(16, 27, 51, 215), outline=(*accent, 160))
        draw.text((x + 28, 320), title, font=FONT_H2, fill=accent)
        y = 430
        for item in items:
            draw.rounded_rectangle((x + 28, y, x + 330, y + 72), radius=22, fill=(*accent, 35), outline=(*accent, 110), width=2)
            draw.text((x + 55, y + 18), item, font=FONT_H3, fill=TEXT)
            y += 102
    return base


def slide_4() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "System Architecture", "Frontend, API, analysis engine, and database flow")
    y = 470
    boxes = [
        ("User Interface", "HTML/CSS/JS pages", ACCENT_A, 90),
        ("Express API", "Authentication + scan routes", ACCENT_B, 500),
        ("Analysis Engine", "Rule-based fraud detection", ACCENT_C, 950),
        ("MongoDB", "Users, scans, feedback, logs", WARN, 1400),
    ]
    for title, sub, accent, x in boxes:
        rounded_panel(draw, (x, y, x + 320, y + 180), fill=(14, 24, 45, 220), outline=(*accent, 150), radius=34)
        draw.text((x + 25, y + 38), title, font=FONT_H3, fill=accent)
        for i, line in enumerate(wrap_text(sub, FONT_BODY, 260)):
            draw.text((x + 25, y + 88 + i * 34), line, font=FONT_BODY, fill=TEXT)
    for x1, x2, accent in [(410, 500, ACCENT_A), (820, 950, ACCENT_B), (1270, 1400, ACCENT_C)]:
        draw.line((x1, 560, x2, 560), fill=accent, width=8)
        draw.polygon([(x2, 560), (x2 - 20, 548), (x2 - 20, 572)], fill=accent)
    draw.text((90, 280), "Flow: user input -> API request -> rule analysis -> stored result -> dashboard/admin view", font=FONT_H2, fill=MUTED)
    return base


def slide_5() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Project Features", "All 6 core features available in the project")
    modules = [
        ("Website Scan", "Checks suspicious websites and risky URL patterns", ACCENT_A),
        ("Payment Identification", "Checks suspicious payment messages and fraud tricks", ACCENT_B),
        ("Fake OTP Detection", "Detects OTP scam language, links, and urgency", ACCENT_C),
        ("Password Security Test", "Tests password strength using security rules", WARN),
        ("Strong Password Suggestion", "Guides users to create stronger and safer passwords", (141, 205, 255)),
        ("Email Fraud Detection", "Detects phishing email patterns, links, and fake sender behavior", (110, 230, 255)),
    ]
    y = 245
    for title, desc, accent in modules:
        rounded_panel(draw, (95, y, 1825, y + 105), fill=(13, 24, 45, 210), outline=(*accent, 145), radius=26)
        title_font = FONT_H2 if len(title) <= 20 else load_font(30, bold=True)
        draw.text((130, y + 24), title, font=title_font, fill=accent)
        desc_lines = wrap_text(desc, FONT_SMALL, 1000)
        desc_y = y + 30
        for line in desc_lines:
            draw.text((760, desc_y), line, font=FONT_SMALL, fill=TEXT)
            desc_y += 24
        y += 117
    footer_lines = wrap_text(
        "Each feature gives clear output such as analysis result, security feedback, issues, and suggestions.",
        FONT_H3,
        1700,
    )
    footer_y = 972
    for line in footer_lines:
        draw.text((100, footer_y), line, font=FONT_H3, fill=ACCENT_B)
        footer_y += 34
    return base


def slide_6() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Implementation and Internship Learning", "What I learned during internship and used in this project")
    rounded_panel(draw, (80, 250, 920, 960))
    rounded_panel(draw, (1000, 250, 1840, 960))
    draw.text((120, 300), "Knowledge Learned in Internship", font=FONT_H2, fill=ACCENT_A)
    bullet_block(
        draw,
        [
            "Understanding of backend API flow and modular project structure.",
            "Knowledge of authentication, secure session handling, and user-role separation.",
            "Experience with data storage, request-response handling, and debugging.",
            "Exposure to detection logic design, testing, and result presentation.",
        ],
        125,
        390,
        720,
    )
    draw.text((1040, 300), "How I Applied It Here", font=FONT_H2, fill=ACCENT_B)
    bullet_block(
        draw,
        [
            "Built Express routes for login, signup, reset, scans, complaints, feedback, and admin stats.",
            "Applied secure design using JWT, password hashing, and protected middleware.",
            "Used MongoDB collections and indexes to organize users, scans, logs, and reset data.",
            "Created modular analysis functions so each detection feature is clean and maintainable.",
        ],
        1045,
        390,
        720,
    )
    return base


def slide_7() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Database and Admin Dashboard", "Storage design and monitoring features")
    draw_dashboard_badge(base, (1510, 140, 1790, 370))
    metric_card(draw, 90, 280, 360, 170, "Collections", "7 Core Tables", ACCENT_A)
    metric_card(draw, 470, 280, 360, 170, "History", "Scans + Logs", ACCENT_B)
    metric_card(draw, 850, 280, 360, 170, "Security", "TTL Reset Codes", ACCENT_C)
    metric_card(draw, 1230, 280, 360, 170, "Admin View", "Stats + Timeline", WARN)
    rounded_panel(draw, (90, 500, 1820, 930), fill=(12, 23, 43, 205), outline=LINE)
    bullet_block(
        draw,
        [
            "MongoDB collections: users, scans, complaints, feedback, loginEvents, activityLog, passwordResets.",
            "Indexes improve performance and keep user email and reset tokens unique.",
            "Admin dashboard summarizes total users, scans, complaints, feedback, and recent activity.",
            "Stored scan history makes the project useful beyond one-time detection.",
        ],
        130,
        575,
        1560,
    )
    return base


def slide_8() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Internship Knowledge Used in This Project", "How training and project work are connected")
    rounded_panel(draw, (80, 260, 920, 940))
    rounded_panel(draw, (1000, 260, 1840, 940))
    draw.text((120, 305), "Knowledge Applied", font=FONT_H2, fill=ACCENT_C)
    bullet_block(
        draw,
        [
            "Applied backend development knowledge to build APIs using Node.js and Express.",
            "Used internship understanding of authentication and sessions in user/admin login flow.",
            "Applied database concepts to store scans, feedback, complaints, logs, and reset records.",
            "Used UI integration knowledge to connect frontend pages with backend responses.",
            "Used logic-design knowledge to build explainable cyber detection modules.",
        ],
        125,
        390,
        725,
    )
    draw.text((1040, 305), "AI Image Detection Project Link", font=FONT_H2, fill=WARN)
    bullet_block(
        draw,
        [
            "During internship, I learned how detection systems analyze input, identify patterns, and generate results.",
            "That same implementation thinking was applied here: input processing, feature checking, scoring, classification, and user-friendly output.",
            "The AI image detection learning helped me understand how to structure a detection pipeline, even though this project uses rule-based cyber analysis.",
            "This shows that I implemented my internship knowledge in a new practical domain through CyberShield Pro.",
        ],
        1045,
        390,
        725,
    )
    return base


def slide_9() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Project Outcome and Internship Impact", "What I achieved and how internship knowledge evolved")
    rounded_panel(draw, (80, 260, 920, 940))
    rounded_panel(draw, (1000, 260, 1840, 940))
    draw.text((120, 305), "Project Outcome", font=FONT_H2, fill=ACCENT_B)
    bullet_block(
        draw,
        [
            "Built a working full-stack cyber safety platform.",
            "Combined detection, secure login, history, complaints, and admin analytics.",
            "Delivered a practical project with real-world relevance.",
            "Demonstrated that internship knowledge can be converted into a deployable project.",
        ],
        125,
        390,
        725,
    )
    draw.text((1040, 305), "What Internship Added to Me", font=FONT_H2, fill=ACCENT_A)
    bullet_block(
        draw,
        [
            "Stronger understanding of backend architecture and API integration.",
            "Better knowledge of secure authentication and database handling.",
            "Confidence in implementing detection-based systems from concept to output.",
            "Ability to reuse internship learning in future AI or cybersecurity projects.",
        ],
        1045,
        390,
        725,
    )
    return base


def slide_10() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Mini Project: AI Image Detection", "Actual screenshots from the uploaded mini-project")
    screenshot_panel(base, (90, 230, 915, 670), MINI_SCREENSHOTS[0], "Landing page and upload interface", ACCENT_A)
    screenshot_panel(base, (1005, 230, 1830, 670), MINI_SCREENSHOTS[1], "File selection step", ACCENT_B)
    screenshot_panel(base, (90, 700, 915, 1040), MINI_SCREENSHOTS[2], "Image ready for analysis", ACCENT_C)
    rounded_panel(draw, (1005, 700, 1830, 1040), fill=(248, 243, 237, 235), outline=(226, 209, 190, 180), radius=26)
    draw.text((1035, 735), "Mini Project Points Visible in Screenshots", font=FONT_H3, fill=(175, 119, 78))
    bullet_block(
        draw,
        [
            "Image upload and drag-drop input flow",
            "Preview area for selected image",
            "Analyze Result and Clear actions",
            "Result summary, probability ring, and signal breakdown",
            "Visual reporting for AI, Real, and Confidence output",
        ],
        1035,
        790,
        730,
        color=(78, 62, 55),
        gap=16,
    )
    return base


def slide_11() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "AI Image Detection Result View", "Exact result screenshots placed in the same presentation theme")
    screenshot_panel(base, (90, 240, 1830, 720), MINI_SCREENSHOTS[3], "Result summary and probability ring", ACCENT_B)
    screenshot_panel(base, (90, 750, 1830, 1025), MINI_SCREENSHOTS[4], "Signal breakdown and chart view", ACCENT_A)
    return base


def slide_12() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    add_header(draw, "Code Used in Project", "Example backend functions including strong password detection")
    code_panel(
        draw,
        80,
        250,
        845,
        720,
        "Authentication and Security - server/server.js",
        [
            "function createPasswordHash(password) {",
            "  const salt = crypto.randomBytes(16).toString('hex');",
            "  const hash = crypto.scryptSync(String(password || ''), salt, 64)",
            "    .toString('hex');",
            "  return `${salt}:${hash}`;",
            "}",
            "",
            "function signToken(payload, expiresIn) {",
            "  return jwt.sign(payload, JWT_SECRET, { expiresIn });",
            "}",
            "",
            "app.post('/api/auth/login', async (req, res) => {",
            "  const user = await db.collection('users').findOne({ email });",
            "  if (!user || !verifyPassword(password, user.passwordHash)) {",
            "    return res.status(401).json({ ok: false });",
            "  }",
            "});",
        ],
        ACCENT_A,
    )
    code_panel(
        draw,
        995,
        250,
        845,
        720,
        "Fraud Detection Logic - server/analysis.js",
        [
            "function analyzeWebsite(rawUrl) {",
            "  const input = normalizeUrl(rawUrl);",
            "  if (!input) return { error: 'Please enter a website URL' };",
            "  let score = 0;",
            "  const issues = [];",
            "  if (parsed.protocol !== 'https:') {",
            "    score += 25;",
            "    issues.push('HTTPS is missing');",
            "  }",
            "  if (input.length > 75) {",
            "    score += 12;",
            "    issues.push('The URL is unusually long');",
            "  }",
            "  return { score, issues, status: getStatus(score) };",
            "}",
        ],
        ACCENT_B,
    )
    return base


def slide_13() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    code_panel(
        draw,
        80,
        140,
        845,
        800,
        "",
        [
            "async function getDb() {",
            "  if (!clientPromise) {",
            "    const client = new MongoClient(MONGODB_URI, {",
            "      serverSelectionTimeoutMS: 5000",
            "    });",
            "    clientPromise = client.connect();",
            "  }",
            "  const client = await clientPromise;",
            "  const db = client.db(getDatabaseName());",
            "  await ensureIndexes(db);",
            "  return db;",
            "}",
            "",
            "await db.collection('activityLog').insertOne({",
            "  type, detail, userEmail, createdAt: new Date()",
            "});",
        ],
        ACCENT_C,
    )
    code_panel(
        draw,
        995,
        140,
        845,
        800,
        "",
        [
            "function analyzeOtp(message) {",
            "  const hasLink = /https?:\\/\\/|www\\./i.test(message);",
            "  const hasUrgency = /(urgent|immediately|expire)/i.test(message);",
            "  if (hasLink) score += 14;",
            "  if (hasUrgency) score += 16;",
            "  return { score, status: getStatus(score) };",
            "}",
            "",
            "function analyzePassword(password) {",
            "  if (/[A-Z]/.test(password)) strength += 10;",
            "  if (/[a-z]/.test(password)) strength += 10;",
            "  if (/\\d/.test(password)) strength += 10;",
            "  if (/[^A-Za-z0-9]/.test(password)) strength += 10;",
            "  if (commonTokens.test(password)) strength -= 24;",
            "  return { strength, score: 100 - strength };",
            "}",
        ],
        WARN,
    )
    return base


def slide_14() -> Image.Image:
    base = make_background()
    draw = ImageDraw.Draw(base)
    logo = load_logo((520, 520))
    paste_centered(base, logo, (1140, 260, 1820, 940))
    draw.text((90, 240), "Thank You", font=FONT_H1, fill=TEXT)
    draw.text((90, 345), "Questions and Answers", font=FONT_H2, fill=ACCENT_A)
    y = 455
    x = 90
    for text, accent in [
        ("Full-stack internship project", ACCENT_A),
        ("Applied internship knowledge", ACCENT_B),
        ("Implementation-focused viva deck", ACCENT_C),
    ]:
        w = draw_chip(draw, x, y, text, accent)
        x += w + 18
    draw.text((90, 580), "CyberShield Pro", font=FONT_H2, fill=ACCENT_B)
    draw.text((90, 645), "Protect. Detect. Defend.", font=FONT_H2, fill=MUTED)
    return base


def make_contact_sheet(paths: list[Path]) -> Image.Image:
    sheet = Image.new("RGB", (2000, 2600), (245, 248, 252))
    draw = ImageDraw.Draw(sheet)
    draw.text((80, 40), "CyberShield Pro Viva Slides Overview", font=FONT_H2, fill=(20, 36, 64))
    cols = 2
    thumb_w = 860
    thumb_h = 484
    margin_x = 80
    margin_y = 140
    gap_x = 100
    gap_y = 80
    for idx, path in enumerate(paths):
        img = Image.open(path).convert("RGB")
        img.thumbnail((thumb_w, thumb_h))
        col = idx % cols
        row = idx // cols
        x = margin_x + col * (thumb_w + gap_x)
        y = margin_y + row * (thumb_h + gap_y)
        draw.rounded_rectangle((x - 10, y - 10, x + thumb_w + 10, y + thumb_h + 10), radius=18, fill=(230, 236, 245), outline=(195, 205, 221), width=2)
        sheet.paste(img, (x, y))
        draw.text((x, y + thumb_h + 16), path.stem.replace("-", " ").title(), font=FONT_SMALL, fill=(40, 56, 88))
    return sheet


def main() -> None:
    ensure_output()
    slides = [
        slide_1(),
        slide_2(),
        slide_3(),
        slide_4(),
        slide_5(),
        slide_6(),
        slide_7(),
        slide_8(),
        slide_9(),
        slide_10(),
        slide_11(),
        slide_12(),
        slide_13(),
        slide_14(),
    ]
    slide_paths: list[Path] = []
    for idx, slide in enumerate(slides, start=1):
        save_slide(idx, slide)
        slide_paths.append(OUTPUT / f"slide-{idx:02d}.png")
    make_contact_sheet(slide_paths).save(OUTPUT / "slides-overview.png", quality=95)


if __name__ == "__main__":
    main()
