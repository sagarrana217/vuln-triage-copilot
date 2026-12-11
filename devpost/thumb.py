"""Devpost main thumbnail (1500x1000, 3:2) and YouTube thumbnail (1280x720), dark style.

    python devpost/thumb.py   ->  devpost/promo/devpost_thumb.jpg, devpost/promo/yt_thumbnail.jpg
"""
import os
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FD = "C:/Windows/Fonts/"
S = 2
W, H = 1500 * S, 1000 * S


def F(name, size):
    return ImageFont.truetype(FD + name, int(size * S))


BLACK, BOLD, REG, MONO = "seguibl.ttf", "segoeuib.ttf", "segoeui.ttf", "consolab.ttf"
WHITE = (255, 255, 255)
SOFT = (191, 205, 230)
DIM = (130, 146, 178)
RED = (248, 81, 73)
AMBER = (251, 176, 59)
BLUE = (88, 166, 255)
GREEN = (63, 185, 80)
PANEL = (17, 25, 45)
EDGE = (48, 64, 98)


def P(*v):
    return [int(x * S) for x in v]


def backdrop(H=H):
    top, bot = (6, 11, 24), (16, 28, 58)
    im = Image.new("RGB", (W, H))
    d = ImageDraw.Draw(im)
    for y in range(H):
        t = y / H
        d.line([(0, y), (W, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(top, bot)))
    # faint grid + red glow behind the title
    g = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gd = ImageDraw.Draw(g)
    for x in range(0, W, 50 * S):
        gd.line([(x, 0), (x, H)], fill=(120, 150, 220, 14), width=S)
    for y in range(0, H, 50 * S):
        gd.line([(0, y), (W, y)], fill=(120, 150, 220, 14), width=S)
    im.paste(g, (0, 0), g)
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse(P(-200, 60, 700, 520), fill=(248, 81, 73, 46))
    glow = glow.filter(ImageFilter.GaussianBlur(90 * S))
    im.paste(glow, (0, 0), glow)
    return im


def framed(im, path, crop, box, radius=18):
    x0, y0, x1, y1 = P(*box)
    shot = Image.open(path).convert("RGB").crop(crop)
    sw, sh = x1 - x0, y1 - y0
    shot = shot.resize((sw, sh), Image.LANCZOS)
    glow = Image.new("RGBA", im.size, (0, 0, 0, 0))
    ImageDraw.Draw(glow).rounded_rectangle((x0 - 12 * S, y0 - 12 * S, x1 + 12 * S, y1 + 12 * S), (radius + 10) * S, fill=(88, 166, 255, 80))
    glow = glow.filter(ImageFilter.GaussianBlur(24 * S))
    im.paste(glow, (0, 0), glow)
    mask = Image.new("L", (sw, sh), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, sw, sh), radius * S, fill=255)
    im.paste(shot, (x0, y0), mask)
    ImageDraw.Draw(im).rounded_rectangle((x0, y0, x1, y1), radius * S, outline=(120, 170, 240), width=3 * S)


def tag(d, x, y, text, col, size=24):
    f = F(BOLD, size)
    tw = d.textlength(text, font=f) / S
    h = size + 20
    d.rounded_rectangle(P(x, y, x + tw + 36, y + h), int(h / 2 * S), outline=col, width=3 * S)
    d.text(P(x + 18 + tw / 2, y + h / 2), text, font=f, fill=col, anchor="mm")
    return x + tw + 36


def render(yt=False):
    global P
    dy = -52 if yt else 0
    P = (lambda *v: [int((x if i % 2 == 0 else x + dy) * S) for i, x in enumerate(v)])
    im = backdrop(844 * S if yt else H)
    d = ImageDraw.Draw(im)

    if not yt:
        d.text(P(70, 58), "CODEGEIST 2026  ·  FORGE APP FOR JIRA", font=F(BOLD, 28), fill=SOFT)

    tf = F(BLACK, 112)
    d.text(P(64, 92), "VULN TRIAGE", font=tf, fill=WHITE)
    x = 64 + d.textlength("VULN TRIAGE ", font=tf) / S
    d.text(P(x, 92), "COPILOT", font=tf, fill=RED)
    d.text(P(70, 252), "Context-aware CVE triage, right inside the Jira issue", font=F(BOLD, 42), fill=SOFT)

    # score card: why the risk is 100
    cx0, cy0, cx1, cy1 = 70, 350, 650, 830
    d.rounded_rectangle(P(cx0, cy0, cx1, cy1), 22 * S, fill=PANEL, outline=EDGE, width=2 * S)
    d.text(P(cx0 + 32, cy0 + 26), "RISK SCORE", font=F(BOLD, 24), fill=DIM)
    d.text(P(cx0 + 28, cy0 + 52), "100", font=F(BLACK, 104), fill=RED)
    d.text(P(cx0 + 232, cy0 + 116), "/100", font=F(BOLD, 34), fill=DIM)
    d.text(P(cx0 + 322, cy0 + 84), "Fix in 7 days", font=F(BOLD, 30), fill=WHITE)
    d.text(P(cx0 + 322, cy0 + 128), "Priority: Highest", font=F(BOLD, 30), fill=AMBER)
    d.line(P(cx0 + 30, cy0 + 214, cx1 - 30, cy0 + 214), fill=EDGE, width=2 * S)
    d.text(P(cx0 + 32, cy0 + 232), "WHY THIS SCORE", font=F(BOLD, 24), fill=DIM)
    rows = [("100", "CVSS 10.0 base score", RED), ("+20", "CISA: known exploited", RED), ("+10", "Internet-facing asset", AMBER)]
    ry = cy0 + 278
    for val, text, col in rows:
        d.rounded_rectangle(P(cx0 + 32, ry, cx0 + 112, ry + 52), 12 * S, fill=col)
        d.text(P(cx0 + 72, ry + 26), val, font=F(BOLD, 28), fill=(10, 14, 28), anchor="mm")
        d.text(P(cx0 + 134, ry + 26), text, font=F(BOLD, 32), fill=WHITE, anchor="lm")
        ry += 64

    # real screenshot of the issue panel, cropped to the triage block
    framed(im, os.path.join(ROOT, "video/frames/05-why.jpg"), (258, 130, 994, 478), (700, 350, 1440, 700))
    d = ImageDraw.Draw(im)
    d.text(P(1070, 748), "One click sets priority, due date", font=F(BOLD, 34), fill=WHITE, anchor="mm")
    d.text(P(1070, 796), "and posts a triage note", font=F(BOLD, 34), fill=SOFT, anchor="mm")

    # sources line
    x = 70
    for text, col in ([] if yt else [("OSV.dev advisories", BLUE), ("CISA KEV", RED), ("Your SLA policy", GREEN), ("Risk-ordered backlog", AMBER)]):
        x = tag(d, x, 884, text, col, size=26) + 16

    size, name = ((1280, 720), "yt_thumbnail.jpg") if yt else ((1500, 1000), "devpost_thumb.jpg")
    out = im.resize(size, Image.LANCZOS)
    path = os.path.join(ROOT, "devpost/promo", name)
    out.save(path, quality=92)
    print(path, os.path.getsize(path))


if __name__ == "__main__":
    render()
    render(yt=True)
