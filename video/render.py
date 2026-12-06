"""Render the Vuln Triage Copilot demo video.

Inputs: scenes.json, frames/*.jpg (real screenshots from the live Jira site),
build/say_<id>.wav + build/durations.json (tts.ps1).
Output: build/vuln_triage_copilot_demo.mp4 (1920x1080, 30 fps, H.264 + AAC)
"""
import json, math, os, subprocess, sys, wave
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.join(HERE, "build")
FR = os.path.join(HERE, "frames")
W, H, FPS = 1920, 1080, 30
CAP_H = 150                  # caption bar height
VIEW = (0, 0, W, H - CAP_H)  # area for the screenshot
LEAD, TAIL = 0.35, 0.75      # silence before / after each narration clip
FD = "C:/Windows/Fonts/"
def F(name, size): return ImageFont.truetype(FD + name, size)
SANS, SANSB, MONO = "segoeui.ttf", "segoeuib.ttf", "consola.ttf"
BLACK = "seguibl.ttf" if os.path.exists(FD + "seguibl.ttf") else SANSB

WHITE = (255, 255, 255); INK = (23, 43, 77); DIM = (80, 95, 121); BLUE = (12, 102, 228)
RED = (201, 55, 44); AMBER = (230, 126, 34); GREEN = (34, 160, 107); LINE = (223, 225, 230)
BG = (244, 245, 247); HL = (255, 153, 31)

scenes = json.load(open(os.path.join(HERE, "scenes.json"), encoding="utf-8"))
durs = json.load(open(os.path.join(B, "durations.json")))


def ease(t):
    t = max(0.0, min(1.0, t))
    return t * t * (3 - 2 * t)


def wrap(draw, text, font, width):
    words, lines, cur = text.split(), [], ""
    for w_ in words:
        test = (cur + " " + w_).strip()
        if draw.textlength(test, font=font) <= width:
            cur = test
        else:
            lines.append(cur); cur = w_
    if cur: lines.append(cur)
    return lines


def sentences(text):
    out, cur = [], ""
    for ch in text:
        cur += ch
        if ch in ".?!" and len(cur.strip()) > 1:
            out.append(cur.strip()); cur = ""
    if cur.strip(): out.append(cur.strip())
    # merge very short sentences into the next one
    merged = []
    for s in out:
        if merged and len(merged[-1]) < 40:
            merged[-1] += " " + s
        else:
            merged.append(s)
    return merged


def shield(d, cx, cy, r, col):
    pts = [(cx, cy - r), (cx + r * 0.85, cy - r * 0.62), (cx + r * 0.8, cy + r * 0.15),
           (cx, cy + r), (cx - r * 0.8, cy + r * 0.15), (cx - r * 0.85, cy - r * 0.62)]
    d.polygon(pts, fill=col)
    d.rounded_rectangle([cx - r * 0.1, cy - r * 0.5, cx + r * 0.1, cy + r * 0.2], radius=r * 0.06, fill=WHITE)
    d.ellipse([cx - r * 0.11, cy + r * 0.34, cx + r * 0.11, cy + r * 0.56], fill=WHITE)


def grid_bg():
    im = Image.new("RGB", (W, H), WHITE)
    d = ImageDraw.Draw(im)
    for x in range(0, W, 48): d.line([(x, 0), (x, H)], fill=(240, 242, 246))
    for y in range(0, H, 48): d.line([(0, y), (W, y)], fill=(240, 242, 246))
    return im


def card_title():
    im = grid_bg(); d = ImageDraw.Draw(im)
    shield(d, 960, 300, 110, BLUE)
    d.text((960, 470), "Vuln Triage Copilot", font=F(BLACK, 104), fill=INK, anchor="mm")
    d.text((960, 565), "Context-aware vulnerability triage for Jira", font=F(SANS, 46), fill=DIM, anchor="mm")
    chips = ["Atlassian Forge", "Jira", "Confluence", "OSV.dev", "CISA KEV"]
    f = F(SANSB, 30); x = 960 - sum(d.textlength(c, font=f) + 60 for c in chips) / 2 + 10
    for c in chips:
        w_ = d.textlength(c, font=f) + 44
        d.rounded_rectangle([x, 650, x + w_, 702], radius=26, fill=(233, 242, 255), outline=(176, 205, 247), width=2)
        d.text((x + w_ / 2, 676), c, font=f, fill=BLUE, anchor="mm"); x += w_ + 16
    d.text((960, 790), "Codegeist 2026 · Apps for Software Teams", font=F(SANS, 30), fill=DIM, anchor="mm")
    return im


def card_arch():
    im = grid_bg(); d = ImageDraw.Draw(im)
    d.text((960, 90), "How it is built", font=F(BLACK, 64), fill=INK, anchor="mm")
    cols = [
        ("Jira", ["Issue panel (UI Kit)", "Project page: backlog + SLA policy", "Trigger: issue created",
                  "Issue properties + JQL search"]),
        ("Forge backend", ["CVE / GHSA / package extraction", "CVSS 3.x base-score calculator",
                           "Risk, severity, SLA rules", "Daily scheduled watch", "Forge KVS cache + policy"]),
        ("Context sources", ["OSV.dev advisories (by id and version)", "CISA Known Exploited list",
                             "Related Jira issues", "Confluence runbooks (CQL)"]),
    ]
    x0, cw, gap, top = 110, 540, 75, 190
    for i, (title, items) in enumerate(cols):
        x = x0 + i * (cw + gap)
        d.rounded_rectangle([x, top, x + cw, top + 560], radius=22, fill=WHITE, outline=LINE, width=3)
        d.rounded_rectangle([x, top, x + cw, top + 86], radius=22, fill=BLUE)
        d.rectangle([x, top + 60, x + cw, top + 86], fill=BLUE)
        d.text((x + cw / 2, top + 43), title, font=F(SANSB, 38), fill=WHITE, anchor="mm")
        y = top + 125
        for it in items:
            d.ellipse([x + 34, y + 12, x + 48, y + 26], fill=BLUE)
            for j, ln in enumerate(wrap(d, it, F(SANS, 31), cw - 100)):
                d.text((x + 68, y + j * 40), ln, font=F(SANS, 31), fill=INK)
            y += 40 * len(wrap(d, it, F(SANS, 31), cw - 100)) + 26
        if i < 2:
            ax = x + cw + 12
            d.polygon([(ax, top + 270), (ax + 48, top + 280), (ax, top + 290)], fill=DIM)
    d.text((960, 800), "Only vulnerability ids and package names leave Atlassian.  Also packaged as Rovo agent actions + MCP server.",
           font=F(SANS, 30), fill=DIM, anchor="mm")
    return im


def card_end():
    im = grid_bg(); d = ImageDraw.Draw(im)
    shield(d, 960, 280, 95, BLUE)
    d.text((960, 440), "Vuln Triage Copilot", font=F(BLACK, 96), fill=INK, anchor="mm")
    d.text((960, 530), "Scored, explained, deadline-backed triage inside Jira", font=F(SANS, 42), fill=DIM, anchor="mm")
    d.text((960, 640), "Built on Atlassian Forge · Codegeist 2026", font=F(SANSB, 34), fill=BLUE, anchor="mm")
    d.text((960, 700), "MIT licence · Sagar Rana", font=F(SANS, 30), fill=DIM, anchor="mm")
    return im


CARDS = {"title": card_title, "arch": card_arch, "end": card_end}


def prepare_shot(s):
    """Screenshot with highlight boxes drawn, scaled 2x for sharper zooms."""
    im = Image.open(os.path.join(FR, s["img"])).convert("RGB")
    k = 2
    im = im.resize((im.width * k, im.height * k), Image.LANCZOS)
    pad = Image.new("RGB", (im.width + 2 * PADPX, im.height + 2 * PADPX), BG)
    pad.paste(im, (PADPX, PADPX))
    return pad, k


def fit_rect(rect, aspect):
    x0, y0, x1, y1 = rect
    w, h = x1 - x0, y1 - y0
    if w / h > aspect:
        nh = w / aspect; cy = (y0 + y1) / 2; y0, y1 = cy - nh / 2, cy + nh / 2
    else:
        nw = h * aspect; cx = (x0 + x1) / 2; x0, x1 = cx - nw / 2, cx + nw / 2
    return [x0, y0, x1, y1]


def caption(img, text):
    d = ImageDraw.Draw(img)
    d.rectangle([0, H - CAP_H, W, H], fill=(23, 43, 77))
    f = F(SANS, 38)
    lines = wrap(d, text, f, W - 220)[:2]
    y = H - CAP_H / 2 - (len(lines) - 1) * 24
    for ln in lines:
        d.text((W / 2, y), ln, font=f, fill=WHITE, anchor="mm"); y += 48
    d.rectangle([0, H - CAP_H, 10, H], fill=BLUE)


PADPX = 600


def frame_for_shot(base, k, s, t, dur):
    iw, ih = base.width - 2 * PADPX, base.height - 2 * PADPX
    aspect = VIEW[2] / VIEW[3]
    full = fit_rect([0, 0, iw, ih], aspect)
    crop = fit_rect([c * k for c in s["crop"]], aspect)
    z = ease(t / 1.4)                       # zoom in over the first 1.4 s
    drift = 0.02 * (t / max(dur, 1))        # then a slow push-in
    r = [full[i] + (crop[i] - full[i]) * z for i in range(4)]
    cx, cy = (r[0] + r[2]) / 2, (r[1] + r[3]) / 2
    hw, hh = (r[2] - r[0]) / 2 * (1 - drift), (r[3] - r[1]) / 2 * (1 - drift)
    r = [cx - hw, cy - hh, cx + hw, cy + hh]
    box = tuple(int(v + PADPX) for v in r)
    view = base.resize((VIEW[2], VIEW[3]), Image.BILINEAR, box=box)
    # highlight boxes fade in after the zoom
    a = ease((t - 1.5) / 0.5)
    if a > 0 and s.get("boxes"):
        ov = Image.new("RGBA", view.size, (0, 0, 0, 0)); od = ImageDraw.Draw(ov)
        sx = VIEW[2] / (r[2] - r[0]); sy = VIEW[3] / (r[3] - r[1])
        for bx in s["boxes"]:
            x0 = (bx[0] * k - r[0]) * sx - 8; y0 = (bx[1] * k - r[1]) * sy - 8
            x1 = (bx[2] * k - r[0]) * sx + 8; y1 = (bx[3] * k - r[1]) * sy + 8
            od.rounded_rectangle([x0, y0, x1, y1], radius=14, outline=HL + (int(255 * a),), width=6)
        view = Image.alpha_composite(view.convert("RGBA"), ov).convert("RGB")
    out = Image.new("RGB", (W, H), BG)
    out.paste(view, (0, 0))
    return out


def main():
    timeline, t = [], 0.0
    for s in scenes:
        d = durs[s["id"]] + LEAD + TAIL
        if s["kind"] == "card": d = max(d, 4.0)
        timeline.append((s, t, d)); t += d
    total = t
    print(f"total {total:.1f}s, {len(scenes)} scenes")

    # ---- audio track ----
    rate = 22050
    pcm = bytearray(int(total * rate + rate) * 2)
    for s, t0, d in timeline:
        with wave.open(os.path.join(B, f"say_{s['id']}.wav")) as w_:
            data = w_.readframes(w_.getnframes())
        off = int((t0 + LEAD) * rate) * 2
        pcm[off:off + len(data)] = data
    wav_path = os.path.join(B, "narration.wav")
    with wave.open(wav_path, "wb") as w_:
        w_.setnchannels(1); w_.setsampwidth(2); w_.setframerate(rate); w_.writeframes(bytes(pcm))

    # ---- video frames piped to ffmpeg ----
    out = os.path.join(B, "vuln_triage_copilot_demo.mp4")
    cmd = ["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}",
           "-r", str(FPS), "-i", "-", "-i", wav_path, "-c:v", "libx264", "-preset", "medium", "-crf", "20",
           "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", "-shortest", "-movflags", "+faststart", out]
    ff = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    stills = {}
    for idx, (s, t0, d) in enumerate(timeline):
        n = int(round(d * FPS))
        if s["kind"] == "card":
            base = CARDS[s["card"]]()
        else:
            shot, k = prepare_shot(s)
        sents = sentences(s["say"])
        weights = [len(x) for x in sents]
        speak = durs[s["id"]]
        for i in range(n):
            tt = i / FPS
            if s["kind"] == "card":
                fr = base.copy()
                fade = ease(tt / 0.4)
                if fade < 1:
                    fr = Image.blend(Image.new("RGB", (W, H), WHITE), fr, fade)
            else:
                fr = frame_for_shot(shot, k, s, tt, d)
            # caption: the sentence being spoken
            p = max(0.0, min(0.999, (tt - LEAD) / max(speak, 0.1)))
            acc, cur = 0, sents[-1]
            for sn, wgt in zip(sents, weights):
                acc += wgt
                if p < acc / sum(weights):
                    cur = sn; break
            caption(fr, cur)
            ff.stdin.write(fr.tobytes())
            if i == int(n * 0.6):
                stills[s["id"]] = fr.copy()
        print(f"  {s['id']} {d:5.1f}s", flush=True)
    ff.stdin.close(); ff.wait()
    for sid, im in stills.items():
        im.save(os.path.join(B, f"still_{sid}.jpg"), quality=88)
    print("wrote", out)


if __name__ == "__main__":
    main()
