#!/usr/bin/env python3
"""Render the M2PQC terminal demo GIF from captured real CLI output."""

from PIL import Image, ImageDraw, ImageFont

W, H = 960, 620
FPS = 14
BG = (13, 17, 23)
CHROME = (32, 36, 44)
FG = (230, 237, 243)
DIM = (157, 167, 179)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (210, 153, 34)
CYAN = (121, 192, 255)

FONT_PATH = "/System/Library/Fonts/Menlo.ttc"
FONT = ImageFont.truetype(FONT_PATH, 15, index=0)
FONT_B = ImageFont.truetype(FONT_PATH, 15, index=2)
LH = 24
X0, Y0 = 22, 66
CHAR_W = FONT.getlength("M")

CMD1 = "node dist/cli.js scan synthetic-app --out demo-output --demo --fail-on none"
CMD2A = "node dist/cli.js agility plan demo-output/report.json --out demo-agility \\"
CMD2B = "  --kem ml-kem-768 --signature ml-dsa-65 --backup-signature slh-dsa-sha2-128s"

OUT1 = [
    [("M2PQC Exposure Toolkit", CYAN)],
    [("Findings: 21 (", FG), ("10 critical", RED), (", 0 high)", FG)],
    [("Credential exposures: ", FG), ("3", YELLOW)],
    [("Quantum-vulnerable: ", FG), ("4", RED)],
    [("Baseline: 21 new, 0 resolved", DIM)],
    [("CBOM: schema valid; evidence redaction: verified", GREEN)],
    [("Artifacts:", DIM)],
    [("  demo-output/report.json", CYAN)],
    [("  demo-output/cbom.json", CYAN)],
    [("  demo-output/findings.sarif", CYAN)],
    [("  demo-output/remediation.md", CYAN)],
]
OUT2 = [
    [("Migration plan: ", FG), ("3 replacement(s)", GREEN), (", ", FG), ("1 manual review item(s)", YELLOW)],
    [("Targets: ", FG), ("ml-kem-768, ml-dsa-65, slh-dsa-sha2-128s", CYAN)],
    [("No source files were rewritten and no production cutover was performed.", DIM)],
    [("  demo-agility/agility-plan.json", CYAN)],
    [("  demo-agility/agility-self-test.json", CYAN)],
]

PROMPT = [("$ ", GREEN)]


def render(lines, cursor=False):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # macOS window chrome
    d.rectangle([0, 0, W, 44], fill=CHROME)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([18 + i * 22, 16, 30 + i * 22, 28], fill=c)
    t = "m2pqc demo - zsh"
    d.text(((W - FONT.getlength(t)) / 2, 15), t, font=FONT, fill=DIM)
    y = Y0
    for line in lines:
        x = X0
        for text, color in line:
            d.text((x, y), text, font=FONT_B if color in (CYAN, GREEN) else FONT, fill=color)
            x += FONT.getlength(text)
        y += LH
    if cursor:
        cx = X0 + (FONT.getlength("".join(t for t, _ in lines[-1])) if lines else 0)
        cy = Y0 + LH * (len(lines) - 1)
        d.rectangle([cx + 2, cy, cx + 11, cy + 17], fill=FG)
    return img


frames = []
def add(img, n=1):
    frames.extend([img] * n)

def type_command(cmd, pre_lines, prompt=None):
    prompt = prompt or PROMPT
    shown = list(pre_lines)
    for i in range(0, len(cmd), 2):
        add(render(shown + [prompt + [(cmd[: i + 2], FG)]], cursor=True))
    return shown + [prompt + [(cmd, FG)]]

def show_output(lines_so_far, out, per_frame=1, hold=0):
    for i in range(0, len(out), per_frame):
        add(render(lines_so_far + out[: i + per_frame]), 1)
    if hold:
        add(render(lines_so_far + out), hold)

blank = render([PROMPT], cursor=True)
add(blank, FPS)  # 1s idle prompt

lines = type_command(CMD1, [])
add(render(lines, cursor=True), int(FPS * 0.5))
show_output(lines, OUT1, per_frame=2)
lines = lines + OUT1
add(render(lines), int(FPS * 1.6))

lines = type_command(CMD2A, lines)
lines = type_command(CMD2B, lines, prompt=[("> ", GREEN)])
add(render(lines, cursor=True), int(FPS * 0.5))
show_output(lines, OUT2, per_frame=2)
lines = lines + OUT2
add(render(lines), FPS * 3)  # final hold

frames[0].save(
    "/Users/mauricio_ff/Documents/Kimi/Workspaces/M2PQC/assets/demo.gif",
    save_all=True,
    append_images=frames[1:],
    duration=int(1000 / FPS),
    loop=0,
    optimize=True,
)
print(f"frames={len(frames)} duration={len(frames)/FPS:.1f}s")
