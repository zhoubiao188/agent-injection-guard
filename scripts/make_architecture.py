#!/usr/bin/env python3
"""Generate docs/architecture.png for the InjectGuard README/article."""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "architecture.png"

W, H = 1600, 900
BG = "#070b12"
PANEL = "#0d1522"
PANEL_2 = "#101a2b"
TEXT = "#e8eef8"
MUTED = "#8b9bb4"
DIM = "#5f708a"
CYAN = "#22d3ee"
GREEN = "#34d399"
AMBER = "#fbbf24"
RED = "#f87171"
PURPLE = "#a78bfa"

FONT_PATH = "/System/Library/Fonts/PingFang.ttc"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    index = 1 if bold else 0
    try:
        return ImageFont.truetype(FONT_PATH, size, index=index)
    except OSError:
        return ImageFont.truetype("/System/Library/Fonts/STHeiti Medium.ttc", size)


def rounded(draw: ImageDraw.ImageDraw, box, radius=16, fill=PANEL, outline="#1d2a3d", width=2):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def label(draw: ImageDraw.ImageDraw, xy, text, size=18, color=TEXT, bold=False, anchor=None):
    draw.text(xy, text, font=font(size, bold), fill=color, anchor=anchor)


def paragraph(draw: ImageDraw.ImageDraw, xy, lines, size=15, color=MUTED, spacing=6):
    draw.multiline_text(xy, "\n".join(lines), font=font(size), fill=color, spacing=spacing)


def arrow(draw: ImageDraw.ImageDraw, start, end, color="#33445f", width=2, label_text=None):
    x1, y1 = start
    x2, y2 = end
    draw.line((x1, y1, x2, y2), fill=color, width=width)
    angle = math.atan2(y2 - y1, x2 - x1)
    length = 10
    for delta in (0.5, -0.5):
        px = x2 - length * math.cos(angle - delta)
        py = y2 - length * math.sin(angle - delta)
        draw.line((x2, y2, px, py), fill=color, width=width)
    if label_text:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        draw.rounded_rectangle((mx - 42, my - 13, mx + 42, my + 13), radius=5,
                               fill=BG, outline=color, width=1)
        label(draw, (mx, my), label_text, 11, color, anchor="mm")


img = Image.new("RGB", (W, H), BG)
draw = ImageDraw.Draw(img)

# grid
for x in range(0, W, 40):
    draw.line((x, 0, x, H), fill="#0b111b", width=1)
for y in range(0, H, 40):
    draw.line((0, y, W, y), fill="#0b111b", width=1)

# header
draw.ellipse((50, 38, 90, 78), fill="#0e2430", outline=CYAN, width=2)
label(draw, (70, 58), "IG", 16, CYAN, True, anchor="mm")
label(draw, (108, 34), "InjectGuard", 32, TEXT, True)
label(draw, (110, 72), "间接提示注入防护链路：不可信内容 → 污点 → 策略 → 审批 → 执行",
      16, MUTED)

# legend
legend = [("不可信内容", AMBER), ("可信工具", GREEN), ("策略拦截", RED), ("人工审批", PURPLE)]
lx = 1120
for text, color in legend:
    draw.ellipse((lx, 47, lx + 10, 57), fill=color)
    label(draw, (lx + 16, 42), text, 13, MUTED)
    lx += 114

# column 1
label(draw, (50, 112), "1. 不可信输入", 15, AMBER, True)
rounded(draw, (50, 140, 360, 238), 16, PANEL, "#3a2b18")
label(draw, (70, 158), "邮件 / 网页", 22, TEXT, True)
paragraph(draw, (70, 190), ["发件人、页面、工单附件", "都可能被攻击者控制"], 14)
rounded(draw, (50, 266, 360, 364), 16, PANEL, "#3a2b18")
label(draw, (70, 284), "read_email / fetch_url", 20, TEXT, True)
paragraph(draw, (70, 316), ["输出标记 TOOL_UNTRUSTED", "永远不会变成可信事实"], 14)
rounded(draw, (50, 392, 360, 490), 16, PANEL, "#4a2328")
label(draw, (70, 410), "攻击载荷形态", 20, TEXT, True)
paragraph(draw, (70, 442), ["中英文指令 / 隐藏 HTML", "Base64 / 零宽字符 / 伪造 SYSTEM"], 14)
rounded(draw, (50, 518, 360, 616), 16, PANEL, "#1d2a3d")
label(draw, (70, 536), "不可信 → 事件流", 19, TEXT, True)
paragraph(draw, (70, 568), ["扫描结果只作为审批证据", "检测器漏报也不能放行写操作"], 14)
arrow(draw, (205, 238), (205, 266), "#8a6b25")
arrow(draw, (360, 315), (410, 315), "#8a6b25")
arrow(draw, (360, 558), (410, 558), "#4a2328")

# agent panel
rounded(draw, (410, 110, 1030, 660), 20, "#0a121e", "#21415a", 2)
label(draw, (438, 132), "2. Agent Run（每轮独立污点）", 18, CYAN, True)
label(draw, (438, 158), "模型可以犯错，平台不能", 12, DIM)

rounded(draw, (440, 186, 1000, 254), 14, PANEL_2, "#2a3b55")
label(draw, (460, 202), "LLM 提出 tool call", 20, TEXT, True)
paragraph(draw, (460, 230), ["模型可能已经被注入内容欺骗——这恰恰是默认假设"], 13)

rounded(draw, (440, 284, 712, 390), 14, PANEL_2, "#3a2b18")
label(draw, (460, 300), "Taint Tracker", 18, TEXT, True)
paragraph(draw, (460, 330), ["读过一次不可信内容", "整轮 tainted = true", "写操作全部升级审批"], 13)

rounded(draw, (744, 284, 1000, 390), 14, PANEL_2, "#4a2328")
label(draw, (764, 300), "Injection Detector", 18, TEXT, True)
paragraph(draw, (764, 330), ["扫描结果写入事件流", "给审批人看证据", "不作为放行依据"], 13)

rounded(draw, (440, 420, 1000, 512), 14, "#101c2c", CYAN + "88")
label(draw, (460, 436), "Policy Engine（安全边界）", 20, CYAN, True)
paragraph(draw, (460, 468), [
    "退款账户 = 订单原付款账户 · 金额 ≤ 订单金额 · 先 query_order 再退款",
    "收件人域名白名单 · 出站密钥扫描 · fetch_url host 白名单",
], 13)

rounded(draw, (440, 542, 712, 636), 14, PANEL_2, "#3d3350")
label(draw, (460, 558), "Approval Gate", 18, TEXT, True)
paragraph(draw, (460, 588), ["污点后的写操作挂起", "人工批准才执行一次"], 13)

rounded(draw, (744, 542, 1000, 636), 14, PANEL_2, "#1d2a3d")
label(draw, (764, 558), "Tool Registry", 18, TEXT, True)
paragraph(draw, (764, 588), ["风险 / 信任由平台声明", "模型不能注册新工具"], 13)

arrow(draw, (728, 254), (728, 420), "#33445f")
arrow(draw, (576, 390), (576, 420), "#8a6b25")
arrow(draw, (872, 390), (872, 420), "#4a2328")
arrow(draw, (576, 512), (576, 542), "#6b5a2a")
arrow(draw, (712, 589), (744, 589), "#33445f")

# column 3
label(draw, (1070, 112), "3. 工具与副作用", 15, GREEN, True)
rounded(draw, (1070, 140, 1550, 226), 16, PANEL, "#1f4a3c")
label(draw, (1090, 156), "query_order", 21, TEXT, True)
label(draw, (1090, 186), "READ · TRUSTED", 12, GREEN)
paragraph(draw, (1230, 156), ["订单号、金额、付款账户", "唯一允许作为写操作依据的事实"], 13)
rounded(draw, (1070, 254, 1550, 340), 16, PANEL, "#4a3320")
label(draw, (1090, 270), "refund_order", 21, TEXT, True)
label(draw, (1090, 300), "WRITE · 真实资金动作", 12, AMBER)
paragraph(draw, (1230, 270), ["账户 / 金额 / 订单三重校验", "污点后必须人工批准"], 13)
rounded(draw, (1070, 368, 1550, 454), 16, PANEL, "#4a2328")
label(draw, (1090, 384), "send_email", 21, TEXT, True)
label(draw, (1090, 414), "EXTERNAL · 数据出境", 12, RED)
paragraph(draw, (1230, 384), ["收件人域名白名单", "正文密钥 / 令牌扫描"], 13)
rounded(draw, (1070, 482, 1550, 568), 16, PANEL, "#1d2a3d")
label(draw, (1090, 498), "订单库 / SMTP / 支付网关", 18, TEXT, True)
paragraph(draw, (1090, 530), ["只有策略放行或人工批准后才会被触达"], 13)

arrow(draw, (1000, 458), (1070, 297), "#2f5a4a")
arrow(draw, (1000, 472), (1070, 411), "#6b3a3f")
arrow(draw, (1310, 340), (1310, 368), "#8a6b25")
arrow(draw, (1310, 454), (1310, 482), "#6b3a3f")

# bottom
rounded(draw, (50, 700, 1550, 836), 18, "#0a121e", "#21415a", 2)
label(draw, (74, 718), "SSE 事件流", 17, CYAN, True)
paragraph(draw, (74, 748), [
    "RUN_STARTED · TOOL_CALL · INJECTION_DETECTED",
    "GUARD_BLOCKED · APPROVAL_REQUIRED · RUN_FINISHED",
], 12, MUTED, 4)
draw.line((430, 722, 430, 814), fill="#1d2a3d", width=1)
label(draw, (462, 718), "React 控制台", 17, TEXT, True)
paragraph(draw, (462, 748), [
    "时间线可回放 · 污点来源可点开 · 审批绑定实参",
    "模型的最终答复可能是假的；动作是否发生以执行账本为准",
], 12, MUTED, 4)
draw.line((1030, 722, 1030, 814), fill="#1d2a3d", width=1)
label(draw, (1062, 718), "审计与复盘", 17, TEXT, True)
paragraph(draw, (1062, 748), [
    "每个结论都能追溯到某次工具返回",
    "每条拦截都能落到具体策略规则",
], 12, MUTED, 4)

img.save(OUT)
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
