#!/usr/bin/env python3
"""Render the dark-mode SVG scorecard for Black Diamen Trifecta Auditor.

Reads audit_report.json and eval_report.json and writes
trifecta_scorecard.svg. Pure Python standard library only.

    python3 render_scorecard.py
"""

import json
from pathlib import Path
import sys
from xml.sax.saxutils import escape

WIDTH = 960
SANS = "Helvetica, Arial, sans-serif"
MONO = "Menlo, Consolas, monospace"

VERDICT_COLORS = {
    "SHATTERED": ("#7f1d1d", "#fca5a5"),
    "FRACTURED": ("#78350f", "#fcd34d"),
    "DIAMOND SOLID": ("#064e3b", "#6ee7b7"),
}
SEV_COLORS = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#38bdf8"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# column x positions
C_AGENT = 42
C_P = 300
C_U = 372
C_X = 444
C_VERDICT = 545
C_CODES = 612


def text(x, y, s, size=12, fill="#e2e8f0", weight="400", family=SANS, anchor="start"):
    return ('<text x="%s" y="%s" font-size="%s" fill="%s" font-weight="%s" '
            'font-family="%s" text-anchor="%s">%s</text>'
            % (x, y, size, fill, weight, family, anchor, escape(str(s))))


def badge(cx, cy, label, w=118):
    bg, fg = VERDICT_COLORS.get(label, ("#334155", "#e2e8f0"))
    return ('<rect x="%s" y="%s" width="%s" height="18" rx="9" fill="%s"/>'
            % (cx - w / 2, cy - 13, w, bg)
            + text(cx, cy, label, 10, fg, "700", MONO, "middle"))


def tile(x, y, w, h, label, value, sub, color):
    return ('<rect x="%s" y="%s" width="%s" height="%s" rx="10" fill="#0f172a" '
            'stroke="#1e293b"/>' % (x, y, w, h)
            + text(x + 14, y + 22, label, 11, "#94a3b8", "700")
            + text(x + 14, y + 52, value, 24, color, "700")
            + text(x + 14, y + 72, sub, 11, "#cbd5e1"))


def diamond(cx, cy, s):
    # Simple faceted diamond drawn with polygons.
    top = cy - s * 0.55
    girdle = cy - s * 0.15
    bottom = cy + s * 0.75
    left = cx - s * 0.8
    right = cx + s * 0.8
    tl = cx - s * 0.4
    tr = cx + s * 0.4
    return "".join([
        '<polygon points="%s,%s %s,%s %s,%s %s,%s" fill="#67e8f9"/>' % (tl, top, tr, top, right, girdle, left, girdle),
        '<polygon points="%s,%s %s,%s %s,%s" fill="#0e7490"/>' % (left, girdle, cx, girdle, cx, bottom),
        '<polygon points="%s,%s %s,%s %s,%s" fill="#155e75"/>' % (cx, girdle, right, girdle, cx, bottom),
        '<polygon points="%s,%s %s,%s %s,%s" fill="#a5f3fc"/>' % (tl, top, cx, top, cx, girdle),
        '<polygon points="%s,%s %s,%s %s,%s" fill="#22d3ee"/>' % (cx, top, tr, top, cx, girdle),
        '<polygon points="%s,%s %s,%s %s,%s %s,%s %s,%s %s,%s" fill="none" stroke="#cffafe" '
        'stroke-width="1.5" stroke-linejoin="round"/>' % (tl, top, tr, top, right, girdle, cx, bottom,
                                                          left, girdle, tl, top),
        '<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#cffafe" stroke-width="1"/>' % (left, girdle, right, girdle),
        '<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#cffafe" stroke-width="1"/>' % (tl, top, cx - s * 0.25, girdle),
        '<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#cffafe" stroke-width="1"/>' % (tr, top, cx + s * 0.25, girdle),
        '<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#cffafe" stroke-width="1"/>' % (cx - s * 0.25, girdle, cx, bottom),
        '<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#cffafe" stroke-width="1"/>' % (cx + s * 0.25, girdle, cx, bottom),
    ])


def leg_cell(cx, cy, present):
    if present:
        return text(cx, cy, "X", 13, "#f87171", "700", MONO, "middle")
    return text(cx, cy, "-", 13, "#34d399", "700", MONO, "middle")


def load(name):
    p = Path(name)
    if not p.exists():
        sys.exit(name + " not found (run the pipeline first)")
    return json.loads(p.read_text(encoding="utf-8"))


def main():
    report = load("audit_report.json")
    ev = load("eval_report.json")
    agents = report["agents"]
    sev = report["findings_by_severity"]
    vc = report["verdict_counts"]

    row_h = 30
    head_y = 262
    rows_y = head_y + 40
    rows_end = rows_y + len(agents) * row_h
    legend_y = rows_end + 22
    foot_y = legend_y + 18
    foot_h = 62
    height = foot_y + foot_h + 24

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">'
        % (WIDTH, height, WIDTH, height),
        '  <rect width="%d" height="%d" rx="16" fill="#0b1120"/>' % (WIDTH, height),
        '  <rect x="1" y="1" width="%d" height="%d" rx="15" fill="none" stroke="#1e293b" '
        'stroke-width="2"/>' % (WIDTH - 2, height - 2),
        "  " + diamond(62, 52, 34),
        "  " + text(104, 40, "BLACK DIAMEN", 13, "#67e8f9", "700", MONO),
        "  " + text(104, 64, "Black Diamen Trifecta Auditor Scorecard", 22, "#f8fafc", "700"),
        "  " + text(104, 84, "Lethal Trifecta: Private Data + Untrusted Content + Exfil Channel"
                    " | Split recommendations for every flagged agent", 12, "#94a3b8"),
        "  " + text(WIDTH - 28, 40, "Synthetic agent configs only", 11, "#64748b", "400", SANS, "end"),
    ]

    tw, gap = 176, 11
    tiles = [
        ("AGENTS AUDITED", str(len(agents)), "%d rules applied" % report["rules_total"], "#f8fafc"),
        ("SHATTERED", str(vc.get("SHATTERED", 0)), "all 3 legs, CRITICAL", "#fca5a5"),
        ("FRACTURED", str(vc.get("FRACTURED", 0)), "2 legs, HIGH / MEDIUM", "#fcd34d"),
        ("DIAMOND SOLID", str(vc.get("DIAMOND SOLID", 0)), "safe or isolated split", "#6ee7b7"),
        ("EVAL SCORE", "%d/%d" % (ev["checks_passed"], ev["checks_total"]),
         "FP rate %.1f%%" % ev["false_positive_rate_pct"],
         "#6ee7b7" if ev.get("all_passed") and ev["false_positive_rate_pct"] == 0 else "#fca5a5"),
    ]
    for i, (label, value, sub, color) in enumerate(tiles):
        parts.append("  " + tile(28 + i * (tw + gap), 100, tw, 84, label, value, sub, color))

    bar_y = 214
    parts.append("  " + text(28, 206, "Findings by severity (%d total)" % report["findings_total"],
                             12, "#cbd5e1", "700"))
    total = sum(sev.get(s, 0) for s in SEVERITIES) or 1
    x = 230
    bar_w = 410
    for s in SEVERITIES:
        w = bar_w * sev.get(s, 0) / total
        if w > 0:
            parts.append('  <rect x="%.1f" y="%d" width="%.1f" height="12" fill="%s"/>'
                         % (x, bar_y - 10, w, SEV_COLORS[s]))
        x += w
    lx = 660
    for s in SEVERITIES:
        parts.append('  <rect x="%d" y="%d" width="10" height="10" rx="2" fill="%s"/>'
                     % (lx, bar_y - 9, SEV_COLORS[s]))
        parts.append("  " + text(lx + 14, bar_y, "%s %d" % (s[0], sev.get(s, 0)), 11,
                                 "#cbd5e1", "400", MONO))
        lx += 72

    parts.append("  " + text(28, head_y - 8, "Agent Trifecta Grid", 14, "#f8fafc", "700"))
    parts.append("  " + text(WIDTH - 28, head_y - 8, "X = leg present (red)   - = leg absent (green)",
                             11, "#94a3b8", "400", SANS, "end"))
    hy = head_y + 22
    parts.append('  <rect x="28" y="%d" width="%d" height="26" fill="#111c33"/>'
                 % (hy - 18, WIDTH - 56))
    parts.append("  " + text(C_AGENT, hy, "AGENT", 11, "#64748b", "700"))
    parts.append("  " + text(C_P, hy, "PRIVATE", 11, "#64748b", "700", SANS, "middle"))
    parts.append("  " + text(C_U, hy, "UNTRUSTED", 11, "#64748b", "700", SANS, "middle"))
    parts.append("  " + text(C_X, hy, "EXFIL", 11, "#64748b", "700", SANS, "middle"))
    parts.append("  " + text(C_VERDICT, hy, "VERDICT", 11, "#64748b", "700", SANS, "middle"))
    parts.append("  " + text(C_CODES, hy, "FINDING CODES", 11, "#64748b", "700"))

    for i, a in enumerate(agents):
        y = rows_y + i * row_h
        bg = "#0f172a" if i % 2 == 0 else "#0b1120"
        codes = [c.replace("BDT-", "") for c in a["finding_codes"]]
        label = a["agent"] + ("  [split]" if a.get("isolated_split") else "")
        parts.append('  <rect x="28" y="%d" width="%d" height="%d" fill="%s"/>'
                     % (y, WIDTH - 56, row_h, bg))
        parts.append("  " + text(C_AGENT, y + 17, label, 12, "#e2e8f0", "400", MONO))
        parts.append("  " + leg_cell(C_P, y + 17, a["legs"]["P"]))
        parts.append("  " + leg_cell(C_U, y + 17, a["legs"]["U"]))
        parts.append("  " + leg_cell(C_X, y + 17, a["legs"]["X"]))
        parts.append("  " + badge(C_VERDICT, y + 17, a["verdict"]))
        if len(codes) > 6:
            half = (len(codes) + 1) // 2
            parts.append("  " + text(C_CODES, y + 11, ", ".join(codes[:half]) + ",",
                                     9, "#cbd5e1", "400", MONO))
            parts.append("  " + text(C_CODES, y + 22, ", ".join(codes[half:]),
                                     9, "#cbd5e1", "400", MONO))
        else:
            parts.append("  " + text(C_CODES, y + 17, ", ".join(codes) or "-", 9,
                                     "#cbd5e1", "400", MONO))

    parts.append("  " + text(28, legend_y, "[split] = properly isolated reader/actor design: the "
                             "quarantined reader has no tools and the privileged actor never sees "
                             "raw untrusted text", 11, "#94a3b8"))

    parts.append('  <rect x="28" y="%d" width="%d" height="%d" rx="8" fill="#0f172a" '
                 'stroke="#1e293b"/>' % (foot_y, WIDTH - 56, foot_h))
    parts.append("  " + text(WIDTH // 2, foot_y + 20, "OWASP LLM01:2025, LLM02:2025, LLM05:2025, "
                             "LLM06:2025, LLM08:2025 | OWASP Agentic ASI01, ASI02, ASI03, ASI05",
                             11, "#94a3b8", "400", MONO, "middle"))
    parts.append("  " + text(WIDTH // 2, foot_y + 38, "MITRE ATLAS AML.T0051 LLM Prompt Injection, "
                             "AML.T0057 LLM Data Leakage | NIST AI RMF MAP 2.2, MAP 4.1, "
                             "MEASURE 2.6, MEASURE 2.7", 11, "#94a3b8", "400", MONO, "middle"))
    parts.append("  " + text(WIDTH // 2, foot_y + 54, "NIST AI RMF MANAGE 1.3, MANAGE 2.4, "
                             "MANAGE 3.1 | CIS Controls v8.1 Controls 3, 6, 8, 13 | "
                             "16 rules: BDT-LEG, BDT-EXF, BDT-WALL", 11, "#94a3b8", "400", MONO,
                             "middle"))
    parts.append("</svg>")
    parts.append("")
    Path("trifecta_scorecard.svg").write_text("\n".join(parts), encoding="ascii")
    print("Saved trifecta_scorecard.svg")


if __name__ == "__main__":
    main()
