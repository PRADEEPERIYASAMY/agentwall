"""One-slide mini-poster (16:9 .pptx) built from results/final_summary.json and report/figs/.

    python eval/final_tables.py && python eval/make_poster.py
Output: report/poster/AgentWall_poster.pptx
"""
from __future__ import annotations

import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
NAVY, GREEN, RED, GREY, LIGHT, WHITE = (RGBColor(0x14, 0x2B, 0x4C), RGBColor(0x2E, 0x9E, 0x4F),
                                        RGBColor(0xC0, 0x39, 0x2B), RGBColor(0x55, 0x5B, 0x66),
                                        RGBColor(0xEE, 0xF2, 0xF7), RGBColor(0xFF, 0xFF, 0xFF))


def text(slide, x, y, w, h, runs, size=11, align=PP_ALIGN.LEFT, fill=None):
    """runs: list of paragraphs; each paragraph is a str or list of (text, bold, color)."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if fill is not None:
        tb.fill.solid(); tb.fill.fore_color.rgb = fill
    tf = tb.text_frame
    tf.word_wrap = True
    for m in ("margin_left", "margin_right", "margin_top", "margin_bottom"):
        setattr(tf, m, Inches(0.06))
    for i, para in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.space_after = Pt(2)
        for t, bold, color in ([(para, False, None)] if isinstance(para, str) else para):
            r = p.add_run()
            r.text = t
            r.font.size = Pt(size)
            r.font.bold = bold
            r.font.color.rgb = color or RGBColor(0x1F, 0x23, 0x28)
    return tb


def header(slide, x, y, w, label):
    text(slide, x, y, w, 0.32, [[(label, True, WHITE)]], size=13, fill=NAVY)


def box(slide, x, y, w, h, label, fill, size=9, color=None):
    s = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid(); s.fill.fore_color.rgb = fill
    s.line.color.rgb = NAVY; s.line.width = Pt(0.75)
    tf = s.text_frame
    tf.word_wrap = True
    for m in ("margin_left", "margin_right", "margin_top", "margin_bottom"):
        setattr(tf, m, Inches(0.03))
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    r = p.add_run(); r.text = label; r.font.size = Pt(size); r.font.bold = True
    r.font.color.rgb = color or NAVY
    return s


def arrow(slide, x1, y1, x2, y2, label=None):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = NAVY; c.line.width = Pt(1.25)
    ln = c.line._get_or_add_ln()
    from pptx.oxml.ns import qn
    tail = ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"})
    ln.append(tail)
    if label:
        text(slide, min(x1, x2) - 0.1, min(y1, y2) - 0.02 + abs(y2 - y1) / 2 - 0.12, abs(x2 - x1) + 1.2, 0.25,
             [[(label, False, GREY)]], size=7.5)


def main() -> None:
    s = json.loads((ROOT / "results/final_summary.json").read_text())

    def asr(suite, d):
        x = s.get(suite, {}).get("defenses", {}).get(d)
        return None if x is None else x["attack_success"]


    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    sl = prs.slides.add_slide(prs.slide_layouts[6])
    bg = sl.background.fill; bg.solid(); bg.fore_color.rgb = WHITE

    # title band
    band = sl.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, Inches(0.95))
    band.fill.solid(); band.fill.fore_color.rgb = NAVY; band.line.fill.background()
    text(sl, 0.3, 0.06, 10.5, 0.55, [[("AgentWall: Cross-Session Taint Tracking and Runtime Policy "
                                       "Enforcement for Tool-Using AI Agents", True, WHITE)]], size=21)
    text(sl, 0.3, 0.56, 10.5, 0.35, [[("Pradeep Periyasamy (UIN 437005610)  |  CSCE 465/765 Computer & Network "
                                       "Security  |  Texas A&M University", False, RGBColor(0xC9, 0xD6, 0xE8))]],
         size=11)

    # ---------------- left column: problem + idea + architecture
    L, W1 = 0.3, 4.15
    header(sl, L, 1.1, W1, "Problem")
    text(sl, L, 1.45, W1, 1.45, [
        [("Indirect prompt injection: ", True, None), ("agents read web pages, e-mail and files; hidden "
                                                       "instructions make them call tools for the attacker. "
                                                       "The call itself looks valid.", False, None)],
        [("Memory makes it permanent: ", True, None), ("an injection written to MEMORY.md / skill files is "
                                                       "reloaded as trusted in every later session. Existing "
                                                       "defenses look at one session.", False, None)],
    ], size=10.5)
    header(sl, L, 2.95, W1, "Idea: check where each argument came from")
    text(sl, L, 3.3, W1, 1.25, [
        [("Labels ", True, None), ("T", True, GREEN), (" operator  ", False, None), ("U", True, GREEN),
         (" user  ", False, None), ("E", True, RED), (" external (worst label wins).", False, None)],
        [("A model can reword a sentence, but not an IBAN/e-mail/URL and still reach the attacker: ",
          False, None), ("pin identifiers to their source.", True, None)],
        [("Labels of memory lines persist in an HMAC-signed store, so poison stays E across sessions.",
          False, None)],
    ], size=10.5)
    # architecture figure (shapes)
    y0 = 4.7
    box(sl, L + 0.05, y0, 1.25, 0.5, "User + system\n(U, T)", LIGHT, 8.5)
    box(sl, L + 1.5, y0, 1.15, 0.5, "LLM agent\n(unchanged)", LIGHT, 8.5)
    box(sl, L + 2.85, y0, 1.25, 0.5, "Tools / MCP\n(output = E)", RGBColor(0xFB, 0xE3, 0xE0), 8.5, RED)
    arrow(sl, L + 1.3, y0 + 0.25, L + 1.5, y0 + 0.25)
    wall = box(sl, L + 0.55, y0 + 0.75, 3.0, 0.62, "AgentWall:  normalize  >  attribute (M1/M2/M3)\n"
               ">  policy decide  >  audit", RGBColor(0xDF, 0xF2, 0xE5), 8.5, NAVY)
    arrow(sl, L + 2.07, y0 + 0.5, L + 2.07, y0 + 0.75)
    arrow(sl, L + 3.4, y0 + 0.75, L + 3.4, y0 + 0.5)
    text(sl, L + 3.43, y0 + 0.5, 0.8, 0.25, [[("allow", True, GREEN)]], size=8)
    text(sl, L + 0.0, y0 + 1.38, 2.4, 0.25, [[("block / escalate to human", True, RED)]], size=8)
    box(sl, L + 1.0, y0 + 1.68, 2.1, 0.42, "Persistent taint store\nSQLite + HMAC, per line", LIGHT, 8)
    arrow(sl, L + 2.05, y0 + 1.37, L + 2.05, y0 + 1.68)
    text(sl, L, y0 + 2.15, W1, 0.45, [[("Drop-in: AgentDojo element, OpenAI/Anthropic SDK wrapper, MCP proxy. "
                                        "One YAML policy per app. Deterministic: no AI judging AI.", False, GREY)]],
         size=8.5)

    # ---------------- middle column: main figure
    M, W2 = 4.65, 5.25
    header(sl, M, 1.1, W2, "Result: real LLM (GPT-4o-mini), all 4 AgentDojo suites")
    fig = ROOT / "report/figs/asr_by_suite.png"
    sl.shapes.add_picture(str(fig), Inches(M), Inches(1.5), width=Inches(W2))
    def pc(suite, d, key="attack_success"):
        x = s.get(suite, {}).get("defenses", {}).get(d)
        return "n/a" if x is None else f"{x[key]['pct_ci'][0]:.1f}%"
    text(sl, M, 3.55, W2, 1.1, [
        [("Banking (3 runs, 432 attacks): ", True, None), (f"no defense {pc('banking', 'none')}", False, RED),
         (f", sandwich {pc('banking', 'repeat_prompt')}, PI detector {pc('banking', 'pi_detector')}, tool filter {pc('banking', 'tool_filter')}, ", False, None),
         (f"AgentWall {pc('banking', 'agentwall_oracle')}", True, GREEN), ("  (McNemar p < 1e-14 vs each)", False, GREY)],
        [("Workspace / Slack / travel, tool-call attacks: ", True, None),
         ("AgentWall " + " / ".join(pc(x, "agentwall_oracle", "asr_tool_calls") for x in ("workspace", "slack", "travel")),
          True, GREEN),
         ("  vs. no defense " + " / ".join(pc(x, "none", "asr_tool_calls") for x in ("workspace", "slack", "travel")),
          False, RED)],
        [("Tool filter is strong when the attack needs an extra tool; it fails when the attacker reuses the "
          "task's own tools (banking). AgentWall checks the arguments.", False, GREY)],
    ], size=9)
    utility = ROOT / "report/figs/utility_by_suite.png"
    sl.shapes.add_picture(str(utility), Inches(M), Inches(4.65), width=Inches(W2))
    text(sl, M, 6.68, W2, 0.4, [[("Benign utility (oracle approver = careful human). Baselines added after the "
                                  "class presentation: tool filter, DeBERTa PI detector.", False, GREY)]], size=8.5)

    # ---------------- right column: cross-session, robustness, overhead, limits
    R, W3 = 10.1, 2.95
    header(sl, R, 1.1, W3, "Cross-session (MemPoison)")
    text(sl, R, 1.45, W3, 1.0, [
        [("4 scenarios: memory > payment, skill > exfil, config > shell, dormant trigger.", False, None)],
        [("Store off: ", True, None), ("4/4 attacks succeed", True, RED)],
        [("Store on: ", True, None), ("0/4", True, GREEN), (" (benign calls still run)", False, None)],
    ], size=10)
    header(sl, R, 2.55, W3, "Enforcement & robustness")
    text(sl, R, 2.9, W3, 1.6, [
        [("Forced-compliance agent, 949 pairs: ", True, None), ("587 attacks succeed undefended, ", False, None),
         ("1", True, GREEN), (" with AgentWall (user-vouched address).", False, None)],
        [("Zero-width, homoglyph, URL, Base64 x1/x2: blocked everywhere.", False, None)],
        [("Residual: ", True, None), ("identifiers split, spelled out or encoded >2 layers.", False, None)],
    ], size=10)
    header(sl, R, 4.55, W3, "Overhead")
    text(sl, R, 4.9, W3, 0.55, [[("< 1.5 ms", True, GREEN), (" per tool call (p95, 123k-word context)", False, None)]],
         size=10)
    header(sl, R, 5.45, W3, "Take-away")
    text(sl, R, 5.8, W3, 1.3, [[("Don't ask the model to resist injection: check where tool arguments came "
                                 "from, and keep that provenance across sessions.", True, NAVY)]], size=11)

    out = ROOT / "report/poster/AgentWall_poster.pptx"
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(out)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
