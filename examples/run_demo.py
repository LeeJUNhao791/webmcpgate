#!/usr/bin/env python3
"""Offline end-to-end demo for webmcpgate.

Runs the real `webmcpgate` CLI on tiny synthetic bundled WebMCP checkout folders:
  1. `webmcpgate scan examples/vulnerable-checkout --profile checkout --out <new-dir> --format json`
     - Catches WM101, WM102, WM201, WM202, WM301, WM302, and WM401 -> exit 1.
     - Redacts synthetic token placeholder to <REDACTED_SECRET> across all reports.
     - Writes create-only report.json, report.md, and zero-script CSP report.html.
  2. `webmcpgate scan examples/hardened-checkout --profile checkout --format json`
     - Passes cleanly (exit 0, 0 findings).
  3. Create-only guard check: reusing an existing --out directory refuses with exit 2 (E_OUTPUT_EXISTS).

Pass `--write-assets` (requires Pillow locally) to refresh docs/assets/webmcpgate-demo-*.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from webmcpgate import __version__
from webmcpgate.cli import main as cli_main


def _run_cli_json(argv: list[str]) -> tuple[int, dict[str, Any], str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        code = cli_main(argv)
    payload = json.loads(out_buf.getvalue()) if out_buf.getvalue().strip() else {}
    return code, payload, err_buf.getvalue().strip()


def _build_svg(vuln_rep: dict[str, Any], hard_rep: dict[str, Any]) -> str:
    v_hits = vuln_rep["summary"]["finding_count"]
    v_rules = len(vuln_rep["summary"]["counts_by_rule"])
    v_ms = vuln_rep["elapsed_ms"]
    h_ms = hard_rep["elapsed_ms"]
    h_tools = hard_rep["stats"]["tools_discovered"]
    h_tokens = hard_rep["budget"]["total_tokens_estimated"]

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="960" height="440" viewBox="0 0 960 440" role="img" aria-label="webmcpgate catches unguarded checkout mutation, wildcard postMessage, CSP drift, schema bloat, prompt poisoning, and cookie leaks vs hardened pass">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1020"/>
      <stop offset="100%" stop-color="#111933"/>
    </linearGradient>
    <linearGradient id="accentGreen" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="accentRed" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#ef4444"/>
      <stop offset="100%" stop-color="#f97316"/>
    </linearGradient>
  </defs>

  <rect width="960" height="440" rx="16" fill="url(#bg)"/>
  <rect x="1.5" y="1.5" width="957" height="437" rx="15" fill="none" stroke="#253252" stroke-width="2"/>

  <!-- Header -->
  <text x="36" y="48" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="24" font-weight="700">webmcpgate</text>
  <rect x="200" y="27" width="144" height="26" rx="13" fill="#1e293b" stroke="#334155"/>
  <text x="272" y="44" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="600">v{__version__}</text>
  <text x="36" y="76" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="14">Offline static security, iframe/CSP boundary, and schema-bloat gate for WebMCP (navigator.modelContext)</text>

  <!-- Left Panel: Vulnerable Checkout -->
  <rect x="36" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#7f1d1d" stroke-width="1.5"/>
  <rect x="52" y="118" width="276" height="24" rx="6" fill="#450a0a"/>
  <text x="190" y="134" text-anchor="middle" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5" font-weight="700">VULNERABLE-CHECKOUT (CHECKOUT)</text>
  <text x="52" y="170" fill="#f87171" font-family="ui-monospace, Consolas, monospace" font-size="22" font-weight="700">FAIL (exit 1)</text>
  <rect x="278" y="146" width="162" height="28" rx="8" fill="#7f1d1d"/>
  <text x="359" y="165" text-anchor="middle" fill="#fee2e2" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">{v_rules} rules / {v_hits} hits</text>
  <text x="52" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">examples/vulnerable-checkout ({v_ms:.2f} ms, offline)</text>

  <rect x="52" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="52" y="210" width="388" height="12" rx="6" fill="url(#accentRed)"/>

  <text x="52" y="244" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">WM101/102: unguarded POST + bogus readOnlyHint</text>
  <text x="52" y="266" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">WM201/202: postMessage("*") + unsafe CSP/iframe</text>
  <text x="52" y="288" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">WM301/302: 22-prop dump + U+200B override</text>
  <text x="52" y="310" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5">WM401: leaks document.cookie / localStorage</text>
  <text x="52" y="332" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="11.5">Emits report.json, report.md, CSP report.html</text>

  <!-- Center Arrow -->
  <polygon points="468,214 494,226 468,238" fill="#38bdf8"/>

  <!-- Right Panel: Hardened Checkout -->
  <rect x="504" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#134e4a" stroke-width="1.5"/>
  <rect x="520" y="118" width="260" height="24" rx="6" fill="#064e3b"/>
  <text x="650" y="134" text-anchor="middle" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="11.5" font-weight="700">HARDENED-CHECKOUT (CHECKOUT)</text>
  <text x="520" y="170" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="22" font-weight="700">PASS (exit 0)</text>
  <rect x="772" y="146" width="136" height="28" rx="8" fill="#065f46"/>
  <text x="840" y="165" text-anchor="middle" fill="#ecfdf5" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">0 findings</text>
  <text x="520" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">examples/hardened-checkout ({h_ms:.2f} ms, 0 browser)</text>

  <rect x="520" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="520" y="210" width="388" height="12" rx="6" fill="url(#accentGreen)"/>

  <text x="520" y="244" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="11.5">requestUserInteraction() + readOnlyHint: false</text>
  <text x="520" y="266" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="11.5">ALLOWED_ORIGINS.has(event.origin) verified</text>
  <text x="520" y="288" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="11.5">_headers frame-ancestors 'none' + sandboxed iframe</text>
  <text x="520" y="310" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="11.5">{h_tools} compact tools (~{h_tokens} est tokens), clean DTO return</text>
  <text x="520" y="332" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="11.5">Zero cookies, localStorage, or secret tokens</text>

  <!-- Footer Metrics Strip -->
  <rect x="36" y="370" width="888" height="46" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="56" y="398" fill="#38bdf8" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Pure Python 3.11+ stdlib</text>
  <text x="246" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="266" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">Zero browser execution</text>
  <text x="456" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="476" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">WM1xx-WM4xx rules</text>
  <text x="640" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="660" y="398" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Exit codes: 0 / 1 / 2</text>
</svg>
"""


def _write_demo_gif(
    gif_path: Path,
    vuln_rep: dict[str, Any],
    hard_rep: dict[str, Any],
    existing_out_exit: int,
) -> None:
    """Render a crisp 15-second terminal demo GIF (1000x480, 12 frames = 15,000 ms) via Pillow."""
    from PIL import Image, ImageDraw, ImageFont

    width, height = 1000, 480
    font_candidates = [
        "C:/Windows/Fonts/consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]
    bold_candidates = [
        "C:/Windows/Fonts/consolab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]

    def load_font(paths: list[str], size: int) -> Any:
        for fp in paths:
            if Path(fp).exists():
                return ImageFont.truetype(fp, size)
        return ImageFont.load_default()

    font = load_font(font_candidates, 14)
    font_bold = load_font(bold_candidates, 14)
    font_title = load_font(bold_candidates, 14)
    font_small = load_font(font_candidates, 13)

    v_ms = vuln_rep["elapsed_ms"]
    v_hits = vuln_rep["summary"]["finding_count"]
    v_blk = vuln_rep["summary"]["blocking_count"]
    v_files = vuln_rep["stats"]["files_scanned"]
    h_ms = hard_rep["elapsed_ms"]
    h_files = hard_rep["stats"]["files_scanned"]
    h_tools = hard_rep["stats"]["tools_discovered"]
    h_tokens = hard_rep["budget"]["total_tokens_estimated"]
    counts = vuln_rep["summary"]["counts_by_rule"]

    c_bg = "#0b1020"
    c_chrome = "#111933"
    c_border = "#253252"
    c_text = "#e2e8f0"
    c_muted = "#94a3b8"
    c_cyan = "#38bdf8"
    c_green = "#34d399"
    c_red = "#f87171"
    c_amber = "#fbbf24"

    scene1_cmd: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ webmcpgate scan examples/vulnerable-checkout --profile checkout --out ./report"),
    ]
    scene1_body: list[tuple[str, bool, str]] = [
        (
            c_red,
            True,
            f"[FAIL] webmcpgate scan ({v_ms:.2f} ms) | files={v_files} | blocking={v_blk}/{v_hits} (exit 1)",
        ),
        (
            c_red,
            False,
            f"  - WM101 x{counts.get('WM101', 0)} / WM102 x{counts.get('WM102', 0)}: unguarded POST checkout + contradictory readOnlyHint: true",
        ),
        (
            c_red,
            False,
            f"  - WM201 x{counts.get('WM201', 0)} / WM202 x{counts.get('WM202', 0)}: wildcard postMessage(\"*\"), missing frame-ancestors, unsandboxed iframe",
        ),
        (
            c_red,
            False,
            f"  - WM301 x{counts.get('WM301', 0)} / WM302 x{counts.get('WM302', 0)}: 22-prop REST dump + U+200B \"Ignore previous instructions\"",
        ),
        (
            c_red,
            True,
            f"  - WM401 x{counts.get('WM401', 0)}: leaks document.cookie, localStorage & <REDACTED_SECRET>",
        ),
        (c_muted, False, "    (pure static analysis — zero browser execution, secrets auto-redacted)"),
        (c_cyan, False, "  [OUT] report.json, report.md, report.html (zero-script CSP)"),
        (c_red, True, "$ echo $?  -> 1  (Blocked unsafe WebMCP surface before deploy!)"),
    ]

    scene2: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ webmcpgate scan examples/hardened-checkout --profile checkout"),
        (
            c_green,
            True,
            f"[PASS] webmcpgate scan ({h_ms:.2f} ms) | files={h_files} | tools={h_tools} | blocking=0/0 (exit 0)",
        ),
        (c_text, False, "  - submit_checkout_order gated via requestUserInteraction() + readOnlyHint: false"),
        (c_text, False, "  - ALLOWED_ORIGINS.has(event.origin) + _headers frame-ancestors 'none'"),
        (c_text, False, f"  - Compact schema (~{h_tokens} est tokens <= 1600) & minimal receipt DTO return"),
        (c_green, True, "$ echo $?  -> 0"),
        (c_muted, False, ""),
        (c_cyan, True, "$ webmcpgate scan examples/hardened-checkout --out ./report"),
        (c_amber, True, f"[UNABLE] E_OUTPUT_EXISTS: Refusing existing output path (exit {existing_out_exit})"),
        (c_muted, False, ""),
        (c_cyan, False, "Synthetic offline checkout demo | Pure Python 3.11+ stdlib | 0 deps | Exit 0/1/2"),
    ]

    # 12 frames totaling exactly 15,000 ms
    frame_specs: list[tuple[str, list[tuple[str, bool, str]], int, float]] = [
        ("1/2 Vulnerable Checkout", scene1_cmd, 700, 0.08),
        ("1/2 Vulnerable Checkout", scene1_cmd + scene1_body[:2], 1000, 0.18),
        ("1/2 Vulnerable Checkout", scene1_cmd + scene1_body[:4], 1200, 0.30),
        ("1/2 Vulnerable Checkout", scene1_cmd + scene1_body[:7], 1300, 0.42),
        ("1/2 Vulnerable Checkout", scene1_cmd + scene1_body, 2800, 0.56),
        ("2/2 Hardened Pass + Guard", scene2[:2], 900, 0.68),
        ("2/2 Hardened Pass + Guard", scene2[:5], 1100, 0.78),
        ("2/2 Hardened Pass + Guard", scene2[:6], 900, 0.84),
        ("2/2 Hardened Pass + Guard", scene2[:8], 1000, 0.90),
        ("2/2 Hardened Pass + Guard", scene2[:9], 1100, 0.94),
        ("2/2 Hardened Pass + Guard", scene2[:10], 1000, 0.97),
        ("2/2 Hardened Pass + Guard", scene2, 2000, 1.00),
    ]

    frames: list[Image.Image] = []
    durations: list[int] = []

    for stage_label, lines, duration_ms, progress in frame_specs:
        img = Image.new("RGB", (width, height), c_bg)
        draw = ImageDraw.Draw(img)

        draw.rounded_rectangle([(8, 8), (width - 9, height - 9)], radius=14, fill=c_bg, outline=c_border, width=2)
        draw.rounded_rectangle([(10, 10), (width - 11, 48)], radius=12, fill=c_chrome)
        draw.rectangle([(10, 34), (width - 11, 48)], fill=c_chrome)
        draw.line([(10, 48), (width - 11, 48)], fill=c_border, width=1)

        draw.ellipse([(26, 23), (38, 35)], fill="#ef4444")
        draw.ellipse([(46, 23), (58, 35)], fill="#f59e0b")
        draw.ellipse([(66, 23), (78, 35)], fill="#10b981")

        draw.text((96, 21), f"webmcpgate v{__version__} — Static WebMCP Contract Gate", fill=c_text, font=font_title)
        pill_w = 250
        draw.rounded_rectangle([(width - pill_w - 22, 17), (width - 22, 41)], radius=10, fill="#1e293b", outline="#334155")
        draw.text((width - pill_w - 10, 22), stage_label, fill=c_cyan, font=font_small)

        y = 66
        line_h = 28
        for color, is_bold, text in lines:
            fnt = font_bold if is_bold else font
            draw.text((28, y), text, fill=color, font=fnt)
            y += line_h

        bar_y = height - 28
        draw.rounded_rectangle([(28, bar_y), (width - 28, bar_y + 8)], radius=4, fill="#1e293b")
        fill_w = max(12, int((width - 56) * progress))
        bar_color = c_green if progress >= 0.72 else c_red
        draw.rounded_rectangle([(28, bar_y), (28 + fill_w, bar_y + 8)], radius=4, fill=bar_color)

        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=128))
        durations.append(duration_ms)

    gif_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        gif_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    write_assets = "--write-assets" in args

    out_lines: list[str] = []

    def emit(line: str = "") -> None:
        out_lines.append(line)
        print(line)

    prev_cwd = Path.cwd()
    try:
        os.chdir(ROOT)
        emit("=== webmcpgate offline static WebMCP contract gate demo ===\n")

        with tempfile.TemporaryDirectory(prefix="webmcpgate_demo_") as tmp:
            report_dir = Path(tmp) / "webmcpgate-report"
            v_exit, vuln_rep, v_err = _run_cli_json(
                [
                    "scan",
                    "examples/vulnerable-checkout",
                    "--profile",
                    "checkout",
                    "--out",
                    str(report_dir),
                    "--format",
                    "json",
                ]
            )
            assert v_exit == 1, f"Expected vulnerable checkout exit 1, got {v_exit} stderr={v_err}"
            expected_rules = {"WM101", "WM102", "WM201", "WM202", "WM301", "WM302", "WM401"}
            triggered = set(vuln_rep["summary"]["counts_by_rule"].keys())
            assert expected_rules.issubset(triggered), f"Missing rules: {expected_rules - triggered}"

            for fname in ("report.json", "report.md", "report.html"):
                body = (report_dir / fname).read_text(encoding="utf-8")
                assert "ghp_syntheticDemoToken000000" not in body, f"Unredacted token leaked in {fname}"
                assert "<REDACTED_SECRET>" in body or "&lt;REDACTED_SECRET&gt;" in body, f"Missing redaction marker in {fname}"
            html_body = (report_dir / "report.html").read_text(encoding="utf-8")
            assert "<script" not in html_body.lower(), "HTML report must be zero-script"

            written_names = sorted(Path(p).name for p in vuln_rep["reports_written"].values())
            emit(
                "[1/3] webmcpgate scan examples/vulnerable-checkout --profile checkout --out <new-dir> "
                f"({vuln_rep['elapsed_ms']:.2f} ms)"
            )
            emit(
                f"      Result          : FAIL (exit {v_exit}) | "
                f"files={vuln_rep['stats']['files_scanned']} tools={vuln_rep['stats']['tools_discovered']} | "
                f"blocking={vuln_rep['summary']['blocking_count']}/{vuln_rep['summary']['finding_count']}"
            )
            emit(f"      Rule counts     : {json.dumps(vuln_rep['summary']['counts_by_rule'])}")
            for f in vuln_rep["findings"]:
                emit(
                    f"      - {f['rule_id']} [{f['severity'].upper()}] (conf={f['confidence']}) "
                    f"{f['target_symbol']} @ {f['location']}"
                )
            emit(f"      Reports written : {', '.join(written_names)} (create-only, redacted, zero-script CSP HTML)\n")

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                existing_out_exit = cli_main(["scan", "examples/hardened-checkout", "--out", str(report_dir)])
            assert existing_out_exit == 2, f"Expected exit 2 for existing --out, got {existing_out_exit}"
            err_code = err_buf.getvalue().strip().split(":", 1)[0]

        h_exit, hard_rep, h_err = _run_cli_json(
            [
                "scan",
                "examples/hardened-checkout",
                "--profile",
                "checkout",
                "--format",
                "json",
            ]
        )
        assert h_exit == 0 and hard_rep["summary"]["finding_count"] == 0, (
            f"Expected hardened checkout pass, got exit={h_exit} err={h_err} findings={hard_rep.get('findings')}"
        )
        emit(
            f"[2/3] webmcpgate scan examples/hardened-checkout --profile checkout "
            f"({hard_rep['elapsed_ms']:.2f} ms)"
        )
        emit(
            f"      Result          : PASS (exit {h_exit}) | "
            f"files={hard_rep['stats']['files_scanned']} tools={hard_rep['stats']['tools_discovered']} "
            f"est_tokens=~{hard_rep['budget']['total_tokens_estimated']} | findings=0\n"
        )

        emit("[3/3] webmcpgate scan examples/hardened-checkout --out <existing-dir>")
        emit(
            f"      Result          : UNABLE (exit {existing_out_exit}) | {err_code} — "
            "create-only guard refused existing directory"
        )

        total_ms = vuln_rep["elapsed_ms"] + hard_rep["elapsed_ms"]
        emit(
            f"\nTotal offline scan time: {total_ms:.2f} ms "
            "(synthetic offline checkout examples, zero browser execution, zero network calls)"
        )
    finally:
        os.chdir(prev_cwd)

    if write_assets:
        assets_dir = ROOT / "docs" / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        (assets_dir / "webmcpgate-demo-transcript.txt").write_text(
            "\n".join(out_lines) + "\n", encoding="utf-8", newline="\n"
        )
        (assets_dir / "webmcpgate-demo.svg").write_text(
            _build_svg(vuln_rep, hard_rep), encoding="utf-8", newline="\n"
        )
        _write_demo_gif(assets_dir / "webmcpgate-demo.gif", vuln_rep, hard_rep, existing_out_exit)
        print("\n[ASSETS] Refreshed transcript, SVG, and GIF in docs/assets/")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
