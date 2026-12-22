"""Create-only report emitters: text, report.json, PR-ready report.md, and zero-script CSP report.html."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from webmcpgate.safety import (
    create_output_dir,
    redact_data,
    redact_text,
    write_create_only_file,
)

CSP_POLICY = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none';"
)


def _esc(val: Any) -> str:
    return html.escape(redact_text(str(val), scrub_secret_tokens=True), quote=True)


def render_report_text(report: dict[str, Any], written: dict[str, str] | None = None) -> str:
    """Render concise redacted terminal summary."""
    safe = redact_data(report, scrub_secret_tokens=True)
    stats = safe["stats"]
    summary = safe["summary"]
    budget = safe["budget"]
    status = str(safe["status"]).upper()

    lines: list[str] = [
        (
            f"[{status}] webmcpgate scan ({safe['elapsed_ms']} ms) | target={safe['target']} ({safe['target_kind']}) | "
            f"profile={safe['profile']} | blocking={summary['blocking_count']}/{summary['finding_count']} "
            f"(fail-on={safe['fail_on']}, exit={safe['exit_code']})"
        ),
        (
            f"  Scanned: {stats.get('files_scanned', 0)} file(s) ({stats.get('bytes_read', 0):,} B) | "
            f"tools={stats.get('tools_discovered', 0)} csp={stats.get('csp_policies_found', 0)} "
            f"iframes={stats.get('iframes_found', 0)} postMessage={stats.get('postmessage_sites', 0)}"
        ),
        (
            f"  Schema budget (static chars/4 est): ~{budget.get('total_tokens_estimated', 0)} / "
            f"{budget.get('max_catalog_tokens_budget', 0)} tokens | "
            f"max_props={budget.get('max_properties_seen', 0)}/{budget.get('max_properties_budget', 0)}"
        ),
    ]

    for item in safe.get("findings", []):
        lines.append(
            f"  - {item['rule_id']} [{item['severity'].upper()}] (conf={item['confidence']}) "
            f"{item['target_symbol']} @ {item['location']}: {item['message']}"
        )

    if written:
        names = ", ".join(Path(p).name for p in written.values())
        lines.append(f"  Reports written (create-only): {names}")

    return redact_text("\n".join(lines) + "\n", scrub_secret_tokens=True)


def render_report_json(report: dict[str, Any]) -> str:
    """Render canonical redacted JSON report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    return json.dumps(safe, indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def render_report_markdown(report: dict[str, Any]) -> str:
    """Render PR-ready, redacted GitHub-flavored Markdown report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    stats = safe["stats"]
    summary = safe["summary"]
    budget = safe.get("budget", {})
    status = str(safe["status"]).upper()

    lines: list[str] = [
        f"# webmcpgate Static WebMCP Gate Report — {status}",
        "",
        f"- **Version**: `webmcpgate {safe['webmcpgate_version']}`",
        f"- **Target**: `{safe['target']}` (`{safe['target_kind']}`)",
        f"- **Profile**: `{safe['profile']}`",
        f"- **Scope Status**: `{safe['scope_status']}` — {safe['scope_note']}",
        f"- **Verdict**: `{safe['status']}` (exit `{safe['exit_code']}`, fail-on `{safe['fail_on']}`)",
        f"- **Elapsed**: `{safe['elapsed_ms']} ms`",
        (
            f"- **Surface Scanned**: `{stats.get('files_scanned', 0)}` file(s) (`{stats.get('bytes_read', 0):,} B`) | "
            f"`{stats.get('tools_discovered', 0)}` tool(s), `{stats.get('csp_policies_found', 0)}` CSP policy(ies), "
            f"`{stats.get('iframes_found', 0)}` iframe(s), `{stats.get('postmessage_sites', 0)}` postMessage site(s)"
        ),
        f"- **Findings (blocking / total)**: `{summary['blocking_count']} / {summary['finding_count']}`",
        "",
        "## Schema & Catalog Static Budget",
        "",
        "| Metric | Observed | Profile Budget |",
        "| :--- | :---: | :---: |",
        f"| Discovered WebMCP Tools | `{budget.get('tool_count', 0)}` | `<= {budget.get('max_tools_budget', 0)}` |",
        f"| Estimated Catalog Tokens *(static chars/4)* | `~{budget.get('total_tokens_estimated', 0)}` | `<= {budget.get('max_catalog_tokens_budget', 0)}` |",
        f"| Max Properties per Tool | `{budget.get('max_properties_seen', 0)}` | `<= {budget.get('max_properties_budget', 0)}` |",
        f"| Max Schema Nesting Depth | `{budget.get('max_schema_depth_seen', 0)}` | `<= {budget.get('max_schema_depth_budget', 0)}` |",
        "",
        "> *Note: Token counts are deterministic static estimates (`chars / 4`), NOT live LLM tokenizer metrics.*",
        "",
    ]

    if safe.get("input_fingerprints"):
        lines.extend(
            [
                "## Input SHA-256 Fingerprints",
                "",
                "| File | Size (B) | SHA-256 |",
                "| :--- | ---: | :--- |",
            ]
        )
        for fp in safe["input_fingerprints"]:
            lines.append(f"| `{fp['path']}` | {fp['size_bytes']:,} | `{fp['sha256']}` |")
        lines.append("")

    if summary["counts_by_rule"]:
        lines.extend(
            [
                "## Findings by Rule",
                "",
                "| Rule | Count |",
                "| :--- | :---: |",
            ]
        )
        for rid, cnt in sorted(summary["counts_by_rule"].items()):
            lines.append(f"| `{rid}` | {cnt} |")
        lines.append("")

    findings = safe.get("findings", [])
    if not findings:
        lines.extend(
            [
                "## Findings",
                "",
                "Zero `WM1xx`/`WM2xx`/`WM3xx`/`WM4xx` findings detected.",
                "",
            ]
        )
    else:
        lines.extend(["## Findings", ""])
        for idx, item in enumerate(findings, start=1):
            lines.append(
                f"### {idx}. `{item['rule_id']}` ({item['rule_name']}) — `{item['severity'].upper()}`"
            )
            lines.append("")
            lines.append(item["message"])
            lines.append("")
            lines.append(f"- **Symbol**: `{item['target_symbol']}`")
            lines.append(f"- **Location**: `{item['location']}`")
            lines.append(f"- **Confidence**: `{item['confidence']}` | **Blocking**: `{item['blocking']}`")
            lines.append(f"- **Evidence**: `{item['snippet']}`")
            lines.append(f"- **Detail**: `{item['detail']}`")
            lines.append(f"- **Remediation**: {item['remediation']}")
            lines.append("")

    lines.extend(
        [
            "---",
            "*Generated offline by `webmcpgate` (zero browser execution; host user paths redacted to `<USER_HOME>`, secret prefixes scrubbed to `<REDACTED_SECRET>`). Static analysis complements, and does not replace, runtime browser testing.*",
            "",
        ]
    )

    return redact_text("\n".join(lines), scrub_secret_tokens=True)


def render_report_html(report: dict[str, Any]) -> str:
    """Render a zero-script, CSP-hardened standalone HTML audit report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    stats = safe["stats"]
    summary = safe["summary"]
    budget = safe.get("budget", {})
    status = str(safe["status"]).lower()
    is_pass = status == "pass"
    badge_bg = "#065f46" if is_pass else "#7f1d1d"
    badge_fg = "#6ee7b7" if is_pass else "#fca5a5"
    status_label = "PASS (EXIT 0)" if is_pass else "FAIL (EXIT 1)"

    finding_blocks: list[str] = []
    for item in safe.get("findings", []):
        sev = str(item.get("severity", "medium")).lower()
        sev_color = "#f87171" if sev == "high" else ("#fbbf24" if sev == "medium" else "#38bdf8")
        finding_blocks.append(
            '<section class="finding">'
            '<div class="finding-head">'
            f'<span class="rule">{_esc(item["rule_id"])}</span>'
            f'<span class="rname">{_esc(item["rule_name"])}</span>'
            f'<span class="sev" style="color:{sev_color}">{_esc(sev.upper())}</span>'
            f'<span class="conf">conf={_esc(item["confidence"])}</span>'
            f'<span class="fam">{_esc(item["location"])}</span>'
            "</div>"
            f'<p class="msg">{_esc(item["message"])}</p>'
            f'<pre class="detail">{_esc(item["snippet"])}\n{_esc(item["detail"])}</pre>'
            f'<p class="remedy"><strong>Remediation:</strong> {_esc(item["remediation"])}</p>'
            "</section>"
        )

    findings_section = (
        "\n".join(finding_blocks)
        if finding_blocks
        else '<section class="finding"><p class="msg">Zero WM1xx/WM2xx/WM3xx/WM4xx findings detected.</p></section>'
    )

    fp_rows = "\n".join(
        f'<tr><td class="mono">{_esc(fp["path"])}</td><td class="num">{_esc(fp["size_bytes"])}</td>'
        f'<td class="mono">{_esc(fp["sha256"])}</td></tr>'
        for fp in safe.get("input_fingerprints", [])
    )

    meta_line = (
        f"webmcpgate {_esc(safe['webmcpgate_version'])} &middot; "
        f"target={_esc(safe['target'])} ({_esc(safe['target_kind'])}) &middot; "
        f"profile={_esc(safe['profile'])} &middot; "
        f"{_esc(safe['elapsed_ms'])} ms"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{html.escape(CSP_POLICY, quote=False)}">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>webmcpgate Static WebMCP Gate Report — {_esc(status.upper())}</title>
  <style>
    body {{
      margin: 0;
      padding: 28px;
      background: #0b1020;
      color: #e2e8f0;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 1040px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 20px 24px;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 12px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0; font-size: 22px; font-family: ui-monospace, Consolas, monospace; }}
    h2 {{ margin: 22px 0 10px; font-size: 16px; color: #f8fafc; font-family: ui-monospace, Consolas, monospace; }}
    .badge {{
      padding: 6px 14px;
      border-radius: 999px;
      font-family: ui-monospace, Consolas, monospace;
      font-weight: 700;
      font-size: 13px;
      background: {badge_bg};
      color: {badge_fg};
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .card {{
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }}
    .value {{ font-size: 18px; font-weight: 700; font-family: ui-monospace, Consolas, monospace; margin-top: 4px; }}
    .sub {{ font-size: 11px; color: #64748b; font-family: ui-monospace, Consolas, monospace; margin-top: 2px; }}
    .finding {{
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 14px;
    }}
    .finding-head {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 8px;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 13px;
    }}
    .rule {{ background: #1e293b; color: #38bdf8; padding: 2px 8px; border-radius: 6px; font-weight: 700; }}
    .rname {{ color: #f8fafc; font-weight: 600; }}
    .conf {{ color: #94a3b8; font-size: 12px; }}
    .fam {{ color: #cbd5e1; margin-left: auto; font-size: 12px; }}
    .msg {{ margin: 6px 0 8px; color: #cbd5e1; }}
    .remedy {{ margin: 8px 0 0; font-size: 13px; color: #93c5fd; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #94a3b8; word-break: break-all; }}
    .num {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; text-align: right; color: #cbd5e1; }}
    .detail {{
      background: #020617;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 10px 12px;
      overflow-x: auto;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 12px;
      color: #fca5a5;
      margin: 6px 0 0;
    }}
    table {{ width: 100%; border-collapse: collapse; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 8px 12px; border-bottom: 1px solid #1e293b; text-align: left; }}
    th {{ font-size: 12px; color: #94a3b8; background: #111933; }}
    .footer {{ margin-top: 24px; font-size: 12px; color: #64748b; font-family: ui-monospace, Consolas, monospace; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>webmcpgate Static WebMCP Gate</h1>
        <div class="mono">{meta_line}</div>
      </div>
      <div class="badge">{_esc(status_label)}</div>
    </div>
    <div class="grid">
      <div class="card"><div class="label">Files Scanned</div><div class="value">{_esc(stats.get('files_scanned', 0))}</div><div class="sub">{_esc(stats.get('bytes_read', 0))} B static read</div></div>
      <div class="card"><div class="label">WebMCP Tools</div><div class="value">{_esc(stats.get('tools_discovered', 0))}</div><div class="sub">csp={_esc(stats.get('csp_policies_found', 0))} iframes={_esc(stats.get('iframes_found', 0))}</div></div>
      <div class="card"><div class="label">Schema Tokens</div><div class="value">~{_esc(budget.get('total_tokens_estimated', 0))}</div><div class="sub">budget &lt;= {_esc(budget.get('max_catalog_tokens_budget', 0))} (est)</div></div>
      <div class="card"><div class="label">Blocking Hits</div><div class="value">{_esc(summary['blocking_count'])} / {_esc(summary['finding_count'])}</div><div class="sub">exit {_esc(safe['exit_code'])} (fail-on {_esc(safe['fail_on'])})</div></div>
    </div>
    <h2>Findings</h2>
    {findings_section}
    <h2>Input SHA-256 Fingerprints</h2>
    <table>
      <thead><tr><th>File</th><th>Size (B)</th><th>SHA-256</th></tr></thead>
      <tbody>{fp_rows}</tbody>
    </table>
    <div class="footer">Generated offline by webmcpgate (zero browser execution, zero scripts, CSP-hardened, host paths redacted to &lt;USER_HOME&gt;, secrets scrubbed to &lt;REDACTED_SECRET&gt;).</div>
  </div>
</body>
</html>
"""


def write_report_bundle(report: dict[str, Any], out_dir: str | Path) -> dict[str, str]:
    """Create a brand-new output directory and emit report.json, report.md, and report.html."""
    created = create_output_dir(out_dir)
    json_path = write_create_only_file(created / "report.json", render_report_json(report))
    md_path = write_create_only_file(created / "report.md", render_report_markdown(report))
    html_path = write_create_only_file(created / "report.html", render_report_html(report))
    return {
        "report_json": redact_text(json_path.as_posix(), scrub_secret_tokens=True),
        "report_md": redact_text(md_path.as_posix(), scrub_secret_tokens=True),
        "report_html": redact_text(html_path.as_posix(), scrub_secret_tokens=True),
    }
