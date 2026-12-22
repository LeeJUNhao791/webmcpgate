"""Top-level offline static scanner orchestrating bounded file discovery, parsers, rules, and reports."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from webmcpgate import __version__
from webmcpgate.errors import UnableError
from webmcpgate.models import (
    DEFAULT_PROFILE_NAME,
    Finding,
    ParsedSurface,
    SCAN_PROFILES,
    SEVERITY_RANK,
)
from webmcpgate.parsers.csp_parser import (
    parse_headers_file,
    parse_netlify_toml,
    parse_vercel_json,
)
from webmcpgate.parsers.html_parser import parse_html_source
from webmcpgate.parsers.js_parser import parse_js_source
from webmcpgate.parsers.json_manifest import parse_json_manifest
from webmcpgate.rules import evaluate_surface_rules
from webmcpgate.safety import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    collect_target_files,
    decode_utf8_source,
    format_display_path,
    redact_data,
)

_HTML_EXTS = frozenset({".html", ".htm"})
_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})


def _summarize_findings(findings: list[Finding]) -> dict[str, Any]:
    counts_by_rule: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    blocking_count = 0
    for f in findings:
        counts_by_rule[f.rule_id] = counts_by_rule.get(f.rule_id, 0) + 1
        counts_by_severity[f.severity] = counts_by_severity.get(f.severity, 0) + 1
        if f.blocking:
            blocking_count += 1
    return {
        "finding_count": len(findings),
        "blocking_count": blocking_count,
        "counts_by_rule": dict(sorted(counts_by_rule.items())),
        "counts_by_severity": counts_by_severity,
    }


def scan_target(
    raw_target: str | Path,
    *,
    profile_name: str = DEFAULT_PROFILE_NAME,
    fail_on: str | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Scan a file or directory statically (read-only, zero browser execution) for WebMCP risks."""
    t0 = time.perf_counter()

    profile = SCAN_PROFILES.get(profile_name)
    if profile is None:
        valid = ", ".join(sorted(SCAN_PROFILES))
        raise UnableError(
            "E_INVALID_PROFILE",
            f"Unknown profile `{profile_name}`. Available profiles: {valid}.",
        )

    effective_fail_on = profile.default_fail_on if fail_on is None else fail_on
    if effective_fail_on not in SEVERITY_RANK:
        raise UnableError(
            "E_INVALID_ARGS",
            f"Invalid --fail-on value `{effective_fail_on}`; expected one of: high, medium, low.",
        )

    target_root, target_kind, entries = collect_target_files(
        raw_target,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
    )

    surface = ParsedSurface()
    fingerprints: list[dict[str, Any]] = []

    for fpath, rel_path, raw_bytes, digest in entries:
        text = decode_utf8_source(raw_bytes, rel_path)
        surface.files_scanned.append(rel_path)
        surface.total_bytes_read += len(raw_bytes)
        fingerprints.append(
            {
                "path": format_display_path(rel_path),
                "size_bytes": len(raw_bytes),
                "sha256": digest,
            }
        )

        fname = fpath.name
        ext = fpath.suffix.lower()

        if fname == "_headers":
            surface.header_config_files.append(rel_path)
            surface.csp_policies.extend(parse_headers_file(rel_path, text))
        elif fname == "vercel.json":
            surface.header_config_files.append(rel_path)
            surface.csp_policies.extend(parse_vercel_json(rel_path, text))
        elif fname == "netlify.toml":
            surface.header_config_files.append(rel_path)
            surface.csp_policies.extend(parse_netlify_toml(rel_path, text))
        elif ext in _HTML_EXTS:
            surface.html_files.append(rel_path)
            has_mc, tools, pms, csps, iframes = parse_html_source(rel_path, text)
            if has_mc:
                surface.model_context_files.append(rel_path)
            surface.tools.extend(tools)
            surface.post_messages.extend(pms)
            surface.csp_policies.extend(csps)
            surface.iframes.extend(iframes)
        elif ext in _JS_EXTS:
            surface.js_files.append(rel_path)
            has_mc, tools, pms = parse_js_source(rel_path, text)
            if has_mc:
                surface.model_context_files.append(rel_path)
            surface.tools.extend(tools)
            surface.post_messages.extend(pms)
        elif ext == ".json":
            is_manifest, tools = parse_json_manifest(
                rel_path,
                text,
                strict_json=(target_kind == "file"),
            )
            if is_manifest:
                surface.json_manifests.append(rel_path)
                surface.model_context_files.append(rel_path)
                surface.tools.extend(tools)

    findings, budget_info = evaluate_surface_rules(surface, profile, fail_on=effective_fail_on)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.location, f.target_symbol))
    summary = _summarize_findings(findings)
    blocking = summary["blocking_count"] > 0
    exit_code = 1 if blocking else 0
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    stats: dict[str, Any] = {
        "files_scanned": len(surface.files_scanned),
        "bytes_read": surface.total_bytes_read,
        "html_files": len(surface.html_files),
        "js_files": len(surface.js_files),
        "json_manifests": len(surface.json_manifests),
        "header_configs": len(surface.header_config_files),
        "tools_discovered": len(surface.tools),
        "csp_policies_found": len(surface.csp_policies),
        "iframes_found": len(surface.iframes),
        "postmessage_sites": len(surface.post_messages),
    }

    report: dict[str, Any] = {
        "webmcpgate_version": __version__,
        "target": format_display_path(target_root),
        "target_kind": target_kind,
        "profile": profile.name,
        "profile_spec": profile.to_dict(),
        "scope_status": "static_webmcp_audited",
        "scope_note": (
            "Offline static AST/pattern audit of WebMCP tool declarations, postMessage bridges, "
            "CSP headers/meta tags, and schema budgets (zero browser execution, zero network calls). "
            "Token counts are static character-length estimates (chars / 4), not live tokenizer output."
        ),
        "status": "fail" if blocking else "pass",
        "exit_code": exit_code,
        "fail_on": effective_fail_on,
        "elapsed_ms": elapsed_ms,
        "stats": stats,
        "budget": budget_info,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
        "input_fingerprints": fingerprints,
    }
    return redact_data(report, scrub_secret_tokens=True)
