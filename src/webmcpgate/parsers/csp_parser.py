"""Parsers for Content-Security-Policy strings and deployment header configs (_headers, vercel.json, netlify.toml)."""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any

from webmcpgate.errors import UnableError
from webmcpgate.models import CspPolicyRecord

_HEADER_CSP_RE = re.compile(r"^\s*content-security-policy\s*:\s*(.+?)\s*$", re.IGNORECASE)


def parse_csp_string(raw_policy: str) -> dict[str, tuple[str, ...]]:
    """Parse a CSP header/meta value into a normalized directive -> values map."""
    directives: dict[str, tuple[str, ...]] = {}
    for segment in raw_policy.split(";"):
        cleaned = segment.strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        if not parts:
            continue
        name = parts[0].lower()
        values = tuple(parts[1:])
        # Per CSP spec, duplicate directives are ignored after the first occurrence.
        if name not in directives:
            directives[name] = values
    return directives


def parse_headers_file(rel_path: str, text: str) -> list[CspPolicyRecord]:
    """Parse Cloudflare Pages / Netlify `_headers` files for Content-Security-Policy entries."""
    records: list[CspPolicyRecord] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _HEADER_CSP_RE.match(line)
        if match:
            raw = match.group(1).strip()
            records.append(
                CspPolicyRecord(
                    source_file=rel_path,
                    source_kind="_headers",
                    line=lineno,
                    raw_policy=raw,
                    directives=parse_csp_string(raw),
                )
            )
    return records


def _find_line_for_substring(text: str, needle: str) -> int:
    idx = text.find(needle)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def parse_vercel_json(rel_path: str, text: str) -> list[CspPolicyRecord]:
    """Parse `vercel.json` header blocks for Content-Security-Policy declarations."""
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise UnableError("E_INVALID_JSON", f"Malformed vercel.json `{rel_path}`: {exc.msg}") from exc
    if not isinstance(data, dict):
        return []

    records: list[CspPolicyRecord] = []
    headers_blocks = data.get("headers")
    if not isinstance(headers_blocks, list):
        return records

    for block in headers_blocks:
        if not isinstance(block, dict):
            continue
        hdr_list = block.get("headers")
        if not isinstance(hdr_list, list):
            continue
        for item in hdr_list:
            if not isinstance(item, dict):
                continue
            key = item.get("key")
            val = item.get("value")
            if isinstance(key, str) and key.strip().lower() == "content-security-policy" and isinstance(val, str):
                raw = val.strip()
                lineno = _find_line_for_substring(text, raw[:40]) if raw else 1
                records.append(
                    CspPolicyRecord(
                        source_file=rel_path,
                        source_kind="vercel.json",
                        line=lineno,
                        raw_policy=raw,
                        directives=parse_csp_string(raw),
                    )
                )
    return records


def parse_netlify_toml(rel_path: str, text: str) -> list[CspPolicyRecord]:
    """Parse `netlify.toml` `[[headers]]` blocks via stdlib `tomllib`."""
    try:
        data: Any = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UnableError("E_INVALID_TOML", f"Malformed netlify.toml `{rel_path}`: {exc}") from exc
    if not isinstance(data, dict):
        return []

    records: list[CspPolicyRecord] = []
    headers_blocks = data.get("headers")
    if not isinstance(headers_blocks, list):
        return records

    for block in headers_blocks:
        if not isinstance(block, dict):
            continue
        values = block.get("values")
        if not isinstance(values, dict):
            continue
        for key, val in values.items():
            if isinstance(key, str) and key.strip().lower() == "content-security-policy" and isinstance(val, str):
                raw = val.strip()
                lineno = _find_line_for_substring(text, raw[:40]) if raw else 1
                records.append(
                    CspPolicyRecord(
                        source_file=rel_path,
                        source_kind="netlify.toml",
                        line=lineno,
                        raw_policy=raw,
                        directives=parse_csp_string(raw),
                    )
                )
    return records
