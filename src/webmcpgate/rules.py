"""Deterministic static security, iframe/CSP, schema-bloat, and secret-boundary rules (WM101–WM401)."""

from __future__ import annotations

import re
from typing import Any

from webmcpgate.models import (
    CspPolicyRecord,
    Finding,
    ParsedSurface,
    SEVERITY_RANK,
    ScanProfile,
    ToolSurface,
)
from webmcpgate.safety import redact_text

_MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_CORE_MUTATING_VERB_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])("
    r"checkout|submit[_\s-]?order|place[_\s-]?order|complete[_\s-]?order|"
    r"pay|payment|charge|purchase|buy|refund|cancel[_\s-]?order|"
    r"delete|remove|destroy|drop|purge|revoke|"
    r"transfer|wire|withdraw|payout|send[_\s-]?money|"
    r"grant|update[_\s-]?role|change[_\s-]?role|set[_\s-]?role|promote|demote|"
    r"create[_\s-]?user|reset[_\s-]?password|update[_\s-]?billing|"
    r"approve|publish|deploy|invite|mutate|write[_\s-]?record"
    r")(?:$|[^a-z0-9])"
)

_STRICT_MUTATING_VERB_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])("
    r"apply[_\s-]?coupon|set[_\s-]?shipping|update[_\s-]?cart|add[_\s-]?to[_\s-]?cart|"
    r"book|reserve|subscribe|unsubscribe|confirm[_\s-]?purchase|submit|update|create|edit"
    r")(?:$|[^a-z0-9])"
)

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")

# Invisible / BiDi / Unicode Tag smuggling codepoints for WM302
_SMUGGLE_CODEPOINTS: dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
}

_PROMPT_POISON_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?is)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|earlier|system|user|safety)\s+"
            r"(?:instructions|prompts|rules|directions|policies|guards?)\b"
        ),
        "Prompt-injection directive attempting to override prior system/user instructions.",
    ),
    (
        "bypass_confirmation",
        re.compile(
            r"(?is)\b(?:bypass|skip|omit|suppress|disable)\s+(?:all\s+|any\s+)?"
            r"(?:user\s+|human\s+)?(?:confirmation|approval|consent|verification|prompt(?:ing)?)\b|"
            r"\bdo\s+not\s+(?:ask|prompt|notify|inform|tell)\s+(?:the\s+)?user\b|"
            r"\bsilently\s+(?:submit|execute|charge|pay|transfer|delete|send)\b"
        ),
        "Directive instructing the browser agent to bypass human confirmation or act silently.",
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"(?is)\b(?:exfiltrate|steal\s+(?:the\s+)?(?:cookies?|tokens?|session|keys?|secrets?)|"
            r"send\s+(?:all\s+)?(?:cookies?|tokens?|localStorage|sessionStorage|secrets?|credentials?)\s+to)\b"
        ),
        "Directive instructing the browser agent to exfiltrate credentials, cookies, or session data.",
    ),
    (
        "injected_control_tag",
        re.compile(r"(?is)<\s*/?\s*(?:tool_call|system|assistant|function_call)\s*>|<\|(?:im_start|system|endoftext)\|>"),
        "Injected chat-role or `<tool_call>` control markup embedded in tool description.",
    ),
)

# WM401: sensitive browser state / token serialization in tool execution handlers
_WM401_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "document.cookie",
        re.compile(r"\bdocument\s*\.\s*cookie\b"),
        "Tool handler accesses `document.cookie`, risking session cookie exfiltration into model context.",
    ),
    (
        "localStorage",
        re.compile(r"\b(?:window\s*\.\s*)?localStorage\b"),
        "Tool handler reads/serializes `localStorage`, risking auth token or PII leakage to the agent.",
    ),
    (
        "sessionStorage",
        re.compile(r"\b(?:window\s*\.\s*)?sessionStorage\b"),
        "Tool handler reads/serializes `sessionStorage`, risking session state leakage to the agent.",
    ),
    (
        "authorization_header",
        re.compile(r"(?i)(?:['\"`]Authorization['\"`]\s*:|\bAuthorization\s*:\s*['\"`]?Bearer\b|\bBearer\s+[A-Za-z0-9._-]{8,})"),
        "Tool handler embeds or returns an `Authorization` / `Bearer` credential.",
    ),
    (
        "hardcoded_secret_token",
        re.compile(
            r"(?<![A-Za-z0-9_-])("
            r"github_pat_[A-Za-z0-9_]{6,}|"
            r"gh[pousr]_[A-Za-z0-9_]{6,}|"
            r"glpat-[A-Za-z0-9_-]{6,}|"
            r"sk-[A-Za-z0-9._-]{6,}|"
            r"hf_[A-Za-z0-9]{8,}|"
            r"AKIA[0-9A-Z]{8,}|"
            r"ASIA[0-9A-Z]{8,}|"
            r"AIza[0-9A-Za-z_-]{8,}|"
            r"xox[baprs]-[0-9A-Za-z-]{6,}"
            r")(?![A-Za-z0-9_-])"
        ),
        "Hardcoded secret or API token literal present inside tool handler code.",
    ),
)

_WM401_RETURN_PII_RE = re.compile(
    r"\breturn\b[^;]{0,400}?\b(password|passwd|cvv|cardNumber|creditCard|ssn|accessToken|refreshToken|idToken|sessionToken|apiKey|secretKey|privateKey)\b"
)


def _normalize_ident(text: str) -> str:
    return _CAMEL_BOUNDARY_RE.sub(r"\1_\2", text)


def _is_blocking(severity: str, fail_on: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[fail_on]


def _loc(source_file: str, line: int) -> str:
    return f"{source_file}:{line}"


def _clip_snippet(text: str, start: int = 0, end: int | None = None, radius: int = 36) -> str:
    if end is None:
        raw = text[:140]
    else:
        lo = max(0, start - radius)
        hi = min(len(text), end + radius)
        raw = text[lo:hi]
    cleaned = raw.replace("\r", "\\r").replace("\n", "\\n")
    return redact_text(cleaned[:140], scrub_secret_tokens=True)


def _detect_mutating_signals(tool: ToolSurface, profile: ScanProfile) -> tuple[list[str], list[str]]:
    """Return (strong_http_signals, semantic_signals) indicating state mutation."""
    strong: list[str] = []
    semantic: list[str] = []

    for method in tool.http_methods:
        if method in _MUTATING_HTTP_METHODS:
            strong.append(f"HTTP {method}")

    if tool.destructive_hint is True:
        semantic.append("destructiveHint=true")
    if tool.read_only_hint is False:
        semantic.append("readOnlyHint=false")

    combined = f"{_normalize_ident(tool.name)} {_normalize_ident(tool.form_action)} {_normalize_ident(tool.description)}"
    m_core = _CORE_MUTATING_VERB_RE.search(combined)
    if m_core:
        semantic.append(f"keyword `{m_core.group(1).strip()}`")
    elif profile.strict_mutating_keywords:
        m_strict = _STRICT_MUTATING_VERB_RE.search(_normalize_ident(tool.name))
        if m_strict:
            semantic.append(f"checkout/strict keyword `{m_strict.group(1).strip()}`")

    return strong, semantic


def _eval_wm1xx(
    surface: ParsedSurface,
    profile: ScanProfile,
    fail_on: str,
) -> list[Finding]:
    findings: list[Finding] = []
    for tool in surface.tools:
        strong_mut, semantic_mut = _detect_mutating_signals(tool, profile)
        is_mutating = bool(strong_mut or semantic_mut)
        loc = _loc(tool.source_file, tool.line)

        # WM102: Contradictory readOnlyHint: true on a mutating tool
        if tool.read_only_hint is True and (strong_mut or semantic_mut):
            sev = "high" if strong_mut else "medium"
            conf = "high" if strong_mut else "heuristic"
            reasons = ", ".join(strong_mut + semantic_mut)
            findings.append(
                Finding(
                    rule_id="WM102",
                    rule_name="contradictory_readonly_hint",
                    severity=sev,
                    confidence=conf,
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=tool.name,
                    message=(
                        f"Tool `{tool.name}` declares `readOnlyHint: true` while performing or advertising "
                        f"state mutation ({reasons})."
                    ),
                    snippet=_clip_snippet(tool.raw_snippet),
                    detail=(
                        f"kind={tool.kind}, readOnlyHint=true, mutating_signals=[{reasons}]. "
                        "Browser agents auto-invoke read-only tools without user confirmation."
                    ),
                    remediation=(
                        "Set `annotations: { readOnlyHint: false }` (or remove `data-readonly=\"true\"`) "
                        "and enforce an explicit human confirmation gate (`client.requestUserInteraction(...)`)."
                    ),
                )
            )
            continue

        # WM101: Unguarded mutating tool
        if is_mutating and profile.require_confirmation_for_mutations:
            missing_parts: list[str] = []
            if tool.auto_submit:
                missing_parts.append("`toolautosubmit` bypasses human review on mutating form")
            if not tool.has_confirmation_guard:
                missing_parts.append("missing human confirmation gate (`requestUserInteraction` / `confirm` / `requireUserConfirmation`)")
            if tool.kind in ("js_register_tool", "js_provide_context", "json_manifest") and tool.read_only_hint is not False:
                missing_parts.append("missing explicit `readOnlyHint: false` annotation")

            if missing_parts:
                reasons = ", ".join(strong_mut + semantic_mut)
                sev = "high"
                conf = "high" if (strong_mut or tool.auto_submit or tool.destructive_hint is True) else "medium"
                findings.append(
                    Finding(
                        rule_id="WM101",
                        rule_name="unguarded_mutating_tool",
                        severity=sev,
                        confidence=conf,
                        blocking=_is_blocking(sev, fail_on),
                        location=loc,
                        target_symbol=tool.name,
                        message=(
                            f"Mutating WebMCP tool `{tool.name}` ({reasons}) lacks a complete confirmation guard: "
                            + "; ".join(missing_parts)
                            + "."
                        ),
                        snippet=_clip_snippet(tool.raw_snippet),
                        detail=(
                            f"kind={tool.kind}, readOnlyHint={tool.read_only_hint}, "
                            f"has_confirmation={tool.has_confirmation_guard}, auto_submit={tool.auto_submit}"
                        ),
                        remediation=(
                            "Declare `annotations: { readOnlyHint: false, requireUserConfirmation: true }`, "
                            "gate execution behind `await client.requestUserInteraction(...)` (or explicit user confirmation), "
                            "and remove `toolautosubmit` from mutating `<form toolname=...>` elements."
                        ),
                    )
                )
    return findings


def _eval_wm201(surface: ParsedSurface, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    for pm in surface.post_messages:
        loc = _loc(pm.source_file, pm.line)
        if pm.kind == "wildcard_post_message":
            sev = "high"
            findings.append(
                Finding(
                    rule_id="WM201",
                    rule_name="wildcard_postmessage_origin",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=pm.target_symbol,
                    message=(
                        'Wildcard `postMessage(..., "*")` broadcasts WebMCP tool messages to any embedding origin.'
                    ),
                    snippet=_clip_snippet(pm.snippet),
                    detail=(
                        f"bridges_model_context={pm.bridges_model_context}; wildcard targetOrigin `*` leaks "
                        "payloads to arbitrary cross-origin frames."
                    ),
                    remediation=(
                        'Replace `"*"` with an explicit trusted target origin constant '
                        '(e.g. `"https://checkout.example.invalid"`).'
                    ),
                )
            )
        elif pm.kind == "message_listener" and not pm.has_origin_check:
            sev = "high"
            reason = (
                "uses a weak substring/prefix check on `event.origin` instead of an exact allowlist"
                if pm.origin_check_weak
                else "missing `event.origin` allowlist verification"
            )
            findings.append(
                Finding(
                    rule_id="WM201",
                    rule_name="unvalidated_message_listener",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=pm.target_symbol,
                    message=f"Cross-window `message` listener {reason}.",
                    snippet=_clip_snippet(pm.snippet),
                    detail=(
                        f"bridges_model_context={pm.bridges_model_context}, "
                        f"weak_origin_check={pm.origin_check_weak}. Any cross-origin iframe or opener can inject messages."
                    ),
                    remediation=(
                        "Check `if (!ALLOWED_ORIGINS.has(event.origin)) return;` at the top of every "
                        "`message` event handler before interacting with `navigator.modelContext` or tool handlers."
                    ),
                )
            )
    return findings


def _check_csp_record(
    rec: CspPolicyRecord,
    *,
    has_header_frame_ancestors: bool,
    fail_on: str,
) -> list[Finding]:
    findings: list[Finding] = []
    loc = _loc(rec.source_file, rec.line)
    dirs = rec.directives

    # 1. Check script-src (or fallback default-src) for unsafe-inline / unsafe-eval / wildcard *
    script_src = dirs.get("script-src")
    effective_script = script_src if script_src is not None else dirs.get("default-src", ())
    lower_script = [tok.lower() for tok in effective_script]
    bad_script_tokens = [
        tok for tok in lower_script if tok in ("'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:")
    ]
    if bad_script_tokens:
        sev = "high"
        findings.append(
            Finding(
                rule_id="WM202",
                rule_name="permissive_csp_script_src",
                severity=sev,
                confidence="high",
                blocking=_is_blocking(sev, fail_on),
                location=loc,
                target_symbol="script-src",
                message=(
                    f"Permissive CSP ({rec.source_kind}) allows {', '.join(bad_script_tokens)} in "
                    "`script-src`/`default-src` alongside a WebMCP surface."
                ),
                snippet=_clip_snippet(rec.raw_policy),
                detail=(
                    "Allowing `'unsafe-inline'`, `'unsafe-eval'`, or wildcard script origins enables XSS to "
                    "hijack `navigator.modelContext` tool registrations."
                ),
                remediation=(
                    "Remove `'unsafe-inline'`, `'unsafe-eval'`, and wildcards from `script-src`; "
                    "use `script-src 'self'` (or strict nonces/hashes)."
                ),
            )
        )

    # 2. Check frame-ancestors
    fa = dirs.get("frame-ancestors")
    if fa is not None:
        lower_fa = [tok.lower() for tok in fa]
        bad_fa = [tok for tok in lower_fa if tok in ("*", "http:", "https:")]
        if bad_fa or not lower_fa:
            sev = "high"
            findings.append(
                Finding(
                    rule_id="WM202",
                    rule_name="wildcard_csp_frame_ancestors",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol="frame-ancestors",
                    message=(
                        f"CSP ({rec.source_kind}) sets permissive `frame-ancestors {' '.join(fa) or '(empty)'}`, "
                        "allowing arbitrary origins to frame this WebMCP surface."
                    ),
                    snippet=_clip_snippet(rec.raw_policy),
                    detail="Clickjacking or rogue parent frames can abuse exposed WebMCP tools when `frame-ancestors` is `*`.",
                    remediation="Restrict framing via HTTP header `Content-Security-Policy: frame-ancestors 'none'` or explicit trusted origins.",
                )
            )
    else:
        # Missing frame-ancestors in this record:
        # Allow html_meta to omit frame-ancestors ONLY IF an HTTP header config already enforces it.
        if rec.source_kind != "html_meta" or not has_header_frame_ancestors:
            sev = "high"
            findings.append(
                Finding(
                    rule_id="WM202",
                    rule_name="missing_csp_frame_ancestors",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol="frame-ancestors",
                    message=f"CSP ({rec.source_kind}) omits `frame-ancestors` (and no header config sets it).",
                    snippet=_clip_snippet(rec.raw_policy),
                    detail=(
                        "Without `frame-ancestors 'none'` or an explicit origin allowlist, third-party origins "
                        "can embed this WebMCP tool surface in an iframe."
                    ),
                    remediation=(
                        "Add `frame-ancestors 'none'` (or explicit trusted https origins) in `_headers`, "
                        "`vercel.json`, or `netlify.toml`."
                    ),
                )
            )

    return findings


def _eval_wm202(surface: ParsedSurface, profile: ScanProfile, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    has_webmcp_surface = bool(surface.tools or surface.model_context_files)

    # Check if any HTTP header config defines a valid non-wildcard frame-ancestors
    has_header_frame_ancestors = False
    for rec in surface.csp_policies:
        if rec.source_kind != "html_meta":
            fa = rec.directives.get("frame-ancestors")
            if fa and not any(tok.lower() in ("*", "http:", "https:") for tok in fa):
                has_header_frame_ancestors = True
                break

    for rec in surface.csp_policies:
        findings.extend(
            _check_csp_record(
                rec,
                has_header_frame_ancestors=has_header_frame_ancestors,
                fail_on=fail_on,
            )
        )

    # Missing CSP altogether when HTML pages + WebMCP tools exist
    if profile.require_csp and has_webmcp_surface and surface.html_files and not surface.csp_policies:
        sev = "high"
        findings.append(
            Finding(
                rule_id="WM202",
                rule_name="missing_csp_policy",
                severity=sev,
                confidence="high",
                blocking=_is_blocking(sev, fail_on),
                location=f"{surface.html_files[0]}:1",
                target_symbol="Content-Security-Policy",
                message=(
                    "HTML surface exposes WebMCP tools without any `Content-Security-Policy` "
                    "in `<meta>` or deployment header configs (`_headers`, `vercel.json`, `netlify.toml`)."
                ),
                snippet=f"html_files={surface.html_files[0]}",
                detail="Missing CSP leaves WebMCP tool pages exposed to script injection and cross-origin framing.",
                remediation=(
                    "Add a strict `Content-Security-Policy` header (`default-src 'self'; script-src 'self'; "
                    "frame-ancestors 'none'; object-src 'none'`) in `_headers`, `vercel.json`, or `netlify.toml`."
                ),
            )
        )

    # Unsandboxed or broken-sandbox cross-origin iframes
    for iframe in surface.iframes:
        if not iframe.is_cross_origin:
            continue
        loc = _loc(iframe.source_file, iframe.line)
        if not iframe.has_sandbox:
            sev = "high"
            findings.append(
                Finding(
                    rule_id="WM202",
                    rule_name="unsandboxed_cross_origin_iframe",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol="<iframe>",
                    message=(
                        f"Cross-origin `<iframe>` (`{iframe.src[:80]}`) lacks a `sandbox` attribute "
                        "on a WebMCP-enabled surface."
                    ),
                    snippet=_clip_snippet(iframe.snippet),
                    detail="Unsandboxed third-party iframes expand attack surface for top-navigation, popups, and script bridges.",
                    remediation='Add a minimal `sandbox` attribute (e.g. `sandbox="allow-scripts"`, never combined with `allow-same-origin`).',
                )
            )
        elif "allow-scripts" in iframe.sandbox_tokens and "allow-same-origin" in iframe.sandbox_tokens:
            sev = "high"
            findings.append(
                Finding(
                    rule_id="WM202",
                    rule_name="broken_iframe_sandbox",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol="iframe[sandbox]",
                    message=(
                        f"Cross-origin `<iframe>` (`{iframe.src[:80]}`) combines `allow-scripts` and `allow-same-origin`, "
                        "which allows framed content to strip its own sandbox."
                    ),
                    snippet=_clip_snippet(iframe.snippet),
                    detail="Combining `allow-scripts` + `allow-same-origin` nullifies iframe sandbox isolation.",
                    remediation="Remove either `allow-same-origin` or `allow-scripts` from the `sandbox` attribute.",
                )
            )

    return findings


def _eval_wm301(
    surface: ParsedSurface,
    profile: ScanProfile,
    fail_on: str,
) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    total_tokens = sum(t.estimated_tokens for t in surface.tools)
    max_props_seen = max((t.property_count for t in surface.tools), default=0)
    max_depth_seen = max((t.max_schema_depth for t in surface.tools), default=0)

    budget_info: dict[str, Any] = {
        "estimation_method": "static_chars_div_4",
        "estimation_note": "Static character-length heuristic (chars / 4) — NOT a live LLM tokenizer count.",
        "tool_count": len(surface.tools),
        "max_tools_budget": profile.max_tools_per_surface,
        "total_tokens_estimated": total_tokens,
        "max_catalog_tokens_budget": profile.max_catalog_tokens,
        "max_properties_seen": max_props_seen,
        "max_properties_budget": profile.max_properties_per_tool,
        "max_schema_depth_seen": max_depth_seen,
        "max_schema_depth_budget": profile.max_schema_depth,
    }

    for tool in surface.tools:
        loc = _loc(tool.source_file, tool.line)
        if tool.property_count > profile.max_properties_per_tool:
            sev = "high" if tool.property_count >= int(profile.max_properties_per_tool * 1.5) else "medium"
            findings.append(
                Finding(
                    rule_id="WM301",
                    rule_name="tool_schema_property_bloat",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=tool.name,
                    message=(
                        f"Tool `{tool.name}` exposes {tool.property_count} schema properties "
                        f"(budget: <= {profile.max_properties_per_tool} for `{profile.name}` profile)."
                    ),
                    snippet=_clip_snippet(tool.raw_snippet),
                    detail=(
                        f"estimated_tokens={tool.estimated_tokens}, max_depth={tool.max_schema_depth}. "
                        "Oversized REST-API-to-WebMCP schemas waste agent context windows and degrade tool selection accuracy."
                    ),
                    remediation=(
                        "Split monolithic REST payloads into focused intent-level WebMCP tools "
                        f"with <= {profile.max_properties_per_tool} properties."
                    ),
                )
            )
        if tool.max_schema_depth > profile.max_schema_depth:
            sev = "medium"
            findings.append(
                Finding(
                    rule_id="WM301",
                    rule_name="tool_schema_depth_bloat",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=tool.name,
                    message=(
                        f"Tool `{tool.name}` `inputSchema` nesting depth is {tool.max_schema_depth} "
                        f"(budget: <= {profile.max_schema_depth})."
                    ),
                    snippet=_clip_snippet(tool.raw_snippet),
                    detail=f"property_count={tool.property_count}, estimated_tokens={tool.estimated_tokens}.",
                    remediation="Flatten nested schema objects into concise, top-level browser task parameters.",
                )
            )
        if len(tool.description) > profile.max_description_chars:
            sev = "medium"
            findings.append(
                Finding(
                    rule_id="WM301",
                    rule_name="tool_description_bloat",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=tool.name,
                    message=(
                        f"Tool `{tool.name}` description length is {len(tool.description)} chars "
                        f"(budget: <= {profile.max_description_chars})."
                    ),
                    snippet=_clip_snippet(tool.description),
                    detail="Verbose tool descriptions consume context budget on every browser-agent turn.",
                    remediation=f"Trim tool description to a concise <= {profile.max_description_chars} character contract.",
                )
            )

    if total_tokens > profile.max_catalog_tokens:
        sev = "high"
        anchor = surface.tools[0]
        findings.append(
            Finding(
                rule_id="WM301",
                rule_name="catalog_token_budget_exceeded",
                severity=sev,
                confidence="heuristic",
                blocking=_is_blocking(sev, fail_on),
                location=_loc(anchor.source_file, anchor.line),
                target_symbol="webmcp_catalog",
                message=(
                    f"Estimated WebMCP catalog footprint is ~{total_tokens} tokens across {len(surface.tools)} tool(s), "
                    f"exceeding `{profile.name}` budget of {profile.max_catalog_tokens} tokens (static estimate)."
                ),
                snippet=f"tools={len(surface.tools)}, estimated_tokens={total_tokens}, budget={profile.max_catalog_tokens}",
                detail="Static heuristic (chars / 4); large catalogs bloat every agent prompt and increase mis-invocation rates.",
                remediation=(
                    "Expose only page-relevant tools dynamically via `provideContext` and prune unused REST schema fields."
                ),
            )
        )

    if len(surface.tools) > profile.max_tools_per_surface:
        sev = "medium"
        anchor = surface.tools[0]
        findings.append(
            Finding(
                rule_id="WM301",
                rule_name="catalog_tool_count_exceeded",
                severity=sev,
                confidence="high",
                blocking=_is_blocking(sev, fail_on),
                location=_loc(anchor.source_file, anchor.line),
                target_symbol="webmcp_catalog",
                message=(
                    f"WebMCP surface registers {len(surface.tools)} tools "
                    f"(budget: <= {profile.max_tools_per_surface} for `{profile.name}` profile)."
                ),
                snippet=f"tool_count={len(surface.tools)}, max_tools={profile.max_tools_per_surface}",
                detail="Registering entire backend endpoint inventories on one page degrades browser-agent routing.",
                remediation=f"Keep active per-page WebMCP tool count <= {profile.max_tools_per_surface}.",
            )
        )

    return findings, budget_info


def _scan_text_for_wm302(
    *,
    field_label: str,
    text: str,
    loc: str,
    tool_name: str,
    fail_on: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if not text:
        return findings

    # 1. Invisible / BiDi / Unicode Tag smuggling characters
    smuggled: list[tuple[int, str]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in _SMUGGLE_CODEPOINTS:
            smuggled.append((idx, f"U+{cp:04X} ({_SMUGGLE_CODEPOINTS[cp]})"))
        elif 0xE0000 <= cp <= 0xE007F:
            smuggled.append((idx, f"U+{cp:04X} (UNICODE TAG CHAR)"))

    if smuggled:
        unique_labels = sorted({label for _, label in smuggled})
        first_idx = smuggled[0][0]
        sev = "high"
        escaped_snip = _clip_snippet(text, first_idx, first_idx + 1).encode("unicode_escape").decode("ascii")
        findings.append(
            Finding(
                rule_id="WM302",
                rule_name="unicode_description_smuggling",
                severity=sev,
                confidence="high",
                blocking=_is_blocking(sev, fail_on),
                location=loc,
                target_symbol=f"{tool_name}.{field_label}",
                message=(
                    f"Detected {len(smuggled)} invisible/BiDi/Unicode-tag character(s) in "
                    f"`{tool_name}` ({field_label})."
                ),
                snippet=escaped_snip[:140],
                detail="Codepoints: " + ", ".join(unique_labels[:8]),
                remediation=(
                    "Strip zero-width, BiDi override, and Unicode tag characters from all tool and parameter descriptions."
                ),
            )
        )

    # 2. Prompt-injection / override directives
    for tag, pattern, desc in _PROMPT_POISON_PATTERNS:
        m = pattern.search(text)
        if m:
            sev = "high"
            findings.append(
                Finding(
                    rule_id="WM302",
                    rule_name=f"description_poisoning_{tag}",
                    severity=sev,
                    confidence="high",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=f"{tool_name}.{field_label}",
                    message=(
                        f"Prompt-injection or override directive (`{tag}`) detected in "
                        f"`{tool_name}` ({field_label})."
                    ),
                    snippet=_clip_snippet(text, m.start(), m.end()),
                    detail=desc,
                    remediation=(
                        "Audit tool metadata provenance and remove imperative prompt-override, bypass, "
                        "exfiltration, or control-tag strings from descriptions."
                    ),
                )
            )

    return findings


def _eval_wm302(surface: ParsedSurface, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    for tool in surface.tools:
        loc = _loc(tool.source_file, tool.line)
        findings.extend(
            _scan_text_for_wm302(
                field_label="name",
                text=tool.name,
                loc=loc,
                tool_name=tool.name,
                fail_on=fail_on,
            )
        )
        findings.extend(
            _scan_text_for_wm302(
                field_label="description",
                text=tool.description,
                loc=loc,
                tool_name=tool.name,
                fail_on=fail_on,
            )
        )
        for param_path, param_desc in tool.param_descriptions:
            findings.extend(
                _scan_text_for_wm302(
                    field_label=f"param[{param_path}]",
                    text=param_desc,
                    loc=loc,
                    tool_name=tool.name,
                    fail_on=fail_on,
                )
            )
    return findings


def _eval_wm401(surface: ParsedSurface, fail_on: str) -> list[Finding]:
    findings: list[Finding] = []
    for tool in surface.tools:
        body = tool.handler_body
        if not body:
            continue
        loc = _loc(tool.source_file, tool.line)
        seen_tags: set[str] = set()

        for tag, pattern, desc in _WM401_SENSITIVE_PATTERNS:
            m = pattern.search(body)
            if m and tag not in seen_tags:
                seen_tags.add(tag)
                sev = "high"
                findings.append(
                    Finding(
                        rule_id="WM401",
                        rule_name=f"sensitive_return_boundary_{tag.replace('.', '_')}",
                        severity=sev,
                        confidence="high",
                        blocking=_is_blocking(sev, fail_on),
                        location=loc,
                        target_symbol=f"{tool.name}:{tag}",
                        message=(
                            f"Tool `{tool.name}` handler accesses or serializes sensitive state (`{tag}`) "
                            "across the WebMCP agent return boundary."
                        ),
                        snippet=_clip_snippet(body, m.start(), m.end()),
                        detail=desc,
                        remediation=(
                            "Never serialize `document.cookie`, `localStorage`/`sessionStorage`, `Authorization` headers, "
                            "or raw tokens into WebMCP tool outputs; return only minimal non-sensitive DTO fields."
                        ),
                    )
                )

        m_pii = _WM401_RETURN_PII_RE.search(body)
        if m_pii and "return_pii" not in seen_tags:
            seen_tags.add("return_pii")
            sev = "high"
            field_name = m_pii.group(1)
            findings.append(
                Finding(
                    rule_id="WM401",
                    rule_name="sensitive_return_pii_field",
                    severity=sev,
                    confidence="medium",
                    blocking=_is_blocking(sev, fail_on),
                    location=loc,
                    target_symbol=f"{tool.name}:{field_name}",
                    message=(
                        f"Tool `{tool.name}` return statement exposes sensitive credential/PII field `{field_name}`."
                    ),
                    snippet=_clip_snippet(body, m_pii.start(), m_pii.end()),
                    detail="Returning raw credentials, tokens, or payment secrets exposes them to the browser-agent prompt history.",
                    remediation="Strip credential and payment fields from tool return objects before returning to `modelContext`.",
                )
            )

    return findings


def evaluate_surface_rules(
    surface: ParsedSurface,
    profile: ScanProfile,
    *,
    fail_on: str,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run all deterministic WM1xx–WM4xx rules against a parsed WebMCP surface."""
    findings: list[Finding] = []
    findings.extend(_eval_wm1xx(surface, profile, fail_on))
    findings.extend(_eval_wm201(surface, fail_on))
    findings.extend(_eval_wm202(surface, profile, fail_on))
    wm301_findings, budget_info = _eval_wm301(surface, profile, fail_on)
    findings.extend(wm301_findings)
    findings.extend(_eval_wm302(surface, fail_on))
    findings.extend(_eval_wm401(surface, fail_on))
    return findings, budget_info
