"""Zero-dependency JS/TS static scanner for navigator.modelContext tools and postMessage bridges."""

from __future__ import annotations

import re

from webmcpgate.models import PostMessageUsage, ToolSurface

_REGISTER_TOOL_RE = re.compile(
    r"(?:\bnavigator\s*\??\.\s*modelContext|\bmodelContext)\s*\??\.\s*registerTool\s*\("
)
_PROVIDE_CONTEXT_RE = re.compile(
    r"(?:\bnavigator\s*\??\.\s*modelContext|\bmodelContext)\s*\??\.\s*provideContext\s*\("
)
_MODEL_CONTEXT_REF_RE = re.compile(r"\b(?:navigator\s*\??\.\s*modelContext|modelContext\s*\??\.\s*(?:registerTool|provideContext))\b")

_POST_MESSAGE_RE = re.compile(r"\.\s*postMessage\s*\(")
_ADD_LISTENER_MSG_RE = re.compile(
    r"\baddEventListener\s*\(\s*(?:['\"]message['\"]|`message`)\s*,"
)
_ONMESSAGE_RE = re.compile(r"\bonmessage\s*=\s*")

_FETCH_METHOD_RE = re.compile(
    r"\bmethod\s*:\s*['\"`](GET|POST|PUT|PATCH|DELETE)['\"`]", re.IGNORECASE
)
_AXIOS_METHOD_RE = re.compile(r"\baxios\s*\.\s*(post|put|patch|delete)\s*\(", re.IGNORECASE)
_XHR_METHOD_RE = re.compile(
    r"\.\s*open\s*\(\s*['\"`](GET|POST|PUT|PATCH|DELETE)['\"`]", re.IGNORECASE
)

_CONFIRM_BODY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("requestUserInteraction", re.compile(r"\brequestUserInteraction\s*\(")),
    ("requireUserConfirmation", re.compile(r"\brequireUserConfirmation\b")),
    ("humanApproval", re.compile(r"\bhumanApproval\b")),
    ("confirmationRequired", re.compile(r"\bconfirmationRequired\b")),
    ("confirm()", re.compile(r"(?:\bwindow\s*\.\s*|\bglobalThis\s*\.\s*|(?<![A-Za-z0-9_$.]))confirm\s*\(")),
    ("showConfirmDialog", re.compile(r"\b(?:showConfirmDialog|confirmAction|confirmCheckout|awaitConfirm|askUserConfirmation)\s*\(")),
    ("userConfirmed", re.compile(r"\b(?:userConfirmed|confirmationToken|isConfirmed)\b")),
)

_CONFIRM_ANNOTATION_KEYS = frozenset(
    {
        "requireUserConfirmation",
        "require_user_confirmation",
        "confirmationRequired",
        "confirmation_required",
        "humanApproval",
        "human_approval",
        "userConfirmation",
        "requiresConfirmation",
    }
)

_ORIGIN_STRICT_RE = re.compile(
    r"(?:\b(?:event|ev|evt|e|msg|message)\s*\.\s*origin\s*(?:===|!==|==|!=)\s*[^\n;]+|"
    r"[^\n;]+\s*(?:===|!==|==|!=)\s*(?:event|ev|evt|e|msg|message)\s*\.\s*origin\b|"
    r"\b[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*(?:has|includes)\s*\(\s*(?:event|ev|evt|e|msg|message)\s*\.\s*origin\s*\)|"
    r"\borigin\s*(?:===|!==)\s*['\"`]https?://|"
    r"\b(?:ALLOWED_ORIGINS|TRUSTED_ORIGINS|allowedOrigins|trustedOrigins)\s*\.\s*(?:has|includes)\s*\(\s*origin\s*\))"
)
_ORIGIN_WEAK_RE = re.compile(
    r"\b(?:event|ev|evt|e|msg|message)\s*\.\s*origin\s*\.\s*(?:includes|startsWith|endsWith|indexOf|match)\s*\("
)

_UNICODE_BRACED_RE = re.compile(r"\\u\{([0-9a-fA-F]+)\}")
_UNICODE_FOUR_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_TWO_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _line_number(source: str, pos: int, line_offset: int = 0) -> int:
    return source.count("\n", 0, pos) + 1 + line_offset


def _skip_string(source: str, pos: int) -> int:
    """Advance past a single, double, or template string literal starting at pos."""
    quote = source[pos]
    n = len(source)
    i = pos + 1
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if quote == "`" and ch == "$" and i + 1 < n and source[i + 1] == "{":
            end_brace = _find_matching_delim(source, i + 1, "{", "}")
            if end_brace is None:
                return n
            i = end_brace + 1
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _skip_comment(source: str, pos: int) -> int | None:
    """If source[pos:] starts a // or /* comment, return index after comment, else None."""
    n = len(source)
    if pos + 1 >= n or source[pos] != "/":
        return None
    nxt = source[pos + 1]
    if nxt == "/":
        nl = source.find("\n", pos + 2)
        return n if nl < 0 else nl + 1
    if nxt == "*":
        end = source.find("*/", pos + 2)
        return n if end < 0 else end + 2
    return None


def _mask_comments_preserve_offsets(source: str) -> str:
    """Replace JS line/block comments with spaces while keeping newlines & string contents intact."""
    out = list(source)
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        if ch in ("'", '"', "`"):
            end = _skip_string(source, i)
            i = end
            continue
        c_end = _skip_comment(source, i)
        if c_end is not None:
            for k in range(i, c_end):
                if out[k] != "\n":
                    out[k] = " "
            i = c_end
            continue
        i += 1
    return "".join(out)


def _find_matching_delim(source: str, open_pos: int, open_ch: str, close_ch: str) -> int | None:
    """Find matching close delimiter for open_ch at open_pos, respecting strings and comments."""
    n = len(source)
    if open_pos >= n or source[open_pos] != open_ch:
        return None
    depth = 0
    i = open_pos
    while i < n:
        ch = source[i]
        if ch in ("'", '"', "`"):
            i = _skip_string(source, i)
            continue
        c_end = _skip_comment(source, i)
        if c_end is not None:
            i = c_end
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text on `sep` at nesting depth 0, respecting strings, comments, and brackets."""
    parts: list[str] = []
    n = len(text)
    depth_paren = 0
    depth_brace = 0
    depth_brack = 0
    start = 0
    i = 0
    while i < n:
        ch = text[i]
        if ch in ("'", '"', "`"):
            i = _skip_string(text, i)
            continue
        c_end = _skip_comment(text, i)
        if c_end is not None:
            i = c_end
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack = max(0, depth_brack - 1)
        elif ch == sep and depth_paren == 0 and depth_brace == 0 and depth_brack == 0:
            segment = text[start:i].strip()
            if segment:
                parts.append(segment)
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _decode_js_escapes(raw: str) -> str:
    """Decode JS string escapes including \\uXXXX, \\u{XXXXX}, \\xXX, and standard control escapes."""
    def _repl_braced(m: re.Match[str]) -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)

    def _repl_four(m: re.Match[str]) -> str:
        return chr(int(m.group(1), 16))

    def _repl_hex(m: re.Match[str]) -> str:
        return chr(int(m.group(1), 16))

    out = _UNICODE_BRACED_RE.sub(_repl_braced, raw)
    out = _UNICODE_FOUR_RE.sub(_repl_four, out)
    out = _HEX_TWO_RE.sub(_repl_hex, out)
    out = (
        out.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace('\\"', '"')
        .replace("\\'", "'")
        .replace("\\`", "`")
        .replace("\\\\", "\\")
    )
    return out


def _unquote_js_string(expr: str) -> str | None:
    """Extract a static string value from a JS literal or `+`-concatenated literals."""
    text = expr.strip()
    if not text:
        return None
    # Handle simple concatenation: "foo" + "bar"
    parts = _split_top_level(text, sep="+")
    if len(parts) > 1:
        decoded_parts: list[str] = []
        for part in parts:
            val = _unquote_js_string(part)
            if val is None:
                return None
            decoded_parts.append(val)
        return "".join(decoded_parts)

    if len(text) >= 2 and text[0] in ("'", '"', "`") and text[-1] == text[0]:
        end = _skip_string(text, 0)
        if end == len(text):
            return _decode_js_escapes(text[1:-1])
    return None


def _parse_js_bool(expr: str) -> bool | None:
    cleaned = expr.strip()
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    return None


def _strip_outer_braces(obj_text: str) -> str | None:
    trimmed = obj_text.strip()
    if not (trimmed.startswith("{") and trimmed.endswith("}")):
        return None
    end = _find_matching_delim(trimmed, 0, "{", "}")
    if end != len(trimmed) - 1:
        return None
    return trimmed[1:-1]


def _parse_js_object_entries(obj_text: str) -> dict[str, str]:
    """Parse top-level entries of a JS object literal into {key: raw_value_expr}."""
    inner = _strip_outer_braces(obj_text)
    if inner is None:
        return {}
    entries: dict[str, str] = {}
    for item in _split_top_level(inner, sep=","):
        piece = item.strip()
        if not piece or piece.startswith("..."):
            continue
        # Scan to find top-level ':' or method shorthand '(...) {'
        n = len(piece)
        i = 0
        # Skip optional `async ` prefix on method shorthand
        if piece.startswith("async") and len(piece) > 5 and piece[5].isspace():
            rest = piece[5:].lstrip()
            m_method = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", rest)
            if m_method:
                entries[m_method.group(1)] = piece
                continue
        colon_pos = -1
        paren_pos = -1
        while i < n:
            ch = piece[i]
            if ch in ("'", '"', "`"):
                i = _skip_string(piece, i)
                continue
            c_end = _skip_comment(piece, i)
            if c_end is not None:
                i = c_end
                continue
            if ch == ":":
                colon_pos = i
                break
            if ch == "(":
                paren_pos = i
                break
            if ch in ("{", "["):
                break
            i += 1
        if colon_pos > 0:
            raw_key = piece[:colon_pos].strip()
            raw_val = piece[colon_pos + 1 :].strip()
            unquoted = _unquote_js_string(raw_key)
            key = unquoted if unquoted is not None else raw_key
            entries[key] = raw_val
        elif paren_pos > 0:
            key = piece[:paren_pos].strip()
            if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", key):
                entries[key] = piece
    return entries


def _parse_js_array_elements(arr_text: str) -> list[str]:
    trimmed = arr_text.strip()
    if not (trimmed.startswith("[") and trimmed.endswith("]")):
        return []
    end = _find_matching_delim(trimmed, 0, "[", "]")
    if end != len(trimmed) - 1:
        return []
    return _split_top_level(trimmed[1:-1], sep=",")


def _analyze_js_schema(
    obj_text: str,
    prefix: str = "",
    depth: int = 0,
) -> tuple[int, int, list[tuple[str, str]]]:
    """Recursively inspect a JS object literal representing JSON Schema inputSchema."""
    entries = _parse_js_object_entries(obj_text)
    if not entries:
        return 0, depth, []

    prop_count = 0
    max_depth = depth
    param_descs: list[tuple[str, str]] = []

    if "description" in entries and prefix:
        desc_val = _unquote_js_string(entries["description"])
        if desc_val:
            param_descs.append((prefix, desc_val))

    if "properties" in entries:
        prop_entries = _parse_js_object_entries(entries["properties"])
        for pname, pval in prop_entries.items():
            prop_count += 1
            child_path = f"{prefix}.{pname}" if prefix else pname
            sub_count, sub_depth, sub_descs = _analyze_js_schema(pval, child_path, depth + 1)
            prop_count += sub_count
            if sub_depth > max_depth:
                max_depth = sub_depth
            param_descs.extend(sub_descs)

    if "items" in entries:
        child_path = f"{prefix}[]" if prefix else "[]"
        sub_count, sub_depth, sub_descs = _analyze_js_schema(entries["items"], child_path, depth + 1)
        prop_count += sub_count
        if sub_depth > max_depth:
            max_depth = sub_depth
        param_descs.extend(sub_descs)

    for comb in ("anyOf", "oneOf", "allOf"):
        if comb in entries:
            for idx, elem in enumerate(_parse_js_array_elements(entries[comb])):
                child_path = f"{prefix}.{comb}[{idx}]" if prefix else f"{comb}[{idx}]"
                sub_count, sub_depth, sub_descs = _analyze_js_schema(elem, child_path, depth + 1)
                prop_count += sub_count
                if sub_depth > max_depth:
                    max_depth = sub_depth
                param_descs.extend(sub_descs)

    return prop_count, max_depth, param_descs


def _extract_http_methods(handler_body: str) -> tuple[str, ...]:
    found: list[str] = []
    for m in _FETCH_METHOD_RE.finditer(handler_body):
        verb = m.group(1).upper()
        if verb not in found:
            found.append(verb)
    for m in _AXIOS_METHOD_RE.finditer(handler_body):
        verb = m.group(1).upper()
        if verb not in found:
            found.append(verb)
    for m in _XHR_METHOD_RE.finditer(handler_body):
        verb = m.group(1).upper()
        if verb not in found:
            found.append(verb)
    return tuple(found)


def _detect_confirmation(annotations: dict[str, str], handler_body: str) -> tuple[bool, str]:
    for key in _CONFIRM_ANNOTATION_KEYS:
        if key in annotations and _parse_js_bool(annotations[key]) is True:
            return True, f"annotations.{key}=true"
    for label, pattern in _CONFIRM_BODY_PATTERNS:
        if pattern.search(handler_body):
            return True, label
    return False, ""


def _resolve_local_object_var(masked_source: str, orig_source: str, ident: str) -> str | None:
    pattern = re.compile(rf"\b(?:const|let|var)\s+{re.escape(ident)}\s*(?::[^=]+)?=\s*\{{")
    m = pattern.search(masked_source)
    if not m:
        return None
    brace_pos = m.end() - 1
    close_pos = _find_matching_delim(orig_source, brace_pos, "{", "}")
    if close_pos is None:
        return None
    return orig_source[brace_pos : close_pos + 1]


def _resolve_local_function_body(masked_source: str, orig_source: str, ident: str) -> str | None:
    # function foo(...) { ... }
    fn_pat = re.compile(rf"\bfunction\s+{re.escape(ident)}\s*\([^)]*\)\s*\{{")
    m = fn_pat.search(masked_source)
    if m:
        brace_pos = m.end() - 1
        end = _find_matching_delim(orig_source, brace_pos, "{", "}")
        if end is not None:
            return orig_source[brace_pos : end + 1]
    # const foo = (...) => { ... }
    arr_pat = re.compile(rf"\b(?:const|let|var)\s+{re.escape(ident)}\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*\{{")
    m2 = arr_pat.search(masked_source)
    if m2:
        brace_pos = m2.end() - 1
        end = _find_matching_delim(orig_source, brace_pos, "{", "}")
        if end is not None:
            return orig_source[brace_pos : end + 1]
    return None


def _build_tool_from_js_object(
    obj_text: str,
    *,
    rel_path: str,
    line: int,
    kind: str,
    masked_source: str,
    orig_source: str,
) -> ToolSurface | None:
    entries = _parse_js_object_entries(obj_text)
    if not entries:
        return None

    name_val = _unquote_js_string(entries.get("name", "")) if "name" in entries else None
    name = (name_val or "").strip() or "<unnamed_tool>"
    desc_val = _unquote_js_string(entries.get("description", "")) if "description" in entries else ""
    description = desc_val or ""

    schema_expr = entries.get("inputSchema") or entries.get("parameters") or ""
    if schema_expr and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", schema_expr.strip()):
        resolved_schema = _resolve_local_object_var(masked_source, orig_source, schema_expr.strip())
        if resolved_schema:
            schema_expr = resolved_schema

    prop_count, max_depth, param_descs = _analyze_js_schema(schema_expr) if schema_expr else (0, 0, [])
    compact_schema = re.sub(r"\s+", " ", schema_expr).strip()
    schema_chars = len(compact_schema)
    est_tokens = max(1, (len(name) + len(description) + schema_chars + 3) // 4)

    ann_entries = _parse_js_object_entries(entries.get("annotations", "")) if "annotations" in entries else {}
    ro_expr = ann_entries.get("readOnlyHint", entries.get("readOnlyHint", ""))
    read_only_hint = _parse_js_bool(ro_expr) if ro_expr else None

    dest_expr = ann_entries.get("destructiveHint", entries.get("destructiveHint", ""))
    destructive_hint = _parse_js_bool(dest_expr) if dest_expr else None

    handler_body = entries.get("execute") or entries.get("handler") or entries.get("run") or ""
    if handler_body and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", handler_body.strip()):
        resolved_fn = _resolve_local_function_body(masked_source, orig_source, handler_body.strip())
        if resolved_fn:
            handler_body = resolved_fn

    has_conf, conf_evidence = _detect_confirmation(ann_entries, handler_body)
    http_methods = _extract_http_methods(handler_body)

    snippet = re.sub(r"\s+", " ", obj_text).strip()[:160]
    return ToolSurface(
        name=name,
        description=description,
        source_file=rel_path,
        line=line,
        kind=kind,
        read_only_hint=read_only_hint,
        destructive_hint=destructive_hint,
        has_confirmation_guard=has_conf,
        confirmation_evidence=conf_evidence,
        auto_submit=False,
        http_methods=http_methods,
        form_action="",
        property_count=prop_count,
        max_schema_depth=max_depth,
        schema_char_length=schema_chars,
        estimated_tokens=est_tokens,
        param_descriptions=tuple(param_descs),
        handler_body=handler_body,
        raw_snippet=snippet,
    )


def _extract_handler_body_from_expr(
    expr: str,
    masked_source: str,
    orig_source: str,
) -> str:
    cleaned = expr.strip()
    if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", cleaned):
        resolved = _resolve_local_function_body(masked_source, orig_source, cleaned)
        if resolved:
            return resolved
    return cleaned


def parse_js_source(
    rel_path: str,
    source: str,
    *,
    line_offset: int = 0,
) -> tuple[bool, list[ToolSurface], list[PostMessageUsage]]:
    """Parse JS/TS source for WebMCP tool registrations and postMessage bridges.

    Returns `(has_model_context, tools, post_messages)`.
    """
    masked = _mask_comments_preserve_offsets(source)
    has_mc = bool(_MODEL_CONTEXT_REF_RE.search(masked))
    tools: list[ToolSurface] = []
    post_messages: list[PostMessageUsage] = []

    # 1. navigator.modelContext.registerTool(...)
    for m in _REGISTER_TOOL_RE.finditer(masked):
        open_paren = m.end() - 1
        close_paren = _find_matching_delim(source, open_paren, "(", ")")
        if close_paren is None:
            continue
        args_str = source[open_paren + 1 : close_paren]
        args = _split_top_level(args_str, sep=",")
        if not args:
            continue
        first_arg = args[0].strip()
        if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", first_arg):
            resolved = _resolve_local_object_var(masked, source, first_arg)
            if resolved:
                first_arg = resolved
        line = _line_number(source, m.start(), line_offset)
        tool = _build_tool_from_js_object(
            first_arg,
            rel_path=rel_path,
            line=line,
            kind="js_register_tool",
            masked_source=masked,
            orig_source=source,
        )
        if tool is not None:
            tools.append(tool)

    # 2. navigator.modelContext.provideContext({ tools: [ ... ] })
    for m in _PROVIDE_CONTEXT_RE.finditer(masked):
        open_paren = m.end() - 1
        close_paren = _find_matching_delim(source, open_paren, "(", ")")
        if close_paren is None:
            continue
        args_str = source[open_paren + 1 : close_paren]
        args = _split_top_level(args_str, sep=",")
        if not args:
            continue
        ctx_arg = args[0].strip()
        if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", ctx_arg):
            resolved = _resolve_local_object_var(masked, source, ctx_arg)
            if resolved:
                ctx_arg = resolved
        ctx_entries = _parse_js_object_entries(ctx_arg)
        tools_expr = ctx_entries.get("tools", "")
        if not tools_expr:
            continue
        for elem in _parse_js_array_elements(tools_expr):
            elem_str = elem.strip()
            if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", elem_str):
                resolved_elem = _resolve_local_object_var(masked, source, elem_str)
                if resolved_elem:
                    elem_str = resolved_elem
            elem_pos = source.find(elem_str[:30], open_paren, close_paren)
            line = _line_number(source, elem_pos if elem_pos >= 0 else m.start(), line_offset)
            tool = _build_tool_from_js_object(
                elem_str,
                rel_path=rel_path,
                line=line,
                kind="js_provide_context",
                masked_source=masked,
                orig_source=source,
            )
            if tool is not None:
                tools.append(tool)

    # 3. Wildcard postMessage(..., "*")
    for m in _POST_MESSAGE_RE.finditer(masked):
        open_paren = m.end() - 1
        close_paren = _find_matching_delim(source, open_paren, "(", ")")
        if close_paren is None:
            continue
        args = _split_top_level(source[open_paren + 1 : close_paren], sep=",")
        if len(args) >= 2:
            target_origin = _unquote_js_string(args[1])
            is_wildcard = target_origin == "*"
            if not is_wildcard and args[1].strip().startswith("{"):
                opt_entries = _parse_js_object_entries(args[1])
                if _unquote_js_string(opt_entries.get("targetOrigin", "")) == "*":
                    is_wildcard = True
            if is_wildcard:
                line = _line_number(source, m.start(), line_offset)
                snippet = re.sub(r"\s+", " ", source[max(0, m.start() - 24) : close_paren + 1]).strip()[:160]
                post_messages.append(
                    PostMessageUsage(
                        source_file=rel_path,
                        line=line,
                        kind="wildcard_post_message",
                        has_origin_check=False,
                        origin_check_weak=False,
                        bridges_model_context=has_mc,
                        snippet=snippet,
                        target_symbol='postMessage(..., "*")',
                    )
                )

    # 4. addEventListener("message", handler)
    for m in _ADD_LISTENER_MSG_RE.finditer(masked):
        # Find the '(' of addEventListener
        open_paren = masked.find("(", m.start())
        close_paren = _find_matching_delim(source, open_paren, "(", ")")
        if close_paren is None:
            continue
        args = _split_top_level(source[open_paren + 1 : close_paren], sep=",")
        if len(args) < 2:
            continue
        handler_body = _extract_handler_body_from_expr(args[1], masked, source)
        strict_ok = bool(_ORIGIN_STRICT_RE.search(handler_body))
        weak_only = (not strict_ok) and bool(_ORIGIN_WEAK_RE.search(handler_body))
        bridges = has_mc or bool(
            re.search(r"\b(?:modelContext|registerTool|provideContext|postMessage)\b", handler_body)
        )
        line = _line_number(source, m.start(), line_offset)
        snippet = re.sub(r"\s+", " ", source[m.start() : min(close_paren + 1, m.start() + 180)]).strip()[:160]
        post_messages.append(
            PostMessageUsage(
                source_file=rel_path,
                line=line,
                kind="message_listener",
                has_origin_check=strict_ok,
                origin_check_weak=weak_only,
                bridges_model_context=bridges,
                snippet=snippet,
                target_symbol='addEventListener("message", ...)',
            )
        )

    # 5. window.onmessage = handler
    for m in _ONMESSAGE_RE.finditer(masked):
        rest_start = m.end()
        tail = source[rest_start : min(len(source), rest_start + 1500)]
        # Grab until matching brace or semicolon
        brace_idx = tail.find("{")
        semi_idx = tail.find(";")
        if brace_idx >= 0 and (semi_idx < 0 or brace_idx < semi_idx):
            abs_brace = rest_start + brace_idx
            end_brace = _find_matching_delim(source, abs_brace, "{", "}")
            handler_expr = source[rest_start : (end_brace + 1) if end_brace is not None else len(source)]
        elif semi_idx >= 0:
            handler_expr = tail[:semi_idx]
        else:
            handler_expr = tail
        handler_body = _extract_handler_body_from_expr(handler_expr, masked, source)
        strict_ok = bool(_ORIGIN_STRICT_RE.search(handler_body))
        weak_only = (not strict_ok) and bool(_ORIGIN_WEAK_RE.search(handler_body))
        bridges = has_mc or bool(
            re.search(r"\b(?:modelContext|registerTool|provideContext|postMessage)\b", handler_body)
        )
        line = _line_number(source, m.start(), line_offset)
        snippet = re.sub(r"\s+", " ", source[max(0, m.start() - 10) : min(len(source), m.start() + 150)]).strip()[:160]
        post_messages.append(
            PostMessageUsage(
                source_file=rel_path,
                line=line,
                kind="message_listener",
                has_origin_check=strict_ok,
                origin_check_weak=weak_only,
                bridges_model_context=bridges,
                snippet=snippet,
                target_symbol="onmessage",
            )
        )

    return has_mc, tools, post_messages
