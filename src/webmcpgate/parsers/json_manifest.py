"""Static parser for `.well-known/webmcp.json` and declarative WebMCP JSON tool manifests."""

from __future__ import annotations

import json
from typing import Any

from webmcpgate.errors import UnableError
from webmcpgate.models import ToolSurface

_EXPLICIT_MANIFEST_HINTS = ("webmcp", "modelcontext", "mcp-tools", "mcp_tools")
_CONFIRMATION_KEYS = (
    "requireUserConfirmation",
    "require_user_confirmation",
    "confirmationRequired",
    "confirmation_required",
    "humanApproval",
    "human_approval",
    "userConfirmation",
    "user_confirmation",
    "requiresConfirmation",
)


def _is_explicit_manifest_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    if norm.endswith(".well-known/webmcp.json"):
        return True
    fname = norm.rsplit("/", 1)[-1]
    return any(hint in fname for hint in _EXPLICIT_MANIFEST_HINTS)


def _looks_like_webmcp_manifest(rel_path: str, data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    tools = data.get("tools")
    if not isinstance(tools, list):
        return False
    if _is_explicit_manifest_path(rel_path):
        return True
    if any(k in data for k in ("webmcp", "modelContext", "model_context", "toolSurface", "webmcpVersion")):
        return True
    for item in tools:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            if any(k in item for k in ("inputSchema", "annotations", "readOnlyHint", "destructiveHint")):
                return True
    return False


def _inspect_json_schema(
    node: Any,
    prefix: str = "",
    depth: int = 0,
) -> tuple[int, int, list[tuple[str, str]]]:
    """Return (property_count, max_depth, param_descriptions) for a JSON Schema object."""
    if not isinstance(node, dict):
        return 0, depth, []

    prop_count = 0
    max_depth = depth
    param_descs: list[tuple[str, str]] = []

    desc = node.get("description")
    if isinstance(desc, str) and desc and prefix:
        param_descs.append((prefix, desc))

    props = node.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            prop_count += 1
            child_path = f"{prefix}.{prop_name}" if prefix else str(prop_name)
            sub_count, sub_depth, sub_descs = _inspect_json_schema(prop_schema, child_path, depth + 1)
            prop_count += sub_count
            if sub_depth > max_depth:
                max_depth = sub_depth
            param_descs.extend(sub_descs)

    items = node.get("items")
    if isinstance(items, dict):
        child_path = f"{prefix}[]" if prefix else "[]"
        sub_count, sub_depth, sub_descs = _inspect_json_schema(items, child_path, depth + 1)
        prop_count += sub_count
        if sub_depth > max_depth:
            max_depth = sub_depth
        param_descs.extend(sub_descs)

    for combinator in ("anyOf", "oneOf", "allOf"):
        branches = node.get(combinator)
        if isinstance(branches, list):
            for idx, branch in enumerate(branches):
                child_path = f"{prefix}.{combinator}[{idx}]" if prefix else f"{combinator}[{idx}]"
                sub_count, sub_depth, sub_descs = _inspect_json_schema(branch, child_path, depth + 1)
                prop_count += sub_count
                if sub_depth > max_depth:
                    max_depth = sub_depth
                param_descs.extend(sub_descs)

    return prop_count, max_depth, param_descs


def _find_tool_line(text: str, tool_name: str) -> int:
    if not tool_name:
        return 1
    needle = f'"{tool_name}"'
    idx = text.find(needle)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def _estimate_tokens(name: str, description: str, schema_chars: int) -> int:
    total_chars = len(name) + len(description) + schema_chars
    return max(1, (total_chars + 3) // 4)


def parse_json_manifest(
    rel_path: str,
    text: str,
    *,
    strict_json: bool = False,
) -> tuple[bool, list[ToolSurface]]:
    """Parse a JSON file if it is a WebMCP manifest. Returns (is_manifest, tools)."""
    explicit = _is_explicit_manifest_path(rel_path)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        if explicit or strict_json:
            raise UnableError(
                "E_INVALID_JSON",
                f"Malformed JSON in `{rel_path}` at line {exc.lineno}: {exc.msg}",
            ) from exc
        return False, []

    if not _looks_like_webmcp_manifest(rel_path, data):
        return False, []

    tools: list[ToolSurface] = []
    for raw_tool in data.get("tools", []):
        if not isinstance(raw_tool, dict):
            continue
        name = str(raw_tool.get("name", "")).strip() or "<unnamed_tool>"
        description = str(raw_tool.get("description", ""))
        schema = raw_tool.get("inputSchema")
        if schema is None:
            schema = raw_tool.get("parameters")
        if not isinstance(schema, dict):
            schema = {}

        prop_count, max_depth, param_descs = _inspect_json_schema(schema)
        schema_str = json.dumps(schema, separators=(",", ":"), ensure_ascii=False)
        schema_chars = len(schema_str)
        est_tokens = _estimate_tokens(name, description, schema_chars)

        annotations = raw_tool.get("annotations")
        if not isinstance(annotations, dict):
            annotations = {}

        ro_raw = annotations.get("readOnlyHint", raw_tool.get("readOnlyHint"))
        read_only_hint = ro_raw if isinstance(ro_raw, bool) else None

        dest_raw = annotations.get("destructiveHint", raw_tool.get("destructiveHint"))
        destructive_hint = dest_raw if isinstance(dest_raw, bool) else None

        has_conf = False
        conf_evidence = ""
        for key in _CONFIRMATION_KEYS:
            if annotations.get(key) is True:
                has_conf = True
                conf_evidence = f"annotations.{key}=true"
                break
            if raw_tool.get(key) is True:
                has_conf = True
                conf_evidence = f"{key}=true"
                break

        methods: list[str] = []
        for mkey in ("method", "httpMethod", "http_method"):
            mval = raw_tool.get(mkey)
            if isinstance(mval, str) and mval.strip():
                methods.append(mval.strip().upper())

        endpoint = str(raw_tool.get("endpoint") or raw_tool.get("action") or raw_tool.get("url") or "")
        line = _find_tool_line(text, name)
        snippet = json.dumps({"name": name, "description": description[:100]}, ensure_ascii=False)

        tools.append(
            ToolSurface(
                name=name,
                description=description,
                source_file=rel_path,
                line=line,
                kind="json_manifest",
                read_only_hint=read_only_hint,
                destructive_hint=destructive_hint,
                has_confirmation_guard=has_conf,
                confirmation_evidence=conf_evidence,
                auto_submit=bool(raw_tool.get("autoSubmit", False)),
                http_methods=tuple(methods),
                form_action=endpoint,
                property_count=prop_count,
                max_schema_depth=max_depth,
                schema_char_length=schema_chars,
                estimated_tokens=est_tokens,
                param_descriptions=tuple(param_descs),
                handler_body="",
                raw_snippet=snippet[:160],
            )
        )

    return True, tools
