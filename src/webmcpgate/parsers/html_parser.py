"""Stdlib HTMLParser-based static parser for declarative WebMCP forms, CSP meta tags, iframes, and inline scripts."""

from __future__ import annotations

from html.parser import HTMLParser
import re

from webmcpgate.models import CspPolicyRecord, IframeRecord, PostMessageUsage, ToolSurface
from webmcpgate.parsers.csp_parser import parse_csp_string
from webmcpgate.parsers.js_parser import parse_js_source

_CROSS_ORIGIN_SRC_RE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)
_FORM_CONFIRM_ATTRS = frozenset(
    {
        "data-require-confirmation",
        "data-confirm",
        "requireuserconfirmation",
        "toolconfirm",
        "data-human-approval",
    }
)


class _WebMcpHtmlParser(HTMLParser):
    def __init__(self, rel_path: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_path = rel_path
        self.csp_policies: list[CspPolicyRecord] = []
        self.iframes: list[IframeRecord] = []
        self.forms: list[dict[str, object]] = []
        self.inline_scripts: list[tuple[int, str]] = []

        self._active_form: dict[str, object] | None = None
        self._in_script = False
        self._script_start_line = 1
        self._script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        line = self.getpos()[0]
        attr_map: dict[str, str | None] = {k.lower(): v for k, v in attrs}

        if t == "meta":
            http_equiv = (attr_map.get("http-equiv") or "").strip().lower()
            content = (attr_map.get("content") or "").strip()
            if http_equiv == "content-security-policy" and content:
                self.csp_policies.append(
                    CspPolicyRecord(
                        source_file=self.rel_path,
                        source_kind="html_meta",
                        line=line,
                        raw_policy=content,
                        directives=parse_csp_string(content),
                    )
                )
            return

        if t == "iframe":
            src = (attr_map.get("src") or "").strip()
            has_sandbox = "sandbox" in attr_map
            sandbox_raw = (attr_map.get("sandbox") or "").strip()
            sandbox_tokens = tuple(tok.lower() for tok in sandbox_raw.split() if tok)
            is_cross = bool(_CROSS_ORIGIN_SRC_RE.match(src))
            snippet = f'<iframe src="{src[:80]}"' + (f' sandbox="{sandbox_raw[:60]}"' if has_sandbox else "") + ">"
            self.iframes.append(
                IframeRecord(
                    source_file=self.rel_path,
                    line=line,
                    src=src,
                    has_sandbox=has_sandbox,
                    sandbox_tokens=sandbox_tokens,
                    is_cross_origin=is_cross,
                    snippet=snippet,
                )
            )
            return

        if t == "form" and "toolname" in attr_map:
            self._active_form = {
                "line": line,
                "attrs": attr_map,
                "fields": [],
            }
            return

        if self._active_form is not None and t in ("input", "select", "textarea"):
            itype = (attr_map.get("type") or "").strip().lower()
            if itype not in ("submit", "button", "reset", "image"):
                fields = self._active_form["fields"]
                assert isinstance(fields, list)
                fields.append(attr_map)
            return

        if t == "script":
            if not attr_map.get("src"):
                self._in_script = True
                self._script_start_line = line
                self._script_chunks = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "form" and self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None
        elif t == "script" and self._in_script:
            code = "".join(self._script_chunks)
            if code.strip():
                self.inline_scripts.append((self._script_start_line, code))
            self._in_script = False
            self._script_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_chunks.append(data)


def _form_to_tool_surface(rel_path: str, form: dict[str, object]) -> ToolSurface:
    attrs = form["attrs"]
    fields = form["fields"]
    line = int(form["line"])  # type: ignore[arg-type]
    assert isinstance(attrs, dict) and isinstance(fields, list)

    name = (attrs.get("toolname") or "").strip() or "<unnamed_form_tool>"
    description = (attrs.get("tooldescription") or "").strip()
    method = (attrs.get("method") or "GET").strip().upper()
    action = (attrs.get("action") or "").strip()
    auto_submit = "toolautosubmit" in attrs and (attrs.get("toolautosubmit") or "").lower() != "false"

    read_only_hint: bool | None = None
    for ro_key in ("toolreadonly", "data-readonly", "data-read-only"):
        if ro_key in attrs:
            val = (attrs.get(ro_key) or "").strip().lower()
            if val in ("", "true", "1", "yes"):
                read_only_hint = True
            elif val in ("false", "0", "no"):
                read_only_hint = False

    has_conf = False
    conf_evidence = ""
    if not auto_submit:
        for ckey in _FORM_CONFIRM_ATTRS:
            if ckey in attrs and (attrs.get(ckey) or "").strip().lower() not in ("false", "0", "no"):
                has_conf = True
                conf_evidence = f"form[{ckey}]"
                break
        if not has_conf:
            onsubmit = attrs.get("onsubmit") or ""
            if re.search(r"\b(?:confirm|requestUserInteraction|requireUserConfirmation)\s*\(", onsubmit):
                has_conf = True
                conf_evidence = "form[onsubmit=confirm]"

    param_descs: list[tuple[str, str]] = []
    schema_chars = 0
    for idx, f_attrs in enumerate(fields):
        assert isinstance(f_attrs, dict)
        fname = (f_attrs.get("name") or f_attrs.get("id") or f"field_{idx}").strip()
        pdesc = (f_attrs.get("toolparamdescription") or f_attrs.get("aria-label") or "").strip()
        ptitle = (f_attrs.get("toolparamtitle") or "").strip()
        if pdesc:
            param_descs.append((fname, pdesc))
        if ptitle:
            param_descs.append((f"{fname}:title", ptitle))
        schema_chars += len(fname) + len(pdesc) + len(ptitle) + 24

    est_tokens = max(1, (len(name) + len(description) + schema_chars + 3) // 4)
    snippet = f'<form toolname="{name}" method="{method}"'
    if action:
        snippet += f' action="{action[:60]}"'
    if auto_submit:
        snippet += " toolautosubmit"
    snippet += ">"

    return ToolSurface(
        name=name,
        description=description,
        source_file=rel_path,
        line=line,
        kind="html_form",
        read_only_hint=read_only_hint,
        destructive_hint=None,
        has_confirmation_guard=has_conf,
        confirmation_evidence=conf_evidence,
        auto_submit=auto_submit,
        http_methods=(method,) if method else (),
        form_action=action,
        property_count=len(fields),
        max_schema_depth=1 if fields else 0,
        schema_char_length=schema_chars,
        estimated_tokens=est_tokens,
        param_descriptions=tuple(param_descs),
        handler_body=attrs.get("onsubmit") or "",
        raw_snippet=snippet[:160],
    )


def parse_html_source(
    rel_path: str,
    text: str,
) -> tuple[bool, list[ToolSurface], list[PostMessageUsage], list[CspPolicyRecord], list[IframeRecord]]:
    """Parse HTML for declarative WebMCP forms, CSP meta tags, iframes, and inline scripts."""
    parser = _WebMcpHtmlParser(rel_path)
    parser.feed(text)
    parser.close()
    if parser._active_form is not None:
        parser.forms.append(parser._active_form)
        parser._active_form = None

    tools: list[ToolSurface] = [_form_to_tool_surface(rel_path, form) for form in parser.forms]
    post_messages: list[PostMessageUsage] = []
    has_mc = bool(tools)

    for start_line, code in parser.inline_scripts:
        s_mc, s_tools, s_pm = parse_js_source(rel_path, code, line_offset=start_line - 1)
        if s_mc or s_tools:
            has_mc = True
        tools.extend(s_tools)
        post_messages.extend(s_pm)

    return has_mc, tools, post_messages, parser.csp_policies, parser.iframes
