"""Shared data models and built-in strictness profiles for webmcpgate."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class ScanProfile:
    """Static strictness profile governing WebMCP schema budgets, CSP rules, and mutation guards."""

    name: str
    description: str
    max_properties_per_tool: int
    max_catalog_tokens: int
    max_tools_per_surface: int
    max_schema_depth: int
    max_description_chars: int
    require_csp: bool
    require_confirmation_for_mutations: bool
    strict_mutating_keywords: bool
    default_fail_on: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SCAN_PROFILES: dict[str, ScanProfile] = {
    "default": ScanProfile(
        name="default",
        description="Standard WebMCP browser-agent contract gate for web applications (default profile).",
        max_properties_per_tool=20,
        max_catalog_tokens=2400,
        max_tools_per_surface=16,
        max_schema_depth=4,
        max_description_chars=1200,
        require_csp=True,
        require_confirmation_for_mutations=True,
        strict_mutating_keywords=False,
        default_fail_on="medium",
    ),
    "strict": ScanProfile(
        name="strict",
        description="High-assurance WebMCP security gate with tight schema token budgets and zero low/medium drift.",
        max_properties_per_tool=12,
        max_catalog_tokens=1200,
        max_tools_per_surface=10,
        max_schema_depth=3,
        max_description_chars=800,
        require_csp=True,
        require_confirmation_for_mutations=True,
        strict_mutating_keywords=True,
        default_fail_on="low",
    ),
    "checkout": ScanProfile(
        name="checkout",
        description="Transactional commerce/checkout profile enforcing human confirmation, tight schemas, and strict CSP.",
        max_properties_per_tool=15,
        max_catalog_tokens=1600,
        max_tools_per_surface=12,
        max_schema_depth=4,
        max_description_chars=900,
        require_csp=True,
        require_confirmation_for_mutations=True,
        strict_mutating_keywords=True,
        default_fail_on="medium",
    ),
}

DEFAULT_PROFILE_NAME = "default"


@dataclass(frozen=True)
class ToolSurface:
    """Normalized static representation of a WebMCP tool declaration."""

    name: str
    description: str
    source_file: str
    line: int
    kind: str  # js_register_tool | js_provide_context | html_form | json_manifest
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    has_confirmation_guard: bool = False
    confirmation_evidence: str = ""
    auto_submit: bool = False
    http_methods: tuple[str, ...] = ()
    form_action: str = ""
    property_count: int = 0
    max_schema_depth: int = 0
    schema_char_length: int = 0
    estimated_tokens: int = 0
    param_descriptions: tuple[tuple[str, str], ...] = ()
    handler_body: str = ""
    raw_snippet: str = ""


@dataclass(frozen=True)
class PostMessageUsage:
    """Static record of a postMessage send or message event listener."""

    source_file: str
    line: int
    kind: str  # wildcard_post_message | message_listener
    has_origin_check: bool
    origin_check_weak: bool
    bridges_model_context: bool
    snippet: str
    target_symbol: str


@dataclass(frozen=True)
class CspPolicyRecord:
    """Parsed Content-Security-Policy declaration from HTML meta or deployment header config."""

    source_file: str
    source_kind: str  # html_meta | _headers | vercel.json | netlify.toml
    line: int
    raw_policy: str
    directives: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class IframeRecord:
    """Parsed HTML <iframe> element."""

    source_file: str
    line: int
    src: str
    has_sandbox: bool
    sandbox_tokens: tuple[str, ...]
    is_cross_origin: bool
    snippet: str


@dataclass
class ParsedSurface:
    """Aggregated static WebMCP artifacts across all scanned files."""

    files_scanned: list[str] = field(default_factory=list)
    html_files: list[str] = field(default_factory=list)
    js_files: list[str] = field(default_factory=list)
    json_manifests: list[str] = field(default_factory=list)
    header_config_files: list[str] = field(default_factory=list)
    tools: list[ToolSurface] = field(default_factory=list)
    post_messages: list[PostMessageUsage] = field(default_factory=list)
    csp_policies: list[CspPolicyRecord] = field(default_factory=list)
    iframes: list[IframeRecord] = field(default_factory=list)
    model_context_files: list[str] = field(default_factory=list)
    total_bytes_read: int = 0


@dataclass(frozen=True)
class Finding:
    """Deterministic finding emitted by WM1xx–WM4xx rules."""

    rule_id: str
    rule_name: str
    severity: str  # high | medium | low
    confidence: str  # high | medium | heuristic
    blocking: bool
    location: str
    target_symbol: str
    message: str
    snippet: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
