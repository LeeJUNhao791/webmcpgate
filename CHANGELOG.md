# Changelog

All notable changes to `webmcpgate` are documented in this file.

## [v0.1.1] - 2026-12-25

Maintenance release (`0.1.1` in `pyproject.toml`; `webmcpgate --version` outputs `webmcpgate 0.1.1`).

### Changed
- Aligned `.github/workflows/publish-pypi.yml` (OIDC Trusted Publishing for `webmcpgate`), PEP 639 packaging metadata (`pyproject.toml`), `MANIFEST.in` source-distribution rules, and macOS CI matrix trimming inside the tagged `v0.1.1` release.
- Bumped package version, CLI `--version` output (`webmcpgate 0.1.1`), SVG version badge, and README references from `0.1.0` to `0.1.1`.

## [v0.1.0] - 2026-12-24

First stable release (`0.1.0` in `pyproject.toml`; `webmcpgate --version` outputs `webmcpgate 0.1.0`).

### Changed
- Promoted `v0.1.0-preview.1` to stable `v0.1.0` after full unit-test (23/23), three-state exit contract (`0`/`1`/`2`), `<USER_HOME>`/`<REDACTED_SECRET>` redaction, and zero-script CSP HTML report verification.
- Updated release badges, SVG version badge, and packaging metadata (`pyproject.toml` `0.1.0`, `Development Status :: 4 - Beta`).

## [v0.1.0-preview.1] - 2026-12-22

### Added
- **Pure-stdlib offline CLI (`webmcpgate`)** with strict 3-state exit contract (`0` pass, `1` blocking findings, `2` invalid args/unsafe path/symlink escape/oversized input/refuse-overwrite), `webmcpgate profiles` (`default`, `strict`, `checkout`), `--format text|json|markdown|html`, UTF-8 Windows stdio handling, and `webmcpgate --version` (`webmcpgate 0.1.0-preview.1`).
- **Mutating tool & `readOnlyHint` guard (`WM1xx`)**: Audits `navigator.modelContext.registerTool(...)`, `provideContext(...)`, declarative `<form toolname="...">`, and `.well-known/webmcp.json` tools for unguarded mutations lacking `readOnlyHint: false` + human confirmation (`WM101`) and contradictory `readOnlyHint: true` labels on mutating endpoints/forms (`WM102`).
- **Cross-origin `postMessage`, iframe & CSP boundary checks (`WM2xx`)**: Detects wildcard `postMessage(..., "*")` and `message` listeners missing strict `event.origin` allowlists (`WM201`), audits `Content-Security-Policy` across HTML `<meta>`, `_headers`, `vercel.json`, and `netlify.toml` (`frame-ancestors`, `'unsafe-inline'`, `'unsafe-eval'`), and catches unsandboxed or broken-sandbox cross-origin `<iframe>` tags (`WM202`).
- **Schema bloat & description poisoning rules (`WM3xx`)**: Enforces profile property-count, nesting-depth, tool-count, and static catalog token budgets (`WM301`), and detects prompt-injection overrides (`ignore previous instructions`, `bypass confirmation`, `exfiltrate`, `<tool_call>`) plus invisible zero-width, BiDi, and Unicode Tag (`U+E0000`–`U+E007F`) smuggling (`WM302`).
- **Execution return & secret/PII boundary (`WM401`)**: Flags tool handlers reading or serializing `document.cookie`, `localStorage`, `sessionStorage`, `Authorization`/`Bearer` headers, hardcoded tokens, or raw credential/PII fields into WebMCP outputs.
- **Create-only redacted report bundle (`--out <new-dir>`)**: `report.json`, PR-ready `report.md`, and zero-script CSP-hardened `report.html` with mandatory `<USER_HOME>` and `<REDACTED_SECRET>` redaction.
- **Synthetic offline checkout examples, demo assets & CI**: `examples/vulnerable-checkout/`, `examples/hardened-checkout/`, `examples/run_demo.py`, `docs/assets/webmcpgate-demo.{gif,svg}` + transcript, unit tests across all parsers, rule families, safety guards, and CLI paths, and GitHub Actions matrix (Linux, macOS, Windows; Python 3.11–3.13).
