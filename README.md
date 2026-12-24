# webmcpgate

[![CI](https://github.com/LeeJUNhao791/webmcpgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/webmcpgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/webmcpgate)](https://github.com/LeeJUNhao791/webmcpgate/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**Offline static security, cross-origin iframe/CSP boundary, and schema-bloat contract gate for WebMCP (`navigator.modelContext`) browser-agent tool surfaces — pure Python 3.11+ stdlib, zero runtime dependencies, zero browser execution.**

> Install `v0.1.0` via PyPI once published (`pip install webmcpgate` / `uvx webmcpgate`) or from source in a fresh virtual environment (`pip install .`). GitHub tag `v0.1.0` matches `pyproject.toml` `0.1.0`; `webmcpgate --version` prints `webmcpgate 0.1.0`.

*Pure Python 3.11+ standard library &middot; Zero third-party runtime dependencies &middot; Zero browser/JS execution &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/webmcpgate-demo-transcript.txt) &middot; [Demo runner](examples/run_demo.py) — *15-second terminal GIF and overview SVG are rendered from real offline CLI runs against synthetic bundled checkout examples (`examples/vulnerable-checkout/` vs `examples/hardened-checkout/`) using `.invalid` domains and non-production placeholder tokens, not live websites or browser sessions.*

![webmcpgate 15-second offline static WebMCP contract gate demo](docs/assets/webmcpgate-demo.gif)

![webmcpgate catches unguarded checkout mutations, wildcard postMessage, CSP drift, schema bloat, description poisoning, and cookie leaks vs hardened pass](docs/assets/webmcpgate-demo.svg)

---

## Why `webmcpgate`?

WebMCP (`navigator.modelContext`, declarative `<form toolname="...">`, and `.well-known/webmcp.json`) lets websites expose structured tools directly to in-browser AI agents. Shipping an unaudited WebMCP surface creates immediate browser-origin risks: mutating tools (`checkout`, `transfer`, `delete`, `POST`/`DELETE`) invoked without `requestUserInteraction()` confirmation, contradictory `readOnlyHint: true` labels, wildcard `postMessage(..., "*")` or unvalidated `message` listeners bridging into `modelContext`, missing `frame-ancestors` or `'unsafe-inline'` CSP and unsandboxed third-party iframes, bloated REST-API schema dumps burning agent context windows, hidden Unicode/prompt-injection directives inside tool descriptions, and handlers returning `document.cookie` or `localStorage`.

`webmcpgate` enforces a fast, deterministic, read-only offline gate using only the Python 3.11+ standard library:

1. **`WM1xx` Mutating tool & `readOnlyHint` guard** — Audits `navigator.modelContext.registerTool(...)`, `provideContext(...)`, declarative `<form toolname="...">`, and `.well-known/webmcp.json` tools so state-mutating operations require explicit `readOnlyHint: false` plus human confirmation (`requestUserInteraction`, `confirm`, `requireUserConfirmation`, `humanApproval`) and never contradict `readOnlyHint: true` (`WM101`, `WM102`).
2. **`WM2xx` Cross-origin `postMessage`, iframe & CSP boundary** — Flags wildcard `postMessage(..., "*")` and `message` listeners missing strict `event.origin` allowlists (`WM201`), verifies `Content-Security-Policy` across HTML `<meta>`, `_headers`, `vercel.json`, and `netlify.toml` (`frame-ancestors`, `'unsafe-inline'`, `'unsafe-eval'`), and catches unsandboxed or broken-sandbox cross-origin `<iframe>` tags (`WM202`).
3. **`WM3xx` Schema token bloat & description poisoning** — Enforces per-tool property count, nesting depth, and static catalog token budgets (`WM301`) to stop naive REST-API-to-WebMCP dumps, and catches prompt-injection overrides (`ignore previous instructions`, `bypass confirmation`, `exfiltrate`, `<tool_call>`) plus invisible zero-width, BiDi, and Unicode Tag (`U+E0000`–`U+E007F`) smuggling (`WM302`).
4. **`WM4xx` Execution return & secret/PII boundary** — Detects tool `execute` handlers reading or serializing `document.cookie`, `localStorage`, `sessionStorage`, `Authorization`/`Bearer` headers, hardcoded tokens, or raw credential/PII fields into tool outputs (`WM401`).

---

## 15-Second Quickstart

### Install from PyPI (once published)

```bash
# Install into a virtual environment, or run ephemerally with uvx
pip install webmcpgate
uvx webmcpgate --version
```

### Run without installing

```bash
PYTHONPATH=src python -B -m webmcpgate --version
python -B examples/run_demo.py
```

### Source / editable install

```bash
python -m pip install --no-deps -e .
webmcpgate --version
```

### Core CLI Workflow

```bash
# 1. Catch WM101-WM401 on the synthetic vulnerable checkout (exits 1) + create-only report bundle
webmcpgate scan examples/vulnerable-checkout --profile checkout --out ./webmcpgate-report

# 2. Verify the hardened synthetic checkout passes cleanly (exits 0)
webmcpgate scan examples/hardened-checkout --profile checkout

# 3. Inspect profiles or emit JSON / Markdown / zero-script CSP HTML to stdout
webmcpgate profiles
webmcpgate scan path/to/site --profile strict --format json
```

---

## Deterministic Rule Table (`WM101`–`WM401`)

| Rule ID | Family | Severity | Confidence | What It Catches |
| :---: | :---: | :---: | :---: | :--- |
| `WM101` | `WM1xx` | high | high / medium | Mutating `registerTool`/`provideContext`/`<form toolname>`/`.well-known/webmcp.json` tool lacking explicit `readOnlyHint: false` + human confirmation gate (or using `toolautosubmit`). |
| `WM102` | `WM1xx` | high / medium | high / heuristic | Tool declares `readOnlyHint: true` (or `toolreadonly="true"`) while its handler/form/manifest performs `POST`/`PUT`/`PATCH`/`DELETE` or advertises state mutation. |
| `WM201` | `WM2xx` | high | high | Wildcard `postMessage(..., "*")` or `window.addEventListener("message", ...)` / `onmessage` lacking strict `event.origin` allowlist verification. |
| `WM202` | `WM2xx` | high | high | Missing CSP, missing or wildcard `frame-ancestors`, `'unsafe-inline'`/`'unsafe-eval'` in `script-src`, or unsandboxed / `allow-scripts allow-same-origin` cross-origin `<iframe>`. |
| `WM301` | `WM3xx` | high / medium | high / heuristic | Bloated `inputSchema` exceeding property-count, nesting-depth, description-length, tool-count, or static catalog token budget (`chars / 4` heuristic). |
| `WM302` | `WM3xx` | high | high | Prompt-injection/override directives (`ignore previous instructions`, `bypass confirmation`, `exfiltrate`, `<tool_call>`) or zero-width/BiDi/Unicode-tag smuggling in tool or parameter descriptions. |
| `WM401` | `WM4xx` | high | high / medium | Tool `execute` handler serializing `document.cookie`, `localStorage`/`sessionStorage`, `Authorization` headers, hardcoded tokens, or credential/PII fields into tool output. |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `webmcpgate scan <path>` | Offline static scan of a directory or single file (`.html`, `.htm`, `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.jsx`, `.json`, `_headers`, `vercel.json`, `netlify.toml`) | `--profile default\|strict\|checkout`, `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--fail-on high\|medium\|low`, `--max-files N`, `--max-file-bytes N` |
| `webmcpgate profiles` | List built-in WebMCP strictness profiles and static budgets | `--format text\|json` |
| `webmcpgate --version` | Print installed version (`webmcpgate 0.1.0`) and exit `0` | — |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | No blocking findings at or above `--fail-on` (or `profiles` / `--version` succeeded). |
| `1` | `fail` | Surface inspected; at least one `WM101`–`WM401` finding met or exceeded the blocking threshold. |
| `2` | `unable` | Invalid CLI args, unknown profile, missing/empty/unsupported/unreadable/oversized file, path traversal (`..`), symlink/Windows reparse point escape, directory with zero supported files, or existing `--out` refused (`E_OUTPUT_EXISTS`). |

---

## Built-In Strictness Profiles

| Profile | Max Props / Tool | Catalog Token Budget *(est)* | Max Tools | Strict Mutation Verbs | Default `--fail-on` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `default` *(default)* | `20` | `2,400` | `16` | Core verbs + HTTP methods | `medium` |
| `strict` | `12` | `1,200` | `10` | Core + extended verbs | `low` |
| `checkout` | `15` | `1,600` | `12` | Core + commerce/cart verbs | `medium` |

---

## Honest Offline Provenance & Boundaries

`webmcpgate` is intentionally lightweight, offline, and deterministic. Know its exact boundaries:

- **Synthetic bundled demo**: `examples/vulnerable-checkout/`, `examples/hardened-checkout/`, the transcript, SVG, and 15-second GIF are produced from local CLI runs via `examples/run_demo.py` using `.invalid` domains and synthetic placeholder tokens (`ghp_syntheticDemoToken000000`, automatically scrubbed to `<REDACTED_SECRET>` in every report) — never live websites, real secrets, or host paths.
- **Static analysis vs runtime browser verification**: `webmcpgate` never launches a browser and never executes untrusted JavaScript. Schema token budgets use a deterministic static `chars / 4` heuristic (not a live model tokenizer), and dynamic runtime-assembled tools or server-injected HTTP response headers outside `_headers`/`vercel.json`/`netlify.toml` require complementary browser integration testing.
- **Fail-closed safety & create-only reports**: Enforces bounded file counts/sizes, rejects `..` traversal and POSIX symlinks / Windows reparse points (`exit 2`), and writes `--out <new-dir>` (`report.json`, `report.md`, `report.html`) strictly create-only (`O_CREAT | O_EXCL`).
- **Mandatory redaction & zero-script CSP HTML**: Redacts OS home paths (`C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`) to `<USER_HOME>` and secret prefixes (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`, `ASIA*`, `AIza*`, `hf_*`, `xoxb-*`, `glpat-*`) to `<REDACTED_SECRET>` across stdout, stderr, JSON, Markdown, and zero-script CSP-hardened HTML (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`).

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
