---
name: Feature request
about: Suggest a new static WebMCP gate rule or safety enhancement aligned with webmcpgate's zero-dependency design
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the WebMCP (`navigator.modelContext`), cross-origin iframe/CSP, schema-bloat, or secret-boundary gap.

## Proposed CLI / Rule Design
Include proposed rule ID (`WM1xx` / `WM2xx` / `WM3xx` / `WM4xx`), severity, confidence level, exit codes (`0` / `1` / `2`), and remediation wording.

## Scope Check
- [ ] Works 100% offline with Python 3.11+ standard library only (zero browser execution, zero pip runtime deps).
- [ ] Preserves fail-closed path/symlink/size bounds, create-only `--out` safety, and `<USER_HOME>` + `<REDACTED_SECRET>` redaction.
- [ ] Includes synthetic unit tests using `.invalid` domains and zero real credentials.
