---
name: Bug report
about: Report a reproducible parser bug, false positive/negative, or safety issue in webmcpgate
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic HTML/JS/JSON/CSP snippet using `.invalid` domains (no real secrets or private host paths) and the exact `webmcpgate` command:

```bash
PYTHONPATH=src python -B -m webmcpgate scan ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `WM101`–`WM401`):
- **Actual**:

## Environment
- OS:
- Python version:
- `webmcpgate --version`:
