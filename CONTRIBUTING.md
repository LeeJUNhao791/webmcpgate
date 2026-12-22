# Contributing to webmcpgate

Thank you for helping catch unsafe WebMCP tool registrations, cross-origin iframe/CSP drift, schema bloat, and secret leaks before browser-agent surfaces ship.

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/webmcpgate/` strictly on the Python 3.11+ standard library (no headless browsers, Playwright, Node.js, or pip runtime packages).
2. **Zero browser or JS execution**: inspect `.html`, `.js`/`.ts`, `.json`, `_headers`, `vercel.json`, and `netlify.toml` strictly via bounded static text parsing.
3. **Fail-closed safety guards**: reject `..` traversal, POSIX symlinks / Windows reparse points, binary/oversized files (`exit 2`), and refuse any existing `--out` path (`E_OUTPUT_EXISTS`).
4. **Honest static bounds & synthetic fixtures**: label token budgets clearly as deterministic static `chars / 4` estimates (never live LLM tokenizer counts). Use RFC 2606 `.invalid` domains and non-production synthetic placeholders in examples and tests with zero real secrets or host paths.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
