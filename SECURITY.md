# Security Policy

## Scope

`webmcpgate` is an offline, deterministic static contract gate for WebMCP (`navigator.modelContext`) browser-agent tool surfaces. It never launches a browser, never evaluates untrusted JavaScript, never mutates scanned input files, and makes zero network calls.

### Security Guarantees & Known Boundaries

- **Bounded static reads**: Enforces explicit caps on file count (`--max-files`), per-file byte size (`--max-file-bytes`), and cumulative bytes read, rejecting binary/NUL-byte or invalid UTF-8 inputs (`exit 2`).
- **Fail-closed path & output guards**: Rejects `..` path traversal, POSIX symlinks, Windows reparse points/junctions, realpath root escapes, missing/empty/unsupported targets, unknown profiles, and any existing `--out` path (`E_OUTPUT_EXISTS`, `exit 2`). Report bundles are written strictly create-only (`O_CREAT | O_EXCL`).
- **Mandatory redaction & zero-script CSP HTML**: All outputs (`stdout`, `stderr`, `report.json`, `report.md`, `report.html`) redact OS user home paths (`C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`) to `<USER_HOME>`, scrub recognized secret prefixes (`ghp_*`, `github_pat_*`, `sk-*`, `AKIA*`, `ASIA*`, `AIza*`, `hf_*`, `xoxb-*`, `glpat-*`) to `<REDACTED_SECRET>`, escape HTML entities, and enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` in `report.html`.
- **Static analysis boundary**: `webmcpgate` performs deterministic static inspection on source files, declarative HTML forms, `.well-known/webmcp.json` manifests, and static deployment header files (`_headers`, `vercel.json`, `netlify.toml`). Dynamically generated tool registrations, obfuscated JS payloads, or reverse-proxy headers configured outside the repository require complementary runtime browser testing.

## Reporting a Vulnerability

Please report parser crashes, symlink/path-traversal escapes, HTML escaping bugs, or redaction leaks via GitHub Security Advisories with a minimal synthetic reproduction containing no real credentials, live endpoints, or private host paths.
