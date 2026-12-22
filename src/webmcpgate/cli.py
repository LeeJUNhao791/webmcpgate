"""CLI entrypoint implementing webmcpgate's strict 0 / 1 / 2 exit contract."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from webmcpgate import __version__
from webmcpgate.errors import UnableError, WebmcpgateError
from webmcpgate.models import DEFAULT_PROFILE_NAME, SCAN_PROFILES
from webmcpgate.reporter import (
    render_report_html,
    render_report_json,
    render_report_markdown,
    render_report_text,
    write_report_bundle,
)
from webmcpgate.safety import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_FILE_BYTES,
    check_not_symlink,
    check_safe_parent,
    format_display_path,
    redact_text,
    reject_path_traversal,
)
from webmcpgate.scanner import scan_target


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise UnableError("E_INVALID_ARGS", message)


def _ensure_utf8_stdio() -> None:
    """Enforce UTF-8 stdout/stderr cleanly on Windows without breaking in-memory test streams."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = _StrictArgumentParser(
        prog="webmcpgate",
        description=(
            "Offline static security, cross-origin iframe/CSP boundary, and schema-bloat contract gate "
            "for WebMCP (navigator.modelContext) browser-agent tool surfaces."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print webmcpgate version and exit 0.",
    )
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser(
        "scan",
        help="Statically scan a WebMCP directory or source/manifest/header file (read-only, zero browser execution).",
    )
    scan_p.add_argument(
        "path",
        help="Directory or single file (.html, .htm, .js, .mjs, .cjs, .ts, .tsx, .jsx, .json, _headers, vercel.json, netlify.toml).",
    )
    scan_p.add_argument(
        "--profile",
        dest="profile",
        default=DEFAULT_PROFILE_NAME,
        help=f"Built-in strictness profile (default: {DEFAULT_PROFILE_NAME}).",
    )
    scan_p.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "markdown", "html"),
        default="text",
        help="Stdout report format (default: text; --out always writes report.json, report.md, report.html).",
    )
    scan_p.add_argument(
        "--out",
        dest="out_dir",
        default=None,
        help="Optional brand-new output directory for create-only report.json, report.md, and report.html.",
    )
    scan_p.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("high", "medium", "low"),
        default=None,
        help="Override minimum severity that triggers exit 1 (defaults to profile setting).",
    )
    scan_p.add_argument(
        "--max-files",
        dest="max_files",
        type=int,
        default=DEFAULT_MAX_FILES,
        help=f"Maximum files inspected per directory scan (default: {DEFAULT_MAX_FILES}).",
    )
    scan_p.add_argument(
        "--max-file-bytes",
        dest="max_file_bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum size per file in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )

    prof_p = sub.add_parser(
        "profiles",
        help="List built-in WebMCP strictness profiles (default, strict, checkout).",
    )
    prof_p.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    return parser


def _preflight_out_dir(raw_out: str) -> None:
    """Fail closed before scanning if --out already exists, traverses `..`, or hits a symlink."""
    out_path = reject_path_traversal(raw_out, label="output directory")
    check_not_symlink(out_path, label="output directory")
    check_safe_parent(out_path, label="output directory")
    if os.path.lexists(out_path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(out_path)}",
        )


def _format_profiles(output_format: str) -> str:
    if output_format == "json":
        payload = {name: p.to_dict() for name, p in SCAN_PROFILES.items()}
        return json.dumps(payload, indent=2) + "\n"
    lines = ["Built-in WebMCP strictness profiles (static budgets & policy gates):", ""]
    for name, p in SCAN_PROFILES.items():
        marker = " (default)" if name == DEFAULT_PROFILE_NAME else ""
        lines.append(
            f"  - {name}{marker}: max_props={p.max_properties_per_tool}, "
            f"max_tokens={p.max_catalog_tokens}, max_tools={p.max_tools_per_surface}, "
            f"require_csp={p.require_csp}, fail_on={p.default_fail_on}"
        )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.version:
            sys.stdout.write(f"webmcpgate {__version__}\n")
            return 0
        if args.command == "profiles":
            sys.stdout.write(_format_profiles(args.output_format))
            return 0
        if args.command != "scan":
            raise UnableError("E_INVALID_ARGS", "Expected subcommand `scan`, `profiles`, or `--version`.")

        if args.out_dir is not None:
            _preflight_out_dir(args.out_dir)

        report = scan_target(
            args.path,
            profile_name=args.profile,
            fail_on=args.fail_on,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
        )

        written: dict[str, str] | None = None
        if args.out_dir is not None:
            written = write_report_bundle(report, args.out_dir)
            report["reports_written"] = written

        fmt = args.output_format
        if fmt == "json":
            sys.stdout.write(render_report_json(report))
        elif fmt == "markdown":
            sys.stdout.write(render_report_markdown(report))
        elif fmt == "html":
            sys.stdout.write(render_report_html(report))
        else:
            sys.stdout.write(render_report_text(report, written))
        return int(report["exit_code"])
    except WebmcpgateError as exc:
        safe_msg = redact_text(exc.message, scrub_secret_tokens=True)
        sys.stderr.write(f"{exc.code}: {safe_msg}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code


if __name__ == "__main__":
    raise SystemExit(main())
