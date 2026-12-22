"""End-to-end CLI tests covering exit codes 0/1/2, profiles, formats, CSP HTML escaping, and redaction."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from webmcpgate import __version__
from webmcpgate.cli import main as cli_main
from webmcpgate.reporter import CSP_POLICY, render_report_html

ROOT = Path(__file__).resolve().parent.parent


class TestCliAndReports(unittest.TestCase):
    def test_version_and_profiles_exit_0(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().strip(), f"webmcpgate {__version__}")

        out_p = io.StringIO()
        with contextlib.redirect_stdout(out_p):
            code_p = cli_main(["profiles", "--format", "json"])
        self.assertEqual(code_p, 0)
        profiles = json.loads(out_p.getvalue())
        self.assertEqual(set(profiles.keys()), {"default", "strict", "checkout"})

        out_t = io.StringIO()
        with contextlib.redirect_stdout(out_t):
            code_t = cli_main(["profiles"])
        self.assertEqual(code_t, 0)
        self.assertIn("checkout", out_t.getvalue())

    def test_vulnerable_checkout_exits_1_writes_reports_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out-report"
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli_main(
                    [
                        "scan",
                        str(ROOT / "examples" / "vulnerable-checkout"),
                        "--profile",
                        "checkout",
                        "--out",
                        str(out_dir),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 1, err.getvalue())
            payload = json.loads(out.getvalue())
            expected = {"WM101", "WM102", "WM201", "WM202", "WM301", "WM302", "WM401"}
            self.assertTrue(expected.issubset(payload["summary"]["counts_by_rule"]))

            for fname in ("report.json", "report.md", "report.html"):
                fpath = out_dir / fname
                self.assertTrue(fpath.exists(), f"missing {fname}")
                text = fpath.read_text(encoding="utf-8")
                self.assertNotIn("ghp_syntheticDemoToken000000", text)

            html_text = (out_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn("default-src 'none'; style-src 'unsafe-inline';", html_text)
            self.assertIn(CSP_POLICY, html_text)
            self.assertNotIn("<script", html_text.lower())

            # Reusing existing --out must fail closed with exit 2
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                code2 = cli_main(
                    ["scan", str(ROOT / "examples" / "hardened-checkout"), "--out", str(out_dir)]
                )
            self.assertEqual(code2, 2)
            self.assertIn("E_OUTPUT_EXISTS", err2.getvalue())

    def test_hardened_checkout_exits_0_in_all_formats_and_profiles(self) -> None:
        for profile in ("default", "checkout", "strict"):
            for fmt, marker in (
                ("text", "[PASS]"),
                ("json", '"status": "pass"'),
                ("markdown", "# webmcpgate"),
                ("html", "<!DOCTYPE html>"),
            ):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = cli_main(
                        [
                            "scan",
                            str(ROOT / "examples" / "hardened-checkout"),
                            "--profile",
                            profile,
                            "--format",
                            fmt,
                        ]
                    )
                self.assertEqual(code, 0, f"profile={profile} fmt={fmt} out={out.getvalue()}")
                self.assertIn(marker, out.getvalue())

    def test_html_report_escapes_xss_and_redacts_host_paths_and_secrets(self) -> None:
        fake_report = {
            "webmcpgate_version": __version__,
            "target": r"C:\Users\alice\sk-secret123456\checkout",
            "target_kind": "directory",
            "profile": "checkout",
            "scope_status": "static_webmcp_audited",
            "status": "fail",
            "exit_code": 1,
            "fail_on": "medium",
            "elapsed_ms": 1.2,
            "stats": {
                "files_scanned": 2,
                "bytes_read": 512,
                "tools_discovered": 1,
                "csp_policies_found": 0,
                "iframes_found": 1,
                "postmessage_sites": 1,
            },
            "budget": {
                "total_tokens_estimated": 220,
                "max_catalog_tokens_budget": 1600,
            },
            "summary": {"blocking_count": 1, "finding_count": 1},
            "findings": [
                {
                    "rule_id": "WM302",
                    "rule_name": "description_poisoning",
                    "severity": "high",
                    "confidence": "high",
                    "location": "<script>alert(1)</script>",
                    "message": '<img src=x onerror="alert(1)">',
                    "snippet": "ghp_secret999999",
                    "detail": "ok",
                    "remediation": "fix",
                }
            ],
            "input_fingerprints": [],
        }
        rendered = render_report_html(fake_report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn('<img src=x onerror="alert(1)">', rendered)
        self.assertNotIn("alice", rendered)
        self.assertNotIn("sk-secret123456", rendered)
        self.assertNotIn("ghp_secret999999", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("&lt;USER_HOME&gt;", rendered)
        self.assertIn("<REDACTED_SECRET>", rendered.replace("&lt;", "<").replace("&gt;", ">"))

    def test_invalid_cli_args_and_unknown_profile_exit_2(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli_main(["scan", "does-not-exist-dir"]), 2)
        with contextlib.redirect_stderr(err):
            self.assertEqual(
                cli_main(["scan", str(ROOT / "examples" / "hardened-checkout"), "--profile", "unknown"]), 2
            )
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli_main([]), 2)

    def test_single_file_scan_and_max_files_limit(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(
                [
                    "scan",
                    str(ROOT / "examples" / "hardened-checkout" / "checkout-tools.js"),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["target_kind"], "file")
        self.assertEqual(payload["stats"]["tools_discovered"], 1)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code2 = cli_main(
                [
                    "scan",
                    str(ROOT / "examples" / "hardened-checkout"),
                    "--max-files",
                    "1",
                ]
            )
        self.assertEqual(code2, 2)
        self.assertIn("E_TOO_MANY_FILES", err.getvalue())


if __name__ == "__main__":
    unittest.main()
