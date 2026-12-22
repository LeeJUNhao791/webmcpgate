"""Tests for fail-closed safety guards: traversal, symlinks, size bounds, redaction, create-only outputs."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from webmcpgate.errors import UnableError
from webmcpgate.safety import (
    create_output_dir,
    redact_text,
    reject_path_traversal,
    write_create_only_file,
)
from webmcpgate.scanner import scan_target


class TestSafetyGuards(unittest.TestCase):
    def test_redacts_host_paths_and_secrets(self) -> None:
        raw = (
            r"err at C:\Users\alice\proj and /home/bob/web and /Users/carol/app "
            "with ghp_demoToken123456 sk-secret999999 AKIAIOSFODNN7EXAMPLE AIzaSyDummyKey123456"
        )
        red = redact_text(raw)
        for leaked in ("alice", "bob", "carol", "ghp_demoToken123456", "sk-secret999999", "AKIAIOSFODNN7EXAMPLE", "AIzaSyDummyKey123456"):
            self.assertNotIn(leaked, red)
        self.assertIn("<USER_HOME>", red)
        self.assertIn("<REDACTED_SECRET>", red)

    def test_rejects_traversal_missing_empty_unsupported_oversized_and_binary(self) -> None:
        with self.assertRaises(UnableError) as ctx:
            reject_path_traversal("../escape/index.html")
        self.assertEqual(ctx.exception.code, "E_PATH_TRAVERSAL")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            empty = root / "empty.js"
            empty.write_bytes(b"")
            with self.assertRaises(UnableError) as ectx:
                scan_target(empty)
            self.assertEqual(ectx.exception.code, "E_EMPTY_FILE")

            unsupported = root / "notes.txt"
            unsupported.write_text("hello", encoding="utf-8")
            with self.assertRaises(UnableError) as uctx:
                scan_target(unsupported)
            self.assertEqual(uctx.exception.code, "E_UNSUPPORTED_FORMAT")

            big = root / "big.js"
            big.write_text("a" * 2048, encoding="utf-8")
            with self.assertRaises(UnableError) as bctx:
                scan_target(big, max_file_bytes=512)
            self.assertEqual(bctx.exception.code, "E_FILE_TOO_LARGE")

            bin_file = root / "corrupt.js"
            bin_file.write_bytes(b"const x = 1;\x00binary")
            with self.assertRaises(UnableError) as bin_ctx:
                scan_target(bin_file)
            self.assertEqual(bin_ctx.exception.code, "E_FILE_UNREADABLE")

            empty_dir = root / "empty_dir"
            empty_dir.mkdir()
            (empty_dir / "readme.txt").write_text("no webmcp files", encoding="utf-8")
            with self.assertRaises(UnableError) as dctx:
                scan_target(empty_dir)
            self.assertEqual(dctx.exception.code, "E_NO_SCANNABLE_FILES")

    def test_rejects_symlink_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.js"
            real.write_text("const ok = true;\n", encoding="utf-8")
            link = root / "link.js"
            try:
                os.symlink(real, link)
            except OSError:
                return  # Unprivileged Windows accounts may disallow symlink creation.
            with self.assertRaises(UnableError) as lctx:
                scan_target(link)
            self.assertEqual(lctx.exception.code, "E_SYMLINK_REJECTED")

    def test_create_only_output_refuses_existing_dir_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "already"
            existing.mkdir()
            with self.assertRaises(UnableError) as ctx:
                create_output_dir(existing)
            self.assertEqual(ctx.exception.code, "E_OUTPUT_EXISTS")

            target_file = existing / "report.json"
            write_create_only_file(target_file, "{}")
            with self.assertRaises(UnableError) as fctx:
                write_create_only_file(target_file, "{}")
            self.assertEqual(fctx.exception.code, "E_OUTPUT_EXISTS")


if __name__ == "__main__":
    unittest.main()
