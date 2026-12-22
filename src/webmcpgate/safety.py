"""Fail-closed safety guards, bounded file discovery, create-only outputs, and mandatory redaction."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

from webmcpgate.errors import UnableError

DEFAULT_MAX_FILES = 2_000
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per source/config file
DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB cumulative read cap

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".html", ".htm", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json"}
)
SUPPORTED_SPECIAL_FILENAMES: frozenset[str] = frozenset({"_headers", "vercel.json", "netlify.toml"})

IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        ".next",
        ".nuxt",
        ".svelte-kit",
        "dist",
        "build",
        "coverage",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\\s\"',;<>|]+"),
    re.compile(r"(?i)[A-Za-z]:/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/home/[^/\s\"',;<>|]+"),
)

_SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"github_pat_[A-Za-z0-9_]{6,}|"
    r"gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"glpat-[A-Za-z0-9_-]{6,}|"
    r"sk-[A-Za-z0-9._-]{6,}|"
    r"hf_[A-Za-z0-9]{8,}|"
    r"AKIA[0-9A-Z]{8,}|"
    r"ASIA[0-9A-Z]{8,}|"
    r"AIza[0-9A-Za-z_-]{8,}|"
    r"xox[baprs]-[0-9A-Za-z-]{6,}"
    r")(?![A-Za-z0-9_-])"
)


@lru_cache(maxsize=1)
def _runtime_home_variants() -> tuple[str, ...]:
    """Return concrete non-root home directory strings for runtime redaction."""
    try:
        home = Path.home()
    except RuntimeError:
        return ()
    variants: list[str] = []
    for candidate in (str(home), home.as_posix()):
        cleaned = candidate.rstrip("\\/")
        if len(cleaned) >= 4 and cleaned not in variants:
            variants.append(cleaned)
    return tuple(variants)


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths (`C:\\Users\\*`, `D:/Users/*`, `/Users/*`, `/home/*`) with `<USER_HOME>`."""
    out = text
    for home_str in _runtime_home_variants():
        if home_str in out:
            out = out.replace(home_str, "<USER_HOME>")
    for pattern in _HOST_PATH_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    return out


def scrub_secrets(text: str) -> str:
    """Replace recognized secret prefixes with `<REDACTED_SECRET>`."""
    if len(text) < 8:
        return text
    return _SECRET_PREFIX_RE.sub("<REDACTED_SECRET>", text)


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Deterministically redact host user paths and secret tokens from a string."""
    out = redact_host_paths(text)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path | str) -> str:
    """Format a path safely for CLI output and reports with host-path & secret redaction."""
    raw = path.as_posix() if isinstance(path, Path) else str(path).replace("\\", "/")
    return redact_text(raw, scrub_secret_tokens=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def is_supported_file(path: Path) -> bool:
    """Return True if path matches a supported WebMCP source, manifest, or header config filename."""
    name = path.name
    if name in SUPPORTED_SPECIAL_FILENAMES:
        return True
    return path.suffix.lower() in SUPPORTED_EXTENSIONS


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def reject_path_traversal(raw_path: str | Path, label: str = "path") -> Path:
    """Reject empty strings, NUL bytes, and explicit `..` traversal components."""
    text = str(raw_path)
    if not text or "\x00" in text:
        raise UnableError("E_PATH_TRAVERSAL", f"Invalid empty or NUL-containing {label}.")
    segments = [seg for seg in re.split(r"[\\/]+", text) if seg]
    if ".." in segments:
        raise UnableError(
            "E_PATH_TRAVERSAL",
            f"Refusing path traversal (`..`) in {label}: {format_display_path(text)}",
        )
    return Path(text)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def _check_realpath_contained(root_real: Path, candidate: Path, label: str) -> None:
    """Verify resolved candidate path does not escape root_real."""
    try:
        cand_real = Path(os.path.realpath(candidate))
        cand_real.relative_to(root_real)
    except ValueError as exc:
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing path escaping scan root for {label}: {format_display_path(candidate)}",
        ) from exc


def collect_target_files(
    raw_target: str | Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> tuple[Path, str, list[tuple[Path, str, bytes, str]]]:
    """Validate target file or directory fail-closed and return (root, target_kind, [(path, rel, raw, sha256)]).

    Rejects `..` traversal, symlinks/reparse points, oversized inputs, empty single files,
    unsupported single file extensions, and directories containing zero scannable files.
    """
    if max_files <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-files must be positive, got {max_files}.")
    if max_file_bytes <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_file_bytes}.")

    target_path = reject_path_traversal(raw_target, label="scan target")
    check_not_symlink(target_path, label="scan target")

    if not os.path.lexists(target_path):
        raise UnableError("E_PATH_NOT_FOUND", f"Missing scan target: {format_display_path(target_path)}")

    try:
        st = os.lstat(target_path)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot stat scan target {format_display_path(target_path)}: {exc}",
        ) from exc

    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for scan target: {format_display_path(target_path)}",
        )

    if stat.S_ISREG(st.st_mode):
        if not is_supported_file(target_path):
            raise UnableError(
                "E_UNSUPPORTED_FORMAT",
                f"Unsupported file `{format_display_path(target_path)}`. "
                "Supported files: .html, .htm, .js, .mjs, .cjs, .ts, .tsx, .jsx, .json, _headers, vercel.json, netlify.toml.",
            )
        if st.st_size <= 0:
            raise UnableError("E_EMPTY_FILE", f"Refusing empty input file: {format_display_path(target_path)}")
        if st.st_size > max_file_bytes:
            raise UnableError(
                "E_FILE_TOO_LARGE",
                f"Input file exceeds --max-file-bytes ({st.st_size} > {max_file_bytes}): "
                f"{format_display_path(target_path)}",
            )
        raw = _read_regular_file_bytes(target_path, max_file_bytes)
        return target_path, "file", [(target_path, target_path.name, raw, sha256_bytes(raw))]

    if not stat.S_ISDIR(st.st_mode):
        raise UnableError(
            "E_UNSUPPORTED_TARGET",
            f"Expected a regular file or directory for scan target: {format_display_path(target_path)}",
        )

    root_real = Path(os.path.realpath(target_path))
    collected: list[tuple[Path, str, bytes, str]] = []
    cumulative_bytes = 0

    for dirpath, dirnames, filenames in os.walk(target_path, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        if current_dir != target_path:
            check_not_symlink(current_dir, label="subdirectory")
            _check_realpath_contained(root_real, current_dir, label="subdirectory")

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in IGNORED_DIR_NAMES:
                continue
            sub_path = current_dir / dname
            check_not_symlink(sub_path, label="subdirectory")
            _check_realpath_contained(root_real, sub_path, label="subdirectory")
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_dir / fname
            check_not_symlink(fpath, label="input file")
            _check_realpath_contained(root_real, fpath, label="input file")
            if not is_supported_file(fpath):
                continue
            if len(collected) >= max_files:
                raise UnableError(
                    "E_TOO_MANY_FILES",
                    f"Scan target exceeds --max-files ({max_files}). Narrow the scan directory.",
                )
            try:
                fst = os.lstat(fpath)
            except OSError as exc:
                raise UnableError(
                    "E_FILE_UNREADABLE",
                    f"Cannot stat input file {format_display_path(fpath)}: {exc}",
                ) from exc
            if not stat.S_ISREG(fst.st_mode):
                continue
            if fst.st_size > max_file_bytes:
                raise UnableError(
                    "E_FILE_TOO_LARGE",
                    f"File exceeds --max-file-bytes ({fst.st_size} > {max_file_bytes}): "
                    f"{format_display_path(fpath)}",
                )
            if cumulative_bytes + fst.st_size > max_total_bytes:
                raise UnableError(
                    "E_TOTAL_BYTES_EXCEEDED",
                    f"Cumulative input size exceeds safety cap ({max_total_bytes} bytes).",
                )
            raw = _read_regular_file_bytes(fpath, max_file_bytes)
            cumulative_bytes += len(raw)
            rel = fpath.relative_to(target_path).as_posix()
            collected.append((fpath, rel, raw, sha256_bytes(raw)))

    if not collected:
        raise UnableError(
            "E_NO_SCANNABLE_FILES",
            f"No supported WebMCP files found under directory: {format_display_path(target_path)}",
        )

    return target_path, "directory", collected


def _read_regular_file_bytes(path: Path, max_file_bytes: int) -> bytes:
    """Read a bounded regular file completely in binary mode, verifying size cap."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_file_bytes + 1)
    except OSError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Cannot read input file {format_display_path(path)}: {exc}",
        ) from exc
    if len(data) > max_file_bytes:
        raise UnableError(
            "E_FILE_TOO_LARGE",
            f"File exceeds --max-file-bytes ({max_file_bytes}): {format_display_path(path)}",
        )
    if b"\x00" in data:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"Refusing binary/NUL-byte file in static text scan: {format_display_path(path)}",
        )
    return data


def decode_utf8_source(raw: bytes, rel_path: str) -> str:
    """Decode UTF-8 text (stripping optional UTF-8 BOM) or fail closed with E_FILE_UNREADABLE."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnableError(
            "E_FILE_UNREADABLE",
            f"File is not valid UTF-8 ({exc.reason}): {format_display_path(rel_path)}",
        ) from exc
    if text.startswith("\ufeff"):
        return text[1:]
    return text


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent is not a symlink/reparse point and not an existing file."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise UnableError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def create_output_dir(raw_path: str | Path) -> Path:
    """Create a brand-new output directory; refuses traversal, symlinks, or ANY existing path."""
    path = reject_path_traversal(raw_path, label="output directory")
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        )
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path


def write_create_only_file(path: Path, content: str) -> Path:
    """Write a brand-new UTF-8 file safely; refuses existing files and symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        )

    payload = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags, 0o644)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to create {format_display_path(path)}: {exc}",
        ) from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to write {format_display_path(path)}: {exc}",
        ) from exc

    return path
