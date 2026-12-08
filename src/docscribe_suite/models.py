"""Typed models, tiered limits, path containment, ZIP-bomb guards, and SQL identifier safety."""

from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any

MAX_IN_MEMORY_BYTES: int = 64 * 1024 * 1024
MAX_XLSX_UNCOMPRESSED_BYTES: int = 128 * 1024 * 1024
MAX_STREAMING_BYTES: int = 256 * 1024 * 1024
MAX_HTTP_PAYLOAD_BYTES: int = 32 * 1024 * 1024
MAX_IMAGE_PIXELS: int = 40_000_000
MAX_CSV_FIELD_BYTES: int = 1_048_576

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$", re.ASCII)
_MAX_SQL_IDENT_LEN = 128


class DocScribeError(Exception):
    """Base error for DocScribe Suite operations."""


class PathSecurityError(DocScribeError, ValueError):
    """Raised when a path fails traversal, containment, or symlink validation."""


class SizeLimitError(DocScribeError, ValueError):
    """Raised when an input exceeds tiered memory, streaming, or ZIP safety limits."""


class IdentifierError(DocScribeError, ValueError):
    """Raised when a SQLite table or column identifier violates the strict allowlist."""


class RedactionError(DocScribeError, RuntimeError):
    """Raised when fail-closed PDF redaction or scrub verification detects residual data."""


class DocumentFormat(StrEnum):
    """Supported document and tabular formats."""

    MD = "md"
    HTML = "html"
    CSV = "csv"
    XLSX = "xlsx"
    SQLITE = "sqlite"
    PDF = "pdf"
    IMAGE = "image"


def validate_safe_path(
    path: str | Path,
    base_dir: str | Path | None = None,
    *,
    must_exist: bool = False,
    allow_symlink: bool = False,
) -> Path:
    """Validate and resolve a path against traversal, null bytes, symlinks, and base containment."""
    raw_str = str(path)
    if not raw_str or not raw_str.strip():
        raise PathSecurityError("Path must not be empty.")
    if "\x00" in raw_str:
        raise PathSecurityError("Path must not contain null bytes.")

    raw_path = Path(raw_str)
    if base_dir is not None:
        resolved_base = Path(base_dir).resolve()
        candidate = raw_path if raw_path.is_absolute() else (resolved_base / raw_path)
        if not allow_symlink:
            _reject_relative_symlinks(candidate, resolved_base)
        resolved = candidate.resolve()
        if not resolved.is_relative_to(resolved_base):
            raise PathSecurityError(
                f"Path '{raw_str}' escapes allowed base directory '{resolved_base}'."
            )
    else:
        if ".." in raw_path.parts:
            raise PathSecurityError(f"Parent directory traversal ('..') is not allowed: {raw_str}")
        if not allow_symlink and raw_path.exists() and raw_path.is_symlink():
            raise PathSecurityError(f"Symlink paths are not allowed: {raw_str}")
        resolved = raw_path.resolve()

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Path does not exist: {resolved}")
    return resolved


def _reject_relative_symlinks(candidate: Path, resolved_base: Path) -> None:
    """Check candidate and intermediate components below resolved_base for symlinks."""
    if candidate.exists() and candidate.is_symlink():
        raise PathSecurityError(f"Symlink paths are not allowed: {candidate}")
    try:
        rel_parts = candidate.relative_to(resolved_base).parts
    except ValueError:
        return
    probe = resolved_base
    for part in rel_parts:
        if part in ("", ".", ".."):
            continue
        probe = probe / part
        if probe.exists() and probe.is_symlink():
            raise PathSecurityError(f"Symlink component is not allowed: {probe}")


def enforce_size_limit(path: str | Path, max_bytes: int = MAX_IN_MEMORY_BYTES) -> int:
    """Verify a regular file exists and its byte size does not exceed ``max_bytes``."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive.")
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File does not exist: {p}")
    if not p.is_file():
        raise PathSecurityError(f"Expected a regular file: {p}")
    size = p.stat().st_size
    if size > max_bytes:
        raise SizeLimitError(
            f"File '{p.name}' ({size} bytes) exceeds limit of {max_bytes} bytes."
        )
    return size


def check_xlsx_zip_safety(
    path: str | Path,
    *,
    max_compressed_bytes: int = MAX_IN_MEMORY_BYTES,
    max_uncompressed_bytes: int = MAX_XLSX_UNCOMPRESSED_BYTES,
    max_entries: int = 10_000,
    max_ratio: float = 250.0,
) -> int:
    """Inspect an XLSX ZIP archive to block ZIP bombs and member path traversal."""
    enforce_size_limit(path, max_compressed_bytes)
    try:
        with zipfile.ZipFile(path, "r") as zf:
            entries = zf.infolist()
            if not entries:
                raise DocScribeError(f"XLSX archive is empty: {path}")
            if len(entries) > max_entries:
                raise SizeLimitError(
                    f"XLSX archive has {len(entries)} entries, exceeding limit of {max_entries}."
                )
            total_uncompressed = 0
            for info in entries:
                member = info.filename
                if (
                    member.startswith(("/", "\\"))
                    or ":" in member
                    or ".." in PurePosixPath(member.replace("\\", "/")).parts
                ):
                    raise PathSecurityError(f"Unsafe ZIP member path: {member}")
                if info.file_size < 0:
                    raise SizeLimitError(f"Invalid negative ZIP member size for {member}")
                total_uncompressed += info.file_size
                if total_uncompressed > max_uncompressed_bytes:
                    raise SizeLimitError(
                        f"XLSX uncompressed size exceeds {max_uncompressed_bytes} bytes."
                    )
                if (
                    info.file_size > 4 * 1024 * 1024
                    and info.compress_size > 0
                    and (info.file_size / info.compress_size) > max_ratio
                ):
                    raise SizeLimitError(
                        f"Suspicious ZIP compression ratio detected in member '{member}'."
                    )
            return total_uncompressed
    except zipfile.BadZipFile as exc:
        raise DocScribeError(f"Invalid XLSX archive '{path}': {exc}") from exc


def validate_sql_identifier(name: str) -> str:
    """Enforce strict ASCII SQLite table/column identifier allowlist."""
    if not isinstance(name, str) or not name:
        raise IdentifierError("SQL identifier must be a non-empty string.")
    if len(name) > _MAX_SQL_IDENT_LEN:
        raise IdentifierError(f"SQL identifier exceeds {_MAX_SQL_IDENT_LEN} characters.")
    if not _SQL_IDENT_RE.fullmatch(name):
        raise IdentifierError(f"Invalid SQL identifier: {name!r}")
    if name.lower().startswith("sqlite_"):
        raise IdentifierError(f"Reserved SQLite system identifier is not allowed: {name!r}")
    return name


def sanitize_sql_identifier(raw: str, fallback: str = "col") -> str:
    """Normalize arbitrary header/sheet text into a strictly valid SQLite identifier."""
    safe_fallback = fallback
    try:
        validate_sql_identifier(safe_fallback)
    except IdentifierError:
        safe_fallback = "col"

    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", str(raw).strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not cleaned:
        candidate = safe_fallback
    elif cleaned[0].isdigit() or cleaned.lower().startswith("sqlite_"):
        candidate = f"{safe_fallback}_{cleaned}"
    else:
        candidate = cleaned

    candidate = candidate[:_MAX_SQL_IDENT_LEN]
    return validate_sql_identifier(candidate)


def sha256_file(path: str | Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file using fixed chunks."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(slots=True)
class ConversionResult:
    """Metadata returned by file-to-file conversions."""

    source_path: str
    output_path: str
    source_format: str
    target_format: str
    bytes_written: int
    sha256: str
    tables_count: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize result dataclass into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class PdfSummary:
    """Structural and privacy inspection summary for a PDF document."""

    path: str
    page_count: int
    encrypted: bool
    info: dict[str, str]
    has_xmp_metadata: bool
    page_xmp_pages: list[int]
    annotations_count: int
    outlines_count: int
    has_acroform: bool
    has_javascript_actions: bool
    mediaboxes: list[list[float]]
    text_preview: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize PDF summary into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class TableExtractionResult:
    """Result payload for coordinate-aware PDF table extraction."""

    source_path: str
    pages_scanned: list[int]
    table_count: int
    tables: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize table extraction result into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class RedactionReport:
    """Audit report emitted after fail-closed PDF stream & metadata redaction."""

    source_path: str
    output_path: str
    pages_processed: int
    matches_redacted: int
    xobjects_scanned: int
    annotations_removed: int
    metadata_stripped: bool
    verified_clean: bool
    sha256: str
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize redaction report into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class ScrubReport:
    """Audit report emitted after metadata scrubbing of a PDF or image file."""

    source_path: str
    output_path: str
    media_type: str
    removed_items: list[str]
    orientation_applied: bool
    verified_clean: bool
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize scrub report into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass(slots=True)
class BatchJobResult:
    """Summary of a directory batch conversion job."""

    input_dir: str
    output_dir: str
    target_format: str
    succeeded: int
    failed: int
    results: list[ConversionResult] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize batch job summary into a JSON-compatible dictionary."""
        return asdict(self)
