"""Deterministic format router across Markdown, HTML, CSV, XLSX, and SQLite."""

from __future__ import annotations

import fnmatch
from collections.abc import Sequence
from pathlib import Path

from .markup import html_to_markdown, markdown_to_html, sanitize_html, wrap_html_document
from .models import (
    MAX_IN_MEMORY_BYTES,
    MAX_STREAMING_BYTES,
    BatchJobResult,
    ConversionResult,
    DocScribeError,
    SizeLimitError,
    enforce_size_limit,
    sha256_file,
    validate_safe_path,
)
from .tabular import (
    TableData,
    format_csv,
    parse_csv,
    parse_html_tables,
    parse_markdown_tables,
    read_csv_file,
    read_sqlite,
    read_xlsx,
    tables_to_html,
    tables_to_markdown,
    write_csv_file,
    write_sqlite,
    write_xlsx,
)

_FORMAT_ALIASES: dict[str, str] = {
    "md": "md",
    "markdown": "md",
    "html": "html",
    "htm": "html",
    "csv": "csv",
    "xlsx": "xlsx",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "db": "sqlite",
}

FORMAT_EXTENSIONS: dict[str, str] = {
    "md": ".md",
    "html": ".html",
    "csv": ".csv",
    "xlsx": ".xlsx",
    "sqlite": ".sqlite",
}


class ConversionError(DocScribeError, ValueError):
    """Raised when conversion routing or format validation fails."""


def normalize_format(fmt_or_ext: str) -> str:
    """Normalize format names or file extensions into canonical format identifiers."""
    key = fmt_or_ext.strip().lower().lstrip(".")
    if key not in _FORMAT_ALIASES:
        raise ConversionError(f"Unsupported format: {fmt_or_ext!r}")
    return _FORMAT_ALIASES[key]


def convert_text_payload(
    payload: str,
    *,
    source_format: str,
    target_format: str,
    delimiter: str = ",",
    standalone: bool = True,
    title: str = "DocScribe Document",
) -> str:
    """Convert in-memory text payloads across ``md``, ``html``, and ``csv``."""
    if len(payload.encode("utf-8")) > MAX_IN_MEMORY_BYTES:
        raise SizeLimitError(f"Payload exceeds {MAX_IN_MEMORY_BYTES} byte limit.")

    src_fmt = normalize_format(source_format)
    dst_fmt = normalize_format(target_format)
    if src_fmt in {"xlsx", "sqlite"} or dst_fmt in {"xlsx", "sqlite"}:
        raise ConversionError(
            "Binary formats ('xlsx', 'sqlite') require file-based conversion via convert_file()."
        )

    if src_fmt == "md":
        if dst_fmt == "md":
            return payload
        if dst_fmt == "html":
            return markdown_to_html(payload, standalone=standalone, title=title)
        if dst_fmt == "csv":
            tables = parse_markdown_tables(payload)
            if not tables:
                raise ConversionError("No Markdown tables found in input payload.")
            return format_csv(tables[0], delimiter=delimiter)

    if src_fmt == "html":
        if dst_fmt == "html":
            body = sanitize_html(payload)
            return wrap_html_document(body, title) if standalone else body
        if dst_fmt == "md":
            return html_to_markdown(payload)
        if dst_fmt == "csv":
            tables = parse_html_tables(payload)
            if not tables:
                raise ConversionError("No HTML tables found in input payload.")
            return format_csv(tables[0], delimiter=delimiter)

    if src_fmt == "csv":
        table = parse_csv(payload, delimiter=delimiter)
        if dst_fmt == "csv":
            return format_csv(table, delimiter=delimiter)
        if dst_fmt == "md":
            return tables_to_markdown([table])
        if dst_fmt == "html":
            return tables_to_html([table], standalone=standalone, title=title)

    raise ConversionError(f"Unsupported conversion route: {src_fmt} -> {dst_fmt}")


def _extract_tables_from_file(src_path: Path, src_fmt: str, delimiter: str) -> list[TableData]:
    """Load one or more ``TableData`` objects from a source file."""
    if src_fmt == "csv":
        return [read_csv_file(src_path, delimiter=delimiter, max_bytes=MAX_STREAMING_BYTES)]
    if src_fmt == "xlsx":
        return read_xlsx(src_path)
    if src_fmt == "sqlite":
        return read_sqlite(src_path)
    if src_fmt == "md":
        enforce_size_limit(src_path, MAX_IN_MEMORY_BYTES)
        tables = parse_markdown_tables(src_path.read_text(encoding="utf-8-sig"))
        if not tables:
            raise ConversionError(f"No Markdown tables found in {src_path.name}")
        return tables
    if src_fmt == "html":
        enforce_size_limit(src_path, MAX_IN_MEMORY_BYTES)
        tables = parse_html_tables(src_path.read_text(encoding="utf-8-sig"))
        if not tables:
            raise ConversionError(f"No HTML tables found in {src_path.name}")
        return tables
    raise ConversionError(f"Cannot extract tables from format {src_fmt!r}")


def export_tables(
    tables: Sequence[TableData],
    output_path: str | Path,
    *,
    target_format: str | None = None,
    delimiter: str = ",",
    standalone: bool = True,
    title: str = "DocScribe Tables",
    base_dir: str | Path | None = None,
) -> tuple[Path, list[str]]:
    """Export one or more ``TableData`` objects safely to csv, xlsx, sqlite, md, or html."""
    if not tables:
        raise ConversionError("Source contained no tables to export.")
    dst = validate_safe_path(output_path, base_dir=base_dir)
    dst_fmt = normalize_format(target_format or dst.suffix)
    dst.parent.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []

    if dst_fmt == "csv":
        if len(tables) > 1:
            warnings.append(
                f"Source contained {len(tables)} tables; "
                f"exported first table '{tables[0].name}' to CSV."
            )
        write_csv_file(tables[0], dst, delimiter=delimiter)
    elif dst_fmt == "xlsx":
        write_xlsx(tables, dst)
    elif dst_fmt == "sqlite":
        write_sqlite(tables, dst)
    elif dst_fmt == "md":
        dst.write_text(tables_to_markdown(tables), encoding="utf-8")
    elif dst_fmt == "html":
        dst.write_text(
            tables_to_html(tables, standalone=standalone, title=title),
            encoding="utf-8",
        )
    else:
        raise ConversionError(f"Unsupported target format: {dst_fmt!r}")
    return dst, warnings


def convert_file(
    source_path: str | Path,
    output_path: str | Path,
    *,
    source_format: str | None = None,
    target_format: str | None = None,
    delimiter: str = ",",
    standalone: bool = True,
    title: str | None = None,
    base_dir: str | Path | None = None,
) -> ConversionResult:
    """Convert a file deterministically across ``md``, ``html``, ``csv``, ``xlsx``, ``sqlite``."""
    src = validate_safe_path(source_path, base_dir=base_dir, must_exist=True)
    dst = validate_safe_path(output_path, base_dir=base_dir)
    dst.parent.mkdir(parents=True, exist_ok=True)

    src_fmt = normalize_format(source_format or src.suffix)
    dst_fmt = normalize_format(target_format or dst.suffix)
    doc_title = title or src.stem or "DocScribe Document"
    warnings: list[str] = []
    tables_count = 0

    if src_fmt in {"md", "html"} and dst_fmt in {"md", "html"}:
        enforce_size_limit(src, MAX_IN_MEMORY_BYTES)
        raw_text = src.read_text(encoding="utf-8-sig")
        converted = convert_text_payload(
            raw_text,
            source_format=src_fmt,
            target_format=dst_fmt,
            delimiter=delimiter,
            standalone=standalone,
            title=doc_title,
        )
        dst.write_text(converted, encoding="utf-8")
    else:
        tables = _extract_tables_from_file(src, src_fmt, delimiter)
        if not tables:
            raise ConversionError(f"Source file '{src.name}' contains no tables to export.")
        tables_count = len(tables)
        _, warnings = export_tables(
            tables,
            dst,
            target_format=dst_fmt,
            delimiter=delimiter,
            standalone=standalone,
            title=doc_title,
            base_dir=base_dir,
        )

    return ConversionResult(
        source_path=str(src),
        output_path=str(dst),
        source_format=src_fmt,
        target_format=dst_fmt,
        bytes_written=dst.stat().st_size,
        sha256=sha256_file(dst),
        tables_count=tables_count,
        warnings=warnings,
    )


def batch_convert(
    input_dir: str | Path,
    output_dir: str | Path,
    *,
    target_format: str,
    recursive: bool = False,
    glob_pattern: str | None = None,
    delimiter: str = ",",
    standalone: bool = True,
) -> BatchJobResult:
    """Batch convert all supported documents inside ``input_dir`` to ``target_format``."""
    in_root = validate_safe_path(input_dir, must_exist=True)
    if not in_root.is_dir():
        raise ConversionError(f"Input path is not a directory: {in_root}")
    out_root = validate_safe_path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    dst_fmt = normalize_format(target_format)
    dst_ext = FORMAT_EXTENSIONS[dst_fmt]
    iterator = in_root.rglob("*") if recursive else in_root.glob("*")

    candidates = sorted(
        p
        for p in iterator
        if p.is_file()
        and not p.name.startswith(".")
        and p.suffix.lower().lstrip(".") in _FORMAT_ALIASES
        and (not glob_pattern or fnmatch.fnmatch(p.name, glob_pattern))
    )

    results: list[ConversionResult] = []
    errors: list[dict[str, str]] = []
    for src_file in candidates:
        rel = src_file.relative_to(in_root)
        target_file = (out_root / rel).with_suffix(dst_ext)
        try:
            res = convert_file(
                src_file,
                target_file,
                target_format=dst_fmt,
                delimiter=delimiter,
                standalone=standalone,
            )
            results.append(res)
        except Exception as exc:
            errors.append({"source_path": str(src_file), "error": str(exc)})

    return BatchJobResult(
        input_dir=str(in_root),
        output_dir=str(out_root),
        target_format=dst_fmt,
        succeeded=len(results),
        failed=len(errors),
        results=results,
        errors=errors,
    )
