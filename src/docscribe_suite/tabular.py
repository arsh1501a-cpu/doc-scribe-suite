"""Bidirectional CSV, XLSX, Markdown GFM table, HTML table, and SQLite3 conversions."""

from __future__ import annotations

import csv
import html
import io
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import openpyxl
from markdown_it import MarkdownIt

from .markup import sanitize_html, wrap_html_document
from .models import (
    MAX_CSV_FIELD_BYTES,
    MAX_STREAMING_BYTES,
    check_xlsx_zip_safety,
    enforce_size_limit,
    sanitize_sql_identifier,
    validate_safe_path,
    validate_sql_identifier,
)

csv.field_size_limit(MAX_CSV_FIELD_BYTES)

_INVALID_SHEET_CHARS_RE = re.compile(r"[\[\]:*?\\/]")


@dataclass(slots=True)
class TableData:
    """Normalized two-dimensional tabular dataset."""

    name: str
    headers: list[str]
    rows: list[list[str]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize table data into a JSON-compatible dictionary."""
        return asdict(self)


def _normalize_table(name: str, headers: Sequence[str], rows: Sequence[Sequence[str]]) -> TableData:
    """Align header and row widths so all rows match header column count."""
    hdrs = [str(h) for h in headers]
    max_width = max([len(hdrs), *(len(r) for r in rows)], default=0)
    while len(hdrs) < max_width:
        hdrs.append(f"col_{len(hdrs) + 1}")

    norm_rows: list[list[str]] = []
    for row in rows:
        str_row = [str(cell) for cell in row]
        if len(str_row) < max_width:
            str_row.extend([""] * (max_width - len(str_row)))
        norm_rows.append(str_row[:max_width])
    return TableData(name=name or "table", headers=hdrs, rows=norm_rows)


def parse_csv(text: str, *, name: str = "table", delimiter: str = ",") -> TableData:
    """Parse BOM-safe UTF-8 CSV text into a ``TableData`` instance."""
    if len(delimiter) != 1:
        raise ValueError("CSV delimiter must be a single character.")
    clean_text = text.lstrip("\ufeff")
    if not clean_text.strip():
        return TableData(name=name, headers=[], rows=[])

    reader = csv.reader(io.StringIO(clean_text, newline=""), delimiter=delimiter)
    raw_rows = [list(row) for row in reader if any(cell != "" for cell in row)]
    if not raw_rows:
        return TableData(name=name, headers=[], rows=[])
    return _normalize_table(name, raw_rows[0], raw_rows[1:])


def read_csv_file(
    path: str | Path,
    *,
    name: str | None = None,
    delimiter: str = ",",
    max_bytes: int = MAX_STREAMING_BYTES,
) -> TableData:
    """Stream-read a CSV file safely with field size and streaming byte caps."""
    if len(delimiter) != 1:
        raise ValueError("CSV delimiter must be a single character.")
    resolved = validate_safe_path(path, must_exist=True)
    enforce_size_limit(resolved, max_bytes)
    table_name = name or resolved.stem or "table"

    with resolved.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh, delimiter=delimiter)
        raw_rows = [list(row) for row in reader if any(cell != "" for cell in row)]
    if not raw_rows:
        return TableData(name=table_name, headers=[], rows=[])
    return _normalize_table(table_name, raw_rows[0], raw_rows[1:])


def format_csv(table: TableData, *, delimiter: str = ",") -> str:
    """Serialize a ``TableData`` object into UTF-8 CSV text."""
    if len(delimiter) != 1:
        raise ValueError("CSV delimiter must be a single character.")
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
    if table.headers:
        writer.writerow(table.headers)
    for row in table.rows:
        writer.writerow(row)
    return buf.getvalue()


def write_csv_file(table: TableData, path: str | Path, *, delimiter: str = ",") -> Path:
    """Write a ``TableData`` object to a UTF-8 CSV file."""
    if len(delimiter) != 1:
        raise ValueError("CSV delimiter must be a single character.")
    out_path = validate_safe_path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, delimiter=delimiter, lineterminator="\n")
        if table.headers:
            writer.writerow(table.headers)
        for row in table.rows:
            writer.writerow(row)
    return out_path


def _extract_inline_text(token: Any) -> str:
    """Extract unescaped plain text from a markdown-it inline token."""
    children = getattr(token, "children", None)
    if not children:
        return str(getattr(token, "content", ""))
    parts: list[str] = []
    for child in children:
        ctype = getattr(child, "type", "")
        if ctype in {"softbreak", "hardbreak"}:
            parts.append(" ")
        elif hasattr(child, "content") and child.content:
            parts.append(str(child.content))
    return "".join(parts)


def parse_markdown_tables(text: str) -> list[TableData]:
    """Extract all GFM tables from Markdown text using markdown-it-py."""
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    tokens = md.parse(text)

    tables: list[TableData] = []
    last_heading: str | None = None
    in_heading = False
    in_table = False
    in_cell = False
    current_rows: list[list[str]] = []
    current_row: list[str] = []
    cell_parts: list[str] = []

    for tok in tokens:
        ttype = tok.type
        if ttype == "heading_open":
            in_heading = True
        elif ttype == "heading_close":
            in_heading = False
        elif in_heading and ttype == "inline":
            last_heading = _extract_inline_text(tok).strip() or None
        elif ttype == "table_open":
            in_table = True
            current_rows = []
        elif ttype == "tr_open" and in_table:
            current_row = []
        elif ttype in {"th_open", "td_open"} and in_table:
            in_cell = True
            cell_parts = []
        elif in_cell and ttype == "inline":
            cell_parts.append(_extract_inline_text(tok))
        elif ttype in {"th_close", "td_close"} and in_cell:
            in_cell = False
            current_row.append("".join(cell_parts).strip())
        elif ttype == "tr_close" and in_table:
            if current_row:
                current_rows.append(current_row)
        elif ttype == "table_close" and in_table:
            in_table = False
            if current_rows:
                name = last_heading or f"table_{len(tables) + 1}"
                tables.append(_normalize_table(name, current_rows[0], current_rows[1:]))
            last_heading = None
        elif ttype not in {"inline", "paragraph_open", "paragraph_close"} and not in_table:
            last_heading = None

    return tables


def _escape_gfm_cell(value: str) -> str:
    """Normalize whitespace and escape pipes inside a Markdown GFM cell."""
    collapsed = re.sub(r"[\r\n]+", " ", str(value))
    return collapsed.replace("|", "\\|")


def tables_to_markdown(tables: Sequence[TableData]) -> str:
    """Serialize one or more ``TableData`` items into GFM Markdown tables."""
    if not tables:
        return ""
    blocks: list[str] = []
    multi = len(tables) > 1
    for tbl in tables:
        norm = _normalize_table(tbl.name, tbl.headers, tbl.rows)
        if not norm.headers:
            continue
        lines: list[str] = []
        if multi or (norm.name and norm.name not in {"table", "table_1"}):
            lines.append(f"## {norm.name}")
            lines.append("")
        lines.append("| " + " | ".join(_escape_gfm_cell(h) for h in norm.headers) + " |")
        lines.append("| " + " | ".join("---" for _ in norm.headers) + " |")
        for row in norm.rows:
            lines.append("| " + " | ".join(_escape_gfm_cell(c) for c in row) + " |")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


class _HtmlTableParser(HTMLParser):
    """Extract sanitized HTML ``<table>`` structures into ``TableData`` lists."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[TableData] = []
        self._in_table = False
        self._in_caption = False
        self._caption_buf: list[str] = []
        self._caption_text: str | None = None
        self._rows: list[list[str]] = []
        self._current_row: list[str] | None = None
        self._cell_buf: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "table":
            self._in_table = True
            self._caption_text = None
            self._rows = []
        elif t == "caption" and self._in_table:
            self._in_caption = True
            self._caption_buf = []
        elif t == "tr" and self._in_table:
            self._current_row = []
        elif t in {"th", "td"} and self._current_row is not None:
            self._cell_buf = []
        elif t == "br" and self._cell_buf is not None:
            self._cell_buf.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "caption" and self._in_caption:
            self._in_caption = False
            self._caption_text = re.sub(r"\s+", " ", "".join(self._caption_buf)).strip() or None
        elif t in {"th", "td"} and self._cell_buf is not None and self._current_row is not None:
            cell = re.sub(r"\s+", " ", "".join(self._cell_buf)).strip()
            self._cell_buf = None
            self._current_row.append(cell)
        elif t == "tr" and self._current_row is not None:
            if self._current_row:
                self._rows.append(self._current_row)
            self._current_row = None
        elif t == "table" and self._in_table:
            self._in_table = False
            if self._rows:
                name = self._caption_text or f"table_{len(self.tables) + 1}"
                self.tables.append(_normalize_table(name, self._rows[0], self._rows[1:]))
            self._rows = []

    def handle_data(self, data: str) -> None:
        if self._in_caption:
            self._caption_buf.append(data)
        elif self._cell_buf is not None:
            self._cell_buf.append(data)


def parse_html_tables(raw_html: str) -> list[TableData]:
    """Sanitize HTML and parse all HTML ``<table>`` elements into ``TableData``."""
    clean = sanitize_html(raw_html)
    parser = _HtmlTableParser()
    parser.feed(clean)
    parser.close()
    return parser.tables


def tables_to_html(
    tables: Sequence[TableData],
    *,
    standalone: bool = False,
    title: str = "DocScribe Tables",
) -> str:
    """Serialize ``TableData`` items into HTML5 tables with escaped cells."""
    sections: list[str] = []
    for tbl in tables:
        norm = _normalize_table(tbl.name, tbl.headers, tbl.rows)
        parts: list[str] = ["<table>"]
        if norm.name:
            parts.append(f"<caption>{html.escape(norm.name, quote=True)}</caption>")
        if norm.headers:
            ths = "".join(f"<th>{html.escape(h, quote=True)}</th>" for h in norm.headers)
            parts.append(f"<thead><tr>{ths}</tr></thead>")
        body_rows: list[str] = []
        for row in norm.rows:
            tds = "".join(f"<td>{html.escape(c, quote=True)}</td>" for c in row)
            body_rows.append(f"<tr>{tds}</tr>")
        parts.append(f"<tbody>{''.join(body_rows)}</tbody></table>")
        sections.append("\n".join(parts))

    body = "\n".join(sections)
    return wrap_html_document(body, title) if standalone else body


def _cell_to_str(val: Any) -> str:
    """Convert an openpyxl cell value into a string safely."""
    if val is None:
        return ""
    return str(val)


def read_xlsx(path: str | Path) -> list[TableData]:
    """Read all worksheets of an XLSX file safely using ZIP-bomb guards and streaming mode."""
    resolved = validate_safe_path(path, must_exist=True)
    check_xlsx_zip_safety(resolved)

    wb = openpyxl.load_workbook(filename=str(resolved), read_only=True, data_only=True)
    try:
        tables: list[TableData] = []
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            raw_rows: list[list[str]] = []
            for row in ws.iter_rows(values_only=True):
                str_row = [_cell_to_str(cell) for cell in row]
                if any(cell != "" for cell in str_row):
                    raw_rows.append(str_row)
            if not raw_rows:
                tables.append(TableData(name=sheet_name, headers=[], rows=[]))
            else:
                tables.append(_normalize_table(sheet_name, raw_rows[0], raw_rows[1:]))
        return tables
    finally:
        wb.close()


def _safe_sheet_title(raw: str, used: set[str], index: int) -> str:
    """Sanitize and deduplicate an Excel worksheet title (max 31 chars)."""
    cleaned = _INVALID_SHEET_CHARS_RE.sub("_", raw.strip()).strip("'") or f"Sheet{index}"
    base = cleaned[:31]
    candidate = base
    suffix_num = 2
    while candidate.lower() in used:
        suffix = f"_{suffix_num}"
        candidate = f"{base[: 31 - len(suffix)]}{suffix}"
        suffix_num += 1
    used.add(candidate.lower())
    return candidate


def write_xlsx(tables: Sequence[TableData], path: str | Path) -> Path:
    """Write one or more ``TableData`` items to an XLSX workbook in write-only streaming mode."""
    out_path = validate_safe_path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    wb = openpyxl.Workbook(write_only=True)
    try:
        used_titles: set[str] = set()
        if not tables:
            wb.create_sheet(title="Sheet1")
        else:
            for idx, tbl in enumerate(tables, start=1):
                norm = _normalize_table(tbl.name, tbl.headers, tbl.rows)
                title = _safe_sheet_title(norm.name or f"Sheet{idx}", used_titles, idx)
                ws = wb.create_sheet(title=title)
                if norm.headers:
                    ws.append(norm.headers)
                for row in norm.rows:
                    ws.append(row)
        wb.save(str(out_path))
    finally:
        wb.close()
    return out_path


def _quote_ident(validated_name: str) -> str:
    """Wrap an already-validated SQLite identifier in double quotes."""
    validate_sql_identifier(validated_name)
    return f'"{validated_name}"'


def read_sqlite(path: str | Path) -> list[TableData]:
    """Read all user tables from a SQLite3 database under strict read-only PRAGMA guards."""
    resolved = validate_safe_path(path, must_exist=True)
    enforce_size_limit(resolved, MAX_STREAMING_BYTES)

    conn = sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA query_only = ON")

        table_rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY rowid"
        ).fetchall()

        tables: list[TableData] = []
        for (raw_name,) in table_rows:
            table_name = str(raw_name)
            if table_name.lower().startswith("sqlite_"):
                continue
            safe_table = validate_sql_identifier(table_name)
            quoted_table = _quote_ident(safe_table)

            pragma_sql = " ".join(["PRAGMA", f"table_info({quoted_table})"])
            col_info = conn.execute(pragma_sql).fetchall()
            headers = [validate_sql_identifier(str(col[1])) for col in col_info]
            if not headers:
                tables.append(TableData(name=safe_table, headers=[], rows=[]))
                continue

            quoted_cols = ", ".join(_quote_ident(col) for col in headers)
            select_sql = " ".join(["SELECT", quoted_cols, "FROM", quoted_table])
            fetched = conn.execute(select_sql).fetchall()
            str_rows = [
                ["" if cell is None else str(cell) for cell in row]
                for row in fetched
            ]
            tables.append(_normalize_table(safe_table, headers, str_rows))
        return tables
    finally:
        conn.close()


def _dedupe_identifiers(names: Sequence[str], fallback: str) -> list[str]:
    """Normalize and deduplicate SQL identifiers while preserving order."""
    used: set[str] = set()
    result: list[str] = []
    for idx, raw in enumerate(names, start=1):
        base = sanitize_sql_identifier(raw, fallback=f"{fallback}_{idx}" if not raw else fallback)
        candidate = base
        counter = 2
        while candidate.lower() in used:
            candidate = validate_sql_identifier(f"{base[:115]}_{counter}")
            counter += 1
        used.add(candidate.lower())
        result.append(candidate)
    return result


def write_sqlite(
    tables: Sequence[TableData],
    path: str | Path,
    *,
    replace: bool = True,
) -> Path:
    """Write ``TableData`` rows to SQLite3 using validated identifiers and ``?`` params."""
    out_path = validate_safe_path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(out_path))
    try:
        conn.execute("PRAGMA trusted_schema = OFF")
        table_names = _dedupe_identifiers(
            [t.name or f"table_{i}" for i, t in enumerate(tables, start=1)],
            fallback="table",
        )
        for tbl, safe_table in zip(tables, table_names, strict=True):
            norm = _normalize_table(safe_table, tbl.headers, tbl.rows)
            if not norm.headers:
                continue
            safe_cols = _dedupe_identifiers(norm.headers, fallback="col")
            quoted_table = _quote_ident(safe_table)
            if replace:
                drop_sql = " ".join(["DROP TABLE IF EXISTS", quoted_table])
                conn.execute(drop_sql)

            col_defs = ", ".join(f"{_quote_ident(c)} TEXT" for c in safe_cols)
            create_sql = " ".join(["CREATE TABLE IF NOT EXISTS", quoted_table, f"({col_defs})"])
            conn.execute(create_sql)

            if norm.rows:
                quoted_cols = ", ".join(_quote_ident(c) for c in safe_cols)
                placeholders = ", ".join("?" for _ in safe_cols)
                insert_sql = " ".join(
                    [
                        "INSERT INTO",
                        quoted_table,
                        f"({quoted_cols})",
                        "VALUES",
                        f"({placeholders})",
                    ]
                )
                conn.executemany(insert_sql, norm.rows)
        conn.commit()
    finally:
        conn.close()
    return out_path
