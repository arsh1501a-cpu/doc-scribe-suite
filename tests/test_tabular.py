"""TDD tests for tabular conversions, SQLite safety, and ZIP-bomb guards."""

from __future__ import annotations

import sqlite3
import zipfile
from pathlib import Path

import pytest

from docscribe_suite.models import (
    MAX_IN_MEMORY_BYTES,
    MAX_XLSX_UNCOMPRESSED_BYTES,
    IdentifierError,
    PathSecurityError,
    SizeLimitError,
    check_xlsx_zip_safety,
    enforce_size_limit,
    sanitize_sql_identifier,
    validate_safe_path,
    validate_sql_identifier,
)
from docscribe_suite.tabular import (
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


def test_sql_identifier_validation_and_sanitization() -> None:
    assert validate_sql_identifier("users_2026") == "users_2026"
    assert validate_sql_identifier("_internal_id") == "_internal_id"

    bad_idents = (
        "",
        "123abc",
        "user-name",
        "a; DROP TABLE x;",
        'col"x',
        "sqlite_master",
        "SQLITE_seq",
    )
    for bad in bad_idents:
        with pytest.raises(IdentifierError):
            validate_sql_identifier(bad)

    assert sanitize_sql_identifier("First Name") == "First_Name"
    assert sanitize_sql_identifier("123count") == "col_123count"
    assert sanitize_sql_identifier("sqlite_master") == "col_sqlite_master"
    assert sanitize_sql_identifier("!!!") == "col"


def test_path_and_size_guards(tmp_path: Path) -> None:
    safe = validate_safe_path("sub/data.csv", base_dir=tmp_path)
    assert safe == (tmp_path / "sub" / "data.csv").resolve()

    with pytest.raises(PathSecurityError):
        validate_safe_path("../outside.csv", base_dir=tmp_path)

    with pytest.raises(PathSecurityError):
        validate_safe_path("bad\x00name.csv", base_dir=tmp_path)

    sample = tmp_path / "small.txt"
    sample.write_text("hello", encoding="utf-8")
    assert enforce_size_limit(sample, max_bytes=1024) == 5
    with pytest.raises(SizeLimitError):
        enforce_size_limit(sample, max_bytes=4)
    assert MAX_IN_MEMORY_BYTES == 64 * 1024 * 1024


def test_xlsx_zip_bomb_guard_rejects_oversized_uncompressed_archive(tmp_path: Path) -> None:
    bomb_path = tmp_path / "bomb.xlsx"
    payload = b"0" * (1_024 * 1_024)  # 1 MB compressible block
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(135):
            zf.writestr(f"xl/worksheets/sheet{i}.xml", payload)

    assert bomb_path.stat().st_size < 1_000_000
    assert MAX_XLSX_UNCOMPRESSED_BYTES == 128 * 1024 * 1024
    with pytest.raises(SizeLimitError):
        check_xlsx_zip_safety(bomb_path)
    with pytest.raises(SizeLimitError):
        read_xlsx(bomb_path)

    # Verify ZIP member traversal is blocked
    traversal_zip = tmp_path / "traversal.xlsx"
    with zipfile.ZipFile(traversal_zip, "w") as zf:
        zf.writestr("../outside.xml", b"<x/>")
    with pytest.raises(PathSecurityError):
        check_xlsx_zip_safety(traversal_zip)


def test_csv_bom_and_delimiter_roundtrip(tmp_path: Path) -> None:
    csv_path = tmp_path / "bom_semicolon.csv"
    csv_path.write_bytes("\ufeffname;score\nAlice;98\nBob;87\n".encode())

    table = read_csv_file(csv_path, delimiter=";")
    assert table.headers == ["name", "score"]
    assert table.rows == [["Alice", "98"], ["Bob", "87"]]

    emitted = format_csv(table, delimiter=",")
    reparsed = parse_csv(emitted, name="reloaded")
    assert reparsed.headers == ["name", "score"]
    assert reparsed.rows == [["Alice", "98"], ["Bob", "87"]]

    out_csv = tmp_path / "out.csv"
    write_csv_file(table, out_csv)
    assert read_csv_file(out_csv).rows == [["Alice", "98"], ["Bob", "87"]]


def test_markdown_and_html_table_roundtrip_and_escaping() -> None:
    tables = [
        TableData(
            name="Users",
            headers=["Name", "Bio"],
            rows=[
                ["Ada", "<script>alert(1)</script> & | pipe"],
                ["Lin", "Safe value"],
            ],
        ),
        TableData(
            name="Metrics",
            headers=["Metric", "Value"],
            rows=[["Latency", "12ms"]],
        ),
    ]

    md_text = tables_to_markdown(tables)
    parsed_md = parse_markdown_tables(md_text)
    assert len(parsed_md) == 2
    assert parsed_md[0].name == "Users"
    assert parsed_md[0].rows[0][1] == "<script>alert(1)</script> & | pipe"
    assert parsed_md[1].rows == [["Latency", "12ms"]]

    html_text = tables_to_html(tables, standalone=True, title="Tables")
    assert "<script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text

    parsed_html = parse_html_tables(html_text)
    assert len(parsed_html) == 2
    assert parsed_html[0].headers == ["Name", "Bio"]
    assert parsed_html[0].rows[0][1] == "<script>alert(1)</script> & | pipe"
    assert parsed_html[1].rows == [["Latency", "12ms"]]


def test_xlsx_sqlite_multisheet_roundtrip_and_untrusted_db_guard(tmp_path: Path) -> None:
    tables = [
        TableData(
            name="Employees",
            headers=["First Name", "Department"],
            rows=[["Alice", "Engineering"], ["Bob", "QA"]],
        ),
        TableData(
            name="Projects",
            headers=["Code", "Budget"],
            rows=[["P-101", "50000"], ["P-102", "75000"]],
        ),
    ]

    xlsx_path = tmp_path / "company.xlsx"
    write_xlsx(tables, xlsx_path)
    assert check_xlsx_zip_safety(xlsx_path) > 0
    xlsx_back = read_xlsx(xlsx_path)
    assert [t.name for t in xlsx_back] == ["Employees", "Projects"]
    assert xlsx_back[0].rows == [["Alice", "Engineering"], ["Bob", "QA"]]
    assert xlsx_back[1].rows == [["P-101", "50000"], ["P-102", "75000"]]

    db_path = tmp_path / "company.sqlite"
    write_sqlite(xlsx_back, db_path)
    db_back = read_sqlite(db_path)
    assert [t.name for t in db_back] == ["Employees", "Projects"]
    assert db_back[0].headers == ["First_Name", "Department"]
    assert db_back[0].rows == [["Alice", "Engineering"], ["Bob", "QA"]]

    # Verify malicious/invalid table identifier in untrusted SQLite DB is rejected
    bad_db = tmp_path / "bad_ident.sqlite"
    conn = sqlite3.connect(str(bad_db))
    try:
        conn.execute('CREATE TABLE "bad-name;DROP" (id TEXT)')
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(IdentifierError):
        read_sqlite(bad_db)
