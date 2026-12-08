"""TDD tests for unified converter router, batch jobs, and live CLI subprocesses."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from docscribe_suite.converter import batch_convert, convert_file, convert_text_payload
from docscribe_suite.models import DocScribeError

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{_SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else _SRC_DIR
    return subprocess.run(  # noqa: S603 - invokes trusted local Python interpreter
        [sys.executable, "-m", "docscribe_suite", *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def test_converter_payload_and_file_routes(tmp_path: Path) -> None:
    html_out = convert_text_payload(
        "# Title\n\n| A | B |\n|---|---|\n| 1 | 2 |\n",
        source_format="md",
        target_format="html",
        standalone=False,
    )
    assert "<h1>Title</h1>" in html_out
    assert "<table>" in html_out

    csv_out = convert_text_payload(html_out, source_format="html", target_format="csv")
    assert "A,B" in csv_out
    assert "1,2" in csv_out

    src_csv = tmp_path / "data.csv"
    src_csv.write_text("item,qty\npen,4\nnotebook,2\n", encoding="utf-8")
    xlsx_out = tmp_path / "data.xlsx"
    res1 = convert_file(src_csv, xlsx_out)
    assert res1.target_format == "xlsx"
    assert res1.tables_count == 1
    assert xlsx_out.exists()

    sqlite_out = tmp_path / "data.sqlite"
    res2 = convert_file(xlsx_out, sqlite_out)
    assert res2.target_format == "sqlite"
    assert sqlite_out.exists()

    md_out = tmp_path / "data.md"
    res3 = convert_file(sqlite_out, md_out)
    assert res3.target_format == "md"
    assert "| pen | 4 |" in md_out.read_text(encoding="utf-8")

    with pytest.raises(DocScribeError):
        convert_text_payload("a,b\n1,2\n", source_format="csv", target_format="xlsx")

    # Empty SQLite database with zero user tables raises ConversionError cleanly (no IndexError)
    import sqlite3

    empty_db = tmp_path / "empty.sqlite"
    with sqlite3.connect(empty_db):
        pass
    with pytest.raises(DocScribeError):
        convert_file(empty_db, tmp_path / "empty_out.csv")


def test_batch_convert_handles_mixed_and_corrupt_files(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    sub_dir = in_dir / "nested"
    sub_dir.mkdir(parents=True)

    (in_dir / "doc1.md").write_text("# One\n\nHello.\n", encoding="utf-8")
    (sub_dir / "doc2.md").write_text("# Two\n\nWorld.\n", encoding="utf-8")
    (in_dir / "bad.xlsx").write_bytes(b"not a zip")

    batch = batch_convert(in_dir, out_dir, target_format="html", recursive=True)
    assert batch.succeeded == 2
    assert batch.failed == 1
    assert (out_dir / "doc1.html").exists()
    assert (out_dir / "nested" / "doc2.html").exists()


def test_cli_subprocess_convert_batch_pdf_and_scrub(tmp_path: Path) -> None:
    # 1. convert CLI
    md_file = tmp_path / "note.md"
    md_file.write_text("# CLI Test\n\n| K | V |\n|---|---|\n| x | 10 |\n", encoding="utf-8")
    html_file = tmp_path / "note.html"
    proc = _run_cli("convert", str(md_file), str(html_file), "--json")
    assert proc.returncode == 0, proc.stderr
    conv_payload = json.loads(proc.stdout)
    assert conv_payload["target_format"] == "html"
    assert "<h1>CLI Test</h1>" in html_file.read_text(encoding="utf-8")

    # 2. batch CLI
    batch_in = tmp_path / "b_in"
    batch_out = tmp_path / "b_out"
    batch_in.mkdir()
    (batch_in / "a.csv").write_text("col1,col2\n1,2\n", encoding="utf-8")
    proc_batch = _run_cli("batch", str(batch_in), str(batch_out), "--to", "md", "--json")
    assert proc_batch.returncode == 0, proc_batch.stderr
    batch_payload = json.loads(proc_batch.stdout)
    assert batch_payload["succeeded"] == 1
    assert (batch_out / "a.md").exists()

    # 3. pdf inspect, tables, redact via CLI
    pdf_in = tmp_path / "cli_sample.pdf"
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_res = DictionaryObject({NameObject("/F1"): writer._add_object(font)})
    page = writer.add_blank_page(612, 792)
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
    cs = DecodedStreamObject()
    cs.set_data(
        b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Item) Tj 1 0 0 1 220 700 Tm (Status) Tj ET\n"
        b"BT /F1 12 Tf 1 0 0 1 72 680 Tm (Project-Orion) Tj "
        b"1 0 0 1 220 680 Tm (CONFIDENTIAL-9942) Tj ET"
    )
    page[NameObject("/Contents")] = writer._add_object(cs)
    with pdf_in.open("wb") as fh:
        writer.write(fh)

    proc_inspect = _run_cli("pdf", "inspect", str(pdf_in), "--json")
    assert proc_inspect.returncode == 0, proc_inspect.stderr
    assert json.loads(proc_inspect.stdout)["page_count"] == 1

    proc_tables = _run_cli(
        "pdf",
        "tables",
        str(pdf_in),
        "--output",
        str(tmp_path / "pdf_tbls.xlsx"),
        "--to",
        "xlsx",
        "--json",
    )
    assert proc_tables.returncode == 0, proc_tables.stderr
    tbl_payload = json.loads(proc_tables.stdout)
    assert tbl_payload["table_count"] == 1
    assert (tmp_path / "pdf_tbls.xlsx").exists()

    split_dir = tmp_path / "cli_split"
    proc_split = _run_cli("pdf", "split", str(pdf_in), str(split_dir), "--json")
    assert proc_split.returncode == 0, proc_split.stderr
    split_files = json.loads(proc_split.stdout)["files_created"]
    assert len(split_files) == 1

    merged_cli = tmp_path / "cli_merged.pdf"
    proc_merge = _run_cli("pdf", "merge", str(pdf_in), str(pdf_in), "-o", str(merged_cli), "--json")
    assert proc_merge.returncode == 0, proc_merge.stderr
    assert json.loads(proc_merge.stdout)["pages_written"] == 2

    pdf_redacted = tmp_path / "cli_redacted.pdf"
    proc_redact = _run_cli(
        "pdf",
        "redact",
        str(pdf_in),
        str(pdf_redacted),
        "--term",
        "CONFIDENTIAL-9942",
        "--json",
    )
    assert proc_redact.returncode == 0, proc_redact.stderr
    redact_payload = json.loads(proc_redact.stdout)
    assert redact_payload["verified_clean"] is True

    # 4. scrub CLI on image
    img_in = tmp_path / "cli_img.jpg"
    img_out = tmp_path / "cli_img_clean.jpg"
    img = Image.new("RGB", (12, 8), (200, 150, 50))
    exif = img.getexif()
    exif[0x010F] = "DemoCam"
    img.save(img_in, format="JPEG", exif=exif.tobytes())

    proc_scrub = _run_cli("scrub", str(img_in), str(img_out), "--json")
    assert proc_scrub.returncode == 0, proc_scrub.stderr
    scrub_payload = json.loads(proc_scrub.stdout)
    assert scrub_payload["verified_clean"] is True

    # 5. invalid CLI input exits non-zero cleanly
    proc_err = _run_cli("convert", str(tmp_path / "missing.md"), str(tmp_path / "out.html"))
    assert proc_err.returncode != 0
