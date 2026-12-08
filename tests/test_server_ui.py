"""Integration tests for DocScribe HTTP server, multipart APIs, CLI, and live Playwright UI."""

from __future__ import annotations

import io
import json
import sqlite3
import threading
import urllib.error
import urllib.request
import uuid
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from PIL import Image
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from docscribe_suite import cli
from docscribe_suite.server import _sanitize_upload_filename, create_server


def _build_sample_pdf_bytes(*, confidential_term: str = "CONFIDENTIAL-8841") -> bytes:
    """Create a minimal deterministic PDF with table rows, metadata, and target text."""
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_res = DictionaryObject({NameObject("/F1"): writer._add_object(font)})

    page1 = writer.add_blank_page(612, 792)
    page1[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
    cs1 = DecodedStreamObject()
    cs1.set_data(
        (
            "BT /F1 12 Tf 1 0 0 1 72 700 Tm (Account) Tj 1 0 0 1 220 700 Tm (Balance) Tj ET\n"
            f"BT /F1 12 Tf 1 0 0 1 72 680 Tm ({confidential_term}) Tj "
            "1 0 0 1 220 680 Tm (4200) Tj ET"
        ).encode("latin-1")
    )
    page1[NameObject("/Contents")] = writer._add_object(cs1)

    page2 = writer.add_blank_page(612, 792)
    page2[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
    cs2 = DecodedStreamObject()
    cs2.set_data(b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Appendix Summary) Tj ET")
    page2[NameObject("/Contents")] = writer._add_object(cs2)

    writer.add_metadata({"/Author": "TestAuthor", "/Title": "Sample Spec"})
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _build_multipart_body(
    fields: list[tuple[str, str]],
    files: list[tuple[str, str, bytes, str]],
) -> tuple[bytes, str]:
    """Encode multipart/form-data request payload safely using stdlib."""
    boundary = f"----DocScribeBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for name, value in fields:
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        chunks.append(value.encode())
        chunks.append(b"\r\n")
    for field_name, filename, data, ctype in files:
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        chunks.append(
            (
                f'Content-Disposition: form-data; name="{field_name}"; '
                f'filename="{filename}"\r\nContent-Type: {ctype}\r\n\r\n'
            ).encode()
        )
        chunks.append(data)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


@contextmanager
def _running_server(*, max_payload_bytes: int = 32 * 1024 * 1024) -> Iterator[str]:
    srv = create_server(host="127.0.0.1", port=0, max_payload_bytes=max_payload_bytes)
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


def _http_request(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})  # noqa: S310
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, resp.read()
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), hdrs, exc.read()


def test_server_static_mime_security_and_health() -> None:
    with _running_server() as base_url:
        status_idx, hdr_idx, body_idx = _http_request(f"{base_url}/")
        assert status_idx == 200
        assert "text/html" in hdr_idx["content-type"]
        assert '<meta name="docscribe-api" content="1">' in body_idx.decode("utf-8")

        status_js, hdr_js, _ = _http_request(f"{base_url}/js/app.js")
        assert status_js == 200
        assert "application/javascript" in hdr_js["content-type"]

        status_fav, _, _ = _http_request(f"{base_url}/favicon.ico")
        assert status_fav == 204

        status_health, _, body_health = _http_request(f"{base_url}/api/health")
        assert status_health == 200
        health_json = json.loads(body_health.decode("utf-8"))
        assert health_json["status"] == "ok"
        assert health_json["ram_budget_mb"] == 768

        # Path traversal must be blocked
        status_trav, _, _ = _http_request(f"{base_url}/../pyproject.toml")
        assert status_trav == 404


def test_server_convert_pdf_and_scrub_apis(tmp_path: Path) -> None:
    pdf_bytes = _build_sample_pdf_bytes(confidential_term="SECRET-TOKEN-449")
    pdf_bytes_2 = _build_sample_pdf_bytes(confidential_term="SECOND-DOC-102")

    with _running_server() as base_url:
        # 1. JSON convert md -> html
        json_body = json.dumps(
            {
                "source_format": "md",
                "target_format": "html",
                "content": "# Server MD\n\n<script>alert(1)</script>\n\nHello **world**.",
                "standalone": False,
            }
        ).encode("utf-8")
        st, _, out = _http_request(
            f"{base_url}/api/convert",
            method="POST",
            data=json_body,
            headers={"Content-Type": "application/json"},
        )
        assert st == 200
        parsed_conv = json.loads(out.decode("utf-8"))
        assert "<h1>Server MD</h1>" in parsed_conv["output"]
        assert "<script>" not in parsed_conv["output"]

        # 2. Multipart CSV -> XLSX -> SQLite
        csv_bytes = b"item,count\nalpha,3\nbeta,9\n"
        mp_body, mp_ct = _build_multipart_body(
            [("source_format", "csv"), ("target_format", "xlsx")],
            [("file", "items.csv", csv_bytes, "text/csv")],
        )
        st_x, _, xlsx_bytes = _http_request(
            f"{base_url}/api/convert",
            method="POST",
            data=mp_body,
            headers={"Content-Type": mp_ct},
        )
        assert st_x == 200
        assert xlsx_bytes[:2] == b"PK"

        mp_sq, mp_sq_ct = _build_multipart_body(
            [("source_format", "xlsx"), ("target_format", "sqlite")],
            [("file", "items.xlsx", xlsx_bytes, "application/octet-stream")],
        )
        st_sq, _, sqlite_bytes = _http_request(
            f"{base_url}/api/convert",
            method="POST",
            data=mp_sq,
            headers={"Content-Type": mp_sq_ct},
        )
        assert st_sq == 200
        db_file = tmp_path / "roundtrip.sqlite"
        db_file.write_bytes(sqlite_bytes)
        with sqlite3.connect(db_file) as conn:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            ]
            assert tables

        # 3. PDF inspect
        insp_body, insp_ct = _build_multipart_body(
            [], [("file", "sample.pdf", pdf_bytes, "application/pdf")]
        )
        st_i, _, insp_raw = _http_request(
            f"{base_url}/api/pdf/inspect",
            method="POST",
            data=insp_body,
            headers={"Content-Type": insp_ct},
        )
        assert st_i == 200
        assert json.loads(insp_raw.decode("utf-8"))["page_count"] == 2

        # 4. PDF merge
        mrg_body, mrg_ct = _build_multipart_body(
            [("ranges", "1;1")],
            [
                ("files", "a.pdf", pdf_bytes, "application/pdf"),
                ("files", "b.pdf", pdf_bytes_2, "application/pdf"),
            ],
        )
        st_m, hdr_m, merged_raw = _http_request(
            f"{base_url}/api/pdf/merge",
            method="POST",
            data=mrg_body,
            headers={"Content-Type": mrg_ct},
        )
        assert st_m == 200
        assert hdr_m.get("x-docscribe-pages") == "2"
        assert len(PdfReader(io.BytesIO(merged_raw)).pages) == 2

        # 5. PDF split
        spl_body, spl_ct = _build_multipart_body(
            [("mode", "per-page")],
            [("file", "sample.pdf", pdf_bytes, "application/pdf")],
        )
        st_sp, hdr_sp, zip_raw = _http_request(
            f"{base_url}/api/pdf/split",
            method="POST",
            data=spl_body,
            headers={"Content-Type": spl_ct},
        )
        assert st_sp == 200
        assert hdr_sp.get("x-docscribe-chunks") == "2"
        with zipfile.ZipFile(io.BytesIO(zip_raw)) as zf:
            assert len(zf.namelist()) == 2

        # 6. PDF tables
        tbl_body, tbl_ct = _build_multipart_body(
            [("format", "csv")],
            [("file", "sample.pdf", pdf_bytes, "application/pdf")],
        )
        st_tb, _, csv_tbl_raw = _http_request(
            f"{base_url}/api/pdf/tables",
            method="POST",
            data=tbl_body,
            headers={"Content-Type": tbl_ct},
        )
        assert st_tb == 200
        assert "Account,Balance" in csv_tbl_raw.decode("utf-8")

        # 7. PDF redact
        red_body, red_ct = _build_multipart_body(
            [("terms", "SECRET-TOKEN-449")],
            [("file", "sample.pdf", pdf_bytes, "application/pdf")],
        )
        st_r, hdr_r, redacted_raw = _http_request(
            f"{base_url}/api/pdf/redact",
            method="POST",
            data=red_body,
            headers={"Content-Type": red_ct},
        )
        assert st_r == 200
        assert hdr_r.get("x-docscribe-redaction-verified") == "true"
        red_reader = PdfReader(io.BytesIO(redacted_raw))
        assert "SECRET-TOKEN-449" not in (red_reader.pages[0].extract_text() or "")

        # 8. Image EXIF scrub
        img_buf = io.BytesIO()
        img = Image.new("RGB", (10, 8), (120, 40, 200))
        exif = img.getexif()
        exif[0x010F] = "CameraCorp"
        img.save(img_buf, format="JPEG", exif=exif.tobytes())
        scb_body, scb_ct = _build_multipart_body(
            [], [("file", "photo.jpg", img_buf.getvalue(), "image/jpeg")]
        )
        st_sc, hdr_sc, scrubbed_raw = _http_request(
            f"{base_url}/api/scrub",
            method="POST",
            data=scb_body,
            headers={"Content-Type": scb_ct},
        )
        assert st_sc == 200
        assert hdr_sc.get("x-docscribe-scrub-verified") == "true"
        clean_img = Image.open(io.BytesIO(scrubbed_raw))
        assert len(clean_img.getexif()) == 0


def test_server_rejects_oversized_payload() -> None:
    with _running_server(max_payload_bytes=256) as base_url:
        oversized = json.dumps({"content": "x" * 600}).encode("utf-8")
        st, _, body = _http_request(
            f"{base_url}/api/convert",
            method="POST",
            data=oversized,
            headers={"Content-Type": "application/json"},
        )
        assert st == 413
        assert "exceeds" in body.decode("utf-8").lower()


def test_server_validation_edge_cases() -> None:
    long_name = ("document_" * 20) + ".csv"
    sanitized = _sanitize_upload_filename(long_name)
    assert len(sanitized) <= 120
    assert sanitized.endswith(".csv")

    with _running_server() as base_url:
        # Empty source_format falls back to uploaded filename extension (.csv)
        mp_body, mp_ct = _build_multipart_body(
            [("source_format", ""), ("target_format", "md")],
            [("file", "fallback.csv", b"col1,col2\nx,1\n", "text/csv")],
        )
        st, _, out = _http_request(
            f"{base_url}/api/convert",
            method="POST",
            data=mp_body,
            headers={"Content-Type": mp_ct},
        )
        assert st == 200
        assert "| col1 | col2 |" in json.loads(out.decode("utf-8"))["output"]

        # Non-string JSON field returns 400
        st_bad, _, _ = _http_request(
            f"{base_url}/api/convert",
            method="POST",
            data=json.dumps({"source_format": 123, "content": "hi"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert st_bad == 400

        # chunk_size <= 0 on split returns 400 (no silent clamping)
        pdf_bytes = _build_sample_pdf_bytes()
        sp_body, sp_ct = _build_multipart_body(
            [("mode", "chunks"), ("chunk_size", "0")],
            [("file", "sample.pdf", pdf_bytes, "application/pdf")],
        )
        st_sp, _, _ = _http_request(
            f"{base_url}/api/pdf/split",
            method="POST",
            data=sp_body,
            headers={"Content-Type": sp_ct},
        )
        assert st_sp == 400


def test_cli_flag_aliases_match_ui_snippets(tmp_path: Path) -> None:
    md_file = tmp_path / "doc.md"
    md_file.write_text("# Doc\n\nHi.\n", encoding="utf-8")
    out_dir = tmp_path / "batch_out"
    assert (
        cli.main(
            ["batch", str(tmp_path), str(out_dir), "--glob", "*.md", "--to", "html", "--json"]
        )
        == 0
    )
    assert (out_dir / "doc.html").exists()

    pdf_in = tmp_path / "sample.pdf"
    pdf_in.write_bytes(_build_sample_pdf_bytes(confidential_term="CONFIDENTIAL-404"))
    split_out = tmp_path / "split_out"
    rc_split = cli.main(["pdf", "split", str(pdf_in), "-o", str(split_out), "--per-page", "--json"])
    assert rc_split == 0
    assert len(list(split_out.glob("*.pdf"))) == 2

    tables_out = tmp_path / "tables.md"
    assert (
        cli.main(
            ["pdf", "tables", str(pdf_in), "-o", str(tables_out), "--format", "markdown", "--json"]
        )
        == 0
    )
    assert tables_out.exists()

    red_out = tmp_path / "red.pdf"
    assert (
        cli.main(
            [
                "pdf",
                "redact",
                str(pdf_in),
                "-o",
                str(red_out),
                "--term",
                "CONFIDENTIAL-404",
                "--verify",
                "--json",
            ]
        )
        == 0
    )
    assert red_out.exists()
