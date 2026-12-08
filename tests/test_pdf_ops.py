"""TDD tests for pure-Python PDF ops, fail-closed redaction, and EXIF/XMP scrubbing."""

from __future__ import annotations

from pathlib import Path

import pytest
from PIL import Image, PngImagePlugin
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    RectangleObject,
    StreamObject,
    TextStringObject,
)

from docscribe_suite.models import RedactionError
from docscribe_suite.pdf_ops import (
    extract_pdf_tables,
    inspect_pdf,
    merge_pdfs,
    redact_pdf,
    scrub_metadata,
    split_pdf,
)


def _add_helvetica(writer: PdfWriter) -> DictionaryObject:
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    return DictionaryObject({NameObject("/F1"): writer._add_object(font)})


def _make_sample_pdf(path: Path, lines: list[str], *, title: str = "Sample") -> None:
    writer = PdfWriter()
    font_res = _add_helvetica(writer)
    for idx, line in enumerate(lines, start=1):
        page = writer.add_blank_page(612, 792)
        page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
        stream = DecodedStreamObject()
        payload = f"BT /F1 12 Tf 72 720 Td ({line} page {idx}) Tj ET".encode("latin-1")
        stream.set_data(payload)
        page[NameObject("/Contents")] = writer._add_object(stream)
    writer.add_metadata({"/Title": title, "/Author": "QA Tester"})
    with path.open("wb") as fh:
        writer.write(fh)


def _make_table_pdf(path: Path) -> None:
    writer = PdfWriter()
    font_res = _add_helvetica(writer)
    page = writer.add_blank_page(612, 792)
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
    stream = DecodedStreamObject()
    commands = [
        "BT /F1 12 Tf 1 0 0 1 72 700 Tm (Name) Tj "
        "1 0 0 1 220 700 Tm (Role) Tj 1 0 0 1 380 700 Tm (Score) Tj ET",
        "BT /F1 12 Tf 1 0 0 1 72 680 Tm (Alice) Tj "
        "1 0 0 1 220 680 Tm (Architect) Tj 1 0 0 1 380 680 Tm (99) Tj ET",
        "BT /F1 12 Tf 1 0 0 1 72 660 Tm (Bob) Tj "
        "1 0 0 1 220 660 Tm (Analyst) Tj 1 0 0 1 380 660 Tm (94) Tj ET",
    ]
    stream.set_data("\n".join(commands).encode("latin-1"))
    page[NameObject("/Contents")] = writer._add_object(stream)
    with path.open("wb") as fh:
        writer.write(fh)


def _make_sensitive_pdf(path: Path) -> None:
    writer = PdfWriter()
    font_res = _add_helvetica(writer)

    # Nested Form XObject containing sensitive TJ segmented text
    nested_form = DecodedStreamObject()
    nested_form[NameObject("/Type")] = NameObject("/XObject")
    nested_form[NameObject("/Subtype")] = NameObject("/Form")
    nested_form[NameObject("/BBox")] = RectangleObject((0, 0, 400, 100))
    nested_form[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
    nested_form.set_data(
        b"BT /F1 11 Tf 1 0 0 1 20 40 Tm [(Account-) -10 (7781-) -10 (Internal)] TJ ET"
    )
    nested_ref = writer._add_object(nested_form)

    # Outer Form XObject wrapping nested Form XObject and another sensitive string
    outer_form = DecodedStreamObject()
    outer_form[NameObject("/Type")] = NameObject("/XObject")
    outer_form[NameObject("/Subtype")] = NameObject("/Form")
    outer_form[NameObject("/BBox")] = RectangleObject((0, 0, 500, 200))
    outer_form[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): font_res,
            NameObject("/XObject"): DictionaryObject({NameObject("/FmNested"): nested_ref}),
        }
    )
    outer_form.set_data(
        b"BT /F1 12 Tf 1 0 0 1 40 120 Tm (Form code CONFIDENTIAL-9942 inside) Tj ET\n/FmNested Do"
    )
    outer_ref = writer._add_object(outer_form)

    page = writer.add_blank_page(612, 792)
    page[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): font_res,
            NameObject("/XObject"): DictionaryObject({NameObject("/FmOuter"): outer_ref}),
        }
    )
    page_stream = DecodedStreamObject()
    page_stream.set_data(
        b"BT /F1 12 Tf 1 0 0 1 72 720 Tm (Public header) Tj "
        b"1 0 0 1 72 690 Tm (Owner SSN-000-11-2222 verified) Tj ET\n/FmOuter Do"
    )
    page[NameObject("/Contents")] = writer._add_object(page_stream)

    # Add annotation, XMP metadata, Info metadata, outline, and PieceInfo
    annot = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Text"),
            NameObject("/Rect"): RectangleObject((72, 680, 120, 700)),
            NameObject("/Contents"): TextStringObject("Note CONFIDENTIAL-9942"),
        }
    )
    page[NameObject("/Annots")] = ArrayObject([writer._add_object(annot)])

    xmp_bytes = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b"<x:xmpmeta xmlns:x='adobe:ns:meta/'>CONFIDENTIAL-9942</x:xmpmeta>"
        b"<?xpacket end='w'?>"
    )
    xmp_stream = DecodedStreamObject()
    xmp_stream[NameObject("/Type")] = NameObject("/Metadata")
    xmp_stream[NameObject("/Subtype")] = NameObject("/XML")
    xmp_stream.set_data(xmp_bytes)
    xmp_ref = writer._add_object(xmp_stream)
    writer.root_object[NameObject("/Metadata")] = xmp_ref
    page[NameObject("/Metadata")] = xmp_ref
    page[NameObject("/PieceInfo")] = DictionaryObject({NameObject("/App"): NumberObject(1)})

    writer.add_outline_item(title="Sensitive Outline", page_number=0)
    writer.add_metadata(
        {
            "/Title": "Internal Report CONFIDENTIAL-9942",
            "/Author": "Account-7781-Internal",
        }
    )

    with path.open("wb") as fh:
        writer.write(fh)


def test_pdf_inspect_merge_split_and_table_extraction(tmp_path: Path) -> None:
    pdf_a = tmp_path / "a.pdf"
    pdf_b = tmp_path / "b.pdf"
    _make_sample_pdf(pdf_a, ["Alpha", "Beta", "Gamma"], title="Doc A")
    _make_sample_pdf(pdf_b, ["Delta", "Epsilon"], title="Doc B")

    summary = inspect_pdf(pdf_a)
    assert summary.page_count == 3
    assert summary.info.get("/Title") == "Doc A"
    assert "Alpha" in summary.text_preview

    merged = tmp_path / "merged.pdf"
    merge_res = merge_pdfs([pdf_a, pdf_b], merged, ranges=["1,3", "2"], strip_metadata=True)
    assert merge_res["pages_written"] == 3
    merged_summary = inspect_pdf(merged)
    assert merged_summary.page_count == 3
    assert merged_summary.info == {}

    split_dir = tmp_path / "split_out"
    split_res = split_pdf(merged, split_dir, pages_per_chunk=2)
    assert len(split_res["files_created"]) == 2
    assert inspect_pdf(split_res["files_created"][0]).page_count == 2
    assert inspect_pdf(split_res["files_created"][1]).page_count == 1

    split_ranges_dir = tmp_path / "split_ranges"
    split_ranges_res = split_pdf(merged, split_ranges_dir, ranges=["1,3", "2"])
    assert len(split_ranges_res["files_created"]) == 2
    assert inspect_pdf(split_ranges_res["files_created"][0]).page_count == 2
    assert inspect_pdf(split_ranges_res["files_created"][1]).page_count == 1

    tbl_pdf = tmp_path / "tables.pdf"
    _make_table_pdf(tbl_pdf)
    extracted = extract_pdf_tables(tbl_pdf)
    assert extracted.table_count == 1
    tbl = extracted.tables[0]
    assert tbl["headers"] == ["Name", "Role", "Score"]
    assert tbl["rows"] == [["Alice", "Architect", "99"], ["Bob", "Analyst", "94"]]


def test_redact_pdf_excises_page_and_nested_xobject_text_and_metadata(tmp_path: Path) -> None:
    src_pdf = tmp_path / "sensitive.pdf"
    out_pdf = tmp_path / "redacted.pdf"
    _make_sensitive_pdf(src_pdf)

    report = redact_pdf(
        src_pdf,
        out_pdf,
        terms=("CONFIDENTIAL-9942", "Account-7781-Internal"),
        regexes=(r"SSN-\d{3}-\d{2}-\d{4}",),
    )
    assert report.verified_clean is True
    assert report.matches_redacted >= 3
    assert report.xobjects_scanned >= 2
    assert report.annotations_removed >= 1
    assert report.metadata_stripped is True

    # Reload and independently assert zero traces remain anywhere
    reader = PdfReader(str(out_pdf))
    assert reader.metadata is None
    assert reader.trailer.get("/Info") is None
    assert reader.xmp_metadata is None
    assert "/Metadata" not in reader.root_object
    assert "/Outlines" not in reader.root_object

    page0 = reader.pages[0]
    assert "/Annots" not in page0
    assert "/Metadata" not in page0
    assert "/PieceInfo" not in page0

    extracted_text = page0.extract_text()
    assert "Public header" in extracted_text
    for secret in ("CONFIDENTIAL-9942", "Account-7781-Internal", "SSN-000-11-2222"):
        assert secret not in extracted_text

    # Check raw decompressed streams (page + Form XObjects) contain black fill rect and zero secrets
    contents = page0.get_contents()
    assert contents is not None
    page_stream_bytes = contents.get_data()
    assert b"0 0 0 rg" in page_stream_bytes
    assert b"re\nf" in page_stream_bytes
    assert b"SSN-000-11-2222" not in page_stream_bytes

    res_dict = page0["/Resources"].get_object()
    assert isinstance(res_dict, DictionaryObject)
    xobjs = res_dict["/XObject"].get_object()
    assert isinstance(xobjs, DictionaryObject)
    outer_xobj = xobjs["/FmOuter"].get_object()
    assert isinstance(outer_xobj, StreamObject)
    outer_res = outer_xobj["/Resources"].get_object()
    assert isinstance(outer_res, DictionaryObject)
    outer_xobjs = outer_res["/XObject"].get_object()
    assert isinstance(outer_xobjs, DictionaryObject)
    nested_xobj = outer_xobjs["/FmNested"].get_object()
    assert isinstance(nested_xobj, StreamObject)
    assert b"CONFIDENTIAL-9942" not in outer_xobj.get_data()
    assert b"7781" not in nested_xobj.get_data()


def test_redact_pdf_fail_closed_raises_on_unredacted_stream_or_empty_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src_pdf = tmp_path / "unredacted.pdf"
    out_pdf = tmp_path / "should_fail.pdf"
    # Build PDF with non-text byte payload mimicking unparseable leftover in raw stream
    writer = PdfWriter()
    font_res = _add_helvetica(writer)
    page = writer.add_blank_page(400, 400)
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 50 300 Td (CONFIDENTIAL-9942) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(stream)
    with src_pdf.open("wb") as fh:
        writer.write(fh)

    from docscribe_suite import pdf_ops

    # Force verification failure to confirm fail-closed deletes partial output & raises
    monkeypatch.setattr(
        pdf_ops,
        "_find_residual_matches",
        lambda *_args, **_kwargs: ["page 1 text matched 'CONFIDENTIAL-9942'"],
    )
    with pytest.raises(RedactionError):
        redact_pdf(src_pdf, out_pdf, terms=("CONFIDENTIAL-9942",))
    assert not out_pdf.exists()


def test_scrub_metadata_pdf_and_images_with_exif_orientation(tmp_path: Path) -> None:
    # 1. PDF scrub
    dirty_pdf = tmp_path / "dirty.pdf"
    clean_pdf = tmp_path / "clean.pdf"
    _make_sensitive_pdf(dirty_pdf)
    pdf_report = scrub_metadata(dirty_pdf, clean_pdf)
    assert pdf_report.verified_clean is True
    assert pdf_report.media_type == "pdf"
    reloaded = PdfReader(str(clean_pdf))
    assert reloaded.metadata is None
    assert reloaded.xmp_metadata is None
    assert "/PieceInfo" not in reloaded.pages[0]

    # 2. JPEG with EXIF Orientation=6 (90 deg CW -> swaps 20x10 to 10x20) + Camera Make
    dirty_jpg = tmp_path / "photo.jpg"
    clean_jpg = tmp_path / "photo_clean.jpg"
    img = Image.new("RGB", (20, 10), (12, 100, 200))
    exif = img.getexif()
    exif[0x0112] = 6  # Orientation rotate 270/90 CW
    exif[0x010F] = "SecretCamModel"
    exif[0x0131] = "InternalEditor"
    img.save(dirty_jpg, format="JPEG", exif=exif.tobytes())

    jpg_report = scrub_metadata(dirty_jpg, clean_jpg)
    assert jpg_report.verified_clean is True
    assert jpg_report.orientation_applied is True
    assert jpg_report.media_type == "image"
    with Image.open(clean_jpg) as verified_jpg:
        assert verified_jpg.size == (10, 20)  # orientation applied before pixel rebuild
        assert dict(verified_jpg.getexif()) == {}

    # 3. PNG with tEXt and iTXt XMP chunks
    dirty_png = tmp_path / "shot.png"
    clean_png = tmp_path / "shot_clean.png"
    png_img = Image.new("RGBA", (16, 12), (40, 80, 120, 255))
    png_info = PngImagePlugin.PngInfo()
    png_info.add_text("Author", "Private Name")
    png_info.add_itxt("XML:com.adobe.xmp", "<xmp>Location: Building 9</xmp>")
    png_img.save(dirty_png, format="PNG", pnginfo=png_info)

    png_report = scrub_metadata(dirty_png, clean_png)
    assert png_report.verified_clean is True
    with Image.open(clean_png) as verified_png:
        assert verified_png.size == (16, 12)
        assert dict(verified_png.getexif()) == {}
        assert getattr(verified_png, "text", {}) == {}
        assert verified_png.info == {}
