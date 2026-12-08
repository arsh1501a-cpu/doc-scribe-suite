"""Pure-Python PDF structural ops, table extraction, fail-closed redaction, and media scrub."""

from __future__ import annotations

import io
import logging
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image, ImageOps
from pypdf import PageObject, PdfReader, PdfWriter
from pypdf._text_extraction import Font, mult
from pypdf.generic import (
    ArrayObject,
    ContentStream,
    DecodedStreamObject,
    DictionaryObject,
    FloatObject,
    NameObject,
    NumberObject,
    StreamObject,
    TextStringObject,
)

from .models import (
    MAX_IMAGE_PIXELS,
    MAX_IN_MEMORY_BYTES,
    PdfSummary,
    RedactionError,
    RedactionReport,
    ScrubReport,
    SizeLimitError,
    TableExtractionResult,
    enforce_size_limit,
    sha256_file,
    validate_safe_path,
)
from .tabular import TableData

_logger = logging.getLogger(__name__)
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

_IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"})
_BENIGN_IMAGE_INFO_KEYS = frozenset(
    {
        "jfif",
        "jfif_version",
        "jfif_unit",
        "jfif_density",
        "dpi",
        "compression",
        "progression",
        "interlace",
        "loop",
        "duration",
        "background",
        "transparency",
        "gamma",
        "chromaticity",
        "srgb",
    }
)
_ROOT_SENSITIVE_KEYS = (
    "/Metadata",
    "/Outlines",
    "/StructTreeRoot",
    "/AcroForm",
    "/Names",
    "/OpenAction",
    "/AA",
    "/PieceInfo",
    "/Threads",
    "/PageLabels",
    "/SpiderInfo",
)
_PAGE_SENSITIVE_KEYS = (
    "/Annots",
    "/Metadata",
    "/PieceInfo",
    "/AA",
    "/StructParents",
)
_SAFE_FORM_SKIP_KEYS = frozenset(
    {"/Filter", "/DecodeParms", "/Length", "/Metadata", "/PieceInfo", "/AA"}
)


def _parse_page_ranges(spec: str, total_pages: int) -> list[int]:
    """Parse 1-based page range specs like ``1-3,5`` into 0-based page indices."""
    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Page range specification must not be empty.")
    if cleaned.lower() == "all":
        return list(range(total_pages))

    indices: list[int] = []
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            raise ValueError(f"Empty token in page range: {spec!r}")
        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2:
                raise ValueError(f"Invalid page range segment: {token!r}")
            try:
                start = int(bounds[0].strip())
                end = int(bounds[1].strip())
            except ValueError as exc:
                raise ValueError(f"Non-numeric page range: {token!r}") from exc
            if start < 1 or end > total_pages or start > end:
                raise ValueError(
                    f"Page range {start}-{end} out of bounds for {total_pages} pages."
                )
            indices.extend(range(start - 1, end))
        else:
            try:
                page_num = int(token)
            except ValueError as exc:
                raise ValueError(f"Non-numeric page number: {token!r}") from exc
            if page_num < 1 or page_num > total_pages:
                raise ValueError(
                    f"Page number {page_num} out of bounds for {total_pages} pages."
                )
            indices.append(page_num - 1)
    return indices


def _count_outline_items(outline: Any) -> int:
    """Recursively count PDF outline items."""
    if not isinstance(outline, list):
        return 0
    total = 0
    for item in outline:
        if isinstance(item, list):
            total += _count_outline_items(item)
        else:
            total += 1
    return total


def _dict_has_js(obj: Any) -> bool:
    """Inspect a PDF dictionary/action recursively for JavaScript actions."""
    if obj is None:
        return False
    resolved = obj.get_object() if hasattr(obj, "get_object") else obj
    if not isinstance(resolved, dict):
        return False
    if str(resolved.get("/S", "")) == "/JavaScript" or "/JS" in resolved:
        return True
    for key in ("/Next", "/OpenAction", "/AA", "/A"):
        if key in resolved and _dict_has_js(resolved[key]):
            return True
    return False


def _strip_writer_metadata(writer: PdfWriter, *, remove_annots: bool = False) -> int:
    """Remove /Info, XMP /Metadata, /PieceInfo, and interactive actions from a writer."""
    writer.metadata = None
    for key in _ROOT_SENSITIVE_KEYS:
        if key in writer.root_object:
            del writer.root_object[NameObject(key)]

    annots_removed = 0
    for page in writer.pages:
        if remove_annots and "/Annots" in page:
            raw_annots = page["/Annots"].get_object()
            if isinstance(raw_annots, ArrayObject):
                annots_removed += len(raw_annots)
            else:
                annots_removed += 1
        keys_to_drop = _PAGE_SENSITIVE_KEYS if remove_annots else ("/Metadata", "/PieceInfo", "/AA")
        for pkey in keys_to_drop:
            if pkey in page:
                del page[NameObject(pkey)]
        _strip_resource_metadata(page.get("/Resources"), visited=set())
    return annots_removed


def _strip_resource_metadata(resources: Any, visited: set[int]) -> None:
    """Recursively strip /Metadata and /PieceInfo from XObject resources."""
    if resources is None:
        return
    res_obj = resources.get_object() if hasattr(resources, "get_object") else resources
    if not isinstance(res_obj, DictionaryObject):
        return
    xobjects = res_obj.get("/XObject")
    if xobjects is None:
        return
    xobj_dict = xobjects.get_object()
    if not isinstance(xobj_dict, DictionaryObject):
        return
    for ref in list(xobj_dict.values()):
        obj = ref.get_object() if hasattr(ref, "get_object") else ref
        obj_id = id(obj)
        if obj_id in visited or not isinstance(obj, DictionaryObject):
            continue
        visited.add(obj_id)
        for key in ("/Metadata", "/PieceInfo", "/AA"):
            if key in obj:
                del obj[NameObject(key)]
        if "/Resources" in obj:
            _strip_resource_metadata(obj.get("/Resources"), visited)


def inspect_pdf(path: str | Path) -> PdfSummary:
    """Inspect a PDF file for page geometry, /Info, XMP, annotations, and JS actions."""
    resolved = validate_safe_path(path, must_exist=True)
    enforce_size_limit(resolved, MAX_IN_MEMORY_BYTES)

    reader = PdfReader(str(resolved))
    encrypted = bool(reader.is_encrypted)
    if encrypted:
        try:
            reader.decrypt("")
        except Exception:
            return PdfSummary(
                path=str(resolved),
                page_count=0,
                encrypted=True,
                info={},
                has_xmp_metadata=False,
                page_xmp_pages=[],
                annotations_count=0,
                outlines_count=0,
                has_acroform=False,
                has_javascript_actions=False,
                mediaboxes=[],
                text_preview="",
            )

    info: dict[str, str] = {}
    if reader.metadata:
        for k, v in reader.metadata.items():
            info[str(k)] = str(v)

    has_xmp = bool(
        reader.root_object.get("/Metadata") is not None or reader.xmp_metadata is not None
    )
    page_xmp_pages: list[int] = []
    annotations_count = 0
    mediaboxes: list[list[float]] = []
    preview_chunks: list[str] = []
    has_js = _dict_has_js(reader.root_object)
    names_obj = reader.root_object.get("/Names")
    if names_obj is not None:
        resolved_names = names_obj.get_object()
        if isinstance(resolved_names, dict) and "/JavaScript" in resolved_names:
            has_js = True

    for idx, page in enumerate(reader.pages, start=1):
        if page.get("/Metadata") is not None:
            page_xmp_pages.append(idx)
        raw_annots = page.get("/Annots")
        if raw_annots is not None:
            resolved_annots = raw_annots.get_object()
            if isinstance(resolved_annots, ArrayObject):
                annotations_count += len(resolved_annots)
                for annot in resolved_annots:
                    if _dict_has_js(annot):
                        has_js = True
        if _dict_has_js(page):
            has_js = True
        mediaboxes.append([float(coord) for coord in page.mediabox])
        if len("".join(preview_chunks)) < 500:
            preview_chunks.append(page.extract_text() or "")

    try:
        outlines_count = _count_outline_items(reader.outline)
    except Exception:
        outlines_count = 0

    return PdfSummary(
        path=str(resolved),
        page_count=len(reader.pages),
        encrypted=encrypted,
        info=info,
        has_xmp_metadata=has_xmp,
        page_xmp_pages=page_xmp_pages,
        annotations_count=annotations_count,
        outlines_count=outlines_count,
        has_acroform=("/AcroForm" in reader.root_object),
        has_javascript_actions=has_js,
        mediaboxes=mediaboxes,
        text_preview="\n".join(c for c in preview_chunks if c).strip()[:500],
    )


def merge_pdfs(
    inputs: Sequence[str | Path],
    output: str | Path,
    *,
    ranges: Sequence[str | None] | None = None,
    strip_metadata: bool = False,
) -> dict[str, Any]:
    """Merge PDF files (with optional per-input 1-based page ranges) into a fresh PDF."""
    if not inputs:
        raise ValueError("At least one input PDF path is required for merge.")
    if ranges is not None and len(ranges) != len(inputs):
        raise ValueError("Length of ranges must match number of input PDFs.")

    out_path = validate_safe_path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    writer = PdfWriter()
    pages_written = 0
    for idx, raw_in in enumerate(inputs):
        in_path = validate_safe_path(raw_in, must_exist=True)
        enforce_size_limit(in_path, MAX_IN_MEMORY_BYTES)
        reader = PdfReader(str(in_path))
        spec = ranges[idx] if ranges is not None else None
        selected = (
            _parse_page_ranges(spec, len(reader.pages))
            if spec is not None
            else list(range(len(reader.pages)))
        )
        for page_idx in selected:
            writer.add_page(reader.pages[page_idx])
            pages_written += 1

    if strip_metadata:
        _strip_writer_metadata(writer, remove_annots=False)

    with out_path.open("wb") as fh:
        writer.write(fh)

    return {
        "output_path": str(out_path),
        "inputs_count": len(inputs),
        "pages_written": pages_written,
        "strip_metadata": strip_metadata,
        "sha256": sha256_file(out_path),
    }


def split_pdf(
    input_path: str | Path,
    output_dir: str | Path,
    *,
    pages_per_chunk: int = 1,
    ranges: str | Sequence[str] | None = None,
) -> dict[str, Any]:
    """Split a PDF into chunk files by page count or explicit range specs."""
    if pages_per_chunk < 1:
        raise ValueError("pages_per_chunk must be >= 1.")

    in_path = validate_safe_path(input_path, must_exist=True)
    enforce_size_limit(in_path, MAX_IN_MEMORY_BYTES)
    out_dir = validate_safe_path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    reader = PdfReader(str(in_path))
    total = len(reader.pages)

    chunk_lists: list[list[int]] = []
    if ranges is None:
        all_indices = list(range(total))
        for start in range(0, len(all_indices), pages_per_chunk):
            chunk_lists.append(all_indices[start : start + pages_per_chunk])
    elif isinstance(ranges, str):
        selected = _parse_page_ranges(ranges, total)
        for start in range(0, len(selected), pages_per_chunk):
            chunk_lists.append(selected[start : start + pages_per_chunk])
    else:
        for spec in ranges:
            chunk_lists.append(_parse_page_ranges(spec, total))

    chunks_meta: list[dict[str, Any]] = []
    files_created: list[str] = []
    for part_idx, page_indices in enumerate(chunk_lists, start=1):
        writer = PdfWriter()
        for page_idx in page_indices:
            writer.add_page(reader.pages[page_idx])
        part_path = out_dir / f"{in_path.stem}_part_{part_idx:03d}.pdf"
        with part_path.open("wb") as fh:
            writer.write(fh)
        files_created.append(str(part_path))
        chunks_meta.append(
            {
                "path": str(part_path),
                "pages": [p + 1 for p in page_indices],
                "page_count": len(page_indices),
                "sha256": sha256_file(part_path),
            }
        )

    return {
        "input_path": str(in_path),
        "output_dir": str(out_dir),
        "chunks": chunks_meta,
        "files_created": files_created,
    }


@dataclass(slots=True)
class _TextFrag:
    x: float
    y: float
    text: str
    font_size: float


def _build_font_map(resources_obj: Any) -> dict[str, Font]:
    """Build a mapping of ``/F1`` resource names to ``pypdf`` Font objects."""
    fonts: dict[str, Font] = {}
    if resources_obj is None:
        return fonts
    res_dict = resources_obj.get_object() if hasattr(resources_obj, "get_object") else resources_obj
    if not isinstance(res_dict, DictionaryObject):
        return fonts
    font_res = res_dict.get("/Font")
    if font_res is None:
        return fonts
    font_dict = font_res.get_object()
    if not isinstance(font_dict, DictionaryObject):
        return fonts
    for fname, fref in font_dict.items():
        try:
            fobj = fref.get_object()
            if isinstance(fobj, DictionaryObject):
                fonts[str(fname)] = Font.from_font_resource(fobj)
        except Exception as exc:
            _logger.debug("Skipping unreadable font resource %s: %s", fname, exc)
    return fonts


def _decode_pdf_operand(operand: Any, font: Font | None) -> str:
    """Decode a PDF string operand using the active font CMap/encoding if available."""
    if font is not None:
        try:
            decoded = font.decode(operand)
            if isinstance(decoded, str):
                return decoded
        except Exception as exc:
            _logger.debug("Font decode fallback used: %s", exc)
    if isinstance(operand, str):
        return str(operand)
    if isinstance(operand, bytes):
        return operand.decode("latin-1", errors="replace")
    return str(operand)


def _extract_page_fragments(page: PageObject) -> list[_TextFrag]:
    """Capture text fragments with rendered (x, y) coordinates via pypdf visitor hooks."""
    frags: list[_TextFrag] = []
    visitor_fallback: list[_TextFrag] = []

    res_stack: list[tuple[Any, dict[str, Font]]] = [
        (page.get("/Resources"), _build_font_map(page.get("/Resources")))
    ]
    current_font: list[Font | None] = [None]
    current_font_size: list[float] = [12.0]

    def _on_visitor_text(
        text: Any, cm: Any, tm: Any, _font_dict: Any, font_size: Any
    ) -> None:
        cleaned = str(text or "").strip()
        if not cleaned:
            return
        m = mult(list(tm), list(cm))
        visitor_fallback.append(
            _TextFrag(
                x=float(m[4]),
                y=float(m[5]),
                text=cleaned,
                font_size=max(4.0, abs(float(font_size or 12.0))),
            )
        )

    def _on_before(operator: Any, operands: Any, cm: Any, tm: Any) -> None:
        if operator == b"Tf" and len(operands) >= 2:
            fname = str(operands[0])
            current_font[0] = res_stack[-1][1].get(fname)
            try:
                current_font_size[0] = max(4.0, abs(float(operands[1])))
            except (TypeError, ValueError):
                current_font_size[0] = 12.0
        elif operator == b"Do" and operands:
            xobj_name = str(operands[0])
            cur_res = res_stack[-1][0]
            pushed = False
            if cur_res is not None:
                res_obj = cur_res.get_object() if hasattr(cur_res, "get_object") else cur_res
                if isinstance(res_obj, DictionaryObject) and "/XObject" in res_obj:
                    xdict = res_obj["/XObject"].get_object()
                    if isinstance(xdict, DictionaryObject) and xobj_name in xdict:
                        xobj = xdict[xobj_name].get_object()
                        if (
                            isinstance(xobj, DictionaryObject)
                            and xobj.get("/Resources") is not None
                        ):
                            sub_res = xobj.get("/Resources")
                            res_stack.append((sub_res, _build_font_map(sub_res)))
                            pushed = True
            if not pushed:
                res_stack.append(res_stack[-1])
        elif operator == b"Tj" and operands:
            decoded = _decode_pdf_operand(operands[0], current_font[0]).strip()
            if decoded:
                m = mult(list(tm), list(cm))
                eff = max(4.0, current_font_size[0] * max(abs(float(m[0])), abs(float(m[3])), 1.0))
                frags.append(_TextFrag(x=float(m[4]), y=float(m[5]), text=decoded, font_size=eff))
        elif operator == b"TJ" and operands and isinstance(operands[0], ArrayObject):
            m = mult(list(tm), list(cm))
            eff = max(4.0, current_font_size[0] * max(abs(float(m[0])), abs(float(m[3])), 1.0))
            base_x = float(m[4])
            base_y = float(m[5])
            dx = 0.0
            buf: list[str] = []
            seg_start_x = base_x
            for item in operands[0]:
                if isinstance(item, (int, float)):
                    delta = -float(item) / 1000.0 * eff
                    dx += delta
                    if float(item) < -800.0 and buf:
                        piece = "".join(buf).strip()
                        if piece:
                            frags.append(
                                _TextFrag(x=seg_start_x, y=base_y, text=piece, font_size=eff)
                            )
                        buf.clear()
                        seg_start_x = base_x + dx
                    elif float(item) < -220.0 and buf and not buf[-1].endswith(" "):
                        buf.append(" ")
                elif not isinstance(item, NameObject):
                    part = _decode_pdf_operand(item, current_font[0])
                    if not buf:
                        seg_start_x = base_x + dx
                    buf.append(part)
                    dx += len(part) * eff * 0.5
            tail = "".join(buf).strip()
            if tail:
                frags.append(_TextFrag(x=seg_start_x, y=base_y, text=tail, font_size=eff))

    def _on_after(operator: Any, _operands: Any, _cm: Any, _tm: Any) -> None:
        if operator == b"Do" and len(res_stack) > 1:
            res_stack.pop()

    page.extract_text(
        visitor_text=_on_visitor_text,
        visitor_operand_before=_on_before,
        visitor_operand_after=_on_after,
    )
    return frags if frags else visitor_fallback


def _cluster_page_tables(frags: list[_TextFrag], page_num: int) -> list[TableData]:
    """Cluster text fragments into y-rows and x-columns to reconstruct tables."""
    if not frags:
        return []

    sorted_frags = sorted(frags, key=lambda f: (-f.y, f.x))
    rows_raw: list[list[_TextFrag]] = []
    row_ys: list[float] = []
    for frag in sorted_frags:
        tol = max(3.5, 0.45 * frag.font_size)
        if rows_raw and abs(frag.y - row_ys[-1]) <= tol:
            rows_raw[-1].append(frag)
        else:
            rows_raw.append([frag])
            row_ys.append(frag.y)

    # Merge fragments within the same row that are horizontally adjacent (same cell)
    row_cells: list[tuple[float, list[tuple[float, str, float]]]] = []
    for r_y, row in zip(row_ys, rows_raw, strict=True):
        ordered = sorted(row, key=lambda f: f.x)
        merged: list[tuple[float, str, float]] = []
        for frag in ordered:
            est_w = max(4.0, len(frag.text) * frag.font_size * 0.5)
            if merged:
                prev_x, prev_txt, prev_end = merged[-1]
                gap = frag.x - prev_end
                if gap <= max(10.0, 0.85 * frag.font_size):
                    combined_txt = f"{prev_txt} {frag.text}".strip()
                    merged[-1] = (prev_x, combined_txt, max(prev_end, frag.x + est_w))
                    continue
            merged.append((frag.x, frag.text, frag.x + est_w))
        row_cells.append((r_y, merged))

    # Group contiguous multi-cell rows (>= 2 cells) into candidate table blocks
    blocks: list[list[list[tuple[float, str]]]] = []
    current_block: list[list[tuple[float, str]]] = []
    prev_y: float | None = None
    for r_y, cells in row_cells:
        if len(cells) >= 2:
            if current_block and prev_y is not None and abs(prev_y - r_y) > 48.0:
                blocks.append(current_block)
                current_block = []
            current_block.append([(c[0], c[1]) for c in cells])
            prev_y = r_y
        else:
            if current_block:
                blocks.append(current_block)
                current_block = []
            prev_y = None
    if current_block:
        blocks.append(current_block)

    tables: list[TableData] = []
    for block in blocks:
        if len(block) < 2:
            continue
        all_xs = sorted(x for row in block for x, _ in row)
        col_anchors: list[float] = []
        for x in all_xs:
            if not col_anchors or abs(x - col_anchors[-1]) > 14.0:
                col_anchors.append(x)
            else:
                col_anchors[-1] = (col_anchors[-1] + x) / 2.0
        if len(col_anchors) < 2:
            continue

        grid: list[list[str]] = []
        for block_row in block:
            cells_out = [""] * len(col_anchors)
            for x, text in block_row:
                col_idx = min(range(len(col_anchors)), key=lambda i: abs(col_anchors[i] - x))
                existing = cells_out[col_idx]
                cells_out[col_idx] = f"{existing} {text}".strip() if existing else text
            grid.append(cells_out)

        tables.append(
            TableData(
                name=f"page_{page_num}_table_{len(tables) + 1}",
                headers=grid[0],
                rows=grid[1:],
            )
        )
    return tables


def extract_pdf_tables(
    input_path: str | Path,
    *,
    pages: str | Sequence[int] | None = None,
) -> TableExtractionResult:
    """Extract coordinate-aligned tables from PDF pages using pypdf visitor coordinates."""
    in_path = validate_safe_path(input_path, must_exist=True)
    enforce_size_limit(in_path, MAX_IN_MEMORY_BYTES)

    reader = PdfReader(str(in_path))
    total = len(reader.pages)
    if pages is None:
        target_indices = list(range(total))
    elif isinstance(pages, str):
        target_indices = _parse_page_ranges(pages, total)
    else:
        target_indices = []
        for p in pages:
            if p < 1 or p > total:
                raise ValueError(f"Page number {p} out of bounds for {total} pages.")
            target_indices.append(p - 1)

    extracted_tables: list[dict[str, Any]] = []
    pages_scanned: list[int] = []
    for idx in target_indices:
        page_num = idx + 1
        pages_scanned.append(page_num)
        frags = _extract_page_fragments(reader.pages[idx])
        for tbl in _cluster_page_tables(frags, page_num):
            extracted_tables.append(tbl.to_dict())

    return TableExtractionResult(
        source_path=str(in_path),
        pages_scanned=pages_scanned,
        table_count=len(extracted_tables),
        tables=extracted_tables,
    )


def _mult_matrix(m: list[float], n: list[float]) -> list[float]:
    """Multiply two 6-element PDF affine matrices."""
    return [
        m[0] * n[0] + m[1] * n[2],
        m[0] * n[1] + m[1] * n[3],
        m[2] * n[0] + m[3] * n[2],
        m[2] * n[1] + m[3] * n[3],
        m[4] * n[0] + m[5] * n[2] + n[4],
        m[4] * n[1] + m[5] * n[3] + n[5],
    ]


def _compile_redaction_patterns(
    terms: Sequence[str], regexes: Sequence[str]
) -> list[re.Pattern[str]]:
    """Compile literal terms and regex strings into verified regex patterns."""
    patterns: list[re.Pattern[str]] = []
    for term in terms:
        if term:
            patterns.append(re.compile(re.escape(term)))
    for pat in regexes:
        if pat:
            patterns.append(re.compile(pat))
    if not patterns:
        raise ValueError("At least one non-empty redaction term or regex pattern is required.")
    return patterns


def _find_match_spans(text: str, patterns: Sequence[re.Pattern[str]]) -> list[tuple[int, int]]:
    """Return merged sorted [start, end) match spans across all redaction patterns."""
    spans: list[tuple[int, int]] = []
    for pat in patterns:
        for match in pat.finditer(text):
            if match.start() < match.end():
                spans.append((match.start(), match.end()))
    if not spans:
        return []
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _subtract_spans(text: str, spans: list[tuple[int, int]]) -> str:
    """Remove matched character spans from text."""
    if not spans:
        return text
    out: list[str] = []
    cursor = 0
    for start, end in spans:
        if cursor < start:
            out.append(text[cursor:start])
        cursor = max(cursor, end)
    if cursor < len(text):
        out.append(text[cursor:])
    return "".join(out)


def _serialize_operations(ops: list[tuple[Any, bytes]]) -> bytes:
    """Serialize ContentStream operations list back into PDF content stream bytes."""
    buf = io.BytesIO()
    for operands, operator in ops:
        if operator == b"INLINE IMAGE":
            buf.write(b"BI")
            dict_bytes = io.BytesIO()
            operands["settings"].write_to_stream(dict_bytes)
            buf.write(dict_bytes.getvalue()[2:-2])
            buf.write(b"ID ")
            buf.write(operands["data"])
            buf.write(b"EI\n")
            continue
        for op in operands:
            op.write_to_stream(buf)
            buf.write(b" ")
        buf.write(operator)
        buf.write(b"\n")
    return buf.getvalue()


def _redact_stream_operations(
    stream_obj: Any,
    resources_obj: Any,
    writer: PdfWriter,
    patterns: Sequence[re.Pattern[str]],
) -> tuple[bytes, int, bool]:
    """Parse, excise matched text, and emit occlusion boxes for a content/Form stream."""
    cs = ContentStream(stream_obj, writer)
    ops = list(cs.operations)
    font_map = _build_font_map(resources_obj)

    cm_stack: list[list[float]] = []
    cm_matrix: list[float] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    tm_matrix: list[float] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    tlm_matrix: list[float] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    text_leading = 0.0
    font_size = 12.0
    active_font: Font | None = None

    new_ops: list[tuple[Any, bytes]] = []
    boxes: list[tuple[float, float, float, float]] = []
    matches_count = 0
    modified = False

    for operands, operator in ops:
        if operator == b"q":
            cm_stack.append(cm_matrix.copy())
            new_ops.append((operands, operator))
        elif operator == b"Q":
            if cm_stack:
                cm_matrix = cm_stack.pop()
            new_ops.append((operands, operator))
        elif operator == b"cm" and len(operands) >= 6:
            mat = [float(operands[i]) for i in range(6)]
            cm_matrix = _mult_matrix(mat, cm_matrix)
            new_ops.append((operands, operator))
        elif operator == b"BT":
            tm_matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
            tlm_matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
            new_ops.append((operands, operator))
        elif operator == b"Tm" and len(operands) >= 6:
            tm_matrix = [float(operands[i]) for i in range(6)]
            tlm_matrix = tm_matrix.copy()
            new_ops.append((operands, operator))
        elif operator == b"Td" and len(operands) >= 2:
            shift = [1.0, 0.0, 0.0, 1.0, float(operands[0]), float(operands[1])]
            tlm_matrix = _mult_matrix(shift, tlm_matrix)
            tm_matrix = tlm_matrix.copy()
            new_ops.append((operands, operator))
        elif operator == b"TD" and len(operands) >= 2:
            text_leading = -float(operands[1])
            shift = [1.0, 0.0, 0.0, 1.0, float(operands[0]), float(operands[1])]
            tlm_matrix = _mult_matrix(shift, tlm_matrix)
            tm_matrix = tlm_matrix.copy()
            new_ops.append((operands, operator))
        elif operator == b"T*":
            tlm_matrix = _mult_matrix([1.0, 0.0, 0.0, 1.0, 0.0, -text_leading], tlm_matrix)
            tm_matrix = tlm_matrix.copy()
            new_ops.append((operands, operator))
        elif operator == b"TL" and operands:
            text_leading = float(operands[0])
            new_ops.append((operands, operator))
        elif operator == b"Tf" and len(operands) >= 2:
            active_font = font_map.get(str(operands[0]))
            try:
                font_size = max(4.0, abs(float(operands[1])))
            except (TypeError, ValueError):
                font_size = 12.0
            new_ops.append((operands, operator))
        elif operator in (b"Tj", b"'", b'"') and operands:
            if operator == b"'":
                tlm_matrix = _mult_matrix([1.0, 0.0, 0.0, 1.0, 0.0, -text_leading], tlm_matrix)
                tm_matrix = tlm_matrix.copy()
                str_operand = operands[0]
            elif operator == b'"' and len(operands) >= 3:
                tlm_matrix = _mult_matrix([1.0, 0.0, 0.0, 1.0, 0.0, -text_leading], tlm_matrix)
                tm_matrix = tlm_matrix.copy()
                str_operand = operands[2]
            else:
                str_operand = operands[0]

            decoded = _decode_pdf_operand(str_operand, active_font)
            spans = _find_match_spans(decoded, patterns)
            m = _mult_matrix(tm_matrix, cm_matrix)
            eff = max(4.0, font_size * max(math.hypot(m[0], m[1]), math.hypot(m[2], m[3]), 1.0))

            if spans:
                modified = True
                matches_count += len(spans)
                for s_start, s_end in spans:
                    bx = float(m[4]) + s_start * eff * 0.5
                    by = float(m[5]) - 0.25 * eff
                    bw = max(8.0, (s_end - s_start) * eff * 0.55)
                    bh = max(8.0, eff * 1.15)
                    boxes.append((bx, by, bw, bh))

                remaining = _subtract_spans(decoded, spans)
                if remaining and not _find_match_spans(remaining, patterns):
                    if operator == b"'":
                        new_ops.append(([], b"T*"))
                        new_ops.append(([TextStringObject(remaining)], b"Tj"))
                    elif operator == b'"' and len(operands) >= 3:
                        new_ops.append(([operands[0]], b"Tw"))
                        new_ops.append(([operands[1]], b"Tc"))
                        new_ops.append(([], b"T*"))
                        new_ops.append(([TextStringObject(remaining)], b"Tj"))
                    else:
                        new_ops.append(([TextStringObject(remaining)], b"Tj"))
                else:
                    if operator in (b"'", b'"'):
                        new_ops.append(([], b"T*"))
            else:
                new_ops.append((operands, operator))

            advance = len(decoded) * font_size * 0.5
            tm_matrix = _mult_matrix([1.0, 0.0, 0.0, 1.0, advance, 0.0], tm_matrix)

        elif operator == b"TJ" and operands and isinstance(operands[0], ArrayObject):
            segments: list[tuple[int, str, int, int]] = []
            combined_parts: list[str] = []
            cursor = 0
            for idx, item in enumerate(operands[0]):
                if isinstance(item, (int, float)) or isinstance(item, NameObject):
                    continue
                seg_text = _decode_pdf_operand(item, active_font)
                segments.append((idx, seg_text, cursor, cursor + len(seg_text)))
                combined_parts.append(seg_text)
                cursor += len(seg_text)
            combined = "".join(combined_parts)
            spans = _find_match_spans(combined, patterns)
            m = _mult_matrix(tm_matrix, cm_matrix)
            eff = max(4.0, font_size * max(math.hypot(m[0], m[1]), math.hypot(m[2], m[3]), 1.0))

            if spans:
                modified = True
                matches_count += len(spans)
                for s_start, s_end in spans:
                    bx = float(m[4]) + s_start * eff * 0.5
                    by = float(m[5]) - 0.25 * eff
                    bw = max(8.0, (s_end - s_start) * eff * 0.55)
                    bh = max(8.0, eff * 1.15)
                    boxes.append((bx, by, bw, bh))

                seg_lookup = {
                    seg_idx: (s_txt, s_start, s_end)
                    for seg_idx, s_txt, s_start, s_end in segments
                }
                new_arr = ArrayObject()
                for idx, item in enumerate(operands[0]):
                    if idx in seg_lookup:
                        s_txt, s_start, s_end = seg_lookup[idx]
                        local_spans = [
                            (max(0, ms - s_start), min(len(s_txt), me - s_start))
                            for ms, me in spans
                            if ms < s_end and me > s_start
                        ]
                        rem = _subtract_spans(s_txt, local_spans)
                        if rem and not _find_match_spans(rem, patterns):
                            new_arr.append(TextStringObject(rem))
                    elif isinstance(item, (int, float)):
                        new_arr.append(item)
                if any(not isinstance(it, (int, float)) for it in new_arr):
                    new_ops.append(([new_arr], b"TJ"))
            else:
                new_ops.append((operands, operator))

            total_dx = len(combined) * font_size * 0.5
            for item in operands[0]:
                if isinstance(item, (int, float)):
                    total_dx -= float(item) / 1000.0 * font_size
            tm_matrix = _mult_matrix([1.0, 0.0, 0.0, 1.0, total_dx, 0.0], tm_matrix)
        else:
            new_ops.append((operands, operator))

    if boxes:
        new_ops.append(([], b"q"))
        new_ops.append(([NumberObject(0), NumberObject(0), NumberObject(0)], b"rg"))
        for bx, by, bw, bh in boxes:
            new_ops.append(
                (
                    [
                        FloatObject(round(bx, 2)),
                        FloatObject(round(by, 2)),
                        FloatObject(round(bw, 2)),
                        FloatObject(round(bh, 2)),
                    ],
                    b"re",
                )
            )
            new_ops.append(([], b"f"))
        new_ops.append(([], b"Q"))

    return _serialize_operations(new_ops), matches_count, modified


def _redact_xobjects_recursive(
    resources_obj: Any,
    writer: PdfWriter,
    patterns: Sequence[re.Pattern[str]],
    visited_forms: set[int],
) -> tuple[int, int]:
    """Recursively scan and redact /XObject (/Subtype == /Form) streams."""
    if resources_obj is None:
        return 0, 0
    res_dict = resources_obj.get_object() if hasattr(resources_obj, "get_object") else resources_obj
    if not isinstance(res_dict, DictionaryObject) or "/XObject" not in res_dict:
        return 0, 0
    xobj_dict = res_dict["/XObject"].get_object()
    if not isinstance(xobj_dict, DictionaryObject):
        return 0, 0

    forms_scanned = 0
    matches_total = 0
    for key in list(xobj_dict.keys()):
        ref = xobj_dict[key]
        obj = ref.get_object() if hasattr(ref, "get_object") else ref
        if obj is None:
            continue
        iref = getattr(obj, "indirect_reference", None)
        obj_id = iref.idnum if iref is not None else id(obj)
        if obj_id in visited_forms:
            continue
        visited_forms.add(obj_id)

        if not isinstance(obj, DictionaryObject):
            continue
        for drop_key in ("/Metadata", "/PieceInfo", "/AA"):
            if drop_key in obj:
                del obj[NameObject(drop_key)]

        if str(obj.get("/Subtype", "")) == "/Form":
            forms_scanned += 1
            sub_res = obj.get("/Resources")
            sub_scanned, sub_matches = _redact_xobjects_recursive(
                sub_res, writer, patterns, visited_forms
            )
            forms_scanned += sub_scanned
            matches_total += sub_matches

            new_bytes, stream_matches, modified = _redact_stream_operations(
                obj, sub_res, writer, patterns
            )
            matches_total += stream_matches
            if modified:
                replacement = DecodedStreamObject()
                for k, v in obj.items():
                    if str(k) not in _SAFE_FORM_SKIP_KEYS:
                        replacement[NameObject(str(k))] = v
                replacement.set_data(new_bytes)
                encoded = replacement.flate_encode()
                if iref is not None:
                    writer._replace_object(iref, encoded)
                else:
                    xobj_dict[key] = writer._add_object(encoded)
    return forms_scanned, matches_total


def _scan_xobjects_for_leaks(
    resources_obj: Any,
    patterns: Sequence[re.Pattern[str]],
    visited: set[int],
    page_num: int,
    leaks: list[str],
) -> None:
    """Inspect nested Form XObjects for residual redacted strings or metadata."""
    if resources_obj is None:
        return
    res_dict = resources_obj.get_object() if hasattr(resources_obj, "get_object") else resources_obj
    if not isinstance(res_dict, DictionaryObject) or "/XObject" not in res_dict:
        return
    xobj_dict = res_dict["/XObject"].get_object()
    if not isinstance(xobj_dict, DictionaryObject):
        return
    for name, ref in xobj_dict.items():
        obj = ref.get_object() if hasattr(ref, "get_object") else ref
        if obj is None:
            continue
        iref = getattr(obj, "indirect_reference", None)
        obj_id = iref.idnum if iref is not None else id(obj)
        if obj_id in visited:
            continue
        visited.add(obj_id)
        if not isinstance(obj, DictionaryObject):
            continue
        if "/Metadata" in obj or "/PieceInfo" in obj:
            leaks.append(f"page {page_num} XObject {name} retained metadata")
        if str(obj.get("/Subtype", "")) == "/Form":
            if "/Resources" in obj:
                _scan_xobjects_for_leaks(obj.get("/Resources"), patterns, visited, page_num, leaks)
            raw_text = ""
            if isinstance(obj, StreamObject):
                try:
                    raw_text = obj.get_data().decode("latin-1", errors="replace")
                except Exception as exc:
                    _logger.debug("Unable to decode XObject stream %s: %s", name, exc)
            for pat in patterns:
                if pat.search(raw_text):
                    leaks.append(f"page {page_num} Form XObject {name} matched {pat.pattern!r}")


def _find_residual_matches(
    pdf_path: Path, patterns: Sequence[re.Pattern[str]]
) -> list[str]:
    """Reload output PDF and fail-closed verify zero matched text or metadata remains."""
    leaks: list[str] = []
    reader = PdfReader(str(pdf_path))
    if reader.metadata is not None or "/Info" in reader.trailer:
        leaks.append("trailer /Info metadata still present")
    if reader.xmp_metadata is not None or "/Metadata" in reader.root_object:
        leaks.append("root XMP /Metadata still present")
    for key in _ROOT_SENSITIVE_KEYS:
        if key in reader.root_object:
            leaks.append(f"root catalog key {key} still present")

    visited_xobjs: set[int] = set()
    for page_num, page in enumerate(reader.pages, start=1):
        for pkey in _PAGE_SENSITIVE_KEYS:
            if pkey in page:
                leaks.append(f"page {page_num} retained {pkey}")

        extracted = page.extract_text() or ""
        for pat in patterns:
            if pat.search(extracted):
                leaks.append(f"page {page_num} extracted text matched {pat.pattern!r}")

        contents = page.get_contents()
        if contents is not None:
            try:
                stream_text = contents.get_data().decode("latin-1", errors="replace")
            except Exception:
                stream_text = ""
            for pat in patterns:
                if pat.search(stream_text):
                    leaks.append(f"page {page_num} content stream matched {pat.pattern!r}")

        _scan_xobjects_for_leaks(
            page.get("/Resources"), patterns, visited_xobjs, page_num, leaks
        )
    return leaks


def redact_pdf(
    input_path: str | Path,
    output_path: str | Path,
    *,
    terms: Sequence[str] = (),
    regexes: Sequence[str] = (),
) -> RedactionReport:
    """Irreversibly redact text operators, Form XObjects, annotations, and metadata."""
    patterns = _compile_redaction_patterns(terms, regexes)
    in_path = validate_safe_path(input_path, must_exist=True)
    enforce_size_limit(in_path, MAX_IN_MEMORY_BYTES)
    out_path = validate_safe_path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    reader = PdfReader(str(in_path))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)

    annots_removed = _strip_writer_metadata(writer, remove_annots=True)

    matches_total = 0
    xobjects_scanned = 0
    visited_forms: set[int] = set()
    for page in writer.pages:
        res = page.get("/Resources")
        scanned, x_matches = _redact_xobjects_recursive(res, writer, patterns, visited_forms)
        xobjects_scanned += scanned
        matches_total += x_matches

        contents = page.get_contents()
        if contents is not None:
            new_bytes, page_matches, modified = _redact_stream_operations(
                contents, res, writer, patterns
            )
            matches_total += page_matches
            if modified:
                out_stream = DecodedStreamObject()
                out_stream.set_data(new_bytes)
                page.replace_contents(out_stream.flate_encode())

    with out_path.open("wb") as fh:
        writer.write(fh)

    leaks = _find_residual_matches(out_path, patterns)
    if leaks:
        out_path.unlink(missing_ok=True)
        raise RedactionError(f"Fail-closed redaction verification failed: {'; '.join(leaks)}")

    return RedactionReport(
        source_path=str(in_path),
        output_path=str(out_path),
        pages_processed=len(writer.pages),
        matches_redacted=matches_total,
        xobjects_scanned=xobjects_scanned,
        annotations_removed=annots_removed,
        metadata_stripped=True,
        verified_clean=True,
        sha256=sha256_file(out_path),
    )


def _scrub_pdf_metadata(in_path: Path, out_path: Path) -> ScrubReport:
    """Remove /Info, XMP /Metadata, and /PieceInfo from a PDF and verify on reload."""
    reader = PdfReader(str(in_path))
    removed_items: list[str] = []
    if reader.metadata:
        removed_items.extend(f"Info:{k}" for k in reader.metadata.keys())
    if reader.root_object.get("/Metadata") is not None or reader.xmp_metadata is not None:
        removed_items.append("Root:XMP")
    if "/PieceInfo" in reader.root_object:
        removed_items.append("Root:PieceInfo")
    for idx, page in enumerate(reader.pages, start=1):
        if "/Metadata" in page:
            removed_items.append(f"Page{idx}:XMP")
        if "/PieceInfo" in page:
            removed_items.append(f"Page{idx}:PieceInfo")

    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    _strip_writer_metadata(writer, remove_annots=False)

    with out_path.open("wb") as fh:
        writer.write(fh)

    check_reader = PdfReader(str(out_path))
    residual: list[str] = []
    if check_reader.metadata is not None or "/Info" in check_reader.trailer:
        residual.append("/Info")
    if check_reader.xmp_metadata is not None or "/Metadata" in check_reader.root_object:
        residual.append("Root:/Metadata")
    for idx, page in enumerate(check_reader.pages, start=1):
        if "/Metadata" in page or "/PieceInfo" in page:
            residual.append(f"Page{idx}:metadata")
    if residual:
        out_path.unlink(missing_ok=True)
        raise RedactionError(f"PDF scrub verification failed: {', '.join(residual)} remained.")

    return ScrubReport(
        source_path=str(in_path),
        output_path=str(out_path),
        media_type="pdf",
        removed_items=removed_items,
        orientation_applied=False,
        verified_clean=True,
        sha256=sha256_file(out_path),
    )


def _scrub_image_metadata(in_path: Path, out_path: Path) -> ScrubReport:
    """Transpose EXIF orientation, rebuild pixel-only image, and verify clean metadata."""
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    removed_items: list[str] = []
    orientation_applied = False

    try:
        with Image.open(in_path) as img:
            if img.width * img.height > MAX_IMAGE_PIXELS:
                raise SizeLimitError(
                    f"Image dimensions ({img.width}x{img.height}) exceed {MAX_IMAGE_PIXELS} pixels."
                )
            exif = img.getexif()
            if exif:
                if exif.get(0x0112, 1) != 1:
                    orientation_applied = True
                removed_items.extend(f"EXIF:{tag_id}" for tag_id in exif.keys())
            for k in img.info:
                if str(k).lower() not in _BENIGN_IMAGE_INFO_KEYS:
                    removed_items.append(f"Info:{k}")
            png_text = getattr(img, "text", None)
            if isinstance(png_text, dict):
                for tk in png_text:
                    entry = f"PNGText:{tk}"
                    if entry not in removed_items:
                        removed_items.append(entry)

            transposed = ImageOps.exif_transpose(img)
            ext = out_path.suffix.lower()
            if transposed.mode == "P":
                transposed = transposed.convert(
                    "RGBA" if "transparency" in transposed.info else "RGB"
                )
            if ext in {".jpg", ".jpeg"} and transposed.mode not in {"RGB", "L", "CMYK"}:
                transposed = transposed.convert("RGB")

            clean = Image.frombytes(transposed.mode, transposed.size, transposed.tobytes())
            clean.save(out_path)
    except Image.DecompressionBombError as exc:
        raise SizeLimitError(f"Image exceeds safe pixel cap ({MAX_IMAGE_PIXELS}): {exc}") from exc

    with Image.open(out_path) as reloaded:
        leftover_exif = dict(reloaded.getexif())
        leftover_text = getattr(reloaded, "text", {})
        leftover_info = [
            k for k in reloaded.info if str(k).lower() not in _BENIGN_IMAGE_INFO_KEYS
        ]
    if leftover_exif or leftover_text or leftover_info:
        out_path.unlink(missing_ok=True)
        raise RedactionError(
            f"Image scrub verification failed: exif={leftover_exif}, info={leftover_info}"
        )

    return ScrubReport(
        source_path=str(in_path),
        output_path=str(out_path),
        media_type="image",
        removed_items=removed_items,
        orientation_applied=orientation_applied,
        verified_clean=True,
        sha256=sha256_file(out_path),
    )


def scrub_metadata(input_path: str | Path, output_path: str | Path) -> ScrubReport:
    """Strip embedded metadata from a PDF or raster image with clean-reload verification."""
    in_path = validate_safe_path(input_path, must_exist=True)
    enforce_size_limit(in_path, MAX_IN_MEMORY_BYTES)
    out_path = validate_safe_path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    ext = in_path.suffix.lower()
    if ext == ".pdf":
        return _scrub_pdf_metadata(in_path, out_path)
    if ext in _IMAGE_EXTENSIONS:
        return _scrub_image_metadata(in_path, out_path)
    raise ValueError(f"Unsupported file extension for metadata scrub: {in_path.suffix!r}")
