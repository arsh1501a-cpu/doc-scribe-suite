# doc-scribe-suite

**DocScribe Suite** — Local-first, deterministic multi-format document, Markdown, HTML, CSV, XLSX, SQLite, and PDF workbench with a responsive browser UI, JSON-scriptable CLI, and optional Colab/Kaggle/ZeroGPU cloud OCR companions.

## Features

- **Bidirectional Markup Engine (`md` <-> `html`):** CommonMark + GFM table rendering via `markdown-it-py` with strict HTML5 allowlist sanitization (blocks `script`, `style`, `svg`, `iframe`, `on*` event handlers, and `javascript:`/`vbscript:`/`data:` URLs) plus clean HTML-to-Markdown conversion.
- **Structured Tabular & Database Engine (`csv` <-> `xlsx` <-> `md` <-> `html` <-> `sqlite`):**
  - Streaming `.xlsx` read/write (`openpyxl`) protected by ZIP-bomb uncompressed-size and ratio limits.
  - SQLite multi-table export/import enforcing strict `^[A-Za-z_][A-Za-z0-9_]*$` identifier validation, `sqlite_*` protection, `PRAGMA trusted_schema = OFF`, `PRAGMA query_only = ON`, and parameterized `?` queries.
- **Deterministic PDF & Privacy Tools:**
  - **Inspect:** Page counts, bounding boxes, `/Info` keys, root/page XMP detection, annotations, outlines, AcroForm, and JavaScript action checks.
  - **Merge & Split:** Range-filtered merging (`1-3,5`) with optional metadata stripping and chunk/range/per-page splitting.
  - **Coordinate Table Extractor:** Text transformation matrix (`tm`/`cm`) row/column clustering exporting directly to CSV, XLSX, Markdown, HTML, or SQLite.
  - **Irreversible PDF Redaction (`pdf redact`):** Rewrites page `ContentStream` and nested `/XObject` (`/Subtype /Form`) text operators (`Tj`, `TJ`, `'`, `"`), paints solid black occlusion rectangles, strips `/Annots`, `/Outlines`, `/Info`, XMP `/Metadata`, `/StructTreeRoot`, `/AcroForm`, `/Names`, `/OpenAction`, `/AA`, and `/PieceInfo`, and performs **fail-closed reload verification** to guarantee zero redacted matches remain in text, streams, or metadata.
  - **Metadata Scrubber (`scrub`):** Strips PDF metadata/XMP/PieceInfo or applies `ImageOps.exif_transpose()` before pixel-only image reconstruction (`.png`, `.jpg`, `.jpeg`, `.webp`, `.tiff`) and verifies clean reload.
- **Responsive Local Web Workbench (`docscribe serve`):** Dual-pane offline-capable TypeScript/HTML5 workbench (`1280x800` desktop & `390x844` mobile) with live local HTTP server mode (`127.0.0.1:8765`, 32 MB request limit).
- **Optional Cloud Companions (`cloud/`):** Google Colab / Kaggle batch OCR notebook (`cloud/colab_kaggle_runner.ipynb`) and optional Hugging Face ZeroGPU Gradio UI (`cloud/gradio_app.py`) kept isolated from local CPU dependencies.

## Quickstart

### Install Locally (CPU-Only, `<= 768 MB` RAM Budget)

```bash
python -m pip install -r requirements.txt
python -m pip install -e . --no-deps
```

### CLI Usage

```bash
# Convert Markdown -> HTML, CSV -> XLSX, XLSX -> SQLite, SQLite -> Markdown
docscribe convert notes.md notes.html --json
docscribe convert records.csv workbook.xlsx --json
docscribe convert workbook.xlsx archive.sqlite --json
docscribe convert archive.sqlite summary.md --json

# Batch directory conversion
docscribe batch ./docs ./out --glob "*.md" --to html --recursive --json

# PDF operations
docscribe pdf inspect report.pdf --json
docscribe pdf merge part1.pdf part2.pdf -o combined.pdf --ranges 1-2 1 --strip-metadata --json
docscribe pdf split combined.pdf -o ./split_out --per-page --json
docscribe pdf tables statement.pdf -o tables.xlsx --format xlsx --json
docscribe pdf redact contract.pdf -o clean.pdf --term "CONFIDENTIAL-9942" --verify --json

# Strip EXIF/XMP/IPTC metadata from images or PDFs
docscribe scrub photo.jpg -o scrubbed_photo.jpg --verify --json

# Launch local web workbench (http://127.0.0.1:8765/)
docscribe serve --host 127.0.0.1 --port 8765
```

### Cloud OCR Companions (Optional)

Heavy OCR workloads for scanned PDFs can be offloaded without bloating local installs:
- Open [cloud/colab_kaggle_runner.ipynb](cloud/colab_kaggle_runner.ipynb) in Google Colab or Kaggle to run batch OCR (`pytesseract` + `pdf2image`) and export results into Markdown, CSV, or SQLite.
- Or run the optional Gradio app after installing `cloud/requirements-cloud.txt`:

```bash
pip install -r cloud/requirements-cloud.txt
python cloud/gradio_app.py
```

## Development & Verification

```bash
# Python static checks & tests
ruff check .
mypy --ignore-missing-imports .
python -m pytest -q

# TypeScript compilation, ESLint & Node tests
tsc --noEmit
eslint .
npm test
```

## Limitations & No-Warranty Disclaimer

`doc-scribe-suite` is a software utility and **can make mistakes** (outputs, coordinate table clustering heuristics, PDF stream parsing across arbitrary third-party fonts/encodings, or automated checks may be incomplete or inaccurate depending on input edge cases).

Always review redacted documents, scrubbed files, and converted tables carefully and back up important data before relying on outputs in production.

THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. See [LICENSE](LICENSE) for full MIT terms.
