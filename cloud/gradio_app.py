"""Optional Hugging Face ZeroGPU / local Gradio companion for DocScribe Suite.

Binds strictly to 127.0.0.1 with share=False and keeps cloud OCR dependencies
isolated from the local 768 MB CPU core package.
"""

from __future__ import annotations

import csv
import html
import io
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

P = ParamSpec("P")
R = TypeVar("R")

try:
    import spaces

    _gpu_decorator: Callable[[Callable[P, R]], Callable[P, R]] = spaces.GPU
except ImportError:

    def _gpu_decorator(fn: Callable[P, R]) -> Callable[P, R]:
        return fn


def _safe_markdown_to_html(markdown_text: str) -> str:
    """Convert basic Markdown blocks into escaped HTML when core package is absent."""
    try:
        from docscribe_suite.markup import markdown_to_html

        return str(markdown_to_html(markdown_text))
    except ImportError:
        lines: list[str] = []
        for raw_line in markdown_text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            heading = re.match(r"^(#{1,6})\s+(.+)$", stripped)
            if heading:
                lvl = len(heading.group(1))
                lines.append(f"<h{lvl}>{html.escape(heading.group(2))}</h{lvl}>")
            else:
                lines.append(f"<p>{html.escape(stripped)}</p>")
        return "\n".join(lines)


def _csv_to_markdown_table(csv_text: str) -> str:
    """Convert CSV text into a sanitized GFM Markdown pipe table."""
    cleaned = csv_text.lstrip("\ufeff").strip()
    if not cleaned:
        return ""
    reader = csv.reader(io.StringIO(cleaned))
    rows = [row for row in reader if row]
    if not rows:
        return ""
    headers = [cell.replace("|", "\\|").replace("\n", " ").strip() for cell in rows[0]]
    width = len(headers)
    lines = [
        f"| {' | '.join(headers)} |",
        f"| {' | '.join('---' for _ in range(width))} |",
    ]
    for row in rows[1:]:
        padded = [
            (row[idx] if idx < len(row) else "").replace("|", "\\|").replace("\n", " ").strip()
            for idx in range(width)
        ]
        lines.append(f"| {' | '.join(padded)} |")
    return "\n".join(lines)


def convert_text_companion(source_text: str, mode: str) -> str:
    """Run deterministic text conversion for the Gradio text companion tab."""
    if mode == "Markdown -> Safe HTML":
        return _safe_markdown_to_html(source_text)
    if mode == "CSV -> Markdown Table":
        return _csv_to_markdown_table(source_text)
    return f"Unsupported conversion mode: {mode}"


@_gpu_decorator
def run_cloud_ocr(file_path: str | None, language: str = "eng") -> str:
    """Extract text from a scanned PDF or image using pytesseract when available."""
    if not file_path:
        return "Upload a PDF or image file first."
    target = Path(file_path).resolve()
    if not target.is_file():
        return f"File not found: {target.name}"
    if not re.fullmatch(r"[a-zA-Z_+]{2,24}", language.strip()):
        return "Invalid OCR language code; expected e.g. 'eng' or 'eng+deu'."

    try:
        import pytesseract
        from PIL import Image
    except ImportError as exc:
        return (
            "Optional cloud OCR dependencies are not installed "
            f"({exc}). Install cloud/requirements-cloud.txt in Colab/Spaces."
        )

    suffix = target.suffix.lower()
    if suffix == ".pdf":
        try:
            from pdf2image import convert_from_path
        except ImportError as exc:
            return f"pdf2image is required for PDF OCR ({exc})."
        pages = convert_from_path(str(target), dpi=200)
        chunks = [
            f"## Page {idx}\n\n{pytesseract.image_to_string(img, lang=language).strip()}"
            for idx, img in enumerate(pages, start=1)
        ]
        return "\n\n".join(chunks).strip()

    with Image.open(target) as img:
        return str(pytesseract.image_to_string(img, lang=language)).strip()


def build_interface() -> Any:
    """Construct the Gradio Blocks application without launching a server."""
    import gradio as gr

    with gr.Blocks(title="DocScribe Suite — Cloud OCR & Document Companion") as demo:
        gr.Markdown(
            "# DocScribe Suite — Cloud OCR & Document Companion\n"
            "Optional Gradio interface for text conversion and scanned PDF OCR. "
            "**Software is provided AS IS and can make mistakes.**"
        )
        with gr.Tab("Text & Table Converter"):
            mode_in = gr.Dropdown(
                choices=["Markdown -> Safe HTML", "CSV -> Markdown Table"],
                value="Markdown -> Safe HTML",
                label="Conversion Mode",
            )
            text_in = gr.Textbox(lines=8, label="Source Text")
            text_out = gr.Textbox(lines=8, label="Converted Output")
            btn_conv = gr.Button("Convert", variant="primary")
            btn_conv.click(convert_text_companion, inputs=[text_in, mode_in], outputs=text_out)

        with gr.Tab("Batch Scanned OCR"):
            file_in = gr.File(label="Upload Scanned PDF or Image", type="filepath")
            lang_in = gr.Textbox(value="eng", label="Tesseract Language Code")
            ocr_out = gr.Textbox(lines=12, label="OCR Markdown Output")
            btn_ocr = gr.Button("Run OCR", variant="primary")
            btn_ocr.click(run_cloud_ocr, inputs=[file_in, lang_in], outputs=ocr_out)
    return demo


def main() -> None:
    """Launch Gradio strictly on localhost (127.0.0.1) with share=False."""
    try:
        demo = build_interface()
    except ImportError as exc:
        print(
            "Gradio is not installed in this local environment. "
            f"Install cloud/requirements-cloud.txt to launch the cloud companion ({exc})."
        )
        return

    port = int(os.environ.get("GRADIO_SERVER_PORT", "7860"))
    demo.launch(server_name="127.0.0.1", server_port=port, share=False)


if __name__ == "__main__":
    main()
