"""JSON-scriptable CLI for DocScribe Suite."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Sequence
from typing import Any

from . import __version__
from .converter import batch_convert, convert_file, export_tables
from .pdf_ops import (
    extract_pdf_tables,
    inspect_pdf,
    merge_pdfs,
    redact_pdf,
    scrub_metadata,
    split_pdf,
)
from .tabular import TableData


def _resolve_output_arg(positional: str | None, flagged: str | None, label: str) -> str:
    """Resolve either positional or ``-o/--output`` destination argument."""
    value = flagged or positional
    if not value or not value.strip():
        raise ValueError(f"Missing required {label} path (provide positional or -o/--output).")
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="docscribe",
        description="DocScribe Suite — Local Document, Spreadsheet, Markup & PDF Workbench",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # convert
    p_conv = subparsers.add_parser("convert", help="Convert a file between formats.")
    p_conv.add_argument("input", help="Source file path")
    p_conv.add_argument("output", nargs="?", default=None, help="Output file path")
    p_conv.add_argument("-o", "--output", dest="output_flag", default=None, help="Output file path")
    p_conv.add_argument("--from", dest="source_format", default=None, help="Explicit source format")
    p_conv.add_argument("--to", dest="target_format", default=None, help="Explicit target format")
    p_conv.add_argument("--delimiter", default=",", help="CSV delimiter (default ',')")
    p_conv.add_argument(
        "--fragment",
        action="store_true",
        help="Emit HTML fragment instead of standalone HTML5 document",
    )
    p_conv.add_argument("--title", default=None, help="HTML document title")
    p_conv.add_argument("--json", action="store_true", help="Emit structured JSON output")

    # batch
    p_batch = subparsers.add_parser("batch", help="Batch convert supported files in a directory.")
    p_batch.add_argument("input_dir", help="Input directory")
    p_batch.add_argument("output_dir", nargs="?", default=None, help="Output directory")
    p_batch.add_argument(
        "-o", "--output", dest="output_flag", default=None, help="Output directory"
    )
    p_batch.add_argument("--to", dest="target_format", required=True, help="Target format")
    p_batch.add_argument("--glob", dest="glob_pattern", default=None, help="Filename glob filter")
    p_batch.add_argument("--recursive", action="store_true", help="Recurse into subdirectories")
    p_batch.add_argument("--delimiter", default=",", help="CSV delimiter (default ',')")
    p_batch.add_argument("--fragment", action="store_true", help="Emit HTML fragments")
    p_batch.add_argument("--json", action="store_true", help="Emit structured JSON output")

    # pdf
    p_pdf = subparsers.add_parser(
        "pdf", help="PDF inspection, merge, split, tables, and redaction."
    )
    pdf_sub = p_pdf.add_subparsers(dest="pdf_command", required=True)

    p_ins = pdf_sub.add_parser("inspect", help="Inspect PDF structure and metadata.")
    p_ins.add_argument("input", help="Input PDF path")
    p_ins.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_mrg = pdf_sub.add_parser("merge", help="Merge multiple PDFs into one output PDF.")
    p_mrg.add_argument("inputs", nargs="+", help="Input PDF files")
    p_mrg.add_argument("-o", "--output", required=True, help="Output PDF path")
    p_mrg.add_argument(
        "--ranges",
        nargs="*",
        default=None,
        help="Optional per-input page ranges (e.g. 1-3,5)",
    )
    p_mrg.add_argument("--strip-metadata", action="store_true", help="Strip PDF metadata")
    p_mrg.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_spl = pdf_sub.add_parser("split", help="Split a PDF into chunks or range parts.")
    p_spl.add_argument("input", help="Input PDF path")
    p_spl.add_argument("output_dir", nargs="?", default=None, help="Output directory")
    p_spl.add_argument(
        "-o", "--output", dest="output_flag", default=None, help="Output directory"
    )
    p_spl.add_argument(
        "--pages-per-chunk",
        "--chunk-size",
        dest="pages_per_chunk",
        type=int,
        default=1,
        help="Pages per split chunk",
    )
    p_spl.add_argument(
        "--per-page",
        action="store_true",
        help="Split into single-page PDFs (pages-per-chunk=1)",
    )
    p_spl.add_argument("--ranges", nargs="*", default=None, help="Optional page range specs")
    p_spl.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_tbl = pdf_sub.add_parser("tables", help="Extract coordinate-aligned tables from PDF.")
    p_tbl.add_argument("input", help="Input PDF path")
    p_tbl.add_argument("--pages", default=None, help="Optional 1-based page range (e.g. 1-2)")
    p_tbl.add_argument("-o", "--output", default=None, help="Optional output file path")
    p_tbl.add_argument(
        "--to",
        "--format",
        dest="export_format",
        choices=("csv", "xlsx", "md", "markdown", "html", "sqlite"),
        default=None,
        help="Export format when --output is given",
    )
    p_tbl.add_argument("--json", action="store_true", help="Emit structured JSON output")

    p_red = pdf_sub.add_parser("redact", help="Irreversibly redact text and metadata from PDF.")
    p_red.add_argument("input", help="Input PDF path")
    p_red.add_argument("output", nargs="?", default=None, help="Output redacted PDF path")
    p_red.add_argument(
        "-o", "--output", dest="output_flag", default=None, help="Output redacted PDF path"
    )
    p_red.add_argument("--term", action="append", default=[], help="Literal term to redact")
    p_red.add_argument(
        "--regex",
        "--pattern",
        dest="regex",
        action="append",
        default=[],
        help="Regex pattern to redact",
    )
    p_red.add_argument(
        "--verify",
        action="store_true",
        help="Enforce fail-closed verification (always enabled)",
    )
    p_red.add_argument("--json", action="store_true", help="Emit structured JSON output")

    # scrub
    p_scrub = subparsers.add_parser("scrub", help="Strip embedded metadata from PDF or image.")
    p_scrub.add_argument("input", help="Input PDF or image path")
    p_scrub.add_argument("output", nargs="?", default=None, help="Output cleaned path")
    p_scrub.add_argument(
        "-o", "--output", dest="output_flag", default=None, help="Output cleaned path"
    )
    p_scrub.add_argument(
        "--verify",
        action="store_true",
        help="Enforce clean reload metadata verification (always enabled)",
    )
    p_scrub.add_argument("--json", action="store_true", help="Emit structured JSON output")

    # serve
    p_srv = subparsers.add_parser("serve", help="Start local web workbench API server.")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8765, help="Bind port (default 8765)")

    return parser


def _export_pdf_tables(
    tables_dicts: list[dict[str, Any]],
    output_path: str,
    export_format: str | None,
) -> str:
    """Export extracted PDF tables to CSV, XLSX, Markdown, HTML, or SQLite."""
    tables = [
        TableData(name=str(t["name"]), headers=list(t["headers"]), rows=list(t["rows"]))
        for t in tables_dicts
    ]
    dst, _ = export_tables(tables, output_path, target_format=export_format)
    return str(dst)


def _dispatch(args: argparse.Namespace) -> dict[str, Any]:
    """Execute parsed CLI subcommand and return JSON-serializable dictionary."""
    if args.command == "convert":
        output_path = _resolve_output_arg(args.output, args.output_flag, "output")
        return convert_file(
            args.input,
            output_path,
            source_format=args.source_format,
            target_format=args.target_format,
            delimiter=args.delimiter,
            standalone=not args.fragment,
            title=args.title,
        ).to_dict()

    if args.command == "batch":
        output_dir = _resolve_output_arg(args.output_dir, args.output_flag, "output_dir")
        return batch_convert(
            args.input_dir,
            output_dir,
            target_format=args.target_format,
            recursive=args.recursive,
            glob_pattern=args.glob_pattern,
            delimiter=args.delimiter,
            standalone=not args.fragment,
        ).to_dict()

    if args.command == "scrub":
        output_path = _resolve_output_arg(args.output, args.output_flag, "output")
        return scrub_metadata(args.input, output_path).to_dict()

    if args.command == "pdf":
        if args.pdf_command == "inspect":
            return inspect_pdf(args.input).to_dict()
        if args.pdf_command == "merge":
            ranges_arg = args.ranges if args.ranges else None
            return merge_pdfs(
                args.inputs,
                args.output,
                ranges=ranges_arg,
                strip_metadata=args.strip_metadata,
            )
        if args.pdf_command == "split":
            output_dir = _resolve_output_arg(args.output_dir, args.output_flag, "output_dir")
            split_ranges: str | list[str] | None = None
            if args.ranges and not args.per_page:
                split_ranges = args.ranges[0] if len(args.ranges) == 1 else list(args.ranges)
            chunk_count = 1 if args.per_page else args.pages_per_chunk
            return split_pdf(
                args.input,
                output_dir,
                pages_per_chunk=chunk_count,
                ranges=split_ranges,
            )
        if args.pdf_command == "tables":
            res = extract_pdf_tables(args.input, pages=args.pages).to_dict()
            if args.output:
                res["exported_path"] = _export_pdf_tables(
                    res["tables"], args.output, args.export_format
                )
            return res
        if args.pdf_command == "redact":
            output_path = _resolve_output_arg(args.output, args.output_flag, "output")
            return redact_pdf(
                args.input,
                output_path,
                terms=tuple(args.term),
                regexes=tuple(args.regex),
            ).to_dict()

    if args.command == "serve":
        server_mod = importlib.import_module("docscribe_suite.server")
        server_mod.run_server(host=args.host, port=args.port)
        return {"status": "stopped", "host": args.host, "port": args.port}

    raise ValueError(f"Unknown command: {args.command!r}")


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, dispatch command, and emit JSON output."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        payload = _dispatch(args)
    except Exception as exc:
        err_payload = {"error": str(exc), "error_type": type(exc).__name__}
        sys.stderr.write(json.dumps(err_payload, indent=2) + "\n")
        return 1
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    return 0
