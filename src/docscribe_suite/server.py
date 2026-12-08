"""Bounded local HTTP server exposing DocScribe Suite web UI and JSON/binary APIs."""

from __future__ import annotations

import functools
import http.server
import json
import os
import re
import socketserver
import tempfile
import zipfile
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import default as email_default_policy
from pathlib import Path
from typing import Any

from . import __version__
from .converter import (
    FORMAT_EXTENSIONS,
    ConversionError,
    convert_file,
    convert_text_payload,
    export_tables,
    normalize_format,
)
from .models import (
    MAX_HTTP_PAYLOAD_BYTES,
    DocScribeError,
    PathSecurityError,
    RedactionError,
    SizeLimitError,
)
from .pdf_ops import (
    extract_pdf_tables,
    inspect_pdf,
    merge_pdfs,
    redact_pdf,
    scrub_metadata,
    split_pdf,
)
from .tabular import TableData

_DEFAULT_WEB_DIR = Path(__file__).resolve().parents[2] / "web"

_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
    ".csv": "text/csv; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".zip": "application/zip",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".sqlite": "application/x-sqlite3",
}


@dataclass(slots=True)
class UploadedFile:
    """In-memory representation of a multipart uploaded file field."""

    filename: str
    data: bytes


def _sanitize_upload_filename(raw_name: str | None, fallback: str = "upload.bin") -> str:
    """Reduce an uploaded filename to a safe single basename while preserving suffix."""
    if not raw_name:
        return fallback
    base = Path(raw_name.replace("\\", "/")).name.strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not cleaned:
        return fallback
    if len(cleaned) <= 120:
        return cleaned
    p = Path(cleaned)
    suffix = p.suffix[:24] if len(p.suffix) <= 24 else ""
    stem_limit = max(1, 120 - len(suffix))
    stem = p.stem[:stem_limit].rstrip("._") or "file"
    return f"{stem}{suffix}"


def _parse_multipart(
    content_type: str,
    body: bytes,
) -> tuple[dict[str, list[str]], dict[str, list[UploadedFile]]]:
    """Parse multipart/form-data cleanly using stdlib email parser (Python 3.11+ safe)."""
    if "\r" in content_type or "\n" in content_type:
        raise ValueError("Invalid Content-Type header.")
    if not content_type.strip().lower().startswith("multipart/form-data"):
        raise ValueError("Expected multipart/form-data Content-Type.")
    header_bytes = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n"
    ).encode("latin-1", errors="replace")
    message = BytesParser(policy=email_default_policy).parsebytes(header_bytes + body)
    if not message.is_multipart():
        raise ValueError("Invalid multipart/form-data payload.")

    fields: dict[str, list[str]] = {}
    files: dict[str, list[UploadedFile]] = {}
    for part in message.iter_parts():
        field_name = part.get_param("name", header="content-disposition")
        if not isinstance(field_name, str) or not field_name:
            continue
        raw_payload = part.get_payload(decode=True)
        payload_bytes = raw_payload if isinstance(raw_payload, bytes) else b""
        filename = part.get_filename()
        if filename is not None:
            safe_name = _sanitize_upload_filename(filename, fallback=f"{field_name}.bin")
            files.setdefault(field_name, []).append(
                UploadedFile(filename=safe_name, data=payload_bytes)
            )
        else:
            charset = part.get_content_charset() or "utf-8"
            try:
                text_val = payload_bytes.decode(charset, errors="replace")
            except LookupError as exc:
                raise ValueError(f"Unsupported form part charset: {charset!r}") from exc
            fields.setdefault(field_name, []).append(text_val)
    return fields, files


def _inject_live_meta(html_text: str) -> str:
    """Inject live API opt-in meta tag into served HTML without mutating disk files."""
    if 'name="docscribe-api"' in html_text:
        return html_text
    tag = '<meta name="docscribe-api" content="1">'
    head_close = re.search(r"</head>", html_text, flags=re.IGNORECASE)
    if head_close:
        idx = head_close.start()
        return f"{html_text[:idx]}  {tag}\n{html_text[idx:]}"
    return f"{tag}\n{html_text}"


def _parse_split_terms(raw: str) -> tuple[str, ...]:
    """Split comma/newline-separated redaction terms into a clean tuple."""
    return tuple(item.strip() for item in re.split(r"[\r\n,]+", raw) if item.strip())


class DocScribeRequestHandler(http.server.BaseHTTPRequestHandler):
    """Thread-safe HTTP request handler for static UI assets and DocScribe APIs."""

    server_version = f"DocScribeHTTP/{__version__}"

    def __init__(
        self,
        *args: Any,
        web_dir: Path = _DEFAULT_WEB_DIR,
        max_payload_bytes: int = MAX_HTTP_PAYLOAD_BYTES,
        **kwargs: Any,
    ) -> None:
        self.web_dir = web_dir.resolve()
        self.max_payload_bytes = max_payload_bytes
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        *,
        download_name: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        if download_name:
            safe_dl = _sanitize_upload_filename(download_name, fallback="output.bin")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_dl}"')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        encoded = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        self._send_bytes(
            status,
            encoded,
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _send_error_json(self, status: int, message: str, error_type: str = "ApiError") -> None:
        self._send_json(status, {"error": message, "error_type": error_type})

    def _read_request_body(self) -> bytes:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc
        if length < 0:
            raise ValueError("Negative Content-Length header.")
        if length > self.max_payload_bytes:
            # Drain small excess bytes in 8 KB chunks so Windows clients read 413 without TCP RST.
            if length <= self.max_payload_bytes + 65536:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 8192))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            raise SizeLimitError(
                f"Request body ({length} bytes) exceeds {self.max_payload_bytes} byte limit."
            )
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete request body.")
        return data

    def _resolve_static_file(self, rel_path: str) -> Path | None:
        clean = rel_path.lstrip("/")
        if not clean:
            clean = "index.html"
        if "\x00" in clean or "\\" in clean:
            return None
        parts = [p for p in clean.split("/") if p]
        if any(p in (".", "..") for p in parts):
            return None
        candidate = (self.web_dir / "/".join(parts)).resolve()
        if not candidate.is_relative_to(self.web_dir) or not candidate.is_file():
            return None
        return candidate

    def do_GET(self) -> None:  # noqa: N802
        path_only = self.path.split("?", 1)[0]
        if path_only == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        if path_only == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "version": __version__,
                    "engine": "docscribe-suite",
                    "ram_budget_mb": 768,
                    "max_upload_bytes": self.max_payload_bytes,
                },
            )
            return

        target = self._resolve_static_file(path_only)
        if target is None:
            self._send_error_json(404, f"Not found: {path_only}", "NotFound")
            return

        suffix = target.suffix.lower()
        mime = _MIME_TYPES.get(suffix, "application/octet-stream")
        raw = target.read_bytes()
        if target.name == "index.html":
            injected = _inject_live_meta(raw.decode("utf-8", errors="replace"))
            raw = injected.encode("utf-8")
        self._send_bytes(200, raw, mime)

    def do_POST(self) -> None:  # noqa: N802
        path_only = self.path.split("?", 1)[0]
        try:
            body = self._read_request_body()
            content_type = self.headers.get("Content-Type", "")
            if path_only == "/api/convert":
                self._handle_convert(content_type, body)
                return
            if path_only == "/api/pdf/inspect":
                self._handle_pdf_inspect(content_type, body)
                return
            if path_only == "/api/pdf/merge":
                self._handle_pdf_merge(content_type, body)
                return
            if path_only == "/api/pdf/split":
                self._handle_pdf_split(content_type, body)
                return
            if path_only == "/api/pdf/tables":
                self._handle_pdf_tables(content_type, body)
                return
            if path_only == "/api/pdf/redact":
                self._handle_pdf_redact(content_type, body)
                return
            if path_only == "/api/scrub":
                self._handle_scrub(content_type, body)
                return
            self._send_error_json(404, f"Unknown API endpoint: {path_only}", "NotFound")
        except SizeLimitError as exc:
            self._send_error_json(413, str(exc), type(exc).__name__)
        except RedactionError as exc:
            self._send_error_json(422, str(exc), type(exc).__name__)
        except (PathSecurityError, ConversionError, DocScribeError, ValueError, KeyError) as exc:
            self._send_error_json(400, str(exc), type(exc).__name__)
        except Exception as exc:
            self._send_error_json(500, f"Internal processing error: {exc}", type(exc).__name__)

    def _require_single_upload(
        self,
        content_type: str,
        body: bytes,
        field: str = "file",
    ) -> tuple[dict[str, list[str]], UploadedFile]:
        fields, files = _parse_multipart(content_type, body)
        items = files.get(field)
        if not items:
            raise ValueError(f"Missing uploaded file field '{field}'.")
        return fields, items[0]

    def _handle_convert(self, content_type: str, body: bytes) -> None:
        lower_ct = content_type.lower()
        if "application/json" in lower_ct:
            payload = json.loads(body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object.")
            src_fmt = payload.get("source_format", "md")
            dst_fmt = payload.get("target_format", "html")
            text = payload.get("content", "")
            delimiter = payload.get("delimiter", ",")
            standalone = payload.get("standalone", True)
            title = payload.get("title", "DocScribe Document")
            if not all(isinstance(v, str) for v in (src_fmt, dst_fmt, text, delimiter, title)):
                raise ValueError(
                    "source_format, target_format, content, delimiter, and title must be strings."
                )
            if not isinstance(standalone, bool):
                raise ValueError("standalone must be a boolean.")
            converted = convert_text_payload(
                text,
                source_format=src_fmt,
                target_format=dst_fmt,
                delimiter=delimiter,
                standalone=standalone,
                title=title,
            )
            self._send_json(
                200,
                {
                    "source_format": normalize_format(src_fmt),
                    "target_format": normalize_format(dst_fmt),
                    "output": converted,
                },
            )
            return

        fields, uploaded = self._require_single_upload(content_type, body, "file")
        raw_src = (fields.get("source_format") or [""])[0].strip() or Path(uploaded.filename).suffix
        raw_dst = (fields.get("target_format") or [""])[0].strip() or "html"
        src_fmt = normalize_format(raw_src)
        dst_fmt = normalize_format(raw_dst)
        delimiter = (fields.get("delimiter") or [","])[0] or ","

        with tempfile.TemporaryDirectory(prefix="docscribe_conv_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_path = tmp_path / _sanitize_upload_filename(
                uploaded.filename, fallback=f"input{FORMAT_EXTENSIONS[src_fmt]}"
            )
            in_path.write_bytes(uploaded.data)
            out_name = f"converted{FORMAT_EXTENSIONS[dst_fmt]}"
            out_path = tmp_path / out_name
            res = convert_file(
                in_path,
                out_path,
                source_format=src_fmt,
                target_format=dst_fmt,
                delimiter=delimiter,
                base_dir=tmp_path,
            )
            if dst_fmt in {"md", "html", "csv"}:
                text_out = out_path.read_text(encoding="utf-8")
                self._send_json(
                    200,
                    {
                        "source_format": src_fmt,
                        "target_format": dst_fmt,
                        "output": text_out,
                        "result": res.to_dict(),
                    },
                )
            else:
                out_bytes = out_path.read_bytes()
                mime = _MIME_TYPES.get(FORMAT_EXTENSIONS[dst_fmt], "application/octet-stream")
                self._send_bytes(200, out_bytes, mime, download_name=out_name)

    def _handle_pdf_inspect(self, content_type: str, body: bytes) -> None:
        _, uploaded = self._require_single_upload(content_type, body, "file")
        with tempfile.TemporaryDirectory(prefix="docscribe_insp_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_path = tmp_path / _sanitize_upload_filename(uploaded.filename, "input.pdf")
            in_path.write_bytes(uploaded.data)
            summary = inspect_pdf(in_path)
            self._send_json(200, summary.to_dict())

    def _handle_pdf_merge(self, content_type: str, body: bytes) -> None:
        fields, files = _parse_multipart(content_type, body)
        uploads = files.get("files") or []
        if len(uploads) < 2:
            raise ValueError("Provide at least 2 PDF files in 'files' field.")
        ranges_raw = (fields.get("ranges") or [""])[0].strip()
        strip_meta = (fields.get("strip_metadata") or ["0"])[0] in {"1", "true", "yes"}
        with tempfile.TemporaryDirectory(prefix="docscribe_mrg_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_paths: list[Path] = []
            for idx, item in enumerate(uploads):
                p = tmp_path / f"{idx:02d}_{_sanitize_upload_filename(item.filename, 'in.pdf')}"
                p.write_bytes(item.data)
                in_paths.append(p)
            out_path = tmp_path / "merged.pdf"
            ranges_arg: list[str | None] | None = None
            if ranges_raw:
                parts = [seg.strip() or None for seg in ranges_raw.split(";")]
                if len(parts) == 1:
                    ranges_arg = [parts[0]] * len(in_paths)
                else:
                    ranges_arg = parts
            info = merge_pdfs(in_paths, out_path, ranges=ranges_arg, strip_metadata=strip_meta)
            self._send_bytes(
                200,
                out_path.read_bytes(),
                "application/pdf",
                download_name="merged.pdf",
                extra_headers={"X-DocScribe-Pages": str(info.get("pages_written", 0))},
            )

    def _handle_pdf_split(self, content_type: str, body: bytes) -> None:
        fields, uploaded = self._require_single_upload(content_type, body, "file")
        mode = (fields.get("mode") or ["ranges"])[0].strip().lower()
        pages_spec = (fields.get("pages") or ["1-2"])[0].strip()
        chunk_raw = (fields.get("chunk_size") or ["1"])[0].strip()

        with tempfile.TemporaryDirectory(prefix="docscribe_spl_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_path = tmp_path / _sanitize_upload_filename(uploaded.filename, "input.pdf")
            in_path.write_bytes(uploaded.data)
            out_dir = tmp_path / "parts"
            if mode == "per-page":
                res = split_pdf(in_path, out_dir, pages_per_chunk=1)
            elif mode == "chunks":
                chunk_size = int(chunk_raw)
                res = split_pdf(in_path, out_dir, pages_per_chunk=chunk_size)
            else:
                specs = [s.strip() for s in pages_spec.split(";") if s.strip()]
                range_arg: str | list[str] = specs[0] if len(specs) == 1 else specs
                res = split_pdf(in_path, out_dir, ranges=range_arg)

            zip_path = tmp_path / "split-output.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for created in res["files_created"]:
                    cp = Path(created)
                    zf.write(cp, cp.name)
            self._send_bytes(
                200,
                zip_path.read_bytes(),
                "application/zip",
                download_name="split-output.zip",
                extra_headers={"X-DocScribe-Chunks": str(len(res["files_created"]))},
            )

    def _handle_pdf_tables(self, content_type: str, body: bytes) -> None:
        fields, uploaded = self._require_single_upload(content_type, body, "file")
        fmt = ((fields.get("format") or ["csv"])[0] or "csv").strip().lower()
        pages_spec = (fields.get("pages") or [""])[0].strip() or None

        with tempfile.TemporaryDirectory(prefix="docscribe_tbl_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_path = tmp_path / _sanitize_upload_filename(uploaded.filename, "input.pdf")
            in_path.write_bytes(uploaded.data)
            res = extract_pdf_tables(in_path, pages=pages_spec)
            if fmt == "json":
                self._send_json(200, res.to_dict())
                return
            if not res.tables:
                raise ConversionError("No tables were detected in the uploaded PDF.")
            tables = [
                TableData(
                    name=str(t["name"]),
                    headers=list(t["headers"]),
                    rows=list(t["rows"]),
                )
                for t in res.tables
            ]
            norm_fmt = normalize_format(fmt)
            ext = FORMAT_EXTENSIONS[norm_fmt]
            out_name = f"tables{ext}"
            out_file, _ = export_tables(
                tables,
                tmp_path / out_name,
                target_format=norm_fmt,
                base_dir=tmp_path,
            )
            self._send_bytes(
                200,
                out_file.read_bytes(),
                _MIME_TYPES.get(ext, "application/octet-stream"),
                download_name=out_name,
            )

    def _handle_pdf_redact(self, content_type: str, body: bytes) -> None:
        fields, uploaded = self._require_single_upload(content_type, body, "file")
        terms = _parse_split_terms((fields.get("terms") or [""])[0])
        patterns_raw = (fields.get("patterns") or fields.get("regexes") or [""])[0].strip()
        regexes = (patterns_raw,) if patterns_raw else ()

        with tempfile.TemporaryDirectory(prefix="docscribe_red_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_path = tmp_path / _sanitize_upload_filename(uploaded.filename, "input.pdf")
            in_path.write_bytes(uploaded.data)
            out_path = tmp_path / "redacted.pdf"
            report = redact_pdf(in_path, out_path, terms=terms, regexes=regexes)
            self._send_bytes(
                200,
                out_path.read_bytes(),
                "application/pdf",
                download_name="redacted.pdf",
                extra_headers={
                    "X-DocScribe-Redaction-Verified": str(report.verified_clean).lower(),
                    "X-DocScribe-Matches-Redacted": str(report.matches_redacted),
                },
            )

    def _handle_scrub(self, content_type: str, body: bytes) -> None:
        _, uploaded = self._require_single_upload(content_type, body, "file")
        safe_name = _sanitize_upload_filename(uploaded.filename, "input.bin")
        with tempfile.TemporaryDirectory(prefix="docscribe_scb_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            in_path = tmp_path / safe_name
            in_path.write_bytes(uploaded.data)
            out_name = f"scrubbed_{safe_name}"
            out_path = tmp_path / out_name
            report = scrub_metadata(in_path, out_path)
            suffix = out_path.suffix.lower()
            mime = _MIME_TYPES.get(suffix, "application/octet-stream")
            self._send_bytes(
                200,
                out_path.read_bytes(),
                mime,
                download_name=out_name,
                extra_headers={
                    "X-DocScribe-Scrub-Verified": str(report.verified_clean).lower(),
                    "X-DocScribe-Removed-Count": str(len(report.removed_items)),
                },
            )


class _ThreadedDocScribeServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    web_dir: Path | None = None,
    max_payload_bytes: int = MAX_HTTP_PAYLOAD_BYTES,
) -> _ThreadedDocScribeServer:
    """Create a configured ThreadingHTTPServer bound to ``host`` and ``port``."""
    resolved_web = (web_dir or _DEFAULT_WEB_DIR).resolve()
    if not resolved_web.is_dir():
        raise FileNotFoundError(f"Web directory does not exist: {resolved_web}")
    handler_cls = functools.partial(
        DocScribeRequestHandler,
        web_dir=resolved_web,
        max_payload_bytes=max_payload_bytes,
    )
    return _ThreadedDocScribeServer((host, port), handler_cls)


def run_server(*, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Run the local DocScribe Workbench HTTP server until interrupted."""
    srv = create_server(host=host, port=port)
    actual_port = int(srv.server_address[1])
    env_url = os.environ.get("DOCSCRIBE_BANNER", "1")
    if env_url != "0":
        print(f"DocScribe Suite Workbench listening on http://{host}:{actual_port}/", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
