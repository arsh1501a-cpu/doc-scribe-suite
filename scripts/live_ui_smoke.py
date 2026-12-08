"""Live static + HTTP server Playwright responsive UI smoke test (1280x800 & 390x844)."""

from __future__ import annotations

import functools
import http.server
import io
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from PIL import Image  # noqa: F401 - ensures pillow installed alongside pypdf
from playwright.sync_api import sync_playwright
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from docscribe_suite.server import create_server  # noqa: E402


class _StaticQuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        super().do_GET()


class _StaticServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _sample_pdf_bytes() -> bytes:
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_res = DictionaryObject({NameObject("/F1"): writer._add_object(font)})
    for idx in (1, 2):
        page = writer.add_blank_page(612, 792)
        page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): font_res})
        cs = DecodedStreamObject()
        cs.set_data(f"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Page {idx}) Tj ET".encode("latin-1"))
        page[NameObject("/Contents")] = writer._add_object(cs)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _require(condition: bool, message: str) -> None:
    """Fail loudly even if Python runs with -O optimization."""
    if not condition:
        raise RuntimeError(message)


def _launch_browser(pw: Any) -> Any:
    last_exc: Exception | None = None
    for channel in ("chrome", "msedge", None):
        try:
            if channel:
                return pw.chromium.launch(channel=channel, headless=True)
            return pw.chromium.launch(headless=True)
        except Exception as exc:
            last_exc = exc
    raise RuntimeError(f"Unable to launch Chromium/Chrome/Edge for UI smoke: {last_exc}")


def _verify_page(browser: Any, url: str, *, live_mode: bool, tmp_dir: Path) -> None:
    sample_csv = tmp_dir / "live_upload.csv"
    sample_csv.write_text("service,ram_mb\ncore,128\npdf,512\n", encoding="utf-8")
    sample_pdf = tmp_dir / "live_inspect.pdf"
    sample_pdf.write_bytes(_sample_pdf_bytes())

    for vp_name, width, height in (("desktop", 1280, 800), ("mobile", 390, 844)):
        ctx = browser.new_context(viewport={"width": width, "height": height})
        page = ctx.new_page()
        errors: list[str] = []
        page.on("pageerror", lambda exc, b=errors: b.append(str(exc)))
        page.on(
            "console",
            lambda msg, b=errors: b.append(msg.text) if msg.type == "error" else None,
        )
        page.on(
            "response",
            lambda resp, b=errors: b.append(f"{resp.status} {resp.url}")
            if resp.status >= 400
            else None,
        )
        page.goto(url, wait_until="load", timeout=15000)
        page.wait_for_timeout(150)

        dups = page.evaluate(
            """() => {
                const counts = new Map();
                for (const el of document.querySelectorAll('[id]')) {
                    counts.set(el.id, (counts.get(el.id) || 0) + 1);
                }
                return [...counts.entries()].filter(([, n]) => n > 1).map(([k]) => k);
            }"""
        )
        _require(not dups, f"{vp_name}: duplicate HTML IDs: {dups}")

        chip_text = page.locator("#mode-status-chip").inner_text()
        expected = "Live Server Connected" if live_mode else "Offline Engine Ready"
        _require(expected in chip_text, f"{vp_name}: expected '{expected}', got '{chip_text}'")

        tabs = page.locator('[role="tab"][data-view-target]:visible')
        _require(tabs.count() == 4, f"{vp_name}: expected 4 tabs, got {tabs.count()}")
        for idx in range(tabs.count()):
            tab = tabs.nth(idx)
            target = tab.get_attribute("data-view-target")
            tab.click()
            page.wait_for_timeout(60)
            overflow = int(
                page.evaluate(
                    "Math.max(0, document.documentElement.scrollWidth - window.innerWidth)"
                )
            )
            _require(overflow <= 24, f"{vp_name} tab {target}: overflow {overflow}px > 24px")
            visible_panels = page.evaluate(
                """() => Array.from(document.querySelectorAll('[data-view-panel]'))
                    .filter(el => getComputedStyle(el).display !== 'none'
                        && el.getBoundingClientRect().height > 0)
                    .map(el => el.getAttribute('data-view-panel'))"""
            )
            _require(
                visible_panels == [target], f"{vp_name}: visible {visible_panels} != [{target}]"
            )

        if live_mode and vp_name == "desktop":
            page.locator('[role="tab"][data-view-target="pdf"]').click()
            page.locator("#pdf-inspect-file").set_input_files(str(sample_pdf))
            page.locator("#btn-pdf-inspect").click()
            page.wait_for_timeout(250)
            inspect_out = page.locator("#pdf-inspect-result").inner_text()
            _require('"page_count": 2' in inspect_out, f"Unexpected inspect output: {inspect_out}")

            page.locator('[role="tab"][data-view-target="convert"]').click()
            page.locator("#convert-target-format").select_option("markdown")
            page.locator("#convert-file-input").set_input_files(str(sample_csv))
            page.wait_for_timeout(250)
            raw_out = page.locator("#raw-output-code").inner_text()
            _require("| service | ram_mb |" in raw_out, f"Unexpected markdown output: {raw_out}")

        _require(not errors, f"{vp_name} browser errors (live={live_mode}): {errors}")
        ctx.close()


def main() -> int:
    """Run static and live-server Playwright UI smoke checks across desktop and mobile."""
    web_dir = (REPO_ROOT / "web").resolve()
    static_handler = functools.partial(_StaticQuietHandler, directory=str(web_dir))
    static_srv = _StaticServer(("127.0.0.1", 0), static_handler)
    static_port = int(static_srv.server_address[1])
    threading.Thread(target=static_srv.serve_forever, daemon=True).start()

    live_srv = None
    try:
        live_srv = create_server(host="127.0.0.1", port=0)
        live_port = int(live_srv.server_address[1])
        threading.Thread(target=live_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory(prefix="docscribe_ui_smoke_") as td:
            tmp_path = Path(td)
            with sync_playwright() as pw:
                browser = _launch_browser(pw)
                try:
                    _verify_page(
                        browser,
                        f"http://127.0.0.1:{static_port}/index.html",
                        live_mode=False,
                        tmp_dir=tmp_path,
                    )
                    _verify_page(
                        browser,
                        f"http://127.0.0.1:{live_port}/",
                        live_mode=True,
                        tmp_dir=tmp_path,
                    )
                finally:
                    browser.close()
    finally:
        static_srv.shutdown()
        static_srv.server_close()
        if live_srv is not None:
            live_srv.shutdown()
            live_srv.server_close()

    print("Static + live DocScribe Playwright UI smoke checks passed (desktop + mobile).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
