"""Bidirectional Markdown <-> sanitized HTML5 conversion and XSS defense."""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from typing import Final

from markdown_it import MarkdownIt

_VOID_TAGS: Final[frozenset[str]] = frozenset({"br", "hr", "img", "wbr", "col", "source"})

_DROP_VOID_TAGS: Final[frozenset[str]] = frozenset({"embed", "base", "meta", "link", "input"})

_DROP_CONTAINER_TAGS: Final[frozenset[str]] = frozenset(
    {
        "script",
        "style",
        "iframe",
        "object",
        "svg",
        "form",
        "button",
        "textarea",
        "select",
        "head",
        "title",
    }
)

_ALLOWED_TAGS: Final[frozenset[str]] = (
    frozenset(
        {
            "p",
            "div",
            "span",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "strong",
            "b",
            "em",
            "i",
            "u",
            "s",
            "del",
            "ins",
            "mark",
            "small",
            "sub",
            "sup",
            "code",
            "pre",
            "blockquote",
            "q",
            "cite",
            "ul",
            "ol",
            "li",
            "dl",
            "dt",
            "dd",
            "a",
            "table",
            "thead",
            "tbody",
            "tfoot",
            "tr",
            "th",
            "td",
            "caption",
            "colgroup",
            "figure",
            "figcaption",
            "article",
            "section",
            "header",
            "footer",
            "main",
            "nav",
            "aside",
            "details",
            "summary",
        }
    )
    | _VOID_TAGS
)

_GLOBAL_ATTRS: Final[frozenset[str]] = frozenset({"class", "id", "title", "dir", "lang"})

_TAG_ATTRS: Final[dict[str, frozenset[str]]] = {
    "a": frozenset({"href", "rel", "target"}),
    "img": frozenset({"src", "alt", "width", "height"}),
    "source": frozenset({"src", "type", "media"}),
    "th": frozenset({"colspan", "rowspan", "scope", "align"}),
    "td": frozenset({"colspan", "rowspan", "scope", "align"}),
    "col": frozenset({"span"}),
    "colgroup": frozenset({"span"}),
    "ol": frozenset({"start", "type", "reversed"}),
}

_ALLOWED_URL_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https", "mailto"})
_CONTROL_WS_RE = re.compile(r"[\x00-\x20\x7f]+")


def _sanitize_url(raw_url: str) -> str | None:
    """Validate URLs after entity unescaping and control-char stripping."""
    current = raw_url
    for _ in range(4):
        unescaped = html.unescape(current)
        if unescaped == current:
            break
        current = unescaped

    compact = _CONTROL_WS_RE.sub("", current)
    if not compact:
        return None
    if compact.startswith("#"):
        return current.strip()

    prefix = compact.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in prefix:
        scheme = prefix.split(":", 1)[0].lower()
        if scheme in _ALLOWED_URL_SCHEMES:
            return current.strip()
        return None

    if ":" in compact or compact.startswith("//"):
        return None
    return current.strip()


class _SanitizingHTMLParser(HTMLParser):
    """Allowlist HTML5 sanitizer dropping active tags, event handlers, and unsafe URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._out: list[str] = []
        self._drop_stack: list[str] = []
        self._open_stack: list[str] = []

    def _emit_start(self, tag: str, attrs: list[tuple[str, str | None]], *, is_void: bool) -> None:
        allowed_attrs = _GLOBAL_ATTRS | _TAG_ATTRS.get(tag, frozenset())
        parts: list[str] = [f"<{tag}"]
        for attr_name, attr_val in attrs:
            name = attr_name.lower()
            if name.startswith("on") or name == "style" or name not in allowed_attrs:
                continue
            val = "" if attr_val is None else attr_val
            if name in {"href", "src"}:
                safe_url = _sanitize_url(val)
                if safe_url is None:
                    continue
                val = safe_url
            parts.append(f' {name}="{html.escape(val, quote=True)}"')
        parts.append(">")
        self._out.append("".join(parts))
        if not is_void:
            self._open_stack.append(tag)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if self._drop_stack:
            if tag_lower in _DROP_CONTAINER_TAGS:
                self._drop_stack.append(tag_lower)
            return
        if tag_lower in _DROP_VOID_TAGS:
            return
        if tag_lower in _DROP_CONTAINER_TAGS:
            self._drop_stack.append(tag_lower)
            return
        if tag_lower not in _ALLOWED_TAGS:
            return
        self._emit_start(tag_lower, attrs, is_void=(tag_lower in _VOID_TAGS))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if self._drop_stack:
            return
        if tag_lower in _DROP_VOID_TAGS or tag_lower in _DROP_CONTAINER_TAGS:
            return
        if tag_lower not in _ALLOWED_TAGS:
            return
        is_void = tag_lower in _VOID_TAGS
        self._emit_start(tag_lower, attrs, is_void=is_void)
        if not is_void:
            self._out.append(f"</{tag_lower}>")
            self._open_stack.pop()

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if self._drop_stack:
            if tag_lower in self._drop_stack:
                idx = len(self._drop_stack) - 1 - self._drop_stack[::-1].index(tag_lower)
                del self._drop_stack[idx:]
            return
        if tag_lower in _VOID_TAGS or tag_lower in _DROP_VOID_TAGS:
            return
        if tag_lower not in _ALLOWED_TAGS:
            return
        if tag_lower in self._open_stack:
            while self._open_stack:
                top = self._open_stack.pop()
                self._out.append(f"</{top}>")
                if top == tag_lower:
                    break

    def handle_data(self, data: str) -> None:
        if self._drop_stack or not data:
            return
        self._out.append(html.escape(data, quote=False))

    def handle_comment(self, data: str) -> None:
        return

    def get_sanitized(self) -> str:
        """Close remaining open allowed tags and return sanitized HTML."""
        while self._open_stack:
            top = self._open_stack.pop()
            self._out.append(f"</{top}>")
        return "".join(self._out).strip()


def sanitize_html(raw_html: str) -> str:
    """Sanitize untrusted HTML via strict tag, attribute, and URL allowlists."""
    parser = _SanitizingHTMLParser()
    parser.feed(raw_html)
    parser.close()
    return parser.get_sanitized()


def wrap_html_document(body: str, title: str = "DocScribe Document") -> str:
    """Wrap sanitized HTML body content inside a standard HTML5 document shell."""
    escaped_title = html.escape(title, quote=False)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{escaped_title}</title>\n"
        "</head>\n"
        "<body>\n"
        f"{body}\n"
        "</body>\n"
        "</html>\n"
    )


def markdown_to_html(
    text: str,
    *,
    standalone: bool = True,
    title: str = "DocScribe Document",
) -> str:
    """Render CommonMark + GFM tables to sanitized HTML5."""
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    body = sanitize_html(md.render(text))
    return wrap_html_document(body, title) if standalone else body


class _MarkdownSerializer(HTMLParser):
    """Convert sanitized HTML5 back into clean CommonMark + GFM table Markdown."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._in_pre = False
        self._pre_lang = ""
        self._pre_buf: list[str] = []
        self._in_code = False
        self._code_buf: list[str] = []
        self._link_href: str | None = None
        self._link_buf: list[str] | None = None
        self._list_stack: list[tuple[str, int]] = []
        self._blockquote_depth = 0
        self._in_bq_buf: list[str] | None = None
        self._in_table = False
        self._table_rows: list[list[str]] = []
        self._current_row: list[str] | None = None
        self._cell_buf: list[str] | None = None

    def _append_text(self, piece: str) -> None:
        if not piece:
            return
        if self._in_pre:
            self._pre_buf.append(piece)
        elif self._in_code:
            self._code_buf.append(piece)
        elif self._cell_buf is not None:
            self._cell_buf.append(piece)
        elif self._link_buf is not None:
            self._link_buf.append(piece)
        elif self._in_bq_buf is not None:
            self._in_bq_buf.append(piece)
        else:
            self._chunks.append(piece)

    def _ensure_block_sep(self) -> None:
        if self._in_bq_buf is not None:
            if self._in_bq_buf and not self._in_bq_buf[-1].endswith("\n\n"):
                self._in_bq_buf.append("\n\n")
            return
        if self._chunks and not "".join(self._chunks[-2:]).endswith("\n\n"):
            if "".join(self._chunks[-2:]).endswith("\n"):
                self._chunks.append("\n")
            else:
                self._chunks.append("\n\n")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self._ensure_block_sep()
            self._append_text("#" * int(t[1]) + " ")
        elif t == "p":
            if not self._list_stack and not self._in_table:
                self._ensure_block_sep()
        elif t in {"strong", "b"}:
            self._append_text("**")
        elif t in {"em", "i"}:
            self._append_text("*")
        elif t in {"del", "s"}:
            self._append_text("~~")
        elif t == "pre":
            self._ensure_block_sep()
            self._in_pre = True
            self._pre_lang = ""
            self._pre_buf = []
        elif t == "code":
            if self._in_pre:
                cls_val = attr_map.get("class", "")
                for token in cls_val.split():
                    if token.startswith("language-"):
                        self._pre_lang = token.removeprefix("language-")
                        break
            else:
                self._in_code = True
                self._code_buf = []
        elif t == "a":
            self._link_href = attr_map.get("href") or None
            self._link_buf = []
        elif t == "img":
            src = attr_map.get("src", "")
            alt = attr_map.get("alt", "")
            if src:
                self._append_text(f"![{alt}]({src})")
        elif t == "br":
            self._append_text(" " if self._cell_buf is not None else "  \n")
        elif t == "hr":
            self._ensure_block_sep()
            self._append_text("---\n\n")
        elif t == "blockquote":
            self._ensure_block_sep()
            if self._blockquote_depth == 0:
                self._in_bq_buf = []
            self._blockquote_depth += 1
        elif t in {"ul", "ol"}:
            if not self._list_stack:
                self._ensure_block_sep()
            else:
                self._append_text("\n")
            self._list_stack.append((t, 0))
        elif t == "li":
            if self._list_stack:
                kind, count = self._list_stack[-1]
                count += 1
                self._list_stack[-1] = (kind, count)
                indent = "  " * (len(self._list_stack) - 1)
                marker = f"{count}. " if kind == "ol" else "- "
                self._append_text(f"{indent}{marker}")
        elif t == "table":
            self._ensure_block_sep()
            self._in_table = True
            self._table_rows = []
        elif t == "tr" and self._in_table:
            self._current_row = []
        elif t in {"th", "td"} and self._current_row is not None:
            self._cell_buf = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self._append_text("\n\n")
        elif t == "p":
            if not self._list_stack and not self._in_table:
                self._append_text("\n\n")
        elif t in {"strong", "b"}:
            self._append_text("**")
        elif t in {"em", "i"}:
            self._append_text("*")
        elif t in {"del", "s"}:
            self._append_text("~~")
        elif t == "code":
            if not self._in_pre and self._in_code:
                code_text = "".join(self._code_buf)
                self._in_code = False
                self._code_buf = []
                fence = "``" if "`" in code_text else "`"
                pad = " " if "`" in code_text else ""
                self._append_text(f"{fence}{pad}{code_text}{pad}{fence}")
        elif t == "pre" and self._in_pre:
            code_body = "".join(self._pre_buf).rstrip("\n")
            lang = self._pre_lang
            self._in_pre = False
            self._pre_lang = ""
            self._pre_buf = []
            self._append_text(f"```{lang}\n{code_body}\n```\n\n")
        elif t == "a" and self._link_buf is not None:
            label = "".join(self._link_buf)
            href = self._link_href
            self._link_buf = None
            self._link_href = None
            self._append_text(f"[{label}]({href})" if href else label)
        elif t == "blockquote" and self._blockquote_depth > 0:
            self._blockquote_depth -= 1
            if self._blockquote_depth == 0 and self._in_bq_buf is not None:
                raw_bq = "".join(self._in_bq_buf).strip()
                self._in_bq_buf = None
                quoted = "\n".join(
                    f"> {line}" if line.strip() else ">" for line in raw_bq.splitlines()
                )
                self._chunks.append(f"{quoted}\n\n")
        elif t == "li":
            self._append_text("\n")
        elif t in {"ul", "ol"}:
            if self._list_stack:
                self._list_stack.pop()
            if not self._list_stack:
                self._append_text("\n")
        elif t in {"th", "td"} and self._cell_buf is not None and self._current_row is not None:
            cell_text = re.sub(r"\s+", " ", "".join(self._cell_buf)).strip()
            self._cell_buf = None
            self._current_row.append(cell_text)
        elif t == "tr" and self._current_row is not None:
            if self._current_row:
                self._table_rows.append(self._current_row)
            self._current_row = None
        elif t == "table" and self._in_table:
            self._in_table = False
            rows = self._table_rows
            self._table_rows = []
            if rows:
                col_count = max(len(r) for r in rows)
                norm_rows = [
                    [c.replace("|", "\\|") for c in (r + [""] * (col_count - len(r)))]
                    for r in rows
                ]
                header = "| " + " | ".join(norm_rows[0]) + " |"
                sep = "| " + " | ".join("---" for _ in range(col_count)) + " |"
                body = ["| " + " | ".join(r) + " |" for r in norm_rows[1:]]
                self._chunks.append("\n".join([header, sep, *body]) + "\n\n")

    def handle_data(self, data: str) -> None:
        if self._in_pre or self._in_code:
            self._append_text(data)
            return
        if self._cell_buf is not None:
            self._append_text(data)
            return
        if not data:
            return
        if not data.strip() and not self._chunks and self._in_bq_buf is None:
            return
        if data == "\n" and self._chunks and self._chunks[-1].endswith("\n"):
            return
        self._append_text(data)

    def get_markdown(self) -> str:
        """Return normalized Markdown text."""
        raw = "".join(self._chunks)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip()


def html_to_markdown(raw_html: str) -> str:
    """Sanitize HTML and serialize semantic structure into clean Markdown."""
    clean_html = sanitize_html(raw_html)
    serializer = _MarkdownSerializer()
    serializer.feed(clean_html)
    serializer.close()
    return serializer.get_markdown()
