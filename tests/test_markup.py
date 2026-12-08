"""TDD tests for Markdown and sanitized HTML bidirectional conversion."""

from __future__ import annotations

from docscribe_suite.markup import html_to_markdown, markdown_to_html, sanitize_html


def test_markdown_to_html_standalone_and_fragment() -> None:
    md = "# Project Overview\n\nThis has **bold**, *italic*, and `code`.\n"
    full_html = markdown_to_html(md, standalone=True, title="Doc <One>")
    assert full_html.startswith("<!DOCTYPE html>")
    assert "<title>Doc &lt;One&gt;</title>" in full_html
    assert "<h1>Project Overview</h1>" in full_html
    assert "<strong>bold</strong>" in full_html
    assert "<em>italic</em>" in full_html
    assert "<code>code</code>" in full_html

    frag = markdown_to_html(md, standalone=False)
    assert "<!DOCTYPE html>" not in frag
    assert "<h1>Project Overview</h1>" in frag


def test_markdown_raw_html_disabled_blocks_script_injection() -> None:
    md = '# Safe\n\n<script>alert("xss")</script>\n\n[link](https://example.org)\n'
    rendered = markdown_to_html(md, standalone=False)
    assert "<script" not in rendered.lower()
    assert "&lt;script&gt;" in rendered
    assert 'href="https://example.org"' in rendered


def test_sanitize_html_drops_dangerous_tags_and_inner_content() -> None:
    dirty = (
        '<div>'
        "<script>window.pwned = true; alert(1);</script>"
        "<style>body { background: url(javascript:alert(1)); }</style>"
        '<iframe src="https://evil.example">fallback</iframe>'
        '<object data="x.swf">obj</object>'
        '<embed src="x.swf">'
        '<svg onload="alert(1)"><circle cx="5" cy="5" r="4"></circle><script>bad()</script></svg>'
        '<base href="https://evil.example/">'
        '<meta http-equiv="refresh" content="0;url=https://evil.example">'
        '<link rel="stylesheet" href="https://evil.example/a.css">'
        '<form action="https://evil.example"><input type="text" value="x">'
        "<button>Go</button><textarea>t</textarea><select><option>1</option></select></form>"
        "<p>Keep this safe text.</p>"
        "</div>"
    )
    clean = sanitize_html(dirty)
    for forbidden in (
        "<script",
        "window.pwned",
        "<style",
        "<iframe",
        "fallback",
        "<object",
        "<embed",
        "<svg",
        "<circle",
        "<base",
        "<meta",
        "<link",
        "<form",
        "<input",
        "<button",
        "<textarea",
        "<select",
    ):
        assert forbidden not in clean
    assert "<p>Keep this safe text.</p>" in clean


def test_sanitize_html_strips_event_handlers_style_and_obfuscated_urls() -> None:
    dirty = (
        '<p onclick="alert(1)" style="color:red" onmouseover="steal()">'
        '<a href="javascript:alert(1)">bad1</a> '
        '<a href="&#106;&#97;vascript:alert(2)">bad2</a> '
        '<a href="&#x6a;ava&#x09;script:alert(3)">bad3</a> '
        '<a href="data:text/html;base64,PHNjcmlwdD4=">bad4</a> '
        '<a href="https://docs.example.org/guide?a=1&b=2">good_https</a> '
        '<a href="mailto:team@example.org">good_mail</a> '
        '<a href="#section-2">good_frag</a> '
        '<a href="docs/intro.html">good_rel</a>'
        "</p>"
        '<img src="java&#x0a;script:alert(4)" alt="badimg" onerror="alert(5)">'
        '<img src="assets/logo.png" alt="Logo">'
    )
    clean = sanitize_html(dirty)
    assert "onclick" not in clean.lower()
    assert "onmouseover" not in clean.lower()
    assert "onerror" not in clean.lower()
    assert "style=" not in clean.lower()
    assert "javascript:" not in clean.lower()
    assert "data:text/html" not in clean.lower()
    assert 'href="https://docs.example.org/guide?a=1&amp;b=2"' in clean
    assert 'href="mailto:team@example.org"' in clean
    assert 'href="#section-2"' in clean
    assert 'href="docs/intro.html"' in clean
    assert 'src="assets/logo.png"' in clean
    assert 'alt="Logo"' in clean


def test_sanitize_html_blocks_colon_relative_and_protocol_relative_urls() -> None:
    dirty = (
        '<p><a href="foo:bar">colon</a> '
        '<a href="//evil.example/path">proto_rel</a> '
        '<img src="pic.webp" alt="ok"></p>'
    )
    clean = sanitize_html(dirty)
    assert "foo:bar" not in clean
    assert "//evil.example" not in clean
    assert '<img src="pic.webp" alt="ok">' in clean

    md_back = html_to_markdown(clean)
    assert "![ok](pic.webp)" in md_back


def test_sanitize_html_void_tags_emit_without_bogus_end_tags() -> None:
    raw = '<p>Line1<br>Line2</p><hr><img src="a.png" alt="pic"></br></img><wbr>'
    clean = sanitize_html(raw)
    assert "<br>" in clean
    assert "<hr>" in clean
    assert '<img src="a.png" alt="pic">' in clean
    assert "<wbr>" in clean
    assert "</br>" not in clean
    assert "</hr>" not in clean
    assert "</img>" not in clean
    assert "</wbr>" not in clean


def test_html_to_markdown_roundtrip_preserves_structure() -> None:
    original_md = (
        "# Architecture\n\n"
        "Paragraph with **bold**, *italic*, `inline_code`, and [link](https://example.com).\n\n"
        "> Quoted note.\n\n"
        "- Item A\n"
        "- Item B\n\n"
        "1. First\n"
        "2. Second\n\n"
        "```python\n"
        "def add(a, b):\n"
        "    return a + b\n"
        "```\n\n"
        "---\n\n"
        "| Name | Role |\n"
        "| --- | --- |\n"
        "| Ada | Engineer |\n"
        "| Grace | Compiler |\n"
    )
    html_doc = markdown_to_html(original_md, standalone=True, title="Ignore Title")
    roundtrip = html_to_markdown(html_doc)

    assert "Ignore Title" not in roundtrip
    assert "# Architecture" in roundtrip
    assert "**bold**" in roundtrip
    assert "*italic*" in roundtrip
    assert "`inline_code`" in roundtrip
    assert "[link](https://example.com)" in roundtrip
    assert "> Quoted note." in roundtrip
    assert "- Item A" in roundtrip
    assert "1. First" in roundtrip
    assert "2. Second" in roundtrip
    assert "```python" in roundtrip
    assert "return a + b" in roundtrip
    assert "---" in roundtrip
    assert "| Name | Role |" in roundtrip
    assert "| Ada | Engineer |" in roundtrip
    assert "| Grace | Compiler |" in roundtrip
