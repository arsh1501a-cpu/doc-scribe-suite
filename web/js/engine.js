/**
 * DocScribe Suite — Zero-dependency client conversion & validation engine.
 * Handles safe Markdown <-> HTML, RFC-4180 CSV, GFM tables, SQLite schema previews,
 * and deterministic document telemetry purely in memory.
 */
const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SAFE_LANG_PATTERN = /^[A-Za-z0-9_+-]{1,32}$/;
const ALLOWED_HTML_TAGS = new Set([
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "p",
    "br",
    "hr",
    "strong",
    "b",
    "em",
    "i",
    "del",
    "s",
    "code",
    "pre",
    "blockquote",
    "ul",
    "ol",
    "li",
    "a",
    "img",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
]);
const DROP_SUBTREE_TAGS = new Set([
    "script",
    "style",
    "iframe",
    "object",
    "embed",
    "svg",
    "math",
    "noscript",
    "template",
    "base",
    "form",
]);
const VOID_HTML_TAGS = new Set(["br", "hr", "img", "input", "meta", "link"]);
const NAMED_ENTITIES = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
};
/** Escapes HTML special characters to prevent markup injection. */
export function escapeHtml(text) {
    return text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}
/** Decodes common HTML named and numeric character entities safely. */
export function unescapeHtml(text) {
    return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z]+);/g, (full, entity) => {
        if (entity.startsWith("#x") || entity.startsWith("#X")) {
            const code = Number.parseInt(entity.slice(2), 16);
            if (Number.isFinite(code) && code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff)) {
                return String.fromCodePoint(code);
            }
            return full;
        }
        if (entity.startsWith("#")) {
            const code = Number.parseInt(entity.slice(1), 10);
            if (Number.isFinite(code) && code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff)) {
                return String.fromCodePoint(code);
            }
            return full;
        }
        const mapped = NAMED_ENTITIES[entity.toLowerCase()];
        return mapped !== undefined ? mapped : full;
    });
}
function stripControlChars(value) {
    let out = "";
    for (let i = 0; i < value.length; i += 1) {
        const code = value.charCodeAt(i);
        if (code >= 0x20 && code !== 0x7f) {
            out += value[i];
        }
    }
    return out;
}
/**
 * Validates URLs against an explicit allowlist:
 * `http:`, `https:`, `mailto:`, `#anchors`, and non-protocol-relative paths.
 * Returns empty string for blocked schemes (`javascript:`, `data:`, `vbscript:`, etc.).
 */
export function sanitizeUrl(rawUrl) {
    const decoded = unescapeHtml(rawUrl).trim();
    const compact = stripControlChars(decoded).trim();
    if (!compact) {
        return "";
    }
    if (compact.startsWith("//")) {
        return "";
    }
    if (compact.startsWith("#") || compact.startsWith("/")) {
        return compact;
    }
    const colonIdx = compact.indexOf(":");
    const slashIdx = compact.indexOf("/");
    const queryIdx = compact.indexOf("?");
    const hashIdx = compact.indexOf("#");
    let firstBoundary = compact.length;
    if (slashIdx !== -1)
        firstBoundary = Math.min(firstBoundary, slashIdx);
    if (queryIdx !== -1)
        firstBoundary = Math.min(firstBoundary, queryIdx);
    if (hashIdx !== -1)
        firstBoundary = Math.min(firstBoundary, hashIdx);
    if (colonIdx !== -1 && colonIdx < firstBoundary) {
        const scheme = compact.slice(0, colonIdx + 1).toLowerCase();
        if (scheme === "http:" || scheme === "https:" || scheme === "mailto:") {
            return compact;
        }
        return "";
    }
    return compact;
}
function normalizeNewlines(text) {
    return text.replace(/\r\n?/g, "\n");
}
function renderInlineMarkdown(text) {
    const codeSpans = [];
    let tokenized = text.replace(/(`+)([^`]*?)\1/g, (_m, _ticks, code) => {
        const idx = codeSpans.length;
        codeSpans.push(`<code>${escapeHtml(code)}</code>`);
        return `\u0000CODE${idx}\u0000`;
    });
    const linksAndImages = [];
    tokenized = tokenized.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"([^"]*)")?\)/g, (_m, alt, rawUrl, title) => {
        const safeUrl = sanitizeUrl(rawUrl);
        const safeAlt = escapeHtml(alt);
        const idx = linksAndImages.length;
        if (!safeUrl || safeUrl.startsWith("mailto:")) {
            linksAndImages.push(safeAlt);
        }
        else {
            const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
            linksAndImages.push(`<img src="${escapeHtml(safeUrl)}" alt="${safeAlt}"${titleAttr}>`);
        }
        return `\u0000LINK${idx}\u0000`;
    });
    tokenized = tokenized.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+"([^"]*)")?\)/g, (_m, label, rawUrl, title) => {
        const safeUrl = sanitizeUrl(rawUrl);
        const safeLabel = renderInlineFormattingOnly(label, codeSpans);
        const idx = linksAndImages.length;
        if (!safeUrl) {
            linksAndImages.push(safeLabel);
        }
        else {
            const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
            const external = safeUrl.startsWith("http://") || safeUrl.startsWith("https://")
                ? ' target="_blank" rel="noopener noreferrer"'
                : ' rel="noopener noreferrer"';
            linksAndImages.push(`<a href="${escapeHtml(safeUrl)}"${titleAttr}${external}>${safeLabel}</a>`);
        }
        return `\u0000LINK${idx}\u0000`;
    });
    let rendered = renderInlineFormattingOnly(tokenized, codeSpans);
    rendered = rendered.replace(/\u0000LINK(\d+)\u0000/g, (_m, idx) => {
        return linksAndImages[Number.parseInt(idx, 10)] ?? "";
    });
    return rendered;
}
function renderInlineFormattingOnly(text, codeSpans) {
    let escaped = escapeHtml(text);
    escaped = escaped.replace(/\*\*\*([^*]+?)\*\*\*/g, "<strong><em>$1</em></strong>");
    escaped = escaped.replace(/___([^_]+?)___/g, "<strong><em>$1</em></strong>");
    escaped = escaped.replace(/\*\*([^*]+?)\*\*/g, "<strong>$1</strong>");
    escaped = escaped.replace(/(^|[^A-Za-z0-9_])__([^_]+?)__(?=[^A-Za-z0-9_]|$)/g, "$1<strong>$2</strong>");
    escaped = escaped.replace(/\*([^*\n]+?)\*/g, "<em>$1</em>");
    escaped = escaped.replace(/(^|[^A-Za-z0-9_])_([^_\n]+?)_(?=[^A-Za-z0-9_]|$)/g, "$1<em>$2</em>");
    escaped = escaped.replace(/~~([^~]+?)~~/g, "<del>$1</del>");
    escaped = escaped.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => {
        return codeSpans[Number.parseInt(idx, 10)] ?? "";
    });
    return escaped;
}
function splitMarkdownTableRow(line) {
    const trimmed = line.trim();
    if (!trimmed.includes("|")) {
        return null;
    }
    let inner = trimmed;
    if (inner.startsWith("|")) {
        inner = inner.slice(1);
    }
    if (inner.endsWith("|") && !inner.endsWith("\\|")) {
        inner = inner.slice(0, -1);
    }
    const cells = [];
    let current = "";
    for (let i = 0; i < inner.length; i += 1) {
        const ch = inner[i];
        if (ch === "\\" && i + 1 < inner.length && inner[i + 1] === "|") {
            current += "|";
            i += 1;
            continue;
        }
        if (ch === "|") {
            cells.push(current.trim());
            current = "";
            continue;
        }
        current += ch;
    }
    cells.push(current.trim());
    return cells;
}
function parseTableSeparatorRow(line, expectedCols) {
    const cells = splitMarkdownTableRow(line);
    if (!cells || cells.length === 0) {
        return null;
    }
    if (cells.length !== expectedCols && expectedCols > 1) {
        return null;
    }
    const alignments = [];
    for (const cell of cells) {
        if (!/^:?-{3,}:?$/.test(cell)) {
            return null;
        }
        if (cell.startsWith(":") && cell.endsWith(":")) {
            alignments.push("center");
        }
        else if (cell.endsWith(":")) {
            alignments.push("right");
        }
        else if (cell.startsWith(":")) {
            alignments.push("left");
        }
        else {
            alignments.push("");
        }
    }
    return alignments;
}
function isHorizontalRule(line) {
    const trimmed = line.trim();
    return /^(?:[-*_]\s*){3,}$/.test(trimmed);
}
/**
 * Converts Markdown (GFM headings, emphasis, code blocks, lists, blockquotes,
 * allowlisted links, and tables) into XSS-safe HTML with entity escaping.
 */
export function markdownToSafeHtml(md) {
    const lines = normalizeNewlines(md).split("\n");
    const blocks = [];
    let i = 0;
    while (i < lines.length) {
        const line = lines[i];
        const trimmed = line.trim();
        if (!trimmed) {
            i += 1;
            continue;
        }
        const fenceMatch = /^(`{3,}|~{3,})\s*([^\s`~]*)\s*$/.exec(trimmed);
        if (fenceMatch) {
            const fence = fenceMatch[1];
            const fenceChar = fence[0];
            const langRaw = fenceMatch[2] ?? "";
            const codeLines = [];
            i += 1;
            while (i < lines.length) {
                const closeTrim = lines[i].trim();
                if (closeTrim.startsWith(fenceChar.repeat(fence.length)) && /^[`~]+$/.test(closeTrim)) {
                    i += 1;
                    break;
                }
                codeLines.push(lines[i]);
                i += 1;
            }
            const langClass = SAFE_LANG_PATTERN.test(langRaw)
                ? ` class="language-${escapeHtml(langRaw)}"`
                : "";
            blocks.push(`<pre><code${langClass}>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
            continue;
        }
        const headingMatch = /^(#{1,6})\s+(.+?)\s*#*\s*$/.exec(trimmed);
        if (headingMatch) {
            const level = headingMatch[1].length;
            blocks.push(`<h${level}>${renderInlineMarkdown(headingMatch[2])}</h${level}>`);
            i += 1;
            continue;
        }
        if (isHorizontalRule(line)) {
            blocks.push("<hr>");
            i += 1;
            continue;
        }
        if (i + 1 < lines.length) {
            const headerCells = splitMarkdownTableRow(line);
            if (headerCells && headerCells.length > 0) {
                const aligns = parseTableSeparatorRow(lines[i + 1], headerCells.length);
                if (aligns) {
                    i += 2;
                    const bodyRows = [];
                    while (i < lines.length) {
                        const nextTrim = lines[i].trim();
                        if (!nextTrim || !nextTrim.includes("|")) {
                            break;
                        }
                        const rowCells = splitMarkdownTableRow(lines[i]);
                        if (!rowCells) {
                            break;
                        }
                        bodyRows.push(rowCells);
                        i += 1;
                    }
                    const thHtml = headerCells
                        .map((cell, idx) => {
                        const align = aligns[idx] ? ` style="text-align:${aligns[idx]}"` : "";
                        return `<th${align}>${renderInlineMarkdown(cell)}</th>`;
                    })
                        .join("");
                    const rowsHtml = bodyRows
                        .map((row) => {
                        const cellsHtml = headerCells
                            .map((_, idx) => {
                            const align = aligns[idx] ? ` style="text-align:${aligns[idx]}"` : "";
                            const val = row[idx] ?? "";
                            return `<td${align}>${renderInlineMarkdown(val)}</td>`;
                        })
                            .join("");
                        return `<tr>${cellsHtml}</tr>`;
                    })
                        .join("");
                    blocks.push(`<table class="docscribe-table"><thead><tr>${thHtml}</tr></thead><tbody>${rowsHtml}</tbody></table>`);
                    continue;
                }
            }
        }
        if (/^\s*>\s?/.test(line)) {
            const quoteLines = [];
            while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
                quoteLines.push(lines[i].replace(/^\s*>\s?/, ""));
                i += 1;
            }
            const innerHtml = markdownToSafeHtml(quoteLines.join("\n"));
            blocks.push(`<blockquote>${innerHtml}</blockquote>`);
            continue;
        }
        const ulMatch = /^\s*[-*+]\s+(.+)$/.exec(line);
        if (ulMatch) {
            const items = [];
            while (i < lines.length) {
                const itemMatch = /^\s*[-*+]\s+(.+)$/.exec(lines[i]);
                if (!itemMatch)
                    break;
                items.push(`<li>${renderInlineMarkdown(itemMatch[1])}</li>`);
                i += 1;
            }
            blocks.push(`<ul>${items.join("")}</ul>`);
            continue;
        }
        const olMatch = /^\s*\d+\.\s+(.+)$/.exec(line);
        if (olMatch) {
            const items = [];
            while (i < lines.length) {
                const itemMatch = /^\s*\d+\.\s+(.+)$/.exec(lines[i]);
                if (!itemMatch)
                    break;
                items.push(`<li>${renderInlineMarkdown(itemMatch[1])}</li>`);
                i += 1;
            }
            blocks.push(`<ol>${items.join("")}</ol>`);
            continue;
        }
        const paraLines = [];
        while (i < lines.length) {
            const cur = lines[i];
            const curTrim = cur.trim();
            if (!curTrim ||
                /^(`{3,}|~{3,})/.test(curTrim) ||
                /^#{1,6}\s+/.test(curTrim) ||
                isHorizontalRule(cur) ||
                /^\s*>\s?/.test(cur) ||
                /^\s*[-*+]\s+/.test(cur) ||
                /^\s*\d+\.\s+/.test(cur)) {
                break;
            }
            if (i + 1 < lines.length) {
                const potentialHdr = splitMarkdownTableRow(cur);
                if (potentialHdr && parseTableSeparatorRow(lines[i + 1], potentialHdr.length)) {
                    break;
                }
            }
            paraLines.push(curTrim);
            i += 1;
        }
        if (paraLines.length > 0) {
            blocks.push(`<p>${renderInlineMarkdown(paraLines.join(" "))}</p>`);
        }
        else {
            i += 1;
        }
    }
    return blocks.join("\n");
}
function parseHtmlAttributes(rawAttrText) {
    const attrs = {};
    let idx = 0;
    const len = rawAttrText.length;
    while (idx < len) {
        while (idx < len && /\s/.test(rawAttrText[idx]))
            idx += 1;
        if (idx >= len)
            break;
        const nameStart = idx;
        while (idx < len && !/[\s=/>]/.test(rawAttrText[idx]))
            idx += 1;
        const name = rawAttrText.slice(nameStart, idx).toLowerCase();
        if (!name) {
            idx += 1;
            continue;
        }
        while (idx < len && /\s/.test(rawAttrText[idx]))
            idx += 1;
        if (rawAttrText[idx] !== "=") {
            attrs[name] = "";
            continue;
        }
        idx += 1;
        while (idx < len && /\s/.test(rawAttrText[idx]))
            idx += 1;
        let value = "";
        const quote = rawAttrText[idx];
        if (quote === '"' || quote === "'") {
            idx += 1;
            const valStart = idx;
            while (idx < len && rawAttrText[idx] !== quote)
                idx += 1;
            value = rawAttrText.slice(valStart, idx);
            if (rawAttrText[idx] === quote)
                idx += 1;
        }
        else {
            const valStart = idx;
            while (idx < len && !/[\s>]/.test(rawAttrText[idx]))
                idx += 1;
            value = rawAttrText.slice(valStart, idx);
        }
        attrs[name] = unescapeHtml(value);
    }
    return attrs;
}
function parseHtmlToSimpleTree(html) {
    const root = { kind: "element", tag: "body", attrs: {}, children: [] };
    const stack = [root];
    let idx = 0;
    const len = html.length;
    while (idx < len) {
        const lt = html.indexOf("<", idx);
        if (lt === -1) {
            const text = unescapeHtml(html.slice(idx));
            if (text)
                stack[stack.length - 1].children.push({ kind: "text", text });
            break;
        }
        if (lt > idx) {
            const text = unescapeHtml(html.slice(idx, lt));
            if (text)
                stack[stack.length - 1].children.push({ kind: "text", text });
        }
        if (html.startsWith("<!--", lt)) {
            const endComment = html.indexOf("-->", lt + 4);
            idx = endComment === -1 ? len : endComment + 3;
            continue;
        }
        if (html.startsWith("<!", lt) || html.startsWith("<?", lt)) {
            const endDecl = html.indexOf(">", lt + 2);
            idx = endDecl === -1 ? len : endDecl + 1;
            continue;
        }
        const gt = findTagCloseIndex(html, lt + 1);
        if (gt === -1) {
            const text = unescapeHtml(html.slice(lt));
            if (text)
                stack[stack.length - 1].children.push({ kind: "text", text });
            break;
        }
        const inside = html.slice(lt + 1, gt).trim();
        idx = gt + 1;
        if (!inside)
            continue;
        if (inside.startsWith("/")) {
            const closeTag = inside.slice(1).trim().toLowerCase();
            for (let s = stack.length - 1; s >= 1; s -= 1) {
                if (stack[s].tag === closeTag) {
                    stack.length = s;
                    break;
                }
            }
            continue;
        }
        const selfClosing = inside.endsWith("/");
        const cleanInside = selfClosing ? inside.slice(0, -1).trim() : inside;
        const spaceIdx = cleanInside.search(/\s/);
        const tag = (spaceIdx === -1 ? cleanInside : cleanInside.slice(0, spaceIdx)).toLowerCase();
        const attrText = spaceIdx === -1 ? "" : cleanInside.slice(spaceIdx + 1);
        if (!/^[a-z][a-z0-9-]*$/.test(tag)) {
            continue;
        }
        if (DROP_SUBTREE_TAGS.has(tag)) {
            if (!selfClosing) {
                const closeNeedle = `</${tag}`;
                const lowerHtml = html.toLowerCase();
                const closePos = lowerHtml.indexOf(closeNeedle, idx);
                if (closePos !== -1) {
                    const closeEnd = html.indexOf(">", closePos);
                    idx = closeEnd === -1 ? len : closeEnd + 1;
                }
            }
            continue;
        }
        const node = {
            kind: "element",
            tag,
            attrs: parseHtmlAttributes(attrText),
            children: [],
        };
        stack[stack.length - 1].children.push(node);
        if (!selfClosing && !VOID_HTML_TAGS.has(tag)) {
            stack.push(node);
        }
    }
    return root;
}
function findTagCloseIndex(html, start) {
    let quote = null;
    for (let i = start; i < html.length; i += 1) {
        const ch = html[i];
        if (quote !== null) {
            if (ch === quote)
                quote = null;
            continue;
        }
        if (ch === '"' || ch === "'") {
            quote = ch;
            continue;
        }
        if (ch === ">") {
            return i;
        }
    }
    return -1;
}
function domNodeToSimpleNode(domNode) {
    if (domNode.nodeType === 3) {
        return { kind: "text", text: domNode.textContent ?? "" };
    }
    if (domNode.nodeType !== 1) {
        return null;
    }
    const el = domNode;
    const tag = el.tagName.toLowerCase();
    if (DROP_SUBTREE_TAGS.has(tag)) {
        return null;
    }
    const attrs = {};
    for (let i = 0; i < el.attributes.length; i += 1) {
        const attr = el.attributes.item(i);
        if (attr) {
            const name = attr.name.toLowerCase();
            if (!name.startsWith("on")) {
                attrs[name] = attr.value;
            }
        }
    }
    const children = [];
    for (let i = 0; i < el.childNodes.length; i += 1) {
        const child = domNodeToSimpleNode(el.childNodes[i]);
        if (child)
            children.push(child);
    }
    return { kind: "element", tag, attrs, children };
}
function parseHtmlSafely(html) {
    if (typeof DOMParser !== "undefined") {
        const doc = new DOMParser().parseFromString(html, "text/html");
        if (doc && doc.body) {
            const converted = domNodeToSimpleNode(doc.body);
            if (converted && converted.kind === "element") {
                return converted;
            }
        }
    }
    return parseHtmlToSimpleTree(html);
}
function extractPlainText(node) {
    if (node.kind === "text") {
        return node.text;
    }
    if (node.tag === "br") {
        return "\n";
    }
    return node.children.map(extractPlainText).join("");
}
function renderHtmlNodeInline(node) {
    if (node.kind === "text") {
        return node.text.replace(/\s+/g, " ");
    }
    const tag = node.tag;
    if (tag === "br") {
        return "  \n";
    }
    if (tag === "code") {
        const raw = extractPlainText(node).replace(/\n+/g, " ").trim();
        const fence = raw.includes("`") ? "``" : "`";
        return raw.includes("`") ? `${fence} ${raw} ${fence}` : `${fence}${raw}${fence}`;
    }
    if (tag === "img") {
        const safeSrc = sanitizeUrl(node.attrs.src ?? "");
        const alt = (node.attrs.alt ?? "").trim();
        if (!safeSrc || safeSrc.startsWith("mailto:")) {
            return alt;
        }
        return `![${alt}](${safeSrc})`;
    }
    const inner = node.children.map(renderHtmlNodeInline).join("");
    if (tag === "strong" || tag === "b") {
        const t = inner.trim();
        return t ? `**${t}**` : "";
    }
    if (tag === "em" || tag === "i") {
        const t = inner.trim();
        return t ? `*${t}*` : "";
    }
    if (tag === "del" || tag === "s") {
        const t = inner.trim();
        return t ? `~~${t}~~` : "";
    }
    if (tag === "a") {
        const label = inner.trim();
        const safeHref = sanitizeUrl(node.attrs.href ?? "");
        if (!safeHref) {
            return label;
        }
        return `[${label || safeHref}](${safeHref})`;
    }
    return inner;
}
function collectTableRows(tableNode) {
    const allRows = [];
    const visit = (node, inThead) => {
        for (const child of node.children) {
            if (child.kind !== "element")
                continue;
            if (child.tag === "thead") {
                visit(child, true);
            }
            else if (child.tag === "tbody" || child.tag === "tfoot") {
                visit(child, false);
            }
            else if (child.tag === "tr") {
                const cells = [];
                let hasTh = false;
                for (const cellNode of child.children) {
                    if (cellNode.kind !== "element")
                        continue;
                    if (cellNode.tag === "th" || cellNode.tag === "td") {
                        if (cellNode.tag === "th")
                            hasTh = true;
                        const txt = cellNode.children
                            .map(renderHtmlNodeInline)
                            .join("")
                            .replace(/\s+/g, " ")
                            .trim();
                        cells.push(txt);
                    }
                }
                if (cells.length > 0) {
                    allRows.push({ cells, isHeader: inThead || hasTh });
                }
            }
        }
    };
    visit(tableNode, false);
    if (allRows.length === 0) {
        return { headers: [], rows: [] };
    }
    const headers = allRows[0].cells;
    const rows = allRows.slice(1).map((r) => r.cells);
    return { headers, rows };
}
function renderHtmlList(listNode, ordered, depth) {
    const indent = "  ".repeat(depth);
    const lines = [];
    let counter = 1;
    for (const child of listNode.children) {
        if (child.kind !== "element" || child.tag !== "li")
            continue;
        const inlineParts = [];
        const nestedParts = [];
        for (const liChild of child.children) {
            if (liChild.kind === "element" && (liChild.tag === "ul" || liChild.tag === "ol")) {
                nestedParts.push(renderHtmlList(liChild, liChild.tag === "ol", depth + 1));
            }
            else {
                inlineParts.push(renderHtmlNodeInline(liChild));
            }
        }
        const prefix = ordered ? `${counter}. ` : "- ";
        const text = inlineParts.join("").replace(/\s+/g, " ").trim();
        lines.push(`${indent}${prefix}${text}`);
        if (nestedParts.length > 0) {
            lines.push(...nestedParts);
        }
        counter += 1;
    }
    return lines.join("\n");
}
function renderHtmlBlockChildren(children) {
    const blocks = [];
    let inlineBuffer = [];
    const flushInline = () => {
        const joined = inlineBuffer.join("").replace(/[ \t]+/g, " ").trim();
        if (joined) {
            blocks.push(joined);
        }
        inlineBuffer = [];
    };
    for (const node of children) {
        if (node.kind === "text") {
            inlineBuffer.push(node.text);
            continue;
        }
        const tag = node.tag;
        if (DROP_SUBTREE_TAGS.has(tag)) {
            continue;
        }
        const isBlock = /^h[1-6]$/.test(tag) ||
            tag === "p" ||
            tag === "div" ||
            tag === "section" ||
            tag === "article" ||
            tag === "header" ||
            tag === "footer" ||
            tag === "main" ||
            tag === "pre" ||
            tag === "blockquote" ||
            tag === "ul" ||
            tag === "ol" ||
            tag === "table" ||
            tag === "hr";
        if (!isBlock) {
            inlineBuffer.push(renderHtmlNodeInline(node));
            continue;
        }
        flushInline();
        if (/^h([1-6])$/.test(tag)) {
            const level = Number.parseInt(tag.slice(1), 10);
            const txt = node.children.map(renderHtmlNodeInline).join("").replace(/\s+/g, " ").trim();
            if (txt)
                blocks.push(`${"#".repeat(level)} ${txt}`);
        }
        else if (tag === "hr") {
            blocks.push("---");
        }
        else if (tag === "pre") {
            const codeEl = node.children.find((c) => c.kind === "element" && c.tag === "code");
            const className = codeEl?.attrs.class ?? node.attrs.class ?? "";
            const langMatch = /language-([A-Za-z0-9_+-]+)/.exec(className);
            const lang = langMatch ? langMatch[1] : "";
            const codeText = normalizeNewlines(extractPlainText(codeEl ?? node)).replace(/\n+$/, "");
            const fence = codeText.includes("```") ? "````" : "```";
            blocks.push(`${fence}${lang}\n${codeText}\n${fence}`);
        }
        else if (tag === "blockquote") {
            const innerMd = renderHtmlBlockChildren(node.children);
            if (innerMd) {
                const quoted = innerMd
                    .split("\n")
                    .map((ln) => (ln ? `> ${ln}` : ">"))
                    .join("\n");
                blocks.push(quoted);
            }
        }
        else if (tag === "ul" || tag === "ol") {
            const listMd = renderHtmlList(node, tag === "ol", 0);
            if (listMd)
                blocks.push(listMd);
        }
        else if (tag === "table") {
            const { headers, rows } = collectTableRows(node);
            if (headers.length > 0) {
                blocks.push(buildMarkdownTableString(headers, rows));
            }
        }
        else {
            const inner = renderHtmlBlockChildren(node.children);
            if (inner)
                blocks.push(inner);
        }
    }
    flushInline();
    return blocks.join("\n\n").replace(/\n{3,}/g, "\n\n").trim();
}
/**
 * Safely converts HTML into clean Markdown using DOMParser (when available) or a
 * deterministic HTML tokenizer, stripping scripts/styles/unsafe URLs.
 */
export function htmlToMarkdown(html) {
    const tree = parseHtmlSafely(normalizeNewlines(html));
    return renderHtmlBlockChildren(tree.children);
}
/**
 * Sanitizes arbitrary HTML into safe allowlisted HTML5 markup without scripts or inline handlers.
 */
export function sanitizeHtml(html) {
    const tree = parseHtmlSafely(normalizeNewlines(html));
    const serializeNode = (node) => {
        if (node.kind === "text") {
            return escapeHtml(node.text);
        }
        if (DROP_SUBTREE_TAGS.has(node.tag)) {
            return "";
        }
        const inner = node.children.map(serializeNode).join("");
        if (!ALLOWED_HTML_TAGS.has(node.tag)) {
            return inner;
        }
        if (node.tag === "br" || node.tag === "hr") {
            return `<${node.tag}>`;
        }
        if (node.tag === "a") {
            const safeHref = sanitizeUrl(node.attrs.href ?? "");
            if (!safeHref)
                return inner;
            const ext = safeHref.startsWith("http://") || safeHref.startsWith("https://")
                ? ' target="_blank" rel="noopener noreferrer"'
                : ' rel="noopener noreferrer"';
            return `<a href="${escapeHtml(safeHref)}"${ext}>${inner}</a>`;
        }
        if (node.tag === "img") {
            const safeSrc = sanitizeUrl(node.attrs.src ?? "");
            const alt = escapeHtml(node.attrs.alt ?? "");
            if (!safeSrc || safeSrc.startsWith("mailto:"))
                return alt;
            return `<img src="${escapeHtml(safeSrc)}" alt="${alt}">`;
        }
        if (node.tag === "table") {
            return `<table class="docscribe-table">${inner}</table>`;
        }
        if (node.tag === "code") {
            const cls = node.attrs.class ?? "";
            const langMatch = /language-([A-Za-z0-9_+-]+)/.exec(cls);
            const clsAttr = langMatch ? ` class="language-${escapeHtml(langMatch[1])}"` : "";
            return `<code${clsAttr}>${inner}</code>`;
        }
        return `<${node.tag}>${inner}</${node.tag}>`;
    };
    return tree.children.map(serializeNode).join("").trim();
}
function validateDelimiter(delimiter) {
    if (delimiter.length !== 1 || delimiter === '"' || delimiter === "\n" || delimiter === "\r") {
        throw new Error("CSV delimiter must be a single non-quote, non-newline character.");
    }
    return delimiter;
}
/**
 * RFC-4180 compliant CSV parser handling quoted fields, escaped quotes,
 * embedded newlines, UTF-8 BOM stripping, and configurable delimiters.
 */
export function parseCsv(text, delimiter = ",") {
    const sep = validateDelimiter(delimiter);
    const cleaned = normalizeNewlines(text.replace(/^\uFEFF/, ""));
    if (!cleaned.trim()) {
        return { headers: [], rows: [] };
    }
    const records = [];
    let row = [];
    let field = "";
    let inQuotes = false;
    let fieldStartedQuoted = false;
    for (let i = 0; i < cleaned.length; i += 1) {
        const ch = cleaned[i];
        if (inQuotes) {
            if (ch === '"') {
                if (i + 1 < cleaned.length && cleaned[i + 1] === '"') {
                    field += '"';
                    i += 1;
                }
                else {
                    inQuotes = false;
                }
            }
            else {
                field += ch;
            }
            continue;
        }
        if (ch === '"' && field.length === 0 && !fieldStartedQuoted) {
            inQuotes = true;
            fieldStartedQuoted = true;
            continue;
        }
        if (ch === sep) {
            row.push(field);
            field = "";
            fieldStartedQuoted = false;
            continue;
        }
        if (ch === "\n") {
            row.push(field);
            records.push(row);
            row = [];
            field = "";
            fieldStartedQuoted = false;
            continue;
        }
        field += ch;
    }
    if (inQuotes) {
        throw new Error("Malformed CSV: unterminated quoted field.");
    }
    if (field.length > 0 || row.length > 0 || fieldStartedQuoted) {
        row.push(field);
        records.push(row);
    }
    while (records.length > 0 &&
        records[records.length - 1].length === 1 &&
        records[records.length - 1][0] === "") {
        records.pop();
    }
    if (records.length === 0) {
        return { headers: [], rows: [] };
    }
    return {
        headers: records[0],
        rows: records.slice(1),
    };
}
function escapeCsvCell(value, delimiter) {
    if (value.includes(delimiter) ||
        value.includes('"') ||
        value.includes("\n") ||
        value.includes("\r")) {
        return `"${value.replace(/"/g, '""')}"`;
    }
    return value;
}
/** Formats headers and rows into an RFC-4180 CSV string. */
export function formatCsv(headers, rows, delimiter = ",") {
    const sep = validateDelimiter(delimiter);
    if (headers.length === 0 && rows.length === 0) {
        return "";
    }
    const allLines = [];
    if (headers.length > 0) {
        allLines.push(headers.map((cell) => escapeCsvCell(String(cell), sep)).join(sep));
    }
    for (const row of rows) {
        allLines.push(row.map((cell) => escapeCsvCell(String(cell), sep)).join(sep));
    }
    return allLines.join("\n");
}
function sanitizeMarkdownCell(value) {
    return value.replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim();
}
function buildMarkdownTableString(headers, rows) {
    if (headers.length === 0) {
        return "";
    }
    const headerLine = `| ${headers.map(sanitizeMarkdownCell).join(" | ")} |`;
    const sepLine = `| ${headers.map(() => "---").join(" | ")} |`;
    const bodyLines = rows.map((row) => {
        const padded = headers.map((_, idx) => sanitizeMarkdownCell(row[idx] ?? ""));
        return `| ${padded.join(" | ")} |`;
    });
    return [headerLine, sepLine, ...bodyLines].join("\n");
}
/** Converts CSV text into a GFM Markdown pipe table. */
export function csvToMarkdownTable(text, delimiter = ",") {
    const { headers, rows } = parseCsv(text, delimiter);
    return buildMarkdownTableString(headers, rows);
}
/** Extracts all GFM tables present in a Markdown string. */
export function extractMarkdownTables(md) {
    const lines = normalizeNewlines(md).split("\n");
    const tables = [];
    let i = 0;
    while (i + 1 < lines.length) {
        const headerCells = splitMarkdownTableRow(lines[i]);
        if (headerCells && headerCells.length > 0) {
            const aligns = parseTableSeparatorRow(lines[i + 1], headerCells.length);
            if (aligns) {
                i += 2;
                const rows = [];
                while (i < lines.length) {
                    const trim = lines[i].trim();
                    if (!trim || !trim.includes("|"))
                        break;
                    const rowCells = splitMarkdownTableRow(lines[i]);
                    if (!rowCells)
                        break;
                    rows.push(headerCells.map((_, idx) => rowCells[idx] ?? ""));
                    i += 1;
                }
                tables.push({ headers: headerCells, rows });
                continue;
            }
        }
        i += 1;
    }
    return tables;
}
/** Extracts the first GFM Markdown table and converts it to CSV. */
export function markdownTableToCsv(md, delimiter = ",") {
    const tables = extractMarkdownTables(md);
    if (tables.length === 0) {
        return "";
    }
    return formatCsv(tables[0].headers, tables[0].rows, delimiter);
}
/** Converts CSV text into an XSS-safe HTML table string. */
export function csvToHtmlTable(text, delimiter = ",") {
    const { headers, rows } = parseCsv(text, delimiter);
    if (headers.length === 0) {
        return "";
    }
    const headHtml = headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("");
    const bodyHtml = rows
        .map((row) => {
        const cells = headers.map((_, idx) => `<td>${escapeHtml(row[idx] ?? "")}</td>`).join("");
        return `<tr>${cells}</tr>`;
    })
        .join("");
    return `<table class="docscribe-table"><thead><tr>${headHtml}</tr></thead><tbody>${bodyHtml}</tbody></table>`;
}
/** Checks SQLite identifier safety (`^[A-Za-z_][A-Za-z0-9_]*$`, non-system). */
export function isValidSqlIdentifier(name) {
    if (!IDENTIFIER_PATTERN.test(name)) {
        return false;
    }
    if (name.toLowerCase().startsWith("sqlite_")) {
        return false;
    }
    return true;
}
/** Normalizes arbitrary header strings into valid SQLite column identifiers. */
export function normalizeSqlIdentifiers(rawHeaders) {
    const used = new Set();
    return rawHeaders.map((raw, idx) => {
        let candidate = raw.trim().replace(/[^A-Za-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
        if (!candidate || /^[0-9]/.test(candidate)) {
            candidate = `col_${candidate || idx + 1}`;
        }
        if (candidate.toLowerCase().startsWith("sqlite_")) {
            candidate = `user_${candidate}`;
        }
        let unique = candidate;
        let suffix = 2;
        while (used.has(unique.toLowerCase())) {
            unique = `${candidate}_${suffix}`;
            suffix += 1;
        }
        used.add(unique.toLowerCase());
        return unique;
    });
}
function inferSqliteColumnType(values) {
    const nonEmpty = values.map((v) => v.trim()).filter((v) => v.length > 0);
    if (nonEmpty.length === 0) {
        return "TEXT";
    }
    if (nonEmpty.every((v) => /^[+-]?\d+$/.test(v))) {
        return "INTEGER";
    }
    if (nonEmpty.every((v) => /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(v))) {
        return "REAL";
    }
    return "TEXT";
}
/**
 * Validates SQLite table and column identifiers against `^[A-Za-z_][A-Za-z0-9_]*$`
 * (rejecting `sqlite_*` system tables) and builds a safe CREATE TABLE + parameterized
 * `?` INSERT preview without interpolating untrusted values into SQL strings.
 */
export function generateSqliteSchemaPreview(tableName, headers, rows) {
    if (!isValidSqlIdentifier(tableName)) {
        throw new Error(`Invalid SQLite table identifier '${tableName}'. Must match ^[A-Za-z_][A-Za-z0-9_]*$ and not start with sqlite_.`);
    }
    if (headers.length === 0) {
        throw new Error("At least one column header is required to build a SQLite schema preview.");
    }
    const seenCols = new Set();
    for (const col of headers) {
        if (!isValidSqlIdentifier(col)) {
            throw new Error(`Invalid SQLite column identifier '${col}'. Must match ^[A-Za-z_][A-Za-z0-9_]*$ and not start with sqlite_.`);
        }
        const lower = col.toLowerCase();
        if (seenCols.has(lower)) {
            throw new Error(`Duplicate SQLite column identifier '${col}'.`);
        }
        seenCols.add(lower);
    }
    const columnDefs = headers.map((col, colIdx) => {
        const colValues = rows.map((r) => r[colIdx] ?? "");
        const affinity = inferSqliteColumnType(colValues);
        return `  "${col}" ${affinity}`;
    });
    const quotedCols = headers.map((col) => `"${col}"`).join(", ");
    const placeholders = headers.map(() => "?").join(", ");
    const sampleCount = Math.min(rows.length, 3);
    const sampleLines = [];
    for (let r = 0; r < sampleCount; r += 1) {
        const bound = headers.map((_, colIdx) => rows[r][colIdx] ?? "");
        sampleLines.push(`--   Row ${r + 1} params: ${JSON.stringify(bound)}`);
    }
    const sections = [
        `PRAGMA trusted_schema = OFF;`,
        `CREATE TABLE IF NOT EXISTS "${tableName}" (`,
        `${columnDefs.join(",\n")}`,
        `);`,
        ``,
        `-- Parameterized statement (bound with ? placeholders):`,
        `INSERT INTO "${tableName}" (${quotedCols}) VALUES (${placeholders});`,
        `-- Total data rows: ${rows.length}`,
    ];
    if (sampleLines.length > 0) {
        sections.push(...sampleLines);
    }
    return sections.join("\n");
}
function fnv1aHex(input) {
    const bytes = new TextEncoder().encode(input);
    let hash = 0x811c9dc5;
    for (let i = 0; i < bytes.length; i += 1) {
        hash ^= bytes[i];
        hash = Math.imul(hash, 0x01000193);
    }
    return (hash >>> 0).toString(16).padStart(8, "0");
}
function countLines(text) {
    if (!text)
        return 0;
    return normalizeNewlines(text).split("\n").length;
}
function countHtmlTables(html) {
    const tree = parseHtmlSafely(html);
    let count = 0;
    const walk = (node) => {
        if (node.tag === "table") {
            count += 1;
        }
        for (const child of node.children) {
            if (child.kind === "element")
                walk(child);
        }
    };
    walk(tree);
    return count;
}
/** Computes character/line/byte counts, FNV-1a hex digests, and detected table counts. */
export function computeTelemetry(inputText, outputText, mode) {
    const encoder = new TextEncoder();
    const inputTables = mode.startsWith("html")
        ? countHtmlTables(inputText)
        : mode.startsWith("csv")
            ? parseCsv(inputText).headers.length > 0
                ? 1
                : 0
            : extractMarkdownTables(inputText).length;
    const outputTables = mode.endsWith("html")
        ? countHtmlTables(outputText)
        : mode.endsWith("csv")
            ? parseCsv(outputText).headers.length > 0
                ? 1
                : 0
            : mode.endsWith("markdown")
                ? extractMarkdownTables(outputText).length
                : 0;
    return {
        mode,
        inputChars: inputText.length,
        outputChars: outputText.length,
        inputLines: countLines(inputText),
        outputLines: countLines(outputText),
        inputBytes: encoder.encode(inputText).length,
        outputBytes: encoder.encode(outputText).length,
        inputDigest: fnv1aHex(inputText),
        outputDigest: fnv1aHex(outputText),
        inputTables,
        outputTables,
    };
}
/** Runs end-to-end deterministic client conversions across Markdown, HTML, CSV, and SQLite preview. */
export function convertClientDocument(inputText, sourceFormat, targetFormat, options) {
    const delimiter = options?.delimiter ?? ",";
    const tableName = (options?.tableName ?? "documents").trim() || "documents";
    const mode = `${sourceFormat}->${targetFormat}`;
    let outputText = "";
    let formattedHtml = "";
    let tableData = null;
    if (sourceFormat === "markdown") {
        const tables = extractMarkdownTables(inputText);
        if (tables.length > 0) {
            tableData = tables[0];
        }
        if (targetFormat === "html") {
            outputText = markdownToSafeHtml(inputText);
            formattedHtml = outputText;
        }
        else if (targetFormat === "csv") {
            outputText = markdownTableToCsv(inputText, delimiter);
            formattedHtml = outputText ? csvToHtmlTable(outputText, delimiter) : "";
        }
        else if (targetFormat === "sqlite") {
            if (!tableData) {
                throw new Error("No Markdown GFM table found to build SQLite schema preview.");
            }
            const cols = normalizeSqlIdentifiers(tableData.headers);
            outputText = generateSqliteSchemaPreview(tableName, cols, tableData.rows);
            formattedHtml = `<pre><code>${escapeHtml(outputText)}</code></pre>`;
        }
        else {
            outputText = normalizeNewlines(inputText).trim();
            formattedHtml = markdownToSafeHtml(outputText);
        }
    }
    else if (sourceFormat === "html") {
        const md = htmlToMarkdown(inputText);
        const tables = extractMarkdownTables(md);
        if (tables.length > 0) {
            tableData = tables[0];
        }
        if (targetFormat === "markdown") {
            outputText = md;
            formattedHtml = markdownToSafeHtml(md);
        }
        else if (targetFormat === "csv") {
            outputText = markdownTableToCsv(md, delimiter);
            formattedHtml = outputText ? csvToHtmlTable(outputText, delimiter) : "";
        }
        else if (targetFormat === "sqlite") {
            if (!tableData) {
                throw new Error("No HTML table found to build SQLite schema preview.");
            }
            const cols = normalizeSqlIdentifiers(tableData.headers);
            outputText = generateSqliteSchemaPreview(tableName, cols, tableData.rows);
            formattedHtml = `<pre><code>${escapeHtml(outputText)}</code></pre>`;
        }
        else {
            outputText = sanitizeHtml(inputText);
            formattedHtml = outputText;
        }
    }
    else if (sourceFormat === "csv") {
        const parsed = parseCsv(inputText, delimiter);
        if (parsed.headers.length > 0) {
            tableData = parsed;
        }
        if (targetFormat === "markdown") {
            outputText = csvToMarkdownTable(inputText, delimiter);
            formattedHtml = markdownToSafeHtml(outputText);
        }
        else if (targetFormat === "html") {
            outputText = csvToHtmlTable(inputText, delimiter);
            formattedHtml = outputText;
        }
        else if (targetFormat === "sqlite") {
            if (parsed.headers.length === 0) {
                throw new Error("CSV input is empty; provide headers and rows for SQLite schema preview.");
            }
            const cols = normalizeSqlIdentifiers(parsed.headers);
            outputText = generateSqliteSchemaPreview(tableName, cols, parsed.rows);
            formattedHtml = `<pre><code>${escapeHtml(outputText)}</code></pre>`;
        }
        else {
            outputText = formatCsv(parsed.headers, parsed.rows, delimiter);
            formattedHtml = outputText ? csvToHtmlTable(outputText, delimiter) : "";
        }
    }
    else {
        throw new Error(`Unsupported source format '${sourceFormat}' for client-side conversion.`);
    }
    return {
        outputText,
        formattedHtml,
        tableData,
        telemetry: computeTelemetry(inputText, outputText, mode),
    };
}
