import { convertClientDocument, isValidSqlIdentifier, sanitizeUrl, } from "./engine.js";
const SAMPLE_MARKDOWN = `# Q4 Vendor Compliance Summary

Prepared for **Operations & Legal Review** — generated offline with zero external uploads.

> All figures below are verified from deterministic CSV exports.

| Vendor_ID | Organization | Region | Balance_USD | Status |
| :--- | --- | :---: | ---: | --- |
| 101 | Northwind Logistics | EU | 14500.50 | Approved |
| 102 | Meridian BioLabs | US | 9820.00 | Review |
| 103 | Cobalt Precision | APAC | 22140.75 | Approved |

- Deterministic Markdown -> Safe HTML, CSV, and SQLite schema preview
- [Project Documentation](https://example.org/docs)
`;
const SAMPLE_CSV = `record_id,department,owner_name,budget_usd,verified
1,Engineering,Ada_Lovelace,125000,true
2,Operations,Grace_Hopper,94500,true
3,Compliance,Alan_Turing,78250,false
`;
const SAMPLE_HTML = `<h1>Quarterly Audit Ledger</h1>
<p>Prepared by <strong>Internal Assurance</strong>. See <a href="https://example.org/audit">reference guide</a>.</p>
<table>
  <thead>
    <tr><th>Control_ID</th><th>Domain</th><th>Severity</th><th>Passed</th></tr>
  </thead>
  <tbody>
    <tr><td>CTRL-01</td><td>Redaction Stream</td><td>High</td><td>Yes</td></tr>
    <tr><td>CTRL-02</td><td>EXIF Scrub</td><td>Medium</td><td>Yes</td></tr>
  </tbody>
</table>
<ul>
  <li>Zero script execution inside parsed previews</li>
  <li>Parameterized SQLite schema preview</li>
</ul>
`;
const PREVIEW_ALLOWED_TAGS = new Set([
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
    "em",
    "del",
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
const state = {
    lastResult: null,
    lastServerBlob: null,
    uploadedConvertFile: null,
    outputMode: "preview",
};
function byId(id) {
    return document.getElementById(id);
}
/**
 * Returns true ONLY when served with `<meta name="docscribe-api" content="1">`
 * or `?live=1` query parameter. Guarantees zero 404 `/api/*` requests in static mode.
 */
export function isLiveApiMode() {
    const meta = document.querySelector('meta[name="docscribe-api"][content="1"]');
    if (meta !== null) {
        return true;
    }
    const params = new URLSearchParams(location.search);
    return params.get("live") === "1";
}
function setStatusBanner(message, variant = "info") {
    const banner = byId("status-banner");
    if (!banner)
        return;
    banner.textContent = message;
    banner.classList.remove("status-banner--ok", "status-banner--error");
    if (variant === "ok") {
        banner.classList.add("status-banner--ok");
    }
    else if (variant === "error") {
        banner.classList.add("status-banner--error");
    }
}
function setResultBox(id, message, variant = "neutral") {
    const box = byId(id);
    if (!box)
        return;
    box.textContent = message;
    box.classList.remove("result-box--ok", "result-box--alert");
    if (variant === "ok") {
        box.classList.add("result-box--ok");
    }
    else if (variant === "alert") {
        box.classList.add("result-box--alert");
    }
}
function shellQuoteArg(value) {
    const clean = value.replace(/[\r\n]+/g, " ").trim();
    if (!clean)
        return '""';
    if (/^[A-Za-z0-9_./:-]+$/.test(clean))
        return clean;
    return `"${clean.replace(/"/g, '\\"')}"`;
}
function triggerDownload(blob, filename) {
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    link.style.display = "none";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => {
        URL.revokeObjectURL(objectUrl);
    }, 1500);
}
function cloneSafeDomNode(source) {
    if (source.nodeType === 3) {
        return document.createTextNode(source.textContent ?? "");
    }
    if (source.nodeType !== 1) {
        return null;
    }
    const el = source;
    const tag = el.tagName.toLowerCase();
    if (!PREVIEW_ALLOWED_TAGS.has(tag)) {
        const frag = document.createDocumentFragment();
        for (let i = 0; i < el.childNodes.length; i += 1) {
            const cloned = cloneSafeDomNode(el.childNodes[i]);
            if (cloned)
                frag.appendChild(cloned);
        }
        return frag;
    }
    const out = document.createElement(tag);
    if (tag === "a") {
        const safeHref = sanitizeUrl(el.getAttribute("href") ?? "");
        if (!safeHref) {
            const frag = document.createDocumentFragment();
            for (let i = 0; i < el.childNodes.length; i += 1) {
                const cloned = cloneSafeDomNode(el.childNodes[i]);
                if (cloned)
                    frag.appendChild(cloned);
            }
            return frag;
        }
        out.setAttribute("href", safeHref);
        out.setAttribute("rel", "noopener noreferrer");
        if (safeHref.startsWith("http://") || safeHref.startsWith("https://")) {
            out.setAttribute("target", "_blank");
        }
        const title = el.getAttribute("title");
        if (title)
            out.setAttribute("title", title);
    }
    else if (tag === "img") {
        const safeSrc = sanitizeUrl(el.getAttribute("src") ?? "");
        const alt = el.getAttribute("alt") ?? "";
        if (!safeSrc || safeSrc.startsWith("mailto:")) {
            return document.createTextNode(alt);
        }
        out.setAttribute("src", safeSrc);
        out.setAttribute("alt", alt);
    }
    else if (tag === "table") {
        out.className = "docscribe-table";
    }
    else if (tag === "code") {
        const cls = el.getAttribute("class") ?? "";
        const langMatch = /^language-([A-Za-z0-9_+-]+)$/.exec(cls);
        if (langMatch) {
            out.className = `language-${langMatch[1]}`;
        }
    }
    else if (tag === "th" || tag === "td") {
        const styleVal = (el.getAttribute("style") ?? "").toLowerCase();
        const alignMatch = /text-align\s*:\s*(left|center|right)/.exec(styleVal);
        if (alignMatch) {
            out.style.textAlign = alignMatch[1];
        }
    }
    for (let i = 0; i < el.childNodes.length; i += 1) {
        const cloned = cloneSafeDomNode(el.childNodes[i]);
        if (cloned)
            out.appendChild(cloned);
    }
    return out;
}
function renderSafeHtmlIntoContainer(container, safeHtml) {
    container.replaceChildren();
    if (!safeHtml.trim()) {
        const empty = document.createElement("p");
        empty.textContent = "Run a conversion to inspect formatted output.";
        container.appendChild(empty);
        return;
    }
    const parsed = new DOMParser().parseFromString(safeHtml, "text/html");
    const children = parsed.body.childNodes;
    for (let i = 0; i < children.length; i += 1) {
        const cloned = cloneSafeDomNode(children[i]);
        if (cloned) {
            container.appendChild(cloned);
        }
    }
}
function renderStructuredTable(container, tableData) {
    container.replaceChildren();
    if (!tableData || tableData.headers.length === 0) {
        const note = document.createElement("p");
        note.style.padding = "12px";
        note.style.margin = "0";
        note.textContent = "No tabular dataset detected in the current document.";
        container.appendChild(note);
        return;
    }
    const table = document.createElement("table");
    table.className = "docscribe-table";
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const h of tableData.headers) {
        const th = document.createElement("th");
        th.textContent = h;
        headRow.appendChild(th);
    }
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    for (const row of tableData.rows) {
        const tr = document.createElement("tr");
        for (let idx = 0; idx < tableData.headers.length; idx += 1) {
            const td = document.createElement("td");
            td.textContent = row[idx] ?? "";
            tr.appendChild(td);
        }
        tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    container.appendChild(table);
}
function renderTelemetryCards(container, telemetry) {
    container.replaceChildren();
    const items = [
        ["Pipeline Mode", telemetry.mode],
        ["Input Chars", String(telemetry.inputChars)],
        ["Output Chars", String(telemetry.outputChars)],
        ["Input / Out Lines", `${telemetry.inputLines} / ${telemetry.outputLines}`],
        ["Tables Detected", `${telemetry.inputTables} -> ${telemetry.outputTables}`],
        ["FNV-1a Digest", telemetry.outputDigest],
    ];
    for (const [label, value] of items) {
        const card = document.createElement("div");
        card.className = "kpi-card";
        const lbl = document.createElement("div");
        lbl.className = "kpi-label";
        lbl.textContent = label;
        const val = document.createElement("div");
        val.className = "kpi-value";
        val.textContent = value;
        card.appendChild(lbl);
        card.appendChild(val);
        container.appendChild(card);
    }
}
function updateInputMetaBadge() {
    const inputEl = byId("convert-input");
    const badge = byId("input-meta-badge");
    if (!inputEl || !badge)
        return;
    const val = inputEl.value;
    const lines = val ? val.replace(/\r\n?/g, "\n").split("\n").length : 0;
    badge.textContent = `${val.length} chars · ${lines} lines`;
}
function renderConversionResult(result) {
    state.lastResult = result;
    const rawEl = byId("raw-output-code");
    const previewEl = byId("rendered-preview");
    const tableEl = byId("table-preview-container");
    const cardsEl = byId("telemetry-cards");
    const jsonEl = byId("telemetry-json");
    if (rawEl) {
        rawEl.textContent = result.outputText;
    }
    if (previewEl) {
        renderSafeHtmlIntoContainer(previewEl, result.formattedHtml);
    }
    if (tableEl) {
        renderStructuredTable(tableEl, result.tableData);
    }
    if (cardsEl) {
        renderTelemetryCards(cardsEl, result.telemetry);
    }
    if (jsonEl) {
        jsonEl.textContent = JSON.stringify(result.telemetry, null, 2);
    }
}
async function runConvertPipeline() {
    const inputEl = byId("convert-input");
    const srcSelect = byId("convert-source-format");
    const dstSelect = byId("convert-target-format");
    const delimSelect = byId("convert-delimiter");
    const tableInput = byId("convert-table-name");
    if (!inputEl || !srcSelect || !dstSelect || !delimSelect || !tableInput)
        return;
    const sourceFmt = srcSelect.value;
    const targetFmt = dstSelect.value;
    const delimiter = delimSelect.value || ",";
    const tableName = tableInput.value.trim() || "documents";
    if (targetFmt === "sqlite" && !isValidSqlIdentifier(tableName)) {
        setStatusBanner(`Invalid SQLite table identifier '${tableName}'. Use ^[A-Za-z_][A-Za-z0-9_]*$ (non-sqlite_).`, "error");
        return;
    }
    state.lastServerBlob = null;
    if (isLiveApiMode() && state.uploadedConvertFile) {
        try {
            const form = new FormData();
            form.append("file", state.uploadedConvertFile);
            form.append("source_format", sourceFmt);
            form.append("target_format", targetFmt);
            form.append("delimiter", delimiter);
            form.append("table_name", tableName);
            const resp = await fetch("/api/convert", { method: "POST", body: form });
            if (!resp.ok) {
                const errText = await resp.text();
                setStatusBanner(`Live convert failed (${resp.status}): ${errText}`, "error");
                return;
            }
            const ctype = resp.headers.get("content-type") ?? "";
            if (ctype.includes("application/json")) {
                const data = (await resp.json());
                const outText = String(data.output ?? data.text ?? "");
                const result = convertClientDocument(inputEl.value || outText, sourceFmt === "sqlite" ? "csv" : sourceFmt, targetFmt, { delimiter, tableName });
                if (outText)
                    result.outputText = outText;
                renderConversionResult(result);
                setStatusBanner(`Live API conversion (${sourceFmt} -> ${targetFmt}) completed.`, "ok");
                return;
            }
            const blob = await resp.blob();
            const outName = `converted.${targetFmt === "markdown" ? "md" : targetFmt}`;
            state.lastServerBlob = { blob, filename: outName };
            setStatusBanner(`Live binary conversion ready for download (${outName}).`, "ok");
            return;
        }
        catch (err) {
            setStatusBanner(`Live API request error: ${String(err)}`, "error");
            return;
        }
    }
    try {
        const result = convertClientDocument(inputEl.value, sourceFmt, targetFmt, {
            delimiter,
            tableName,
        });
        renderConversionResult(result);
        setStatusBanner(`Converted ${result.telemetry.inputChars} chars (${sourceFmt} -> ${targetFmt}, digest ${result.telemetry.outputDigest}).`, "ok");
    }
    catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setStatusBanner(`Conversion error: ${msg}`, "error");
    }
}
function switchPrimaryTab(targetId, focusTab = false) {
    const tabs = document.querySelectorAll('[role="tab"][data-view-target]');
    const panels = document.querySelectorAll("[data-view-panel]");
    tabs.forEach((tab) => {
        const isMatch = tab.getAttribute("data-view-target") === targetId;
        tab.setAttribute("aria-selected", isMatch ? "true" : "false");
        tab.setAttribute("tabindex", isMatch ? "0" : "-1");
        tab.classList.toggle("is-active", isMatch);
        if (isMatch && focusTab) {
            tab.focus();
        }
    });
    panels.forEach((panel) => {
        const isMatch = panel.getAttribute("data-view-panel") === targetId;
        panel.hidden = !isMatch;
    });
}
function setupPrimaryTabs() {
    const tabs = Array.from(document.querySelectorAll('[role="tab"][data-view-target]'));
    tabs.forEach((tab, idx) => {
        tab.addEventListener("click", () => {
            const target = tab.getAttribute("data-view-target");
            if (target)
                switchPrimaryTab(target, false);
        });
        tab.addEventListener("keydown", (ev) => {
            if (tabs.length === 0)
                return;
            let nextIdx = -1;
            if (ev.key === "ArrowRight") {
                nextIdx = (idx + 1) % tabs.length;
            }
            else if (ev.key === "ArrowLeft") {
                nextIdx = (idx - 1 + tabs.length) % tabs.length;
            }
            else if (ev.key === "Home") {
                nextIdx = 0;
            }
            else if (ev.key === "End") {
                nextIdx = tabs.length - 1;
            }
            if (nextIdx >= 0) {
                ev.preventDefault();
                const target = tabs[nextIdx].getAttribute("data-view-target");
                if (target)
                    switchPrimaryTab(target, true);
            }
        });
    });
}
function setupOutputModeSwitcher() {
    const buttons = document.querySelectorAll("[data-output-mode]");
    const panels = document.querySelectorAll("[data-output-panel]");
    const applyMode = (mode) => {
        state.outputMode = mode;
        buttons.forEach((btn) => {
            const match = btn.getAttribute("data-output-mode") === mode;
            btn.setAttribute("aria-pressed", match ? "true" : "false");
            btn.classList.toggle("is-active", match);
        });
        panels.forEach((panel) => {
            const match = panel.getAttribute("data-output-panel") === mode;
            panel.hidden = !match;
        });
    };
    buttons.forEach((btn) => {
        btn.addEventListener("click", () => {
            const mode = btn.getAttribute("data-output-mode");
            if (mode === "preview" || mode === "table" || mode === "telemetry") {
                applyMode(mode);
            }
        });
    });
}
function setupConvertControls() {
    const inputEl = byId("convert-input");
    const srcSelect = byId("convert-source-format");
    const dstSelect = byId("convert-target-format");
    const fileInput = byId("convert-file-input");
    inputEl?.addEventListener("input", () => {
        state.uploadedConvertFile = null;
        updateInputMetaBadge();
    });
    byId("btn-run-convert")?.addEventListener("click", () => {
        void runConvertPipeline();
    });
    byId("btn-swap-formats")?.addEventListener("click", () => {
        if (!srcSelect || !dstSelect)
            return;
        const prevSrc = srcSelect.value;
        const prevDst = dstSelect.value;
        if (prevDst === "sqlite") {
            setStatusBanner("SQLite schema preview cannot be swapped as a source format.", "error");
            return;
        }
        srcSelect.value = prevDst;
        dstSelect.value = prevSrc;
        if (inputEl && state.lastResult?.outputText) {
            inputEl.value = state.lastResult.outputText;
            updateInputMetaBadge();
        }
        void runConvertPipeline();
    });
    const loadSample = (text, src, dst, label) => {
        if (!inputEl || !srcSelect || !dstSelect)
            return;
        state.uploadedConvertFile = null;
        srcSelect.value = src;
        dstSelect.value = dst;
        inputEl.value = text;
        updateInputMetaBadge();
        void runConvertPipeline();
        setStatusBanner(`Loaded sample: ${label}.`, "ok");
    };
    byId("btn-sample-md")?.addEventListener("click", () => {
        loadSample(SAMPLE_MARKDOWN, "markdown", "html", "Contract Markdown");
    });
    byId("btn-sample-csv")?.addEventListener("click", () => {
        loadSample(SAMPLE_CSV, "csv", "markdown", "Inventory CSV");
    });
    byId("btn-sample-html")?.addEventListener("click", () => {
        loadSample(SAMPLE_HTML, "html", "markdown", "Report HTML");
    });
    byId("btn-clear-convert")?.addEventListener("click", () => {
        if (!inputEl)
            return;
        state.uploadedConvertFile = null;
        inputEl.value = "";
        updateInputMetaBadge();
        void runConvertPipeline();
        setStatusBanner("Cleared editor input.", "info");
    });
    fileInput?.addEventListener("change", () => {
        const file = fileInput.files?.[0];
        if (!file || !inputEl || !srcSelect)
            return;
        const lower = file.name.toLowerCase();
        if (lower.endsWith(".md") || lower.endsWith(".markdown")) {
            srcSelect.value = "markdown";
        }
        else if (lower.endsWith(".html") || lower.endsWith(".htm")) {
            srcSelect.value = "html";
        }
        else if (lower.endsWith(".csv") || lower.endsWith(".tsv")) {
            srcSelect.value = "csv";
        }
        if (lower.endsWith(".xlsx") || lower.endsWith(".sqlite") || lower.endsWith(".db")) {
            state.uploadedConvertFile = file;
            setStatusBanner(isLiveApiMode()
                ? `Loaded binary file ${file.name} (${file.size} bytes). Click Convert to process via live server.`
                : `Selected binary file ${file.name} (${file.size} bytes). Use CLI 'docscribe convert' or live server for binary XLSX/SQLite.`, "info");
            return;
        }
        state.uploadedConvertFile = file;
        void file.text().then((content) => {
            inputEl.value = content;
            updateInputMetaBadge();
            void runConvertPipeline();
        });
    });
    byId("btn-copy-output")?.addEventListener("click", () => {
        const text = state.outputMode === "telemetry"
            ? JSON.stringify(state.lastResult?.telemetry ?? {}, null, 2)
            : (state.lastResult?.outputText ?? "");
        if (!text) {
            setStatusBanner("No output available to copy yet.", "error");
            return;
        }
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            void navigator.clipboard.writeText(text).then(() => setStatusBanner("Copied converted output to clipboard.", "ok"), () => setStatusBanner("Clipboard write unavailable; copy directly from Raw Converted Text.", "info"));
        }
        else {
            setStatusBanner("Clipboard API unavailable in this context; copy from Raw Converted Text.", "info");
        }
    });
    byId("btn-download-output")?.addEventListener("click", () => {
        if (state.lastServerBlob) {
            triggerDownload(state.lastServerBlob.blob, state.lastServerBlob.filename);
            setStatusBanner(`Downloaded ${state.lastServerBlob.filename}.`, "ok");
            return;
        }
        const target = dstSelect?.value ?? "html";
        const ext = target === "markdown" ? "md" : target === "sqlite" ? "sql" : target;
        const mime = target === "html"
            ? "text/html;charset=utf-8"
            : target === "csv"
                ? "text/csv;charset=utf-8"
                : "text/plain;charset=utf-8";
        const content = state.outputMode === "telemetry"
            ? JSON.stringify(state.lastResult?.telemetry ?? {}, null, 2)
            : (state.lastResult?.outputText ?? "");
        if (!content) {
            setStatusBanner("Nothing to download yet; run a conversion first.", "error");
            return;
        }
        const fname = state.outputMode === "telemetry" ? "docscribe-telemetry.json" : `docscribe-output.${ext}`;
        const finalContent = target === "html" && state.outputMode !== "telemetry"
            ? `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>DocScribe Export</title></head><body>\n${content}\n</body></html>\n`
            : content;
        triggerDownload(new Blob([finalContent], { type: mime }), fname);
        setStatusBanner(`Downloaded ${fname}.`, "ok");
    });
}
function updatePdfCliPreviews() {
    const inspectFile = byId("pdf-inspect-file")?.files?.[0]?.name ?? "input.pdf";
    const inspectCli = byId("pdf-inspect-cli");
    if (inspectCli) {
        inspectCli.textContent = `docscribe pdf inspect ${shellQuoteArg(inspectFile)} --json`;
    }
    const mergeFiles = Array.from(byId("pdf-merge-files")?.files ?? []).map((f) => shellQuoteArg(f.name));
    const mergeRange = byId("pdf-merge-ranges")?.value.trim() ?? "";
    const mergeCli = byId("pdf-merge-cli");
    if (mergeCli) {
        const fileArgs = mergeFiles.length > 0 ? mergeFiles.join(" ") : "doc1.pdf doc2.pdf";
        const rangeArg = mergeRange ? ` --ranges ${shellQuoteArg(mergeRange)}` : "";
        mergeCli.textContent = `docscribe pdf merge ${fileArgs} -o merged.pdf${rangeArg}`;
    }
    const splitFile = byId("pdf-split-file")?.files?.[0]?.name ?? "input.pdf";
    const splitMode = byId("pdf-split-mode")?.value ?? "ranges";
    const splitSpec = byId("pdf-split-spec")?.value.trim() ?? "1-2";
    const splitCli = byId("pdf-split-cli");
    if (splitCli) {
        const specFlag = splitMode === "per-page"
            ? "--per-page"
            : splitMode === "chunks"
                ? `--chunk-size ${shellQuoteArg(splitSpec || "2")}`
                : `--ranges ${shellQuoteArg(splitSpec || "1-2")}`;
        splitCli.textContent = `docscribe pdf split ${shellQuoteArg(splitFile)} -o ./split_out ${specFlag}`;
    }
    const tablesFile = byId("pdf-tables-file")?.files?.[0]?.name ?? "statement.pdf";
    const tablesFmt = byId("pdf-tables-format")?.value ?? "csv";
    const tablesCli = byId("pdf-tables-cli");
    if (tablesCli) {
        const ext = tablesFmt === "markdown" ? "md" : tablesFmt;
        tablesCli.textContent = `docscribe pdf tables ${shellQuoteArg(tablesFile)} -o tables.${ext} --format ${tablesFmt}`;
    }
}
async function postLiveForm(endpoint, form, resultBoxId, downloadFallback) {
    try {
        const resp = await fetch(endpoint, { method: "POST", body: form });
        if (!resp.ok) {
            const txt = await resp.text();
            setResultBox(resultBoxId, `Server error (${resp.status}): ${txt}`, "alert");
            setStatusBanner(`Live request ${endpoint} failed (${resp.status}).`, "error");
            return;
        }
        const ctype = resp.headers.get("content-type") ?? "";
        if (ctype.includes("application/json")) {
            const json = (await resp.json());
            setResultBox(resultBoxId, JSON.stringify(json, null, 2), "ok");
            setStatusBanner(`Live request ${endpoint} succeeded.`, "ok");
            return;
        }
        const blob = await resp.blob();
        triggerDownload(blob, downloadFallback);
        setResultBox(resultBoxId, `Processed & downloaded ${downloadFallback} (${blob.size} bytes).`, "ok");
        setStatusBanner(`Downloaded ${downloadFallback} from ${endpoint}.`, "ok");
    }
    catch (err) {
        setResultBox(resultBoxId, `Network error calling ${endpoint}: ${String(err)}`, "alert");
        setStatusBanner(`Failed calling ${endpoint}.`, "error");
    }
}
function setupPdfTools() {
    const inputsToWatch = [
        "pdf-inspect-file",
        "pdf-merge-files",
        "pdf-merge-ranges",
        "pdf-split-file",
        "pdf-split-mode",
        "pdf-split-spec",
        "pdf-tables-file",
        "pdf-tables-format",
    ];
    for (const id of inputsToWatch) {
        byId(id)?.addEventListener("change", updatePdfCliPreviews);
        byId(id)?.addEventListener("input", updatePdfCliPreviews);
    }
    updatePdfCliPreviews();
    byId("btn-pdf-inspect")?.addEventListener("click", () => {
        const file = byId("pdf-inspect-file")?.files?.[0];
        if (!file) {
            setResultBox("pdf-inspect-result", "Choose a PDF file first to inspect.", "alert");
            return;
        }
        if (!isLiveApiMode()) {
            setResultBox("pdf-inspect-result", `Static Client Preview — File: ${file.name} (${file.size} bytes). Run the CLI command above or start 'docscribe serve' for deep PDF object & XMP inspection.`, "ok");
            setStatusBanner(`Built PDF inspect CLI command for ${file.name}.`, "ok");
            return;
        }
        const form = new FormData();
        form.append("file", file);
        void postLiveForm("/api/pdf/inspect", form, "pdf-inspect-result", "inspect.json");
    });
    byId("btn-pdf-merge")?.addEventListener("click", () => {
        const files = Array.from(byId("pdf-merge-files")?.files ?? []);
        if (files.length < 2) {
            setResultBox("pdf-merge-result", "Select at least 2 PDF files to merge.", "alert");
            return;
        }
        const ranges = byId("pdf-merge-ranges")?.value.trim() ?? "";
        if (!isLiveApiMode()) {
            const totalBytes = files.reduce((acc, f) => acc + f.size, 0);
            setResultBox("pdf-merge-result", `Static Merge Plan — ${files.length} PDFs (${totalBytes} total bytes). Execute the generated CLI command locally or use 'docscribe serve'.`, "ok");
            setStatusBanner(`Built merge command for ${files.length} PDFs.`, "ok");
            return;
        }
        const form = new FormData();
        for (const f of files)
            form.append("files", f);
        if (ranges)
            form.append("ranges", ranges);
        void postLiveForm("/api/pdf/merge", form, "pdf-merge-result", "merged.pdf");
    });
    byId("btn-pdf-split")?.addEventListener("click", () => {
        const file = byId("pdf-split-file")?.files?.[0];
        if (!file) {
            setResultBox("pdf-split-result", "Choose a PDF file to split.", "alert");
            return;
        }
        const mode = byId("pdf-split-mode")?.value ?? "ranges";
        const spec = byId("pdf-split-spec")?.value.trim() ?? "";
        if (!isLiveApiMode()) {
            setResultBox("pdf-split-result", `Static Split Plan — ${file.name} (${file.size} bytes), mode=${mode}, spec=${spec || "default"}. Run the CLI command above.`, "ok");
            setStatusBanner(`Built split command for ${file.name}.`, "ok");
            return;
        }
        const form = new FormData();
        form.append("file", file);
        form.append("mode", mode);
        if (mode === "chunks")
            form.append("chunk_size", spec || "2");
        else
            form.append("pages", spec || "1-2");
        void postLiveForm("/api/pdf/split", form, "pdf-split-result", "split-output.zip");
    });
    byId("btn-pdf-tables")?.addEventListener("click", () => {
        const file = byId("pdf-tables-file")?.files?.[0];
        if (!file) {
            setResultBox("pdf-tables-result", "Choose a PDF file for coordinate table extraction.", "alert");
            return;
        }
        const fmt = byId("pdf-tables-format")?.value ?? "csv";
        if (!isLiveApiMode()) {
            setResultBox("pdf-tables-result", `Static Table Plan — ${file.name} -> ${fmt.toUpperCase()}. Run the CLI command above or start 'docscribe serve'.`, "ok");
            setStatusBanner(`Built table extraction CLI command (${fmt}).`, "ok");
            return;
        }
        const form = new FormData();
        form.append("file", file);
        form.append("format", fmt);
        const ext = fmt === "markdown" ? "md" : fmt;
        void postLiveForm("/api/pdf/tables", form, "pdf-tables-result", `tables.${ext}`);
    });
}
function updateRedactAndScrubCli() {
    const pdfName = byId("redact-pdf-file")?.files?.[0]?.name ?? "contract.pdf";
    const termsRaw = byId("redact-terms")?.value ?? "";
    const patternRaw = byId("redact-pattern")?.value.trim() ?? "";
    const terms = termsRaw
        .split(",")
        .map((t) => t.trim())
        .filter((t) => t.length > 0);
    const termFlags = terms.map((t) => `--term ${shellQuoteArg(t)}`).join(" ");
    const patFlag = patternRaw ? ` --pattern ${shellQuoteArg(patternRaw)}` : "";
    const redactCli = byId("redact-cli");
    if (redactCli) {
        redactCli.textContent = `docscribe pdf redact ${shellQuoteArg(pdfName)} -o redacted.pdf ${termFlags}${patFlag} --verify`.trim();
    }
    const scrubName = byId("scrub-file")?.files?.[0]?.name ?? "photo_or_doc.pdf";
    const scrubCli = byId("scrub-cli");
    if (scrubCli) {
        scrubCli.textContent = `docscribe scrub ${shellQuoteArg(scrubName)} -o ${shellQuoteArg(`scrubbed_${scrubName}`)} --verify`;
    }
}
function runRedactDryRun() {
    const textEl = byId("redact-preview-input");
    const termsRaw = byId("redact-terms")?.value ?? "";
    const patternRaw = byId("redact-pattern")?.value.trim() ?? "";
    if (!textEl)
        return;
    let output = textEl.value;
    let hits = 0;
    const terms = termsRaw
        .split(",")
        .map((t) => t.trim())
        .filter((t) => t.length > 0);
    for (const term of terms) {
        const parts = output.split(term);
        if (parts.length > 1) {
            hits += parts.length - 1;
            output = parts.join("[REDACTED]");
        }
    }
    if (patternRaw) {
        try {
            const regex = new RegExp(patternRaw, "g");
            output = output.replace(regex, () => {
                hits += 1;
                return "[REDACTED]";
            });
        }
        catch (err) {
            setResultBox("redact-preview-output", `Invalid regex pattern: ${err instanceof Error ? err.message : String(err)}`, "alert");
            return;
        }
    }
    const residual = terms.some((t) => output.includes(t));
    if (residual) {
        setResultBox("redact-preview-output", "Fail-closed check failed: residual term detected.", "alert");
        return;
    }
    setResultBox("redact-preview-output", `Dry-Run Passed (${hits} replacement${hits === 1 ? "" : "s"}, 0 residual terms):\n${output}`, "ok");
    setStatusBanner(`Redaction rule dry-run verified (${hits} match${hits === 1 ? "" : "es"}).`, "ok");
}
function setupRedactAndScrub() {
    ["redact-pdf-file", "redact-terms", "redact-pattern", "scrub-file"].forEach((id) => {
        byId(id)?.addEventListener("change", updateRedactAndScrubCli);
        byId(id)?.addEventListener("input", updateRedactAndScrubCli);
    });
    updateRedactAndScrubCli();
    byId("btn-redact-dryrun")?.addEventListener("click", runRedactDryRun);
    byId("btn-pdf-redact")?.addEventListener("click", () => {
        const file = byId("redact-pdf-file")?.files?.[0];
        const terms = byId("redact-terms")?.value.trim() ?? "";
        const pattern = byId("redact-pattern")?.value.trim() ?? "";
        if (!file) {
            setResultBox("redact-pdf-result", "Select a PDF file to redact.", "alert");
            return;
        }
        if (!terms && !pattern) {
            setResultBox("redact-pdf-result", "Specify at least one literal term or regex pattern.", "alert");
            return;
        }
        if (!isLiveApiMode()) {
            runRedactDryRun();
            setResultBox("redact-pdf-result", `Static Redaction Plan — ${file.name} (${file.size} bytes). Run the fail-closed CLI command above or launch 'docscribe serve'.`, "ok");
            return;
        }
        const form = new FormData();
        form.append("file", file);
        form.append("terms", terms);
        form.append("patterns", pattern);
        form.append("verify", "1");
        void postLiveForm("/api/pdf/redact", form, "redact-pdf-result", "redacted.pdf");
    });
    byId("btn-scrub-run")?.addEventListener("click", () => {
        const file = byId("scrub-file")?.files?.[0];
        if (!file) {
            setResultBox("scrub-result", "Select a PDF or image (.png/.jpg/.webp/.tiff) to scrub.", "alert");
            return;
        }
        if (!isLiveApiMode()) {
            setResultBox("scrub-result", `Static Scrub Plan — ${file.name} (${file.size} bytes). Execute the generated CLI command above to strip metadata and verify zero residual tags.`, "ok");
            setStatusBanner(`Built metadata scrub command for ${file.name}.`, "ok");
            return;
        }
        const form = new FormData();
        form.append("file", file);
        form.append("verify", "1");
        void postLiveForm("/api/scrub", form, "scrub-result", `scrubbed_${file.name}`);
    });
    runRedactDryRun();
}
function updateBatchAndCloudCli() {
    const inDir = byId("batch-input-dir")?.value.trim() || "./docs";
    const outDir = byId("batch-output-dir")?.value.trim() || "./out";
    const glob = byId("batch-glob")?.value.trim() || "*.md";
    const fmt = byId("batch-target-format")?.value || "html";
    const batchCli = byId("batch-cli");
    if (batchCli) {
        batchCli.textContent = `docscribe batch ${shellQuoteArg(inDir)} ${shellQuoteArg(outDir)} --glob ${shellQuoteArg(glob)} --to ${fmt}`;
    }
    const companion = byId("cloud-companion-select")?.value || "gradio";
    const cloudCli = byId("cloud-cli");
    if (cloudCli) {
        if (companion === "serve") {
            cloudCli.textContent = "python -m docscribe_suite serve --host 127.0.0.1 --port 8765";
        }
        else if (companion === "notebook") {
            cloudCli.textContent = "pip install -r cloud/requirements-cloud.txt";
        }
        else {
            cloudCli.textContent = "python cloud/gradio_app.py";
        }
    }
}
function setupBatchAndCloud() {
    [
        "batch-input-dir",
        "batch-output-dir",
        "batch-glob",
        "batch-target-format",
        "cloud-companion-select",
    ].forEach((id) => {
        byId(id)?.addEventListener("change", updateBatchAndCloudCli);
        byId(id)?.addEventListener("input", updateBatchAndCloudCli);
    });
    updateBatchAndCloudCli();
    const wireCopyCli = (btnId, codeId, label) => {
        byId(btnId)?.addEventListener("click", () => {
            const txt = byId(codeId)?.textContent?.trim() ?? "";
            if (!txt)
                return;
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
                void navigator.clipboard.writeText(txt).then(() => setStatusBanner(`Copied ${label} to clipboard.`, "ok"), () => setStatusBanner(`Copy failed; select command directly from ${label}.`, "info"));
            }
            else {
                setStatusBanner(`Clipboard unavailable; copy directly from ${label}.`, "info");
            }
        });
    };
    wireCopyCli("btn-copy-batch-cli", "batch-cli", "Batch CLI command");
    wireCopyCli("btn-copy-cloud-cli", "cloud-cli", "Cloud launch command");
}
function initializeModeIndicators() {
    const live = isLiveApiMode();
    const modeChip = byId("mode-status-chip");
    const pdfBadge = byId("pdf-mode-badge");
    if (live) {
        if (modeChip) {
            modeChip.textContent = "Live Server Connected";
            modeChip.classList.remove("status-chip--verified");
            modeChip.classList.add("status-chip--live");
        }
        if (pdfBadge) {
            pdfBadge.textContent = "Live API Active (/api/pdf/*)";
            pdfBadge.classList.remove("status-chip--neutral");
            pdfBadge.classList.add("status-chip--live");
        }
        setStatusBanner("Connected to local DocScribe HTTP server (127.0.0.1). Both client converters and /api/* PDF tools are enabled.", "ok");
    }
    else {
        if (modeChip) {
            modeChip.textContent = "Offline Engine Ready";
        }
    }
}
export function initWorkbench() {
    initializeModeIndicators();
    setupPrimaryTabs();
    setupOutputModeSwitcher();
    setupConvertControls();
    setupPdfTools();
    setupRedactAndScrub();
    setupBatchAndCloud();
    const inputEl = byId("convert-input");
    if (inputEl && !inputEl.value.trim()) {
        inputEl.value = SAMPLE_MARKDOWN;
    }
    updateInputMetaBadge();
    void runConvertPipeline();
}
if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", () => {
            initWorkbench();
        });
    }
    else {
        initWorkbench();
    }
}
