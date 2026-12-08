import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  computeTelemetry,
  convertClientDocument,
  csvToHtmlTable,
  csvToMarkdownTable,
  formatCsv,
  generateSqliteSchemaPreview,
  htmlToMarkdown,
  isValidSqlIdentifier,
  markdownTableToCsv,
  markdownToSafeHtml,
  normalizeSqlIdentifiers,
  parseCsv,
  sanitizeHtml,
  sanitizeUrl,
} from "../../web/js/engine.js";

describe("URL & XSS protection", () => {
  test("sanitizeUrl enforces strict scheme allowlist", () => {
    assert.equal(sanitizeUrl("https://example.org/docs?a=1#top"), "https://example.org/docs?a=1#top");
    assert.equal(sanitizeUrl("http://localhost:8080/page"), "http://localhost:8080/page");
    assert.equal(sanitizeUrl("mailto:security@example.org"), "mailto:security@example.org");
    assert.equal(sanitizeUrl("#section-2"), "#section-2");
    assert.equal(sanitizeUrl("/relative/path"), "/relative/path");
    assert.equal(sanitizeUrl("./guide.md"), "./guide.md");

    assert.equal(sanitizeUrl("javascript:alert(1)"), "");
    assert.equal(sanitizeUrl("  JAVASCRIPT:alert(1)"), "");
    assert.equal(sanitizeUrl("&#106;&#97;vascript:alert(1)"), "");
    assert.equal(sanitizeUrl("java\tscript:alert(1)"), "");
    assert.equal(sanitizeUrl("data:text/html,<script>alert(1)</script>"), "");
    assert.equal(sanitizeUrl("vbscript:msgbox(1)"), "");
    assert.equal(sanitizeUrl("//evil.example/phish"), "");
  });

  test("markdownToSafeHtml escapes raw HTML and neutralizes dangerous links", () => {
    const md = [
      "# Safe Title",
      "",
      'Inline <script>alert("xss")</script> and <img src=x onerror="alert(2)">',
      "",
      "[Safe](https://example.org) and [Evil](javascript:alert(3))",
      "",
      "```js",
      "const x = '<script>raw()</script>';",
      "```",
    ].join("\n");

    const html = markdownToSafeHtml(md);
    assert.ok(html.includes("<h1>Safe Title</h1>"));
    assert.ok(!html.includes("<script"));
    assert.ok(!html.includes("<img"));
    assert.ok(!html.includes("javascript:"));
    assert.ok(html.includes("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(2)&quot;&gt;"));
    assert.ok(html.includes('href="https://example.org"'));
    assert.ok(html.includes("and Evil"));
    assert.ok(html.includes('<pre><code class="language-js">'));
  });

  test("markdownToSafeHtml renders GFM tables, lists, and blockquotes", () => {
    const md = [
      "> Verified note",
      "",
      "| Item | Qty | Price |",
      "| :--- | :---: | ---: |",
      "| Pen | 2 | 3.50 |",
      "",
      "- Alpha",
      "- **Beta** and `code`",
      "",
      "1. Step one",
      "2. Step two",
    ].join("\n");

    const html = markdownToSafeHtml(md);
    assert.ok(html.includes("<blockquote><p>Verified note</p></blockquote>"));
    assert.ok(html.includes('<th style="text-align:left">Item</th>'));
    assert.ok(html.includes('<th style="text-align:center">Qty</th>'));
    assert.ok(html.includes('<th style="text-align:right">Price</th>'));
    assert.ok(html.includes('<td style="text-align:left">Pen</td>'));
    assert.ok(html.includes('<td style="text-align:center">2</td>'));
    assert.ok(html.includes('<td style="text-align:right">3.50</td>'));
    assert.ok(html.includes("<ul><li>Alpha</li><li><strong>Beta</strong> and <code>code</code></li></ul>"));
    assert.ok(html.includes("<ol><li>Step one</li><li>Step two</li></ol>"));
  });

  test("htmlToMarkdown converts structure safely and strips scripts/unsafe links", () => {
    const html = `
      <h1>Heading One</h1>
      <p onclick="evil()">Hello <strong>world</strong> and <em>team</em>.</p>
      <script>window.alert(1)</script>
      <style>body { color: red; }</style>
      <p><a href="https://example.org/a">Valid</a> <a href="javascript:alert(1)">Blocked</a></p>
      <ul><li>First</li><li>Second</li></ul>
      <pre><code class="language-python">print("hi")</code></pre>
      <table>
        <thead><tr><th>ColA</th><th>ColB</th></tr></thead>
        <tbody><tr><td>10</td><td>20</td></tr></tbody>
      </table>
    `;

    const md = htmlToMarkdown(html);
    assert.ok(md.includes("# Heading One"));
    assert.ok(md.includes("Hello **world** and *team*."));
    assert.ok(!md.includes("alert(1)"));
    assert.ok(!md.includes("color: red"));
    assert.ok(md.includes("[Valid](https://example.org/a)"));
    assert.ok(!md.includes("javascript:"));
    assert.ok(md.includes("- First"));
    assert.ok(md.includes("```python\nprint(\"hi\")\n```"));
    assert.ok(md.includes("| ColA | ColB |"));
    assert.ok(md.includes("| 10 | 20 |"));

    const cleaned = sanitizeHtml(html);
    assert.ok(!cleaned.includes("<script"));
    assert.ok(!cleaned.includes("<style"));
    assert.ok(!cleaned.includes("onclick"));
    assert.ok(!cleaned.includes("javascript:"));
  });
});

describe("CSV & Table round-trips", () => {
  test("parseCsv and formatCsv handle quotes, embedded newlines, BOM, and delimiters", () => {
    const raw = '\uFEFFid,name,notes\r\n1,"Acme, Corp","Line 1\n""Quoted"" Line 2"\r\n2,Beta,Clean\r\n';
    const parsed = parseCsv(raw);
    assert.deepEqual(parsed.headers, ["id", "name", "notes"]);
    assert.deepEqual(parsed.rows, [
      ["1", "Acme, Corp", 'Line 1\n"Quoted" Line 2'],
      ["2", "Beta", "Clean"],
    ]);

    const serialized = formatCsv(parsed.headers, parsed.rows);
    const reparsed = parseCsv(serialized);
    assert.deepEqual(reparsed, parsed);

    const semi = parseCsv("a;b\n10;20", ";");
    assert.deepEqual(semi, { headers: ["a", "b"], rows: [["10", "20"]] });
  });

  test("parseCsv rejects malformed quotes and invalid delimiters", () => {
    assert.throws(() => parseCsv('a,b\n"unterminated,2'), /unterminated/i);
    assert.throws(() => parseCsv("a,b\n1,2", '"'), /delimiter/i);
    assert.deepEqual(parseCsv("   \n "), { headers: [], rows: [] });
  });

  test("csvToMarkdownTable, markdownTableToCsv, and csvToHtmlTable", () => {
    const csv = "id,label,val\n1,A|B,100\n2,<script>x</script>,200";
    const md = csvToMarkdownTable(csv);
    assert.ok(md.includes("| id | label | val |"));
    assert.ok(md.includes("A\\|B"));

    const roundCsv = markdownTableToCsv(md);
    const parsed = parseCsv(roundCsv);
    assert.equal(parsed.rows[0][1], "A|B");

    const htmlTable = csvToHtmlTable(csv);
    assert.ok(!htmlTable.includes("<script>"));
    assert.ok(htmlTable.includes("&lt;script&gt;x&lt;/script&gt;"));
  });
});

describe("SQLite schema preview & telemetry", () => {
  test("isValidSqlIdentifier and generateSqliteSchemaPreview validate identifiers strictly", () => {
    assert.equal(isValidSqlIdentifier("documents"), true);
    assert.equal(isValidSqlIdentifier("_items_2"), true);
    assert.equal(isValidSqlIdentifier("1bad"), false);
    assert.equal(isValidSqlIdentifier("bad-name"), false);
    assert.equal(isValidSqlIdentifier("users; DROP TABLE x"), false);
    assert.equal(isValidSqlIdentifier("sqlite_master"), false);
    assert.equal(isValidSqlIdentifier("SQLITE_sequence"), false);

    assert.throws(() => generateSqliteSchemaPreview("bad table", ["id"], [["1"]]), /Invalid SQLite table/i);
    assert.throws(() => generateSqliteSchemaPreview("sqlite_temp", ["id"], [["1"]]), /Invalid SQLite table/i);
    assert.throws(() => generateSqliteSchemaPreview("docs", ["bad col"], [["1"]]), /Invalid SQLite column/i);
    assert.throws(() => generateSqliteSchemaPreview("docs", ["id", "ID"], [["1", "2"]]), /Duplicate/i);
    assert.throws(() => generateSqliteSchemaPreview("docs", [], []), /At least one column/i);

    const sql = generateSqliteSchemaPreview(
      "ledger",
      ["id", "amount", "title"],
      [
        ["1", "12.50", "'; DROP TABLE ledger; --"],
        ["2", "99", "Clean"],
      ]
    );
    assert.ok(sql.includes('CREATE TABLE IF NOT EXISTS "ledger"'));
    assert.ok(sql.includes('"id" INTEGER'));
    assert.ok(sql.includes('"amount" REAL'));
    assert.ok(sql.includes('"title" TEXT'));
    assert.ok(sql.includes('INSERT INTO "ledger" ("id", "amount", "title") VALUES (?, ?, ?);'));
    assert.ok(sql.includes("-- Total data rows: 2"));
    assert.deepEqual(normalizeSqlIdentifiers(["First Name", "1st", "First Name"]), [
      "First_Name",
      "col_1st",
      "First_Name_2",
    ]);
  });

  test("computeTelemetry and convertClientDocument produce deterministic results", () => {
    const md = "| id | score |\n| --- | --- |\n| 1 | 42 |";
    const conv = convertClientDocument(md, "markdown", "sqlite", { tableName: "scores" });
    assert.ok(conv.outputText.includes('CREATE TABLE IF NOT EXISTS "scores"'));
    assert.equal(conv.tableData?.headers.length, 2);
    assert.equal(conv.telemetry.inputTables, 1);
    assert.equal(conv.telemetry.mode, "markdown->sqlite");
    assert.match(conv.telemetry.outputDigest, /^[0-9a-f]{8}$/);

    const t1 = computeTelemetry("abc", "def", "markdown->html");
    const t2 = computeTelemetry("abc", "def", "markdown->html");
    assert.deepEqual(t1, t2);
    assert.equal(t1.inputChars, 3);
    assert.equal(t1.outputChars, 3);
  });
});
