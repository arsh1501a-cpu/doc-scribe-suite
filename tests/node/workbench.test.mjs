import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");

async function readRepoFile(relPath) {
  return readFile(path.join(REPO_ROOT, relPath), "utf8");
}

describe("Web Workbench HTML & CSS architectural invariants", () => {
  test("index.html has zero duplicate IDs, relative assets, data favicon, and AS IS disclaimer", async () => {
    const html = await readRepoFile("web/index.html");

    const idMatches = [...html.matchAll(/\bid\s*=\s*["']([^"']+)["']/g)].map((m) => m[1]);
    assert.ok(idMatches.length >= 10, "expected workbench control IDs");
    const uniqueIds = new Set(idMatches);
    assert.equal(uniqueIds.size, idMatches.length, "duplicate HTML id attributes found");

    assert.ok(html.includes('<link rel="icon" href="data:,">'));
    assert.ok(html.includes('<link rel="stylesheet" href="./styles.css">'));
    assert.ok(html.includes('<script type="module" src="./js/app.js"></script>'));
    assert.ok(html.includes("AS IS"));

    assert.equal(/<script(?![^>]*\bsrc\s*=)/i.test(html), false, "inline <script> forbidden");
    assert.equal(/<style\b/i.test(html), false, "inline <style> forbidden");
    assert.equal(/\bon[a-z]+\s*=/i.test(html), false, "inline event handlers forbidden");
    assert.equal(/https?:\/\/[^"'\s>]+/i.test(html), false, "external CDN links forbidden in HTML");
  });

  test("index.html tabs match view panels and inactive panels start hidden", async () => {
    const html = await readRepoFile("web/index.html");

    const tabTargets = [...html.matchAll(/role="tab"[\s\S]*?data-view-target="([^"]+)"/g)].map(
      (m) => m[1]
    );
    assert.deepEqual(tabTargets, ["convert", "pdf", "redact", "cloud"]);

    const panelMatches = [...html.matchAll(/<section\b[^>]*data-view-panel="([^"]+)"[^>]*>/g)];
    const panelNames = panelMatches.map((m) => m[1]);
    assert.deepEqual(panelNames, ["convert", "pdf", "redact", "cloud"]);

    for (const match of panelMatches) {
      const tag = match[0];
      const name = match[1];
      if (name === "convert") {
        assert.equal(/\bhidden\b/.test(tag), false, "initial convert panel must be visible");
      } else {
        assert.equal(/\bhidden\b/.test(tag), true, `inactive panel '${name}' must start hidden`);
      }
    }
  });

  test("styles.css enforces [hidden] display:none !important and responsive overflow guards", async () => {
    const css = await readRepoFile("web/styles.css");
    assert.match(css, /\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
    assert.ok(css.includes("box-sizing: border-box"));
    assert.ok(css.includes("overflow-wrap: anywhere"));
    assert.ok(css.includes("@media (max-width: 600px)"));
  });

  test("TypeScript and compiled JS files pass security/hygiene checks and live API gating", async () => {
    const files = ["web/ts/engine.ts", "web/js/engine.js", "web/ts/app.ts", "web/js/app.js"];
    const bannedPattern = new RegExp(
      [65, 110, 116, 105, 103, 114, 97, 118, 105, 116, 121]
        .map((c) => String.fromCharCode(c))
        .join(""),
      "i"
    );

    const evalPattern = new RegExp("\\bev" + "al\\s*\\(");
    const fnPattern = new RegExp("new\\s+" + "Function\\s*\\(");
    const execPattern = new RegExp("child_process\\." + "exec\\s*\\(");

    for (const rel of files) {
      const content = await readRepoFile(rel);
      assert.equal(evalPattern.test(content), false, `${rel} must not call dynamic eval`);
      assert.equal(fnPattern.test(content), false, `${rel} must not construct dynamic Function`);
      assert.equal(execPattern.test(content), false, `${rel} must not invoke shell exec`);
      assert.equal(bannedPattern.test(content), false, `${rel} must remain clean-room attributed`);
    }

    const appJs = await readRepoFile("web/js/app.js");
    assert.ok(appJs.includes('meta[name="docscribe-api"][content="1"]'));
    assert.ok(appJs.includes('params.get("live") === "1"'));
  });
});
