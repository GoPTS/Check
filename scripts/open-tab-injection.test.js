import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const backgroundSource = readFileSync(join(root, "scripts/background.js"), "utf8");
const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));

function extractMethod(source, name) {
  const start = source.indexOf(`async ${name}(`);
  if (start < 0) {
    throw new Error(`missing method ${name}`);
  }
  const open = source.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    const ch = source[i];
    if (ch === "{") {
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return source.slice(start, i + 1);
      }
    }
  }
  throw new Error(`unterminated method ${name}`);
}

test("install and startup inject protection into tabs that are already open", () => {
  const installed = extractMethod(backgroundSource, "handleInstalled");
  const startup = extractMethod(backgroundSource, "handleStartup");
  assert.match(installed, /injectContentScriptsIntoOpenTabs/);
  assert.match(startup, /injectContentScriptsIntoOpenTabs/);
});

test("programmatic injection covers every frame and the warning stylesheet", () => {
  const inject = extractMethod(backgroundSource, "injectContentScript");
  assert.match(inject, /allFrames:\s*true/);
  assert.match(inject, /scripts\/content\.js/);
  assert.match(inject, /styles\/content\.css/);
  assert.equal(manifest.content_scripts[0].all_frames, true);
  assert.deepEqual(manifest.content_scripts[0].js, ["scripts/content.js"]);
});

test("open-tab injection walks every tab through the shared injector", () => {
  const openTabs = extractMethod(
    backgroundSource,
    "injectContentScriptsIntoOpenTabs"
  );
  assert.match(openTabs, /chrome\.tabs\.query/);
  assert.match(openTabs, /injectContentScript/);
});

test("install and startup listeners are registered during construction", () => {
  const ctorStart = backgroundSource.indexOf("constructor() {");
  const ctorEnd = backgroundSource.indexOf("setupCoreListeners() {", ctorStart);
  const ctor = backgroundSource.slice(ctorStart, ctorEnd);
  assert.match(ctor, /this\.setupEventListeners\(\)/);
  assert.match(backgroundSource, /chrome\.runtime\.onInstalled\.addListener/);
  assert.match(backgroundSource, /chrome\.runtime\.onStartup\.addListener/);
});
