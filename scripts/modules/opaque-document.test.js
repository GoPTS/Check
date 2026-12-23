import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  isOpaqueDocumentUrl,
  shouldScanOpaqueDocument,
} from "./opaque-document.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("blob and filesystem documents are opaque to manifest matches", () => {
  assert.equal(
    isOpaqueDocumentUrl("blob:https://evil.example/1e5e5d4b-0f93-419c-b9e6-9d963c92fdcc"),
    true
  );
  assert.equal(
    isOpaqueDocumentUrl("filesystem:https://evil.example/temporary/login.html"),
    true
  );
  assert.equal(isOpaqueDocumentUrl("https://evil.example/login"), false);
  assert.equal(isOpaqueDocumentUrl("http://127.0.0.1:8765/clone.html"), false);
  assert.equal(isOpaqueDocumentUrl("chrome-extension://abc/blocked.html"), false);
  assert.equal(isOpaqueDocumentUrl(""), false);
});

test("opaque documents are scanned on URL change or completed navigation", () => {
  const blobUrl = "blob:https://phish.example/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

  assert.equal(
    shouldScanOpaqueDocument({ url: blobUrl }, blobUrl),
    true
  );
  assert.equal(
    shouldScanOpaqueDocument({ status: "complete" }, blobUrl),
    true
  );
  assert.equal(
    shouldScanOpaqueDocument({ status: "loading" }, blobUrl),
    false
  );
  assert.equal(
    shouldScanOpaqueDocument({ status: "complete" }, "https://phish.example/login"),
    false
  );
});

test("manifest injects content scripts into blob documents by origin fallback", () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "manifest.json"), "utf8")
  );
  const contentScript = manifest.content_scripts[0];

  assert.deepEqual(contentScript.matches, ["http://*/*", "https://*/*"]);
  assert.equal(contentScript.match_origin_as_fallback, true);
  assert.equal(contentScript.all_frames, true);
});

test("background source injects the content script into opaque documents", () => {
  const background = fs.readFileSync(
    path.join(repoRoot, "scripts/background.js"),
    "utf8"
  );

  assert.match(background, /shouldScanOpaqueDocument/);
  assert.match(background, /injectContentScript\(tabId\)/);
  assert.match(background, /styles\/content\.css/);
});
