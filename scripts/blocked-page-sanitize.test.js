import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";
import test from "node:test";
import assert from "node:assert/strict";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const blockedHtml = readFileSync(join(root, "blocked.html"), "utf8");
const blockedJs = readFileSync(join(root, "scripts/blocked.js"), "utf8");
const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));

function loadBlockedPage(details) {
  const url =
    "https://blocked.test/blocked.html?details=" +
    encodeURIComponent(JSON.stringify(details));
  const dom = new JSDOM(blockedHtml, {
    url,
    runScripts: "dangerously",
    pretendToBeVisual: true,
  });
  const { window } = dom;
  window.chrome = {
    runtime: {
      lastError: null,
      sendMessage(_message, callback) {
        if (typeof callback === "function") {
          callback({
            success: true,
            branding: { companyName: "Check", productName: "Check" },
          });
        }
      },
      getURL(path) {
        return "chrome-extension://test/" + path;
      },
    },
  };
  window.fetch = async () => ({
    ok: false,
    json: async () => ({}),
  });
  window.eval(blockedJs);
  window.document.dispatchEvent(new window.Event("DOMContentLoaded"));
  return window;
}

test("block page escapes attacker HTML in details indicators", () => {
  const window = loadBlockedPage({
    foundIndicators: [
      {
        id: '</strong><img id="pwn" src=x><form id="pwnform"><input name="passwd" type="password"></form><strong>',
        description: '<svg id="xss"></svg>',
        severity: 'high"><img id="sev" src=x>',
      },
    ],
    reason: "test",
  });

  const indicators = window.document.getElementById("techPhishingIndicators");
  assert.equal(window.document.getElementById("pwn"), null);
  assert.equal(window.document.getElementById("pwnform"), null);
  assert.equal(window.document.getElementById("xss"), null);
  assert.equal(window.document.getElementById("sev"), null);
  assert.equal(indicators.querySelector("img"), null);
  assert.equal(indicators.querySelector("form"), null);
  assert.match(indicators.innerHTML, /&lt;img id="pwn"/);
  assert.match(indicators.textContent, /<img id="pwn"/);
});

test("block page still renders a normal indicator and allowlisted severity", () => {
  const window = loadBlockedPage({
    foundIndicators: [
      {
        id: "phi_010_aad_fingerprint",
        description: "AAD-like login interface detected on non-Microsoft domain",
        severity: "critical",
      },
    ],
    reason: "Critical phishing indicators detected",
  });

  const indicators = window.document.getElementById("techPhishingIndicators");
  assert.match(indicators.textContent, /phi_010_aad_fingerprint/);
  assert.match(
    indicators.textContent,
    /AAD-like login interface detected on non-Microsoft domain/
  );
  assert.equal(
    window.document.getElementById("techSeverity").textContent.trim(),
    "CRITICAL"
  );
});

test("block page remains reachable for extension redirects", () => {
  const resources = manifest.web_accessible_resources.flatMap(
    (entry) => entry.resources
  );
  assert.equal(resources.includes("blocked.html"), true);
  assert.equal(resources.includes("scripts/blocked.js"), true);
});
