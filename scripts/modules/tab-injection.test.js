import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  isAboutBlankUrl,
  shouldInjectContentScript,
  shouldInjectOnTabUpdate,
} from "./tab-injection.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "../..");

test("about:blank tab URLs are injectable", () => {
  assert.equal(isAboutBlankUrl("about:blank"), true);
  assert.equal(isAboutBlankUrl("about:blank#login"), true);
  assert.equal(shouldInjectContentScript("about:blank"), true);
  assert.equal(shouldInjectContentScript("https://evil.example/login"), true);
  assert.equal(shouldInjectContentScript("http://127.0.0.1:8766/direct.html"), true);
});

test("browser and extension URLs stay blocked from injection", () => {
  assert.equal(shouldInjectContentScript("chrome://extensions"), false);
  assert.equal(shouldInjectContentScript("about:settings"), false);
  assert.equal(shouldInjectContentScript("chrome-extension://abc/blocked.html"), false);
  assert.equal(shouldInjectContentScript(""), false);
});

test("about:blank document.write updates retrigger injection", () => {
  assert.equal(
    shouldInjectOnTabUpdate({ status: "complete" }, "about:blank"),
    true
  );
  assert.equal(
    shouldInjectOnTabUpdate({ title: "Sign in to your account" }, "about:blank"),
    true
  );
  assert.equal(shouldInjectOnTabUpdate({}, "about:blank"), false);
  assert.equal(
    shouldInjectOnTabUpdate({ status: "complete" }, "https://evil.example/login"),
    false
  );
  assert.equal(
    shouldInjectOnTabUpdate({ url: "https://evil.example/login" }, "https://evil.example/login"),
    true
  );
});

test("background injects into about:blank instead of skipping every about: URL", () => {
  const background = readFileSync(join(root, "scripts/background.js"), "utf8");
  assert.match(background, /tab-injection\.js/);
  assert.match(background, /shouldInjectOnTabUpdate/);
  assert.doesNotMatch(
    background,
    /const disallowed = \[[^\]]*\"about:\"/
  );
});
