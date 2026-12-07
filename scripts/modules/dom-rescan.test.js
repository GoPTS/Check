import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

const contentSource = fs.readFileSync(
  new URL("../content.js", import.meta.url),
  "utf8"
);

function extractFunction(source, name) {
  const start = source.indexOf(`function ${name}(`);
  if (start < 0) {
    throw new Error(`Missing function ${name}`);
  }
  const open = source.indexOf("{", start);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "{") {
      depth++;
    } else if (source[i] === "}") {
      depth--;
      if (depth === 0) {
        return source.slice(start, i + 1);
      }
    }
  }
  throw new Error(`Unterminated function ${name}`);
}

const subtreeHasCredentialControl = vm.runInNewContext(
  `${extractFunction(contentSource, "subtreeHasCredentialControl")}\nsubtreeHasCredentialControl;`
);

function wrapper(tagName, descendantSelectorHits) {
  return {
    tagName,
    querySelector(selector) {
      return descendantSelectorHits && selector.includes("input")
        ? { tagName: "INPUT" }
        : null;
    },
  };
}

test("a wrapper around a password field is enough to rescan", () => {
  assert.equal(subtreeHasCredentialControl(wrapper("SECTION", true)), true);
  assert.equal(subtreeHasCredentialControl(wrapper("MAIN", true)), true);
  assert.equal(subtreeHasCredentialControl(wrapper("ARTICLE", true)), true);
});

test("a wrapper with no credential control does not force a rescan", () => {
  assert.equal(subtreeHasCredentialControl(wrapper("SECTION", false)), false);
  assert.equal(subtreeHasCredentialControl(wrapper("P", false)), false);
  assert.equal(subtreeHasCredentialControl(null), false);
  assert.equal(subtreeHasCredentialControl({ tagName: "SECTION" }), false);
});

test("the DOM observer uses the subtree check on the added node", () => {
  const start = contentSource.indexOf("function setupDOMMonitoring(");
  const end = contentSource.indexOf("function stopDOMMonitoring(");
  assert.ok(start >= 0 && end > start);
  const observer = contentSource.slice(start, end);
  const useAt = observer.indexOf("subtreeHasCredentialControl(node)");
  const bannerAt = observer.indexOf("if (shouldRerun && !showingBanner)");
  assert.ok(useAt >= 0, "observer does not inspect added subtrees");
  assert.ok(bannerAt > useAt, "subtree check is not part of the rescan decision");
});
