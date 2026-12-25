import { readFileSync } from "node:fs";
import vm from "node:vm";
import test from "node:test";
import assert from "node:assert/strict";

const policySource = readFileSync(
  new URL("./dom-monitor-policy.js", import.meta.url),
  "utf8"
);
const context = { globalThis: {} };
context.globalThis = context;
vm.createContext(context);
vm.runInContext(policySource, context);

const {
  isCredentialControlNode,
  mutationsAddCredentialControl,
  shouldAllowDomRescan,
} = context.CheckDomMonitorPolicy;

function element(tagName, attrs = {}) {
  return {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    id: attrs.id || "",
    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(attrs, name)
        ? attrs[name]
        : null;
    },
  };
}

test("detects password fields, login forms, and credential iframes", () => {
  assert.equal(isCredentialControlNode(element("form")), true);
  assert.equal(isCredentialControlNode(element("iframe")), true);
  assert.equal(
    isCredentialControlNode(element("input", { type: "password" })),
    true
  );
  assert.equal(
    isCredentialControlNode(element("input", { name: "loginfmt" })),
    true
  );
  assert.equal(isCredentialControlNode(element("div")), false);
  assert.equal(
    isCredentialControlNode(element("input", { type: "text" })),
    false
  );
});

test("flags mutations that insert a credential control", () => {
  assert.equal(
    mutationsAddCredentialControl([
      { addedNodes: [element("div"), element("input", { type: "password" })] },
    ]),
    true
  );
  assert.equal(
    mutationsAddCredentialControl([{ addedNodes: [element("span")] }]),
    false
  );
});

test("still rescans credential UI after the scan cap and cooldown", () => {
  assert.equal(
    shouldAllowDomRescan({
      scanCount: 5,
      maxScans: 5,
      lastScanTime: 1000,
      now: 1100,
      cooldownMs: 1200,
      credentialControlAdded: true,
    }),
    true
  );
});

test("keeps the scan cap and cooldown for non-credential DOM noise", () => {
  assert.equal(
    shouldAllowDomRescan({
      scanCount: 5,
      maxScans: 5,
      lastScanTime: 0,
      now: 5000,
      cooldownMs: 1200,
      credentialControlAdded: false,
    }),
    false
  );
  assert.equal(
    shouldAllowDomRescan({
      scanCount: 2,
      maxScans: 5,
      lastScanTime: 1000,
      now: 1500,
      cooldownMs: 1200,
      credentialControlAdded: false,
    }),
    false
  );
  assert.equal(
    shouldAllowDomRescan({
      scanCount: 2,
      maxScans: 5,
      lastScanTime: 1000,
      now: 2500,
      cooldownMs: 1200,
      credentialControlAdded: false,
    }),
    true
  );
});
