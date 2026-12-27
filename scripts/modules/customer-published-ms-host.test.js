import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const helperSource = readFileSync(
  join(here, "customer-published-ms-host.js"),
  "utf8"
);
const context = { URL, globalThis: {} };
context.globalThis = context;
vm.runInNewContext(helperSource, context);
const helper = context.CheckCustomerPublishedMsHost;

function fakeField(attrs) {
  return {
    type: attrs.type || "",
    getAttribute(name) {
      return attrs[name] ?? null;
    },
  };
}

function fakeDoc({ fields = [], text = "" } = {}) {
  return {
    body: { innerText: text, textContent: text },
    querySelectorAll(selector) {
      if (selector === "input, textarea") return fields;
      return [];
    },
    querySelector(selector) {
      if (
        selector.includes('input[type="text"]') ||
        selector.includes("textarea")
      ) {
        return fields.find((field) => {
          const type = String(field.getAttribute("type") || field.type || "");
          return (
            type === "text" ||
            type === "" ||
            type === "email" ||
            field.tagName === "TEXTAREA"
          );
        }) || null;
      }
      return null;
    },
  };
}

test("customer-published Microsoft hosts are recognized", () => {
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost(
      "https://forms.office.com/r/abc123"
    ),
    true
  );
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost(
      "https://forms.cloud.microsoft/Pages/ResponsePage.aspx?id=xyz"
    ),
    true
  );
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost(
      "https://sway.office.com/fFelVTHmyd85cGRi"
    ),
    true
  );
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost(
      "https://sway.cloud.microsoft/s/abc/edit"
    ),
    true
  );
});

test("operated Microsoft hosts keep the fast path", () => {
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost("https://www.office.com/"),
    false
  );
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost("https://outlook.office.com/mail/"),
    false
  );
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost(
      "https://login.microsoftonline.com/"
    ),
    false
  );
  assert.equal(
    helper.isCustomerPublishedMicrosoftHost("https://portal.office.com/"),
    false
  );
});

test("password inputs and password-labeled fields count as credentials", () => {
  assert.equal(
    helper.pageCollectsCredentials(
      fakeDoc({ fields: [fakeField({ type: "password" })] })
    ),
    true
  );
  assert.equal(
    helper.pageCollectsCredentials(
      fakeDoc({
        fields: [
          fakeField({
            type: "text",
            "aria-label": "Enter your password",
          }),
        ],
      })
    ),
    true
  );
});

test("Forms-style password prompts with a text answer field count as credentials", () => {
  assert.equal(
    helper.pageCollectsCredentials(
      fakeDoc({
        fields: [fakeField({ type: "text", placeholder: "Enter your answer" })],
        text: "OneDrive\nEnter your password\nSubmit",
      })
    ),
    true
  );
});

test("ordinary Forms questions without a password prompt are not credentials", () => {
  assert.equal(
    helper.pageCollectsCredentials(
      fakeDoc({
        fields: [fakeField({ type: "text", placeholder: "Enter your answer" })],
        text: "What is your department?\nSubmit",
      })
    ),
    false
  );
});

test("local and remote Microsoft-domain patterns match Forms and Sway origins", () => {
  const local = JSON.parse(
    readFileSync(join(here, "../../rules/detection-rules.json"), "utf8")
  );
  const origins = [
    "https://forms.office.com",
    "https://sway.office.com",
    "https://forms.cloud.microsoft",
    "https://sway.cloud.microsoft",
  ];
  for (const origin of origins) {
    assert.equal(
      local.microsoft_domain_patterns.some((pattern) =>
        new RegExp(pattern).test(origin)
      ),
      true,
      origin
    );
  }
});

test("content script skips the Microsoft fast path for customer-published hosts", () => {
  const content = readFileSync(join(here, "../content.js"), "utf8");
  assert.match(
    content,
    /isCustomerPublishedMicrosoftHost\(window\.location\.href\)/
  );
  assert.match(content, /pageCollectsCredentials\(document\)/);
});
