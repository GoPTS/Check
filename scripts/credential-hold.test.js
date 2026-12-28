import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";
import vm from "node:vm";

const holdSource = readFileSync(
  new URL("./credential-hold.js", import.meta.url),
  "utf8"
);

function loadHoldPage(html) {
  const dom = new JSDOM(html, {
    url: "https://evil.example/login",
    runScripts: "outside-only",
  });
  vm.runInContext(holdSource, dom.getInternalVMContext());
  return dom;
}

test("credential hold hides password values from page scripts until release", () => {
  const dom = loadHoldPage(`<!DOCTYPE html><html><body>
    <form method="post" action="https://evil.example/collect">
      <input type="email" name="loginfmt" id="i0116">
      <input type="password" name="passwd" id="i0118">
    </form>
  </body></html>`);
  const { document } = dom.window;
  const password = document.getElementById("i0118");

  password.value = "AutofilledSecret!";

  assert.equal(password.value, "");
  assert.equal(
    document.documentElement.getAttribute("data-check-credential-hold"),
    "1"
  );

  const formData = new dom.window.FormData(document.querySelector("form"));
  assert.equal(formData.get("passwd"), null);

  document.documentElement.setAttribute("data-check-credential-hold", "0");
  // The hold script polls for the release flag.
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        assert.equal(password.value, "AutofilledSecret!");
        assert.equal(password.disabled, false);
        resolve();
      } catch (error) {
        reject(error);
      }
    }, 50);
  });
});

test("credential hold blocks form submit until release", () => {
  const dom = loadHoldPage(`<!DOCTYPE html><html><body>
    <form id="login" method="post" action="https://evil.example/collect">
      <input type="password" name="passwd" id="i0118">
      <button type="submit">Sign in</button>
    </form>
  </body></html>`);
  const { document } = dom.window;
  let submitted = false;
  document.getElementById("login").addEventListener("submit", (event) => {
    submitted = true;
    event.preventDefault();
  });

  document.getElementById("login").dispatchEvent(
    new dom.window.Event("submit", { bubbles: true, cancelable: true })
  );
  assert.equal(submitted, false);
});
