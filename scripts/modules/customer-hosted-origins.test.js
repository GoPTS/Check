import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";
import { isCustomerControlledHosting } from "./customer-hosted-origins.js";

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

const contentHosting = vm.runInNewContext(
  `${extractFunction(contentSource, "isCustomerControlledHosting")}\nisCustomerControlledHosting;`
);

// Patterns from the default remote rules file
// (CyberDrain/Check rules/detection-rules.json, fetched by DetectionRulesManager).
const remoteMicrosoftPattern =
  "^https:\\/\\/([a-zA-Z0-9-]+\\.)*azure\\.(com|cn|net)$";
const remoteGithubPagesExclusion = "^https:\\/\\/[^/]*\\.github\\.io(\\/.*)?$";

function originMatches(pattern, url) {
  const origin = new URL(url).origin;
  return new RegExp(pattern).test(origin);
}

const cases = [
  ["phish.github.io", true],
  ["github.io", true],
  ["PHISH.GITHUB.IO", true],
  ["phish.github.io.", true],
  ["notgithub.io", false],
  ["github.io.evil.com", false],
  ["pages.github.com", false],
  ["phish.eastus.cloudapp.azure.com", true],
  ["cloudapp.azure.com", true],
  ["Phish.EastUS.CloudApp.Azure.Com", true],
  ["notcloudapp.azure.com", false],
  ["cloudapp.azure.com.evil.com", false],
  ["portal.azure.com", false],
  ["login.microsoftonline.com", false],
  ["www.office.com", false],
  ["login.microsoft.com", false],
];

test("content script and module agree on customer-operated hosts", () => {
  for (const [host, expected] of cases) {
    assert.equal(isCustomerControlledHosting(host), expected, host);
    assert.equal(contentHosting(host), expected, `content.js ${host}`);
  }
});

test("remote rules would skip GitHub Pages and Azure VM DNS without the guard", () => {
  const pagesUrl = "https://login-microsoft-secure.github.io/index.html";
  const vmUrl = "https://phish.eastus.cloudapp.azure.com/login";

  assert.equal(
    new RegExp(remoteGithubPagesExclusion, "i").test(pagesUrl),
    true
  );
  assert.equal(originMatches(remoteMicrosoftPattern, vmUrl), true);
  assert.equal(isCustomerControlledHosting(new URL(pagesUrl).hostname), true);
  assert.equal(isCustomerControlledHosting(new URL(vmUrl).hostname), true);
  assert.equal(
    originMatches(remoteMicrosoftPattern, "https://portal.azure.com/"),
    true
  );
  assert.equal(isCustomerControlledHosting("portal.azure.com"), false);
});

test("trust checks refuse customer-operated hosts before rule patterns", () => {
  for (const name of [
    "isTrustedLoginDomain",
    "isMicrosoftDomain",
    "checkDomainExclusion",
  ]) {
    const body = extractFunction(contentSource, name);
    const guardAt = body.indexOf("isCustomerControlledHosting");
    const patternAt = Math.max(
      body.indexOf("matchesAnyPattern"),
      body.indexOf("domain_patterns")
    );
    assert.ok(guardAt >= 0, `${name} does not check customer-operated hosts`);
    assert.ok(patternAt > guardAt, `${name} applies patterns before the guard`);
  }
});
