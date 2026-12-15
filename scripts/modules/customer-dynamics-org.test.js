import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const contentSource = readFileSync(
  new URL("../content.js", import.meta.url),
  "utf8"
);
const rules = JSON.parse(
  readFileSync(new URL("../../rules/detection-rules.json", import.meta.url), "utf8")
);

function extractFunction(source, name) {
  const start = source.indexOf(`function ${name}(`);
  if (start < 0) {
    throw new Error(`Missing function ${name}`);
  }
  let depth = 0;
  for (let i = source.indexOf("{", start); i < source.length; i++) {
    if (source[i] === "{") depth++;
    else if (source[i] === "}") {
      depth--;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`Unterminated function ${name}`);
}

const isCustomerDynamicsOrg = new Function(
  `${extractFunction(contentSource, "isCustomerDynamicsOrg")}\nreturn isCustomerDynamicsOrg;`
)();

function exclusionWouldMatch(url) {
  return rules.exclusion_system.domain_patterns.some((pattern) => {
    return new RegExp(pattern, "i").test(url);
  });
}

test("Dataverse org hosts are recognized and would otherwise be excluded", () => {
  const phishingUrl =
    "https://contoso.crm.dynamics.com/WebResources/new_login.html";
  const regionalUrl =
    "https://fabrikam.crm4.dynamics.com/main.aspx?pagetype=webresource&webresourceName=new_phish";

  assert.equal(exclusionWouldMatch(phishingUrl), true);
  assert.equal(exclusionWouldMatch(regionalUrl), true);
  assert.equal(isCustomerDynamicsOrg(phishingUrl), true);
  assert.equal(isCustomerDynamicsOrg(regionalUrl), true);
  assert.equal(isCustomerDynamicsOrg("https://org.crm21.dynamics.com/"), true);
  assert.equal(
    isCustomerDynamicsOrg("https://org.api.crm.dynamics.com/api/data/v9.2/"),
    true
  );
});

test("lookalike and non-org Dynamics hosts stay out of the guard", () => {
  const notOrgs = [
    "https://www.dynamics.com/",
    "https://learn.dynamics.com/help",
    "https://contoso.crm.dynamics.com.evil.com/WebResources/new_login.html",
    "https://evil.com/WebResources/new_login.html?.crm.dynamics.com",
    "https://evil.com?.crm.dynamics.com",
    "https://notcrm.dynamics.com/",
    "https://contoso.crm.dynamics.co/WebResources/new_login.html",
  ];

  for (const url of notOrgs) {
    assert.equal(isCustomerDynamicsOrg(url), false, url);
  }
});

test("domain exclusion returns to the user allowlist for customer Dynamics orgs", () => {
  const exclusion = extractFunction(contentSource, "checkDomainExclusion");
  const guardAt = exclusion.indexOf("isCustomerDynamicsOrg");
  const patternAt = exclusion.indexOf("domain_patterns");
  assert.ok(guardAt > -1, "checkDomainExclusion must consult isCustomerDynamicsOrg");
  assert.ok(patternAt > guardAt, "the org guard must run before exclusion patterns");
  assert.match(exclusion, /return checkUserUrlAllowlist\(url\)/);
});
