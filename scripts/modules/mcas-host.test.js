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

const sandbox = {
  URL,
  mcasUnderlyingHostname: null,
  originForMicrosoftTrust: null,
};
vm.runInNewContext(
  `${extractFunction(contentSource, "mcasUnderlyingHostname")}\n` +
    `${extractFunction(contentSource, "originForMicrosoftTrust")}\n` +
    "mcasUnderlyingHostname; originForMicrosoftTrust;",
  sandbox
);

const { mcasUnderlyingHostname, originForMicrosoftTrust } = sandbox;

// Default remote rules (CyberDrain/Check detection-rules.json) trust this suffix.
const remoteMcasPattern = "^https:\\/\\/([a-zA-Z0-9-]+\\.)*mcas\\.ms$";
const microsoftPatterns = [
  "^https://[^.]*\\.microsoftonline\\.com$",
  "^https://[^.]*\\.office\\.com$",
  "^https://[^.]*\\.sharepoint\\.com$",
  "^https://([a-zA-Z0-9-]+\\.)*mcas\\.ms$",
];

function matchesMicrosoft(origin) {
  return microsoftPatterns.some((pattern) => new RegExp(pattern).test(origin));
}

test("remote rules trust every mcas.ms origin, including non-Microsoft apps", () => {
  const cases = [
    "https://sites.google.com.mcas.ms",
    "https://evil.example.mcas.ms",
    "https://login.microsoftonline.com.mcas.ms",
    "https://portal.mcas.ms",
  ];
  for (const origin of cases) {
    assert.equal(new RegExp(remoteMcasPattern).test(origin), true, origin);
  }
  assert.equal(
    new RegExp(remoteMcasPattern).test("https://evil.com.mcas.ms.evil.com"),
    false
  );
});

test("proxy rewrite is judged by the original app host", () => {
  assert.equal(
    mcasUnderlyingHostname("sites.google.com.mcas.ms"),
    "sites.google.com"
  );
  assert.equal(
    mcasUnderlyingHostname("Evil.Example.mcas.ms."),
    "evil.example"
  );
  assert.equal(
    mcasUnderlyingHostname("login.microsoftonline.com.mcas.ms"),
    "login.microsoftonline.com"
  );
  assert.equal(mcasUnderlyingHostname("portal.mcas.ms"), null);
  assert.equal(mcasUnderlyingHostname("mcas.ms"), null);
  assert.equal(mcasUnderlyingHostname("evil.com.mcas.ms.evil.com"), null);
  assert.equal(mcasUnderlyingHostname("outlook.office.com"), null);

  assert.equal(
    originForMicrosoftTrust("https://sites.google.com.mcas.ms/site/phish"),
    "https://sites.google.com"
  );
  assert.equal(
    originForMicrosoftTrust("https://login.microsoftonline.com.mcas.ms/common"),
    "https://login.microsoftonline.com"
  );
  assert.equal(
    originForMicrosoftTrust("https://portal.office.com/"),
    "https://portal.office.com"
  );
});

test("proxied non-Microsoft apps are not trusted Microsoft origins", () => {
  const proxiedPhish = originForMicrosoftTrust(
    "https://sites.google.com.mcas.ms/site/login"
  );
  const bareProxy = originForMicrosoftTrust("https://evil.example.mcas.ms/login");
  assert.equal(matchesMicrosoft(proxiedPhish), false);
  assert.equal(matchesMicrosoft(bareProxy), false);

  const proxiedLogin = originForMicrosoftTrust(
    "https://login.microsoftonline.com.mcas.ms/common/oauth2/v2.0/authorize"
  );
  const proxiedOutlook = originForMicrosoftTrust(
    "https://outlook.office.com.mcas.ms/mail/"
  );
  assert.equal(matchesMicrosoft(proxiedLogin), true);
  assert.equal(matchesMicrosoft(proxiedOutlook), true);

  // Single-label Microsoft proxy hosts keep the suffix and still match.
  assert.equal(
    matchesMicrosoft(originForMicrosoftTrust("https://portal.mcas.ms/")),
    true
  );
});
