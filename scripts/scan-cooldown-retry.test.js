import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCAN_COOLDOWN = 1200;
const OBSERVER_DEBOUNCE = 1000;
const contentSource = readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), "content.js"),
  "utf8"
);

function rerunDroppedWithoutRetry(mutationAfterScanMs) {
  const elapsedAtRerun = mutationAfterScanMs + OBSERVER_DEBOUNCE;
  return elapsedAtRerun < SCAN_COOLDOWN;
}

test("observer debounce plus cooldown drops a clone inserted just after a scan", () => {
  assert.equal(rerunDroppedWithoutRetry(0), true);
  assert.equal(rerunDroppedWithoutRetry(50), true);
  assert.equal(rerunDroppedWithoutRetry(199), true);
  assert.equal(rerunDroppedWithoutRetry(200), false);
});

test("content script retries a cooldown-limited rerun instead of dropping it", () => {
  assert.match(contentSource, /cooldownRetryTimer/);
  assert.match(
    contentSource,
    /elapsed < SCAN_COOLDOWN[\s\S]*setTimeout\(\(\) => \{[\s\S]*runProtection\(true\);/
  );
  assert.doesNotMatch(
    contentSource,
    /now - lastScanTime < SCAN_COOLDOWN \|\| scanCount >= MAX_SCANS/
  );
});
