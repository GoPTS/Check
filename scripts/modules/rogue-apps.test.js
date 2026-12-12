import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  chooseRogueAppEntries,
  indexRogueApps,
  lookupRogueApp,
  riskLevelForApp,
} from "./rogue-apps.js";

const EM_CLIENT = "e9a7fea1-1cc0-4cd9-a31b-9137ca5deedd";

test("client id lookup ignores case and braces", () => {
  const map = indexRogueApps([
    { appId: EM_CLIENT, name: "eM Client", tags: ["BEC"] },
  ]);
  const upper = lookupRogueApp(map, EM_CLIENT.toUpperCase());
  const braced = lookupRogueApp(map, `{${EM_CLIENT}}`);
  assert.equal(upper?.appDisplayName, "eM Client");
  assert.equal(braced?.appDisplayName, "eM Client");
  assert.equal(lookupRogueApp(map, "not-a-known-app"), null);
});

test("related app ids are indexed with the parent record", () => {
  const map = indexRogueApps([
    {
      appId: "ff8d92dc-3d82-41d6-bcbd-b9174d163620",
      name: "Mail_Backup",
      relatedAppIds: ["2EF68CCC-8A4D-42FF-AE88-2D7BB89AD139"],
    },
  ]);
  assert.equal(
    lookupRogueApp(map, "2ef68ccc-8a4d-42ff-ae88-2d7bb89ad139")?.appDisplayName,
    "Mail_Backup"
  );
});

test("feed selection keeps a stale cache when the remote feed is empty", () => {
  const cached = [{ appId: EM_CLIENT, name: "eM Client" }];
  const bundled = [{ appId: "412445a2-0794-487e-9dd6-d57d9593b249", name: "CubeBackup" }];
  const merged = indexRogueApps(
    chooseRogueAppEntries({ remote: [], cached, bundled })
  );
  assert.equal(lookupRogueApp(merged, EM_CLIENT)?.appDisplayName, "eM Client");
  assert.equal(
    lookupRogueApp(merged, "412445a2-0794-487e-9dd6-d57d9593b249")?.appDisplayName,
    "CubeBackup"
  );
  assert.equal(
    chooseRogueAppEntries({ remote: null, cached: [], bundled })[0].name,
    "CubeBackup"
  );
  assert.equal(
    chooseRogueAppEntries({
      remote: { applications: [{ appId: "fresh", name: "Fresh" }] },
      cached,
      bundled,
    })[0].appId,
    "fresh"
  );
});

test("risk tags match case-insensitively", () => {
  assert.equal(riskLevelForApp({ tags: ["Exfiltration"] }), "high");
  assert.equal(riskLevelForApp({ tags: ["Backup"] }), "medium");
  assert.equal(riskLevelForApp({ tags: [] }), "low");
});

test("bundled fallback contains known rogue client ids", () => {
  const bundled = JSON.parse(
    readFileSync(new URL("../../rules/rogue-apps-fallback.json", import.meta.url), "utf8")
  );
  const map = indexRogueApps(bundled);
  assert.ok(map.size >= 18);
  assert.equal(
    lookupRogueApp(map, EM_CLIENT.toUpperCase())?.appDisplayName,
    "eM Client"
  );
  assert.ok(
    lookupRogueApp(map, "2ef68ccc-8a4d-42ff-ae88-2d7bb89ad139")
  );
});
