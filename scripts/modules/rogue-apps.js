/**
 * Pure helpers for rogue OAuth app matching.
 * Client IDs are Entra application GUIDs, which Microsoft compares case-insensitively.
 */

const HIGH_RISK_TAGS = ["bec", "exfiltration", "phishing", "spam"];
const MEDIUM_RISK_TAGS = ["email", "backup", "collection"];

export function normalizeClientId(clientId) {
  if (!clientId || typeof clientId !== "string") return "";
  return clientId.trim().replace(/^\{|\}$/g, "").toLowerCase();
}

export function coerceRogueAppFeed(payload) {
  if (Array.isArray(payload)) return payload;
  if (payload && Array.isArray(payload.applications)) return payload.applications;
  if (payload && Array.isArray(payload.apps)) return payload.apps;
  return null;
}

export function toRogueAppRecord(entry) {
  if (!entry || typeof entry !== "object") return null;
  const appId = normalizeClientId(entry.appId || entry.clientId || "");
  if (!appId) return null;
  return {
    appId,
    appDisplayName: entry.appDisplayName || entry.name || "Unknown application",
    description: entry.description || "",
    tags: Array.isArray(entry.tags) ? entry.tags : [],
    references: Array.isArray(entry.references) ? entry.references : [],
    relatedAppIds: Array.isArray(entry.relatedAppIds) ? entry.relatedAppIds : [],
  };
}

export function indexRogueApps(entries) {
  const map = new Map();
  const list = coerceRogueAppFeed(entries) || [];
  for (const entry of list) {
    const record = toRogueAppRecord(entry);
    if (!record) continue;
    map.set(record.appId, record);
    for (const related of record.relatedAppIds) {
      const relatedId = normalizeClientId(
        typeof related === "string" ? related : related?.appId
      );
      if (relatedId && !map.has(relatedId)) {
        map.set(relatedId, { ...record, appId: relatedId });
      }
    }
  }
  return map;
}

export function lookupRogueApp(map, clientId) {
  const id = normalizeClientId(clientId);
  if (!id || !map) return null;
  return map.get(id) || null;
}

/**
 * Prefer a non-empty remote feed. Otherwise merge the bundled catalog with the
 * last cached feed, including a cache that is past its lifetime. Cached records
 * win when the same client ID is in both.
 */
export function chooseRogueAppEntries({ remote, cached, bundled } = {}) {
  const remoteList = coerceRogueAppFeed(remote);
  if (remoteList && remoteList.length > 0) return remoteList;

  const merged = new Map();
  for (const entry of coerceRogueAppFeed(bundled) || []) {
    const id = normalizeClientId(entry?.appId || entry?.clientId || "");
    if (id) merged.set(id, entry);
  }
  for (const entry of coerceRogueAppFeed(cached) || []) {
    const id = normalizeClientId(entry?.appId || entry?.clientId || "");
    if (id) merged.set(id, entry);
  }
  return [...merged.values()];
}

export function riskLevelForApp(app) {
  const tags = (app?.tags || []).map((tag) => String(tag).toLowerCase());
  if (tags.some((tag) => HIGH_RISK_TAGS.includes(tag))) return "high";
  if (tags.some((tag) => MEDIUM_RISK_TAGS.includes(tag))) return "medium";
  return "low";
}
