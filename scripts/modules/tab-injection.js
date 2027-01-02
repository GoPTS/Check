/**
 * Decide whether Check should inject the content script into a tab URL.
 * Top-level about:blank windows created by window.open() keep that URL even
 * after the opener writes a full login clone into the document.
 */

const DISALLOWED_PROTOCOLS = [
  "chrome:",
  "edge:",
  "chrome-extension:",
  "moz-extension:",
  "devtools:",
];

export function isAboutBlankUrl(url) {
  if (!url || typeof url !== "string") return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "about:" && parsed.pathname === "blank";
  } catch {
    return url === "about:blank" || url.startsWith("about:blank#");
  }
}

export function shouldInjectContentScript(url) {
  if (!url || typeof url !== "string") return false;
  if (isAboutBlankUrl(url)) return true;

  try {
    const protocol = new URL(url).protocol;
    if (protocol === "about:") return false;
    if (DISALLOWED_PROTOCOLS.includes(protocol)) return false;
    return true;
  } catch {
    return false;
  }
}

export function shouldInjectOnTabUpdate(changeInfo, tabUrl) {
  if (!shouldInjectContentScript(tabUrl)) return false;
  if (changeInfo?.url) return true;
  if (!isAboutBlankUrl(tabUrl)) return false;
  // document.write() on about:blank often updates the tab without a URL change.
  return Boolean(changeInfo && Object.keys(changeInfo).length > 0);
}
