/**
 * blob: and filesystem: documents inherit an http(s) origin but do not match
 * the extension's http/https content-script patterns. Phishing kits navigate
 * the top-level tab to a blob URL so the credential form never gets scanned.
 */

export function isOpaqueDocumentUrl(url) {
  if (!url || typeof url !== "string") {
    return false;
  }

  try {
    const protocol = new URL(url).protocol;
    return protocol === "blob:" || protocol === "filesystem:";
  } catch {
    return false;
  }
}

export function shouldScanOpaqueDocument(changeInfo, tabUrl) {
  if (!isOpaqueDocumentUrl(tabUrl)) {
    return false;
  }

  return Boolean(changeInfo?.url) || changeInfo?.status === "complete";
}
