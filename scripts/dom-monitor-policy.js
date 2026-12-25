/**
 * DOM rescan policy for delayed credential UI.
 * Loaded as a classic content script before content.js.
 */
(function (root) {
  function isCredentialControlNode(node) {
    if (!node || node.nodeType !== 1 || !node.tagName) {
      return false;
    }

    const tagName = node.tagName.toLowerCase();
    if (tagName === "form" || tagName === "iframe") {
      return true;
    }

    if (tagName !== "input") {
      return false;
    }

    const type = (node.getAttribute("type") || "").toLowerCase();
    if (type === "password" || type === "email") {
      return true;
    }

    const name = node.getAttribute("name") || "";
    const id = node.id || "";
    return name === "loginfmt" || id === "i0116" || /password/i.test(name);
  }

  function mutationsAddCredentialControl(mutations) {
    if (!mutations || typeof mutations.length !== "number") {
      return false;
    }

    for (const mutation of mutations) {
      const addedNodes = mutation?.addedNodes;
      if (!addedNodes) {
        continue;
      }

      for (const node of addedNodes) {
        if (isCredentialControlNode(node)) {
          return true;
        }
      }
    }

    return false;
  }

  function shouldAllowDomRescan({
    scanCount,
    maxScans,
    lastScanTime,
    now,
    cooldownMs,
    credentialControlAdded,
  }) {
    if (credentialControlAdded) {
      return true;
    }

    if (typeof scanCount === "number" && typeof maxScans === "number") {
      if (scanCount >= maxScans) {
        return false;
      }
    }

    if (
      typeof lastScanTime === "number" &&
      typeof now === "number" &&
      typeof cooldownMs === "number" &&
      now - lastScanTime < cooldownMs
    ) {
      return false;
    }

    return true;
  }

  root.CheckDomMonitorPolicy = {
    isCredentialControlNode,
    mutationsAddCredentialControl,
    shouldAllowDomRescan,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
