/**
 * Customer-published Microsoft hosts that must not use the Microsoft-domain
 * fast path. Anyone with a Microsoft 365 account can publish Forms or Sway
 * pages on these origins, including credential-harvesting lures.
 *
 * Loaded as a classic content script before content.js.
 */
(function (root) {
  const CUSTOMER_PUBLISHED_MS_HOSTS = new Set([
    "forms.office.com",
    "forms.cloud.microsoft",
    "forms.microsoft.com",
    "sway.office.com",
    "sway.cloud.microsoft",
    "sway.microsoft.com",
  ]);

  function hostnameFromUrl(url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return "";
    }
  }

  function isCustomerPublishedMicrosoftHost(url) {
    return CUSTOMER_PUBLISHED_MS_HOSTS.has(hostnameFromUrl(url));
  }

  function fieldLooksLikePassword(el) {
    if (!el || !el.getAttribute) return false;
    const type = String(el.getAttribute("type") || el.type || "").toLowerCase();
    if (type === "password") return true;
    const blob = [
      type,
      el.getAttribute("name"),
      el.getAttribute("id"),
      el.getAttribute("placeholder"),
      el.getAttribute("aria-label"),
      el.getAttribute("autocomplete"),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return /\b(password|passwd|passcode)\b/.test(blob);
  }

  function pageCollectsCredentials(doc) {
    if (!doc || !doc.querySelectorAll) return false;

    const fields = doc.querySelectorAll("input, textarea");
    for (const field of fields) {
      if (fieldLooksLikePassword(field)) return true;
    }

    const text = String(
      (doc.body && (doc.body.innerText || doc.body.textContent)) || ""
    ).toLowerCase();
    if (!/\b(password|passwd)\b/.test(text)) return false;

    return !!doc.querySelector(
      'input[type="text"], input:not([type]), textarea, input[type="email"]'
    );
  }

  root.CheckCustomerPublishedMsHost = {
    CUSTOMER_PUBLISHED_MS_HOSTS,
    isCustomerPublishedMicrosoftHost,
    pageCollectsCredentials,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
