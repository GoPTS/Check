/**
 * Escape page source before rendering search highlights in the popup.
 * Page HTML is attacker-controlled; assigning it to innerHTML would inject
 * markup into the extension popup.
 */
(function (global) {
  function escapeSourceHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function highlightSourceSearch(content, searchTerm) {
    const escapedContent = escapeSourceHtml(content || "");
    const trimmed = String(searchTerm || "").trim();
    if (!trimmed) {
      return escapedContent;
    }

    const escapedTerm = escapeSourceHtml(trimmed);
    const regex = new RegExp(
      escapedTerm.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
      "gi"
    );
    return escapedContent.replace(
      regex,
      (match) => `<span class="source-highlight">${match}</span>`
    );
  }

  global.CheckSourceHighlight = {
    escapeSourceHtml,
    highlightSourceSearch,
  };
})(typeof window !== "undefined" ? window : globalThis);
