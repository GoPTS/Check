/**
 * Block Microsoft 365 login clones that keep visible login markers but drop
 * the DOM hooks isMicrosoftLogonPage() requires. Pure so the content script
 * and the playground share one decision.
 *
 * @param {string} pageSource
 * @param {boolean} trustedHost
 * @param {object} condition
 * @returns {boolean}
 */
export function aitmOriginShouldBlock(pageSource, trustedHost, condition) {
  if (!condition || typeof condition !== "object") {
    return false;
  }
  if (condition.require_non_trusted_host && trustedHost) {
    return false;
  }

  const source = typeof pageSource === "string" ? pageSource : "";
  const markers = Array.isArray(condition.microsoft_source_markers)
    ? condition.microsoft_source_markers
    : [];
  const minimum = Number(condition.minimum_marker_matches) || 3;
  let matches = 0;

  for (let i = 0; i < markers.length; i++) {
    const marker = markers[i];
    if (typeof marker !== "string" || marker.length === 0) {
      continue;
    }
    let found = false;
    try {
      found = new RegExp(marker, "i").test(source);
    } catch (error) {
      found = source.toLowerCase().includes(marker.toLowerCase());
    }
    if (found) {
      matches++;
      if (matches >= minimum) {
        break;
      }
    }
  }

  if (matches < minimum) {
    return false;
  }

  if (condition.require_credential_input) {
    const credentialInput =
      /<input\b[^>]*\b(?:type\s*=\s*["']?(?:password|email)["']?|name\s*=\s*["']?(?:loginfmt|passwd|password)["']?)/i;
    if (!credentialInput.test(source)) {
      return false;
    }
  }

  return true;
}
