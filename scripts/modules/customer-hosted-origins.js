/**
 * Hosts where a customer, not Microsoft, publishes the HTML.
 * Keep this in sync with isCustomerControlledHosting in scripts/content.js.
 * The content script cannot import modules, so both copies are checked
 * against each other in customer-hosted-origins.test.js.
 */
export function isCustomerControlledHosting(hostname) {
  if (!hostname || typeof hostname !== "string") {
    return false;
  }
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const suffixes = ["github.io", "cloudapp.azure.com"];
  for (let i = 0; i < suffixes.length; i++) {
    const suffix = suffixes[i];
    if (host === suffix || host.endsWith("." + suffix)) {
      return true;
    }
  }
  return false;
}
