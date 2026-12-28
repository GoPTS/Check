/**
 * Hold Microsoft-style credential fields until the isolated content script
 * finishes its first scan. Injected in the page MAIN world at document_start
 * so page scripts cannot read autofilled passwords during the scan window.
 */
(function () {
  if (window.__checkCredentialHoldInstalled) return;
  window.__checkCredentialHoldInstalled = true;

  const HOLD_ATTR = "data-check-credential-hold";
  const held = new WeakMap();
  let holding = true;

  const nativeValue = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value"
  );

  function isCredentialInput(el) {
    if (!el || el.tagName !== "INPUT" || !nativeValue) return false;
    const type = String(el.type || "").toLowerCase();
    const name = String(el.name || "").toLowerCase();
    const id = String(el.id || "").toLowerCase();
    const autocomplete = String(el.autocomplete || "").toLowerCase();
    if (type === "password" || type === "email") return true;
    if (
      autocomplete.includes("password") ||
      autocomplete.includes("username") ||
      autocomplete === "email"
    ) {
      return true;
    }
    return /(passwd|password|pass|loginfmt|username|email)/.test(
      name + " " + id
    );
  }

  function stashAndClear(input) {
    if (!holding || !isCredentialInput(input)) return;
    const current = nativeValue.get.call(input);
    const prev = held.get(input) || {
      value: "",
      disabled: input.disabled,
    };
    if (current) prev.value = current;
    held.set(input, prev);
    if (current) nativeValue.set.call(input, "");
    if (!input.disabled) input.disabled = true;
  }

  function holdTree(root) {
    if (!holding || !root) return;
    if (root instanceof HTMLInputElement) stashAndClear(root);
    if (root.querySelectorAll) {
      root.querySelectorAll("input").forEach(stashAndClear);
    }
  }

  let poll = null;
  let safetyTimer = null;
  let observer = null;

  function release() {
    if (!holding) return;
    holding = false;
    if (poll) clearInterval(poll);
    if (safetyTimer) clearTimeout(safetyTimer);
    if (observer) observer.disconnect();
    document.querySelectorAll("input").forEach((input) => {
      const prev = held.get(input);
      if (!prev) return;
      input.disabled = prev.disabled;
      nativeValue.set.call(input, prev.value || "");
      held.delete(input);
    });
    if (
      document.documentElement &&
      document.documentElement.getAttribute(HOLD_ATTR) !== "0"
    ) {
      document.documentElement.setAttribute(HOLD_ATTR, "0");
    }
  }

  function syncHoldFlag() {
    if (
      document.documentElement &&
      document.documentElement.getAttribute(HOLD_ATTR) === "0"
    ) {
      release();
    }
  }

  function startHold() {
    if (!document.documentElement) return;
    if (document.documentElement.getAttribute(HOLD_ATTR) !== "1") {
      document.documentElement.setAttribute(HOLD_ATTR, "1");
    }
    holdTree(document);
  }

  Object.defineProperty(HTMLInputElement.prototype, "value", {
    configurable: true,
    enumerable: nativeValue.enumerable,
    get() {
      if (holding && isCredentialInput(this)) {
        const current = nativeValue.get.call(this);
        if (current) stashAndClear(this);
        return "";
      }
      return nativeValue.get.call(this);
    },
    set(next) {
      if (holding && isCredentialInput(this)) {
        const prev = held.get(this) || {
          value: "",
          disabled: this.disabled,
        };
        prev.value = next == null ? "" : String(next);
        held.set(this, prev);
        nativeValue.set.call(this, "");
        this.disabled = true;
        return;
      }
      nativeValue.set.call(this, next);
    },
  });

  startHold();

  observer = new MutationObserver((mutations) => {
    syncHoldFlag();
    if (!holding) return;
    for (const mutation of mutations) {
      if (mutation.type === "childList") {
        mutation.addedNodes.forEach(holdTree);
      }
    }
  });

  const observe = () => {
    if (!document.documentElement) {
      setTimeout(observe, 0);
      return;
    }
    startHold();
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
  };
  observe();

  document.addEventListener(
    "submit",
    (event) => {
      if (!holding) return;
      event.preventDefault();
      event.stopImmediatePropagation();
    },
    true
  );

  ["input", "change", "focusin"].forEach((eventName) => {
    document.addEventListener(
      eventName,
      (event) => {
        if (!holding) return;
        if (event.target instanceof HTMLInputElement) {
          stashAndClear(event.target);
        }
      },
      true
    );
  });

  poll = setInterval(() => {
    syncHoldFlag();
    if (!holding) {
      clearInterval(poll);
      return;
    }
    holdTree(document);
  }, 25);
  if (poll && typeof poll.unref === "function") poll.unref();

  // If the isolated scan never releases the hold, restore the page.
  safetyTimer = setTimeout(() => {
    if (holding) release();
  }, 10000);
  if (safetyTimer && typeof safetyTimer.unref === "function") {
    safetyTimer.unref();
  }
})();
