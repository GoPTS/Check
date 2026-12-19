/**
 * Shared matcher for detection-rules.json entries that are not plain regexes.
 * Loaded as a classic content script and as a side-effect module in Node tests.
 */
(function (root) {
  function asText(value) {
    return String(value || "");
  }

  function includesInsensitive(haystack, needle) {
    if (!needle) return false;
    return asText(haystack).toLowerCase().includes(String(needle).toLowerCase());
  }

  function anySubstring(haystack, values) {
    if (!Array.isArray(values) || values.length === 0) return false;
    return values.some((value) => includesInsensitive(haystack, value));
  }

  function combinedCorpus(ctx) {
    return [ctx.pageSource, ctx.pageText, ctx.url, ctx.title]
      .map(asText)
      .join("\n");
  }

  function compilePattern(pattern, flags) {
    try {
      return new RegExp(pattern, flags || "i");
    } catch (_) {
      return null;
    }
  }

  function countPatternMatches(corpus, pattern, flags) {
    const regex = compilePattern(pattern, flags && flags.includes("g") ? flags : (flags || "i") + "g");
    if (!regex) return 0;
    const matches = asText(corpus).match(regex);
    return matches ? matches.length : 0;
  }

  function extractFormActions(pageSource) {
    const actions = [];
    const formRegex = /<form\b([^>]*)>/gi;
    let match;
    while ((match = formRegex.exec(asText(pageSource)))) {
      const attrs = match[1] || "";
      const actionMatch = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i);
      actions.push(actionMatch ? actionMatch[1] : "");
    }
    return actions;
  }

  function evaluateCodeLogic(logic, ctx) {
    if (!logic || typeof logic !== "object") return false;
    const corpus = combinedCorpus(ctx);
    const type = logic.type;

    switch (type) {
      case "all_of":
        return Array.isArray(logic.operations) &&
          logic.operations.length > 0 &&
          logic.operations.every((operation) => evaluateCodeLogic(operation, ctx));

      case "any_of":
        return Array.isArray(logic.operations) &&
          logic.operations.some((operation) => evaluateCodeLogic(operation, ctx));

      case "substring_present":
        return anySubstring(corpus, logic.values);

      case "substring_count": {
        const values = logic.substrings || logic.values || [];
        const found = values.filter((value) => includesInsensitive(corpus, value)).length;
        return found >= (logic.min_count || 1);
      }

      case "pattern_count": {
        const patterns = logic.patterns || [];
        let count = 0;
        for (const pattern of patterns) {
          count += countPatternMatches(corpus, pattern, logic.flags || "i");
        }
        return count >= (logic.min_count || 1);
      }

      case "has_but_not": {
        const required = logic.required || [];
        const prohibited = logic.prohibited || [];
        const hasRequired = required.length === 0 || anySubstring(corpus, required);
        const hasProhibited = prohibited.length > 0 && anySubstring(corpus, prohibited);
        return hasRequired && !hasProhibited;
      }

      case "not_if_contains": {
        const prohibited = logic.prohibited || logic.values || [];
        return !(prohibited.length > 0 && anySubstring(corpus, prohibited));
      }

      case "substring_proximity": {
        const word1 = String(logic.word1 || "");
        const word2 = String(logic.word2 || "");
        const maxDistance = Number(logic.max_distance || 0);
        if (!word1 || !word2) return false;
        const lower = corpus.toLowerCase();
        const first = word1.toLowerCase();
        const second = word2.toLowerCase();
        let index = lower.indexOf(first);
        while (index !== -1) {
          const windowStart = Math.max(0, index - maxDistance);
          const windowEnd = Math.min(lower.length, index + first.length + maxDistance);
          if (lower.slice(windowStart, windowEnd).includes(second)) return true;
          index = lower.indexOf(first, index + 1);
        }
        return false;
      }

      case "multi_proximity": {
        const pairs = logic.pairs || [];
        return pairs.some((pair) =>
          evaluateCodeLogic(
            {
              type: "substring_proximity",
              word1: pair.words && pair.words[0],
              word2: pair.words && pair.words[1],
              max_distance: pair.max_distance,
            },
            ctx
          )
        );
      }

      case "obfuscation_check": {
        const indicators = logic.indicators || [];
        let matches = 0;
        for (const indicator of indicators) {
          if (!indicator) continue;
          if (/[\\^$*+?()[\]{}|]/.test(indicator)) {
            const regex = compilePattern(indicator, "i");
            if (regex && regex.test(corpus)) matches += 1;
          } else if (includesInsensitive(corpus, indicator)) {
            matches += 1;
          }
        }
        return matches >= (logic.min_matches || 1);
      }

      case "form_action_check": {
        const required = logic.required_domains || [];
        const actions = extractFormActions(ctx.pageSource);
        if (actions.length === 0) return false;
        return actions.some((action) => {
          const value = action || ctx.url || "";
          return !required.some((domain) => includesInsensitive(value, domain));
        });
      }

      case "resource_from_domain": {
        const resourceType = String(logic.resource_type || "");
        const allowed = logic.allowed_domains || [];
        if (!resourceType) return false;
        const resourceRegex = new RegExp(
          "(?:href|src)\\s*=\\s*[\"']([^\"']*" +
            resourceType.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
            "[^\"']*)[\"']",
          "ig"
        );
        const found = [];
        let match;
        while ((match = resourceRegex.exec(asText(ctx.pageSource)))) {
          found.push(match[1]);
        }
        if (found.length === 0) return false;
        const unauthorized = found.some(
          (url) => !allowed.some((domain) => includesInsensitive(url, domain))
        );
        return logic.invert ? unauthorized : !unauthorized;
      }

      default:
        return false;
    }
  }

  function regexIndicatorMatches(indicator, ctx) {
    if (typeof indicator.pattern !== "string" || indicator.pattern.length === 0) {
      return false;
    }
    const regex = compilePattern(indicator.pattern, indicator.flags || "i");
    if (!regex) return false;

    if (indicator.url_only) {
      regex.lastIndex = 0;
      return regex.test(asText(ctx.url));
    }

    regex.lastIndex = 0;
    if (regex.test(asText(ctx.pageSource))) return true;
    regex.lastIndex = 0;
    if (regex.test(asText(ctx.pageText))) return true;
    regex.lastIndex = 0;
    return regex.test(asText(ctx.url));
  }

  function additionalChecksMatch(indicator, ctx) {
    if (!Array.isArray(indicator.additional_checks)) return false;
    return indicator.additional_checks.some(
      (check) =>
        asText(ctx.pageSource).includes(check) || asText(ctx.pageText).includes(check)
    );
  }

  function matchIndicator(indicator, ctx) {
    if (!indicator) return false;
    let matches = regexIndicatorMatches(indicator, ctx);
    if (!matches && indicator.code_logic && typeof indicator.code_logic === "object" && indicator.code_logic.type) {
      matches = evaluateCodeLogic(indicator.code_logic, ctx);
    }
    if (!matches) {
      matches = additionalChecksMatch(indicator, ctx);
    }
    return matches;
  }

  function elementFound(element, ctx) {
    if (!element) return false;
    const pageSource = asText(ctx.pageSource);
    const pageText = asText(ctx.pageText);

    if (element.type === "source_content" && element.pattern) {
      const regex = compilePattern(element.pattern, "i");
      return !!(regex && regex.test(pageSource));
    }

    if (element.type === "css_pattern") {
      return (element.patterns || []).some((pattern) => {
        const regex = compilePattern(pattern, "i");
        return !!(regex && regex.test(pageSource));
      });
    }

    if (element.type === "url_pattern") {
      return (element.patterns || []).some((pattern) => {
        const regex = compilePattern(pattern, "i");
        return !!(regex && regex.test(asText(ctx.url)));
      });
    }

    if (element.type === "text_content") {
      return (element.patterns || []).some((pattern) => {
        const regex = compilePattern(pattern, "i");
        return !!(regex && regex.test(pageText));
      });
    }

    if (element.type === "page_title") {
      const title = asText(ctx.title);
      return (element.patterns || []).some((pattern) => {
        const regex = compilePattern(pattern, "i");
        return !!(regex && regex.test(title));
      });
    }

    if (element.type === "meta_tag") {
      const attribute = String(element.attribute || "").toLowerCase();
      const metaRegex = new RegExp(
        "<meta\\b[^>]*(?:name|property)\\s*=\\s*[\"']" +
          attribute.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
          "[\"'][^>]*content\\s*=\\s*[\"']([^\"']*)[\"'][^>]*>|" +
          "<meta\\b[^>]*content\\s*=\\s*[\"']([^\"']*)[\"'][^>]*(?:name|property)\\s*=\\s*[\"']" +
          attribute.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
          "[\"'][^>]*>",
        "i"
      );
      const match = pageSource.match(metaRegex);
      const content = match ? match[1] || match[2] || "" : "";
      return (element.patterns || []).some((pattern) => {
        const regex = compilePattern(pattern, "i");
        return !!(regex && regex.test(content));
      });
    }

    if (element.type === "code_driven" && element.code_logic) {
      return evaluateCodeLogic(element.code_logic, ctx);
    }

    return false;
  }

  root.CheckRuleMatch = {
    evaluateCodeLogic,
    matchIndicator,
    elementFound,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
