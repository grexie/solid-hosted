(() => {
  // SOLID-009: Never execute analytics, external script loaders, or replay hooks on sensitive
  // authenticated console or OAuth authorization pages.
  if (typeof window !== "undefined" && window.location && typeof window.location.pathname === "string") {
    const p = window.location.pathname.toLowerCase();
    if (p === "/console" || p === "/console.html" || p.startsWith("/console/") || p.startsWith("/oauth/")) {
      return;
    }
  }

  const ALLOWED_QUERY_PARAMS = new Set([
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "ref",
    "network",
    "tab",
    "page",
    "view",
    "lang",
    "mode",
  ]);

  const URL_KEYS = new Set([
    "$current_url",
    "$initial_current_url",
    "$session_entry_url",
    "$referrer",
    "$initial_referrer",
    "$session_entry_referrer",
    "$pathname",
    "$session_entry_pathname",
    "$prev_pageview_pathname",
    "$prev_pageview_url",
    "$prev_pageview_last_url",
    "$last_url",
    "url",
    "referrer",
    "pathname",
  ]);

  const PRESERVED_SYSTEM_KEYS = new Set([
    "$lib",
    "$lib_version",
    "$browser",
    "$browser_version",
    "$os",
    "$os_version",
    "$raw_user_agent",
    "$session_id",
    "$window_id",
    "$device_id",
    "distinct_id",
    "$insert_id",
    "$host",
    "$session_entry_host",
  ]);

  function redactPathSegment(seg) {
    if (!seg) return seg;
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch (_) {}
    if (/^forts[123]:[A-Za-z0-9_-]+$/i.test(decoded)) return "[redacted-address]";
    if (/^fort1[a-z0-9]{20,}$/i.test(decoded)) return "[redacted-address]";
    if (/^0x[0-9a-fA-F]{16,}$/.test(decoded)) return "[redacted-hex]";
    if (/^[0-9a-fA-F]{64}$/.test(decoded)) return "[redacted-hash]";
    if (/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/i.test(decoded)) {
      return "[redacted-uuid]";
    }
    if (
      /^(?:ph[a-z]_[A-Za-z0-9_-]{16,}|sh_live_[A-Za-z0-9_-]{12,}|inv_[A-Za-z0-9_-]{12,}|wc:.+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.test(
        decoded
      )
    ) {
      return "[redacted]";
    }
    if (/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(decoded)) {
      return "[redacted-email]";
    }
    return seg;
  }

  function scrubText(str) {
    if (typeof str !== "string" || !str) return str;
    return str
      .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g, "[redacted-pem]")
      .replace(/forts[123]:[A-Za-z0-9_-]{16,}/g, "[redacted-address]")
      .replace(/\bfort1[a-z0-9]{20,}\b/gi, "[redacted-address]")
      .replace(/\b0x[0-9a-fA-F]{16,}\b/g, "[redacted-hex]")
      .replace(/\b[0-9a-fA-F]{64}\b/g, "[redacted-hash]")
      .replace(/wc:[^\s"'<>]+/g, "[redacted-wc]")
      .replace(/\b(?:ph[a-z]|sh_live|inv|sk_live|sk_test|rk_live|pk_live|ghp|gho|ghu|ghs)_[A-Za-z0-9_-]{12,}\b/g, "[redacted-token]")
      .replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, "[redacted-key]")
      .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9._+/=-]+/gi, "[redacted-auth]")
      .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[redacted-jwt]")
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[redacted-email]")
      .replace(/\b\d{3}-\d{2}-\d{4}\b/g, "[redacted]")
      .replace(/(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/g, "[redacted-phone]")
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[redacted-ip]")
      .replace(/\b(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F:]{1,}\b/g, "[redacted-ip]");
  }

  function sanitizePathAndQuery(rawPath, rawSearch) {
    const cleanPath = String(rawPath || "/")
      .split("/")
      .map(redactPathSegment)
      .join("/");
    if (!rawSearch) return cleanPath;
    const kept = [];
    const params = new URLSearchParams(rawSearch.startsWith("?") ? rawSearch.slice(1) : rawSearch);
    for (const [k, v] of params.entries()) {
      if (ALLOWED_QUERY_PARAMS.has(k)) {
        kept.push(`${encodeURIComponent(k)}=${encodeURIComponent(scrubText(v))}`);
      }
    }
    return kept.length ? `${cleanPath}?${kept.join("&")}` : cleanPath;
  }

  function sanitizeUrlString(raw) {
    if (typeof raw !== "string" || !raw) return raw;
    const trimmed = raw.trim();
    if (/^https?:\/\//i.test(trimmed)) {
      try {
        const u = new URL(trimmed);
        u.username = "";
        u.password = "";
        u.hash = "";
        const pq = sanitizePathAndQuery(u.pathname, u.search);
        return `${u.origin}${pq}`;
      } catch (_) {
        return scrubText(trimmed.split("#")[0].split("?")[0]);
      }
    }
    if (trimmed.startsWith("/")) {
      const noHash = trimmed.split("#")[0];
      const qIdx = noHash.indexOf("?");
      const p = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash;
      const q = qIdx >= 0 ? noHash.slice(qIdx) : "";
      return sanitizePathAndQuery(p, q);
    }
    return scrubText(trimmed);
  }

  let configuredProjectToken = "";

  function sanitizeValue(val, key, seen) {
    if (val === null || val === undefined) return val;
    if (typeof val === "string") {
      if (key && URL_KEYS.has(key)) return scrubText(sanitizeUrlString(val));
      if (/^https?:\/\//i.test(val) || val.startsWith("/")) {
        return scrubText(sanitizeUrlString(val));
      }
      return scrubText(val);
    }
    if (typeof val !== "object") return val;
    if (seen.has(val)) return undefined;
    seen.add(val);
    if (Array.isArray(val)) {
      return val.map((item) => sanitizeValue(item, key, seen));
    }
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (
        key === "properties" &&
        k === "token" &&
        typeof v === "string" &&
        configuredProjectToken &&
        v === configuredProjectToken
      ) {
        out[k] = v;
        continue;
      }
      if (key === "properties" && PRESERVED_SYSTEM_KEYS.has(k) && typeof v === "string") {
        out[k] = v;
        continue;
      }
      if (key === "$elements" && (k === "$el_text" || k === "text" || k.startsWith("attr__"))) {
        continue;
      }
      if (
        (key === "$set" || key === "$set_once") &&
        /^\$?(?:email|name|first_name|last_name|phone|address|wallet|spend_pk|username|query|secret|token)$/i.test(k)
      ) {
        continue;
      }
      out[k] = sanitizeValue(v, k, seen);
    }
    return out;
  }

  function sanitizeReplayAttribute(name, value) {
    if (value === null || value === undefined) return value;
    const str = String(value);
    const attr = String(name || "");
    if (/^(?:href|src|action|formaction)$/i.test(attr)) {
      return sanitizeUrlString(str);
    }
    if (
      /(?:secret|token|key|auth|pass|wallet|address|email|phone|qr|signature|sig|mnemonic|seed|cipher|pii|hash|digest|value|query|memory|note)/i.test(
        attr
      )
    ) {
      return "[redacted]";
    }
    return scrubText(str);
  }

  function sanitizeCapturedNetworkRequest(data) {
    if (!data || typeof data !== "object") return data;
    const out = { ...data };
    delete out.requestHeaders;
    delete out.responseHeaders;
    delete out.requestBody;
    delete out.responseBody;
    for (const urlField of ["name", "url", "initiator", "documentURL"]) {
      if (typeof out[urlField] === "string") {
        out[urlField] = sanitizeUrlString(out[urlField]);
      }
    }
    return out;
  }

  // SOLID-009: PostHog session replay and external third-origin script injection
  // are permanently disabled.
  const disable_session_recording = true;
  void disable_session_recording;
  return;
})();
