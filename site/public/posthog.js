(() => {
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

  let analyticsConfigured = false;
  let posthogReady = false;
  let pendingReplayOptIn = false;

  function applyOptIn(ph) {
    if (typeof ph.set_config === "function") {
      ph.set_config({ enable_recording_console_log: true });
    }
    if (typeof ph.startSessionRecording === "function") {
      ph.startSessionRecording({
        sampling: true,
        linked_flag: true,
        url_trigger: true,
        event_trigger: true,
      });
    }
  }

  const supportReplayBridge = Object.freeze({
    optInSessionReplay() {
      if (!analyticsConfigured) {
        return { supported: false, active: false, sessionId: null, replayUrl: null };
      }
      pendingReplayOptIn = true;
      const ph = typeof window !== "undefined" ? window.posthog : undefined;
      if (!posthogReady || !ph || typeof ph.startSessionRecording !== "function") {
        return { supported: true, active: true, sessionId: null, replayUrl: null };
      }
      applyOptIn(ph);
      const active =
        typeof ph.sessionRecordingStarted === "function" ? Boolean(ph.sessionRecordingStarted()) : true;
      const sessionId =
        typeof ph.get_session_id === "function" ? (ph.get_session_id() ?? null) : null;
      const replayUrl =
        typeof ph.get_session_replay_url === "function"
          ? (ph.get_session_replay_url({ withTimestamp: false }) ?? null)
          : null;
      return { supported: true, active, sessionId, replayUrl };
    },
    optOutSessionReplay() {
      pendingReplayOptIn = false;
      const ph = typeof window !== "undefined" ? window.posthog : undefined;
      if (ph && typeof ph.set_config === "function") {
        ph.set_config({ enable_recording_console_log: false });
      }
      if (ph && typeof ph.stopSessionRecording === "function") {
        ph.stopSessionRecording();
      }
    },
    isSessionReplayActive() {
      if (!analyticsConfigured) return false;
      const ph = typeof window !== "undefined" ? window.posthog : undefined;
      if (ph && typeof ph.sessionRecordingStarted === "function" && ph.sessionRecordingStarted()) {
        return true;
      }
      return pendingReplayOptIn;
    },
    getSessionId() {
      const ph = typeof window !== "undefined" ? window.posthog : undefined;
      return analyticsConfigured && posthogReady && ph && typeof ph.get_session_id === "function"
        ? (ph.get_session_id() ?? null)
        : null;
    },
    getReplayUrl() {
      const ph = typeof window !== "undefined" ? window.posthog : undefined;
      if (!analyticsConfigured || !posthogReady || !ph) return null;
      if (typeof ph.get_session_replay_url === "function") {
        const url = ph.get_session_replay_url({ withTimestamp: true });
        if (url && /^https:\/\//i.test(url)) return url;
      }
      const sid = typeof ph.get_session_id === "function" ? ph.get_session_id() : null;
      return sid ? `posthog-session:${sid}` : null;
    },
  });

  if (typeof window !== "undefined") {
    window.__grexieSupportReplay = supportReplayBridge;
  }

  if (typeof document === "undefined") return;
  const tokenMeta = document.querySelector('meta[name="posthog-token"]');
  const hostMeta = document.querySelector('meta[name="posthog-host"]');
  const uiHostMeta = document.querySelector('meta[name="posthog-ui-host"]');
  const appMeta = document.querySelector('meta[name="posthog-app"]');
  const token = tokenMeta ? (tokenMeta.getAttribute("content") || "").trim() : "";
  const posthogHost = hostMeta ? (hostMeta.getAttribute("content") || "").trim().replace(/\/+$/, "") : "";
  const rawUiHost = uiHostMeta ? (uiHostMeta.getAttribute("content") || "").trim().replace(/\/+$/, "") : "";
  const appName = appMeta ? (appMeta.getAttribute("content") || "").trim() : "";
  if (!token || !posthogHost) return;
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(token)) return;
  if (!/^https:\/\/[^\s"'<>]+$/.test(posthogHost)) return;
  const posthogUiHost = /^https:\/\/[^\s"'<>]+$/.test(rawUiHost) ? rawUiHost : "";
  if (typeof window !== "undefined" && window.__grexiePosthogLoaded) return;
  if (typeof window !== "undefined") window.__grexiePosthogLoaded = true;
  configuredProjectToken = token;
  analyticsConfigured = true;

  function beforeSend(event) {
    if (!event || typeof event !== "object") return event;
    const seen = new WeakSet();
    const cleaned = { ...event };
    if (cleaned.properties && typeof cleaned.properties === "object") {
      cleaned.properties = sanitizeValue(cleaned.properties, "properties", seen);
      if (appName && !cleaned.properties.grexie_app) {
        cleaned.properties.grexie_app = appName;
      }
    }
    if (cleaned.$set && typeof cleaned.$set === "object") {
      cleaned.$set = sanitizeValue(cleaned.$set, "$set", seen);
    }
    if (cleaned.$set_once && typeof cleaned.$set_once === "object") {
      cleaned.$set_once = sanitizeValue(cleaned.$set_once, "$set_once", seen);
    }
    return cleaned;
  }

  const script = document.createElement("script");
  script.async = true;
  script.crossOrigin = "anonymous";
  script.src = `${posthogHost}/static/array.js`;
  script.addEventListener("error", () => {
    console.warn(`[${appName || "grexie"}:analytics] posthog loader failed`, {
      reason: "script_load_error",
    });
  });
  script.addEventListener("load", () => {
    if (window.posthog && typeof window.posthog.init === "function") {
      const cfg = {
        api_host: posthogHost,
        defaults: "2026-05-30",
        capture_pageview: "history_change",
        capture_pageleave: true,
        disable_session_recording: true,
        enable_recording_console_log: false,
        disable_surveys: true,
        capture_performance: { web_vitals: true },
        person_profiles: "identified_only",
        mask_all_text: true,
        mask_all_element_attributes: true,
        mask_personal_data_properties: true,
        before_send: beforeSend,
        session_recording: {
          maskAllInputs: true,
          blockSelector:
            '.ph-no-capture, [data-ph-no-capture], [data-ph-secret="true"], [data-pii], [data-private], input[type="file"], input[type="password"], input[type="email"], canvas[data-qr], [data-qr]',
          maskTextSelector: '.ph-mask, [data-pii-text], [data-ph-mask="true"]',
          recordHeaders: false,
          recordBody: false,
          recordCrossOriginIframes: false,
          maskCapturedNetworkRequestFn: (data) => sanitizeCapturedNetworkRequest(data),
          maskTextFn: (text) => (typeof text === "string" ? scrubText(text) : text),
          maskAttributeFn: (name, value) => sanitizeReplayAttribute(name, value),
        },
      };
      if (posthogUiHost) {
        cfg.ui_host = posthogUiHost;
      }
      window.posthog.init(token, cfg);
      posthogReady = true;
      if (pendingReplayOptIn) {
        applyOptIn(window.posthog);
      }
    }
  });
  (document.head || document.documentElement).appendChild(script);
})();
