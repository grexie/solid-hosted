// Solid Hosted — Passkey-Only WebAuthn Console (Trial, Per-App Packages, Fallback & 90-Day MCP)
(() => {
  const $ = (id) => document.getElementById(id);
  let state = { me: null, apps: [], users: [], billing: null, pendingDelete: null, selectedAppId: null, lastWebhookAppId: null };

  const TIER_LABEL = {
    trial_starter: "Starter (trial)",
    starter: "Starter",
    pro: "Pro",
    scale: "Scale",
    base_legacy: "Base (legacy)",
  };

  const TIER_PRICES = {
    year: { starter: 10, pro: 30, scale: 100 },
    month: { starter: 1, pro: 3, scale: 10 },
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtDate(epochSec) {
    if (!epochSec) return "—";
    try {
      return new Date(Number(epochSec) * 1000).toISOString().slice(0, 10);
    } catch (_) {
      return "—";
    }
  }

  function fmtDateTime(epochSec) {
    if (!epochSec) return "—";
    try {
      return new Date(Number(epochSec) * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";
    } catch (_) {
      return "—";
    }
  }

  function toast(msg, isErr = false) {
    if (isErr) {
      console.error("[solid:console] ui error notice", { reason: String(msg || "unknown") });
    }
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.style.background = isErr ? "#c91d1d" : "#1d1d1f";
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 4800);
  }

  function b64uToBytes(s) {
    const pad = "=".repeat((4 - (s.length % 4)) % 4);
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  function bytesToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  async function api(path, opts = {}) {
    const method = String(opts.method || "GET").toUpperCase();
    const isBinary = opts.body instanceof ArrayBuffer || opts.body instanceof Uint8Array;
    const isMutation = method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...opts,
      headers: {
        ...(isMutation ? { "x-solid-csrf": "1" } : {}),
        ...(isMutation && !isBinary ? { "content-type": "application/json" } : {}),
        ...(opts.headers || {}),
      },
    });
    const text = await resp.text();
    let json = {};
    try { json = JSON.parse(text); } catch (_) { json = { error: text }; }
    if (!resp.ok) {
      const reason = json.error || json.message || `HTTP ${resp.status}`;
      console.error("[solid:api] request failed", {
        method: opts.method || "GET",
        path,
        status: resp.status,
        reason,
      });
      throw new Error(reason);
    }
    return json;
  }

  async function runWebAuthnRegister(payload, label) {
    if (!window.PublicKeyCredential) {
      throw new Error("This browser does not support WebAuthn Passkeys.");
    }
    const opts = await api("/api/auth/register/options", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const pubKey = {
      ...opts,
      challenge: b64uToBytes(opts.challenge),
      user: { ...opts.user, id: b64uToBytes(opts.user.id) },
    };
    const cred = await navigator.credentials.create({ publicKey: pubKey });
    if (!cred) throw new Error("Passkey registration cancelled.");
    await api("/api/auth/register/verify", {
      method: "POST",
      body: JSON.stringify({
        challenge: opts.challenge,
        id: cred.id,
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        attestation_object: bytesToB64u(cred.response.attestationObject),
        label: label || undefined,
      }),
    });
  }

  async function runWebAuthnLogin() {
    if (!window.PublicKeyCredential) {
      throw new Error("This browser does not support WebAuthn Passkeys.");
    }
    const opts = await api("/api/auth/login/options", { method: "POST", body: "{}" });
    const cred = await navigator.credentials.get({
      publicKey: {
        ...opts,
        challenge: b64uToBytes(opts.challenge),
      },
    });
    if (!cred) throw new Error("Passkey sign-in cancelled.");
    await api("/api/auth/login/verify", {
      method: "POST",
      body: JSON.stringify({
        challenge: opts.challenge,
        id: cred.id,
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        authenticator_data: bytesToB64u(cred.response.authenticatorData),
        signature: bytesToB64u(cred.response.signature),
      }),
    });
  }

  async function runWebAuthnDeleteConfirm(approvalId) {
    if (!window.PublicKeyCredential) {
      throw new Error("This browser does not support WebAuthn Passkeys.");
    }
    const opts = await api(`/api/delete-approvals/${encodeURIComponent(approvalId)}/options`, {
      method: "POST",
      body: "{}",
    });
    const publicKey = {
      ...opts,
      challenge: b64uToBytes(opts.challenge),
      allowCredentials: (opts.allowCredentials || []).map((c) => ({
        ...c,
        id: b64uToBytes(c.id),
      })),
    };
    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error("Passkey confirmation cancelled.");
    return api(`/api/delete-approvals/${encodeURIComponent(approvalId)}/confirm`, {
      method: "POST",
      body: JSON.stringify({
        challenge: opts.challenge,
        id: cred.id,
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        authenticator_data: bytesToB64u(cred.response.authenticatorData),
        signature: bytesToB64u(cred.response.signature),
      }),
    });
  }

  function showDeleteApprovalPanel(approval) {
    state.pendingDelete = approval;
    const panel = $("delete-approval-panel");
    if (!panel) return;
    const domains = (approval.domains || []).join(", ") || "no domains";
    const kind = approval.is_stack ? "stack" : "app";
    const originNote = approval.source === "mcp"
      ? `Requested via MCP by @${approval.requested_by || "agent"}.`
      : `Requested from dashboard.`;
    $("delete-approval-title").textContent = `Permanently delete ${kind} ${approval.app_id}?`;
    $("delete-approval-desc").textContent =
      `${originNote} Domains (${domains}) and active release artefacts will be removed and any assigned package slot will be freed for reassignment. Fresh WebAuthn Passkey verification is required.`;
    panel.classList.remove("hidden");
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function hideDeleteApprovalPanel() {
    state.pendingDelete = null;
    $("delete-approval-panel")?.classList.add("hidden");
    const params = new URLSearchParams(window.location.search);
    if (params.has("approve_delete")) {
      params.delete("approve_delete");
      const qs = params.toString();
      window.history.replaceState({}, "", qs ? `/console/?${qs}` : "/console/");
    }
  }

  async function loadPendingDeleteFromUrl() {
    const approvalId = new URLSearchParams(window.location.search).get("approve_delete");
    if (!approvalId) return;
    try {
      const info = await api(`/api/delete-approvals/${encodeURIComponent(approvalId)}`);
      if (info.status === "auth_required") {
        $("delete-auth-banner")?.classList.remove("hidden");
        return;
      }
      $("delete-auth-banner")?.classList.add("hidden");
      if (info.status === "pending_passkey_approval") {
        showDeleteApprovalPanel(info);
      } else {
        toast(`Delete request ${approvalId} is ${info.status}.`, info.status !== "deleted");
        hideDeleteApprovalPanel();
      }
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(String(text ?? ""));
      toast(`Copied ${label}`);
    } catch (_) {
      toast(`Unable to copy ${label}`, true);
    }
  }

  function formatAppDisplayName(appId) {
    const m = String(appId || "").match(/^app_(.+)_[0-9a-f]{6,}$/i);
    return m ? m[1] : String(appId || "");
  }

  function isDefaultHostedDomain(d) {
    const host = String(d || "").toLowerCase();
    return host.endsWith(".solid.grexie.com") || host.endsWith(".grexie.dev");
  }

  function updateCountPill(id, count) {
    const el = $(id);
    if (!el) return;
    el.textContent = String(count);
    el.classList.toggle("hidden", !count);
  }

  function switchTab(name) {
    if (state.selectedAppId) {
      closeAppDetail({ pushUrl: true, silentTab: true });
    }
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-tab") === name);
    });
    document.querySelectorAll(".tab-pane").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `tab-${name}`);
    });
  }

  function formatPackageLabel(app) {
    const slots = state.billing?.slots || state.me?.org?.package_slots || [];
    const curSlotId = app.assigned_slot_id || "";
    const curSlot = curSlotId ? slots.find((s) => s.slot_id === curSlotId) : null;
    const curTier = curSlot?.tier || app.assigned_package_tier || "";
    if (curSlotId || curTier) {
      return { label: TIER_LABEL[curTier] || curTier || "Assigned", muted: false };
    }
    const fb = state.billing?.apps_without_package || state.me?.org?.apps_without_package || "hard_stop";
    return {
      label: fb === "payg_credits" ? "Pay-As-You-Go" : "No package",
      muted: true,
    };
  }

  function formatHealthInterval(secs) {
    const n = Number(secs || 0);
    if (!n) return "1/hr";
    if (n < 60) return `every ${n}s`;
    if (n === 60) return "1/min";
    if (n < 3600) return `every ${Math.round(n / 60)}m`;
    if (n === 3600) return "1/hr";
    return `every ${Math.round(n / 3600)}h`;
  }

  function renderHealthBadgeHtml(app) {
    const h = app?.health;
    if (!h?.sidecar_deployed) return "";
    const cadence = formatHealthInterval(h.check_interval_secs);
    const title = h.detail ? `${h.detail} (${cadence})` : `Health sidecar active (${cadence})`;
    if (h.status === "healthy") {
      return `<span class="badge badge-health-ok" title="${escapeHtml(title)}">Healthy</span>`;
    }
    if (h.status === "issue") {
      return `<span class="badge badge-health-issue" title="${escapeHtml(title)}">Issue</span>`;
    }
    return `<span class="badge badge-pending" title="${escapeHtml(title)}">Sidecar Pending</span>`;
  }

  function openAppDetail(appId, opts = {}) {
    if (!appId) return;
    state.selectedAppId = appId;
    if (opts.pushUrl !== false) {
      const url = new URL(window.location.href);
      url.searchParams.set("app", appId);
      url.hash = "";
      window.history.pushState({ appId }, "", `${url.pathname}?${url.searchParams.toString()}`);
    }
    $("org-tabs-nav")?.classList.add("hidden");
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
    $("app-detail-view")?.classList.remove("hidden");
    $("app-detail-domain-note")?.classList.add("hidden");
    renderAppDetail();
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function closeAppDetail(opts = {}) {
    state.selectedAppId = null;
    state.lastWebhookAppId = null;
    $("app-detail-view")?.classList.add("hidden");
    $("org-tabs-nav")?.classList.remove("hidden");
    if (opts.pushUrl !== false) {
      const url = new URL(window.location.href);
      url.searchParams.delete("app");
      const qs = url.searchParams.toString();
      window.history.pushState({}, "", qs ? `${url.pathname}?${qs}` : url.pathname);
    }
    if (!opts.silentTab) {
      const activeBtn = document.querySelector(".tab-btn.active");
      const tab = activeBtn?.getAttribute("data-tab") || "apps";
      document.querySelectorAll(".tab-pane").forEach((p) => {
        p.classList.toggle("hidden", p.id !== `tab-${tab}`);
      });
    }
  }

  const TIER_ORDER = ["trial_starter", "starter", "pro", "scale", "base_legacy"];

  function slotAssignedApp(s) {
    return s?.assigned_app_id || s?.assigned_tenant_id || null;
  }

  function slotExpiryEpoch(s) {
    return s?.paid_through_epoch_s || s?.expires_at_epoch_s || 0;
  }

  function buildPackageOptionsHtml(app) {
    const slots = state.billing?.slots || state.me?.org?.package_slots || [];
    const activeSlots = slots.filter((s) => s.status === "active" || s.status === "grace");
    const curSlotId = app.assigned_slot_id || "";
    const curSlot = curSlotId ? activeSlots.find((s) => s.slot_id === curSlotId) : null;
    const curTier = curSlot?.tier || app.assigned_package_tier || "";

    const opts = [];
    if (curSlotId) {
      const curLabel = TIER_LABEL[curTier] || curTier || "Assigned";
      opts.push(`<option value="current" selected>${escapeHtml(curLabel)}</option>`);
    } else {
      const fb = state.billing?.apps_without_package || state.me?.org?.apps_without_package || "hard_stop";
      opts.push(
        `<option value="unassign" selected>${fb === "payg_credits" ? "Pay-As-You-Go (no package)" : "No package (Hard stop)"}</option>`
      );
    }

    // Group unassigned active slots by tier (compressed to one option per tier; allocated opportunistically on the server)
    const freeByTier = {};
    for (const s of activeSlots) {
      if (s.status !== "active") continue;
      if (slotAssignedApp(s) || s.slot_id === curSlotId) continue;
      freeByTier[s.tier] = (freeByTier[s.tier] || 0) + 1;
    }

    for (const tier of TIER_ORDER) {
      const count = freeByTier[tier] || 0;
      if (!count) continue;
      if (curSlotId && curTier === tier) continue;
      const label = TIER_LABEL[tier] || tier;
      opts.push(
        `<option value="tier:${escapeHtml(tier)}">Assign ${escapeHtml(label)} (${count} free)</option>`
      );
    }

    // Offer swap options only when another app holds a tier that has no free slots available
    state.apps
      .filter((other) => {
        if (other.app_id === app.app_id || !other.assigned_slot_id) return false;
        const otherTier = other.assigned_package_tier || "";
        if (otherTier && otherTier === curTier) return false;
        return !freeByTier[otherTier];
      })
      .forEach((other) => {
        const label = TIER_LABEL[other.assigned_package_tier] || other.assigned_package_tier || "slot";
        opts.push(
          `<option value="swap:${escapeHtml(other.app_id)}">Swap with ${escapeHtml(formatAppDisplayName(other.app_id))} (${escapeHtml(label)})</option>`
        );
      });

    if (curSlotId) {
      opts.push(`<option value="mode:payg">Unassign → Pay-As-You-Go</option>`);
      opts.push(`<option value="unassign">Unassign (No package)</option>`);
    }
    opts.push(`<option value="buy">+ Buy another package slot…</option>`);
    return opts.join("");
  }

  function renderApps() {
    const tbody = $("apps-tbody");
    updateCountPill("apps-count", state.apps.length);
    if (!state.apps.length) {
      $("new-app-drawer")?.classList.remove("hidden");
    }
    if (tbody) {
      if (!state.apps.length) {
        tbody.innerHTML = `<tr><td colspan="4" style="color:var(--ink-secondary)">No apps yet. Create your first app above using your free 40-day Starter (trial) slot or a paid package.</td></tr>`;
      } else {
        tbody.innerHTML = state.apps
          .map((a) => {
            const safeId = escapeHtml(a.app_id);
            const displayName = formatAppDisplayName(a.app_id);
            const safeName = escapeHtml(displayName);
            const isDeployed = Boolean(a.active_release_sha256);
            const diag = a.unavailability_diagnostic;
            const healthBadge = renderHealthBadgeHtml(a);
            const stackBadge = a.stack_service
              ? `<span class="badge badge-stack" title="Part of stack ${escapeHtml(a.stack_id || "")}">stack:${escapeHtml(a.stack_service)}</span>`
              : "";
            const healthNote =
              a.health?.sidecar_deployed && a.health?.status === "issue" && a.health?.detail
                ? `<div class="health-detail-note">${escapeHtml(a.health.detail)}</div>`
                : "";
            const diagHtml = diag
              ? `<div style="margin-top:4px;font-size:11.5px;color:#b42318;background:#fef3f2;border:1px solid #fecdca;border-radius:6px;padding:3px 7px;line-height:1.35">
                   <strong>Paused (${escapeHtml(diag.reason || "unavailable")}):</strong> ${escapeHtml(diag.detail || diag.recommended_action || "Choose a plan or add capacity in Billing.")}
                 </div>`
              : "";
            const subIdHtml = displayName !== a.app_id
              ? `<button class="app-id-sub" type="button" data-copy-val="${safeId}" data-copy-label="app ID" title="Click to copy ${safeId}">${safeId}</button>`
              : "";
            const sortedDomains = [...(a.domains || [])].sort(
              (x, y) => Number(isDefaultHostedDomain(x)) - Number(isDefaultHostedDomain(y))
            );
            const activeDomains = sortedDomains
              .map((d) => {
                const safeD = escapeHtml(d);
                const cls = isDefaultHostedDomain(d) ? "domain-link domain-default" : "domain-link";
                return `<a class="${cls}" href="https://${encodeURIComponent(d)}" target="_blank" rel="noopener noreferrer" title="${safeD}"><span class="domain-link-text">${safeD}</span><span class="domain-arrow" aria-hidden="true">↗</span></a>`;
              })
              .join("");
            const pendingDomains = (a.pending_domains || [])
              .map(
                (d) =>
                  `<div class="domain-pending"><span class="domain-link-text">${escapeHtml(d)}</span><span class="badge badge-pending">Pending DCV</span></div>`
              )
              .join("");
            const domainsCell =
              activeDomains || pendingDomains
                ? `<div class="domain-list">${activeDomains}${pendingDomains}</div>`
                : `<span class="cell-empty">—</span>`;
            const shaCell = isDeployed
              ? `<button class="sha-btn" type="button" data-copy-val="${escapeHtml(a.active_release_sha256)}" data-copy-label="release SHA-256" title="Click to copy ${escapeHtml(a.active_release_sha256)}">${escapeHtml(a.active_release_sha256.slice(0, 8))}</button>`
              : `<span class="release-idle">Not deployed</span>`;
            const pkg = formatPackageLabel(a);

            return `<tr class="app-row-clickable" data-open-app="${safeId}" tabindex="0" role="button" aria-label="Configure ${safeName}">
              <td>
                <div class="app-cell">
                  <div class="app-name-row" style="flex-wrap:wrap">
                    <span class="status-dot ${diag ? "idle" : isDeployed ? "live" : "idle"}" title="${diag ? "Paused" : isDeployed ? "Deployed" : "Not deployed"}"></span>
                    <span class="app-name" title="${safeId}">${safeName}</span>
                    ${healthBadge}
                    ${stackBadge}
                  </div>
                  ${subIdHtml}
                  ${healthNote}
                  ${diagHtml}
                </div>
              </td>
              <td>${domainsCell}</td>
              <td>${shaCell}</td>
              <td>
                <div class="pkg-cell-readonly">
                  <span class="pkg-pill ${pkg.muted ? "pkg-pill-muted" : ""}">${escapeHtml(pkg.label)}</span>
                  <span class="row-chevron" aria-hidden="true">›</span>
                </div>
              </td>
            </tr>`;
          })
          .join("");

        tbody.querySelectorAll("[data-copy-val]").forEach((btn) => {
          btn.addEventListener("click", (ev) => {
            ev.stopPropagation();
            copyText(btn.getAttribute("data-copy-val"), btn.getAttribute("data-copy-label") || "value");
          });
        });

        tbody.querySelectorAll("a.domain-link").forEach((link) => {
          link.addEventListener("click", (ev) => {
            ev.stopPropagation();
          });
        });

        tbody.querySelectorAll("tr[data-open-app]").forEach((row) => {
          row.addEventListener("click", () => {
            openAppDetail(row.getAttribute("data-open-app"), { pushUrl: true });
          });
          row.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              openAppDetail(row.getAttribute("data-open-app"), { pushUrl: true });
            }
          });
        });
      }
    }

    if (state.selectedAppId) {
      renderAppDetail();
    }
  }

  function renderAppDetail() {
    if (!state.selectedAppId) return;
    const app = state.apps.find((a) => a.app_id === state.selectedAppId);
    if (!app) {
      closeAppDetail({ pushUrl: true });
      return;
    }

    const displayName = formatAppDisplayName(app.app_id);
    const isDeployed = Boolean(app.active_release_sha256);
    const diag = app.unavailability_diagnostic;
    const pkg = formatPackageLabel(app);

    $("app-detail-name").textContent = displayName;
    const dot = $("app-detail-dot");
    if (dot) {
      dot.className = `status-dot ${diag ? "idle" : isDeployed ? "live" : "idle"}`;
      dot.title = diag ? "Paused" : isDeployed ? "Deployed" : "Not deployed";
    }
    const idBtn = $("app-detail-id");
    if (idBtn) {
      idBtn.textContent = app.app_id;
      idBtn.title = `Click to copy ${app.app_id}`;
    }
    const pkgPill = $("app-detail-pkg-pill");
    if (pkgPill) {
      pkgPill.textContent = pkg.label;
      pkgPill.className = `pkg-pill ${pkg.muted ? "pkg-pill-muted" : ""}`;
    }
    const shaWrap = $("app-detail-sha-wrap");
    if (shaWrap) {
      shaWrap.innerHTML = isDeployed
        ? `<button class="sha-btn" type="button" data-copy-detail-sha="${escapeHtml(app.active_release_sha256)}" title="Click to copy ${escapeHtml(app.active_release_sha256)}">release ${escapeHtml(app.active_release_sha256.slice(0, 8))}</button>`
        : `<span class="release-idle">Not deployed yet</span>`;
      shaWrap.querySelector("[data-copy-detail-sha]")?.addEventListener("click", (ev) => {
        copyText(ev.currentTarget.getAttribute("data-copy-detail-sha"), "release SHA-256");
      });
    }

    const hBadge = $("app-detail-health-badge");
    if (hBadge) {
      if (app.health?.sidecar_deployed) {
        hBadge.outerHTML = renderHealthBadgeHtml(app).replace("<span ", '<span id="app-detail-health-badge" ');
      } else {
        hBadge.className = "hidden";
        hBadge.textContent = "";
      }
    }
    const sBadge = $("app-detail-stack-badge");
    if (sBadge) {
      if (app.stack_service) {
        sBadge.className = "badge badge-stack";
        sBadge.textContent = `stack:${app.stack_service}`;
        sBadge.title = `Attached to stack ${app.stack_id || ""}`;
      } else {
        sBadge.className = "hidden";
        sBadge.textContent = "";
      }
    }

    const diagEl = $("app-detail-diag");
    if (diagEl) {
      if (diag) {
        diagEl.innerHTML = `<div style="font-size:13px;color:#b42318;background:#fef3f2;border:1px solid #fecdca;border-radius:10px;padding:10px 14px;line-height:1.45">
          <strong>Paused (${escapeHtml(diag.reason || "unavailable")}):</strong> ${escapeHtml(diag.detail || diag.recommended_action || "Choose a plan or add capacity in Billing.")}
        </div>`;
        diagEl.classList.remove("hidden");
      } else {
        diagEl.innerHTML = "";
        diagEl.classList.add("hidden");
      }
    }

    // Deploy panel note
    const relNote = $("app-detail-release-note");
    if (relNote) {
      relNote.innerHTML = app.health?.sidecar_deployed
        ? `Uploads to S3, precompiles ARM64 <code>.csolid</code>, and verifies health via your free sidecar (up to 12 auto-backoff retries) before public cutover. Failed deployments roll back automatically.`
        : `Uploads a <code>.solid</code> artefact or bundle to S3 and precompiles ARM64 <code>.csolid</code> immediately for sub-ms cold starts.`;
    }

    // Package selector
    const pkgSel = $("app-detail-pkg-select");
    if (pkgSel) {
      pkgSel.innerHTML = buildPackageOptionsHtml(app);
    }
    const pkgHint = $("app-detail-pkg-hint");
    if (pkgHint) {
      const cadence = formatHealthInterval(app.health?.check_interval_secs);
      pkgHint.textContent =
        app.assigned_package_tier === "trial_starter"
          ? "Free 40-day Starter (trial) slot uses the default *.grexie.dev subdomain. Upgrade to a paid Starter, Pro, or Scale slot to attach custom domains."
          : `Periodic health sidecar cadence for this tier: ${cadence} (free, 10M gas/call).`;
    }

    // Domains list (default + custom active + pending DCV, with Remove buttons for custom domains)
    const domList = $("app-detail-domains-list");
    const activeDoms = [...(app.domains || [])].sort(
      (x, y) => Number(isDefaultHostedDomain(x)) - Number(isDefaultHostedDomain(y))
    );
    const activeCustomDoms = activeDoms.filter((d) => !isDefaultHostedDomain(d));
    const redirectTarget = app.redirect_default_domain_to || "";
    const pendingDoms = app.pending_domains || [];
    updateCountPill("app-detail-domains-count", activeDoms.length + pendingDoms.length);
    if (domList) {
      const rows = [];
      for (const d of activeDoms) {
        const safeD = escapeHtml(d);
        const isDef = isDefaultHostedDomain(d);
        const badgeHtml = isDef
          ? redirectTarget
            ? `<span class="badge badge-pending" title="Direct routing disabled — redirects to https://${escapeHtml(redirectTarget)}">Redirects &rarr; ${escapeHtml(redirectTarget)}</span>`
            : `<span class="badge badge-stack">Default &middot; Direct</span>`
          : `<span class="badge badge-public">Active HTTPS</span>`;
        rows.push(`<div class="app-domain-row">
          <div class="app-domain-left">
            <a class="domain-link ${isDef ? "domain-default" : ""}" href="https://${encodeURIComponent(d)}" target="_blank" rel="noopener noreferrer">
              <span class="domain-link-text">${safeD}</span><span class="domain-arrow" aria-hidden="true">↗</span>
            </a>
            ${badgeHtml}
          </div>
          ${isDef ? `<span style="font-size:12px;color:var(--ink-secondary)">${redirectTarget ? "308 redirect active" : "Built-in subdomain"}</span>` : `<button class="btn btn-danger btn-xs" type="button" data-remove-domain="${safeD}">Remove</button>`}
        </div>`);
      }
      for (const d of pendingDoms) {
        const safeD = escapeHtml(d);
        rows.push(`<div class="app-domain-row">
          <div class="app-domain-left">
            <span style="font-size:13px;font-weight:500">${safeD}</span>
            <span class="badge badge-pending">Pending DCV</span>
          </div>
          <button class="btn btn-danger btn-xs" type="button" data-remove-domain="${safeD}">Remove</button>
        </div>`);
      }
      domList.innerHTML = rows.length
        ? rows.join("")
        : `<div class="kv-empty">No domains configured.</div>`;
      domList.querySelectorAll("[data-remove-domain]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const hostname = btn.getAttribute("data-remove-domain");
          if (!hostname) return;
          try {
            await api(`/api/apps/${encodeURIComponent(app.app_id)}/domains`, {
              method: "DELETE",
              body: JSON.stringify({ hostname }),
            });
            toast(`Removed domain ${hostname}`);
            await refreshAll();
          } catch (e) { toast(e.message, true); }
        });
      });
    }

    // Default subdomain direct routing toggle (turn off naked *.grexie.dev / *.solid.grexie.com routing -> 308 to custom domain)
    const defToggle = $("app-detail-disable-default-routing");
    const defDesc = $("app-detail-default-routing-desc");
    const targetWrap = $("app-detail-redirect-target-wrap");
    const targetSel = $("app-detail-redirect-target");
    if (defToggle) {
      const hasActiveCustom = activeCustomDoms.length > 0;
      defToggle.disabled = !hasActiveCustom;
      defToggle.checked = Boolean(redirectTarget && hasActiveCustom);
      if (defDesc) {
        if (!hasActiveCustom) {
          defDesc.innerHTML =
            "Attach and verify at least one custom domain below to turn off direct routing on <code>*.grexie.dev</code> / <code>*.solid.grexie.com</code>.";
        } else if (redirectTarget) {
          defDesc.innerHTML =
            `Direct routing is <strong>off</strong> — requests to the default subdomain 308-redirect to <code>https://${escapeHtml(redirectTarget)}</code> (zero fuel).`;
        } else {
          defDesc.innerHTML =
            `Turn off direct routing on <code>*.grexie.dev</code> / <code>*.solid.grexie.com</code>; any requests 308-redirect to <code>https://${escapeHtml(activeCustomDoms[0])}</code>.`;
        }
      }
      if (targetWrap && targetSel) {
        if (hasActiveCustom && (activeCustomDoms.length > 1 || redirectTarget)) {
          targetSel.innerHTML = activeCustomDoms
            .map((d) => `<option value="${escapeHtml(d)}"${d === (redirectTarget || activeCustomDoms[0]) ? " selected" : ""}>https://${escapeHtml(d)}</option>`)
            .join("");
          targetWrap.classList.toggle("hidden", !defToggle.checked || activeCustomDoms.length < 2);
        } else {
          targetWrap.classList.add("hidden");
        }
      }
    }
    const hdrToggle = $("app-detail-expose-solid-header");
    if (hdrToggle) {
      hdrToggle.checked = Boolean(app.expose_solid_hosted_header);
    }
    const healthStreamToggle = $("app-detail-health-stream-toggle");
    if (healthStreamToggle) {
      healthStreamToggle.checked = Boolean(app.enable_health_ws_endpoint);
    }
    const egressToggle = $("app-detail-egress-toggle");
    if (egressToggle) {
      egressToggle.checked = Boolean(app.allow_egress_tunnel);
    }

    // Health Sidecar summary
    const sidecarBox = $("app-detail-sidecar-summary");
    const h = app.health || {};
    if (sidecarBox) {
      if (h.sidecar_deployed) {
        const checkedAt = h.last_checked_at_epoch_s ? fmtDateTime(h.last_checked_at_epoch_s) : "Not yet checked";
        const fuelStr = h.last_fuel_consumed ? `${Number(h.last_fuel_consumed).toLocaleString("en-US")} / 10M gas` : "0 gas (free)";
        const rbHtml = h.last_rollback_release_sha256
          ? `<div style="margin-top:6px;color:#b42318"><strong>Last rollback:</strong> <code>${escapeHtml(h.last_rollback_release_sha256.slice(0, 8))}</code>${h.last_rollback_reason ? ` — ${escapeHtml(h.last_rollback_reason)}` : ""}</div>`
          : "";
        sidecarBox.innerHTML = `
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px">
            ${renderHealthBadgeHtml(app)}
            <span>SHA <code>${escapeHtml((h.sidecar_sha256 || "").slice(0, 8))}</code></span>
            <span>&middot; Cadence: <strong>${escapeHtml(formatHealthInterval(h.check_interval_secs))}</strong></span>
          </div>
          <div>Last check: ${escapeHtml(checkedAt)} &middot; ${escapeHtml(fuelStr)}${h.detail ? ` &middot; ${escapeHtml(h.detail)}` : ""}</div>
          ${rbHtml}
        `;
      } else {
        sidecarBox.innerHTML = `<strong>No health sidecar attached.</strong> Deploy a free <code>.solid</code> sidecar below to gate deployments and monitor live health automatically.`;
      }
    }
    if ($("btn-check-health")) $("btn-check-health").disabled = !h.sidecar_deployed;
    if ($("btn-remove-sidecar")) $("btn-remove-sidecar").disabled = !h.sidecar_deployed;

    // Health Webhooks summary (multi-provider list with individual removal)
    const whBox = $("app-detail-webhook-summary");
    const whList = Array.isArray(h.webhooks) && h.webhooks.length
      ? h.webhooks
      : (h.webhook && h.webhook.url ? [h.webhook] : []);
    if (whBox) {
      if (whList.length) {
        whBox.innerHTML = whList.map((wh) => {
          const hdrs = (wh.header_names || []).length
            ? `Headers: ${(wh.header_names || []).map((n) => `<code>${escapeHtml(n)}</code>`).join(", ")}`
            : "No custom headers";
          const hmacStr = wh.secret_set ? "HMAC-SHA256 enabled" : "Unsigned";
          const label = wh.name ? `<strong>${escapeHtml(wh.name)}</strong> &middot; ` : "";
          const wid = wh.webhook_id || "";
          return `
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;padding:6px 0;border-bottom:1px solid rgba(0,0,0,0.06)">
              <div style="min-width:0;word-break:break-all">
                <div>${label}<code>${escapeHtml(wh.url)}</code></div>
                <div style="margin-top:3px;font-size:12px;color:var(--ink-secondary)">${hdrs} &middot; ${hmacStr}${wid ? ` &middot; <code>${escapeHtml(wid)}</code>` : ""}</div>
              </div>
              ${wid ? `<button class="btn btn-ghost btn-sm" type="button" data-del-webhook-id="${escapeHtml(wid)}">Remove</button>` : ""}
            </div>
          `;
        }).join("");
        whBox.querySelectorAll("[data-del-webhook-id]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const wid = btn.getAttribute("data-del-webhook-id");
            if (!wid || !state.selectedAppId) return;
            try {
              await api(`/api/apps/${encodeURIComponent(state.selectedAppId)}/health-webhooks/${encodeURIComponent(wid)}`, { method: "DELETE" });
              toast("Removed webhook provider");
              await refreshAll();
            } catch (e) { toast(e.message, true); }
          });
        });
      } else {
        whBox.innerHTML = `No app-level webhooks configured. Add one or more providers below (or configure org-wide webhooks via API/MCP).`;
      }
    }
    if (state.lastWebhookAppId !== app.app_id) {
      state.lastWebhookAppId = app.app_id;
      if ($("webhook-url")) $("webhook-url").value = wh?.url || "";
      if ($("webhook-headers")) $("webhook-headers").value = "";
      if ($("webhook-secret")) $("webhook-secret").value = "";
    }

    // Storage mounts list
    const mountsList = $("app-detail-mounts-list");
    const mounts = app.storage_mounts || [];
    if (mountsList) {
      if (!mounts.length) {
        mountsList.innerHTML = `<div class="kv-empty">No external S3 / R2 / MinIO storage mounted yet.</div>`;
      } else {
        mountsList.innerHTML = mounts
          .map((m) => {
            const target = m.prefix ? `${m.bucket}/${m.prefix}` : m.bucket;
            const ep = m.endpoint_url ? ` · ${m.endpoint_url}` : "";
            return `<div class="kv-row">
              <div class="kv-head">
                <div class="kv-key-wrap">
                  <code class="kv-key">${escapeHtml(m.mount_path)}</code>
                  <span class="badge badge-public">${escapeHtml(m.readonly ? "Read-only" : "Writable VFS")}</span>
                </div>
                <button class="btn btn-danger btn-xs" type="button" data-unmount-path="${escapeHtml(m.mount_path)}">Unmount</button>
              </div>
              <div style="font-size:12.5px;color:var(--ink-secondary);word-break:break-all">
                <code>${escapeHtml(target)}</code> (${escapeHtml(m.region || "auto")}${escapeHtml(ep)})
              </div>
            </div>`;
          })
          .join("");
        mountsList.querySelectorAll("[data-unmount-path]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const mountPath = btn.getAttribute("data-unmount-path");
            if (!mountPath) return;
            try {
              await api(`/api/apps/${encodeURIComponent(app.app_id)}/storage`, {
                method: "DELETE",
                body: JSON.stringify({ mount_path: mountPath }),
              });
              toast(`Unmounted ${mountPath}`);
              await refreshAll();
            } catch (e) { toast(e.message, true); }
          });
        });
      }
    }

    // App Env Vars
    renderEnvTable($("app-env-tbody"), "app-env-count", app.env_vars || [], async (key) => {
      try {
        await api(`/api/apps/${encodeURIComponent(app.app_id)}/env`, {
          method: "PUT",
          body: JSON.stringify({ key, value: null }),
        });
        toast(`Deleted app env var ${key}`);
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
  }

  function renderInventory() {
    const b = state.billing;
    if (!b) return;
    const fbSel = $("org-fallback-select");
    if (fbSel && b.apps_without_package) {
      fbSel.value = b.apps_without_package;
    }

    const slots = b.slots || [];
    const byTier = {};
    for (const s of slots) {
      if (!byTier[s.tier]) byTier[s.tier] = { total: 0, assigned: 0, available: 0 };
      byTier[s.tier].total += 1;
      if (slotAssignedApp(s)) byTier[s.tier].assigned += 1;
      else if (s.status === "active") byTier[s.tier].available += 1;
    }

    const sumEl = $("inventory-summary");
    if (sumEl) {
      const cards = TIER_ORDER
        .filter((t) => byTier[t])
        .map((t) => {
          const c = byTier[t];
          return `<div class="metric-chip" style="padding:12px 14px">
            <strong>${c.assigned} / ${c.total}</strong>
            <span>${escapeHtml(TIER_LABEL[t] || t)} (${c.available} free)</span>
          </div>`;
        });
      sumEl.innerHTML = cards.length
        ? cards.join("")
        : `<div style="font-size:13.5px;color:var(--ink-secondary)">No package slots yet.</div>`;
    }

    const tbody = $("slots-tbody");
    if (tbody) {
      if (!slots.length) {
        tbody.innerHTML = `<tr><td colspan="4" style="color:var(--ink-secondary)">No active package slots. Purchase Starter, Pro, or Scale slots below.</td></tr>`;
      } else {
        const rows = [];

        // 1. Taken (assigned) slots — one row per assigned app
        const takenSlots = slots
          .filter((s) => Boolean(slotAssignedApp(s)))
          .sort((a, b) => {
            const ta = TIER_ORDER.indexOf(a.tier);
            const tb = TIER_ORDER.indexOf(b.tier);
            if (ta !== tb) return (ta === -1 ? 99 : ta) - (tb === -1 ? 99 : tb);
            return formatAppDisplayName(slotAssignedApp(a)).localeCompare(
              formatAppDisplayName(slotAssignedApp(b))
            );
          });

        for (const s of takenSlots) {
          const label = TIER_LABEL[s.tier] || s.tier;
          const appName = formatAppDisplayName(slotAssignedApp(s));
          const intervalStr = s.tier === "trial_starter" ? "40-day trial" : (s.interval || "annual");
          const expEpoch = slotExpiryEpoch(s);
          const expStr = expEpoch ? fmtDate(expEpoch) : "—";
          const fuelM = ((s.period_fuel_consumed || 0) / 1_000_000).toFixed(2);
          const egMiB = ((s.period_egress_bytes || 0) / (1024 * 1024)).toFixed(1);
          rows.push(`<tr>
            <td><strong>${escapeHtml(label)}</strong></td>
            <td><span class="badge ${s.status === "active" ? "badge-public" : "badge-pending"}">${escapeHtml(s.status || "active")}</span> <code>${escapeHtml(appName)}</code></td>
            <td>${escapeHtml(intervalStr)} · exp ${escapeHtml(expStr)}</td>
            <td>${fuelM}M fuel · ${egMiB} MiB egress</td>
          </tr>`);
        }

        // 2. Free (unassigned) slots — compressed into one summary row per tier
        const freeGroups = {};
        for (const s of slots) {
          if (slotAssignedApp(s)) continue;
          const key = s.tier || "starter";
          if (!freeGroups[key]) freeGroups[key] = [];
          freeGroups[key].push(s);
        }

        const freeTiers = [
          ...TIER_ORDER.filter((t) => freeGroups[t]?.length),
          ...Object.keys(freeGroups).filter((t) => !TIER_ORDER.includes(t)),
        ];

        for (const tier of freeTiers) {
          const grp = freeGroups[tier];
          const label = TIER_LABEL[tier] || tier;
          const activeCount = grp.filter((s) => s.status === "active").length;
          const count = grp.length;
          const intervals = Array.from(
            new Set(grp.map((s) => (tier === "trial_starter" ? "40-day trial" : (s.interval || "annual"))))
          );
          const intervalStr = intervals.length === 1 ? intervals[0] : "mixed";
          const expiries = grp.map(slotExpiryEpoch).filter((e) => e > 0);
          const earliestExp = expiries.length ? Math.min(...expiries) : 0;
          const latestExp = expiries.length ? Math.max(...expiries) : 0;
          const expStr = !earliestExp
            ? "—"
            : earliestExp === latestExp
              ? `exp ${fmtDate(earliestExp)}`
              : `next exp ${fmtDate(earliestExp)}`;
          const totalFuelM = (
            grp.reduce((acc, s) => acc + (s.period_fuel_consumed || 0), 0) / 1_000_000
          ).toFixed(2);
          const totalEgMiB = (
            grp.reduce((acc, s) => acc + (s.period_egress_bytes || 0), 0) / (1024 * 1024)
          ).toFixed(1);
          const statusBadge = activeCount > 0 ? "badge-public" : "badge-pending";
          const statusText = activeCount > 0 ? "active" : (grp[0]?.status || "grace");
          rows.push(`<tr>
            <td><strong>${escapeHtml(label)}</strong></td>
            <td><span class="badge ${statusBadge}">${escapeHtml(statusText)}</span> <span style="color:#1f8a3c;font-weight:600">${count} ${count === 1 ? "slot" : "slots"} available</span> <span style="color:var(--ink-secondary);font-size:12px">· auto-allocated</span></td>
            <td>${escapeHtml(intervalStr)} · ${escapeHtml(expStr)}</td>
            <td>${totalFuelM}M fuel · ${totalEgMiB} MiB egress</td>
          </tr>`);
        }

        tbody.innerHTML = rows.join("");
      }
    }

    // Top banner for trial expiry or legacy Base renewal
    const banner = $("org-notice-banner");
    const noticeText = $("org-notice-text");
    const trialPill = $("trial-status-pill");
    const trial = b.trial || state.me?.org?.trial;
    if (trial && trial.active) {
      if (trialPill) {
        trialPill.textContent = `Starter (trial) · exp ${fmtDate(trial.expires_at_epoch_s)}`;
        trialPill.classList.remove("hidden");
      }
      if (banner && noticeText) {
        noticeText.innerHTML =
          `<strong>40-Day Free Starter Trial active</strong> (expires <strong>${escapeHtml(fmtDate(trial.expires_at_epoch_s))}</strong>). ` +
          `Trial apps run on the default <code>*.grexie.dev</code> subdomain; assign a paid Starter ($10/yr), Pro ($30/yr), or Scale ($100/yr) slot any time to unlock custom domains and keep running seamlessly.`;
        banner.classList.remove("hidden");
      }
    } else if (trial && trial.in_grace) {
      if (trialPill) {
        trialPill.textContent = `Trial grace · ends ${fmtDate(trial.grace_ends_at_epoch_s)}`;
        trialPill.className = "badge badge-pending";
        trialPill.classList.remove("hidden");
      }
      if (banner && noticeText) {
        banner.style.borderColor = "#f3d08a";
        banner.style.background = "#fff8eb";
        noticeText.style.color = "#5c3700";
        noticeText.innerHTML =
          `<strong>Your 40-day free trial has ended.</strong> Your app data and URL are retained during the 7-day grace window until <strong>${escapeHtml(fmtDate(trial.grace_ends_at_epoch_s))}</strong>. Assign a paid Starter, Pro, or Scale package to restore your app in place.`;
        banner.classList.remove("hidden");
      }
    } else if ((b.legacy_base_slots || []).length > 0) {
      if (banner && noticeText) {
        noticeText.innerHTML =
          `<strong>Legacy Base Package notice:</strong> Existing Base slots keep their terms until period end. Before renewal, choose Starter, Pro, or Scale in Billing (Base does not auto-renew).`;
        banner.classList.remove("hidden");
      }
    } else {
      trialPill?.classList.add("hidden");
      banner?.classList.add("hidden");
    }
  }

  function renderEnvTable(container, countId, vars, onDelete) {
    const list = vars || [];
    updateCountPill(countId, list.length);
    if (!container) return;
    if (!list.length) {
      container.innerHTML = `<div class="kv-empty">No variables configured.</div>`;
      return;
    }
    container.innerHTML = list
      .map((v) => {
        const safeKey = escapeHtml(v.key);
        const safeVal = escapeHtml(v.value || "");
        const valueHtml = v.secret
          ? `<div class="kv-secret-val"><span class="kv-dots" aria-hidden="true">••••••••••••</span><span class="kv-secret-note">Write-only · unreadable</span></div>`
          : `<button type="button" class="kv-val-btn" data-copy-env="${safeVal}" data-copy-key="${safeKey}" title="Click to copy ${safeKey}: ${safeVal}">${safeVal || "—"}</button>`;
        return `<div class="kv-row">
          <div class="kv-head">
            <div class="kv-key-wrap">
              <code class="kv-key" title="${safeKey}">${safeKey}</code>
              <span class="badge ${v.secret ? "badge-secret" : "badge-public"}">${v.secret ? "Secret" : "Public"}</span>
            </div>
            <button class="btn btn-danger btn-xs" data-del-key="${safeKey}" type="button">Delete</button>
          </div>
          ${valueHtml}
        </div>`;
      })
      .join("");
    container.querySelectorAll("[data-copy-env]").forEach((b) => {
      b.addEventListener("click", () => {
        copyText(b.getAttribute("data-copy-env"), b.getAttribute("data-copy-key") || "value");
      });
    });
    container.querySelectorAll("[data-del-key]").forEach((b) => {
      b.addEventListener("click", () => onDelete(b.getAttribute("data-del-key")));
    });
  }

  function renderOrgEnv() {
    renderEnvTable($("org-env-tbody"), "org-env-count", state.me?.org?.env_vars || [], async (key) => {
      try {
        await api("/api/org/env", { method: "PUT", body: JSON.stringify({ key, value: null }) });
        toast(`Deleted org env var ${key}`);
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
  }

  function renderTeam() {
    const tbody = $("team-tbody");
    const users = state.users || [];
    updateCountPill("team-count", users.length);
    if (!tbody) return;
    tbody.innerHTML = users
      .map((u) => {
        const safeUserId = escapeHtml(u.user_id);
        const safeRole = escapeHtml(u.role);
        return `<tr>
          <td>
            <div class="user-cell">
              <strong>@${escapeHtml(u.username)}</strong>
              <span class="user-id-sub">${safeUserId}</span>
            </div>
          </td>
          <td><span class="badge badge-${safeRole}">${safeRole}</span></td>
          <td><span class="badge ${u.enabled ? "badge-public" : "badge-disabled"}">${u.enabled ? "Enabled" : "Disabled"}</span></td>
          <td class="col-actions">
            <div class="table-actions">
              <button class="btn btn-ghost btn-xs" data-reset-user="${safeUserId}" type="button">Reset Passkey</button>
              <button class="btn ${u.enabled ? "btn-danger" : "btn-primary"} btn-xs" data-toggle-user="${safeUserId}" data-next="${!u.enabled}" type="button">${u.enabled ? "Disable" : "Enable"}</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
    tbody.querySelectorAll("[data-reset-user]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const r = await api(`/api/org/users/${b.getAttribute("data-reset-user")}/reset`, { method: "POST", body: "{}" });
          $("invite-link-out").classList.remove("hidden");
          $("invite-link-text").textContent = r.passkey_signup_url;
          toast(`Reset Passkey for ${r.username} (revoked ${r.revoked_passkeys} passkeys, ${r.revoked_mcp_tokens} MCP tokens).`);
        } catch (e) { toast(e.message, true); }
      });
    });
    tbody.querySelectorAll("[data-toggle-user]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const next = b.getAttribute("data-next") === "true";
          await api(`/api/org/users/${b.getAttribute("data-toggle-user")}`, {
            method: "PATCH",
            body: JSON.stringify({ enabled: next }),
          });
          toast(next ? "User enabled" : "User disabled (sessions & MCP revoked)");
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });
  }

  function renderMcpTokens() {
    const tbody = $("mcp-tokens-tbody");
    if (!tbody) return;
    const list = state.me?.mcp_tokens || [];
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="color:var(--ink-secondary)">No active MCP or API connections yet. Connect your AI agent above via one-click OAuth 2.1 or mint a manual fallback token.</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((t) => {
        const clientBadge = t.client_name
          ? `<span class="badge badge-public" style="margin-left:6px">${escapeHtml(t.client_name)}</span>`
          : "";
        const trialBadge = t.trial_scoped
          ? `<span class="badge badge-pending" style="margin-left:6px">trial-scoped</span>`
          : "";
        const lastUsed = t.last_used_at ? fmtDateTime(t.last_used_at) : `Created ${fmtDate(t.created_at_epoch_s)}`;
        const inactiveExp = t.inactive_expires_at ? fmtDate(t.inactive_expires_at) : "90d idle";
        return `<tr>
          <td><strong>${escapeHtml(t.name)}</strong>${clientBadge}${trialBadge}</td>
          <td><div class="scope-list">${(t.scopes || [])
            .map((s) => `<span class="scope-chip">${escapeHtml(s)}</span>`)
            .join("")}</div></td>
          <td style="font-size:12.5px;color:var(--ink-secondary)">
            <div>Last used: ${escapeHtml(lastUsed)}</div>
            <div>Auto-removes if idle: ${escapeHtml(inactiveExp)}</div>
          </td>
          <td class="col-actions"><div class="table-actions"><button class="btn btn-danger btn-xs" data-revoke-tok="${escapeHtml(t.token_id)}" type="button">Revoke</button></div></td>
        </tr>`;
      })
      .join("");
    tbody.querySelectorAll("[data-revoke-tok]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api(`/api/auth/mcp-tokens/${b.getAttribute("data-revoke-tok")}`, { method: "DELETE" });
          toast("MCP connection revoked");
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });
  }

  async function refreshAll() {
    try {
      state.me = await api("/api/auth/me");
      $("auth-view").classList.add("hidden");
      $("app-view").classList.remove("hidden");
      $("btn-logout").classList.remove("hidden");

      $("org-title").textContent = state.me.org.org_name;
      const role = state.me.user.role;
      $("user-role-badge").textContent = role;
      $("user-role-badge").className = `badge badge-${role}`;
      $("user-subtitle").textContent = `Signed in via Passkey as @${state.me.user.username} · Org ID: ${state.me.org.org_id}`;

      const [appsResp, usersResp, billingResp] = await Promise.all([
        api("/api/apps"),
        api("/api/org/users"),
        api("/api/billing/packages").catch(() => null),
      ]);
      state.apps = appsResp.apps || [];
      state.users = usersResp.users || [];
      state.billing = billingResp;

      const slots = billingResp?.slots || state.me.org.package_slots || [];
      const activeSlots = slots.filter((s) => s.status === "active");
      const assignedCount = activeSlots.filter((s) => Boolean(slotAssignedApp(s))).length;
      $("stat-slots").textContent = `${assignedCount} / ${activeSlots.length}`;

      const prepaidNum = parseFloat(state.me.org.prepaid_usd || "0");
      $("stat-credits").textContent = Number.isFinite(prepaidNum)
        ? `$${prepaidNum.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
        : `$${state.me.org.prepaid_usd}`;

      renderInventory();
      renderApps();
      renderOrgEnv();
      renderTeam();
      renderMcpTokens();
      await loadPendingDeleteFromUrl();
    } catch (_) {
      $("auth-view").classList.remove("hidden");
      $("app-view").classList.add("hidden");
      $("btn-logout").classList.add("hidden");
      await loadPendingDeleteFromUrl();
    }
  }

  $("btn-go-billing")?.addEventListener("click", () => switchTab("billing"));

  $("org-fallback-select")?.addEventListener("change", async (ev) => {
    try {
      await api("/api/org/fallback", {
        method: "PUT",
        body: JSON.stringify({ apps_without_package: ev.target.value }),
      });
      toast("Updated organisation fallback setting.");
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
      await refreshAll();
    }
  });

  $("btn-copy-claude-cmd")?.addEventListener("click", () =>
    copyText("claude mcp add --transport http solid-hosted https://solid.grexie.com/mcp", "Claude Code command")
  );
  $("btn-copy-agy-cfg")?.addEventListener("click", () =>
    copyText(
      JSON.stringify({ mcpServers: { "solid-hosted": { serverUrl: "https://solid.grexie.com/mcp" } } }, null, 2),
      "Antigravity MCP config"
    )
  );

  $("btn-confirm-delete-passkey")?.addEventListener("click", async () => {
    const pending = state.pendingDelete;
    if (!pending?.approval_id) return;
    try {
      const res = await runWebAuthnDeleteConfirm(pending.approval_id);
      hideDeleteApprovalPanel();
      toast(`Deleted ${res.app_id} (approved via Passkey by @${res.approved_by})`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("btn-cancel-delete-passkey")?.addEventListener("click", async () => {
    const pending = state.pendingDelete;
    if (pending?.approval_id) {
      try {
        await api(`/api/delete-approvals/${encodeURIComponent(pending.approval_id)}/cancel`, {
          method: "POST",
          body: "{}",
        });
      } catch (_) {}
    }
    hideDeleteApprovalPanel();
    toast("App deletion cancelled.");
  });

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  });

  // Auth events
  $("btn-passkey-login")?.addEventListener("click", async () => {
    try { await runWebAuthnLogin(); toast("Signed in with Passkey"); await refreshAll(); }
    catch (e) { toast(e.message, true); }
  });
  $("btn-passkey-register")?.addEventListener("click", async () => {
    try {
      await runWebAuthnRegister({
        org_name: $("reg-org-name").value,
        username: $("reg-username").value,
      });
      toast("Organisation created! Your automatic 40-day free Starter trial is active.");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });
  $("btn-logout")?.addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST", body: "{}" });
    toast("Signed out");
    await refreshAll();
  });

  // Apps & Provision Drawer
  $("btn-toggle-new-app")?.addEventListener("click", () => {
    const drawer = $("new-app-drawer");
    if (!drawer) return;
    drawer.classList.toggle("hidden");
    if (!drawer.classList.contains("hidden")) {
      $("new-app-name")?.focus();
    }
  });
  $("btn-cancel-new-app")?.addEventListener("click", () => {
    $("new-app-drawer")?.classList.add("hidden");
  });

  $("btn-create-app")?.addEventListener("click", async () => {
    try {
      const app = await api("/api/apps", {
        method: "POST",
        body: JSON.stringify({
          name: $("new-app-name").value.trim() || "auto",
          allow_egress_tunnel: $("new-app-egress").checked,
        }),
      });
      toast(`Provisioned ${app.domains[0]}`);
      $("new-app-name").value = "";
      $("new-app-drawer")?.classList.add("hidden");
      await refreshAll();
      if (app.app_id) {
        openAppDetail(app.app_id, { pushUrl: true });
      }
    } catch (e) { toast(e.message, true); }
  });

  // App Detail Page navigation & actions
  $("btn-back-to-apps")?.addEventListener("click", () => closeAppDetail({ pushUrl: true }));
  $("app-detail-id")?.addEventListener("click", () => {
    if (state.selectedAppId) copyText(state.selectedAppId, "app ID");
  });
  window.addEventListener("popstate", () => {
    const appParam = new URLSearchParams(window.location.search).get("app");
    if (appParam && state.apps.some((a) => a.app_id === appParam)) {
      openAppDetail(appParam, { pushUrl: false });
    } else if (state.selectedAppId) {
      closeAppDetail({ pushUrl: false });
    }
  });

  $("btn-app-deploy")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    const file = $("app-detail-deploy-file")?.files?.[0];
    if (!appId || !file) return toast("Select a .solid file first", true);
    try {
      const buf = await file.arrayBuffer();
      const res = await api(`/api/apps/${encodeURIComponent(appId)}/deploy`, {
        method: "POST",
        headers: { "content-type": "application/octet-stream" },
        body: new Uint8Array(buf),
      });
      $("app-detail-deploy-file").value = "";
      toast(`Deployed SHA-256 ${res.sha256.slice(0, 12)}… (ARM64 .csolid cached!)`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("app-detail-pkg-select")?.addEventListener("change", async (ev) => {
    const appId = state.selectedAppId;
    const val = ev.target.value;
    if (!appId || val === "current") return;
    if (val === "buy") {
      switchTab("billing");
      await refreshAll();
      return;
    }
    let payload = {};
    if (val.startsWith("tier:")) {
      payload = { tier: val.slice(5) };
    } else if (val.startsWith("slot:")) {
      payload = { slot_id: val.slice(5) };
    } else if (val.startsWith("swap:")) {
      payload = { swap_with_app_id: val.slice(5) };
    } else if (val === "mode:payg") {
      payload = { mode: "payg" };
    } else {
      payload = { mode: "unassign" };
    }
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/package`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      toast("Updated app package assignment.");
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
      await refreshAll();
    }
  });

  async function submitAddDomain() {
    const appId = state.selectedAppId;
    const input = $("app-detail-new-domain");
    const hostname = input?.value?.trim();
    if (!appId || !hostname) return toast("Enter a custom hostname (e.g. app.example.com)", true);
    try {
      const ch = await api(`/api/apps/${encodeURIComponent(appId)}/domains`, {
        method: "POST",
        body: JSON.stringify({ hostname, validation_method: "delegated_dcv" }),
      });
      input.value = "";
      const note = $("app-detail-domain-note");
      if (note) {
        const dcvInfo = ch.dcv_delegation_cname
          ? `Point a CNAME for <code>${escapeHtml(ch.hostname)}</code> to <code>${escapeHtml(ch.cname_target || "solid.grexie.com")}</code> and add DCV delegation CNAME <code>${escapeHtml(ch.dcv_delegation_cname)}</code>.`
          : `Added <code>${escapeHtml(ch.hostname)}</code> (Pending DCV).`;
        note.innerHTML = `<div class="sidecar-summary-box" style="margin:0">${dcvInfo}</div>`;
        note.classList.remove("hidden");
      }
      toast(`Added ${ch.hostname} (Pending DCV)`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  }
  $("btn-app-add-domain")?.addEventListener("click", submitAddDomain);
  $("app-detail-new-domain")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      submitAddDomain();
    }
  });

  async function updateDefaultDomainRouting() {
    const appId = state.selectedAppId;
    const toggle = $("app-detail-disable-default-routing");
    if (!appId || !toggle) return;
    const disableDirect = Boolean(toggle.checked);
    const target = $("app-detail-redirect-target")?.value || null;
    try {
      const res = await api(`/api/apps/${encodeURIComponent(appId)}/domains/default-routing`, {
        method: "PUT",
        body: JSON.stringify({
          default_domain_routing_enabled: !disableDirect,
          target_domain: disableDirect ? target : null,
        }),
      });
      if (res.redirect_default_domain_to) {
        toast(`Default subdomain now 308-redirects to https://${res.redirect_default_domain_to}`);
      } else {
        toast("Default subdomain direct routing re-enabled.");
      }
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
      await refreshAll();
    }
  }
  $("app-detail-disable-default-routing")?.addEventListener("change", updateDefaultDomainRouting);
  $("app-detail-redirect-target")?.addEventListener("change", () => {
    if ($("app-detail-disable-default-routing")?.checked) {
      updateDefaultDomainRouting();
    }
  });
  $("app-detail-expose-solid-header")?.addEventListener("change", async (ev) => {
    const appId = state.selectedAppId;
    if (!appId) return;
    const expose = Boolean(ev.target.checked);
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/settings`, {
        method: "PUT",
        body: JSON.stringify({ expose_solid_hosted_header: expose }),
      });
      toast(expose ? "Enabled X-Solid-Hosted HTTP response header." : "Disabled X-Solid-Hosted HTTP response header.");
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
      await refreshAll();
    }
  });
  $("app-detail-health-stream-toggle")?.addEventListener("change", async (ev) => {
    const appId = state.selectedAppId;
    if (!appId) return;
    const enabled = Boolean(ev.target.checked);
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/settings`, {
        method: "PUT",
        body: JSON.stringify({ enable_health_ws_endpoint: enabled }),
      });
      toast(enabled ? "Enabled ws://health.solid.internal/ live event stream." : "Disabled ws://health.solid.internal/ live event stream.");
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
      await refreshAll();
    }
  });
  $("app-detail-egress-toggle")?.addEventListener("change", async (ev) => {
    const appId = state.selectedAppId;
    if (!appId) return;
    const enabled = Boolean(ev.target.checked);
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/settings`, {
        method: "PUT",
        body: JSON.stringify({ allow_egress_tunnel: enabled }),
      });
      toast(enabled ? "Enabled external outbound HTTP egress." : "Disabled external outbound HTTP egress.");
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
      await refreshAll();
    }
  });

  // Free Health Sidecar & Webhooks (per-app)
  $("btn-deploy-sidecar")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    const file = $("app-detail-sidecar-file")?.files?.[0];
    if (!appId || !file) return toast("Select a health sidecar .solid file", true);
    try {
      const buf = await file.arrayBuffer();
      const res = await api(`/api/apps/${encodeURIComponent(appId)}/health-sidecar`, {
        method: "POST",
        headers: { "content-type": "application/octet-stream" },
        body: new Uint8Array(buf),
      });
      $("app-detail-sidecar-file").value = "";
      const st = res.health?.status ? ` (${res.health.status})` : "";
      toast(`Deployed free health sidecar ${res.sidecar_sha256.slice(0, 12)}…${st}`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("btn-check-health")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    if (!appId) return;
    try {
      const res = await api(`/api/apps/${encodeURIComponent(appId)}/health/check`, {
        method: "POST",
        body: "{}",
      });
      const st = res.health?.status || "unknown";
      const detail = res.health?.detail ? ` — ${res.health.detail}` : "";
      toast(`Health check: ${st}${detail}`, st === "issue");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("btn-remove-sidecar")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    if (!appId) return;
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/health-sidecar`, { method: "DELETE" });
      toast("Removed health sidecar");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("btn-save-webhook")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    const name = $("webhook-name")?.value?.trim() || null;
    const url = $("webhook-url")?.value?.trim();
    const rawHeaders = $("webhook-headers")?.value?.trim();
    const secret = $("webhook-secret")?.value?.trim();
    if (!appId || !url) return toast("Enter an HTTPS webhook URL", true);
    let headersObj = {};
    if (rawHeaders) {
      try {
        const parsed = JSON.parse(rawHeaders);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Headers must be a JSON object");
        }
        headersObj = parsed;
      } catch (e) {
        return toast(`Invalid custom headers JSON: ${e.message}`, true);
      }
    }
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/health-webhooks`, {
        method: "POST",
        body: JSON.stringify({
          name,
          url,
          headers: headersObj,
          secret: secret || null,
        }),
      });
      if ($("webhook-name")) $("webhook-name").value = "";
      $("webhook-url").value = "";
      $("webhook-headers").value = "";
      $("webhook-secret").value = "";
      toast("Added/updated webhook provider (headers & secret encrypted at rest)");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("btn-clear-webhook")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    if (!appId) return;
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/health-webhook`, { method: "DELETE" });
      $("webhook-url").value = "";
      $("webhook-headers").value = "";
      $("webhook-secret").value = "";
      toast("Cleared health webhook");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // solid-storage (BYO S3/R2 on App Detail Page)
  $("btn-mount-s3")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    if (!appId) return;
    try {
      const r = await api(`/api/apps/${encodeURIComponent(appId)}/storage`, {
        method: "POST",
        body: JSON.stringify({
          mount_path: $("s3-mount-path").value,
          bucket: $("s3-bucket").value,
          prefix: $("s3-prefix").value,
          endpoint_url: $("s3-endpoint").value || null,
          region: $("s3-region").value || "auto",
          access_key_id: $("s3-ak").value,
          secret_access_key: $("s3-sk").value,
          force_path_style: $("s3-path-style").checked,
          readonly: false,
        }),
      });
      $("s3-sk").value = "";
      toast(`Mounted ${r.mounted.bucket} at ${r.mounted.mount_path} (writable VFS)`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // Env Vars (Org on main tab, App on App Detail Page)
  $("btn-set-org-env")?.addEventListener("click", async () => {
    try {
      await api("/api/org/env", {
        method: "PUT",
        body: JSON.stringify({
          key: $("org-env-key").value,
          value: $("org-env-val").value,
          secret: $("org-env-secret").checked,
        }),
      });
      $("org-env-key").value = "";
      $("org-env-val").value = "";
      toast("Saved organisation env var");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });
  $("btn-set-app-env")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    if (!appId) return;
    try {
      await api(`/api/apps/${encodeURIComponent(appId)}/env`, {
        method: "PUT",
        body: JSON.stringify({
          key: $("app-env-key").value,
          value: $("app-env-val").value,
          secret: $("app-env-secret").checked,
        }),
      });
      $("app-env-key").value = "";
      $("app-env-val").value = "";
      toast("Saved app env var");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // Danger Zone Delete (App Detail Page -> Passkey confirmation)
  $("btn-app-delete")?.addEventListener("click", async () => {
    const appId = state.selectedAppId;
    if (!appId) return;
    try {
      const approval = await api(`/api/apps/${encodeURIComponent(appId)}/delete/request`, {
        method: "POST",
        body: "{}",
      });
      showDeleteApprovalPanel(approval);
    } catch (e) { toast(e.message, true); }
  });

  // Team invite
  $("btn-invite-user")?.addEventListener("click", async () => {
    try {
      const r = await api("/api/org/users/invite", {
        method: "POST",
        body: JSON.stringify({
          username: $("inv-username").value,
          role: $("inv-role").value,
        }),
      });
      $("inv-username").value = "";
      $("invite-link-out").classList.remove("hidden");
      $("invite-link-text").textContent = r.passkey_signup_url;
      toast(`Created invite for @${r.user.username} (${r.user.role})`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // Manual MCP Token Minting
  $("btn-mint-mcp")?.addEventListener("click", async () => {
    try {
      const r = await api("/api/auth/mcp-tokens", {
        method: "POST",
        body: JSON.stringify({ name: $("mcp-token-name").value }),
      });
      $("mcp-token-name").value = "";
      $("mcp-new-token-box").classList.remove("hidden");
      $("mcp-new-token-config").textContent = JSON.stringify(
        { mcpServers: { "solid-hosted": { url: r.mcp_endpoint, headers: { Authorization: `Bearer ${r.token}` } } } },
        null,
        2
      );
      toast("Minted personal MCP token (copy it now — shown once; auto-removes after 90 days idle)");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // Mixed-Tier Billing Checkout
  let billInterval = "year";
  let billCreditUsd = 25;

  const MIN_CUSTOM_CREDIT_USD = 10;
  const MAX_CUSTOM_CREDIT_USD = 10000;

  function fmtUsdInt(n) {
    return `$${Number(n).toLocaleString("en-US")}`;
  }

  function syncStepperButtons(inputEl) {
    if (!inputEl) return;
    const wrap = inputEl.closest(".qty-stepper");
    if (!wrap) return;
    const min = parseInt(inputEl.min || "0", 10);
    const max = parseInt(inputEl.max || "100", 10);
    const val = parseInt(inputEl.value || String(min), 10);
    const dec = wrap.querySelector(".qty-step-dec");
    const inc = wrap.querySelector(".qty-step-inc");
    if (dec) dec.disabled = !Number.isNaN(val) && val <= min;
    if (inc) inc.disabled = !Number.isNaN(val) && val >= max;
  }

  function clampSlot(id) {
    const el = $(id);
    if (!el) return 0;
    const min = parseInt(el.min || "0", 10);
    const max = parseInt(el.max || "100", 10);
    const v = Math.max(min, Math.min(max, parseInt(el.value || "0", 10) || 0));
    el.value = String(v);
    syncStepperButtons(el);
    return v;
  }

  function renderBillingPackages() {
    const p = TIER_PRICES[billInterval] || TIER_PRICES.year;
    const suffix = billInterval === "month" ? "/mo" : "/yr";
    if ($("bill-starter-rate")) $("bill-starter-rate").textContent = `$${p.starter}${suffix} · 10M fuel · 10 MB DB · 256 MiB · 1 domain`;
    if ($("bill-pro-rate")) $("bill-pro-rate").textContent = `$${p.pro}${suffix} · 50M fuel · 50 MB DB · 1 GiB · 1 domain`;
    if ($("bill-scale-rate")) $("bill-scale-rate").textContent = `$${p.scale}${suffix} · 200M fuel · 250 MB DB · 5 GiB · 3 domains`;

    const s = clampSlot("bill-qty-starter");
    const pr = clampSlot("bill-qty-pro");
    const sc = clampSlot("bill-qty-scale");
    const totalSlots = s + pr + sc;
    const totalUsd = s * p.starter + pr * p.pro + sc * p.scale;
    const period = billInterval === "month" ? "month" : "year";

    if ($("bill-pkg-total")) $("bill-pkg-total").textContent = fmtUsdInt(totalUsd);
    if ($("bill-pkg-unit")) $("bill-pkg-unit").textContent = `/ ${period} · ${totalSlots} ${totalSlots === 1 ? "slot" : "slots"}`;
    if ($("btn-checkout-packages")) {
      if (billInterval === "month" && totalSlots > 0 && totalUsd < 5) {
        $("btn-checkout-packages").textContent = `Add ${fmtUsdInt(5 - totalUsd)}/mo more ($5/mo min)`;
      } else {
        $("btn-checkout-packages").textContent = `Checkout ${fmtUsdInt(totalUsd)} / ${period}`;
      }
    }
    document.querySelectorAll("[data-bill-interval]").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-bill-interval") === billInterval);
    });
  }

  function selectBillingCreditPack(usd, opts = {}) {
    const parsed = parseInt(String(usd ?? "").trim(), 10);
    const isPreset5 = opts.allowPresetFive && parsed === 5;
    const isValidCustom = !Number.isNaN(parsed) && parsed >= MIN_CUSTOM_CREDIT_USD && parsed <= MAX_CUSTOM_CREDIT_USD;
    const customInput = $("bill-custom-credit-usd");
    const customErr = $("bill-custom-credit-error");

    if (isPreset5 || isValidCustom) {
      billCreditUsd = parsed;
      if (customErr) {
        customErr.textContent = "";
        customErr.classList.add("hidden");
      }
      if (opts.syncInput !== false && customInput) {
        customInput.value = String(billCreditUsd);
      }
    } else if (opts.clamp) {
      billCreditUsd = Number.isNaN(parsed)
        ? 25
        : Math.max(MIN_CUSTOM_CREDIT_USD, Math.min(MAX_CUSTOM_CREDIT_USD, parsed));
      if (customInput) customInput.value = String(billCreditUsd);
      if (customErr) {
        customErr.textContent = "";
        customErr.classList.add("hidden");
      }
    } else if (customErr) {
      customErr.textContent =
        !Number.isNaN(parsed) && parsed > MAX_CUSTOM_CREDIT_USD
          ? `Maximum single prepaid top-up is ${fmtUsdInt(MAX_CUSTOM_CREDIT_USD)}.`
          : `Minimum custom prepaid credit amount is ${fmtUsdInt(MIN_CUSTOM_CREDIT_USD)}.`;
      customErr.classList.remove("hidden");
    }

    let packName = "Custom Amount";
    document.querySelectorAll("#bill-credit-grid .credit-pack-btn").forEach((btn) => {
      const val = parseInt(btn.getAttribute("data-credit-usd") || "0", 10);
      const isSel = (isPreset5 || isValidCustom || opts.clamp) && val === billCreditUsd;
      btn.classList.toggle("selected", isSel);
      if (isSel) packName = btn.getAttribute("data-pack-name") || packName;
    });
    const formatted = fmtUsdInt(billCreditUsd);
    if ($("bill-credit-total")) $("bill-credit-total").textContent = formatted;
    if ($("bill-credit-pack-name")) $("bill-credit-pack-name").textContent = packName;
    if ($("btn-checkout-credits")) {
      $("btn-checkout-credits").textContent = `Buy ${formatted} Credits`;
    }
    syncStepperButtons(customInput);
  }

  async function startCheckout(payload) {
    try {
      const r = await api("/api/billing/checkout", { method: "POST", body: JSON.stringify(payload) });
      window.location.href = r.checkout_url;
    } catch (e) { toast(e.message, true); }
  }

  document.querySelectorAll("[data-bill-interval]").forEach((btn) => {
    btn.addEventListener("click", () => {
      billInterval = btn.getAttribute("data-bill-interval") || "year";
      if (billInterval === "month") {
        const cur = clampSlot("bill-qty-starter") + clampSlot("bill-qty-pro") + clampSlot("bill-qty-scale");
        if (cur < 5 && $("bill-qty-starter")) {
          $("bill-qty-starter").value = String(clampSlot("bill-qty-starter") + (5 - cur));
        }
      }
      renderBillingPackages();
    });
  });

  ["bill-qty-starter", "bill-qty-pro", "bill-qty-scale"].forEach((id) => {
    $(id)?.addEventListener("input", renderBillingPackages);
  });

  $("bill-custom-credit-usd")?.addEventListener("input", (ev) => {
    selectBillingCreditPack(ev.target.value, { syncInput: false, clamp: false, allowPresetFive: false });
  });
  $("bill-custom-credit-usd")?.addEventListener("blur", (ev) => {
    selectBillingCreditPack(ev.target.value, { syncInput: true, clamp: true, allowPresetFive: false });
  });

  document.querySelectorAll(".qty-stepper").forEach((wrap) => {
    const targetId = wrap.getAttribute("data-stepper-for");
    const inputEl = targetId ? $(targetId) : wrap.querySelector("input");
    if (!inputEl) return;
    wrap.querySelectorAll(".qty-step-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const delta = parseInt(btn.getAttribute("data-step") || "0", 10);
        const min = parseInt(inputEl.min || "0", 10);
        const max = parseInt(inputEl.max || "100", 10);
        const cur = parseInt(inputEl.value || String(min), 10);
        const base = Number.isNaN(cur) ? min : cur;
        const next = Math.max(min, Math.min(max, base + delta));
        inputEl.value = String(next);
        if (inputEl.id === "bill-custom-credit-usd") {
          selectBillingCreditPack(next, { syncInput: true, clamp: true, allowPresetFive: false });
        } else {
          renderBillingPackages();
        }
      });
    });
  });

  document.querySelectorAll("#bill-credit-grid .credit-pack-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectBillingCreditPack(parseInt(btn.getAttribute("data-credit-usd") || "25", 10), {
        syncInput: true,
        clamp: false,
        allowPresetFive: true,
      });
    });
  });

  $("btn-checkout-packages")?.addEventListener("click", () => {
    const items = [];
    const s = clampSlot("bill-qty-starter");
    const pr = clampSlot("bill-qty-pro");
    const sc = clampSlot("bill-qty-scale");
    if (s > 0) items.push({ tier: "starter", quantity: s });
    if (pr > 0) items.push({ tier: "pro", quantity: pr });
    if (sc > 0) items.push({ tier: "scale", quantity: sc });
    const p = TIER_PRICES[billInterval] || TIER_PRICES.year;
    const total = s + pr + sc;
    const totalUsd = s * p.starter + pr * p.pro + sc * p.scale;
    if (total === 0) return toast("Select at least 1 package slot.", true);
    if (billInterval === "month" && totalUsd < 5) {
      return toast("Monthly subscriptions require at least $5/month combined across tiers (e.g. 1 Scale, 2 Pro, 1 Pro + 2 Starter, or 5 Starter).", true);
    }
    startCheckout({ kind: "packages", interval: billInterval, items });
  });

  $("btn-checkout-credits")?.addEventListener("click", () => {
    const raw = $("bill-custom-credit-usd")?.value;
    const parsed = parseInt(String(raw ?? billCreditUsd).trim(), 10);
    const chosen = billCreditUsd === 5 && parsed === 5 ? 5 : parsed;
    if (Number.isNaN(chosen) || (chosen !== 5 && chosen < MIN_CUSTOM_CREDIT_USD) || chosen > MAX_CUSTOM_CREDIT_USD) {
      return toast(`Custom prepaid credit amount must be between ${fmtUsdInt(MIN_CUSTOM_CREDIT_USD)} and ${fmtUsdInt(MAX_CUSTOM_CREDIT_USD)}.`, true);
    }
    billCreditUsd = chosen;
    startCheckout({ kind: "credits", amount_usd: billCreditUsd });
  });

  // Handle URL params (?invite=, ?checkout=packages|credits|base_apps, #mcp, #billing)
  (async function init() {
    const params = new URLSearchParams(window.location.search);
    const inviteTok = params.get("invite");
    if (inviteTok) {
      try {
        const info = await api("/api/auth/invite-info", {
          method: "POST",
          body: JSON.stringify({ token: inviteTok }),
        });
        $("invite-panel").classList.remove("hidden");
        $("invite-title").textContent = `Join ${info.org_name} as @${info.username}`;
        $("invite-desc").textContent = `Role: ${info.role}. Register your Passkey below to activate your account and connect to the MCP server.`;
        $("btn-accept-invite").addEventListener("click", async () => {
          try {
            await runWebAuthnRegister({ invite_token: inviteTok }, $("invite-label").value);
            window.history.replaceState({}, "", "/console/");
            toast(`Welcome @${info.username}!`);
            await refreshAll();
          } catch (e) { toast(e.message, true); }
        });
      } catch (e) { toast(e.message, true); }
    }

    if (params.get("checkout") === "success") {
      toast("Payment complete! Your package slots or credits are now active.");
    }
    if (params.get("checkout") === "packages" || params.get("checkout") === "base_apps") {
      billInterval = params.get("interval") === "month" ? "month" : "year";
      if (params.get("checkout") === "packages") {
        if ($("bill-qty-starter")) $("bill-qty-starter").value = params.get("starter") || "0";
        if ($("bill-qty-pro")) $("bill-qty-pro").value = params.get("pro") || "0";
        if ($("bill-qty-scale")) $("bill-qty-scale").value = params.get("scale") || "0";
      } else {
        // Legacy ?checkout=base_apps links redirect cleanly to new Starter/Pro/Scale selection
        if ($("bill-qty-starter")) $("bill-qty-starter").value = params.get("app_count") || "1";
        if ($("bill-qty-pro")) $("bill-qty-pro").value = "0";
        if ($("bill-qty-scale")) $("bill-qty-scale").value = "0";
      }
    }
    renderBillingPackages();
    selectBillingCreditPack(parseInt(params.get("amount_usd") || "25", 10), {
      syncInput: true,
      clamp: true,
      allowPresetFive: true,
    });

    await refreshAll();
    const initialAppId = params.get("app");
    if (initialAppId && state.apps.some((a) => a.app_id === initialAppId)) {
      openAppDetail(initialAppId, { pushUrl: false });
    } else if (["packages", "base_apps", "credits"].includes(params.get("checkout") || "") || window.location.hash === "#billing") {
      switchTab("billing");
    } else if (window.location.hash === "#mcp") {
      switchTab("mcp");
    }
  })();
})();
