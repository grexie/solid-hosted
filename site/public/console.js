// Solid Hosted — Passkey-Only WebAuthn Console (Trial, Per-App Packages, Fallback & 90-Day MCP)
(() => {
  const $ = (id) => document.getElementById(id);
  let state = { me: null, apps: [], users: [], billing: null, pendingDelete: null };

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
    const resp = await fetch(path, {
      credentials: "same-origin",
      ...opts,
      headers: {
        ...(opts.body && !(opts.body instanceof ArrayBuffer) && !(opts.body instanceof Uint8Array)
          ? { "content-type": "application/json" }
          : {}),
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
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-tab") === name);
    });
    document.querySelectorAll(".tab-pane").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `tab-${name}`);
    });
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
    const selects = [$("deploy-app-select"), $("s3-app-select"), $("env-app-select")];
    selects.forEach((sel) => {
      if (!sel) return;
      const cur = sel.value;
      sel.innerHTML = state.apps.length
        ? state.apps
            .map(
              (a) =>
                `<option value="${escapeHtml(a.app_id)}">${escapeHtml(a.app_id)} (${escapeHtml(a.domains?.[0] || "")})</option>`
            )
            .join("")
        : `<option value="">No apps provisioned yet</option>`;
      if (cur && state.apps.some((a) => a.app_id === cur)) sel.value = cur;
    });
    updateCountPill("apps-count", state.apps.length);
    if (!tbody) return;
    if (!state.apps.length) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:var(--ink-secondary)">No apps yet. Create your first app above using your free 40-day Starter (trial) slot or a paid package.</td></tr>`;
      return;
    }
    tbody.innerHTML = state.apps
      .map((a) => {
        const safeId = escapeHtml(a.app_id);
        const displayName = formatAppDisplayName(a.app_id);
        const safeName = escapeHtml(displayName);
        const isDeployed = Boolean(a.active_release_sha256);
        const diag = a.unavailability_diagnostic;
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
        const mounts = a.storage_mounts || [];
        const mountsCell = mounts.length
          ? `<div class="mount-list">${mounts
              .map((m) => {
                const target = m.prefix ? `${m.bucket}/${m.prefix}` : m.bucket;
                return `<div class="mount-item" title="${escapeHtml(m.mount_path)} → ${escapeHtml(target)}"><span class="mount-path">${escapeHtml(m.mount_path)}</span><span class="mount-arrow" aria-hidden="true">→</span><span class="mount-bucket">${escapeHtml(target)}</span></div>`;
              })
              .join("")}</div>`
          : `<span class="cell-empty">—</span>`;

        const isTrialSlot = a.assigned_package_tier === "trial_starter";
        const domainBtnTitle = isTrialSlot
          ? "Custom domains require paid Starter, Pro, or Scale"
          : "Add custom domain via Cloudflare for SaaS";

        return `<tr>
          <td>
            <div class="app-cell">
              <div class="app-name-row">
                <span class="status-dot ${diag ? "idle" : isDeployed ? "live" : "idle"}" title="${diag ? "Paused" : isDeployed ? "Deployed" : "Not deployed"}"></span>
                <span class="app-name" title="${safeId}">${safeName}</span>
              </div>
              ${subIdHtml}
              ${diagHtml}
            </div>
          </td>
          <td>
            <select class="pkg-select" data-app-pkg="${safeId}" aria-label="Package for ${safeName}" style="max-width:190px;height:32px;padding:0 8px;border-radius:8px;border:1px solid rgba(0,0,0,0.16);background:#fff;font-size:12.5px">
              ${buildPackageOptionsHtml(a)}
            </select>
          </td>
          <td>${domainsCell}</td>
          <td>${shaCell}</td>
          <td>${mountsCell}</td>
          <td class="col-actions">
            <div class="table-actions">
              <button class="btn btn-ghost btn-xs" data-add-domain="${safeId}" title="${escapeHtml(domainBtnTitle)}" type="button">+ Domain</button>
              <button class="btn btn-danger btn-xs" data-delete-app="${safeId}" type="button">Delete</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("[data-copy-val]").forEach((btn) => {
      btn.addEventListener("click", () => {
        copyText(btn.getAttribute("data-copy-val"), btn.getAttribute("data-copy-label") || "value");
      });
    });

    tbody.querySelectorAll("[data-app-pkg]").forEach((sel) => {
      sel.addEventListener("change", async () => {
        const appId = sel.getAttribute("data-app-pkg");
        const val = sel.value;
        if (val === "current") return;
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
    });

    tbody.querySelectorAll("[data-add-domain]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const appId = btn.getAttribute("data-add-domain");
        const hostname = window.prompt("Enter custom hostname (e.g. app.example.com):");
        if (!hostname) return;
        try {
          const ch = await api(`/api/apps/${encodeURIComponent(appId)}/domains`, {
            method: "POST",
            body: JSON.stringify({ hostname, validation_method: "delegated_dcv" }),
          });
          toast(`Added ${ch.hostname}. DCV CNAME: ${ch.dcv_delegation_cname || "configured"}`);
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });

    tbody.querySelectorAll("[data-delete-app]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const appId = btn.getAttribute("data-delete-app");
        try {
          const approval = await api(`/api/apps/${encodeURIComponent(appId)}/delete/request`, {
            method: "POST",
            body: "{}",
          });
          showDeleteApprovalPanel(approval);
        } catch (e) { toast(e.message, true); }
      });
    });

    renderAppEnv();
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

  function renderAppEnv() {
    const appId = $("env-app-select")?.value;
    const app = state.apps.find((a) => a.app_id === appId);
    renderEnvTable($("app-env-tbody"), "app-env-count", app?.env_vars || [], async (key) => {
      try {
        await api(`/api/apps/${encodeURIComponent(appId)}/env`, { method: "PUT", body: JSON.stringify({ key, value: null }) });
        toast(`Deleted app env var ${key}`);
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

  // Apps & Deploy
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
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  $("btn-deploy-app")?.addEventListener("click", async () => {
    const appId = $("deploy-app-select").value;
    const file = $("deploy-file").files?.[0];
    if (!appId || !file) return toast("Select an app and a .solid file", true);
    try {
      const buf = await file.arrayBuffer();
      const res = await api(`/api/apps/${encodeURIComponent(appId)}/deploy`, {
        method: "POST",
        headers: { "content-type": "application/octet-stream" },
        body: new Uint8Array(buf),
      });
      toast(`Deployed SHA-256 ${res.sha256.slice(0, 12)}… (ARM64 .csolid cached!)`);
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // solid-storage (BYO S3/R2)
  $("btn-mount-s3")?.addEventListener("click", async () => {
    const appId = $("s3-app-select").value;
    if (!appId) return toast("Select a target app first", true);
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

  // Env Vars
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
  $("env-app-select")?.addEventListener("change", renderAppEnv);
  $("btn-set-app-env")?.addEventListener("click", async () => {
    const appId = $("env-app-select").value;
    if (!appId) return toast("Select an app first", true);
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
    if (["packages", "base_apps", "credits"].includes(params.get("checkout") || "") || window.location.hash === "#billing") {
      switchTab("billing");
    } else if (window.location.hash === "#mcp") {
      switchTab("mcp");
    }
  })();
})();
