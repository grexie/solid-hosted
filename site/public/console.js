// Solid Hosted — Passkey-Only WebAuthn Console (Zero Email / Zero Password)
(() => {
  const $ = (id) => document.getElementById(id);
  let state = { me: null, apps: [], users: [], pendingDelete: null };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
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
    setTimeout(() => el.classList.add("hidden"), 4500);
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
      const reason = json.error || `HTTP ${resp.status}`;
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
      `${originNote} Domains (${domains}) and active release artifacts will be removed and your Base Package app slot(s) will be freed. Fresh WebAuthn Passkey verification is required.`;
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
      window.history.replaceState({}, "", qs ? `/console.html?${qs}` : "/console.html");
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
      tbody.innerHTML = `<tr><td colspan="5" style="color:var(--ink-secondary)">No apps yet. Purchase Base App slots or prepaid PAYG credits in Billing, then create your first app.</td></tr>`;
      return;
    }
    tbody.innerHTML = state.apps
      .map((a) => {
        const safeId = escapeHtml(a.app_id);
        const displayName = formatAppDisplayName(a.app_id);
        const safeName = escapeHtml(displayName);
        const isDeployed = Boolean(a.active_release_sha256);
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
        return `<tr>
          <td>
            <div class="app-cell">
              <div class="app-name-row">
                <span class="status-dot ${isDeployed ? "live" : "idle"}" title="${isDeployed ? "Deployed" : "Not deployed"}"></span>
                <span class="app-name" title="${safeId}">${safeName}</span>
              </div>
              ${subIdHtml}
            </div>
          </td>
          <td>${domainsCell}</td>
          <td>${shaCell}</td>
          <td>${mountsCell}</td>
          <td class="col-actions">
            <div class="table-actions">
              <button class="btn btn-ghost btn-xs" data-add-domain="${safeId}" type="button">+ Domain</button>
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
    tbody.querySelectorAll("[data-add-domain]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const appId = btn.getAttribute("data-add-domain");
        const hostname = window.prompt("Enter custom hostname (e.g. app.example.com):");
        if (!hostname) return;
        try {
          const ch = await api(`/api/apps/${appId}/domains`, {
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
        await api(`/api/apps/${appId}/env`, { method: "PUT", body: JSON.stringify({ key, value: null }) });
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
      tbody.innerHTML = `<tr><td colspan="3" style="color:var(--ink-secondary)">No active MCP tokens yet. Mint one above to connect your AI agent.</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map(
        (t) => `<tr>
          <td><strong>${escapeHtml(t.name)}</strong></td>
          <td><div class="scope-list">${(t.scopes || [])
            .map((s) => `<span class="scope-chip">${escapeHtml(s)}</span>`)
            .join("")}</div></td>
          <td class="col-actions"><div class="table-actions"><button class="btn btn-danger btn-xs" data-revoke-tok="${escapeHtml(t.token_id)}" type="button">Revoke</button></div></td>
        </tr>`
      )
      .join("");
    tbody.querySelectorAll("[data-revoke-tok]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api(`/api/auth/mcp-tokens/${b.getAttribute("data-revoke-tok")}`, { method: "DELETE" });
          toast("MCP token revoked");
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
      $("stat-slots").textContent = `${state.me.org.used_apps} / ${state.me.org.paid_app_slots}`;
      const prepaidNum = parseFloat(state.me.org.prepaid_usd || "0");
      $("stat-credits").textContent = Number.isFinite(prepaidNum)
        ? `$${prepaidNum.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
        : `$${state.me.org.prepaid_usd}`;

      const [appsResp, usersResp] = await Promise.all([
        api("/api/apps"),
        api("/api/org/users"),
      ]);
      state.apps = appsResp.apps || [];
      state.users = usersResp.users || [];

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

  $("btn-confirm-delete-passkey")?.addEventListener("click", async () => {
    const pending = state.pendingDelete;
    if (!pending?.approval_id) return;
    try {
      const res = await runWebAuthnDeleteConfirm(pending.approval_id);
      hideDeleteApprovalPanel();
      toast(`Deleted ${res.app_id} (approved via Passkey by @${res.approved_by})`);
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
    }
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
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
      btn.classList.add("active");
      $(`tab-${target}`)?.classList.remove("hidden");
    });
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
      toast("Organisation & Owner Passkey created!");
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
      const res = await api(`/api/apps/${appId}/deploy`, {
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
      const r = await api(`/api/apps/${appId}/storage`, {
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

  // Env Vars (Public + Write-Only Secret)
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
      await api(`/api/apps/${appId}/env`, {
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

  // MCP Token Minting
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
      toast("Minted personal MCP token (copy it now — shown once)");
      await refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  // Stripe Billing Checkout
  let billInterval = "year";
  let billCreditUsd = 25;

  function fmtUsdInt(n) {
    return `$${Number(n).toLocaleString("en-US")}`;
  }

  function renderBillingBase() {
    const minApps = billInterval === "month" ? 5 : 1;
    const inp = $("bill-app-count");
    const slider = $("bill-app-slider");
    const scale = $("bill-app-scale");
    let count = parseInt(inp?.value || String(minApps), 10);
    if (!Number.isFinite(count) || count < minApps) count = minApps;
    if (count > 500) count = 500;
    if (inp) {
      inp.min = String(minApps);
      inp.value = String(count);
    }
    if (slider) {
      slider.min = String(minApps);
      slider.value = String(Math.min(count, 50));
    }
    if (scale) {
      const ticks = billInterval === "month"
        ? ["5 apps", "20 apps", "35 apps", "50 apps"]
        : ["1 app", "10 apps", "25 apps", "50 apps"];
      scale.innerHTML = ticks.map((t) => `<span>${t}</span>`).join("");
    }
    const perApp = billInterval === "year" ? 10 : 1;
    const total = count * perApp;
    const plural = count === 1 ? "app" : "apps";
    const totalStr = fmtUsdInt(total);
    if ($("bill-base-total")) $("bill-base-total").textContent = totalStr;
    if ($("bill-base-unit")) $("bill-base-unit").textContent = `/ ${billInterval} · ${count} ${plural}`;
    if ($("btn-checkout-base")) {
      $("btn-checkout-base").textContent = `Checkout ${totalStr} / ${billInterval} via Stripe`;
    }
    document.querySelectorAll("[data-bill-interval]").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-bill-interval") === billInterval);
    });
  }

  function selectBillingCreditPack(usd) {
    const valid = [5, 10, 25, 50, 100, 500, 1000, 5000];
    billCreditUsd = valid.includes(usd) ? usd : 25;
    let packName = "Prepaid Pack";
    document.querySelectorAll("#bill-credit-grid .credit-pack-btn").forEach((btn) => {
      const val = parseInt(btn.getAttribute("data-credit-usd") || "0", 10);
      const isSel = val === billCreditUsd;
      btn.classList.toggle("selected", isSel);
      if (isSel) packName = btn.getAttribute("data-pack-name") || packName;
    });
    const formatted = fmtUsdInt(billCreditUsd);
    if ($("bill-credit-total")) $("bill-credit-total").textContent = formatted;
    if ($("bill-credit-pack-name")) $("bill-credit-pack-name").textContent = packName;
    if ($("btn-checkout-credits")) {
      $("btn-checkout-credits").textContent = `Buy ${formatted} Credits via Stripe`;
    }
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
      renderBillingBase();
    });
  });

  $("bill-app-slider")?.addEventListener("input", () => {
    if ($("bill-app-count")) $("bill-app-count").value = $("bill-app-slider").value;
    renderBillingBase();
  });

  $("bill-app-count")?.addEventListener("change", renderBillingBase);
  $("bill-app-count")?.addEventListener("input", () => {
    const raw = parseInt($("bill-app-count").value || "0", 10);
    if (Number.isFinite(raw) && raw >= (billInterval === "month" ? 5 : 1)) {
      renderBillingBase();
    }
  });

  $("bill-app-dec")?.addEventListener("click", () => {
    const minApps = billInterval === "month" ? 5 : 1;
    const cur = parseInt($("bill-app-count")?.value || String(minApps), 10) || minApps;
    if ($("bill-app-count")) $("bill-app-count").value = String(Math.max(minApps, cur - 1));
    renderBillingBase();
  });

  $("bill-app-inc")?.addEventListener("click", () => {
    const minApps = billInterval === "month" ? 5 : 1;
    const cur = parseInt($("bill-app-count")?.value || String(minApps), 10) || minApps;
    if ($("bill-app-count")) $("bill-app-count").value = String(Math.min(500, cur + 1));
    renderBillingBase();
  });

  document.querySelectorAll("#bill-credit-grid .credit-pack-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectBillingCreditPack(parseInt(btn.getAttribute("data-credit-usd") || "25", 10));
    });
  });

  $("btn-checkout-base")?.addEventListener("click", () => {
    const app_count = parseInt($("bill-app-count").value || "1", 10);
    if (billInterval === "month" && app_count < 5) {
      return toast("Monthly Base Package requires a minimum of 5 apps ($5/mo).", true);
    }
    startCheckout({ kind: "base_apps", app_count, interval: billInterval });
  });

  $("btn-checkout-credits")?.addEventListener("click", () =>
    startCheckout({
      kind: "credits",
      amount_usd: billCreditUsd,
    })
  );

  // Handle ?invite=inv_... & ?checkout=... URL params
  (async function init() {
    renderBillingBase();
    selectBillingCreditPack(25);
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
      } catch (e) {
        toast(e.message, true);
      }
    }
    if (params.get("checkout") === "success") {
      toast("Stripe payment complete! Your slots/credits are active.");
    }
    if (params.get("checkout") === "base_apps") {
      billInterval = params.get("interval") === "month" ? "month" : "year";
      if ($("bill-app-count")) $("bill-app-count").value = params.get("app_count") || "1";
      renderBillingBase();
    }
    if (params.get("checkout") === "credits" && params.get("amount_usd")) {
      selectBillingCreditPack(parseInt(params.get("amount_usd"), 10));
    }
    await refreshAll();
    if (params.get("checkout") === "base_apps" || params.get("checkout") === "credits") {
      document.querySelector('[data-tab="billing"]')?.click();
    } else if (window.location.hash === "#mcp") {
      document.querySelector('[data-tab="mcp"]')?.click();
    }
  })();
})();
