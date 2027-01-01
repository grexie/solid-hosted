(() => {
  const EXAMPLES = {
    cli: {
      desc: "Runs a portable wasip2 CLI component reading a read-only banner from EmbeddedFs with zero disk extraction.",
      label1: "Greeting Name",
      default1: "Solid Developer",
      fuel: 1000000,
      timeout: 150,
    },
    agent: {
      desc: "Executes an autonomous agent supervisor loading policy prompts from an isolated virtual mount (/prompts) with strict metering.",
      label1: "Agent Objective",
      default1: "audit multi-tenant worker isolation",
      fuel: 1000000,
      timeout: 150,
    },
    client: {
      desc: "Invokes wasi:http/outgoing-handler routed transparently through NetPolicy::Tunnel (in-memory mock proxy — zero real host sockets).",
      label1: "Target URL (routed via mock tunnel)",
      default1: "http://api.solid.internal/v1/status",
      fuel: 1200000,
      timeout: 150,
    },
    server: {
      desc: "Sends a synthetic HTTP GET into a real wasi:http/incoming-handler JSON API component reading /data/info.json from EmbeddedFs.",
      label1: "Request Path (/api/info, /healthz, or /missing)",
      default1: "/api/info",
      fuel: 1200000,
      timeout: 150,
    },
    proxy: {
      desc: "Filtering HTTP reverse proxy component enforcing embedded /etc/proxy/rules.json allow-lists. Try /v1/status (200) vs /admin (403).",
      label1: "Request Path (/v1/status or /admin)",
      default1: "/v1/status",
      fuel: 1200000,
      timeout: 150,
    },
    tunnel: {
      desc: "Zero-trust egress worker posting JSON through NetworkTunnel with deterministic egress byte metering and zero raw sockets.",
      label1: "JSON Payload",
      default1: '{"event":"telemetry","tenant":"sandbox-01"}',
      fuel: 1200000,
      timeout: 150,
    },
    blockchain: {
      desc: "Calls solid:crypto/primitives@0.1.0 for SHA-256, Keccak-256, BLAKE3, host-managed Ed25519 signing, and verification — each charging deterministic fuel.",
      label1: "Block Payload",
      default1: "solid:block:height=1048576",
      fuel: 1200000,
      timeout: 150,
    },
    ml: {
      desc: "Calls solid:ml/inference@0.1.0 under MlPolicy::AllowModels: blocks unregistered 'untrusted-raw', then runs SHA-256-verified 'risk-scorer-v1' (charges 50,000 fuel).",
      label1: "Comma-separated f32 features",
      default1: "0.25,0.80,1.50,2.25",
      fuel: 1200000,
      timeout: 150,
    },
    ui: {
      desc: "Calls solid:ui/widgets@0.1.0 against DomBackend, rendering a declarative widget tree (vstack, hstack, label, text-input, button, progress, list-view) into portable HTML5.",
      label1: "Window Title",
      default1: "Solid Control Center",
      showInput2: true,
      label2: "Fuel Progress (%)",
      default2: "78",
      fuel: 1500000,
      timeout: 150,
    },
    "fuel-limit": {
      desc: "Runs an infinite WebAssembly loop with a tight fuel budget so you can observe deterministic OutOfFuel termination and exact fuel accounting.",
      hideInput1: true,
      fuel: 50000,
      timeout: 250,
    },
    timeout: {
      desc: "Runs an infinite loop with high fuel and a tight wall-clock deadline so you can observe non-blocking epoch interruption (TimedOut).",
      hideInput1: true,
      fuel: 2000000,
      timeout: 40,
    },
  };

  let currentExample = "cli";

  const tabsEl = document.getElementById("wb-tabs");
  const descEl = document.getElementById("wb-desc");
  const field1 = document.getElementById("field-input1");
  const label1 = document.getElementById("wb-input1-label");
  const input1 = document.getElementById("wb-input1");
  const field2 = document.getElementById("field-input2");
  const label2 = document.getElementById("wb-input2-label");
  const input2 = document.getElementById("wb-input2");
  const fuelRange = document.getElementById("wb-fuel");
  const fuelVal = document.getElementById("wb-fuel-val");
  const timeoutRange = document.getElementById("wb-timeout");
  const timeoutVal = document.getElementById("wb-timeout-val");
  const runBtn = document.getElementById("wb-run-btn");
  const consoleEl = document.getElementById("wb-console");
  const outcomeEl = document.getElementById("m-outcome");
  const fuelEl = document.getElementById("m-fuel");
  const elapsedEl = document.getElementById("m-elapsed");
  const egressEl = document.getElementById("m-egress");
  const fuelBar = document.getElementById("fuel-bar-fill");
  const domWrap = document.getElementById("dom-preview-wrap");
  const domFrame = document.getElementById("dom-preview-frame");

  function fmtNum(n) {
    return typeof n === "number" ? n.toLocaleString("en-US") : "—";
  }

  function selectExample(key) {
    currentExample = key;
    const cfg = EXAMPLES[key];
    document.querySelectorAll("#wb-tabs .wb-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.example === key);
    });
    descEl.textContent = cfg.desc;
    if (cfg.hideInput1) {
      field1.style.display = "none";
    } else {
      field1.style.display = "block";
      label1.textContent = cfg.label1 || "Input";
      input1.value = cfg.default1 || "";
    }
    if (cfg.showInput2) {
      field2.style.display = "block";
      label2.textContent = cfg.label2 || "Parameter 2";
      input2.value = cfg.default2 || "";
    } else {
      field2.style.display = "none";
    }
    fuelRange.value = String(cfg.fuel);
    fuelVal.textContent = fmtNum(cfg.fuel);
    timeoutRange.value = String(cfg.timeout);
    timeoutVal.textContent = cfg.timeout + " ms";
  }

  tabsEl.addEventListener("click", (e) => {
    const btn = e.target.closest(".wb-tab");
    if (!btn) return;
    selectExample(btn.dataset.example);
    runExample();
  });

  fuelRange.addEventListener("input", () => {
    fuelVal.textContent = fmtNum(Number(fuelRange.value));
  });
  timeoutRange.addEventListener("input", () => {
    timeoutVal.textContent = timeoutRange.value + " ms";
  });

  async function runExample() {
    runBtn.disabled = true;
    runBtn.textContent = "Executing in Solid sandbox...";
    outcomeEl.textContent = "Running...";
    outcomeEl.className = "metric-v";
    domWrap.style.display = "none";

    const payload = {
      example: currentExample,
      input: field1.style.display === "none" ? null : input1.value,
      input2: field2.style.display === "none" ? null : input2.value,
      fuel: Number(fuelRange.value),
      timeout_ms: Number(timeoutRange.value),
    };

    try {
      const resp = await fetch("/api/playground/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const rawText = await resp.text();
      let data = {};
      try {
        data = JSON.parse(rawText);
      } catch (_) {
        data = { error: `Unexpected non-JSON response (HTTP ${resp.status})` };
      }
      if (!resp.ok) {
        outcomeEl.textContent = "HTTP " + resp.status;
        outcomeEl.className = "metric-v err";
        consoleEl.textContent = "Error: " + (data.error || "sandbox request rejected");
        return;
      }

      outcomeEl.textContent = data.outcome;
      outcomeEl.className =
        "metric-v " +
        (data.outcome === "Completed"
          ? "ok"
          : data.outcome === "OutOfFuel" || data.outcome === "TimedOut"
          ? "warn"
          : "err");

      fuelEl.textContent =
        data.fuel_consumed != null
          ? fmtNum(data.fuel_consumed) + " / " + fmtNum(data.fuel_budget)
          : "N/A";
      elapsedEl.textContent = data.elapsed_ms.toFixed(2) + " ms";
      egressEl.textContent = fmtNum(data.network_egress_bytes) + " B";

      const pct =
        data.fuel_consumed != null && data.fuel_budget > 0
          ? Math.min(100, (data.fuel_consumed / data.fuel_budget) * 100)
          : 0;
      fuelBar.style.width = pct.toFixed(1) + "%";

      const lines = [];
      lines.push("$ solid run workers/" + data.example + ".solid --sandbox --fuel " + data.fuel_budget + " --timeout-ms " + data.policy.timeout_ms);
      lines.push("policy.fs  : " + data.policy.fs_policy);
      lines.push("policy.net : " + data.policy.net_policy);
      lines.push("policy.mem : " + (data.policy.max_memory_bytes / (1024 * 1024)).toFixed(0) + " MiB hard cap");
      lines.push("------------------------------------------------------------");
      if (data.stdout) lines.push(data.stdout);
      if (data.stderr) lines.push("[stderr]\n" + data.stderr);
      if (!data.stdout && !data.stderr) {
        lines.push("(component terminated with outcome: " + data.outcome + ")");
      }
      consoleEl.textContent = lines.join("\n");

      if (data.dom_html) {
        const doc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"><style>
          *{box-sizing:border-box;}
          body{margin:0;padding:20px;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",sans-serif;background:#f5f5f7;color:#1d1d1f;}
          .solid-vstack{display:flex;flex-direction:column;gap:11px;}
          .solid-hstack{display:flex;flex-direction:row;gap:8px;flex-wrap:wrap;align-items:center;}
          .solid-label{font-size:14px;line-height:1.45;}
          #header{font-size:19px;font-weight:700;letter-spacing:-0.02em;}
          #subtitle{color:#6e6e73;font-size:13px;}
          .solid-input{padding:9px 12px;border-radius:10px;border:1px solid #d2d2d7;background:#fff;font-size:13px;color:#1d1d1f;outline:none;transition:border-color 0.14s ease,box-shadow 0.14s ease;}
          .solid-input:focus{border-color:#0071e3;box-shadow:0 0 0 3px rgba(0,113,227,0.16);}
          .solid-button{padding:8px 15px;border-radius:980px;border:none;background:#0071e3;color:#fff;font-size:13px;font-weight:500;cursor:default;}
          .solid-progress{width:100%;height:8px;accent-color:#0071e3;}
          .solid-list{list-style:none;margin:4px 0 0;padding:12px 14px;border-radius:12px;background:#fff;border:1px solid rgba(0,0,0,0.08);display:flex;flex-direction:column;gap:7px;font-size:13px;}
        </style></head><body>${data.dom_html}</body></html>`;
        // SOLID-004: Strictly opaque sandbox="" (zero shared origin, zero guest scripts).
        domFrame.setAttribute("sandbox", "");
        domFrame.style.height = "380px";
        domFrame.setAttribute("srcdoc", doc);
        domWrap.style.display = "block";
      }
    } catch (err) {
      outcomeEl.textContent = "Error";
      outcomeEl.className = "metric-v err";
      consoleEl.textContent = "Network error calling /api/playground/run: " + err;
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = "Run in Metered Sandbox";
    }
  }

  runBtn.addEventListener("click", runExample);

  // Documentation tabs
  document.querySelectorAll(".doc-nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".doc-nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".doc-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const target = document.getElementById("doc-" + btn.dataset.doc);
      if (target) target.classList.add("active");
    });
  });

  // WIT Specification viewer
  const witViewer = document.getElementById("wit-viewer");
  async function loadWit(url) {
    witViewer.textContent = "Loading " + url + "...";
    try {
      const r = await fetch(url);
      witViewer.textContent = await r.text();
    } catch (e) {
      witViewer.textContent = "Failed to load " + url;
    }
  }
  document.getElementById("wit-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".wb-tab");
    if (!btn) return;
    document.querySelectorAll("#wit-tabs .wb-tab").forEach((b) => {
      b.classList.toggle("active", b === btn);
      b.style.color = b === btn ? "#fff" : "var(--ink)";
    });
    loadWit(btn.dataset.wit);
  });

  // Copy buttons
  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pre = btn.parentElement.querySelector("pre");
      if (!pre) return;
      try {
        await navigator.clipboard.writeText(pre.textContent);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = orig), 1400);
      } catch (_) {}
    });
  });

  // Agent Skill live preview & dynamic origin install command
  const skillPreview = document.getElementById("skill-preview");
  const skillInstallCmd = document.getElementById("skill-install-cmd");
  const copySkillBtn = document.getElementById("copy-skill-btn");
  let skillText = "";

  if (window.location.origin && window.location.origin.startsWith("http")) {
    skillInstallCmd.textContent = `mkdir -p .agents/skills/solid && curl -fsSL ${window.location.origin}/skill/SKILL.md -o .agents/skills/solid/SKILL.md`;
  }

  fetch("/skill/SKILL.md")
    .then((r) => r.text())
    .then((t) => {
      skillText = t;
      skillPreview.textContent = t;
    })
    .catch(() => {
      skillPreview.textContent = "Could not load /skill/SKILL.md";
    });

  copySkillBtn.addEventListener("click", async () => {
    if (!skillText) return;
    try {
      await navigator.clipboard.writeText(skillText);
      copySkillBtn.textContent = "Copied SKILL.md";
      setTimeout(() => (copySkillBtn.textContent = "Copy Full Skill"), 1600);
    } catch (_) {}
  });

  // Initialize first example + WIT viewer
  selectExample("cli");
  loadWit("/wit/supervisor.wit");
})();
