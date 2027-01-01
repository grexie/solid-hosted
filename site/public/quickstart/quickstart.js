(() => {
  "use strict";

  const DATA_URL = "/quickstart/quickstart-data.json";
  const STORAGE_LANG = "solid_qs_lang_v1";
  const STORAGE_START = "solid_qs_start_v1";
  const STORAGE_PATH = "solid_qs_path_v1";
  const STORAGE_DONE = "solid_qs_done_v1";
  const UTM_KEYS = ["utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term"];

  const AGENT_STEPS = [
    { id: "agent-prompt", anchor: "step-agent-1", label: "1. Copy the prompt and give it to your AI agent" },
    { id: "agent-result", anchor: "step-agent-2", label: "2. See the result" },
  ];

  const CORE_STEPS = [
    { id: "core-install", anchor: "step-1", label: "1. Install the CLI" },
    { id: "core-create", anchor: "step-2", label: "2. Create the project" },
    { id: "core-build", anchor: "step-3", label: "3. Build the app" },
    { id: "core-run", anchor: "step-4", label: "4. Run it locally" },
    { id: "core-curl", anchor: "step-5", label: "5. Curl it" },
  ];

  const DOCKER_STEPS = [
    { id: "docker-aot", anchor: "step-docker-6", label: "6. Compile ahead of time" },
    { id: "docker-build", anchor: "step-docker-7", label: "7. Build the Docker image" },
    { id: "docker-compose", anchor: "step-docker-8", label: "8. Run with Docker Compose" },
    { id: "docker-result", anchor: "step-docker-9", label: "9. See the result" },
  ];

  const HOSTED_STEPS = [
    { id: "hosted-account", anchor: "step-hosted-6", label: "6. Create an account with a Passkey" },
    { id: "hosted-deploy", anchor: "step-hosted-7", label: "7. Deploy your app" },
    { id: "hosted-result", anchor: "step-hosted-8", label: "8. See the result" },
  ];

  const LANG_DEPENDENT_STEPS = [
    "agent-prompt",
    "agent-result",
    "core-create",
    "core-build",
    "core-run",
    "core-curl",
    "docker-aot",
    "docker-build",
    "docker-compose",
    "docker-result",
    "hosted-deploy",
    "hosted-result",
  ];

  const PLATFORM_INSTALL = {
    "darwin-arm64": {
      label: "zsh (macOS Apple silicon)",
      cmd: `curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins`,
      expected: `solid 0.9.2
24 plugins installed in ~/.solid (23 language/site + pkg-darwin-arm64)`,
    },
    "darwin-amd64": {
      label: "zsh (macOS Intel)",
      cmd: `curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins`,
      expected: `solid 0.9.2
24 plugins installed in ~/.solid (23 language/site + pkg-darwin-amd64)`,
    },
    "linux-arm64": {
      label: "bash (Linux arm64)",
      cmd: `curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins`,
      expected: `solid 0.9.2
24 plugins installed in ~/.solid (23 language/site + pkg-linux-arm64)`,
    },
    "linux-amd64": {
      label: "bash (Linux x86_64)",
      cmd: `curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins`,
      expected: `solid 0.9.2
24 plugins installed in ~/.solid (23 language/site + pkg-linux-amd64)`,
    },
    source: {
      label: "bash (Build from source — requires Rust & Cargo)",
      cmd: `git clone https://github.com/grexie/solid.git
cd solid
rustup target add wasm32-wasip2
cargo build --release -p solid-cli
./scripts/build-lang-plugins.sh ~/.solid
./scripts/build-pkg-plugins.sh ~/.solid
mkdir -p ~/.local/bin && ln -sf "$PWD/target/release/solid" ~/.local/bin/solid
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins`,
      expected: `solid 0.9.2
29 plugins installed in ~/.solid (23 language/site + 6 platform packagers)`,
    },
  };

  function safeGet(storage, key) {
    try {
      return storage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function safeSet(storage, key, val) {
    try {
      if (val === null || val === undefined || val === "") {
        storage.removeItem(key);
      } else {
        storage.setItem(key, val);
      }
    } catch (_) {}
  }

  function capture(eventName, props) {
    try {
      if (window.posthog && typeof window.posthog.capture === "function") {
        window.posthog.capture(eventName, props || {});
      }
    } catch (_) {}
  }

  function getUtms() {
    const out = {};
    try {
      const params = new URLSearchParams(window.location.search || "");
      for (const k of UTM_KEYS) {
        const v = params.get(k);
        if (v && v.trim()) out[k] = v.trim().slice(0, 128);
      }
    } catch (_) {}
    return out;
  }

  function applyUtmsToInternalLinks(utms) {
    const keys = Object.keys(utms);
    if (!keys.length) return;
    document.querySelectorAll("a[href]").forEach((anchor) => {
      const raw = anchor.getAttribute("href");
      if (!raw || raw.startsWith("#") || /^(?:mailto|javascript|tel|cursor|vscode):/i.test(raw)) return;
      try {
        const url = new URL(raw, window.location.href);
        if (url.origin !== window.location.origin) return;
        if (url.pathname.startsWith("/quickstart/")) return;
        let changed = false;
        for (const k of keys) {
          if (!url.searchParams.has(k)) {
            url.searchParams.set(k, utms[k]);
            changed = true;
          }
        }
        if (changed) anchor.setAttribute("href", url.pathname + url.search + url.hash);
      } catch (_) {}
    });
  }

  function detectPlatform() {
    try {
      const ua = (navigator.userAgent || "").toLowerCase();
      const plat = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "").toLowerCase();
      if (plat.includes("mac") || ua.includes("mac os")) return "darwin-arm64";
      if (ua.includes("aarch64") || ua.includes("arm64")) return "linux-arm64";
      if (plat.includes("linux") || ua.includes("linux")) return "linux-amd64";
    } catch (_) {}
    return "darwin-arm64";
  }

  // State
  let manifest = null;
  let entriesBySlug = new Map();
  let state = {
    lang: "typescript",
    start: "", // "" (both initial panels visible), "agent", or "hands-on"
    path: "",  // "" (unchosen in hands-on), "docker", or "hosted"
    agentEnding: "hosted", // synced with path when path is chosen; defaults to hosted for prompt
    platform: detectPlatform(),
    deployTab: "console",
    done: new Set(),
  };

  function loadDone() {
    const raw = safeGet(window.sessionStorage, STORAGE_DONE);
    if (!raw) return;
    try {
      const arr = JSON.parse(raw);
      if (Array.isArray(arr)) {
        arr.forEach((id) => {
          if (typeof id === "string") state.done.add(id);
        });
      }
    } catch (_) {}
  }

  function saveDone() {
    safeSet(window.sessionStorage, STORAGE_DONE, JSON.stringify(Array.from(state.done)));
  }

  function syncUrl() {
    try {
      const url = new URL(window.location.href);
      url.searchParams.set("lang", state.lang);
      if (state.start) {
        url.searchParams.set("start", state.start);
      } else {
        url.searchParams.delete("start");
      }
      if (state.path) {
        url.searchParams.set("path", state.path);
      } else {
        url.searchParams.delete("path");
      }
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    } catch (_) {}
  }

  function buildAgentPrompt(entry, ending) {
    const slug = entry.slug;
    const name = entry.name;
    const zipUrl = `https://solid.grexie.com${entry.zip_url}`;
    const langUrl = `https://solid.grexie.com/langs/${slug}`;
    const qsDockerUrl = `https://solid.grexie.com/quickstart?lang=${slug}&path=docker`;

    const isSite = entry.slug === "pages" || entry.kind === "site" || entry.kind === "site-generator";
    const subject = isSite
      ? "a small Grexie Pages website"
      : entry.http_mode === "wrapper"
        ? `a small ${name} "hello" HTTP app (using the documented cross-language HTTP wrapper fallback so ${name} computes the response)`
        : `a small ${name} "hello" HTTP app`;

    if (ending === "docker") {
      return `Build ${subject} with Solid, using the quickstart files at ${zipUrl} and ${langUrl}, and the instructions at ${qsDockerUrl} and https://solid.grexie.com/skill/SKILL.md. Compile it ahead of time, put it in a minimal Docker image, and run it with the supplied docker-compose.yml. Check that the container responds correctly, and give me the local URL and the commands to view logs and stop the app.`;
    }

    return `Connect the Solid Hosted MCP server at https://solid.grexie.com/mcp, using https://solid.grexie.com/skill/hosted/SKILL.md for instructions. Use the one-click Passkey sign-up for Solid Hosted; every new account automatically includes one free Starter package slot for 40 days from sign-up, with no credit card required (using the default *.grexie.dev subdomain during the trial). Then build ${subject} using the quickstart files at ${zipUrl} and ${langUrl}, compile it with Solid, and deploy it to Solid Hosted. Check that the app responds correctly, and give me the live URL and the date my trial ends, which is 40 days after sign-up. Explain that after the trial I can choose a paid Starter package ($10/year or $1/month per app), Pro package ($30/year or $3/month per app), or Scale package ($100/year or $10/month per app) to keep the app running and unlock custom domains, but do not buy anything without my approval.`;
  }

  function buildMcpDeployPrompt(entry) {
    const isSite = entry.slug === "pages" || entry.kind === "site" || entry.kind === "site-generator";
    const subject = isSite
      ? "this Grexie Pages website"
      : entry.http_mode === "wrapper"
        ? `this ${entry.name} project (using its documented HTTP wrapper)`
        : `this ${entry.name} project`;
    return `Build ${subject} with Solid and deploy it to my Solid Hosted 40-day free trial. Then check that the live https://<slug>.grexie.dev URL responds correctly and give me the URL and my trial end date.`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function renderFileBlocks(container, files, stepNum, prefix) {
    if (!container) return;
    container.innerHTML = "";
    files.forEach((f, idx) => {
      const codeId = `${prefix}-file-${idx}`;
      const wrap = document.createElement("div");
      wrap.className = "qs-code-wrap";
      wrap.innerHTML = `
        <div class="qs-code-bar">
          <span class="qs-code-label">${escapeHtml(f.path)}</span>
          <div class="qs-code-actions">
            <a class="qs-dl-link" href="${escapeHtml(f.url)}" download="${escapeHtml(f.path.split("/").pop())}" data-download-file="${escapeHtml(f.url)}">Download</a>
            <button class="qs-copy-btn" type="button" data-copy-target="${codeId}" data-copy-step="${escapeHtml(stepNum)}" data-copy-block="${escapeHtml(f.path)}">Copy</button>
          </div>
        </div>
        <pre><code id="${codeId}"></code></pre>
      `;
      const codeEl = wrap.querySelector("code");
      if (codeEl) codeEl.textContent = f.content;
      const dlLink = wrap.querySelector(".qs-dl-link");
      if (dlLink) {
        dlLink.addEventListener("click", (ev) => {
          try {
            ev.preventDefault();
            const blob = new Blob([f.content], { type: "text/plain;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = f.path.split("/").pop() || "file.txt";
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          } catch (_) {
            // Fall back to direct link navigation if Blob URL creation fails.
          }
        });
      }
      container.appendChild(wrap);
    });
  }

  function activeSteps() {
    if (state.start === "agent") return AGENT_STEPS;
    if (state.path === "docker") return CORE_STEPS.concat(DOCKER_STEPS);
    if (state.path === "hosted") return CORE_STEPS.concat(HOSTED_STEPS);
    return CORE_STEPS;
  }

  function renderProgress() {
    const steps = activeSteps();
    const total = steps.length;
    const doneCount = steps.filter((s) => state.done.has(s.id)).length;
    const pct = total > 0 ? Math.round((doneCount / total) * 100) : 0;

    const sideProg = document.getElementById("qs-sidebar-progress");
    const sideSub = document.getElementById("qs-sidebar-sub");
    const mobCount = document.getElementById("qs-mobile-count");
    const mobFill = document.getElementById("qs-mobile-fill");
    const mobJump = document.getElementById("qs-mobile-jump");

    if (sideProg) sideProg.textContent = `${doneCount} / ${total}`;
    if (sideSub) {
      if (state.start === "agent") {
        sideSub.textContent = "AI agent route";
      } else if (!state.path) {
        sideSub.textContent = `${doneCount} / 5 — then choose Docker or Solid Hosted`;
      } else if (state.path === "docker") {
        sideSub.textContent = "Hands-on + Docker";
      } else {
        sideSub.textContent = "Hands-on + Solid Hosted";
      }
    }
    if (mobCount) {
      mobCount.textContent =
        state.start !== "agent" && !state.path
          ? `${doneCount} / 5 core done`
          : `${doneCount} / ${total} done`;
    }
    if (mobFill) mobFill.style.width = `${pct}%`;
    if (mobJump && steps.length) {
      mobJump.setAttribute("href", `#${steps[steps.length - 1].anchor}`);
    }

    // Sidebar list
    const list = document.getElementById("qs-progress-list");
    if (list) {
      list.innerHTML = "";
      steps.forEach((s) => {
        const isDone = state.done.has(s.id);
        const li = document.createElement("li");
        li.className = `qs-progress-item${isDone ? " is-done" : ""}`;
        li.setAttribute("data-nav-step", s.id);
        li.innerHTML = `
          <input class="qs-step-check" type="checkbox" data-step-checkbox="${escapeHtml(s.id)}" aria-label="Mark ${escapeHtml(s.label)} done" ${isDone ? "checked" : ""} />
          <a href="#${escapeHtml(s.anchor)}">${escapeHtml(s.label)}</a>
        `;
        list.appendChild(li);
      });
    }

    // Sync step cards & toggle buttons
    document.querySelectorAll("[data-step-id]").forEach((card) => {
      const id = card.getAttribute("data-step-id");
      const isDone = state.done.has(id);
      card.classList.toggle("is-done", isDone);
      const btn = card.querySelector("[data-step-toggle]");
      if (btn) {
        btn.setAttribute("aria-pressed", String(isDone));
        btn.textContent = isDone ? "Done" : "Mark done";
      }
    });
  }

  function setStepDone(stepId, done) {
    if (!stepId) return;
    if (done) {
      state.done.add(stepId);
      capture("quickstart_step_done", {
        step: stepId,
        lang: state.lang,
        start: state.start || "both",
        path: state.path || "none",
      });
    } else {
      state.done.delete(stepId);
    }
    saveDone();
    renderProgress();
  }

  function renderVisibility() {
    const startAgentCard = document.getElementById("qs-start-agent");
    const startHandsCard = document.getElementById("qs-start-hands-on");
    const routeBanner = document.getElementById("qs-route-banner");
    const routeBannerText = document.getElementById("qs-route-banner-text");
    const routeSwitchBtn = document.getElementById("qs-route-switch");

    const agentFlow = document.getElementById("qs-agent-flow");
    const handsFlow = document.getElementById("qs-hands-on-flow");
    const dockerBranch = document.getElementById("qs-branch-docker");
    const hostedBranch = document.getElementById("qs-branch-hosted");
    const forkDocker = document.getElementById("qs-fork-docker");
    const forkHosted = document.getElementById("qs-fork-hosted");

    if (startAgentCard) startAgentCard.classList.toggle("is-selected", state.start === "agent");
    if (startHandsCard) startHandsCard.classList.toggle("is-selected", state.start === "hands-on");

    if (state.start === "agent") {
      if (agentFlow) agentFlow.classList.remove("qs-hidden");
      if (handsFlow) handsFlow.classList.add("qs-hidden");
      if (routeBanner) routeBanner.classList.remove("qs-hidden");
      if (routeBannerText) routeBannerText.textContent = "Showing the AI agent prompt checklist (2 steps).";
      if (routeSwitchBtn) routeSwitchBtn.textContent = "Switch to hands-on guide";
    } else if (state.start === "hands-on") {
      if (agentFlow) agentFlow.classList.add("qs-hidden");
      if (handsFlow) handsFlow.classList.remove("qs-hidden");
      if (routeBanner) routeBanner.classList.remove("qs-hidden");
      if (routeBannerText) routeBannerText.textContent = "Showing the hands-on step-by-step guide.";
      if (routeSwitchBtn) routeSwitchBtn.textContent = "Switch to AI agent prompt";
    } else {
      // Initial load: both choice cards visible; hands-on steps ready below so readers can read straight through
      if (agentFlow) agentFlow.classList.add("qs-hidden");
      if (handsFlow) handsFlow.classList.remove("qs-hidden");
      if (routeBanner) routeBanner.classList.add("qs-hidden");
    }

    if (dockerBranch) dockerBranch.classList.toggle("qs-hidden", state.path !== "docker");
    if (hostedBranch) hostedBranch.classList.toggle("qs-hidden", state.path !== "hosted");
    if (forkDocker) {
      forkDocker.classList.toggle("is-selected", state.path === "docker");
      forkDocker.setAttribute("aria-pressed", String(state.path === "docker"));
    }
    if (forkHosted) {
      forkHosted.classList.toggle("is-selected", state.path === "hosted");
      forkHosted.setAttribute("aria-pressed", String(state.path === "hosted"));
    }

    // Sync ending toggle buttons inside Agent panel
    const activeEnding = state.path || state.agentEnding || "hosted";
    document.querySelectorAll("[data-agent-ending]").forEach((btn) => {
      const isAct = btn.getAttribute("data-agent-ending") === activeEnding;
      btn.classList.toggle("is-active", isAct);
      btn.setAttribute("aria-pressed", String(isAct));
    });

    // Adapt Agent Step 2 ("See the result") copy to Docker vs Solid Hosted
    const agentResHosted = document.getElementById("qs-agent-result-hosted");
    const agentResDocker = document.getElementById("qs-agent-result-docker");
    if (agentResHosted) agentResHosted.classList.toggle("qs-hidden", activeEnding === "docker");
    if (agentResDocker) agentResDocker.classList.toggle("qs-hidden", activeEnding !== "docker");

    // Adapt Closing sections to active path
    const closingDockerNote = document.getElementById("qs-closing-docker");
    const closingHostedNote = document.getElementById("qs-closing-hosted");
    const effective = state.start === "agent" ? activeEnding : state.path;
    if (closingDockerNote) closingDockerNote.classList.toggle("qs-hidden", effective === "hosted");
    if (closingHostedNote) closingHostedNote.classList.toggle("qs-hidden", effective === "docker");
  }

  function renderPlatform(key) {
    const spec = PLATFORM_INSTALL[key] || PLATFORM_INSTALL["darwin-arm64"];
    state.platform = key;
    document.querySelectorAll("[data-platform-tab]").forEach((tab) => {
      const active = tab.getAttribute("data-platform-tab") === key;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", String(active));
    });
    const lbl = document.getElementById("qs-install-label");
    const code = document.getElementById("qs-install-code");
    const exp = document.getElementById("qs-install-expected");
    if (lbl) lbl.textContent = spec.label;
    if (code) code.textContent = spec.cmd;
    if (exp) exp.textContent = spec.expected;
  }

  function renderDeployTab(key) {
    state.deployTab = key;
    document.querySelectorAll("[data-deploy-tab]").forEach((tab) => {
      const active = tab.getAttribute("data-deploy-tab") === key;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll("[data-deploy-panel]").forEach((panel) => {
      panel.classList.toggle("qs-hidden", panel.getAttribute("data-deploy-panel") !== key);
    });
  }

  function renderLanguage(entry) {
    if (!entry) return;
    const select = document.getElementById("qs-lang-select");
    if (select && select.value !== entry.slug) select.value = entry.slug;

    const flagEl = document.getElementById("qs-lang-flag");
    const specLink = document.getElementById("qs-lang-spec-link");
    const forkLang = document.getElementById("qs-fork-lang-badge");
    const nextSpecLink = document.getElementById("qs-next-spec-link");
    const nextSpecTitle = document.getElementById("qs-next-spec-title");
    const wrapperBox = document.getElementById("qs-wrapper-callout");

    if (flagEl) flagEl.textContent = entry.flag;
    if (specLink) {
      specLink.setAttribute("href", `/langs/${entry.slug}/`);
      specLink.textContent = `${entry.name} specification →`;
    }
    if (forkLang) {
      forkLang.textContent = `Selected: ${entry.selector_label || entry.name} (${entry.flag})`;
    }
    if (nextSpecLink) nextSpecLink.setAttribute("href", `/langs/${entry.slug}/`);
    if (nextSpecTitle) nextSpecTitle.textContent = `${entry.name} language guide`;

    if (wrapperBox) {
      if (entry.http_mode === "wrapper" && entry.exemption_reason) {
        wrapperBox.classList.remove("qs-hidden");
        wrapperBox.innerHTML = `<strong>HTTP via wrapper (${escapeHtml(entry.name)}):</strong> ${escapeHtml(entry.exemption_reason)}`;
      } else {
        wrapperBox.classList.add("qs-hidden");
        wrapperBox.textContent = "";
      }
    }

    // Update AI agent prompt (initial panel + agent checklist)
    const activeEnding = state.path || state.agentEnding || "hosted";
    const promptText = buildAgentPrompt(entry, activeEnding);
    const promptEl = document.getElementById("qs-agent-prompt-text");
    const agentStepPromptEl = document.getElementById("qs-agent-step-prompt-text");
    if (promptEl) promptEl.textContent = promptText;
    if (agentStepPromptEl) agentStepPromptEl.textContent = promptText;

    // Step 2: Create project (download archive + files + spec link)
    const dlCmd = document.getElementById("qs-create-cmd");
    const zipBtn = document.getElementById("qs-zip-download");
    const step2Spec = document.getElementById("qs-step2-spec-link");
    const step2Desc = document.getElementById("qs-step2-desc");
    if (dlCmd) {
      dlCmd.textContent = `mkdir -p solid-quickstart-${entry.slug} && cd solid-quickstart-${entry.slug}
curl -fsSLO https://solid.grexie.com${entry.zip_url}
unzip -o ${entry.slug}.zip && rm ${entry.slug}.zip
ls -la`;
    }
    if (zipBtn) {
      zipBtn.setAttribute("href", entry.zip_url);
      zipBtn.setAttribute("download", `${entry.slug}.zip`);
      zipBtn.setAttribute("data-download-file", entry.zip_url);
      zipBtn.textContent = `Download ${entry.slug}.zip`;
    }
    if (step2Spec) {
      step2Spec.setAttribute("href", `/langs/${entry.slug}/`);
      step2Spec.textContent = `${entry.name} specification`;
    }
    if (step2Desc) {
      step2Desc.textContent = entry.description;
    }
    renderFileBlocks(document.getElementById("qs-source-files"), entry.files || [], "2", "qs-src");

    // Step 3: Build app
    const buildCmdEl = document.getElementById("qs-build-cmd");
    const buildExpEl = document.getElementById("qs-build-expected");
    if (buildCmdEl) {
      buildCmdEl.textContent = `${entry.build_cmd}
solid inspect app.solid`;
    }
    if (buildExpEl) {
      const targetNote =
        entry.slug === "pages" || entry.kind === "site" || entry.kind === "site-generator"
          ? "Grexie Pages HTTP server component"
          : "wasi:http/incoming-handler@0.2.0";
      buildExpEl.textContent = `Built app.solid (entry=${targetNote})`;
    }

    // Step 4: Run locally
    const watchHint = document.getElementById("qs-watch-note");
    if (watchHint) {
      watchHint.innerHTML =
        entry.http_mode === "wrapper"
          ? `Tip: this ${escapeHtml(entry.name)} example links your ${escapeHtml(entry.name)} module into a TypeScript HTTP wrapper, so run the compiled <code>app.solid</code> directly.`
          : `Tip: during local development you can also use <code>solid run ${escapeHtml(entry.flag)} .</code> for quick iteration, though running <code>app.solid</code> verifies the exact artefact you will package or deploy.`;
    }

    // Step 5 & Step 9: Expected curl output
    const expectedCurl = `HTTP/1.1 200 OK
content-type: ${entry.expected_content_type}

${entry.expected_body.trimEnd()}`;
    const curlExp = document.getElementById("qs-curl-expected");
    const dockerCurlExp = document.getElementById("qs-docker-curl-expected");
    const hostedCurlExp = document.getElementById("qs-hosted-curl-expected");
    if (curlExp) curlExp.textContent = expectedCurl;
    if (dockerCurlExp) dockerCurlExp.textContent = expectedCurl;
    if (hostedCurlExp) hostedCurlExp.textContent = `HTTP/2 200
content-type: ${entry.expected_content_type}

${entry.expected_body.trimEnd()}`;

    // Docker Step 6: AOT precompile + signing
    const aotCmdEl = document.getElementById("qs-docker-aot-cmd");
    if (aotCmdEl) {
      aotCmdEl.textContent = `# 1. Generate an Ed25519 signing keypair directly into a mode-0600 file (private seed is never printed; ignored by .gitignore & .dockerignore)
solid keygen --out .solid-signing.key

# 2. Precompile ahead of time (.cwasm embedded) and sign a self-booting executable locally
${entry.precompile_cmd}
solid inspect app.solid
solid pkg app.solid -o dist/solid-app --sign-key-file .solid-signing.key`;
    }

    // Docker Step 7: Docker build commands & downloadable Dockerfile/.dockerignore
    const dockerBuildCmd = document.getElementById("qs-docker-build-cmd");
    if (dockerBuildCmd) {
      dockerBuildCmd.textContent = `# Single-platform local image (no registry account needed; signs via BuildKit secret):
DOCKER_BUILDKIT=1 docker build \\
  --secret id=solid_signing_key,src=.solid-signing.key \\
  -t solid-quickstart-${entry.slug}:local .

# Multi-architecture build for both Linux arm64 and Linux x86_64 (push requires a registry):
docker buildx build \\
  --platform linux/arm64,linux/amd64 \\
  --secret id=solid_signing_key,src=.solid-signing.key \\
  -t ghcr.io/YOUR-ORG/solid-quickstart-${entry.slug}:0.1 --push .`;
    }

    const dockerFiles = entry.docker_files || [];
    const buildFiles = dockerFiles.filter((f) => f.path === "Dockerfile" || f.path === ".dockerignore");
    const composeFiles = dockerFiles.filter((f) => f.path === "docker-compose.yml" || f.path === ".env.example");
    const caddyFiles = dockerFiles.filter((f) => f.path === "Caddyfile");
    renderFileBlocks(document.getElementById("qs-docker-build-files"), buildFiles, "7", "qs-dkb");
    renderFileBlocks(document.getElementById("qs-docker-compose-files"), composeFiles, "8", "qs-dkc");
    renderFileBlocks(document.getElementById("qs-docker-caddy-files"), caddyFiles, "8", "qs-dkh");

    // Step 8 volume note (Grexie Pages uses /content)
    const volNote = document.getElementById("qs-docker-volume-note");
    if (volNote) {
      volNote.innerHTML =
        entry.slug === "pages"
          ? "Writable storage: the named volume <code>app_data</code> mounts at <code>/content</code> via <code>SOLID_MOUNT=/data:/content</code> as Grexie Pages' writable content overlay. Container storage outside the volume is ephemeral; running <code>docker compose down -v</code> deletes the volume."
          : "Writable storage: the named volume <code>app_data</code> mounts at <code>/data</code> via <code>SOLID_MOUNT=/data:/data</code> while the container root filesystem stays read-only. Data outside the volume is ephemeral; running <code>docker compose down -v</code> deletes the volume.";
    }

    // Hosted Step 7: MCP deploy prompt
    const mcpPrompt = document.getElementById("qs-hosted-mcp-prompt");
    if (mcpPrompt) mcpPrompt.textContent = buildMcpDeployPrompt(entry);
  }

  function populateSelector(entries, filterText) {
    const select = document.getElementById("qs-lang-select");
    if (!select) return;
    const q = (filterText || "").trim().toLowerCase();
    const filtered = q
      ? entries.filter(
          (e) =>
            e.name.toLowerCase().includes(q) ||
            e.slug.toLowerCase().includes(q) ||
            e.flag.toLowerCase().includes(q) ||
            (e.selector_label || "").toLowerCase().includes(q)
        )
      : entries;

    select.innerHTML = "";
    const langGroup = document.createElement("optgroup");
    langGroup.label = "22 Languages";
    const siteGroup = document.createElement("optgroup");
    siteGroup.label = "Site Generator";

    filtered.forEach((e) => {
      const opt = document.createElement("option");
      opt.value = e.slug;
      opt.textContent = e.selector_label || e.name;
      if (e.slug === "pages" || e.kind === "site" || e.kind === "site-generator") {
        siteGroup.appendChild(opt);
      } else {
        langGroup.appendChild(opt);
      }
    });

    if (langGroup.children.length) select.appendChild(langGroup);
    if (siteGroup.children.length) select.appendChild(siteGroup);

    if (filtered.some((e) => e.slug === state.lang)) {
      select.value = state.lang;
    } else if (filtered.length) {
      select.value = filtered[0].slug;
    }
  }

  function selectLanguage(slug, isUserAction) {
    const entry = entriesBySlug.get(slug);
    if (!entry) return;
    const prev = state.lang;
    state.lang = slug;
    safeSet(window.localStorage, STORAGE_LANG, slug);
    syncUrl();

    if (isUserAction && prev !== slug) {
      let hadLangProgress = false;
      LANG_DEPENDENT_STEPS.forEach((id) => {
        if (state.done.delete(id)) hadLangProgress = true;
      });
      if (hadLangProgress) {
        saveDone();
        const notice = document.getElementById("qs-lang-notice");
        if (notice) {
          notice.textContent = `Switched to ${entry.name}. Kept CLI installation complete and reset language-specific steps.`;
          notice.classList.remove("qs-hidden");
        }
      }
      capture("quickstart_lang_change", { lang: slug, prev_lang: prev });
    }

    renderLanguage(entry);
    renderProgress();
  }

  function selectStart(startVal, scrollTarget) {
    if (startVal !== "agent" && startVal !== "hands-on" && startVal !== "") return;
    state.start = startVal;
    safeSet(window.localStorage, STORAGE_START, startVal);
    syncUrl();
    renderVisibility();
    renderProgress();
    capture("quickstart_route_change", { start: startVal || "both", lang: state.lang });
    if (scrollTarget) {
      const el = document.getElementById(scrollTarget);
      if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function selectPath(pathVal, isUserAction) {
    if (pathVal !== "docker" && pathVal !== "hosted" && pathVal !== "") return;
    state.path = pathVal;
    if (pathVal) state.agentEnding = pathVal;
    safeSet(window.localStorage, STORAGE_PATH, pathVal);
    syncUrl();
    renderVisibility();
    const entry = entriesBySlug.get(state.lang);
    if (entry) renderLanguage(entry);
    renderProgress();
    if (isUserAction) {
      capture("quickstart_path_change", { path: pathVal, lang: state.lang });
    }
  }

  // Delegated click handler for copy buttons, done toggles, checkboxes, downloads
  document.addEventListener("click", async (ev) => {
    const copyBtn = ev.target.closest("[data-copy-target]");
    if (copyBtn) {
      const targetId = copyBtn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      const text = el.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        const orig = copyBtn.getAttribute("data-orig-label") || copyBtn.textContent;
        copyBtn.setAttribute("data-orig-label", orig);
        copyBtn.textContent = "Copied";
        copyBtn.classList.add("is-copied");
        setTimeout(() => {
          copyBtn.textContent = orig;
          copyBtn.classList.remove("is-copied");
        }, 1600);
      } catch (_) {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
        }
      }
      capture("quickstart_step_copy", {
        lang: state.lang,
        path: state.path || "none",
        step: copyBtn.getAttribute("data-copy-step") || "0",
        block: copyBtn.getAttribute("data-copy-block") || "code",
      });
      return;
    }

    const doneToggle = ev.target.closest("[data-step-toggle]");
    if (doneToggle) {
      const stepId = doneToggle.getAttribute("data-step-toggle");
      setStepDone(stepId, !state.done.has(stepId));
      return;
    }

    const dlLink = ev.target.closest("[data-download-file]");
    if (dlLink) {
      capture("quickstart_download", {
        lang: state.lang,
        file: dlLink.getAttribute("data-download-file"),
      });
      return;
    }

    const platTab = ev.target.closest("[data-platform-tab]");
    if (platTab) {
      renderPlatform(platTab.getAttribute("data-platform-tab"));
      return;
    }

    const depTab = ev.target.closest("[data-deploy-tab]");
    if (depTab) {
      renderDeployTab(depTab.getAttribute("data-deploy-tab"));
      return;
    }

    const endBtn = ev.target.closest("[data-agent-ending]");
    if (endBtn) {
      const val = endBtn.getAttribute("data-agent-ending");
      selectPath(val, true);
      return;
    }
  });

  document.addEventListener("change", (ev) => {
    const box = ev.target.closest("[data-step-checkbox]");
    if (box) {
      setStepDone(box.getAttribute("data-step-checkbox"), Boolean(box.checked));
    }
  });

  function wireStaticControls() {
    const select = document.getElementById("qs-lang-select");
    const filter = document.getElementById("qs-lang-filter");
    if (select) {
      select.addEventListener("change", () => selectLanguage(select.value, true));
    }
    if (filter) {
      filter.addEventListener("input", () => {
        if (!manifest) return;
        populateSelector(manifest.entries, filter.value);
        if (select && select.value && select.value !== state.lang) {
          selectLanguage(select.value, true);
        }
      });
    }

    const startAgentBtn = document.getElementById("qs-btn-start-agent");
    if (startAgentBtn) {
      startAgentBtn.addEventListener("click", () => selectStart("agent", "qs-agent-flow"));
    }

    const startHandsBtn = document.getElementById("qs-btn-start-hands-on");
    if (startHandsBtn) {
      startHandsBtn.addEventListener("click", () => selectStart("hands-on", "step-1"));
    }

    const switchBtn = document.getElementById("qs-route-switch");
    if (switchBtn) {
      switchBtn.addEventListener("click", () => {
        selectStart(state.start === "agent" ? "hands-on" : "agent");
      });
    }

    const forkDocker = document.getElementById("qs-fork-docker");
    if (forkDocker) {
      forkDocker.addEventListener("click", () => {
        selectPath("docker", true);
        const target = document.getElementById("step-docker-6");
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }

    const forkHosted = document.getElementById("qs-fork-hosted");
    if (forkHosted) {
      forkHosted.addEventListener("click", () => {
        selectPath("hosted", true);
        const target = document.getElementById("step-hosted-6");
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }

    const resetBtn = document.getElementById("qs-reset-progress");
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        state.done.clear();
        saveDone();
        renderProgress();
        document.querySelectorAll(".qs-complete-note").forEach((n) => n.classList.add("qs-hidden"));
      });
    }

    // URL validator helpers (local-only, never sent to analytics)
    function wireUrlVerifier(inputId, openBtnId, errorId, doneBtnId, noteId, stepId, doneMessage) {
      const inp = document.getElementById(inputId);
      const openBtn = document.getElementById(openBtnId);
      const errEl = document.getElementById(errorId);
      const doneBtn = document.getElementById(doneBtnId);
      const noteEl = document.getElementById(noteId);

      function validateUrl() {
        const raw = (inp && inp.value ? inp.value : "").trim();
        if (!raw) {
          if (errEl) errEl.textContent = "Enter your app URL (for example https://my-app.grexie.dev).";
          return null;
        }
        try {
          const parsed = new URL(raw.startsWith("http") ? raw : `https://${raw}`);
          if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
            if (errEl) errEl.textContent = "Only http:// or https:// URLs are supported.";
            return null;
          }
          if (errEl) errEl.textContent = "";
          return parsed.toString();
        } catch (_) {
          if (errEl) errEl.textContent = "Please enter a valid URL.";
          return null;
        }
      }

      if (openBtn) {
        openBtn.addEventListener("click", (e) => {
          e.preventDefault();
          const dest = validateUrl();
          if (dest) window.open(dest, "_blank", "noopener,noreferrer");
        });
      }

      if (doneBtn) {
        doneBtn.addEventListener("click", () => {
          setStepDone(stepId, true);
          if (noteEl) {
            noteEl.textContent = doneMessage;
            noteEl.classList.remove("qs-hidden");
          }
          capture("quickstart_complete", {
            lang: state.lang,
            start: state.start || "hands-on",
            path: state.path || state.agentEnding || "hosted",
          });
        });
      }
    }

    wireUrlVerifier(
      "qs-hosted-url-input",
      "qs-hosted-open-app",
      "qs-hosted-url-err",
      "qs-hosted-complete-btn",
      "qs-hosted-complete-note",
      "hosted-result",
      "You're done. Your app is live on Solid Hosted."
    );
    wireUrlVerifier(
      "qs-agent-url-input",
      "qs-agent-open-app",
      "qs-agent-url-err",
      "qs-agent-complete-btn",
      "qs-agent-complete-note",
      "agent-result",
      "You're done. Your app is live."
    );

    const dockerDoneBtn = document.getElementById("qs-docker-complete-btn");
    const dockerDoneNote = document.getElementById("qs-docker-complete-note");
    if (dockerDoneBtn) {
      dockerDoneBtn.addEventListener("click", () => {
        setStepDone("docker-result", true);
        if (dockerDoneNote) {
          dockerDoneNote.textContent = "You're done. Your Docker container is running and serving HTTP.";
          dockerDoneNote.classList.remove("qs-hidden");
        }
        capture("quickstart_complete", {
          lang: state.lang,
          start: "hands-on",
          path: "docker",
        });
      });
    }
  }

  async function init() {
    const utms = getUtms();
    applyUtmsToInternalLinks(utms);
    loadDone();
    wireStaticControls();
    renderPlatform(state.platform);
    renderDeployTab("console");

    // Fetch canonical manifest generated from registry/languages.json
    try {
      const resp = await fetch(DATA_URL, { credentials: "same-origin" });
      if (resp.ok) {
        manifest = await resp.json();
        manifest.entries.forEach((e) => entriesBySlug.set(e.slug, e));
        populateSelector(manifest.entries, "");
      }
    } catch (_) {}

    // Resolve URL -> localStorage -> defaults precedence
    const params = new URLSearchParams(window.location.search || "");
    const urlLang = (params.get("lang") || "").trim().toLowerCase();
    const savedLang = (safeGet(window.localStorage, STORAGE_LANG) || "").trim().toLowerCase();
    const resolvedLang = entriesBySlug.has(urlLang)
      ? urlLang
      : entriesBySlug.has(savedLang)
        ? savedLang
        : "typescript";

    const urlStart = (params.get("start") || "").trim().toLowerCase();
    const savedStart = (safeGet(window.localStorage, STORAGE_START) || "").trim().toLowerCase();
    const resolvedStart =
      urlStart === "agent" || urlStart === "hands-on"
        ? urlStart
        : savedStart === "agent" || savedStart === "hands-on"
          ? savedStart
          : "";

    const urlPath = (params.get("path") || "").trim().toLowerCase();
    const savedPath = (safeGet(window.localStorage, STORAGE_PATH) || "").trim().toLowerCase();
    const resolvedPath =
      urlPath === "docker" || urlPath === "hosted"
        ? urlPath
        : savedPath === "docker" || savedPath === "hosted"
          ? savedPath
          : "";

    state.lang = resolvedLang;
    state.start = resolvedStart;
    state.path = resolvedPath;
    if (resolvedPath) state.agentEnding = resolvedPath;

    if (entriesBySlug.has(state.lang)) {
      renderLanguage(entriesBySlug.get(state.lang));
    }
    renderVisibility();
    renderProgress();
    syncUrl();

    capture("quickstart_view", {
      lang: state.lang,
      start: state.start || "both",
      path: state.path || "none",
      ...utms,
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
