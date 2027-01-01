/* Solid Interactive Language Docs Runner
   - Lazy-loads per-language browser Wasm compilers from /compilers/solid-<lang>.wasm
     so experimenting with Ruby never downloads the TypeScript or C++ compiler frontend.
   - Executes compiled core Wasm modules right inside the browser via a zero-dependency
     WASI Preview 2 stdout/stderr/exit/env shim.
   - Also supports executing against Solid's metered backend sandbox (/api/playground/compile).
*/
(function () {
  "use strict";

  const compilerCache = new Map(); // lang -> Promise<{ instance, bytes }>
  let latestVersionPromise = null;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  /**
   * Resolves the current immutable release version from /downloads/latest.json once per page.
   */
  function resolveLatestVersion() {
    if (!latestVersionPromise) {
      latestVersionPromise = (async () => {
        try {
          const resp = await fetch("/downloads/latest.json");
          if (!resp.ok) return null;
          const data = await resp.json();
          if (data && typeof data.version === "string" && /^\d+\.\d+\.\d+/.test(data.version)) {
            return data.version;
          }
        } catch (_) {}
        return null;
      })();
    }
    return latestVersionPromise;
  }

  /**
   * Lazy-loads ONLY the requested language's immutable versioned Solid compiler Wasm module.
   */
  function loadCompiler(lang) {
    if (compilerCache.has(lang)) {
      return compilerCache.get(lang);
    }
    const promise = (async () => {
      const ver = await resolveLatestVersion();
      const url = ver
        ? `/downloads/solid-compiler-${encodeURIComponent(lang)}-${encodeURIComponent(ver)}.wasm`
        : `/compilers/solid-${encodeURIComponent(lang)}.wasm`;
      const resp = await fetch(url);
      if (!resp.ok) {
        throw new Error(`Failed to fetch lazy compiler ${url} (HTTP ${resp.status})`);
      }
      const bytes = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return { instance, size: bytes.byteLength, url };
    })();
    promise.catch(() => compilerCache.delete(lang));
    compilerCache.set(lang, promise);
    return promise;
  }

  /**
   * Compiles source code in `lang` into a core Wasm binary using the lazy-loaded browser compiler.
   */
  async function compileInBrowser(lang, source) {
    const t0 = performance.now();
    const loaded = await loadCompiler(lang);
    const tLoad = performance.now();

    const exp = loaded.instance.exports;
    const langBytes = encoder.encode(lang);
    const srcBytes = encoder.encode(source);

    const langPtr = exp.alloc(langBytes.length);
    const srcPtr = exp.alloc(srcBytes.length);
    try {
      new Uint8Array(exp.memory.buffer, langPtr, langBytes.length).set(langBytes);
      new Uint8Array(exp.memory.buffer, srcPtr, srcBytes.length).set(srcBytes);

      const status = exp.compile(langPtr, langBytes.length, srcPtr, srcBytes.length);
      const rPtr = exp.result_ptr();
      const rLen = exp.result_len();
      const outCopy = new Uint8Array(rLen);
      if (rLen > 0) {
        outCopy.set(new Uint8Array(exp.memory.buffer, rPtr, rLen));
      }
      const tEnd = performance.now();

      if (status !== 0) {
        return {
          ok: false,
          error: decoder.decode(outCopy),
          compileMs: tEnd - tLoad,
          loadMs: tLoad - t0,
          compilerSize: loaded.size,
        };
      }
      return {
        ok: true,
        wasmBytes: outCopy,
        compileMs: tEnd - tLoad,
        loadMs: tLoad - t0,
        compilerSize: loaded.size,
      };
    } finally {
      exp.dealloc(langPtr, langBytes.length);
      exp.dealloc(srcPtr, srcBytes.length);
    }
  }

  /**
   * Runs a Solid-compiled core Wasm module in-browser with a lightweight WASI Preview 2 shim.
   */
  async function runCompiledWasmInBrowser(wasmBytes) {
    let stdout = "";
    let stderr = "";
    let exitCode = 0;
    let instanceMemory = null;

    class WasiExit extends Error {
      constructor(code) {
        super(`exit(${code})`);
        this.code = code;
      }
    }

    const imports = {
      "wasi:cli/stdout@0.2.0": {
        "get-stdout": () => 1,
      },
      "wasi:cli/stderr@0.2.0": {
        "get-stderr": () => 2,
      },
      "wasi:io/streams@0.2.0": {
        "[method]output-stream.blocking-write-and-flush": (handle, ptr, len, retPtr) => {
          if (instanceMemory && len > 0) {
            const chunk = new Uint8Array(instanceMemory.buffer, ptr, len);
            const text = decoder.decode(chunk);
            if (handle === 2) stderr += text;
            else stdout += text;
          }
          if (instanceMemory && retPtr) {
            // result<_, stream-error>: 0 = Ok
            new DataView(instanceMemory.buffer).setUint8(retPtr, 0);
          }
        },
        "[resource-drop]output-stream": (_handle) => {},
      },
      "wasi:cli/exit@0.2.0": {
        exit: (status) => {
          exitCode = status === 0 ? 0 : 1;
          throw new WasiExit(exitCode);
        },
      },
      "wasi:cli/environment@0.2.0": {
        "get-arguments": (retPtr) => {
          if (instanceMemory) {
            const dv = new DataView(instanceMemory.buffer);
            dv.setUint32(retPtr, 0, true);
            dv.setUint32(retPtr + 4, 0, true);
          }
        },
        "get-environment": (retPtr) => {
          if (instanceMemory) {
            const dv = new DataView(instanceMemory.buffer);
            dv.setUint32(retPtr, 0, true);
            dv.setUint32(retPtr + 4, 0, true);
          }
        },
      },
    };

    const t0 = performance.now();
    const { instance } = await WebAssembly.instantiate(wasmBytes, imports);
    instanceMemory = instance.exports.memory;
    const runFn = instance.exports["wasi:cli/run@0.2.0#run"];
    if (typeof runFn !== "function") {
      throw new Error("Compiled Wasm module does not export wasi:cli/run@0.2.0#run");
    }
    try {
      const res = runFn();
      if (typeof res === "number" && res !== 0) {
        exitCode = res;
      }
    } catch (e) {
      if (!(e instanceof WasiExit)) {
        throw e;
      }
    }
    const runMs = performance.now() - t0;
    return { stdout, stderr, exitCode, runMs };
  }

  function renderOutput(card, state) {
    const outWrap = card.querySelector(".runnable-output");
    const metaEl = card.querySelector(".runnable-meta");
    const consoleEl = card.querySelector(".runnable-console");
    outWrap.hidden = false;

    const pillClass = state.ok ? "ok" : "err";
    const metaParts = [
      `<span class="runnable-pill ${pillClass}">${escapeHtml(state.badge)}</span>`,
    ];
    for (const item of state.metrics || []) {
      metaParts.push(`<span>${escapeHtml(item)}</span>`);
    }
    metaEl.innerHTML = metaParts.join("");

    consoleEl.className = "runnable-console" + (state.ok ? "" : " is-err");
    consoleEl.textContent = state.text || "(completed with empty stdout)";
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function autoSizeTextarea(ta) {
    const lines = ta.value.split("\n").length;
    ta.style.height = Math.max(130, Math.min(540, lines * 22 + 34)) + "px";
  }

  function initRunnableCards() {
    document.querySelectorAll(".runnable-card").forEach((card) => {
      const lang = card.getAttribute("data-lang");
      const editor = card.querySelector(".runnable-editor");
      const initialCode = editor.value;
      autoSizeTextarea(editor);
      editor.addEventListener("input", () => autoSizeTextarea(editor));

      const btnWasm = card.querySelector(".btn-run-wasm");
      const btnSandbox = card.querySelector(".btn-run-sandbox");
      const btnReset = card.querySelector(".btn-reset");
      const btnCopy = card.querySelector(".btn-copy");

      if (btnReset) {
        btnReset.addEventListener("click", () => {
          editor.value = initialCode;
          autoSizeTextarea(editor);
        });
      }

      if (btnCopy) {
        btnCopy.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(editor.value);
            const prev = btnCopy.textContent;
            btnCopy.textContent = "Copied";
            setTimeout(() => (btnCopy.textContent = prev), 1200);
          } catch (_) {}
        });
      }

      if (btnWasm) {
        btnWasm.addEventListener("click", async () => {
          const prevText = btnWasm.textContent;
          btnWasm.disabled = true;
          btnWasm.textContent = compilerCache.has(lang)
            ? "Compiling…"
            : `Loading solid-${lang}.wasm…`;
          try {
            const compiled = await compileInBrowser(lang, editor.value);
            if (!compiled.ok) {
              renderOutput(card, {
                ok: false,
                badge: "CompileError (Browser Wasm)",
                metrics: [
                  `compiler: solid-${lang}.wasm (${formatBytes(compiled.compilerSize)})`,
                  `compile: ${compiled.compileMs.toFixed(1)} ms`,
                ],
                text: compiled.error,
              });
              return;
            }
            const exec = await runCompiledWasmInBrowser(compiled.wasmBytes);
            const combined = [exec.stdout, exec.stderr ? `[stderr]\n${exec.stderr}` : ""]
              .filter(Boolean)
              .join("\n");
            renderOutput(card, {
              ok: exec.exitCode === 0,
              badge: exec.exitCode === 0 ? "Completed · Browser Wasm" : `Exit ${exec.exitCode}`,
              metrics: [
                `compiler: solid-${lang}.wasm (${formatBytes(compiled.compilerSize)})`,
                `output: ${formatBytes(compiled.wasmBytes.byteLength)}`,
                `compile: ${compiled.compileMs.toFixed(1)} ms`,
                `run: ${exec.runMs.toFixed(2)} ms`,
              ],
              text: combined || "(completed with empty stdout)",
            });
          } catch (err) {
            renderOutput(card, {
              ok: false,
              badge: "Runtime Error",
              metrics: [],
              text: String(err && err.message ? err.message : err),
            });
          } finally {
            btnWasm.disabled = false;
            btnWasm.textContent = prevText;
          }
        });
      }

      if (btnSandbox) {
        btnSandbox.addEventListener("click", async () => {
          const prevText = btnSandbox.textContent;
          btnSandbox.disabled = true;
          btnSandbox.textContent = "Running in Sandbox…";
          try {
            const resp = await fetch("/api/playground/compile", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ language: lang, code: editor.value }),
            });
            const rawText = await resp.text();
            let data = {};
            try {
              data = JSON.parse(rawText);
            } catch (_) {
              data = { error: `Unexpected non-JSON response (HTTP ${resp.status})` };
            }
            if (!resp.ok) {
              renderOutput(card, {
                ok: false,
                badge: `HTTP ${resp.status}`,
                metrics: [],
                text: data.error || "Metered sandbox request failed",
              });
              return;
            }
            if (!data.ok && data.error) {
              renderOutput(card, {
                ok: false,
                badge: data.outcome || "CompileError",
                metrics: [`compile: ${(data.compile_ms || 0).toFixed(1)} ms`],
                text: data.error,
              });
              return;
            }
            const combined = [data.stdout, data.stderr ? `[stderr]\n${data.stderr}` : ""]
              .filter(Boolean)
              .join("\n");
            const metrics = [
              `fuel: ${data.fuel_consumed != null ? data.fuel_consumed.toLocaleString() : "—"} / ${(data.fuel_budget || 0).toLocaleString()}`,
              `component: ${formatBytes(data.wasm_bytes || 0)}`,
              `compile: ${(data.compile_ms || 0).toFixed(1)} ms`,
              `run: ${(data.run_ms || 0).toFixed(2)} ms`,
            ];
            renderOutput(card, {
              ok: !!data.ok,
              badge: `${data.outcome} · Metered Sandbox`,
              metrics,
              text: combined || "(completed with empty stdout)",
            });
          } catch (err) {
            renderOutput(card, {
              ok: false,
              badge: "Sandbox Unavailable",
              metrics: ["Tip: use 'Run in Browser (Wasm)' for offline execution"],
              text: String(err && err.message ? err.message : err),
            });
          } finally {
            btnSandbox.disabled = false;
            btnSandbox.textContent = prevText;
          }
        });
      }
    });
  }

  function initStaticCopyButtons() {
    document.querySelectorAll(".listing .btn-copy-static").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pre = btn.closest(".listing")?.querySelector("pre");
        if (!pre) return;
        try {
          await navigator.clipboard.writeText(pre.textContent || "");
          const prev = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(() => (btn.textContent = prev), 1200);
        } catch (_) {}
      });
    });
  }

  function initReaderChrome() {
    const progress = document.querySelector(".reader .progress");
    const tocLinks = Array.from(document.querySelectorAll(".reader aside nav a"));
    const headings = tocLinks
      .map((a) => document.getElementById(a.getAttribute("href").slice(1)))
      .filter(Boolean);

    function updateScroll() {
      if (progress) {
        const doc = document.documentElement;
        const max = Math.max(1, doc.scrollHeight - window.innerHeight);
        const ratio = Math.min(1, Math.max(0, window.scrollY / max));
        progress.style.transform = `scaleX(${ratio})`;
      }
      if (headings.length > 0) {
        let activeId = headings[0].id;
        for (const h of headings) {
          if (h.getBoundingClientRect().top <= 120) {
            activeId = h.id;
          }
        }
        for (const a of tocLinks) {
          if (a.getAttribute("href") === `#${activeId}`) {
            a.setAttribute("aria-current", "true");
          } else {
            a.removeAttribute("aria-current");
          }
        }
      }
    }

    window.addEventListener("scroll", updateScroll, { passive: true });
    updateScroll();
  }

  document.addEventListener("DOMContentLoaded", () => {
    initRunnableCards();
    initStaticCopyButtons();
    initReaderChrome();
  });
})();
