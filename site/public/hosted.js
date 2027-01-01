// Solid Hosted — Home page mixed-tier pricing calculator & copy-to-clipboard UX
(() => {
  const PRICES = {
    year: { starter: 10, pro: 30, scale: 100 },
    month: { starter: 1, pro: 3, scale: 10 },
  };

  let interval = "year";
  let paygUsd = 25;

  const qtyStarter = document.getElementById("qty-starter");
  const qtyPro = document.getElementById("qty-pro");
  const qtyScale = document.getElementById("qty-scale");
  const summaryTitle = document.getElementById("mix-summary-title");
  const summaryNote = document.getElementById("mix-summary-note");
  const packagesCta = document.getElementById("packages-checkout-cta");
  const paygCta = document.getElementById("payg-checkout-cta");
  const paygLabel = document.getElementById("payg-selected-label");
  const paygCustomInput = document.getElementById("payg-custom-usd");
  const paygCustomError = document.getElementById("payg-custom-error");

  const MIN_CUSTOM_CREDITS_USD = 10;
  const MAX_CUSTOM_CREDITS_USD = 10000;

  function fmtUsd(n) {
    return `$${Number(n).toLocaleString("en-US")}`;
  }

  function syncStepperButtons(inputEl) {
    if (!inputEl) return;
    const wrap = inputEl.closest(".qty-stepper");
    if (!wrap) return;
    const min = parseInt(inputEl.min || "0", 10);
    const max = parseInt(inputEl.max || "50", 10);
    const val = parseInt(inputEl.value || String(min), 10);
    const dec = wrap.querySelector(".qty-step-dec");
    const inc = wrap.querySelector(".qty-step-inc");
    if (dec) dec.disabled = !Number.isNaN(val) && val <= min;
    if (inc) inc.disabled = !Number.isNaN(val) && val >= max;
  }

  function clampQty(el) {
    if (!el) return 0;
    const min = parseInt(el.min || "0", 10);
    const max = parseInt(el.max || "50", 10);
    const v = Math.max(min, Math.min(max, parseInt(el.value || "0", 10) || 0));
    el.value = String(v);
    syncStepperButtons(el);
    return v;
  }

  function renderPackages() {
    const p = PRICES[interval] || PRICES.year;
    const unitText = interval === "month" ? "/ month · per app" : "/ year · per app";
    document.querySelectorAll("[data-tier-price]").forEach((el) => {
      const t = el.getAttribute("data-tier-price");
      if (t && p[t] !== undefined) el.textContent = fmtUsd(p[t]);
    });
    document.querySelectorAll("[data-tier-unit]").forEach((el) => {
      el.textContent = unitText;
    });

    let s = clampQty(qtyStarter);
    let pr = clampQty(qtyPro);
    let sc = clampQty(qtyScale);
    const totalSlots = s + pr + sc;
    const minMonthlyUsd = 5;
    const totalCost = s * p.starter + pr * p.pro + sc * p.scale;

    const parts = [];
    if (s > 0) parts.push(`${s} Starter`);
    if (pr > 0) parts.push(`${pr} Pro`);
    if (sc > 0) parts.push(`${sc} Scale`);

    if (totalSlots === 0) {
      if (summaryTitle) summaryTitle.textContent = "Select at least 1 package slot";
      if (packagesCta) {
        packagesCta.textContent = "Select a package slot";
        packagesCta.href = "/console/#billing";
      }
      return;
    }

    const period = interval === "month" ? "month" : "year";
    if (summaryTitle) {
      summaryTitle.textContent = `${parts.join(" + ")} (${totalSlots} ${totalSlots === 1 ? "slot" : "slots"}) · ${fmtUsd(totalCost)} / ${period}`;
    }

    if (interval === "month" && totalCost < minMonthlyUsd) {
      const remaining = minMonthlyUsd - totalCost;
      if (summaryNote) {
        summaryNote.textContent = `Monthly subscriptions require at least $5/month combined across tiers (currently ${fmtUsd(totalCost)} / $5). Add ${fmtUsd(remaining)}/month more (e.g. 1 Scale, 2 Pro, 1 Pro + 2 Starter, or 5 Starter) or switch to Annual billing (from 1 slot).`;
        summaryNote.style.color = "#9a5b00";
      }
      if (packagesCta) {
        packagesCta.textContent = `Add ${fmtUsd(remaining)}/mo more for Monthly (or pick Annual)`;
        packagesCta.href = `/console/?checkout=packages&interval=year&starter=${s}&pro=${pr}&scale=${sc}`;
      }
    } else {
      if (summaryNote) {
        summaryNote.textContent = "Mix tiers freely and reassign slots between apps at any time for free. Existing legacy Base subscriptions remain honoured until renewal.";
        summaryNote.style.color = "";
      }
      if (packagesCta) {
        packagesCta.textContent = `Continue to Billing (${fmtUsd(totalCost)}/${period})`;
        packagesCta.href = `/console/?checkout=packages&interval=${interval}&starter=${s}&pro=${pr}&scale=${sc}`;
      }
    }
  }

  function renderPaygCredits(rawVal, opts = {}) {
    const parsed = parseInt(String(rawVal ?? "").trim(), 10);
    const valid = !Number.isNaN(parsed) && parsed >= MIN_CUSTOM_CREDITS_USD && parsed <= MAX_CUSTOM_CREDITS_USD;
    if (valid) {
      paygUsd = parsed;
      if (paygCustomError) {
        paygCustomError.textContent = "";
        paygCustomError.classList.add("hidden");
      }
      if (opts.syncInput && paygCustomInput) {
        paygCustomInput.value = String(paygUsd);
      }
    } else if (opts.clamp && paygCustomInput) {
      paygUsd = Number.isNaN(parsed)
        ? MIN_CUSTOM_CREDITS_USD
        : Math.max(MIN_CUSTOM_CREDITS_USD, Math.min(MAX_CUSTOM_CREDITS_USD, parsed));
      paygCustomInput.value = String(paygUsd);
      if (paygCustomError) {
        paygCustomError.textContent = "";
        paygCustomError.classList.add("hidden");
      }
    } else if (paygCustomError) {
      paygCustomError.textContent =
        !Number.isNaN(parsed) && parsed > MAX_CUSTOM_CREDITS_USD
          ? `Maximum single prepaid top-up is ${fmtUsd(MAX_CUSTOM_CREDITS_USD)}.`
          : `Minimum custom prepaid top-up is ${fmtUsd(MIN_CUSTOM_CREDITS_USD)}.`;
      paygCustomError.classList.remove("hidden");
    }

    document.querySelectorAll("#payg-pills .credit-pill").forEach((p) => {
      const v = parseInt(p.getAttribute("data-usd") || "0", 10);
      p.classList.toggle("selected", valid && v === paygUsd);
    });

    const formatted = fmtUsd(paygUsd);
    if (paygLabel) paygLabel.textContent = formatted;
    if (paygCta) {
      paygCta.textContent = `Load ${formatted} Prepaid Credits via Billing`;
      paygCta.href = `/console/?checkout=credits&amount_usd=${paygUsd}`;
    }
    syncStepperButtons(paygCustomInput);
  }

  [qtyStarter, qtyPro, qtyScale].forEach((el) => {
    if (el) el.addEventListener("input", renderPackages);
  });

  if (paygCustomInput) {
    paygCustomInput.addEventListener("input", () => {
      renderPaygCredits(paygCustomInput.value, { syncInput: false, clamp: false });
    });
    paygCustomInput.addEventListener("blur", () => {
      renderPaygCredits(paygCustomInput.value, { syncInput: true, clamp: true });
    });
  }

  document.querySelectorAll(".qty-stepper").forEach((wrap) => {
    const targetId = wrap.getAttribute("data-stepper-for");
    const inputEl = targetId ? document.getElementById(targetId) : wrap.querySelector("input");
    if (!inputEl) return;
    wrap.querySelectorAll(".qty-step-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const delta = parseInt(btn.getAttribute("data-step") || "0", 10);
        const min = parseInt(inputEl.min || "0", 10);
        const max = parseInt(inputEl.max || "50", 10);
        const cur = parseInt(inputEl.value || String(min), 10);
        const base = Number.isNaN(cur) ? min : cur;
        const next = Math.max(min, Math.min(max, base + delta));
        inputEl.value = String(next);
        if (inputEl === paygCustomInput) {
          renderPaygCredits(next, { syncInput: true, clamp: true });
        } else {
          renderPackages();
        }
      });
    });
  });

  document.querySelectorAll("[data-interval]").forEach((btn) => {
    btn.addEventListener("click", () => {
      interval = btn.getAttribute("data-interval") || "year";
      document.querySelectorAll("[data-interval]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      if (interval === "month") {
        const cur = clampQty(qtyStarter) + clampQty(qtyPro) + clampQty(qtyScale);
        if (cur < 5 && qtyStarter) {
          qtyStarter.value = String(clampQty(qtyStarter) + (5 - cur));
        }
      }
      renderPackages();
    });
  });

  document.querySelectorAll("#payg-pills .credit-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const usd = parseInt(pill.getAttribute("data-usd") || "25", 10);
      renderPaygCredits(usd, { syncInput: true, clamp: true });
    });
  });

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy-target");
      const el = id ? document.getElementById(id) : null;
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.textContent || "");
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = prev; }, 1600);
      } catch (_) {}
    });
  });

  renderPackages();
  renderPaygCredits(paygUsd, { syncInput: true, clamp: true });
})();
