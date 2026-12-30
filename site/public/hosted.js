// Solid Hosted — Home page pricing calculator & copy-to-clipboard UX
(() => {
  const slider = document.getElementById("app-count-slider");
  const countLabel = document.getElementById("app-count-label");
  const scaleEl = document.getElementById("app-count-scale");
  const priceTotal = document.getElementById("base-price-total");
  const priceUnit = document.getElementById("base-price-unit");
  const baseCta = document.getElementById("base-checkout-cta");
  const paygCta = document.getElementById("payg-checkout-cta");
  const paygLabel = document.getElementById("payg-selected-label");

  let interval = "year";
  let paygUsd = 25;

  function fmtUsd(n) {
    return `$${Number(n).toLocaleString("en-US")}`;
  }

  function renderBase() {
    const minApps = interval === "month" ? 5 : 1;
    if (slider) {
      slider.min = String(minApps);
      if (parseInt(slider.value, 10) < minApps) slider.value = String(minApps);
    }
    if (scaleEl) {
      const ticks = interval === "month"
        ? ["5 apps", "20 apps", "35 apps", "50 apps"]
        : ["1 app", "10 apps", "25 apps", "50 apps"];
      scaleEl.innerHTML = ticks.map((t) => `<span>${t}</span>`).join("");
    }
    const n = Math.max(minApps, parseInt(slider ? slider.value : String(minApps), 10) || minApps);
    const perApp = interval === "year" ? 10 : 1;
    const total = n * perApp;
    const plural = n === 1 ? "app" : "apps";
    if (countLabel) {
      countLabel.textContent = interval === "month" ? `${n} ${plural} (5 app min)` : `${n} ${plural}`;
    }
    if (priceTotal) priceTotal.textContent = fmtUsd(total);
    if (priceUnit) priceUnit.textContent = `/ ${interval} · ${n} ${plural}`;
    if (baseCta) {
      baseCta.href = `/console/?checkout=base_apps&app_count=${n}&interval=${interval}`;
    }
  }

  if (slider) {
    slider.addEventListener("input", renderBase);
  }
  document.querySelectorAll("[data-interval]").forEach((btn) => {
    btn.addEventListener("click", () => {
      interval = btn.getAttribute("data-interval") || "year";
      document.querySelectorAll("[data-interval]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderBase();
    });
  });

  document.querySelectorAll("#payg-pills .credit-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      paygUsd = parseInt(pill.getAttribute("data-usd") || "25", 10);
      document.querySelectorAll("#payg-pills .credit-pill").forEach((p) => p.classList.remove("selected"));
      pill.classList.add("selected");
      const formatted = fmtUsd(paygUsd);
      if (paygLabel) paygLabel.textContent = formatted;
      if (paygCta) {
        paygCta.textContent = `Load ${formatted} Prepaid Credits via Stripe`;
        paygCta.href = `/console/?checkout=credits&amount_usd=${paygUsd}`;
      }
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

  renderBase();
})();
