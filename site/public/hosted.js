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

  function fmtUsd(n) {
    return `$${Number(n).toLocaleString("en-US")}`;
  }

  function clampQty(el) {
    if (!el) return 0;
    const v = Math.max(0, Math.min(50, parseInt(el.value || "0", 10) || 0));
    el.value = String(v);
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
    const minSlots = interval === "month" ? 5 : 1;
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

    if (totalSlots < minSlots) {
      if (summaryNote) {
        summaryNote.textContent = `Monthly subscriptions require at least 5 combined slots across tiers (currently ${totalSlots} / 5). Add ${5 - totalSlots} more slot${5 - totalSlots === 1 ? "" : "s"} or switch to Annual billing (from 1 slot).`;
        summaryNote.style.color = "#9a5b00";
      }
      if (packagesCta) {
        packagesCta.textContent = `Add ${5 - totalSlots} more for Monthly (or pick Annual)`;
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

  [qtyStarter, qtyPro, qtyScale].forEach((el) => {
    if (el) el.addEventListener("input", renderPackages);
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
      paygUsd = parseInt(pill.getAttribute("data-usd") || "25", 10);
      document.querySelectorAll("#payg-pills .credit-pill").forEach((p) => p.classList.remove("selected"));
      pill.classList.add("selected");
      const formatted = fmtUsd(paygUsd);
      if (paygLabel) paygLabel.textContent = formatted;
      if (paygCta) {
        paygCta.textContent = `Load ${formatted} Prepaid Credits via Billing`;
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

  renderPackages();
})();
