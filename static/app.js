// Small touches on top of pages that already work without JavaScript.
(() => {
  "use strict";
  const all = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const one = (selector, root = document) => root.querySelector(selector);

  // ----- pop-up messages -----
  const tray = one(".toasts");
  function fadeAway(toast) {
    setTimeout(() => toast.classList.add("hide"), 3800);
    setTimeout(() => toast.remove(), 4300);
  }
  function toast(text, kind) {
    const box = document.createElement("div");
    box.className = `toast toast-${kind}`;
    box.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-' +
      (kind === "error" ? "alert" : "check") + '"/></svg><span></span>';
    box.lastElementChild.textContent = text;
    tray.appendChild(box);
    fadeAway(box);
  }
  all(".toast", tray).forEach(fadeAway);

  // ----- add to cart without leaving the page -----
  document.addEventListener("submit", async (event) => {
    const form = event.target;
    if (!form.matches("[data-add]") || (event.submitter && event.submitter.name === "buy_now")) return;
    event.preventDefault();
    const button = event.submitter || one("button", form);
    button.disabled = true;
    try {
      const reply = await fetch(form.getAttribute("action"), {
        method: "POST", body: new FormData(form), headers: { "X-Requested-With": "fetch" },
      });
      if (!(reply.headers.get("content-type") || "").includes("json")) throw new Error("not signed in");
      const data = await reply.json();
      toast(data.message, data.ok ? "success" : "error");
      all("[data-cart-count]").forEach((badge) => {
        badge.textContent = data.count;
        badge.hidden = !data.count;
      });
      button.disabled = false;
    } catch (error) {
      form.submit();  // fall back to an ordinary page load
    }
  });

  // ----- "are you sure?" box before anything is deleted -----
  const dialog = one("dialog.confirm");
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!form.dataset.confirm || form.dataset.confirmed || !dialog.showModal) return;
    event.preventDefault();
    one("[data-confirm-text]", dialog).textContent = form.dataset.confirm;
    dialog.returnValue = "";
    dialog.addEventListener("close", () => {
      if (dialog.returnValue === "yes") {
        form.dataset.confirmed = "1";
        form.requestSubmit();
      }
    }, { once: true });
    dialog.showModal();
  });

  // ----- clicks: quantity buttons, password eye, drawers, menus -----
  document.addEventListener("click", (event) => {
    const step = event.target.closest("[data-step]");
    if (step) {
      const input = one("input", step.closest(".qty"));
      const next = Number(input.value) + Number(step.dataset.step);
      input.value = Math.max(Number(input.min || 0), Math.min(Number(input.max || 99), next));
      if (step.closest("form[data-autosubmit]")) step.closest("form").requestSubmit();
    }
    const eye = event.target.closest(".reveal");
    if (eye) {
      const input = one("input", eye.parentElement);
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      input.toggleAttribute("data-secret", show);
      eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
      one("use", eye).setAttribute("href", show ? "#i-eye-off" : "#i-eye");
    }
    const toggle = event.target.closest("[data-toggle]");
    if (toggle) {
      const open = one(toggle.dataset.toggle).classList.toggle("open");
      all(`[data-toggle="${toggle.dataset.toggle}"]`).forEach((b) => b.setAttribute("aria-expanded", open));
    }
    // on phones the filters are a pop-up sheet: tapping the dimmed page only closes it
    const sheet = one(".filters.open");
    if (sheet && !toggle && !sheet.contains(event.target) && getComputedStyle(sheet).position === "fixed") {
      event.preventDefault();
      sheet.classList.remove("open");
    }
    all("details.menu[open]").forEach((menu) => {
      if (!menu.contains(event.target)) menu.open = false;
    });
  });

  document.addEventListener("change", (event) => {
    if (event.target.matches("[data-submit-on-change]")) event.target.form.requestSubmit();
    if (event.target.matches("input[type=file][data-preview]") && event.target.files[0]) {
      one(event.target.dataset.preview).src = URL.createObjectURL(event.target.files[0]);
    }
  });

  // ----- password strength on sign-up -----
  const secret = one("[data-strength]");
  if (secret) {
    const meter = one(secret.dataset.strength);
    secret.addEventListener("input", () => {
      const v = secret.value;
      let level = 0;
      if (v.length >= 6) level = 1 + (v.length >= 10) + (/[a-z]/.test(v) && /[A-Z]/.test(v)) +
        (/\d/.test(v) && /[^A-Za-z0-9]/.test(v));
      meter.dataset.level = v ? Math.max(level, 1) : 0;
      one("[data-strength-text]").textContent = !v ? "Use at least 6 characters." :
        ["Too short", "Weak", "Fair", "Good", "Strong"][level];
    });
  }

  // ----- rotating banner on the shop's front page -----
  const hero = one("[data-carousel]");
  if (hero) {
    const slides = all(".slide", hero);
    const dots = all(".dots button", hero);
    let current = 0;
    const show = (index) => {
      current = (index + slides.length) % slides.length;
      slides.forEach((slide, i) => slide.classList.toggle("on", i === current));
      dots.forEach((dot, i) => dot.classList.toggle("on", i === current));
    };
    dots.forEach((dot, i) => dot.addEventListener("click", () => show(i)));
    if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setInterval(() => { if (!hero.matches(":hover")) show(current + 1); }, 5000);
    }
  }

  // ----- payment page: wait, then say the bank declined -----
  const waiting = one("[data-processing]");
  if (waiting) {
    setTimeout(() => {
      waiting.hidden = true;
      one("[data-declined]").hidden = false;
    }, 4000);
  }

  // ----- dashboard: optional refresh every 5 seconds -----
  const auto = one("[data-autorefresh]");
  if (auto) {
    let timer = null;
    const schedule = () => {
      clearTimeout(timer);
      // not while someone is reading an opened entry
      if (auto.checked) timer = setTimeout(() => (one(".log[open]") ? schedule() : location.reload()), 5000);
    };
    try { auto.checked = localStorage.getItem("autoRefresh") === "1"; } catch (error) { /* private mode */ }
    auto.addEventListener("change", () => {
      try { localStorage.setItem("autoRefresh", auto.checked ? "1" : "0"); } catch (error) { /* private mode */ }
      schedule();
    });
    schedule();
  }
})();
