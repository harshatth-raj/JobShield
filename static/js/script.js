/* ==========================================================================
   JobShield Frontend Controller
   Monochrome Recruitment Fraud Investigation Workspace
   ========================================================================== */

(() => {
  "use strict";

  const STORAGE_REGISTER_KEY = "jobshield_investigation_register_v1";
  const STORAGE_SETTINGS_KEY = "jobshield_settings_v1";
  const STORAGE_THEME_KEY = "jobshield_theme_v1";
  const SEGMENT_COUNT = 35;

  const state = {
    currentView: "workspace",
    theme: "dark",
    user: null,
    investigationId: "",
    samples: [],
    registerRecords: [],
    lastReport: null,
    lastSubmittedMessage: "",
    settings: {
      autosave: true,
      ruleTags: true,
    },
  };

  /* ------------------------------------------------------------------------
     Utility Helpers
     ------------------------------------------------------------------------ */
  function generateInvestigationId() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const bytes = new Uint8Array(4);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i += 1) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    let suffix = "";
    for (let i = 0; i < bytes.length; i += 1) {
      suffix += alphabet[bytes[i] % alphabet.length];
    }
    return `JS—${suffix}`;
  }

  function formatTimestamp(isoString) {
    try {
      const date = new Date(isoString);
      return date.toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_err) {
      return isoString || "—";
    }
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function showToast(message) {
    const region = document.getElementById("toast-region");
    if (!region) return;
    clearElement(region);
    const item = document.createElement("div");
    item.className = "toast-item";
    item.textContent = message;
    region.appendChild(item);
    window.setTimeout(() => {
      if (item.parentNode === region) {
        item.remove();
      }
    }, 2400);
  }

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function computeInitials(name) {
    const parts = (name || "").trim().split(/\s+/).filter(Boolean);
    if (parts.length === 0) return "AN";
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  /* ------------------------------------------------------------------------
     Theme Management (Dark Grey & Black <-> Light Monochrome)
     ------------------------------------------------------------------------ */
  function applyTheme(theme) {
    const resolved = theme === "light" ? "light" : "dark";
    state.theme = resolved;
    document.documentElement.setAttribute("data-theme", resolved);

    try {
      window.localStorage.setItem(STORAGE_THEME_KEY, resolved);
    } catch (_err) {
      // Ignore storage error
    }

    const btn = document.getElementById("theme-toggle");
    if (!btn) return;
    const sunIcon = btn.querySelector(".icon-sun");
    const moonIcon = btn.querySelector(".icon-moon");

    if (resolved === "light") {
      if (sunIcon) sunIcon.hidden = true;
      if (moonIcon) moonIcon.hidden = false;
      btn.setAttribute("aria-label", "Switch to dark theme");
      btn.setAttribute("title", "Switch to dark theme");
      btn.setAttribute("aria-pressed", "true");
    } else {
      if (sunIcon) sunIcon.hidden = false;
      if (moonIcon) moonIcon.hidden = true;
      btn.setAttribute("aria-label", "Switch to light theme");
      btn.setAttribute("title", "Switch to light theme");
      btn.setAttribute("aria-pressed", "false");
    }
  }

  function loadTheme() {
    let saved = "dark";
    try {
      const val = window.localStorage.getItem(STORAGE_THEME_KEY);
      if (val === "light" || val === "dark") saved = val;
    } catch (_err) {
      // Fallback to dark
    }
    applyTheme(saved);
  }

  /* ------------------------------------------------------------------------
     Settings Persistence
     ------------------------------------------------------------------------ */
  function loadSettings() {
    try {
      const raw = window.localStorage.getItem(STORAGE_SETTINGS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (typeof parsed.autosave === "boolean") state.settings.autosave = parsed.autosave;
        if (typeof parsed.ruleTags === "boolean") state.settings.ruleTags = parsed.ruleTags;
      }
    } catch (_err) {
      // Fallback to defaults if localStorage is restricted
    }

    const autosaveInput = document.getElementById("setting-autosave");
    const ruleTagsInput = document.getElementById("setting-rule-tags");
    if (autosaveInput) autosaveInput.checked = state.settings.autosave;
    if (ruleTagsInput) ruleTagsInput.checked = state.settings.ruleTags;
  }

  function saveSettings() {
    try {
      window.localStorage.setItem(STORAGE_SETTINGS_KEY, JSON.stringify(state.settings));
    } catch (_err) {
      // Ignore storage quota errors
    }
  }

  /* ------------------------------------------------------------------------
     Authentication UI & Session Sync
     ------------------------------------------------------------------------ */
  function updateAuthUI() {
    const guestControls = document.getElementById("auth-guest-controls");
    const userControls = document.getElementById("auth-user-controls");
    const mobileGuest = document.getElementById("mobile-auth-guest");
    const mobileUser = document.getElementById("mobile-auth-user");
    const sessionModeTag = document.getElementById("session-mode-tag");
    const footerStatus = document.getElementById("footer-session-status");
    const registerPrivacyNote = document.getElementById("register-privacy-note");

    if (state.user) {
      guestControls.hidden = true;
      userControls.hidden = false;
      mobileGuest.hidden = true;
      mobileUser.hidden = false;

      document.getElementById("analyst-initials").textContent = computeInitials(state.user.full_name);
      document.getElementById("analyst-name").textContent = state.user.full_name;
      document.getElementById("mobile-user-label").textContent = state.user.email;

      if (sessionModeTag) sessionModeTag.textContent = `ANALYST · ${state.user.full_name.toUpperCase()}`;
      if (footerStatus) footerStatus.textContent = `ANALYST SESSION · ${state.user.email.toUpperCase()}`;
      if (registerPrivacyNote) {
        registerPrivacyNote.textContent =
          "Signed-in session active. Non-sensitive assessment summaries sync to your local SQLite account; raw messages, emails, and credentials are never stored.";
      }
    } else {
      guestControls.hidden = false;
      userControls.hidden = true;
      mobileGuest.hidden = false;
      mobileUser.hidden = true;

      if (sessionModeTag) sessionModeTag.textContent = "LOCAL WORKSPACE";
      if (footerStatus) footerStatus.textContent = "GUEST SESSION · BROWSER STORAGE";
      if (registerPrivacyNote) {
        registerPrivacyNote.textContent =
          "Only non-sensitive assessment summaries are stored locally. Submitted messages, emails, and credentials are never retained.";
      }
    }
  }

  async function checkAuthSession() {
    try {
      const resp = await fetch("/api/auth/me", { cache: "no-store" });
      if (!resp.ok) throw new Error("Auth check failed");
      const data = await resp.json();
      state.user = data.authenticated ? data.user : null;
    } catch (_err) {
      state.user = null;
    }
    updateAuthUI();
  }

  function setAuthTab(mode) {
    const isRegister = mode === "register";
    const loginTab = document.getElementById("tab-login");
    const regTab = document.getElementById("tab-register");
    const loginForm = document.getElementById("login-form");
    const regForm = document.getElementById("register-form");
    const title = document.getElementById("auth-modal-title");

    loginTab.classList.toggle("is-active", !isRegister);
    regTab.classList.toggle("is-active", isRegister);
    loginTab.setAttribute("aria-selected", String(!isRegister));
    regTab.setAttribute("aria-selected", String(isRegister));

    loginForm.hidden = isRegister;
    regForm.hidden = !isRegister;
    title.textContent = isRegister ? "Create analyst account" : "Sign in to JobShield";

    document.getElementById("login-error").hidden = true;
    document.getElementById("register-error").hidden = true;
  }

  function openAuthModal(mode = "login") {
    setAuthTab(mode);
    const modal = document.getElementById("auth-modal");
    modal.hidden = false;
    const focusId = mode === "register" ? "register-name" : "login-email";
    window.setTimeout(() => {
      document.getElementById(focusId)?.focus();
    }, 30);
  }

  function closeAuthModal() {
    document.getElementById("auth-modal").hidden = true;
  }

  async function handleLoginSubmit(event) {
    event.preventDefault();
    const errBox = document.getElementById("login-error");
    errBox.hidden = true;

    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    const btn = document.getElementById("login-submit-btn");

    if (!email || !password) {
      errBox.textContent = "Enter your email address and password.";
      errBox.hidden = false;
      return;
    }

    btn.disabled = true;
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Sign in failed.");

      state.user = data.user;
      updateAuthUI();
      closeAuthModal();
      document.getElementById("login-form").reset();
      showToast(`Signed in as ${state.user.full_name}`);
      if (state.currentView === "investigations") {
        renderRegister();
      }
    } catch (err) {
      errBox.textContent = err.message || "Unable to sign in.";
      errBox.hidden = false;
    } finally {
      btn.disabled = false;
    }
  }

  async function handleRegisterSubmit(event) {
    event.preventDefault();
    const errBox = document.getElementById("register-error");
    errBox.hidden = true;

    const full_name = document.getElementById("register-name").value.trim();
    const email = document.getElementById("register-email").value.trim();
    const organization = document.getElementById("register-org").value.trim();
    const password = document.getElementById("register-password").value;
    const btn = document.getElementById("register-submit-btn");

    if (full_name.length < 2) {
      errBox.textContent = "Enter your full name (at least 2 characters).";
      errBox.hidden = false;
      return;
    }
    if (!email.includes("@")) {
      errBox.textContent = "Enter a valid email address.";
      errBox.hidden = false;
      return;
    }
    if (password.length < 8) {
      errBox.textContent = "Password must be at least 8 characters long.";
      errBox.hidden = false;
      return;
    }

    btn.disabled = true;
    try {
      const resp = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ full_name, email, organization, password }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Registration failed.");

      state.user = data.user;
      updateAuthUI();
      closeAuthModal();
      document.getElementById("register-form").reset();
      showToast(`Account created for ${state.user.full_name}`);
      if (state.currentView === "investigations") {
        renderRegister();
      }
    } catch (err) {
      errBox.textContent = err.message || "Unable to register account.";
      errBox.hidden = false;
    } finally {
      btn.disabled = false;
    }
  }

  async function handleLogout() {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } catch (_err) {
      // Clear local session UI regardless
    }
    state.user = null;
    updateAuthUI();
    showToast("Signed out");
    if (state.currentView === "investigations") {
      renderRegister();
    }
  }

  /* ------------------------------------------------------------------------
     Navigation & Views
     ------------------------------------------------------------------------ */
  function switchView(viewName) {
    const validViews = ["workspace", "verification", "investigations", "intelligence", "about"];
    const target = validViews.includes(viewName) ? viewName : "workspace";
    state.currentView = target;

    document.querySelectorAll(".page-view").forEach((section) => {
      const isMatch = section.id === `view-${target}`;
      section.hidden = !isMatch;
      section.classList.toggle("is-active", isMatch);
    });

    document.querySelectorAll("[data-nav]").forEach((btn) => {
      const isMatch = btn.getAttribute("data-nav") === target;
      btn.classList.toggle("is-active", isMatch);
      if (btn.classList.contains("nav-link")) {
        if (isMatch) {
          btn.setAttribute("aria-current", "page");
        } else {
          btn.removeAttribute("aria-current");
        }
      }
    });

    const mobileNav = document.getElementById("mobile-nav");
    const mobileToggle = document.getElementById("mobile-menu-toggle");
    if (mobileNav && !mobileNav.hidden) {
      mobileNav.hidden = true;
      if (mobileToggle) mobileToggle.setAttribute("aria-expanded", "false");
    }

    if (target === "investigations") {
      renderRegister();
    }

    if (window.location.hash !== `#${target}`) {
      history.replaceState(null, "", `#${target}`);
    }
  }

  /* ------------------------------------------------------------------------
     API Connectivity: Health & Samples
     ------------------------------------------------------------------------ */
  async function checkEngineHealth() {
    const dot = document.getElementById("engine-status-dot");
    const text = document.getElementById("engine-status-text");
    try {
      const resp = await fetch("/api/health", { cache: "no-store" });
      if (!resp.ok) throw new Error("Health check failed");
      const data = await resp.json();
      if (data.status === "ok") {
        dot.classList.add("is-ready");
        dot.classList.remove("is-offline");
        text.textContent = "Local Engine";
        return;
      }
      throw new Error("Unexpected status");
    } catch (_err) {
      dot.classList.add("is-offline");
      dot.classList.remove("is-ready");
      text.textContent = "Engine Offline";
    }
  }

  async function loadSamples() {
    const selector = document.getElementById("sample-selector");
    if (!selector) return;
    try {
      const resp = await fetch("/api/samples", { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      state.samples = Array.isArray(data.samples) ? data.samples : [];
      state.samples.forEach((sample) => {
        const opt = document.createElement("option");
        opt.value = sample.id;
        opt.textContent = sample.label;
        selector.appendChild(opt);
      });
    } catch (_err) {
      // Leave default placeholder if samples fail to load
    }
  }

  function applySample(sampleId) {
    const sample = state.samples.find((s) => s.id === sampleId);
    if (!sample) return;

    document.getElementById("company-name").value = sample.company_name || "";
    document.getElementById("recruiter-name").value = sample.recruiter_name || "";
    document.getElementById("recruiter-email").value = sample.recruiter_email || "";
    document.getElementById("job-role").value = sample.job_role || "";
    document.getElementById("website-url").value = sample.website_url || "";
    document.getElementById("offer-message").value = sample.message || "";

    updateCharCounter();
    hideFormError();
    showToast(`Loaded sample: ${sample.category}`);
  }

  /* ------------------------------------------------------------------------
     Evidence Form Helpers
     ------------------------------------------------------------------------ */
  function updateCharCounter() {
    const textarea = document.getElementById("offer-message");
    const counter = document.getElementById("message-char-count");
    if (!textarea || !counter) return;
    const len = textarea.value.length;
    counter.textContent = `${len.toLocaleString()} / 10,000`;
  }

  function showFormError(msg) {
    const banner = document.getElementById("form-error-banner");
    if (!banner) return;
    banner.textContent = msg;
    banner.hidden = false;
  }

  function hideFormError() {
    const banner = document.getElementById("form-error-banner");
    if (!banner) return;
    banner.textContent = "";
    banner.hidden = true;
  }

  function setInvestigationId(newId) {
    state.investigationId = newId;
    const display = document.getElementById("active-investigation-id");
    if (display) display.textContent = newId;
  }

  function resetWorkspace(generateNewId = true) {
    const form = document.getElementById("investigation-form");
    if (form) form.reset();
    const selector = document.getElementById("sample-selector");
    if (selector) selector.value = "";

    updateCharCounter();
    hideFormError();

    state.lastReport = null;
    state.lastSubmittedMessage = "";

    document.getElementById("report-empty").hidden = false;
    document.getElementById("report-loading").hidden = true;
    document.getElementById("report-content").hidden = true;
    document.getElementById("report-meta-stamp").hidden = true;

    if (generateNewId) {
      setInvestigationId(generateInvestigationId());
    }
  }

  /* ------------------------------------------------------------------------
     Segmented Risk Scale & 7-Module Coverage Matrix
     ------------------------------------------------------------------------ */
  function renderRiskScale(score, riskLevel) {
    const container = document.getElementById("risk-segments");
    if (!container) return;
    clearElement(container);

    const filledCount = Math.round((Math.max(0, Math.min(100, score)) / 100) * SEGMENT_COUNT);
    const segClass =
      riskLevel === "high" ? "seg-high" : riskLevel === "medium" ? "seg-medium" : "seg-low";

    container.setAttribute("aria-valuenow", String(score));
    container.setAttribute(
      "aria-valuetext",
      `${score} out of 100 (${riskLevel === "high" ? "High Risk" : riskLevel === "medium" ? "Suspicious" : "Low Risk"})`
    );

    const animate = !prefersReducedMotion();

    for (let i = 0; i < SEGMENT_COUNT; i += 1) {
      const seg = document.createElement("span");
      seg.className = "risk-segment";
      container.appendChild(seg);

      if (i < filledCount) {
        if (animate) {
          window.setTimeout(() => {
            seg.classList.add("is-filled", segClass);
          }, i * 6);
        } else {
          seg.classList.add("is-filled", segClass);
        }
      }
    }
  }

  function renderModuleCoverage(coverage) {
    const grid = document.getElementById("module-coverage-grid");
    const summaryEl = document.getElementById("module-coverage-summary");
    if (!grid || !summaryEl) return;
    clearElement(grid);

    const items = Array.isArray(coverage) ? coverage : [];
    const triggeredCount = items.filter((m) => m.triggered).length;
    summaryEl.textContent = `${triggeredCount} TRIGGERED · ${items.length} EVALUATED`;

    items.forEach((mod) => {
      const cell = document.createElement("div");
      cell.className = `module-cell${mod.triggered ? ` is-triggered sev-${mod.severity}` : ""}`;

      const nameSpan = document.createElement("span");
      nameSpan.className = "module-cell-name";
      nameSpan.textContent = `${mod.rule_id.replace("JS-MOD-", "M")} · ${mod.label}`;

      const statusSpan = document.createElement("span");
      statusSpan.className = "module-cell-status";
      statusSpan.textContent = mod.triggered ? `+${mod.points}` : "CLEAR";

      cell.append(nameSpan, statusSpan);
      grid.appendChild(cell);
    });
  }

  /* ------------------------------------------------------------------------
     Findings List Rendering (Expandable, Accessible, Zero innerHTML)
     ------------------------------------------------------------------------ */
  function renderFindings(findings) {
    const list = document.getElementById("findings-list");
    if (!list) return;
    clearElement(list);

    if (!Array.isArray(findings) || findings.length === 0) {
      const empty = document.createElement("p");
      empty.className = "findings-empty-note";
      empty.textContent =
        "No heuristic fraud indicators were detected in the submitted evidence. Continue independent employer verification before sharing personal documents.";
      list.appendChild(empty);
      return;
    }

    findings.forEach((finding, idx) => {
      const item = document.createElement("div");
      item.className = "finding-item";

      const detailId = `finding-detail-${idx}`;
      const trigger = document.createElement("button");
      trigger.type = "button";
      trigger.className = "finding-trigger";
      trigger.setAttribute("aria-expanded", "false");
      trigger.setAttribute("aria-controls", detailId);

      const indexSpan = document.createElement("span");
      indexSpan.className = "finding-index";
      indexSpan.textContent = String(idx + 1).padStart(2, "0");

      const titleSpan = document.createElement("span");
      titleSpan.className = "finding-title";
      titleSpan.textContent = finding.title;

      const sevSpan = document.createElement("span");
      sevSpan.className = `finding-severity sev-${finding.severity || "medium"}`;
      sevSpan.textContent = (finding.severity || "medium").toUpperCase();

      const ptsSpan = document.createElement("span");
      ptsSpan.className = "finding-points";
      ptsSpan.textContent = `+${finding.points}`;

      const chevronSpan = document.createElement("span");
      chevronSpan.className = "finding-chevron";
      chevronSpan.setAttribute("aria-hidden", "true");
      chevronSpan.textContent = "+";

      trigger.append(indexSpan, titleSpan, sevSpan, ptsSpan, chevronSpan);

      const details = document.createElement("div");
      details.id = detailId;
      details.className = "finding-details";
      details.hidden = true;

      const evRow = document.createElement("div");
      evRow.className = "finding-detail-row";
      const evLabel = document.createElement("span");
      evLabel.className = "finding-detail-label";
      evLabel.textContent = `MATCHED EVIDENCE (${finding.rule_id})`;
      const evChips = document.createElement("div");
      evChips.className = "evidence-chip-list";
      (finding.matched_evidence || []).forEach((phrase) => {
        const chip = document.createElement("span");
        chip.className = "evidence-chip";
        chip.textContent = phrase;
        evChips.appendChild(chip);
      });
      evRow.append(evLabel, evChips);

      const expRow = document.createElement("div");
      expRow.className = "finding-detail-row";
      const expLabel = document.createElement("span");
      expLabel.className = "finding-detail-label";
      expLabel.textContent = "CYBERSECURITY EXPLANATION";
      const expText = document.createElement("p");
      expText.className = "finding-detail-text";
      expText.textContent = finding.explanation || "";
      expRow.append(expLabel, expText);

      const actRow = document.createElement("div");
      actRow.className = "finding-detail-row";
      const actLabel = document.createElement("span");
      actLabel.className = "finding-detail-label";
      actLabel.textContent = "PREVENTIVE ACTION";
      const actText = document.createElement("p");
      actText.className = "finding-detail-text";
      actText.textContent = finding.preventive_action || "";
      actRow.append(actLabel, actText);

      details.append(evRow, expRow, actRow);

      trigger.addEventListener("click", () => {
        const expanded = trigger.getAttribute("aria-expanded") === "true";
        trigger.setAttribute("aria-expanded", String(!expanded));
        details.hidden = expanded;
        chevronSpan.textContent = expanded ? "+" : "−";
      });

      item.append(trigger, details);
      list.appendChild(item);
    });
  }

  /* ------------------------------------------------------------------------
     Safe DOM Evidence Highlighting (Text Nodes Only — Never innerHTML)
     ------------------------------------------------------------------------ */
  function renderEvidenceInspection(message, report) {
    const docContainer = document.getElementById("evidence-document");
    const countLabel = document.getElementById("highlight-count-label");
    const externalList = document.getElementById("external-evidence-list");
    if (!docContainer || !countLabel || !externalList) return;

    clearElement(docContainer);
    clearElement(externalList);
    externalList.hidden = true;

    const highlights = Array.isArray(report.message_highlights) ? report.message_highlights : [];
    countLabel.textContent = `${highlights.length} phrase${highlights.length === 1 ? "" : "s"} flagged in message`;

    if (!message) {
      const note = document.createElement("span");
      note.className = "raw-score-note";
      note.textContent = "No offer message text was submitted. Assessment relied on email and/or URL evidence.";
      docContainer.appendChild(note);
    } else if (highlights.length === 0) {
      docContainer.appendChild(document.createTextNode(message));
    } else {
      const sorted = [...highlights]
        .filter((h) => Number.isInteger(h.start) && Number.isInteger(h.end) && h.start >= 0 && h.end <= message.length && h.end > h.start)
        .sort((a, b) => a.start - b.start);

      let cursor = 0;
      sorted.forEach((h) => {
        if (h.start < cursor) return;
        if (h.start > cursor) {
          docContainer.appendChild(document.createTextNode(message.slice(cursor, h.start)));
        }

        const mark = document.createElement("mark");
        mark.className = `evidence-mark mark-${h.severity || "medium"}`;
        mark.title = `${h.rule_id}: ${h.title}`;
        mark.appendChild(document.createTextNode(message.slice(h.start, h.end)));

        if (state.settings.ruleTags) {
          const tag = document.createElement("span");
          tag.className = "evidence-rule-tag";
          tag.textContent = h.rule_id;
          mark.appendChild(tag);
        }

        docContainer.appendChild(mark);
        cursor = h.end;
      });

      if (cursor < message.length) {
        docContainer.appendChild(document.createTextNode(message.slice(cursor)));
      }
    }

    const nonMessageFindings = (report.findings || []).filter(
      (f) => !f.highlights || f.highlights.length === 0
    );
    if (nonMessageFindings.length > 0) {
      const heading = document.createElement("div");
      heading.className = "finding-detail-label";
      heading.textContent = "NON-MESSAGE INDICATORS (EMAIL / URL)";
      externalList.appendChild(heading);

      nonMessageFindings.forEach((f) => {
        const line = document.createElement("div");
        line.textContent = `${f.rule_id} — ${(f.matched_evidence || []).join("; ")}`;
        externalList.appendChild(line);
      });
      externalList.hidden = false;
    }
  }

  /* ------------------------------------------------------------------------
     Render Full Investigation Report
     ------------------------------------------------------------------------ */
  function renderReport(report, submittedMessage) {
    state.lastReport = report;
    state.lastSubmittedMessage = submittedMessage;

    document.getElementById("report-empty").hidden = true;
    document.getElementById("report-loading").hidden = true;
    document.getElementById("report-content").hidden = false;

    const metaStamp = document.getElementById("report-meta-stamp");
    metaStamp.textContent = `${report.investigation_id} · ${formatTimestamp(report.analyzed_at)}`;
    metaStamp.hidden = false;

    document.getElementById("report-company-name").textContent = report.company_name || "Unspecified organization";
    document.getElementById("report-job-role").textContent = report.job_role || "Not specified";
    document.getElementById("report-email-domain").textContent = report.email_domain ? `@${report.email_domain}` : "—";
    document.getElementById("report-url-host").textContent = report.url_host || "—";

    document.getElementById("report-score-value").textContent = String(report.risk_score);

    const badge = document.getElementById("report-risk-badge");
    badge.className = `risk-badge risk-${report.risk_level}`;
    document.getElementById("report-risk-label").textContent = (report.risk_classification || "LOW RISK").toUpperCase();

    const indCount = report.indicator_count || 0;
    document.getElementById("report-indicator-count").textContent =
      `${indCount} indicator${indCount === 1 ? "" : "s"} detected`;

    const rawNote = document.getElementById("report-raw-score-note");
    if (report.raw_score !== report.risk_score) {
      rawNote.textContent = `Raw score: ${report.raw_score} pts (capped at 100)`;
    } else {
      rawNote.textContent = `Weighted total: ${report.raw_score} pts`;
    }

    renderRiskScale(report.risk_score, report.risk_level);
    renderModuleCoverage(report.module_coverage || []);

    const critBox = document.getElementById("critical-warning-box");
    critBox.hidden = !report.sensitive_data_detected;

    const summaryMeta = document.getElementById("findings-score-summary");
    summaryMeta.textContent = `RAW ${report.raw_score} PTS · FINAL ${report.risk_score}/100`;

    renderFindings(report.findings || []);
    renderEvidenceInspection(submittedMessage, report);

    const recList = document.getElementById("recommendation-list");
    clearElement(recList);
    (report.recommendations || []).forEach((rec) => {
      const li = document.createElement("li");
      li.textContent = rec;
      if (rec.startsWith("CRITICAL:")) {
        li.className = "is-critical-rec";
      }
      recList.appendChild(li);
    });

    document.getElementById("report-disclaimer").textContent = report.disclaimer || "";
  }

  /* ------------------------------------------------------------------------
     Run Investigation Submission
     ------------------------------------------------------------------------ */
  async function handleFormSubmit(event) {
    event.preventDefault();
    hideFormError();

    const payload = {
      investigation_id: state.investigationId || generateInvestigationId(),
      company_name: document.getElementById("company-name").value.trim(),
      recruiter_name: document.getElementById("recruiter-name").value.trim(),
      recruiter_email: document.getElementById("recruiter-email").value.trim(),
      job_role: document.getElementById("job-role").value.trim(),
      website_url: document.getElementById("website-url").value.trim(),
      message: document.getElementById("offer-message").value.trim(),
      save_summary: state.settings.autosave,
    };

    if (!payload.message && !payload.recruiter_email && !payload.website_url) {
      showFormError("Provide at least a job offer message, recruiter email, or recruitment website URL.");
      return;
    }

    const submitBtn = document.getElementById("run-investigation-btn");
    submitBtn.disabled = true;
    document.getElementById("report-empty").hidden = true;
    document.getElementById("report-content").hidden = true;
    document.getElementById("report-loading").hidden = false;

    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || "Investigation request failed.");
      }

      setInvestigationId(data.investigation_id);
      renderReport(data, payload.message);

      if (state.settings.autosave && !state.user) {
        saveGuestInvestigationSummary(data);
      }
    } catch (err) {
      document.getElementById("report-loading").hidden = true;
      if (state.lastReport) {
        document.getElementById("report-content").hidden = false;
      } else {
        document.getElementById("report-empty").hidden = false;
      }
      showFormError(err.message || "Unable to complete analysis.");
    } finally {
      submitBtn.disabled = false;
    }
  }

  /* ------------------------------------------------------------------------
     Privacy-Conscious Report Download
     ------------------------------------------------------------------------ */
  function buildPrivacyReportText(summary) {
    const lines = [
      "JOBSHIELD — RECRUITMENT SECURITY ASSESSMENT REPORT",
      "==================================================",
      `Investigation ID   : ${summary.investigation_id}`,
      `Organization       : ${summary.company_name || "Unspecified organization"}`,
      `Job Role           : ${summary.job_role || "Not specified"}`,
      `Assessment Date    : ${formatTimestamp(summary.analyzed_at)}`,
      `Final Risk Score   : ${summary.risk_score} / 100 (Raw: ${summary.raw_score} pts)`,
      `Classification     : ${(summary.risk_classification || "").toUpperCase()}`,
      `Indicators Found   : ${summary.indicator_count}`,
      `Sensitive Data Ask : ${summary.sensitive_data_detected ? "YES — CRITICAL" : "No"}`,
      "",
      "DETECTED SECURITY INDICATORS",
      "----------------------------",
    ];

    const findings = summary.findings || summary.findings_summary || [];
    if (findings.length === 0) {
      lines.push("No heuristic fraud indicators were detected.");
    } else {
      findings.forEach((f, i) => {
        lines.push(`${String(i + 1).padStart(2, "0")}. [${f.rule_id}] ${f.title} (${(f.severity || "").toUpperCase()}, +${f.points} pts)`);
        if (f.explanation) lines.push(`    Explanation: ${f.explanation}`);
      });
    }

    lines.push("", "RECOMMENDED ACTION", "------------------");
    (summary.recommendations || []).forEach((rec) => {
      lines.push(`- ${rec}`);
    });

    lines.push(
      "",
      "PRIVACY & DISCLAIMER",
      "--------------------",
      "Submitted message contents, recruiter email addresses, and raw URLs are omitted from this export by default.",
      summary.disclaimer || "This assessment is based on heuristic security indicators and does not independently verify the legitimacy of the employer."
    );

    return lines.join("\n");
  }

  function downloadTextFile(filename, content) {
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  /* ------------------------------------------------------------------------
     Investigations Register (Account SQLite or Guest LocalStorage)
     ------------------------------------------------------------------------ */
  function readGuestRegister() {
    try {
      const raw = window.localStorage.getItem(STORAGE_REGISTER_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (_err) {
      return [];
    }
  }

  function writeGuestRegister(records) {
    try {
      window.localStorage.setItem(STORAGE_REGISTER_KEY, JSON.stringify(records));
    } catch (_err) {
      showToast("Unable to save to local browser storage.");
    }
  }

  function saveGuestInvestigationSummary(report) {
    const summaryRecord = {
      investigation_id: report.investigation_id,
      company_name: report.company_name || "Unspecified organization",
      job_role: report.job_role || "",
      analyzed_at: report.analyzed_at,
      risk_score: report.risk_score,
      raw_score: report.raw_score,
      risk_level: report.risk_level,
      risk_classification: report.risk_classification,
      indicator_count: report.indicator_count,
      sensitive_data_detected: Boolean(report.sensitive_data_detected),
      findings_summary: (report.findings || []).map((f) => ({
        rule_id: f.rule_id,
        title: f.title,
        severity: f.severity,
        points: f.points,
        explanation: f.explanation,
      })),
      recommendations: report.recommendations || [],
      disclaimer: report.disclaimer || "",
    };

    const records = readGuestRegister().filter(
      (r) => r.investigation_id !== summaryRecord.investigation_id
    );
    records.unshift(summaryRecord);
    writeGuestRegister(records.slice(0, 100));
  }

  async function loadRegisterRecords() {
    if (state.user) {
      try {
        const resp = await fetch("/api/investigations", { cache: "no-store" });
        if (resp.ok) {
          const data = await resp.json();
          state.registerRecords = Array.isArray(data.investigations) ? data.investigations : [];
          return state.registerRecords;
        }
      } catch (_err) {
        // Fall through
      }
      state.registerRecords = [];
      return [];
    }
    state.registerRecords = readGuestRegister();
    return state.registerRecords;
  }

  async function deleteRegisterRecord(investigationId) {
    if (state.user) {
      try {
        const resp = await fetch(`/api/investigations/${encodeURIComponent(investigationId)}`, {
          method: "DELETE",
        });
        if (!resp.ok) throw new Error("Delete failed");
      } catch (_err) {
        showToast("Unable to delete investigation");
        return;
      }
    } else {
      const next = readGuestRegister().filter(
        (item) => item.investigation_id !== investigationId
      );
      writeGuestRegister(next);
    }
    await renderRegister();
    showToast(`Removed ${investigationId}`);
  }

  async function renderRegister() {
    const allRecords = await loadRegisterRecords();
    const totalEl = document.getElementById("metric-total");
    const lowEl = document.getElementById("metric-low");
    const medEl = document.getElementById("metric-medium");
    const highEl = document.getElementById("metric-high");

    totalEl.textContent = String(allRecords.length);
    lowEl.textContent = String(allRecords.filter((r) => r.risk_level === "low").length);
    medEl.textContent = String(allRecords.filter((r) => r.risk_level === "medium").length);
    highEl.textContent = String(allRecords.filter((r) => r.risk_level === "high").length);

    const query = (document.getElementById("register-search").value || "").trim().toLowerCase();
    const filter = document.getElementById("register-filter").value;
    const sortBy = document.getElementById("register-sort").value;

    const filtered = allRecords.filter((r) => {
      if (filter !== "all" && r.risk_level !== filter) return false;
      if (query) {
        const hay = `${r.investigation_id} ${r.company_name} ${r.job_role}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (sortBy === "oldest") {
        return new Date(a.analyzed_at).getTime() - new Date(b.analyzed_at).getTime();
      }
      if (sortBy === "score-desc") {
        return b.risk_score - a.risk_score;
      }
      return new Date(b.analyzed_at).getTime() - new Date(a.analyzed_at).getTime();
    });

    const tableWrap = document.getElementById("register-table-wrap");
    const emptyState = document.getElementById("register-empty");
    const tbody = document.getElementById("register-table-body");
    clearElement(tbody);

    if (allRecords.length === 0) {
      tableWrap.hidden = true;
      emptyState.hidden = false;
      return;
    }

    tableWrap.hidden = false;
    emptyState.hidden = true;

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.textContent = "No investigations match the current search or filter.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    filtered.forEach((record) => {
      const tr = document.createElement("tr");

      const tdId = document.createElement("td");
      tdId.className = "table-id";
      tdId.textContent = record.investigation_id;

      const tdOrg = document.createElement("td");
      const orgSpan = document.createElement("span");
      orgSpan.className = "table-org";
      orgSpan.textContent = record.company_name;
      tdOrg.appendChild(orgSpan);
      if (record.job_role) {
        const roleSpan = document.createElement("span");
        roleSpan.className = "table-role";
        roleSpan.textContent = record.job_role;
        tdOrg.appendChild(roleSpan);
      }

      const tdDate = document.createElement("td");
      tdDate.className = "font-mono";
      tdDate.textContent = formatTimestamp(record.analyzed_at);

      const tdScore = document.createElement("td");
      tdScore.className = "font-mono";
      tdScore.textContent = `${record.risk_score} / 100`;

      const tdClass = document.createElement("td");
      const tag = document.createElement("span");
      tag.className = `table-class-tag risk-${record.risk_level}`;
      tag.textContent = (record.risk_classification || "").toUpperCase();
      tdClass.appendChild(tag);

      const tdFindings = document.createElement("td");
      tdFindings.className = "font-mono";
      tdFindings.textContent = String(record.indicator_count);

      const tdActions = document.createElement("td");
      tdActions.className = "col-actions";
      const actionWrap = document.createElement("div");
      actionWrap.className = "row-actions";

      const viewBtn = document.createElement("button");
      viewBtn.type = "button";
      viewBtn.className = "table-btn";
      viewBtn.textContent = "View";
      viewBtn.addEventListener("click", () => openSummaryModal(record));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "table-btn table-btn-danger";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => deleteRegisterRecord(record.investigation_id));

      actionWrap.append(viewBtn, delBtn);
      tdActions.appendChild(actionWrap);

      tr.append(tdId, tdOrg, tdDate, tdScore, tdClass, tdFindings, tdActions);
      tbody.appendChild(tr);
    });
  }

  /* ------------------------------------------------------------------------
     Summary Modal
     ------------------------------------------------------------------------ */
  let modalRecord = null;

  function openSummaryModal(record) {
    modalRecord = record;
    const modal = document.getElementById("summary-modal");
    const title = document.getElementById("modal-title");
    const body = document.getElementById("modal-body");

    title.textContent = record.investigation_id;
    clearElement(body);

    const meta = document.createElement("div");
    meta.className = "report-subject-bar";

    const addMetaField = (label, value, isMono = false) => {
      const wrap = document.createElement("div");
      const lbl = document.createElement("span");
      lbl.className = "subject-label";
      lbl.textContent = label;
      const val = document.createElement("div");
      val.className = `subject-value${isMono ? " font-mono" : ""}`;
      val.textContent = value;
      wrap.append(lbl, val);
      meta.appendChild(wrap);
    };

    addMetaField("ORGANIZATION", record.company_name || "Unspecified organization");
    addMetaField("ROLE", record.job_role || "Not specified");
    addMetaField("ASSESSED DATE", formatTimestamp(record.analyzed_at), true);
    addMetaField(
      "RISK ASSESSMENT",
      `${record.risk_score}/100 (Raw ${record.raw_score ?? record.risk_score} pts) · ${(record.risk_classification || "").toUpperCase()}`,
      true
    );

    body.appendChild(meta);

    const findingsLabel = document.createElement("div");
    findingsLabel.className = "report-section-label";
    findingsLabel.textContent = "RECORDED INDICATORS";
    body.appendChild(findingsLabel);

    const items = record.findings_summary || [];
    if (items.length === 0) {
      const p = document.createElement("p");
      p.textContent = "No heuristic fraud indicators were detected.";
      body.appendChild(p);
    } else {
      const ul = document.createElement("ul");
      ul.className = "recommendation-list";
      items.forEach((f) => {
        const li = document.createElement("li");
        li.textContent = f.explanation
          ? `[${f.rule_id}] ${f.title} (+${f.points} pts) — ${f.explanation}`
          : `[${f.rule_id}] ${f.title} (+${f.points} pts)`;
        ul.appendChild(li);
      });
      body.appendChild(ul);
    }

    const recLabel = document.createElement("div");
    recLabel.className = "report-section-label";
    recLabel.textContent = "RECOMMENDED ACTION";
    body.appendChild(recLabel);

    const recUl = document.createElement("ul");
    recUl.className = "recommendation-list";
    (record.recommendations || []).forEach((rec) => {
      const li = document.createElement("li");
      li.textContent = rec;
      recUl.appendChild(li);
    });
    body.appendChild(recUl);

    if (record.disclaimer) {
      const disc = document.createElement("p");
      disc.className = "report-disclaimer";
      disc.textContent = record.disclaimer;
      body.appendChild(disc);
    }

    modal.hidden = false;
    document.getElementById("modal-close-btn").focus();
  }

  function closeSummaryModal() {
    document.getElementById("summary-modal").hidden = true;
    modalRecord = null;
  }

  /* ------------------------------------------------------------------------
     Event Bindings & Initialization
     ------------------------------------------------------------------------ */
  function bindEvents() {
    // Navigation buttons
    document.querySelectorAll("[data-nav]").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (el.tagName === "A") e.preventDefault();
        switchView(el.getAttribute("data-nav"));
      });
    });

    // Theme switcher
    document.getElementById("theme-toggle").addEventListener("click", () => {
      const next = state.theme === "dark" ? "light" : "dark";
      applyTheme(next);
      showToast(next === "light" ? "Light monochrome theme active" : "Dark monochrome theme active");
    });

    // Mobile menu toggle
    const mobileToggle = document.getElementById("mobile-menu-toggle");
    const mobileNav = document.getElementById("mobile-nav");
    if (mobileToggle && mobileNav) {
      mobileToggle.addEventListener("click", () => {
        const nextHidden = !mobileNav.hidden;
        mobileNav.hidden = nextHidden;
        mobileToggle.setAttribute("aria-expanded", String(!nextHidden));
      });
    }

    // Settings popover
    const settingsBtn = document.getElementById("settings-toggle");
    const settingsPopover = document.getElementById("settings-popover");
    if (settingsBtn && settingsPopover) {
      settingsBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        const nextHidden = !settingsPopover.hidden;
        settingsPopover.hidden = nextHidden;
        settingsBtn.setAttribute("aria-expanded", String(!nextHidden));
      });

      document.addEventListener("click", (e) => {
        if (!settingsPopover.hidden && !settingsPopover.contains(e.target) && e.target !== settingsBtn) {
          settingsPopover.hidden = true;
          settingsBtn.setAttribute("aria-expanded", "false");
        }
      });
    }

    document.getElementById("setting-autosave").addEventListener("change", (e) => {
      state.settings.autosave = e.target.checked;
      saveSettings();
      showToast(state.settings.autosave ? "Register auto-save enabled" : "Register auto-save disabled");
    });

    document.getElementById("setting-rule-tags").addEventListener("change", (e) => {
      state.settings.ruleTags = e.target.checked;
      saveSettings();
      if (state.lastReport) {
        renderEvidenceInspection(state.lastSubmittedMessage, state.lastReport);
      }
    });

    // Auth buttons & modal
    document.getElementById("open-login-btn").addEventListener("click", () => openAuthModal("login"));
    document.getElementById("open-register-btn").addEventListener("click", () => openAuthModal("register"));
    document.getElementById("mobile-login-btn").addEventListener("click", () => openAuthModal("login"));
    document.getElementById("mobile-register-btn").addEventListener("click", () => openAuthModal("register"));
    document.getElementById("logout-btn").addEventListener("click", handleLogout);
    document.getElementById("mobile-logout-btn").addEventListener("click", handleLogout);

    document.getElementById("auth-close-btn").addEventListener("click", closeAuthModal);
    document.getElementById("auth-modal").addEventListener("click", (e) => {
      if (e.target.id === "auth-modal") closeAuthModal();
    });
    document.getElementById("tab-login").addEventListener("click", () => setAuthTab("login"));
    document.getElementById("tab-register").addEventListener("click", () => setAuthTab("register"));
    document.getElementById("login-form").addEventListener("submit", handleLoginSubmit);
    document.getElementById("register-form").addEventListener("submit", handleRegisterSubmit);

    document.querySelectorAll(".password-toggle-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-toggle-target");
        const input = document.getElementById(targetId);
        if (!input) return;
        const showing = input.type === "text";
        input.type = showing ? "password" : "text";
        btn.textContent = showing ? "SHOW" : "HIDE";
      });
    });

    // Sample selector & form
    document.getElementById("sample-selector").addEventListener("change", (e) => {
      if (e.target.value) {
        applySample(e.target.value);
      }
    });

    const msgInput = document.getElementById("offer-message");
    msgInput.addEventListener("input", updateCharCounter);

    document.getElementById("investigation-form").addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        e.preventDefault();
        document.getElementById("investigation-form").requestSubmit();
      }
    });

    document.getElementById("investigation-form").addEventListener("submit", handleFormSubmit);
    document.getElementById("reset-form-btn").addEventListener("click", () => {
      resetWorkspace(false);
      showToast("Form cleared");
    });

    // Report Actions
    document.getElementById("download-report-btn").addEventListener("click", () => {
      if (!state.lastReport) return;
      const content = buildPrivacyReportText(state.lastReport);
      const safeId = (state.lastReport.investigation_id || "report").replace(/[^A-Za-z0-9_-]/g, "-");
      downloadTextFile(`jobshield-${safeId}.txt`, content);
      showToast("Privacy-conscious report downloaded");
    });

    document.getElementById("print-report-btn").addEventListener("click", () => {
      if (!state.lastReport) return;
      window.print();
    });

    document.getElementById("new-investigation-btn").addEventListener("click", () => {
      resetWorkspace(true);
      document.getElementById("company-name").focus();
      showToast(`Started ${state.investigationId}`);
    });

    // Register Controls
    document.getElementById("register-search").addEventListener("input", renderRegister);
    document.getElementById("register-filter").addEventListener("change", renderRegister);
    document.getElementById("register-sort").addEventListener("change", renderRegister);

    document.getElementById("clear-history-btn").addEventListener("click", async () => {
      const records = await loadRegisterRecords();
      if (records.length === 0) return;
      if (!window.confirm("Clear all saved investigation summaries?")) return;

      if (state.user) {
        try {
          const resp = await fetch("/api/investigations", { method: "DELETE" });
          if (!resp.ok) throw new Error("Failed to clear");
        } catch (_err) {
          showToast("Unable to clear investigation history");
          return;
        }
      } else {
        writeGuestRegister([]);
      }
      await renderRegister();
      showToast("Investigation register cleared");
    });

    // Summary modal controls
    document.getElementById("modal-close-btn").addEventListener("click", closeSummaryModal);
    document.getElementById("modal-dismiss-btn").addEventListener("click", closeSummaryModal);
    document.getElementById("summary-modal").addEventListener("click", (e) => {
      if (e.target.id === "summary-modal") closeSummaryModal();
    });
    document.getElementById("modal-download-btn").addEventListener("click", () => {
      if (!modalRecord) return;
      const content = buildPrivacyReportText(modalRecord);
      const safeId = (modalRecord.investigation_id || "summary").replace(/[^A-Za-z0-9_-]/g, "-");
      downloadTextFile(`jobshield-${safeId}.txt`, content);
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (!document.getElementById("auth-modal").hidden) {
          closeAuthModal();
        }
        if (!document.getElementById("summary-modal").hidden) {
          closeSummaryModal();
        }
        if (settingsPopover && !settingsPopover.hidden) {
          settingsPopover.hidden = true;
          settingsBtn.setAttribute("aria-expanded", "false");
        }
      }
    });
  }

  async function init() {
    loadTheme();
    loadSettings();
    setInvestigationId(generateInvestigationId());
    updateCharCounter();
    bindEvents();
    checkEngineHealth();
    loadSamples();

    await checkAuthSession();

    const applyHashRoute = () => {
      const hashView = window.location.hash.replace("#", "").trim();
      if (["workspace", "verification", "investigations", "intelligence", "about"].includes(hashView)) {
        switchView(hashView);
      }
    };

    applyHashRoute();
    window.addEventListener("hashchange", applyHashRoute);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
