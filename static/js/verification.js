/* ==========================================================================
   JobShield Verification Page Controller (Strictly Isolated Module)
   Zero modifications to Workspace, Investigations, Intelligence, or About.
   Uses safe DOM node construction only (no innerHTML with untrusted data).
   ========================================================================== */

(() => {
  "use strict";

  const STORAGE_VERIFICATION_KEY = "jobshield_verification_history_v1";

  const jsvState = {
    initialized: false,
    caseId: "",
    activeTab: "platform",
    samples: [],
    selectedFile: null,
    results: {
      platform: null,
      company: null,
      domain: null,
      compare: null,
      document: null,
    },
    synthesis: null,
  };

  /* ------------------------------------------------------------------------
     Isolated DOM & Formatting Utilities
     ------------------------------------------------------------------------ */
  function generateCaseId() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const bytes = new Uint8Array(4);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i += 1) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    let code = "";
    for (let i = 0; i < bytes.length; i += 1) {
      code += chars[bytes[i] % chars.length];
    }
    return `JSV—${code}`;
  }

  function clearNode(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_err) {
      return String(iso);
    }
  }

  function statusTone(stateText) {
    const s = (stateText || "").toLowerCase();
    if (
      s === "match" ||
      s === "domain match" ||
      s === "technical record found" ||
      s === "records found" ||
      s === "user-confirmed" ||
      s === "fingerprints match"
    ) {
      return "is-good";
    }
    if (
      s === "discrepancy" ||
      s === "suspicious indicator" ||
      s === "possible impersonation" ||
      s === "nxdomain" ||
      s === "fingerprints differ" ||
      s === "mismatch"
    ) {
      return "is-bad";
    }
    if (
      s === "similar" ||
      s === "domain mismatch" ||
      s === "personal email provider" ||
      s === "requires manual review" ||
      s === "timeout" ||
      s === "service unavailable"
    ) {
      return "is-warn";
    }
    return "";
  }

  function kvItem(label, value, isMono = false) {
    const wrap = el("div");
    wrap.appendChild(el("span", "jsv-kv-label", label));
    wrap.appendChild(el("div", `jsv-kv-val${isMono ? " font-mono" : ""}`, value || "—"));
    return wrap;
  }

  function showError(id, msg) {
    const box = document.getElementById(id);
    if (!box) return;
    box.textContent = msg;
    box.hidden = false;
  }

  function hideError(id) {
    const box = document.getElementById(id);
    if (!box) return;
    box.textContent = "";
    box.hidden = true;
  }

  /* ------------------------------------------------------------------------
     Sub-Module Tab Switching
     ------------------------------------------------------------------------ */
  function switchModuleTab(tabKey) {
    const allowed = ["platform", "company", "domain", "compare", "document", "report"];
    const target = allowed.includes(tabKey) ? tabKey : "platform";
    jsvState.activeTab = target;

    const root = document.getElementById("view-verification");
    if (!root) return;

    root.querySelectorAll("[data-jsv-tab]").forEach((btn) => {
      const match = btn.getAttribute("data-jsv-tab") === target;
      btn.classList.toggle("is-active", match);
      btn.setAttribute("aria-selected", String(match));
    });

    allowed.forEach((key) => {
      const panel = document.getElementById(`jsv-mod-${key}`);
      if (panel) panel.hidden = key !== target;
    });

    if (target === "report") {
      renderReportingAssistant();
    }
  }

  /* ------------------------------------------------------------------------
     Non-Sensitive Verification Summary History (Separate Storage Namespace)
     ------------------------------------------------------------------------ */
  function saveVerificationSummary() {
    if (!jsvState.synthesis) return;
    const dual = jsvState.synthesis.dual_assessment || {};
    const fraud = dual.fraud_risk || {};
    const cov = dual.verification_coverage || {};

    const org =
      jsvState.results.company?.claimed_company_name ||
      jsvState.results.platform?.fraud_assessment?.company_name ||
      jsvState.results.compare?.fraud_assessment?.company_name ||
      "Unspecified organization";

    // Strictly non-sensitive summary only (no messages, full emails, or PDF text)
    const entry = {
      case_id: jsvState.caseId,
      timestamp: jsvState.synthesis.timestamp,
      organization: org,
      source_platform: jsvState.results.platform?.claimed_source_platform || "—",
      fraud_score: fraud.risk_score ?? 0,
      fraud_classification: fraud.risk_classification || "Low Risk",
      coverage_pct: cov.coverage_percentage ?? 0,
      completed_checks: cov.completed_checks ?? 0,
      applicable_checks: cov.applicable_checks ?? 0,
      document_sha256: jsvState.results.document?.sha256 || null,
    };

    try {
      const raw = window.localStorage.getItem(STORAGE_VERIFICATION_KEY);
      const list = raw ? JSON.parse(raw) : [];
      const filtered = Array.isArray(list)
        ? list.filter((x) => x.case_id !== entry.case_id)
        : [];
      filtered.unshift(entry);
      window.localStorage.setItem(STORAGE_VERIFICATION_KEY, JSON.stringify(filtered.slice(0, 50)));
    } catch (_err) {
      // Ignore storage quota errors
    }
  }

  /* ------------------------------------------------------------------------
     Combined Synthesis Sync
     ------------------------------------------------------------------------ */
  function stripSynthesisFields(res) {
    if (!res || typeof res !== "object") return null;
    const copy = { ...res };
    delete copy.dual_assessment;
    delete copy.verification_matrix;
    delete copy.social_engineering_analysis;
    return copy;
  }

  async function refreshSynthesis(directResponse) {
    const completedCount = Object.values(jsvState.results).filter(Boolean).length;
    if (completedCount <= 1 && directResponse && directResponse.dual_assessment) {
      jsvState.synthesis = {
        timestamp: directResponse.timestamp,
        dual_assessment: directResponse.dual_assessment,
        verification_matrix: directResponse.verification_matrix,
        social_engineering_analysis: directResponse.social_engineering_analysis,
      };
    } else {
      const compactResults = {
        platform: stripSynthesisFields(jsvState.results.platform),
        company: stripSynthesisFields(jsvState.results.company),
        domain: stripSynthesisFields(jsvState.results.domain),
        compare: stripSynthesisFields(jsvState.results.compare),
        document: stripSynthesisFields(jsvState.results.document),
      };
      try {
        const resp = await fetch("/api/verification/synthesize", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(compactResults),
        });
        if (resp.ok) {
          jsvState.synthesis = await resp.json();
        }
      } catch (_err) {
        if (directResponse && directResponse.dual_assessment) {
          jsvState.synthesis = directResponse;
        }
      }
    }

    if (jsvState.synthesis) {
      renderUnifiedSynthesis(jsvState.synthesis);
      renderReportingAssistant();
      saveVerificationSummary();
    }
  }

  /* ------------------------------------------------------------------------
     Render Module 1: Portal Verification
     ------------------------------------------------------------------------ */
  function renderPlatformReport(data) {
    document.getElementById("jsv-plat-empty").hidden = true;
    const body = document.getElementById("jsv-plat-body");
    body.hidden = false;
    clearNode(body);

    document.getElementById("jsv-plat-stamp").textContent = fmtDate(data.timestamp);

    const badgeRow = el("div");
    const badge = el(
      "span",
      `jsv-status-badge ${statusTone(data.verification_state)}`,
      data.verification_state.toUpperCase()
    );
    badgeRow.appendChild(badge);
    body.appendChild(badgeRow);

    const kv = el("div", "jsv-kv-grid");
    kv.appendChild(kvItem("CLAIMED PLATFORM", data.claimed_source_platform));
    kv.appendChild(kvItem("DETECTED PLATFORM", data.detected_source_platform));
    kv.appendChild(kvItem("ACTUAL HOSTNAME", data.actual_hostname, true));
    kv.appendChild(kvItem("JOB LISTING ID", data.job_listing_id, true));
    kv.appendChild(kvItem("PLATFORM DOMAIN STATUS", data.platform_domain_status));
    kv.appendChild(kvItem("LISTING AVAILABILITY", data.listing_availability_status));
    body.appendChild(kv);

    // Explicit provenance distinctions (Section 8)
    const prov = data.provenance || {};
    const provBox = el("div", "jsv-note-box");
    provBox.appendChild(
      el(
        "div",
        "font-mono",
        `PROVENANCE: Domain matched=${prov.platform_domain_matched ? "Yes" : "No"} · ` +
          `Authorized API=${prov.authorized_api_data ? "Yes" : "Unavailable"} · ` +
          `Manual verification required=${prov.manual_verification_required ? "Yes" : "No"}`
      )
    );
    body.appendChild(provBox);

    if (Array.isArray(data.security_findings) && data.security_findings.length > 0) {
      body.appendChild(el("span", "jsv-kv-label", "PORTAL SECURITY FINDINGS"));
      data.security_findings.forEach((f) => {
        const card = el("div", `jsv-finding-card sev-${f.severity || "medium"}`);
        card.appendChild(el("div", "jsv-finding-head", `[${f.code}] ${f.title}`));
        card.appendChild(el("p", "jsv-finding-detail", f.detail));
        body.appendChild(card);
      });
    }

    if (Array.isArray(data.recommended_actions) && data.recommended_actions.length > 0) {
      body.appendChild(el("span", "jsv-kv-label", "RECOMMENDED ACTIONS"));
      const ul = el("ul", "jsv-list jsv-list-dark");
      data.recommended_actions.forEach((act) => ul.appendChild(el("li", null, act)));
      body.appendChild(ul);
    }
  }

  /* ------------------------------------------------------------------------
     Render Module 2: Company Identity
     ------------------------------------------------------------------------ */
  function renderCompanyReport(data) {
    document.getElementById("jsv-comp-empty").hidden = true;
    const body = document.getElementById("jsv-comp-body");
    body.hidden = false;
    clearNode(body);

    document.getElementById("jsv-comp-stamp").textContent = fmtDate(data.timestamp);

    const badgeRow = el("div");
    badgeRow.appendChild(
      el(
        "span",
        `jsv-status-badge ${statusTone(data.domain_classification)}`,
        data.domain_classification.toUpperCase()
      )
    );
    body.appendChild(badgeRow);

    const kv = el("div", "jsv-kv-grid");
    kv.appendChild(kvItem("CLAIMED COMPANY", data.claimed_company_name));
    kv.appendChild(kvItem("RECRUITER DOMAIN", data.recruiter_email_domain !== "—" ? `@${data.recruiter_email_domain}` : "—", true));
    kv.appendChild(kvItem("OFFICIAL DOMAIN", data.official_company_domain, true));
    kv.appendChild(kvItem("SIMILARITY SCORE", `${Math.round((data.similarity_score || 0) * 100)}%`, true));
    kv.appendChild(kvItem("COMPANY CIN", data.company_cin, true));
    kv.appendChild(kvItem("REGISTRATION STATUS", data.registration_status));
    body.appendChild(kv);

    if (data.explanation) {
      body.appendChild(el("div", "jsv-note-box", data.explanation));
    }

    if (Array.isArray(data.security_findings) && data.security_findings.length > 0) {
      data.security_findings.forEach((f) => {
        const card = el("div", `jsv-finding-card sev-${f.severity || "medium"}`);
        card.appendChild(el("div", "jsv-finding-head", `[${f.code}] ${f.title}`));
        card.appendChild(el("p", "jsv-finding-detail", f.detail));
        body.appendChild(card);
      });
    }

    body.appendChild(el("div", "jsv-note-box", data.caution_note));
  }

  /* ------------------------------------------------------------------------
     Render Module 3: Live Domain Intelligence
     ------------------------------------------------------------------------ */
  function renderDomainReport(data) {
    document.getElementById("jsv-dom-empty").hidden = true;
    const body = document.getElementById("jsv-dom-body");
    body.hidden = false;
    clearNode(body);

    document.getElementById("jsv-dom-stamp").textContent = fmtDate(data.timestamp);

    if (data.error) {
      body.appendChild(el("div", "jsv-note-box", data.error));
      return;
    }

    const badgeRow = el("div");
    badgeRow.appendChild(
      el(
        "span",
        `jsv-status-badge ${statusTone(data.dns_resolution_status)}`,
        data.dns_resolution_status.toUpperCase()
      )
    );
    body.appendChild(badgeRow);

    const kv = el("div", "jsv-kv-grid");
    kv.appendChild(kvItem("QUERIED DOMAIN", data.queried_domain, true));
    kv.appendChild(kvItem("LOOKUP SOURCE", data.lookup_source));
    kv.appendChild(kvItem("A RECORDS", (data.a_records?.records || []).join(", ") || data.a_records?.state, true));
    kv.appendChild(kvItem("AAAA RECORDS", (data.aaaa_records?.records || []).join(", ") || data.aaaa_records?.state, true));
    kv.appendChild(kvItem("MX SERVERS", (data.mx_records?.records || []).join(", ") || data.mx_records?.state, true));
    kv.appendChild(kvItem("SPF PRESENCE", data.spf?.present ? `Present (${data.spf.record})` : data.spf?.state, true));
    kv.appendChild(kvItem("DMARC PRESENCE", data.dmarc?.present ? `Present (${data.dmarc.record})` : data.dmarc?.state, true));
    if (data.rdap) {
      kv.appendChild(kvItem("DOMAIN AGE (RDAP)", data.rdap.domain_age || "Unknown", true));
      kv.appendChild(kvItem("REGISTRAR", data.rdap.registrar || "Unknown"));
      kv.appendChild(kvItem("REGISTRATION / EXPIRY", `${data.rdap.registration_date} → ${data.rdap.expiration_date}`, true));
    }
    body.appendChild(kv);

    if (data.rdap && data.rdap.newly_registered_warning) {
      const warn = el("div", "jsv-finding-card sev-medium");
      warn.appendChild(el("div", "jsv-finding-head", "Newly registered domain (< 180 days)"));
      warn.appendChild(el("p", "jsv-finding-detail", "Recent registration is a contextual warning indicator requiring independent employer verification, not standalone proof of fraud."));
      body.appendChild(warn);
    }

    if (Array.isArray(data.technical_limitations)) {
      body.appendChild(el("span", "jsv-kv-label", "TECHNICAL LIMITATIONS"));
      const ul = el("ul", "jsv-list jsv-list-dark");
      data.technical_limitations.forEach((lim) => ul.appendChild(el("li", null, lim)));
      body.appendChild(ul);
    }
  }

  /* ------------------------------------------------------------------------
     Render Module 4: Cross-Source Comparison
     ------------------------------------------------------------------------ */
  function renderCompareReport(data) {
    const reportBox = document.getElementById("jsv-cmp-report");
    const body = document.getElementById("jsv-cmp-body");
    reportBox.hidden = false;
    clearNode(body);

    document.getElementById("jsv-cmp-stamp").textContent = fmtDate(data.timestamp);

    const s = data.summary || {};
    const kv = el("div", "jsv-kv-grid");
    kv.appendChild(kvItem("COMPARABLE FIELDS", `${s.comparable_fields} of ${s.total_fields}`, true));
    kv.appendChild(kvItem("MATCH / SIMILAR", `${s.matching_fields} Match · ${s.similar_fields} Similar`, true));
    kv.appendChild(kvItem("MISMATCHES", String(s.mismatched_fields), true));
    kv.appendChild(kvItem("UNAVAILABLE / MANUAL", `${s.unavailable_fields} N/A · ${s.manual_review_fields} Review`, true));
    body.appendChild(kv);

    const wrap = el("div", "jsv-table-wrap");
    const table = el("table", "jsv-compare-table");
    const thead = el("thead");
    const headRow = el("tr");
    ["Evidence field", "Original listing", "Received offer", "Comparison status", "Security explanation"].forEach((h) => {
      headRow.appendChild(el("th", null, h));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    (data.rows || []).forEach((row) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, row.field_label));
      tr.appendChild(el("td", null, row.original_value));
      tr.appendChild(el("td", null, row.received_value));
      const statusTd = el("td");
      statusTd.appendChild(el("span", `jsv-status-badge ${statusTone(row.status)}`, row.status));
      tr.appendChild(statusTd);
      tr.appendChild(el("td", null, row.explanation));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);

    if (Array.isArray(data.recommended_next_steps) && data.recommended_next_steps.length > 0) {
      body.appendChild(el("span", "jsv-kv-label", "RECOMMENDED NEXT STEPS"));
      const ul = el("ul", "jsv-list jsv-list-dark");
      data.recommended_next_steps.forEach((step) => ul.appendChild(el("li", null, step)));
      body.appendChild(ul);
    }
  }

  /* ------------------------------------------------------------------------
     Render Module 5: Digital Evidence Lab (PDF & SHA-256)
     ------------------------------------------------------------------------ */
  function renderDocumentReport(data) {
    document.getElementById("jsv-doc-empty").hidden = true;
    const body = document.getElementById("jsv-doc-body");
    body.hidden = false;
    clearNode(body);

    document.getElementById("jsv-doc-stamp").textContent = fmtDate(data.timestamp);

    if (data.is_demonstration_sample) {
      body.appendChild(el("div", "jsv-note-box", "DEMONSTRATION SAMPLE PDF: Generated in memory from Sample 6 scenario."));
    }

    const kv = el("div", "jsv-kv-grid");
    kv.appendChild(kvItem("FILENAME", data.filename, true));
    kv.appendChild(kvItem("FILE SIZE / PAGES", `${(data.file_size_bytes || 0).toLocaleString()} bytes · ${data.page_count} page(s)`, true));
    kv.appendChild(kvItem("EXTRACTED TEXT", data.text_extracted ? `${(data.extracted_char_count || 0).toLocaleString()} chars` : "None (scanned/image PDF)", true));
    kv.appendChild(kvItem("EMBEDDED URLS", String((data.embedded_urls || []).length), true));
    body.appendChild(kv);

    // SHA-256 Fingerprint Box + Copy Button
    const hashBox = el("div", "jsv-hash-box");
    const hashLeft = el("div");
    hashLeft.appendChild(el("span", "jsv-kv-label", "SHA-256 EVIDENCE FINGERPRINT"));
    hashLeft.appendChild(el("div", "jsv-hash-code", data.sha256 || "—"));
    hashBox.appendChild(hashLeft);

    const copyBtn = el("button", "jsv-btn-outline-dark", "Copy fingerprint");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(data.sha256 || "");
        copyBtn.textContent = "Copied";
        window.setTimeout(() => { copyBtn.textContent = "Copy fingerprint"; }, 1800);
      } catch (_err) {
        copyBtn.textContent = "Copy failed";
      }
    });
    hashBox.appendChild(copyBtn);
    body.appendChild(hashBox);

    if (data.fingerprint_comparison && data.fingerprint_comparison.compared) {
      const cmpCard = el("div", "jsv-note-box");
      cmpCard.appendChild(
        el("span", `jsv-status-badge ${statusTone(data.fingerprint_comparison.status)}`, data.fingerprint_comparison.status.toUpperCase())
      );
      cmpCard.appendChild(el("p", "jsv-finding-detail", data.fingerprint_comparison.detail));
      body.appendChild(cmpCard);
    }

    if (data.ocr_notice) {
      body.appendChild(el("div", "jsv-note-box", data.ocr_notice));
    }

    if (Array.isArray(data.embedded_urls) && data.embedded_urls.length > 0) {
      body.appendChild(el("span", "jsv-kv-label", "EXTRACTED EMBEDDED URLS (NOT OPENED)"));
      data.embedded_urls.forEach((u) => {
        const card = el("div", `jsv-finding-card ${u.findings && u.findings.length ? "sev-high" : "sev-low"}`);
        card.appendChild(el("div", "jsv-finding-head font-mono", `${u.hostname} — ${u.status}`));
        card.appendChild(el("p", "jsv-finding-detail font-mono", u.url));
        body.appendChild(card);
      });
    }

    if (data.text_preview) {
      body.appendChild(el("span", "jsv-kv-label", "REDACTED EXTRACTED TEXT PREVIEW"));
      body.appendChild(el("div", "jsv-preview-box", data.text_preview));
    }

    if (data.limitation_notice) {
      body.appendChild(el("div", "jsv-note-box", data.limitation_notice));
    }
  }

  /* ------------------------------------------------------------------------
     Render Module 6: Reporting Assistant Preview
     ------------------------------------------------------------------------ */
  function renderReportingAssistant() {
    const body = document.getElementById("jsv-assist-body");
    const stamp = document.getElementById("jsv-assist-stamp");
    if (!body) return;
    clearNode(body);

    const syn = jsvState.synthesis;
    stamp.textContent = syn ? fmtDate(syn.timestamp) : "Awaiting evidence";

    if (!syn) {
      body.appendChild(
        el(
          "div",
          "jsv-note-box",
          "Run any verification module (Portal Verification, Company Identity, Domain Intelligence, Compare Evidence, or Evidence Lab) to populate your redacted incident summary."
        )
      );
      return;
    }

    const fraud = syn.dual_assessment?.fraud_risk || {};
    const cov = syn.dual_assessment?.verification_coverage || {};

    const kv = el("div", "jsv-kv-grid");
    kv.appendChild(kvItem("CASE ID", jsvState.caseId, true));
    kv.appendChild(kvItem("FRAUD RISK (DETECTOR.PY)", `${fraud.risk_score ?? 0} / 100 (${fraud.risk_classification || "Low Risk"})`, true));
    kv.appendChild(kvItem("VERIFICATION COVERAGE", `${cov.completed_checks ?? 0} of ${cov.applicable_checks ?? 0} checks (${cov.coverage_percentage ?? 0}%)`, true));
    kv.appendChild(kvItem("RECRUITER IDENTITY", cov.recruiter_identity_status || "Unverified"));
    body.appendChild(kv);

    const findings = fraud.findings || [];
    body.appendChild(el("span", "jsv-kv-label", "DETECTED RECRUITMENT FRAUD INDICATORS"));
    if (findings.length === 0) {
      body.appendChild(el("div", "jsv-note-box", "No heuristic fraud indicators triggered in submitted text."));
    } else {
      const ul = el("ul", "jsv-list jsv-list-dark");
      findings.forEach((f) => ul.appendChild(el("li", null, `[${f.rule_id}] ${f.title} (+${f.points} pts)`)));
      body.appendChild(ul);
    }

    body.appendChild(
      el(
        "div",
        "jsv-note-box",
        "Privacy redaction active: exported reports exclude raw recruitment messages, full recruiter email addresses, OTPs, and uploaded PDF text by default."
      )
    );
  }

  /* ------------------------------------------------------------------------
     Render Unified Dual Assessment, SE Timeline & 19-Row Matrix
     ------------------------------------------------------------------------ */
  function renderUnifiedSynthesis(syn) {
    const container = document.getElementById("jsv-unified-report");
    if (!container || !syn) return;
    container.hidden = false;

    const dual = syn.dual_assessment || {};
    const fraud = dual.fraud_risk || {};
    const cov = dual.verification_coverage || {};

    document.getElementById("jsv-dual-fraud-score").textContent = String(fraud.risk_score ?? 0);
    const fraudPill = document.getElementById("jsv-dual-fraud-class");
    fraudPill.textContent = (fraud.risk_classification || "LOW RISK").toUpperCase();
    fraudPill.className = `jsv-risk-pill font-mono risk-${fraud.risk_level || "low"}`;
    document.getElementById("jsv-dual-fraud-meta").textContent =
      `${fraud.indicator_count ?? 0} indicator(s) detected · Raw ${fraud.raw_score ?? 0} pts`;

    const meter = document.getElementById("jsv-dual-fraud-meter");
    clearNode(meter);
    const filled = Math.round(((fraud.risk_score ?? 0) / 100) * 30);
    meter.setAttribute("aria-valuenow", String(fraud.risk_score ?? 0));
    for (let i = 0; i < 30; i += 1) {
      const seg = el("span", "jsv-meter-seg");
      if (i < filled) {
        seg.classList.add(`is-${fraud.risk_level || "low"}`);
      }
      meter.appendChild(seg);
    }

    document.getElementById("jsv-dual-cov-pct").textContent = `${cov.coverage_percentage ?? 0}%`;
    document.getElementById("jsv-dual-identity-status").textContent = (cov.recruiter_identity_status || "UNVERIFIED").toUpperCase();
    document.getElementById("jsv-dual-cov-counts").textContent =
      `${cov.completed_checks ?? 0} of ${cov.applicable_checks ?? 0} applicable checks completed · ` +
      `${cov.manual_review_checks ?? 0} manual review · ${cov.unavailable_checks ?? 0} unavailable · ${cov.not_applicable_checks ?? 0} N/A`;

    // Social Engineering Pattern Analysis (Section 17)
    const seTimeline = document.getElementById("jsv-se-timeline");
    clearNode(seTimeline);
    const seItems = syn.social_engineering_analysis || [];
    if (seItems.length === 0) {
      seTimeline.appendChild(
        el("div", "jsv-note-box", "No social engineering correlation stages supported by the currently submitted evidence.")
      );
    } else {
      seItems.forEach((item) => {
        const step = el("div", "jsv-se-step");
        step.appendChild(el("div", "jsv-se-num", item.stage));
        const content = el("div");
        content.appendChild(el("div", "jsv-se-title", item.pattern));
        content.appendChild(el("p", "jsv-se-desc", item.explanation));
        const chips = el("div", "jsv-chip-list");
        (item.evidence || []).forEach((ev) => chips.appendChild(el("span", "jsv-chip", ev)));
        content.appendChild(chips);
        step.appendChild(content);
        seTimeline.appendChild(step);
      });
    }

    // 19-Row Forensic Verification Matrix
    const matrixBody = document.getElementById("jsv-matrix-body");
    clearNode(matrixBody);
    (syn.verification_matrix || []).forEach((row) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, row.category));
      const resTd = el("td");
      resTd.appendChild(el("span", `jsv-status-badge ${statusTone(row.result)}`, row.result));
      tr.appendChild(resTd);
      tr.appendChild(el("td", "font-mono", row.evidence));
      tr.appendChild(el("td", null, row.method));
      tr.appendChild(el("td", null, `${row.data_source} (${fmtDate(row.timestamp)})`));
      tr.appendChild(el("td", null, row.explanation));
      matrixBody.appendChild(tr);
    });
  }

  /* ------------------------------------------------------------------------
     Download Privacy-Redacted Incident / Verification Report (Section 18)
     ------------------------------------------------------------------------ */
  function downloadVerificationReport() {
    const syn = jsvState.synthesis;
    const dual = syn?.dual_assessment || {};
    const fraud = dual.fraud_risk || {};
    const cov = dual.verification_coverage || {};

    const org =
      jsvState.results.company?.claimed_company_name ||
      jsvState.results.platform?.fraud_assessment?.company_name ||
      jsvState.results.compare?.fraud_assessment?.company_name ||
      "Unspecified organization";

    const lines = [
      "JOBSHIELD — VERIFICATION & INCIDENT SUMMARY REPORT",
      "==================================================",
      `Investigation ID       : ${jsvState.caseId}`,
      `Analysis Timestamp     : ${fmtDate(syn?.timestamp || new Date().toISOString())}`,
      `Claimed Organization   : ${org}`,
      `Source Platform        : ${jsvState.results.platform?.claimed_source_platform || "Not specified"}`,
      `Fraud Risk Score       : ${fraud.risk_score ?? 0} / 100 (${fraud.risk_classification || "Low Risk"})`,
      `Verification Coverage  : ${cov.completed_checks ?? 0} / ${cov.applicable_checks ?? 0} checks (${cov.coverage_percentage ?? 0}%)`,
      "",
      "PLATFORM VERIFICATION FINDINGS",
      "------------------------------",
      jsvState.results.platform
        ? `Hostname: ${jsvState.results.platform.actual_hostname} | Status: ${jsvState.results.platform.platform_domain_status}`
        : "Not run in this session.",
      "",
      "COMPANY IDENTITY FINDINGS",
      "-------------------------",
      jsvState.results.company
        ? `Classification: ${jsvState.results.company.domain_classification} | Recruiter domain: @${jsvState.results.company.recruiter_email_domain} | Official domain: ${jsvState.results.company.official_company_domain}`
        : "Not run in this session.",
      "",
      "DOMAIN INTELLIGENCE RESULTS",
      "---------------------------",
      jsvState.results.domain
        ? `Domain: ${jsvState.results.domain.queried_domain} | Status: ${jsvState.results.domain.dns_resolution_status} | SPF: ${jsvState.results.domain.spf?.state} | DMARC: ${jsvState.results.domain.dmarc?.state}`
        : "Not run in this session.",
      "",
      "CROSS-SOURCE DISCREPANCIES",
      "--------------------------",
      jsvState.results.compare && (jsvState.results.compare.significant_findings || []).length > 0
        ? jsvState.results.compare.significant_findings.map((f) => `- ${f.field} (${f.status}): ${f.detail}`).join("\n")
        : "None recorded or comparison not run.",
      "",
      "DOCUMENT FINGERPRINT",
      "--------------------",
      jsvState.results.document?.sha256
        ? `Filename: ${jsvState.results.document.filename} | SHA-256: ${jsvState.results.document.sha256}`
        : "No PDF analyzed.",
      "",
      "OFFICIAL REPORTING & PRESERVATION GUIDANCE",
      "------------------------------------------",
      "- National Cyber Crime Reporting Portal: https://cybercrime.gov.in/",
      "- Financial Cyber Fraud Helpline (India): 1930",
      "- Preserve email headers, chat logs, transaction IDs, and original PDFs.",
      "",
      "LIMITATIONS & PRIVACY REDACTION",
      "-------------------------------",
      "Raw offer text, full email addresses, OTPs, and uploaded PDF contents are redacted from this export by default.",
      "This report does not constitute an automated complaint or public accusation.",
    ];

    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `jobshield-verification-${jsvState.caseId.replace(/[^A-Za-z0-9_-]/g, "-")}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* ------------------------------------------------------------------------
     Demonstration Samples (1-7)
     ------------------------------------------------------------------------ */
  async function loadVerificationSamples() {
    const selector = document.getElementById("jsv-sample-selector");
    if (!selector) return;
    try {
      const resp = await fetch("/api/verification/samples", { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      jsvState.samples = Array.isArray(data.samples) ? data.samples : [];
      jsvState.samples.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s.id;
        opt.textContent = s.label;
        selector.appendChild(opt);
      });
    } catch (_err) {
      // Non-blocking
    }
  }

  function applyVerificationSample(sampleId) {
    const s = jsvState.samples.find((item) => item.id === sampleId);
    if (!s) return;

    const notice = document.getElementById("jsv-sample-notice");
    notice.textContent = `FICTIONAL DEMONSTRATION SCENARIO (${s.badge}): ${s.description}`;
    notice.hidden = false;

    if (s.platform) {
      document.getElementById("jsv-plat-source").value = s.platform.source_platform || "other";
      document.getElementById("jsv-plat-company").value = s.platform.company_name || "";
      document.getElementById("jsv-plat-url").value = s.platform.listing_url || "";
      document.getElementById("jsv-plat-title").value = s.platform.job_title || "";
      document.getElementById("jsv-plat-email").value = s.platform.recruiter_email || "";
      document.getElementById("jsv-plat-orig-desc").value = s.platform.original_description || "";
      document.getElementById("jsv-plat-offer").value = s.platform.received_offer || "";
    }
    if (s.company) {
      document.getElementById("jsv-comp-name").value = s.company.claimed_company_name || "";
      document.getElementById("jsv-comp-email").value = s.company.recruiter_email || "";
      document.getElementById("jsv-comp-website").value = s.company.official_website || "";
      document.getElementById("jsv-comp-cin").value = s.company.company_cin || "";
      document.getElementById("jsv-comp-confirmed").checked = Boolean(s.company.registration_manually_confirmed);
    }
    if (s.domain) {
      document.getElementById("jsv-dom-input").value = s.domain.domain || "";
    }
    if (s.compare) {
      const o = s.compare.original_listing || {};
      const r = s.compare.received_offer || {};
      document.getElementById("jsv-orig-platform").value = o.source_platform || "";
      document.getElementById("jsv-orig-company").value = o.company_name || "";
      document.getElementById("jsv-orig-title").value = o.job_title || "";
      document.getElementById("jsv-orig-salary").value = o.salary || "";
      document.getElementById("jsv-orig-location").value = o.location || "";
      document.getElementById("jsv-orig-exp").value = o.experience_requirement || "";
      document.getElementById("jsv-orig-type").value = o.employment_type || "";
      document.getElementById("jsv-orig-mode").value = o.work_mode || "";
      document.getElementById("jsv-orig-email").value = o.recruiter_email || "";
      document.getElementById("jsv-orig-id").value = o.job_id || "";
      document.getElementById("jsv-orig-interview").value = o.interview_process || "";
      document.getElementById("jsv-orig-payment").value = o.payment_requirements || "";
      document.getElementById("jsv-orig-desc").value = o.job_description || "";

      document.getElementById("jsv-rec-platform").value = r.source_platform || "";
      document.getElementById("jsv-rec-company").value = r.company_name || "";
      document.getElementById("jsv-rec-title").value = r.job_title || "";
      document.getElementById("jsv-rec-salary").value = r.salary || "";
      document.getElementById("jsv-rec-location").value = r.location || "";
      document.getElementById("jsv-rec-exp").value = r.experience_requirement || "";
      document.getElementById("jsv-rec-type").value = r.employment_type || "";
      document.getElementById("jsv-rec-mode").value = r.work_mode || "";
      document.getElementById("jsv-rec-email").value = r.recruiter_email || "";
      document.getElementById("jsv-rec-id").value = r.job_id || "";
      document.getElementById("jsv-rec-interview").value = r.interview_process || "";
      document.getElementById("jsv-rec-payment").value = r.payment_requirements || "";
      document.getElementById("jsv-rec-desc").value = r.job_description || "";
    }
    if (s.document) {
      document.getElementById("jsv-doc-company").value = s.document.claimed_company || "";
    }

    switchModuleTab(s.module || "platform");
  }

  /* ------------------------------------------------------------------------
     Form Submission Handlers (Each Scoped Strictly to Verification)
     ------------------------------------------------------------------------ */
  async function submitPlatform(e) {
    e.preventDefault();
    hideError("jsv-plat-error");
    const btn = document.getElementById("jsv-plat-submit");
    const payload = {
      source_platform: document.getElementById("jsv-plat-source").value,
      company_name: document.getElementById("jsv-plat-company").value.trim(),
      listing_url: document.getElementById("jsv-plat-url").value.trim(),
      job_title: document.getElementById("jsv-plat-title").value.trim(),
      recruiter_email: document.getElementById("jsv-plat-email").value.trim(),
      original_description: document.getElementById("jsv-plat-orig-desc").value.trim(),
      received_offer: document.getElementById("jsv-plat-offer").value.trim(),
    };
    btn.disabled = true;
    try {
      const resp = await fetch("/api/verification/platform", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Portal verification failed.");
      jsvState.results.platform = data;
      renderPlatformReport(data);
      await refreshSynthesis(data);
    } catch (err) {
      showError("jsv-plat-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function submitCompany(e) {
    e.preventDefault();
    hideError("jsv-comp-error");
    const btn = document.getElementById("jsv-comp-submit");
    const payload = {
      claimed_company_name: document.getElementById("jsv-comp-name").value.trim(),
      recruiter_email: document.getElementById("jsv-comp-email").value.trim(),
      official_website: document.getElementById("jsv-comp-website").value.trim(),
      company_cin: document.getElementById("jsv-comp-cin").value.trim(),
      official_contact_info: document.getElementById("jsv-comp-contact").value.trim(),
      registration_manually_confirmed: document.getElementById("jsv-comp-confirmed").checked,
    };
    btn.disabled = true;
    try {
      const resp = await fetch("/api/verification/company", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Company verification failed.");
      jsvState.results.company = data;
      renderCompanyReport(data);
      await refreshSynthesis(data);
    } catch (err) {
      showError("jsv-comp-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function submitDomain(e) {
    e.preventDefault();
    hideError("jsv-dom-error");
    const btn = document.getElementById("jsv-dom-submit");
    const payload = {
      domain: document.getElementById("jsv-dom-input").value.trim(),
      consent_granted: document.getElementById("jsv-dom-consent").checked,
      include_rdap: document.getElementById("jsv-dom-rdap").checked,
    };
    if (!payload.domain) {
      showError("jsv-dom-error", "Enter a public domain name, email address, or URL.");
      return;
    }
    btn.disabled = true;
    try {
      const resp = await fetch("/api/verification/domain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Domain inspection failed.");
      jsvState.results.domain = data;
      renderDomainReport(data);
      await refreshSynthesis(data);
    } catch (err) {
      showError("jsv-dom-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function submitCompare(e) {
    e.preventDefault();
    hideError("jsv-cmp-error");
    const btn = document.getElementById("jsv-cmp-submit");
    const payload = {
      original_listing: {
        source_platform: document.getElementById("jsv-orig-platform").value.trim(),
        company_name: document.getElementById("jsv-orig-company").value.trim(),
        job_title: document.getElementById("jsv-orig-title").value.trim(),
        salary: document.getElementById("jsv-orig-salary").value.trim(),
        location: document.getElementById("jsv-orig-location").value.trim(),
        experience_requirement: document.getElementById("jsv-orig-exp").value.trim(),
        employment_type: document.getElementById("jsv-orig-type").value.trim(),
        work_mode: document.getElementById("jsv-orig-mode").value.trim(),
        recruiter_email: document.getElementById("jsv-orig-email").value.trim(),
        job_id: document.getElementById("jsv-orig-id").value.trim(),
        interview_process: document.getElementById("jsv-orig-interview").value.trim(),
        payment_requirements: document.getElementById("jsv-orig-payment").value.trim(),
        job_description: document.getElementById("jsv-orig-desc").value.trim(),
      },
      received_offer: {
        source_platform: document.getElementById("jsv-rec-platform").value.trim(),
        company_name: document.getElementById("jsv-rec-company").value.trim(),
        job_title: document.getElementById("jsv-rec-title").value.trim(),
        salary: document.getElementById("jsv-rec-salary").value.trim(),
        location: document.getElementById("jsv-rec-location").value.trim(),
        experience_requirement: document.getElementById("jsv-rec-exp").value.trim(),
        employment_type: document.getElementById("jsv-rec-type").value.trim(),
        work_mode: document.getElementById("jsv-rec-mode").value.trim(),
        recruiter_email: document.getElementById("jsv-rec-email").value.trim(),
        job_id: document.getElementById("jsv-rec-id").value.trim(),
        interview_process: document.getElementById("jsv-rec-interview").value.trim(),
        payment_requirements: document.getElementById("jsv-rec-payment").value.trim(),
        job_description: document.getElementById("jsv-rec-desc").value.trim(),
      },
    };
    btn.disabled = true;
    try {
      const resp = await fetch("/api/verification/compare", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Comparison failed.");
      jsvState.results.compare = data;
      renderCompareReport(data);
      await refreshSynthesis(data);
    } catch (err) {
      showError("jsv-cmp-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function submitDocument(e) {
    e.preventDefault();
    hideError("jsv-doc-error");
    const file = jsvState.selectedFile;
    if (!file) {
      showError("jsv-doc-error", "Select a PDF file (or run Sample 6 Demo PDF) before analyzing.");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      showError("jsv-doc-error", "PDF file exceeds the 5 MB size limit.");
      return;
    }

    const formData = new FormData();
    formData.append("pdf_file", file);
    formData.append("claimed_company", document.getElementById("jsv-doc-company").value.trim());
    formData.append("compare_fingerprint", document.getElementById("jsv-doc-hash").value.trim());

    const btn = document.getElementById("jsv-doc-submit");
    btn.disabled = true;
    try {
      const resp = await fetch("/api/verification/document", {
        method: "POST",
        body: formData,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "PDF analysis failed.");
      jsvState.results.document = data;
      renderDocumentReport(data);
      await refreshSynthesis(data);
    } catch (err) {
      showError("jsv-doc-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runSamplePdfDemo() {
    hideError("jsv-doc-error");
    const btn = document.getElementById("jsv-doc-demo-btn");
    btn.disabled = true;
    try {
      const resp = await fetch("/api/verification/sample-pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          claimed_company: document.getElementById("jsv-doc-company").value.trim() || "Zenith FinTech Solutions",
          compare_fingerprint: document.getElementById("jsv-doc-hash").value.trim(),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Sample PDF failed.");
      jsvState.results.document = data;
      renderDocumentReport(data);
      await refreshSynthesis(data);
    } catch (err) {
      showError("jsv-doc-error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function resetModule(modKey) {
    if (modKey === "platform") {
      document.getElementById("jsv-platform-form").reset();
      hideError("jsv-plat-error");
      document.getElementById("jsv-plat-empty").hidden = false;
      document.getElementById("jsv-plat-body").hidden = true;
      jsvState.results.platform = null;
    } else if (modKey === "company") {
      document.getElementById("jsv-company-form").reset();
      hideError("jsv-comp-error");
      document.getElementById("jsv-comp-empty").hidden = false;
      document.getElementById("jsv-comp-body").hidden = true;
      jsvState.results.company = null;
    } else if (modKey === "domain") {
      document.getElementById("jsv-domain-form").reset();
      hideError("jsv-dom-error");
      document.getElementById("jsv-dom-empty").hidden = false;
      document.getElementById("jsv-dom-body").hidden = true;
      jsvState.results.domain = null;
    } else if (modKey === "compare") {
      document.getElementById("jsv-compare-form").reset();
      hideError("jsv-cmp-error");
      document.getElementById("jsv-cmp-report").hidden = true;
      jsvState.results.compare = null;
    } else if (modKey === "document") {
      document.getElementById("jsv-doc-form").reset();
      jsvState.selectedFile = null;
      document.getElementById("jsv-drop-label").textContent = "Drop PDF offer letter here or click to select";
      document.getElementById("jsv-drop-meta").textContent = "MAX 5 MB · MAX 20 PAGES · IN-MEMORY ONLY";
      hideError("jsv-doc-error");
      document.getElementById("jsv-doc-empty").hidden = false;
      document.getElementById("jsv-doc-body").hidden = true;
      jsvState.results.document = null;
    }
    refreshSynthesis(null);
  }

  function clearAllSession() {
    ["platform", "company", "domain", "compare", "document"].forEach(resetModule);
    jsvState.synthesis = null;
    jsvState.caseId = generateCaseId();
    document.getElementById("jsv-case-id").textContent = jsvState.caseId;
    document.getElementById("jsv-unified-report").hidden = true;
    document.getElementById("jsv-sample-selector").value = "";
    document.getElementById("jsv-sample-notice").hidden = true;
    renderReportingAssistant();
  }

  /* ------------------------------------------------------------------------
     Initialize Listeners Once (Strictly Scoped to #view-verification)
     ------------------------------------------------------------------------ */
  function initVerification() {
    if (jsvState.initialized) return;
    const root = document.getElementById("view-verification");
    if (!root) return;
    jsvState.initialized = true;

    jsvState.caseId = generateCaseId();
    document.getElementById("jsv-case-id").textContent = jsvState.caseId;

    root.querySelectorAll("[data-jsv-tab]").forEach((btn) => {
      btn.addEventListener("click", () => switchModuleTab(btn.getAttribute("data-jsv-tab")));
    });

    root.querySelectorAll("[data-jsv-reset]").forEach((btn) => {
      btn.addEventListener("click", () => resetModule(btn.getAttribute("data-jsv-reset")));
    });

    document.getElementById("jsv-sample-selector").addEventListener("change", (e) => {
      if (e.target.value) applyVerificationSample(e.target.value);
    });

    document.getElementById("jsv-platform-form").addEventListener("submit", submitPlatform);
    document.getElementById("jsv-company-form").addEventListener("submit", submitCompany);
    document.getElementById("jsv-domain-form").addEventListener("submit", submitDomain);
    document.getElementById("jsv-compare-form").addEventListener("submit", submitCompare);
    document.getElementById("jsv-doc-form").addEventListener("submit", submitDocument);
    document.getElementById("jsv-doc-demo-btn").addEventListener("click", runSamplePdfDemo);

    // Drag-and-drop & file picker
    const dropzone = document.getElementById("jsv-dropzone");
    const fileInput = document.getElementById("jsv-doc-file");

    const setFile = (file) => {
      if (!file) return;
      jsvState.selectedFile = file;
      document.getElementById("jsv-drop-label").textContent = file.name;
      document.getElementById("jsv-drop-meta").textContent =
        `${(file.size / 1024).toFixed(1)} KB · READY FOR IN-MEMORY INSPECTION`;
    };

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) setFile(fileInput.files[0]);
    });
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        setFile(e.dataTransfer.files[0]);
      }
    });

    document.getElementById("jsv-download-incident-btn").addEventListener("click", downloadVerificationReport);
    document.getElementById("jsv-download-unified-btn").addEventListener("click", downloadVerificationReport);
    document.getElementById("jsv-clear-session-btn").addEventListener("click", clearAllSession);

    loadVerificationSamples();
    renderReportingAssistant();
  }

  document.addEventListener("DOMContentLoaded", initVerification);
})();
