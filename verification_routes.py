"""
JobShield Verification Blueprint
================================

Isolated Flask Blueprint providing API endpoints for:
- Module 1: Job Portal Verification (/api/verification/platform)
- Module 2: Company Identity Verification (/api/verification/company)
- Module 3: Live Domain Intelligence (/api/verification/domain)
- Module 4: Cross-Source Job Comparison (/api/verification/compare)
- Module 5: Digital Evidence Lab (/api/verification/document)
- Sample Verification Scenarios (/api/verification/samples)
- Synthesis of Dual Assessment, 19-row Forensic Matrix & Social Engineering Analysis
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify, request

from company_verifier import verify_company_identity
from detector import analyze_offer
from document_analyzer import MAX_PDF_BYTES, analyze_pdf_document
from domain_intelligence import inspect_domain
from evidence_comparator import compare_evidence
from platform_verifier import verify_platform


verification_bp = Blueprint("verification", __name__, url_prefix="/api/verification")

SAMPLES_PATH = Path(__file__).resolve().parent / "samples" / "verification_samples.json"


def _build_minimal_demo_pdf_bytes() -> bytes:
    """Build a valid single-page demonstration PDF in memory for Sample 6."""
    lines = [
        "ZENITH FINTECH SOLUTIONS - PROVISIONAL OFFER LETTER (DEMONSTRATION SAMPLE)",
        "Candidate Notice: Direct selection without interview has been approved.",
        "Compensation: Earn $500 daily working 2 hours from home with guaranteed payout.",
        "Urgent Action: Act fast within 24 hours or forfeit your offer slot.",
        "Onboarding Fee: Submit a refundable registration fee of Rs. 3,500 via UPI.",
        "Verification Portal: http://zenith-hr-onboarding.xyz/verify-otp",
        "Identity Ask: Reply immediately with your OTP and bank account number.",
    ]
    stream_ops = ["BT", "/F1 11 Tf", "50 740 Td", "18 TL"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream_ops.append(f"({escaped}) Tj" if idx == 0 else f"T* ({escaped}) Tj")
    stream_ops.append("ET")
    stream_bytes = "\n".join(stream_ops).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
        + stream_bytes
        + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(buf)


def _check_nested_strings(obj: Any, max_str_len: int, depth: int = 0) -> str | None:
    if depth > 12:
        return "Request nesting depth exceeded."
    if isinstance(obj, str):
        if len(obj) > max_str_len:
            return f"Input value exceeds maximum length of {max_str_len} characters."
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or len(k) > 120:
                return "Invalid object key."
            err = _check_nested_strings(v, max_str_len, depth + 1)
            if err:
                return err
    elif isinstance(obj, list):
        if len(obj) > 200:
            return "Input list exceeds maximum item count."
        for item in obj:
            err = _check_nested_strings(item, max_str_len, depth + 1)
            if err:
                return err
    return None


def _validate_json_dict(max_str_len: int = 10000) -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, (jsonify({"error": "Request body must be a JSON object."}), 400)
    err = _check_nested_strings(data, max_str_len)
    if err:
        return None, (jsonify({"error": err}), 400)
    return data, None


def synthesize_verification_report(session_state: dict[str, Any]) -> dict[str, Any]:
    """
    Build the Dual Assessment, 19-row Forensic Verification Matrix, and
    Social Engineering Pattern Analysis strictly from submitted module outputs.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    platform = session_state.get("platform")
    company = session_state.get("company")
    domain = session_state.get("domain")
    compare = session_state.get("compare")
    document = session_state.get("document")

    # 1. Determine authoritative Fraud Risk Assessment using existing detector.py
    fraud_candidates = [
        m.get("fraud_assessment")
        for m in (platform, compare, document)
        if isinstance(m, dict) and isinstance(m.get("fraud_assessment"), dict)
    ]
    if fraud_candidates:
        # Pick highest observed risk score without altering detector weights
        fraud = max(fraud_candidates, key=lambda fa: fa.get("risk_score", 0))
    else:
        # Fallback minimal detector run on available company/email metadata
        email_dom = (company or {}).get("recruiter_email_domain", "")
        fraud = analyze_offer({
            "company_name": (company or {}).get("claimed_company_name", ""),
            "recruiter_email": f"recruiter@{email_dom}" if email_dom and email_dom != "—" else "",
            "website_url": (domain or {}).get("queried_domain", ""),
            "message": "",
        })

    # 2. Build 19-row Forensic Verification Matrix
    matrix: list[dict[str, Any]] = []

    def add_row(
        category: str,
        result: str,
        evidence: str,
        method: str,
        data_source: str,
        ts: str,
        explanation: str,
        applicable: bool = True,
    ) -> None:
        matrix.append({
            "category": category,
            "result": result,
            "evidence": evidence or "—",
            "method": method,
            "data_source": data_source,
            "timestamp": ts,
            "explanation": explanation,
            "applicable": applicable,
        })

    # Rows 1-4: Platform
    if platform:
        p_ts = platform.get("timestamp", now_iso)
        imp_hits = [f for f in platform.get("security_findings", []) if "IMPERSONATION" in f.get("code", "") or "NOT-OFFICIAL" in f.get("code", "") or "EMBEDDED" in f.get("code", "") or "PUNYCODE" in f.get("code", "")]
        add_row(
            "Platform hostname",
            platform.get("verification_state", "Unverified"),
            platform.get("actual_hostname", "—"),
            "Automatic (URL parser)",
            "User-submitted URL",
            p_ts,
            platform.get("platform_domain_status", ""),
        )
        add_row(
            "Platform impersonation indicators",
            "Suspicious indicator" if imp_hits else ("Match" if platform.get("matched_official_domain") else "Unverified"),
            ", ".join(f["title"] for f in imp_hits) if imp_hits else "None detected in hostname",
            "Automatic (Lexical heuristic)",
            "Official domain allowlist",
            p_ts,
            imp_hits[0]["detail"] if imp_hits else "No lookalike portal patterns detected in URL hostname.",
        )
        add_row(
            "Job listing availability",
            "Unverified",
            platform.get("listing_availability_status", "Listing availability unknown"),
            "User-assisted",
            "Manual verification required",
            p_ts,
            "JobShield does not scrape private or anti-bot protected portals; confirm live listing directly.",
        )
        has_id = platform.get("job_listing_id") and platform.get("job_listing_id") != "Not extracted"
        add_row(
            "Job listing identifier",
            "Technical record found" if has_id else "Not applicable",
            platform.get("job_listing_id", "Not extracted"),
            "Automatic (Regex extraction)",
            "Submitted URL path/query",
            p_ts,
            "Recognized job identifier extracted from URL." if has_id else "No recognizable listing ID pattern in URL.",
            applicable=bool(has_id or platform.get("detected_platform_key") in ("naukri", "linkedin", "indeed", "foundit", "internshala", "glassdoor")),
        )
    else:
        for cat in ("Platform hostname", "Platform impersonation indicators", "Job listing availability", "Job listing identifier"):
            add_row(cat, "Unverified", "Not submitted", "Automatic", "—", now_iso, "Run Portal Verification to inspect listing URL.", applicable=True)

    # Rows 5-8: Company Identity
    if company:
        c_ts = company.get("timestamp", now_iso)
        add_row(
            "Claimed company",
            "User-confirmed" if company.get("claimed_company_name") not in ("", "Unspecified organization") else "Unverified",
            company.get("claimed_company_name", "—"),
            "User-assisted",
            "User submission",
            c_ts,
            "Claimed organization recorded from submitted evidence.",
        )
        add_row(
            "Company registration",
            company.get("registration_matrix_state", "Unverified"),
            f"CIN: {company.get('company_cin', 'Not provided')}",
            "User-assisted",
            "MCA / Official Registry",
            c_ts,
            company.get("registration_status", "Requires independent check on MCA portal."),
        )
        rec_dom = company.get("recruiter_email_domain", "—")
        add_row(
            "Recruiter domain",
            "Suspicious indicator" if company.get("is_personal_email") else ("Technical record found" if rec_dom != "—" else "Unverified"),
            f"@{rec_dom}" if rec_dom != "—" else "—",
            "Automatic (Domain extraction)",
            "Recruiter email header",
            c_ts,
            "Consumer webmail provider detected." if company.get("is_personal_email") else "Corporate/custom sender domain extracted.",
        )
        add_row(
            "Official company domain match",
            company.get("matrix_result", "Unverified"),
            f"{company.get('domain_classification')} ({company.get('official_company_domain')})",
            "Automatic (difflib & root comparison)",
            "User-confirmed official site",
            c_ts,
            company.get("explanation", ""),
        )
    else:
        for cat in ("Claimed company", "Company registration", "Recruiter domain", "Official company domain match"):
            add_row(cat, "Unverified", "Not submitted", "User-assisted", "—", now_iso, "Run Company Identity module to inspect corporate alignment.")

    # Rows 9-13: Live Domain Intelligence
    if domain:
        d_ts = domain.get("timestamp", now_iso)
        if not domain.get("consent_granted"):
            for cat in ("DNS address records", "MX records", "SPF configuration", "DMARC configuration", "Domain age"):
                add_row(cat, "Unverified", "Lookup not performed (consent not granted)", "Live external (Consent required)", "Google Public DNS / RDAP", d_ts, "Enable explicit consent to query public DNS/RDAP.")
        else:
            a_state = domain.get("a_records", {}).get("state", "Service unavailable")
            aaaa_state = domain.get("aaaa_records", {}).get("state", "Service unavailable")
            addr_records = domain.get("a_records", {}).get("records", []) + domain.get("aaaa_records", {}).get("records", [])
            add_row(
                "DNS address records",
                _map_dns_state(a_state, aaaa_state),
                ", ".join(addr_records[:4]) if addr_records else a_state,
                "Live external (DNS JSON)",
                "dns.google/resolve",
                d_ts,
                f"A: {a_state}; AAAA: {aaaa_state}.",
            )
            mx = domain.get("mx_records", {})
            add_row(
                "MX records",
                _map_dns_state(mx.get("state", "Service unavailable")),
                ", ".join(mx.get("records", [])[:3]) if mx.get("records") else mx.get("state", "—"),
                "Live external (DNS JSON)",
                "dns.google/resolve",
                d_ts,
                "MX records show mail routing capability, not mailbox authenticity.",
            )
            spf = domain.get("spf", {})
            add_row(
                "SPF configuration",
                "Technical record found" if spf.get("present") else _map_dns_state(spf.get("state", "Records not found")),
                spf.get("record") or spf.get("state", "Records not found"),
                "Live external (TXT inspection)",
                "dns.google/resolve",
                d_ts,
                "SPF presence alone does not guarantee email authenticity.",
            )
            dmarc = domain.get("dmarc", {})
            add_row(
                "DMARC configuration",
                "Technical record found" if dmarc.get("present") else _map_dns_state(dmarc.get("state", "Records not found")),
                dmarc.get("record") or dmarc.get("state", "Records not found"),
                "Live external (TXT inspection)",
                "dns.google/resolve",
                d_ts,
                "DMARC policy presence does not validate individual messages without DKIM verification.",
            )
            rdap = domain.get("rdap")
            if rdap is None:
                add_row("Domain age", "Not applicable", "RDAP lookup not requested", "Live external (Optional)", "rdap.org", d_ts, "Enable RDAP option or check ICANN Lookup manually.", applicable=False)
            else:
                rdap_status = rdap.get("status", "Unknown")
                res = (
                    "Suspicious indicator"
                    if rdap.get("newly_registered_warning")
                    else ("Technical record found" if rdap_status == "Records found" else ("Service unavailable" if rdap_status in ("Timeout", "Service unavailable") else "Unverified"))
                )
                add_row(
                    "Domain age",
                    res,
                    f"{rdap.get('domain_age', 'Unknown')} (Reg: {rdap.get('registration_date', 'Unknown')})",
                    "Live external (RDAP)",
                    rdap.get("data_source", "rdap.org"),
                    rdap.get("lookup_timestamp", d_ts),
                    "Newly registered domains (<180 days) are contextual warnings, not proof of fraud." if rdap.get("newly_registered_warning") else "Public RDAP registration timeline.",
                )
    else:
        for cat in ("DNS address records", "MX records", "SPF configuration", "DMARC configuration", "Domain age"):
            add_row(cat, "Unverified", "Not queried", "Live external", "—", now_iso, "Run Domain Intelligence with explicit consent.")

    # Rows 14-17: Cross-Source Comparison
    if compare:
        cmp_ts = compare.get("timestamp", now_iso)
        rows_by_key = {r["field_key"]: r for r in compare.get("rows", [])}
        for key, cat in (
            ("job_title", "Job title consistency"),
            ("salary", "Salary consistency"),
            ("interview_process", "Interview process consistency"),
            ("payment_requirements", "Payment requirements"),
        ):
            r = rows_by_key.get(key, {})
            st = r.get("status", "Not available")
            mapped = (
                "Match" if st in ("Match", "Similar")
                else ("Discrepancy" if st == "Mismatch" else ("Unverified" if st in ("Not available", "Requires manual review") else "Not applicable"))
            )
            if key == "payment_requirements" and st in ("Mismatch", "Requires manual review"):
                mapped = "Suspicious indicator"
            add_row(
                cat,
                mapped,
                f"Orig: {r.get('original_value', '—')} | Offer: {r.get('received_value', '—')}",
                "Automatic (Cross-source comparator)",
                "Original listing vs Received offer",
                cmp_ts,
                r.get("explanation", ""),
                applicable=(st != "Not available"),
            )
    else:
        for cat in ("Job title consistency", "Salary consistency", "Interview process consistency", "Payment requirements"):
            add_row(cat, "Unverified", "Not compared", "Automatic", "—", now_iso, "Run Compare Evidence to cross-check listing vs offer.")

    # Row 18: Credential requests (from fraud assessment)
    cred_finding = next((f for f in fraud.get("findings", []) if f.get("module_key") == "sensitive_info"), None)
    add_row(
        "Credential requests",
        "Suspicious indicator" if cred_finding else ("Match" if fraud_candidates else "Unverified"),
        ", ".join(cred_finding.get("matched_evidence", [])) if cred_finding else ("No OTP/PIN/banking requests detected" if fraud_candidates else "No offer text analyzed"),
        "Automatic (detector.py)",
        "Submitted text / PDF",
        now_iso,
        cred_finding.get("explanation", "") if cred_finding else "No sensitive credential requests detected in analyzed text.",
    )

    # Row 19: Document fingerprint
    if document and document.get("ok"):
        doc_ts = document.get("timestamp", now_iso)
        add_row(
            "Document fingerprint",
            "Technical record found",
            f"SHA-256: {document.get('sha256', '—')[:24]}… ({document.get('file_size_bytes', 0):,} bytes)",
            "Automatic (hashlib SHA-256)",
            f"Uploaded PDF ({document.get('filename', '')})",
            doc_ts,
            "Cryptographic SHA-256 fingerprint computed for evidence integrity; confirms identical bytes, not employer authenticity.",
        )
    else:
        add_row(
            "Document fingerprint",
            "Not applicable" if not document else "Unverified",
            "No PDF analyzed",
            "Automatic (hashlib SHA-256)",
            "—",
            now_iso,
            "Upload a PDF offer letter in Evidence Lab to compute its SHA-256 fingerprint.",
            applicable=bool(document),
        )

    # 3. Verification Coverage calculation (Section 13)
    applicable_rows = [r for r in matrix if r["applicable"]]
    completed_states = {"Match", "Discrepancy", "Suspicious indicator", "Technical record found", "User-confirmed"}
    completed_count = sum(1 for r in applicable_rows if r["result"] in completed_states)
    manual_count = sum(1 for r in applicable_rows if r["result"] == "Unverified")
    unavailable_count = sum(1 for r in applicable_rows if r["result"] == "Service unavailable")
    not_applicable_count = sum(1 for r in matrix if not r["applicable"])
    applicable_total = len(applicable_rows)
    coverage_pct = round((completed_count / applicable_total) * 100) if applicable_total else 0

    # Recruiter identity summary
    if company:
        recruiter_identity = company.get("domain_classification", "Unverified")
    else:
        recruiter_identity = "Unverified"

    # 4. Social Engineering Pattern Analysis (Section 17) — evidence-supported only
    se_timeline = _build_social_engineering_analysis(fraud, platform, company, compare)

    return {
        "timestamp": now_iso,
        "dual_assessment": {
            "fraud_risk": {
                "risk_score": fraud.get("risk_score", 0),
                "raw_score": fraud.get("raw_score", 0),
                "risk_level": fraud.get("risk_level", "low"),
                "risk_classification": fraud.get("risk_classification", "Low Risk"),
                "indicator_count": fraud.get("indicator_count", 0),
                "sensitive_data_detected": fraud.get("sensitive_data_detected", False),
                "findings": fraud.get("findings", []),
            },
            "verification_coverage": {
                "coverage_percentage": coverage_pct,
                "completed_checks": completed_count,
                "applicable_checks": applicable_total,
                "manual_review_checks": manual_count,
                "unavailable_checks": unavailable_count,
                "not_applicable_checks": not_applicable_count,
                "recruiter_identity_status": recruiter_identity,
            },
        },
        "verification_matrix": matrix,
        "social_engineering_analysis": se_timeline,
    }


def _map_dns_state(primary_state: str, secondary_state: str | None = None) -> str:
    states = [primary_state] + ([secondary_state] if secondary_state else [])
    if "Records found" in states:
        return "Technical record found"
    if "NXDOMAIN" in states:
        return "Discrepancy"
    if any(s in ("Timeout", "Service unavailable") for s in states):
        return "Service unavailable"
    if "Lookup not performed" in states:
        return "Unverified"
    return "Unverified"


def _build_social_engineering_analysis(
    fraud: dict[str, Any],
    platform: dict[str, Any] | None,
    company: dict[str, Any] | None,
    compare: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Build evidence-grounded social engineering correlation items."""
    findings_by_key = {f.get("module_key"): f for f in fraud.get("findings", [])}
    items: list[dict[str, Any]] = []

    # 1. Recruiter impersonation
    imp_phrases: list[str] = []
    if company and company.get("domain_classification") in ("Possible impersonation", "Personal email provider", "Domain mismatch"):
        imp_phrases.append(f"{company['domain_classification']}: @{company.get('recruiter_email_domain')}")
    if platform:
        for pf in platform.get("security_findings", []):
            if "IMPERSONATION" in pf.get("code", "") or "NOT-OFFICIAL" in pf.get("code", ""):
                imp_phrases.append(pf.get("title", ""))
    if "personal_email" in findings_by_key:
        imp_phrases.extend(findings_by_key["personal_email"].get("matched_evidence", []))
    if imp_phrases:
        items.append({
            "stage": "01",
            "pattern": "Recruiter impersonation",
            "detected": True,
            "evidence": list(dict.fromkeys(imp_phrases)),
            "explanation": "Sender identity or portal domain diverges from established official employer channels.",
        })

    # 2. Attractive employment promise
    inc_phrases: list[str] = []
    if "income_promises" in findings_by_key:
        inc_phrases.extend(findings_by_key["income_promises"].get("matched_evidence", []))
    if compare:
        sal_row = next((r for r in compare.get("rows", []) if r["field_key"] == "salary"), None)
        if sal_row and sal_row.get("status") == "Mismatch":
            inc_phrases.append(f"Salary discrepancy: {sal_row['original_value']} → {sal_row['received_value']}")
    if inc_phrases:
        items.append({
            "stage": "02",
            "pattern": "Attractive employment promise",
            "detected": True,
            "evidence": inc_phrases,
            "explanation": "High compensation claims or inflated salary revisions are used to anchor candidate interest.",
        })

    # 3. Suspicious selection process
    sel_phrases: list[str] = []
    if "suspicious_hiring" in findings_by_key:
        sel_phrases.extend(findings_by_key["suspicious_hiring"].get("matched_evidence", []))
    if compare:
        int_row = next((r for r in compare.get("rows", []) if r["field_key"] == "interview_process"), None)
        if int_row and int_row.get("status") == "Mismatch":
            sel_phrases.append(f"Interview divergence: {int_row['original_value']} → {int_row['received_value']}")
    if sel_phrases:
        items.append({
            "stage": "03",
            "pattern": "Suspicious selection process",
            "detected": True,
            "evidence": sel_phrases,
            "explanation": "Bypassing interviews or relying solely on chat apps avoids standard employer verification.",
        })

    # 4. Psychological pressure
    if "urgency_tactics" in findings_by_key:
        items.append({
            "stage": "04",
            "pattern": "Psychological pressure",
            "detected": True,
            "evidence": findings_by_key["urgency_tactics"].get("matched_evidence", []),
            "explanation": "Artificial deadlines and scarcity claims pressure candidates to act before verifying.",
        })

    # 5. Advance payment demand
    pay_phrases: list[str] = []
    if "upfront_payment" in findings_by_key:
        pay_phrases.extend(findings_by_key["upfront_payment"].get("matched_evidence", []))
    if compare:
        pay_row = next((r for r in compare.get("rows", []) if r["field_key"] == "payment_requirements"), None)
        if pay_row and pay_row.get("status") in ("Mismatch", "Requires manual review"):
            pay_phrases.append(f"Offer payment term: {pay_row['received_value']}")
    if pay_phrases:
        items.append({
            "stage": "05",
            "pattern": "Advance payment demand",
            "detected": True,
            "evidence": list(dict.fromkeys(pay_phrases)),
            "explanation": "Requests for registration, onboarding, or deposit fees are the strongest financial fraud signal.",
        })

    # 6. Credential request
    if "sensitive_info" in findings_by_key:
        items.append({
            "stage": "06",
            "pattern": "Credential request",
            "detected": True,
            "evidence": findings_by_key["sensitive_info"].get("matched_evidence", []),
            "explanation": "Requests for OTPs, passwords, identity scans, or bank details create immediate account-takeover risk.",
        })

    return items


@verification_bp.route("/samples", methods=["GET"])
def api_verification_samples():
    """Return fictional demonstration verification scenarios."""
    try:
        payload = json.loads(SAMPLES_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return jsonify({"error": "Verification samples unavailable."}), 500
    return jsonify(payload), 200


@verification_bp.route("/platform", methods=["POST"])
def api_verification_platform():
    """Verify job portal URL and listing source."""
    data, err_resp = _validate_json_dict()
    if err_resp or data is None:
        return err_resp
    result = verify_platform(data)
    synthesis = synthesize_verification_report({"platform": result})
    return jsonify({**result, **synthesis}), 200


@verification_bp.route("/company", methods=["POST"])
def api_verification_company():
    """Verify recruiter email domain against confirmed company domain."""
    data, err_resp = _validate_json_dict(max_str_len=2000)
    if err_resp or data is None:
        return err_resp
    result = verify_company_identity(data)
    synthesis = synthesize_verification_report({"company": result})
    return jsonify({**result, **synthesis}), 200


@verification_bp.route("/domain", methods=["POST"])
def api_verification_domain():
    """Run explicit-consent live DNS and optional RDAP intelligence."""
    data, err_resp = _validate_json_dict(max_str_len=1000)
    if err_resp or data is None:
        return err_resp
    result = inspect_domain(data)
    synthesis = synthesize_verification_report({"domain": result})
    return jsonify({**result, **synthesis}), 200


@verification_bp.route("/compare", methods=["POST"])
def api_verification_compare():
    """Compare Original Job Listing against Received Recruitment Offer."""
    data, err_resp = _validate_json_dict()
    if err_resp or data is None:
        return err_resp
    try:
        result = compare_evidence(data)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    synthesis = synthesize_verification_report({"compare": result})
    return jsonify({**result, **synthesis}), 200


@verification_bp.route("/document", methods=["POST"])
def api_verification_document():
    """Analyze an uploaded PDF offer letter in memory (5 MB max)."""
    if "pdf_file" not in request.files:
        return jsonify({"error": "Attach a PDF file under the 'pdf_file' form field."}), 400

    uploaded = request.files["pdf_file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No PDF file selected."}), 400

    file_bytes = uploaded.read(MAX_PDF_BYTES + 1)
    if len(file_bytes) > MAX_PDF_BYTES:
        return jsonify({"error": "Uploaded PDF exceeds the 5 MB size limit."}), 413

    claimed_company = str(request.form.get("claimed_company") or "").strip()[:200]
    compare_fingerprint = str(request.form.get("compare_fingerprint") or "").strip()[:128]

    result = analyze_pdf_document(
        file_bytes=file_bytes,
        filename=uploaded.filename,
        claimed_company=claimed_company,
        compare_fingerprint=compare_fingerprint,
    )
    if not result.get("ok"):
        return jsonify(result), 400

    synthesis = synthesize_verification_report({"document": result})
    return jsonify({**result, **synthesis}), 200


@verification_bp.route("/sample-pdf", methods=["POST"])
def api_verification_sample_pdf():
    """Run Evidence Lab against an in-memory demonstration PDF (Sample 6)."""
    data = request.get_json(silent=True) or {}
    claimed_company = str(data.get("claimed_company") or "Zenith FinTech Solutions").strip()[:200]
    compare_fingerprint = str(data.get("compare_fingerprint") or "").strip()[:128]
    demo_bytes = _build_minimal_demo_pdf_bytes()
    result = analyze_pdf_document(
        file_bytes=demo_bytes,
        filename="zenith-demo-offer-letter.pdf",
        claimed_company=claimed_company,
        compare_fingerprint=compare_fingerprint,
    )
    synthesis = synthesize_verification_report({"document": result})
    return jsonify({**result, **synthesis, "is_demonstration_sample": True}), 200


@verification_bp.route("/synthesize", methods=["POST"])
def api_verification_synthesize():
    """Recompute combined Dual Assessment, Matrix, and SE Timeline across completed modules."""
    data, err_resp = _validate_json_dict(max_str_len=20000)
    if err_resp or data is None:
        return err_resp
    synthesis = synthesize_verification_report(data)
    return jsonify(synthesis), 200
