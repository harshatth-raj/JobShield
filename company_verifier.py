"""
JobShield Company Identity Verifier (Module 2)
==============================================

Analyzes recruiter email domains against independently confirmed official company
domains using exact matching, subdomain checks, consumer webmail detection, and
difflib/homoglyph lookalike similarity analysis.
"""

from __future__ import annotations

import difflib
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from detector import FREE_EMAIL_DOMAINS


MCA_PORTAL_URL = "https://www.mca.gov.in/"
CIN_PATTERN = re.compile(r"^[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}$", re.IGNORECASE)


def _normalize_domain_input(raw_url_or_domain: str) -> str:
    """Extract normalized lowercase hostname from a domain or URL."""
    val = raw_url_or_domain.strip()
    if not val:
        return ""
    candidate = val if "://" in val else f"https://{val}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
        if host.startswith("www.") and host.count(".") >= 2:
            host = host[4:]
        return host
    except ValueError:
        return ""


def _root_domain(host: str) -> str:
    """Return simplified two-label root (handling common .co.in / .org.in ccSLDs)."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"co", "org", "ac", "gov", "net", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _deobfuscate_homoglyphs(label: str) -> str:
    """Normalize common visual lookalike substitutions for comparison."""
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a"})
    cleaned = label.lower().translate(table)
    cleaned = cleaned.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", cleaned)


def verify_company_identity(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate recruiter identity alignment with claimed company details."""
    company_name = str(payload.get("claimed_company_name") or "").strip()
    recruiter_email = str(payload.get("recruiter_email") or "").strip()
    official_website = str(payload.get("official_website") or "").strip()
    company_cin = str(payload.get("company_cin") or "").strip()
    reg_confirmed = bool(payload.get("registration_manually_confirmed", False))
    official_contact = str(payload.get("official_contact_info") or "").strip()

    email_domain = ""
    if "@" in recruiter_email:
        email_domain = recruiter_email.rsplit("@", 1)[1].lower().strip(".")
        if email_domain.startswith("www.") and email_domain.count(".") >= 2:
            email_domain = email_domain[4:]

    official_domain = _normalize_domain_input(official_website)
    email_root = _root_domain(email_domain) if email_domain else ""
    official_root = _root_domain(official_domain) if official_domain else ""

    is_personal_email = bool(email_domain and (email_domain in FREE_EMAIL_DOMAINS or email_root in FREE_EMAIL_DOMAINS))
    similarity_ratio = 0.0
    classification = "Official domain not established"
    matrix_result = "Unverified"
    findings: list[dict[str, Any]] = []
    explanation_parts: list[str] = []

    if not email_domain:
        findings.append({
            "severity": "medium",
            "code": "COMP-NO-EMAIL",
            "title": "Recruiter email address missing or invalid",
            "detail": "A valid recruiter email address is required to evaluate sender domain alignment.",
        })
        explanation_parts.append("No valid recruiter email domain was provided.")
    elif is_personal_email:
        classification = "Personal email provider"
        matrix_result = "Suspicious indicator"
        findings.append({
            "severity": "medium",
            "code": "COMP-PERSONAL-EMAIL",
            "title": f"Consumer webmail domain (@{email_domain})",
            "detail": "Corporate HR teams rarely conduct official hiring through free personal webmail accounts.",
        })
        explanation_parts.append(
            f"The recruiter email uses a personal webmail provider (@{email_domain}) rather than a corporate domain."
        )
    elif not official_domain:
        classification = "Official domain not established"
        matrix_result = "Unverified"
        explanation_parts.append(
            f"Recruiter domain '@{email_domain}' was extracted, but no independently confirmed official company website was supplied. "
            "JobShield does not guess official domains from a company name."
        )
    else:
        # Compare email_domain and official_domain
        if email_domain == official_domain or email_root == official_root:
            if email_domain == official_domain:
                classification = "Domain match"
                explanation_parts.append(
                    f"Recruiter email domain '@{email_domain}' exactly matches the confirmed official domain '{official_domain}'."
                )
            else:
                classification = "Domain match"
                explanation_parts.append(
                    f"Recruiter email domain '@{email_domain}' is a valid subdomain/sibling under official domain '{official_root}'."
                )
            matrix_result = "Match"
            similarity_ratio = 1.0
        else:
            # Compute similarity on domain labels
            email_label = email_root.split(".", 1)[0]
            official_label = official_root.split(".", 1)[0]
            raw_ratio = difflib.SequenceMatcher(None, email_root, official_root).ratio()
            label_ratio = difflib.SequenceMatcher(None, email_label, official_label).ratio()
            deobf_match = (
                _deobfuscate_homoglyphs(email_label) == _deobfuscate_homoglyphs(official_label)
                and bool(official_label)
            )
            brand_prefix_spoof = bool(
                official_label
                and len(official_label) >= 4
                and official_label in email_domain
                and email_root != official_root
            )
            similarity_ratio = round(max(raw_ratio, label_ratio), 3)

            if deobf_match or label_ratio >= 0.78 or brand_prefix_spoof:
                classification = "Possible impersonation"
                matrix_result = "Suspicious indicator"
                findings.append({
                    "severity": "high",
                    "code": "COMP-LOOKALIKE-DOMAIN",
                    "title": f"Potential lookalike or impersonation domain (@{email_domain})",
                    "detail": (
                        f"Domain '@{email_domain}' resembles official domain '{official_domain}' "
                        f"(similarity {int(similarity_ratio * 100)}%) without sharing the official root '{official_root}'."
                    ),
                })
                explanation_parts.append(
                    f"Recruiter domain '@{email_domain}' exhibits strong similarity or brand-token overlap with '{official_domain}' "
                    "while resolving to a different root domain."
                )
            else:
                classification = "Domain mismatch"
                matrix_result = "Discrepancy"
                findings.append({
                    "severity": "medium",
                    "code": "COMP-DOMAIN-MISMATCH",
                    "title": f"Domain mismatch (@{email_domain} vs {official_domain})",
                    "detail": (
                        "Recruiter email domain differs from the confirmed company website. "
                        "Note: legitimate third-party staffing agencies may use separate corporate domains, so confirm agency authorization independently."
                    ),
                })
                explanation_parts.append(
                    f"Recruiter domain '@{email_domain}' does not match '{official_domain}'. "
                    "Third-party recruitment agencies are not automatically fraudulent for using distinct domains, "
                    "so verify directly with the hiring company's official HR contact."
                )

    # Registration / CIN formatting & manual confirmation handling (never invent CINs)
    cin_format_valid = bool(company_cin and CIN_PATTERN.match(company_cin))
    if company_cin and not cin_format_valid:
        findings.append({
            "severity": "low",
            "code": "COMP-CIN-FORMAT",
            "title": "CIN format does not match standard 21-character Indian MCA pattern",
            "detail": "Standard Indian Corporate Identification Numbers follow 21 alphanumeric characters (e.g., L/U + 5 digits + 2 letters + 4 digits + 3 letters + 6 digits).",
        })

    if reg_confirmed:
        registration_status = "User-confirmed (manual verification recorded)"
        registration_matrix_state = "User-confirmed"
    elif company_cin:
        registration_status = "CIN provided — requires manual confirmation on MCA portal"
        registration_matrix_state = "Unverified"
    else:
        registration_status = "Unverified — independent corporate registry check recommended"
        registration_matrix_state = "Unverified"

    return {
        "module": "company",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "claimed_company_name": company_name or "Unspecified organization",
        "recruiter_email_domain": email_domain or "—",
        "official_company_domain": official_domain or "Not established",
        "official_root_domain": official_root or "—",
        "domain_classification": classification,
        "matrix_result": matrix_result,
        "similarity_score": similarity_ratio,
        "is_personal_email": is_personal_email,
        "company_cin": company_cin or "Not provided",
        "cin_format_valid": cin_format_valid if company_cin else None,
        "registration_manually_confirmed": reg_confirmed,
        "registration_status": registration_status,
        "registration_matrix_state": registration_matrix_state,
        "official_contact_supplied": bool(official_contact),
        "explanation": " ".join(explanation_parts),
        "security_findings": findings,
        "verification_resources": [
            {
                "label": "Ministry of Corporate Affairs (MCA) Company Search",
                "url": MCA_PORTAL_URL,
                "note": "Confirm legal incorporation status independently. A registered company does not guarantee a specific job offer is genuine.",
            },
        ],
        "caution_note": (
            "A verified corporate registration or matching company name does not prove an individual job offer is genuine; "
            "scammers frequently impersonate legally registered corporations."
        ),
    }
