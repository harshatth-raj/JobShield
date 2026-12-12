"""
JobShield Cross-Source Job Comparator (Module 4)
================================================

Compares an Original Job Listing against a Received Recruitment Offer across
13 structured evidence dimensions, with Indian/global salary normalization,
safe missing-data handling, and separate discrepancy reporting.
"""

from __future__ import annotations

import difflib
import re
from datetime import datetime, timezone
from typing import Any

from detector import analyze_offer


COMPARISON_FIELDS: list[tuple[str, str]] = [
    ("source_platform", "Source platform"),
    ("company_name", "Company name"),
    ("job_title", "Job title"),
    ("salary", "Salary"),
    ("location", "Location"),
    ("experience_requirement", "Experience requirement"),
    ("employment_type", "Employment type"),
    ("work_mode", "Work mode"),
    ("recruiter_email", "Recruiter email"),
    ("interview_process", "Interview process"),
    ("payment_requirements", "Payment requirements"),
    ("job_id", "Job ID"),
    ("job_description", "Job description"),
]

TITLE_SYNONYM_GROUPS: list[set[str]] = [
    {"software developer", "software engineer", "sde", "software development engineer"},
    {"frontend developer", "front end developer", "ui developer"},
    {"backend developer", "back end developer", "server engineer"},
    {"qa engineer", "quality assurance engineer", "test engineer", "sdet"},
    {"hr executive", "human resources executive", "talent acquisition specialist", "recruiter"},
]

NO_PAYMENT_TOKENS = {"none", "no", "nil", "n/a", "na", "no fee", "no fees", "zero", "free", "0"}
NO_INTERVIEW_PATTERNS = re.compile(r"\b(?:no\s+interview|without\s+interview|direct\s+selection|instant\s+offer)\b", re.I)


def _normalize_text(val: str) -> str:
    cleaned = re.sub(r"\s+", " ", val.strip().lower())
    return cleaned


def _expand_title_abbreviations(title: str) -> str:
    norm = _normalize_text(title)
    norm = re.sub(r"\bjr\.?\b", "junior", norm)
    norm = re.sub(r"\bsr\.?\b", "senior", norm)
    norm = re.sub(r"\bengg?\.?\b", "engineer", norm)
    norm = re.sub(r"\bdev\.?\b", "developer", norm)
    return norm


def parse_salary_range(raw: str) -> dict[str, Any]:
    """
    Parse salary text into annual normalized bounds when currency and pay period
    are explicitly present. Never guesses missing currency or period.
    """
    text = _normalize_text(raw)
    if not text:
        return {"parsed": False, "reason": "empty"}

    # Detect currency
    currency = None
    if any(tok in text for tok in ("₹", "rs", "inr", "lpa", "lakh", "lakhs", "lac", "lacs")):
        currency = "INR"
    elif "$" in text or "usd" in text:
        currency = "USD"
    elif "€" in text or "eur" in text:
        currency = "EUR"
    elif "£" in text or "gbp" in text:
        currency = "GBP"

    # Detect period
    period = None
    if any(tok in text for tok in ("lpa", "per annum", "p.a", "pa", "annual", "annually", "per year", "/year", "/yr", "a year")):
        period = "annual"
    elif any(tok in text for tok in ("per month", "monthly", "p.m", "/month", "/mo", "a month")):
        period = "monthly"
    elif any(tok in text for tok in ("per week", "weekly", "/week", "/wk")):
        period = "weekly"
    elif any(tok in text for tok in ("per hour", "hourly", "/hr", "/hour")):
        period = "hourly"
    elif any(tok in text for tok in ("per day", "daily", "/day", "a day")):
        period = "daily"

    # Extract numeric values (supports commas and decimals)
    nums_raw = re.findall(r"\d+(?:,\d+)*(?:\.\d+)?", text)
    if not nums_raw:
        return {"parsed": False, "reason": "no_numbers"}

    values = [float(n.replace(",", "")) for n in nums_raw[:2]]
    low = min(values)
    high = max(values) if len(values) > 1 else low

    # Handle Lakhs / LPA multiplier
    is_lakh = any(tok in text for tok in ("lpa", "lakh", "lakhs", "lac", "lacs"))
    is_k = bool(re.search(r"\d\s*k\b", text))
    if is_lakh:
        low *= 100_000
        high *= 100_000
        if period is None:
            period = "annual"
        if currency is None:
            currency = "INR"
    elif is_k:
        low *= 1_000
        high *= 1_000

    if currency is None or period is None:
        return {
            "parsed": False,
            "reason": "ambiguous_currency_or_period",
            "currency": currency,
            "period": period,
        }

    # Normalize to annual figures ONLY when period is explicit
    multiplier = {"annual": 1.0, "monthly": 12.0, "weekly": 52.0, "daily": 260.0, "hourly": 2080.0}[period]
    return {
        "parsed": True,
        "currency": currency,
        "period": period,
        "annual_min": round(low * multiplier, 2),
        "annual_max": round(high * multiplier, 2),
    }


def _compare_salary(orig: str, offer: str) -> tuple[str, str]:
    o_norm = _normalize_text(orig)
    r_norm = _normalize_text(offer)
    if o_norm == r_norm:
        return "Match", "Salary terms match identically across both sources."

    p_orig = parse_salary_range(orig)
    p_off = parse_salary_range(offer)

    if not p_orig["parsed"] or not p_off["parsed"]:
        return (
            "Requires manual review",
            "Currency or pay period is ambiguous on one or both sides; JobShield avoids guessing salary periods.",
        )

    if p_orig["currency"] != p_off["currency"]:
        return (
            "Requires manual review",
            f"Currencies differ ({p_orig['currency']} vs {p_off['currency']}); verify exchange rates manually.",
        )

    o_min, o_max = p_orig["annual_min"], p_orig["annual_max"]
    r_min, r_max = p_off["annual_min"], p_off["annual_max"]

    # Check overlap or close proximity
    if o_min == r_min and o_max == r_max:
        return "Match", f"Normalized annual compensation matches ({p_orig['currency']} {int(o_min):,}–{int(o_max):,}/yr)."

    overlap = max(o_min, r_min) <= min(o_max, r_max)
    if overlap:
        return "Similar", "Salary ranges overlap after annual normalization; minor variance may reflect variable pay."

    baseline = max(o_max, 1.0)
    ratio = r_min / baseline
    if ratio >= 1.75 or ratio <= 0.5:
        return (
            "Mismatch",
            f"Substantial compensation jump or drop ({int(o_min):,}–{int(o_max):,} vs {int(r_min):,}–{int(r_max):,} {p_orig['currency']}/yr). "
            "Inflated salary offers are a common lure in recruitment scams, though legitimate role upgrades are possible.",
        )

    return (
        "Mismatch",
        f"Normalized compensation differs ({int(o_min):,}–{int(o_max):,} vs {int(r_min):,}–{int(r_max):,} {p_orig['currency']}/yr). Confirm revised terms directly.",
    )


def _compare_field(field_key: str, orig_val: str, offer_val: str) -> tuple[str, str, bool]:
    """Return (status, explanation, is_security_significant)."""
    orig = orig_val.strip()
    offer = offer_val.strip()

    if not orig or not offer:
        return (
            "Not available",
            "Information was not provided on both sides; missing fields are not treated as mismatches.",
            False,
        )

    o_norm = _normalize_text(orig)
    r_norm = _normalize_text(offer)

    if field_key == "salary":
        status, expl = _compare_salary(orig, offer)
        return status, expl, status == "Mismatch"

    if field_key == "payment_requirements":
        orig_none = o_norm in NO_PAYMENT_TOKENS
        offer_none = r_norm in NO_PAYMENT_TOKENS
        if orig_none and offer_none:
            return "Match", "Neither source requires candidate payments.", False
        if orig_none and not offer_none:
            return (
                "Mismatch",
                "Original listing specified no payment, whereas the received offer introduces a payment/fee requirement—a high-risk advance-fee fraud indicator.",
                True,
            )
        if not offer_none:
            return (
                "Requires manual review",
                "Both entries reference payment terms. Legitimate employers do not charge onboarding or registration fees.",
                True,
            )
        return "Mismatch", "Payment terms differ between listing and offer.", True

    if field_key == "interview_process":
        if o_norm == r_norm:
            if NO_INTERVIEW_PATTERNS.search(r_norm):
                return (
                    "Requires manual review",
                    "Both mention no-interview hiring, which requires independent verification.",
                    True,
                )
            return "Match", "Interview process aligns across both sources.", False
        if NO_INTERVIEW_PATTERNS.search(r_norm) and not NO_INTERVIEW_PATTERNS.search(o_norm):
            return (
                "Mismatch",
                "Original listing described an interview process, but the received offer skips interviews—a frequent indicator of automated recruitment scams.",
                True,
            )
        ratio = difflib.SequenceMatcher(None, o_norm, r_norm).ratio()
        if ratio >= 0.72:
            return "Similar", "Interview descriptions are broadly consistent with minor phrasing differences.", False
        return "Mismatch", "Interview procedures differ between the original listing and received offer.", True

    if field_key == "job_title":
        o_title = _expand_title_abbreviations(orig)
        r_title = _expand_title_abbreviations(offer)
        if o_title == r_title:
            return "Match", "Job titles match after whitespace and abbreviation normalization.", False
        for group in TITLE_SYNONYM_GROUPS:
            if o_title in group and r_title in group:
                return "Similar", "Job titles reflect common industry role naming variations.", False
        ratio = difflib.SequenceMatcher(None, o_title, r_title).ratio()
        if ratio >= 0.75 or o_title in r_title or r_title in o_title:
            return "Similar", "Job titles are closely related.", False
        return "Mismatch", "Job title in the offer differs substantially from the original listing.", True

    if field_key == "recruiter_email":
        if o_norm == r_norm:
            return "Match", "Recruiter email addresses match.", False
        o_dom = o_norm.rsplit("@", 1)[1] if "@" in o_norm else ""
        r_dom = r_norm.rsplit("@", 1)[1] if "@" in r_norm else ""
        if o_dom and r_dom and o_dom == r_dom:
            return "Similar", f"Different recruiter mailbox within the same domain (@{r_dom}).", False
        return (
            "Mismatch",
            "Recruiter email differs from the original listing contact; verify sender authorization independently.",
            True,
        )

    if field_key == "job_description":
        if o_norm == r_norm:
            return "Match", "Descriptions match word-for-word.", False
        ratio = difflib.SequenceMatcher(None, o_norm[:3000], r_norm[:3000]).ratio()
        if ratio >= 0.65:
            return "Similar", f"Descriptions share strong textual overlap ({int(ratio * 100)}% similarity).", False
        return (
            "Mismatch",
            f"Offer description diverges significantly from the original job posting ({int(ratio * 100)}% similarity).",
            True,
        )

    if field_key in ("location", "work_mode"):
        if o_norm == r_norm:
            return "Match", f"{field_key.replace('_', ' ').title()} matches.", False
        ratio = difflib.SequenceMatcher(None, o_norm, r_norm).ratio()
        if ratio >= 0.75 or o_norm in r_norm or r_norm in o_norm:
            return "Similar", "Minor formatting difference in location/work mode.", False
        return (
            "Mismatch",
            "Location or work mode changed between listing and offer. Confirm with official HR, as remote shifts can occur legitimately or be used as bait.",
            False,
        )

    # Default structured text fields (company_name, source_platform, experience_requirement, employment_type, job_id)
    if o_norm == r_norm:
        return "Match", "Values match cleanly.", False
    ratio = difflib.SequenceMatcher(None, o_norm, r_norm).ratio()
    if field_key != "job_id" and ratio >= 0.78:
        return "Similar", "Values are substantially similar with minor wording differences.", False

    is_sig = field_key in ("company_name", "job_id")
    return "Mismatch", "Values do not match across the original listing and received offer.", is_sig


def compare_evidence(payload: dict[str, Any]) -> dict[str, Any]:
    """Compare original listing and received offer dictionaries without altering Workspace risk weights."""
    original = payload.get("original_listing") or {}
    received = payload.get("received_offer") or {}
    if not isinstance(original, dict) or not isinstance(received, dict):
        raise ValueError("Both 'original_listing' and 'received_offer' must be objects.")

    rows: list[dict[str, Any]] = []
    counts = {
        "Match": 0,
        "Similar": 0,
        "Mismatch": 0,
        "Not available": 0,
        "Requires manual review": 0,
    }
    significant_findings: list[dict[str, str]] = []

    for key, label in COMPARISON_FIELDS:
        orig_val = str(original.get(key) or "").strip()
        offer_val = str(received.get(key) or "").strip()
        status, explanation, is_sig = _compare_field(key, orig_val, offer_val)
        counts[status] += 1

        rows.append({
            "field_key": key,
            "field_label": label,
            "original_value": orig_val or "—",
            "received_value": offer_val or "—",
            "status": status,
            "explanation": explanation,
        })

        if is_sig or status == "Mismatch":
            significant_findings.append({
                "field": label,
                "status": status,
                "detail": explanation,
            })

    comparable_fields = (
        counts["Match"]
        + counts["Similar"]
        + counts["Mismatch"]
        + counts["Requires manual review"]
    )

    # Separate existing JobShield fraud risk assessment on received offer
    offer_message_combined = "\n".join(
        p
        for p in (
            str(received.get("job_description") or "").strip(),
            f"Interview process: {received.get('interview_process')}" if received.get("interview_process") else "",
            f"Payment requirement: {received.get('payment_requirements')}" if received.get("payment_requirements") else "",
            f"Salary: {received.get('salary')}" if received.get("salary") else "",
        )
        if p
    )
    fraud_assessment = analyze_offer({
        "company_name": str(received.get("company_name") or original.get("company_name") or "").strip(),
        "recruiter_email": str(received.get("recruiter_email") or "").strip(),
        "job_role": str(received.get("job_title") or "").strip(),
        "message": offer_message_combined,
    })

    next_steps: list[str] = []
    if any(r["field_key"] == "payment_requirements" and r["status"] in ("Mismatch", "Requires manual review") for r in rows):
        next_steps.append("Do not pay any registration, training, or onboarding fee introduced in the offer.")
    if any(r["field_key"] == "interview_process" and r["status"] == "Mismatch" for r in rows):
        next_steps.append("Do not trust an instant offer that bypasses the interview stages advertised on the official posting.")
    if counts["Mismatch"] > 0:
        next_steps.append("Contact the company through its independently verified careers website to confirm whether the offer details are genuine.")
    else:
        next_steps.append("Even when fields align, verify the recruiter's domain and corporate registration before sharing sensitive identity documents.")

    return {
        "module": "compare",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rows": rows,
        "summary": {
            "total_fields": len(COMPARISON_FIELDS),
            "comparable_fields": comparable_fields,
            "matching_fields": counts["Match"],
            "similar_fields": counts["Similar"],
            "mismatched_fields": counts["Mismatch"],
            "manual_review_fields": counts["Requires manual review"],
            "unavailable_fields": counts["Not available"],
        },
        "significant_findings": significant_findings,
        "recommended_next_steps": next_steps,
        "fraud_assessment": fraud_assessment,
    }
