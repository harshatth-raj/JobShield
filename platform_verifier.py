"""
JobShield Platform Verifier (Module 1)
======================================

Validates recruitment listing URLs, identifies official job portals using strict
root-domain and subdomain matching, extracts recognizable listing IDs without
inventing data, and detects portal impersonation or URL obfuscation indicators.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

from detector import SUSPICIOUS_TLDS, URL_SHORTENERS, analyze_offer


OFFICIAL_PLATFORM_DOMAINS: dict[str, tuple[str, ...]] = {
    "naukri": ("naukri.com",),
    "linkedin": ("linkedin.com",),
    "indeed": ("indeed.com", "indeed.co.in"),
    "foundit": ("foundit.in",),
    "internshala": ("internshala.com",),
    "glassdoor": ("glassdoor.com", "glassdoor.co.in"),
}

PLATFORM_DISPLAY_NAMES: dict[str, str] = {
    "naukri": "Naukri",
    "linkedin": "LinkedIn",
    "indeed": "Indeed",
    "foundit": "Foundit",
    "internshala": "Internshala",
    "glassdoor": "Glassdoor",
    "company_careers": "Company careers website",
    "whatsapp": "WhatsApp",
    "telegram": "Telegram",
    "other": "Other platform",
}

MESSAGING_PLATFORM_DOMAINS: dict[str, tuple[str, ...]] = {
    "whatsapp": ("wa.me", "chat.whatsapp.com", "whatsapp.com"),
    "telegram": ("t.me", "telegram.me", "telegram.org"),
}


def _matches_domain(hostname: str, official_domain: str) -> bool:
    """Strict exact-domain or legitimate-subdomain check (never substring)."""
    host = hostname.lower().strip(".")
    target = official_domain.lower().strip(".")
    return host == target or host.endswith(f".{target}")


def _identify_platform_from_host(hostname: str) -> tuple[str | None, str | None]:
    """Return (platform_key, matched_official_domain) if hostname matches an official portal."""
    for key, domains in OFFICIAL_PLATFORM_DOMAINS.items():
        for dom in domains:
            if _matches_domain(hostname, dom):
                return key, dom
    for key, domains in MESSAGING_PLATFORM_DOMAINS.items():
        for dom in domains:
            if _matches_domain(hostname, dom):
                return key, dom
    return None, None


def _extract_listing_id(platform_key: str | None, parsed_url) -> str | None:
    """Extract job listing ID only when a recognizable platform pattern matches."""
    if not platform_key:
        return None
    path = parsed_url.path or ""
    query = parse_qs(parsed_url.query or "")

    if platform_key == "linkedin":
        m = re.search(r"/jobs/view/(\d{5,15})", path)
        if m:
            return m.group(1)
        if "currentJobId" in query and query["currentJobId"]:
            val = query["currentJobId"][0].strip()
            if val.isdigit():
                return val

    elif platform_key == "naukri":
        m = re.search(r"-(\d{6,16})(?:/|$)", path)
        if m:
            return m.group(1)
        if "jobId" in query and query["jobId"]:
            return query["jobId"][0].strip()[:32]

    elif platform_key == "indeed":
        for param in ("jk", "vjk"):
            if param in query and query[param]:
                val = query[param][0].strip()
                if re.match(r"^[A-Za-z0-9_-]{6,32}$", val):
                    return val

    elif platform_key == "foundit":
        m = re.search(r"-(\d{5,14})(?:\.html|/|$)", path)
        if m:
            return m.group(1)

    elif platform_key == "internshala":
        m = re.search(r"/(?:job|internship)/detail/[^/]+?-(\d{4,12})(?:/|$)", path)
        if m:
            return m.group(1)

    elif platform_key == "glassdoor":
        for param in ("jobListingId", "jl"):
            if param in query and query[param]:
                val = query[param][0].strip()
                if val.isdigit():
                    return val
        m = re.search(r"_KO\d+,\d+.*?(\d{6,14})\.htm", path)
        if m:
            return m.group(1)

    return None


def verify_platform(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Validate a submitted job listing URL and associated platform metadata.
    Never fetches external URLs and never marks a listing verified solely from domain matching.
    """
    claimed_key = str(payload.get("source_platform") or "other").strip().lower()
    if claimed_key not in PLATFORM_DISPLAY_NAMES:
        claimed_key = "other"
    claimed_label = PLATFORM_DISPLAY_NAMES[claimed_key]

    listing_url = str(payload.get("listing_url") or "").strip()
    company_name = str(payload.get("company_name") or "").strip()
    job_title = str(payload.get("job_title") or "").strip()
    recruiter_email = str(payload.get("recruiter_email") or "").strip()
    original_description = str(payload.get("original_description") or "").strip()
    received_offer = str(payload.get("received_offer") or "").strip()

    findings: list[dict[str, Any]] = []
    hostname = ""
    detected_key: str | None = None
    matched_domain: str | None = None
    listing_id: str | None = None
    platform_domain_status = "Unverified"
    listing_availability_status = "Listing availability unknown — manual verification required"
    verification_state = "Unverified"

    if not listing_url:
        findings.append({
            "severity": "medium",
            "code": "PLAT-NO-URL",
            "title": "No job listing URL provided",
            "detail": "Cannot verify source platform domain without a listing URL.",
        })
        if claimed_key in ("whatsapp", "telegram"):
            findings.append({
                "severity": "medium",
                "code": "PLAT-CHAT-ORIGIN",
                "title": f"Unverified {claimed_label} recruitment origin",
                "detail": "Offers originating solely on messaging platforms lack public listing auditability.",
            })
    else:
        scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+-]*):(?://|(?![0-9]))", listing_url)
        has_explicit_scheme = "://" in listing_url
        scheme_lower = scheme_match.group(1).lower() if scheme_match else "https"
        if scheme_match and scheme_lower not in ("http", "https"):
            findings.append({
                "severity": "high",
                "code": "PLAT-BAD-SCHEME",
                "title": "Unsupported or unsafe URL scheme",
                "detail": f"URL uses '{scheme_lower}:' instead of standard HTTPS web navigation.",
            })
            platform_domain_status = "Malformed or unsafe URL"
            verification_state = "Suspicious indicator"
        else:
            candidate = listing_url if has_explicit_scheme else f"https://{listing_url}"
            try:
                parsed = urlparse(candidate)
                hostname = (parsed.hostname or "").lower().strip(".")
            except ValueError:
                parsed = None
                hostname = ""

            if not hostname or "." not in hostname and not _is_ip(hostname):
                findings.append({
                    "severity": "high",
                    "code": "PLAT-MALFORMED",
                    "title": "Malformed listing URL",
                    "detail": "Submitted URL does not contain a valid resolvable hostname.",
                })
                platform_domain_status = "Malformed URL"
                verification_state = "Suspicious indicator"
            else:
                if len(listing_url) > 180:
                    findings.append({
                        "severity": "low",
                        "code": "PLAT-LONG-URL",
                        "title": "Excessively long URL",
                        "detail": f"URL length is {len(listing_url)} characters, which can obscure deceptive redirect parameters.",
                    })

                if parsed and (parsed.username or "@" in (parsed.netloc or "")):
                    findings.append({
                        "severity": "high",
                        "code": "PLAT-EMBEDDED-USER",
                        "title": "Embedded '@' username credential trick in URL",
                        "detail": f"Authority contains '@' obfuscation; actual destination hostname is '{hostname}'.",
                    })
                    verification_state = "Suspicious indicator"

                if "xn--" in hostname:
                    findings.append({
                        "severity": "high",
                        "code": "PLAT-PUNYCODE",
                        "title": "Punycode / IDN homograph domain",
                        "detail": f"Hostname '{hostname}' uses internationalized punycode encoding, which can spoof legitimate brands.",
                    })
                    verification_state = "Suspicious indicator"

                if _is_ip(hostname):
                    findings.append({
                        "severity": "high",
                        "code": "PLAT-IP-HOST",
                        "title": "IP-address-based URL",
                        "detail": f"URL points directly to IP address '{hostname}' rather than an official corporate or portal domain.",
                    })
                    verification_state = "Suspicious indicator"

                if has_explicit_scheme and scheme_lower == "http":
                    findings.append({
                        "severity": "medium",
                        "code": "PLAT-NO-HTTPS",
                        "title": "Missing HTTPS encryption",
                        "detail": "Submitted link uses unencrypted HTTP rather than HTTPS.",
                    })

                if _matches_any(hostname, URL_SHORTENERS):
                    findings.append({
                        "severity": "high",
                        "code": "PLAT-SHORTENER",
                        "title": "URL shortener obscures true destination",
                        "detail": f"Shortener domain '{hostname}' hides the final recruitment portal hostname.",
                    })
                    verification_state = "Suspicious indicator"

                for tld in SUSPICIOUS_TLDS:
                    if hostname.endswith(tld):
                        findings.append({
                            "severity": "medium",
                            "code": "PLAT-ABUSE-TLD",
                            "title": "High-abuse top-level domain",
                            "detail": f"Hostname '{hostname}' uses '{tld}', commonly observed in disposable phishing infrastructure.",
                        })
                        break

                detected_key, matched_domain = _identify_platform_from_host(hostname)

                if detected_key and parsed:
                    listing_id = _extract_listing_id(detected_key, parsed)
                    if detected_key in ("whatsapp", "telegram"):
                        platform_domain_status = f"Messaging platform domain ({matched_domain}) — not a verified job board"
                        listing_availability_status = "Messaging invite link; public job listing cannot be independently audited."
                        findings.append({
                            "severity": "medium",
                            "code": "PLAT-MESSAGING-LINK",
                            "title": "Recruitment routed through messaging link",
                            "detail": f"URL resolves to {PLATFORM_DISPLAY_NAMES[detected_key]} ({hostname}) rather than an official careers portal.",
                        })
                        if verification_state == "Unverified":
                            verification_state = "Suspicious indicator"
                    else:
                        platform_domain_status = f"Official platform domain matched ({matched_domain})"
                        listing_availability_status = (
                            "Platform domain recognized. Original listing details require independent verification."
                        )
                        if verification_state == "Unverified":
                            verification_state = "Match"
                else:
                    # Check for brand impersonation of known job portals
                    impersonated = _detect_portal_impersonation(hostname)
                    if impersonated:
                        findings.append({
                            "severity": "high",
                            "code": "PLAT-IMPERSONATION",
                            "title": f"Potential {PLATFORM_DISPLAY_NAMES[impersonated]} portal impersonation",
                            "detail": (
                                f"Hostname '{hostname}' references '{impersonated}' without matching the official "
                                f"domain ({', '.join(OFFICIAL_PLATFORM_DOMAINS[impersonated])})."
                            ),
                        })
                        platform_domain_status = f"Not an official {PLATFORM_DISPLAY_NAMES[impersonated]} domain"
                        verification_state = "Suspicious indicator"
                    else:
                        # Check suspicious multi-hyphen or subdomain spoofing
                        parts = hostname.split(".")
                        if len(parts) >= 4 or hostname.count("-") >= 3:
                            findings.append({
                                "severity": "medium",
                                "code": "PLAT-SUSPICIOUS-SUBDOMAIN",
                                "title": "Suspicious subdomain or hyphenated hostname structure",
                                "detail": f"Hostname '{hostname}' exhibits nested subdomains or excessive hyphens.",
                            })
                        platform_domain_status = (
                            "Unrecognized portal domain"
                            if claimed_key in OFFICIAL_PLATFORM_DOMAINS
                            else "External / company-submitted domain (requires independent verification)"
                        )

                # Check claimed vs detected mismatch
                if detected_key and claimed_key != "other" and claimed_key != detected_key:
                    findings.append({
                        "severity": "medium",
                        "code": "PLAT-CLAIMED-MISMATCH",
                        "title": "Claimed platform differs from URL domain",
                        "detail": (
                            f"Claimed source was '{claimed_label}', but the URL hostname belongs to "
                            f"'{PLATFORM_DISPLAY_NAMES.get(detected_key, detected_key)}'."
                        ),
                    })
                elif claimed_key in OFFICIAL_PLATFORM_DOMAINS and detected_key is None and not _detect_portal_impersonation(hostname):
                    findings.append({
                        "severity": "high",
                        "code": "PLAT-NOT-OFFICIAL",
                        "title": f"URL does not match official {claimed_label} domain",
                        "detail": (
                            f"Claimed platform '{claimed_label}' expects {', '.join(OFFICIAL_PLATFORM_DOMAINS[claimed_key])}, "
                            f"but hostname is '{hostname}'."
                        ),
                    })
                    verification_state = "Discrepancy"

    # Run existing JobShield detector on combined evidence without modifying detector.py
    combined_message = "\n\n".join(p for p in (received_offer, original_description) if p)
    fraud_assessment = analyze_offer({
        "company_name": company_name,
        "recruiter_email": recruiter_email,
        "job_role": job_title,
        "website_url": listing_url,
        "message": combined_message,
    })

    recommended_actions = _build_platform_recommendations(
        detected_key, claimed_key, findings, listing_id
    )

    return {
        "module": "platform",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "claimed_source_platform": claimed_label,
        "claimed_platform_key": claimed_key,
        "detected_source_platform": PLATFORM_DISPLAY_NAMES.get(detected_key, "Unrecognized / External") if detected_key else "Unrecognized / External",
        "detected_platform_key": detected_key,
        "actual_hostname": hostname or "—",
        "matched_official_domain": matched_domain,
        "platform_domain_status": platform_domain_status,
        "verification_state": verification_state,
        "job_listing_id": listing_id or "Not extracted",
        "listing_availability_status": listing_availability_status,
        "listing_authenticity_proven": False,
        "provenance": {
            "platform_domain_matched": bool(detected_key and detected_key in OFFICIAL_PLATFORM_DOMAINS),
            "listing_independently_verified": False,
            "user_provided_listing_info": bool(original_description or company_name or job_title),
            "authorized_api_data": False,
            "manual_verification_required": True,
        },
        "security_findings": findings,
        "recommended_actions": recommended_actions,
        "fraud_assessment": fraud_assessment,
    }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _matches_any(host: str, domain_set: frozenset[str]) -> bool:
    return any(_matches_domain(host, d) for d in domain_set)


def _detect_portal_impersonation(hostname: str) -> str | None:
    """Detect when a non-official hostname embeds a known job portal name."""
    for key, domains in OFFICIAL_PLATFORM_DOMAINS.items():
        if any(_matches_domain(hostname, d) for d in domains):
            continue
        if key in hostname:
            return key
    return None


def _build_platform_recommendations(
    detected_key: str | None,
    claimed_key: str,
    findings: list[dict[str, Any]],
    listing_id: str | None,
) -> list[str]:
    actions: list[str] = []
    if any(f["severity"] == "high" for f in findings):
        actions.append(
            "Do not sign in, submit personal documents, or pay fees through this link."
        )
    if detected_key == "naukri" or claimed_key == "naukri":
        actions.append(
            "Open naukri.com directly in a new browser tab and search for the company/Job ID"
            + (f" ({listing_id})" if listing_id else "")
            + " to confirm the listing is active and authored by the employer."
        )
    elif detected_key in OFFICIAL_PLATFORM_DOMAINS:
        actions.append(
            f"Navigate independently to the official {PLATFORM_DISPLAY_NAMES[detected_key]} domain and verify the active posting."
        )
    else:
        actions.append(
            "Locate the company's official careers page independently via a trusted search engine rather than trusting the submitted link."
        )
    actions.append(
        "Cross-check the original job listing text against your received offer using the Compare Evidence module."
    )
    return actions
