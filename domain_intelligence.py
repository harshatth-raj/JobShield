"""
JobShield Live Domain Intelligence (Module 3)
============================================

Performs explicit-consent, read-only public DNS lookups via Google Public DNS
(https://dns.google/resolve) and optional domain registration age lookups via
RDAP (https://rdap.org/domain/{domain}).

Security guarantees:
- Only transmits the normalized public domain name (never full emails or PII).
- Uses fixed trusted endpoints with strict request timeouts.
- Disables arbitrary HTTP redirects on DNS queries.
- Never invents records or dates; differentiates NXDOMAIN, timeout, and unavailable states.
"""

from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any


GOOGLE_DNS_ENDPOINT = "https://dns.google/resolve"
RDAP_BASE_URL = "https://rdap.org/domain/"
ICANN_LOOKUP_URL = "https://lookup.icann.org/"

DOMAIN_LABEL_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

TECHNICAL_LIMITATIONS: list[str] = [
    "SPF and DMARC record presence does not independently establish that a specific email message is authentic.",
    "DKIM signatures cannot be validated without the raw email's DKIM-Signature header and selector.",
    "MX record presence indicates the domain can receive mail, not that an individual recruiter mailbox exists.",
    "An unavailable lookup service or timeout is never treated as evidence of fraud.",
]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block arbitrary HTTP redirects for fixed-endpoint DNS queries."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _RdapRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS-only redirects between authoritative RDAP servers."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https":
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def extract_domain(raw_input: str) -> str:
    """Extract and normalize a public domain name from domain, email, or URL input."""
    val = raw_input.strip()
    if not val:
        return ""
    if "@" in val and "://" not in val:
        val = val.rsplit("@", 1)[1].strip()
    candidate = val if "://" in val else f"https://{val}"
    try:
        parsed = urllib.parse.urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
        if host.startswith("www.") and host.count(".") >= 2:
            host = host[4:]
        return host
    except ValueError:
        return ""


def is_valid_public_domain(domain: str) -> bool:
    """Validate basic syntactic domain format (rejects IPs, spaces, and single labels)."""
    return bool(domain and DOMAIN_LABEL_RE.match(domain))


def _query_google_dns(name: str, record_type: str, timeout: float = 4.0) -> dict[str, Any]:
    """Query Google Public DNS JSON API without following redirects."""
    params = urllib.parse.urlencode({"name": name, "type": record_type})
    url = f"{GOOGLE_DNS_ENDPOINT}?{params}"
    opener = urllib.request.build_opener(_NoRedirectHandler)
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": "JobShield-Verification/1.0"},
        method="GET",
    )

    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return {"state": "Service unavailable", "records": [], "status_code": resp.status}
            data = json.loads(resp.read(128 * 1024).decode("utf-8", errors="replace"))
    except (socket.timeout, TimeoutError):
        return {"state": "Timeout", "records": []}
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError):
        return {"state": "Service unavailable", "records": []}

    rcode = data.get("Status")
    if rcode == 3:
        return {"state": "NXDOMAIN", "records": [], "rcode": rcode}
    if rcode != 0:
        return {"state": "Service unavailable", "records": [], "rcode": rcode}

    answers = data.get("Answer") or []
    records = [str(ans.get("data", "")).strip() for ans in answers if ans.get("data")]
    if not records:
        return {"state": "Records not found", "records": [], "rcode": rcode}

    return {"state": "Records found", "records": records, "rcode": rcode}


def _strip_txt_quotes(txt_value: str) -> str:
    """Unwrap quoted TXT chunks returned by DNS JSON responses."""
    cleaned = txt_value.strip()
    if cleaned.startswith('"') and cleaned.endswith('"'):
        cleaned = cleaned[1:-1]
    return cleaned.replace('" "', "").strip()


def _query_rdap_registration(domain: str, timeout: float = 4.0) -> dict[str, Any]:
    """Query RDAP for public domain registration dates and registrar metadata."""
    url = f"{RDAP_BASE_URL}{urllib.parse.quote(domain)}"
    opener = urllib.request.build_opener(_RdapRedirectHandler)
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "JobShield-Verification/1.0"},
        method="GET",
    )

    base = {
        "status": "Unknown",
        "registration_date": "Unknown",
        "expiration_date": "Unknown",
        "domain_age": "Unknown",
        "domain_age_days": None,
        "newly_registered_warning": False,
        "registrar": "Unknown",
        "data_source": "RDAP (rdap.org)",
        "lookup_timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                base["status"] = "Service unavailable"
                return base
            data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="replace"))
    except (socket.timeout, TimeoutError):
        base["status"] = "Timeout"
        return base
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, OSError):
        base["status"] = "Service unavailable"
        return base

    events = data.get("events") or []
    reg_iso = None
    exp_iso = None
    for ev in events:
        action = str(ev.get("eventAction") or "").lower()
        date_str = str(ev.get("eventDate") or "").strip()
        if action == "registration" and date_str:
            reg_iso = date_str
        elif action == "expiration" and date_str:
            exp_iso = date_str

    registrar = "Unknown"
    for entity in data.get("entities") or []:
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3]).strip() or "Unknown"
                        break
            if registrar == "Unknown" and entity.get("handle"):
                registrar = str(entity["handle"])
            break

    age_text = "Unknown"
    age_days: int | None = None
    newly_registered = False
    if reg_iso:
        try:
            normalized_iso = reg_iso.replace("Z", "+00:00")
            reg_dt = datetime.fromisoformat(normalized_iso)
            if reg_dt.tzinfo is None:
                reg_dt = reg_dt.replace(tzinfo=timezone.utc)
            delta = datetime.now(timezone.utc) - reg_dt
            age_days = max(0, delta.days)
            if age_days >= 365:
                years = age_days // 365
                rem_months = (age_days % 365) // 30
                age_text = f"{years} year{'s' if years != 1 else ''}, {rem_months} month{'s' if rem_months != 1 else ''} ({age_days} days)"
            else:
                age_text = f"{age_days} days"
            newly_registered = age_days < 180
        except ValueError:
            age_text = "Unknown"

    base.update({
        "status": "Records found" if (reg_iso or registrar != "Unknown") else "Unknown",
        "registration_date": reg_iso or "Unknown",
        "expiration_date": exp_iso or "Unknown",
        "domain_age": age_text,
        "domain_age_days": age_days,
        "newly_registered_warning": newly_registered,
        "registrar": registrar,
    })
    return base


def inspect_domain(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Perform DNS and optional RDAP inspection on a normalized public domain.
    Requires explicit consent_granted=True before contacting external services.
    """
    raw_input = (
        str(payload.get("domain") or "").strip()
        or str(payload.get("recruiter_email") or "").strip()
        or str(payload.get("company_website") or "").strip()
    )
    domain = extract_domain(raw_input)
    consent_granted = bool(payload.get("consent_granted", False))
    include_rdap = bool(payload.get("include_rdap", False))
    timestamp = datetime.now(timezone.utc).isoformat()

    if not domain or not is_valid_public_domain(domain):
        return {
            "module": "domain",
            "queried_domain": domain or raw_input or "—",
            "valid_domain": False,
            "consent_granted": consent_granted,
            "dns_resolution_status": "Invalid domain format",
            "a_records": {"state": "Lookup not performed", "records": []},
            "aaaa_records": {"state": "Lookup not performed", "records": []},
            "mx_records": {"state": "Lookup not performed", "records": []},
            "txt_records": {"state": "Lookup not performed", "records": []},
            "spf": {"present": False, "state": "Lookup not performed", "record": None},
            "dmarc": {"present": False, "state": "Lookup not performed", "record": None},
            "rdap": None,
            "lookup_source": GOOGLE_DNS_ENDPOINT,
            "icann_lookup_url": ICANN_LOOKUP_URL,
            "timestamp": timestamp,
            "technical_limitations": TECHNICAL_LIMITATIONS,
            "error": "Enter a valid public domain name (for example, company.com).",
        }

    if not consent_granted:
        return {
            "module": "domain",
            "queried_domain": domain,
            "valid_domain": True,
            "consent_granted": False,
            "dns_resolution_status": "Lookup not performed",
            "a_records": {"state": "Lookup not performed", "records": []},
            "aaaa_records": {"state": "Lookup not performed", "records": []},
            "mx_records": {"state": "Lookup not performed", "records": []},
            "txt_records": {"state": "Lookup not performed", "records": []},
            "spf": {"present": False, "state": "Lookup not performed", "record": None},
            "dmarc": {"present": False, "state": "Lookup not performed", "record": None},
            "rdap": {
                "status": "Lookup not performed",
                "registration_date": "Unknown",
                "expiration_date": "Unknown",
                "domain_age": "Unknown",
                "domain_age_days": None,
                "newly_registered_warning": False,
                "registrar": "Unknown",
                "data_source": "RDAP (rdap.org)",
                "lookup_timestamp": timestamp,
            },
            "lookup_source": "None (awaiting user consent)",
            "icann_lookup_url": ICANN_LOOKUP_URL,
            "timestamp": timestamp,
            "technical_limitations": TECHNICAL_LIMITATIONS,
        }

    a_res = _query_google_dns(domain, "A")
    aaaa_res = _query_google_dns(domain, "AAAA")
    mx_res = _query_google_dns(domain, "MX")
    txt_res = _query_google_dns(domain, "TXT")
    dmarc_res = _query_google_dns(f"_dmarc.{domain}", "TXT")

    # Parse SPF from TXT records
    cleaned_txts = [_strip_txt_quotes(r) for r in txt_res.get("records", [])]
    spf_records = [r for r in cleaned_txts if r.lower().startswith("v=spf1")]
    spf_info = {
        "present": len(spf_records) > 0,
        "state": "Records found" if spf_records else (txt_res["state"] if txt_res["state"] != "Records found" else "Records not found"),
        "record": spf_records[0] if spf_records else None,
    }

    # Parse DMARC from _dmarc.<domain> TXT records
    cleaned_dmarc = [_strip_txt_quotes(r) for r in dmarc_res.get("records", [])]
    dmarc_records = [r for r in cleaned_dmarc if r.lower().startswith("v=dmarc1")]
    dmarc_info = {
        "present": len(dmarc_records) > 0,
        "state": "Records found" if dmarc_records else (dmarc_res["state"] if dmarc_res["state"] != "Records found" else "Records not found"),
        "record": dmarc_records[0] if dmarc_records else None,
    }

    # Aggregate overall resolution status cleanly
    states = [a_res["state"], aaaa_res["state"], mx_res["state"], txt_res["state"]]
    if "NXDOMAIN" in states:
        overall_status = "NXDOMAIN"
    elif "Records found" in states:
        overall_status = "Records found"
    elif all(s == "Timeout" for s in states):
        overall_status = "Timeout"
    elif any(s == "Service unavailable" for s in states):
        overall_status = "Service unavailable"
    else:
        overall_status = "Records not found"

    rdap_info = _query_rdap_registration(domain) if include_rdap else None

    return {
        "module": "domain",
        "queried_domain": domain,
        "valid_domain": True,
        "consent_granted": True,
        "dns_resolution_status": overall_status,
        "a_records": a_res,
        "aaaa_records": aaaa_res,
        "mx_records": mx_res,
        "txt_records": {"state": txt_res["state"], "records": cleaned_txts},
        "spf": spf_info,
        "dmarc": dmarc_info,
        "rdap": rdap_info,
        "lookup_source": "Google Public DNS (dns.google/resolve)",
        "icann_lookup_url": ICANN_LOOKUP_URL,
        "timestamp": timestamp,
        "technical_limitations": TECHNICAL_LIMITATIONS,
    }
