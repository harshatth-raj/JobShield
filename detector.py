"""
JobShield Detection Engine
==========================

Rule-based heuristic engine for detecting recruitment fraud and fake job offers.
Implements seven independent detection modules using strictly local, static
analysis with zero external network calls.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


FREE_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.in",
    "yahoo.co.uk",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "msn.com",
    "aol.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "mail.com",
    "protonmail.com",
    "proton.me",
    "gmx.com",
    "yandex.com",
    "rediffmail.com",
    "zoho.com",
    "tutanota.com",
})

URL_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "shorturl.at",
    "tiny.cc",
    "buff.ly",
    "rebrand.ly",
})

SUSPICIOUS_TLDS: frozenset[str] = frozenset({
    ".xyz",
    ".top",
    ".click",
    ".loan",
    ".work",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".vip",
    ".icu",
    ".buzz",
    ".club",
    ".surf",
    ".monster",
})

MESSAGING_DOMAINS: frozenset[str] = frozenset({
    "t.me",
    "telegram.me",
    "wa.me",
    "chat.whatsapp.com",
    "discord.gg",
    "signal.group",
})

DISCLAIMER_TEXT = (
    "This assessment is based on heuristic security indicators and does not "
    "independently verify the legitimacy of the employer."
)


@dataclass(frozen=True)
class HighlightMatch:
    """Represents a matched phrase inside the submitted message."""

    text: str
    start: int
    end: int
    rule_id: str
    title: str
    severity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
        }


@dataclass
class Finding:
    """Represents a single triggered recruitment fraud indicator."""

    rule_id: str
    module_key: str
    title: str
    severity: str
    points: int
    matched_evidence: list[str] = field(default_factory=list)
    explanation: str = ""
    preventive_action: str = ""
    highlights: list[HighlightMatch] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "module_key": self.module_key,
            "title": self.title,
            "severity": self.severity,
            "points": self.points,
            "matched_evidence": self.matched_evidence,
            "explanation": self.explanation,
            "preventive_action": self.preventive_action,
            "highlights": [h.to_dict() for h in self.highlights],
        }


def redact_confidential_values(text: str) -> str:
    """Mask potentially confidential numeric tokens in evidence snippets."""
    redacted = re.sub(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b", "[REDACTED-CARD]", text)
    redacted = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED-SSN]", redacted)
    redacted = re.sub(
        r"(?i)\b(otp|pin|cvv|cvc|password|passcode)\s*(?:is|:|=)?\s*[A-Za-z0-9@#$%!_-]{3,16}\b",
        r"\1 [REDACTED]",
        redacted,
    )
    redacted = re.sub(r"\b\d{9,18}\b", "[REDACTED-ACCT]", redacted)
    return redacted


def _collect_regex_matches(
    text: str,
    patterns: list[re.Pattern[str]],
    rule_id: str,
    title: str,
    severity: str,
    negation_window: re.Pattern[str] | None = None,
) -> tuple[list[str], list[HighlightMatch]]:
    """Find non-overlapping phrase matches in text with optional negation filtering."""
    evidence: list[str] = []
    highlights: list[HighlightMatch] = []
    seen_spans: list[tuple[int, int]] = []
    seen_phrases: set[str] = set()

    for pattern in patterns:
        for match in pattern.finditer(text):
            start, end = match.span()
            if negation_window is not None:
                prefix = text[max(0, start - 28):start]
                if negation_window.search(prefix):
                    continue

            if any(not (end <= s or start >= e) for s, e in seen_spans):
                continue

            phrase = match.group(0).strip()
            if not phrase:
                continue

            seen_spans.append((start, end))
            highlights.append(
                HighlightMatch(
                    text=phrase,
                    start=start,
                    end=end,
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                )
            )
            normalized = redact_confidential_values(phrase)
            key = normalized.lower()
            if key not in seen_phrases:
                seen_phrases.add(key)
                evidence.append(normalized)

    return evidence, highlights


def _extract_root_domain(host: str) -> str:
    """Return a simplified domain label (last two labels) for comparison."""
    cleaned = host.lower().strip().lstrip(".")
    if ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return cleaned


def _detect_upfront_payment(message: str) -> Finding | None:
    rule_id = "JS-MOD-01"
    title = "Upfront payment request"
    severity = "high"

    patterns = [
        re.compile(r"\b(?:registration|training|processing|application|onboarding|verification|background\s+check|documentation|kit|equipment|laptop|visa|id\s+card)\s+fee(?:s)?\b", re.IGNORECASE),
        re.compile(r"\b(?:security|refundable|caution|starter|initial)\s+deposit\b", re.IGNORECASE),
        re.compile(r"\bpay\s+(?:a\s+)?(?:small\s+)?(?:fee|deposit|amount|charges?)\s+(?:to\s+(?:secure|confirm|proceed|activate|register))?\b", re.IGNORECASE),
        re.compile(r"\b(?:upfront|advance)\s+(?:payment|fee|deposit|transfer)\b", re.IGNORECASE),
        re.compile(r"\b(?:wire\s+transfer|western\s+union|moneygram|gift\s+card|steam\s+card|itunes\s+card|google\s+play\s+card)\b", re.IGNORECASE),
        re.compile(r"\b(?:send|transfer|deposit|remit)\s+(?:the\s+)?(?:money|funds|payment|usdt|bitcoin|crypto|btc|eth)\b", re.IGNORECASE),
        re.compile(r"\b(?:pay|transfer)\s+(?:via|through|using)\s+(?:upi|crypto|usdt|bitcoin|zelle|cash\s*app|venmo|paypal\s+friends)\b", re.IGNORECASE),
        re.compile(r"\b(?:reimbursed\s+later|refunded\s+(?:on|after)\s+(?:your\s+)?first\s+(?:paycheck|salary))\b", re.IGNORECASE),
    ]
    negation = re.compile(r"\b(?:no|never|without|zero|not\s+require|do\s+not\s+ask\s+for)\s+$", re.IGNORECASE)

    evidence, highlights = _collect_regex_matches(
        message, patterns, rule_id, title, severity, negation_window=negation
    )
    if not evidence:
        return None

    return Finding(
        rule_id=rule_id,
        module_key="upfront_payment",
        title=title,
        severity=severity,
        points=30,
        matched_evidence=evidence,
        explanation=(
            "Legitimate employers do not require candidates to pay registration, "
            "training, equipment, or security deposits to begin employment. "
            "Upfront payment requests are the primary indicator of advance-fee recruitment fraud."
        ),
        preventive_action=(
            "Do not send money, gift cards, cryptocurrency, or wire transfers "
            "under any promise of future salary reimbursement."
        ),
        highlights=highlights,
    )


def _detect_suspicious_hiring_process(message: str) -> Finding | None:
    rule_id = "JS-MOD-02"
    title = "Suspicious hiring process"
    severity = "medium"

    patterns = [
        re.compile(r"\b(?:without|no)\s+(?:any\s+)?(?:formal\s+|technical\s+|in-person\s+|video\s+)?interview(?:s)?\b", re.IGNORECASE),
        re.compile(r"\b(?:direct\s+selection|instant\s+(?:offer|hiring|job|approval)|guaranteed\s+(?:job|placement|selection|offer))\b", re.IGNORECASE),
        re.compile(r"\b(?:hired\s+immediately|selected\s+without\s+(?:interview|screening))\b", re.IGNORECASE),
        re.compile(r"\b(?:interview|onboarding|screening)\s+(?:will\s+be\s+)?(?:conducted\s+)?(?:only\s+)?(?:via|on|through)\s+(?:telegram|whatsapp|signal|google\s+hangouts|text\s+message|sms)\b", re.IGNORECASE),
        re.compile(r"\b(?:chat[\s-]+only\s+interview|text[\s-]+only\s+interview|telegram\s+interview|whatsapp\s+interview)\b", re.IGNORECASE),
        re.compile(r"\b(?:contact|message)\s+(?:our\s+)?(?:hr|manager|recruiter)\s+on\s+(?:telegram|whatsapp)\s+(?:to\s+start|immediately|for\s+offer)\b", re.IGNORECASE),
    ]

    evidence, highlights = _collect_regex_matches(message, patterns, rule_id, title, severity)
    if not evidence:
        return None

    return Finding(
        rule_id=rule_id,
        module_key="suspicious_hiring",
        title=title,
        severity=severity,
        points=20,
        matched_evidence=evidence,
        explanation=(
            "Bypassing structured candidate interviews or conducting hiring exclusively "
            "through encrypted chat apps (Telegram, WhatsApp) allows scammers to automate "
            "impersonation and avoid identity verification."
        ),
        preventive_action=(
            "Insist on a verifiable video or in-person interview scheduled through "
            "an official corporate calendar and domain."
        ),
        highlights=highlights,
    )


def _detect_personal_recruiter_email(
    recruiter_email: str,
    website_url: str,
    company_name: str,
) -> Finding | None:
    email = recruiter_email.strip()
    if not email or "@" not in email:
        return None

    local_part, domain = email.rsplit("@", 1)
    domain = domain.lower().strip()
    if not domain:
        return None

    evidence: list[str] = []
    points = 0
    severity = "low"
    reasons: list[str] = []

    if domain in FREE_EMAIL_DOMAINS:
        points += 10
        evidence.append(f"Free webmail domain: @{domain}")
        reasons.append(
            f"The recruiter email uses a consumer webmail provider (@{domain}) "
            "rather than a verifiable corporate domain."
        )

    # Check domain mismatch against provided website URL
    url_clean = website_url.strip()
    if url_clean:
        parsed = urlparse(url_clean if "://" in url_clean else f"https://{url_clean}")
        url_host = (parsed.hostname or "").lower()
        if url_host and domain not in FREE_EMAIL_DOMAINS:
            email_root = _extract_root_domain(domain)
            url_root = _extract_root_domain(url_host)
            if email_root and url_root and email_root != url_root:
                points += 15
                severity = "medium"
                evidence.append(f"Domain mismatch: @{email_root} vs {url_root}")
                reasons.append(
                    f"The recruiter's email domain ({email_root}) does not match "
                    f"the submitted recruitment website domain ({url_root})."
                )

    # Check suspicious generic/impersonation local part on free webmail
    if domain in FREE_EMAIL_DOMAINS and company_name.strip():
        company_tokens = [
            t for t in re.findall(r"[a-z0-9]{3,}", company_name.lower())
            if t not in {"inc", "ltd", "llc", "corp", "company", "technologies", "solutions", "group"}
        ]
        if any(tok in local_part.lower() for tok in company_tokens):
            points = max(points, 15)
            severity = "medium"
            evidence.append(f"Brand keyword in free email address ({local_part}@{domain})")
            reasons.append(
                "Using a company name inside a free webmail address is a common "
                "recruiter impersonation tactic."
            )

    if not evidence:
        return None

    return Finding(
        rule_id="JS-MOD-03",
        module_key="personal_email",
        title="Personal or mismatched recruiter email",
        severity=severity,
        points=points,
        matched_evidence=evidence,
        explanation=" ".join(reasons),
        preventive_action=(
            "Verify the recruiter's identity by locating the company's official domain "
            "independently and contacting their published HR or careers channel."
        ),
        highlights=[],
    )


def _detect_suspicious_income_promises(message: str) -> Finding | None:
    rule_id = "JS-MOD-04"
    title = "Suspicious income promises"
    severity = "medium"

    patterns = [
        re.compile(r"\b(?:earn|make|get\s+paid)\s+(?:up\s+to\s+)?(?:[$€£₹]\s*\d[\d,]*(?:\s*[-–]\s*[$€£₹]?\d[\d,]*)?)\s*(?:daily|per\s+day|a\s+day|weekly|per\s+week|hourly)\b", re.IGNORECASE),
        re.compile(r"\b(?:guaranteed\s+(?:income|earnings|payout|salary)|easy\s+money|unlimited\s+earning\s+potential|passive\s+income)\b", re.IGNORECASE),
        re.compile(r"\b(?:no\s+experience\s+(?:required|needed)\s+(?:with\s+)?(?:high|huge|great)\s+(?:pay|salary|income))\b", re.IGNORECASE),
        re.compile(r"\b(?:paid\s+per\s+(?:like|click|review|task|rating)|simple\s+(?:copy[\s-]+paste|typing|rating)\s+(?:tasks?|work)\s+(?:for|paying))\b", re.IGNORECASE),
        re.compile(r"\b(?:work\s+(?:just\s+)?\d+\s*(?:-\s*\d+\s*)?(?:hour|hr)s?\s+(?:a\s+|per\s+)?day\s+(?:and\s+)?earn)\b", re.IGNORECASE),
    ]

    evidence, highlights = _collect_regex_matches(message, patterns, rule_id, title, severity)
    if not evidence:
        return None

    return Finding(
        rule_id=rule_id,
        module_key="income_promises",
        title=title,
        severity=severity,
        points=15,
        matched_evidence=evidence,
        explanation=(
            "Disproportionately high compensation for minimal hours, no experience, "
            "or simple task-based clicks/reviews is a hallmark of task-scam and "
            "money-mule recruitment schemes."
        ),
        preventive_action=(
            "Compare the advertised compensation against industry benchmarks for the role "
            "and be skeptical of guaranteed daily payouts for trivial tasks."
        ),
        highlights=highlights,
    )


def _detect_urgency_tactics(message: str) -> Finding | None:
    rule_id = "JS-MOD-05"
    title = "Urgency and pressure tactics"
    severity = "medium"

    patterns = [
        re.compile(r"\b(?:act\s+fast|act\s+now|respond\s+immediately|reply\s+immediately|urgent\s+(?:requirement|hiring|action\s+required))\b", re.IGNORECASE),
        re.compile(r"\b(?:limited\s+(?:slots|seats|positions|openings)|only\s+\d+\s+(?:slots?|seats?|positions?|spots?)\s+(?:left|remaining))\b", re.IGNORECASE),
        re.compile(r"\b(?:pay\s+immediately|complete\s+(?:payment|registration)\s+within\s+\d+\s+hours?)\b", re.IGNORECASE),
        re.compile(r"\b(?:within\s+(?:the\s+next\s+)?(?:1|2|4|6|12|24)\s+hours?\s+(?:or|otherwise|to\s+avoid))\b", re.IGNORECASE),
        re.compile(r"\b(?:offer\s+expires\s+(?:today|tonight|soon)|final\s+warning|last\s+chance|forfeit\s+(?:your\s+)?(?:offer|position|slot))\b", re.IGNORECASE),
        re.compile(r"\b(?:slot\s+will\s+be\s+(?:given|transferred|assigned)\s+to\s+(?:another|the\s+next))\b", re.IGNORECASE),
    ]

    evidence, highlights = _collect_regex_matches(message, patterns, rule_id, title, severity)
    if not evidence:
        return None

    return Finding(
        rule_id=rule_id,
        module_key="urgency_tactics",
        title=title,
        severity=severity,
        points=15,
        matched_evidence=evidence,
        explanation=(
            "Artificial deadlines and scarcity pressure are social engineering tactics "
            "designed to rush candidates into sending money or sensitive data before "
            "verifying the employer."
        ),
        preventive_action=(
            "Pause communication when pressured to decide or pay within hours. "
            "Legitimate employers allow reasonable time to review written offers."
        ),
        highlights=highlights,
    )


def _detect_sensitive_information(message: str) -> Finding | None:
    rule_id = "JS-MOD-06"
    title = "Sensitive information request"
    severity = "critical"

    patterns = [
        re.compile(r"\b(?:share|send|provide|enter|confirm|verify)\s+(?:your\s+)?(?:otp|one[\s-]+time\s+password|verification\s+code|pin|cvv|cvc)\b", re.IGNORECASE),
        re.compile(r"\b(?:otp|one[\s-]+time\s+password|cvv|cvc|atm\s+pin|banking\s+pin)\b", re.IGNORECASE),
        re.compile(r"\b(?:bank\s+account\s+(?:number|details)|routing\s+number|credit\s+card\s+(?:number|details)|debit\s+card\s+(?:number|details))\b", re.IGNORECASE),
        re.compile(r"\b(?:social\s+security\s+number|ssn|aadhaar\s+(?:number|card|copy)|aadhar\s+(?:number|card|copy)|pan\s+card\s+(?:number|copy))\b", re.IGNORECASE),
        re.compile(r"\b(?:send|upload|share)\s+(?:a\s+)?(?:copy|scan|photo)\s+of\s+(?:your\s+)?(?:passport|driver'?s?\s+licen[cs]e|national\s+id)\b", re.IGNORECASE),
        re.compile(r"\b(?:share|provide|send)\s+(?:your\s+)?(?:account\s+)?(?:password|login\s+credentials|passcode)\b", re.IGNORECASE),
        re.compile(r"\b(?:install|download|open)\s+(?:anydesk|teamviewer|ultraviewer|rustdesk)\b", re.IGNORECASE),
    ]

    evidence, highlights = _collect_regex_matches(message, patterns, rule_id, title, severity)
    if not evidence:
        return None

    return Finding(
        rule_id=rule_id,
        module_key="sensitive_info",
        title=title,
        severity=severity,
        points=30,
        matched_evidence=evidence,
        explanation=(
            "Requests for one-time passwords (OTPs), banking credentials, government IDs, "
            "passwords, or remote desktop access before formal verified employment expose "
            "candidates to immediate identity theft and financial account takeover."
        ),
        preventive_action=(
            "Never share OTPs, PINs, passwords, banking details, or remote screen control "
            "with a recruiter. Treat any such request as a critical security threat."
        ),
        highlights=highlights,
    )


def _detect_suspicious_url(website_url: str, company_name: str) -> Finding | None:
    raw_url = website_url.strip()
    if not raw_url:
        return None

    normalized_url = raw_url if "://" in raw_url else f"https://{raw_url}"
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower().strip()
    full_lower = raw_url.lower()

    evidence: list[str] = []
    points = 0
    severity = "medium"

    if not host:
        return Finding(
            rule_id="JS-MOD-07",
            module_key="suspicious_url",
            title="Suspicious website URL",
            severity="medium",
            points=15,
            matched_evidence=[f"Malformed URL syntax: {raw_url[:80]}"],
            explanation="The submitted recruitment URL cannot be parsed as a valid web domain.",
            preventive_action="Do not open malformed or obfuscated links. Navigate directly to the official company site.",
            highlights=[],
        )

    # Check credential userinfo obfuscation (https://trusted.com@evil.com)
    if "@" in (parsed.netloc or ""):
        points += 20
        severity = "high"
        evidence.append("URL contains '@' userinfo obfuscation")

    # Check punycode / IDN homograph indicator
    if "xn--" in host:
        points += 20
        severity = "high"
        evidence.append(f"Punycode/IDN domain detected ({host})")

    # Check raw IP address host
    try:
        ipaddress.ip_address(host)
        points += 20
        severity = "high"
        evidence.append(f"Direct IP address host ({host})")
    except ValueError:
        pass

    # Check insecure http:// explicitly supplied
    if full_lower.startswith("http://"):
        points += 10
        evidence.append("Unencrypted HTTP protocol (http://)")

    # Check URL shorteners
    root = _extract_root_domain(host)
    if host in URL_SHORTENERS or root in URL_SHORTENERS:
        points += 15
        evidence.append(f"URL shortener hides true destination ({host})")

    # Check messaging invite links acting as career portals
    if host in MESSAGING_DOMAINS or root in MESSAGING_DOMAINS:
        points += 20
        severity = "high"
        evidence.append(f"Messaging invite link used as career portal ({host})")

    # Check suspicious / high-abuse TLDs
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            points += 15
            evidence.append(f"High-abuse top-level domain ({tld})")
            break

    # Check excessive hyphens or deceptive career/onboarding domain phrasing
    hyphen_count = host.count("-")
    deceptive_tokens = ("verify", "onboarding", "joboffer", "job-offer", "hr-portal", "career-portal", "recruit-team")
    if hyphen_count >= 3 or any(tok in host for tok in deceptive_tokens):
        points += 15
        evidence.append(f"Hyphenated or lookalike portal domain ({host})")

    # Check if company name is present with unrelated wrapper tokens vs clean domain
    if company_name.strip():
        company_tokens = [
            t for t in re.findall(r"[a-z0-9]{4,}", company_name.lower())
            if t not in {"inc", "ltd", "llc", "corp", "company", "technologies", "solutions", "group", "labs"}
        ]
        if company_tokens and any(tok in host for tok in company_tokens):
            if any(suffix in host for suffix in ("-careers.", "-jobs.", "-hr.", "-apply.", "-recruit.")):
                points += 15
                evidence.append(f"Possible brand-lookalike recruitment domain ({host})")

    if not evidence:
        return None

    capped_url_points = min(25, max(15, points))
    if capped_url_points >= 20:
        severity = "high"

    return Finding(
        rule_id="JS-MOD-07",
        module_key="suspicious_url",
        title="Suspicious website URL",
        severity=severity,
        points=capped_url_points,
        matched_evidence=evidence,
        explanation=(
            "Static lexical inspection identified structural anomalies in the submitted "
            "URL—such as unencrypted HTTP, URL shorteners, high-abuse TLDs, messaging "
            "invites, or lookalike domain patterns. JobShield never fetches submitted URLs."
        ),
        preventive_action=(
            "Do not click unverified links or enter credentials on unfamiliar domains. "
            "Locate the organization's official website via a trusted search engine."
        ),
        highlights=[],
    )


def _classify_risk(score: int) -> tuple[str, str]:
    """Return (display_label, key) for a 0-100 risk score."""
    if score >= 60:
        return "High Risk", "high"
    if score >= 30:
        return "Suspicious", "medium"
    return "Low Risk", "low"


def _build_recommendations(
    findings: list[Finding],
    risk_level_key: str,
    sensitive_data_detected: bool,
) -> list[str]:
    """Generate dynamic, tailored security recommendations from findings."""
    recommendations: list[str] = []
    triggered = {f.module_key for f in findings}

    if sensitive_data_detected:
        recommendations.append(
            "CRITICAL: Do not share OTPs, passwords, government ID scans, or banking credentials."
        )
    if "upfront_payment" in triggered:
        recommendations.append(
            "Do not transfer money, purchase gift cards, or pay any registration/training fee."
        )
    if "suspicious_url" in triggered:
        recommendations.append(
            "Avoid opening the submitted link; navigate to the employer's official careers page independently."
        )
    if "personal_email" in triggered:
        recommendations.append(
            "Confirm the recruiter's identity through the company's official corporate email domain or published HR directory."
        )
    if "suspicious_hiring" in triggered:
        recommendations.append(
            "Require a structured video or in-person interview before sharing personal onboarding paperwork."
        )
    if "urgency_tactics" in triggered or "income_promises" in triggered:
        recommendations.append(
            "Take time to independently verify the role, salary range, and company registration before proceeding."
        )

    if not recommendations:
        if risk_level_key == "low":
            recommendations.extend([
                "No common heuristic fraud indicators were detected in the submitted evidence.",
                "Continue following standard security hygiene: verify the recruiter's LinkedIn/corporate profile and confirm the job posting on the official careers portal.",
                "Never pay upfront fees or share banking PINs/OTPs during any stage of hiring.",
            ])
        else:
            recommendations.append(
                "Independently verify the recruitment offer through the company's official careers page."
            )
    else:
        recommendations.append(
            "Independently verify the job listing directly on the organization's official careers website."
        )

    return recommendations


def analyze_offer(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Analyze recruitment evidence across all seven heuristic modules and return
    a structured forensic assessment dictionary.
    """
    company_name = str(payload.get("company_name") or "").strip()
    recruiter_name = str(payload.get("recruiter_name") or "").strip()
    recruiter_email = str(payload.get("recruiter_email") or "").strip()
    job_role = str(payload.get("job_role") or "").strip()
    website_url = str(payload.get("website_url") or "").strip()
    message = str(payload.get("message") or "").strip()

    findings: list[Finding] = []

    checks = [
        _detect_upfront_payment(message),
        _detect_suspicious_hiring_process(message),
        _detect_personal_recruiter_email(recruiter_email, website_url, company_name),
        _detect_suspicious_income_promises(message),
        _detect_urgency_tactics(message),
        _detect_sensitive_information(message),
        _detect_suspicious_url(website_url, company_name),
    ]

    for result in checks:
        if result is not None:
            findings.append(result)

    # Sort findings by severity/points descending, then rule ID
    findings.sort(key=lambda f: (-f.points, f.rule_id))

    raw_score = sum(f.points for f in findings)
    risk_score = min(100, raw_score)
    risk_label, risk_level = _classify_risk(risk_score)
    sensitive_data_detected = any(f.module_key == "sensitive_info" for f in findings)

    # Collect flat sorted non-overlapping message highlights across all findings
    all_highlights: list[HighlightMatch] = []
    for f in findings:
        all_highlights.extend(f.highlights)
    all_highlights.sort(key=lambda h: (h.start, -(h.end - h.start)))

    non_overlapping_highlights: list[dict[str, Any]] = []
    last_end = -1
    for h in all_highlights:
        if h.start >= last_end:
            non_overlapping_highlights.append(h.to_dict())
            last_end = h.end

    recommendations = _build_recommendations(findings, risk_level, sensitive_data_detected)

    module_defs = [
        ("JS-MOD-01", "upfront_payment", "Upfront payment"),
        ("JS-MOD-02", "suspicious_hiring", "Hiring process"),
        ("JS-MOD-03", "personal_email", "Recruiter email"),
        ("JS-MOD-04", "income_promises", "Income promises"),
        ("JS-MOD-05", "urgency_tactics", "Urgency tactics"),
        ("JS-MOD-06", "sensitive_info", "Sensitive data"),
        ("JS-MOD-07", "suspicious_url", "Website URL"),
    ]
    findings_by_key = {f.module_key: f for f in findings}
    module_coverage = []
    for rule_id, mod_key, short_label in module_defs:
        hit = findings_by_key.get(mod_key)
        module_coverage.append({
            "rule_id": rule_id,
            "module_key": mod_key,
            "label": short_label,
            "triggered": hit is not None,
            "points": hit.points if hit else 0,
            "severity": hit.severity if hit else "clear",
        })

    email_domain = recruiter_email.rsplit("@", 1)[1].lower().strip() if "@" in recruiter_email else ""
    url_host = ""
    if website_url:
        parsed_url = urlparse(website_url if "://" in website_url else f"https://{website_url}")
        url_host = (parsed_url.hostname or "").lower().strip()

    return {
        "company_name": company_name or "Unspecified organization",
        "recruiter_name": recruiter_name,
        "job_role": job_role,
        "email_domain": email_domain,
        "url_host": url_host,
        "risk_score": risk_score,
        "raw_score": raw_score,
        "risk_level": risk_level,
        "risk_classification": risk_label,
        "indicator_count": len(findings),
        "sensitive_data_detected": sensitive_data_detected,
        "module_coverage": module_coverage,
        "findings": [f.to_dict() for f in findings],
        "message_highlights": non_overlapping_highlights,
        "recommendations": recommendations,
        "disclaimer": DISCLAIMER_TEXT,
    }


SAMPLE_OFFERS: list[dict[str, str]] = [
    {
        "id": "sample-high-risk",
        "label": "High Risk — Advance Fee & Credential Fraud",
        "category": "High Risk",
        "company_name": "Apex Global Logistics Ltd.",
        "recruiter_name": "Marcus Vance",
        "recruiter_email": "apex.hr.recruitment24@gmail.com",
        "job_role": "Remote Operations Coordinator",
        "website_url": "http://apex-careers-onboarding.xyz/verify",
        "message": (
            "Congratulations! Your resume has been approved for direct selection without interview "
            "for the Remote Operations Coordinator role. You can earn $450 daily working 2 hours from home.\n\n"
            "Because only 3 slots remain, you must act fast and complete onboarding within 24 hours or forfeit your offer. "
            "To activate your corporate portal, please submit a refundable registration fee of $120 via wire transfer or USDT "
            "and reply with a scan of your passport plus your bank account number and OTP verification code."
        ),
    },
    {
        "id": "sample-suspicious",
        "label": "Suspicious — Chat Interview & Pressure Tactics",
        "category": "Suspicious",
        "company_name": "Vanguard Digital Media",
        "recruiter_name": "Elena Rostova",
        "recruiter_email": "elena.vanguardmedia@outlook.com",
        "job_role": "Content Quality Analyst",
        "website_url": "https://bit.ly/vanguard-onboarding-portal",
        "message": (
            "Hello, we reviewed your profile for our Content Quality Analyst opening. "
            "We are conducting a chat-only interview on Telegram today due to urgent hiring requirements. "
            "Guaranteed placement is available if you confirm within 12 hours, as limited seats are left.\n\n"
            "Please click our onboarding link to confirm your availability and speak with the hiring desk."
        ),
    },
    {
        "id": "sample-legitimate",
        "label": "Low Risk — Verified Corporate Recruitment Process",
        "category": "Low Risk",
        "company_name": "Northstar Systems Inc.",
        "recruiter_name": "Priya Nair",
        "recruiter_email": "priya.nair@northstarsystems.com",
        "job_role": "Junior Security Operations Analyst",
        "website_url": "https://careers.northstarsystems.com/roles/soc-analyst",
        "message": (
            "Thank you for applying to the Junior Security Operations Analyst position at Northstar Systems. "
            "Our engineering hiring manager would like to invite you to a 45-minute technical video interview "
            "next week via our official corporate calendar.\n\n"
            "Compensation is $82,000–$94,000 annually with standard benefits. Please reply with your availability "
            "over the next five business days. Northstar Systems never asks candidates for upfront payments or "
            "banking credentials during recruitment."
        ),
    },
]
