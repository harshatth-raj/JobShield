"""
JobShield Digital Evidence Lab (Module 5)
=========================================

Performs safe, in-memory PDF offer letter text extraction, SHA-256 evidence
fingerprinting, embedded URL extraction, and heuristic analysis via detector.py.

Security guarantees:
- Never writes uploaded PDFs to permanent storage.
- Never executes PDF JavaScript, launch actions, or embedded files.
- Never opens or fetches URLs extracted from documents.
- Enforces 5 MB size, 20 page, and 20,000 character extraction limits.
"""

from __future__ import annotations

import hashlib
import io
import re
from datetime import datetime, timezone
from typing import Any

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from detector import analyze_offer, redact_confidential_values
from platform_verifier import verify_platform


MAX_PDF_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_PDF_PAGES = 20
MAX_EXTRACTED_CHARS = 20_000

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>()\"'\]]+", re.IGNORECASE)
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def _extract_annotation_uris(reader: PdfReader) -> list[str]:
    """Read hyperlink /URI annotations safely without executing actions."""
    uris: list[str] = []
    seen: set[str] = set()
    for page in reader.pages[:MAX_PDF_PAGES]:
        try:
            annots = page.get("/Annots")
            if not annots:
                continue
            for annot_ref in annots:
                annot = annot_ref.get_object()
                action = annot.get("/A") if hasattr(annot, "get") else None
                if action and hasattr(action, "get"):
                    uri = action.get("/URI")
                    if uri:
                        uri_str = str(uri).strip()
                        if uri_str and uri_str not in seen:
                            seen.add(uri_str)
                            uris.append(uri_str[:500])
        except Exception:
            continue
    return uris


def analyze_pdf_document(
    file_bytes: bytes,
    filename: str = "offer-letter.pdf",
    claimed_company: str = "",
    compare_fingerprint: str = "",
) -> dict[str, Any]:
    """
    Validate, fingerprint, extract text, inspect embedded links, and run the
    existing JobShield detector on an uploaded PDF buffer.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", (filename or "document.pdf").strip())[:120] or "document.pdf"
    file_size = len(file_bytes)

    if file_size == 0:
        return {"ok": False, "error": "Uploaded file is empty.", "timestamp": timestamp}

    if file_size > MAX_PDF_BYTES:
        return {
            "ok": False,
            "error": f"PDF exceeds maximum allowed size of 5 MB ({file_size:,} bytes received).",
            "timestamp": timestamp,
        }

    sha256_hash = hashlib.sha256(file_bytes).hexdigest()

    fingerprint_comparison = _compare_hashes(sha256_hash, compare_fingerprint)

    # Verify PDF header signature
    if not file_bytes.lstrip()[:8].startswith(b"%PDF-"):
        return {
            "ok": False,
            "error": "Invalid PDF file. File header does not match PDF specification.",
            "filename": safe_filename,
            "file_size_bytes": file_size,
            "sha256": sha256_hash,
            "fingerprint_comparison": fingerprint_comparison,
            "timestamp": timestamp,
        }

    try:
        reader = PdfReader(io.BytesIO(file_bytes), strict=False)
    except (PdfReadError, Exception):
        return {
            "ok": False,
            "error": "Malformed or unreadable PDF document. Unable to parse PDF structure.",
            "filename": safe_filename,
            "file_size_bytes": file_size,
            "sha256": sha256_hash,
            "fingerprint_comparison": fingerprint_comparison,
            "timestamp": timestamp,
        }

    if reader.is_encrypted:
        return {
            "ok": False,
            "error": "PDF is encrypted or password-protected. Provide an unencrypted PDF or paste the text manually.",
            "filename": safe_filename,
            "file_size_bytes": file_size,
            "sha256": sha256_hash,
            "fingerprint_comparison": fingerprint_comparison,
            "timestamp": timestamp,
        }

    page_count = len(reader.pages)
    if page_count == 0:
        return {
            "ok": False,
            "error": "PDF contains zero pages.",
            "filename": safe_filename,
            "file_size_bytes": file_size,
            "sha256": sha256_hash,
            "fingerprint_comparison": fingerprint_comparison,
            "timestamp": timestamp,
        }

    if page_count > MAX_PDF_PAGES:
        return {
            "ok": False,
            "error": f"PDF contains {page_count} pages, exceeding the 20-page inspection limit.",
            "filename": safe_filename,
            "file_size_bytes": file_size,
            "page_count": page_count,
            "sha256": sha256_hash,
            "fingerprint_comparison": fingerprint_comparison,
            "timestamp": timestamp,
        }

    chunks: list[str] = []
    total_len = 0
    truncated = False
    for page in reader.pages:
        try:
            page_text = page.extract_text() or ""
        except Exception:
            page_text = ""
        if page_text:
            remaining = MAX_EXTRACTED_CHARS - total_len
            if remaining <= 0:
                truncated = True
                break
            if len(page_text) > remaining:
                chunks.append(page_text[:remaining])
                total_len += remaining
                truncated = True
                break
            chunks.append(page_text)
            total_len += len(page_text)

    extracted_text = "\n".join(chunks).strip()
    annot_uris = _extract_annotation_uris(reader)
    text_uris = URL_EXTRACT_RE.findall(extracted_text)

    embedded_urls: list[str] = []
    seen_urls: set[str] = set()
    for u in [*annot_uris, *text_uris]:
        cleaned_u = u.rstrip(".,;)")
        if cleaned_u and cleaned_u not in seen_urls:
            seen_urls.add(cleaned_u)
            embedded_urls.append(cleaned_u[:500])

    # Assess extracted URLs lexically using Module 1 (never fetches URLs)
    url_assessments: list[dict[str, Any]] = []
    for url_item in embedded_urls[:10]:
        plat = verify_platform({"listing_url": url_item, "source_platform": "other"})
        url_assessments.append({
            "url": url_item,
            "hostname": plat["actual_hostname"],
            "status": plat["platform_domain_status"],
            "findings": plat["security_findings"],
        })

    if not extracted_text:
        return {
            "ok": True,
            "module": "document",
            "filename": safe_filename,
            "file_size_bytes": file_size,
            "page_count": page_count,
            "sha256": sha256_hash,
            "fingerprint_comparison": fingerprint_comparison,
            "timestamp": timestamp,
            "text_extracted": False,
            "extracted_char_count": 0,
            "truncated": False,
            "text_preview": "",
            "embedded_urls": url_assessments,
            "ocr_notice": (
                "No extractable text was found. This document appears to be a scanned image PDF. "
                "Local OCR is unavailable; copy or transcribe the offer text manually into the Workspace for analysis."
            ),
            "fraud_assessment": None,
            "limitation_notice": (
                "JobShield does not verify digital signatures, company letterheads, or embedded logos. "
                "Matching SHA-256 fingerprints confirm identical file bytes, not document authenticity."
            ),
        }

    # Feed extracted text directly to existing detector.py without altering detector weights
    first_url = embedded_urls[0] if embedded_urls else ""
    fraud_assessment = analyze_offer({
        "company_name": claimed_company,
        "website_url": first_url,
        "message": extracted_text,
    })

    preview = redact_confidential_values(extracted_text[:1800])
    if len(extracted_text) > 1800:
        preview += "\n\n[Preview truncated — full extracted text analyzed up to 20,000 characters]"

    return {
        "ok": True,
        "module": "document",
        "filename": safe_filename,
        "file_size_bytes": file_size,
        "page_count": page_count,
        "sha256": sha256_hash,
        "fingerprint_comparison": fingerprint_comparison,
        "timestamp": timestamp,
        "text_extracted": True,
        "extracted_char_count": len(extracted_text),
        "truncated": truncated,
        "text_preview": preview,
        "embedded_urls": url_assessments,
        "ocr_notice": None,
        "fraud_assessment": fraud_assessment,
        "limitation_notice": (
            "JobShield does not verify digital signatures, letterheads, or company logos. "
            "Matching SHA-256 fingerprints confirm identical file contents, not authenticity."
        ),
    }


def _compare_hashes(computed_sha256: str, supplied: str) -> dict[str, Any]:
    cleaned = supplied.strip().lower()
    if not cleaned:
        return {"compared": False, "status": "Not supplied", "detail": "No reference SHA-256 fingerprint supplied."}
    if not SHA256_RE.match(cleaned):
        return {
            "compared": False,
            "status": "Invalid format",
            "detail": "Supplied reference fingerprint must be a 64-character hexadecimal SHA-256 digest.",
        }
    matches = cleaned == computed_sha256.lower()
    return {
        "compared": True,
        "matches": matches,
        "status": "Fingerprints match" if matches else "Fingerprints differ",
        "detail": (
            "Fingerprints match: the uploaded PDF bytes are identical to the reference hash. Note: matching file contents do not verify employer authenticity."
            if matches
            else "Fingerprints differ: the uploaded document differs from the supplied reference hash."
        ),
    }
