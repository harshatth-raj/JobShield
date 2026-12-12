from __future__ import annotations

import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request, session

from auth_db import (
    authenticate_user,
    clear_user_investigations,
    delete_user_investigation,
    get_user_by_id,
    init_db,
    list_user_investigations,
    register_user,
    save_user_investigation,
)
from detector import SAMPLE_OFFERS, analyze_offer
from verification_routes import verification_bp


def _resolve_secret_key() -> str:
    env_key = os.environ.get("JOBSHIELD_SECRET_KEY")
    if env_key:
        return env_key
    secret_path = Path(__file__).resolve().parent / "instance" / ".secret_key"
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        stored = secret_path.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    secret_path.write_text(generated, encoding="utf-8")
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return generated


app = Flask(__name__)
app.config["SECRET_KEY"] = _resolve_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024  # 6 MB ceiling to support 5 MB PDF uploads
app.config["JSON_SORT_KEYS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

init_db()
app.register_blueprint(verification_bp)


@app.before_request
def enforce_standard_payload_limit():
    """Preserve the 64 KB payload limit for all endpoints except PDF uploads."""
    if request.path != "/api/verification/document":
        if request.content_length is not None and request.content_length > 64 * 1024:
            return jsonify({"error": "Submitted evidence exceeds the 64 KB size limit."}), 413
    return None

MAX_FIELD_LENGTHS = {
    "company_name": 200,
    "recruiter_name": 160,
    "recruiter_email": 254,
    "job_role": 200,
    "website_url": 500,
    "message": 10000,
    "investigation_id": 32,
}

INVESTIGATION_ID_PATTERN = re.compile(r"^JS[—-][A-Z0-9]{4,12}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.after_request
def apply_security_headers(response):
    """Attach defensive HTTP headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


def _generate_investigation_id() -> str:
    """Generate a compact monochrome investigation identifier."""
    token = secrets.token_hex(2).upper()
    return f"JS—{token}"


def _current_user() -> dict[str, Any] | None:
    user_id = session.get("user_id")
    if not isinstance(user_id, int):
        return None
    user = get_user_by_id(user_id)
    if user is None:
        session.pop("user_id", None)
    return user


def _validate_payload(data: Any) -> tuple[dict[str, str] | None, str | None]:
    """Validate and normalize incoming analysis payload."""
    if not isinstance(data, dict):
        return None, "Request body must be a JSON object."

    cleaned: dict[str, str] = {}
    for field, max_len in MAX_FIELD_LENGTHS.items():
        raw_val = data.get(field, "")
        if raw_val is None:
            raw_val = ""
        if not isinstance(raw_val, str):
            return None, f"Field '{field}' must be a string."
        val = raw_val.strip()
        if len(val) > max_len:
            return None, f"Field '{field}' exceeds maximum length of {max_len} characters."
        cleaned[field] = val

    if not cleaned["message"] and not cleaned["website_url"] and not cleaned["recruiter_email"]:
        return None, "Provide at least a job offer message, recruiter email, or recruitment URL to investigate."

    if cleaned["recruiter_email"] and "@" not in cleaned["recruiter_email"]:
        return None, "Recruiter email must be a valid email address."

    return cleaned, None


@app.route("/")
def home():
    """Serve the monochrome investigation workspace."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def api_health():
    """Return local engine operational metadata."""
    return jsonify({
        "status": "ok",
        "service": "JobShield Local Heuristic Engine",
        "version": "1.1.0",
        "modules_active": 7,
        "external_network_calls": False,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })


@app.route("/api/samples", methods=["GET"])
def api_samples():
    """Return curated fictional recruitment evidence samples."""
    return jsonify({
        "samples": SAMPLE_OFFERS,
        "count": len(SAMPLE_OFFERS),
    })


@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    """Return current authenticated analyst session metadata."""
    user = _current_user()
    return jsonify({
        "authenticated": user is not None,
        "user": user,
    })


@app.route("/api/auth/register", methods=["POST"])
def api_auth_register():
    """Register a new local analyst account and establish a session."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    full_name = str(data.get("full_name") or "").strip()
    email = str(data.get("email") or "").strip()
    organization = str(data.get("organization") or "").strip()
    password = str(data.get("password") or "")

    if len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400
    if not EMAIL_PATTERN.match(email) or len(email) > 254:
        return jsonify({"error": "Enter a valid email address."}), 400
    if len(organization) > 160:
        return jsonify({"error": "Organization must be 160 characters or fewer."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be between 8 and 128 characters."}), 400

    try:
        user = register_user(full_name=full_name, email=email, password=password, organization=organization)
    except ValueError as err:
        return jsonify({"error": str(err)}), 409

    session.clear()
    session["user_id"] = user["id"]
    return jsonify({"authenticated": True, "user": user}), 201


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    """Authenticate an existing local analyst account."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    email = str(data.get("email") or "").strip()
    password = str(data.get("password") or "")

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    user = authenticate_user(email=email, password=password)
    if user is None:
        return jsonify({"error": "Invalid email or password."}), 401

    session.clear()
    session["user_id"] = user["id"]
    return jsonify({"authenticated": True, "user": user}), 200


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    """Terminate the current analyst session."""
    session.clear()
    return jsonify({"authenticated": False, "user": None}), 200


@app.route("/api/investigations", methods=["GET"])
def api_investigations_list():
    """Return non-sensitive investigation summaries for the signed-in analyst."""
    user = _current_user()
    if user is None:
        return jsonify({"error": "Authentication required."}), 401
    return jsonify({"investigations": list_user_investigations(user["id"])}), 200


@app.route("/api/investigations/<investigation_id>", methods=["DELETE"])
def api_investigation_delete(investigation_id: str):
    """Delete a single investigation summary for the signed-in analyst."""
    user = _current_user()
    if user is None:
        return jsonify({"error": "Authentication required."}), 401
    if not INVESTIGATION_ID_PATTERN.match(investigation_id):
        return jsonify({"error": "Invalid investigation ID format."}), 400
    deleted = delete_user_investigation(user["id"], investigation_id)
    if not deleted:
        return jsonify({"error": "Investigation not found."}), 404
    return jsonify({"deleted": True, "investigation_id": investigation_id}), 200


@app.route("/api/investigations", methods=["DELETE"])
def api_investigations_clear():
    """Clear all investigation summaries for the signed-in analyst."""
    user = _current_user()
    if user is None:
        return jsonify({"error": "Authentication required."}), 401
    count = clear_user_investigations(user["id"])
    return jsonify({"cleared": count}), 200


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze submitted recruitment evidence and return forensic findings."""
    payload = request.get_json(silent=True)
    cleaned, error_message = _validate_payload(payload)
    if error_message or cleaned is None:
        return jsonify({"error": error_message or "Invalid input."}), 400

    provided_id = cleaned.get("investigation_id", "")
    investigation_id = (
        provided_id if INVESTIGATION_ID_PATTERN.match(provided_id) else _generate_investigation_id()
    )

    result = analyze_offer(cleaned)
    result["investigation_id"] = investigation_id
    result["analyzed_at"] = datetime.now(timezone.utc).isoformat()
    result["engine_mode"] = "local-heuristic"

    user = _current_user()
    save_flag = payload.get("save_summary", True) if isinstance(payload, dict) else True
    if user is not None and save_flag is not False:
        save_user_investigation(user["id"], result)
        result["persisted_to_account"] = True
    else:
        result["persisted_to_account"] = False

    return jsonify(result), 200


@app.errorhandler(413)
def payload_too_large(_error):
    return jsonify({"error": "Submitted evidence exceeds the 64 KB size limit."}), 413


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
