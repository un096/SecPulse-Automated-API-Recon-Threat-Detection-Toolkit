"""
SecPulse demo target — an INTENTIONALLY VULNERABLE Flask application.

Purpose: a safe, self-contained lab target for the SecPulse toolkit. It must
only ever be run locally (Docker / localhost). Every "vulnerability" here is
deliberate and gated behind the PATCHED environment toggle so the retester can
prove a fix.

Set PATCHED=true to run the hardened variant (used by `--retest`).

The app emits structured JSON access/auth logs to stdout (and to
demo_target/logs/access.jsonl when LOG_FILE is set) which the SOC detector
consumes.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import time
import uuid
from functools import wraps

from flask import Flask, g, jsonify, request

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
PATCHED = os.environ.get("PATCHED", "false").lower() in ("1", "true", "yes", "on")
JWT_SECRET = os.environ.get("JWT_SECRET", "dev-insecure-secret-change-me")
LOG_FILE = os.environ.get("LOG_FILE", "")
APP_VERSION = "1.4.2"

app = Flask(__name__)

# In-memory user store. Passwords are stored only for the demo login.
USERS = {
    "alice":  {"id": 1, "role": "user",  "password": "password123", "ssn": "111-22-3333", "note": "standard user"},
    "bob":    {"id": 2, "role": "user",  "password": "hunter2",      "ssn": "444-55-6666", "note": "standard user"},
    "admin":  {"id": 3, "role": "admin", "password": "admin123",     "ssn": "999-00-1111", "note": "administrator"},
}
ID_TO_USERNAME = {u["id"]: name for name, u in USERS.items()}

# "Sensitive" records keyed by owner user id, exposed via IDOR.
ORDERS = {
    1: [{"order_id": "A-1001", "item": "Laptop stand", "total": 51.25, "card_last4": "6411"}],
    2: [{"order_id": "A-1002", "item": "Mechanical keyboard", "total": 89.00, "card_last4": "2200"}],
    3: [{"order_id": "A-1003", "item": "Server rack", "total": 1240.00, "card_last4": "9876"}],
}


# --------------------------------------------------------------------------- #
# Structured logging
# --------------------------------------------------------------------------- #
def _log_event(event_type: str, status_code: int, extra: dict | None = None) -> None:
    """Emit one structured JSON log line describing the current request."""
    record = {
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "event_type": event_type,
        "method": request.method,
        "path": request.path,
        "status": status_code,
        "src_ip": request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1"),
        "user_agent": request.headers.get("User-Agent", ""),
        "username": (extra or {}).get("username"),
        "role": (extra or {}).get("role"),
        "query_string": request.query_string.decode("utf-8", "replace"),
        "request_id": getattr(g, "request_id", None),
    }
    if extra:
        for k, v in extra.items():
            record.setdefault(k, v)
    line = json.dumps(record, default=str)
    print(line, flush=True)
    if LOG_FILE:
        try:
            os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
            with open(LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


@app.before_request
def _assign_request_id() -> None:
    g.request_id = str(uuid.uuid4())
    g.start = time.time()


# --------------------------------------------------------------------------- #
# Minimal JWT (HS256) — intentionally weak verification when not PATCHED
# --------------------------------------------------------------------------- #
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def make_token(username: str, role: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": username, "role": role, "iat": int(time.time())}
    signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(payload).encode())}"
    sig = hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url(sig)}"


def verify_token(token: str) -> dict | None:
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        return None

    if PATCHED:
        # Hardened: reject 'none', enforce HS256, verify signature.
        if header.get("alg") != "HS256":
            return None
        signing_input = f"{header_b64}.{payload_b64}"
        expected = _b64url(hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, sig_b64):
            return None
        return payload

    # VULNERABLE: trusts the 'alg' header. 'alg:none' bypasses the signature
    # entirely, and the signature is never actually checked for HS256 either.
    if header.get("alg", "").lower() == "none":
        return payload
    return payload  # signature ignored


def auth_user() -> dict | None:
    hdr = request.headers.get("Authorization", "")
    if not hdr.startswith("Bearer "):
        return None
    payload = verify_token(hdr[len("Bearer "):].strip())
    if not payload:
        return None
    username = payload.get("sub")
    user = USERS.get(username)
    # Role comes from the token. When PATCHED we re-derive it from the server
    # side store so a tampered token can't escalate.
    role = user["role"] if (PATCHED and user) else payload.get("role", "user")
    return {"username": username, "role": role, "id": user["id"] if user else payload.get("sub")}


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = auth_user()
        if not user:
            _log_event("auth_failure", 401, {"reason": "missing_or_invalid_token"})
            return jsonify({"error": "authentication required"}), 401
        g.user = user
        return fn(*args, **kwargs)
    return wrapper


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    _log_event("access", 200)
    return jsonify({"service": "secpulse-demo-target", "version": APP_VERSION, "patched": PATCHED})


@app.route("/health")
def health():
    _log_event("access", 200)
    return jsonify({"status": "ok", "patched": PATCHED})


@app.route("/debug")
def debug():
    """Exposed debug endpoint (information disclosure) — removed when PATCHED."""
    if PATCHED:
        _log_event("access", 404)
        return jsonify({"error": "not found"}), 404
    _log_event("access", 200, {"sensitive": True})
    return jsonify({
        "env": {k: v for k, v in os.environ.items() if k in ("JWT_SECRET", "PATCHED", "APP_VERSION")},
        "jwt_secret": JWT_SECRET,
        "users": list(USERS.keys()),
        "routes": ["/", "/health", "/debug", "/openapi.json", "/login", "/orders", "/admin/users"],
    })


@app.route("/openapi.json")
def openapi():
    """Exposed API schema (route discovery) — removed when PATCHED."""
    if PATCHED:
        _log_event("access", 404)
        return jsonify({"error": "not found"}), 404
    _log_event("access", 200)
    return jsonify({
        "openapi": "3.0.0",
        "info": {"title": "demo-target", "version": APP_VERSION},
        "paths": {
            "/login": {"post": {"summary": "Authenticate"}},
            "/orders": {"get": {"summary": "List orders for a user_id"}},
            "/admin/users": {"get": {"summary": "List all users (admin only)"}},
            "/search": {"get": {"summary": "Search orders"}},
        },
    })


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    user = USERS.get(username)
    if not user or user["password"] != password:
        _log_event("auth_failure", 401, {"username": username, "reason": "bad_credentials"})
        return jsonify({"error": "invalid credentials"}), 401
    token = make_token(username, user["role"])
    _log_event("auth_success", 200, {"username": username, "role": user["role"]})
    return jsonify({"token": token, "role": user["role"], "user_id": user["id"]})


@app.route("/orders")
@require_auth
def orders():
    """
    IDOR: a user can read any other user's orders by changing ?user_id=.
    When PATCHED the server ignores user_id and uses the authenticated id.
    """
    requested = request.args.get("user_id", type=int)
    if PATCHED or requested is None:
        target_id = g.user["id"]
    else:
        target_id = requested

    if PATCHED and requested is not None and requested != g.user["id"]:
        _log_event("rbac_denied", 403, {
            "username": g.user["username"], "role": g.user["role"],
            "requested_user_id": requested, "reason": "idor_blocked",
        })
        return jsonify({"error": "forbidden"}), 403

    is_idor = requested is not None and requested != g.user["id"]
    _log_event("access", 200, {
        "username": g.user["username"], "role": g.user["role"],
        "requested_user_id": requested, "idor_suspected": bool(is_idor and not PATCHED),
        "sensitive": True,
    })
    return jsonify({"user_id": target_id, "orders": ORDERS.get(target_id, [])})


@app.route("/admin/users")
@require_auth
def admin_users():
    """Vertical RBAC: when not PATCHED, role is read from the (tamperable) token."""
    if g.user["role"] != "admin":
        if PATCHED:
            _log_event("rbac_denied", 403, {
                "username": g.user["username"], "role": g.user["role"],
                "reason": "not_admin",
            })
            return jsonify({"error": "forbidden"}), 403
        # VULNERABLE path: log the attempt but still serve the data.
        _log_event("rbac_bypass", 200, {
            "username": g.user["username"], "role": g.user["role"],
            "reason": "admin_served_to_non_admin", "sensitive": True,
        })
    else:
        _log_event("access", 200, {"username": g.user["username"], "role": "admin", "sensitive": True})

    return jsonify({"users": [
        {"username": n, "role": u["role"], "ssn": u["ssn"]} for n, u in USERS.items()
    ]})


@app.route("/search")
def search():
    """
    Reflected input + SQL built by string concatenation.
    When PATCHED, inputs are parameterised and output is escaped.
    """
    q = request.args.get("q", "")
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute("CREATE TABLE orders (order_id TEXT, item TEXT)")
    for recs in ORDERS.values():
        for r in recs:
            cur.execute("INSERT INTO orders VALUES (?, ?)", (r["order_id"], r["item"]))

    injection_markers = ("'", "\"", " or ", "union", "--", ";", "sleep(", "/*")
    looks_like_sqli = any(m in q.lower() for m in injection_markers)
    looks_like_xss = any(m in q.lower() for m in ("<script", "onerror=", "javascript:", "<img", "<svg"))

    if PATCHED:
        cur.execute("SELECT order_id, item FROM orders WHERE item LIKE ?", (f"%{q}%",))
        rows = cur.fetchall()
        con.close()
        _log_event("access", 200, {
            "q": q, "sqli_payload": looks_like_sqli, "xss_payload": looks_like_xss,
        })
        # Escaped reflection.
        safe_q = q.replace("<", "&lt;").replace(">", "&gt;")
        return jsonify({"query": safe_q, "results": [{"order_id": a, "item": b} for a, b in rows]})

    # VULNERABLE: string-concatenated SQL + reflected unescaped query.
    try:
        cur.execute(f"SELECT order_id, item FROM orders WHERE item LIKE '%{q}%'")
        rows = cur.fetchall()
        err = None
    except sqlite3.Error as exc:
        rows = []
        err = str(exc)
    con.close()
    _log_event("access", 200 if err is None else 500, {
        "q": q, "sqli_payload": looks_like_sqli, "xss_payload": looks_like_xss,
        "sql_error": err, "reflected": True,
    })
    body = {"query": q, "results": [{"order_id": a, "item": b} for a, b in rows]}
    if err:
        body["error"] = err  # error-based info disclosure
    return jsonify(body)


@app.after_request
def _security_headers(resp):
    """Security headers are only added when PATCHED (missing-header finding)."""
    if PATCHED:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        # Restrictive CORS when patched.
        resp.headers["Access-Control-Allow-Origin"] = "https://trusted.example.com"
    else:
        # VULNERABLE: wildcard CORS with credentials.
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    print(json.dumps({
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "event_type": "startup", "patched": PATCHED, "version": APP_VERSION,
        "host": host, "port": port,
    }), file=sys.stderr, flush=True)
    app.run(host=host, port=port, threaded=True)
