"""
Active pentest checks (Python side): authentication, RBAC, IDOR and weak-JWT
verification against the live demo target.

SAFETY: every request goes through `_guard()` which enforces the safe-mode host
allowlist. The scanner will refuse to touch any host that is not explicitly
allowed.
"""
from __future__ import annotations

import base64
import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

import requests

from .schemas import DEFAULT_ALLOWLIST


class TargetNotAllowed(Exception):
    """Raised when a target host is outside the safe-mode allowlist."""


@dataclass
class Finding:
    id: str
    category: str
    severity: str
    title: str
    endpoint: str = ""
    method: str = "GET"
    evidence: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    remediation: str = ""
    source: str = "scanner"
    attack_id: str = ""  # links finding to a SOC attack technique

    def to_dict(self) -> dict[str, Any]:
        d = {
            "id": self.id, "category": self.category, "severity": self.severity,
            "title": self.title, "endpoint": self.endpoint, "method": self.method,
            "evidence": self.evidence, "description": self.description,
            "remediation": self.remediation, "source": self.source,
        }
        if self.attack_id:
            d["attack_id"] = self.attack_id
        return d


def host_allowed(target: str, allowlist: tuple[str, ...] = DEFAULT_ALLOWLIST) -> bool:
    host = urllib.parse.urlparse(target).hostname or ""
    return host.lower() in {h.lower() for h in allowlist}


class Scanner:
    def __init__(self, target: str, allowlist: tuple[str, ...] = DEFAULT_ALLOWLIST,
                 timeout: float = 5.0):
        self.target = target.rstrip("/")
        self.allowlist = allowlist
        self.timeout = timeout
        self._guard()
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "secpulse-scanner/1.0"})

    def _guard(self) -> None:
        if not host_allowed(self.target, self.allowlist):
            raise TargetNotAllowed(
                f"{self.target!r} is not in the safe-mode allowlist {self.allowlist}. "
                "Use an explicitly authorized host."
            )

    # ----------------------------------------------------------------- utils
    def _get(self, path: str, **kw) -> requests.Response:
        return self.session.get(self.target + path, timeout=self.timeout, **kw)

    def _post(self, path: str, **kw) -> requests.Response:
        return self.session.post(self.target + path, timeout=self.timeout, **kw)

    @staticmethod
    def _decode_jwt_payload(token: str) -> dict:
        try:
            payload_b64 = token.split(".")[1]
            pad = "=" * (-len(payload_b64) % 4)
            return json.loads(base64.urlsafe_b64decode(payload_b64 + pad))
        except Exception:
            return {}

    @staticmethod
    def _forge_none_alg_token(username: str, role: str) -> str:
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": username, "role": role}).encode()).rstrip(b"=").decode()
        return f"{header}.{payload}."  # empty signature

    # ------------------------------------------------------------- login/aux
    def login(self, username: str, password: str) -> dict:
        r = self._post("/login", json={"username": username, "password": password})
        if r.status_code == 200:
            return r.json()
        return {}

    # ------------------------------------------------------------ the checks
    def check_unauth_access(self) -> list[Finding]:
        """Protected endpoint reachable with no token."""
        findings: list[Finding] = []
        r = self._get("/orders")
        if r.status_code == 200:
            findings.append(Finding(
                id="AUTH-001", category="authentication", severity="High",
                title="Protected endpoint accessible without authentication",
                endpoint="/orders", method="GET",
                evidence={"status": r.status_code, "body_sample": r.text[:200]},
                description="/orders returned data without an Authorization header.",
                remediation="Require and verify a valid session/JWT on /orders before returning data.",
                attack_id="ATT-RBAC",
            ))
        return findings

    def check_weak_jwt(self, username: str = "alice") -> list[Finding]:
        """Forge an alg:none / unsigned token and see if it is accepted."""
        findings: list[Finding] = []
        forged = self._forge_none_alg_token(username, "user")
        r = self._get("/orders", headers={"Authorization": f"Bearer {forged}"})
        if r.status_code == 200:
            findings.append(Finding(
                id="AUTH-002", category="authentication", severity="High",
                title="Weak JWT verification (alg:none / unverified signature accepted)",
                endpoint="/orders", method="GET",
                evidence={"forged_alg": "none", "status": r.status_code},
                description="A token with alg:none and an empty signature was accepted.",
                remediation="Pin the algorithm to HS256, reject 'none', and verify the HMAC signature.",
                attack_id="ATT-RBAC",
            ))
        return findings

    def check_idor(self) -> list[Finding]:
        """Horizontal priv-esc: read another user's orders via user_id tampering."""
        findings: list[Finding] = []
        auth = self.login("alice", "password123")
        token = auth.get("token")
        my_id = auth.get("user_id")
        if not token:
            return findings
        other_id = 3 if my_id != 3 else 2
        r = self._get(f"/orders?user_id={other_id}",
                      headers={"Authorization": f"Bearer {token}"})
        if r.status_code == 200:
            body = r.json()
            if body.get("user_id") == other_id and body.get("orders"):
                findings.append(Finding(
                    id="AUTH-003", category="authorization", severity="High",
                    title="IDOR: horizontal privilege escalation via user_id tampering",
                    endpoint=f"/orders?user_id={other_id}", method="GET",
                    evidence={"as_user_id": my_id, "accessed_user_id": other_id,
                              "orders_returned": len(body.get("orders", []))},
                    description="Changing user_id returned another user's order records.",
                    remediation="Derive the record owner from the authenticated session, not from a request parameter.",
                    attack_id="ATT-IDOR",
                ))
        return findings

    def check_vertical_rbac(self) -> list[Finding]:
        """Vertical RBAC bypass: reach /admin/users as a normal user."""
        findings: list[Finding] = []
        auth = self.login("alice", "password123")
        token = auth.get("token")
        if not token:
            return findings
        r = self._get("/admin/users", headers={"Authorization": f"Bearer {token}"})
        if r.status_code == 200 and "users" in (r.json() or {}):
            findings.append(Finding(
                id="AUTH-004", category="authorization", severity="Critical",
                title="Vertical RBAC bypass: admin endpoint served to normal user",
                endpoint="/admin/users", method="GET",
                evidence={"role": "user", "status": r.status_code,
                          "users_returned": len(r.json().get("users", []))},
                description="A standard-user token retrieved the admin-only user list (incl. SSNs).",
                remediation="Enforce role checks server-side using a trusted role source, not the JWT claim.",
                attack_id="ATT-RBAC",
            ))
        return findings

    def run_all(self) -> list[dict]:
        findings: list[Finding] = []
        for check in (self.check_unauth_access, self.check_weak_jwt,
                      self.check_idor, self.check_vertical_rbac):
            try:
                findings.extend(check())
            except requests.RequestException:
                continue
        return [f.to_dict() for f in findings]
