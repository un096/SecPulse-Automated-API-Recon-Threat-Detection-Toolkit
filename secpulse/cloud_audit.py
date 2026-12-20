"""
Cloud & config misconfiguration scanner.

Scans sample IAM / bucket / env / Docker configs in a directory for:
  - public exposure (public ACLs, wildcard principals)
  - overly permissive roles (Action:* / Resource:*)
  - hardcoded secrets (access keys, API keys, passwords in URLs)
  - missing TLS / auth flags

This module is purely static: it reads files, it does not touch any network or
cloud provider.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

import yaml

# Secret patterns (key_name_regex OR value_regex). Kept conservative to limit
# false positives in a demo context.
_SECRET_VALUE_PATTERNS = [
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret_access_key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+]{30,}")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9A-Za-z]{10,}\b")),
    ("password_in_url", re.compile(r"[a-z]+://[^:\s]+:[^@\s]+@")),
    ("generic_secret_assignment", re.compile(r"(?i)\b(secret|password|passwd|token|api_key)\b\s*[=:]\s*['\"]?[^\s'\"]{6,}")),
]

_INSECURE_FLAGS = {
    "tls_enabled": ("false", "TLS disabled"),
    "debug": ("true", "Debug mode enabled"),
    "auth_required": ("false", "Authentication disabled"),
    "allow_origin": ("*", "Wildcard CORS origin"),
}


def _finding(fid: str, category: str, severity: str, title: str,
             path: str, evidence: dict, description: str, remediation: str) -> dict[str, Any]:
    return {
        "id": fid, "category": category, "severity": severity, "title": title,
        "endpoint": path, "method": "CONFIG", "evidence": evidence,
        "description": description, "remediation": remediation, "source": "cloud_audit",
        "attack_id": "",
    }


def _scan_iam(path: str, doc: dict) -> list[dict]:
    out: list[dict] = []
    for stmt in doc.get("Statement", []) if isinstance(doc, dict) else []:
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action")
        resources = stmt.get("Resource")
        principal = stmt.get("Principal")
        act_wild = actions == "*" or (isinstance(actions, list) and "*" in actions)
        res_wild = resources == "*" or (isinstance(resources, list) and "*" in resources)
        prin_wild = principal == "*" or (isinstance(principal, dict) and "*" in principal.values())
        if act_wild and res_wild:
            out.append(_finding(
                "CLOUD-IAM-001", "iam", "High",
                "Overly permissive IAM statement (Action:* on Resource:*)",
                path, {"sid": stmt.get("Sid"), "action": actions, "resource": resources},
                "An Allow statement grants all actions on all resources.",
                "Scope actions and resources to the minimum required (least privilege).",
            ))
        if prin_wild:
            out.append(_finding(
                "CLOUD-IAM-002", "iam", "High",
                "IAM statement allows a wildcard principal",
                path, {"sid": stmt.get("Sid"), "principal": principal},
                "An Allow statement is open to any principal (*).",
                "Restrict Principal to specific trusted accounts or roles.",
            ))
    return out


def _scan_bucket(path: str, doc: dict) -> list[dict]:
    out: list[dict] = []
    acl = str(doc.get("acl", "")).lower()
    if "public" in acl:
        out.append(_finding(
            "CLOUD-BKT-001", "storage", "High",
            f"Storage bucket ACL is public ({doc.get('acl')})",
            path, {"acl": doc.get("acl")},
            "Bucket ACL grants public access.",
            "Set the ACL to private and enable Block Public Access.",
        ))
    pab = doc.get("public_access_block", {})
    if isinstance(pab, dict) and pab and not all(pab.values()):
        out.append(_finding(
            "CLOUD-BKT-002", "storage", "Medium",
            "Block Public Access is not fully enabled",
            path, {"public_access_block": pab},
            "One or more public-access-block settings are disabled.",
            "Enable all four Block Public Access settings.",
        ))
    if doc.get("encryption") in (None, "", "none", False):
        out.append(_finding(
            "CLOUD-BKT-003", "storage", "Medium",
            "Bucket encryption at rest is disabled",
            path, {"encryption": doc.get("encryption")},
            "No server-side encryption configured.",
            "Enable SSE (e.g. AES256 or KMS) for data at rest.",
        ))
    pol = doc.get("policy", {})
    if isinstance(pol, dict):
        out.extend(f for f in _scan_iam(path, pol) if f)
    return out


def _scan_compose(path: str, doc: dict) -> list[dict]:
    out: list[dict] = []
    for name, svc in (doc.get("services", {}) or {}).items() if isinstance(doc, dict) else []:
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            out.append(_finding(
                "CLOUD-DOCK-001", "container", "High",
                f"Privileged container: service '{name}'",
                path, {"service": name, "privileged": True},
                "A privileged container can escape isolation and access the host.",
                "Remove 'privileged: true'; grant only specific capabilities if required.",
            ))
        if svc.get("network_mode") == "host":
            out.append(_finding(
                "CLOUD-DOCK-002", "container", "Medium",
                f"Host network mode: service '{name}'",
                path, {"service": name, "network_mode": "host"},
                "Host networking removes network namespace isolation.",
                "Use a bridge/user-defined network instead of host mode.",
            ))
        for vol in svc.get("volumes", []) or []:
            if "docker.sock" in str(vol):
                out.append(_finding(
                    "CLOUD-DOCK-003", "container", "High",
                    f"Docker socket mounted into service '{name}'",
                    path, {"service": name, "volume": vol},
                    "Mounting docker.sock grants root-equivalent control of the host.",
                    "Do not mount the Docker socket into application containers.",
                ))
    return out


def _scan_secrets(path: str, raw: str) -> list[dict]:
    out: list[dict] = []
    for name, pat in _SECRET_VALUE_PATTERNS:
        m = pat.search(raw)
        if m:
            snippet = m.group(0)
            # Redact the matched value in evidence.
            redacted = re.sub(r"[A-Za-z0-9/+]{4,}", lambda x: x.group(0)[:2] + "***", snippet)
            out.append(_finding(
                "CLOUD-SEC-001", "secret", "High",
                f"Hardcoded secret detected ({name})",
                path, {"pattern": name, "match_redacted": redacted},
                "A credential appears to be hardcoded in a config/env file.",
                "Move secrets to a secrets manager / env injection; rotate the exposed value.",
            ))
    return out


def _scan_flags(path: str, raw: str) -> list[dict]:
    out: list[dict] = []
    for line in raw.splitlines():
        if "=" not in line or line.strip().startswith("#"):
            continue
        key, _, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip().strip('"').strip("'").lower()
        if key in _INSECURE_FLAGS:
            bad_val, desc = _INSECURE_FLAGS[key]
            if value == bad_val:
                out.append(_finding(
                    "CLOUD-FLAG-001", "config", "Medium",
                    f"Insecure flag: {key}={value} ({desc})",
                    path, {"key": key, "value": value},
                    f"{desc} in a production-style config.",
                    f"Set {key} to a secure value for production.",
                ))
    return out


def audit_directory(config_dir: str) -> list[dict]:
    """Scan every config file in `config_dir`; return a list of finding dicts."""
    findings: list[dict] = []
    if not os.path.isdir(config_dir):
        return findings
    for entry in sorted(os.listdir(config_dir)):
        path = os.path.join(config_dir, entry)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = fh.read()
        except OSError:
            continue

        # Always run text-based secret + flag scans.
        findings.extend(_scan_secrets(path, raw))
        findings.extend(_scan_flags(path, raw))

        # Structured parsing by type.
        lower = entry.lower()
        try:
            if lower.endswith(".json"):
                doc = json.loads(raw)
                if "Statement" in doc:
                    findings.extend(_scan_iam(path, doc))
                if "bucket" in doc or "acl" in doc:
                    findings.extend(_scan_bucket(path, doc))
            elif lower.endswith((".yml", ".yaml")):
                doc = yaml.safe_load(raw)
                if isinstance(doc, dict) and "services" in doc:
                    findings.extend(_scan_compose(path, doc))
        except (json.JSONDecodeError, yaml.YAMLError):
            continue

    # De-duplicate identical (id, endpoint) pairs.
    seen: set[tuple[str, str]] = set()
    unique: list[dict] = []
    for f in findings:
        k = (f["id"], f["endpoint"])
        if k not in seen:
            seen.add(k)
            unique.append(f)
    return unique
