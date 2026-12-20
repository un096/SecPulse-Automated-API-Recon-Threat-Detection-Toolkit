"""JSON schemas and shared constants used across SecPulse.

The LLM triage output is validated against TRIAGE_SCHEMA with jsonschema so that
untrusted model output can never be trusted blindly.
"""
from __future__ import annotations

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

# Default safe-mode allowlist shared with the Go recon tool.
DEFAULT_ALLOWLIST = ("127.0.0.1", "localhost", "::1", "demo-target")

# --------------------------------------------------------------------------- #
# Finding schema (produced by scanner / cloud_audit / recon)
# --------------------------------------------------------------------------- #
FINDING_SCHEMA = {
    "type": "object",
    "required": ["id", "category", "severity", "title"],
    "properties": {
        "id": {"type": "string"},
        "category": {"type": "string"},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "title": {"type": "string"},
        "endpoint": {"type": "string"},
        "method": {"type": "string"},
        "evidence": {"type": "object"},
        "description": {"type": "string"},
        "remediation": {"type": "string"},
        "source": {"type": "string"},
        "status": {"type": "string"},
    },
    "additionalProperties": True,
}

# --------------------------------------------------------------------------- #
# LLM triage output schema — strictly validated
# --------------------------------------------------------------------------- #
TRIAGE_SCHEMA = {
    "type": "object",
    "required": ["summary", "prioritized_findings", "suggested_detections"],
    "properties": {
        "summary": {"type": "string", "maxLength": 4000},
        "prioritized_findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["finding_id", "priority", "rationale"],
                "properties": {
                    "finding_id": {"type": "string"},
                    "priority": {"type": "string", "enum": ["P1", "P2", "P3", "P4"]},
                    "rationale": {"type": "string", "maxLength": 1000},
                    "likely_false_positive": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
        },
        "suggested_detections": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "logic"],
                "properties": {
                    "name": {"type": "string"},
                    "logic": {"type": "string", "maxLength": 1000},
                    "target_rule_id": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        # Populated by SecPulse after validation (provider, fallback flag,
        # dropped hallucinated claims). Model output never contains this.
        "_meta": {"type": "object"},
    },
    "additionalProperties": False,
}

# --------------------------------------------------------------------------- #
# SOC detection rule identifiers (kept in one place for the coverage matrix)
# --------------------------------------------------------------------------- #
DETECTION_RULES = {
    "R-BRUTE-FORCE": "Brute-force login spike",
    "R-SQLI": "SQL injection payload",
    "R-XSS": "XSS injection payload",
    "R-SCAN-BURST": "Anomalous endpoint scan / 4xx burst",
    "R-RBAC-BYPASS": "Privilege escalation / RBAC bypass",
    "R-IDOR": "Insecure direct object reference",
}

# Maps attack technique identifiers (what SecPulse actually ran) to the
# detection rule that *should* catch it. Used to compute detection gaps.
ATTACK_TO_RULE = {
    "ATT-BRUTE": "R-BRUTE-FORCE",
    "ATT-SQLI": "R-SQLI",
    "ATT-XSS": "R-XSS",
    "ATT-SCAN": "R-SCAN-BURST",
    "ATT-RBAC": "R-RBAC-BYPASS",
    "ATT-IDOR": "R-IDOR",
}
