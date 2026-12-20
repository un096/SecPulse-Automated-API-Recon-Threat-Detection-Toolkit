"""
Reproducible PoC report generator.

Produces reports/latest_report.json and reports/latest_report.md containing, per
finding and per attack chain:
  - attack-path chain diagram (ASCII/Markdown)
  - SANITIZED HTTP request/response evidence (tokens/secrets redacted)
  - CVSS-style severity
  - developer-ready remediation

Sanitization is applied centrally so no raw token or secret ever reaches a
report file.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
from typing import Any

from .schemas import SEVERITY_ORDER, SEVERITIES

# --------------------------------------------------------------------------- #
# Sanitization
# --------------------------------------------------------------------------- #
_REDACTIONS = [
    # JWTs: header.payload.signature
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*"), "<REDACTED_JWT>"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"), "Bearer <REDACTED_TOKEN>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\bsk_live_[0-9A-Za-z]{6,}\b"), "<REDACTED_STRIPE_KEY>"),
    (re.compile(r"([a-z]+://[^:\s]+:)[^@\s]+(@)"), r"\1<REDACTED_PASSWORD>\2"),
    (re.compile(r"(?i)(\"?(?:password|passwd|secret|token|api_key)\"?\s*[=:]\s*\"?)[^\s\"',}]+"),
     r"\1<REDACTED>"),
    # SSNs
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "<REDACTED_SSN>"),
]


def sanitize(value: Any) -> Any:
    """Recursively redact secrets/tokens/PII from strings, dicts and lists."""
    if isinstance(value, str):
        out = value
        for pat, repl in _REDACTIONS:
            out = pat.sub(repl, out)
        return out
    if isinstance(value, dict):
        return {k: sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    return value


# --------------------------------------------------------------------------- #
# CVSS-style severity mapping
# --------------------------------------------------------------------------- #
_CVSS_BANDS = {
    "Critical": "9.0-10.0", "High": "7.0-8.9", "Medium": "4.0-6.9",
    "Low": "0.1-3.9", "Info": "0.0",
}


def _sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Info"), 99))


def build_report(target: str, findings: list[dict], chains: list[dict],
                 recon: dict | None = None, meta: dict | None = None) -> dict:
    """Assemble the full, sanitized report document."""
    findings = _sort_findings([sanitize(f) for f in findings])
    chains = [sanitize(c) for c in chains]
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.get("severity", "Info")] = counts.get(f.get("severity", "Info"), 0) + 1

    return {
        "tool": "SecPulse",
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "target": target,
        "summary": {
            "total_findings": len(findings),
            "by_severity": counts,
            "attack_chains": len(chains),
        },
        "findings": findings,
        "attack_chains": chains,
        "recon": sanitize(recon or {}),
        "meta": meta or {},
    }


def write_json(report: dict, path: str) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=False)
    return path


# --------------------------------------------------------------------------- #
# Markdown rendering
# --------------------------------------------------------------------------- #
def _md_evidence(evidence: dict) -> str:
    if not evidence:
        return ""
    lines = ["```json", json.dumps(evidence, indent=2), "```"]
    return "\n".join(lines)


def render_markdown(report: dict) -> str:
    md: list[str] = []
    md.append("# SecPulse Security Report\n")
    md.append(f"- **Target:** `{report['target']}`")
    md.append(f"- **Generated:** {report['generated_at']}")
    s = report["summary"]
    md.append(f"- **Findings:** {s['total_findings']}  |  **Attack chains:** {s['attack_chains']}\n")

    md.append("## Severity summary\n")
    md.append("| Severity | Count | CVSS band |")
    md.append("|----------|-------|-----------|")
    for sev in SEVERITIES:
        md.append(f"| {sev} | {s['by_severity'].get(sev, 0)} | {_CVSS_BANDS[sev]} |")
    md.append("")

    # Attack chains first — the headline narrative.
    if report["attack_chains"]:
        md.append("## Attack chains\n")
        for c in report["attack_chains"]:
            md.append(f"### {c['id']} — {c['name']}  (`{c['severity']}`)\n")
            md.append(f"**Impact:** {c['impact']}\n")
            md.append("```text")
            md.append(c["diagram"])
            md.append("```\n")
            md.append("**Steps:**\n")
            for step in c["steps"]:
                md.append(f"- `{step['finding_id']}` — {step['title']} "
                          f"(`{step['endpoint']}`, {step['severity']})")
            md.append("")

    md.append("## Findings\n")
    for f in report["findings"]:
        md.append(f"### {f['id']} — {f['title']}  (`{f.get('severity', 'Info')}`)\n")
        md.append(f"- **Category:** {f.get('category', '-')}")
        md.append(f"- **Location:** `{f.get('method', '')} {f.get('endpoint', '')}`")
        md.append(f"- **Source:** {f.get('source', '-')}")
        if f.get("description"):
            md.append(f"\n{f['description']}\n")
        if f.get("evidence"):
            md.append("**Evidence (sanitized):**\n")
            md.append(_md_evidence(f["evidence"]))
        if f.get("remediation"):
            md.append(f"\n**Remediation:** {f['remediation']}\n")
        md.append("")

    return "\n".join(md)


def write_markdown(report: dict, path: str) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    text = render_markdown(report)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path
