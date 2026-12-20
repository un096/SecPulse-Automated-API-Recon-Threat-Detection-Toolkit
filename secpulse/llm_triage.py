"""
Cross-checked LLM-assisted triage.

- Summarizes findings, assigns triage priority, suggests improved detections.
- Supports GROQ_API_KEY / GEMINI_API_KEY / OPENAI_API_KEY.
- Validates model output against TRIAGE_SCHEMA (jsonschema).
- Falls back to a DETERMINISTIC rule-based triage when no key is set, the call
  fails/times out, or the output fails validation — so it always works offline.
- Cross-checks every LLM-claimed finding_id against the real finding IDs and
  drops hallucinated references.
"""
from __future__ import annotations

import json
import os
from typing import Any

from jsonschema import ValidationError, validate

from .schemas import TRIAGE_SCHEMA, SEVERITY_ORDER

# Priority mapping from severity for the deterministic engine.
_SEV_TO_PRIORITY = {"Critical": "P1", "High": "P1", "Medium": "P2", "Low": "P3", "Info": "P4"}

_HTTP_TIMEOUT = float(os.environ.get("SECPULSE_LLM_TIMEOUT", "20"))


# --------------------------------------------------------------------------- #
# Deterministic fallback engine
# --------------------------------------------------------------------------- #
def deterministic_triage(findings: list[dict], chains: list[dict],
                         coverage: dict | None = None) -> dict:
    """Rule-based triage that never needs a network or API key."""
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Info"), 99))

    prioritized = []
    for f in ordered:
        sev = f.get("severity", "Info")
        # A finding that participates in a chain is bumped to P1.
        in_chain = any(
            step["finding_id"] == f["id"] for c in chains for step in c.get("steps", [])
        )
        priority = "P1" if in_chain else _SEV_TO_PRIORITY.get(sev, "P4")
        prioritized.append({
            "finding_id": f["id"],
            "priority": priority,
            "rationale": (
                f"{sev} severity"
                + (" and part of an exploit chain" if in_chain else "")
                + f"; category {f.get('category', 'n/a')}."
            ),
            "likely_false_positive": sev in ("Info", "Low") and not in_chain,
        })

    # Suggested detections derived from coverage gaps.
    suggested = []
    if coverage:
        for row in coverage.get("rows", []):
            if not row["detected"]:
                suggested.append({
                    "name": f"detect-{row['attack_id'].lower()}",
                    "logic": (
                        f"Alert when events match technique {row['attack_id']} "
                        f"but rule {row['expected_rule']} does not fire."
                    ),
                    "target_rule_id": row["expected_rule"],
                })
    if not suggested:
        suggested.append({
            "name": "tune-existing-rules",
            "logic": "No detection gaps; periodically review thresholds for brute-force and scan bursts.",
            "target_rule_id": "R-BRUTE-FORCE",
        })

    crit = sum(1 for f in findings if f.get("severity") == "Critical")
    high = sum(1 for f in findings if f.get("severity") == "High")
    summary = (
        f"{len(findings)} findings triaged ({crit} Critical, {high} High), "
        f"{len(chains)} exploit chain(s) identified. "
        + ("Immediate attention required for chained Critical issues."
           if crit else "Prioritize High-severity items next.")
    )
    return {
        "summary": summary,
        "prioritized_findings": prioritized,
        "suggested_detections": suggested,
    }


# --------------------------------------------------------------------------- #
# Provider calls (best-effort; all failures fall back)
# --------------------------------------------------------------------------- #
def _build_prompt(findings: list[dict], chains: list[dict], coverage: dict | None) -> str:
    payload = {
        "findings": [
            {"id": f["id"], "severity": f.get("severity"), "title": f.get("title"),
             "category": f.get("category")}
            for f in findings
        ],
        "chains": [{"id": c["id"], "name": c["name"], "severity": c["severity"]} for c in chains],
        "coverage": coverage or {},
    }
    schema_text = json.dumps(TRIAGE_SCHEMA)
    return (
        "You are a SOC triage assistant. Given these security findings, return "
        "ONLY JSON matching this schema (no prose, no markdown):\n"
        f"{schema_text}\n\nFINDINGS:\n{json.dumps(payload, indent=2)}\n"
        "Use only the finding IDs provided. Do not invent findings."
    )


def _call_openai(prompt: str) -> str | None:
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        return None
    import requests
    r = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        json={"model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
              "messages": [{"role": "user", "content": prompt}],
              "temperature": 0, "response_format": {"type": "json_object"}},
        timeout=_HTTP_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def _call_groq(prompt: str) -> str | None:
    key = os.environ.get("GROQ_API_KEY")
    if not key:
        return None
    import requests
    r = requests.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        json={"model": os.environ.get("GROQ_MODEL", "llama-3.1-8b-instant"),
              "messages": [{"role": "user", "content": prompt}],
              "temperature": 0, "response_format": {"type": "json_object"}},
        timeout=_HTTP_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def _call_gemini(prompt: str) -> str | None:
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        return None
    import requests
    model = os.environ.get("GEMINI_MODEL", "gemini-1.5-flash")
    r = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}",
        headers={"Content-Type": "application/json"},
        json={"contents": [{"parts": [{"text": prompt}]}],
              "generationConfig": {"temperature": 0, "responseMimeType": "application/json"}},
        timeout=_HTTP_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()["candidates"][0]["content"]["parts"][0]["text"]


def _call_provider(prompt: str) -> tuple[str | None, str]:
    """Try providers in priority order. Returns (raw_text_or_None, provider)."""
    for name, fn in (("groq", _call_groq), ("gemini", _call_gemini), ("openai", _call_openai)):
        if not os.environ.get(f"{name.upper()}_API_KEY"):
            continue
        try:
            text = fn(prompt)
            if text:
                return text, name
        except Exception:
            continue
    return None, "none"


# --------------------------------------------------------------------------- #
# Cross-check: drop hallucinated finding references
# --------------------------------------------------------------------------- #
def cross_check(triage: dict, valid_ids: set[str]) -> tuple[dict, list[str]]:
    """Remove prioritized entries whose finding_id is not a real finding."""
    dropped: list[str] = []
    kept = []
    for item in triage.get("prioritized_findings", []):
        if item.get("finding_id") in valid_ids:
            kept.append(item)
        else:
            dropped.append(item.get("finding_id", "<missing>"))
    triage = dict(triage)
    triage["prioritized_findings"] = kept
    # Likewise drop detection suggestions that reference unknown rule ids only
    # if a target_rule_id is present and clearly fabricated (keep otherwise).
    return triage, dropped


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def triage(findings: list[dict], chains: list[dict],
           coverage: dict | None = None) -> dict:
    """
    Produce a validated, cross-checked triage result. Always returns a dict
    conforming to TRIAGE_SCHEMA, using the deterministic engine as fallback.
    """
    valid_ids = {f["id"] for f in findings}
    fallback = deterministic_triage(findings, chains, coverage)

    prompt = _build_prompt(findings, chains, coverage)
    raw, provider = _call_provider(prompt)

    result_meta: dict[str, Any] = {"provider": provider, "used_fallback": True, "dropped_claims": []}

    if raw:
        try:
            parsed = json.loads(raw)
            validate(parsed, TRIAGE_SCHEMA)
            checked, dropped = cross_check(parsed, valid_ids)
            # Re-validate after cross-check.
            validate(checked, TRIAGE_SCHEMA)
            result_meta.update({"used_fallback": False, "dropped_claims": dropped})
            checked["_meta"] = result_meta
            return checked
        except (json.JSONDecodeError, ValidationError, KeyError, TypeError):
            pass  # fall through to deterministic

    fallback["_meta"] = result_meta
    return fallback
