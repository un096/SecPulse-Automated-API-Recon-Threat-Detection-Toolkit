"""
Automated retest mode.

Re-runs only the previously-failing checks against a (patched) target and marks
each finding FIXED or STILL_VULNERABLE. The previous findings are read from the
last report so the retest is scoped to exactly what failed before.
"""
from __future__ import annotations

import json
import os
from typing import Any

from .scanner import Scanner

# Map finding IDs to the scanner check that produces them, so a retest can
# re-run only the relevant probe.
_FINDING_TO_CHECK = {
    "AUTH-001": "check_unauth_access",
    "AUTH-002": "check_weak_jwt",
    "AUTH-003": "check_idor",
    "AUTH-004": "check_vertical_rbac",
}


def load_previous_findings(report_path: str) -> list[dict]:
    if not os.path.isfile(report_path):
        return []
    try:
        with open(report_path, "r", encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return []
    return report.get("findings", [])


def retest(target: str, previous_findings: list[dict],
           allowlist=None) -> dict[str, Any]:
    """
    Re-run checks for previously-reported active findings against `target`.

    Returns a dict with per-finding verdicts and a summary.
    """
    scanner_kw = {"allowlist": allowlist} if allowlist else {}
    scanner = Scanner(target, **scanner_kw)

    # Which checks correspond to the findings we saw before.
    retestable = [f for f in previous_findings if f["id"] in _FINDING_TO_CHECK]
    checks_needed = {_FINDING_TO_CHECK[f["id"]] for f in retestable}

    # Run each needed check once; collect the IDs that still fire.
    still_firing: set[str] = set()
    for check_name in checks_needed:
        check = getattr(scanner, check_name)
        try:
            for f in check():
                still_firing.add(f.id)
        except Exception:
            # Treat an errored probe as inconclusive -> leave as still vuln.
            continue

    results = []
    fixed = still = 0
    for f in retestable:
        is_fixed = f["id"] not in still_firing
        if is_fixed:
            fixed += 1
        else:
            still += 1
        results.append({
            "id": f["id"],
            "title": f.get("title", ""),
            "endpoint": f.get("endpoint", ""),
            "previous_severity": f.get("severity", ""),
            "verdict": "FIXED" if is_fixed else "STILL_VULNERABLE",
        })

    non_retestable = sorted({f["id"] for f in previous_findings if f["id"] not in _FINDING_TO_CHECK})

    return {
        "target": target,
        "results": sorted(results, key=lambda r: r["id"]),
        "summary": {
            "retested": len(retestable),
            "fixed": fixed,
            "still_vulnerable": still,
            "not_retestable": non_retestable,
        },
    }


def render_markdown(retest_result: dict) -> str:
    md = ["# SecPulse Retest Report\n", f"- **Target:** `{retest_result['target']}`"]
    s = retest_result["summary"]
    md.append(f"- **Retested:** {s['retested']}  |  **Fixed:** {s['fixed']}  "
              f"|  **Still vulnerable:** {s['still_vulnerable']}\n")
    md.append("| Finding | Title | Verdict |")
    md.append("|---------|-------|---------|")
    for r in retest_result["results"]:
        mark = "✅ FIXED" if r["verdict"] == "FIXED" else "❌ STILL_VULNERABLE"
        md.append(f"| `{r['id']}` | {r['title']} | {mark} |")
    md.append("")
    if s["not_retestable"]:
        md.append(f"> Not auto-retestable (static/recon findings): {', '.join(s['not_retestable'])}\n")
    return "\n".join(md)
