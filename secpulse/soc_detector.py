"""
SOC log enrichment & detection pipeline.

Parses the structured JSON access/auth logs emitted by the demo app, enriches
each event, runs production-style detection rules, and produces a Detection
Coverage Matrix comparing attacks actually run vs. alerts fired.
"""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Iterable

from .schemas import DETECTION_RULES, ATTACK_TO_RULE

# Endpoint sensitivity classification used for enrichment.
_SENSITIVE_ENDPOINTS = {"/admin/users", "/debug", "/orders"}
_SENSITIVE_PREFIXES = ("/admin",)

_SQLI_MARKERS = ("'", "\"", " or ", "union", "--", ";", "sleep(", "/*", "1=1")
_XSS_MARKERS = ("<script", "onerror=", "javascript:", "<img", "<svg")


def parse_logs(source: str | Iterable[str]) -> list[dict]:
    """Parse JSONL logs from a file path or an iterable of lines."""
    if isinstance(source, str):
        lines: Iterable[str]
        try:
            with open(source, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError:
            return []
    else:
        lines = source
    events: list[dict] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def enrich(event: dict) -> dict:
    """Add derived fields: endpoint sensitivity, payload signatures, role."""
    path = event.get("path", "")
    q = (event.get("query_string") or "") + " " + str(event.get("q") or "")
    q_low = q.lower()
    e = dict(event)
    e["endpoint_sensitivity"] = (
        "high" if path in _SENSITIVE_ENDPOINTS or path.startswith(_SENSITIVE_PREFIXES) else "normal"
    )
    e["sqli_signature"] = bool(event.get("sqli_payload")) or any(m in q_low for m in _SQLI_MARKERS)
    e["xss_signature"] = bool(event.get("xss_payload")) or any(m in q_low for m in _XSS_MARKERS)
    e["ip_bucket"] = event.get("src_ip", "unknown")
    e["role"] = event.get("role") or "anonymous"
    return e


# --------------------------------------------------------------------------- #
# Detection rules. Each returns a list of alert dicts.
# --------------------------------------------------------------------------- #
def rule_brute_force(events: list[dict], threshold: int = 5) -> list[dict]:
    fails = defaultdict(list)
    for e in events:
        if e.get("event_type") == "auth_failure":
            fails[e.get("ip_bucket", "unknown")].append(e)
    alerts = []
    for ip, evs in fails.items():
        if len(evs) >= threshold:
            alerts.append({
                "rule_id": "R-BRUTE-FORCE", "rule": DETECTION_RULES["R-BRUTE-FORCE"],
                "severity": "High", "src_ip": ip, "count": len(evs),
                "sample_usernames": sorted({e.get("username") for e in evs if e.get("username")})[:5],
                "detail": f"{len(evs)} authentication failures from {ip} (threshold {threshold}).",
            })
    return alerts


def rule_sqli(events: list[dict]) -> list[dict]:
    alerts = []
    for e in events:
        if e.get("sqli_signature"):
            alerts.append({
                "rule_id": "R-SQLI", "rule": DETECTION_RULES["R-SQLI"],
                "severity": "High", "src_ip": e.get("ip_bucket"),
                "endpoint": e.get("path"), "request_id": e.get("request_id"),
                "detail": "SQL-injection payload signature observed in request parameters.",
            })
    return alerts


def rule_xss(events: list[dict]) -> list[dict]:
    alerts = []
    for e in events:
        if e.get("xss_signature"):
            alerts.append({
                "rule_id": "R-XSS", "rule": DETECTION_RULES["R-XSS"],
                "severity": "Medium", "src_ip": e.get("ip_bucket"),
                "endpoint": e.get("path"), "request_id": e.get("request_id"),
                "detail": "XSS payload signature observed in request parameters.",
            })
    return alerts


def rule_scan_burst(events: list[dict], threshold: int = 6) -> list[dict]:
    """Burst of 4xx responses from one IP => scanning / enumeration."""
    buckets = defaultdict(list)
    for e in events:
        status = e.get("status", 0)
        if isinstance(status, int) and 400 <= status < 500:
            buckets[e.get("ip_bucket", "unknown")].append(e)
    alerts = []
    for ip, evs in buckets.items():
        if len(evs) >= threshold:
            codes = defaultdict(int)
            for e in evs:
                codes[e.get("status")] += 1
            alerts.append({
                "rule_id": "R-SCAN-BURST", "rule": DETECTION_RULES["R-SCAN-BURST"],
                "severity": "Medium", "src_ip": ip, "count": len(evs),
                "status_breakdown": dict(codes),
                "detail": f"{len(evs)} 4xx responses from {ip} indicate endpoint enumeration.",
            })
    return alerts


def rule_rbac_bypass(events: list[dict]) -> list[dict]:
    alerts = []
    for e in events:
        if e.get("event_type") == "rbac_bypass":
            alerts.append({
                "rule_id": "R-RBAC-BYPASS", "rule": DETECTION_RULES["R-RBAC-BYPASS"],
                "severity": "Critical", "src_ip": e.get("ip_bucket"),
                "endpoint": e.get("path"), "role": e.get("role"),
                "request_id": e.get("request_id"),
                "detail": "Admin resource served to a non-admin role (vertical RBAC bypass).",
            })
    return alerts


def rule_idor(events: list[dict]) -> list[dict]:
    alerts = []
    for e in events:
        if e.get("idor_suspected"):
            alerts.append({
                "rule_id": "R-IDOR", "rule": DETECTION_RULES["R-IDOR"],
                "severity": "High", "src_ip": e.get("ip_bucket"),
                "endpoint": e.get("path"),
                "requested_user_id": e.get("requested_user_id"),
                "request_id": e.get("request_id"),
                "detail": "Cross-user object access via user_id parameter (IDOR).",
            })
    return alerts


ALL_RULES = [
    rule_brute_force, rule_sqli, rule_xss,
    rule_scan_burst, rule_rbac_bypass, rule_idor,
]


def run_detections(events: list[dict]) -> list[dict]:
    enriched = [enrich(e) for e in events]
    alerts: list[dict] = []
    for rule in ALL_RULES:
        alerts.extend(rule(enriched))
    return alerts


def coverage_matrix(attacks_run: list[str], alerts: list[dict]) -> dict:
    """
    Compare attack techniques actually run vs. detection rules that fired.

    `attacks_run` is a list of attack technique IDs (ATT-*). Returns a matrix
    highlighting detection gaps.
    """
    fired_rules = {a["rule_id"] for a in alerts}
    rows = []
    detected = gaps = 0
    for att in sorted(set(attacks_run)):
        expected_rule = ATTACK_TO_RULE.get(att)
        fired = expected_rule in fired_rules if expected_rule else False
        if fired:
            detected += 1
        else:
            gaps += 1
        rows.append({
            "attack_id": att,
            "expected_rule": expected_rule or "(none mapped)",
            "rule_name": DETECTION_RULES.get(expected_rule, "-"),
            "detected": fired,
            "status": "DETECTED" if fired else "GAP",
        })
    # Rules that fired without a corresponding attack being tracked.
    extra = sorted(fired_rules - {ATTACK_TO_RULE.get(a) for a in attacks_run})
    return {
        "rows": rows,
        "totals": {
            "attacks_run": len(set(attacks_run)),
            "detected": detected,
            "gaps": gaps,
            "detection_rate": round(detected / max(1, len(set(attacks_run))), 3),
        },
        "unmapped_alerts": extra,
    }


def render_coverage_md(matrix: dict) -> str:
    md = ["# SOC Detection Coverage Matrix\n"]
    t = matrix["totals"]
    md.append(f"- **Attacks run:** {t['attacks_run']}  |  **Detected:** {t['detected']}  "
              f"|  **Gaps:** {t['gaps']}  |  **Detection rate:** {t['detection_rate'] * 100:.0f}%\n")
    md.append("| Attack | Expected rule | Rule name | Result |")
    md.append("|--------|---------------|-----------|--------|")
    for r in matrix["rows"]:
        mark = "✅ DETECTED" if r["detected"] else "❌ GAP"
        md.append(f"| {r['attack_id']} | `{r['expected_rule']}` | {r['rule_name']} | {mark} |")
    md.append("")
    if matrix["unmapped_alerts"]:
        md.append(f"> Additional alerts fired without a tracked attack: "
                  f"{', '.join(matrix['unmapped_alerts'])}\n")
    return "\n".join(md)
