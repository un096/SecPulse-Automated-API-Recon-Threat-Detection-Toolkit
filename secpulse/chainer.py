"""
Bug-chaining correlation engine.

Takes the flat list of findings (recon + scanner + cloud) and correlates them
into realistic, ordered multi-step attack paths. Each chain carries an
aggregate severity and an ASCII/Markdown diagram.

The chaining rules are declarative: a chain fires when all of its required
finding IDs are present in the run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .schemas import SEVERITY_ORDER, SEVERITIES


@dataclass
class ChainRule:
    id: str
    name: str
    # Each step references a finding by id (or a prefix match ending in '*').
    steps: list[str]
    narrative: list[str]
    severity: str
    impact: str


# Declarative chain rules. Steps are matched against finding IDs present in the
# run. A step like "RECON-EXPOSE-001" must be present; the chain only fires when
# every step matches at least one finding.
CHAIN_RULES: list[ChainRule] = [
    ChainRule(
        id="CHAIN-001",
        name="Exposed API schema to privileged data exposure",
        steps=["RECON-EXPOSE-001", "AUTH-004"],
        narrative=[
            "Exposed OpenAPI/debug endpoint reveals internal routes",
            "Discovered /admin/users route",
            "Missing server-side RBAC check",
            "Privileged user data (incl. SSNs) exposed to a normal user",
        ],
        severity="Critical",
        impact="Full disclosure of all user records including sensitive PII.",
    ),
    ChainRule(
        id="CHAIN-002",
        name="Weak JWT to cross-tenant data theft",
        steps=["AUTH-002", "AUTH-003"],
        narrative=[
            "Weak JWT verification accepts unsigned/alg:none tokens",
            "Attacker mints a token for an arbitrary subject",
            "IDOR on /orders via user_id tampering",
            "Cross-tenant order + card data read",
        ],
        severity="High",
        impact="An unauthenticated attacker can read any tenant's order and payment metadata.",
    ),
    ChainRule(
        id="CHAIN-003",
        name="Hardcoded secret to signed-token forgery",
        steps=["CLOUD-SEC-001", "AUTH-004"],
        narrative=[
            "Hardcoded JWT secret found in a committed config/env file",
            "Attacker signs a valid admin token offline",
            "Admin endpoints accept the forged-but-valid token",
            "Administrative access without credentials",
        ],
        severity="Critical",
        impact="Leaked signing secret enables forging valid admin sessions at will.",
    ),
    ChainRule(
        id="CHAIN-004",
        name="Injection reachable behind permissive CORS",
        steps=["RECON-CORS-001", "RECON-SQLI-001"],
        narrative=[
            "Wildcard CORS with credentials allows cross-origin reads",
            "Reflected/injectable search parameter",
            "A malicious origin drives injection using the victim's session",
        ],
        severity="High",
        impact="A hostile web page can exfiltrate injected query results using a victim's credentials.",
    ),
]


@dataclass
class Chain:
    id: str
    name: str
    severity: str
    impact: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    narrative: list[str] = field(default_factory=list)

    def diagram(self) -> str:
        """Return an ASCII/Markdown attack-path diagram."""
        lines = []
        for i, step in enumerate(self.narrative):
            prefix = "   " if i else ""
            arrow = "        |\n        v\n" if i else ""
            lines.append(f"{arrow}{prefix}[{i + 1}] {step}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "severity": self.severity,
            "impact": self.impact, "steps": self.steps,
            "narrative": self.narrative, "diagram": self.diagram(),
        }


def _match_step(step: str, by_id: dict[str, dict]) -> dict | None:
    if step.endswith("*"):
        prefix = step[:-1]
        for fid, f in by_id.items():
            if fid.startswith(prefix):
                return f
        return None
    return by_id.get(step)


def max_severity(sevs: list[str]) -> str:
    """Return the highest severity label from a list."""
    if not sevs:
        return "Info"
    return min(sevs, key=lambda s: SEVERITY_ORDER.get(s, len(SEVERITIES)))


def correlate(findings: list[dict]) -> list[dict]:
    """
    Correlate findings into attack chains.

    Returns a list of chain dicts, highest severity first. A chain only fires
    when every one of its required steps matches a present finding.
    """
    by_id: dict[str, dict] = {}
    for f in findings:
        by_id.setdefault(f["id"], f)

    chains: list[Chain] = []
    for rule in CHAIN_RULES:
        matched_steps = []
        ok = True
        for step in rule.steps:
            f = _match_step(step, by_id)
            if f is None:
                ok = False
                break
            matched_steps.append({
                "finding_id": f["id"],
                "title": f.get("title", ""),
                "endpoint": f.get("endpoint", ""),
                "severity": f.get("severity", "Info"),
            })
        if not ok:
            continue
        chains.append(Chain(
            id=rule.id, name=rule.name,
            severity=rule.severity, impact=rule.impact,
            steps=matched_steps, narrative=list(rule.narrative),
        ))

    chains.sort(key=lambda c: SEVERITY_ORDER.get(c.severity, 99))
    return [c.to_dict() for c in chains]
