import os

from jsonschema import validate

from secpulse import llm_triage
from secpulse.schemas import TRIAGE_SCHEMA


def _findings():
    return [
        {"id": "AUTH-004", "severity": "Critical", "title": "RBAC bypass", "category": "authz"},
        {"id": "RECON-HDR-001", "severity": "Low", "title": "Missing header", "category": "headers"},
    ]


def _chains():
    return [{"id": "CHAIN-001", "name": "x", "severity": "Critical",
             "steps": [{"finding_id": "AUTH-004"}]}]


def test_fallback_used_when_no_api_key(monkeypatch):
    for k in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    result = llm_triage.triage(_findings(), _chains(), coverage=None)
    validate(result, TRIAGE_SCHEMA)  # must conform
    assert result["_meta"]["used_fallback"] is True
    assert result["_meta"]["provider"] == "none"


def test_deterministic_bumps_chained_finding_to_p1(monkeypatch):
    for k in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    result = llm_triage.deterministic_triage(_findings(), _chains())
    pr = {p["finding_id"]: p["priority"] for p in result["prioritized_findings"]}
    assert pr["AUTH-004"] == "P1"  # chained -> P1
    assert pr["RECON-HDR-001"] == "P3"  # low, unchained


def test_cross_check_drops_hallucinated_ids():
    triage = {
        "summary": "s",
        "prioritized_findings": [
            {"finding_id": "AUTH-004", "priority": "P1", "rationale": "r"},
            {"finding_id": "GHOST-999", "priority": "P1", "rationale": "r"},
        ],
        "suggested_detections": [{"name": "n", "logic": "l"}],
    }
    checked, dropped = llm_triage.cross_check(triage, {"AUTH-004"})
    ids = {p["finding_id"] for p in checked["prioritized_findings"]}
    assert ids == {"AUTH-004"}
    assert "GHOST-999" in dropped


def test_coverage_gaps_become_suggested_detections():
    coverage = {"rows": [
        {"attack_id": "ATT-SQLI", "expected_rule": "R-SQLI", "detected": False},
    ]}
    result = llm_triage.deterministic_triage(_findings(), _chains(), coverage)
    names = {d["name"] for d in result["suggested_detections"]}
    assert "detect-att-sqli" in names


def test_invalid_model_output_falls_back(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test")
    # Force the provider call to return schema-invalid JSON.
    monkeypatch.setattr(llm_triage, "_call_provider",
                        lambda prompt: ('{"not":"valid"}', "openai"))
    result = llm_triage.triage(_findings(), _chains(), None)
    validate(result, TRIAGE_SCHEMA)
    assert result["_meta"]["used_fallback"] is True
