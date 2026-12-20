from secpulse import chainer


def _f(fid, sev="High", title="t", endpoint="/x"):
    return {"id": fid, "severity": sev, "title": title, "endpoint": endpoint,
            "category": "c"}


def test_chain_fires_when_all_steps_present():
    findings = [_f("RECON-EXPOSE-001"), _f("AUTH-004", sev="Critical")]
    chains = chainer.correlate(findings)
    ids = {c["id"] for c in chains}
    assert "CHAIN-001" in ids
    chain = next(c for c in chains if c["id"] == "CHAIN-001")
    assert chain["severity"] == "Critical"
    assert len(chain["steps"]) == 2
    assert "[1]" in chain["diagram"]


def test_chain_does_not_fire_when_step_missing():
    findings = [_f("RECON-EXPOSE-001")]  # AUTH-004 missing
    chains = chainer.correlate(findings)
    assert "CHAIN-001" not in {c["id"] for c in chains}


def test_multiple_chains_sorted_by_severity():
    findings = [
        _f("AUTH-002"), _f("AUTH-003"),           # CHAIN-002 High
        _f("CLOUD-SEC-001"), _f("AUTH-004", "Critical"),  # CHAIN-003 Critical + CHAIN-001
        _f("RECON-EXPOSE-001"),
    ]
    chains = chainer.correlate(findings)
    severities = [c["severity"] for c in chains]
    # Critical chains must come before High chains.
    assert severities == sorted(
        severities, key=lambda s: chainer.SEVERITY_ORDER[s]
    )
    assert severities[0] == "Critical"


def test_empty_findings_produce_no_chains():
    assert chainer.correlate([]) == []


def test_max_severity_helper():
    assert chainer.max_severity(["Low", "Critical", "Medium"]) == "Critical"
    assert chainer.max_severity([]) == "Info"
