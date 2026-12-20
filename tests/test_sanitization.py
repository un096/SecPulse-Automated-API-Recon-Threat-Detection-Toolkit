from secpulse import reporter


def test_jwt_is_redacted():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.abc123signaturepart"
    out = reporter.sanitize(f"Authorization: Bearer {token}")
    assert token not in out
    assert "REDACTED" in out


def test_aws_key_redacted():
    out = reporter.sanitize("key=AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "REDACTED_AWS_KEY" in out


def test_password_in_url_redacted():
    out = reporter.sanitize("postgres://admin:SuperSecret123@db.internal:5432/app")
    assert "SuperSecret123" not in out
    assert "REDACTED_PASSWORD" in out


def test_ssn_redacted():
    out = reporter.sanitize({"ssn": "111-22-3333"})
    assert out["ssn"] == "<REDACTED_SSN>"


def test_nested_structures_sanitized():
    data = {"a": ["Bearer eyJx.eyJy.sig", {"stripe": "sk_live_abcdef123456"}]}
    out = reporter.sanitize(data)
    flat = str(out)
    assert "sk_live_abcdef123456" not in flat
    assert "REDACTED" in flat


def test_report_findings_are_sanitized_end_to_end():
    findings = [{
        "id": "AUTH-003", "category": "authorization", "severity": "High",
        "title": "IDOR", "endpoint": "/orders",
        "evidence": {"token": "eyJa.eyJb.ccc", "ssn": "999-00-1111"},
        "description": "x", "remediation": "y", "source": "scanner",
    }]
    report = reporter.build_report("http://127.0.0.1:8080", findings, [])
    ev = report["findings"][0]["evidence"]
    assert "eyJa.eyJb.ccc" not in str(ev)
    assert ev["ssn"] == "<REDACTED_SSN>"


def test_markdown_renders_without_raw_secrets():
    findings = [{
        "id": "CLOUD-SEC-001", "category": "secret", "severity": "High",
        "title": "Hardcoded secret", "endpoint": "demo_target/configs/app.env",
        "evidence": {"match_redacted": "sk***"}, "description": "d",
        "remediation": "r", "source": "cloud_audit",
    }]
    report = reporter.build_report("http://127.0.0.1:8080", findings, [])
    md = reporter.render_markdown(report)
    assert "CLOUD-SEC-001" in md
    assert "Hardcoded secret" in md
