from secpulse import soc_detector


def _evt(**kw):
    base = {"event_type": "access", "method": "GET", "path": "/", "status": 200,
            "src_ip": "10.0.0.5", "query_string": ""}
    base.update(kw)
    return base


def test_brute_force_detection():
    events = [_evt(event_type="auth_failure", username="alice") for _ in range(6)]
    alerts = soc_detector.run_detections(events)
    assert any(a["rule_id"] == "R-BRUTE-FORCE" and a["count"] == 6 for a in alerts)


def test_brute_force_below_threshold_is_quiet():
    events = [_evt(event_type="auth_failure") for _ in range(3)]
    alerts = soc_detector.run_detections(events)
    assert not any(a["rule_id"] == "R-BRUTE-FORCE" for a in alerts)


def test_sqli_signature():
    events = [_evt(path="/search", query_string="q=' OR '1'='1", sqli_payload=True)]
    alerts = soc_detector.run_detections(events)
    assert any(a["rule_id"] == "R-SQLI" for a in alerts)


def test_xss_signature():
    events = [_evt(path="/search", query_string="q=<script>x</script>", xss_payload=True)]
    alerts = soc_detector.run_detections(events)
    assert any(a["rule_id"] == "R-XSS" for a in alerts)


def test_scan_burst():
    events = [_evt(status=404, path=f"/p{i}") for i in range(7)]
    alerts = soc_detector.run_detections(events)
    assert any(a["rule_id"] == "R-SCAN-BURST" for a in alerts)


def test_rbac_bypass_and_idor():
    events = [
        _evt(event_type="rbac_bypass", path="/admin/users", role="user"),
        _evt(path="/orders", idor_suspected=True, requested_user_id=3),
    ]
    alerts = soc_detector.run_detections(events)
    rule_ids = {a["rule_id"] for a in alerts}
    assert {"R-RBAC-BYPASS", "R-IDOR"} <= rule_ids


def test_coverage_matrix_reports_gap():
    # Attacks run but only brute force detected -> others are gaps.
    alerts = [{"rule_id": "R-BRUTE-FORCE"}]
    matrix = soc_detector.coverage_matrix(["ATT-BRUTE", "ATT-SQLI"], alerts)
    statuses = {r["attack_id"]: r["detected"] for r in matrix["rows"]}
    assert statuses["ATT-BRUTE"] is True
    assert statuses["ATT-SQLI"] is False
    assert matrix["totals"]["gaps"] == 1
    assert matrix["totals"]["detected"] == 1


def test_enrich_marks_sensitive_endpoint():
    e = soc_detector.enrich(_evt(path="/admin/users"))
    assert e["endpoint_sensitivity"] == "high"


def test_parse_logs_skips_malformed_lines():
    lines = ['{"event_type":"access"}', "not json", "", '{"event_type":"auth_failure"}']
    events = soc_detector.parse_logs(lines)
    assert len(events) == 2
