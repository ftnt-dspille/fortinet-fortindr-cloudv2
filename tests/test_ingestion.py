"""Offline tests for the Data Ingestion path: the get_detection_alerts operation the Fetch step calls.

The ingestion chain is deliberately thin (one op, a 1:1 Create Record map), so every rule the
chain relies on lives here: window and filter parameters, paging, the cap, the list/multiselect
normalisation, severity and status preparation, and the FortiSOAR-ready alert fields.
"""
import json

from conftest import CONFIG, FakeResponse, OPS as ops  # noqa: F401  (conftest loads operations.py)


def _rules():
    return [
        {"uuid": "rule-high", "name": "Cobalt Strike Beacon", "category": "attack-tool",
         "severity": "high", "confidence": "high", "description": "C2 beacon traffic",
         "primary_attack_id": "T1071", "secondary_attack_id": "T1573"},
        {"uuid": "rule-mod", "name": "DNS Tunneling", "category": "exfil",
         "severity": "moderate", "confidence": "low", "description": "DNS tunnel",
         "primary_attack_id": "T1048", "secondary_attack_id": None},
    ]


def _detections(n):
    out = []
    for i in range(n):
        out.append({
            "uuid": "det-%d" % i, "rule_uuid": "rule-mod" if i % 2 else "rule-high",
            "status": "active" if i % 3 else "resolved", "device_ip": "198.51.100.%d" % (i + 1),
            "hostname": "host-%d.example.com" % i, "username": "user%d" % i, "event_count": i + 1,
            "first_seen": "Z", "last_seen": "Z",
            "indicators": [{"field": "ip", "values": ["203.0.113.%d" % i, ""]}],
        })
    return out


def _paged(dets, rules):
    """A fake FortiNDR detections endpoint: honours offset and limit, returns rules on each page."""
    def responder(method, url, kwargs):
        p = kwargs["params"]
        off, lim = int(p["offset"]), int(p["limit"])
        return FakeResponse(200, {"rules": rules, "detections": dets[off:off + lim]})
    return responder


def _run(http, dets, rules, **params):
    http.route("GET", "/v1/detections", _paged(dets, rules))
    base = {"created_start_date": "Z", "created_end_date": "Z"}
    base.update(params)
    cfg = dict(CONFIG, portal_url="https://portal.example.com")
    return ops.get_detection_alerts(cfg, base)


def test_window_filter_and_list_status_reach_the_api(http):
    out = _run(http, _detections(1), _rules(), status=["Active", "Resolved"], max_results="10")
    sent = http.calls[0]["params"]
    assert sent["created_start_date"] == "Z"
    assert sent["created_end_date"] == "Z"
    assert sent["status"] == ["active", "resolved"]
    assert sent["include"] == ["rules", "indicators"]
    assert sent["sort_by"] == "first_seen" and sent["sort_order"] == "asc"
    assert out["count"] == 1


def test_default_status_is_active_when_none_given(http):
    _run(http, _detections(1), _rules())
    assert http.calls[0]["params"]["status"] == ["active"]


def test_max_results_text_value_is_coerced(http):
    # The wizard field is text (matches the op parameter type); the op parses it.
    out = _run(http, _detections(5), _rules(), max_results="3", page_size="2")
    assert out["count"] == 3


def test_pages_until_a_short_page(http):
    out = _run(http, _detections(5), _rules(), page_size=2)
    offsets = [c["params"]["offset"] for c in http.calls]
    assert offsets == [0, 2, 4]           # 2 + 2 + 1 (short page ends the loop)
    assert out["count"] == 5
    assert [a["uuid"] for a in out["alerts"]] == ["det-%d" % i for i in range(5)]


def test_max_results_caps_the_pull(http):
    out = _run(http, _detections(7), _rules(), page_size=2, max_results=3)
    assert out["count"] == 3
    assert len(http.calls) == 2           # stops once the cap is reached


def test_max_results_caps_a_short_first_page(http):
    # The first page is shorter than page_size, so the loop would end on it; the cap must still apply.
    out = _run(http, _detections(7), _rules(), max_results=3)
    assert out["count"] == 3
    assert [a["uuid"] for a in out["alerts"]] == ["det-0", "det-1", "det-2"]


def test_each_detection_joins_its_own_rule(http):
    out = _run(http, _detections(2), _rules(), page_size=10)
    a = {x["uuid"]: x for x in out["alerts"]}
    assert a["det-0"]["alert_name"] == "host-0.example.com : Cobalt Strike Beacon"
    assert a["det-1"]["alert_name"] == "host-1.example.com : DNS Tunneling"


def test_severity_is_mapped_to_the_fortisoar_picklist(http):
    out = _run(http, _detections(2), _rules(), page_size=10)
    a = {x["uuid"]: x for x in out["alerts"]}
    assert a["det-0"]["severity"] == "High"      # rule severity 'high'
    assert a["det-1"]["severity"] == "Medium"    # rule severity 'moderate' maps to Medium


def test_unknown_severity_defaults_to_medium(http):
    rules = _rules()
    rules[0]["severity"] = "bizarre"
    out = _run(http, _detections(1), rules, page_size=10)
    assert out["alerts"][0]["severity"] == "Medium"


def test_status_is_prepared_as_open_or_closed(http):
    out = _run(http, _detections(3), _rules(), page_size=10)
    a = {x["uuid"]: x for x in out["alerts"]}
    # det-0 is resolved (0 % 3 == 0); det-1 is active
    assert a["det-0"]["status"] == "resolved" and a["det-0"]["alert_status"] == "Closed"
    assert a["det-1"]["status"] == "active" and a["det-1"]["alert_status"] == "Open"


def test_alert_fields_are_fortisoar_ready(http):
    out = _run(http, _detections(1), _rules(), page_size=10)
    alert = out["alerts"][0]
    for key in ("uuid", "alert_name", "severity", "alert_status", "description", "device_ip",
                "mitre_attack_ids_text", "mitre_attack_ids", "indicators", "detection_url"):
        assert key in alert, key
    assert alert["mitre_attack_ids_text"] == "T1071, T1573"
    assert alert["detection_url"] == "https://portal.example.com/detections/detection/det-0"
    assert alert["indicators"] == [{"type": "ip", "value": "203.0.113.0"}]


def test_description_is_inline_styled_html_built_in_the_connector(http):
    out = _run(http, _detections(1), _rules(), page_size=10)
    alert = out["alerts"][0]
    html = alert["description"]
    assert "Cobalt Strike Beacon" in html and "198.51.100.1" in html and "203.0.113.0" in html
    assert "C2 beacon traffic" in html and "T1071" in html
    # House rule: everything inline, nothing external.
    for banned in ("<style", "<script", "<link", "<img", "@import", "src="):
        assert banned not in html
    # The plain-text form stays available for anything that cannot render HTML.
    text = alert["description_text"]
    assert text.startswith("FortiNDR Cloud detection: Cobalt Strike Beacon")
    assert "MITRE ATT&CK: T1071, T1573" in text


def test_description_html_escapes_source_values(http):
    dets = _detections(1)
    dets[0]["indicators"] = [{"field": "http:host", "values": ["<script>alert(1)</script>"]}]
    out = _run(http, dets, _rules(), page_size=10)
    assert "<script>" not in out["alerts"][0]["description"]
    assert "&lt;script&gt;" in out["alerts"][0]["description"]


def test_description_limits_indicator_list(http):
    dets = _detections(1)
    dets[0]["indicators"] = [{"field": "ip", "values": ["203.0.113.%d" % (i % 250) for i in range(30)]}]
    out = _run(http, dets, _rules(), page_size=10)
    assert "(+10 more)" in out["alerts"][0]["description_text"]
    assert "+5 more in FortiNDR Cloud" in out["alerts"][0]["description"]


def test_mapped_alert_fields_are_classified_in_the_connector(http):
    dets = _detections(1)
    dets[0]["indicators"] = [
        {"field": "dst.ip", "values": ["203.0.113.9"]},
        {"field": "http:host", "values": ["evil.example.com"]},
        {"field": "http:uri.uri", "values": ["/a/b"]},
    ]
    alert = _run(http, dets, _rules(), page_size=10)["alerts"][0]
    assert alert["destination_ip"] == "203.0.113.9"
    assert alert["destination_domain"] == "evil.example.com"
    assert alert["url"] == "http://evil.example.com/a/b"
    assert "203.0.113.9" in alert["ip_addresses"] and alert["device_ip"] in alert["ip_addresses"]
    assert isinstance(alert["first_seen_epoch"], int) or alert["first_seen_epoch"] is None
    assert alert["alert_type"]


def test_empty_window_returns_no_alerts(http):
    out = _run(http, [], _rules(), page_size=10)
    assert out == {"alerts": [], "count": 0}


def test_replays_live_capture_shape(http):
    """The captured get_detection_alerts fixture (a live pull) runs through the same code."""
    from conftest import fixture_json
    fx = fixture_json("get_detections")
    dets = fx["response"]["detections"]
    rules = [{"uuid": d["rule_uuid"], "name": "Live rule", "severity": "high", "category": "c",
              "confidence": "high", "description": "d"} for d in dets]
    out = _run(http, dets, rules, page_size=1000)
    assert out["count"] == len(dets)
    for a in out["alerts"]:
        assert a["severity"] == "High"
        assert a["alert_status"] in ("Open", "Closed")
        assert a["alert_name"]
        json.dumps(a)  # JSON-serialisable for the Create Record step


def test_triage_summary_fits_the_view_more_clip(http):
    """FortiSOC clips a description at about 400 characters of visible text. Everything needed to triage
    (title, pills, detection, indicators) must sit before that point, and the clip must land in prose."""
    dets = _detections(1)
    dets[0]["indicators"] = [
        {"field": "dst.ip", "values": ["203.0.113.9"]},
        {"field": "http:host", "values": ["203.0.113.9"]},
        {"field": "http:uri.uri", "values": ["/files/l/default"]},
        {"field": "http:user_agent", "values": ["Wget/1.19.1 (linux-gnu)"]},
    ]
    rules = _rules()
    for rule in rules.get("rules", rules) if isinstance(rules, dict) else rules:
        rule["description"] = "This logic is intended to detect malicious executable binaries. " * 6
    alert = _run(http, dets, rules, page_size=10)["alerts"][0]
    from importlib import util
    spec = util.spec_from_file_location("ndr.alert_html", str(__import__("conftest").PKG / "alert_html.py"))
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    text = mod.visible_text(alert["description"])
    clip = text[:mod.SUMMARY_TEXT_BUDGET]
    assert "Wget/1.19.1 (linux-gnu)" in clip, "last indicator must be inside the clip"
    assert "About this rule" in clip and clip.rstrip().split("About this rule")[-1].strip(), "clip lands in prose"
    for banned in ("column-count", "column-width"):
        assert banned not in alert["description"]
