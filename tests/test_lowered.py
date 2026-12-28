import importlib.util, pathlib, sys, types

ROOT = pathlib.Path(__file__).resolve().parents[1] / "fortinet-fortindr-cloudv2"


def _load():
    # Stub the FortiSOAR runtime so operations.py imports off-box.
    core = types.ModuleType("connectors.core.connector")
    core.get_logger = lambda *_a, **_k: types.SimpleNamespace(debug=print, info=print, error=print, exception=print)
    core.ConnectorError = type("ConnectorError", (Exception,), {})
    for name in ("connectors", "connectors.core", "django"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["connectors.core.connector"] = core
    conf = types.ModuleType("django.conf")
    conf.settings = types.SimpleNamespace()
    sys.modules["django.conf"] = conf
    pkg = types.ModuleType("ndr")
    pkg.__path__ = [str(ROOT)]
    sys.modules["ndr"] = pkg
    spec = importlib.util.spec_from_file_location("ndr.operations", ROOT / "operations.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ndr.operations"] = mod
    spec.loader.exec_module(mod)
    return mod


ops = _load()


def test_lowered_accepts_string_list_and_nested_list():
    assert ops._lowered("Active") == ["active"]
    assert ops._lowered(["Active", "Resolved"]) == ["active", "resolved"]
    assert ops._lowered([["Active", "Resolved"]]) == ["active", "resolved"]
    assert ops._lowered("Rules, Indicators") == ["rules", "indicators"]
    assert ops._lowered(None) == [] and ops._lowered([]) == []


def test_lowered_one_takes_list_from_ingestion_multiselect():
    assert ops._lowered_one(["High"]) == "high"
    assert ops._lowered_one("High") == "high"
    assert ops._lowered_one(["High", "Low"]) == ["high", "low"]
    assert ops._lowered_one(None) == "" and ops._lowered_one([]) == ""


def test_get_detection_rules_with_list_severity(monkeypatch):
    sent = {}
    monkeypatch.setattr(ops.FortiNDR, "__init__", lambda self, config: None)
    monkeypatch.setattr(ops.FortiNDR, "make_rest_call", lambda self, url, **kw: sent.update(kw) or {})
    ops.get_detection_rules({"cloud_region": "US Region"}, {"severity": ["High"], "confidence": ["Low"]})
    assert sent["params"]["severity"] == "high"
    assert sent["params"]["confidence"] == "low"


def _sample_pages():
    # Two rules in the window; detections reference different rules -> proves no rules[0] bug.
    rules = [
        {"uuid": "rule-A", "name": "Cobalt Strike Beacon", "category": "attack-tool",
         "severity": "High", "confidence": "High", "description": "C2 beacon",
         "primary_attack_id": "T1071", "secondary_attack_id": "T1573", "query_signature": "sig-A"},
        {"uuid": "rule-B", "name": "DNS Tunneling", "category": "exfil",
         "severity": "Moderate", "confidence": "Low", "description": "DNS tunnel",
         "primary_attack_id": "T1048", "secondary_attack_id": None, "query_signature": "sig-B"},
    ]
    dets = [
        {"uuid": "det-1", "rule_uuid": "rule-B", "status": "active", "device_ip": "192.0.2.5",
         "hostname": "host5", "username": "alice", "event_count": 3, "first_seen": "t0", "last_seen": "t1",
         "indicators": [{"field": "ip", "values": ["1.2.3.4", "5.6.7.8"]}, {"field": "domain", "values": ["evil.example"]}]},
        {"uuid": "det-2", "rule_uuid": "rule-A", "status": "active", "device_ip": "192.0.2.9",
         "hostname": "host9", "username": "bob", "event_count": 1,
         "indicators": [{"field": "", "values": [""]}]},
    ]
    return rules, dets


def test_get_detection_alerts_joins_each_detection_to_its_own_rule(monkeypatch):
    rules, dets = _sample_pages()
    monkeypatch.setattr(ops.FortiNDR, "__init__", lambda self, config: None)
    monkeypatch.setattr(ops.FortiNDR, "make_rest_call",
                        lambda self, url, **kw: {"rules": rules, "detections": dets})
    out = ops.get_detection_alerts({"cloud_region": "US Region", "account_uuid": "acct"},
                                   {"created_start_date": "t0", "created_end_date": "t2"})
    a = {x["uuid"]: x for x in out["alerts"]}
    assert out["count"] == 2
    # det-1 -> rule-B (NOT rules[0] which is rule-A)
    assert a["det-1"]["rule_name"] == "DNS Tunneling"
    assert a["det-1"]["rule_severity"] == "Moderate"
    assert a["det-1"]["mitre_attack_ids"] == ["T1048"]
    assert a["det-1"]["hostname"] == "host5" and a["det-1"]["username"] == "alice"
    # indicators flattened, empties dropped
    assert {"type": "ip", "value": "1.2.3.4"} in a["det-1"]["indicators"]
    assert len(a["det-1"]["indicators"]) == 3
    assert a["det-2"]["indicators"] == []
    # det-2 -> rule-A with both mitre ids
    assert a["det-2"]["rule_name"] == "Cobalt Strike Beacon"
    assert a["det-2"]["mitre_attack_ids"] == ["T1071", "T1573"]


def test_get_detection_alerts_portal_link(monkeypatch):
    rules, dets = _sample_pages()
    monkeypatch.setattr(ops.FortiNDR, "__init__", lambda self, config: None)
    monkeypatch.setattr(ops.FortiNDR, "make_rest_call",
                        lambda self, url, **kw: {"rules": rules, "detections": dets})
    out = ops.get_detection_alerts({"cloud_region": "US Region", "portal_url": "https://portal.example/"}, {})
    a = {x["uuid"]: x for x in out["alerts"]}
    assert a["det-1"]["detection_url"] == "https://portal.example/detections/detection/det-1"


def test_every_info_operation_is_registered():
    import json, pathlib
    info = json.load(open(pathlib.Path(__file__).resolve().parents[1] / "fortinet-fortindr-cloudv2" / "info.json"))
    declared = {o["operation"] for o in info["operations"]}
    registered = set(ops.operations)
    missing = declared - registered
    assert not missing, f"info.json ops with no function: {sorted(missing)}"


def _capture(monkeypatch):
    sent = {}
    monkeypatch.setattr(ops.FortiNDR, "__init__", lambda self, config: None)
    def fake(self, url, method="GET", data=None, params=None, safe=None):
        sent.update(url=url, method=method, data=data, params=params)
        return {"ok": True}
    monkeypatch.setattr(ops.FortiNDR, "make_rest_call", fake)
    return sent


def test_mute_detection_builds_path_and_body(monkeypatch):
    import json as _j
    sent = _capture(monkeypatch)
    ops.mute_detection({"cloud_region": "US Region"}, {"detection_uuid": "d1", "mute_comment": "noise"})
    assert sent["url"] == "https://detections.icebrg.io/v1/detections/d1/mute"
    assert sent["method"] == "PUT"
    assert _j.loads(sent["data"]) == {"mute_comment": "noise"}


def test_enable_rule_eu_region_no_body(monkeypatch):
    sent = _capture(monkeypatch)
    ops.enable_rule({"cloud_region": "EU"}, {"rule_uuid": "r9"})
    assert sent["url"] == "https://detections.eu.fortindr.forticloud.com/v1/rules/r9/enable"
    assert sent["method"] == "PUT" and sent["data"] is None


def test_create_investigation_query_merges_additional_fields(monkeypatch):
    import json as _j
    sent = _capture(monkeypatch)
    ops.create_investigation_query({"cloud_region": "US Region"},
        {"investigation_uuid": "i1", "query": "dst.ip = 8.8.8.8", "limit": 100,
         "additional_fields": {"include_filters": [{"field": "answers.ip", "values": ["1.0.0.0/8"]}]}})
    assert sent["url"] == "https://investigation.icebrg.io/v1/investigations/i1/queries"
    body = _j.loads(sent["data"])
    assert body["query"] == "dst.ip = 8.8.8.8" and body["limit"] == 100
    assert body["include_filters"][0]["field"] == "answers.ip"


def test_list_investigations_sends_query_not_body(monkeypatch):
    sent = _capture(monkeypatch)
    ops.list_investigations({"cloud_region": "US Region"}, {"account_uuid": "a1", "status": "open", "limit": 50})
    assert sent["method"] == "GET" and sent["data"] is None
    assert sent["params"] == {"account_uuid": "a1", "status": "open", "limit": 50}


def test_add_ip_blacklist_uses_v2_entity_host(monkeypatch):
    sent = _capture(monkeypatch)
    ops.add_ip_blacklist({"cloud_region": "US Region"}, {"account_uuid": "a1", "ip": "1.2.3.4"})
    assert sent["url"] == "https://entity.icebrg.io/v2/entity/tracking/ip_blacklist"
    assert sent["method"] == "POST"
