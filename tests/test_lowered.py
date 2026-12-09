import importlib.util, pathlib, sys, types

ROOT = pathlib.Path(__file__).resolve().parents[1] / "fortinet-fortindr-cloud"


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
