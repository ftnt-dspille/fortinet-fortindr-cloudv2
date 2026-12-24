"""find_ai_service_hits: Shadow AI correlation, classified in code (no network: make_rest_call is faked)."""
import pytest

from conftest import CONFIG, OPS, FakeResponse, detections_answer

ConnectorError = OPS.ConnectorError
DOMAINS = list(OPS.AI_SERVICE_DOMAINS)


def _det(uuid, rule_name="Port Scan", category="Recon", indicators=(), status="active"):
    return {"uuid": uuid, "rule_name": rule_name, "rule_category": category, "status": status,
            "first_seen": "2026-12-01T10:00:00Z", "last_seen": "2026-12-01T10:05:00Z",
            "indicators": [{"field": "dns:query.domain", "values": list(indicators)}] if indicators else []}


class FakeNDR:
    def __init__(self, detections, log):
        self._detections = detections
        self._log = log

    def make_rest_call(self, endpoint, params=None, **_kw):
        self._log.append((endpoint, dict(params or {})))
        return detections_answer(self._detections)


def _run(monkeypatch, params, detections=()):
    log = []
    monkeypatch.setattr(OPS, "FortiNDR", lambda config: FakeNDR(list(detections), log))
    result = OPS.find_ai_service_hits(CONFIG, dict(params))
    return result, log


# --- classify_ai_hits (pure) -------------------------------------------------

def test_rule_name_naming_an_ai_service_is_a_hit():
    out = OPS.classify_ai_hits([_det("d1", rule_name="Generative AI Data Exposure")], DOMAINS)
    assert out["hit_count"] == 1
    assert out["hits"][0]["matched_on"] == "rule"
    assert out["hits"][0]["matched_value"] == "generative ai"
    assert out["domains_seen"] == []


def test_rule_category_is_checked_too():
    out = OPS.classify_ai_hits([_det("d1", rule_name="Odd Upload", category="LLM Misuse")], DOMAINS)
    assert out["hit_count"] == 1
    assert out["hits"][0]["matched_value"] == "llm"


def test_indicator_on_an_ai_domain_is_a_hit():
    out = OPS.classify_ai_hits([_det("d1", indicators=["chatgpt.com"])], DOMAINS)
    assert out["hit_count"] == 1
    assert out["hits"][0]["matched_on"] == "indicator"
    assert out["hits"][0]["matched_value"] == "chatgpt.com"
    assert out["domains_seen"] == ["chatgpt.com"]


def test_subdomain_of_an_ai_domain_is_a_hit_and_trailing_dot_ignored():
    out = OPS.classify_ai_hits([_det("d1", indicators=["api.openai.com."])], DOMAINS)
    assert out["hits"][0]["matched_value"] == "openai.com"


def test_lookalike_domain_is_not_a_hit():
    out = OPS.classify_ai_hits([_det("d1", indicators=["notchatgpt.com", "chatgpt.com.evil.net"])], DOMAINS)
    assert out["hit_count"] == 0


def test_rule_match_wins_over_indicator_and_detection_counts_once():
    out = OPS.classify_ai_hits(
        [_det("d1", rule_name="ChatGPT Upload", indicators=["chatgpt.com", "openai.com"])], DOMAINS)
    assert out["hit_count"] == 1
    assert out["hits"][0]["matched_on"] == "rule"
    assert out["domains_seen"] == []


def test_unrelated_detection_is_not_a_hit():
    assert OPS.classify_ai_hits([_det("d1", indicators=["example.org"])], DOMAINS)["hit_count"] == 0


def test_hits_are_capped_at_fifty_and_flagged_truncated():
    dets = [_det("d%d" % i, rule_name="ChatGPT Upload") for i in range(60)]
    out = OPS.classify_ai_hits(dets, DOMAINS)
    assert out["hit_count"] == 60
    assert len(out["hits"]) == 50
    assert out["truncated"] is True


def test_empty_input_is_zero_hits():
    out = OPS.classify_ai_hits([], DOMAINS)
    assert out == {"hit_count": 0, "hits": [], "truncated": False, "domains_seen": [],
                   "username": "", "hostname": ""}


# --- find_ai_service_hits (the operation) ------------------------------------

def test_missing_device_ip_is_a_connector_error(monkeypatch):
    with pytest.raises(ConnectorError):
        _run(monkeypatch, {"device_ip": "  "})


def test_queries_detections_for_the_device_with_rules_and_indicators(monkeypatch):
    _, log = _run(monkeypatch, {"device_ip": "198.51.100.3", "created_start_date": "2026-12-01T00:00:00Z"})
    endpoint, params = log[0]
    assert endpoint.endswith("detections")
    assert params["device_ip"] == "198.51.100.3"
    assert params["include"] == ["rules", "indicators"]
    assert params["created_start_date"] == "2026-12-01T00:00:00Z"
    assert params["account_uuid"] == CONFIG["account_uuid"]
    assert "created_end_date" not in params  # blank values are dropped


def test_result_carries_device_source_and_scan_count(monkeypatch):
    dets = [_det("d1", rule_name="ChatGPT Upload"), _det("d2")]
    out, _ = _run(monkeypatch, {"device_ip": "198.51.100.3"}, dets)
    assert out["device_ip"] == "198.51.100.3"
    assert out["source"] == "live"
    assert out["scanned"] == 2
    assert out["hit_count"] == 1
    assert out["page_full"] is False


def test_the_rule_behind_a_detection_is_looked_up_by_its_uuid(http):
    http.route("GET", "/v1/detections", FakeResponse(200, detections_answer([_det("d1", rule_name="ChatGPT Upload", category="Exfil")])))
    out = OPS.find_ai_service_hits(dict(CONFIG), {"device_ip": "198.51.100.3"})
    assert [(h["rule_name"], h["rule_category"], h["matched_on"]) for h in out["hits"]] == [("ChatGPT Upload", "Exfil", "rule")]


def test_an_answer_without_rules_still_finds_indicators(http):
    det = {"uuid": "d1", "rule_uuid": "r1", "indicators": [{"field": "http:host.domain", "values": ["example.org", "chatgpt.com"]}]}
    http.route("GET", "/v1/detections", FakeResponse(200, {"detections": [det], "rules": None}))
    out = OPS.find_ai_service_hits(dict(CONFIG), {"device_ip": "198.51.100.3"})
    assert out["domains_seen"] == ["chatgpt.com"]


def test_page_full_flag_when_the_query_limit_is_reached(monkeypatch):
    dets = [_det("d%d" % i) for i in range(1000)]
    out, _ = _run(monkeypatch, {"device_ip": "198.51.100.3"}, dets)
    assert out["page_full"] is True
    assert out["hit_count"] == 0


def test_custom_ai_domains_replace_the_built_in_list(monkeypatch):
    dets = [_det("d1", indicators=["chatgpt.com"]), _det("d2", indicators=["example-ai.test"])]
    out, _ = _run(monkeypatch, {"device_ip": "198.51.100.3", "ai_domains": "Example-AI.test"}, dets)
    assert out["domains_seen"] == ["example-ai.test"]
    assert out["hit_count"] == 1


def test_username_and_hostname_come_from_the_first_hit_that_has_them():
    first = dict(_det("d1", rule_name="ChatGPT Upload"), username="", hostname="")
    second = dict(_det("d2", rule_name="Generative AI Upload"), username="jdoe", hostname="host-1")
    out = OPS.classify_ai_hits([first, second], DOMAINS)
    assert out["username"] == "jdoe"
    assert out["hostname"] == "host-1"
    assert out["hits"][1]["username"] == "jdoe"
