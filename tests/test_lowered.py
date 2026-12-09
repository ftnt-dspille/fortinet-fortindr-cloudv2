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
