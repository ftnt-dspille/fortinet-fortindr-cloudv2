"""Shared test plumbing: load operations.py off-box and replay HTTP without network.

The FortiSOAR runtime (connectors.core, django) is stubbed so operations.py imports
anywhere. HTTP goes through requests.request, which the `http` fixture replaces with a
recorder that answers from a canned route table.
"""
import importlib.util
import json
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKG = ROOT / "fortinet-fortindr-cloudv2"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


def _load_operations():
    core = types.ModuleType("connectors.core.connector")
    core.get_logger = lambda *_a, **_k: types.SimpleNamespace(
        debug=lambda *a, **k: None, info=lambda *a, **k: None,
        error=lambda *a, **k: None, exception=lambda *a, **k: None)
    core.ConnectorError = type("ConnectorError", (Exception,), {})
    core.Connector = type("Connector", (), {})
    for name in ("connectors", "connectors.core", "django"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["connectors.core.connector"] = core
    conf = types.ModuleType("django.conf")
    conf.settings = types.SimpleNamespace(TMP_FILE_ROOT="/tmp")
    sys.modules["django.conf"] = conf
    pkg = types.ModuleType("ndr")
    pkg.__path__ = [str(PKG)]
    sys.modules["ndr"] = pkg
    spec = importlib.util.spec_from_file_location("ndr.operations", PKG / "operations.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ndr.operations"] = mod
    spec.loader.exec_module(mod)
    return mod


OPS = _load_operations()
OPS.upload_file_to_cyops = lambda **kw: {"@type": "Attachment", "name": kw["name"], "file": {"filename": kw["filename"]}}
INFO = json.loads((PKG / "info.json").read_text(encoding="utf-8"))
CONNECTOR_OPS = {o["operation"]: o for o in INFO["operations"]}
CONFIG = {
    "cloud_region": "US Region",
    "api_key": "test-api-key",
    "account_uuid": "00000000-0000-4000-8000-000000000001",
    "verify_ssl": True,
    "portal_url": "https://portal.example.com/",
}
EU_CONFIG = dict(CONFIG, cloud_region="EU Region")


class FakeResponse:
    def __init__(self, status=200, body=None, content=None, headers=None):
        self.status_code = status
        self._body = body
        self.content = content if content is not None else json.dumps(body).encode()
        self.headers = headers or {"Content-Type": "application/json"}

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        if self._body is None:
            raise ValueError("no json body")
        return self._body


class Http:
    """Records every requests.request call and answers from a route table.

    routes: list of (method, path_suffix, FakeResponse | callable(method, url, kwargs) -> FakeResponse).
    The first route whose method matches and whose path suffix matches the URL path wins.
    Unmatched calls answer 200 with {} so tests stay focused on the request shape.
    """

    def __init__(self):
        self.calls = []
        self.routes = []

    def route(self, method, suffix, response):
        self.routes.append((method, suffix, response))

    def __call__(self, method, url, **kwargs):
        call = {"method": method.upper(), "url": url, "params": kwargs.get("params"),
                "data": kwargs.get("data"), "headers": kwargs.get("headers", {})}
        self.calls.append(call)
        for m, suffix, resp in self.routes:
            if (m is None or m == call["method"]) and url.split("?")[0].endswith(suffix):
                return resp(call["method"], url, kwargs) if callable(resp) else resp
        return FakeResponse(200, {})

    @property
    def last(self):
        return self.calls[-1]


def detections_answer(detections):
    """The API's answer for detections written flat: a detection only has its rule's uuid, the rules come beside them."""
    out = {"total_count": len(detections), "detections": [], "rules": []}
    for det in detections:
        rule = {"uuid": "rule-of-" + det["uuid"], "name": det.get("rule_name"), "category": det.get("rule_category")}
        out["rules"].append(rule)
        out["detections"].append({**{k: v for k, v in det.items() if k not in ("rule_name", "rule_category")}, "rule_uuid": rule["uuid"]})
    return out


@pytest.fixture
def http(monkeypatch):
    rec = Http()
    import requests
    monkeypatch.setattr(requests, "request", rec)
    return rec


@pytest.fixture
def ops():
    return OPS


@pytest.fixture
def config():
    return dict(CONFIG)


def fixture_json(name):
    return json.loads((FIXTURES / "live" / (name + ".json")).read_text(encoding="utf-8"))
