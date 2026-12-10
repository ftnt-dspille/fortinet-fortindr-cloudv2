"""Contract table: every operation's HTTP method and path, checked against a golden file.

Each operation is called once with dummy parameter values (typed by its info.json
declaration) and the single request it sends is recorded. The result must match
tests/fixtures/contract.json. Regenerate it deliberately with:

    python -c "import sys; sys.path.insert(0, 'tests'); import test_contract as t; t.write_golden()"
"""
import json
from urllib.parse import urlparse

import pytest

from conftest import CONFIG, CONNECTOR_OPS, FIXTURES, OPS, FakeResponse

GOLDEN = FIXTURES / "contract.json"

# Dummy values chosen so the request builders accept them (the real values never leave the test).
_DUMMY_BY_NAME = {"max_results": "5", "page_size": "5", "page_num": "1", "limit": "5"}


def _dummy_params(op_name):
    params = {}
    for p in CONNECTOR_OPS[op_name].get("parameters", []):
        name, kind = p["name"], p.get("type")
        if name in _DUMMY_BY_NAME:
            value = _DUMMY_BY_NAME[name]
        elif name == "additional_fields" or kind in ("json", "object"):
            value = {}
        elif kind in ("number", "integer"):
            value = 1
        elif kind == "boolean":
            value = False
        elif kind == "multiselect":
            value = ["x"]
        else:
            value = "x"
        params[name] = value
    return params


def _recording_http(monkeypatch):
    import requests
    calls = []

    def fake(method, url, **kwargs):
        calls.append((method.upper(), url))
        return FakeResponse(200, {})

    monkeypatch.setattr(requests, "request", fake)
    return calls


def build_table(monkeypatch):
    table = {}
    calls = _recording_http(monkeypatch)
    for name, fn in OPS.operations.items():
        calls.clear()
        fn(dict(CONFIG), _dummy_params(name))
        assert len(calls) == 1, f"{name} sent {len(calls)} requests, expected 1"
        method, url = calls[0]
        parsed = urlparse(url)
        table[name] = {"method": method, "path": parsed.path}
    return table


def write_golden():
    """Regenerate the golden file (run deliberately after an intended contract change)."""
    class _MP:
        def setattr(self, obj, attr, value):
            setattr(obj, attr, value)
    import requests
    original = requests.request
    try:
        table = build_table(_MP())
    finally:
        requests.request = original
    GOLDEN.write_text(json.dumps(table, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return table


def test_every_operation_has_one_request_and_matches_golden(monkeypatch):
    table = build_table(monkeypatch)
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert set(table) == set(golden), "operation set changed; regenerate the contract table"
    assert table == golden


def test_contract_covers_every_declared_operation():
    assert set(OPS.operations) == set(CONNECTOR_OPS), "info.json and operations.py disagree"


# execute_an_api_call is the generic passthrough: its verb is chosen by the user, so it is not fixed here.
@pytest.mark.parametrize("name", sorted(set(CONNECTOR_OPS) - {"execute_an_api_call"}))
def test_method_is_one_of_the_rest_verbs(name, monkeypatch):
    table = build_table(monkeypatch)
    assert table[name]["method"] in {"GET", "POST", "PUT", "DELETE"}
