"""The connector entry point: dispatch, error wrapping and the health hook."""
import importlib
import sys
import types

import pytest

from conftest import CONFIG, OPS, PKG


@pytest.fixture
def connector_module():
    """Load connector.py against this suite's operations module, with its own runtime stub.

    Other test modules replace the shared stubs at import time, so this fixture installs
    the names connector.py needs right before loading it.
    """
    core = types.ModuleType("connectors.core.connector")
    core.Connector = type("Connector", (), {})
    core.get_logger = lambda *_a, **_k: types.SimpleNamespace(
        debug=lambda *a, **k: None, info=lambda *a, **k: None,
        error=lambda *a, **k: None, exception=lambda *a, **k: None)
    core.ConnectorError = type("ConnectorError", (Exception,), {})
    sys.modules["connectors.core.connector"] = core
    pkg = types.ModuleType("ndr_entry")
    pkg.__path__ = [str(PKG)]
    sys.modules["ndr_entry"] = pkg
    sys.modules["ndr_entry.operations"] = OPS
    sys.modules.pop("ndr_entry.connector", None)
    return importlib.import_module("ndr_entry.connector")


def test_execute_dispatches_to_the_named_operation(connector_module, monkeypatch):
    seen = {}

    def fake(config, params):
        seen["args"] = (config, params)
        return {"ok": True}

    monkeypatch.setitem(OPS.operations, "fake_op", fake)
    result = connector_module.FortiNDR().execute(CONFIG, "fake_op", {"x": 1})
    assert result == {"ok": True}
    assert seen["args"] == (CONFIG, {"x": 1})


def test_unknown_operation_is_a_clear_connector_error(connector_module):
    with pytest.raises(Exception) as info:
        connector_module.FortiNDR().execute(CONFIG, "no_such_op", {})
    assert "Unknown operation: no_such_op" in str(info.value)


def test_operation_failure_is_wrapped_as_a_connector_error(connector_module, monkeypatch):
    def boom(config, params):
        raise RuntimeError("upstream exploded")

    monkeypatch.setitem(OPS.operations, "boom_op", boom)
    with pytest.raises(Exception) as info:
        connector_module.FortiNDR().execute(CONFIG, "boom_op", {})
    assert "upstream exploded" in str(info.value)


def test_check_health_delegates_to_the_operations_health_check(connector_module, monkeypatch):
    called = {}
    monkeypatch.setattr(connector_module, "_check_health", lambda config: called.setdefault("config", config))
    connector_module.FortiNDR().check_health(CONFIG)
    assert called["config"] == CONFIG
