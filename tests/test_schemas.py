"""Output schemas, dropdown (picker) bindings and bare-id handling against info.json."""
import json

import pytest

from conftest import CONNECTOR_OPS, FIXTURES, INFO, OPS, fixture_json


def test_every_operation_declares_an_output_schema():
    missing = [name for name, op in CONNECTOR_OPS.items() if not op.get("output_schema")]
    assert not missing, f"operations without output_schema: {missing}"


def test_fixture_backed_schemas_cover_the_captured_top_level_keys():
    checked = 0
    for path in sorted((FIXTURES / "live").glob("*.json")):
        name = path.stem
        if name not in CONNECTOR_OPS:
            continue  # variant fixtures (for example *_listed, *_not_found)
        fx = json.loads(path.read_text(encoding="utf-8"))
        body = fx.get("response")
        if not isinstance(body, dict) or fx.get("error") or fx.get("status") not in (200, 201, None):
            continue
        schema = CONNECTOR_OPS[name]["output_schema"]
        missing = set(body) - set(schema)
        assert not missing, f"{name}: captured keys not in output_schema: {sorted(missing)}"
        checked += 1
    assert checked >= 15  # guards against the fixture folder silently emptying


PICKER_SOURCES = {
    "list_rule_options", "list_sensor_options", "list_investigation_options",
    "list_playbook_options", "list_subscription_options", "list_muted_device_options",
}


@pytest.mark.parametrize("name", sorted(PICKER_SOURCES))
def test_picker_source_is_a_hidden_operation_with_an_implementation(name):
    assert name in CONNECTOR_OPS
    assert CONNECTOR_OPS[name]["visible"] is False
    assert name in OPS.operations


def test_every_picker_binding_points_at_a_real_picker_source():
    bindings = [(op["operation"], p["name"], p["apiOperation"])
                for op in INFO["operations"] for p in op.get("parameters", []) if p.get("apiOperation")]
    assert bindings, "expected dropdown bindings"
    for op_name, param, source in bindings:
        assert source in PICKER_SOURCES, f"{op_name}.{param} -> {source}"


def test_picker_parameters_are_select_type():
    for op in INFO["operations"]:
        for p in op.get("parameters", []):
            if p.get("apiOperation"):
                assert p["type"] == "select", f"{op['operation']}.{p['name']}"


@pytest.mark.parametrize("raw,bare", [
    ("Rule one [11111111-2222-4333-8444-555555555555]", "11111111-2222-4333-8444-555555555555"),
    ("plain-id", "plain-id"),
    ("Name with [brackets] but no trailing id", "Name with [brackets] but no trailing id"),
])
def test_bare_id_strips_only_the_picker_suffix(raw, bare):
    assert OPS._bare_id(raw) == bare


def test_picker_labels_skip_items_without_ids():
    labels = OPS._picker_labels([{"uuid": "a", "name": "A"}, {"name": "no id"}], "uuid", "name")
    assert labels == ["A [a]"]


def test_picker_source_strips_the_picked_value_before_calling_the_operation(monkeypatch):
    seen = {}

    def fake_op(config, params):
        seen.update(params)
        return {"uuid": "abc"}

    wrapped = OPS._with_bare_ids(fake_op)
    wrapped({}, {"rule_uuid": "Rule one [abc]", "note": "keep [this]"})
    assert seen == {"rule_uuid": "abc", "note": "keep [this]"}
