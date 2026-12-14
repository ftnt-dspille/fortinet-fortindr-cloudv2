"""Tuning and response playbooks (use_cases/pb_tuning.yaml), walked by the shared interpreter.

Structure is checked for every playbook: a per-record start, a canvas comment on every step, the
default configuration only, operation and parameter names that exist in info.json, no ingestion
tags, and every path from Start ends in an End step that is preceded by a comment to the alert.
The interpreter (Run, from test_use_cases) then follows the branches that matter for each
playbook, with the FortiNDR HTTP calls answered by canned responses. The live proof is in
use_cases/tuning.md; these tests pin the wiring and the branch choices.
"""
import json
import pathlib

import jinja2
import pytest
import yaml

from conftest import CONFIG, CONNECTOR_OPS, FakeResponse
import test_use_cases as tuc
from test_use_cases import Run

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "use_cases" / "pb_tuning.yaml"
OWN_CONNECTOR = "fortinet-fortindr-cloudv2"
INGESTION_TAGS = {"dataingestion", "fetch", "ingest", "create"}
ACCT = CONFIG["account_uuid"]
RULE = "00000000-0000-4000-8000-0000000000aa"
RULE_RECORD = json.dumps({"rule_uuid": RULE})
ALERT = {"sourceIp": "192.0.2.10", "destinationIp": "", "ruleName": "Beacon", "sourceId": "d-1",
         "sourcedata": RULE_RECORD, "@id": "/api/3/alerts/a-1"}

# Jinja's default attribute lookup returns dict methods (a.annotation.values is dict.values); the
# playbooks use subscripts for that key. The record's sourcedata is a JSON string: parse it with
# the filter the platform provides.
tuc._ENV.filters.setdefault("from_json", json.loads)

DOC = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
PLAYBOOKS = {pb["name"]: pb for pb in DOC["playbooks"]}
NAMES = {
    "mute": "Tune: Mute Noisy Device for This Rule",
    "unmute": "Tune: Unmute Device for This Rule",
    "exclude": "Tune: Exclude a Scanner or Test Device",
    "unexclude": "Tune: Remove Excluded Device",
    "detection": "Tune: Mute or Unmute This Detection",
    "blacklist_add": "Respond: Add Alert IP to NDR IP Blacklist Tracking",
    "blacklist_remove": "Respond: Remove IP from NDR IP Blacklist",
    "annotate": "Annotate: Label Alert Entities in FortiNDR",
    "unannotate": "Annotate: Remove Annotation",
}


def _steps(name):
    return {s["name"]: s for s in PLAYBOOKS[name]["steps"]}


def _paths(name):
    """Every path from Start to an End, as lists of step names (decisions branch, nothing loops)."""
    steps = _steps(name)
    out = []

    def walk(step_name, trail):
        step = steps[step_name]
        trail = trail + [step_name]
        if step["type"] == "end":
            out.append(trail)
            return
        targets = []
        if step.get("next"):
            targets.append(step["next"])
        targets += [c["next"] for c in step.get("conditions", [])]
        if step.get("default"):
            targets.append(step["default"])
        for t in targets:
            walk(t, trail)

    walk("Start", [])
    return out


# ----- structure ----------------------------------------------------------------------

def test_source_declares_nine_playbooks_in_the_tuning_collection():
    assert DOC["collection"] == (
        "Sample - Fortinet FortiNDR Cloud v2 Use Cases - Tuning and Response - 1.2.15")
    assert set(DOC["tags"]) == {"fortinet-fortindr-cloudv2", "usecase"}
    assert set(PLAYBOOKS) == set(NAMES.values())
    assert len(PLAYBOOKS) == 9


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_start_is_a_per_record_alert_action_with_a_button_label(name):
    start = _steps(name)["Start"]
    assert start["type"] == "start" and start["module"] == "alerts"
    assert start["run_mode"] == "per_record"
    assert start["button_label"] == name
    assert set(PLAYBOOKS[name]["parameters"]) == {i["name"] for i in start["inputs"]}


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_every_step_has_a_canvas_comment(name):
    for s in PLAYBOOKS[name]["steps"]:
        assert s.get("comment"), f"{name}: step {s['name']} has no comment"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_graph_is_well_formed_and_every_step_is_reachable(name):
    steps = _steps(name)
    reached = {p for path in _paths(name) for p in path}
    for s in steps.values():
        targets = [s.get("next")] + [c["next"] for c in s.get("conditions", [])] + [s.get("default")]
        for t in targets:
            if t is not None:
                assert t in steps, f"{name}: {s['name']} -> {t} is not a step"
    assert set(steps) <= reached | {"Start"}, f"{name}: unreachable {set(steps) - reached}"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_every_branch_ends_in_a_comment_on_the_alert(name):
    """Each path reaches End, and the step before End writes the outcome to the alert."""
    steps = _steps(name)
    for path in _paths(name):
        assert path[-1] == "End"
        before_end = steps[path[-2]]
        assert before_end.get("message"), f"{name}: path {path} ends without a record comment"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_connector_steps_use_the_default_configuration_and_declared_names(name):
    for s in PLAYBOOKS[name]["steps"]:
        if s.get("type") != "connector":
            continue
        assert s["connector"] == OWN_CONNECTOR, f"{name}: {s['name']} calls another connector"
        assert s.get("config") == "", f"{name}: {s['name']} names a configuration"
        op = CONNECTOR_OPS.get(s["operation"])
        assert op is not None, f"{name}: unknown operation {s['operation']}"
        declared = {p["name"] for p in op["parameters"]}
        for key in (s.get("params") or {}):
            if key == "additional_fields":
                continue
            assert key in declared, f"{name}: {s['operation']} has no parameter {key}"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_ignore_errors_only_on_steps_whose_failure_is_reported(name):
    """A write or lookup that fails must still reach a comment: each ignore_errors step is followed
    by a step that reads the outcome back or a summary."""
    steps = _steps(name)
    for s in steps.values():
        if s.get("ignore_errors"):
            assert s["next"] in steps and steps[s["next"]]["type"] in ("connector", "set_variable")


def test_no_ingestion_tags_and_no_lab_values_in_the_source():
    text = SOURCE.read_text(encoding="utf-8")
    assert not (set(DOC["tags"]) & INGESTION_TAGS)
    for banned in ("10.99.", "10.100.", "dc9ab97f", "192.168.0.", "207.148.", "gdm14"):
        assert banned not in text, f"lab value {banned!r} leaked into a tracked source"


# ----- interpreter: mute / unmute a device for a rule ---------------------------------

def _rule_routes(http, muted=None):
    http.route("GET", "/rules", FakeResponse(200, {"rules": [
        {"name": "Beacon", "uuid": RULE}], "result_count": 1}))
    http.route("POST", "/muted_devices", FakeResponse(200, {"muted_device": {"cidr": "192.0.2.50/32"}}))
    http.route("GET", "/muted_devices", FakeResponse(200, {
        "muted_devices": muted or [], "result_count": len(muted or []), "total_count": len(muted or [])}))
    http.route("DELETE", "/muted_devices/m-1", FakeResponse(200, {}))


def test_mute_creates_the_entry_on_the_record_rule_and_confirms_it(http):
    _rule_routes(http, muted=[{"cidr": "192.0.2.50/32", "uuid": "m-1"}])
    run = Run(PLAYBOOKS[NAMES["mute"]], ALERT,
              params={"account_uuid": ACCT, "cidr": "192.0.2.50", "note": "soar test"}).go()
    assert run.path == ["Start", "Set Context", "Have Target", "Create Muted Device", "Confirm Muted",
                        "Summarize Mute", "End"]
    created = [c for c in run.calls if c[1] == "create_rule_muted_device"][0][2]
    assert created["rule_uuid"] == RULE
    assert created["cidr"] == "192.0.2.50/32"  # a CIDR typed without a prefix gets /32
    assert created["additional_fields"] == {"description": "soar test"}
    assert "confirmed" in run.comments[-1].lower() and "NOT" not in run.comments[-1]


def test_mute_without_a_rule_uuid_looks_the_rule_up_by_exact_name(http):
    _rule_routes(http, muted=[{"cidr": "192.0.2.50/32", "uuid": "m-1"}])
    alert = dict(ALERT, sourcedata="{}")
    run = Run(PLAYBOOKS[NAMES["mute"]], alert, params={"account_uuid": ACCT, "cidr": "192.0.2.50"}).go()
    assert run.path[:4] == ["Start", "Set Context", "Have Target", "Find Rule"]
    assert run.path[-4:] == ["Create Muted Device", "Confirm Muted", "Summarize Mute", "End"]
    assert [c[2]["rule_uuid"] for c in run.calls if c[1] == "create_rule_muted_device"] == [RULE]


def test_mute_reports_when_no_rule_matches(http):
    _rule_routes(http)
    http.routes[0] = ("GET", "/rules", FakeResponse(200, {"rules": [], "result_count": 0}))
    alert = dict(ALERT, sourcedata="{}")
    run = Run(PLAYBOOKS[NAMES["mute"]], alert, params={"account_uuid": ACCT, "cidr": "192.0.2.50"}).go()
    assert run.path[-2:] == ["Report No Rule", "End"]
    assert [c for c in http.calls if c["method"] == "POST"] == []


def test_mute_without_an_account_writes_nothing(http):
    _rule_routes(http)
    run = Run(PLAYBOOKS[NAMES["mute"]], ALERT, params={"cidr": "192.0.2.50"}).go()
    assert run.path[-2:] == ["Report Missing Input", "End"]
    assert http.calls == []


def test_unmute_deletes_only_the_matching_entry_and_confirms(http):
    _rule_routes(http)
    # First read lists both entries; the read after the delete lists only the other one.
    reads = iter([[{"cidr": "192.0.2.50/32", "uuid": "m-1"}, {"cidr": "192.0.2.77/32", "uuid": "m-2"}],
                  [{"cidr": "192.0.2.77/32", "uuid": "m-2"}]])
    http.routes.insert(0, ("GET", "/muted_devices", lambda m, u, k: FakeResponse(
        200, {"muted_devices": next(reads), "result_count": 1, "total_count": 1})))
    run = Run(PLAYBOOKS[NAMES["unmute"]], ALERT, params={"cidr": "192.0.2.50"}).go()
    assert run.path[-4:] == ["Delete Muted Device", "Confirm Unmuted", "Summarize Unmute", "End"]
    deleted = [c for c in run.calls if c[1] == "delete_rule_muted_device"][0][2]
    assert deleted == {"rule_uuid": RULE, "rule_muted_device_uuid": "m-1"}


def test_unmute_reports_a_cidr_that_is_not_muted_and_deletes_nothing(http):
    _rule_routes(http, muted=[{"cidr": "192.0.2.77/32", "uuid": "m-2"}])
    run = Run(PLAYBOOKS[NAMES["unmute"]], ALERT, params={"cidr": "192.0.2.50"}).go()
    assert run.path[-2:] == ["Report Not Muted", "End"]
    assert not [c for c in run.calls if c[1] == "delete_rule_muted_device"]


# ----- interpreter: exclude / remove excluded -----------------------------------------

def test_exclude_creates_the_entry_and_confirms_it(http):
    http.route("POST", "/excluded_devices", FakeResponse(200, {"excluded_device": {"cidr": "192.0.2.50/32"}}))
    http.route("GET", "/excluded_devices", FakeResponse(200, {
        "excluded_devices": [{"cidr": "192.0.2.50/32", "uuid": "x-1"}], "result_count": 1, "total_count": 1}))
    run = Run(PLAYBOOKS[NAMES["exclude"]], ALERT,
              params={"account_uuid": ACCT, "cidr": "192.0.2.50", "description": "scanner"}).go()
    assert run.path == ["Start", "Set Context", "Have Target", "Create Excluded Device", "Confirm Excluded",
                        "Summarize Exclude", "End"]
    created = [c for c in run.calls if c[1] == "create_excluded_device"][0][2]
    assert created == {"account_uuid": ACCT, "cidr": "192.0.2.50/32", "description": "scanner"}


def test_remove_excluded_deletes_the_matching_entry_only(http):
    http.route("GET", "/excluded_devices", FakeResponse(200, {
        "excluded_devices": [{"cidr": "192.0.2.50/32", "uuid": "x-1"}], "result_count": 1, "total_count": 1}))
    http.route("DELETE", "/excluded_devices/x-1", FakeResponse(200, {}))
    run = Run(PLAYBOOKS[NAMES["unexclude"]], ALERT, params={"account_uuid": ACCT, "cidr": "192.0.2.50"}).go()
    assert run.path[-4:] == ["Delete Excluded Device", "Confirm Removed", "Summarize Remove", "End"]
    assert [c for c in run.calls if c[1] == "delete_excluded_device"][0][2] == {"excluded_device_uuid": "x-1"}


def test_remove_excluded_reports_a_cidr_that_is_not_excluded(http):
    http.route("GET", "/excluded_devices", FakeResponse(200, {"excluded_devices": [], "result_count": 0}))
    run = Run(PLAYBOOKS[NAMES["unexclude"]], ALERT, params={"account_uuid": ACCT, "cidr": "192.0.2.50"}).go()
    assert run.path[-2:] == ["Report Not Excluded", "End"]


# ----- interpreter: detection mute / unmute -------------------------------------------

def test_detection_mute_is_claimed_only_when_the_read_back_shows_it_muted(http):
    http.route("PUT", "/mute", FakeResponse(200, {"message": "ok"}))
    http.route("GET", "/detections", FakeResponse(200, {"detections": [
        {"uuid": "d-1", "muted": True}], "result_count": 1}))
    run = Run(PLAYBOOKS[NAMES["detection"]], ALERT, params={"action": "Mute", "mute_comment": "fp"}).go()
    assert run.path[-3:] == ["Confirm Mute Detection", "Summarize Mute Detection", "End"]
    assert "is muted in FortiNDR" in run.comments[-1]


def test_detection_mute_not_confirmed_when_fortindr_does_not_show_the_detection(http):
    """A mute call on an unknown detection answers 200 with a Not Found body; the playbook must not
    report it as muted."""
    http.route("PUT", "/mute", FakeResponse(200, {"message": "Not Found"}))
    http.route("GET", "/detections", FakeResponse(200, {"detections": [], "result_count": 0}))
    run = Run(PLAYBOOKS[NAMES["detection"]], ALERT, params={"action": "Mute"}).go()
    assert "NOT confirmed" in run.comments[-1]
    assert "is muted in FortiNDR" not in run.comments[-1]


def test_detection_unmute_is_claimed_only_when_the_read_back_shows_it_unmuted(http):
    http.route("PUT", "/unmute", FakeResponse(200, {"message": "ok"}))
    http.route("GET", "/detections", FakeResponse(200, {"detections": [
        {"uuid": "d-1", "muted": False}], "result_count": 1}))
    run = Run(PLAYBOOKS[NAMES["detection"]], ALERT, params={"action": "Unmute"}).go()
    assert run.path[-3:] == ["Confirm Unmute Detection", "Summarize Unmute Detection", "End"]
    assert "un-muted in FortiNDR" in run.comments[-1]


def test_detection_without_a_uuid_changes_nothing(http):
    run = Run(PLAYBOOKS[NAMES["detection"]], dict(ALERT, sourceId=""), params={"action": "Mute"}).go()
    assert run.path[-2:] == ["Report No Detection", "End"]
    assert http.calls == []


# ----- interpreter: IP blacklist ------------------------------------------------------

def test_blacklist_add_uses_the_chosen_ip_and_confirms(http):
    http.route("POST", "/ip_blacklist", FakeResponse(200, {"message": "ok"}))
    http.route("GET", "/ip_blacklist/" + ACCT, FakeResponse(200, {"ip_blacklist": {
        "account_uuid": ACCT, "ip_blacklist_entries": [{"ip": "192.0.2.50", "description": None}]}}))
    run = Run(PLAYBOOKS[NAMES["blacklist_add"]], ALERT,
              params={"account_uuid": ACCT, "which_ip": "Custom IP", "custom_ip": "192.0.2.50"}).go()
    assert run.path == ["Start", "Set Context", "Have Target", "Add Blacklist Entry", "Confirm Blacklist",
                        "Summarize Blacklist", "End"]
    assert [c for c in run.calls if c[1] == "add_ip_blacklist"][0][2]["ip"] == "192.0.2.50"
    assert "is listed" in run.comments[-1]


def test_blacklist_add_for_an_alert_without_a_destination_ip_writes_nothing(http):
    run = Run(PLAYBOOKS[NAMES["blacklist_add"]], ALERT,
              params={"account_uuid": ACCT, "which_ip": "Alert destination IP"}).go()
    assert run.path[-2:] == ["Report Missing Input", "End"]
    assert http.calls == []


def test_blacklist_remove_reports_an_ip_that_is_not_listed(http):
    http.route("GET", "/ip_blacklist/" + ACCT, FakeResponse(200, {"ip_blacklist": {
        "account_uuid": ACCT, "ip_blacklist_entries": []}}))
    run = Run(PLAYBOOKS[NAMES["blacklist_remove"]], ALERT,
              params={"account_uuid": ACCT, "which_ip": "Custom IP", "custom_ip": "192.0.2.99"}).go()
    assert run.path[-2:] == ["Report Not Listed", "End"]
    assert not [c for c in run.calls if c[1] == "delete_ip_blacklist"]


def test_blacklist_remove_deletes_a_listed_ip(http):
    http.route("GET", "/ip_blacklist/" + ACCT, FakeResponse(200, {"ip_blacklist": {
        "account_uuid": ACCT, "ip_blacklist_entries": [{"ip": "192.0.2.50", "description": None}]}}))
    http.route("DELETE", "/ip_blacklist/" + ACCT + "/192.0.2.50", FakeResponse(200, {}))
    run = Run(PLAYBOOKS[NAMES["blacklist_remove"]], ALERT,
              params={"account_uuid": ACCT, "which_ip": "Custom IP", "custom_ip": "192.0.2.50"}).go()
    assert run.path[-4:] == ["Delete Blacklist Entry", "Confirm Removed", "Summarize Removed", "End"]


# ----- interpreter: annotations -------------------------------------------------------

def _annotation_routes(http, existing=None):
    http.route("GET", "/annotation/", FakeResponse(200, {
        "annotation_details": existing or [], "total": len(existing or [])}))
    http.route("POST", "/annotation/", FakeResponse(200, {"annotation_details": [
        {"annotation_uuid": "t-1", "annotation": {"name": "tag", "values": ["soar-test"]}}]}))
    http.route("POST", "/entity", FakeResponse(200, {"entities": []}))
    http.route("POST", "/annotation_by_entity", FakeResponse(200, {"entity_annotations": [
        {"entity": {"entity": "192.0.2.50", "entity_type": "ip"},
         "annotations": [{"annotation_uuid": "t-1", "annotation": {"name": "tag", "values": ["soar-test"]}}]}]}))


def test_annotate_creates_the_tag_when_none_exists_then_attaches_and_confirms(http):
    _annotation_routes(http, existing=[])
    run = Run(PLAYBOOKS[NAMES["annotate"]], ALERT,
              params={"account_uuid": ACCT, "label": "soar-test", "indicator": "192.0.2.50"}).go()
    assert run.path == ["Start", "Set Context", "Have Target", "Find Tag", "Pick Existing Tag",
                        "Have Existing Tag", "Create Tag", "Pick Created Tag", "Have Created Tag",
                        "Attach Entity", "Confirm Annotation", "Summarize Annotation", "End"]
    create = [c for c in run.calls if c[1] == "add_annotation"][0][2]
    assert create["annotations"][0]["name"] == "tag" and create["annotations"][0]["value"] == "soar-test"
    attach = [c for c in run.calls if c[1] == "add_or_replace_entities_to_annotation"][0][2]
    assert attach == {"annotation_uuid": "t-1", "entities": [{"entity": "192.0.2.50", "entity_type": "ip"}]}
    assert "labelled tag 'soar-test'" in run.comments[-1]


def test_annotate_reuses_an_existing_tag_for_another_entity(http):
    _annotation_routes(http, existing=[{"annotation_uuid": "t-9",
                                        "annotation": {"name": "tag", "values": ["soar-test"]}}])
    run = Run(PLAYBOOKS[NAMES["annotate"]], ALERT,
              params={"account_uuid": ACCT, "label": "soar-test", "indicator": "tuning.example.com"}).go()
    assert "Create Tag" not in run.path and "Attach Entity" in run.path
    attach = [c for c in run.calls if c[1] == "add_or_replace_entities_to_annotation"][0][2]
    assert attach["annotation_uuid"] == "t-9"
    assert attach["entities"] == [{"entity": "tuning.example.com", "entity_type": "domain"}]


def test_annotate_without_a_label_writes_nothing(http):
    _annotation_routes(http)
    run = Run(PLAYBOOKS[NAMES["annotate"]], ALERT, params={"account_uuid": ACCT, "label": ""}).go()
    assert run.path[-2:] == ["Report Missing Input", "End"]
    assert http.calls == []


def test_unannotate_deletes_the_tag_and_confirms(http):
    http.route("POST", "/annotation_by_entity", FakeResponse(200, {"entity_annotations": [
        {"entity": {"entity": "192.0.2.50", "entity_type": "ip"},
         "annotations": [{"annotation_uuid": "t-1", "annotation": {"name": "tag", "values": ["soar-test"]}}]}]}))
    http.route("DELETE", "/annotation/t-1", FakeResponse(200, {}))
    run = Run(PLAYBOOKS[NAMES["unannotate"]], ALERT,
              params={"account_uuid": ACCT, "label": "soar-test", "indicator": "192.0.2.50"}).go()
    assert run.path[-4:] == ["Delete Tag", "Confirm Removed", "Summarize Removed", "End"]
    assert [c for c in run.calls if c[1] == "delete_annotation"][0][2] == {"annotation_uuid": "t-1"}


def test_unannotate_reports_an_entity_without_the_tag(http):
    http.route("POST", "/annotation_by_entity", FakeResponse(200, {"entity_annotations": []}))
    run = Run(PLAYBOOKS[NAMES["unannotate"]], ALERT,
              params={"account_uuid": ACCT, "label": "soar-test", "indicator": "192.0.2.50"}).go()
    assert run.path[-2:] == ["Report No Tag", "End"]
    assert not [c for c in run.calls if c[1] == "delete_annotation"]
