"""Evidence and triage use-case playbooks, walked by a small interpreter.

Source: use_cases/pb_evidence.yaml (compiled with the other use-case collections by use_cases/build.py).
Each playbook is run through every path it can take. The connector operations are answered by canned
responses shaped like the live outputs observed on the lab tenant (documentation-range IPs only), and the
platform utilities connector (cyops_utilities) by stubs. The interpreter follows the step graph from
Start to End, renders each step's Jinja the way FortiSOAR does for set_variable, decision, connector and
update_record steps, and records every comment the playbook posts.
"""
import pathlib

import jinja2
import pytest
import yaml

from conftest import CONNECTOR_OPS, INFO

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "use_cases" / "pb_evidence.yaml"
OWN_CONNECTOR = "fortinet-fortindr-cloudv2"
PLATFORM_CONNECTOR = "cyops_utilities"
# Platform utilities operations the playbooks call; parameter names as the box reports them.
PLATFORM_OPS = {
    "create_file_from_string": {"contents", "filename", "mimetype"},
    "upload_file_to_cyops": {"file_path", "filename", "create_attachment", "name", "description"},
}
INGESTION_TAGS = {"dataingestion", "fetch", "ingest", "create"}
_ENV = jinja2.Environment(undefined=jinja2.Undefined)

DOC = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
PLAYBOOKS = {pb["name"]: pb for pb in DOC["playbooks"]}
NAMES = {
    "events": "Evidence: Attach NDR Detection Events to Alert",
    "pcap": "Evidence: Find and Attach PCAP for Alert",
    "triage": "Triage: Detection Context Pack for Alert",
    "resolve": "Close the Loop: Resolve Detection in FortiNDR",
}
ALERT = {"@id": "/api/3/alerts/00000000-0000-4000-8000-000000000033",
         "sourceId": "00000000-0000-4000-8000-000000000040",
         "sourceIp": "192.0.2.10", "reportingDeviceName": "sensor-1",
         "ruleName": "Example rule", "name": "Example rule"}
DETECTION = ALERT["sourceId"]


def _render(value, ctx):
    if isinstance(value, str) and ("{{" in value or "{%" in value):
        return _ENV.from_string(value).render(**ctx)
    if isinstance(value, dict):
        return {k: _render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, ctx) for v in value]
    return value


def _comment_of(step):
    if step.get("post_comment"):
        return step["post_comment"]
    if isinstance(step.get("message"), dict):
        return step["message"].get("content")
    return None


class Run:
    """Walks one playbook from Start. stubs: {(connector, operation): callable(params) -> result}."""

    def __init__(self, name, record, params=None, stubs=None):
        self.pb = PLAYBOOKS[name]
        self.steps = {s["name"]: s for s in self.pb["steps"]}
        self.record = record
        self.params = params or {}
        self.stubs = stubs or {}
        self.vars = {}
        self.results = {}
        self.calls = []        # (connector, operation, rendered params)
        self.links = []        # rendered update_record link maps
        self.comments = []
        self.path = []

    def ctx(self):
        steps = {}
        for key, value in self.results.items():
            steps[key] = {"data": value}
            steps[key.replace(" ", "_")] = {"data": value}
        return {"vars": {"input": {"records": [self.record], "params": self.params},
                         "steps": steps, **self.vars}}

    def _call(self, connector, operation, params):
        self.calls.append((connector, operation, params))
        stub = self.stubs.get((connector, operation))
        assert stub is not None, f"no stub for {connector}.{operation}"
        return stub(params)

    def go(self):
        name = "Start"
        while True:
            step = self.steps[name]
            self.path.append(name)
            kind = step["type"]
            if kind == "start":
                nxt = step["next"]
            elif kind == "set_variable":
                for k, v in (step.get("vars") or {}).items():
                    self.vars[k] = _render(v, self.ctx())
                if _comment_of(step):
                    self.comments.append(_render(_comment_of(step), self.ctx()))
                nxt = step["next"]
            elif kind == "decision":
                nxt = step.get("default")
                for cond in step.get("conditions", []):
                    if str(_render(cond["when"], self.ctx())).strip() == "True":
                        nxt = cond["next"]
                        break
            elif kind == "connector":
                params = _render(step.get("params") or {}, self.ctx())
                try:
                    self.results[name] = self._call(step["connector"], step["operation"], params)
                except Exception:
                    if not step.get("ignore_errors"):
                        raise
                    self.results.pop(name, None)
                nxt = step["next"]
            elif kind == "update_record":
                link = _render(step.get("link") or {}, self.ctx())
                try:
                    self.results[name] = self._call("update_record", step["module"], {"record": step["record"], "link": link})
                    self.links.append(link)
                except Exception:
                    if not step.get("ignore_errors"):
                        raise
                    self.results.pop(name, None)
                nxt = step["next"]
            elif kind == "end":
                return self
            else:
                raise AssertionError(f"unknown step type {kind}")
            name = nxt

    def ran(self, step_name):
        return step_name in self.path

    @property
    def last_comment(self):
        return self.comments[-1] if self.comments else ""


# ----- stubs shaped like the live outputs ----------------------------------------------------

EVENTS = {"result_count": 3, "total_count": 3, "events": [
    {"rule_uuid": "rule-1", "event": {"event_type": "http", "timestamp": "2026-12-14T09:00:00.000Z"}},
    {"rule_uuid": "rule-1", "event": {"event_type": "dns", "timestamp": "2026-12-14T08:00:00.000Z"}},
    {"rule_uuid": "rule-1", "event": {"event_type": "http", "timestamp": "2026-12-14T10:00:00.000Z"}},
]}


def _file_ok(params):
    return {"filename": params["filename"], "content_length": len(params["contents"]),
            "content_type": "application/json"}


def _attach_ok(params):
    return {"@id": "/api/3/attachments/att-1", "uuid": "att-1", "name": params.get("name", "")}


def _ok(_params):
    return {"@id": ALERT["@id"]}


def _raise(_params):
    raise RuntimeError("connector error")


def _events_stubs(events=EVENTS):
    return {(OWN_CONNECTOR, "get_detection_events"): lambda p: events,
            (PLATFORM_CONNECTOR, "create_file_from_string"): _file_ok,
            (PLATFORM_CONNECTOR, "upload_file_to_cyops"): _attach_ok,
            ("update_record", "alerts"): _ok}


# ----- structure ---------------------------------------------------------------------------

def test_collection_is_a_usecase_collection_without_ingestion_tags():
    assert DOC["collection"] == "Sample - Fortinet FortiNDR Cloud v2 Use Cases - Evidence - 1.2.15"
    assert set(DOC["tags"]) == {"fortinet-fortindr-cloudv2", "usecase"}
    assert not (set(DOC["tags"]) & INGESTION_TAGS)


def test_four_playbooks_with_the_agreed_names():
    assert sorted(PLAYBOOKS) == sorted(NAMES.values())


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_graph_is_well_formed_and_every_step_reaches_end(name):
    steps = {s["name"]: s for s in PLAYBOOKS[name]["steps"]}
    assert steps["Start"]["type"] == "start"
    for s in steps.values():
        targets = [s.get("next")] + [c["next"] for c in s.get("conditions", [])] + [s.get("default")]
        for t in targets:
            if t is not None:
                assert t in steps, f"{name}: {s['name']} -> {t} is not a step"
    # every step reachable from Start
    seen, todo = set(), ["Start"]
    while todo:
        cur = todo.pop()
        if cur in seen:
            continue
        seen.add(cur)
        s = steps[cur]
        todo += [x for x in [s.get("next"), s.get("default")] + [c["next"] for c in s.get("conditions", [])] if x]
    assert seen == set(steps), f"{name}: unreachable steps {set(steps) - seen}"
    # every step can reach an end step (no dead branch)
    ends = {n for n, s in steps.items() if s["type"] == "end"}
    assert ends
    reaches = set(ends)
    changed = True
    while changed:
        changed = False
        for n, s in steps.items():
            outs = [s.get("next"), s.get("default")] + [c["next"] for c in s.get("conditions", [])]
            if n not in reaches and any(o in reaches for o in outs if o):
                reaches.add(n)
                changed = True
    assert reaches == set(steps), f"{name}: steps that never reach End {set(steps) - reaches}"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_every_step_has_a_canvas_comment(name):
    for s in PLAYBOOKS[name]["steps"]:
        assert s.get("comment"), f"{name}: step {s['name']} has no comment"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_connector_steps_use_the_default_configuration(name):
    for s in PLAYBOOKS[name]["steps"]:
        if s.get("type") == "connector":
            assert s.get("config") in ("", None), f"{name}: {s['name']} names a configuration"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_fortindr_steps_use_declared_operations_and_parameters(name):
    for s in PLAYBOOKS[name]["steps"]:
        if s.get("type") == "connector" and s["connector"] == OWN_CONNECTOR:
            op = CONNECTOR_OPS.get(s["operation"])
            assert op is not None, f"{name}: unknown operation {s['operation']}"
            declared = {p["name"] for p in op["parameters"]}
            for key in (s.get("params") or {}):
                assert key in declared, f"{name}: {s['operation']} has no parameter {key}"
        elif s.get("type") == "connector":
            assert s["connector"] == PLATFORM_CONNECTOR, f"{name}: unexpected connector {s['connector']}"
            assert s["operation"] in PLATFORM_OPS, f"{name}: unexpected platform op {s['operation']}"
            assert set(s.get("params") or {}) <= PLATFORM_OPS[s["operation"]], f"{name}: {s['name']} params"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_alert_updates_link_the_attachment_to_the_alert(name):
    for s in PLAYBOOKS[name]["steps"]:
        if s.get("type") == "update_record":
            assert s["module"] == "alerts"
            assert set(s["link"]) == {"attachments"}


def test_resolution_input_matches_what_fortindr_accepts():
    start = {s["name"]: s for s in PLAYBOOKS[NAMES["resolve"]]["steps"]}["Start"]
    picklist = next(i for i in start["inputs"] if i["name"] == "resolution")
    op = CONNECTOR_OPS["resolve_detection"]
    allowed = next(p for p in op["parameters"] if p["name"] == "resolution")
    assert picklist["kind"] == "select"
    assert set(picklist["options"]) == set(allowed.get("values") or allowed.get("options") or [])
    assert picklist["required"] is True


def test_resolve_playbook_declares_the_inputs_it_reads():
    pb = PLAYBOOKS[NAMES["resolve"]]
    assert set(pb["parameters"]) == {"resolution", "resolution_comment"}


def test_no_lab_or_account_details_in_the_source():
    text = SOURCE.read_text(encoding="utf-8")
    for needle in ("txph58", "forticloud.com", "10.99.", "192.168.", "account_uuid: "):
        assert needle not in text, f"source carries {needle!r}"
    assert "\u2013" not in text and "\u2014" not in text


def test_each_alert_playbook_starts_from_the_alerts_module():
    for key in ("events", "pcap", "triage", "resolve"):
        start = {s["name"]: s for s in PLAYBOOKS[NAMES[key]]["steps"]}["Start"]
        assert start["module"] == "alerts"
        assert start["run_mode"] == "per_record"


# ----- evidence: attach the detection events -------------------------------------------------

def test_events_attach_the_file_link_it_and_summarise_it():
    run = Run(NAMES["events"], ALERT, stubs=_events_stubs()).go()
    assert run.path == ["Start", "Set Context", "Have Detection", "Get Detection Events", "Have Events",
                        "Summarize Events", "Build Event File", "Have Event File", "Create Event Attachment",
                        "Have Attachment", "Link Event Attachment", "Have Link", "Comment Attached", "End"]
    assert run.links == [{"attachments": ["att-1"]}]
    contents = [c for c in run.calls if c[1] == "create_file_from_string"][0][2]["contents"]
    assert '"events"' in contents and "ndr-events-" not in contents
    text = run.last_comment
    assert "3 event(s) returned of 3 total" in text
    assert "First seen 2026-12-14T08:00:00.000Z, last seen 2026-12-14T10:00:00.000Z" in text
    assert "http (2), dns (1)" in text
    assert run.vars["top_types"] == "http (2), dns (1)"


def test_events_without_a_detection_uuid_attach_nothing():
    run = Run(NAMES["events"], dict(ALERT, sourceId=""), stubs=_events_stubs()).go()
    assert run.path[-2:] == ["Report No Detection", "End"]
    assert run.calls == []
    assert "no FortiNDR detection UUID" in run.last_comment


def test_events_with_no_events_attach_nothing():
    run = Run(NAMES["events"], ALERT, stubs=_events_stubs({"events": [], "total_count": 0})).go()
    assert run.path[-2:] == ["Report No Events", "End"]
    assert not any(c[1] == "upload_file_to_cyops" for c in run.calls)


def test_events_failed_lookup_is_reported_and_the_run_still_ends():
    stubs = _events_stubs()
    stubs[(OWN_CONNECTOR, "get_detection_events")] = _raise
    run = Run(NAMES["events"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Report No Events", "End"]


def test_events_file_that_is_not_written_stops_before_the_attachment():
    stubs = _events_stubs()
    stubs[(PLATFORM_CONNECTOR, "create_file_from_string")] = _raise
    run = Run(NAMES["events"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Report Attach Failed", "End"]
    assert not any(c[1] == "upload_file_to_cyops" for c in run.calls)


def test_events_attachment_without_a_record_is_reported():
    stubs = _events_stubs()
    stubs[(PLATFORM_CONNECTOR, "upload_file_to_cyops")] = lambda p: {}
    run = Run(NAMES["events"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Report Attach Failed", "End"]


def test_events_link_failure_says_the_file_is_not_linked():
    stubs = _events_stubs()
    stubs[("update_record", "alerts")] = _raise
    run = Run(NAMES["events"], ALERT, stubs=stubs).go()
    assert run.path[-3:] == ["Have Link", "Comment Not Linked", "End"]
    assert "could not be linked" in run.last_comment


# ----- evidence: PCAP ------------------------------------------------------------------------

WINDOW_ALERTS = {"alerts": [
    {"uuid": "other", "first_seen": "2026-12-01T00:00:00.000Z", "last_seen": "2026-12-01T00:10:00.000Z",
     "rule_uuid": "rule-1"},
    {"uuid": DETECTION, "first_seen": "2026-12-14T09:00:00.000Z", "last_seen": "2026-12-14T09:30:00.000Z",
     "rule_uuid": "rule-1"},
]}
COVERING_TASK = {"task_uuid": "t-1", "name": "Capture", "status": "active", "sensor_ids": ["sensor-1"],
                 "requested_start_time": "2026-12-14T08:00:00.000Z",
                 "requested_end_time": "2026-12-14T10:00:00.000Z", "has_files": False, "files": []}


def _pcap_stubs(tasks=(COVERING_TASK,), alerts=WINDOW_ALERTS, events=None, download=None):
    events = events if events is not None else {"events": [{"rule_uuid": "rule-1", "event": {}}]}
    stubs = {(OWN_CONNECTOR, "get_detection_events"): lambda p: events,
             (OWN_CONNECTOR, "get_detection_alerts"): lambda p: alerts,
             (OWN_CONNECTOR, "get_pcap_tasks"): lambda p: {"pcaptasks": list(tasks), "result_count": len(tasks)},
             ("update_record", "alerts"): _ok}
    if download is not None:
        stubs[(OWN_CONNECTOR, "download_pcap_task_file")] = download
    return stubs


def test_pcap_no_rule_means_no_window_and_no_capture_search():
    run = Run(NAMES["pcap"], ALERT, stubs=_pcap_stubs(events={"events": []})).go()
    assert run.path[-2:] == ["Report No Window", "End"]
    assert not any(c[1] == "get_pcap_tasks" for c in run.calls)


def test_pcap_detection_missing_from_its_rule_list_means_no_window():
    run = Run(NAMES["pcap"], ALERT, stubs=_pcap_stubs(alerts={"alerts": []})).go()
    assert run.path[-2:] == ["Report No Window", "End"]


def test_pcap_without_a_detection_uuid_stops():
    run = Run(NAMES["pcap"], dict(ALERT, sourceId=""), stubs=_pcap_stubs()).go()
    assert run.path[-2:] == ["Report No Detection", "End"]


def test_pcap_no_covering_task_says_which_sensor_and_window_to_capture():
    stale = dict(COVERING_TASK, requested_start_time="2026-11-01T00:00:00.000Z",
                 requested_end_time="2026-11-01T01:00:00.000Z")
    run = Run(NAMES["pcap"], ALERT, stubs=_pcap_stubs(tasks=[stale])).go()
    assert run.path[-2:] == ["Report No Capture", "End"]
    assert "sensor sensor-1" in run.last_comment
    assert "2026-12-14T09:00:00.000Z to 2026-12-14T09:30:00.000Z" in run.last_comment


def test_pcap_task_on_another_sensor_does_not_cover_the_alert():
    other = dict(COVERING_TASK, sensor_ids=["sensor-9"])
    run = Run(NAMES["pcap"], ALERT, stubs=_pcap_stubs(tasks=[other])).go()
    assert run.path[-2:] == ["Report No Capture", "End"]


def test_pcap_covering_task_without_files_is_reported_with_its_status():
    run = Run(NAMES["pcap"], ALERT, stubs=_pcap_stubs()).go()
    assert run.path[-3:] == ["Have Covering Capture", "Report Covering No Files", "End"]
    assert "no files yet" in run.last_comment and "status active" in run.last_comment


def test_pcap_covering_task_with_files_is_downloaded_linked_and_commented():
    task = dict(COVERING_TASK, has_files=True, files=[{"name": "t-1.pcap"}])

    def download(params):
        assert params == {"task_uuid": "t-1"}
        return {"@id": "/api/3/attachments/att-9", "uuid": "att-9", "name": "t-1.pcap"}

    stubs = _pcap_stubs(tasks=[task], download=download)
    run = Run(NAMES["pcap"], ALERT, stubs=stubs).go()
    assert run.path[-3:] == ["Have PCAP Link", "Comment PCAP Attached", "End"]
    assert run.links == [{"attachments": ["att-9"]}]
    assert "task t-1" in run.last_comment and "att-9" not in run.last_comment


def test_pcap_download_without_an_attachment_is_reported():
    task = dict(COVERING_TASK, has_files=True, files=[{"name": "t-1.pcap"}])
    stubs = _pcap_stubs(tasks=[task], download=lambda p: {"message": "file not found"})
    run = Run(NAMES["pcap"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Report Download Failed", "End"]
    assert not run.links


def test_pcap_download_that_is_not_linked_says_so():
    task = dict(COVERING_TASK, has_files=True, files=[{"name": "t-1.pcap"}])
    stubs = _pcap_stubs(tasks=[task], download=lambda p: {"uuid": "att-9"})
    stubs[("update_record", "alerts")] = _raise
    run = Run(NAMES["pcap"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Comment PCAP Not Linked", "End"]


# ----- triage: the context pack --------------------------------------------------------------

def _triage_stubs(device_counts=None, rule_devices=None, detection=None):
    device_counts = device_counts or {"device_counts": [
        {"count": 2, "timestamp": "2026-12-01T00:00:00.000Z"},
        {"count": 1, "timestamp": "2026-12-02T00:00:00.000Z"}], "result_count": 2}
    detection = detection or {"uuid": DETECTION, "status": "active", "first_seen": "2026-12-14T09:00:00.000Z",
                              "last_seen": "2026-12-14T09:30:00.000Z", "event_count": 4, "muted": False,
                              "rule_uuid": "rule-1", "rule_name": "Example rule"}

    def detections(params):
        if "device_ip" in params:
            return {"alerts": [detection]}
        return rule_devices if rule_devices is not None else {"alerts": [
            {"device_ip": "192.0.2.10"}, {"device_ip": "192.0.2.20"}, {"device_ip": "192.0.2.30"}]}

    return {
        (OWN_CONNECTOR, "get_detection_events"): lambda p: {"events": [{"rule_uuid": "rule-1", "event": {}}]},
        (OWN_CONNECTOR, "get_detection_alerts"): detections,
        (OWN_CONNECTOR, "get_detection_rule_details"): lambda p: {"rule": {
            "name": "Example rule", "category": "Attack:Installation", "severity": "high",
            "confidence": "moderate", "enabled": True, "description": "Detects the thing."}},
        (OWN_CONNECTOR, "get_rule_event_counts"): lambda p: {"event_counts": [], "result_count": 0},
        (OWN_CONNECTOR, "get_rule_device_counts"): lambda p: device_counts,
        (OWN_CONNECTOR, "get_entity_summary"): lambda p: {"summary": {
            "first_seen": "2024-02-01T11:04:25.279Z", "last_seen": "2026-12-14T10:40:51.528Z",
            "tags": [{"text": "SCANNER"}]}},
    }


def test_triage_writes_one_structured_comment_and_changes_nothing_else():
    run = Run(NAMES["triage"], ALERT, stubs=_triage_stubs()).go()
    assert run.path == ["Start", "Set Context", "Have Detection", "Get Detection Event", "Pick Rule",
                        "Have Rule", "Get Detection Record", "Pick Detection", "Get Rule Details",
                        "Get Rule Event Counts", "Get Rule Device Counts", "Get Rule Devices",
                        "Get Entity Summary", "Summarize Context", "Write Context Comment", "End"]
    assert run.links == []
    assert len(run.comments) == 1
    text = run.last_comment
    assert "Rule: Example rule | category Attack:Installation | severity high | confidence moderate | enabled True." in text
    assert "What it means: Detects the thing." in text
    assert "Device hits: 3 across 2 time bucket(s)" in text
    assert "Event buckets: none returned for this rule" in text
    assert "3 distinct device(s) on this rule" in text and "other than this device: 2" in text
    assert "detection active, 4 event(s), first seen 2026-12-14T09:00:00.000Z" in text
    assert "tags SCANNER" in text


def test_triage_without_a_rule_stops_with_a_note():
    stubs = _triage_stubs()
    stubs[(OWN_CONNECTOR, "get_detection_events")] = lambda p: {"events": []}
    run = Run(NAMES["triage"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Report No Rule", "End"]
    assert "rule is unknown" in run.last_comment


def test_triage_without_a_detection_uuid_stops():
    run = Run(NAMES["triage"], dict(ALERT, sourceId=""), stubs=_triage_stubs()).go()
    assert run.path[-2:] == ["Report No Detection", "End"]


def test_triage_lookup_failures_show_as_gaps_and_the_pack_still_posts():
    stubs = _triage_stubs()
    stubs[(OWN_CONNECTOR, "get_detection_rule_details")] = _raise
    stubs[(OWN_CONNECTOR, "get_rule_device_counts")] = _raise
    stubs[(OWN_CONNECTOR, "get_entity_summary")] = _raise
    run = Run(NAMES["triage"], ALERT, stubs=stubs).go()
    assert run.path[-2:] == ["Write Context Comment", "End"]
    text = run.last_comment
    assert "rule details not available" in text
    assert "Device hits: lookup failed" in text
    assert "Entity: no entity data" in text


# ----- close the loop: resolve ----------------------------------------------------------------

def _resolve_stubs(response=None, raises=False):
    def resolve(params):
        if raises:
            raise RuntimeError("404 not found")
        return response if response is not None else {
            "message": f"Successfully resolved detection {params['detection_uuid']}"}
    return {(OWN_CONNECTOR, "resolve_detection"): resolve}


RESOLVE_PARAMS = {"resolution": "False Positive", "resolution_comment": "checked the host"}


def test_resolve_sends_the_chosen_resolution_and_comments_the_confirmation():
    calls = []
    stubs = _resolve_stubs()
    stubs[(OWN_CONNECTOR, "resolve_detection")] = lambda p: (calls.append(p) or
                                                             {"message": "Successfully resolved detection x"})
    run = Run(NAMES["resolve"], ALERT, params=RESOLVE_PARAMS, stubs=stubs).go()
    assert run.path == ["Start", "Set Context", "Have Detection", "Resolve Detection", "Have Resolution",
                        "Report Resolved", "End"]
    assert calls == [{"detection_uuid": DETECTION, "resolution": "False Positive",
                      "resolution_comment": "checked the host"}]
    assert "resolved as 'False Positive'" in run.last_comment
    assert "checked the host" in run.last_comment


def test_resolve_without_confirmation_says_it_was_not_resolved():
    run = Run(NAMES["resolve"], ALERT, params=RESOLVE_PARAMS,
              stubs=_resolve_stubs(response={"message": "Error 400: bad request"})).go()
    assert run.path[-2:] == ["Report Resolve Failed", "End"]
    assert "was NOT resolved" in run.last_comment


def test_resolve_error_is_caught_and_reported():
    run = Run(NAMES["resolve"], ALERT, params=RESOLVE_PARAMS, stubs=_resolve_stubs(raises=True)).go()
    assert run.path[-2:] == ["Report Resolve Failed", "End"]


def test_resolve_without_a_detection_calls_nothing():
    calls = []
    stubs = {(OWN_CONNECTOR, "resolve_detection"): lambda p: calls.append(p)}
    run = Run(NAMES["resolve"], dict(ALERT, sourceId=""), params=RESOLVE_PARAMS, stubs=stubs).go()
    assert run.path[-2:] == ["Report No Detection", "End"]
    assert calls == []


def test_resolve_without_a_resolution_calls_nothing():
    calls = []
    stubs = {(OWN_CONNECTOR, "resolve_detection"): lambda p: calls.append(p)}
    run = Run(NAMES["resolve"], ALERT, params={"resolution": "", "resolution_comment": ""}, stubs=stubs).go()
    assert run.path[-2:] == ["Report No Detection", "End"]
    assert calls == []
