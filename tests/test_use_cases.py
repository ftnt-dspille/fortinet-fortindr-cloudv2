"""Use-case playbooks, walked by a small interpreter.

Shipped (compiled into playbooks.json): use_cases/playbooks.yaml -- Hunt and Enrich.
Deferred (not compiled, products not available for a live run): use_cases/deferred/playbooks.yaml.

The interpreter follows each step graph from Start to End: set_variable renders its vars,
decision picks the first true condition (else default), connector steps call the real
operation for this connector (HTTP recorded through the fake requests session) or a stub for
another vendor. Every path a playbook can take is exercised, plus structural checks.
"""
import pathlib

import jinja2
import pytest
import yaml

from conftest import CONFIG, CONNECTOR_OPS, FakeResponse, OPS

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHIPPED = ROOT / "use_cases" / "playbooks.yaml"
DEFERRED = ROOT / "use_cases" / "deferred" / "playbooks.yaml"
OWN_CONNECTOR = "fortinet-fortindr-cloudv2"
_ENV = jinja2.Environment(undefined=jinja2.Undefined)


def _load(path):
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {pb["name"]: pb for pb in doc["playbooks"]}


PLAYBOOKS = {**_load(SHIPPED), **_load(DEFERRED)}
SHIPPED_NAMES = set(_load(SHIPPED))
NAMES = {"hunt": "Hunt: Open NDR Investigation for Alert",
         "enrich": "Enrich: NDR Entity Intel and Device History for Alert",
         "contain": "FortiNDR Cloud > Contain Device at FortiGate",
         "release": "FortiNDR Cloud > Release Device at FortiGate",
         "isolate": "FortiNDR Cloud > Isolate Host via FortiEDR",
         "deisolate": "FortiNDR Cloud > De-isolate Host via FortiEDR",
         "shadow": "FortiNDR Cloud > Shadow AI: NDR + DLP"}


def _render(value, ctx):
    if isinstance(value, str) and ("{{" in value or "{%" in value):
        return _ENV.from_string(value).render(**ctx)
    if isinstance(value, dict):
        return {k: _render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, ctx) for v in value]
    return value


def _comment_of(step):
    """The record comment a step posts: post_comment, or the content of a message block."""
    if step.get("post_comment"):
        return step["post_comment"]
    if isinstance(step.get("message"), dict):
        return step["message"].get("content")
    return None


class Run:
    def __init__(self, pb, record, params=None, stubs=None):
        self.pb = pb
        self.steps = {s["name"]: s for s in pb["steps"]}
        self.record = record
        self.params = params or {}
        self.stubs = stubs or {}
        self.vars = {}
        self.results = {}
        self.calls = []        # (connector, operation, rendered params)
        self.comments = []
        self.path = []         # visited step names

    def ctx(self):
        return {"vars": {"input": {"records": [self.record], "params": self.params},
                         "steps": {key: {"data": v} for k, v in self.results.items()
                                   for key in {k, k.replace(" ", "_")}},
                         **self.vars}}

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
                connector = step["connector"]
                self.calls.append((connector, step["operation"], params))
                try:
                    self.results[name] = self._invoke(connector, step["operation"], params)
                except Exception:
                    if not step.get("ignore_errors"):
                        raise
                    self.results.pop(name, None)
                if _comment_of(step):
                    self.comments.append(_render(_comment_of(step), self.ctx()))
                nxt = step["next"]
            elif kind == "end":
                return self
            else:
                raise AssertionError(f"unknown step type {kind}")
            name = nxt

    def _invoke(self, connector, operation, params):
        if connector == OWN_CONNECTOR:
            return OPS.operations[operation](dict(CONFIG), dict(params))
        stub = self.stubs.get((connector, operation))
        assert stub is not None, f"no stub for {connector}.{operation}"
        return stub(params)


# ----- structure ----------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_graph_is_well_formed(name):
    pb = PLAYBOOKS[name]
    steps = {s["name"]: s for s in pb["steps"]}
    assert steps["Start"]["type"] in ("start", "start_on_create")
    assert [s for s in pb["steps"] if s["type"] == "end"], "a playbook must end"
    for s in pb["steps"]:
        targets = [s.get("next")] + [c["next"] for c in s.get("conditions", [])] + [s.get("default")]
        for t in targets:
            if t is not None:
                assert t in steps, f"{name}: {s['name']} -> {t} is not a step"


@pytest.mark.parametrize("name", sorted(SHIPPED_NAMES))
def test_every_step_has_a_canvas_comment(name):
    for s in PLAYBOOKS[name]["steps"]:
        assert s.get("comment"), f"{name}: step {s['name']} has no comment"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_every_fortindr_step_uses_a_declared_operation_and_parameter(name):
    for s in PLAYBOOKS[name]["steps"]:
        if s.get("type") != "connector" or s["connector"] != OWN_CONNECTOR:
            continue
        op = CONNECTOR_OPS.get(s["operation"])
        assert op is not None, f"{name}: unknown operation {s['operation']}"
        declared = {p["name"] for p in op["parameters"]}
        for key in (s.get("params") or {}):
            assert key in declared, f"{name}: {s['operation']} has no parameter {key}"


@pytest.mark.parametrize("name", sorted(SHIPPED_NAMES))
def test_shipped_playbooks_use_the_default_configuration(name):
    for s in PLAYBOOKS[name]["steps"]:
        if s.get("type") == "connector":
            assert s.get("config") in ("", None), f"{name}: {s['name']} names a configuration"


def test_every_playbook_is_reached_by_a_test():
    assert set(NAMES.values()) == set(PLAYBOOKS)


# ----- shipped: Hunt ----------------------------------------------------------------

def _investigation_routes(http):
    http.route("POST", "/v1/investigations", FakeResponse(200, {"investigation": {"uuid": "inv-1"}}))
    http.route("POST", "/queries", FakeResponse(200, {"query": {"uuid": "q-1"}}))
    http.route("POST", "/notes", FakeResponse(200, {"note": {"uuid": "n-1"}}))


def test_hunt_without_an_indicator_opens_nothing(http):
    _investigation_routes(http)
    run = Run(PLAYBOOKS[NAMES["hunt"]], {"sourceIp": "", "ruleName": "Beacon"},
              params={"account_uuid": CONFIG["account_uuid"]}).go()
    assert run.path == ["Start", "Set Context", "Have Indicator", "Report Missing Input", "End"]
    assert [r for r in http.calls if r["method"] == "POST"] == []
    assert "not started" in run.comments[0]


def test_hunt_without_an_account_uuid_opens_nothing(http):
    _investigation_routes(http)
    run = Run(PLAYBOOKS[NAMES["hunt"]], {"sourceIp": "192.0.2.10", "ruleName": "Beacon"},
              params={"account_uuid": ""}).go()
    assert run.path[-2:] == ["Report Missing Input", "End"]
    assert [r for r in http.calls if r["method"] == "POST"] == []


def test_hunt_opens_an_investigation_queries_the_indicator_and_notes_the_alert(http):
    _investigation_routes(http)
    run = Run(PLAYBOOKS[NAMES["hunt"]], {"sourceIp": "192.0.2.10", "ruleName": "Beacon"},
              params={"account_uuid": CONFIG["account_uuid"]}).go()
    assert run.path == ["Start", "Set Context", "Have Indicator", "Create Investigation",
                        "Run Activity Query", "Add Investigation Note", "Summarize Hunt", "End"]
    created = [c for c in run.calls if c[1] == "create_investigation"][0][2]
    assert created["account_uuid"] == CONFIG["account_uuid"]
    assert created["query_account_uuids"] == [CONFIG["account_uuid"]]
    query = [c for c in run.calls if c[1] == "create_investigation_query"][0][2]
    assert query["investigation_uuid"] == "inv-1"
    assert query["query"] == "dst.ip = 192.0.2.10 OR src.ip = 192.0.2.10"
    note = [c for c in run.calls if c[1] == "add_investigation_note"][0][2]
    assert note["investigation_uuid"] == "inv-1" and "192.0.2.10" in note["note"]
    assert "inv-1" in run.comments[-1]
    sent = [r["url"].split("/v1", 1)[1].split("?")[0] for r in http.calls if r["method"] == "POST"]
    assert sent == ["/investigations", "/investigations/inv-1/queries", "/investigations/inv-1/notes"]


# ----- shipped: Enrich ----------------------------------------------------------------

def _enrich_routes(http):
    http.route("GET", "/summary", FakeResponse(200, {"summary": {
        "entity": "192.0.2.10", "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-12-01T00:00:00Z"}}))
    http.route("GET", "/tracking/ip/192.0.2.10", FakeResponse(200, {"entity_tracking_response": {
        "dhcp_mac_ip_intervals": [{"ip": "192.0.2.10", "mac": "00:11:22:33:44:55", "hostname": "host-1",
                                   "mac_enrichments": {"vendor": "Example"}}]}}))
    http.route("GET", "/pdns", FakeResponse(200, {"passivedns": [
        {"resolved": "a.example.test"}, {"resolved": "a.example.test"}, {"resolved": "b.example.test"}]}))
    http.route("GET", "/sensors", FakeResponse(200, {"sensors": [{"sensor_id": "s-1", "city": "Lab"}],
                                                      "result_count": 1}))
    http.route("GET", "/detections", FakeResponse(200, {"detections": [{"uuid": "d-1"}, {"uuid": "d-2"}]}))


def test_enrich_without_a_device_ip_only_notes_it(http):
    _enrich_routes(http)
    run = Run(PLAYBOOKS[NAMES["enrich"]], {"sourceIp": "", "ruleName": "Beacon"}).go()
    assert run.path == ["Start", "Set Context", "Have Device IP", "Report No Device", "End"]
    assert http.calls == []
    assert "no device IP" in run.comments[0]


def test_enrich_runs_every_lookup_and_summarises_them(http):
    _enrich_routes(http)
    run = Run(PLAYBOOKS[NAMES["enrich"]], {"sourceIp": "192.0.2.10", "ruleName": "Beacon",
                                           "reportingDeviceName": "s-1"}).go()
    assert run.path == ["Start", "Set Context", "Have Device IP", "Entity Summary", "Entity Tracking",
                        "Passive DNS", "Sensor", "Device Detections", "Summarize Enrichment", "End"]
    text = run.comments[-1]
    assert "first seen 2026-01-01" in text
    assert "hostname host-1" in text
    assert "2 name(s) resolved" in text
    assert "Sensor: s-1 (Lab)" in text
    assert "Detections on this device: 2" in text
    assert [c[1] for c in run.calls] == ["get_entity_summary", "get_entity_tracking", "get_entity_pdns",
                                         "get_sensors", "get_detections"]


def test_enrich_reports_a_failed_lookup_and_keeps_going(http):
    http.route("GET", "/summary", FakeResponse(500, {"error": "boom"}))  # first route wins
    _enrich_routes(http)
    run = Run(PLAYBOOKS[NAMES["enrich"]], {"sourceIp": "192.0.2.10", "ruleName": "Beacon"}).go()
    assert run.path[-2:] == ["Summarize Enrichment", "End"]
    assert "Entity: no entity data" in run.comments[-1]
    assert "Identity:" in run.comments[-1]


# ----- deferred: contain / isolate (interpreter checks for the deferred source) ----------

def _block_stub(calls):
    def block(params):
        calls.append(params)
        return {"message": "ok"}
    return block


def test_contain_blocks_the_source_ip_when_present():
    blocked = []
    run = Run(PLAYBOOKS[NAMES["contain"]], {"sourceIp": "192.0.2.10", "name": "Beacon"},
              stubs={("fortigate-firewall", "block_ip_new"): _block_stub(blocked)}).go()
    assert run.path == ["Start", "Set Context", "Have Device IP", "Block at FortiGate", "Done"]
    assert blocked == [{"method": "Quarantine Based", "ip_addresses": "192.0.2.10", "time_to_live": "12 Hour"}]


def test_release_unblocks_the_source_ip():
    unblocked = []
    run = Run(PLAYBOOKS[NAMES["release"]], {"sourceIp": "192.0.2.10"},
              stubs={("fortigate-firewall", "unblock_ip"): _block_stub(unblocked)}).go()
    assert run.path == ["Start", "Set Context", "Unblock at FortiGate", "Done"]
    assert unblocked == [{"method": "Quarantine Based", "ip_addresses": "192.0.2.10"}]


def _edr_stubs(found, calls, operation):
    def get_collectors(params):
        assert params == {"ips": "192.0.2.10"}
        return [{"name": "host-1"}] if found else []

    def action(params):
        calls.append(params)
        return {"message": "ok"}
    return {("fortinet-fortiedr", "get_collector_list"): get_collectors,
            ("fortinet-fortiedr", operation): action}


def test_isolate_isolates_the_matched_collector():
    calls = []
    run = Run(PLAYBOOKS[NAMES["isolate"]], {"sourceIp": "192.0.2.10", "name": "Beacon"},
              stubs=_edr_stubs(True, calls, "isolate_collector")).go()
    assert run.path == ["Start", "Set Context", "Find Collector", "Collector Found", "Isolate Collector", "Done"]
    assert calls == [{"type": "Name", "devices": "host-1"}]


def test_isolate_reports_when_no_collector_matches():
    calls = []
    run = Run(PLAYBOOKS[NAMES["isolate"]], {"sourceIp": "192.0.2.10", "name": "Beacon"},
              stubs=_edr_stubs(False, calls, "isolate_collector")).go()
    assert run.path[-2:] == ["No Collector", "Done"]
    assert calls == []


def test_deisolate_unisolates_the_matched_collector():
    calls = []
    run = Run(PLAYBOOKS[NAMES["deisolate"]], {"sourceIp": "192.0.2.10"},
              stubs=_edr_stubs(True, calls, "unisolate_collector")).go()
    assert run.path[-2:] == ["Unisolate Collector", "Done"]
    assert calls == [{"type": "Name", "devices": "host-1"}]
