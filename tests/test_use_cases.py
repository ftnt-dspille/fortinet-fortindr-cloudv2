"""Use-case paths (UC1-UC3) in use_cases/playbooks.yaml, walked by a small interpreter.

The interpreter follows each step graph from Start to End: set_variable renders its
vars, decision picks the first true condition (else default), connector steps call
the real operation for this connector (HTTP recorded) or a stub for another vendor.
Every path a playbook can take is exercised, plus structural checks on the graph.
"""
import pathlib

import jinja2
import pytest
import yaml

from conftest import CONFIG, CONNECTOR_OPS, FakeResponse, OPS

USE_CASES = pathlib.Path(__file__).resolve().parents[1] / "use_cases" / "playbooks.yaml"
OWN_CONNECTOR = "fortinet-fortindr-cloudv2"
_ENV = jinja2.Environment(undefined=jinja2.Undefined)


def _load():
    doc = yaml.safe_load(USE_CASES.read_text(encoding="utf-8"))
    return {pb["name"]: pb for pb in doc["playbooks"]}


PLAYBOOKS = _load()
NAMES = {"contain": "FortiNDR Cloud > Contain Device at FortiGate",
         "release": "FortiNDR Cloud > Release Device at FortiGate",
         "isolate": "FortiNDR Cloud > Isolate Host via FortiEDR",
         "deisolate": "FortiNDR Cloud > De-isolate Host via FortiEDR",
         "hunt": "FortiNDR Cloud > Hunt from Alert (Investigation)",
         "shadow": "FortiNDR Cloud > Shadow AI: NDR + DLP"}


def _render(value, ctx):
    if isinstance(value, str) and ("{{" in value or "{%" in value):
        return _ENV.from_string(value).render(**ctx)
    if isinstance(value, dict):
        return {k: _render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, ctx) for v in value]
    return value


class Run:
    def __init__(self, pb, record, params=None, stubs=None, http=None):
        self.pb = pb
        self.steps = {s["name"]: s for s in pb["steps"]}
        self.record = record
        self.params = params or {}
        self.stubs = stubs or {}
        self.http = http
        self.vars = {}
        self.results = {}
        self.calls = []        # (connector, operation, rendered params)
        self.comments = []
        self.path = []         # visited step names

    def ctx(self):
        return {"vars": {"input": {"records": [self.record], "params": self.params},
                         "steps": {k: {"data": v} for k, v in self.results.items()},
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
                if step.get("post_comment"):
                    self.comments.append(_render(step["post_comment"], self.ctx()))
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
                self.results[name] = self._invoke(connector, step["operation"], params)
                if step.get("post_comment"):
                    self.comments.append(_render(step["post_comment"], self.ctx()))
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


def _http_for_investigation(http):
    http.route("POST", "/v1/investigations", FakeResponse(200, {"investigation": {"uuid": "inv-1"}}))
    http.route("POST", "/queries", FakeResponse(200, {"query": {"uuid": "q-1"}}))
    http.route("POST", "/notes", FakeResponse(200, {"note": {"uuid": "n-1"}}))


def _block_stub(calls):
    def block(params):
        calls.append(params)
        return {"message": "ok"}
    return block


# ----- structural checks -------------------------------------------------------

@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_graph_is_well_formed(name):
    pb = PLAYBOOKS[name]
    steps = {s["name"]: s for s in pb["steps"]}
    assert steps["Start"]["type"] in ("start", "start_on_create")
    ends = [s for s in pb["steps"] if s["type"] == "end"]
    assert ends, "a playbook must end"
    for s in pb["steps"]:
        targets = [s.get("next")] + [c["next"] for c in s.get("conditions", [])] + [s.get("default")]
        for t in targets:
            if t is not None:
                assert t in steps, f"{name}: {s['name']} -> {t} is not a step"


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


def test_use_case_playbooks_are_all_reached_by_a_test():
    assert set(NAMES.values()) == set(PLAYBOOKS)


# ----- UC1 contain at FortiGate --------------------------------------------------

def test_uc1_contain_blocks_the_source_ip_when_present():
    blocked = []
    run = Run(PLAYBOOKS[NAMES["contain"]], {"sourceIp": "192.0.2.10", "name": "Beacon"},
              stubs={("fortigate-firewall", "block_ip_new"): _block_stub(blocked)}).go()
    assert run.path == ["Start", "Set Context", "Have Device IP", "Block at FortiGate", "Done"]
    assert blocked == [{"method": "Quarantine Based", "ip_addresses": "192.0.2.10", "time_to_live": "12 Hour"}]
    assert "192.0.2.10" in run.comments[0]


@pytest.mark.parametrize("record", [{"sourceIp": None, "name": "x"}, {"sourceIp": "", "name": "x"}])
def test_uc1_contain_takes_no_action_without_an_ip(record):
    blocked = []
    run = Run(PLAYBOOKS[NAMES["contain"]], record,
              stubs={("fortigate-firewall", "block_ip_new"): _block_stub(blocked)}).go()
    assert run.path[-2:] == ["No IP", "Done"]
    assert blocked == []
    assert "no action taken" in run.comments[0]


def test_uc1_release_unblocks_the_source_ip():
    unblocked = []
    run = Run(PLAYBOOKS[NAMES["release"]], {"sourceIp": "192.0.2.10"},
              stubs={("fortigate-firewall", "unblock_ip"): _block_stub(unblocked)}).go()
    assert run.path == ["Start", "Set Context", "Unblock at FortiGate", "Done"]
    assert unblocked == [{"method": "Quarantine Based", "ip_addresses": "192.0.2.10"}]


# ----- UC2 isolate / de-isolate via FortiEDR ------------------------------------

def _edr_stubs(found, calls, operation):
    def get_collectors(params):
        assert params == {"ips": "192.0.2.10"}
        return [{"name": "host-1"}] if found else []

    def action(params):
        calls.append(params)
        return {"message": "ok"}
    return {("fortinet-fortiedr", "get_collector_list"): get_collectors,
            ("fortinet-fortiedr", operation): action}


def test_uc2_isolate_isolates_the_matched_collector():
    calls = []
    run = Run(PLAYBOOKS[NAMES["isolate"]], {"sourceIp": "192.0.2.10", "name": "Beacon"},
              stubs=_edr_stubs(True, calls, "isolate_collector")).go()
    assert run.path == ["Start", "Set Context", "Find Collector", "Collector Found", "Isolate Collector", "Done"]
    assert calls == [{"type": "Name", "devices": "host-1"}]


def test_uc2_isolate_reports_when_no_collector_matches():
    calls = []
    run = Run(PLAYBOOKS[NAMES["isolate"]], {"sourceIp": "192.0.2.10", "name": "Beacon"},
              stubs=_edr_stubs(False, calls, "isolate_collector")).go()
    assert run.path[-2:] == ["No Collector", "Done"]
    assert calls == []
    assert "no FortiEDR collector found" in run.comments[0]


def test_uc2_deisolate_unisolates_the_matched_collector():
    calls = []
    run = Run(PLAYBOOKS[NAMES["deisolate"]], {"sourceIp": "192.0.2.10"},
              stubs=_edr_stubs(True, calls, "unisolate_collector")).go()
    assert run.path[-2:] == ["Unisolate Collector", "Done"]
    assert calls == [{"type": "Name", "devices": "host-1"}]


def test_uc2_deisolate_is_a_no_op_when_no_collector_matches():
    calls = []
    run = Run(PLAYBOOKS[NAMES["deisolate"]], {"sourceIp": "192.0.2.10"},
              stubs=_edr_stubs(False, calls, "unisolate_collector")).go()
    assert run.path[-1] == "Done"
    assert calls == []


# ----- UC3 hunt from an alert -----------------------------------------------------

def test_uc3_hunt_without_an_indicator_opens_nothing(http):
    _http_for_investigation(http)
    params = {"account_uuid": CONFIG["account_uuid"], "hunt_indicator": ""}
    run = Run(PLAYBOOKS[NAMES["hunt"]], {"sourceIp": None, "name": "Beacon"}, params=params).go()
    assert run.path == ["Start", "Set Context", "Have Indicator", "No Indicator", "Done"]
    assert run.calls == []
    assert [r for r in http.calls if r["method"] == "POST"] == []
    assert "no investigation opened" in run.comments[0]


@pytest.mark.parametrize("override,expected", [("", "192.0.2.10"), ("198.51.100.7", "198.51.100.7")])
def test_uc3_hunt_opens_an_investigation_for_the_indicator(override, expected, http):
    _http_for_investigation(http)
    params = {"account_uuid": CONFIG["account_uuid"], "hunt_indicator": override}
    run = Run(PLAYBOOKS[NAMES["hunt"]], {"sourceIp": "192.0.2.10", "name": "Beacon"}, params=params).go()
    assert run.path == ["Start", "Set Context", "Have Indicator", "Create Investigation", "Run Query", "Annotate", "Done"]
    created = [c for c in run.calls if c[1] == "create_investigation"][0][2]
    assert created["account_uuid"] == CONFIG["account_uuid"]
    query = [c for c in run.calls if c[1] == "create_investigation_query"][0][2]
    assert query["investigation_uuid"] == "inv-1"
    assert query["query"] == f"dst.ip = {expected} OR src.ip = {expected}"
    note = [c for c in run.calls if c[1] == "add_investigation_note"][0][2]
    assert note["investigation_uuid"] == "inv-1" and expected in note["note"]
    sent = [r["url"].split("/v1", 1)[1].split("?")[0] for r in http.calls if r["method"] == "POST"]
    assert sent == ["/investigations", "/investigations/inv-1/queries", "/investigations/inv-1/notes"]
