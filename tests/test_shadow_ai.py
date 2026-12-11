"""UC4 Shadow AI: NDR + DLP paths in use_cases/playbooks.yaml, walked by a small interpreter.

FortiNDR steps call the real operation (find_ai_service_hits, classified in code, HTTP stubbed
by a canned detection list). FortiDLP steps are stubs, since the FortiDLP connector is a separate
repo; their output shapes follow the fortinet-fortidlp 1.0.0 output_schema. manual_input picks
the option the test names (approve or reject). Every branch is walked once.
"""
import pathlib

import pytest
import yaml

from conftest import CONFIG, OPS
from test_use_cases import _render

USE_CASES = pathlib.Path(__file__).resolve().parents[1] / "use_cases" / "playbooks.yaml"
NAME = "FortiNDR Cloud > Shadow AI: NDR + DLP"
PB = {pb["name"]: pb for pb in yaml.safe_load(USE_CASES.read_text(encoding="utf-8"))["playbooks"]}[NAME]
STEPS = {s["name"]: s for s in PB["steps"]}
DLP = "fortinet-fortidlp"
NDR = "fortinet-fortindr-cloudv2"

DETECTIONS_AI = [{"uuid": "d1", "rule_name": "Generative AI Upload", "rule_category": "Exfil",
                  "status": "active", "first_seen": "2026-12-01T10:00:00Z", "indicators": [],
                  "username": "jdoe", "hostname": "host-1"},
                 {"uuid": "d2", "rule_name": "Port Scan", "rule_category": "Recon", "status": "active",
                  "first_seen": "2026-12-01T10:02:00Z",
                  "indicators": [{"type": "dns.query", "value": "chatgpt.com"}]}]


class Run:
    def __init__(self, record, detections=None, dlp=None, approve=True):
        self.record = record
        self.detections = DETECTIONS_AI if detections is None else detections
        self.dlp = dlp if dlp is not None else {}
        self.approve = approve
        self.vars, self.results, self.comments, self.calls, self.path = {}, {}, [], [], []

    def ctx(self):
        return {"vars": {"input": {"records": [self.record], "params": {}},
                         "steps": {k: {"data": v} for k, v in self.results.items()}, **self.vars}}

    def _ndr(self, params):
        det = [d for d in self.detections]
        ndr = type("NDR", (), {})()
        ndr.make_rest_call = lambda endpoint, params=None, **_k: {"detections": det}
        original = OPS.FortiNDR
        OPS.FortiNDR = lambda config: ndr
        try:
            return OPS.find_ai_service_hits(dict(CONFIG), dict(params))
        finally:
            OPS.FortiNDR = original

    def _dlp(self, op, params):
        self.calls.append((op, params))
        return self.dlp[op](params)

    def go(self):
        name = "Start"
        while True:
            step = STEPS[name]
            self.path.append(name)
            kind = step["type"]
            if kind in ("start", "start_on_create"):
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
                if step["connector"] == NDR:
                    self.calls.append((step["operation"], params))
                    self.results[name] = self._ndr(params)
                else:
                    self.results[name] = self._dlp(step["operation"], params)
                if step.get("post_comment"):
                    self.comments.append(_render(step["post_comment"], self.ctx()))
                nxt = step["next"]
            elif kind == "manual_input":
                if step.get("post_comment"):
                    self.comments.append(_render(step["post_comment"], self.ctx()))
                opt = next(o for o in step["options"] if o["primary"]) if self.approve else step["options"][1]
                nxt = opt["next"]
            elif kind == "end":
                return self
            else:
                raise AssertionError(f"unknown step type {kind}")
            name = nxt


RECORD = {"sourceIp": "198.51.100.3", "name": "host-1 : Generative AI Upload", "hostName": "", "userName": ""}
EXPOSED = {"find_user": lambda p: {"source": "fixture", "count": 1,
                                   "users": [{"juid": "juid-1", "name": "J Doe", "email": "j@example.test"}]},
           "find_device": lambda p: {"source": "fixture", "count": 1,
                                     "devices": [{"agent_uuid": "agent-1", "hostname": "host-1"}]},
           "correlate_ai_exposure": lambda p: {"source": "fixture", "exposure": True, "hit_count": 2,
                                               "destinations": ["chatgpt.com"], "classifiers": ["PII"],
                                               "hits": [{"agent_uuid": "agent-1", "juid": "juid-1",
                                                         "destination": "chatgpt.com", "classifiers": ["PII"],
                                                         "timestamp": "t", "kind": "upload"}]},
           "block_application": lambda p: {"source": "fixture", "status": "ok", "action_uuid": "a-1"},
           "notify_user": lambda p: {"source": "fixture", "status": "ok", "action_uuid": "n-1"}}


def _dlp_with(overrides):
    table = dict(EXPOSED)
    table.update(overrides)
    return table


def test_no_device_ip_ends_without_any_lookup():
    run = Run(dict(RECORD, sourceIp=None), dlp={}).go()
    assert run.path == ["Start", "Set Context", "Have Device IP", "Done"]
    assert run.calls == []


def test_no_ai_detection_tags_nothing_and_stops_before_fortidlp():
    run = Run(RECORD, detections=[], dlp={}).go()
    assert run.path == ["Start", "Set Context", "Have Device IP", "Find AI Hits", "Is AI Hit", "Not AI", "Done"]
    assert [op for op, _ in run.calls] == ["find_ai_service_hits"]
    assert "no AI-service detection" in run.comments[-1]


def test_ai_detection_without_a_user_skips_user_lookup():
    no_user = [{"uuid": "d1", "rule_name": "ChatGPT Upload", "rule_category": "Exfil", "status": "active",
                "first_seen": "2026-12-01T10:00:00Z", "indicators": [], "username": "", "hostname": "host-1"}]
    run = Run(RECORD, detections=no_user, dlp=_dlp_with({}), approve=True).go()
    assert "Resolve User" not in run.path and "Resolve Device" in run.path
    assert "find_user" not in [op for op, _ in run.calls]


def test_ai_detection_with_user_resolves_user_then_device_then_correlates():
    run = Run(RECORD, dlp=_dlp_with({}), approve=True).go()
    assert run.path[run.path.index("Have User"):run.path.index("Have User") + 3] == \
        ["Have User", "Resolve User", "Resolve Device"]
    correlate = dict(run.calls)["correlate_ai_exposure"]
    assert correlate["juid"] == "juid-1"
    assert correlate["agent_uuid"] == "agent-1"
    assert correlate["start"] == "2026-12-01T10:00:00Z"


def test_no_dlp_exposure_is_tagged_low_and_not_blocked():
    dlp = _dlp_with({"correlate_ai_exposure": lambda p: {"source": "fixture", "exposure": False, "hit_count": 0,
                                                         "destinations": [], "classifiers": [], "hits": []}})
    run = Run(RECORD, dlp=dlp).go()
    assert run.path[-2:] == ["AI Use Only", "Done"]
    assert all(op not in ("block_application", "notify_user") for op, _ in run.calls)
    assert "Shadow AI (low)" in run.comments[-1]


def test_exposure_and_analyst_approval_blocks_and_notifies_the_user():
    run = Run(RECORD, dlp=_dlp_with({}), approve=True).go()
    assert run.path[-5:] == ["Enrich Alert", "Analyst Approval", "Block AI App", "Notify User", "Done"]
    block = dict(run.calls)["block_application"]
    assert block["application"] == "chatgpt.com"
    assert block["agent_uuid"] == "agent-1"
    assert block["juid"] == "juid-1"
    notify = dict(run.calls)["notify_user"]
    assert notify["juid"] == "juid-1"
    assert "Blocked chatgpt.com" in run.comments[-1]


def test_exposure_and_analyst_rejection_closes_as_allowed_use_without_blocking():
    run = Run(RECORD, dlp=_dlp_with({}), approve=False).go()
    assert run.path[-3:] == ["Analyst Approval", "Allowed Use", "Done"]
    assert all(op not in ("block_application", "notify_user") for op, _ in run.calls)
    assert "closed as allowed use" in run.comments[-1].lower()


def test_playbook_calls_exactly_the_fortidlp_operations_it_needs():
    dlp_ops = {s["operation"] for s in PB["steps"] if s.get("type") == "connector" and s["connector"] == DLP}
    assert dlp_ops == {"find_user", "find_device", "correlate_ai_exposure", "block_application", "notify_user"}
