"""Sensor, posture and hunting playbooks (use_cases/pb_posture.yaml).

Structure is checked for every playbook: one start step, a canvas comment on every step, the
default configuration only (config ''), operation and parameter names that exist in info.json,
no ingestion tags, every step reachable from Start, every reference to another step's output
(vars.steps.<Name>) pointing at a step that exists, and every Jinja template parsing. The live
proof of each branch is in use_cases/posture.md; these tests pin the wiring it depends on.
"""
import pathlib
import re

import jinja2
import pytest
import yaml

from conftest import CONNECTOR_OPS

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "use_cases" / "pb_posture.yaml"
OWN_CONNECTOR = "fortinet-fortindr-cloudv2"
INGESTION_TAGS = {"dataingestion", "fetch", "ingest", "create"}
STEP_REF = re.compile(r"vars\.steps\.([A-Za-z_][A-Za-z0-9_ ]*?)(?=[\.\s\}\)\]\|'\"]|$)")

DOC = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
PLAYBOOKS = {pb["name"]: pb for pb in DOC["playbooks"]}
SCHEDULED = "Health: Scheduled NDR Sensor Check"
ENV = jinja2.Environment()


def _steps(name):
    return {s["name"]: s for s in PLAYBOOKS[name]["steps"]}


def _successors(step):
    out = []
    if step.get("next"):
        out.append(step["next"])
    for cond in step.get("conditions") or []:
        out.append(cond["next"])
    if step.get("default"):
        out.append(step["default"])
    for branch in (step.get("branches") or {}).values():
        out.append(branch)
    for option in step.get("options") or []:
        out.append(option["next"])
    return out


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def test_source_declares_eight_playbooks_in_the_posture_collection():
    assert DOC["collection"] == (
        "Sample - Fortinet FortiNDR Cloud v2 Use Cases - Sensors and Posture - 1.2.15")
    assert len(DOC["playbooks"]) == 8
    assert len(PLAYBOOKS) == 8, "playbook names must be unique"
    assert "usecase" in DOC["tags"]
    assert OWN_CONNECTOR in DOC["tags"]
    assert not INGESTION_TAGS & set(DOC["tags"])


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_start_is_a_single_start_step_and_alert_playbooks_run_per_record(name):
    steps = PLAYBOOKS[name]["steps"]
    starts = [s for s in steps if s["type"] == "start"]
    assert len(starts) == 1
    if name == SCHEDULED:
        assert "module" not in starts[0], "the scheduled playbook has no record"
    else:
        assert starts[0].get("module") == "alerts"
        assert starts[0].get("run_mode") == "per_record"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_every_step_has_a_canvas_comment(name):
    for step in PLAYBOOKS[name]["steps"]:
        assert step.get("comment", "").strip(), f"{name}: {step['name']} has no comment"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_connector_steps_use_default_config_and_declared_names(name):
    for step in PLAYBOOKS[name]["steps"]:
        if step["type"] != "connector":
            continue
        where = f"{name}: {step['name']}"
        assert step["connector"] == OWN_CONNECTOR, where
        assert step["config"] == "", f"{where} must use the default configuration (config '')"
        op = step["operation"]
        assert op in CONNECTOR_OPS, f"{where}: operation {op} is not in info.json"
        declared = {p["name"] for p in CONNECTOR_OPS[op].get("parameters", [])}
        for key in (step.get("params") or {}):
            assert key in declared, f"{where}: parameter {key} is not declared by {op}"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_graph_is_well_formed_and_every_step_is_reachable(name):
    steps = _steps(name)
    start = next(s for s in PLAYBOOKS[name]["steps"] if s["type"] == "start")
    seen, todo = set(), [start["name"]]
    while todo:
        cur = todo.pop()
        if cur in seen:
            continue
        seen.add(cur)
        assert cur in steps, f"{name}: a route points at missing step {cur}"
        step = steps[cur]
        if step["type"] == "end":
            assert not _successors(step), f"{name}: End step {cur} must not route onward"
        todo.extend(_successors(step))
    assert seen == set(steps), f"{name}: unreachable steps {sorted(set(steps) - seen)}"


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_step_output_references_point_at_real_steps(name):
    steps = _steps(name)
    by_var = {n.replace(" ", "_") for n in steps}
    for step in PLAYBOOKS[name]["steps"]:
        for text in _strings(step):
            for ref in STEP_REF.findall(text):
                assert ref.replace(" ", "_") in by_var, (
                    f"{name}: {step['name']} reads vars.steps.{ref}, which is not a step")


@pytest.mark.parametrize("name", sorted(PLAYBOOKS))
def test_every_template_parses(name):
    for step in PLAYBOOKS[name]["steps"]:
        for text in _strings(step):
            if "{{" in text or "{%" in text:
                ENV.parse(text)
