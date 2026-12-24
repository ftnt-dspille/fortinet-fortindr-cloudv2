"""The API address, the packet capture download and calls that the API refuses."""
import json

import pytest

from conftest import CONFIG, CONNECTOR_OPS, EU_CONFIG, INFO, OPS, FakeResponse

REGIONS = ["sensor", "detection", "annotation", "annotation_bulk", "entity", "entity_tracking", "investigation", "entity_v2"]


def _addresses(config):
    return {n: getattr(OPS, n + "_cloud_region")(config) for n in REGIONS}


@pytest.mark.parametrize("extra", [{}, {"api_base_url": ""}, {"api_base_url": None}, {"api_base_url": "  "}])
def test_without_an_override_the_vendor_addresses_are_used(extra):
    us, eu = _addresses({**CONFIG, **extra}), _addresses({**EU_CONFIG, **extra})
    assert us == {"sensor": OPS.US_Sensors, "detection": OPS.US_Detection, "annotation": OPS.US_Annotation, "annotation_bulk": OPS.US_Annotation_Bulk,
                  "entity": OPS.US_Entity, "entity_tracking": OPS.US_Entity_Tracking, "investigation": OPS.US_Investigation, "entity_v2": OPS.US_EntityV2}
    assert eu == {"sensor": OPS.EU_Sensors, "detection": OPS.EU_Detection, "annotation": OPS.EU_Annotation, "annotation_bulk": OPS.EU_Annotation_Bulk,
                  "entity": OPS.EU_Entity, "entity_tracking": OPS.EU_Entity_Tracking, "investigation": OPS.EU_Investigation, "entity_v2": OPS.EU_EntityV2}


@pytest.mark.parametrize("base", ["https://proxy.example.com/ndr", "https://proxy.example.com/ndr/"])
def test_an_override_keeps_the_paths(base):
    got = _addresses({**CONFIG, "api_base_url": base})
    assert got["detection"] == "https://proxy.example.com/ndr/v1/"
    assert got["annotation_bulk"] == "https://proxy.example.com/ndr/v2/annotation_bulk/"
    assert all(u.startswith("https://proxy.example.com/ndr/v") for u in got.values())


def test_the_override_is_optional_and_empty():
    field = next(f for f in INFO["configuration"]["fields"] if f["name"] == "api_base_url")
    assert field["required"] is False and field["value"] == ""


def _download(http, monkeypatch, tmp_path, response):
    http.route("GET", "/pcaptasks/t-1/download/file", response)
    monkeypatch.setattr(OPS.settings, "TMP_FILE_ROOT", str(tmp_path))
    return OPS.download_pcap_task_file(dict(CONFIG), {"task_uuid": "t-1"})


@pytest.mark.parametrize("header,name", [('attachment; filename="capture.pcap"', "capture.pcap"), ("attachment; filename=capture.zip", "capture.zip"),
                                         ('attachment; filename="../../etc/x.pcap"', "x.pcap"), (None, "pcap_task_t-1")])
def test_a_capture_is_saved_and_attached(http, monkeypatch, tmp_path, header, name):
    headers = {"Content-Type": "application/octet-stream", **({"Content-Disposition": header} if header else {})}
    out = _download(http, monkeypatch, tmp_path, FakeResponse(200, content=b"\xd4\xc3\xb2\xa1 data", headers=headers))
    assert out["file"]["filename"] == name
    assert [p.name for p in tmp_path.iterdir()] == [name] and (tmp_path / name).read_bytes() == b"\xd4\xc3\xb2\xa1 data"


def test_a_capture_that_does_not_exist_is_reported_and_nothing_is_written(http, monkeypatch, tmp_path):
    assert _download(http, monkeypatch, tmp_path, FakeResponse(404, {})) == {"message": "Not Found"}
    assert list(tmp_path.iterdir()) == []


def test_the_generic_call_reports_a_refusal(http):
    http.route("POST", "/v1/rules", FakeResponse(400, {"error": "name is required"}))
    with pytest.raises(OPS.ConnectorError, match="name is required"):
        OPS.execute_an_api_call(dict(CONFIG), {"endpoint": OPS.US_Detection + "rules", "method": "POST", "payload": {"x": 1}})


def test_what_the_api_requires_is_required_in_the_form():
    def required(op):
        return {p["name"] for p in CONNECTOR_OPS[op]["parameters"] if p.get("required")}
    assert "query_account_uuids" in required("create_investigation")
    assert {"playbook_uuid", "start_date"} <= required("add_investigation_playbook")


def test_an_investigation_playbook_gets_its_time_range(http):
    OPS.add_investigation_playbook(dict(CONFIG), {"investigation_uuid": "i-1", "playbook_uuid": "p-1", "start_date": "2026-01-31T00:00:00Z"})
    assert '"start_date": "2026-01-31T00:00:00Z"' in http.last["data"] and "end_date" not in http.last["data"]


@pytest.mark.parametrize("op,name", [("create_rule", "indicator_fields"), ("update_rule", "device_ip_fields"), ("create_rule", "run_account_uuids"),
                                     ("create_subscription", "subscription_types"), ("update_subscription", "subscription_types"),
                                     ("create_investigation", "query_account_uuids")])
@pytest.mark.parametrize("value,sent", [("a, b", ["a", "b"]), (["a", "b"], ["a", "b"]), ("a", ["a"]), ("", None), (None, None)])
def test_list_fields_are_sent_as_lists(http, op, name, value, sent):
    getattr(OPS, op)(dict(CONFIG), {"name": "n", name: value})
    assert json.loads(http.last["data"]).get(name) == sent
