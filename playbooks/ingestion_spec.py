#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Fortinet FortiNDR Cloud.

Built from fsr_playbooks.ingestion_template (the framework's three-playbook chain: Init Macros,
Fetch, Ingest). Everything comes from the spec; there is no post-processing.

Design: complicated logic lives in the connector, the playbook stays simple.

* Fetch calls ONE connector op, get_detection_alerts, with the watermark window, the analyst's
  detection-status filter and the cap. The op pages FortiNDR itself, joins each detection to its
  own rule, flattens the indicators, normalises the multiselect filter, and prepares the
  FortiSOAR-ready alert fields (name, severity, status, description).
* Create Record is a plain 1:1 field map. It upserts on sourceId (the detection uuid) so a re-read
  of a window updates in place. Status is create-only, so an analyst's triage is never reset.
* The watermark advances only after Create Record succeeds (the template's Update Last Pull Time).

Regenerate with the framework's interpreter (it owns the template and the ``yaml`` dumper):

    ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python playbooks/ingestion_spec.py

Then run ``python3 playbooks/build.py`` to compile both YAML sources into the package playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = HERE / "ingestion.yaml"
INFO = ROOT / "fortinet-fortindr-cloudv2" / "info.json"

CONNECTOR = "fortinet-fortindr-cloudv2"
LABEL = "Fortinet FortiNDR Cloud v2"

# Synthetic record: the Data Mapping preview and the offline mock both read it.
# Invented values only (documentation address space, example.com).
SAMPLE_ALERT = {
    "uuid": "00000000-0000-4000-8000-0000000000d1",
    "alert_name": "host-1.example.com : Executable Retrieved with Minimal HTTP Headers",
    "severity": "High",
    "alert_status": "Open",
    "description": "FortiNDR Cloud detection: Executable Retrieved with Minimal HTTP Headers\n"
                   "Device: 198.51.100.10 host-1.example.com\nMITRE ATT&CK: T1105",
    "device_ip": "198.51.100.10",
    "hostname": "host-1.example.com",
    "mitre_attack_ids_text": "T1105",
    "destination_ip": "203.0.113.50",
    "destination_domain": "evil.example.com",
    "url": "http://evil.example.com/payload",
    "rule_category": "Attack:Installation",
    "alert_type": "Malware",
    "sensor_id": "sensor-1",
    "first_seen_epoch": 1797240896,
    "last_seen_epoch": 1797240896,
    "created_epoch": 1797240900,
    "detection_url": "https://portal.example.com/detections/detection/00000000-0000-4000-8000-0000000000d1",
    "status": "active",
    "rule_name": "Executable Retrieved with Minimal HTTP Headers",
    "event_count": 3,
}

# The analyst-facing Start-form filter. Its type matches get_detection_alerts' status parameter
# (multiselect), so the wizard value reaches the op unchanged.
FETCH_START_FIELDS = [
    {"title": "Detection Status", "required": False, "editable": True, "visible": True,
     "type": "multiselect", "name": "detection_status", "value": ["active"],
     "options": ["active", "resolved"],
     "tooltip": "Which FortiNDR detections to ingest: active (default), resolved, or both."},
]

FETCH_DESCRIPTION = (
    "Reads the last-pull-time watermark and fetches the FortiNDR Cloud detections created since then "
    "(Get Detection Alerts, windowed on created_date). The connector pages the API, joins each "
    "detection to its own rule and prepares the alert fields, so the chain stays simple."
)

FETCH_COMMENT = (
    "Get Detection Alerts on the FortiNDR Cloud Detections API: created_start_date is the watermark "
    "(or now minus the backfill on a cold start), created_end_date is now minus the lag, status is the "
    "analyst's detection-status filter. The op pages the API itself; Maximum Records Per Run is the cap, "
    "and a window that reaches it fails the run rather than advancing the watermark past unread detections."
)


def build_spec(version: str) -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label=LABEL,
        module="alerts",
        source_id_field="uuid",
        records_path="alerts",
        name_template="{{ vars.item.alert_name | default('FortiNDR Cloud detection', true) | truncate(250) }}",
        description_template="{{ vars.item.description | default('', true) }}",
        # Plain 1:1 map: the connector classifies every value (destination, domain, URL, epoch times,
        # alert type), so no logic lives in the playbook.
        extra_fields={
            "sourceIp": "{{ vars.item.device_ip | default('', true) }}",
            "hostName": "{{ vars.item.hostname | default('', true) }}",
            "userName": "{{ vars.item.username | default('', true) }}",
            "destinationIp": "{{ vars.item.destination_ip | default('', true) }}",
            "destinationDomain": "{{ vars.item.destination_domain | default('', true) }}",
            "url": "{{ vars.item.url | default('', true) }}",
            "ruleName": "{{ vars.item.rule_name | default('', true) }}",
            "category": "{{ vars.item.rule_category | default('', true) }}",
            "occurrenceCount": "{{ vars.item.event_count | default(1, true) }}",
            "firstSeen": "{{ vars.item.first_seen_epoch | default('', true) }}",
            "lastSeen": "{{ vars.item.last_seen_epoch | default('', true) }}",
            "alertDetectionDate": "{{ vars.item.created_epoch | default('', true) }}",
            "reportingDeviceName": "{{ vars.item.sensor_id | default('', true) }}",
            "informationURL": "{{ vars.item.detection_url | default('', true) }}",
            "sourceTool": "FortiNDR Cloud",
            "mitreattackid": "{{ vars.item.mitre_attack_ids_text | default('', true) }}",
        },
        type_field="alert_type",
        type_map={t: t for t in ("Command and Control", "Lateral Movement", "Data Exfiltration", "Malware",
                                 "Reconnaissance", "Policy Violation")},
        severity_field="severity",
        severity_map={"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
        default_severity="Medium",
        # Status is create-only: set from the connector's prepared alert_status on create, never
        # rewritten on an update (the template's __fieldsToUpdate leaves it alone).
        create_only_fields={
            "state": '{{ "AlertState" | picklist("New") }}',
            "status": ('{% if vars.item.alert_status == "Closed" %}{{ "AlertStatus" | picklist("Closed") }}'
                       '{% else %}{{ "AlertStatus" | picklist("Open") }}{% endif %}'),
        },
        sample_record=SAMPLE_ALERT,
        backfill_days=7,
        max_items=1000,
        lag_seconds=300,
        version=version,
        collection=f"Sample - {LABEL} Ingestion - {version}",
        fetch_connector=CONNECTOR,
        fetch_operation="get_detection_alerts",
        fetch_params={
            "created_start_date": "{{ vars.window_from }}",
            "created_end_date": "{{ vars.curr_timestamp }}",
            "status": "{{ vars.detection_status }}",
            "max_results": "{{ vars.max_items }}",
        },
        fetch_start_fields=FETCH_START_FIELDS,
        fetch_description=FETCH_DESCRIPTION,
        fetch_comment=FETCH_COMMENT,
    )


def render() -> str:
    """The ingestion collection as YAML text (what ingestion.yaml holds)."""
    version = json.loads(INFO.read_text(encoding="utf-8"))["version"]
    doc = ingestion_template(build_spec(version))
    header = (
        f"# Data ingestion playbooks for {LABEL} ({CONNECTOR}).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template\n"
        "# (fetch_connector / fetch_operation / fetch_params / fetch_start_fields on the spec;\n"
        "# no post-processing). Fetch is the connector's get_detection_alerts operation, windowed on\n"
        "# created_date; Create Record upserts alerts on sourceId (the detection uuid).\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
