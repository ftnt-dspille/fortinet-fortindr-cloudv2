# FortiNDR Cloud ingestion redesign

## Why
The shipped ingestion fans out: Fetch Detection Rules -> Fetch Detections *by rule* ->
Create, plus sample-data branches. The Create step then maps every alert from
`rules[0]` (the first rule in the page), so most alerts show the wrong rule name,
severity, description and MITRE id. Host, user, indicators and counts are never mapped.

## New shape: one windowed call, 1:1 mapping
Use the connector op `get_detection_alerts` (v1.2.2+). It pulls detections for the
window with rules+indicators included, joins each detection to its OWN rule by
`rule_uuid`, flattens indicators, and returns a flat `alerts[]`. No per-rule loop.

Framework chain (fsr_playbooks.ingestion_template):
- Fetch: `get_detection_alerts`
    created_start_date = {{vars.window_from}}
    created_end_date   = {{vars.curr_timestamp}}
    status             = {{analyst status}}
    max_results        = {{vars.max_items}}
  records_path = "alerts"
- Ingest Create Record (module: alerts), upsert on sourceId:
    name         : {{vars.item.hostname or vars.item.device_ip}} : {{vars.item.rule_name}}
    source       : FortiNDR Cloud
    sourceId     : {{vars.item.uuid}}            # natural key
    severity     : {{vars.item.rule_severity | resolveRange(severity_map)}}
    status       : {{vars.item.status | resolveRange(status_map)}}   # create-only
    sourceIp     : {{vars.item.device_ip}}
    mitreattackid: {{vars.item.mitre_attack_ids | join(', ')}}
    description  : rule_description + table(confidence, category, host, user,
                   event_count, first_seen, last_seen, indicators)
    sourcedata   : {{vars.item | toJSON}}
  create_only_fields: status, state  (re-pull never resets analyst triage)
- Watermark last_pull_time advances to curr_timestamp AFTER Create (failed write re-reads).

severity_map: low->Low, moderate->Medium, high->High
status_map:   active->Open, resolved->Closed

## Indicators
`vars.item.indicators` is a flat [{type, value}] list (ip/domain/hash/...). Map to the
Indicators module and link to the alert, or render in the description table.

## Status (1.2.4)
Implemented. The spec is `playbooks/ingestion_spec.py` (generates `playbooks/ingestion.yaml`; the package
`fortinet-fortindr-cloudv2/playbooks/playbooks.json` is compiled from it). The connector does the joining,
flattening, filter normalisation, severity/status preparation and paging; the Create Record is a 1:1 map.
Live C1-C4 proof on a FortiSOAR lab box: see `docs/live-record.json`. The region host and account are taken
from the configuration, not from this document.
