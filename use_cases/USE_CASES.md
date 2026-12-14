# FortiNDR Cloud v2 use-case playbooks

Source: `use_cases/playbooks.yaml`. Build: `python3 use_cases/build.py --instance <pyfsr-instance>`
(writes the collection into `fortinet-fortindr-cloudv2/playbooks/playbooks.json`, next to the
untouched Data Ingestion collection). Collection: "Sample - Fortinet FortiNDR Cloud v2 Use Cases - 1.2.14".

The collection is tagged `fortinet-fortindr-cloudv2` and `usecase` only. It carries none of the
ingestion tags (`dataingestion`, `fetch`, `ingest`, `create`), so the Data Ingestion Wizard never offers it.

Every connector step uses the connector's default configuration (`config: ''`). Set the FortiNDR Cloud
configuration as the connector default on the appliance before running these playbooks.

## Shipped

### Hunt: Open NDR Investigation for Alert

Execute-menu action on an alert. Asks for the FortiNDR account UUID, then:

1. Reads the alert's source IP (the indicator) and rule name.
2. Opens an investigation (`create_investigation`), named after the alert.
3. Starts an IQL activity query for the indicator (`create_investigation_query`). FortiNDR runs it
   asynchronously, for up to 15 minutes.
4. Adds a note that ties the investigation to the alert (`add_investigation_note`).
5. Comments the investigation UUID on the alert.

Without a source IP or without an account UUID it comments the reason and opens nothing.

Operations chained: `create_investigation`, `create_investigation_query`, `add_investigation_note`.

### Enrich: NDR Entity Intel and Device History for Alert

Execute-menu action on an alert. Read only, changes nothing in FortiNDR:

1. Entity summary for the device IP (`get_entity_summary`).
2. Entity tracking for the IP: hostname, MAC and vendor (`get_entity_tracking`).
3. Passive DNS names the IP resolved (`get_entity_pdns`).
4. The reporting sensor named on the alert (`get_sensors`).
5. Other detections on the device IP (`get_detections`).

Each lookup runs with `ignore_errors`, so a failed lookup is reported on the alert and the rest still run.
Without a device IP it comments that nothing was enriched.

Operations chained: `get_entity_summary`, `get_entity_tracking`, `get_entity_pdns`, `get_sensors`, `get_detections`.

## Tests

`tests/test_use_cases.py` walks every path of both shipped playbooks through a small interpreter, with the
operations' HTTP calls answered by canned responses. Run with `python3 -m pytest -q tests`.

## Deferred (not compiled)

`use_cases/deferred/playbooks.yaml` holds the containment and Shadow AI designs. None of them could be run
live on the lab box yet, so none ship. See the header of that file for what each needs:

- Contain / Release at FortiGate
- Isolate / De-isolate via FortiEDR
- Shadow AI: NDR + DLP


## More playbooks

Three more collections, each described in its own file with the operation chain, inputs, branches and
what was run live:

- `evidence.md`: Evidence and triage (4 playbooks), source `pb_evidence.yaml`.
- `tuning.md`: Tuning and response (9 playbooks, each with an undo), source `pb_tuning.yaml`.
- `posture.md`: Sensors and posture (8 playbooks), source `pb_posture.yaml`.

Rebuild all four collections with `python3 use_cases/build.py --instance <pyfsr-instance>`.
