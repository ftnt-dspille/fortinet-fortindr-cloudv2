# FortiNDR Cloud v2 evidence and triage playbooks

Source: `use_cases/pb_evidence.yaml`. Collection: "Sample - Fortinet FortiNDR Cloud v2 Use Cases - Evidence - 1.2.15"
(tags `fortinet-fortindr-cloudv2` and `usecase`, no ingestion tags). `use_cases/build.py` compiles every
`pb_*.yaml` next to `playbooks.yaml`. Connector steps use the default configuration (`config: ''`).
The alert's Source ID is the FortiNDR detection UUID, and `reportingDeviceName` is the sensor.

Tests: `tests/test_use_cases_evidence.py` walks every path of the four playbooks with canned responses
shaped like the live outputs. Run with `python3 -m pytest -q tests`.

## 1. Evidence: Attach NDR Detection Events to Alert

Problem: the alert says what matched, but the analyst needs the flows and URIs behind it.

Chain:
1. `get_detection_events` (detection UUID, limit 100, ignore_errors).
2. `cyops_utilities.create_file_from_string`: the events response as `ndr-events-<uuid>.json`.
3. `cyops_utilities.upload_file_to_cyops` (create_attachment): the attachment record.
4. `update_record` on the alert: links the attachment (`attachments`, manyToMany).
5. Comment: event count (of total), first and last seen, top event types.

Branches: no detection UUID, no events (or lookup failed), file not written, no attachment record,
link failed (comment says the file is not linked), success.

Live (txph58, alert 33d7011f, sensor gdm14): run pk 1920141 finished; the path was Start, Set Context,
Have Detection, Get Detection Events, Have Events, Summarize Events, Build Event File, Have Event File,
Create Event Attachment, Have Attachment, Link Event Attachment, Have Link, Comment Attached, End.
Earlier deploy: run 1919955 (same path). Test comments and attachments were deleted afterwards.

Not run live: no-detection, no-events, file, attachment and link failure branches (offline only).

## 2. Evidence: Find and Attach PCAP for Alert

Problem: a detection is a claim until the packets are in hand.

Chain:
1. `get_detection_events` (limit 1): the detection's rule UUID. The API sorts a device's detections
   by first seen and caps the page, so the rule is needed to keep the list short enough to find the detection.
2. `get_detection_alerts` (device IP, rule UUID, active and resolved, max_results 0 = all): the detection's
   first and last seen (its window).
3. `get_pcap_tasks` (sensor_id = `reportingDeviceName`, page_size 100).
4. Covering task: on the sensor, and its requested window overlaps the detection window.
5. With a covering task that has files: `download_pcap_task_file` (creates a FortiSOAR attachment and
   returns the attachment record), `update_record` link, comment.

Branches: no detection UUID or device IP; no rule (window unknown); detection not found in its rule
list; no covering task (comment names the sensor and window to capture); covering task without files
(comment names its status); download with no attachment record; download linked or not linked.

Live (txph58, alert 33d7011f): run pk 1920154 finished, path to "Report No Capture" (window
2026-12-14T09:14:56Z, sensor gdm14, no covering task). Run 1919989 covered the window lookup.

Not run live: covering with files and the download branch. This tenant has no PCAP-capable sensor and no
task with files. The download step follows the output of `download_pcap_task_file` (the attachment
record, as returned by `upload_file_to_cyops` with create_attachment), and its branch logic is tested
offline only. The covering-without-files branch is also not run live.

## 3. Triage: Detection Context Pack for Alert

Problem: is this real or noise? One run gathers what the rule means, how noisy it is, who else it hit and
what FortiNDR knows about the device, then writes one comment. It changes nothing else.

Chain:
1. `get_detection_events` (limit 1): rule UUID.
2. `get_detection_alerts` (device IP, rule UUID, max_results 0): this detection's status, span, event count
   and muted flag.
3. `get_detection_rule_details`: name, category, severity, confidence, enabled, description.
4. `get_rule_event_counts` and `get_rule_device_counts`: how noisy the rule is over time.
5. `get_detection_alerts` (rule UUID only, max 200): other devices this rule fired on.
6. `get_entity_summary` (device IP).
7. `Summarize Context` builds the parts; `Write Context Comment` posts the one comment.

Deviation from the brief: "who else hit it" uses the rule-scoped detection list. `get_devices_with_detection`
has no rule filter, so it would list account-wide devices. The rule list is capped at 200 (oldest first),
so the device count is a floor for a noisy rule.

Branches: no detection UUID or device IP; no rule; every lookup is `ignore_errors`, and a failed lookup
shows as a gap in the comment.

Live (txph58, alert 33d7011f): run pk 1920173 finished (earlier run 1920118 with the same data: rule
"Executable Binary or Script Downloaded from Dotted Quad", 10 device hits across 10 buckets, 6 devices on the
rule, entity tagged NESSUS SCANNER). Test comments were deleted afterwards.

Not run live: no-rule and no-detection branches. Offline only.

## 4. Close the Loop: Resolve Detection in FortiNDR

Problem: the analyst's decision should reach FortiNDR too. The playbook asks for the resolution (the four
values `resolve_detection` accepts) and an optional comment, resolves the alert's detection, and comments the
outcome. FortiNDR does not confirm the success message: the resolution counts only when the response says
"Successfully resolved".

Inputs: `resolution` (select, required), `resolution_comment` (textarea). Delivered as top-level trigger
keys (`env`), read from `vars.input.params`.

Chain: `resolve_detection` (ignore_errors), then a confirmation decision, then a comment.

Live: run pk 1920183 (no-detection branch, on a test alert with no Source ID, since deleted). It confirmed
the inputs reached the run (`resolution: False Positive` in Set Context) and that nothing was resolved.

Not run live: the resolve call itself. There is no safe own detection to resolve: a resolve cannot be undone
through this connector (no unresolve operation; mute and unmute are different objects), so running it would
change a real tenant detection. The confirmation branch is tested offline only.

## Lint warnings (compile)

`fsrpb compile` reports three `jinja_undefined_variable` warnings for `t`, `n` and `loop` in Summarize
Events. They are the loop variables of the top-event-types expression, which runs live (`http (1)`).
`fsrpb validate` run without `--instance` reports unknown connector and field names; those come from the
default catalog and are not real. The live compile is the authority.

## Files

- `use_cases/pb_evidence.yaml` (new)
- `tests/test_use_cases_evidence.py` (new)
- `use_cases/evidence.md` (new, this file)
