# Sensor, posture and hunting playbooks

Source: `use_cases/pb_posture.yaml`, collection "Sample - Fortinet FortiNDR Cloud v2 Use Cases - Sensors and Posture - 1.2.15".
Structure is pinned by `tests/test_use_cases_posture.py`. Every playbook writes its outcome to the alert as a comment, except the scheduled one, which has no record.

## The playbooks

| Playbook | Run from | Question it answers | Writes to FortiNDR |
|---|---|---|---|
| Health: NDR Sensor and Telemetry Check | alert (optional sensor input) | Is FortiNDR still seeing traffic from the sensor that reported this alert? | Nothing (read only) |
| Health: Scheduled NDR Sensor Check | schedule (no record, no input) | Did any sensor go silent or get disabled? | Creates one alert, only when a sensor is unhealthy |
| Report: NDR Detection Posture Summary | alert (account UUID input) | How is the detection estate doing? | Nothing (read only) |
| Review: Detection Rule from Alert (Keep, Tune or Disable) | alert (optional rule UUID input) | Is this rule noisy or wrong, and should it stay on? | Disable only, after an explicit analyst choice |
| Review: Re-enable Detection Rule | alert (optional rule UUID input) | Turn a rule disabled in review back on | Enables the rule |
| Hunt: Devices That Triggered the Same Detection | alert (account UUID input) | Which other devices raised this rule? | Opens one investigation with a pivot query |
| Investigation: Close Out and Report | alert (account UUID input) | Is this alert's FortiNDR investigation still open? | Closes the newest matching investigation, after its queries settle |
| Shadow AI: Find AI Service Hits for Alert Device | alert (no input) | Is this device talking to AI services? | Nothing (read only) |

## Chain and inputs

- **Health (alert).** Reads the reporting sensor (the sensor named in the input, or every sensor when the alert names none). It takes the status flags, 24 hours of events and packets, account bandwidth, and the latest sensor change. Sensor flags are null on this tenant, so the verdict relies on zero telemetry in 24 hours. A failed read is reported as a check that did not run, never as healthy.
- **Health (scheduled).** Reads every sensor's flags and 24 hours of telemetry. A healthy tenant creates nothing. An unhealthy one creates one alert in the alerts module: High when a sensor is disabled, paused or decommissioned, Medium when a sensor went silent. The severity is a literal per create step, because a Jinja-computed picklist value does not resolve to the picklist entry.
- **Posture.** Reads active and detected/resolved counts and the top three rules by detections, with their event counts. Read only.
- **Review (keep, tune or disable).** The rule comes from the alert's `sourcedata` (`rule_uuid`), or from the rule UUID input. It reads the rule, its event and device counts and five recent events, and comments the review. The analyst then chooses Keep or Disable. Keep changes nothing. Disable turns the rule off, with the rule's name and UUID in the comment.
- **Review (re-enable).** Reads the rule's current state and name, then enables it and comments the before and after state.
- **Hunt.** Lists the devices that raised the rule (`get_detections` filtered by rule), looks up hostname and MAC for the first three, opens an investigation named `SOAR hunt: <alert> [alert <id> <stamp>]` with a pivot query on those devices, adds a note, and comments the result. The per-run stamp is needed because FortiNDR refuses a duplicate investigation name, even after a close.
- **Close Out.** Lists the open investigations of this alert (the exact Hunt name or the tagged name with this alert id), keeps the newest, and reads it. If queries are still queued or running, it stops and says so: FortiNDR refuses to close those. Otherwise it adds a closing note, closes the investigation, re-reads it, and comments the result. It never touches other investigations.
- **Shadow AI.** Asks FortiNDR for the device's detections that match AI-service rules or domains, and comments the services, the count, and the first and last times seen.

## Live results

Each branch was run on the lab tenant, against a real ingested alert or a throwaway test alert, and the outcome was checked in FortiNDR.

Proven:
- Health: healthy verdict; unhealthy verdict (silent sensor); lookup failed (unknown sensor id); all sensors (alert with no sensor name).
- Health (scheduled): a Medium alert was created and then deleted. The first run failed on the severity picklist and was fixed (see below).
- Posture: full report; missing account input.
- Review (keep, tune or disable): Keep branch; Disable branch from the rule override and from the alert's sourcedata, with the rule verified disabled in FortiNDR; no-rule branch.
- Review (re-enable): enable through the override and through the sourcedata, with the rule verified enabled again; no-rule branch.
- Hunt: happy path (two devices, one investigation with a query, a note, and a comment); no-devices branch; missing account input; no-rule branch.
- Close Out: queries-running branch (nothing closed, comment says so); close path (investigation closed, closing note recorded, status re-read as closed); no-match branch; missing account input.
- Shadow AI: no-hits branch; no-device branch.

Not proven live:
- Health (scheduled): High-severity branch, and the healthy (no alert) branch. On the lab tenant one sensor is always silent, so the healthy branch cannot occur there.
- Health: "focus sensor not in the list" branch.
- Shadow AI: hits branch. The tenant has no AI-service hits, so the summary path is untested.
- Posture: the rule-count branches with no rules (only the populated report ran).

## Fixes found during the live proof

- Scheduled playbook: the Jinja-templated severity was sent as a plain string and rejected by the picklist. It now uses a literal severity per create step.
- Review: the comments named the alert's rule, not the rule the playbook acted on. They now name the rule from the details step.
- Review (re-enable): the enable step had no read of the rule's state first. It now reads the rule before the enable, so the comment states what changed.
- Hunt: investigation names must be unique. The name now carries the alert id and a run stamp.
- Close Out: the closing note was added after the close, which FortiNDR refuses (a closed investigation cannot be edited). The note now comes first, the close second, the re-read last. The run also waits while queries run, instead of failing.

## Notes for operators

- Alert comments from other playbooks (the tuning playbooks) can appear in the same alert's timeline. The runs in this collection only show comments created after their own run starts.
- Some connector steps are `ignore_errors`. A run where one of them fails finishes with an error status, which is expected: the failure is recorded in the comment.
- Clone before customising: a connector upgrade re-imports sample collections and overwrites local edits.
