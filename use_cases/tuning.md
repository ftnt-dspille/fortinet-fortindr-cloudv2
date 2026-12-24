# FortiNDR Cloud v2 tuning and response playbooks

Source: `use_cases/pb_tuning.yaml`. Collection: "Sample - Fortinet FortiNDR Cloud v2 Use Cases - Tuning and Response - 1.2.15".
Tags: `fortinet-fortindr-cloudv2`, `usecase` (no ingestion tags). All connector steps use the default configuration (`config: ''`).

Every forward playbook has a companion that undoes it. Each playbook reads its result back from FortiNDR and
comments the outcome on the alert. Inputs that name a device or IP accept documentation-range addresses;
a blank CIDR falls back to the alert's source IP as a /32.

## Playbooks

### 1. Tune: Mute Noisy Device for This Rule

Problem: a rule keeps alerting for an expected device. Mutes that device for that rule only.

Chain: `create_rule_muted_device` (rule uuid, account UUID, CIDR, description via `additional_fields`) -> `get_rule_muted_devices` (confirm).

Rule uuid: read from the alert's `sourcedata` (the detection record carries `rule_uuid`). When absent, `get_detection_rules` is searched by the alert's rule name and only an exact name match is used.

Inputs: FortiNDR account UUID, CIDR (blank = alert source IP /32; a CIDR typed without a prefix gets /32), note.

Branches: missing account/CIDR -> comment, no write. Record has no rule uuid -> rule lookup by name -> no match -> comment, no write. Otherwise create, confirm, and comment "Confirmed" or "NOT confirmed".

Companion: **Tune: Unmute Device for This Rule** (`get_rule_muted_devices` -> `delete_rule_muted_device` -> confirm). It deletes only the entry whose CIDR matches. Not muted -> comment, nothing deleted.

### 2. Tune: Exclude a Scanner or Test Device

Problem: a scanner or test host should be removed from detection for the whole account.

Chain: `create_excluded_device` (account, CIDR, description) -> `list_excluded_devices` (confirm).

Inputs: account UUID, CIDR (blank = alert source IP /32), description (blank = names the alert).

Companion: **Tune: Remove Excluded Device** (`list_excluded_devices` -> `delete_excluded_device` by the matching uuid -> confirm). Not excluded -> comment, nothing deleted.

### 3. Tune: Mute or Unmute This Detection

Problem: one detection is a known false positive. Mute or un-mute that one detection.

Chain: `mute_detection` or `unmute_detection` (the alert's source id is the detection uuid) -> `get_detections` filtered by the alert's device IP -> comment.

Inputs: action (Mute / Unmute), optional mute comment.

Result rule: the outcome is judged by the read-back, not by the call. `mute_detection` against an unknown detection returns HTTP 200 with `{"message": "Not Found"}`, so a step that only checks for success would falsely report a mute. The comment says "muted" only when the detection appears in the device's detection list with `muted: true` (or `muted: false` for unmute).

Branches: no detection uuid -> comment, nothing called. Action other than Mute/Unmute -> comment. Otherwise call, read back, comment.

No companion: the action is itself the undo (choose Unmute).

### 4. Respond: Add Alert IP to NDR IP Blacklist Tracking

Problem: track an IP as blacklisted in FortiNDR entity tracking.

Chain: `add_ip_blacklist` (account UUID, IP) -> `get_ip_blacklist` (confirm listed).

Inputs: account UUID, IP to list (Alert source IP / Alert destination IP / Custom IP, plus the custom IP).

Branches: no account or no IP (for example the alert has no destination IP) -> comment, no write.

Companion: **Respond: Remove IP from NDR IP Blacklist**. It reads the blacklist first and deletes only when the IP is listed; otherwise it comments "not listed". Then `delete_ip_blacklist` and a read-back.

### 5. Annotate: Label Alert Entities in FortiNDR

Problem: give an entity (IP or domain) from the alert a `tag` annotation, so the label shows in later FortiNDR views.

Chain: `retrieve_annotations` (value = label, looks for an existing tag) -> either reuse the existing annotation or `add_annotation` -> `add_or_replace_entities_to_annotation` (attach the entity) -> `retrieve_annotation_for_entities` (confirm).

Payload: `add_annotation` takes `{"name": "tag", "value": "<label>"}` (singular `value`); `values` is rejected by the API with HTTP 400 "unexpected field 'annotations.values'". Reads return `annotation.values` as a list.

Entity type: an entity made of digits and dots is `ip`, anything else `domain`.

Inputs: account UUID, label, entity (blank = alert source IP).

Branches: missing input -> comment. Existing tag -> attach. No tag -> create, then attach. A failed create -> "could not be created" comment (not exercised live; see below).

Companion: **Annotate: Remove Annotation** (`retrieve_annotation_for_entities` -> `delete_annotation` -> confirm). Deleting an annotation removes the tag from every entity it labels, not only the one named. The playbook description and comments say so. No tag on the entity -> comment, nothing deleted.

## Live evidence

Run on a lab tenant with the default configuration. Real alert used for reads and as the run record: an ingested alert (rule "Executable Binary or Script Downloaded from Dotted Quad"). All writes used documentation-range IPs (192.0.2.50, .51, .61) or the domain `tuning-test.example.com`. Three test alerts were created and deleted for branches that need a missing rule or detection uuid.

Deployed collection: 9 playbooks (uuid ids in the push log). Final consolidated pass on the final deploy, 26 runs, all finished with the expected steps:

| Run pk | Playbook | Case | Result |
|---|---|---|---|
| 1920259 | Mute | record rule uuid, 192.0.2.50 | confirmed listed |
| 1920260 | Unmute | 192.0.2.99 not muted | Report Not Muted, nothing deleted |
| 1920261 | Unmute | 192.0.2.50 | deleted, confirmed gone |
| 1920263 | Exclude | 192.0.2.50 | confirmed listed |
| 1920264 | Remove Excluded | 192.0.2.99 not excluded | Report Not Excluded |
| 1920266 | Remove Excluded | 192.0.2.50 | deleted, confirmed gone |
| 1920267 | Blacklist add | custom 192.0.2.50 | listed |
| 1920268 | Blacklist remove | 192.0.2.99 not listed | Report Not Listed |
| 1920269 | Blacklist remove | 192.0.2.50 | removed |
| 1920270 | Annotate | create tag, 192.0.2.50 | labelled |
| 1920272 | Annotate | reuse tag, 192.0.2.51 | labelled |
| 1920273 | Unannotate | remove tag (.50) | deleted; .51 also lost it |
| 1920274 | Unannotate | .51 no tag | Report No Tag |
| 1920275 | Annotate | domain entity | labelled, entity_type domain |
| 1920276 | Unannotate | remove domain tag | deleted |
| 1920277 | Mute | no account | Report Missing Input |
| 1920278 | Exclude | no account | Report Missing Input |
| 1920279 | Unannotate | no label | Report Missing Input |
| 1920280 | Mute | no rule uuid, no name match | Report No Rule |
| 1920281 | Unmute | no rule uuid, no name match | Report No Rule |
| 1920282 | Detection | Mute, fake detection uuid | NOT confirmed (read-back shows no such detection) |
| 1920283 | Detection | Unmute, fake detection uuid | NOT confirmed |
| 1920284 | Blacklist add | destination IP, alert has none | Report Missing Input |
| 1920285 | Detection | alert has no detection uuid | Report No Detection |
| 1920286 | Mute | rule by name lookup (Trickbot rule) | confirmed listed |
| 1920287 | Unmute | rule by name lookup | deleted, confirmed gone |

Earlier single runs on the same branches (1919964 to 1919971, 1919972 to 1919975, 1919977, 1919991 to 1920006, 1920111 to 1920171) were used to find and fix defects; they are superseded by the table above.

Defects found and fixed during the live work:
- Jinja `a.annotation.values` resolved to the dict method; changed to `a.annotation['values']`.
- Annotation create payload changed from `values` to `value` (API rejects `values`).
- Detection mute/unmute trusted the HTTP reply, which was 200 with "Not Found"; changed to a read-back.
- A CIDR typed without a prefix is now given /32.

Tenant snapshot (`list_muted_devices`, `list_excluded_devices`, `get_ip_blacklist`, `retrieve_annotations`), before the work and after the final pass: muted devices 1 -> 1 (the same pre-existing 5.5.5.5/32 entry), excluded 0 -> 0, blacklist empty -> empty, annotations 18 -> 18 with identical uuids. Diff: none.

## Not run live

- **Mute/Unmute detection success path.** Confirmed only as "NOT confirmed" on a fake detection uuid. A real detection would have to be muted, which the test rules forbid on pre-existing detections. The success comment depends on `get_detections` reporting `muted: true`; that field name is from the connector fixture and the detection list, not from a live mute. Needs Dylan's approval on a disposable detection.
- **Annotate "Report Not Created"** branch: not provoked live. Covered by the interpreter test only.
- **Rule lookup by name** finds only rules visible to the account. The 25-rule list does not include the Dotted Quad rule that the first alert uses, so the name lookup cannot resolve it. The record's `rule_uuid` path covers it.

## Tests

`tests/test_use_cases_tuning.py` (78 tests): structure for all nine playbooks (per-record start, comments on every step, default configuration only, operation and parameter names against info.json, no ingestion tags, every path ends in an End preceded by a comment on the alert, no lab values); interpreter runs for each playbook's branches with canned HTTP. `python3 -m pytest -q tests`: 428 passed, 5 skipped.
