#### What's New in 1.2.3

Added 61 typed operations covering the gaps vs the official 2025 FortiNDR Cloud API:
- Detection response: Mute/Unmute Detection.
- Rule tuning: Create/Update/Delete Rule, Enable/Disable/Share Rule, Mute/Unmute Rule for Account, rule muted-devices CRUD, Get Rules By UUID.
- Counts: active-detection, detected/resolved, per-rule device and event counts.
- Devices: muted-devices and excluded-devices CRUD.
- Subscriptions: list/create/update/delete/enable/disable.
- Entity: IP blacklist CRUD, bulk IP tracking, annotated entities/values.
- Sensor: history, update, add/remove tags.
- Investigation API: investigations CRUD + status + bulk read, queries (run an NDR hunt), notes, playbooks list/add/remove.

Write operations accept any additional documented field via the `additional_fields` JSON input.
Note: the Investigations region host (investigations.icebrg.io / investigations.eu.fortindr.forticloud.com) follows the documented per-service host pattern; confirm against the FortiNDR Cloud API Getting Started Guide for your tenant.

#### What's New in 1.2.2

- Added operation **Get Detection Alerts (Enriched for Ingestion)** (`get_detection_alerts`): one paged, windowed pull that joins every detection to its OWN detection rule by `rule_uuid` (never `rules[0]`) and flattens `indicators[]` into `{type, value}`. Returns rule name/category/severity/confidence/description, both MITRE ATT&CK ids, host/user/device, counts and seen-times, ready for a 1:1 Data Ingestion alert mapping.

#### What's Fixed

- Get Detection Rules List, Get Detections List, Get Detection Rule Indicators and the event/sensor operations no longer fail with `'list' object has no attribute 'lower'` when Severity, Confidence, Status, Include or Interval arrive as a list (the Data Ingestion settings pass multiselect lists). Strings, lists and nested lists are all accepted.

#### The following enhancements have been made to the Fortinet FortiNDR Cloud connector in version 1.2.0:

- Added the following new actions:
    - Add Annotation
    - Retrieve Annotations
    - Modify Annotation
    - Delete Annotation
    - Retrieve Annotation for Entities
    - Add or Replace Entities to Annotation
    - Execute an API Request
- The API currently does not support multiple values for the parameters `Severity`, `Confidence`, and `Category` in the action `Get Detection Rules List`.