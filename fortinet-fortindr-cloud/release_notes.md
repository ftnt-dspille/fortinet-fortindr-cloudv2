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