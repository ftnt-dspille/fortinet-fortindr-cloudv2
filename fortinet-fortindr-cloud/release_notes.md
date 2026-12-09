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