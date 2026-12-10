# Fortinet FortiNDR Cloud v2 connector for FortiSOAR

Connect FortiSOAR to FortiNDR Cloud. The connector reads detections, rules, sensors,
telemetry and entity intelligence, changes rules and devices, runs investigations, and can
bring FortiNDR detections into FortiSOAR as alerts on a schedule.

## What you can do

- **Ingest detections as alerts.** A Data Ingestion wizard setup pulls FortiNDR detections
  into the Alerts module. Each detection becomes one alert, with its own rule name, severity,
  MITRE ATT&CK IDs, device IP and indicators.
- **Investigate.** Look up detections, detection events, rule details, sensors, telemetry,
  entity summaries and passive DNS. Download or stop PCAP tasks.
- **Tune rules and devices.** Mute or unmute detections, create, update, enable, disable and
  share rules, and manage muted and excluded devices, the IP blacklist and subscriptions.
- **Work in investigations.** Create investigations, run queries, add notes and playbooks, and
  read results in bulk.
- **Annotate.** Add, read, change and remove annotations on entities.
- **Call any endpoint.** Execute an API Request reaches any FortiNDR Cloud endpoint the typed
  operations do not cover.

## Before you start

You need:

- A FortiNDR Cloud API key, with access to the account you want to use.
- The account UUID of that account.
- The region your FortiNDR Cloud tenant runs in (US or EU).

## Configure the connector

Create a configuration under **Connectors**, then fill in:

| Field | What to enter |
|---|---|
| Cloud Region | **US Region** or **EU Region**, matching your tenant. |
| API Key | Your FortiNDR Cloud API key. The field is masked in FortiSOAR. |
| Account UUID | The account the operations act on. Used as the default for list and create calls. |
| Verify SSL | Leave on unless your network inspects TLS. |

Run the health check. The configuration shows **Available** when the key and account work.

## Operations

Each operation has a title and a short description in FortiSOAR. The full list of endpoints
and how each one maps to an operation is in `API_COVERAGE.md` in the source repository.

| Group | Operations |
|---|---|
| Detections | Get Detections List, Get Detection Alerts (Enriched for Ingestion), Get Detection Events, Get Devices with Detection, Resolve Detection, Mute Detection, Unmute Detection |
| Rules | Get Detection Rules List, Get Detection Rule Details, Get Detection Rule Events List, Get Detection Rule Indicators, Get Rules By UUID, Create Rule, Update Rule, Delete Rule, Enable Rule, Disable Rule, Share Rule, Mute Rule For Account, Unmute Rule For Account |
| Rule counts | Get Active Detection Counts, Get Detected Resolved Counts, Get Rule Device Counts, Get Rule Event Counts |
| Rule muted devices | Get Rule Muted Devices, Create Rule Muted Device, Update Rule Muted Device, Delete Rule Muted Device |
| Muted and excluded devices | List Muted Devices, Get Muted Device, Create Muted Device, Update Muted Device, Delete Muted Device, List Excluded Devices, Get Excluded Device, Create Excluded Device, Update Excluded Device, Delete Excluded Device |
| Subscriptions | List Subscriptions, Create Subscription, Update Subscription, Delete Subscription, Enable Subscription, Disable Subscription |
| Entities and IP | Get Entity Tracking, Get Entity Summary, Get Passive DNS Details, Bulk Get IP Tracking, Get IP Blacklist, Add IP Blacklist, Update IP Blacklist, Delete IP Blacklist |
| Annotations | Add Annotation, Retrieve Annotations, Modify Annotation, Delete Annotation, Retrieve Annotation for Entities, Add or Replace Entities to Annotation, Get Annotated Entities, Get Annotated Values |
| Sensors and telemetry | Get Sensors List, Update Sensor, Add Sensor Tag, Delete Sensor Tag, Get Sensor History, Get Telemetry Events, Get Telemetry Bandwidth, Get Telemetry Packetstats |
| PCAP tasks | Get PCAP Tasks, Download PCAP Task File, Terminate PCAP Task, Delete PCAP Task |
| Investigations | List Investigations, Get Investigation, Create Investigation, Update Investigation, Update Investigation Status, Delete Investigation, Bulk Read Investigations, Create Investigation Query, Delete Investigation Query, Add Investigation Note, Delete Investigation Note |
| Playbooks | List Playbooks, Get Playbook, Add Investigation Playbook, Delete Investigation Playbook |
| Generic | Execute an API Request |

## Dropdowns

Where an operation takes a rule, sensor, investigation, playbook, subscription or muted
device, the field is a dropdown. It lists the items in your account. Pick one and the
connector uses its ID. You can still type an ID directly.

## Data ingestion

FortiNDR Cloud detections reach FortiSOAR through the **Data Ingestion** wizard. Choose the
FortiNDR Cloud v2 connector, its configuration, and the Get Detection Alerts operation.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| Detection Status | active | Which detections to ingest: **active**, **resolved**, or both. |
| Backfill | 7 days | How far back the first run reaches. Later runs start where the last one stopped. |
| Maximum records per run | 1000 | The most detections one run fetches. If a window holds more, the run keeps the first 1000 and the watermark still moves on, so the rest of that window is not ingested. Shorten the schedule interval or raise the cap if you see this. |
| Lag | 5 minutes | Detections created in the last five minutes are left for the next run, so none are missed while FortiNDR is still writing them. |

### How a detection becomes an alert

Each detection is one alert. The connector joins every detection to its own rule before
anything reaches FortiSOAR, so each alert shows the right rule.

| Alert field | Filled from |
|---|---|
| Name | The detection's alert name (the rule name). |
| Source | **Fortinet FortiNDR Cloud v2**. |
| Source ID | The detection UUID. Re-reading a detection updates its alert, so nothing is duplicated. |
| Severity | Critical, High, Medium or Low from the rule. Anything else becomes Medium. |
| Status | Open for active detections, Closed for resolved ones. Set when the alert is created and not changed afterwards, so an analyst's triage stays. |
| Source IP | The device IP. |
| MITRE ATT&CK ID | The rule's ATT&CK technique IDs. |
| Description | The rule description with the detection's confidence, category, host, user, event count, first and last seen times, and its indicators. |
| Source data | The detection record as FortiNDR returned it. |

The watermark moves forward only after the alerts are written. If a run fails part way,
the next run reads the same window again.

## Use cases

The use-case playbook definitions are in the repository under `use_cases/`. They are not
part of the connector package, so import them as needed. They go into the collection
"Use Case - FortiNDR Cloud v2". Each one is started from an alert.

| Use case | What it does | You need |
|---|---|---|
| Contain Device at FortiGate | Quarantines the alert's source IP on FortiGate for 12 hours and adds a comment. A companion playbook releases the IP. | A FortiGate configuration on the FortiSOAR instance. |
| Isolate Host via FortiEDR | Finds the FortiEDR collector that matches the alert's IP and isolates it. If none matches, it adds a comment and stops. A companion playbook de-isolates. | A FortiEDR configuration on the FortiSOAR instance. |
| Hunt from Alert (Investigation) | Opens a FortiNDR investigation, runs an activity query on the alert's IP (or a hunt indicator you enter), and adds a note. If the alert has no IP and you give no indicator, it opens nothing. | This connector's FortiNDR Cloud v2 configuration. |

## Pictures

![The connector's Configurations tab at version 1.2.5, with the region, API token and verify SSL fields (the account UUID is masked)](images/01-configuration.png)

![The connector's Actions and Playbooks tab, listing the FortiNDR Cloud v2 operations](images/02-operations.png)

![The Alerts list with FortiNDR Cloud v2 detections, showing each rule name and severity](images/04-ingested-alerts.png)

![An ingested FortiNDR alert with its source, source ID, status, MITRE ATT&CK IDs and description](images/05-alert-record.png)

![The Hunt from Alert playbook on the canvas: a manual start, a decision on the alert's indicator, then the FortiNDR investigation steps](images/06-use-case.png)

## Known limits

- **Tenant on alerts.** Ingested alerts do not set a tenant. On a multi-tenant FortiSOAR,
  check the tenant of the ingested alerts before you rely on them.
- **PCAP download.** The download operation returns the file as an attachment. A successful
  download has not been run against a tenant that holds a finished PCAP, so check the first
  one you fetch.
- **Investigation creation.** The response shape of Create Investigation was not captured
  live. The hunt use case reads the new investigation's UUID from it, so check the first run.
- **Sensor update.** Update Sensor is part of the reference but has not been run against a tenant.
- **Data Ingestion list.** On a FortiSOAR 8.0.1 test box, a connector installed from a package
  file did not appear in the Data Ingestion list, and its Summary tab has no ingestion entry.
  The connector record's `ingestion_supported` stayed false, even though the package's
  `info.json` sets it to true. The install path drops that key from `info.json`. Connectors
  installed from Content Hub do get the flag. No supported API sets it, so the ingestion
  wizard is not reachable from the list for a package install. The ingestion runs still work
  when the data-import row is bound to the configuration; the Fetch and Ingest playbooks
  were run and wrote alerts.
