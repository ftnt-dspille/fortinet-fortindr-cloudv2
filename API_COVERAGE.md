# FortiNDR Cloud API coverage (connector vs official 2025 reference)

Source: official FNDN docs (file 460), downloaded to
`~/PycharmProjects/fndn-fortiapi-specs/downloads/FortiNDR-Cloud/` — Detections,
Investigation, Sensor, Entity API References. Auth is `IBToken <key>` (header; docs
also show a `cookie: IBToken=`). Regions: US `*.icebrg.io`, EU `*.fortindr.forticloud.com`.

## Covered (typed operations)
- Detections: GET /v1/detections (`get_detections`, `get_detection_alerts`),
  PUT /v1/detections/{uuid}/resolve (`resolve_detection`)
- Devices: GET /v1/devices (`get_devices_with_detection`)
- Events: GET /v1/events (`get_detection_events`)
- Rules: GET /v1/rules (`get_detection_rules`), GET /v1/rules/{uuid}
  (`get_detection_rule_details`), GET /v1/rules/{uuid}/events (`get_detection_rule_events`)
- Entity: GET /v2/entity/summary (`get_entity_summary`), GET /v1/entity/{e}/pdns
  (`get_entity_pdns`), GET /v2/entity/tracking/{ip,mac,hostname} (`get_entity_tracking`)
- Sensors/PCAP: GET /v1/pcaptasks (+{uuid}, /download/file) and
  PUT .../terminate, DELETE /v1/pcaptasks/{uuid}; `get_sensors`
- Telemetry: /v1/telemetry/{events,network_usage,packetstats}
- Annotations: /v2/annotation* (add/retrieve/modify/delete/bulk/by-entity)
- Generic: `execute_an_api_call` (can reach ANY endpoint below)

## BUG (pre-existing): wrong endpoint
- `get_detection_rule_indicators` calls `indicators/rule_counts`, which is NOT in the
  2025 API. Rule counts are GET /v1/rules/active_detection_counts and
  GET /v1/rules/detected_resolved_counts. This op likely 404s. Fix or repoint.

## GAPS — no typed operation (reachable only via execute_an_api_call)

### Detection tuning / response (high value for SOAR playbooks)
- Detection mute/unmute: PUT /v1/detections/{uuid}/mute, /unmute  (only resolve exists)
- Rule lifecycle: POST /v1/rules, PUT /v1/rules/{uuid}, DELETE /v1/rules/{uuid},
  PUT /v1/rules/{uuid}/{enable,disable,share}, POST /v1/rules/bulk/get/uuid
- Rule mute per account/device: PUT /v1/rules/{uuid}/account/{a}/{mute,unmute},
  GET/POST/PUT/DELETE /v1/rules/{uuid}/muted_devices[/{uuid}]
- Rule counts: GET /v1/rules/active_detection_counts, /detected_resolved_counts,
  /v1/rules/{uuid}/device_counts, /v1/rules/{uuid}/event_counts
- Muted devices: GET/POST/PUT/DELETE /v1/muted_devices[/{uuid}]
- Excluded devices: GET/POST/PUT/DELETE /v1/excluded_devices[/{uuid}]
- Subscriptions (alert delivery): GET/POST /v1/subscriptions,
  PUT/DELETE /v1/subscriptions/{uuid}, PUT .../{enable,disable}

### Investigation API — ENTIRE family uncovered (run NDR queries from SOAR)
- Investigations: GET/POST /v1/investigations, GET/PUT/DELETE /v1/investigations/{uuid},
  PUT /v1/investigations/{uuid}/status, POST /v1/investigations/bulk/read
- Notes:   POST/DELETE /v1/investigations/{uuid}/notes[/{uuid}]
- Queries: POST/DELETE /v1/investigations/{uuid}/queries[/{uuid}]  (async, <=15 min)
- Playbooks: GET /v1/playbooks[/{uuid}], POST/DELETE /v1/investigations/{uuid}/playbooks

### Entity extras
- IP blacklist tracking: GET/POST/PUT/DELETE /v2/entity/tracking/ip_blacklist[/{account}[/{ip}]]
- Bulk IP tracking: POST /v2/entity/tracking/bulk/get/ip
- Annotated inventory: GET /v2/annotated_entities, /v2/annotated_values

### Sensor extras
- GET /v1/history ; PUT /v1/sensors/ (update) ; sensor tags PUT/DELETE /v1/sensors/{id}/tags/{tag}

## Recommended adds (priority for a FortiSOC use case)
1. Detection mute/unmute + rule enable/disable/mute — alert triage & tuning from playbooks.
2. Fix `get_detection_rule_indicators` endpoint.
3. Rule/detection count ops — dashboards and enrichment.
4. Investigation + Query ops — pivot from an alert into an NDR hunt.
5. Subscriptions — manage what FortiNDR pushes.
