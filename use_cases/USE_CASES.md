# FortiNDR Cloud SOAR use cases (for soarshelf)

Three analyst-triggered playbooks (collection "Use Case - FortiNDR Cloud v2"), each an alert
Execute-menu action. Source of truth: `use_cases/playbooks.yaml`. Orchestrates FortiNDR Cloud
with the products already configured on the FortiSOC instance.

## 1. Contain Device at FortiGate  (FortiNDR -> FortiGate)
Button "FortiNDR: Contain at FortiGate" on an alert. Reads the alert `sourceIp` (the detection's
`device_ip`), quarantines it on FortiGate (`block_ip_new`, Quarantine Based, 12h default), comments.
Companion "Release at FortiGate" (`unblock_ip`). Config: the FortiGate configuration.

## 2. Isolate Host via FortiEDR  (FortiNDR -> FortiEDR)
Button "FortiNDR: Isolate host (FortiEDR)". Looks up the FortiEDR collector by the alert IP
(`get_collector_list` ips=), and if found isolates it (`isolate_collector` type=Name). Companion
"De-isolate host". Config: the FortiEDR configuration.

## 3. Hunt from Alert (Investigation)  (FortiNDR Investigation API)
Button "FortiNDR: Hunt from alert" (inputs: account_uuid, optional hunt_indicator; defaults to the
alert IP). Creates an NDR investigation (`create_investigation`), runs an async IQL query
`dst.ip = <ind> OR src.ip = <ind>` (`create_investigation_query`), and adds a note
(`add_investigation_note`). Showcases the new Investigation ops (1.2.3). Config: FortiNDR Cloud.

## Status / gate
- Authoring validated (step wiring sound). Offline compile is blocked only by environment facts:
  end steps compile to `cyops_utilities no_op` (hidden from the FortiSOC catalog but present at
  runtime) and the connector configs must exist on the box.
- BEFORE soarshelf (per the validate-before-shelf rule): once a FortiNDR Cloud API key exists,
  create the "FortiNDR Cloud" config on the target instance, compile `--instance <alias>`, import the collection,
  and live-run all three (+ companions). Then capture pictures and publish to soarshelf.
- FortiGate config resolves on an agent; set `on_remote` to the correct agent at deploy if the
  hub/agent ambiguity warning appears.
