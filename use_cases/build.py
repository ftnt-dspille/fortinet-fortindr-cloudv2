#!/usr/bin/env python3
"""Build the use-case collection into the connector's playbooks.json.

The source is use_cases/playbooks.yaml. The output is one more collection in
fortinet-fortindr-cloudv2/playbooks/playbooks.json, next to the Data Ingestion
collection, which this script never touches.

The compile needs the lab's catalog (--instance NAME), because the alerts
module fields the playbooks read (ruleName, reportingDeviceName) exist only on
a box where the connector is installed. Connector steps are then normalised to
the portable default-configuration sentinel (config: ''): every step in the
source already says so, and a per-appliance configuration id must never reach
the bundle. The build refuses any other value and any non-standard picklist
reference.

Usage:  python3 use_cases/build.py --instance <pyfsr-instance-name>
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
# One collection per source file: playbooks.yaml plus every pb_<theme>.yaml.
YAML_FILES = [HERE / "playbooks.yaml"] + sorted(HERE.glob("pb_*.yaml"))
JSON_OUT = REPO / "fortinet-fortindr-cloudv2" / "playbooks" / "playbooks.json"
CONNECTOR = "fortinet-fortindr-cloudv2"
FSRPB = pathlib.Path.home() / "PycharmProjects" / "fsr-playbook-framework" / ".venv" / "bin" / "fsrpb"
# Only these reference families may appear in the bundle. Picklists are the
# standard FortiSOAR ones (the comment-type picklist); anything else is a
# box-specific id.
ALLOWED_REFS = ("picklists", "workflow_collections", "workflow_steps", "workflow_step_types")
# A use-case collection must never be picked up by the Data Ingestion Wizard.
INGESTION_TAGS = {"dataingestion", "fetch", "ingest", "create"}


def _compile(instance, yaml_in, out_path):
    cmd = [str(FSRPB), "compile", "--instance", instance, str(yaml_in), "-o", str(out_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        sys.exit(proc.returncode or 1)
    if proc.stdout.strip():
        sys.stderr.write(proc.stdout)


def _normalise_configs(doc):
    """Force every connector step to the default-configuration sentinel and say so."""
    changed = 0
    for collection in doc.get("data", []):
        for wf in collection.get("workflows", []):
            for st in wf.get("steps", []):
                args = st.get("arguments")
                if isinstance(args, dict) and args.get("connector") == CONNECTOR:
                    if args.get("config") not in ("", None):
                        changed += 1
                        args["config"] = ""
    return changed


def _check_portable(doc):
    offenders = []
    text = json.dumps(doc)
    for collection in doc.get("data", []):
        for wf in collection.get("workflows", []):
            for st in wf.get("steps", []):
                args = st.get("arguments")
                if isinstance(args, dict) and args.get("config") not in ("", None):
                    offenders.append(f"{wf.get('name')} / {st.get('name')}")
    for ref in re.findall(r"/api/3/([a-z_]+)/[0-9a-f-]{36}", text):
        if ref not in ALLOWED_REFS:
            offenders.append(f"unexpected reference family {ref!r}")
    if offenders:
        sys.stderr.write("refusing to write playbooks.json, not portable:\n  "
                         + "\n  ".join(sorted(set(offenders))) + "\n")
        sys.exit(2)


def _check_tags(collection):
    tags = set(collection.get("recordTags") or []) | set(collection.get("exported_tags") or [])
    bad = tags & INGESTION_TAGS
    if bad:
        sys.stderr.write(f"use-case collection carries ingestion tag(s) {sorted(bad)}\n")
        sys.exit(2)


def _yaml_connector_configs_are_default(yaml_in):
    """The YAML itself must not name a configuration: that is a per-appliance choice."""
    text = yaml_in.read_text(encoding="utf-8")
    named = [m for m in re.findall(r"^\s+config:\s*(.+)$", text, re.M) if m.strip() not in ("''", '""')]
    if named:
        sys.stderr.write(f"source names a configuration, not the default: {named}\n")
        sys.exit(2)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--instance", required=True, help="pyfsr instance whose catalog knows the connector")
    args = ap.parse_args()
    existing = json.loads(JSON_OUT.read_text(encoding="utf-8"))
    tags = list(existing.get("exported_tags") or [])
    for yaml_in in YAML_FILES:
        _yaml_connector_configs_are_default(yaml_in)
        with tempfile.TemporaryDirectory() as tmp:
            compiled = pathlib.Path(tmp) / "usecases.json"
            _compile(args.instance, yaml_in, compiled)
            doc = json.loads(compiled.read_text(encoding="utf-8"))
        fixed = _normalise_configs(doc)
        _check_portable(doc)
        collection = doc["data"][0]
        _check_tags(collection)
        name = collection["name"]
        kept = [c for c in existing.get("data", []) if c.get("name") != name]
        if not [c for c in kept if "Ingestion" in c.get("name", "")]:
            sys.exit("the Data Ingestion collection is missing from playbooks.json; refusing to write")
        existing["data"] = kept + [collection]
        for t in doc.get("exported_tags", []):
            if t not in tags:
                tags.append(t)
        print(f"{yaml_in.name}: collection {name!r} with {len(collection['workflows'])} playbook(s); "
              f"normalised {fixed} connector config value(s) to the default sentinel")
    existing["exported_tags"] = tags
    JSON_OUT.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {JSON_OUT.name}")


if __name__ == "__main__":
    os.umask(0o022)
    main()
