"""Read-only live checks against a FortiNDR Cloud tenant.

Skipped unless the environment provides the credentials:
    FORTINDR_API_KEY       the IBToken API key (never printed)
    FORTINDR_ACCOUNT_UUID  the account UUID to scope list calls
    FORTINDR_REGION        optional, "US Region" (default) or "EU Region"

Only GET-style list calls run here. Nothing is created, changed or deleted.
"""
import os

import pytest

from conftest import OPS

API_KEY = os.environ.get("FORTINDR_API_KEY")
ACCOUNT = os.environ.get("FORTINDR_ACCOUNT_UUID")
REGION = os.environ.get("FORTINDR_REGION", "US Region")

pytestmark = pytest.mark.skipif(not (API_KEY and ACCOUNT), reason="set FORTINDR_API_KEY and FORTINDR_ACCOUNT_UUID")


def _config():
    return {"cloud_region": REGION, "api_key": API_KEY, "account_uuid": ACCOUNT, "verify_ssl": True}


@pytest.mark.parametrize("operation", ["get_sensors", "list_playbooks", "get_detection_rules", "list_subscriptions"])
def test_read_only_list_returns_a_mapping(operation):
    result = OPS.operations[operation](_config(), {})
    assert isinstance(result, dict)


def test_picker_source_returns_labels_with_bare_ids():
    labels = OPS.operations["list_playbook_options"](_config(), {})
    assert isinstance(labels, list)
    for label in labels:
        assert label.endswith("]") and " [" in label
