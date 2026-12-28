"""Release hygiene over every tracked file: public-repo rules that must never regress.

No lab hosts or real addresses, no non-placeholder account UUIDs, no typographic dashes
(FortiSOAR loads sources as latin-1), and every tracked text file encodes cleanly.
"""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".py", ".md", ".json", ".yaml", ".yml", ".txt", ".toml", ".cfg", ".ini"}
# Private RFC 1918 space identifies a real site: none may appear (use the 192.0.2.0/24 documentation block).
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_PRIVATE_OK = ()
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_PLACEHOLDER_UUID = re.compile(r"^00000000-0000-(4000-8000|0000-0000)-")
# The recorder replaces every UUID in a saved answer with a version 5 one made from a private key; FortiNDR Cloud's own
# are version 4. Only the recordings may hold them.
_RECORDED = "tests/mockpack/"
_REPLACED_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
# The compiled playbook collection carries workflow IDs generated from step names: not account data.
_GENERATED_ID_FILES = {"fortinet-fortindr-cloudv2/playbooks/playbooks.json"}
_DASHES = re.compile("[\u2013\u2014]")


def _tracked_text_files():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [ROOT / f for f in out.splitlines() if Path(f).suffix in TEXT_SUFFIXES]


FILES = _tracked_text_files()


def test_there_are_tracked_files_to_scan():
    assert len(FILES) > 20


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_file_is_latin1_clean_and_has_no_typographic_dashes(path):
    text = path.read_text(encoding="utf-8")
    text.encode("latin-1")  # raises if a character is outside latin-1
    assert not _DASHES.search(text), "en/em dash found"


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_file_has_no_real_addresses_or_account_uuids(path):
    text = path.read_text(encoding="utf-8")
    for m in _IPV4.finditer(text):
        addr = m.group(0)
        private = addr.startswith(("10.", "192.168.")) or re.match(r"172\.(1[6-9]|2\d|3[01])\.", addr)
        assert not private or addr.startswith(_PRIVATE_OK), f"private address {addr}"
    if str(path.relative_to(ROOT)) in _GENERATED_ID_FILES:
        return
    recorded = path.relative_to(ROOT).as_posix().startswith(_RECORDED)
    for m in _UUID.finditer(text):
        assert _PLACEHOLDER_UUID.match(m.group(0)) or (recorded and _REPLACED_UUID.match(m.group(0))), "non-placeholder UUID"
