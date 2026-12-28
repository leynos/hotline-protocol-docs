"""Replay the public settings and roster bytes for the ten delayed logins."""

import json
import struct
from pathlib import Path

from native_plan import payload

OBSERVATIONS = (
    Path(__file__).resolve().parents[1]
    / "evidence/gap-remediation/2026-12-04/delayed-settings-01/observations.json"
)
NAME = b"RosterCase"
CONTROL = {102: NAME, 104: b"\x00\x07", 113: b"\x00\x00"}
CASES = {
    "control-start": {},
    "102-omitted": {102: None},
    "102-empty": {102: b""},
    "104-omitted": {104: None},
    "104-empty": {104: b""},
    "104-zero": {104: b"\x00\x00"},
    "113-omitted": {113: None},
    "113-empty": {113: b""},
    "113-zero": {113: b"\x00\x00"},
    "control-end": {},
}
SERVER_HEADERS = [
    [1, 0, 1, 0],
    [0, 109, 1, 0],
    [1, 0, 2, 0],
    [0, 354, 2, 0],
    [0, 122, 3, 0],
    [1, 0, 3, 0],
    [1, 0, 4, 0],
]


def test_delayed_settings_and_roster_bytes() -> None:
    """Check each settings input, the visible result and the two success replies."""
    cases = json.loads(OBSERVATIONS.read_text())["cases"]
    assert [case["case"] for case in cases] == list(CASES), "unexpected case order"
    for uid, case in enumerate(cases, start=1):
        variant = CASES[case["case"]]
        fields = CONTROL | variant
        settings = [(tag, value) for tag, value in fields.items() if value is not None]
        name = b"***" if 102 in variant else NAME
        icon = 0 if 104 in variant else 7
        roster = struct.pack(">4H", uid, icon, 0x12, len(name)) + name
        assert case["settings_body"] == payload(settings).hex(), case["case"]
        assert case["roster_body"] == payload([(300, roster)]).hex(), case["case"]
        assert case["server_headers"] == SERVER_HEADERS, case["case"]
        assert case["settings_ack"] == case["liveness_ack"] == "0000", case["case"]
