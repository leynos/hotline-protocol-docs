"""Replay selected frames from the delayed-login private message witness."""

import json
import struct
from pathlib import Path

import pytest
from native_plan import packet, payload

EVIDENCE = (
    Path(__file__).resolve().parents[1]
    / "evidence/gap-remediation/2026-12-04/delayed-option-recipients-01"
    / "observations.json"
)
CASES = ["control-start", "absent", "refuse", "auto", "control-end"]
OPTIONS = [0, None, 1, 4, 0]


WORD = struct.Struct(">H")
FEEDBACK = {
    1: (2, b"Recipient does not accept private messages."),
    4: (4, b"fixture auto response"),
}


def test_delayed_settings_inputs_and_success_replies() -> None:
    """Verify settings, private message targets and correlated acknowledgements."""
    cases = json.loads(EVIDENCE.read_text())["cases"]
    assert [item["case"] for item in cases] == CASES, (
        "unexpected order of recipient cases"
    )
    for index, (case, option) in enumerate(zip(cases, OPTIONS, strict=True)):
        tx = 20 + 2 * index
        recipient = index + 2
        marker = f"fixture-{CASES[index]}"
        assert (case["sender_uid"], case["recipient_uid"]) == (1, recipient), case[
            "case"
        ]
        assert case["request_text"] == marker, case["case"]
        settings = [(102, b"Recipient"), (104, WORD.pack(7))]
        if option is not None:
            settings.append((113, WORD.pack(option)))
        if option == 4:
            settings.append((215, b"fixture auto response"))
        pm = [(103, WORD.pack(recipient)), (113, WORD.pack(1)), (101, marker.encode())]
        wire = case["wire_frames"]
        assert wire["recipient_settings"] == packet(121, 2, payload(settings)), case[
            "case"
        ]
        assert wire["sender_message"] == packet(108, tx, payload(pm)), case["case"]
        assert wire["send_ack"] == packet(0, tx, reply=1), case["case"]
        for field in ("sender_liveness_ack", "recipient_liveness_ack"):
            assert wire[field] == packet(0, tx + 1, reply=1), field


@pytest.mark.parametrize("index", range(len(CASES)), ids=CASES)
def test_delayed_message_notifications(index: int) -> None:
    """Check each side's notification frames against the expected recipient effect."""
    case = json.loads(EVIDENCE.read_text())["cases"][index]
    original = [
        (103, WORD.pack(1)),
        (102, b"Observer"),
        (113, WORD.pack(1)),
        (101, f"fixture-{CASES[index]}".encode()),
    ]
    expected_subject = [] if OPTIONS[index] == 1 else [original]
    expected_sender = []
    active_option = OPTIONS[index]
    if active_option is not None and active_option in FEEDBACK:
        flag, text = FEEDBACK[active_option]
        expected_sender.append([
            (103, WORD.pack(index + 2)),
            (102, b"Recipient"),
            (113, WORD.pack(flag)),
            (101, text),
        ])
    for role, expected in (
        ("recipient_104", expected_subject),
        ("sender_104", expected_sender),
    ):
        actual = case["wire_frames"][role]
        assert len(actual) == len(expected), case["case"]
        for frame, items in zip(actual, expected, strict=True):
            identifier = int.from_bytes(bytes.fromhex(frame)[4:8], "big")
            assert frame == packet(104, identifier, payload(items)), role
