"""Verify the published online idle measurements through the retained jq replay."""

import json
import shutil
import subprocess  # ruff: ignore[suspicious-subprocess-import]  # local jq with a fixed argument list
import typing as typ
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

CORPUS = (
    Path(__file__).resolve().parents[1]
    / "evidence/gap-remediation/2026-12-04/native-online-idle-01"
)

EXPECTED_EXCHANGES = [
    ("send", 107, 1, None, None),
    ("receive", 0, 1, 1, 0),
    ("receive", 354, 1, 0, 0),
    ("receive", 109, 2, 0, 0),
    ("send", 300, 2, None, None),
    ("receive", 0, 2, 1, 0),
    ("send", 500, 3, None, None),
    ("receive", 0, 3, 1, 0),
]


def run_replay(source: Path) -> dict[str, typ.Any]:
    """Run the published filter on a retained or disposable packet projection.

    Returns
    -------
    dict[str, Any]
        Timing and close-order results from both capture views.
    """
    jq = shutil.which("jq")
    assert jq is not None, "the online idle replay requires jq"
    result = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]  # fixed local argv
        [jq, "-f", "replay.jq", str(source)],
        cwd=CORPUS,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def test_retained_online_idle_observation() -> None:
    """Both packet projections show 610 seconds of application idle and client FIN."""
    replay = run_replay(CORPUS / "observation.json")
    assert replay["host_control_packets"] == 0, "the host recorder saw control traffic"
    for view, seconds in (("guest", 610.011416), ("namespace", 610.011436)):
        observed = replay[view]
        assert observed["single_connection"] is True, (
            f"{view}: a second connection appeared"
        )
        # Half a microsecond distinguishes adjacent raw capture timestamps.
        assert observed["idle_payload_gap_s"] == pytest.approx(
            seconds, rel=0, abs=0.5e-6
        ), f"{view}: the client payload interval changed"
        assert observed["idle_server_payload_packets"] == 0, (
            f"{view}: server payload occurred during idle"
        )
        first_close = observed["first_close"]
        assert first_close["direction"] == "from_client", (
            f"{view}: the client did not initiate close"
        )
        assert first_close["fin"] is True, f"{view}: the first close lacked a FIN"
        assert first_close["reset"] is False, (
            f"{view}: the first close contained a reset"
        )
        assert (
            observed["final_request_us"]
            < observed["final_reply_us"]
            < first_close["time_us"]
        ), f"{view}: the reply must follow the request and precede the first close"


def test_guest_server_payload_breaks_only_guest_silence(tmp_path: Path) -> None:
    """Give the guest's idle server ACK a payload in the copied projection."""
    observation = json.loads((CORPUS / "observation.json").read_text())
    idle_start = observation["idle_start_us"]
    packets = observation["packet_views"]["guest"]
    final_request = max(
        row["time_us"]
        for row in packets
        if row["direction"] == "from_client" and row["payload_bytes"]
    )
    [idle_ack] = [
        row
        for row in packets
        if row["direction"] == "from_server"
        and idle_start <= row["time_us"] < final_request
    ]
    assert idle_ack["payload_bytes"] == 0, "expected the captured idle ACK"
    idle_ack["payload_bytes"] = 1
    copied = tmp_path / "server-payload.json"
    copied.write_text(json.dumps(observation))
    result = run_replay(copied)
    assert result["guest"]["idle_server_payload_packets"] == 1, (
        "idle server data was missed"
    )
    assert result["namespace"]["idle_server_payload_packets"] == 0, "namespace changed"


def test_second_namespace_syn_changes_only_namespace_count(tmp_path: Path) -> None:
    """Introduce a second initial SYN in the copied namespace projection."""
    observation = json.loads((CORPUS / "observation.json").read_text())
    packets = observation["packet_views"]["ns"]
    first = packets[0]
    assert first["flags"] == 2, "expected an initial SYN at connection start"
    packets.insert(
        1, {**first, "sequence": first["sequence"] + 1, "time_us": first["time_us"] + 1}
    )
    copied = tmp_path / "second-syn.json"
    copied.write_text(json.dumps(observation))
    result = run_replay(copied)
    assert result["namespace"]["single_connection"] is False, (
        "second initial SYN was missed"
    )
    assert result["guest"]["single_connection"] is True, (
        "guest connection count changed"
    )


def test_transcript_correlates_successful_login_roster_and_liveness() -> None:
    """Each recorded request receives its successful reply on the online session."""
    events = json.loads((CORPUS / "observation.json").read_text())["application_events"]
    exchanges = [
        (
            row["name"],
            row["kind"],
            row["identifier"],
            row.get("reply"),
            row.get("error"),
        )
        for row in events
        if row["name"] in {"send", "receive"}
    ]
    assert exchanges == EXPECTED_EXCHANGES, (
        "login, online roster or final liveness reply failed to correlate"
    )
    [liveness] = [
        row for row in events if row["name"] == "receive" and row["identifier"] == 3
    ]
    assert liveness["body_size"] == 2, "liveness reply body size changed"


def test_guest_reset_is_reported_as_first_close(tmp_path: Path) -> None:
    """Replace the guest's closing FIN with a reset in the copied projection."""
    observation = json.loads((CORPUS / "observation.json").read_text())
    [client_fin] = [
        row
        for row in observation["packet_views"]["guest"]
        if row["direction"] == "from_client" and row["flags"] == 17
    ]
    client_fin["flags"] = 20  # ACK and RST.
    copied = tmp_path / "reset-close.json"
    copied.write_text(json.dumps(observation))
    first_close = run_replay(copied)["guest"]["first_close"]
    assert first_close["reset"] is True, "the client reset was missed"
    assert first_close["fin"] is False, "the reset was reported as a FIN"
    assert first_close["time_us"] == client_fin["time_us"], "wrong close selected"


class Packet(typ.NamedTuple):
    """The four retained TCP header fields used by the replay."""

    time_us: int
    direction: str
    flags: int
    payload_bytes: int


CLIENT = "from_client"
SERVER = "from_server"
PACKET = st.builds(
    Packet,
    time_us=st.integers(0, 20),
    direction=st.sampled_from((CLIENT, SERVER)),
    flags=st.sampled_from((2, 16, 18, 24, 17, 4, 20)),
    payload_bytes=st.integers(0, 4),
)
EXTRA_PACKETS = st.lists(PACKET, max_size=12)
# Each projection has two client payloads, a server reply and a closing row.
REQUIRED_PACKETS = (
    Packet(0, CLIENT, 24, 2),
    Packet(20, CLIENT, 24, 1),
    Packet(20, SERVER, 24, 2),
    Packet(21, CLIENT, 17, 0),
)


def check_header_properties(
    observed: dict[str, typ.Any], packets: list[Packet], start: int
) -> None:
    """Compare jq results with independent bit masks and timestamp predicates."""
    [previous, final] = [
        p.time_us for p in packets if p.direction == CLIENT and p.payload_bytes
    ][-2:]
    initial_syns = [p for p in packets if p.flags & 0x12 == 0x02]
    assert observed["single_connection"] == (len(initial_syns) == 1), "wrong SYN count"
    close = next(p for p in packets if p.flags & 0x05)
    assert observed["first_close"] == {
        "time_us": close.time_us,
        "direction": close.direction,
        "fin": bool(close.flags & 1),
        "reset": bool(close.flags & 4),
    }, "wrong first close"
    server_data = [p for p in packets if p.direction == SERVER and p.payload_bytes]
    within_window = sum(start <= p.time_us < final for p in server_data)
    assert observed["idle_server_payload_packets"] == within_window, "wrong idle count"
    assert observed["idle_payload_gap_s"] == pytest.approx(
        (final - previous) / 1_000_000, rel=0, abs=0.5e-6
    ), "wrong client interval"


@settings(max_examples=60, deadline=None, derandomize=True)
@given(guest=EXTRA_PACKETS, namespace=EXTRA_PACKETS, start=st.integers(0, 21))
def test_replay_matches_chronological_header_projections(
    guest: list[Packet], namespace: list[Packet], start: int
) -> None:
    """Compare both packet views across bounded flag, direction and timing changes."""
    views = {
        key: sorted([*rows, *REQUIRED_PACKETS], key=lambda p: p.time_us)
        for key, rows in (("guest", guest), ("ns", namespace))
    }
    observation = {
        "packet_views": {
            key: [p._asdict() for p in rows] for key, rows in views.items()
        },
        "idle_start_us": start,
        "application_events": [],
        "host_control_packets": 0,
    }
    with TemporaryDirectory() as directory:
        path = Path(directory) / "projection.json"
        path.write_text(json.dumps(observation))
        replay = run_replay(path)
    check_header_properties(replay["guest"], views["guest"], start)
    check_header_properties(replay["namespace"], views["ns"], start)
