"""Compare retained login reports with the loopback and guest packet views.

The working GAP-016 replay calls these checks on files from a supplied corpus.
All observations come from the reports and packet captures stored on disk.
"""

import datetime as dt
import hashlib
import typing as typ

from pcap_tcp import lifetime, stream
from protocol_capture_decode import decode_frame

if typ.TYPE_CHECKING:
    from pcap_reader import Packet
    from pcap_tcp import Endpoint

type Record = dict[str, typ.Any]
LOGIN_STEP = 3
LOGIN_TRANSACTION = 107
AGREEMENT_TRANSACTION = 109
VERSION_FIELD = 160
CONSUMED_BYTES = 42
RESPONSE_BYTES = 310
RESPONSE_DIGEST = "30de9b2d16cf5a8efeb3856630698bd7a42b7bd6bbbd6377893c62f2c390a105"


def require(condition: bool, message: str) -> None:  # ruff: ignore[boolean-type-hint-positional-argument]  # guards take the comparison first
    """Reject a comparison whose measured inputs differ.

    Raises
    ------
    ValueError
        With the guard's name when the comparison fails.
    """
    if not condition:
        raise ValueError(message)


def login_credentials(plan: Record, report: Record, values: list[str]) -> list[Record]:
    """Check the planned login and version encoding, then select its credentials.

    Returns
    -------
    list[dict]
        The non-version fields, in capture order, for cross-case comparison.
    """
    (sent,) = [
        e
        for e in report["events"]
        if e["action"] == LOGIN_STEP and e["event"] == "send"
    ]
    require(sent["hex"] == plan["steps"][LOGIN_STEP]["hex"], "planned login bytes")
    request = decode_frame(bytes.fromhex(sent["hex"]))
    require(
        (request["type"], request["id"], bool(request["is_reply"]))
        == (LOGIN_TRANSACTION, 1, False),
        "login request",
    )
    fields = request["fields"]
    require(
        [f["hex"] for f in fields if f["id"] == VERSION_FIELD] == values,
        "version encoding",
    )
    other = [f for f in fields if f["id"] != VERSION_FIELD]
    require([f["id"] for f in other] == [106, 105], "credential fields")
    return other


def check_reply(report: Record) -> None:
    """Check login reply correlation and field values."""
    (reply,) = report["frames"]
    require(
        (reply["type"], reply["is_reply"], reply["id"], reply["error"]) == (0, 1, 1, 0),
        "reply correlation",
    )
    require(
        [(f["id"], f["hex"]) for f in reply["fields"]]
        == [(160, "00be"), (161, "0000")],
        "reply fields",
    )


def check_agreement(tail: bytes) -> None:
    """Check the complete server agreement in the unread part of a response."""
    agreement = decode_frame(tail)
    require(
        (
            agreement["type"],
            bool(agreement["is_reply"]),
            bool(agreement["unconsumed_hex"]),
        )
        == (AGREEMENT_TRANSACTION, False, False)
        and [f["id"] for f in agreement["fields"]] == [101],
        "unread agreement",
    )


def check_response(response: bytes, consumed: bytes, expected: Record) -> None:
    """Compare the packet response with the driver prefix and the recorded tail."""
    require(
        len(response) == expected["received_bytes"] == RESPONSE_BYTES
        and response.startswith(consumed),
        "wire response stream",
    )
    require(
        hashlib.sha256(response).hexdigest()
        == expected["received_sha256"]
        == RESPONSE_DIGEST,
        "response differs",
    )
    tail = response[len(consumed) :]
    require(tail.hex() == expected["unread_hex"], "unread bytes")
    check_agreement(tail)


def connection(report: Record) -> tuple[Endpoint, Endpoint, int]:
    """Recover the capture's endpoint pair and UTC connection time.

    Returns
    -------
    tuple
        Client and server endpoints and the connection time in microseconds.
    """
    (event,) = [e for e in report["events"] if e["event"] == "connect"]
    client_host, client_port = event["local_address"]
    server_host, server_port = event["peer_address"]
    server = (server_host, server_port)
    require(
        client_host == "127.0.0.1" and server == ("127.0.0.1", 16140),
        "socket endpoints",
    )
    micros = int(
        dt.datetime.fromisoformat(report["started_at_utc"]).timestamp() * 1e6
        + event["elapsed_ns"] / 1000
    )
    return (client_host, client_port), server, micros


def check_streams(
    report: Record, recorded: Record, packets: tuple[list[Packet], list[Packet]]
) -> None:
    """Check both directions of the recorded loopback and guest connections."""
    client, server, micros = connection(report)
    sent = bytes.fromhex(report["streams"]["main"]["sent_hex"])
    consumed = bytes.fromhex(report["streams"]["main"]["received_hex"])
    require(
        len(consumed) == recorded["consumed"] == CONSUMED_BYTES, "driver read boundary"
    )
    for label, view, src, dst in (
        ("loopback", packets[0], client, server),
        ("guest", packets[1], ("10.0.2.2", client[1]), ("10.0.2.15", 5500)),
    ):
        flow = lifetime(view, src, dst, micros)
        require(stream(flow, src, dst) == sent, "wire request stream")
        check_response(stream(flow, dst, src), consumed, recorded["views"][label])
