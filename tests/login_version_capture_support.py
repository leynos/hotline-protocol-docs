"""Read and write JSON records in disposable login version capture fixtures.

The login verifier tests use these helpers to alter individual corpus files and
the JSON-lines stream comparisons before replay.
"""

import json
import typing as typ

import pytest

if typ.TYPE_CHECKING:
    from pathlib import Path

type WireMutation = tuple[str, str, int, int, bool, str]


WIRE_MUTATIONS = [
    pytest.param(
        ("version-absent", "006b00000001", 5, 2, False, "login request"),
        id="login-request-id",
    ),
    pytest.param(
        ("version-two-zero", "00a000020000", 5, 1, False, "version encoding"),
        id="version-encoding",
    ),
    pytest.param(
        ("version-absent", "006a0008", 1, 107, False, "credential fields"),
        id="credential-field-id",
    ),
    pytest.param(
        ("version-empty", "006a0008", 4, 1, True, "different credentials"),
        id="credential-value",
    ),
]


def record(copied: Path, name: str) -> dict[str, typ.Any]:
    """Read one JSON input from the disposable corpus.

    Returns
    -------
    dict[str, typing.Any]
        The parsed input.
    """
    return json.loads((copied / name).read_text())


def save(copied: Path, name: str, value: dict[str, typ.Any]) -> None:
    """Write one falsified JSON input in the disposable corpus."""
    (copied / name).write_text(json.dumps(value, indent=2) + "\n")


def comparison(copied: Path) -> list[dict[str, typ.Any]]:
    """Read the stream comparison records.

    Returns
    -------
    list[dict[str, typing.Any]]
        The parsed stream comparisons.
    """
    return [
        json.loads(line)
        for line in (copied / "stream-comparison.jsonl").read_text().splitlines()
    ]


def save_comparison(copied: Path, records: list[dict[str, typ.Any]]) -> None:
    """Write falsified stream comparisons in the disposable corpus."""
    (copied / "stream-comparison.jsonl").write_text(
        "\n".join(json.dumps(item) for item in records) + "\n"
    )


def falsify_unread_field(copied: Path, row: dict[str, typ.Any]) -> None:
    """Change field 101 to 102 in the first copied loopback packet tail.

    Raises
    ------
    ValueError
        When the captured marker or expected number of tails differs.
    """
    original = bytes.fromhex(row["views"]["loopback"]["unread_hex"])
    changed = bytearray(original)
    at = original.index(bytes.fromhex("006500f2"))
    changed[at + 1] = 102
    pcap = copied / "namespace.pcap"
    raw = pcap.read_bytes()
    expected_tails = 4
    if raw.count(original) != expected_tails:
        message = "each retained case must have one unread tail"
        raise ValueError(message)
    pcap.write_bytes(raw.replace(original, changed, 1))
    row["views"]["loopback"]["unread_hex"] = changed.hex()


def falsify_login_wire(copied: Path, mutation: WireMutation) -> None:
    """Change one request byte in both copied report and copied plan."""
    login_step = 3
    case = mutation[0]
    report_path = f"captures/{case}/report.json"
    report = record(copied, report_path)
    sent = next(
        e
        for e in report["events"]
        if e["event"] == "send" and e["action"] == login_step
    )
    wire = bytearray.fromhex(sent["hex"])
    at = wire.index(bytes.fromhex(mutation[1]))
    wire[at + mutation[2]] = (
        wire[at + mutation[2]] ^ mutation[3] if mutation[4] else mutation[3]
    )
    sent["hex"] = wire.hex()
    save(copied, report_path, report)
    plan = record(copied, f"captures/{case}/plan.json")
    plan["steps"][login_step]["hex"] = wire.hex()
    save(copied, f"captures/{case}/plan.json", plan)
