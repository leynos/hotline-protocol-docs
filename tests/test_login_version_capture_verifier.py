"""Exercise the retained GAP-016 login version verifier on disposable corpus copies.

Each test passes a temporary corpus copy to the maintained offline verifier.
Tests check the original verdict
and assert the expected ValueError when they alter manifests, captures, plans,
reports, stream comparisons, readiness receipts, namespace records, login
request bytes or unread PCAP data. Selected tests supply a no-op capture validator
to reach the replay checks. The unread-field test isolates the agreement check
on a changed captured frame.
"""

import json
import shutil
import typing as typ
from pathlib import Path

import login_version_wire as wire_checks
import pytest
import verify_login_version as verifier
from login_version_capture_support import comparison, record, save, save_comparison

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence/gap-remediation/2026-11-24/login-version-presence-01"
type Mutation = tuple[str, tuple[str | int, ...], object, str]
type WireMutation = tuple[str, str, int, int, bool, str]


@pytest.fixture
def corpus(tmp_path: Path) -> Path:
    """Copy the retained inputs so each test can mutate its own records.

    Returns
    -------
    pathlib.Path
        The disposable corpus directory.
    """
    return Path(shutil.copytree(SOURCE, tmp_path / SOURCE.name))


def falsify_unread_field(copied: Path, row: dict[str, typ.Any]) -> None:
    """Change field 101 to 102 in the first copied loopback packet tail."""
    original = bytes.fromhex(row["views"]["loopback"]["unread_hex"])
    changed = bytearray(original)
    at = original.find(bytes.fromhex("006500f2"))
    assert at >= 0, "the retained unread frame must contain field 101"
    changed[at + 1] = 102
    assert len(changed) == len(original), "field mutation must preserve frame length"
    pcap = copied / "namespace.pcap"
    raw = pcap.read_bytes()
    assert raw.count(original) == 4, "each retained case has one unread tail"
    pcap.write_bytes(raw.replace(original, changed, 1))
    row["views"]["loopback"]["unread_hex"] = changed.hex()


def falsify_login_wire(copied: Path, mutation: WireMutation) -> None:
    """Change one request byte in both copied report and copied plan."""
    case = mutation[0]
    report_path = f"captures/{case}/report.json"
    report = record(copied, report_path)
    sent = next(
        e for e in report["events"] if e["event"] == "send" and e["action"] == 3
    )
    wire = bytearray.fromhex(sent["hex"])
    at = wire.find(bytes.fromhex(mutation[1]))
    assert at >= 0, f"the retained request must contain marker {mutation[1]}"
    wire[at + mutation[2]] = (
        wire[at + mutation[2]] ^ mutation[3] if mutation[4] else mutation[3]
    )
    sent["hex"] = wire.hex()
    save(copied, report_path, report)
    plan = record(copied, f"captures/{case}/plan.json")
    plan["steps"][3]["hex"] = wire.hex()
    save(copied, f"captures/{case}/plan.json", plan)


def test_retained_copy_replays(
    corpus: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The complete retained corpus keeps its recorded success verdict."""
    verifier.main(corpus)
    assert capsys.readouterr().out == (
        "Verified four same-account login version cases at both packet boundaries\n"
    ), "retained replay verdict changed"


def test_require_accepts_and_rejects() -> None:
    """The primitive guard preserves its failure message."""
    assert wire_checks.require(condition=True, message="unused") is None, (
        "a true guard should return normally"
    )
    with pytest.raises(ValueError, match=r"^false invariant$"):
        wire_checks.require(condition=False, message="false invariant")


def test_replay_rejects_planner_identity(corpus: Path) -> None:
    """The manifest must identify the captured planner commit."""
    copied = corpus
    manifest = record(copied, "manifest.json")
    manifest["planner_commit"] = "0" * 40
    save(copied, "manifest.json", manifest)
    with pytest.raises(ValueError, match=r"^different planner$"):
        verifier.replay(copied)


def test_replay_rejects_case_inventory(corpus: Path) -> None:
    """The manifest must list exactly the four retained captures."""
    copied = corpus
    manifest = record(copied, "manifest.json")
    manifest["cases"].pop()
    save(copied, "manifest.json", manifest)
    with pytest.raises(ValueError, match=r"^case inventory$"):
        verifier.replay(copied)


@pytest.mark.parametrize(
    ("path", "value", "reason"),
    [
        (("installed_forks", "data_sha256"), "0" * 64, "native data fork"),
        (("installed_forks", "resource_sha256"), "0" * 64, "native resource fork"),
        (("installed_forks", "disk_fuser_exit"), 0, "stopped disk"),
        (("installed_forks", "disk_fuser_output_bytes"), 1, "stopped disk"),
        (("retirement", "hotline"), ["ActiveState=active", "MainPID=1"], "retirement"),
    ],
)
def test_replay_rejects_native_identity_and_retirement(
    corpus: Path, path: tuple[str, str], value: object, reason: str
) -> None:
    """Changed installed forks or live-process receipts cannot certify the run."""
    copied = corpus
    manifest = record(copied, "manifest.json")
    section, key = path
    if section == "retirement":
        key = next(iter(manifest[section]))
    manifest[section][key] = value
    save(copied, "manifest.json", manifest)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(copied)


def test_replay_rejects_namespace_isolation(corpus: Path) -> None:
    """An unexpected route invalidates the isolated network receipt."""
    copied = corpus
    (copied / "ns-route.json").write_text('[{"dst": "default"}]\n')
    with pytest.raises(ValueError, match=r"^namespace isolation$"):
        verifier.replay(copied)


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(
            ("plan.json", ("gap_ids",), ["GAP-011"], "case environment"),
            id="case-environment",
        ),
        pytest.param(
            (
                "plan.json",
                ("environment", "runtime"),
                "wrong runtime",
                "case environment",
            ),
            id="planner-environment",
        ),
        pytest.param(
            ("report.json", ("status",), "failed", "capture identity"),
            id="capture-status",
        ),
        pytest.param(
            ("report.json", ("oracle_sha256",), "0" * 64, "capture identity"),
            id="oracle-identity",
        ),
        pytest.param(
            (
                "report.json",
                ("driver_identity", "dirty"),
                ["verify.py"],
                "capture identity",
            ),
            id="dirty-capture",
        ),
        pytest.param(
            ("report.json", ("frames", 0, "fields", 0, "hex"), "00bf", "reply fields"),
            id="reply-fields",
        ),
        pytest.param(
            ("report.json", ("frames", 0, "fields", 1, "hex"), "0001", "reply fields"),
            id="reply-field-161",
        ),
        pytest.param(
            ("report.json", ("frames", 0, "error"), 1, "reply correlation"),
            id="reply-correlation",
        ),
    ],
)
def test_replay_rejects_falsified_case_record(
    corpus: Path,
    mutation: Mutation,
) -> None:
    """Each retained case field has its own expected replay guard."""
    copied = corpus
    filename, keys, value, reason = mutation
    path = f"captures/version-absent/{filename}"
    changed = record(copied, path)
    target: typ.Any = changed
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value
    save(copied, path, changed)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(copied, validate_capture=lambda _path: None)


def test_replay_rejects_planned_login_bytes(corpus: Path) -> None:
    """A changed planned login request fails before field interpretation."""
    copied = corpus
    path = "captures/version-absent/plan.json"
    plan = record(copied, path)
    plan["steps"][3]["hex"] = "ff" + plan["steps"][3]["hex"][2:]
    save(copied, path, plan)
    with pytest.raises(ValueError, match=r"^planned login bytes$"):
        verifier.replay(copied, validate_capture=lambda _path: None)


def test_replay_rejects_socket_endpoint(corpus: Path) -> None:
    """A different forward port cannot certify the isolated session."""
    copied = corpus
    path = "captures/version-absent/report.json"
    report = record(copied, path)
    connect = next(e for e in report["events"] if e["event"] == "connect")
    connect["peer_address"][1] = 16141
    save(copied, path, report)
    with pytest.raises(ValueError, match=r"^socket endpoints$"):
        verifier.replay(copied, validate_capture=lambda _path: None)


def test_replay_rejects_wire_request_stream(corpus: Path) -> None:
    """The retained packet stream must equal the driver's sent bytes."""
    copied = corpus
    path = "captures/version-absent/report.json"
    report = record(copied, path)
    sent = bytearray.fromhex(report["streams"]["main"]["sent_hex"])
    sent[-1] ^= 1
    report["streams"]["main"]["sent_hex"] = sent.hex()
    save(copied, path, report)
    with pytest.raises(ValueError, match=r"^wire request stream$"):
        verifier.replay(copied, validate_capture=lambda _path: None)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("consumed", "driver read boundary"),
        ("received_bytes", "wire response stream"),
        ("received_sha256", "response differs"),
        ("unread_hex", "unread bytes"),
    ],
)
def test_replay_rejects_stream_comparison(
    corpus: Path, change: str, reason: str
) -> None:
    """The consumed length, response and unread tail remain pinned."""
    copied = corpus
    rows = comparison(copied)
    row = next(r for r in rows if r["case"] == "version-absent")
    match change:
        case "consumed":
            row["consumed"] = 41
        case "unread_hex":
            row["views"]["loopback"][change] = "00"
        case "received_bytes":
            row["views"]["loopback"][change] = 309
        case "received_sha256":
            row["views"]["loopback"][change] = "0" * 64
    save_comparison(copied, rows)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(copied)


def test_replay_rejects_readiness_identity(corpus: Path) -> None:
    """A changed guest gate process cannot match the readiness reference."""
    copied = corpus
    receipt = record(copied, "readiness.json")
    receipt["version-absent-guest-gate.json"]["receipt"]["pid"] = 0
    save(copied, "readiness.json", receipt)
    with pytest.raises(ValueError, match=r"^readiness identity$"):
        verifier.replay(copied)


def test_replay_rejects_namespace_address(corpus: Path) -> None:
    """A non-loopback interface invalidates the isolated namespace."""
    copied = corpus
    address = json.loads((copied / "ns-addr.json").read_text())
    address[0]["ifname"] = "eth0"
    save(copied, "ns-addr.json", address)
    with pytest.raises(ValueError, match=r"^namespace isolation$"):
        verifier.replay(copied)


@pytest.mark.parametrize(
    "mutation",
    [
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
    ],
)
def test_replay_rejects_falsified_login_wire(
    corpus: Path, mutation: WireMutation
) -> None:
    """The planned login wire preserves version and credential identity."""
    copied = corpus
    falsify_login_wire(copied, mutation)
    with pytest.raises(ValueError, match=rf"^{mutation[5]}$"):
        verifier.replay(copied, validate_capture=lambda _path: None)


def test_replay_rejects_wrong_unread_agreement(corpus: Path) -> None:
    """An actual field-ID byte change in the unread PCAP tail is rejected."""
    copied = corpus
    rows = comparison(copied)
    row = next(r for r in rows if r["case"] == "version-absent")
    falsify_unread_field(copied, row)
    save_comparison(copied, rows)
    with pytest.raises(ValueError, match=r"^response differs$"):
        verifier.replay(copied)
    # Use the captured tail to exercise the field guard independently of its digest.
    tail = bytes.fromhex(row["views"]["loopback"]["unread_hex"])
    assert tail in (copied / "namespace.pcap").read_bytes(), "mutated tail missing"
    with pytest.raises(ValueError, match=r"^unread agreement$"):
        wire_checks.check_agreement(tail)
