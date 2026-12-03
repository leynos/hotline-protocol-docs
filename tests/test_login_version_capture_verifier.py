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
    manifest = record(corpus, "manifest.json")
    manifest["planner_commit"] = "0" * 40
    save(corpus, "manifest.json", manifest)
    with pytest.raises(ValueError, match=r"^different planner$"):
        verifier.replay(corpus)


def test_replay_rejects_case_inventory(corpus: Path) -> None:
    """The manifest must list exactly the four retained captures."""
    manifest = record(corpus, "manifest.json")
    manifest["cases"].pop()
    save(corpus, "manifest.json", manifest)
    with pytest.raises(ValueError, match=r"^case inventory$"):
        verifier.replay(corpus)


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
    manifest = record(corpus, "manifest.json")
    section, key = path
    if section == "retirement":
        key = next(iter(manifest[section]))
    manifest[section][key] = value
    save(corpus, "manifest.json", manifest)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(corpus)


def test_replay_rejects_namespace_isolation(corpus: Path) -> None:
    """An unexpected route invalidates the isolated network receipt."""
    (corpus / "ns-route.json").write_text('[{"dst": "default"}]\n')
    with pytest.raises(ValueError, match=r"^namespace isolation$"):
        verifier.replay(corpus)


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
            id="reply-error",
        ),
        pytest.param(
            ("report.json", ("frames", 0, "type"), 1, "reply correlation"),
            id="reply-type",
        ),
        pytest.param(
            ("report.json", ("frames", 0, "id"), 2, "reply correlation"), id="reply-id"
        ),
        pytest.param(
            ("report.json", ("frames", 0, "is_reply"), 0, "reply correlation"),
            id="reply-flag",
        ),
    ],
)
def test_replay_rejects_falsified_case_record(
    corpus: Path,
    mutation: Mutation,
) -> None:
    """Each retained case field has its own expected replay guard."""
    filename, keys, value, reason = mutation
    path = f"captures/version-absent/{filename}"
    changed = record(corpus, path)
    target: typ.Any = changed
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value
    save(corpus, path, changed)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(corpus, validate_capture=lambda _path: None)


def test_replay_rejects_planned_login_bytes(corpus: Path) -> None:
    """A changed planned login request fails before field interpretation."""
    path = "captures/version-absent/plan.json"
    plan = record(corpus, path)
    plan["steps"][3]["hex"] = "ff" + plan["steps"][3]["hex"][2:]
    save(corpus, path, plan)
    with pytest.raises(ValueError, match=r"^planned login bytes$"):
        verifier.replay(corpus, validate_capture=lambda _path: None)


@pytest.mark.parametrize(
    ("address", "offset", "value"),
    [("peer_address", 1, 16141), ("local_address", 0, "192.0.2.1")],
)
def test_replay_rejects_socket_endpoint(
    corpus: Path, address: str, offset: int, value: str | int
) -> None:
    """Both endpoints must belong to the recorded connection."""
    path = "captures/version-absent/report.json"
    report = record(corpus, path)
    connect = next(e for e in report["events"] if e["event"] == "connect")
    connect[address][offset] = value
    save(corpus, path, report)
    with pytest.raises(ValueError, match=r"^socket endpoints$"):
        verifier.replay(corpus, validate_capture=lambda _path: None)


def test_replay_rejects_wire_request_stream(corpus: Path) -> None:
    """The retained packet stream must equal the driver's sent bytes."""
    path = "captures/version-absent/report.json"
    report = record(corpus, path)
    sent = bytearray.fromhex(report["streams"]["main"]["sent_hex"])
    sent[-1] ^= 1
    report["streams"]["main"]["sent_hex"] = sent.hex()
    save(corpus, path, report)
    with pytest.raises(ValueError, match=r"^wire request stream$"):
        verifier.replay(corpus, validate_capture=lambda _path: None)


def test_driver_consumed_length(corpus: Path) -> None:
    """The driver must consume exactly the recorded prefix length."""
    rows = comparison(corpus)
    rows[0]["consumed"] = 41
    save_comparison(corpus, rows)
    with pytest.raises(ValueError, match=r"^driver read boundary$"):
        verifier.replay(corpus)


@pytest.mark.parametrize("view", ["loopback", "guest"])
@pytest.mark.parametrize(
    "measurement",
    [
        ("received_bytes", 309, "wire response stream"),
        ("received_sha256", "0" * 64, "response differs"),
        ("unread_hex", "00", "unread bytes"),
    ],
)
def test_replay_rejects_stream_comparison(
    corpus: Path, view: str, measurement: tuple[str, str | int, str]
) -> None:
    """An incorrect measurement on either boundary must fail replay."""
    field, value, reason = measurement
    rows = comparison(corpus)
    rows[0]["views"][view][field] = value
    save_comparison(corpus, rows)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(corpus)


@pytest.mark.parametrize("key", ["pid", "start_ticks", "netns_inode", "deadline_utc"])
def test_replay_rejects_readiness_identity(corpus: Path, key: str) -> None:
    """Each recorder identity field must match the initial receipt."""
    receipt = record(corpus, "readiness.json")
    receipt["version-absent-guest-gate.json"]["receipt"][key] = None
    save(corpus, "readiness.json", receipt)
    with pytest.raises(ValueError, match=r"^readiness identity$"):
        verifier.replay(corpus)


def test_replay_rejects_namespace_address(corpus: Path) -> None:
    """A non-loopback interface invalidates the isolated namespace."""
    address = json.loads((corpus / "ns-addr.json").read_text())
    address[0]["ifname"] = "eth0"
    save(corpus, "ns-addr.json", address)
    with pytest.raises(ValueError, match=r"^namespace isolation$"):
        verifier.replay(corpus)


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
    falsify_login_wire(corpus, mutation)
    with pytest.raises(ValueError, match=rf"^{mutation[5]}$"):
        verifier.replay(corpus, validate_capture=lambda _path: None)


def test_altered_tail_fails_replay_digest_and_agreement_field(corpus: Path) -> None:
    """An actual field-ID byte change in the unread PCAP tail is rejected."""
    rows = comparison(corpus)
    row = next(r for r in rows if r["case"] == "version-absent")
    falsify_unread_field(corpus, row)
    save_comparison(corpus, rows)
    with pytest.raises(ValueError, match=r"^response differs$"):
        verifier.replay(corpus)
    # Use the captured tail to exercise the field guard independently of its digest.
    tail = bytes.fromhex(row["views"]["loopback"]["unread_hex"])
    assert tail in (corpus / "namespace.pcap").read_bytes(), "mutated tail missing"
    with pytest.raises(ValueError, match=r"^unread agreement$"):
        wire_checks.check_agreement(tail)


@pytest.mark.parametrize(
    ("source", "destination", "reason"),
    [
        (
            "host.pcap",
            "guest.pcap",
            "Missing or ambiguous SYN lifetime near socket event",
        ),
        ("namespace.pcap", "host.pcap", "host control"),
    ],
)
def test_replay_rejects_misidentified_capture(
    corpus: Path, source: str, destination: str, reason: str
) -> None:
    """A valid capture from another boundary cannot stand in for the named view."""
    shutil.copyfile(corpus / source, corpus / destination)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        verifier.replay(corpus)


def test_replay_requires_every_stream_record(corpus: Path) -> None:
    """Dropping a comparison must fail the inventory check before case replay."""
    save_comparison(corpus, comparison(corpus)[1:])
    with pytest.raises(ValueError, match=r"^stream inventory$"):
        verifier.replay(corpus)


def test_replay_rejects_unlisted_case_directory(corpus: Path) -> None:
    """The list of cases must agree with the directories on disk."""
    (corpus / "captures" / "extra").mkdir()
    with pytest.raises(ValueError, match=r"^case inventory$"):
        verifier.replay(corpus)


@pytest.mark.parametrize(("key", "value"), [("type", 0), ("id", 2), ("is_reply", 1)])
def test_login_request_identity(
    corpus: Path, monkeypatch: pytest.MonkeyPatch, key: str, value: int
) -> None:
    """Each decoded request identity field participates in the login guard."""
    case = corpus / "captures" / "version-absent"
    plan = record(case, "plan.json")
    report = record(case, "report.json")
    decoded = wire_checks.decode_frame(bytes.fromhex(plan["steps"][3]["hex"]))
    decoded[key] = value
    monkeypatch.setattr(wire_checks, "decode_frame", lambda _data: decoded)
    with pytest.raises(ValueError, match=r"^login request$"):
        wire_checks.login_credentials(plan, report, [])
