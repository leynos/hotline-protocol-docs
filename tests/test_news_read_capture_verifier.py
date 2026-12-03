"""Falsified copies guard the retained GAP-016 article-read verifier."""

import hashlib
import importlib.util
import json
import shutil
import typing as typ
from pathlib import Path
from types import ModuleType

import pytest
from news_read_capture_support import (
    read_case,
    read_json,
    update_author_comparison,
    write_json,
)
from protocol_capture_recorder import streams_of
from protocol_capture_report import write_directory

if typ.TYPE_CHECKING:
    import collections.abc as cabc

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence/gap-remediation/2026-11-24/news-read-presence-01"
VERIFIER = SOURCE / "verify.py"
type ReplayCopy = tuple[ModuleType, Path]


@pytest.fixture
def replay_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReplayCopy:
    """Load the real verifier against a disposable copy of its corpus.

    Returns
    -------
    ReplayCopy
        The loaded verifier and its copied corpus.
    """
    corpus = tmp_path / "news-read-presence-01"
    shutil.copytree(SOURCE, corpus)
    spec = importlib.util.spec_from_file_location(
        "news_read_presence_verifier", VERIFIER
    )
    assert spec is not None, "the retained verifier must be loadable"
    assert spec.loader is not None, "the retained verifier needs a file loader"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", corpus)
    return module, corpus


def test_retained_copy_replays_successfully(
    replay_copy: ReplayCopy, capsys: pytest.CaptureFixture[str]
) -> None:
    """The unmodified copied corpus yields the pinned success verdict."""
    module, _ = replay_copy
    module.replay()
    assert capsys.readouterr().out == (
        "Verified nine native article reads at both packet boundaries\n"
    ), "the retained corpus must yield the pinned success line"


def test_require_rejects_false_predicates(replay_copy: ReplayCopy) -> None:
    """A failed verifier predicate reports its own reason."""
    module, _ = replay_copy
    with pytest.raises(ValueError, match=r"^sample reason$"):
        module.require(ok=False, reason="sample reason")


def test_check_read_returns_retained_payload(replay_copy: ReplayCopy) -> None:
    """A valid read returns the decoded reply payload for comparison."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "326-absent")
    assert (
        module.check_read("326-absent", report, plan, reference)
        == report["frames"][3]["payload_hex"]
    ), "check_read must return the decoded reply payload"


def test_check_read_requires_all_request_actions(replay_copy: ReplayCopy) -> None:
    """The quiet-close barrier still requires its recorded send action."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "326-absent")
    report["events"] = [
        e for e in report["events"] if (e["event"], e["action"]) != ("send", 9)
    ]
    with pytest.raises(ValueError, match=r"^request actions$"):
        module.check_read("326-absent", report, plan, reference)


@pytest.mark.parametrize(
    ("action", "reason"),
    [
        (7, "read header"),
        (4, "administrator login"),
        (8, "read reply"),
        (10, "liveness"),
    ],
)
def test_check_read_rejects_wrong_reply_flag(
    replay_copy: ReplayCopy, action: int, reason: str
) -> None:
    """The direction flag must match each frame's role, even when its views agree."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "326-absent")
    event = next(event for event in report["events"] if event["action"] == action)
    header = bytearray.fromhex(event["hex"])
    header[1] ^= 1
    event["hex"] = header.hex()
    if event["event"] == "send":
        plan["steps"][action]["hex"] = event["hex"]
    else:
        frame = next(frame for frame in report["frames"] if frame["action"] == action)
        frame["is_reply"] = header[1]
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        module.check_read("326-absent", report, plan, reference)


def test_check_read_rejects_wrong_planned_byte(replay_copy: ReplayCopy) -> None:
    """The planned request must equal the sent request."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "326-absent")
    plan["steps"][7]["hex"] = "01" + plan["steps"][7]["hex"][2:]
    with pytest.raises(ValueError, match=r"^planned bytes$"):
        module.check_read("326-absent", report, plan, reference)


def test_check_read_rejects_changed_request_field(replay_copy: ReplayCopy) -> None:
    """A changed field byte is rejected after the two request views agree."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "334-absent")
    event = next(
        event
        for event in report["events"]
        if event["event"] == "send" and event["action"] == 7
    )
    wire = bytearray.fromhex(event["hex"])
    at = wire.index(b"text/plain")
    wire[at] = ord("T")
    event["hex"] = wire.hex()
    plan["steps"][7]["hex"] = wire.hex()
    with pytest.raises(ValueError, match=r"^read fields$"):
        module.check_read("334-absent", report, plan, reference)


def change_reply(
    module: ModuleType, report: dict[str, typ.Any], old: bytes, new: bytes
) -> None:
    """Change one same-length word across the received chunks and decoded reply."""
    events = [
        event
        for event in report["events"]
        if event["event"] == "receive" and event["action"] == 8
    ]
    sizes = [len(bytes.fromhex(event["hex"])) for event in events]
    wire = bytearray.fromhex("".join(event["hex"] for event in events))
    assert wire.count(old) == 1, "only one reply word changes"
    assert len(old) == len(new), "the frame retains its shape"
    wire = wire.replace(old, new)
    offset = 0
    for event, size in zip(events, sizes, strict=True):
        event["hex"] = wire[offset : offset + size].hex()
        offset += size
    report["frames"][3].update(module.decode_frame(wire))
    report["streams"] = streams_of(report["events"])


@pytest.mark.parametrize(
    ("case", "replacement", "reason"),
    [
        ("326-absent", (b"Cannot get article", b"Dannot get article"), "article error"),
        ("334-absent", (b"First root", b"Other root"), "article body"),
        ("337-empty", (b"text/plain", b"text/other"), "article body"),
        ("334-zero", (b"first-body", b"other-body"), "article body"),
    ],
)
def test_check_read_rejects_changed_reply(
    replay_copy: ReplayCopy, case: str, replacement: tuple[bytes, bytes], reason: str
) -> None:
    """Consistent wire and decoded records must still satisfy reply semantics."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, case)
    change_reply(module, report, *replacement)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        module.check_read(case, report, plan, reference)


def test_check_read_requires_quiet_close(replay_copy: ReplayCopy) -> None:
    """The retained session must end with both quiet and close events."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "326-absent")
    report["events"][-1]["event"] = "quiet"
    with pytest.raises(ValueError, match=r"^quiet and close$"):
        module.check_read("326-absent", report, plan, reference)


def test_check_read_rejects_wrong_session_sequence(replay_copy: ReplayCopy) -> None:
    """A reordered reply sequence fails after each frame still decodes."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "326-absent")
    report["frames"][3], report["frames"][4] = (
        report["frames"][4],
        report["frames"][3],
    )
    with pytest.raises(ValueError, match=r"^session sequence$"):
        module.check_read("326-absent", report, plan, reference)


@pytest.mark.parametrize(
    ("path", "mutate", "reason"),
    [
        (
            "environment.json",
            lambda value: value.update({"article_category_sha256": "0" * 64}),
            "runtime identity",
        ),
        (
            "manifest.json",
            lambda value: value.update({"disk_fuser_exit": 0}),
            "retirement",
        ),
        (
            "manifest.json",
            lambda value: value["network_statistics"]["ns"].update({"dropped": 1}),
            "recorder counts",
        ),
        (
            "manifest.json",
            lambda value: value["cases"].pop(),
            "case inventory",
        ),
        (
            "manifest.json",
            lambda value: value["installed_forks"].update({
                "native-app-4352-0": "0" * 64
            }),
            "installed forks",
        ),
        (
            "readiness.json",
            lambda value: value["326-absent-guest-gate.json"]["receipt"].update({
                "pid": 0
            }),
            "readiness identity",
        ),
    ],
)
def test_replay_rejects_false_guard_records(
    replay_copy: ReplayCopy,
    path: str,
    mutate: cabc.Callable[[dict[str, typ.Any]], object],
    reason: str,
) -> None:
    """Inventory, fork identity and readiness assertions reject false records."""
    module, corpus = replay_copy
    value = read_json(corpus, path)
    mutate(value)
    write_json(corpus, path, value)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        module.replay()


def test_replay_requires_every_comparison(replay_copy: ReplayCopy) -> None:
    """Removing a case from the comparison inventory invalidates the replay."""
    module, corpus = replay_copy
    path = corpus / "stream-comparison.jsonl"
    path.write_text("".join(path.read_text().splitlines(keepends=True)[1:]))
    with pytest.raises(ValueError, match=r"^comparison inventory$"):
        module.replay()


@pytest.mark.parametrize("view", ["guest", "loopback"])
@pytest.mark.parametrize("change", ["received_sha256", "received_bytes"])
def test_replay_rejects_false_stream_comparison(
    replay_copy: ReplayCopy, change: str, view: str
) -> None:
    """A one-record stream count or digest mismatch fails packet comparison."""
    module, corpus = replay_copy
    path = corpus / "stream-comparison.jsonl"
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    lines[0]["views"][view][change] = "0" * 64 if change == "received_sha256" else 0
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n")
    with pytest.raises(ValueError, match=r"^stream comparison$"):
        module.replay()


@pytest.mark.parametrize("boundary", ["guest", "namespace"])
def test_replay_rejects_changed_wire_byte(
    replay_copy: ReplayCopy, boundary: str
) -> None:
    """A changed packet payload byte breaks either retained stream."""
    module, corpus = replay_copy
    report = read_json(corpus, "captures/326-absent/report.json")
    request = bytes.fromhex(
        next(
            event["hex"]
            for event in report["events"]
            if event["event"] == "send" and event["action"] == 7
        )
    )
    path = corpus / f"{boundary}.pcap"
    pcap = bytearray(path.read_bytes())
    offsets = []
    start = 0
    while (at := pcap.find(request, start)) >= 0:
        offsets.append(at)
        start = at + len(request)
    assert offsets, "the retained request must occur in the guest capture"
    for at in offsets:
        pcap[at + len(request) - 1] ^= 1
    path.write_bytes(pcap)
    with pytest.raises(ValueError, match=r"^wire stream$"):
        module.replay()


def test_decoded_reply_must_match_bytes(replay_copy: ReplayCopy) -> None:
    """Changing a decoded frame alone disagrees with the received bytes."""
    module, corpus = replay_copy
    report, plan, reference = read_case(module, corpus, "334-absent")
    report["frames"][3]["payload_hex"] = ""
    with pytest.raises(ValueError, match=r"^reply decode$"):
        module.check_read("334-absent", report, plan, reference)


@pytest.mark.parametrize("reason", ["driver identity", "endpoints", "fixed actions"])
def test_replay_rejects_changed_capture_identity(
    replay_copy: ReplayCopy, reason: str
) -> None:
    """An internally consistent copied capture can still violate the case rules."""
    module, corpus = replay_copy
    case = "326-absent"
    report, plan, _ = read_case(module, corpus, case)
    folder = corpus / "captures" / case
    plan_bytes = (folder / "plan.json").read_bytes()
    match reason:
        case "driver identity":
            report["driver_identity"]["dirty"] = True
        case "endpoints":
            connect = next(e for e in report["events"] if e["event"] == "connect")
            connect["peer_address"][1] += 1
        case _:
            plan["environment"]["article_category_sha256"] = "0" * 64
            plan_bytes = json.dumps(plan).encode()
            report["plan_sha256"] = hashlib.sha256(plan_bytes).hexdigest()
    write_directory(folder, plan_bytes, report)
    with pytest.raises(ValueError, match=rf"^{reason}$"):
        module.replay()


def test_namespace_must_be_isolated(replay_copy: ReplayCopy) -> None:
    """A route in the namespace contradicts the retained isolation claim."""
    module, corpus = replay_copy
    (corpus / "ns-route.json").write_text('[{"dst": "default"}]')
    with pytest.raises(ValueError, match=r"^isolated namespace$"):
        module.replay()


def test_host_control_must_be_empty(replay_copy: ReplayCopy) -> None:
    """A host capture containing packets cannot pass the empty control."""
    module, corpus = replay_copy
    shutil.copyfile(corpus / "namespace.pcap", corpus / "host.pcap")
    with pytest.raises(ValueError, match=r"^host control$"):
        module.replay()


def test_reference_must_list_plain_text(replay_copy: ReplayCopy) -> None:
    """A different flavour in the retained reference request fails before replay."""
    module, corpus = replay_copy
    path = "captures/334-absent/plan.json"
    plan = read_json(corpus, path)
    step = plan["steps"][7]
    assert b"text/plain".hex() in step["hex"], "the reference lists plain text"
    step["hex"] = step["hex"].replace(b"text/plain".hex(), b"text/other".hex())
    write_json(corpus, path, plan)
    with pytest.raises(ValueError, match=r"^listed reference$"):
        module.replay()


def test_complete_reply_payloads_agree(replay_copy: ReplayCopy) -> None:
    """An article author can pass individual field checks yet differ across cases."""
    module, corpus = replay_copy
    case = "334-absent"  # The first successful read in capture order.
    folder = corpus / "captures" / case
    report, _, _ = read_case(module, corpus, case)
    original = bytes.fromhex(report["frames"][3]["payload_hex"])
    change_reply(module, report, b"framing-fixture", b"changed-fixture")
    changed = bytes.fromhex(report["frames"][3]["payload_hex"])
    write_directory(folder, (folder / "plan.json").read_bytes(), report)

    # Keep both packet views and the independent stream digests coherent.
    for view in ("namespace.pcap", "guest.pcap"):
        path = corpus / view
        data = path.read_bytes()
        assert data.count(original) == 6, "six retained article-body replies"
        path.write_bytes(data.replace(original, changed, 1))
    update_author_comparison(corpus, report["streams"]["main"]["received_hex"])
    with pytest.raises(ValueError, match=r"^complete payload agreement$"):
        module.replay()
