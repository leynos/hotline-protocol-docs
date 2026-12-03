"""Replay the four retained GAP-016 same-account login captures offline.

The standalone command and corpus path appear in docs/developers-guide.md.
The Makefile runs this checker, and tests/goldens/verifiers.json records its
expected output. The original verifier is retained at capture commit
1682c2788fc997b4d327241fd25bec894a2cde95, under
evidence/gap-remediation/2026-11-24/login-version-presence-01/verify.py.
"""

import json
import typing as typ
from pathlib import Path

from login_version_wire import check_reply, check_streams, login_credentials, require
from pcap_tcp import read_packets
from protocol_capture import ORACLE_SHA256, verify_capture

if typ.TYPE_CHECKING:
    import collections.abc as cabc

    from login_version_wire import Record

CASES = {
    "version-absent": [],
    "version-empty": [""],
    "version-one-zero": ["00"],
    "version-two-zero": ["0000"],
}
PLANNER_COMMIT = "e1474a19ad21687e10f75d0af34375161edd0fb3"
RESOURCE_DIGEST = "fe83a2cfaacd80e998a8ca274a828a0196d5cd5c4db59b06c1763cb3c1c48b12"
EMPTY_PCAP_BYTES = 24
CORPUS = Path("evidence/gap-remediation/2026-11-24/login-version-presence-01")


def load(root: Path, name: str) -> Record:
    """Read a named JSON record beneath a supplied directory.

    Returns
    -------
    dict
        The decoded record.
    """
    return json.loads((root / name).read_text())


def check_inventory(root: Path, manifest: Record) -> None:
    """Verify the planner and the four on-disk case directories."""
    require(manifest["planner_commit"] == PLANNER_COMMIT, "different planner")
    require(
        set(manifest["cases"])
        == set(CASES)
        == {p.name for p in (root / "captures").iterdir()},
        "case inventory",
    )


def check_native_state(manifest: Record, environment: Record) -> None:
    """Verify the captured forks, stopped disk and service retirement."""
    forks = manifest["installed_forks"]
    apps = environment["application"]
    require(
        forks["data_sha256"] == ORACLE_SHA256 == apps["HLserver19"]["sha256"],
        "native data fork",
    )
    require(
        forks["resource_sha256"]
        == apps[".rsrc/HLserver19"]["sha256"]
        == RESOURCE_DIGEST,
        "native resource fork",
    )
    require(
        forks["disk_fuser_exit"] == 1 and forks["disk_fuser_output_bytes"] == 0,
        "stopped disk",
    )
    require(
        all(
            v == ["ActiveState=inactive", "MainPID=0"]
            for v in manifest["retirement"].values()
        ),
        "retirement",
    )


def check_isolation(root: Path) -> None:
    """Verify the isolated namespace and the empty host capture."""
    require(
        json.loads((root / "ns-route.json").read_text()) == []
        and [i["ifname"] for i in json.loads((root / "ns-addr.json").read_text())]
        == ["lo"],
        "namespace isolation",
    )
    host = root / "host.pcap"
    require(
        host.stat().st_size == EMPTY_PCAP_BYTES and not read_packets(host),
        "host control",
    )


def check_case_identity(plan: Record, report: Record, environment: Record) -> None:
    """Verify the case's environment, oracle identity and clean planner revision."""
    require(
        plan["environment"] == environment and plan["gap_ids"] == ["GAP-016"],
        "case environment",
    )
    ident = report["driver_identity"]
    require(
        (report["status"], report["oracle_sha256"], ident["commit"], ident["dirty"])
        == ("completed", ORACLE_SHA256, PLANNER_COMMIT, []),
        "capture identity",
    )


def check_readiness(gates: Record, case: str) -> None:
    """Check the three recorder identities against the initial receipts."""
    for location in ("guest", "namespace", "host"):
        gate = gates[f"{case}-{location}-gate.json"]
        first = gates[f"{location}-ready.json"]
        require(
            all(
                gate[k] == first[k]
                for k in ("pid", "start_ticks", "netns_inode", "deadline_utc")
            ),
            "readiness identity",
        )


def comparisons(root: Path) -> Record:
    """Read the stream comparison recorded for each version case.

    Returns
    -------
    dict
        Comparisons indexed by case name.
    """
    rows = (root / "stream-comparison.jsonl").read_text().splitlines()
    result = {r["case"]: r for r in map(json.loads, rows)}
    require(set(result) == set(CASES), "stream inventory")
    return result


def replay(
    root: Path, validate_capture: cabc.Callable[[Path], object] = verify_capture
) -> None:
    """Check the supplied corpus and raise a named error on its first failed guard."""
    manifest = load(root, "manifest.json")
    check_inventory(root, manifest)
    environment = load(root, "environment.json")
    check_native_state(manifest, environment)
    check_isolation(root)
    packets = (read_packets(root / "namespace.pcap"), read_packets(root / "guest.pcap"))
    recorded = comparisons(root)
    gates = {k: v["receipt"] for k, v in load(root, "readiness.json").items()}
    baseline = None
    for case, values in CASES.items():
        capture = root / "captures" / case
        validate_capture(capture)
        plan = load(capture, "plan.json")
        report = load(capture, "report.json")
        check_case_identity(plan, report, environment)
        credentials = login_credentials(plan, report, values)
        if baseline is None:
            baseline = credentials
        require(credentials == baseline, "different credentials")
        check_reply(report)
        check_streams(report, recorded[case], packets)
        check_readiness(gates, case)


def main(root: Path) -> None:
    """Print the golden success message after a complete replay."""
    replay(root)
    print("Verified four same-account login version cases at both packet boundaries")


if __name__ == "__main__":
    main(Path(__file__).resolve().parents[1] / CORPUS)
