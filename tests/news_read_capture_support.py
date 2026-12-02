"""Helpers for falsifying disposable article-read capture records."""

import hashlib
import json
import typing as typ

if typ.TYPE_CHECKING:
    from pathlib import Path
    from types import ModuleType


def read_json(corpus: Path, path: str) -> dict[str, typ.Any]:
    """Read one record from the disposable corpus.

    Returns
    -------
    dict[str, typing.Any]
        The parsed record.
    """
    return json.loads((corpus / path).read_text())


def write_json(corpus: Path, path: str, value: dict[str, typ.Any]) -> None:
    """Write a falsified record only inside the disposable corpus."""
    (corpus / path).write_text(json.dumps(value, indent=2) + "\n")


def read_case(
    module: ModuleType, corpus: Path, case: str
) -> tuple[dict[str, typ.Any], dict[str, typ.Any], dict[str, typ.Any]]:
    """Load the case and listed reference needed by ``check_read``.

    Returns
    -------
    tuple[dict[str, typing.Any], dict[str, typing.Any], dict[str, typing.Any]]
        The report, plan and decoded reference request.
    """
    report = read_json(corpus, f"captures/{case}/report.json")
    plan = read_json(corpus, f"captures/{case}/plan.json")
    reference_plan = read_json(corpus, "captures/334-absent/plan.json")
    reference = module.decode_frame(bytes.fromhex(reference_plan["steps"][7]["hex"]))
    return report, plan, reference


def update_author_comparison(corpus: Path, received_hex: str) -> None:
    """Keep the copied first article reply's guest and loopback digests consistent."""
    comparison = corpus / "stream-comparison.jsonl"
    rows = [json.loads(line) for line in comparison.read_text().splitlines()]
    row = next(row for row in rows if row["case"] == "334-absent")
    digest = hashlib.sha256(bytes.fromhex(received_hex))
    for view_record in row["views"].values():
        view_record["received_sha256"] = digest.hexdigest()
    comparison.write_text("".join(json.dumps(row) + "\n" for row in rows))
