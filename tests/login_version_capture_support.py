"""Read and write JSON records in disposable login version capture fixtures.

The login verifier tests use these helpers to alter individual corpus files and
the JSON-lines stream comparisons before replay.
"""

import json
import typing as typ

if typ.TYPE_CHECKING:
    from pathlib import Path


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
