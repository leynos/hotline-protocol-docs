"""Verify the published online idle measurements through the retained jq replay."""

import json
import shutil
import subprocess  # ruff: ignore[suspicious-subprocess-import]  # local jq with a fixed argument list
from pathlib import Path

import pytest

CORPUS = (
    Path(__file__).resolve().parents[1]
    / "evidence/gap-remediation/2026-12-04/native-online-idle-01"
)


def test_retained_online_idle_observation() -> None:
    """Both packet projections show 610 seconds of application idle and client FIN."""
    jq = shutil.which("jq")
    assert jq is not None, "the online idle replay requires jq"
    result = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]  # fixed local argv
        [jq, "-f", "replay.jq", "observation.json"],
        cwd=CORPUS,
        check=True,
        capture_output=True,
        text=True,
    )
    replay = json.loads(result.stdout)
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
