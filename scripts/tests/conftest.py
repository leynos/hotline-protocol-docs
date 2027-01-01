"""Fixtures shared by the pytest forms of the inherited script tests."""

import os
import typing as typ

import native_missing_alias_control_host as control_host
import pytest
from capture_support import Harness

if typ.TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def harness(tmp_path: Path) -> Harness:
    """Provide a fresh scratch directory and plan builder.

    Returns
    -------
    Harness
        One rooted at the test's temporary directory.
    """
    return Harness(tmp_path)


@pytest.fixture(autouse=True)
def owned_by_this_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """Expect the files a test creates to belong to whoever runs it.

    The missing-alias controller requires the uid of the capture host, which
    continuous integration does not use.
    """
    monkeypatch.setattr(control_host, "OWNER_UID", os.getuid())
