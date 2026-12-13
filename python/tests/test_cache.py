"""The analysis cache: `cache=False` neither reads nor writes it; a binary
opened again reads what the first opening kept, and decompiles the same."""

from __future__ import annotations

from pathlib import Path

import pytest

import binbun
from conftest import FIXTURE


def every_c(cache: bool) -> list[str]:
    """Every function of the fixture decompiled, opened with `cache`."""
    with binbun.open(FIXTURE, project=False, debug="none", cache=cache) as db:
        db.wait(binbun.Stage.CALLERS)
        return [db.decompile(function).text for function in db.functions]


def entries(home: Path) -> list[str]:
    """The kinds of the analysis cache's entries under `home`."""
    return sorted(
        path.name.split("-")[0]
        for folder in home.rglob("analyses")
        for path in folder.iterdir()
    )


def test_cache_off_keeps_nothing_and_on_reads_back_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BINBUN_HOME", str(tmp_path))
    monkeypatch.delenv("BINBUN_NO_CACHE", raising=False)
    computed = every_c(cache=False)
    assert entries(tmp_path) == []
    assert every_c(cache=True) == computed
    kept = entries(tmp_path)
    assert {"program", "references", "callers"} <= set(kept)
    assert every_c(cache=True) == computed
    # Read back, not computed again under other keys.
    assert entries(tmp_path) == kept
