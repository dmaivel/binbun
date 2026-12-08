"""Review from Python: an agent files a finding over the socket, once
however often it files it; the person reads it in process, confirms it
and comments in its thread, and may not retitle it (the title is its
author's); a change is read back by its edits and
functions, reverted wherever it is in the history, in process and by a
follower, and marked reviewed, edits of the program told apart from
conversation and marks."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import binbun
import pytest
from conftest import FIXTURE


@pytest.fixture()
def window(tmp_path: Path) -> Iterator[tuple[binbun.Database, binbun.Server]]:
    """The fixture with a project of its own, served as a window is."""
    with binbun.open(FIXTURE, project=tmp_path / "project", debug="none") as db:
        db.wait(binbun.Stage.CALLERS)
        with db.serve(ui=True) as server:
            yield db, server


def test_a_finding_filed_over_the_socket_is_confirmed_and_commented_on_in_process(
    window: tuple[binbun.Database, binbun.Server],
) -> None:
    db, server = window
    classify = db.functions.get_by_name("classify")
    assert classify is not None
    document = db.decompile(classify)
    with binbun.connect(socket=server.socket, agent="Hunter") as hunter:
        agent = hunter._connection.agent
        assert agent is not None and agent != db.identity
        there = hunter.functions[classify.entry]

        def file() -> binbun.Finding:
            return hunter.findings.create(
                there,
                "Returns a sign",
                body="It returns -1, 0 or 1.",
                evidence=["three returns"],
            )

        filed = file()
        assert file().id == filed.id, "filed again: the same finding"
        assert (filed.kind, filed.status, filed.severity) == ("claim", "open", None)
        assert filed.author == binbun.Author(agent, "agent")
        # In process: listed, found by its function, read whole.
        assert [f.id for f in db.findings] == [filed.id]
        assert [f.id for f in db.findings.in_function(classify)] == [filed.id]
        here = db.findings.get(filed.id)
        assert here is not None
        assert (here.title, here.body, here.comments) == (
            "Returns a sign",
            "It returns -1, 0 or 1.",
            0,
        )
        assert [e.quote for e in here.evidence] == ["three returns"]
        assert (
            here.thread.anchor.kind == "function"
            and here.thread.anchor.address == classify.entry
        )
        # The person may not retitle it; they confirm it and comment.
        with pytest.raises(binbun.ConversationError):
            here.retitle("Mine")
        confirmed = here.confirm()
        assert confirmed.status == "confirmed"
        assert (
            confirmed.status_by is not None and confirmed.status_by.key == db.identity
        )
        comment = here.comment("Agreed.", evidence=[document.lines[1]])
        assert comment.thread == here.thread.id
        assert [p.body for p in here.thread.posts] == [
            "It returns -1, 0 or 1.",
            "Agreed.",
        ]
        assert here.refresh().comments == 1
        # Its author retitles it, and adds a vulnerability's severity.
        assert filed.retitle("Returns the sign").title == "Returns the sign"
        assert filed.set_kind("vulnerability").set_severity("low").severity == "low"
        assert filed.set_severity(None).severity is None
        assert [f.id for f in hunter.findings.list(status="confirmed")] == [filed.id]
        assert hunter.findings.list(status="open") == []
        assert [f.id for f in hunter.findings.list(kind="vulnerability")] == [filed.id]
        rejected = filed.reject("false_premise", "one return is an error")
        assert (rejected.status, rejected.reason, rejected.note) == (
            "rejected",
            "false_premise",
            "one return is an error",
        )
        assert rejected.activity[-1].what == "rejected false_premise: one return is an error"
        # A rejection says why, from the list; a closing how.
        with pytest.raises(binbun.ProtocolError, match="needs its reason"):
            filed.set_status("rejected")
        with pytest.raises(binbun.ProtocolError, match="no finding closing reason"):
            filed.close("done")  # type: ignore[arg-type]
        closed = filed.close("reported")
        assert (closed.status, closed.reason, closed.note) == ("closed", "reported", None)
        assert len(filed.recheck()) == 1
    # Findings are conversation: nothing to undo.
    assert db.undo() is None
    assert all(entry.program == 0 for entry in db.history)


def test_a_change_is_read_back_reverted_and_marked_reviewed_in_process_and_by_a_follower(
    window: tuple[binbun.Database, binbun.Server],
) -> None:
    db, server = window
    classify = db.functions.get_by_name("classify")
    checked = db.functions.get_by_name("checked")
    assert classify is not None and checked is not None
    db.functions.set_name(classify, "sign")
    db.functions.set_name(checked, "guarded")
    renamed = db.history[1]
    [edit] = db.edits_of(renamed)
    assert (edit.kind, edit.address, edit.before, edit.after) == (
        "function_name",
        classify.entry,
        None,
        "sign",
    )
    assert [f.entry for f in db.functions_of(renamed.id)] == [classify.entry]
    # The older of the two undone, the newer kept.
    reverted = db.revert(renamed)
    assert reverted is not None and reverted.skipped == []
    assert (classify.name, checked.name) == ("classify", "guarded")
    db.mark_reviewed(db.history[0])
    marked = db.history
    assert (marked[0].program, marked[1].program) == (0, 1)
    assert [a.key for a in marked[1].reviewed_by] == [db.identity]
    db.mark_reviewed([marked[1]], reviewed=False)
    assert db.history[2].reviewed_by == []
    # A follower reverts the rename of `checked` the same way.
    local = binbun.connect(socket=server.socket, mode="local", author="script:follower")
    try:
        assert isinstance(local, binbun.Database)
        named = next(
            e
            for e in local.history
            if [x.after for x in local.edits_of(e)] == ["guarded"]
        )
        assert local.revert(named) is not None
        assert local.functions[checked.entry].name == "checked"
    finally:
        local.close()
    assert checked.name == "checked"
