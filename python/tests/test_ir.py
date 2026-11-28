"""``binbun.ir``: the L2 a function's C was printed from, as records."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

import binbun
from binbun import ir
from conftest import FIXTURE


@pytest.fixture
def fixture_writable(tmp_path: Path) -> Iterator[binbun.Database]:
    """The fixture with a project of its own."""
    with binbun.open(FIXTURE, project=tmp_path / "project", debug="none") as db:
        db.wait(binbun.Stage.CALLERS)
        yield db


def test_every_node_a_token_stands_for_is_in_the_l2(fixture_db: binbun.Database) -> None:
    for f in fixture_db.functions:
        doc = f.decompile()
        l2 = doc.l2
        assert doc.l2 is l2
        assert l2.function == f
        for token in doc.tokens:
            if token.node is not None:
                assert l2.node(token).ref == token.node, (f.name, token)
        statements = [s.id for s in l2.statements()]
        assert len(statements) == len(set(statements))
        for node in l2.walk():
            assert all(child.parent is node for child in node.children())
        assert all(s.parent is None for s in l2.body)


def test_a_statement_is_on_the_lines_made_from_its_instructions(fixture_db: binbun.Database) -> None:
    checked = 0
    for f in fixture_db.functions:
        doc = f.decompile()
        for stmt in doc.l2.statements():
            if not stmt.addresses:
                continue
            assert stmt.c_lines, stmt
            on = set().union(*(doc.lines[n].addresses for n in stmt.c_lines))
            assert set(stmt.addresses) <= on, (f.name, stmt, stmt.c_lines)
            checked += 1
    assert checked > 20


def test_loop_sums_records_say_what_its_c_does(fixture_db: binbun.Database) -> None:
    db = fixture_db
    loop_sum = db.functions.get_by_name("loop_sum")
    checked = db.functions.get_by_name("checked")
    doc = loop_sum.decompile()
    l2 = doc.l2
    [parameter] = l2.parameters
    assert (parameter.kind, parameter.position, parameter.identity) == (
        "parameter",
        0,
        ("register rdi",),
    )
    assert (parameter.type.kind, parameter.type.width, parameter.type.signed) == ("int", 32, True)
    assert parameter.name in doc.text and l2.returns is not None and l2.returns.width == 32

    # `if (n <= 0) return 0;`, the guard before the loop.
    guard = l2.body[0]
    match guard:
        case ir.If(condition=ir.Binary(op="sle", left=ir.Var(var=v), right=ir.Const(value=0))):
            assert v is parameter
        case _:
            pytest.fail(f"{guard} is not the guard")
    assert doc.lines[guard.c_lines[0]].text.lstrip().startswith("if (")

    # `for (i = 0; i < n; i++) sum += checked(i % 7);`
    loop = next(s for s in l2.statements() if isinstance(s, ir.For))
    match loop.condition:
        case ir.Binary(op="slt", left=ir.Var(var=counter), right=ir.Var(var=limit)):
            assert limit is parameter and counter.kind == "local"
        case _:
            pytest.fail(f"{loop.condition} is not the loop's test")
    calls = [e for e in l2.expressions() if isinstance(e, ir.CallExpr)]
    [call] = [c for c in calls if c.call.target == checked.entry]
    assert len(call.call.arguments) == 1 and call.call.signature.kind == "code"
    assert call.statement in loop.body
    assert "checked(" in doc.lines[call.c_lines[0]].text

    # The call instruction the listing shows made that call.
    [site] = [x.from_ea for x in loop_sum.xrefs_from() if x.to_ea == checked.entry]
    assert call in l2.at(site)


def test_a_rename_keeps_the_nodes_and_a_type_makes_another_decompilation(
    fixture_writable: binbun.Database,
) -> None:
    db = fixture_writable
    f = db.functions.get_by_name("loop_sum")
    before = f.decompile()
    l2 = before.l2
    loop = next(s for s in l2.statements() if isinstance(s, ir.For))
    parameter = next(v for v in before.variables if v.kind == "parameter")
    counter = next(v for v in before.variables if v.name == "i")

    parameter.rename("limit")
    renamed = f.l2()
    assert renamed is not l2
    # Renaming reprints the same decompilation: its nodes are this one's.
    assert renamed.node(loop).ref == loop.ref
    assert renamed.parameters[0].name == "limit" and l2.parameters[0].name != "limit"

    counter.set_type("unsigned int")
    retyped = f.l2()
    with pytest.raises(ir.StaleNodeError):
        retyped.node(loop)
    # Variables are found again by what they were made from.
    assert retyped.variable(l2.parameters[0]).name == "limit"
    assert retyped.variable(counter).type.signed is False
