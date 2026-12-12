"""``binbun.ir``: the L2 a function's C was printed from, as records."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

import binbun
from binbun import ir
from conftest import FIXTURE, ROOT

CYCLES = ROOT / "tests" / "fixtures" / "cycles-x86_64.elf"


@pytest.fixture(scope="module")
def cycles_db() -> Iterator[binbun.Database]:
    """The cycles fixture: `scan` copies bytes into a 64-byte stack buffer
    at `i++ & 63`."""
    with binbun.open(CYCLES, project=False, debug="none") as db:
        db.wait(binbun.Stage.CALLERS)
        yield db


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


@pytest.mark.parametrize("assume", ["none", "all"])
def test_a_store_into_a_stack_buffer_names_the_buffer_its_index_and_the_room_left(
    cycles_db: binbun.Database, assume: str
) -> None:
    l2 = cycles_db.functions.get_by_name("scan").l2(assume=assume)
    # `buf[i++ & 63] = *s++`: under no assumption through a pointer the code
    # computes first (`v11 = &frame + (result & 0x3f); *v11 = ...`), into
    # the one frame; under all the frame is split into the objects the code
    # uses, and the index, which reaches 64 bytes, keeps every slot it can
    # reach in one: the 64-byte frame struct the store is into, never a
    # 16-byte `var_58` it would run past.
    [store] = [a for a in l2.accesses() if a.kind == "store" and a.index is not None]
    assert store.points_to is not None
    frame = store.points_to.variable
    assert frame in l2.frames and store.points_to == ir.PointsTo(frame, 0)
    if assume == "none":
        assert [f.name for f in l2.frames] == ["frame"] and frame.type.size == 88
    else:
        assert [f.name for f in l2.frames] == ["frame"] and frame.type.size == 64
    assert store.points_to.room == frame.type.size
    assert (store.scale, store.width) == (1, 8)
    assert store.index is not None
    read = {n.var.name for n in store.index.walk() if isinstance(n, ir.Var)}
    assert read == {"result"}
    masks = [n for n in store.index.walk() if isinstance(n, ir.Binary) and n.op == "and"]
    assert [m.right.constant for m in masks] == [63]


def test_references_say_what_each_use_of_a_variable_is_for(cycles_db: binbun.Database) -> None:
    l2 = cycles_db.functions.get_by_name("scan").l2(assume="all")
    counter = {(r.access, r.context) for r in l2.references("result")}
    assert {("read", "index"), ("read", "return"), ("write", "assignment")} <= counter
    s = l2.references(l2.parameters[0])
    assert any(r.context == "dereference" for r in s) and any(r.access == "write" for r in s)
    # The buffer's object: its address is taken for the indexed store.
    frame = next(f for f in l2.frames if f.name == "frame")
    assert "address" in {r.access for r in l2.references(frame)}


def test_calls_are_found_by_name_function_or_address(fixture_db: binbun.Database) -> None:
    checked = fixture_db.functions.get_by_name("checked")
    fail = fixture_db.functions.get_by_name("fail")
    l2 = checked.l2()
    [call] = l2.calls(target="fail")
    assert l2.calls(target=fail) == (call,) == l2.calls(target=fail.entry)
    assert (call.call.name, call.call.target) == ("fail", fail.entry)
    [message] = call.call.arguments
    assert message.string == '"negative"'
    assert len(l2.calls()) == 2  # fail("negative"), classify(x)


def test_nodes_print_in_l2s_own_form_and_say_their_constants(fixture_db: binbun.Database) -> None:
    l2 = fixture_db.functions.get_by_name("loop_sum").l2()
    guard = l2.body[0]
    assert isinstance(guard, ir.If) and isinstance(guard.condition, ir.Binary)
    n = l2.parameters[0].id
    assert guard.condition.text == f"sle(v{n}, 0x0:32)"
    assert guard.text is not None and guard.text.startswith(f"s{guard.id}: if sle(")
    assert (guard.condition.right.constant, guard.condition.left.constant) == (0, None)


def test_the_l2_says_which_checks_its_assumptions_hid(cycles_db: binbun.Database) -> None:
    scan = cycles_db.functions.get_by_name("scan")
    assert scan.l2(assume="none").assumptions == ()
    assumed = scan.l2(assume="all").assumptions
    assert "dereferenced" in {a.kind for a in assumed}
    assert all(any(s <= a.address < e for s, e in scan.ranges) for a in assumed)


def test_ranges_say_what_the_code_before_a_statement_proved(fixture_db: binbun.Database) -> None:
    l2 = fixture_db.functions.get_by_name("loop_sum").l2()
    [n] = l2.parameters
    # `if (n <= 0) return 0;`: n is at most 0 in the branch, at least 1 after.
    guard = l2.body[0]
    assert isinstance(guard, ir.If) and isinstance(guard.condition, ir.Binary)
    [early] = guard.then
    found = l2.range_at(early, guard.condition.left)
    assert found is not None and found.signed == (-(2**31), 0)
    assert l2.ranges_at(l2.body[1])[n].signed == (1, 2**31 - 1)
    # A comparison is no variable: nothing is said of it.
    assert l2.range_at(early, guard.condition) is None
    # The counter's last write before its loop: 0.
    loop = next(s for s in l2.statements() if isinstance(s, ir.For))
    [init] = loop.init
    assert isinstance(init, ir.Assign) and isinstance(init.place, ir.Variable)
    assert l2.ranges_at(loop)[init.place].constant == 0


def test_a_runs_recording_says_what_each_statement_and_call_did(fixture_db: binbun.Database) -> None:
    loop_sum = fixture_db.functions.get_by_name("loop_sum")
    checked = fixture_db.functions.get_by_name("checked")
    run = loop_sum.run('format = 1\nname = "five"\narguments = ["5"]\n')
    recording = run.recording
    assert recording is run.recording and recording.l2 is not None
    # The sum of checked(i % 7) = classify(i) * 2 for i in 0..5.
    assert recording.stop.kind == "returned" and recording.stop.value is not None
    assert recording.stop.value.bits == 20 + 42 + 64 + 86 + 108
    loop = next(s for s in recording.l2.statements() if isinstance(s, ir.For))
    decisions = recording.trace(loop).occurrences
    assert [(o.iteration, o.decided) for o in decisions] == [(1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (5, 1)]
    assert [c.callee.address for c in recording.calls] == [checked.entry] * 5
    assert [c.arguments[0].bits for c in recording.calls] == [0, 1, 2, 3, 4]
    assert [c.result.bits for c in recording.calls if c.result] == [20, 42, 64, 86, 108]
    call = recording.calls[0]
    assert call.how == "stepped" and call.recording is not None
    assert call.recording.entry == checked.entry and call.recording.stop.kind == "returned"
    assert isinstance(call.node, ir.CallExpr) and call.node.call.target == checked.entry
    with pytest.raises(ir.StaleNodeError):
        recording.trace(checked.l2().body[0])


@pytest.mark.parametrize("assume", ["none", "all"])
def test_a_run_logs_its_stores_with_the_statement_that_made_them(
    cycles_db: binbun.Database, assume: str
) -> None:
    scan = cycles_db.functions.get_by_name("scan")
    state = (
        'format = 1\nname = "abc"\narguments = ["0x10000", "0x20000"]\n'
        '[[region]]\naddress = "0x10000"\nstring = "abc"\n'
        '[[region]]\naddress = "0x20000"\nvalues = ['
        + ", ".join(['"u64:0"'] * 8)
        + "]\n"
    )
    recording = scan.run(state, assume=assume).recording
    assert recording.stop.kind == "returned" and recording.writes_count == len(recording.writes)
    assert recording.l2 is not None
    [store] = [a for a in recording.l2.accesses() if a.kind == "store" and a.index is not None]
    # `buf[i++ & 63] = *s++` for each of "abc": one byte each, one after another.
    copied = [w for w in recording.writes if w.statement is store.node]
    assert [(w.size, w.value.bits) for w in copied] == [(1, ord("a")), (1, ord("b")), (1, ord("c"))]
    assert [w.address - copied[0].address for w in copied] == [0, 1, 2]
    # Then `memcpy(out, buf, 64)`, as four 16-byte stores to `out`.
    out = [w for w in recording.writes if 0x20000 <= w.address < 0x20040]
    assert [(w.address, w.size) for w in out] == [(0x20000 + 16 * k, 16) for k in range(4)]
    assert out[0].value.text.endswith("636261")


def test_locations_say_where_each_variable_is_at_each_instruction() -> None:
    path = ROOT / "tests" / "fixtures" / "debuggee-O0-x86_64.elf"
    with binbun.open(path, project=False) as db:
        f = db.functions.get_by_name("count_request")
        assert f is not None
        l2 = f.l2(assume="none")
        located = l2.locations
        assert located is not None
        # At the entry: the parameters in their registers, nothing else.
        at_entry = {row.variable.name: row for row in located.at(f.entry)}
        assert set(at_entry) == {"req", "scale"}
        assert at_entry["req"].place == "rdi"
        assert at_entry["req"].parts == ir.RegisterPlace("rdi", "rdi", 0, 64)
        assert at_entry["scale"].place == "esi"
        # `total` from after its first store (+0xf) on, in its slot.
        assert not [r for r in located.at(f.entry + 0xF) if r.variable.name == "total"]
        [total] = [r for r in f.variables_at(f.entry + 0x17) if r.variable.name == "total"]
        assert total.parts == ir.StackPlace(-0x10, 8)
        assert total.place == "[entry_sp-0x10]"
        # The stack pointer per instruction, and the accesses with slots.
        assert located.instruction(f.entry) == ir.StackPointer(f.entry, f.entry + 1, "entry", 0)
        stores = [a for a in located.accesses if a.offset == -0x10 and a.kind == "store"]
        assert stores and stores[0].address == f.entry + 0xF and stores[0].size == 8
