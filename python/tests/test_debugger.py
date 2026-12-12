"""``binbun.debugger`` under gdbserver, for real (skipped where gdbserver
is not installed or off Linux), on ``tests/fixtures/debuggee-x86_64.elf``
(``debuggee.c``) launched with its database: a breakpoint by
``Function`` stops in the function at static addresses, with the input
in its first argument; ``step_out`` returns to ``main``; ``when=``
filters hits; faults say their address and the user's frame; exits give
their code and output; a timeout leaves the program running until
``interrupt()``; nothing is left after ``with``. The batches:
``trace_calls`` gives the calls with their arguments and return values,
runs calls deeper than ``depth`` over and stops at ``limit``; ``run_to``
collects at each hit; ``who_writes`` names the writing instruction and
its C line, and refuses what a debug register cannot watch. ``connect``
reaches gdbserver on a loopback port, breaks and reads there, and
detaches at the end (the program runs on to its end); another host's
address is refused before any connection. ``t.frames()`` with ``db=``
unwinds a copy of the fixture whose functions have their call frame
information hidden by the database's stack pointer tables, read at each
call, a caller's registers there as recovered (``frame.registers``: a
register callees keep from its save slot, the call's ``None``). A
frame's variables are read where they live: at ``-O0`` in their slots,
at ``-O2`` in registers (the running sum in the one it accumulates in, a
caller's in a register its callee keeps through the callee's save slot,
and one in a register the call may change not live there, saying so).
The helpers: ``vmmap`` lists the image, the heap, the stack and libc;
``xinfo`` names a function and its C line, a frame (and its variable at
``-O0``), a libc symbol (at the address this process's own libc has it,
less its base), a heap block; ``telescope`` shows the return address
annotated with its caller; ``checksec`` reads the fixture's flags as
``readelf`` shows them; ``triage`` of a write to 0x10 says its facts;
``track_allocations`` gives the blocks of the ``heap`` mode with their
sizes and the sites that made and freed them."""

from __future__ import annotations

import ctypes
import os
import shutil
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

import binbun
from binbun import debugger
from binbun.debugger import Stop

ROOT = Path(__file__).resolve().parents[2]
DEBUGGEE = ROOT / "tests" / "fixtures" / "debuggee-x86_64.elf"
DEBUGGEE_O0 = ROOT / "tests" / "fixtures" / "debuggee-O0-x86_64.elf"
FIXTURES = ROOT / "tests" / "fixtures"
NEWDELETE = FIXTURES / "newdelete-x86_64.elf"
STATIC = FIXTURES / "kept-x86_64.elf"
INPUT = b"GET / HTTP/1.0\nHost: binbun\n\n"
LONG = 20.0

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("gdbserver") is None,
    reason="gdbserver on Linux only",
)


@pytest.fixture(scope="module")
def db() -> Iterator[binbun.Database]:
    with binbun.open(DEBUGGEE, project=False, debug="none") as db:
        yield db


def function(db: binbun.Database, name: str) -> binbun.Function:
    found = db.functions.get_by_name(name)
    assert found is not None, name
    return found


def holder(db: binbun.Database, address: int | None) -> str | None:
    if address is None:
        return None
    found = db.functions.get_containing(address)
    return found[0].name if found else None


def gone(pid: int) -> bool:
    """Whether process ``pid`` is gone (or a zombie nobody waits for)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] == "Z"


def wait_gone(pids: list[int]) -> None:
    deadline = time.monotonic() + 5
    while not all(gone(pid) for pid in pids):
        assert time.monotonic() < deadline, f"left behind: {pids}"
        time.sleep(0.02)


def hide_cfi(to: Path, start: int) -> None:
    """A copy of the fixture at ``to`` whose function at ``start`` has no
    call frame information: its ``.eh_frame`` entry's address range
    zeroed (the entry after its length, CIE pointer and 4-byte
    pc-relative start), which no unwinder finds it by."""
    data = bytearray(DEBUGGEE.read_bytes())
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)

    def section(index: int) -> tuple[int, int, int, int]:
        name, _, _, address, offset, size = struct.unpack_from("<IIQQQQ", data, shoff + index * shentsize)
        return name, address, offset, size

    names = section(shstrndx)[2]
    found = [section(i) for i in range(shnum) if data[names + section(i)[0] :].split(b"\0", 1)[0] == b".eh_frame"]
    _, address, offset, size = found[0]
    at = 0
    while at < size:
        (length,) = struct.unpack_from("<I", data, offset + at)
        if length == 0:
            break
        (cie,) = struct.unpack_from("<I", data, offset + at + 4)
        if cie != 0:
            (relative,) = struct.unpack_from("<i", data, offset + at + 8)
            if (address + at + 8 + relative) % (1 << 64) == start:
                struct.pack_into("<I", data, offset + at + 12, 0)
                to.write_bytes(bytes(data))
                to.chmod(0o755)
                return
        at += 4 + length
    raise AssertionError(f"no call frame information for {start:#x}")


@pytest.mark.parametrize("aslr", [False, True])
def test_a_breakpoint_by_function_sees_the_input_and_steps_out_to_main(db: binbun.Database, aslr: bool) -> None:
    parse_header = function(db, "parse_header")
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db, aslr=aslr) as t:
        entry = t.stop
        assert isinstance(entry, Stop.Entry) and entry.kind == "entry"
        # The first instruction is the dynamic linker's, not the binary's.
        assert entry.address is None and entry.live_address is not None
        assert entry.generation == 0
        if not aslr:
            assert t.slide == 0x5555_5555_4000
        bp = t.breakpoints.add(parse_header)
        assert bp.address == parse_header.entry
        assert bp.live_address == t.to_live(parse_header.entry)

        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Breakpoint) and stop.kind == "breakpoint"
        assert stop.hit(bp) and stop.breakpoint is bp
        assert stop.address == parse_header.entry
        assert holder(db, stop.address) == "parse_header"
        assert stop.live_address == t.registers["rip"]
        assert t.stop is stop
        assert t.memory.read(t.registers["rdi"], t.registers["rsi"]) == INPUT
        assert t.registers.all()["rsi"] == len(INPUT)

        frames = t.frames()
        assert [frame.how for frame in frames[:2]] == ["registers", "cfi"]
        assert frames[0].function == parse_header
        assert frames[0].address == parse_header.entry
        assert frames[1].function == function(db, "main")
        assert frames[0].return_address == frames[1].live_address

        back = t.step_out(timeout=LONG)
        assert isinstance(back, Stop.Step)
        assert holder(db, back.address) == "main"
        assert back.live_address == frames[1].live_address
        assert t.registers["rax"] == INPUT.index(b"\n")
        assert back.generation > stop.generation

        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.kind == "exit"
        assert (end.code, end.signal) == (3, None)
        assert end.live_address is None
        assert b"header 14 of 29" in t.output.stdout
        assert b"alarm" in t.output.stdout
        with pytest.raises(binbun.TargetExitedError):
            t.run(timeout=1)
        assert end.to_dict()["code"] == 3


def test_step_over_keeps_to_the_function(db: binbun.Database) -> None:
    level_two = function(db, "level_two")
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        t.breakpoints.add(level_two)
        assert isinstance(t.run(timeout=LONG), Stop.Breakpoint)
        seen = set()
        for _ in range(200):
            stop = t.step_over(timeout=LONG)
            assert isinstance(stop, Stop.Step), stop
            seen.add(holder(db, stop.address))
            if seen != {"level_two"}:
                break
        # Never into level_three; out through the return to level_one.
        assert seen == {"level_two", "level_one"}
        # One instruction into a call.
        first = t.step(timeout=LONG)
        assert isinstance(first, Stop.Step)


def test_when_filters_hits(db: binbun.Database) -> None:
    parse_header = function(db, "parse_header")
    level_three = function(db, "level_three")
    asked: list[Stop] = []
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:

        def never(stop: Stop) -> bool:
            asked.append(stop)
            # The program is stopped here: registers read.
            assert t.registers["rsi"] == len(INPUT)
            return False

        t.breakpoints.add(parse_header, when=never)
        wanted = t.breakpoints.add(level_three, when=lambda stop: t.registers["rdi"] > 0)
        stop = t.run(timeout=LONG)
        assert len(asked) == 1 and isinstance(asked[0], Stop.Breakpoint)
        assert isinstance(stop, Stop.Breakpoint) and stop.hit(wanted)
        assert stop.condition_error is None

    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:

        def broken(stop: Stop) -> bool:
            raise RuntimeError("broken condition")

        bp = t.breakpoints.add(parse_header, when=broken)
        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Breakpoint) and stop.hit(bp)
        assert isinstance(stop.condition_error, RuntimeError)
        assert t.stop is stop

    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:

        def resumes(stop: Stop) -> bool:
            t.run(timeout=0)
            return True

        t.breakpoints.add(parse_header, when=resumes)
        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Breakpoint)
        assert isinstance(stop.condition_error, binbun.DebuggerError)
        # The condition's attempt did not resume: still at the hit.
        assert not t.running and stop.address == parse_header.entry


def test_a_fault_says_its_address(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE), "crash"], input=INPUT, db=db) as t:
        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Signal) and stop.kind == "signal"
        assert stop.signal == "SIGSEGV"
        assert stop.fault_address == 0x10
        assert holder(db, stop.address) == "main"
        assert t.signals.pending == "SIGSEGV"
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.signal == "SIGSEGV" and end.code is None


def test_a_fault_in_libc_shows_the_users_frame(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE), "crash-libc"], input=INPUT, db=db) as t:
        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Signal) and stop.fault_address == 0x10
        assert stop.address is None
        frames = t.frames()
        assert frames[0].address is None and frames[0].function is None
        assert frames[0].module is not None and "libc" in frames[0].module
        assert frames[1].function == function(db, "fault_in_libc")
        assert frames[2].function == function(db, "main")


def test_frames_with_db_unwind_where_the_call_frame_information_is_hidden(db: binbun.Database, tmp_path: Path) -> None:
    level_two = function(db, "level_two")
    hidden = tmp_path / "debuggee-hidden.elf"
    hide_cfi(hidden, level_two.entry)
    with debugger.launch([str(hidden)], input=INPUT, db=db) as t:
        t.breakpoints.add(function(db, "level_three"))
        assert isinstance(t.run(timeout=LONG), Stop.Breakpoint)
        frames = t.frames()
        names = [None if frame.function is None else frame.function.name for frame in frames[:4]]
        assert names == ["level_three", "level_two", "level_one", "main"]
        assert [frame.how for frame in frames[:4]] == ["registers", "cfi", "analysis", "cfi"]
        for callee, caller in zip(frames, frames[1:]):
            assert callee.return_address == caller.live_address
            assert caller.registers["rsp"] == callee.cfa
        assert len(frames[0].registers) == 17
        assert frames[0].registers["rip"] == frames[0].live_address == t.registers["rip"]
        assert frames[0].registers["rdi"] == t.registers["rdi"]
        # level_one at its call: what the call may change, and what
        # level_two (which saves nothing) would keep, unavailable.
        assert frames[2].registers["rip"] == frames[2].live_address
        assert frames[2].registers["rax"] is None and frames[2].registers["rbx"] is None
        assert frames[2].to_dict()["registers"]["rax"] is None

    # A frame sized at run time, its CFI hidden: its caller keeps the
    # input's length in rbx, which it saved before using rbx itself.
    dynamic_frame = function(db, "dynamic_frame")
    hide_cfi(hidden, dynamic_frame.entry)
    with debugger.launch([str(hidden), "dynamic"], input=INPUT, db=db) as t:
        t.breakpoints.add(function(db, "dynamic_leaf"))
        assert isinstance(t.run(timeout=LONG), Stop.Breakpoint)
        frames = t.frames()
        names = [None if frame.function is None else frame.function.name for frame in frames[:4]]
        assert names == ["dynamic_leaf", "dynamic_frame", "keeps_rbx", "main"]
        assert [frame.how for frame in frames[:4]] == ["registers", "cfi", "analysis", "cfi"]
        assert frames[2].registers["rbx"] == len(INPUT)
        assert frames[2].registers["rax"] is None
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3


def test_a_timeout_leaves_it_running_until_interrupted(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE)], input=None, db=db) as t:
        # It waits for its input.
        assert t.run(timeout=0.5) is None
        assert t.running and t.stop is None
        with pytest.raises(binbun.TargetRunningError):
            t.registers["rip"]
        with pytest.raises(binbun.TargetRunningError):
            t.breakpoints.add(function(db, "main"))
        assert t.wait(timeout=0) is None
        stop = t.interrupt()
        assert isinstance(stop, Stop.Interrupt) and stop.kind == "interrupt"
        assert not t.running and t.stop is stop
        t.stdin.write(INPUT)
        t.stdin.close()
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3


def test_with_leaves_no_process(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE)], input=None, db=db) as t:
        assert t.run(timeout=0) is None
        pids = [t.pid, t._native.gdbserver_pid()]
        assert all(isinstance(pid, int) for pid in pids)
    wait_gone([pid for pid in pids if pid is not None])
    assert isinstance(t.finish(), debugger.Output)
    with pytest.raises(binbun.TargetExitedError):
        t.run(timeout=1)


def test_live_addresses_without_a_database() -> None:
    with debugger.launch([str(DEBUGGEE)], input=INPUT) as t:
        assert t.stop is not None and t.stop.address is None
        with pytest.raises(binbun.DebuggerError):
            t.breakpoints.add(0x1000)
        assert t.signals["SIGALRM"] == "pass" and t.signals["SIGUSR1"] == "stop"
        t.signals["SIGALRM"] = "stop"
        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Signal) and stop.signal == "SIGALRM"
        assert stop.address is None and stop.live_address is not None
        assert t.modules and any("libc" in module.path for module in t.modules)
        assert t.threads and t.threads[0].id == stop.thread


def test_a_launch_that_cannot_start_raises() -> None:
    # Said at once, not after the launch's timeout.
    started = time.monotonic()
    with pytest.raises(binbun.LaunchError, match="No such file"):
        debugger.launch([str(DEBUGGEE)], gdbserver="/nonexistent/gdbserver")
    assert time.monotonic() - started < 5
    with pytest.raises(TypeError):
        debugger.launch(str(DEBUGGEE))  # type: ignore[arg-type]


def test_the_errors() -> None:
    for name in (
        "LaunchError",
        "ConnectError",
        "TargetRunningError",
        "TargetExitedError",
        "StubLostError",
        "StateError",
        "UnsupportedError",
        "MemoryAccessError",
    ):
        assert issubclass(getattr(binbun, name), binbun.DebuggerError), name
    assert issubclass(binbun.DebuggerError, binbun.BinbunError)
    assert issubclass(binbun.StaleHandleError, binbun.StaleError)
    assert Stop.Breakpoint is debugger.BreakpointStop
    assert issubclass(Stop.Exit, Stop)


def at_main(db: binbun.Database, t: debugger.Target) -> None:
    stop = t.run_to(function(db, "main"), hits=1, timeout=LONG)
    assert len(stop) == 1 and stop[0].stop.address == function(db, "main").entry


def test_trace_calls_from_main_lists_its_calls_with_arguments_and_return_values(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        at_main(db, t)
        trace = t.trace_calls(depth=1, timeout=LONG)
        assert trace.ended == "returned" and trace.instructions > 0
        assert trace.root.function == function(db, "main") and trace.root.depth == 0
        assert trace.root.returned == 3 and trace.root.arguments[0] == 1  # argc
        by_name = {call.name: call for call in trace.calls}
        header = by_name["parse_header"]
        assert header.depth == 1 and header.traced and header.parent == 0
        assert header.address == function(db, "parse_header").entry
        assert header.arguments[1] == len(INPUT) and header.returned == INPUT.index(b"\n")
        assert t.memory.read(header.arguments[0], 4) == INPUT[:4]
        assert header.instructions is not None and header.instructions > 0
        assert holder(db, header.site) == "main"
        # memchr, called from parse_header: deeper than depth, run over.
        (inner,) = [call for call in trace.calls if call.parent == header.index]
        assert inner.depth == 2 and not inner.traced and inner.instructions is None
        # The chain: level_one(29) calls level_two(30), run over.
        one = by_name["level_one"]
        assert (one.arguments[0], one.returned) == (len(INPUT), 135)
        two = by_name["level_two"]
        assert (two.parent, two.depth, two.traced) == (one.index, 2, False)
        assert (two.arguments[0], two.returned) == (len(INPUT) + 1, 133)
        assert "level_three" not in by_name
        assert trace.rows()[header.index - 1] == header.row()
        assert len(header.row()) == len(debugger.CallTrace.COLUMNS)
        assert "parse_header(" in str(trace) and "ended: returned" in str(trace)
        # Stopped where main returns to, in libc.
        assert isinstance(trace.stop, Stop.Step) and t.stop is trace.stop
        assert t.registers["rax"] == 3 and trace.stop.address is None
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3

    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        t.run_to(function(db, "level_one"), hits=1, timeout=LONG)
        trace = t.trace_calls(timeout=LONG)
        assert trace.ended == "returned" and trace.root.returned == 135
        assert [(call.name, call.depth, call.arguments[0], call.returned) for call in trace.calls] == [
            ("level_two", 1, 30, 133),
            ("level_three", 2, 44, 132),
        ]
        assert trace.root.instructions == trace.instructions > trace.calls[0].instructions > trace.calls[1].instructions
        assert holder(db, trace.stop.address) == "main"


def test_trace_calls_stops_at_its_limit_the_target_usable(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        at_main(db, t)
        trace = t.trace_calls(limit=1, timeout=LONG)
        assert trace.ended == "limit" and len(trace) == 1
        assert trace.root.returned is None and trace.calls[0].returned is None
        assert not t.running and t.stop is trace.stop
        # At the next call instruction, not run.
        assert t._native.call_return() is not None
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3

    with debugger.launch([str(DEBUGGEE)], input=None, db=db) as t:
        at_main(db, t)
        # Stepped into read, which waits for its input: interrupted.
        trace = t.trace_calls(timeout=0.5)
        assert trace.ended == "timeout" and trace.calls[0].returned is None
        assert not t.running and t.stop is trace.stop
        t.stdin.write(INPUT)
        t.stdin.close()
        # The interrupt left nothing behind: on to the end.
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3


def test_run_to_collects_at_each_hit(db: binbun.Database) -> None:
    level_three = function(db, "level_three")
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        hits = t.run_to(level_three, collect=lambda t: t.registers["rdi"], timeout=LONG)
        # Called once: one hit, then the program's end.
        assert [(hit.index, hit.stop.address, hit.value) for hit in hits] == [(0, level_three.entry, 44)]
        assert isinstance(t.stop, Stop.Exit) and t.stop.code == 3

    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        # A collect that resumes is refused, the program left at the hit.
        with pytest.raises(binbun.DebuggerError, match="collect="):
            t.run_to(level_three, collect=lambda t: t.run(), timeout=LONG)
        assert t.stop is not None and t.stop.address == level_three.entry
        assert len(t.breakpoints) == 0
    with debugger.launch([str(DEBUGGEE)], input=None, db=db) as t:
        # Waiting for its input: interrupted at the timeout.
        assert t.run_to(level_three, timeout=0.5) == []
        assert isinstance(t.stop, Stop.Interrupt) and len(t.breakpoints) == 0


def test_who_writes_names_the_writer_and_its_c_line(db: binbun.Database) -> None:
    alarmed = db.names.get_ea("alarmed")
    on_alarm = function(db, "on_alarm")
    assert alarmed is not None
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        (write,) = t.who_writes(alarmed, 4, timeout=LONG)
        assert (write.before, write.after, write.size) == (0, 1, 4)
        assert write.address == alarmed and write.live_address == t.to_live(alarmed)
        assert write.attribution == "decoded" and write.function == on_alarm
        # x86 traps after the write: the writer is the instruction before.
        assert write.writer == on_alarm.entry != write.stop.address
        assert write.stop.address == on_alarm.entry + 10
        assert write.instruction is not None and write.instruction.startswith("mov dword ptr")
        assert write.line is not None and write.line.text.strip() == "alarmed = 1;"
        assert write.thread == write.stop.thread is not None
        assert "on_alarm" in repr(write) and write.to_dict()["function"] == on_alarm.entry
        assert isinstance(t.stop, Stop.Exit) and t.stop.code == 3

    buffer = db.names.get_ea("buffer")
    assert buffer is not None
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        # read() fills the buffer in the kernel, which does not trap: no
        # write by the program is seen.
        assert t.who_writes(buffer, 1, timeout=LONG) == []
        assert isinstance(t.stop, Stop.Exit) and t.stop.code == 3

    with debugger.launch([str(DEBUGGEE)], input=INPUT) as t:
        # Without the database the writer cannot be told; the stop's pc is
        # not given for it.
        (write,) = t.who_writes(0x5555_5555_4000 + alarmed, 4, live=True, timeout=LONG)
        assert (write.attribution, write.writer, write.instruction, write.line) == ("unavailable", None, None, None)
        assert write.address is None and write.stop.live_address == 0x5555_5555_4000 + on_alarm.entry + 10
        assert (write.before, write.after) == (0, 1)

    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        with pytest.raises(binbun.DebuggerError, match="1, 2, 4 or 8 bytes, not 3"):
            t.who_writes(buffer, 3)
        with pytest.raises(binbun.DebuggerError, match="must be aligned"):
            t.who_writes(buffer + 2, 8)
        assert len(t.breakpoints) == 0 and isinstance(t.stop, Stop.Entry)


def gdbserver_on_loopback() -> tuple[subprocess.Popen[bytes], int]:
    """gdbserver serving the fixture on a loopback port of its choosing,
    the input written to the program (gdbserver's stdin): it and the
    port."""
    server = subprocess.Popen(
        ["gdbserver", "--once", "127.0.0.1:0", str(DEBUGGEE)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert server.stdin is not None and server.stderr is not None
    server.stdin.write(INPUT)
    server.stdin.close()
    for line in server.stderr:
        if line.startswith(b"Listening on port "):
            return server, int(line.split()[-1])
    raise AssertionError("gdbserver ended without listening")


def test_connect_reaches_a_stub_on_loopback_and_detaches_at_the_end(db: binbun.Database) -> None:
    parse_header = function(db, "parse_header")
    server, port = gdbserver_on_loopback()
    try:
        with debugger.connect(f"127.0.0.1:{port}", db=db, timeout=LONG) as t:
            assert isinstance(t.stop, Stop.Entry)
            # gdbserver turns ASLR off by default.
            assert t.slide == 0x5555_5555_4000
            bp = t.breakpoints.add(parse_header)
            stop = t.run(timeout=LONG)
            assert isinstance(stop, Stop.Breakpoint) and stop.hit(bp)
            assert t.memory.read(t.registers["rdi"], t.registers["rsi"]) == INPUT
            frames = t.frames()
            assert frames[0].function == parse_header and frames[1].function == function(db, "main")
            # Its input and output are the stub's.
            assert t.output == debugger.Output(b"", b"", 0, 0)
            with pytest.raises(binbun.UnsupportedError):
                t.stdin.write(b"more")
        # Detached, not killed: the program runs on to its end.
        stdout, _ = server.communicate(timeout=LONG)
        assert server.returncode == 0
        assert b"alarm\nheader 14 of 29" in stdout
    finally:
        if server.poll() is None:
            server.kill()
            server.wait()


def test_connect_refuses_another_hosts_address() -> None:
    # 192.0.2.1 (TEST-NET-1) never answers: a connection would wait.
    started = time.monotonic()
    with pytest.raises(binbun.ConnectError, match="no authentication.*ssh -L"):
        debugger.connect("192.0.2.1:1234", timeout=LONG)
    assert time.monotonic() - started < 1
    with pytest.raises(binbun.ConnectError, match="neither host:port nor"):
        debugger.connect("1234")


@pytest.fixture(scope="module")
def db_o0() -> Iterator[binbun.Database]:
    """The -O0 build, its debug information read: every local in a stack
    slot, named and typed."""
    with binbun.open(DEBUGGEE_O0, project=False) as db:
        yield db


def test_a_frames_variables_are_typed_values_read_where_they_live(db_o0: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE_O0), "values"], input=INPUT, db=db_o0) as t:
        bp = t.breakpoints.add(function(db_o0, "count_request"))
        stop = t.run(timeout=LONG)
        assert isinstance(stop, Stop.Breakpoint) and stop.hit(bp)
        frame = t.frames()[0]
        # At the entry: the parameters in their registers, the request read
        # through the pointer (a member, an element of its array).
        req = frame["req"]
        assert req.place == "rdi" and req.type.kind == "pointer"
        assert int(req.len) == 14
        assert int(req["codes"][2]) == 16
        assert int(req.deref().codes[3]) == 17
        assert '-> "GET / HTTP/1.0\\nHost: binbun' in str(req.buf)
        assert int(frame["scale"]) == 2
        assert "len = 14" in str(req.deref())
        # `total` before its first store: not live, and said so.
        total = frame["total"]
        assert not total.live
        with pytest.raises(binbun.NotLiveError, match="total is not live"):
            int(total)
        with pytest.raises(KeyError):
            frame["nothing"]
        assert [v.name for v in frame.variables()][:2] == ["req", "scale"]
        # Unmapped memory through a pointer: the address named.
        with pytest.raises(binbun.MemoryAccessError, match="at 0x10 "):
            int(req.buf[0x10 - int(req.buf)])
        t.breakpoints.remove(bp)
        # The third weighing: the caller read at its call, its locals from
        # their slots.
        weigh = t.breakpoints.add(function(db_o0, "weigh"))
        for _ in range(3):
            stop = t.run(timeout=LONG)
            assert isinstance(stop, Stop.Breakpoint) and stop.hit(weigh)
        caller = t.frames()[1]
        assert caller.function is not None and caller.function.name == "count_request"
        assert int(caller["i"]) == 2
        held = caller["total"]
        assert int(held) == 2 * (14 + 15)
        assert held.address == caller.cfa - 8 - 0x10
        # Resumed: what was read at the stop before is stale.
        t.run(timeout=LONG)
        with pytest.raises(binbun.StaleHandleError):
            int(held)
        with pytest.raises(binbun.StaleHandleError):
            caller["i"]


def test_variables_in_registers_are_read_where_they_live(tmp_path: Path) -> None:
    with binbun.open(DEBUGGEE, project=tmp_path / "project", debug="none") as db:
        # -O2 has no names: give the variables read here theirs, each the
        # one a register holds at an instruction.
        def rename(f: binbun.Function, address: int, register: str, name: str) -> None:
            [held] = [row.variable for row in f.variables_at(address) if row.place == register]
            [named] = [
                v
                for v in f.decompile(assume="none").variables
                if tuple(v.origins) == held.identity and v.ordinal == held.ordinal
            ]
            named.rename(name)

        # `call weigh` in the loop: the sum in r14.
        count = function(db, "count_request")
        rename(count, count.entry + 0x22, "r14", "total")
        keeps = function(db, "keeps_rbx")
        [x] = [v for v in keeps.decompile(assume="none").variables if v.kind == "parameter"]
        x.rename("x")
        dynamic = function(db, "dynamic_frame")
        # `call dynamic_leaf`: the values' pointer in rdi, which the call
        # does not keep.
        rename(dynamic, dynamic.entry + 0x62, "rdi", "values")
        with debugger.launch([str(DEBUGGEE), "values"], input=INPUT, db=db) as t:
            # The loop's third call of weigh: the sum of the first two (codes
            # 14 and 15 at scale 2), in r14, where S1 had it not live.
            site = t.breakpoints.add(count.entry + 0x22)
            for _ in range(3):
                stop = t.run(timeout=LONG)
                assert isinstance(stop, Stop.Breakpoint) and stop.hit(site)
            running = t.frames()[0]["total"]
            assert running.place == "r14" and int(running) == 2 * (14 + 15)
        with debugger.launch([str(DEBUGGEE), "dynamic"], input=INPUT, db=db) as t:
            leaf = t.breakpoints.add(function(db, "dynamic_leaf"))
            stop = t.run(timeout=LONG)
            assert isinstance(stop, Stop.Breakpoint) and stop.hit(leaf)
            frames = t.frames()
            assert [f.function.name if f.function else None for f in frames[:3]] == [
                "dynamic_leaf",
                "dynamic_frame",
                "keeps_rbx",
            ]
            # keeps_rbx keeps x in rbx across its call; dynamic_frame saved
            # rbx, so its save slot holds keeps_rbx's.
            kept = frames[2]["x"]
            assert kept.place == "rbx" and int(kept) == len(INPUT)
            # dynamic_frame's pointer is in rdi at its call: not live above.
            lost = frames[1]["values"]
            assert not lost.live
            with pytest.raises(binbun.NotLiveError, match=r"values is in rdi at 0x[0-9a-f]+, which the call may change"):
                int(lost)


def test_vmmap_lists_the_image_the_heap_the_stack_and_libc(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE), "heap"], input=INPUT, db=db) as t:
        assert len(t.run_to(function(db, "heap_seen"), hits=1, timeout=LONG)) == 1
        regions = t.vmmap()
        images = regions.of_kind("image")
        assert images and all(os.path.realpath(r.path or "") == os.path.realpath(DEBUGGEE) for r in images)
        main = regions.at(t.to_live(function(db, "main").entry) or 0)
        assert main is not None and main.kind == "image" and main.perms == "r-x"
        assert [r.perms for r in regions.of_kind("heap")] == ["rw-"]
        assert [r.perms for r in regions.of_kind("stack")] == ["rw-"]
        assert regions.at(t.registers["rsp"]) == regions.of_kind("stack")[0]
        libc = [r for r in regions.of_kind("library") if os.path.basename(r.path or "").startswith("libc.so")]
        assert {r.perms for r in libc} >= {"r--", "r-x", "rw-"}
        # Nothing both writable and executable.
        assert not [r for r in regions if r.writable and r.executable]
        assert regions.rows()[0] == (images[0].start, images[0].end, "r--", 0, images[0].path, "image")
        assert "[heap]" in str(regions)


def libc_offset(name: str) -> int:
    """Where this process's libc has ``name``, less its base: the same
    file the fixture loads."""
    address = ctypes.cast(getattr(ctypes.CDLL(None), name), ctypes.c_void_p).value
    assert address is not None
    with open("/proc/self/maps") as maps:
        for line in maps:
            fields = line.split()
            if len(fields) == 6 and os.path.basename(fields[5]).startswith("libc.so") and int(fields[2], 16) == 0:
                return address - int(fields[0].split("-")[0], 16)
    raise AssertionError("libc is not mapped here")


def test_xinfo_names_functions_lines_frames_and_libc_symbols(db: binbun.Database) -> None:
    level_two = function(db, "level_two")
    line = next(line for line in level_two.decompile().lines if line.addresses)
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        t.breakpoints.add(function(db, "level_three"))
        assert isinstance(t.run(timeout=LONG), Stop.Breakpoint)
        code = t.xinfo(t.to_live(line.addresses[0]) or 0)
        assert code.function == level_two and code.function_offset == line.addresses[0] - level_two.entry
        assert code.kind == "image" and code.section == ".text" and code.static == line.addresses[0]
        assert code.line is not None and code.line.number == line.number
        offset = line.addresses[0] - level_two.entry
        assert code.short() == (f"level_two+{offset:#x}" if offset else "level_two")
        # level_two's frame: from level_three's canonical frame address up.
        frames = t.frames()
        stack = t.xinfo(frames[0].cfa)
        assert stack.kind == "stack" and stack.frame is not None and stack.frame.index == 1
        assert stack.short().startswith("[stack] frame 1 (level_two)")
        data = t.xinfo(t.to_live(db.names.get_ea("alarmed") or 0) or 0)
        assert data.name == "alarmed" and data.name_offset == 0 and data.section == ".bss"
        [libc] = [m for m in t.modules if os.path.basename(m.path).startswith("libc.so")]
        symbol = t.xinfo(libc.base + libc_offset("malloc") + 3)
        assert symbol.kind == "library" and symbol.symbol == "malloc" and symbol.symbol_offset == 3
        assert symbol.in_symbol and symbol.short() == "malloc+0x3"
        null = t.xinfo(0x10)
        assert null.kind == "unmapped" and null.mapping is None and null.describe() == "unmapped, in the null page"
        assert null.to_dict()["address"] == 0x10


def test_xinfo_names_a_stack_slots_variable_at_O0(db_o0: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE_O0), "values"], input=INPUT, db=db_o0) as t:
        weigh = t.breakpoints.add(function(db_o0, "weigh"))
        for _ in range(3):
            stop = t.run(timeout=LONG)
            assert isinstance(stop, Stop.Breakpoint) and stop.hit(weigh)
        total = t.frames()[1]["total"]
        assert total.address is not None
        info = t.xinfo(total.address + 2)
        assert info.frame is not None and info.frame.index == 1
        assert info.frame.function == function(db_o0, "count_request")
        assert info.variable == "total" and info.variable_offset == 2
        assert info.short() == "[stack] frame 1 (count_request) total+0x2"


def test_telescope_shows_the_return_address_as_its_caller(db: binbun.Database) -> None:
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        t.breakpoints.add(function(db, "level_three"))
        assert isinstance(t.run(timeout=LONG), Stop.Breakpoint)
        caller = t.frames()[1]
        scope = t.telescope(count=4)
        assert len(scope) == 4 and scope.start == scope.sp == t.registers["rsp"]
        top = scope[0]
        assert top.value == caller.live_address and top.registers == ("rsp",)
        assert top.offset == 0 and top.sp_offset == 0 and scope[1].sp_offset == 8
        assert caller.address is not None
        assert top.notes[0].startswith(f"level_two+{caller.address - function(db, 'level_two').entry:#x}: ")
        assert "(level_two+0x" in str(scope).splitlines()[0]
        # Elsewhere: a word of the data, the input's buffer through no chain.
        buffer = t.to_live(db.names.get_ea("buffer") or 0) or 0
        assert t.telescope(buffer, count=1)[0].value == int.from_bytes(INPUT[:8], "little")


def test_checksec_reads_the_fixtures_flags_as_readelf_shows_them(db: binbun.Database) -> None:
    # readelf -lWd --dyn-syms -n: GNU_STACK RW, GNU_RELRO without
    # BIND_NOW, ET_DYN with FLAGS_1 PIE, __stack_chk_fail imported, no
    # *_chk, no RPATH or RUNPATH, .symtab kept, no X86_FEATURE_1_AND.
    found = debugger.checksec(db)
    expected = {
        "nx": True,
        "pie": True,
        "relro": "partial",
        "canary": True,
        "fortify": (),
        "rpath": None,
        "runpath": None,
        "stripped": False,
        "ibt": False,
        "shstk": False,
    }
    assert {fact.name: fact.value for fact in found} == expected
    sources = {fact.name: fact.source for fact in found}
    assert "PT_GNU_STACK" in sources["nx"] and "PT_GNU_RELRO" in sources["relro"] and "DT_FLAGS_1 PIE" in sources["pie"]
    assert debugger.checksec(DEBUGGEE).rows() == found.rows()
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db) as t:
        run = t.checksec()
        assert run["relro"] == "partial" and run["slide"] == t.slide
        assert run["aslr"] is False and "ADDR_NO_RANDOMIZE" in run.facts[-2].source
    with debugger.launch([str(DEBUGGEE)], input=INPUT, db=db, aslr=True) as t:
        system = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
        assert t.checksec()["aslr"] is (system != "0")


def test_triage_of_a_write_to_0x10_says_its_facts(db: binbun.Database) -> None:
    main = function(db, "main")
    with debugger.launch([str(DEBUGGEE), "crash"], input=INPUT, db=db) as t:
        with pytest.raises(binbun.StateError, match="not a fault"):
            t.triage()
        assert isinstance(t.run(timeout=LONG), Stop.Signal)
        found = t.triage()
        assert found.signal == "SIGSEGV" and found.code_name == "SEGV_MAPERR"
        assert found.fault_address == 0x10 and found.fault_from == "siginfo"
        assert found.access == "write" and found.size == 4 and found.operand is not None and "[0x10]" in found.operand
        assert found.instruction == "mov dword ptr [0x10], 0x1"
        assert found.function == main and found.address is not None and found.address == t.stop.address  # type: ignore[union-attr]
        assert found.line is not None and found.line.function == main and "16" in found.line.text
        assert found.target is not None and found.target.kind == "unmapped" and found.target.mapping is None
        assert found.frames[0].function == main
        assert "a 4-byte write of 0x10" in found.summary and "in the null page" in found.summary
        assert found.to_dict()["line"]["number"] == found.line.number


def test_track_allocations_gives_each_blocks_size_and_sites(db: binbun.Database) -> None:
    heap_blocks = function(db, "heap_blocks")
    seen = function(db, "heap_seen")
    with debugger.launch([str(DEBUGGEE), "heap"], input=INPUT, db=db) as t:
        with pytest.raises(binbun.StateError, match="not tracked"):
            t.allocation_of(0x1000)
        t.track_allocations()
        # At the entry the dynamic linker had not loaded libc: run to the
        # program's entry, where it had.
        assert isinstance(t.stop, Stop.Step) and t.stop.address == db.start_ip
        assert len(t.breakpoints) == 0
        assert len(t.run_to(seen, hits=1, timeout=LONG)) == 1
        squares = t.registers["rdi"]
        block = t.allocation_of(squares + 8)
        assert block is not None and block.address == squares and block.size == 100
        assert block.function == "calloc" and block.arguments == (25, 4) and block.live
        assert block.site is not None and block.site.function == heap_blocks
        assert t.xinfo(squares + 8).allocation == block
        assert t.xinfo(squares + 8).short() == f"[heap] alloc {squares:#x}+0x8, 100 bytes"
        made = [a for a in t.allocations if a.site is not None and a.site.function == heap_blocks]
        assert [(a.function, a.size) for a in made] == [("malloc", 24), ("calloc", 100), ("malloc", 4000)]
        # xmalloc, the program's wrapper the engine finds: the block's site
        # is its call, malloc inside it the allocator traced.
        named = made[0]
        assert named.wrapper == "xmalloc" and named.allocated_at[0].function == function(db, "xmalloc")
        assert t.allocations.wrappers == ("xfree", "xmalloc")
        assert ("malloc", "libc.so.6") in t.allocations.traced
        assert t.allocation_of(squares + 100) != block
        # After the free: the same block, freed, with the free's site.
        assert len(t.run_to(seen, hits=1, timeout=LONG)) == 1
        freed = t.allocation_of(squares + 8)
        assert freed is not None and freed.index == block.index and not freed.live
        assert freed.freed_by == "free" and freed.freed_site is not None and freed.freed_site.function == heap_blocks
        made_at = block.site.address
        assert made_at is not None and freed.freed_site.address is not None and freed.freed_site.address > made_at
        assert "freed" in t.xinfo(squares).short()
        assert t.allocations.rows()[block.index][:5] == (block.index, squares, 100, "freed", "calloc")
        t.track_allocations(False)
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3
        assert b"heap binbun heap" in t.finish().stdout
        # Freed through xfree after tracking stopped: not seen, kept live.
        assert t.allocations[named.index].live


def test_a_wrappers_free_is_its_callers(db: binbun.Database) -> None:
    heap_blocks = function(db, "heap_blocks")
    with debugger.launch([str(DEBUGGEE), "heap"], input=INPUT, db=db) as t:
        t.track_allocations()
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 3
        [named] = [a for a in t.allocations if a.wrapper == "xmalloc"]
        assert named.size == 24 and named.state == "freed" and named.freed_by == "free"
        assert named.freed_wrapper == "xfree" and named.freed_site is not None
        assert named.freed_site.function == heap_blocks
        assert named.freed_at is not None and named.freed_at[0].function == function(db, "xfree")


@pytest.fixture(scope="module")
def db_cpp() -> Iterator[binbun.Database]:
    with binbun.open(NEWDELETE, project=False) as db:
        yield db


def test_track_allocations_sees_operator_new_and_delete(db_cpp: binbun.Database) -> None:
    main = function(db_cpp, "main")
    seen = next(f for f in db_cpp.functions if f.name.startswith("seen") or (f.symbol or "") == "_Z4seenPKv")
    with debugger.launch([str(NEWDELETE)], input=b"", db=db_cpp) as t:
        t.track_allocations()
        traced = dict(t.allocations.traced)
        assert os.path.basename(traced["_Znwm"]).startswith("libstdc++") and "_ZdlPvm" in traced
        hits = t.run_to(seen, hits=2, timeout=LONG, collect=lambda t: t.registers["rdi"])
        node, numbers = (hit.value for hit in hits)
        made = t.allocation_of(node)
        assert made is not None and made.address == node and made.size == 16
        assert made.function == "_Znwm" and made.allocator.shown == "operator new(size_t)"
        assert made.site is not None and made.site.function == main
        array = t.allocation_of(numbers + 96)
        assert array is not None and array.function == "_Znam" and array.size == 100
        # operator new's own malloc is not seen apart.
        assert [a.function for a in t.allocations if a.address in (node, numbers)] == ["_Znwm", "_Znam"]
        end = t.run(timeout=LONG)
        assert isinstance(end, Stop.Exit) and end.code == 0
        deleted = t.allocations[made.index]
        assert deleted.freed_by == "_ZdlPvm" and deleted.freed_site is not None and deleted.freed_site.function == main
        assert t.allocations[array.index].freed_by == "_ZdaPv"


def test_track_allocations_without_an_allocator_says_what_it_looked_for() -> None:
    # A static program of a few instructions: no library, no allocator.
    with debugger.launch([str(STATIC)]) as t:
        with pytest.raises(binbun.UnsupportedError, match=r"no allocator found to trace: looked for the \d+ allocators") as found:
            t.track_allocations()
        assert "kept-x86_64.elf" in str(found.value) and "operator" not in str(found.value)
        assert "libc, jemalloc" in str(found.value)


def test_the_allocator_table_resolves_against_pe_and_mach_o_imports() -> None:
    # allocators-msvc-x86_64.exe imports the process heap's and ntdll's
    # allocators, the CRT's and MSVC's operator new and delete;
    # allocators-x86_64.macho the malloc family and malloc zones.
    with binbun.open(FIXTURES / "allocators-msvc-x86_64.exe", project=False) as db:
        found = {item.allocator.name: item for item in debugger.allocators_in(db)}
    assert set(found) == {
        "HeapAlloc",
        "HeapReAlloc",
        "HeapFree",
        "RtlAllocateHeap",
        "RtlReAllocateHeap",
        "RtlFreeHeap",
        "malloc",
        "calloc",
        "realloc",
        "free",
        "_aligned_malloc",
        "_aligned_free",
        "??2@YAPEAX_K@Z",
        "??_U@YAPEAX_K@Z",
        "??3@YAXPEAX_K@Z",
        "??_V@YAXPEAX@Z",
    }
    assert all(item.how == "import" for item in found.values())
    assert found["HeapAlloc"].module == "KERNEL32.dll" and found["RtlFreeHeap"].module == "ntdll.dll"
    realloc = found["HeapReAlloc"].allocator
    assert (realloc.role, realloc.pointer, realloc.size) == ("reallocate", 2, (3,))
    new = found["??2@YAPEAX_K@Z"].allocator
    assert (new.family, new.shown, new.size) == ("msvc c++", "operator new(size_t)", (0,))
    assert found["_aligned_malloc"].allocator.alignment == 1
    with binbun.open(FIXTURES / "allocators-x86_64.macho", project=False) as db:
        mac = {item.allocator.name: item.allocator for item in debugger.allocators_in(db)}
    assert {name for name in mac if name.startswith("malloc_zone_")} == {
        "malloc_zone_malloc",
        "malloc_zone_calloc",
        "malloc_zone_realloc",
        "malloc_zone_memalign",
        "malloc_zone_free",
    }
    assert {"malloc", "calloc", "realloc", "free", "posix_memalign", "valloc"} <= set(mac)
    assert mac["malloc_zone_calloc"].size == (1, 2) and mac["posix_memalign"].out == 0


def test_wrappers_in_finds_xmalloc_and_xfree(db: binbun.Database) -> None:
    found = {wrapper.function.name: wrapper for wrapper in debugger.wrappers_in(db)}
    assert set(found) == {"xmalloc", "xfree"}
    assert found["xmalloc"].allocator.name == "malloc" and found["xmalloc"].size == (0,)
    assert found["xfree"].allocator.name == "free" and found["xfree"].pointer == 0


