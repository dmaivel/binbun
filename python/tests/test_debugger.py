"""``binbun.debugger`` under gdbserver, for real (skipped where gdbserver
is not installed or off Linux), on ``tests/fixtures/debuggee-x86_64.elf``
(``debuggee.c``) launched with its database: a breakpoint by
``Function`` stops in the function at static addresses, with the input
in its first argument; ``step_out`` returns to ``main``; ``when=``
filters hits; faults say their address and the user's frame; exits give
their code and output; a timeout leaves the program running until
``interrupt()``; nothing is left after ``with``."""

from __future__ import annotations

import shutil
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
        "TargetRunningError",
        "TargetExitedError",
        "StubLostError",
        "UnsupportedError",
        "MemoryAccessError",
    ):
        assert issubclass(getattr(binbun, name), binbun.DebuggerError), name
    assert issubclass(binbun.DebuggerError, binbun.BinbunError)
    assert issubclass(binbun.StaleHandleError, binbun.StaleError)
    assert Stop.Breakpoint is debugger.BreakpointStop
    assert issubclass(Stop.Exit, Stop)
