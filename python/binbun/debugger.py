"""binbun's debugger: a program run under gdbserver, in this process.

>>> import binbun
>>> from binbun import debugger
>>> from binbun.debugger import Stop
>>> with binbun.open("server", project=False) as db:   # doctest: +SKIP
...     f = db.functions.get_by_name("parse_header")
...     with debugger.launch([db.path], input=b"GET / HTTP/1.0\\n", db=db) as t:
...         bp = t.breakpoints.add(f)
...         match t.run(timeout=10):
...             case None:
...                 t.interrupt()                  # still running: a Stop
...             case Stop.Breakpoint() as stop if stop.hit(bp):
...                 data = t.memory.read(t.registers["rdi"], t.registers["rsi"])
...                 back = t.step_out(timeout=5)   # Stop.Step, back in the caller
...             case Stop.Signal(signal="SIGSEGV") as crash:
...                 print(crash.address, crash.fault_address)
...             case Stop.Exit(code=code):
...                 print(code, t.output.stdout)

:func:`launch` starts the program under gdbserver (installed apart:
Debian and Ubuntu's ``gdbserver``, Fedora's ``gdb-gdbserver``, Arch's
``gdb``), stopped at its first instruction, and returns its
:class:`Target`. Linux on x86-64; gdbserver runs it without address
space randomization unless ``aslr=True``.

**Addresses.** Breakpoints take static addresses, as the database has
them (an ``int``, a ``Function``, a ``CLine``: its first instruction,
any object at one address), bound through the main image's slide; that
needs ``db=``, the database of the same binary (else ``live=True`` and a
live address). Memory and registers are live. A record carries
``address`` (static, ``None`` outside the main image or without
``db=``) and ``live_address``; ``t.to_static`` and ``t.to_live``
convert.

**Lifetimes.** Records (:class:`Stop`, :class:`Frame`, :class:`Thread`,
:class:`Module`, :class:`Output`) are frozen values, never stale. Register
and memory reads and ``t.frames()`` are of the stop they are made at: a
read after the program resumed reads anew. :class:`Breakpoint` handles
last until removed or the program ends.

**Waits.** ``run`` and ``wait`` return the :class:`Stop`, or ``None`` when
the timeout passes, the program still running (``timeout=0``: resume
and return at once); Ctrl-C raises ``KeyboardInterrupt``, the program
still running. ``step``, ``step_over`` and ``step_out`` interrupt the
program when their timeout passes and return that stop (a
``Stop.Interrupt``); on Ctrl-C they interrupt it, then raise. Once the
program ended (``Stop.Exit``), resuming raises
:class:`~binbun.TargetExitedError`; anything but ``interrupt()`` and the
waits while it runs raises :class:`~binbun.TargetRunningError`. The GIL
is released while waiting, and another thread may ``interrupt()``.

**Conditions.** ``t.breakpoints.add(where, when=f)`` stops at a hit only
when ``f(stop)`` is true; false resumes past it. ``f`` runs on the
thread waiting (in ``run``, ``wait``, a step), the program stopped: it
may read registers and memory, and must not resume, step or change
breakpoints (that raises :class:`~binbun.DebuggerError` in it). If it
raises, the hit is returned with the exception as
``stop.condition_error``.

**Output.** The program's stdin is a pipe (``input=``, written and closed
after; ``input=None`` keeps it open for ``t.stdin``), its stdout and
stderr pipes read from the start, their last MiB kept (``t.output``). A
C program's stdout to a pipe is fully buffered: one killed by a signal
loses what it had not flushed.

**Frames** (``t.frames()``) are unwound by the modules' call frame
information, else the frame-pointer chain; the analysis's stack-pointer
offsets are not used yet.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from binbun import _native
from binbun._native import CLine, _address
from binbun._errors import (
    DebuggerError,
    MemoryAccessError,
    TargetExitedError,
    UnsupportedError,
)

if TYPE_CHECKING:
    from binbun._native import Database, Function, _Target

__all__ = [
    "Breakpoint",
    "BreakpointStop",
    "Breakpoints",
    "EntryStop",
    "ExitStop",
    "Frame",
    "InterruptStop",
    "Memory",
    "Module",
    "Output",
    "Registers",
    "SignalStop",
    "Signals",
    "Stdin",
    "StepStop",
    "Stop",
    "Target",
    "Thread",
    "launch",
]

OUTPUT_LIMIT: int = 1 << 20
"""The most bytes kept of each output (the last ones)."""

_HELPER = ("-m", "binbun._exec")


def launch(
    argv: Sequence[str | bytes | os.PathLike[str]],
    *,
    input: bytes | bytearray | memoryview | None = b"",  # noqa: A002 - the API's name
    env: Mapping[str, str | None] | None = None,
    cwd: str | os.PathLike[str] | None = None,
    db: Database | None = None,
    aslr: bool = False,
    timeout: float = 30.0,
    gdbserver: str | os.PathLike[str] | None = None,
) -> Target:
    """Starts ``argv`` (the program, then its arguments, passed as given:
    no shell) under gdbserver, stopped at its first instruction.

    ``input`` is written to its stdin, which is then closed (``None``:
    left open, for ``t.stdin``). ``env`` sets variables of this process's
    environment for it (``None`` as a value removes one); ``cwd`` is its
    working directory. ``db``, the database of the same binary, binds
    static addresses (its entry point gives the slide) and names frames'
    functions. ``aslr=True`` keeps address space randomization on.
    ``timeout`` (seconds) is how long the launch, and each request to
    gdbserver after it, may take. ``gdbserver`` is its path if not the one
    on ``PATH``.

    Raises :class:`~binbun.LaunchError` if gdbserver or the program does
    not start (all killed), :class:`~binbun.UnsupportedError` off Linux;
    Ctrl-C kills what was started and raises ``KeyboardInterrupt``.
    """
    if isinstance(argv, (str, bytes, os.PathLike)):
        raise TypeError("argv is a list: [program, *arguments]")
    if not argv:
        raise ValueError("argv is empty: name the program")
    if not timeout > 0:
        raise ValueError(f"timeout must be > 0, not {timeout}")
    launcher = getattr(_native, "_launch", None)
    if launcher is None or sys.platform != "linux":
        raise UnsupportedError("binbun.debugger runs programs under gdbserver on Linux only")
    if not sys.executable:
        raise DebuggerError("the interpreter's path is unknown: the exec helper runs as `python -m binbun._exec`")
    arguments = [os.fsdecode(argument) for argument in argv]
    native: _Target = launcher(
        arguments,
        helper=[sys.executable, *_HELPER],
        env=[(name, value) for name, value in (env or {}).items()],
        cwd=None if cwd is None else os.fsdecode(cwd),
        aslr=aslr,
        gdbserver=None if gdbserver is None else os.fsdecode(gdbserver),
        static_entry=None if db is None else db.start_ip,
        timeout=float(timeout),
        output_limit=OUTPUT_LIMIT,
    )
    target = Target(native, db=db, timeout=float(timeout))
    if input is not None:
        native.stdin_write(bytes(input))
        native.stdin_close()
    return target


def _hex(value: int | None) -> str:
    return "None" if value is None else f"{value:#x}"


@dataclass(frozen=True, kw_only=True)
class Stop:
    """Why the program stopped, where and when: one of the kinds below,
    matched as ``case Stop.Breakpoint():``. ``address`` is the static pc
    (``None`` outside the main image or without ``db=``), ``live_address``
    the live one (``None`` once the program ended); ``thread`` the number
    of the thread that stopped; ``generation`` how many times the program
    had been resumed."""

    Entry: ClassVar[type[EntryStop]]
    """At its first instruction, as launched."""
    Breakpoint: ClassVar[type[BreakpointStop]]
    """At a breakpoint of ours."""
    Signal: ClassVar[type[SignalStop]]
    """A signal stopped it (a fault: ``fault_address``)."""
    Step: ClassVar[type[StepStop]]
    """A step ended."""
    Interrupt: ClassVar[type[InterruptStop]]
    """Our interrupt stopped it."""
    Exit: ClassVar[type[ExitStop]]
    """It ended: ``code``, or the ``signal`` that killed it."""

    kind: ClassVar[str] = "stop"
    """The kind, snake case: ``entry``, ``breakpoint``, ``signal``,
    ``step``, ``interrupt``, ``exit``."""

    address: int | None
    live_address: int | None
    thread: int | None
    generation: int

    def hit(self, breakpoint: _Breakpoint) -> bool:
        """Whether this is a hit of ``breakpoint``."""
        return False

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data: its kind and fields (a breakpoint as
        its id, an exception as its text)."""
        data: dict[str, Any] = {"kind": self.kind}
        for item in dataclasses.fields(self):
            value = getattr(self, item.name)
            if isinstance(value, Breakpoint):
                value = value.id
            elif isinstance(value, BaseException):
                value = repr(value)
            data[item.name] = value
        return data

    def __repr__(self) -> str:
        where = f" at {_hex(self.address)} (live {_hex(self.live_address)})" if self.live_address is not None else ""
        return f"<Stop.{type(self).__name__.removesuffix('Stop')}{self._detail()}{where} thread {self.thread} generation {self.generation}>"

    def _detail(self) -> str:
        return ""


@dataclass(frozen=True, kw_only=True, repr=False)
class EntryStop(Stop):
    """``Stop.Entry``: at the program's first instruction, as launched."""

    kind: ClassVar[str] = "entry"


@dataclass(frozen=True, kw_only=True, repr=False)
class BreakpointStop(Stop):
    """``Stop.Breakpoint``: a breakpoint of ours was hit. ``breakpoint``
    is its handle; ``watch_address`` the address a watchpoint saw
    accessed; ``condition_error`` what its ``when=`` raised, if it did
    (the hit is returned then)."""

    kind: ClassVar[str] = "breakpoint"
    breakpoint: _Breakpoint | None
    watch_address: int | None = None
    condition_error: BaseException | None = None

    def hit(self, breakpoint: _Breakpoint) -> bool:
        """Whether this is a hit of ``breakpoint``."""
        return self.breakpoint is breakpoint

    def _detail(self) -> str:
        return "" if self.breakpoint is None else f" #{self.breakpoint.id}"


@dataclass(frozen=True, kw_only=True, repr=False)
class SignalStop(Stop):
    """``Stop.Signal``: a signal the policy stops on (``t.signals``),
    ``signal`` by name (``"SIGSEGV"``). For a fault, ``fault_address``
    is the address it faulted at and ``fault_code`` its ``si_code``
    (``SEGV_MAPERR`` is 1), when gdbserver gives them. Resuming delivers
    the signal unless ``t.signals.discard()``."""

    kind: ClassVar[str] = "signal"
    signal: str
    fault_address: int | None = None
    fault_code: int | None = None

    def _detail(self) -> str:
        fault = "" if self.fault_address is None else f" fault {self.fault_address:#x}"
        return f" {self.signal}{fault}"


@dataclass(frozen=True, kw_only=True, repr=False)
class StepStop(Stop):
    """``Stop.Step``: a step (``step``, ``step_over``, ``step_out``)
    ended."""

    kind: ClassVar[str] = "step"


@dataclass(frozen=True, kw_only=True, repr=False)
class InterruptStop(Stop):
    """``Stop.Interrupt``: our interrupt stopped the program."""

    kind: ClassVar[str] = "interrupt"


@dataclass(frozen=True, kw_only=True, repr=False)
class ExitStop(Stop):
    """``Stop.Exit``: the program ended, exiting with ``code`` or killed
    by ``signal`` (by name), the other ``None``."""

    kind: ClassVar[str] = "exit"
    code: int | None = None
    signal: str | None = None

    def _detail(self) -> str:
        return f" code {self.code}" if self.signal is None else f" {self.signal}"


Stop.Entry = EntryStop
Stop.Breakpoint = BreakpointStop
Stop.Signal = SignalStop
Stop.Step = StepStop
Stop.Interrupt = InterruptStop
Stop.Exit = ExitStop


@dataclass(frozen=True)
class Frame:
    """A frame of a thread's stack, the innermost first (``index`` 0, at
    the thread's registers). ``live_address`` is its pc (in the frames
    after the first, the return address, where the call returns to),
    ``address`` the static one (``None`` outside the main image or
    without ``db=``); ``cfa`` the canonical frame address (the stack
    pointer before the call that made it); ``return_address`` where it
    returns to, if known; ``module`` the path of the module it is in (the
    main image's as launched; ``None`` in none whose file was read, as
    the vDSO); ``function`` the database's function holding it, if any;
    ``how`` how it was found: ``registers`` (the first), else how its
    callee was unwound: ``cfi`` (call frame information), ``analysis``
    or ``frame_pointer``. The last frame's ``return_address`` is
    ``None`` where no rule unwinds it."""

    index: int
    live_address: int
    address: int | None
    cfa: int
    return_address: int | None
    module: str | None
    function: Function | None
    how: Literal["registers", "cfi", "analysis", "frame_pointer"]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data (the function as its entry)."""
        data = dataclasses.asdict(self)
        data["function"] = None if self.function is None else self.function.entry
        return data

    def __repr__(self) -> str:
        name = "" if self.function is None else f" in {self.function.name}"
        return f"<Frame {self.index} at {_hex(self.address)} (live {self.live_address:#x}){name} by {self.how}>"


@dataclass(frozen=True)
class Thread:
    """A thread of the program: its number (``id``, Linux's thread id),
    its process's, its name and the core it last ran on, as gdbserver
    says them."""

    id: int | None
    process: int | None
    name: str | None
    core: int | None


@dataclass(frozen=True)
class Module:
    """A module loaded in the program: its path, ``base`` (what is added
    to its file's addresses: the slide for the main image), its dynamic
    section's live address, and whether it is the main image."""

    path: str
    base: int
    dynamic: int | None
    main: bool

    def __repr__(self) -> str:
        return f"<Module {self.path} base {self.base:#x}{' (main)' if self.main else ''}>"


@dataclass(frozen=True)
class Output:
    """What the program wrote: the last bytes of its stdout and stderr
    (:data:`OUTPUT_LIMIT` each) and how many came before them."""

    stdout: bytes
    stderr: bytes
    stdout_dropped: int
    stderr_dropped: int


class Breakpoint:
    """A breakpoint of ours: its ``id``, ``address`` (static, ``None`` if
    set by a live address outside the main image), ``live_address``,
    ``kind`` (``software``: an ``int3`` written in the code; ``hardware``:
    a debug register, four at most) and ``when`` (its condition). Valid
    until removed or the program ends."""

    __slots__ = ("_target", "address", "id", "kind", "live_address", "when")

    id: int
    address: int | None
    live_address: int
    kind: Literal["software", "hardware"]
    when: Callable[[Stop], object] | None

    def __init__(
        self,
        target: Target,
        id: int,  # noqa: A002 - the API's name
        address: int | None,
        live_address: int,
        kind: Literal["software", "hardware"],
        when: Callable[[Stop], object] | None,
    ) -> None:
        self._target = target
        self.id = id
        self.address = address
        self.live_address = live_address
        self.kind = kind
        self.when = when

    def remove(self) -> None:
        """Removes it (``t.breakpoints.remove(bp)``)."""
        self._target.breakpoints.remove(self)

    def __repr__(self) -> str:
        return f"<Breakpoint #{self.id} at {_hex(self.address)} (live {self.live_address:#x}) {self.kind}>"


# The handle, as `Stop`'s own `Breakpoint` (the kind of stop) hides it there.
_Breakpoint = Breakpoint


class Breakpoints:
    """The target's breakpoints (``t.breakpoints``), in the order added."""

    def __init__(self, target: Target) -> None:
        self._target = target
        self._by_id: dict[int, Breakpoint] = {}

    def add(
        self,
        where: object,
        *,
        kind: Literal["software", "hardware"] = "software",
        when: Callable[[Stop], object] | None = None,
        live: bool = False,
    ) -> Breakpoint:
        """A breakpoint at ``where``: a static address (an ``int``, a
        ``Function``: its entry; a ``CLine``: its first instruction; any
        binbun object at one address), bound through the slide (which
        needs ``db=``); with ``live=True``, a live address. ``kind`` is
        ``software`` or ``hardware``; ``when``, a condition the hit must
        meet (see the module's documentation)."""
        target = self._target
        target._resuming("breakpoints.add()")
        if kind not in ("software", "hardware"):
            raise ValueError(f"kind is 'software' or 'hardware', not {kind!r}")
        if live:
            if not isinstance(where, int):
                raise TypeError("live=True takes a live address, an int")
            live_address = where
            address = target.to_static(where)
        else:
            address = _static_of(where)
            found = target.to_live(address)
            if found is None:
                raise DebuggerError(
                    "a static address needs the main image's slide: launch with db=, or pass a live address with live=True"
                )
            live_address = found
        number = target._native.add_breakpoint(live_address, kind == "hardware")
        breakpoint = Breakpoint(target, number, address, live_address, kind, when)
        self._by_id[number] = breakpoint
        return breakpoint

    def remove(self, breakpoint: Breakpoint) -> None:
        """Removes ``breakpoint``."""
        self._target._resuming("breakpoints.remove()")
        if self._by_id.get(breakpoint.id) is not breakpoint:
            raise DebuggerError(f"{breakpoint!r} is not one of this target's")
        self._target._native.remove_breakpoint(breakpoint.id)
        del self._by_id[breakpoint.id]

    def clear(self) -> None:
        """Removes every breakpoint."""
        for breakpoint in list(self._by_id.values()):
            self.remove(breakpoint)

    def get(self, id: int) -> Breakpoint | None:  # noqa: A002 - the API's name
        """The breakpoint numbered ``id``, if it is one of ours."""
        return self._by_id.get(id)

    def _ended(self) -> None:
        self._by_id.clear()

    def __iter__(self) -> Iterator[Breakpoint]:
        return iter(list(self._by_id.values()))

    def __len__(self) -> int:
        return len(self._by_id)


def _static_of(where: object) -> int:
    if isinstance(where, CLine):
        if not where.addresses:
            raise ValueError(f"line {where.number} has no instructions")
        return where.addresses[0]
    return _address(where)


class Registers:
    """The registers of the thread that stopped (``t.registers``), by the
    names gdbserver gives (``rax``, ``rip``, ``eflags``, ``xmm0``): read
    at the current stop, as ints."""

    def __init__(self, target: Target) -> None:
        self._target = target
        self._names: list[str] | None = None

    def names(self) -> list[str]:
        """Every register's name, in gdbserver's order."""
        if self._names is None:
            self._names = self._target._native.register_names()
        return list(self._names)

    def _bytes(self, name: str) -> bytes | None:
        if name not in self.names():
            raise KeyError(name)
        return self._target._native.register(name)

    def __getitem__(self, name: str) -> int:
        value = self._bytes(name)
        if value is None:
            raise DebuggerError(f"{name} is unavailable at this stop")
        return int.from_bytes(value, "little")

    def __setitem__(self, name: str, value: int) -> None:
        current = self._bytes(name)
        if current is None:
            raise DebuggerError(f"{name} is unavailable at this stop: its size is unknown")
        size = len(current)
        self._target._native.set_register(name, (value % (1 << (8 * size))).to_bytes(size, "little"))

    def __contains__(self, name: object) -> bool:
        return name in self.names()

    def all(self) -> dict[str, int]:
        """Every register gdbserver has at this stop, by name."""
        found = {}
        for name in self.names():
            value = self._target._native.register(name)
            if value is not None:
                found[name] = int.from_bytes(value, "little")
        return found


class Memory:
    """The program's memory (``t.memory``), by live address, at the
    current stop."""

    def __init__(self, target: Target) -> None:
        self._target = target

    def read(self, address: int, size: int, *, partial: bool = False) -> bytes:
        """``size`` bytes at ``address``. Raises
        :class:`~binbun.MemoryAccessError` if some do not read; with
        ``partial=True``, returns those before the first that does not."""
        if size < 0:
            raise ValueError(f"size must be >= 0, not {size}")
        data = self._target._native.read(address, size)
        if len(data) < size and not partial:
            raise MemoryAccessError(f"{size} bytes at {address:#x} do not read: only the first {len(data)} do")
        return data

    def write(self, address: int, data: bytes | bytearray | memoryview) -> None:
        """Writes ``data`` at ``address``; raises
        :class:`~binbun.MemoryAccessError` where gdbserver cannot."""
        self._target._native.write(address, bytes(data))


class Signals:
    """The signal policy (``t.signals``): which signals stop the program
    (``"stop"``, a ``Stop.Signal``) and which pass to it at once
    (``"pass"``), by name. GDB's by default: the program's own timers,
    children and I/O (``SIGALRM``, ``SIGCHLD``...) pass, the rest stop.
    ``SIGTRAP`` and ``SIGINT`` are the debugger's and never pass."""

    def __init__(self, target: Target) -> None:
        self._target = target

    def __getitem__(self, name: str) -> Literal["pass", "stop"]:
        return "pass" if name in self.passed() else "stop"

    def __setitem__(self, name: str, action: Literal["pass", "stop"]) -> None:
        if action not in ("pass", "stop"):
            raise ValueError(f"a signal's action is 'pass' or 'stop', not {action!r}")
        self._target._native.set_pass(name, action == "pass")

    def passed(self) -> list[str]:
        """The signals that pass, by name."""
        return self._target._native.passed()

    @property
    def pending(self) -> str | None:
        """The signal the program stopped on, which resuming delivers."""
        return self._target._native.pending_signal()

    def discard(self) -> None:
        """Drops the pending signal: the program resumes without it."""
        self._target._native.discard_signal()


class Stdin:
    """The program's stdin (``t.stdin``), when launched with
    ``input=None``."""

    def __init__(self, target: Target) -> None:
        self._target = target

    def write(self, data: bytes | bytearray | memoryview) -> None:
        """Queues ``data`` for it: written as the program reads."""
        self._target._native.stdin_write(bytes(data))

    def close(self) -> None:
        """Closes it once what was queued is written: the program reads
        the end of its input."""
        self._target._native.stdin_close()


class Target:
    """A program under gdbserver (:func:`launch`). A context manager: the
    program and gdbserver are killed at the end of the ``with``."""

    db: Database | None
    """The database static addresses are bound through, if given."""
    breakpoints: Breakpoints
    """Its breakpoints."""
    registers: Registers
    """The stopped thread's registers."""
    memory: Memory
    """Its memory, by live address."""
    signals: Signals
    """The signal policy."""
    stdin: Stdin
    """Its stdin (with ``input=None``)."""

    def __init__(self, native: _Target, *, db: Database | None, timeout: float) -> None:
        self._native = native
        self._timeout = timeout
        self.db = db
        self._bounds = None if db is None else (db.minimum_ea, db.maximum_ea)
        self._stop: Stop | None = None
        self._waiting = 0
        self._condition = False
        self._output: Output | None = None
        self.breakpoints = Breakpoints(self)
        self.registers = Registers(self)
        self.memory = Memory(self)
        self.signals = Signals(self)
        self.stdin = Stdin(self)
        raw = native.stop()
        if raw is not None:
            self._take(raw)

    def __enter__(self) -> Target:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.finish()

    def __repr__(self) -> str:
        return f"<binbun.debugger.Target pid {self.pid} {self._stop!r}>"

    # --- State ---------------------------------------------------------

    @property
    def stop(self) -> Stop | None:
        """The current stop (the last, once the program ended); ``None``
        while it runs. Reading it does not consume it."""
        if self._native.running():
            return None
        return self._stop

    @property
    def running(self) -> bool:
        """Whether the program runs."""
        return self._native.running()

    @property
    def pid(self) -> int | None:
        """The program's process id."""
        return self._native.pid()

    @property
    def slide(self) -> int | None:
        """The main image's slide (live less static), if known."""
        return self._native.slide()

    def to_live(self, address: int) -> int | None:
        """The live address of the main image's static ``address``
        (``None`` without the slide)."""
        slide = self._native.slide()
        return None if slide is None else (address + slide) % (1 << 64)

    def to_static(self, address: int) -> int | None:
        """The static address of the live ``address``: ``None`` outside the
        main image (as the database spans it) or without ``db=``."""
        slide = self._native.slide()
        if slide is None or self._bounds is None:
            return None
        static = address - slide
        low, high = self._bounds
        return static if low <= static < high else None

    @property
    def threads(self) -> list[Thread]:
        """The program's threads, at the current stop."""
        return [Thread(id=thread, process=process, name=name, core=core) for process, thread, name, core in self._native.threads()]

    @property
    def modules(self) -> list[Module]:
        """The program's modules at the current stop: the main image
        first (if its slide is known), then the libraries the dynamic
        linker has loaded (none before it ran)."""
        main, libraries, _linked = self._native.modules()
        found = [] if main is None else [Module(path=main[0], base=main[1], dynamic=main[2], main=True)]
        found += [Module(path=path, base=base, dynamic=dynamic, main=False) for path, base, dynamic in libraries]
        return found

    @property
    def output(self) -> Output:
        """What the program has written so far."""
        if self._output is not None:
            return self._output
        return Output(*self._native.output())

    def frames(self, limit: int = 64, *, thread: int | None = None) -> list[Frame]:
        """Up to ``limit`` frames of ``thread`` (the one that stopped by
        default), the innermost first. Unwinding stops where no rule
        works; nothing guessed is shown as a frame."""
        if limit < 1:
            raise ValueError(f"limit must be >= 1, not {limit}")
        frames = []
        for index, (pc, cfa, back, module, how) in enumerate(self._native.frames(limit, thread)):
            address = self.to_static(pc)
            # A caller's pc is its return address: the call is before it.
            function = self._function(self.to_static(pc - 1) if index else address)
            frames.append(
                Frame(
                    index=index,
                    live_address=pc,
                    address=address,
                    cfa=cfa,
                    return_address=back,
                    module=module,
                    function=function,
                    how=how,  # type: ignore[arg-type]
                )
            )
        return frames

    def _function(self, address: int | None) -> Function | None:
        if self.db is None or address is None:
            return None
        found = self.db.functions.get_containing(address)
        return found[0] if found else None

    # --- Run control ---------------------------------------------------

    def run(self, timeout: float | None = None) -> Stop | None:
        """Resumes the program and waits for its stop: ``None`` if
        ``timeout`` (seconds) passes first, the program still running."""
        self._resuming("run()")
        deadline = _deadline(timeout)
        self._resume()
        got = self._await(deadline, stepping=False)
        return None if got is None else got[1]

    def wait(self, timeout: float | None = None) -> Stop | None:
        """Waits for the running program's stop: ``None`` if ``timeout``
        passes first, the program still running."""
        self._resuming("wait()")
        deadline = _deadline(timeout)
        if not self._native.running():
            if self._native.ended():
                raise TargetExitedError("the program has ended")
            raise DebuggerError("the program is stopped: run() resumes it")
        got = self._await(deadline, stepping=False)
        return None if got is None else got[1]

    def step(self, timeout: float | None = None) -> Stop:
        """Steps the thread that stopped one instruction (into a call)."""
        self._resuming("step()")
        deadline = _deadline(timeout)
        self._native.step()
        self._stop = None
        return self._stepped(deadline)[1]

    def step_over(self, timeout: float | None = None) -> Stop:
        """Steps one instruction, a call whole: on to where it returns."""
        self._resuming("step_over()")
        deadline = _deadline(timeout)
        after = self._native.call_return()
        if after is None:
            self._native.step()
            self._stop = None
            return self._stepped(deadline)[1]
        sp = self.registers["rsp"]
        return self._run_to(after, sp, deadline)

    def step_out(self, timeout: float | None = None) -> Stop:
        """Runs until the current function returns to its caller (by the
        return address its frame gives): a ``Stop.Step`` there, or what
        stopped the program first."""
        self._resuming("step_out()")
        deadline = _deadline(timeout)
        frames = self._native.frames(2)
        if len(frames) < 2:
            raise DebuggerError("the caller is unknown: no frame unwinds past this one")
        return self._run_to(frames[1][0], frames[0][1], deadline)

    def interrupt(self) -> Stop | None:
        """Stops the running program, and returns its stop (``None`` when
        another thread is waiting for it: that wait returns it). Stopped
        already, the current stop."""
        if not self._native.running():
            if self._native.ended():
                raise TargetExitedError("the program has ended")
            return self._stop
        self._native.interrupt()
        if self._waiting:
            return None
        raw = self._native.wait(self._timeout)
        if raw is None:
            raise DebuggerError(f"the program did not stop within {self._timeout} s of the interrupt")
        return self._take(raw)

    def kill(self) -> None:
        """Kills the program (interrupting it first if it runs)."""
        self._resuming("kill()")
        self._native.kill()
        raw = self._native.stop()
        if raw is not None:
            self._take(raw)

    def finish(self) -> Output:
        """Ends it all: the program killed if still there, gdbserver ended,
        both reaped. What the program wrote. Again: the same output."""
        if self._output is not None:
            return self._output
        if not self._native.ended():
            with contextlib.suppress(DebuggerError):
                self._native.kill()
        data = self._native.finish()
        self._output = Output(*data) if data is not None else Output(b"", b"", 0, 0)
        self.breakpoints._ended()
        return self._output

    # --- Internals -----------------------------------------------------

    def _resuming(self, what: str) -> None:
        if self._condition:
            raise DebuggerError(f"{what} in a when= condition: a condition must not resume, step or change breakpoints")

    def _resume(self) -> None:
        self._native.cont()
        self._stop = None

    def _run_to(self, live: int, sp: int, deadline: float | None) -> Stop:
        """Runs to ``live`` with the stack pointer at ``sp`` or above (a
        recursive call's hit is passed): a ``Stop.Step`` there."""
        temporary = self._native.add_breakpoint(live, False)
        try:
            self._resume()
            while True:
                raw, stop = self._stepped(deadline)
                ours = raw[0] == "breakpoint" and raw[4] == temporary
                if not ours:
                    return stop
                if self.registers["rsp"] >= sp:
                    step = StepStop(
                        address=stop.address,
                        live_address=stop.live_address,
                        thread=stop.thread,
                        generation=stop.generation,
                    )
                    self._stop = step
                    return step
                self._resume()
        finally:
            if not self._native.running() and not self._native.ended():
                self._native.remove_breakpoint(temporary)

    def _stepped(self, deadline: float | None) -> tuple[Any, Stop]:
        got = self._await(deadline, stepping=True)
        if got is None:
            raise DebuggerError("a step ended without a stop")
        return got

    def _await(self, deadline: float | None, *, stepping: bool) -> tuple[Any, Stop] | None:
        """The next stop (native and record) that is not a hit its
        condition passes; ``None`` when the deadline passes, unless
        ``stepping``: then the program is interrupted and that stop
        returned. Ctrl-C: when ``stepping``, the program is interrupted
        first."""
        while True:
            left = None if deadline is None else max(0.0, deadline - time.monotonic())
            self._waiting += 1
            try:
                raw = self._native.wait(left)
            except KeyboardInterrupt:
                if stepping:
                    self._take(self._halt())
                raise
            finally:
                self._waiting -= 1
            if raw is None:
                if not stepping:
                    return None
                raw = self._halt()
                return raw, self._take(raw)
            stop = self._condition_of(self._take(raw))
            if stop is None:
                self._resume()
                continue
            return raw, stop

    def _halt(self) -> Any:
        self._native.interrupt()
        raw = self._native.wait(self._timeout)
        if raw is None:
            raise DebuggerError(f"the program did not stop within {self._timeout} s of the interrupt")
        return raw

    def _condition_of(self, stop: Stop) -> Stop | None:
        """``stop``, unless its breakpoint's condition is false (``None``:
        resume); with ``condition_error`` if the condition raised."""
        if not isinstance(stop, BreakpointStop) or stop.breakpoint is None or stop.breakpoint.when is None:
            return stop
        self._condition = True
        try:
            keep = stop.breakpoint.when(stop)
        except Exception as error:  # noqa: BLE001 - the condition's, returned with the hit
            stop = dataclasses.replace(stop, condition_error=error)
            self._stop = stop
            return stop
        finally:
            self._condition = False
        return stop if keep else None

    def _take(self, raw: Any) -> Stop:
        """The record of the native stop ``raw``, now the current one."""
        kind, thread, pc, generation, a, b = raw
        common: dict[str, Any] = {
            "address": None if pc is None else self.to_static(pc),
            "live_address": pc,
            "thread": thread,
            "generation": generation,
        }
        stop: Stop
        if kind == "entry":
            stop = EntryStop(**common)
        elif kind in ("breakpoint", "watch"):
            stop = BreakpointStop(breakpoint=self.breakpoints.get(a), watch_address=b, **common)
        elif kind == "signal":
            code, fault = (None, None) if b is None else b
            stop = SignalStop(signal=a, fault_address=fault, fault_code=code, **common)
        elif kind == "step":
            stop = StepStop(**common)
        elif kind == "interrupt":
            stop = InterruptStop(**common)
        elif kind == "exited":
            stop = ExitStop(code=a, **common)
        else:
            stop = ExitStop(signal=a, **common)
        if isinstance(stop, ExitStop):
            self.breakpoints._ended()
        self._stop = stop
        return stop


def _deadline(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    if not timeout >= 0:
        raise ValueError(f"timeout must be >= 0, not {timeout}")
    return time.monotonic() + timeout
