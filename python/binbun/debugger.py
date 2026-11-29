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

**Connecting.** A program that is not your own build runs in a virtual
machine, never here: :func:`connect` reaches a stub someone started
there (QEMU's, or gdbserver in the VM through a forwarded port) by
``host:port`` on this machine or a Unix socket, and detaches from it at
the end. Another host's address is refused unless ``allow_remote=True``:
the Remote Serial Protocol has no authentication.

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
information, else, in the main image with ``db=``, by the database's
stack pointer at each instruction and save slots (``how="analysis"``:
a frame without call frame information, its frame sized at run time
too), else the frame-pointer chain. A caller is read at its call: its
``registers`` are those at the call as unwinding recovers them, ``None``
for those the call may change (``rax``, ``rcx``, ``rdx``, ``rsi``,
``rdi``, ``r8``-``r11``) and for those callees keep that no rule or
save slot recovers.

**Batches** run many steps or hits in one call, with a timeout each, and
return frozen records: ``t.trace_calls(depth=, limit=)`` steps until the
current function returns and gives its calls as a tree
(:class:`CallTrace`: each call's arguments, return value and
instructions); ``t.run_to(where, collect=f, hits=)`` stops at ``where``
again and again, a :class:`Hit` each with ``f(t)``;
``t.who_writes(address, size)`` watches up to 8 aligned bytes with a
debug register, a :class:`Write` each with the values and the writing
instruction and C line where they can be told. Each ends at its limit,
the program's end, a stop of another kind, or its timeout (the program
interrupted), the target stopped there.

**Helpers** (pwndbg's and gef's) read the stopped program and answer in
records (``str()`` for reading, ``to_dict()``, ``rows()`` for lists):
``t.vmmap()`` its mappings (:class:`MemoryMap`); ``t.xinfo(address)``
what an address is (:class:`AddressInfo`: mapping, function and C line,
library symbol, stack frame and variable, allocation);
``t.telescope()`` the words at the stack pointer and their pointer
chains (:class:`Telescope`); :func:`checksec` and ``t.checksec()`` the
binary's hardening (:class:`Checksec`); ``t.triage()`` a fault's facts
(:class:`Triage`); ``t.track_allocations()``, then ``t.allocations``
and ``t.allocation_of(address)``, the blocks the program's allocators
made since (:data:`ALLOCATORS`: the malloc family, ``operator new``,
jemalloc, tcmalloc, mimalloc; the program's own wrappers with ``db=``)
with where they were made and freed (:class:`Allocation`);
:func:`allocators_in` the allocators a binary imports or defines (on
every platform: Windows' heap API and macOS's malloc zones too) and
:func:`wrappers_in` the program's own wrappers. A parser of the heap
itself (glibc's bins, Windows' NT and segment heaps, libmalloc, musl),
for blocks made before tracing began, is a later slice.
"""

from __future__ import annotations

import builtins
import contextlib
import dataclasses
import os
import struct
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from binbun import _helpers, _native
from binbun._allocators import (
    ALLOCATORS,
    Allocator,
    FoundAllocator,
    Wrapper,
    allocators_in,
    wrappers_in,
)
from binbun._native import CLine, _address
from binbun._errors import (
    BinbunError,
    DebuggerError,
    MemoryAccessError,
    NotLiveError,
    StaleHandleError,
    StateError,
    TargetExitedError,
    TargetRunningError,
    UnsupportedError,
)
from binbun._helpers import (
    AddressInfo,
    Allocation,
    Allocations,
    Checksec,
    MemoryMap,
    Region,
    SecurityFact,
    Telescope,
    TelescopeWord,
    Triage,
    checksec,
)
from binbun.ir import RegisterPlace, StackPlace, Type

if TYPE_CHECKING:
    from binbun._native import CDocument, Database, Function, _Target
    from binbun.ir import L2, Locations, Variable

__all__ = [
    "ALLOCATORS",
    "ARGUMENTS",
    "AddressInfo",
    "Allocation",
    "Allocations",
    "Allocator",
    "Breakpoint",
    "BreakpointStop",
    "Breakpoints",
    "CallNode",
    "CallTrace",
    "Checksec",
    "EntryStop",
    "ExitStop",
    "FoundAllocator",
    "Frame",
    "Hit",
    "InterruptStop",
    "Memory",
    "MemoryMap",
    "Module",
    "Output",
    "Region",
    "Registers",
    "SecurityFact",
    "SignalStop",
    "Signals",
    "Stdin",
    "StepStop",
    "Stop",
    "Target",
    "Telescope",
    "TelescopeWord",
    "Thread",
    "Triage",
    "Value",
    "Wrapper",
    "Write",
    "allocators_in",
    "checksec",
    "connect",
    "launch",
    "wrappers_in",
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
    target = Target(native, db=db, timeout=float(timeout), aslr=aslr)
    if input is not None:
        native.stdin_write(bytes(input))
        native.stdin_close()
    return target


def connect(
    address: str | os.PathLike[str],
    *,
    db: Database | None = None,
    allow_remote: bool = False,
    timeout: float = 30.0,
) -> Target:
    """Connects to a stub someone else started, and returns its
    :class:`Target`: the program stopped where the stub has it (its first
    stop is a ``Stop.Entry``). The way to debug a program that is not your
    own build: it runs in a virtual machine, under QEMU's stub or a
    gdbserver there, never here.

    ``address`` is ``host:port`` (``[::1]:1234`` for IPv6) or a Unix
    socket's path. Only this machine's are reached (``localhost``,
    ``127.0.0.1``, ``::1``, a socket): the Remote Serial Protocol has no
    authentication, so whoever reaches the port controls the program and
    maybe its machine. Another host's raises
    :class:`~binbun.ConnectError` unless ``allow_remote=True`` (on a
    network that is yours); an SSH tunnel (``ssh -L 1234:localhost:1234
    host``, then ``connect("localhost:1234")``) makes it this machine's.

    ``db``, the database of the program's binary, binds static addresses
    (its entry gives the slide), names frames' functions, and its file is
    the main image's for unwinding. The libraries' files are the paths
    the stub names, read here if they exist: on a virtual machine they
    may not, and frames in them then follow the frame pointer.
    ``timeout`` (seconds) is how long the connection, and each request
    after it, may take.

    There is no stdin and no output here (they are the stub's). At the end
    (``finish()``, the end of the ``with``), the program is detached from
    and runs on; ``kill()`` kills it instead.

    Raises :class:`~binbun.ConnectError` if the address is refused or the
    stub is not reached or does not answer,
    :class:`~binbun.UnsupportedError` off Linux; Ctrl-C detaches from what
    was connected to and raises ``KeyboardInterrupt``.
    """
    if not timeout > 0:
        raise ValueError(f"timeout must be > 0, not {timeout}")
    connector = getattr(_native, "_connect", None)
    if connector is None or sys.platform != "linux":
        raise UnsupportedError("binbun.debugger connects to stubs on Linux only")
    native: _Target = connector(
        os.fspath(address),
        allow_remote=allow_remote,
        program=None if db is None else db.path,
        static_entry=None if db is None else db.start_ip,
        timeout=float(timeout),
    )
    return Target(native, db=db, timeout=float(timeout), aslr=None)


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
    """``Stop.Entry``: at the program's first instruction, as launched;
    connected to (:func:`connect`), where the stub had it stopped."""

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
    ``None`` where no rule unwinds it. ``registers`` are its registers by
    name (``rax`` ... ``r15``, ``rip``), as unwinding recovered them:
    the thread's in the first, those at the call after it, ``None``
    where unavailable."""

    index: int
    live_address: int
    address: int | None
    cfa: int
    return_address: int | None
    module: str | None
    function: Function | None
    how: Literal["registers", "cfi", "analysis", "frame_pointer"]
    registers: Mapping[str, int | None] = dataclasses.field(hash=False)
    _target: Target | None = dataclasses.field(default=None, compare=False, hash=False, repr=False)
    _generation: int | None = dataclasses.field(default=None, compare=False, hash=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data (the function as its entry, the
        registers a dict)."""
        data = {item.name: getattr(self, item.name) for item in dataclasses.fields(self) if not item.name.startswith("_")}
        data["function"] = None if self.function is None else self.function.entry
        data["registers"] = dict(self.registers)
        return data

    def __repr__(self) -> str:
        name = "" if self.function is None else f" in {self.function.name}"
        return f"<Frame {self.index} at {_hex(self.address)} (live {self.live_address:#x}){name} by {self.how}>"

    def variables(self) -> list[Value]:
        """Every variable of the frame's function (its parameters, then
        its locals and frame objects), each a :class:`Value` read where
        the analysis says it is: at the frame's pc on arrival (the first
        frame), at the call (those above). One no place is known to hold
        there is a value that is not ``live``, whose reads raise
        :class:`~binbun.NotLiveError` saying why. Needs ``db=`` and a frame
        in one of the database's functions; raises
        :class:`~binbun.StaleHandleError` once the program resumed."""
        l2, located, pc = self._scope()
        variables = [v for v in l2.variables if v.kind in ("parameter", "local", "frame") and v.name]
        variables.sort(key=lambda v: (v.kind != "parameter", v.position or 0, v.id))
        return [self._value(v, located, pc) for v in variables]

    def __getitem__(self, name: str) -> Value:
        """The variable ``name`` of the frame's function, as
        :meth:`variables` reads it; ``KeyError`` if the function has none
        so named."""
        l2, located, pc = self._scope()
        for variable in l2.variables:
            if variable.name == name and variable.kind in ("parameter", "local", "frame"):
                return self._value(variable, located, pc)
        raise KeyError(name)

    def _scope(self) -> tuple[L2, Locations | None, int]:
        """The function's L2 in the exact view, where its variables are,
        and the static address they are read at: the pc (the first
        frame), the call before the return address (those above)."""
        target = self._target
        if target is None or target.db is None:
            raise DebuggerError("a frame's variables need the database: launch or connect with db=")
        target._fresh(self._generation)
        if self.function is None or self.address is None:
            raise DebuggerError(f"frame {self.index} is in none of the database's functions")
        l2 = target._l2(self.function)
        pc = self.address if self.index == 0 else self.address - 1
        return l2, l2.locations, pc

    def _value(self, variable: Variable, located: Locations | None, pc: int) -> Value:
        """``variable`` read where ``located`` says it is at ``pc``."""
        target = self._target
        assert target is not None
        name = variable.name or variable.ref
        made = Value._made(target, self._generation, name, variable.type)
        if located is None:
            return made(why=f"{name}: the function does not lift again, so where its variables are is not known")
        rows = [row for row in located.at(pc) if row.variable is variable]
        # Memory first: it holds the whole object.
        rows.sort(key=lambda row: not isinstance(row.parts, StackPlace))
        for row in rows:
            parts = row.parts
            if isinstance(parts, StackPlace):
                # x86-64: the canonical frame address is the stack pointer
                # before the call, the entry's plus the return address.
                return made(address=(self.cfa - 8 + parts.offset) % (1 << 64), place=row.place)
            data = self._register(parts)
            if data is not None:
                return made(data=data, place=row.place)
        if rows:
            parts = rows[0].parts
            if self.index > 0 and isinstance(parts, RegisterPlace) and parts.register not in _KEPT:
                return made(why=f"{name} is in {rows[0].place} at {pc:#x}, which the call may change")
            return made(why=f"{name} is in {rows[0].place} at {pc:#x}, which is not recovered in frame {self.index}")
        return made(why=f"{name} is not live at {pc:#x}: no place is known to hold its value there")

    def _register(self, parts: RegisterPlace) -> builtins.bytes | None:
        """The bytes of register piece ``parts`` in this frame: the
        thread's register (the first frame), else as unwinding recovered
        it (gdbserver's vector registers by their 128-bit names: ``xmm0``
        for bits of ``zmm0``). ``None`` where unavailable."""
        if self.index == 0 and self._target is not None:
            names = self._target.registers.names()
            register = parts.register
            if register not in names and register.startswith("zmm") and parts.bit + parts.width <= 128:
                register = "x" + register[1:]
            if register not in names:
                return None
            whole = self._target._native.register(register)
            if whole is None:
                return None
            value = int.from_bytes(whole, "little")
        else:
            recovered = self.registers.get(parts.register)
            if recovered is None:
                return None
            value = recovered
        piece = (value >> parts.bit) & ((1 << parts.width) - 1)
        return piece.to_bytes((parts.width + 7) // 8, "little")


_STRING = 64
"""The most characters of a string a value's text shows."""

_ELEMENTS = 16
"""The most elements of an array a value's text shows."""

_TEXT = 512
"""The most characters of a value's text."""


class Value:
    """A typed value of the program at a stop (drgn's, on binbun's types):
    a frame's variable (``frame["len"]``) or a part of one. ``type`` its
    type (a :class:`binbun.ir.Type`), ``name`` how it was reached
    (``req->codes[2]``), ``place`` where it was read (a register's name,
    else ``address``, live), ``live`` whether a place holds it.

    ``int(v)``, ``float(v)`` and ``v.bytes`` read it; ``v.len`` or
    ``v["len"]`` a member of a struct (through a pointer too), ``v[i]`` an
    element of an array or through a pointer, ``v.deref()`` what a pointer
    points to (each read from live memory: one that does not read raises
    :class:`~binbun.MemoryAccessError` naming its address). ``str(v)``
    is C-like (``{buf = 0x7ffd... -> "GET / HTTP/1.0", len = 14}``, cut
    at a size), ``v.to_dict()`` plain data. A value that is not live raises
    :class:`~binbun.NotLiveError` on a read; any read once the program
    resumed raises :class:`~binbun.StaleHandleError`."""

    type: Type
    name: str
    place: str | None
    address: int | None

    def __init__(
        self,
        target: Target,
        generation: int | None,
        name: str,
        type: Type,  # noqa: A002 - the API's name
        *,
        address: int | None = None,
        data: builtins.bytes | None = None,
        place: str | None = None,
        why: str | None = None,
    ) -> None:
        self._target = target
        self._generation = generation
        self.name = name
        self.type = type
        self.address = address
        self._data = data
        self.place = place if place is not None else (None if address is None else f"{address:#x}")
        self._why = why

    @classmethod
    def _made(cls, target: Target, generation: int | None, name: str, type: Type) -> Callable[..., Value]:  # noqa: A002
        return lambda **where: cls(target, generation, name, type, **where)

    def __repr__(self) -> str:
        if self._why is not None:
            return f"<Value {self.name}: {self.type.name or self.type.kind} (not live)>"
        return f"<Value {self.name}: {self.type.name or self.type.kind} at {self.place}>"

    @property
    def live(self) -> bool:
        """Whether a place is known to hold it."""
        return self._why is None

    def _check(self) -> None:
        self._target._fresh(self._generation)
        if self._why is not None:
            raise NotLiveError(self._why)

    @property
    def size(self) -> int:
        """Its size in bytes (``TypeError`` if its type has none)."""
        size = self.type.size
        if size is None:
            raise TypeError(f"{self.name}: {self.type.name or self.type.kind} has no size")
        return size

    @property
    def bytes(self) -> builtins.bytes:
        """Its bytes, as read now."""
        self._check()
        if self._data is not None:
            return self._data[: self.type.size or len(self._data)]
        assert self.address is not None
        return self._target.memory.read(self.address, self.size)

    def __int__(self) -> int:
        kind = self.type.kind
        if kind in ("float", "struct", "union", "array", "vector"):
            raise TypeError(f"{self.name}: a {kind} is no integer")
        return int.from_bytes(self.bytes, "little", signed=bool(self.type.signed))

    def __index__(self) -> int:
        return int(self)

    def __float__(self) -> float:
        if self.type.kind != "float":
            return float(int(self))
        data = self.bytes
        match self.type.format:
            case "half":
                return float(struct.unpack("<e", data)[0])
            case "single":
                return float(struct.unpack("<f", data)[0])
            case "double":
                return float(struct.unpack("<d", data)[0])
            case _:
                return _extended(data)

    def __bool__(self) -> bool:
        return any(self.bytes)

    def __getattr__(self, name: str) -> Value:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self._member(name)
        except KeyError:
            raise AttributeError(f"{self.name} has no member {name}") from None

    def __getitem__(self, key: str | int) -> Value:
        if isinstance(key, str):
            return self._member(key)
        return self._element(key)

    def deref(self) -> Value:
        """What a pointer points to (``v[0]``)."""
        if self.type.kind != "pointer":
            raise TypeError(f"{self.name} is no pointer")
        return self._element(0, deref=True)

    def _part(self, name: str, type: Type, offset: int) -> Value:  # noqa: A002
        """Its part `name` of `type` at byte `offset`."""
        if self._data is not None:
            size = type.size or 0
            return Value(
                self._target,
                self._generation,
                name,
                type,
                data=self._data[offset : offset + size],
                place=self.place,
            )
        assert self.address is not None
        return Value(self._target, self._generation, name, type, address=(self.address + offset) % (1 << 64))

    def _member(self, name: str) -> Value:
        self._check()
        if self.type.kind == "pointer" and self.type.pointee is not None and self.type.pointee.kind in ("struct", "union"):
            return self.deref()._member(name).renamed(f"{self.name}->{name}")
        if self.type.kind not in ("struct", "union"):
            raise KeyError(f"{self.name} is no struct: it has no member {name}")
        for field in self.type.fields:
            if field.name == name:
                return self._part(f"{self.name}.{name}", field.type, field.offset)
        raise KeyError(f"{self.name} has no member {name}")

    def _element(self, index: int, *, deref: bool = False) -> Value:
        self._check()
        kind = self.type.kind
        if kind == "array":
            element = self.type.element
            assert element is not None
            length = self.type.length
            if length is not None and not 0 <= index < length:
                raise IndexError(f"{self.name}[{index}]: it has {length} elements")
            return self._part(f"{self.name}[{index}]", element, index * _size(element, self.name))
        if kind == "pointer":
            pointee = self.type.pointee
            if pointee is None:
                raise TypeError(f"{self.name} points to nothing known (void *): no element size")
            at = (int(self) + index * _size(pointee, self.name)) % (1 << 64)
            name = f"*{self.name}" if deref else f"{self.name}[{index}]"
            return Value(self._target, self._generation, name, pointee, address=at)
        raise TypeError(f"{self.name} is no array or pointer")

    def renamed(self, name: str) -> Value:
        """The same value, reached as ``name``."""
        copy = Value(self._target, self._generation, name, self.type, address=self.address, data=self._data, place=self.place, why=self._why)
        return copy

    def __str__(self) -> str:
        text = self._text(depth=0)
        return text if len(text) <= _TEXT else text[: _TEXT - 3] + "..."

    def _text(self, depth: int) -> str:
        if self._why is not None:
            self._target._fresh(self._generation)
            return "<not live>"
        kind = self.type.kind
        try:
            if kind in ("struct", "union"):
                if depth >= 2:
                    return "{...}"
                parts = [f"{f.name or f'+{f.offset}'} = {self._part(f.name or '', f.type, f.offset)._text(depth + 1)}" for f in self.type.fields]
                return "{" + ", ".join(parts) + "}"
            if kind == "array":
                element = self.type.element
                if element is not None and element.kind == "char":
                    return _quoted(self.bytes)
                length = self.type.length or 0
                shown = [self._element(i)._text(depth + 1) for i in range(min(length, _ELEMENTS))]
                return "{" + ", ".join(shown + (["..."] if length > _ELEMENTS else [])) + "}"
            if kind == "pointer":
                address = int(self)
                pointee = self.type.pointee
                if pointee is not None and pointee.kind == "char" and address:
                    data = self._target.memory.read(address, _STRING + 1, partial=True)
                    return f"{address:#x} -> {_quoted(data) if data else '<unreadable>'}"
                return f"{address:#x}"
            if kind == "float":
                return repr(float(self))
            if kind == "bool":
                return "true" if int(self) else "false"
            if kind == "enum":
                value = int(self)
                return next((name for name, known in self.type.constants if known == value), str(value))
            if kind in ("bits", "code", "vector"):
                return f"{int.from_bytes(self.bytes, 'little'):#x}"
            return str(int(self))
        except MemoryAccessError:
            return f"<unreadable at {_hex(self.address)}>"

    def to_dict(self) -> dict[str, Any]:
        """Plain data: its name, type, place and address, whether it is
        live, and its value (a struct's members by name, an array's
        elements, a number; ``None`` where it does not read, with
        ``error`` saying why)."""
        data: dict[str, Any] = {
            "name": self.name,
            "type": self.type.name or self.type.kind,
            "place": self.place,
            "address": self.address,
            "live": self.live,
        }
        try:
            data["value"] = self._plain(depth=0)
        except (NotLiveError, MemoryAccessError, TypeError) as error:
            data["value"] = None
            data["error"] = str(error)
        return data

    def _plain(self, depth: int) -> Any:
        kind = self.type.kind
        if kind in ("struct", "union"):
            if depth >= 4:
                return None
            return {f.name or f"+{f.offset}": self._part(f.name or "", f.type, f.offset)._plain(depth + 1) for f in self.type.fields}
        if kind == "array":
            length = min(self.type.length or 0, 256)
            return [self._element(i)._plain(depth + 1) for i in range(length)]
        if kind == "float":
            return float(self)
        if kind == "vector":
            return self.bytes.hex()
        return int(self)


def _size(of: Type, name: str) -> int:
    """`of`'s size, for stepping through `name`'s elements."""
    size = of.size
    if size is None:
        raise TypeError(f"{name}: its elements ({of.name or of.kind}) have no size")
    return size


def _quoted(data: builtins.bytes) -> str:
    """`data` up to its NUL as a C string, cut at `_STRING` characters."""
    text = data.split(b"\0", 1)[0]
    cut = len(text) > _STRING
    text = text[:_STRING]
    escaped = "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else {10: "\\n", 9: "\\t", 34: '\\"', 92: "\\\\"}.get(b, f"\\x{b:02x}") for b in text)
    return f'"{escaped}{"..." if cut else ""}"'


def _extended(data: builtins.bytes) -> float:
    """An x87 80-bit extended float's value (as near as a float goes)."""
    mantissa = int.from_bytes(data[:8], "little")
    top = int.from_bytes(data[8:10], "little")
    sign = -1.0 if top & 0x8000 else 1.0
    exponent = top & 0x7FFF
    if exponent == 0x7FFF:
        return sign * float("inf") if mantissa << 1 == 0 else float("nan")
    if exponent == 0:
        return sign * mantissa * 2.0 ** (1 - 16383 - 63)
    return sign * mantissa * 2.0 ** (exponent - 16383 - 63)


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


ARGUMENTS: tuple[str, ...] = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
"""The registers of the first six integer arguments (the SysV ABI's)."""

_KEPT = frozenset(("rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"))
"""The registers a callee keeps for its caller (the SysV ABI's): any other
a caller holds a variable in at its call, the call may change."""


def _name(function: Function | None) -> str | None:
    return None if function is None else function.name


def _plain(record: object, function_fields: tuple[str, ...] = ("function",)) -> dict[str, Any]:
    """A record's fields as plain data: a function as its entry, a stop as
    its own dict, a C line as its first instruction and text."""
    data: dict[str, Any] = {}
    for item in dataclasses.fields(record):  # type: ignore[arg-type]
        value = getattr(record, item.name)
        if item.name in function_fields:
            value = None if value is None else value.entry
        elif isinstance(value, Stop):
            value = value.to_dict()
        elif isinstance(value, CLine):
            value = {"function": value.function.entry, "number": value.number, "text": value.text}
        data[item.name] = value
    return data


@dataclass(frozen=True)
class CallNode:
    """A call :meth:`Target.trace_calls` saw. ``index`` is its place in
    the trace (the root is 0, the calls from 1, in the order made);
    ``parent`` its caller's index (``None`` for the root); ``depth`` how
    deep (the root 0, its calls 1). ``address`` and ``live_address`` are
    the callee's entry (static: ``None`` outside the main image or
    without ``db=``), ``function`` the database's function there, if
    any; ``site`` and ``live_site`` the call instruction's (``None`` for
    the root). ``arguments`` are the first six integer arguments by the
    SysV ABI (:data:`ARGUMENTS`) at its entry (the root's: where the
    trace started), ``returned`` ``rax`` when it returned (``None`` if it
    did not within the trace). ``instructions`` is how many instructions
    were stepped while it ran (its traced callees' included); ``None``
    when it was stepped over (``traced`` false: deeper than ``depth``, run
    at full speed)."""

    index: int
    parent: int | None
    depth: int
    address: int | None
    live_address: int
    function: Function | None
    site: int | None
    live_site: int | None
    arguments: tuple[int, ...]
    returned: int | None
    instructions: int | None
    traced: bool

    @property
    def name(self) -> str | None:
        """Its function's name, if the database has one there."""
        return _name(self.function)

    def row(self) -> tuple[Any, ...]:
        """Its row: :attr:`CallTrace.COLUMNS`' values, plain data."""
        return (
            self.index,
            self.parent,
            self.depth,
            self.address,
            self.live_address,
            self.name,
            self.site,
            self.live_site,
            self.arguments,
            self.returned,
            self.instructions,
            self.traced,
        )

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data (the function as its entry)."""
        return _plain(self)

    def __str__(self) -> str:
        callee = self.name or _hex(self.address if self.address is not None else self.live_address)
        arguments = ", ".join(f"{value:#x}" for value in self.arguments)
        returned = "did not return" if self.returned is None else f"-> {self.returned:#x}"
        ran = "stepped over" if not self.traced else f"{self.instructions} instructions"
        return f"{'  ' * self.depth}{callee}({arguments}) {returned} [{ran}]"

    def __repr__(self) -> str:
        return f"<CallNode {self.index} {str(self).strip()}>"


@dataclass(frozen=True)
class CallTrace:
    """What :meth:`Target.trace_calls` saw: the ``root`` (the function the
    trace started in), the ``calls`` it made, in order, as a tree
    (``parent``), ``ended`` (why it ended: ``returned``, the root
    returned; ``limit``, the most calls; ``timeout``, the timeout passed
    or the program was interrupted; ``exited``, the program ended;
    ``signal``, a signal that stops it), the ``stop`` it ended at (the
    target's), and how many ``instructions`` were stepped. ``str()`` is
    the tree, indented; ``rows()`` the table."""

    COLUMNS: ClassVar[tuple[str, ...]] = (
        "index",
        "parent",
        "depth",
        "address",
        "live_address",
        "function",
        "site",
        "live_site",
        "arguments",
        "returned",
        "instructions",
        "traced",
    )
    """The columns of :meth:`rows` (``function``: its name)."""

    root: CallNode
    calls: tuple[CallNode, ...]
    ended: Literal["returned", "limit", "timeout", "exited", "signal"]
    stop: Stop
    instructions: int

    def rows(self) -> list[tuple[Any, ...]]:
        """The calls as plain tuples, in order (:attr:`COLUMNS`)."""
        return [call.row() for call in self.calls]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return {
            "root": self.root.to_dict(),
            "calls": [call.to_dict() for call in self.calls],
            "ended": self.ended,
            "stop": self.stop.to_dict(),
            "instructions": self.instructions,
        }

    def __len__(self) -> int:
        return len(self.calls)

    def __str__(self) -> str:
        lines = [str(self.root), *(str(call) for call in self.calls)]
        lines.append(f"ended: {self.ended}, {self.instructions} instructions stepped, at {self.stop!r}")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"<CallTrace {len(self.calls)} calls, {self.instructions} instructions, {self.ended}>"


@dataclass(frozen=True)
class Hit:
    """A hit :meth:`Target.run_to` stopped at: its ``index`` (from 0), the
    ``stop``, and what ``collect`` returned there (``None`` without it)."""

    index: int
    stop: Stop
    value: Any

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data (the value as it is)."""
        return _plain(self)


@dataclass(frozen=True)
class Write:
    """A write :meth:`Target.who_writes` saw: its ``index`` (from 0), the
    ``thread`` that wrote, the bytes watched (``address`` static, ``None``
    outside the main image; ``live_address``; ``size``), their value
    (little-endian) ``before`` and ``after`` it, and the ``stop`` (its pc
    is after the writing instruction: x86 traps once it ran). The
    ``writer`` is that instruction (static ``writer``, ``live_writer``,
    its ``instruction`` text, the ``function`` holding it, the C ``line``
    made from it if the decompiler gives one): the one ending at the pc,
    found by decoding from the start of the database's block of code
    holding it (``attribution="decoded"``). Outside the database (a
    library, or no ``db=``) or where the decoding does not end at the
    pc, they are ``None`` and ``attribution="unavailable"``: the stop's
    pc is never given as the writer."""

    index: int
    thread: int | None
    address: int | None
    live_address: int
    size: int
    before: int
    after: int
    stop: Stop
    writer: int | None
    live_writer: int | None
    instruction: str | None
    function: Function | None
    line: CLine | None
    attribution: Literal["decoded", "unavailable"]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data (the function as its entry, the line
        as its function, number and text)."""
        return _plain(self)

    def __repr__(self) -> str:
        if self.writer is None:
            who = "writer unavailable"
        else:
            where = "" if self.function is None else f" in {self.function.name}"
            line = "" if self.line is None else f", line {self.line.number} `{self.line.text.strip()}`"
            who = f"by {self.writer:#x} `{self.instruction}`{where}{line}"
        return (
            f"<Write {self.index} {self.before:#x} -> {self.after:#x} at {_hex(self.address)} "
            f"(live {self.live_address:#x}) {who}, thread {self.thread}>"
        )


class Breakpoint:
    """A breakpoint of ours: its ``id``, ``address`` (static, ``None`` if
    set by a live address outside the main image), ``live_address``,
    ``kind`` (``software``: an ``int3`` written in the code; ``hardware``:
    a debug register, four at most; ``watch``: a debug register on data,
    :meth:`Target.who_writes`' while it runs) and ``when`` (its
    condition). Valid until removed or the program ends."""

    __slots__ = ("_target", "address", "id", "kind", "live_address", "when")

    id: int
    address: int | None
    live_address: int
    kind: Literal["software", "hardware", "watch"]
    when: Callable[[Stop], object] | None

    def __init__(
        self,
        target: Target,
        id: int,  # noqa: A002 - the API's name
        address: int | None,
        live_address: int,
        kind: Literal["software", "hardware", "watch"],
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
        address, live_address = target._bind(where, live)
        number = target._native.add_breakpoint(live_address, kind == "hardware")
        return self._held(Breakpoint(target, number, address, live_address, kind, when))

    def _held(self, breakpoint: Breakpoint) -> Breakpoint:
        """``breakpoint``, set already, now one of ours."""
        self._by_id[breakpoint.id] = breakpoint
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
    ``input=None`` (connected to, it is the stub's: writing raises
    :class:`~binbun.UnsupportedError`)."""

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
    """A program under gdbserver (:func:`launch`), or a stub's
    (:func:`connect`). A context manager: at the end of the ``with`` the
    program and gdbserver launched are killed, a program connected to is
    detached from."""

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

    def __init__(self, native: _Target, *, db: Database | None, timeout: float, aslr: bool | None) -> None:
        self._native = native
        self._timeout = timeout
        self.db = db
        self._aslr = aslr
        self._bounds = None if db is None else (db.minimum_ea, db.maximum_ea)
        self._stop: Stop | None = None
        self._waiting = 0
        self._condition = False
        self._output: Output | None = None
        self._l2s: dict[tuple[int, int, int], L2] = {}
        self._tracker: _helpers._Tracker | None = None
        self._symbol_tables: dict[str, _native._Symbols | None] = {}
        self._names_index: tuple[tuple[int, int], list[tuple[int, str]]] | None = None
        self._entry_address: int | None = None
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
        """What the program has written so far (nothing, connected to:
        its output is the stub's)."""
        if self._output is not None:
            return self._output
        return Output(*self._native.output())

    def frames(self, limit: int = 64, *, thread: int | None = None) -> list[Frame]:
        """Up to ``limit`` frames of ``thread`` (the one that stopped by
        default), the innermost first. Unwinding stops where no rule
        works; nothing guessed is shown as a frame. With ``db=``, its
        stack pointer tables unwind the main image's frames the call
        frame information does not (their functions decompiled the first
        time)."""
        if limit < 1:
            raise ValueError(f"limit must be >= 1, not {limit}")
        frames = []
        unwound = self._native.frames(limit, thread, self.db)
        generation = self._native.generation()
        for index, (pc, cfa, back, module, how, registers) in enumerate(unwound):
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
                    registers=dict(registers),
                    _target=self,
                    _generation=generation,
                )
            )
        return frames

    def _function(self, address: int | None) -> Function | None:
        if self.db is None or address is None:
            return None
        found = self.db.functions.get_containing(address)
        return found[0] if found else None

    def _fresh(self, generation: int | None) -> None:
        """Raises :class:`~binbun.StaleHandleError` if the program resumed
        since the stop `generation` counts (or runs now)."""
        if self._native.running() or self._native.generation() != generation:
            raise StaleHandleError("read at an earlier stop: the program resumed since (frames and values are of the stop they were read at)")

    def _l2(self, function: Function) -> L2:
        """`function`'s L2 in the exact view, kept per revision of the
        database (a rename prints it again)."""
        document = function.decompile(view="exact")
        revision = document.revision
        key = (function.entry, revision.analysis, revision.edits)
        l2 = self._l2s.get(key)
        if l2 is None:
            l2 = document.l2
            self._l2s[key] = l2
        return l2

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

    # --- Batches -------------------------------------------------------

    def trace_calls(
        self,
        *,
        timeout: float | None = 10.0,
        depth: int | None = None,
        limit: int = 100_000,
    ) -> CallTrace:
        """Steps the thread that stopped until the current function returns
        (to the return address its frame gives, its stack popped, as
        ``step_out``), recording every call made on the way: a
        :class:`CallNode` each, with its arguments and return value. Calls
        deeper than ``depth`` (the current function's are 1) are run at full
        speed, not stepped into, and recorded still (their own calls are
        not seen); ``None``: every call stepped into. Ends after ``limit``
        calls (stopped at the next call instruction, not run), at
        ``timeout`` (seconds; the program interrupted where it got), at a
        signal that stops the program, or at its end: the trace so far,
        with why it ended. Breakpoints are passed. Ctrl-C interrupts the
        program, then raises."""
        self._resuming("trace_calls()")
        if depth is not None and depth < 0:
            raise ValueError(f"depth must be >= 0 or None, not {depth}")
        if limit < 0:
            raise ValueError(f"limit must be >= 0, not {limit}")
        deadline = _deadline(timeout)
        start = self._stopped()
        native = self._native
        frames = native.frames(2)
        if len(frames) < 2:
            raise DebuggerError("the caller is unknown: no frame unwinds past this one")
        assert start.live_address is not None
        raw: Any = native.stop()
        # gdbserver stops a step on any signal: those the policy passes go
        # to the program with the next step (into its handler).
        passed = set(native.passed())
        # Each call made: its fields, the root first; the open ones: index,
        # return address, stack pointer once returned, steps at the start.
        made: list[dict[str, Any]] = [self._node(0, None, 0, start.live_address, None, True)]
        open_calls: list[tuple[int, int, int, int]] = [(0, frames[1][0], frames[0][1], 0)]
        steps = 0
        moved = False
        temporary: int | None = None
        ended: Literal["returned", "limit", "timeout", "exited", "signal"] | None = None
        self._stop = None
        try:
            while ended is None:
                pc = raw[2]
                returns = [index for index, (_, back, _, _) in enumerate(open_calls) if back == pc]
                if returns:
                    sp = self._register("rsp")
                    popped = [index for index in returns if sp >= open_calls[index][2]]
                    if popped:
                        rax = self._register("rax")
                        # Those above it never returned (a longjmp, an
                        # exception): left without a value.
                        for at in range(len(open_calls) - 1, popped[0] - 1, -1):
                            closed, _, _, began = open_calls.pop()
                            made[closed]["instructions"] = steps - began
                            if at == popped[0]:
                                made[closed]["returned"] = rax
                        if not open_calls:
                            ended = "returned"
                            break
                if deadline is not None and time.monotonic() >= deadline:
                    ended = "timeout"
                    break
                after = native.call_return()
                if after is not None and len(made) - 1 >= limit:
                    ended = "limit"
                    break
                site = pc
                arguments = self._arguments() if after is not None else ()
                native.step()
                moved = True
                raw = self._next(deadline)
                if raw[0] == "signal" and raw[4] in passed and raw[2] == site:
                    # Not stepped: the next step delivers it, then steps.
                    continue
                steps += 1
                ended = _trace_end(raw, passed)
                if ended is not None or after is None:
                    continue
                parent = open_calls[-1][0]
                level = len(open_calls)
                entry_sp = self._register("rsp")
                traced = depth is None or level <= depth
                node = self._node(len(made), parent, level, raw[2], site, traced, arguments)
                made.append(node)
                if traced:
                    open_calls.append((node["index"], after, entry_sp + 8, steps))
                    continue
                # Run over it: to its return address, its stack popped.
                temporary = native.add_breakpoint(after, False)
                while True:
                    native.cont()
                    raw = self._next(deadline)
                    ended = _trace_end(raw, passed)
                    if ended is not None:
                        break
                    # Ours, or one of the user's at its place; a recursive
                    # call's return, or another thread's, is passed.
                    ours = raw[0] == "breakpoint" and raw[2] == after and raw[1] == start.thread
                    if ours and self._register("rsp") > entry_sp:
                        node["returned"] = self._register("rax")
                        break
                if not native.ended():
                    native.remove_breakpoint(temporary)
                temporary = None
        finally:
            if temporary is not None and not native.running() and not native.ended():
                native.remove_breakpoint(temporary)
            if not native.running():
                if moved:
                    self._take(raw)
                else:
                    self._stop = start
        stop = self._stop
        assert stop is not None and ended is not None
        if isinstance(stop, BreakpointStop) and stop.breakpoint is None:
            # The end of a call run over: a step's end, as step_over's.
            stop = StepStop(address=stop.address, live_address=stop.live_address, thread=stop.thread, generation=stop.generation)
            self._stop = stop
        for still, _, _, began in open_calls:
            made[still]["instructions"] = steps - began
        calls = tuple(CallNode(**fields) for fields in made)
        return CallTrace(root=calls[0], calls=calls[1:], ended=ended, stop=stop, instructions=steps)

    def run_to(
        self,
        where: object,
        *,
        collect: Callable[[Target], object] | None = None,
        hits: int = 100,
        timeout: float | None = 10.0,
        live: bool = False,
    ) -> list[Hit]:
        """Runs to ``where`` (as ``t.breakpoints.add`` takes it, through a
        breakpoint of its own) again and again: at each hit, a :class:`Hit`
        with the stop and what ``collect(t)`` returns (it may read
        registers and memory, and must not resume, step or change
        breakpoints, as ``when=``). Until ``hits`` hits, the program's end,
        another stop (a signal, another breakpoint), or ``timeout``
        (seconds: the program interrupted then); the breakpoint removed
        after. The target is left at the last stop. Ctrl-C interrupts the
        program, then raises."""
        self._resuming("run_to()")
        if hits < 1:
            raise ValueError(f"hits must be >= 1, not {hits}")
        deadline = _deadline(timeout)
        breakpoint = self.breakpoints.add(where, live=live)
        found: list[Hit] = []
        try:
            for stop in self._hits(breakpoint, hits, deadline):
                value = None
                if collect is not None:
                    self._condition = True
                    try:
                        value = collect(self)
                    finally:
                        self._condition = False
                found.append(Hit(index=len(found), stop=stop, value=value))
        finally:
            self._release(breakpoint)
        return found

    def who_writes(
        self,
        address: object,
        size: int = 8,
        *,
        hits: int = 100,
        timeout: float | None = 10.0,
        live: bool = False,
    ) -> list[Write]:
        """Runs the program with a hardware write watchpoint on the
        ``size`` bytes at ``address`` (static, as ``t.breakpoints.add``
        takes it; ``live=True``: a live address): 1, 2, 4 or 8 bytes
        aligned to their size, in one of x86-64's four debug registers
        (others refused with the reason, as :class:`~binbun.DebuggerError`).
        At each write a :class:`Write`: the thread, the value before and
        after, the stop, and the writing instruction where it can be told.
        Until ``hits`` writes, the program's end, another stop, or
        ``timeout`` (seconds: the program interrupted then); the
        watchpoint removed after. The target is left at the last stop.
        Writes by the kernel (a ``read`` into the bytes) do not trap: they
        are not seen. Ctrl-C interrupts the program, then raises."""
        self._resuming("who_writes()")
        if hits < 1:
            raise ValueError(f"hits must be >= 1, not {hits}")
        deadline = _deadline(timeout)
        static, live_address = self._bind(address, live)
        number = self._native.add_watchpoint(live_address, size)
        watch = self.breakpoints._held(Breakpoint(self, number, static, live_address, "watch", None))
        found: list[Write] = []
        decompiled: dict[int, CDocument | None] = {}
        try:
            before = self._value(live_address, size)
            for stop in self._hits(watch, hits, deadline):
                after = self._value(live_address, size)
                found.append(
                    self._write(len(found), stop, static, live_address, size, before, after, decompiled),
                )
                before = after
        finally:
            self._release(watch)
        return found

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
        return self._take(self._seen(raw) or raw)

    def kill(self) -> None:
        """Kills the program (interrupting it first if it runs)."""
        self._resuming("kill()")
        self._native.kill()
        raw = self._native.stop()
        if raw is not None:
            self._take(raw)

    def finish(self) -> Output:
        """Ends it all: the program launched killed if still there,
        gdbserver ended, both reaped; a program connected to detached from
        (our breakpoints removed), left to run. What the program wrote.
        Again: the same output."""
        if self._output is not None:
            return self._output
        if self._native.launched() and not self._native.ended():
            with contextlib.suppress(DebuggerError):
                self._native.kill()
        data = self._native.finish()
        self._output = Output(*data) if data is not None else Output(b"", b"", 0, 0)
        self.breakpoints._ended()
        if self._tracker is not None:
            self._tracker.ended()
        return self._output

    # --- Helpers -------------------------------------------------------

    def vmmap(self) -> MemoryMap:
        """The program's mappings at this stop (pwndbg's ``vmmap``), each
        of its kind (``image``, ``library``, ``heap``, ``stack``,
        ``vdso``...): ``/proc/<pid>/maps`` read through the stub's host
        I/O (``vFile``). Raises :class:`~binbun.UnsupportedError` saying
        why when the stub cannot give them (a stub connected to without
        host I/O or the process id)."""
        return _helpers.vmmap(self)

    def xinfo(self, address: int) -> AddressInfo:
        """What the live ``address`` is (pwndbg's ``xinfo``): its mapping
        and offset in its file; in the main image with ``db=``, its static
        address, the database's function (and C line) or named data item
        and offset, and section; in a library, the nearest symbol of its
        file (read here); in a thread's stack, the frame holding it and,
        with ``db=``, the variable there; in the heap with allocations
        tracked, the allocation holding it. An :class:`AddressInfo`."""
        return _helpers.xinfo(self, address)

    def telescope(self, address: int | None = None, count: int = 8) -> Telescope:
        """``count`` words from the live ``address`` (the stopped
        thread's stack pointer by default), each with its chain of
        dereferences (while the value is a readable address, at most
        four, a cycle stopping it), each pointer described in short by
        :meth:`xinfo` (``main+0x2a``, ``[heap] alloc 0x5555...``, a
        string's text, code's instruction), and the offsets from the start
        and the stack pointer (pwndbg's ``telescope``)."""
        return _helpers.telescope(self, address, count)

    def checksec(self) -> Checksec:
        """The program's hardening (:func:`checksec` of its file: the
        database's, else the main image's) and the run's: ``aslr``
        (whether its addresses are randomized: its personality and the
        system's setting, read through the stub) and the main image's
        ``slide``."""
        return _helpers.run_checksec(self)

    def triage(self) -> Triage:
        """The facts of the signal the program stopped on (a
        ``Stop.Signal``; any other stop raises
        :class:`~binbun.StateError`): the signal and its code, the fault
        address (gdbserver's siginfo, else computed from the faulting
        instruction), the instruction, its C line (``db=``), the access
        and operand decoded from it, what the address is (:meth:`xinfo`:
        the null page, unmapped, the guard gap below a stack, a live or
        freed allocation when tracked, read-only memory), the frames and
        the registers the instruction uses, and a sentence of them. No
        verdict is drawn."""
        return _helpers.triage(self)

    def track_allocations(
        self,
        enabled: bool = True,
        *,
        depth: int = 4,
        wrappers: bool = True,
        timeout: float | None = 10.0,
    ) -> None:
        """Starts (or with ``False``, stops) tracing the program's
        allocations: breakpoints binbun owns, not in ``t.breakpoints``, on
        every allocator of :data:`ALLOCATORS` the program's modules define
        (the malloc family in whatever libc is loaded, jemalloc, tcmalloc
        and mimalloc, C++'s ``operator new`` and ``delete``: by each
        library's exported symbols at its live base, the main image's
        symbols, and with ``db=`` the database's functions so named: a
        static or stripped program's own ``malloc``), and on the return
        address of each call seen. Each call's arguments, its result and
        the ``depth`` frames calling it are recorded as the program runs
        (:attr:`allocations`, :meth:`allocation_of`), its stops there
        resumed at once. A call an allocator makes of another (``operator
        new``'s ``malloc``) is not seen apart. With ``db=`` and
        ``wrappers``, the program's own wrappers the engine finds
        (:func:`wrappers_in`: ``xmalloc``, ``xfree``) are each
        allocation's site: the call of the wrapper, the allocator inside
        still the one traced. Each call costs stops (two for an
        allocation, one for a free) and an unwinding: about 0.6 ms a call
        under a local gdbserver, so a program allocating much runs much
        slower.

        Call it stopped, before running on. At the first stop (in the
        dynamic linker, libc not loaded yet) it first runs the program to
        its entry point, where the libraries are (``timeout`` seconds; the
        target left there, a ``Stop.Step``). Libraries loaded later
        (``dlopen``) are not searched. Raises
        :class:`~binbun.UnsupportedError` naming what was looked for and
        where when no allocator is found. ``False`` removes the
        breakpoints and keeps what was recorded; so does the program's
        end."""
        self._resuming("track_allocations()")
        self._stopped()
        if depth < 1:
            raise ValueError(f"depth must be >= 1, not {depth}")
        if self._tracker is not None and self._tracker.active:
            self._tracker.stop()
        if not enabled:
            return
        tracker = _helpers._Tracker(self, depth, _deadline(timeout), wrappers)
        tracker.start()
        self._tracker = tracker

    @property
    def allocations(self) -> Allocations:
        """Every allocation seen since :meth:`track_allocations`, live
        and freed. Raises :class:`~binbun.StateError` if they were never
        tracked."""
        return self._tracked().snapshot()

    def allocation_of(self, address: int) -> Allocation | None:
        """The traced allocation holding the live ``address`` (its start,
        size, state and call site): a live one, else the last freed one;
        ``None`` if none traced holds it. It knows only the allocations
        made after :meth:`track_allocations` started: a block made before
        is ``None`` too. Raises :class:`~binbun.StateError` if allocations
        were never tracked."""
        return self._tracked().allocation_of(int(address))

    def _tracked(self) -> _helpers._Tracker:
        if self._tracker is None:
            raise StateError(
                "allocations are not tracked: call t.track_allocations() before the program allocates"
            )
        return self._tracker

    def _seen(self, raw: Any) -> Any:
        """The native stop ``raw`` as allocation tracking leaves it:
        ``None`` when it is a stop at tracking's breakpoints alone."""
        if self._tracker is None:
            return raw
        return self._tracker.see(raw)

    def _entry(self) -> int | None:
        """The main image's live entry (``AT_ENTRY``), read once."""
        if self._entry_address is None:
            self._entry_address = self._native.entry()
        return self._entry_address

    def _program_path(self) -> str | None:
        """The program's file here: the database's, else the main
        image's (the module, else the mapping holding the entry)."""
        if self.db is not None:
            return self.db.path
        main = self._native.modules()[0]
        if main is not None:
            return main[0]
        try:
            images = self.vmmap().of_kind("image")
        except UnsupportedError:
            return None
        return images[0].path if images else None

    # --- Internals -----------------------------------------------------

    def _resuming(self, what: str) -> None:
        if self._condition:
            raise DebuggerError(
                f"{what} in a when= condition or a collect= callable: they must not resume, step or change breakpoints"
            )

    def _stopped(self) -> Stop:
        """The current stop; raises if the program runs or ended."""
        if self._native.running():
            raise TargetRunningError("the program is running: interrupt() stops it")
        if self._native.ended() or self._stop is None or isinstance(self._stop, ExitStop):
            raise TargetExitedError("the program has ended")
        return self._stop

    def _bind(self, where: object, live: bool) -> tuple[int | None, int]:
        """``where``'s static and live addresses: a static address (or an
        object at one), or with ``live``, a live address."""
        if live:
            if not isinstance(where, int):
                raise TypeError("live=True takes a live address, an int")
            return self.to_static(where), where
        address = _static_of(where)
        found = self.to_live(address)
        if found is None:
            raise DebuggerError(
                "a static address needs the main image's slide: launch with db=, or pass a live address with live=True"
            )
        return address, found

    def _register(self, name: str) -> int:
        value = self._native.register(name)
        if value is None:
            raise DebuggerError(f"{name} is unavailable at this stop")
        return int.from_bytes(value, "little")

    def _arguments(self) -> tuple[int, ...]:
        return tuple(self._register(name) for name in ARGUMENTS)

    def _node(
        self,
        index: int,
        parent: int | None,
        depth: int,
        live: int,
        site: int | None,
        traced: bool,
        arguments: tuple[int, ...] | None = None,
    ) -> dict[str, Any]:
        """A call's fields as ``trace_calls`` first knows them: the callee
        at ``live``, called from the live ``site``."""
        address = self.to_static(live)
        return {
            "index": index,
            "parent": parent,
            "depth": depth,
            "address": address,
            "live_address": live,
            "function": self._function(address),
            "site": None if site is None else self.to_static(site),
            "live_site": site,
            "arguments": self._arguments() if arguments is None else arguments,
            "returned": None,
            "instructions": None,
            "traced": traced,
        }

    def _next(self, deadline: float | None) -> Any:
        """The native stop after a resume of a batch's, waited for until
        ``deadline`` (a step at least a moment: a stop due then is taken,
        not raced by an interrupt); past it, the program interrupted and
        that stop. Ctrl-C: the program interrupted, then raised."""
        left = None if deadline is None else max(0.1, deadline - time.monotonic())
        self._waiting += 1
        try:
            while True:
                raw = self._native.wait(left)
                seen = None if raw is None else self._seen(raw)
                if raw is None or seen is not None:
                    raw = seen
                    break
                # A stop at allocation tracking's breakpoints alone.
                self._native.cont()
                left = None if deadline is None else max(0.1, deadline - time.monotonic())
        except KeyboardInterrupt:
            self._take(self._halt())
            raise
        finally:
            self._waiting -= 1
        return self._halt() if raw is None else raw

    def _hits(self, breakpoint: Breakpoint, hits: int, deadline: float | None) -> Iterator[Stop]:
        """Runs the program, giving each stop at ``breakpoint`` (stopped
        there), up to ``hits``, until another stop, its end, or the
        deadline (the program interrupted then). Ctrl-C: the program
        interrupted, then raised."""
        for _ in range(hits):
            left = None if deadline is None else max(0.0, deadline - time.monotonic())
            try:
                stop = self.run(timeout=left)
            except KeyboardInterrupt:
                if self._native.running():
                    self.interrupt()
                raise
            if stop is None:
                self.interrupt()
                return
            if not stop.hit(breakpoint):
                return
            yield stop

    def _release(self, breakpoint: Breakpoint) -> None:
        """Removes a batch's ``breakpoint`` if it is still there."""
        if self.breakpoints.get(breakpoint.id) is breakpoint and not self._native.running() and not self._native.ended():
            self.breakpoints.remove(breakpoint)

    def _value(self, live: int, size: int) -> int:
        return int.from_bytes(self.memory.read(live, size), "little")

    def _write(
        self,
        index: int,
        stop: Stop,
        static: int | None,
        live: int,
        size: int,
        before: int,
        after: int,
        decompiled: dict[int, CDocument | None],
    ) -> Write:
        """The record of a write that stopped the program at ``stop``."""
        writer = None
        assert stop.live_address is not None
        pc = self.to_static(stop.live_address)
        holder = None if pc is None else self._function(pc - 1)
        instruction = None
        line = None
        if pc is not None and holder is not None:
            found = self._instruction_ending_at(holder, pc)
            if found is not None:
                writer, instruction = found
                line = self._line(holder, writer, decompiled)
        return Write(
            index=index,
            thread=stop.thread,
            address=static,
            live_address=live,
            size=size,
            before=before,
            after=after,
            stop=stop,
            writer=writer,
            live_writer=None if writer is None else self.to_live(writer),
            instruction=instruction,
            function=holder if writer is not None else None,
            line=line,
            attribution="unavailable" if writer is None else "decoded",
        )

    def _instruction_ending_at(self, function: Function, pc: int) -> tuple[int, str] | None:
        """The static address and text of the instruction ending at the
        static ``pc``, decoded from the start of ``function``'s block
        holding the byte before it (as the program has the code now)."""
        block = next((block for block in function.blocks if block.start < pc <= block.end), None)
        live = None if block is None else self.to_live(block.start)
        if block is None or live is None:
            return None
        code = self.memory.read(live, pc - block.start, partial=True)
        for instruction in _native.disassemble(code, arch="x86", address=block.start):
            if isinstance(instruction, _native.Invalid):
                return None
            end = instruction.address + instruction.length
            if end == pc:
                return instruction.address, instruction.text()
            if end > pc:
                return None
        return None

    def _line(self, function: Function, address: int, decompiled: dict[int, CDocument | None]) -> CLine | None:
        """The C line made from the instruction at ``address``, if the
        decompiler gives one."""
        if function.entry not in decompiled:
            try:
                decompiled[function.entry] = function.decompile()
            except BinbunError:
                decompiled[function.entry] = None
        document = decompiled[function.entry]
        lines = [] if document is None else document.lines_of(address)
        return lines[0] if lines else None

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
            raw = self._seen(raw)
            if raw is None:
                self._resume()
                continue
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
            if self._tracker is not None:
                self._tracker.ended()
        self._stop = stop
        return stop


def _deadline(timeout: float | None) -> float | None:
    if timeout is None:
        return None
    if not timeout >= 0:
        raise ValueError(f"timeout must be >= 0, not {timeout}")
    return time.monotonic() + timeout


def _trace_end(raw: Any, passed: set[str]) -> Literal["timeout", "exited", "signal"] | None:
    """Why the native stop ``raw`` ends a trace; ``None`` if it goes on (a
    step, a breakpoint or a watchpoint, a signal in ``passed``: the
    resume after delivers it)."""
    kind = raw[0]
    if kind == "signal":
        if raw[4] in passed:
            return None
        return "signal"
    if kind == "interrupt":
        return "timeout"
    if kind in ("exited", "terminated"):
        return "exited"
    return None
