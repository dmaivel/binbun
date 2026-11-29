"""``binbun.debugger``'s helpers, after pwndbg's and gef's: the records of
``t.vmmap()``, ``t.xinfo()``, ``t.telescope()``, ``checksec``,
``t.triage()`` and allocation tracking (``t.track_allocations()``,
``t.allocations``, ``t.allocation_of()``), and the reading behind them.
:mod:`binbun.debugger` re-exports the records and calls these from its
:class:`~binbun.debugger.Target`."""

from __future__ import annotations

import bisect
import dataclasses
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from binbun import _native, x86
from binbun._allocators import (
    ALLOCATORS,
    Allocator,
    allocators_in,
    families,
    wrappers_in,
)
from binbun._errors import BinbunError, DebuggerError, StateError, UnsupportedError

if TYPE_CHECKING:
    from binbun._native import CDocument, CLine, Database, Function, _Symbols
    from binbun.debugger import Frame, SignalStop, Target

PAGE = 4096
"""The page size on x86-64 Linux."""

GUARD_GAP = 256 * PAGE
"""How far below a stack Linux keeps unmapped by default
(``stack_guard_gap``, 256 pages): a fault there is the stack's
overflow."""

ADDR_NO_RANDOMIZE = 0x0040000
"""The personality flag that turns address randomization off."""

_WORD = 8
_CHAIN = 4
"""The most pointers a telescope's chain follows."""
_STRING = 48
"""The most characters of a string a telescope shows."""

_SHARED = re.compile(r"\.so(\.\d+)*$")
"""A shared object's file name (``libc.so.6``, ``libfoo.so``)."""


def _hex(value: int | None) -> str:
    return "None" if value is None else f"{value:#x}"


def _offset(name: str, offset: int) -> str:
    return name if offset == 0 else f"{name}+{offset:#x}"


# --- vmmap -------------------------------------------------------------


@dataclass(frozen=True)
class Region:
    """A mapping of the program's address space (``t.vmmap()``): live
    ``start`` and ``end`` (the address after its last), ``perms``
    (``r-x``), its ``offset`` in the file mapped, the ``path`` (or what
    the kernel names it: ``[heap]``, ``[stack]``, ``[vdso]``; ``None``
    for anonymous memory), and its ``kind``: ``image`` (the program's
    file), ``library`` (a shared object), ``file`` (another file mapped),
    ``heap``, ``stack``, ``vdso`` (the vDSO and vsyscall pages), ``vvar``
    (the kernel's data for the vDSO), ``anonymous``."""

    start: int
    end: int
    perms: str
    offset: int
    path: str | None
    kind: Literal["image", "library", "file", "heap", "stack", "vdso", "vvar", "anonymous"]

    @property
    def size(self) -> int:
        """Its size in bytes."""
        return self.end - self.start

    @property
    def readable(self) -> bool:
        """Whether it can be read."""
        return self.perms[0] == "r"

    @property
    def writable(self) -> bool:
        """Whether it can be written."""
        return self.perms[1] == "w"

    @property
    def executable(self) -> bool:
        """Whether its code can run."""
        return self.perms[2] == "x"

    def __contains__(self, address: object) -> bool:
        return isinstance(address, int) and self.start <= address < self.end

    def row(self) -> tuple[Any, ...]:
        """Its row: :attr:`MemoryMap.COLUMNS`' values."""
        return (self.start, self.end, self.perms, self.offset, self.path, self.kind)

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return dataclasses.asdict(self)

    def __str__(self) -> str:
        path = "" if self.path is None else f" {self.path}"
        return f"{self.start:#014x}-{self.end:#014x} {self.perms} {self.offset:#9x} {self.kind:<9}{path}"


@dataclass(frozen=True)
class MemoryMap:
    """The program's mappings at a stop (``t.vmmap()``), by address, from
    ``/proc/<pid>/maps`` read through the stub's host I/O. ``str()`` is
    the table; ``rows()`` its rows; ``at(address)`` the mapping holding an
    address."""

    COLUMNS: ClassVar[tuple[str, ...]] = ("start", "end", "perms", "offset", "path", "kind")
    """The columns of :meth:`rows`."""

    mappings: tuple[Region, ...]

    def at(self, address: int) -> Region | None:
        """The mapping holding ``address``, if one does."""
        found = bisect.bisect_right([m.start for m in self.mappings], address) - 1
        if found < 0:
            return None
        mapping = self.mappings[found]
        return mapping if address in mapping else None

    def of_kind(self, kind: str) -> list[Region]:
        """The mappings of ``kind`` (``heap``, ``stack``, ``library``...)."""
        return [m for m in self.mappings if m.kind == kind]

    def rows(self) -> list[tuple[Any, ...]]:
        """The mappings as plain tuples (:attr:`COLUMNS`)."""
        return [m.row() for m in self.mappings]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return {"mappings": [m.to_dict() for m in self.mappings]}

    def __iter__(self) -> Iterator[Region]:
        return iter(self.mappings)

    def __len__(self) -> int:
        return len(self.mappings)

    def __getitem__(self, index: int) -> Region:
        return self.mappings[index]

    def __str__(self) -> str:
        head = f"{'start':<14} {'end':<14} {'perms':<5} {'offset':>9} {'kind':<9} path"
        return "\n".join([head, *(str(m) for m in self.mappings)])

    def __repr__(self) -> str:
        return f"<MemoryMap {len(self.mappings)} mappings>"


def _kind(
    path: str | None, image: str | None, libraries: set[str]
) -> Literal["image", "library", "file", "heap", "stack", "vdso", "vvar", "anonymous"]:
    """A mapping's kind by its path: the main image's (``image``, real
    path), a library's (one the dynamic linker lists, or named as shared
    objects are), the kernel's names."""
    if path is None:
        return "anonymous"
    if path.startswith("["):
        if path == "[heap]":
            return "heap"
        if path == "[stack]" or path.startswith("[stack:"):
            return "stack"
        if path in ("[vdso]", "[vsyscall]"):
            return "vdso"
        if path.startswith("[vvar"):
            return "vvar"
        return "anonymous"
    real = os.path.realpath(path)
    if real == image:
        return "image"
    if real in libraries or _SHARED.search(os.path.basename(path)):
        return "library"
    return "file"


def vmmap(target: Target) -> MemoryMap:
    """``t.vmmap()``: the mappings, each of its kind."""
    target._stopped()
    native = target._native
    raw = native.mappings()
    if raw is None:
        if native.pid() is None:
            why = "the stub did not say the program's process id (no multiprocess+), so /proc/<pid>/maps cannot be named"
        else:
            why = (
                f"the stub offers no host I/O (vFile) to read /proc/{native.pid()}/maps, "
                "and gdbserver gives no memory map for a Linux process"
            )
        raise UnsupportedError(f"the mappings are unknown: {why}")
    entry = target._entry()
    image = None
    for start, end, _perms, _offset, path in raw:
        if entry is not None and start <= entry < end and path is not None:
            image = os.path.realpath(path)
    if image is None and target.db is not None:
        image = os.path.realpath(target.db.path)
    libraries = {os.path.realpath(m.path) for m in target.modules if not m.main and m.path}
    return MemoryMap(
        tuple(
            Region(start=start, end=end, perms=perms, offset=offset, path=path, kind=_kind(path, image, libraries))
            for start, end, perms, offset, path in raw
        )
    )


# --- The reading behind xinfo and telescope ------------------------------


class _Look:
    """What one helper call reads of the stopped program, read once: the
    mappings, the frames, words, and what each address is."""

    def __init__(self, target: Target) -> None:
        target._stopped()
        self.target = target
        self._map: MemoryMap | None = None
        self._map_read = False
        self._frames: list[Frame] | None = None
        self._modules: list[Any] | None = None
        self._sections: list[Any] | None = None
        self._infos: dict[int, AddressInfo] = {}
        self.decompiled: dict[int, CDocument | None] = {}

    @property
    def map(self) -> MemoryMap | None:
        """The mappings; ``None`` where the stub cannot say them."""
        if not self._map_read:
            self._map_read = True
            try:
                self._map = vmmap(self.target)
            except UnsupportedError:
                self._map = None
        return self._map

    def mapping_at(self, address: int) -> Region | None:
        found = self.map
        return None if found is None else found.at(address)

    def readable(self, address: int) -> bool:
        """Whether ``address`` reads: its mapping says so, else a word
        there reads."""
        if self.map is not None:
            mapping = self.map.at(address)
            return mapping is not None and mapping.readable
        return len(self.target._native.read(address, 1)) == 1

    def word(self, address: int) -> int | None:
        data = self.target._native.read(address, _WORD)
        return int.from_bytes(data, "little") if len(data) == _WORD else None

    def frames(self) -> list[Frame]:
        if self._frames is None:
            try:
                self._frames = self.target.frames()
            except DebuggerError:
                self._frames = []
        return self._frames

    def modules(self) -> list[Any]:
        if self._modules is None:
            self._modules = self.target.modules
        return self._modules

    def sections(self) -> list[Any]:
        if self._sections is None:
            db = self.target.db
            self._sections = [] if db is None else db.sections.get_all()
        return self._sections

    def info(self, address: int) -> AddressInfo:
        found = self._infos.get(address)
        if found is None:
            found = _describe(self, address)
            self._infos[address] = found
        return found

    def string_at(self, address: int) -> str | None:
        """The C string starting at ``address``, quoted, if at least four
        printable characters start there."""
        data = self.target._native.read(address, _STRING + 1)
        text = data.split(b"\0", 1)[0]
        if len(text) < 4 or not all(32 <= b < 127 or b in (9, 10) for b in text):
            return None
        shown = text[:_STRING].decode("ascii").encode("unicode_escape").decode("ascii").replace('"', '\\"')
        return f'"{shown}{"..." if len(text) > _STRING else ""}"'

    def instruction_at(self, address: int) -> x86.Instruction | None:
        data = self.target._native.read(address, x86.MAX_LENGTH)
        try:
            return x86.decode(data, address=address, mode=x86.Mode.BITS64)
        except BinbunError:
            return None


def _symbols(target: Target, path: str) -> _Symbols | None:
    """The symbols of the file at ``path`` (here), read once; ``None`` if
    it does not read."""
    tables = target._symbol_tables
    if path not in tables:
        try:
            tables[path] = _native._symbols(path)
        except (OSError, ValueError):
            tables[path] = None
    return tables[path]


def _file_base(look: _Look, mapping: Region) -> int:
    """What is added to the addresses of ``mapping``'s file: the module's
    base the dynamic linker gives, else the start of its first mapping
    less that mapping's offset (as the linker lays a shared object out)."""
    assert mapping.path is not None
    real = os.path.realpath(mapping.path)
    for module in look.modules():
        if module.path and os.path.realpath(module.path) == real:
            return module.base
    found = look.map
    candidates = [] if found is None else [m.start - m.offset for m in found if m.path == mapping.path]
    return min(candidates, default=mapping.start - mapping.offset)


def _names(target: Target) -> list[tuple[int, str]]:
    """The database's names by address, kept per revision."""
    db = target.db
    assert db is not None
    revision = db.revision
    key = (revision.analysis, revision.edits)
    if target._names_index is None or target._names_index[0] != key:
        named = sorted((n.address, n.name) for n in db.names.get_all())
        target._names_index = (key, named)
    return target._names_index[1]


# --- xinfo -------------------------------------------------------------


@dataclass(frozen=True)
class AddressInfo:
    """What a live ``address`` is (``t.xinfo(address)``), as far as the
    program, its files and the database say:

    - ``mapping`` holding it (``None``: unmapped, or the mappings unknown)
      and ``kind`` (the mapping's, else ``unmapped``); ``offset``, its
      offset in the mapped file.
    - In the main image with ``db=``: its ``static`` address, the
      ``function`` holding it and ``function_offset``, its C ``line``
      when it is code; else the database's ``name`` at or below it in its
      ``section`` and ``name_offset``.
    - In another file (a library, or the image without ``db=``): the
      nearest ``symbol`` at or below it in that file (exported, or from
      its ``.symtab``), ``symbol_offset``, and whether the symbol's size
      holds it (``in_symbol``).
    - In a thread's stack: the ``frame`` whose range (its stack pointer
      up to its canonical frame address) holds it and, with ``db=``, the
      frame's ``variable`` there and ``variable_offset``.
    - In the heap with allocations tracked: the ``allocation`` holding
      it, live or freed.
    - ``notes``: facts about it (the null page, the guard gap below a
      stack, no access, read-only).

    ``str()`` lists them; ``short()`` is one phrase (``main+0x2a``);
    ``to_dict()`` plain data."""

    address: int
    mapping: Region | None
    kind: str
    offset: int | None
    static: int | None
    function: Function | None
    function_offset: int | None
    line: CLine | None
    section: str | None
    name: str | None
    name_offset: int | None
    symbol: str | None
    symbol_offset: int | None
    in_symbol: bool | None
    frame: Frame | None
    variable: str | None
    variable_offset: int | None
    allocation: Allocation | None
    notes: tuple[str, ...]

    def short(self) -> str:
        """One phrase: the function or symbol and offset, the allocation,
        the frame and variable, the name, or the mapping's kind."""
        if self.function is not None and self.function_offset is not None:
            return _offset(self.function.name, self.function_offset)
        if self.allocation is not None:
            a = self.allocation
            state = "" if a.live else ", freed"
            return f"[heap] alloc {a.address:#x}+{self.address - a.address:#x}, {a.size} bytes{state}"
        if self.frame is not None:
            text = f"[stack] frame {self.frame.index}"
            if self.frame.function is not None:
                text += f" ({self.frame.function.name})"
            if self.variable is not None and self.variable_offset is not None:
                text += f" {_offset(self.variable, self.variable_offset)}"
            return text
        if self.name is not None and self.name_offset is not None:
            return _offset(self.name, self.name_offset)
        if self.symbol is not None and self.symbol_offset is not None and self.in_symbol:
            return _offset(self.symbol, self.symbol_offset)
        if self.mapping is None:
            return "null page" if self.address < PAGE else "unmapped"
        if self.mapping.path is not None and not self.mapping.path.startswith("["):
            return f"{os.path.basename(self.mapping.path)}+{self.offset or 0:#x}"
        return f"[{self.kind}]" if self.mapping.path is None else self.mapping.path

    def describe(self) -> str:
        """A phrase of facts for a sentence: what it is and where."""
        if self.mapping is None:
            if self.address < PAGE:
                return "unmapped, in the null page"
            gap = next((note for note in self.notes if "below [stack]" in note), None)
            return "unmapped" + ("" if gap is None else f", {gap}")
        parts = [f"in {self.mapping.path or 'anonymous memory'} ({self.mapping.perms})"]
        if self.allocation is not None:
            a = self.allocation
            state = "live" if a.live else "freed"
            parts.append(f"inside a {state} allocation of {a.size} bytes at {a.address:#x} (offset {self.address - a.address:#x})")
        elif self.function is not None or self.symbol is not None or self.name is not None or self.frame is not None:
            parts.append(f"at {self.short()}")
        parts += self.notes
        return ", ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        """Plain data (the mapping as a dict, the function as its entry,
        the line as its function, number and text, the frame as its index,
        the allocation as a dict)."""
        data: dict[str, Any] = {}
        for item in dataclasses.fields(self):
            value = getattr(self, item.name)
            if item.name == "mapping" and value is not None:
                value = value.to_dict()
            elif item.name == "function" and value is not None:
                value = value.entry
            elif item.name == "line" and value is not None:
                value = {"function": value.function.entry, "number": value.number, "text": value.text}
            elif item.name == "frame" and value is not None:
                value = value.index
            elif item.name == "allocation" and value is not None:
                value = value.to_dict()
            elif item.name == "notes":
                value = list(value)
            data[item.name] = value
        return data

    def __str__(self) -> str:
        lines = [f"{self.address:#x}: {self.short()}"]
        if self.mapping is not None:
            m = self.mapping
            where = "" if self.offset is None else f", offset {self.offset:#x} in the file"
            lines.append(f"  mapping {m.start:#x}-{m.end:#x} {m.perms} {m.kind} {m.path or ''}{where}".rstrip())
        else:
            lines.append(f"  {self.kind}")
        if self.static is not None:
            section = "" if self.section is None else f" in {self.section}"
            lines.append(f"  static {self.static:#x}{section}")
        if self.line is not None:
            lines.append(f"  C line {self.line.number}: {self.line.text.strip()}")
        if self.symbol is not None and self.function is None:
            held = "" if self.in_symbol else " (past its end)"
            lines.append(f"  symbol {_offset(self.symbol, self.symbol_offset or 0)}{held}")
        if self.frame is not None:
            lines.append(f"  stack frame {self.frame.index}" + ("" if self.variable is None else f", variable {self.variable}"))
        if self.allocation is not None:
            lines.append(f"  {self.allocation}")
        lines += [f"  {note}" for note in self.notes]
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"<AddressInfo {self.address:#x} {self.short()}>"


def _describe(look: _Look, address: int) -> AddressInfo:
    """``AddressInfo`` of ``address``, from what ``look`` reads."""
    target = look.target
    address %= 1 << 64
    mapping = look.mapping_at(address)
    notes: list[str] = []
    kind: str
    if mapping is not None:
        kind = mapping.kind
    elif look.map is None:
        kind = "unknown"
    else:
        kind = "unmapped"
    if mapping is None:
        if address < PAGE:
            notes.append("the null page: Linux never maps the first page (vm.mmap_min_addr)")
        stacks = [] if look.map is None else look.map.of_kind("stack")
        for stack in stacks:
            if stack.start - GUARD_GAP <= address < stack.start:
                notes.append(
                    f"{stack.start - address:#x} bytes below [stack] ({stack.start:#x}), in the gap Linux keeps "
                    "unmapped below a stack (stack_guard_gap, 256 pages by default)"
                )
    elif mapping.perms == "---":
        notes.append("no access (---): reading, writing and running it all fault")
    elif not mapping.writable:
        notes.append("read-only code" if mapping.executable else "read-only")
    file_backed = mapping is not None and mapping.path is not None and not mapping.path.startswith("[")
    offset = None if mapping is None or not file_backed else address - mapping.start + mapping.offset

    static = target.to_static(address) if mapping is None or mapping.kind == "image" else None
    function = None
    function_offset = None
    line = None
    section = None
    name = None
    name_offset = None
    if static is not None and target.db is not None:
        holder = next((s for s in look.sections() if s.start <= static < s.end), None)
        section = None if holder is None else holder.name
        function = target._function(static)
        if function is not None:
            function_offset = static - function.entry
            if mapping is None or mapping.executable:
                line = target._line(function, static, look.decompiled)
        else:
            named = _names(target)
            at = bisect.bisect_right(named, (static, "\uffff")) - 1
            if at >= 0:
                there, label = named[at]
                if holder is None or holder.start <= there:
                    name, name_offset = label, static - there

    symbol = None
    symbol_offset = None
    in_symbol = None
    if mapping is not None and file_backed and function is None and name is None:
        assert mapping.path is not None
        table = _symbols(target, mapping.path)
        if table is not None:
            base = _file_base(look, mapping)
            found_symbol = table.nearest((address - base) % (1 << 64))
            if found_symbol is not None:
                label, at, size, _what, _exported = found_symbol
                symbol, symbol_offset = label, address - base - at
                in_symbol = symbol_offset == 0 or symbol_offset < size

    frame = None
    variable = None
    variable_offset = None
    if mapping is None or mapping.kind in ("stack", "anonymous"):
        frames = look.frames()
        sp = None if not frames else frames[0].registers.get("rsp")
        low = sp
        for each in frames:
            if low is not None and low <= address < each.cfa:
                frame = each
                break
            low = each.cfa
        if frame is not None and target.db is not None and frame.function is not None:
            try:
                values = frame.variables()
            except DebuggerError:
                values = []
            for value in values:
                extent = value.type.size
                if value.address is not None and extent and value.address <= address < value.address + extent:
                    variable, variable_offset = value.name, address - value.address
                    break

    tracker = target._tracker
    allocation = None if tracker is None else tracker.allocation_of(address)
    return AddressInfo(
        address=address,
        mapping=mapping,
        kind=kind,
        offset=offset,
        static=static,
        function=function,
        function_offset=function_offset,
        line=line,
        section=section,
        name=name,
        name_offset=name_offset,
        symbol=symbol,
        symbol_offset=symbol_offset,
        in_symbol=in_symbol,
        frame=frame,
        variable=variable,
        variable_offset=variable_offset,
        allocation=allocation,
        notes=tuple(notes),
    )


def xinfo(target: Target, address: int) -> AddressInfo:
    """``t.xinfo(address)``."""
    return _Look(target).info(int(address))


# --- telescope -----------------------------------------------------------


@dataclass(frozen=True)
class TelescopeWord:
    """A word :meth:`Target.telescope` read: its ``index``, its live
    ``address``, its ``offset`` from the start and ``sp_offset`` from the
    stack pointer, the ``registers`` pointing at it, its ``value``
    (``None``: it does not read), and the ``chain`` of values its
    dereferences read (the value first; each next one read at the one
    before, while that is a readable address, at most four, a cycle
    stopping it: ``cycle``), each pointer's ``notes`` (``xinfo`` in short;
    a string's text; code's instruction)."""

    index: int
    address: int
    offset: int
    sp_offset: int | None
    registers: tuple[str, ...]
    value: int | None
    chain: tuple[int, ...]
    notes: tuple[str, ...]
    cycle: bool

    def row(self) -> tuple[Any, ...]:
        """Its row: :attr:`Telescope.COLUMNS`' values."""
        return (self.index, self.address, self.offset, self.sp_offset, self.registers, self.value, self.chain, self.notes)

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return {item.name: getattr(self, item.name) for item in dataclasses.fields(self)}

    def __str__(self) -> str:
        sp = "" if self.sp_offset is None else f"sp{self.sp_offset:+#x}"
        head = f"{self.index:02x}:{self.offset:04x}| {sp:<9} {' '.join(self.registers):<8} {self.address:#014x}"
        if self.value is None:
            return f"{head}  <unreadable>"
        links = []
        for at, value in enumerate(self.chain):
            note = f" ({self.notes[at]})" if at < len(self.notes) else ""
            links.append(f"{value:#x}{note}")
        tail = " (cycle)" if self.cycle else ""
        return f"{head}  " + " -> ".join(links) + tail


@dataclass(frozen=True)
class Telescope:
    """What :meth:`Target.telescope` read: the ``start``, the stack
    pointer ``sp`` (the stopped thread's), and the ``words``. ``str()``
    is pwndbg's view, a line a word (``index:offset``, the offset from
    the stack pointer, the registers there, the chain); ``rows()`` the
    table."""

    COLUMNS: ClassVar[tuple[str, ...]] = ("index", "address", "offset", "sp_offset", "registers", "value", "chain", "notes")
    """The columns of :meth:`rows`."""

    start: int
    sp: int | None
    words: tuple[TelescopeWord, ...]

    def rows(self) -> list[tuple[Any, ...]]:
        """The words as plain tuples (:attr:`COLUMNS`)."""
        return [word.row() for word in self.words]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return {"start": self.start, "sp": self.sp, "words": [w.to_dict() for w in self.words]}

    def __iter__(self) -> Iterator[TelescopeWord]:
        return iter(self.words)

    def __len__(self) -> int:
        return len(self.words)

    def __getitem__(self, index: int) -> TelescopeWord:
        return self.words[index]

    def __str__(self) -> str:
        return "\n".join(str(word) for word in self.words)

    def __repr__(self) -> str:
        return f"<Telescope {len(self.words)} words from {self.start:#x}>"


_POINTING = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip")
"""The registers whose values the telescope names at the words they point to."""


def _chain(look: _Look, value: int) -> tuple[tuple[int, ...], tuple[str, ...], bool]:
    """The dereference chain from ``value``: the values, each pointer's
    notes, whether a cycle stopped it."""
    links = [value]
    notes: list[str] = []
    current = value
    for _ in range(_CHAIN):
        if not look.readable(current):
            break
        note = look.info(current).short()
        mapping = look.mapping_at(current)
        if mapping is not None and mapping.executable:
            instruction = look.instruction_at(current)
            notes.append(note if instruction is None else f"{note}: {instruction.text()}")
            break
        string = look.string_at(current)
        if string is not None:
            notes.append(f"{note} {string}")
            break
        notes.append(note)
        following = look.word(current)
        if following is None:
            break
        if following in links:
            links.append(following)
            return tuple(links), tuple(notes), True
        links.append(following)
        current = following
    return tuple(links), tuple(notes), False


def telescope(target: Target, address: int | None, count: int) -> Telescope:
    """``t.telescope(address, count)``."""
    if count < 1:
        raise ValueError(f"count must be >= 1, not {count}")
    look = _Look(target)
    sp = target._register("rsp")
    start = sp if address is None else int(address)
    data = target._native.read(start, _WORD * count)
    pointing: dict[int, list[str]] = {}
    for name in _POINTING:
        held = target._native.register(name)
        if held is not None:
            pointing.setdefault(int.from_bytes(held, "little"), []).append(name)
    words = []
    for index in range(count):
        at = (start + _WORD * index) % (1 << 64)
        piece = data[_WORD * index : _WORD * (index + 1)]
        value = int.from_bytes(piece, "little") if len(piece) == _WORD else None
        chain, notes, cycle = ((), (), False) if value is None else _chain(look, value)
        words.append(
            TelescopeWord(
                index=index,
                address=at,
                offset=_WORD * index,
                sp_offset=at - sp,
                registers=tuple(pointing.get(at, ())),
                value=value,
                chain=chain,
                notes=notes,
                cycle=cycle,
            )
        )
    return Telescope(start=start, sp=sp, words=tuple(words))


# --- checksec ------------------------------------------------------------


@dataclass(frozen=True)
class SecurityFact:
    """A hardening fact (:func:`checksec`): its ``name`` (``nx``,
    ``relro``...), its ``value`` (a bool; a word as ``"partial"``; the
    ``*_chk`` names; an int; ``None``: absent, not applicable, or not
    known) and where it was read (``source``)."""

    name: str
    value: bool | int | str | tuple[str, ...] | None
    source: str

    def row(self) -> tuple[Any, ...]:
        """Its row: :attr:`Checksec.COLUMNS`' values."""
        return (self.name, self.value, self.source)

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        value = list(self.value) if isinstance(self.value, tuple) else self.value
        return {"name": self.name, "value": value, "source": self.source}

    def __str__(self) -> str:
        value = self.value
        if isinstance(value, bool):
            text = "yes" if value else "no"
        elif isinstance(value, tuple):
            text = ", ".join(value) if value else "none"
        elif isinstance(value, int):
            text = f"{value:#x}"
        else:
            text = "-" if value is None else str(value)
        return f"{self.name:<16} {text:<12} ({self.source})"


@dataclass(frozen=True)
class Checksec:
    """What a binary's file says of its hardening (:func:`checksec`,
    ``t.checksec()``), a :class:`SecurityFact` each, with where it was
    read. An ELF file: ``nx`` (``PT_GNU_STACK``), ``pie`` (``ET_DYN``
    with an entry), ``relro`` (``none``, ``partial``, ``full``),
    ``canary`` (``__stack_chk_fail``), ``fortify`` (the ``*_chk``
    functions), ``rpath``, ``runpath``, ``stripped`` (no ``.symtab``),
    ``ibt`` and ``shstk`` (CET, in the GNU property note). A PE file:
    ``nx``, ``aslr``, ``high_entropy_va``, ``cfg``, ``safeseh``. A run's
    (``t.checksec()``): ``aslr`` (the process's), ``slide``.
    ``c["relro"]`` is a value; ``str()`` the table; ``rows()``."""

    COLUMNS: ClassVar[tuple[str, ...]] = ("name", "value", "source")
    """The columns of :meth:`rows`."""

    path: str
    facts: tuple[SecurityFact, ...]

    def __getitem__(self, name: str) -> bool | int | str | tuple[str, ...] | None:
        for fact in self.facts:
            if fact.name == name:
                return fact.value
        raise KeyError(name)

    def __contains__(self, name: object) -> bool:
        return any(fact.name == name for fact in self.facts)

    def rows(self) -> list[tuple[Any, ...]]:
        """The facts as plain tuples (:attr:`COLUMNS`)."""
        return [fact.row() for fact in self.facts]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return {"path": self.path, "facts": [fact.to_dict() for fact in self.facts]}

    def __iter__(self) -> Iterator[SecurityFact]:
        return iter(self.facts)

    def __len__(self) -> int:
        return len(self.facts)

    def __str__(self) -> str:
        return "\n".join([self.path, *(str(fact) for fact in self.facts)])

    def __repr__(self) -> str:
        return f"<Checksec {self.path}: {len(self.facts)} facts>"


def checksec(binary: Database | str | os.PathLike[str]) -> Checksec:
    """The hardening of a binary as its file says it, no process run: a
    :class:`Checksec` of facts, each with where it was read. ``binary``
    is a database (its file, ``db.path``) or a path. Raises
    :class:`~binbun.UnsupportedError` naming what is not read yet (a
    Mach-O file), ``OSError`` if the file does not read."""
    path = binary if isinstance(binary, (str, os.PathLike)) else binary.path
    path = os.fspath(path)
    reader = getattr(_native, "_checksec", None)
    if reader is None:
        raise UnsupportedError("checksec reads files with binbun.debugger's engine, on Linux only")
    facts = tuple(
        SecurityFact(name=name, value=tuple(value) if isinstance(value, list) else value, source=source)
        for name, value, source in reader(path)
    )
    return Checksec(path=path, facts=facts)


def run_checksec(target: Target) -> Checksec:
    """``t.checksec()``: the file's facts and the run's."""
    target._stopped()
    native = target._native
    path = target._program_path()
    if path is None:
        raise UnsupportedError("the program's file is unknown here: connect or launch with db=")
    found = checksec(path)
    facts = list(found.facts)
    facts.append(_aslr(target))
    slide = target.slide
    if slide is None:
        facts.append(SecurityFact("slide", None, "unknown: the slide needs db= (its entry) and the stub's auxiliary vector"))
    else:
        entry = native.entry()
        assert target.db is not None
        start = target.db.start_ip
        facts.append(SecurityFact("slide", slide, f"auxv AT_ENTRY {_hex(entry)} less the file's entry {_hex(start)}"))
    return Checksec(path=found.path, facts=tuple(facts))


def _aslr(target: Target) -> SecurityFact:
    """Whether the process's addresses are randomized: its personality
    and the system's setting, read on the stub's machine."""
    native = target._native
    pid = native.pid()
    personality = None
    system = None
    try:
        if pid is not None:
            data = native.read_target_file(f"/proc/{pid}/personality", 64)
            personality = None if data is None else int(data.strip() or b"0", 16)
        data = native.read_target_file("/proc/sys/kernel/randomize_va_space", 64)
        system = None if data is None else int(data.strip() or b"0")
    except (DebuggerError, ValueError):
        pass
    if personality is not None and personality & ADDR_NO_RANDOMIZE:
        return SecurityFact("aslr", False, f"/proc/{pid}/personality {personality:#x}: ADDR_NO_RANDOMIZE set")
    if system == 0:
        return SecurityFact("aslr", False, "/proc/sys/kernel/randomize_va_space 0")
    if personality is not None and system is not None:
        return SecurityFact(
            "aslr", True, f"/proc/{pid}/personality {personality:#x} (no ADDR_NO_RANDOMIZE), randomize_va_space {system}"
        )
    if target._aslr is not None:
        how = "aslr=True" if target._aslr else "aslr=False (gdbserver's --disable-randomization)"
        return SecurityFact("aslr", target._aslr, f"launched with {how}; the stub's host I/O read neither file")
    return SecurityFact("aslr", None, "unknown: the stub's host I/O does not read /proc/<pid>/personality")


# --- Allocations ---------------------------------------------------------


_ARGUMENTS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
"""The System V ABI's integer argument registers: an allocator's
arguments, live (Linux)."""


def _where(frame: Frame) -> str:
    """A frame's place in one phrase: its function and offset, else its
    live address and module."""
    if frame.function is not None and frame.address is not None:
        return _offset(frame.function.name, frame.address - frame.function.entry)
    return f"{frame.live_address:#x} {_module_of(frame)}"


def _module_of(frame: Frame) -> str:
    return "in no module read" if frame.module is None else f"in {os.path.basename(frame.module)}"


@dataclass(frozen=True)
class Allocation:
    """A block :meth:`Target.track_allocations` saw made: its ``index``
    (in the order made), live ``address`` and ``size`` (as asked:
    ``calloc``'s product), the ``allocator`` that made it (an
    :class:`Allocator`; ``function`` its symbol) and its ``arguments``,
    the ``thread``, ``allocated_at`` (the frames calling the allocator,
    innermost first), the program's ``wrapper`` it was made through
    (``xmalloc``), if any, and ``site``, the frame that asked for it (the
    wrapper's caller, else the allocator's); once freed, ``freed_by``
    (the freeing allocator's symbol, ``free``, ``_ZdlPvm``, ``realloc``;
    ``unseen`` when another block was made at its address without a free
    seen), ``freed_at``, ``freed_wrapper`` and ``freed_site`` likewise.
    ``state`` is ``live`` or ``freed``."""

    index: int
    address: int
    size: int
    allocator: Allocator
    arguments: tuple[int, ...]
    thread: int | None
    allocated_at: tuple[Frame, ...]
    wrapper: str | None = None
    freed_by: str | None = None
    freed_at: tuple[Frame, ...] | None = None
    freed_wrapper: str | None = None

    @property
    def function(self) -> str:
        """The allocator's symbol (``malloc``, ``_Znwm``)."""
        return self.allocator.name

    @property
    def live(self) -> bool:
        """Whether it is not freed."""
        return self.freed_by is None

    @property
    def state(self) -> Literal["live", "freed"]:
        """``live`` or ``freed``."""
        return "live" if self.live else "freed"

    @property
    def end(self) -> int:
        """The address after its last byte."""
        return self.address + self.size

    @property
    def site(self) -> Frame | None:
        """The frame that asked for it (at its return address): the
        wrapper's caller, else the allocator's."""
        return _asking(self.allocated_at, self.wrapper)

    @property
    def freed_site(self) -> Frame | None:
        """The frame that freed it, if freed where seen (the wrapper's
        caller, else the freeing allocator's)."""
        return _asking(self.freed_at or (), self.freed_wrapper)

    def __contains__(self, address: object) -> bool:
        return isinstance(address, int) and (self.address <= address < self.end or address == self.address)

    def row(self) -> tuple[Any, ...]:
        """Its row: :attr:`Allocations.COLUMNS`' values (frames as their
        places)."""
        freed = None if self.freed_at is None else [_where(f) for f in self.freed_at]
        return (
            self.index,
            self.address,
            self.size,
            self.state,
            self.function,
            self.arguments,
            self.thread,
            None if self.site is None else _where(self.site),
            self.wrapper,
            [_where(f) for f in self.allocated_at],
            self.freed_by,
            None if self.freed_site is None else _where(self.freed_site),
            freed,
        )

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data (frames as their dicts)."""
        return {
            "index": self.index,
            "address": self.address,
            "size": self.size,
            "state": self.state,
            "function": self.function,
            "allocator": self.allocator.shown,
            "arguments": list(self.arguments),
            "thread": self.thread,
            "allocated_at": [f.to_dict() for f in self.allocated_at],
            "wrapper": self.wrapper,
            "freed_by": self.freed_by,
            "freed_at": None if self.freed_at is None else [f.to_dict() for f in self.freed_at],
            "freed_wrapper": self.freed_wrapper,
        }

    def __str__(self) -> str:
        arguments = ", ".join(f"{a:#x}" for a in self.arguments)
        site = "" if self.site is None else f" called from {_where(self.site)}"
        through = "" if self.wrapper is None else f" through {self.wrapper}"
        text = f"alloc {self.address:#x}, {self.size} bytes, by {self.function}({arguments}){through}{site}"
        if self.freed_by is not None:
            freed = "" if self.freed_site is None else f" from {_where(self.freed_site)}"
            through = "" if self.freed_wrapper is None else f" through {self.freed_wrapper}"
            text += f"; freed by {self.freed_by}{through}{freed}"
        return text

    def __repr__(self) -> str:
        return f"<Allocation {self.index} {self.address:#x} {self.size} bytes {'live' if self.live else 'freed'}>"


def _asking(frames: tuple[Frame, ...], wrapper: str | None) -> Frame | None:
    """Of the frames calling an allocator, the one that asked: past the
    wrapper's, if one was called."""
    at = 1 if wrapper is not None else 0
    return frames[at] if len(frames) > at else None


@dataclass(frozen=True)
class Allocations:
    """Every allocation :meth:`Target.track_allocations` saw (``t.allocations``),
    in the order made: ``live`` and ``freed`` the ones of each kind,
    ``calls`` how many allocator calls it saw, ``unknown_frees`` the frees
    of blocks it did not see made, ``traced`` where each allocator
    traced was found (its symbol, and the module or ``database``), and
    ``wrappers`` the program's own wrappers found. ``rows()`` the
    table."""

    COLUMNS: ClassVar[tuple[str, ...]] = (
        "index",
        "address",
        "size",
        "state",
        "function",
        "arguments",
        "thread",
        "site",
        "wrapper",
        "allocated_at",
        "freed_by",
        "freed_site",
        "freed_at",
    )
    """The columns of :meth:`rows` (frames as their places:
    ``heap_blocks+0x26``)."""

    allocations: tuple[Allocation, ...]
    calls: int
    unknown_frees: int
    traced: tuple[tuple[str, str], ...]
    wrappers: tuple[str, ...]

    @property
    def live(self) -> list[Allocation]:
        """Those not freed."""
        return [a for a in self.allocations if a.live]

    @property
    def freed(self) -> list[Allocation]:
        """Those freed."""
        return [a for a in self.allocations if not a.live]

    def rows(self) -> list[tuple[Any, ...]]:
        """The allocations as plain tuples (:attr:`COLUMNS`)."""
        return [a.row() for a in self.allocations]

    def to_dict(self) -> dict[str, Any]:
        """The record as plain data."""
        return {
            "allocations": [a.to_dict() for a in self.allocations],
            "calls": self.calls,
            "unknown_frees": self.unknown_frees,
            "traced": [list(item) for item in self.traced],
            "wrappers": list(self.wrappers),
        }

    def __iter__(self) -> Iterator[Allocation]:
        return iter(self.allocations)

    def __len__(self) -> int:
        return len(self.allocations)

    def __getitem__(self, index: int) -> Allocation:
        return self.allocations[index]

    def __str__(self) -> str:
        lines = [str(a) for a in self.allocations]
        lines.append(f"{len(self.live)} live, {len(self.freed)} freed, {self.calls} calls, {self.unknown_frees} unknown frees")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"<Allocations {len(self.live)} live, {len(self.freed)} freed>"


@dataclass
class _Pending:
    """An allocator call awaiting its return: the allocator, its
    arguments, the caller's frames and the wrapper called, the stack
    pointer at its entry and its return address."""

    allocator: Allocator
    arguments: tuple[int, ...]
    frames: tuple[Frame, ...]
    wrapper: str | None
    sp: int
    back: int


class _Tracker:
    """Allocation tracking: breakpoints of binbun's own on every
    allocator of the table the program's modules define (at their
    entries, and at the return addresses of the calls seen, kept for the
    next call from there), and what they saw."""

    def __init__(self, target: Target, depth: int, deadline: float | None, wrappers: bool) -> None:
        self.target = target
        self.depth = depth
        self.deadline = deadline
        self.find_wrappers = wrappers
        self.entries: dict[int, Allocator] = {}
        self.traced: list[tuple[str, str]] = []
        self.wrappers: dict[int, str] = {}
        self.returns: dict[int, int] = {}
        self.ours: set[int] = set()
        self.pending: dict[int | None, list[_Pending]] = {}
        self.records: list[Allocation] = []
        self.starts: list[int] = []
        self.live: dict[int, int] = {}
        self.calls = 0
        self.unknown_frees = 0
        self.active = False

    def start(self) -> None:
        """Finds the table's allocators in the program's modules (first
        running to the program's entry if the dynamic linker has not
        loaded the libraries yet) and breaks on them."""
        target = self.target
        native = target._native
        _main, libraries, linked = native.modules()
        if linked == "not_yet":
            entry = native.entry()
            if entry is None:
                raise StateError("the dynamic linker has not loaded the libraries yet: run to main first")
            if target._stop is not None and target._stop.live_address != entry:
                stop = target._run_to(entry, 0, self.deadline)
                from binbun.debugger import StepStop

                if not isinstance(stop, StepStop):
                    raise StateError(f"the program stopped before its entry, where the libraries are loaded: {stop!r}")
                _main, libraries, linked = native.modules()
        found: dict[int, tuple[Allocator, str]] = {}
        searched = []
        unread = []
        for path, base, _dynamic in libraries:
            if not path:
                continue
            searched.append(os.path.basename(path))
            table = _symbols(target, path)
            if table is None:
                unread.append(path)
                continue
            for allocator in ALLOCATORS:
                symbol = table.named(allocator.name)
                if symbol is not None:
                    found.setdefault((base + symbol[1]) % (1 << 64), (allocator, os.path.basename(path)))
        image = target._program_path()
        image_base = None if image is None else self._image_base(image)
        if image is not None and image_base is not None:
            searched.append(f"the main image ({os.path.basename(image)})")
            table = _symbols(target, image)
            if table is None:
                unread.append(image)
            else:
                for allocator in ALLOCATORS:
                    symbol = table.defined(allocator.name)
                    if symbol is not None:
                        found.setdefault((image_base + symbol[1]) % (1 << 64), (allocator, os.path.basename(image)))
        db = target.db
        if db is not None:
            searched.append("the database's functions")
            for item in allocators_in(db):
                live = target.to_live(item.address)
                if item.how == "function" and live is not None:
                    found.setdefault(live, (item.allocator, "database"))
            if self.find_wrappers:
                self.wrappers = {wrapper.function.entry: wrapper.function.name for wrapper in wrappers_in(db)}
        if not found:
            looked = f"looked for the {len(ALLOCATORS)} allocators of binbun.debugger.ALLOCATORS ({families()})"
            where = ", ".join(searched) or "no module (the stub lists none)"
            why = "" if not unread else f"; these files do not read here: {', '.join(unread)}"
            raise UnsupportedError(f"no allocator found to trace: {looked} in {where}{why}")
        for live, (allocator, module) in sorted(found.items()):
            self.ours.add(native.add_breakpoint(live, False))
            self.entries[live] = allocator
            self.traced.append((allocator.name, module))
        self.active = True

    def _image_base(self, image: str) -> int | None:
        """What is added to the main image's file addresses: the slide,
        else the live entry (``AT_ENTRY``) less the entry its ELF header
        gives."""
        target = self.target
        if target.slide is not None:
            return target.slide
        entry = target._entry()
        try:
            with open(image, "rb") as file:
                header = file.read(0x20)
        except OSError:
            return None
        if entry is None or len(header) < 0x20 or header[:5] != b"\x7fELF\x02":
            return None
        return (entry - int.from_bytes(header[0x18:0x20], "little")) % (1 << 64)

    def stop(self) -> None:
        """Removes the breakpoints (the records kept)."""
        native = self.target._native
        if not native.running() and not native.ended():
            for number in self.ours:
                native.remove_breakpoint(number)
        self.ended()

    def ended(self) -> None:
        """The program ended, or tracking did: no breakpoint is ours."""
        self.ours.clear()
        self.entries.clear()
        self.returns.clear()
        self.pending.clear()
        self.active = False

    def see(self, raw: Any) -> Any:
        """The native stop ``raw``, seen: an allocator's entry or a call's
        return there recorded. ``None`` when the stop is ours alone (the
        program to resume); else the stop, said to be another breakpoint's
        where one of ours shares its address."""
        if not self.active or raw[0] not in ("breakpoint", "step"):
            return raw
        thread, pc = raw[1], raw[2]
        handled = False
        if pc in self.entries:
            self._enter(thread, pc)
            handled = True
        if pc in self.returns:
            self._return(thread, pc)
            handled = True
        if raw[0] != "breakpoint" or not handled or raw[4] not in self.ours:
            return raw
        others = [number for number in self.target._native.breakpoints_at(pc) if number not in self.ours]
        if others:
            return (*raw[:4], others[0], raw[5])
        return None

    def _enter(self, thread: int | None, pc: int) -> None:
        target = self.target
        allocator = self.entries[pc]
        sp = target._register("rsp")
        stack = self.pending.setdefault(thread, [])
        # A call above this one's frame never returned (a longjmp out); at
        # the same stack pointer, it jumped here (operator new[]'s tail
        # call of operator new): nested.
        while stack and stack[-1].sp < sp:
            stack.pop()
        if stack:
            # Inside an allocator call of this thread: the allocator's
            # own (operator new's malloc).
            return
        self.calls += 1
        arguments = tuple(target._register(name) for name in _ARGUMENTS[: allocator.arity])
        frames = tuple(target.frames(limit=self.depth + 1)[1:])
        caller = frames[0].function if frames else None
        wrapper = None if caller is None else self.wrappers.get(caller.entry)
        if allocator.role == "free":
            assert allocator.pointer is not None
            self._free(arguments[allocator.pointer], frames, allocator.name, wrapper)
            return
        back_data = target._native.read(sp, _WORD)
        if len(back_data) < _WORD:
            return
        back = int.from_bytes(back_data, "little")
        stack.append(_Pending(allocator, arguments, frames, wrapper, sp, back))
        if back not in self.returns:
            number = target._native.add_breakpoint(back, False)
            self.returns[back] = number
            self.ours.add(number)

    def _return(self, thread: int | None, pc: int) -> None:
        target = self.target
        stack = self.pending.get(thread)
        if not stack:
            return
        top = stack[-1]
        if top.back != pc or target._register("rsp") != top.sp + _WORD:
            return
        stack.pop()
        result = target._register("rax")
        allocator, arguments = top.allocator, top.arguments
        size = allocator.size_of(arguments)
        if allocator.out is not None:
            if result == 0:
                data = target._native.read(arguments[allocator.out], _WORD)
                if len(data) == _WORD:
                    self._made(int.from_bytes(data, "little"), size, top, thread)
            return
        if allocator.role == "reallocate":
            assert allocator.pointer is not None
            old = arguments[allocator.pointer]
            if old and (result or size == 0):
                self._free(old, top.frames, allocator.name, top.wrapper)
        if result:
            self._made(result, size, top, thread)

    def _made(self, address: int, size: int, call: _Pending, thread: int | None) -> None:
        if address in self.live:
            self._release(address, "unseen", (), None)
        record = Allocation(
            index=len(self.records),
            address=address,
            size=size,
            allocator=call.allocator,
            arguments=call.arguments,
            thread=thread,
            allocated_at=call.frames,
            wrapper=call.wrapper,
        )
        self.records.append(record)
        self.live[address] = record.index
        bisect.insort(self.starts, address)

    def _free(self, address: int, frames: tuple[Frame, ...], by: str, wrapper: str | None) -> None:
        if address == 0:
            return
        if address not in self.live:
            self.unknown_frees += 1
            return
        self._release(address, by, frames, wrapper)

    def _release(self, address: int, by: str, frames: tuple[Frame, ...], wrapper: str | None) -> None:
        index = self.live.pop(address)
        at = bisect.bisect_left(self.starts, address)
        del self.starts[at]
        self.records[index] = dataclasses.replace(
            self.records[index], freed_by=by, freed_at=frames, freed_wrapper=wrapper
        )

    def allocation_of(self, address: int) -> Allocation | None:
        """The allocation holding ``address``: a live one, else the last
        freed one."""
        at = bisect.bisect_right(self.starts, address) - 1
        if at >= 0:
            record = self.records[self.live[self.starts[at]]]
            if address in record:
                return record
        for record in reversed(self.records):
            if not record.live and address in record:
                return record
        return None

    def snapshot(self) -> Allocations:
        return Allocations(
            allocations=tuple(self.records),
            calls=self.calls,
            unknown_frees=self.unknown_frees,
            traced=tuple(self.traced),
            wrappers=tuple(sorted(set(self.wrappers.values()))),
        )


# --- triage --------------------------------------------------------------


SIGNAL_CODES: Mapping[str, Mapping[int, str]] = {
    "SIGSEGV": {
        1: "SEGV_MAPERR",
        2: "SEGV_ACCERR",
        3: "SEGV_BNDERR",
        4: "SEGV_PKUERR",
        5: "SEGV_ACCADI",
        6: "SEGV_ADIDERR",
        7: "SEGV_ADIPERR",
        8: "SEGV_MTEAERR",
        9: "SEGV_MTESERR",
        10: "SEGV_CPERR",
    },
    "SIGBUS": {1: "BUS_ADRALN", 2: "BUS_ADRERR", 3: "BUS_OBJERR", 4: "BUS_MCEERR_AR", 5: "BUS_MCEERR_AO"},
    "SIGILL": {1: "ILL_ILLOPC", 2: "ILL_ILLOPN", 3: "ILL_ILLADR", 4: "ILL_ILLTRP", 5: "ILL_PRVOPC", 6: "ILL_PRVREG", 7: "ILL_COPROC", 8: "ILL_BADSTK"},
    "SIGFPE": {1: "FPE_INTDIV", 2: "FPE_INTOVF", 3: "FPE_FLTDIV", 4: "FPE_FLTOVF", 5: "FPE_FLTUND", 6: "FPE_FLTRES", 7: "FPE_FLTINV", 8: "FPE_FLTSUB"},
    "SIGTRAP": {1: "TRAP_BRKPT", 2: "TRAP_TRACE", 3: "TRAP_BRANCH", 4: "TRAP_HWBKPT"},
}
"""``si_code``'s names for the faults, Linux's (``<asm-generic/siginfo.h>``)."""

_SI_CODES = {0: "SI_USER", 0x80: "SI_KERNEL", -1: "SI_QUEUE", -2: "SI_TIMER", -3: "SI_MESGQ", -4: "SI_ASYNCIO", -5: "SI_SIGIO", -6: "SI_TKILL"}
"""``si_code``'s names that are no fault's: who sent the signal."""

SI_KERNEL = 0x80
"""The ``si_code`` of a fault the kernel raises without an address (a
general protection fault: a non-canonical address)."""


_WIDTHS = {1: "byte", 2: "word", 4: "dword", 8: "qword", 10: "tbyte", 16: "xmmword", 32: "ymmword", 64: "zmmword"}

_ALIASES: dict[str, str] = {}
for _full, _parts in {
    "rax": ("eax", "ax", "al", "ah"),
    "rbx": ("ebx", "bx", "bl", "bh"),
    "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"),
    "rsi": ("esi", "si", "sil"),
    "rdi": ("edi", "di", "dil"),
    "rbp": ("ebp", "bp", "bpl"),
    "rsp": ("esp", "sp", "spl"),
    "rip": ("eip", "ip"),
}.items():
    for _part in _parts:
        _ALIASES[_part] = _full
for _number in range(8, 16):
    for _suffix in ("d", "w", "b"):
        _ALIASES[f"r{_number}{_suffix}"] = f"r{_number}"
_ALIASES.update({"fs": "fs_base", "gs": "gs_base", "flags": "eflags", "rflags": "eflags"})


def _register_name(name: str, names: Sequence[str]) -> str | None:
    """The register gdbserver names that holds the decoder's ``name``
    (``rax`` for ``eax``), if it has one."""
    full = _ALIASES.get(name, name)
    if full.startswith(("ymm", "zmm")):
        full = "xmm" + full[3:]
    return full if full in names else None


def _width(name: str) -> int:
    """How many bits of its register the decoder's ``name`` is."""
    full = _ALIASES.get(name, name)
    if name == full or not full.startswith("r"):
        return 64
    if name.startswith("e") or name.endswith("d"):
        return 32
    if name.endswith(("l", "b")):
        return 8
    return 16


@dataclass(frozen=True)
class Triage:
    """What :meth:`Target.triage` read at a signal's stop, facts only:

    - the ``signal``, its ``code`` (``si_code``) and ``code_name``
      (``SEGV_MAPERR``);
    - the ``fault_address`` and where it was read (``fault_from``:
      ``siginfo``, gdbserver's ``qXfer:siginfo:read``; ``instruction``,
      computed from the faulting instruction's operand and the
      registers);
    - the faulting instruction: ``live_address``, ``address`` (static),
      its ``instruction`` text, the ``function`` and C ``line`` holding
      it (with ``db=``);
    - the ``access`` (``read``, ``write``, ``read-write``, ``execute``),
      the memory ``operand`` and its ``size``, as decoded;
    - ``target``: what the fault address is (an :class:`AddressInfo`);
    - the ``frames``, and the ``registers`` the instruction uses;
    - ``summary``: one sentence of those facts.

    ``str()`` is the summary and the facts; ``to_dict()`` plain data."""

    stop: SignalStop
    signal: str
    code: int | None
    code_name: str | None
    fault_address: int | None
    fault_from: Literal["siginfo", "instruction"] | None
    live_address: int
    address: int | None
    instruction: str | None
    function: Function | None
    line: CLine | None
    access: Literal["read", "write", "read-write", "execute"] | None
    operand: str | None
    size: int | None
    target: AddressInfo | None
    frames: tuple[Frame, ...]
    registers: Mapping[str, int]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Plain data: the stop as its dict, the function as its entry,
        the line as its function, number and text, the target as its dict,
        the frames as theirs."""
        line = None if self.line is None else {"function": self.line.function.entry, "number": self.line.number, "text": self.line.text}
        return {
            "stop": self.stop.to_dict(),
            "signal": self.signal,
            "code": self.code,
            "code_name": self.code_name,
            "fault_address": self.fault_address,
            "fault_from": self.fault_from,
            "live_address": self.live_address,
            "address": self.address,
            "instruction": self.instruction,
            "function": None if self.function is None else self.function.entry,
            "line": line,
            "access": self.access,
            "operand": self.operand,
            "size": self.size,
            "target": None if self.target is None else self.target.to_dict(),
            "frames": [f.to_dict() for f in self.frames],
            "registers": dict(self.registers),
            "summary": self.summary,
        }

    def __str__(self) -> str:
        lines = [self.summary]
        if self.target is not None:
            lines.append("fault address:")
            lines += ["  " + line for line in str(self.target).splitlines()]
        if self.registers:
            lines.append("registers: " + ", ".join(f"{name}={value:#x}" for name, value in self.registers.items()))
        lines.append("frames:")
        for frame in self.frames:
            where = _where(frame) if frame.function is not None else _module_of(frame)
            lines.append(f"  #{frame.index} {frame.live_address:#x} {where}")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"<Triage {self.signal} at {self.live_address:#x}: {self.access or 'no access decoded'} of {_hex(self.fault_address)}>"


def _operand_text(operand: x86.Operand, address: int) -> str:
    """A memory operand as Intel syntax writes it, and its address."""
    terms = []
    if operand.base is not None and operand.base not in ("stackpush", "stackpop"):
        terms.append(operand.base)
    if operand.index is not None:
        terms.append(operand.index if operand.scale <= 1 else f"{operand.index}*{operand.scale}")
    inner = "+".join(terms)
    displacement = operand.displacement
    if not terms:
        inner = f"{displacement % (1 << 64):#x}"
    elif displacement > 0:
        inner += f"+{displacement:#x}"
    elif displacement < 0:
        inner += f"-{-displacement:#x}"
    segment = "" if operand.segment in (None, "ds", "ss", "es", "cs") else f"{operand.segment}:"
    width = _WIDTHS.get(operand.memory_size, f"{operand.memory_size}-byte")
    return f"{width} ptr {segment}[{inner}] ({address:#x})"


def _memory_operands(instruction: x86.Instruction, value: Any) -> list[tuple[x86.Operand, int]]:
    """The instruction's memory accesses and their addresses, read from
    the registers by ``value(name)`` (``None``: unavailable)."""
    found = []
    pushes = any(o.register == "stackpush" for o in instruction.operands)
    for operand in instruction.operands:
        if operand.kind != x86.OperandKind.MEMORY or operand.memory_size == 0:
            continue
        address = operand.displacement
        if operand.base == "rip":
            address += instruction.address + instruction.length
        elif operand.base is not None:
            base = value(operand.base)
            if base is None:
                continue
            address += base - (operand.memory_size if pushes and operand.base in ("rsp", "esp") else 0)
        if operand.index is not None:
            index = value(operand.index)
            if index is None:
                continue
            address += index * max(operand.scale, 1)
        if operand.segment in ("fs", "gs"):
            segment = value(operand.segment)
            if segment is None:
                continue
            address += segment
        width = instruction.address_width
        found.append((operand, address % (1 << min(64, width))))
    return found


def _access(action: int) -> Literal["read", "write", "read-write", "execute"]:
    match x86.Action(action):
        case x86.Action.READ | x86.Action.CONDITIONAL_READ:
            return "read"
        case x86.Action.WRITE | x86.Action.CONDITIONAL_WRITE:
            return "write"
        case _:
            return "read-write"


def triage(target: Target) -> Triage:
    """``t.triage()``."""
    from binbun.debugger import SignalStop

    stop = target._stopped()
    if not isinstance(stop, SignalStop):
        raise StateError(f"the stop is not a fault: {stop!r} (triage reads a signal's stop)")
    look = _Look(target)
    pc = stop.live_address
    assert pc is not None
    names = target.registers.names()

    def value(name: str) -> int | None:
        full = _register_name(name, names)
        if full is None:
            return None
        data = target._native.register(full)
        if data is None:
            return None
        raw = int.from_bytes(data, "little")
        if name in ("ah", "bh", "ch", "dh"):
            return (raw >> 8) & 0xFF
        return raw & ((1 << _width(name)) - 1)

    instruction = look.instruction_at(pc)
    code = stop.fault_code
    code_name = None if code is None else SIGNAL_CODES.get(stop.signal, {}).get(code) or _SI_CODES.get(code)
    fault = stop.fault_address
    fault_from: Literal["siginfo", "instruction"] | None = "siginfo" if fault is not None else None
    if code == SI_KERNEL and stop.signal in ("SIGSEGV", "SIGBUS"):
        # A general protection fault: siginfo's address is 0, not the access's.
        fault, fault_from = None, None
    access: Literal["read", "write", "read-write", "execute"] | None = None
    operand_text = None
    size = None
    used: dict[str, int] = {}
    if instruction is None:
        if stop.signal == "SIGSEGV" and (fault is None or fault == pc):
            access = "execute"
            fault, fault_from = pc, fault_from or "instruction"
    else:
        operands = _memory_operands(instruction, value)
        chosen = None
        if fault is not None:
            chosen = next(
                ((o, a) for o, a in operands if a <= fault < a + o.memory_size or a // PAGE == fault // PAGE),
                None,
            )
        if chosen is None and operands and stop.signal in ("SIGSEGV", "SIGBUS"):
            explicit = [(o, a) for o, a in operands if o.visibility == x86.Visibility.EXPLICIT]
            chosen = (explicit or operands)[0]
        if chosen is not None:
            operand, at = chosen
            access = _access(operand.action)
            operand_text = _operand_text(operand, at)
            size = operand.memory_size
            if fault is None:
                fault, fault_from = at, "instruction"
        elif fault is not None and fault == pc:
            access = "execute"
        for operand in instruction.operands:
            for name in (operand.register, operand.base, operand.index, operand.segment):
                if name is None or name in ("stackpush", "stackpop"):
                    continue
                full = _register_name(name, names)
                if full is not None and full not in used:
                    got = value(full)
                    if got is not None:
                        used[full] = got
    static = target.to_static(pc)
    function = None if static is None else target._function(static)
    line = None if function is None or static is None else target._line(function, static, look.decompiled)
    info = None if fault is None else look.info(fault)
    frames = tuple(look.frames())
    where = _offset(function.name, static - function.entry) if function is not None and static is not None else look.info(pc).short()
    text = None if instruction is None else instruction.text()
    sentence = f"{stop.signal}" + ("" if code_name is None else f" ({code_name})") + f" at {where} ({pc:#x})"
    if access is not None and fault is not None:
        what = f"a {size}-byte {access}" if size else f"an {access}" if access == "execute" else f"a {access}"
        sentence += f": {what} of {fault:#x}"
        if text is not None and access != "execute":
            sentence += f" by `{text}`"
    elif text is not None:
        sentence += f": `{text}`"
    if line is not None:
        sentence += f", C line {line.number} `{line.text.strip()}`"
    if info is not None and fault is not None:
        sentence += f"; {fault:#x} is {info.describe()}"
    if fault_from == "instruction":
        sentence += " (the address computed from the instruction's operand)"
    sentence += "."
    return Triage(
        stop=stop,
        signal=stop.signal,
        code=code,
        code_name=code_name,
        fault_address=fault,
        fault_from=fault_from,
        live_address=pc,
        address=static,
        instruction=text,
        function=function,
        line=line,
        access=access,
        operand=operand_text,
        size=size,
        target=info,
        frames=frames,
        registers=used,
        summary=sentence,
    )


__all__ = [
    "AddressInfo",
    "Allocation",
    "Allocations",
    "Checksec",
    "MemoryMap",
    "Region",
    "SecurityFact",
    "Telescope",
    "TelescopeWord",
    "Triage",
    "checksec",
]
