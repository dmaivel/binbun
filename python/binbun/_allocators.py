"""The allocators ``binbun.debugger`` traces, in one table, and finding
them in a binary: by its imports and exports, by the database's names
for its own functions (a static or stripped program's ``malloc``,
through signatures or symbols), and the program's own wrappers, found
in the engine's L2 of the functions that call an allocator.

:data:`ALLOCATORS` has every allocator known, an :class:`Allocator`
each: the malloc family (in whatever libc is loaded: glibc, musl, the
Windows CRT's msvcrt and ucrtbase, macOS's libSystem; and in jemalloc,
tcmalloc and mimalloc under their own prefixes), C++'s ``operator new``
and ``delete`` in every variant (sized, aligned, nothrow; Itanium-mangled
for libstdc++ and libc++, MSVC-mangled for Windows), Windows' process
heap (``HeapAlloc``, ``RtlAllocateHeap``...) and macOS's malloc zones.
Each says which arguments are the size (their product: ``calloc``'s
count and size), which the pointer freed or moved, the alignment, and
whether the result is returned or written through an argument
(``posix_memalign``). Positions are in the platform's calling
convention: System V's (``rdi``, ``rsi``, ``rdx``, ``rcx``...) on Linux
and macOS, Windows x64's (``rcx``, ``rdx``, ``r8``, ``r9``) on Windows.
Live tracing runs on Linux today (gdbserver); on Windows and macOS the
table resolves against a binary's imports (:func:`allocators_in`)."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from binbun import _native, x86
from binbun._errors import BinbunError

if TYPE_CHECKING:
    from binbun._native import Database, Function
    from binbun.ir import Expr


@dataclass(frozen=True)
class Allocator:
    """An allocator of :data:`ALLOCATORS`: its symbol ``name`` (as the
    binary has it: ``malloc``, ``_Znwm``, ``??2@YAPEAX_K@Z``), how it reads
    (``shown``: ``operator new(size_t)``), its ``family`` (``libc``,
    ``c++``, ``msvc c++``, ``jemalloc``, ``tcmalloc``, ``mimalloc``,
    ``windows heap``, ``macos zone``), its ``role`` (``allocate``,
    ``free``, ``reallocate``), and its arguments by position from 0:
    ``size`` (those whose product is the size asked), ``pointer`` (the
    block freed or moved), ``alignment``, ``out`` (where the block's
    address is written, the result then 0 on success; ``None``: the
    result is the block)."""

    name: str
    shown: str
    family: str
    role: Literal["allocate", "free", "reallocate"]
    size: tuple[int, ...] = ()
    pointer: int | None = None
    alignment: int | None = None
    out: int | None = None

    @property
    def arity(self) -> int:
        """How many of its arguments it reads."""
        used = [*self.size, self.pointer, self.alignment, self.out]
        return 1 + max((position for position in used if position is not None), default=-1)

    def size_of(self, arguments: tuple[int, ...]) -> int:
        """The size its ``arguments`` ask for."""
        size = 1
        for position in self.size:
            size *= arguments[position]
        return size if self.size else 0


def _malloc_family(prefix: str, family: str) -> list[Allocator]:
    """The malloc family's functions under ``prefix`` (``je_``, ``mi_``)."""

    def made(name: str, shown: str, role: Literal["allocate", "free", "reallocate"], **arguments: object) -> Allocator:
        return Allocator(f"{prefix}{name}", f"{prefix}{shown}", family, role, **arguments)  # type: ignore[arg-type]

    return [
        made("malloc", "malloc(size)", "allocate", size=(0,)),
        made("calloc", "calloc(count, size)", "allocate", size=(0, 1)),
        made("realloc", "realloc(pointer, size)", "reallocate", pointer=0, size=(1,)),
        made("reallocarray", "reallocarray(pointer, count, size)", "reallocate", pointer=0, size=(1, 2)),
        made("free", "free(pointer)", "free", pointer=0),
        made("memalign", "memalign(alignment, size)", "allocate", alignment=0, size=(1,)),
        made("aligned_alloc", "aligned_alloc(alignment, size)", "allocate", alignment=0, size=(1,)),
        made("posix_memalign", "posix_memalign(out, alignment, size)", "allocate", out=0, alignment=1, size=(2,)),
        made("valloc", "valloc(size)", "allocate", size=(0,)),
        made("pvalloc", "pvalloc(size)", "allocate", size=(0,)),
    ]


def _itanium() -> list[Allocator]:
    """C++'s ``operator new`` and ``delete`` as the Itanium ABI mangles
    them (libstdc++, libc++; MinGW's), for each ``size_t``: ``m``
    (``unsigned long``), ``j`` (``unsigned int``), ``y`` (``unsigned long
    long``)."""
    found = []
    nothrow, aligned = "RKSt9nothrow_t", "St11align_val_t"
    for kind, word in (("w", "new"), ("a", "new[]")):
        for size_t in "mjy":
            base = f"_Zn{kind}{size_t}"
            found += [
                Allocator(base, f"operator {word}(size_t)", "c++", "allocate", size=(0,)),
                Allocator(f"{base}{nothrow}", f"operator {word}(size_t, nothrow_t)", "c++", "allocate", size=(0,)),
                Allocator(f"{base}{aligned}", f"operator {word}(size_t, align_val_t)", "c++", "allocate", size=(0,), alignment=1),
                Allocator(
                    f"{base}{aligned}{nothrow}",
                    f"operator {word}(size_t, align_val_t, nothrow_t)",
                    "c++",
                    "allocate",
                    size=(0,),
                    alignment=1,
                ),
            ]
    for kind, word in (("l", "delete"), ("a", "delete[]")):
        base = f"_Zd{kind}Pv"
        found += [
            Allocator(base, f"operator {word}(void*)", "c++", "free", pointer=0),
            Allocator(f"{base}{nothrow}", f"operator {word}(void*, nothrow_t)", "c++", "free", pointer=0),
            Allocator(f"{base}{aligned}", f"operator {word}(void*, align_val_t)", "c++", "free", pointer=0),
            Allocator(f"{base}{aligned}{nothrow}", f"operator {word}(void*, align_val_t, nothrow_t)", "c++", "free", pointer=0),
        ]
        for size_t in "mjy":
            found += [
                Allocator(f"{base}{size_t}", f"operator {word}(void*, size_t)", "c++", "free", pointer=0),
                Allocator(f"{base}{size_t}{aligned}", f"operator {word}(void*, size_t, align_val_t)", "c++", "free", pointer=0),
            ]
    return found


def _msvc() -> list[Allocator]:
    """MSVC's ``operator new`` and ``delete``, x64 (``PEAX``, ``_K``) and
    x86 (``PAX``, ``I``)."""
    found = []
    for pointer, size_t, reference in (("PEAX", "_K", "AEB"), ("PAX", "I", "AB")):
        nothrow = f"{reference}Unothrow_t@std@@"
        for code, word in (("2", "new"), ("_U", "new[]")):
            base = f"??{code}@YA{pointer}{size_t}"
            found += [
                Allocator(f"{base}@Z", f"operator {word}(size_t)", "msvc c++", "allocate", size=(0,)),
                Allocator(f"{base}{nothrow}@Z", f"operator {word}(size_t, nothrow_t)", "msvc c++", "allocate", size=(0,)),
                Allocator(
                    f"{base}W4align_val_t@std@@@Z",
                    f"operator {word}(size_t, align_val_t)",
                    "msvc c++",
                    "allocate",
                    size=(0,),
                    alignment=1,
                ),
            ]
        for code, word in (("3", "delete"), ("_V", "delete[]")):
            base = f"??{code}@YAX{pointer}"
            found += [
                Allocator(f"{base}@Z", f"operator {word}(void*)", "msvc c++", "free", pointer=0),
                Allocator(f"{base}{size_t}@Z", f"operator {word}(void*, size_t)", "msvc c++", "free", pointer=0),
                Allocator(f"{base}W4align_val_t@std@@@Z", f"operator {word}(void*, align_val_t)", "msvc c++", "free", pointer=0),
                Allocator(
                    f"{base}{size_t}W4align_val_t@std@@@Z",
                    f"operator {word}(void*, size_t, align_val_t)",
                    "msvc c++",
                    "free",
                    pointer=0,
                ),
            ]
    return found


def _table() -> tuple[Allocator, ...]:
    found = _malloc_family("", "libc")
    found += [
        Allocator("_aligned_malloc", "_aligned_malloc(size, alignment)", "libc", "allocate", size=(0,), alignment=1),
        Allocator(
            "_aligned_realloc",
            "_aligned_realloc(pointer, size, alignment)",
            "libc",
            "reallocate",
            pointer=0,
            size=(1,),
            alignment=2,
        ),
        Allocator("_aligned_free", "_aligned_free(pointer)", "libc", "free", pointer=0),
        Allocator("_recalloc", "_recalloc(pointer, count, size)", "libc", "reallocate", pointer=0, size=(1, 2)),
        Allocator("_malloc_base", "_malloc_base(size)", "libc", "allocate", size=(0,)),
        Allocator("_calloc_base", "_calloc_base(count, size)", "libc", "allocate", size=(0, 1)),
        Allocator("_realloc_base", "_realloc_base(pointer, size)", "libc", "reallocate", pointer=0, size=(1,)),
        Allocator("_free_base", "_free_base(pointer)", "libc", "free", pointer=0),
    ]
    found += _malloc_family("je_", "jemalloc")
    for prefix in ("", "je_"):
        found += [
            Allocator(f"{prefix}mallocx", f"{prefix}mallocx(size, flags)", "jemalloc", "allocate", size=(0,)),
            Allocator(f"{prefix}rallocx", f"{prefix}rallocx(pointer, size, flags)", "jemalloc", "reallocate", pointer=0, size=(1,)),
            Allocator(f"{prefix}dallocx", f"{prefix}dallocx(pointer, flags)", "jemalloc", "free", pointer=0),
            Allocator(f"{prefix}sdallocx", f"{prefix}sdallocx(pointer, size, flags)", "jemalloc", "free", pointer=0),
        ]
    found += _malloc_family("tc_", "tcmalloc")
    for name in ("tc_new", "tc_newarray", "tc_new_nothrow", "tc_newarray_nothrow"):
        found.append(Allocator(name, f"{name}(size)", "tcmalloc", "allocate", size=(0,)))
    found.append(Allocator("tc_new_aligned", "tc_new_aligned(size, alignment)", "tcmalloc", "allocate", size=(0,), alignment=1))
    for name in (
        "tc_delete",
        "tc_deletearray",
        "tc_delete_nothrow",
        "tc_deletearray_nothrow",
        "tc_free_sized",
        "tc_delete_sized",
        "tc_deletearray_sized",
        "tc_delete_aligned",
    ):
        found.append(Allocator(name, f"{name}(pointer)", "tcmalloc", "free", pointer=0))
    found += _malloc_family("mi_", "mimalloc")
    found += [
        Allocator("mi_zalloc", "mi_zalloc(size)", "mimalloc", "allocate", size=(0,)),
        Allocator("mi_mallocn", "mi_mallocn(count, size)", "mimalloc", "allocate", size=(0, 1)),
        Allocator("mi_malloc_aligned", "mi_malloc_aligned(size, alignment)", "mimalloc", "allocate", size=(0,), alignment=1),
        Allocator("mi_zalloc_aligned", "mi_zalloc_aligned(size, alignment)", "mimalloc", "allocate", size=(0,), alignment=1),
        Allocator(
            "mi_realloc_aligned",
            "mi_realloc_aligned(pointer, size, alignment)",
            "mimalloc",
            "reallocate",
            pointer=0,
            size=(1,),
            alignment=2,
        ),
        Allocator("mi_new", "mi_new(size)", "mimalloc", "allocate", size=(0,)),
        Allocator("mi_new_nothrow", "mi_new_nothrow(size)", "mimalloc", "allocate", size=(0,)),
        Allocator("mi_new_aligned", "mi_new_aligned(size, alignment)", "mimalloc", "allocate", size=(0,), alignment=1),
        Allocator("mi_free_size", "mi_free_size(pointer, size)", "mimalloc", "free", pointer=0),
        Allocator("mi_free_aligned", "mi_free_aligned(pointer, alignment)", "mimalloc", "free", pointer=0),
    ]
    found += _itanium()
    found += _msvc()
    for allocate, reallocate, free in (
        ("HeapAlloc", "HeapReAlloc", "HeapFree"),
        ("RtlAllocateHeap", "RtlReAllocateHeap", "RtlFreeHeap"),
    ):
        found += [
            Allocator(allocate, f"{allocate}(heap, flags, size)", "windows heap", "allocate", size=(2,)),
            Allocator(reallocate, f"{reallocate}(heap, flags, pointer, size)", "windows heap", "reallocate", pointer=2, size=(3,)),
            Allocator(free, f"{free}(heap, flags, pointer)", "windows heap", "free", pointer=2),
        ]
    found += [
        Allocator("malloc_zone_malloc", "malloc_zone_malloc(zone, size)", "macos zone", "allocate", size=(1,)),
        Allocator("malloc_zone_calloc", "malloc_zone_calloc(zone, count, size)", "macos zone", "allocate", size=(1, 2)),
        Allocator("malloc_zone_valloc", "malloc_zone_valloc(zone, size)", "macos zone", "allocate", size=(1,)),
        Allocator(
            "malloc_zone_memalign",
            "malloc_zone_memalign(zone, alignment, size)",
            "macos zone",
            "allocate",
            alignment=1,
            size=(2,),
        ),
        Allocator(
            "malloc_zone_realloc",
            "malloc_zone_realloc(zone, pointer, size)",
            "macos zone",
            "reallocate",
            pointer=1,
            size=(2,),
        ),
        Allocator("malloc_zone_free", "malloc_zone_free(zone, pointer)", "macos zone", "free", pointer=1),
    ]
    return tuple(found)


ALLOCATORS: tuple[Allocator, ...] = _table()
"""Every allocator known (see the module's documentation)."""

_BY_NAME = {allocator.name: allocator for allocator in ALLOCATORS}


def allocator_named(name: str) -> Allocator | None:
    """The allocator whose symbol is ``name``, if one is."""
    return _BY_NAME.get(name)


@dataclass(frozen=True)
class FoundAllocator:
    """An allocator :func:`allocators_in` found in a binary: the
    ``allocator``, ``how`` (``import``: the binary imports it from
    ``module``; ``function``: one of the database's functions,
    ``function``, by its symbol or name) and its static ``address`` (the
    import's slot, the function's entry)."""

    allocator: Allocator
    how: Literal["import", "function"]
    address: int
    module: str | None = None
    function: Function | None = None


@dataclass(frozen=True)
class Wrapper:
    """A function of the program the engine finds wrapping an allocator
    (:func:`wrappers_in`): ``function`` calls ``allocator`` and passes its
    own parameters through, ``size`` (an allocating wrapper's size
    parameters, by position, its result the allocator's) or ``pointer``
    (a freeing wrapper's parameter freed). A traced allocation made
    through it is reported at the wrapper's call (``site``), the
    underlying allocator still the one traced."""

    function: Function
    allocator: Allocator
    size: tuple[int, ...] = ()
    pointer: int | None = None

    @property
    def role(self) -> Literal["allocate", "free", "reallocate"]:
        """The allocator's role."""
        return self.allocator.role


def _symbol_of(function: Function) -> str:
    return function.symbol or function.name


def is_thunk(db: Database, entry: int) -> bool:
    """Whether the function at ``entry`` only jumps through memory (a PLT
    entry, an import thunk): the allocator is the library's, not here."""
    data = db.bytes.get_bytes_at(entry, 2 * x86.MAX_LENGTH)
    if not data:
        return False
    try:
        instructions = list(x86.Decoder(data, address=entry, mode=x86.Mode.BITS64))[:2]
    except BinbunError:
        return False
    for instruction in instructions:
        if isinstance(instruction, _native.Invalid):
            return False
        if instruction.mnemonic == "endbr64":
            continue
        return instruction.mnemonic in ("jmp", "bnd jmp") and any(
            operand.kind == x86.OperandKind.MEMORY for operand in instruction.operands
        )
    return False


def allocators_in(db: Database) -> list[FoundAllocator]:
    """The allocators of :data:`ALLOCATORS` the binary of ``db`` imports
    (by name, from the library it names) and those among its own
    functions (by symbol, else name: a static program's ``malloc``, named
    by its symbols or a signature; import thunks and PLT entries left
    out), in address order."""
    found = []
    for imported in db.imports:
        allocator = allocator_named(imported.name)
        if allocator is not None:
            found.append(FoundAllocator(allocator, "import", imported.address, module=imported.module))
    for function in db.functions:
        allocator = allocator_named(_symbol_of(function)) or allocator_named(function.name)
        if allocator is not None and not is_thunk(db, function.entry):
            found.append(FoundAllocator(allocator, "function", function.entry, function=function))
    return sorted(found, key=lambda item: item.address)


def _bare(expr: Expr | None) -> Expr | None:
    """``expr`` through its casts and extensions."""
    from binbun import ir

    while isinstance(expr, (ir.Cast, ir.Extend)):
        expr = expr.value
    return expr


def _parameter(expr: Expr | None) -> int | None:
    """The position of the parameter ``expr`` is, as it is."""
    from binbun import ir

    expr = _bare(expr)
    if isinstance(expr, ir.Var) and expr.var.kind == "parameter":
        return expr.var.position
    return None


def _callers(db: Database) -> Iterator[Function]:
    """The functions calling an allocator: the callers of the database's
    functions an allocator names (thunks among them), and the functions
    referring to an allocator's import slot."""
    seen: set[int] = set()
    for function in db.functions:
        if allocator_named(_symbol_of(function)) or allocator_named(function.name):
            for caller in function.callers():
                if caller.entry not in seen:
                    seen.add(caller.entry)
                    yield caller
    for imported in db.imports:
        if allocator_named(imported.name) is None:
            continue
        for xref in db.xrefs.to_ea(imported.address):
            referrer = xref.function
            if referrer is not None and referrer.entry not in seen:
                seen.add(referrer.entry)
                yield referrer


def _wrapping(function: Function) -> Wrapper | None:
    """``function`` as a wrapper, if its L2 makes it one: a call of an
    allocator whose size argument is one of its parameters and whose
    result it returns, or a call of a freeing allocator on one of its
    parameters."""
    from binbun import ir

    try:
        l2 = function.decompile(assume="none").l2
    except BinbunError:
        return None
    calls: list[tuple[ir.CallInfo, ir.Node]] = []
    returned: list[ir.Expr] = []
    for node in l2.walk():
        if isinstance(node, (ir.Call, ir.CallExpr)):
            calls.append((node.call, node))
        elif isinstance(node, ir.Return) and node.value is not None:
            bare = _bare(node.value)
            if bare is not None:
                returned.append(bare)
    for call, node in calls:
        allocator = None if call.name is None else allocator_named(call.name)
        if allocator is None:
            continue
        arguments = call.arguments
        if allocator.role == "free":
            pointer = _parameter(arguments[allocator.pointer]) if allocator.pointer is not None and allocator.pointer < len(arguments) else None
            if pointer is not None:
                return Wrapper(function, allocator, pointer=pointer)
            continue
        if allocator.out is not None:
            continue
        sizes = tuple(
            position
            for position in (_parameter(arguments[index]) for index in allocator.size if index < len(arguments))
            if position is not None
        )
        if not sizes:
            continue
        results = _results(node)
        for value in returned:
            if value is node or (isinstance(value, ir.Var) and value.var.id in results):
                return Wrapper(function, allocator, size=sizes)
    return None


def _results(node: object) -> set[int]:
    """The ids of the variables a call's result goes to: a call
    statement's results, or the variable a call expression (through its
    casts) is assigned to."""
    from binbun import ir

    if isinstance(node, ir.Call):
        return {place.id for place in node.results if isinstance(place, ir.Variable)}
    parent = getattr(node, "parent", None)
    while isinstance(parent, (ir.Cast, ir.Extend)):
        parent = parent.parent
    if isinstance(parent, ir.Assign) and isinstance(parent.place, ir.Variable):
        return {parent.place.id}
    if isinstance(parent, ir.AssignExpr):
        return {parent.var.id}
    return set()


def wrappers_in(db: Database, *, limit: int = 256) -> list[Wrapper]:
    """The program's own allocator wrappers the engine finds: of the
    functions calling an allocator (up to ``limit`` of them, each
    decompiled the first time), those whose L2 passes a parameter to the
    allocator's size and returns its result (``xmalloc``), or passes a
    parameter to a freeing allocator (``xfree``). A wrapper of a wrapper
    is not followed."""
    found = []
    for count, function in enumerate(_callers(db)):
        if count >= limit:
            break
        if allocator_named(_symbol_of(function)) or allocator_named(function.name):
            continue
        wrapper = _wrapping(function)
        if wrapper is not None:
            found.append(wrapper)
    return found


def families(allocators: Iterable[Allocator] = ALLOCATORS) -> str:
    """The families of ``allocators``, said once each."""
    return ", ".join(dict.fromkeys(allocator.family for allocator in allocators))


__all__ = [
    "ALLOCATORS",
    "Allocator",
    "FoundAllocator",
    "Wrapper",
    "allocator_named",
    "allocators_in",
    "wrappers_in",
]
