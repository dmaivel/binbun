"""Unstable: binbun's intermediate representations.

- ``doc.l2`` (or ``f.l2()``): the L2 a function's C was printed from, as
  read-only records (:class:`L2`). Its statements, expressions,
  variables and types, each node with the instructions it came from and
  its lines of the C.
- ``f.stages()``: the function through every stage of its decompilation,
  as text (:class:`Stages`): the machine code, L1 after each pass, L2
  after each pass, the C.

Excluded from ``binbun.API_VERSION``: the records, their kinds, the
stages and their text change with the engine (``IR_VERSION``);
``IR_SCHEMA`` changes when a record changes shape. A script should
accept kinds it does not know (:class:`Other`).

A snapshot is of one decompilation, the same for every document printed
from it (renames and comments reprint it; a type set or a re-analysis
makes another). Its node ids (``"expr 12"``, ``"stmt 3"``, as a
``CToken``'s ``node`` names them) mean something within that
decompilation only: a node of another one given to a snapshot raises
:class:`StaleNodeError`. Across decompilations, find nodes again by
instruction (:meth:`L2.at`) and variables by their identity
(:meth:`L2.variable`).

Only what the function does is there: the statements of its body and
the blocks they hold, and what those use. An expression the code uses
twice (an id may be) is a record per use, each with its own ``parent``.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, NamedTuple, TypeAlias

from binbun._errors import StaleError
from binbun._native import Stages, StageText, __version__

if TYPE_CHECKING:
    from binbun._enums import View
    from binbun._native import CDocument, CToken, CVariable, Function, Revision

IR_VERSION: str = __version__
"""The engine version the records and text forms are of."""

IR_SCHEMA: int = 1
"""The shape of the records: changes when one changes shape."""


class StaleNodeError(StaleError, ValueError):
    """A node of one decompilation given to a snapshot of another."""


class Field(NamedTuple):
    """A field of a struct or union: its first byte, type and name."""

    offset: int
    type: Type
    name: str | None


@dataclass(frozen=True, eq=False)
class Type:
    """Unstable. A type of the function's L2: ``kind`` is ``"bits"``
    (nothing known but the width), ``"int"``, ``"uint"``, ``"char"``,
    ``"bool"``, ``"float"``, ``"pointer"``, ``"code"`` (a pointer to
    code), ``"struct"``, ``"union"``, ``"array"``, ``"vector"`` or
    ``"enum"``; ``name`` as the C names it; ``width`` in bits (``None``
    for an unbounded array)."""

    id: int
    kind: str
    name: str | None
    width: int | None
    _l2: L2 = field(repr=False)
    _detail: Any = field(repr=False)

    def __repr__(self) -> str:
        return f"<binbun.ir.Type {self.id} {self.name or self.kind}>"

    @property
    def ref(self) -> str:
        """Its node, as a ``CToken`` names it: ``"type 7"``."""
        return f"type {self.id}"

    @property
    def size(self) -> int | None:
        """Its size in bytes, if it is a whole number of them."""
        if self.width is None or self.width % 8:
            return None
        return self.width // 8

    @property
    def signed(self) -> bool | None:
        """Whether an integer, ``char`` or enumeration is signed."""
        if self.kind == "int":
            return True
        if self.kind == "uint":
            return False
        if self.kind == "char":
            return bool(self._detail)
        if self.kind == "enum":
            return bool(self._detail[1])
        return None

    @property
    def format(self) -> str | None:
        """A float's format: ``"half"``, ``"single"``, ``"double"`` or
        ``"extended"``."""
        return self._detail if self.kind == "float" else None

    @property
    def pointee(self) -> Type | None:
        """What a pointer points to (``None``: nothing known, C's
        ``void *``)."""
        if self.kind != "pointer" or self._detail is None:
            return None
        return self._l2.types[self._detail]

    @property
    def element(self) -> Type | None:
        """An array's or vector's element type."""
        if self.kind == "array":
            return self._l2.types[self._detail[0]]
        if self.kind == "vector":
            return self._l2.types[self._detail[1]]
        return None

    @property
    def length(self) -> int | None:
        """An array's length (``None``: unbounded), a vector's lanes."""
        if self.kind == "array":
            return self._detail[1]  # type: ignore[no-any-return]
        if self.kind == "vector":
            return self._detail[0]  # type: ignore[no-any-return]
        return None

    @property
    def tag(self) -> str | None:
        """A struct's, union's or enumeration's own name, if it has one."""
        if self.kind in ("struct", "union", "enum"):
            return self._detail[0]  # type: ignore[no-any-return]
        return None

    @property
    def fields(self) -> tuple[Field, ...]:
        """A struct's or union's fields, in order."""
        if self.kind not in ("struct", "union"):
            return ()
        types = self._l2.types
        return tuple(Field(offset, types[ty], name) for offset, ty, name in self._detail[2])

    @property
    def parameters(self) -> tuple[Type, ...]:
        """The parameters' types of a pointer to code."""
        if self.kind != "code":
            return ()
        return tuple(self._l2.types[t] for t in self._detail[0])

    @property
    def returns(self) -> Type | None:
        """The return type of a pointer to code (``None``: none)."""
        if self.kind != "code" or self._detail[1] is None:
            return None
        return self._l2.types[self._detail[1]]

    @property
    def variadic(self) -> bool:
        """Whether a pointer to code takes more arguments (C's ``...``)."""
        return self.kind == "code" and bool(self._detail[2])

    @property
    def constants(self) -> tuple[tuple[str, int], ...]:
        """An enumeration's constants: each name and value, in order."""
        if self.kind != "enum":
            return ()
        return tuple((name, value) for name, value in self._detail[3])


@dataclass(frozen=True, eq=False)
class Variable:
    """Unstable. A variable of the function's L2. ``kind`` is
    ``"parameter"`` (``position``), ``"local"``, ``"global"`` (memory at
    ``address``), ``"frame"`` (memory at the entry stack pointer plus
    ``offset``) or ``"environment"`` (a thread register's value,
    ``register``). ``name`` as the C prints it; ``evidence`` for its type:
    ``"default"``, ``"deduced"``, ``"declared_pointer"`` or
    ``"declared"``; ``origins`` what it was made from (``"register
    rdi"``, ``"slot -24"``, ``"value 12"``); ``identity`` and
    ``ordinal`` what survives re-analysis, as a ``CVariable``'s
    ``origins`` and ``ordinal``."""

    id: int
    kind: str
    name: str | None
    type: Type
    evidence: str
    origins: tuple[str, ...]
    identity: tuple[str, ...] | None
    ordinal: int | None
    _where: Any = field(repr=False)

    def __repr__(self) -> str:
        return f"<binbun.ir.Variable {self.id} {self.name}>"

    @property
    def ref(self) -> str:
        """Its node, as a ``CToken`` names it: ``"var 5"``."""
        return f"var {self.id}"

    @property
    def in_memory(self) -> bool:
        """Whether it lives in memory (a global, or in the frame)."""
        return self.kind in ("global", "frame")

    @property
    def position(self) -> int | None:
        """A parameter's position, from 0."""
        return self._where if self.kind == "parameter" else None  # type: ignore[no-any-return]

    @property
    def address(self) -> int | None:
        """A global's address."""
        return self._where if self.kind == "global" else None  # type: ignore[no-any-return]

    @property
    def offset(self) -> int | None:
        """A frame variable's offset from the stack pointer on entry."""
        return self._where if self.kind == "frame" else None  # type: ignore[no-any-return]

    @property
    def register(self) -> str | None:
        """An environment variable's register."""
        return self._where if self.kind == "environment" else None  # type: ignore[no-any-return]


@dataclass(frozen=True, eq=False)
class Node:
    """Unstable. A statement or expression of the function's L2, where it
    is used: ``parent`` is the node using it (``None`` for a statement of
    the body)."""

    _kind: ClassVar[str] = ""
    _prefix: ClassVar[str] = ""
    id: int = field(kw_only=True)
    parent: Node | None = field(kw_only=True, default=None, repr=False)
    _l2: L2 = field(kw_only=True, repr=False)

    def __repr__(self) -> str:
        return f"<binbun.ir.{type(self).__name__} {self.ref}>"

    @property
    def kind(self) -> str:
        """What it is, by the engine's name: ``"binary"``, ``"load"``,
        ``"if"``, ``"call"`` (an expression's or a statement's)."""
        return self._kind

    @property
    def ref(self) -> str:
        """Its node, as a ``CToken`` names it: ``"expr 12"``, ``"stmt 3"``."""
        return f"{self._prefix} {self.id}"

    @property
    def addresses(self) -> tuple[int, ...]:
        """The instructions it came from, sorted."""
        return self._l2._addresses.get(self.ref, ())

    @property
    def origins(self) -> tuple[str, ...]:
        """What it stands for in the code it was lowered from: instructions
        (``"instruction 0x401000"``), L1 values (``"value 12"``), L1 blocks
        (``"block 3"``)."""
        return self._l2._origins.get(self.ref, ())

    @property
    def statement(self) -> Stmt:
        """The statement it is in (itself, for a statement)."""
        node: Node | None = self
        while node is not None and not isinstance(node, Stmt):
            node = node.parent
        if node is None:
            raise AssertionError(f"{self.ref} is in no statement")
        return node

    @property
    def c_lines(self) -> tuple[int, ...]:
        """The lines of the C (numbers, from 0) its statement is printed on:
        those its own tokens are on (its keywords, its ``;``), not those
        of the blocks it holds; for a statement with no tokens of its own
        (a ``for``'s step, ``i++``), its enclosing statement's."""
        node: Node | None = self.statement
        while node is not None:
            if isinstance(node, Stmt) and (lines := self._l2._lines.get(node.id)):
                return lines
            node = node.parent
        return ()

    def children(self) -> tuple[Node, ...]:
        """The nodes it uses directly, in order (a block's statements, an
        operand, a call's arguments)."""
        out: list[Node] = []
        for spec in dataclasses.fields(self):
            if not spec.kw_only:
                _gather(getattr(self, spec.name), out)
        return tuple(out)

    def walk(self) -> Iterator[Node]:
        """Itself and every node below it, in order (a node before what it
        uses)."""
        work: list[Node] = [self]
        while work:
            node = work.pop()
            yield node
            work.extend(reversed(node.children()))


def _gather(value: object, out: list[Node]) -> None:
    """The nodes in `value` (a node, a tuple, a place, a call, an arm, a
    handler) into `out`, in order."""
    if isinstance(value, Node):
        out.append(value)
    elif isinstance(value, tuple):
        for item in value:
            _gather(item, out)
    elif isinstance(value, (Memory, CallInfo, Arm, Handler)):
        for spec in dataclasses.fields(value):
            _gather(getattr(value, spec.name), out)


@dataclass(frozen=True, eq=False, repr=False)
class Expr(Node):
    """Unstable. An expression: pure but for loads (which may fault) and
    calls; ``width`` in bits."""

    _prefix: ClassVar[str] = "expr"
    width: int | None = field(kw_only=True, default=None)


@dataclass(frozen=True, eq=False, repr=False)
class Stmt(Node):
    """Unstable. A statement: an effect (an assignment, a call), or
    control (``if``, loops, ``switch``, ``goto``)."""

    _prefix: ClassVar[str] = "stmt"


@dataclass(frozen=True, eq=False)
class Memory:
    """Unstable. A place in memory: the bytes at ``address``, as ``type``."""

    address: Expr
    type: Type


@dataclass(frozen=True, eq=False)
class CallInfo:
    """Unstable. A call: to ``target`` (an address), through an import
    ``slot``, or to a ``computed`` address; its ``arguments``; its
    ``signature`` (a ``"code"`` type); ``variadic``: the types of the
    arguments past the signature's parameters, where a format string
    states them."""

    target: int | None
    slot: int | None
    computed: Expr | None
    arguments: tuple[Expr, ...]
    signature: Type
    variadic: tuple[Type, ...]


@dataclass(frozen=True, eq=False)
class Arm:
    """Unstable. An arm of a ``switch``: the ``values`` that select it,
    whether it is also the ``default``, its ``body``, and whether control
    falls through into the next arm."""

    values: tuple[int, ...]
    default: bool
    body: tuple[Stmt, ...]
    fallthrough: bool


@dataclass(frozen=True, eq=False)
class Handler:
    """Unstable. A handler of a ``try``: ``kind`` is ``"landing"`` (a
    landing pad at ``detail``, an address), ``"catch"`` (``detail``: the
    C++ type's ``(name, symbol, address)``), ``"catch_all"``,
    ``"cleanup"``, ``"unexpected"`` (``detail``: the types), ``"except"``
    (``detail``: ``("constant", n)`` or ``("funclet", address)``) or
    ``"finally"``."""

    kind: str
    detail: Any
    body: tuple[Stmt, ...]


Place: TypeAlias = Variable | Memory
"""Where an assignment or a result goes: a whole variable, or memory."""


@dataclass(frozen=True, eq=False, repr=False)
class Const(Expr):
    """A constant: ``value`` unsigned, ``signed_value`` read as signed."""

    _kind: ClassVar[str] = "const"
    value: int

    @property
    def signed_value(self) -> int:
        """The value read as a signed number of its width."""
        width = self.width or 0
        if width and self.value >> (width - 1):
            return self.value - (1 << width)
        return self.value


@dataclass(frozen=True, eq=False, repr=False)
class Undefined(Expr):
    """An unknown value, and what made it (``"architecture 0x401000
    rax"``: bits the architecture leaves undefined; ``"call 0x401010
    rcx"``: a register a call may change)."""

    _kind: ClassVar[str] = "undefined"
    why: str


@dataclass(frozen=True, eq=False, repr=False)
class Var(Expr):
    """The value of a variable (a load, for one in memory)."""

    _kind: ClassVar[str] = "var"
    var: Variable


@dataclass(frozen=True, eq=False, repr=False)
class AddressOf(Expr):
    """The address of a variable in memory."""

    _kind: ClassVar[str] = "address_of"
    var: Variable


@dataclass(frozen=True, eq=False, repr=False)
class Unary(Expr):
    """An operation of one operand: ``op`` is ``"not"``, ``"neg"``,
    ``"popcount"``, ``"leading_zeros"``, ``"trailing_zeros"``,
    ``"byte_swap"`` or ``"even_parity8"``."""

    _kind: ClassVar[str] = "unary"
    op: str
    operand: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Binary(Expr):
    """An operation of two operands of one width: ``op`` is ``"add"``,
    ``"sub"``, ``"mul"``, ``"udiv"``, ``"urem"``, ``"sdiv"``, ``"srem"``,
    ``"and"``, ``"or"``, ``"xor"``, ``"shl"``, ``"lshr"``, ``"ashr"``,
    ``"rol"``, ``"ror"``, or a comparison (1 bit): ``"eq"``, ``"ne"``,
    ``"ult"``, ``"ule"``, ``"slt"``, ``"sle"``."""

    _kind: ClassVar[str] = "binary"
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Logical(Expr):
    """C's ``&&`` (``op`` ``"and"``) or ``||`` (``"or"``): the right
    operand only if the left does not decide."""

    _kind: ClassVar[str] = "logical"
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Flag(Expr):
    """A flag (1 bit) of three operands: ``op`` is ``"add_carry"``,
    ``"add_overflow"``, ``"sub_borrow"``, ``"sub_overflow"`` or
    ``"nibble_carry"``."""

    _kind: ClassVar[str] = "flag"
    op: str
    operands: tuple[Expr, ...]


@dataclass(frozen=True, eq=False, repr=False)
class Extract(Expr):
    """``width`` bits of ``value`` from bit ``offset`` (a truncation, at
    0)."""

    _kind: ClassVar[str] = "extract"
    value: Expr
    offset: int


@dataclass(frozen=True, eq=False, repr=False)
class Concat(Expr):
    """``high`` above ``low``."""

    _kind: ClassVar[str] = "concat"
    high: Expr
    low: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Extend(Expr):
    """``value`` sign- or zero-extended to ``width`` bits."""

    _kind: ClassVar[str] = "extend"
    signed: bool
    value: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Select(Expr):
    """``then`` if the 1-bit ``condition`` is 1, else ``otherwise``."""

    _kind: ClassVar[str] = "select"
    condition: Expr
    then: Expr
    otherwise: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Lanes(Expr):
    """``op`` lane by lane over ``lanes`` lanes (``"add"``, ``"extract 0
    8"``, ``"sext 32"``, ``"select"``)."""

    _kind: ClassVar[str] = "lanes"
    op: str
    lanes: int
    operands: tuple[Expr, ...]


@dataclass(frozen=True, eq=False, repr=False)
class Float(Expr):
    """An IEEE 754 operation (``"add"``, ``"sqrt"``, ``"compare"``,
    ``"convert double"``, ``"to_int signed 32"``) on ``lanes`` lanes of
    ``format``; ``output`` ``"value"`` or ``"status"`` (the exceptions);
    ``rounding`` the 2-bit rounding mode."""

    _kind: ClassVar[str] = "float"
    op: str
    format: str
    lanes: int
    output: str
    rounding: Expr
    operands: tuple[Expr, ...]


@dataclass(frozen=True, eq=False, repr=False)
class Cast(Expr):
    """``value``'s bits, unchanged, read as ``type``."""

    _kind: ClassVar[str] = "cast"
    value: Expr
    type: Type


@dataclass(frozen=True, eq=False, repr=False)
class Load(Expr):
    """The bytes at ``address``, as ``type``."""

    _kind: ClassVar[str] = "load"
    address: Expr
    type: Type


@dataclass(frozen=True, eq=False, repr=False)
class CallExpr(Expr):
    """A call whose return value is used."""

    _kind: ClassVar[str] = "call"
    call: CallInfo


@dataclass(frozen=True, eq=False, repr=False)
class AssignExpr(Expr):
    """C's assignment expression ``var = value`` (in a condition)."""

    _kind: ClassVar[str] = "assign"
    var: Variable
    value: Expr


@dataclass(frozen=True, eq=False, repr=False)
class ExceptionValue(Expr):
    """What the runtime handed the exception handler entered last:
    ``"object"``, ``"selector"``, ``"code"`` or ``"abnormal"``."""

    _kind: ClassVar[str] = "exception"
    value: str


@dataclass(frozen=True, eq=False, repr=False)
class Assign(Stmt):
    """``place = value``."""

    _kind: ClassVar[str] = "assign"
    place: Place
    value: Expr


@dataclass(frozen=True, eq=False, repr=False)
class Call(Stmt):
    """A call; its return value goes to ``results`` (none: dropped)."""

    _kind: ClassVar[str] = "call"
    results: tuple[Place, ...]
    call: CallInfo


@dataclass(frozen=True, eq=False, repr=False)
class Intrinsic(Stmt):
    """An intrinsic of the architecture, by ``name``: its ``inputs``, its
    outputs to ``results``."""

    _kind: ClassVar[str] = "intrinsic"
    results: tuple[Place, ...]
    name: str
    inputs: tuple[Expr, ...]


@dataclass(frozen=True, eq=False, repr=False)
class ExprStmt(Stmt):
    """An expression evaluated and dropped (a load kept for its fault)."""

    _kind: ClassVar[str] = "expr"
    expr: Expr


@dataclass(frozen=True, eq=False, repr=False)
class If(Stmt):
    """``if (condition) then else otherwise``."""

    _kind: ClassVar[str] = "if"
    condition: Expr
    then: tuple[Stmt, ...]
    otherwise: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False, repr=False)
class While(Stmt):
    """``while (condition) body``."""

    _kind: ClassVar[str] = "while"
    condition: Expr
    body: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False, repr=False)
class DoWhile(Stmt):
    """``do body while (condition)``."""

    _kind: ClassVar[str] = "do_while"
    body: tuple[Stmt, ...]
    condition: Expr


@dataclass(frozen=True, eq=False, repr=False)
class For(Stmt):
    """``for (init; condition; step) body``."""

    _kind: ClassVar[str] = "for"
    init: tuple[Stmt, ...]
    condition: Expr
    step: tuple[Stmt, ...]
    body: tuple[Stmt, ...]


@dataclass(frozen=True, eq=False, repr=False)
class Switch(Stmt):
    """``switch (scrutinee)`` with its ``arms``."""

    _kind: ClassVar[str] = "switch"
    scrutinee: Expr
    arms: tuple[Arm, ...]


@dataclass(frozen=True, eq=False, repr=False)
class Break(Stmt):
    """Leaves the enclosing loop or switch ``target`` (by id)."""

    _kind: ClassVar[str] = "break"
    target_id: int

    @property
    def target(self) -> Stmt | None:
        """The loop or switch it leaves."""
        return _enclosing(self, self.target_id)


@dataclass(frozen=True, eq=False, repr=False)
class Continue(Stmt):
    """Goes on with the next iteration of the enclosing loop ``target``."""

    _kind: ClassVar[str] = "continue"
    target_id: int

    @property
    def target(self) -> Stmt | None:
        """The loop it goes on with."""
        return _enclosing(self, self.target_id)


def _enclosing(node: Node, target: int) -> Stmt | None:
    """The statement `target` enclosing `node`, if one does."""
    parent = node.parent
    while parent is not None:
        if isinstance(parent, Stmt) and parent.id == target:
            return parent
        parent = parent.parent
    return None


@dataclass(frozen=True, eq=False, repr=False)
class Label(Stmt):
    """Where a ``goto`` of ``label`` goes."""

    _kind: ClassVar[str] = "label"
    label: int


@dataclass(frozen=True, eq=False, repr=False)
class Goto(Stmt):
    """``goto`` ``label``."""

    _kind: ClassVar[str] = "goto"
    label: int


@dataclass(frozen=True, eq=False, repr=False)
class Return(Stmt):
    """``return value`` (``None``: no value)."""

    _kind: ClassVar[str] = "return"
    value: Expr | None


@dataclass(frozen=True, eq=False, repr=False)
class Trap(Stmt):
    """The machine traps: ``trap`` is ``"divide"``, ``"breakpoint"``,
    ``"invalid_instruction"``, ``"interrupt 3"``, …"""

    _kind: ClassVar[str] = "trap"
    trap: str


@dataclass(frozen=True, eq=False, repr=False)
class Unreachable(Stmt):
    """Control never gets here (after a call that does not return)."""

    _kind: ClassVar[str] = "unreachable"


@dataclass(frozen=True, eq=False, repr=False)
class Escape(Stmt):
    """What C cannot say: ``escape`` is ``"unresolved_jump"``,
    ``"foreign_jump"``, ``"overlapping_code"``, ``"non_standard_call"``,
    ``"stack_trick"``, ``"system_call"``, ``"atomic"`` or an atomic
    update (``"update add"``); its ``operands``, its ``results``."""

    _kind: ClassVar[str] = "escape"
    escape: str
    operands: tuple[Expr, ...]
    results: tuple[Place, ...]


@dataclass(frozen=True, eq=False, repr=False)
class Try(Stmt):
    """``body``, with ``handlers`` for exceptions unwinding out of its
    calls."""

    _kind: ClassVar[str] = "try"
    body: tuple[Stmt, ...]
    handlers: tuple[Handler, ...]


@dataclass(frozen=True, eq=False, repr=False)
class VaStart(Stmt):
    """C's ``va_start(list, …)`` in a variadic function."""

    _kind: ClassVar[str] = "va_start"
    list: Place


@dataclass(frozen=True, eq=False, repr=False)
class Other(Stmt):
    """A node of a kind this version of ``binbun.ir`` does not know: its
    ``name`` and its ``fields`` as the engine exported them."""

    _kind: ClassVar[str] = "other"
    name: str
    fields: tuple[Any, ...]

    @property
    def kind(self) -> str:
        """The engine's name for its kind."""
        return self.name


class L2:
    """Unstable. A function's L2, as the C of ``document`` was printed from
    it: read-only records of one decompilation (``doc.l2``,
    ``f.l2()``)."""

    document: CDocument
    """The C printed from it."""
    types: tuple[Type, ...]
    """Its types, by id."""
    parameters: tuple[Variable, ...]
    """The parameters, in order."""
    returns: Type | None
    """The return type (``None``: no value)."""
    variadic: bool
    """Whether it takes more arguments than its parameters (C's ``...``)."""
    body: tuple[Stmt, ...]
    """Its statements."""

    def _load(self, document: CDocument, payload: dict[str, Any]) -> None:
        """Itself from `document` and the extension's `payload` (its
        schema: `crates/binbun-py/src/ir.rs`)."""
        self.document = document
        self._stamp: int = payload["stamp"]
        self._exprs: dict[int, tuple[Any, ...]] = payload["exprs"]
        self._stmts: dict[int, tuple[Any, ...]] = payload["stmts"]
        self._widths: dict[int, int] = payload["widths"]
        self._addresses: dict[str, tuple[int, ...]] = {
            ref: tuple(made) for ref, made in payload["addresses"].items()
        }
        self._origins: dict[str, tuple[str, ...]] = {
            ref: tuple(own) for ref, own in payload["origins"].items()
        }
        self._lines: dict[int, tuple[int, ...]] = {
            stmt: tuple(on) for stmt, on in payload["lines"].items()
        }
        self.types = tuple(
            Type(id, kind, name, width, self, detail)
            for id, (kind, name, width, detail) in enumerate(payload["types"])
        )
        self._variables: dict[int, Variable] = {
            id: Variable(
                id,
                kind,
                name,
                self.types[ty],
                evidence,
                tuple(origins),
                None if identity is None else tuple(identity),
                ordinal,
                where,
            )
            for id, (kind, where, name, ty, evidence, origins, identity, ordinal) in sorted(
                payload["variables"].items()
            )
        }
        self.parameters = tuple(self._variables[v] for v in payload["parameters"])
        returns = payload["returns"]
        self.returns = None if returns is None else self.types[returns]
        self.variadic = payload["variadic"]
        self._uses: dict[str, list[Node]] = {}
        self.body = self._block(payload["body"])
        self._at: dict[int, list[Node]] | None = None

    def __repr__(self) -> str:
        return f"<binbun.ir.L2 {self.document.function.entry:#x}, {len(self._stmts)} statements>"

    @property
    def function(self) -> Function:
        """The function."""
        return self.document.function

    @property
    def view(self) -> View:
        """The view it was decompiled in."""
        return self.document.view

    @property
    def revision(self) -> Revision:
        """The revision its document was printed at."""
        return self.document.revision

    @property
    def variables(self) -> tuple[Variable, ...]:
        """The variables it uses (and its parameters), by id."""
        return tuple(self._variables.values())

    def statements(self) -> Iterator[Stmt]:
        """Every statement, in order (one before the blocks it holds)."""
        for node in self.walk():
            if isinstance(node, Stmt):
                yield node

    def expressions(self) -> Iterator[Expr]:
        """Every expression where it is used, in order."""
        for node in self.walk():
            if isinstance(node, Expr):
                yield node

    def walk(self) -> Iterator[Node]:
        """Every statement and expression, in order: a node before what it
        uses."""
        for stmt in self.body:
            yield from stmt.walk()

    def node(self, ref: str | CToken | Node) -> Node | Variable | Type:
        """The node ``ref`` names (``"expr 12"``, ``"stmt 3"``, ``"var 5"``,
        ``"type 7"``, a ``CToken``'s, or a node of another snapshot of
        this decompilation): for an expression used more than once, its
        first use (:meth:`uses`). ``LookupError`` if it is not in the
        function; :class:`StaleNodeError` for a node of another
        decompilation."""
        text = self._ref(ref)
        kind, _, number = text.partition(" ")
        if kind == "var":
            variable = self._variables.get(int(number))
            if variable is None:
                raise LookupError(f"no {text} in this function")
            return variable
        if kind == "type":
            index = int(number)
            if not 0 <= index < len(self.types):
                raise LookupError(f"no {text} in this function")
            return self.types[index]
        found = self._uses.get(text)
        if not found:
            raise LookupError(f"no {text} in this function")
        return found[0]

    def uses(self, ref: str | CToken | Node) -> tuple[Node, ...]:
        """Every use of the statement or expression ``ref`` names, in order
        (a statement has one)."""
        return tuple(self._uses.get(self._ref(ref), ()))

    def at(self, address: int) -> tuple[Node, ...]:
        """The statements and expressions made from the instruction at
        ``address``, in order."""
        if self._at is None:
            index: dict[int, list[Node]] = {}
            for node in self.walk():
                for made in node.addresses:
                    index.setdefault(made, []).append(node)
            self._at = index
        return tuple(self._at.get(int(address), ()))

    def variable(self, of: CVariable | Variable) -> Variable:
        """This function's variable that ``of`` is (a ``CVariable``, or a
        variable of another snapshot, of this decompilation or another),
        by its identity. ``LookupError`` if none is."""
        if isinstance(of, Variable):
            if of.identity is None:
                raise LookupError(f"{of.ref} has no identity")
            identity = of.identity
        else:
            identity = tuple(of.origins)
        ordinal = of.ordinal
        for variable in self._variables.values():
            if variable.identity == identity and variable.ordinal == ordinal:
                return variable
        raise LookupError(f"no variable made from {', '.join(identity)} in this function")

    def _ref(self, ref: str | CToken | Node) -> str:
        """`ref` as text, a node checked to be of this decompilation."""
        if isinstance(ref, Node):
            if ref._l2._stamp != self._stamp:
                raise StaleNodeError(f"{ref.ref} is of another decompilation")
            return ref.ref
        if isinstance(ref, str):
            return ref
        node = ref.node
        if node is None:
            raise LookupError("the token stands for no node")
        return node

    def _var(self, var: int) -> Variable:
        return self._variables[var]

    def _type(self, ty: int) -> Type:
        return self.types[ty]

    def _adopt(self, node: Node) -> Node:
        """`node` with its children's parent set, kept among the uses of
        its id."""
        for child in node.children():
            object.__setattr__(child, "parent", node)
        self._uses.setdefault(node.ref, []).append(node)
        return node

    def _block(self, ids: list[int]) -> tuple[Stmt, ...]:
        return tuple(self._stmt(s) for s in ids)

    def _place(self, record: tuple[Any, ...]) -> Place:
        if record[0] == "var":
            return self._var(record[1])
        return Memory(self._expr(record[1]), self._type(record[2]))

    def _call(self, record: tuple[Any, ...]) -> CallInfo:
        (callee_kind, callee), arguments, signature, variadic = record
        return CallInfo(
            callee if callee_kind == "address" else None,
            callee if callee_kind == "import" else None,
            self._expr(callee) if callee_kind == "computed" else None,
            tuple(self._expr(a) for a in arguments),
            self._type(signature),
            tuple(self._type(t) for t in variadic),
        )

    def _expr(self, eid: int) -> Expr:
        record = self._exprs[eid]
        kind = record[0]
        e = self._expr
        common: dict[str, Any] = {"id": eid, "_l2": self, "width": self._widths.get(eid)}
        node: Expr
        if kind == "const":
            node = Const(record[1], **common)
        elif kind == "undefined":
            node = Undefined(record[2], **common)
        elif kind == "var":
            node = Var(self._var(record[1]), **common)
        elif kind == "address_of":
            node = AddressOf(self._var(record[1]), **common)
        elif kind == "unary":
            node = Unary(record[1], e(record[2]), **common)
        elif kind == "binary":
            node = Binary(record[1], e(record[2]), e(record[3]), **common)
        elif kind == "logical":
            node = Logical(record[1], e(record[2]), e(record[3]), **common)
        elif kind == "flag":
            node = Flag(record[1], (e(record[2]), e(record[3]), e(record[4])), **common)
        elif kind == "extract":
            node = Extract(e(record[1]), record[2], **common)
        elif kind == "concat":
            node = Concat(e(record[1]), e(record[2]), **common)
        elif kind == "extend":
            node = Extend(record[1], e(record[2]), **common)
        elif kind == "select":
            node = Select(e(record[1]), e(record[2]), e(record[3]), **common)
        elif kind == "lanes":
            node = Lanes(record[1], record[2], tuple(e(o) for o in record[3]), **common)
        elif kind == "float":
            op, form, lanes, output, rounding, operands = record[1:]
            node = Float(
                op, form, lanes, output, e(rounding), tuple(e(o) for o in operands), **common
            )
        elif kind == "cast":
            node = Cast(e(record[1]), self._type(record[2]), **common)
        elif kind == "load":
            node = Load(e(record[1]), self._type(record[2]), **common)
        elif kind == "call":
            node = CallExpr(self._call(record[1]), **common)
        elif kind == "assign":
            node = AssignExpr(self._var(record[1]), e(record[2]), **common)
        elif kind == "exception":
            node = ExceptionValue(record[1], **common)
        else:
            node = OtherExpr(kind, tuple(record[1:]), **common)
        self._adopt(node)
        return node

    def _stmt(self, sid: int) -> Stmt:
        record = self._stmts[sid]
        kind = record[0]
        e = self._expr
        b = self._block
        common: dict[str, Any] = {"id": sid, "_l2": self}
        node: Stmt
        if kind == "assign":
            node = Assign(self._place(record[1]), e(record[2]), **common)
        elif kind == "call":
            node = Call(
                tuple(self._place(p) for p in record[1]), self._call(record[2]), **common
            )
        elif kind == "intrinsic":
            node = Intrinsic(
                tuple(self._place(p) for p in record[1]),
                record[2],
                tuple(e(i) for i in record[3]),
                **common,
            )
        elif kind == "expr":
            node = ExprStmt(e(record[1]), **common)
        elif kind == "if":
            node = If(e(record[1]), b(record[2]), b(record[3]), **common)
        elif kind == "while":
            node = While(e(record[1]), b(record[2]), **common)
        elif kind == "do_while":
            node = DoWhile(b(record[1]), e(record[2]), **common)
        elif kind == "for":
            node = For(b(record[1]), e(record[2]), b(record[3]), b(record[4]), **common)
        elif kind == "switch":
            arms = tuple(
                Arm(tuple(values), default, b(body), fallthrough)
                for values, default, body, fallthrough in record[2]
            )
            node = Switch(e(record[1]), arms, **common)
        elif kind == "break":
            node = Break(record[1], **common)
        elif kind == "continue":
            node = Continue(record[1], **common)
        elif kind == "label":
            node = Label(record[1], **common)
        elif kind == "goto":
            node = Goto(record[1], **common)
        elif kind == "return":
            node = Return(None if record[1] is None else e(record[1]), **common)
        elif kind == "trap":
            node = Trap(record[1], **common)
        elif kind == "unreachable":
            node = Unreachable(**common)
        elif kind == "escape":
            node = Escape(
                record[1],
                tuple(e(o) for o in record[2]),
                tuple(self._place(p) for p in record[3]),
                **common,
            )
        elif kind == "try":
            handlers = tuple(
                Handler(handler, detail, b(body)) for handler, detail, body in record[2]
            )
            node = Try(b(record[1]), handlers, **common)
        elif kind == "va_start":
            node = VaStart(self._place(record[1]), **common)
        else:
            node = Other(kind, tuple(record[1:]), **common)
        self._adopt(node)
        return node


@dataclass(frozen=True, eq=False, repr=False)
class OtherExpr(Expr):
    """An expression of a kind this version of ``binbun.ir`` does not
    know: its ``name`` and its ``fields`` as the engine exported them."""

    _kind: ClassVar[str] = "other"
    name: str
    fields: tuple[Any, ...]

    @property
    def kind(self) -> str:
        """The engine's name for its kind."""
        return self.name


def _snapshot(document: CDocument, payload: dict[str, Any]) -> L2:
    """The :class:`L2` of `document` from the extension's `payload`
    (``CDocument.l2``)."""
    l2 = L2.__new__(L2)
    l2._load(document, payload)
    return l2


__all__ = [
    "IR_SCHEMA",
    "IR_VERSION",
    "L2",
    "AddressOf",
    "Arm",
    "Assign",
    "AssignExpr",
    "Binary",
    "Break",
    "Call",
    "CallExpr",
    "CallInfo",
    "Cast",
    "Concat",
    "Const",
    "Continue",
    "DoWhile",
    "Escape",
    "ExceptionValue",
    "Expr",
    "ExprStmt",
    "Extend",
    "Extract",
    "Field",
    "Flag",
    "Float",
    "For",
    "Goto",
    "Handler",
    "If",
    "Intrinsic",
    "Label",
    "Lanes",
    "Load",
    "Logical",
    "Memory",
    "Node",
    "Other",
    "OtherExpr",
    "Place",
    "Return",
    "Select",
    "StageText",
    "Stages",
    "StaleNodeError",
    "Stmt",
    "Switch",
    "Trap",
    "Try",
    "Type",
    "Unary",
    "Undefined",
    "Unreachable",
    "VaStart",
    "Var",
    "Variable",
    "While",
]
