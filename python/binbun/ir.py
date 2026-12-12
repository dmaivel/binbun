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

import bisect
import dataclasses
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, NamedTuple, TypeAlias

from binbun._errors import StaleError
from binbun._native import Stages, StageText, __version__

if TYPE_CHECKING:
    from binbun import _enums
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


class PointsTo(NamedTuple):
    """Where an address points: into ``variable`` (a frame object or a
    global), ``offset`` bytes from its start."""

    variable: Variable
    offset: int

    @property
    def room(self) -> int | None:
        """The bytes from there to the variable's end, if its size is
        known."""
        size = self.variable.type.size
        return None if size is None else size - self.offset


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

    @property
    def text(self) -> str | None:
        """It in L2's own text form: an expression as ``add(v1, 0x1:32)``, a
        statement with its number, the blocks it holds and its provenance
        (``s5: v1 = add(v1, 0x1:32)  ; @0x401010``); variables by number
        (``v1``: :attr:`Variable.id`)."""
        return self._l2._text(self.ref)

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

    @property
    def constant(self) -> int | None:
        """Its value, if it is a constant (through casts and extensions),
        unsigned at its width."""
        if isinstance(self, Const):
            return self.value
        if isinstance(self, Cast):
            return self.value.constant
        if isinstance(self, Extend):
            value, inner = self.value.constant, self.value.width
            if value is None or inner is None or self.width is None:
                return None
            if self.signed and value >> (inner - 1):
                value = (value - (1 << inner)) & ((1 << self.width) - 1)
            return value
        return None

    @property
    def points_to(self) -> PointsTo | None:
        """The frame object or global this address points into, if it is
        one's address (``&buf``, ``&buf + 8``, through casts) or a
        constant within a global the function uses."""
        node: Expr = self
        offset = 0
        while True:
            if isinstance(node, Cast):
                node = node.value
            elif isinstance(node, AddressOf):
                return PointsTo(node.var, offset)
            elif isinstance(node, Binary) and node.op in ("add", "sub"):
                left, right = node.left.constant, node.right.constant
                if right is not None:
                    step = _signed(right, node.right.width)
                    offset += step if node.op == "add" else -step
                    node = node.left
                elif left is not None and node.op == "add":
                    offset += _signed(left, node.left.width)
                    node = node.right
                else:
                    return None
            else:
                break
        address = node.constant
        if address is None:
            return None
        found = self._l2._global_at(address + offset)
        return None if found is None else PointsTo(found, address + offset - (found.address or 0))

    @property
    def string(self) -> str | None:
        """The string literal the C prints for it (``"negative"``, quoted
        and escaped as C writes it), if it prints one."""
        return self._l2._strings.get(self.id)


def _signed(value: int, width: int | None) -> int:
    """`value` (unsigned, `width` bits) read as signed."""
    if width and value >> (width - 1):
        return value - (1 << width)
    return value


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
    states them; ``name``: the callee's (the function's or the import's),
    where it has one."""

    target: int | None
    slot: int | None
    computed: Expr | None
    arguments: tuple[Expr, ...]
    signature: Type
    variadic: tuple[Type, ...]
    name: str | None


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


class Assumption(NamedTuple):
    """A check an assumption hid, by the instruction it guards
    or is part of: ``kind`` ``"dereferenced"`` (an address is canonical),
    ``"aligned"`` (the stack is), ``"authenticated"`` (a return address
    is), ``"float_controls"``, ``"float_results"``, ``"empty_x87"`` or
    ``"stack_protector"`` (a canary check passes, by its branch or MSVC's
    call of the check)."""

    kind: str
    address: int


class Bounds(NamedTuple):
    """Unstable. What the code before a statement says of a value where
    the statement runs: its ``width``, and the values it may have read
    ``signed`` and ``unsigned``, each ``(lo, hi)``, inclusive."""

    width: int
    signed: tuple[int, int]
    unsigned: tuple[int, int]

    @property
    def constant(self) -> int | None:
        """The one value it can have (unsigned), if one."""
        lo, hi = self.unsigned
        return lo if lo == hi else None


@dataclass(frozen=True, eq=False)
class MemoryAccess:
    """Unstable. A memory access: ``kind`` ``"load"``, ``"store"`` or
    ``"update"`` (an atomic read-modify-write); ``node`` the expression
    that loads (a :class:`Load`, or a :class:`Var` of a variable in
    memory) or the statement that stores or updates; ``address`` the
    address (``None`` for a variable in memory, ``variable``); ``type``
    and ``width`` (bits) what is accessed, where known.

    The address read as ``base + index * scale + offset``: ``index`` the
    scaled side of a sum (``i`` of ``p + i * 4``), else the side that is
    not a pointer (``i`` of ``p + i``); ``index_values`` the signed values
    the engine proved the index has there (``None``: none proved). An
    address that is no such sum is all ``base``. A local the function
    assigns once is read through its value (``p = buf + i; *p = c``: base
    ``buf``, index ``i``)."""

    kind: str
    node: Node
    address: Expr | None
    variable: Variable | None
    type: Type | None
    width: int | None
    base: Expr | None
    index: Expr | None
    scale: int | None
    offset: int
    index_values: tuple[int, int] | None

    @property
    def statement(self) -> Stmt:
        """The statement making it."""
        return self.node.statement

    @property
    def points_to(self) -> PointsTo | None:
        """The frame object or global it accesses, where its base is one's
        address (or it is a variable in memory), and where in it the
        access starts (the index aside)."""
        if self.variable is not None:
            return PointsTo(self.variable, 0)
        if self.base is None:
            return None
        target = self.base.points_to
        if target is None:
            return None
        return PointsTo(target.variable, target.offset + self.offset)


@dataclass(frozen=True, eq=False)
class Reference:
    """Unstable. A use of a variable: ``access`` ``"read"``, ``"write"``
    or ``"address"`` (its address taken); ``node`` the expression using it
    (a :class:`Var`, :class:`AddressOf` or :class:`AssignExpr`) or the
    statement writing it; ``context`` what the use is for:

    - ``"dereference"``: it is in an access's address, not its index (a
      pointer read through);
    - ``"index"``: it is in an access's index;
    - ``"call argument"``: in an argument of ``call``;
    - otherwise by what uses it, casts and extensions aside:
      ``"comparison"``, ``"condition"`` (a branch's, a loop's, a
      ``switch``'s, ``&&``'s or ``||``'s), ``"return"``, ``"assignment"``
      (the value assigned), ``"arithmetic"``, or ``"other"``;
    - a write: ``"assignment"``, ``"call result"`` or ``"other"``.

    ``assigned``: the value a write assigns, where one does."""

    access: str
    context: str
    node: Node
    call: Call | CallExpr | None
    assigned: Expr | None

    @property
    def statement(self) -> Stmt:
        """The statement it is in."""
        return self.node.statement

    @property
    def c_lines(self) -> tuple[int, ...]:
        """Its statement's lines of the C."""
        return self.node.c_lines


_COMPARISONS = frozenset(("eq", "ne", "ult", "ule", "slt", "sle"))


class RegisterPlace(NamedTuple):
    """Bits of a register: ``name`` the piece's (``"esi"``), ``register``
    the whole register's (``"rsi"``), ``bit`` the first, ``width`` how
    many."""

    name: str
    register: str
    bit: int
    width: int


class StackPlace(NamedTuple):
    """``size`` bytes at the stack pointer on the function's entry plus
    ``offset`` (x86-64: the call's return address is at 0, the first
    stack argument at 8)."""

    offset: int
    size: int


class Location(NamedTuple):
    """Unstable. Where ``variable`` is on arrival at the machine
    instructions from ``start`` to ``end`` (before each runs): ``place``
    as text (``"rdi"``, ``"esi"``, ``"[entry_sp-0x18]"``), ``parts`` what
    it is."""

    variable: Variable
    start: int
    end: int
    place: str
    parts: RegisterPlace | StackPlace


class StackPointer(NamedTuple):
    """The stack pointer on arrival at the instruction from ``address`` to
    ``end``: ``base`` ``"entry"`` (the entry's plus ``offset``), else a
    register's name (the stack pointer is not known, but that register
    holds the entry's plus ``offset``: a frame sized at run time), else
    ``None`` (not known; ``offset`` ``None``)."""

    address: int
    end: int
    base: str | None
    offset: int | None


class SaveSlot(NamedTuple):
    """Where the function saves a register its callers keep: ``size``
    bytes at the entry stack pointer plus ``offset``."""

    register: str
    offset: int
    size: int


class StackAccess(NamedTuple):
    """A load or store (``kind``) of the function's own stack at a known
    offset: the instruction at ``address``, ``size`` bytes at the entry
    stack pointer plus ``offset``, in ``slot`` (each reuse of a slot's
    bytes its own: a local of the slot is its variable there)."""

    address: int
    slot: int
    offset: int
    size: int
    kind: str


class Locations:
    """Unstable. Where a function's variables are at each machine
    instruction (``l2.locations``), as the engine knows it: ``rows``
    (:class:`Location`, by start), ``stack_pointer`` (:class:`StackPointer`
    per instruction, by address), ``saves`` (:class:`SaveSlot`) and
    ``accesses`` (:class:`StackAccess`). No row of a variable at an
    instruction means it is not live there: nothing is guessed.

    The rows: a frame variable at its offset wherever the stack pointer is
    known; a local of a stack slot where every store to its bytes that may
    have come last is its own (from its first store on, until another
    value's); a parameter where the calling convention passes it, at the
    entry (one on the stack further, until a store to its bytes). A
    variable held in a register after the entry has no row yet. A save
    slot is never a variable's place."""

    rows: tuple[Location, ...]
    stack_pointer: tuple[StackPointer, ...]
    saves: tuple[SaveSlot, ...]
    accesses: tuple[StackAccess, ...]

    def __init__(self, l2: L2, payload: dict[str, Any]) -> None:
        def parts(record: tuple[Any, ...]) -> RegisterPlace | StackPlace:
            if record[0] == "register":
                return RegisterPlace(*record[1:])
            return StackPlace(*record[1:])

        self.rows = tuple(
            Location(l2._variables[var], start, end, place, parts(where))
            for var, start, end, place, where in payload["rows"]
            if var in l2._variables
        )
        self.stack_pointer = tuple(
            StackPointer(address, end, None, None)
            if base is None
            else StackPointer(address, end, "entry" if base[0] == "entry" else base[1], base[-1])
            for address, end, base in payload["stack_pointer"]
        )
        self.saves = tuple(SaveSlot(*save) for save in payload["saves"])
        self.accesses = tuple(StackAccess(*access) for access in payload["accesses"])

    def __repr__(self) -> str:
        return f"<binbun.ir.Locations {len(self.rows)} rows, {len(self.stack_pointer)} instructions>"

    def instruction(self, address: int) -> StackPointer | None:
        """The instruction holding ``address``, with its stack pointer
        (``None`` if the function has none there)."""
        found = bisect.bisect_right(self.stack_pointer, address, key=lambda row: row.address)
        if found == 0:
            return None
        row = self.stack_pointer[found - 1]
        return row if address < row.end else None

    def at(self, address: int) -> tuple[Location, ...]:
        """The variables live on arrival at the instruction holding
        ``address``, each with where it is (a variable may be in more
        than one place)."""
        row = self.instruction(int(address))
        if row is None:
            return ()
        return tuple(r for r in self.rows if r.start <= row.address < r.end)


def _scaled(side: Expr) -> tuple[Expr, int] | None:
    """`i` and `s` of `side` if it is `i * s` or `i << c` (`s` = 2^c), a
    constant `s`."""
    if isinstance(side, Binary):
        right, left = side.right.constant, side.left.constant
        if side.op == "mul" and right is not None:
            return side.left, right
        if side.op == "mul" and left is not None:
            return side.right, left
        if side.op == "shl" and right is not None:
            return side.left, 1 << right
    return None


def _pointer_like(side: Expr) -> bool:
    """Whether `side` is an address: of a variable, a pointer-typed
    variable, load or cast, or one into a global."""
    if isinstance(side, AddressOf):
        return True
    if isinstance(side, Var):
        return side.var.type.kind in ("pointer", "code")
    if isinstance(side, (Load, Cast)):
        return side.type.kind in ("pointer", "code")
    return side.points_to is not None


def _shape(address: Expr) -> tuple[Expr, Expr | None, int | None, int]:
    """`address` as `(base, index, scale, offset)`: `base + index * scale +
    offset` (see :class:`MemoryAccess`), through casts and up to four locals
    assigned once."""
    node = address
    for _ in range(4):
        while isinstance(node, Cast):
            node = node.value
        value = node._l2._only_value(node.var) if isinstance(node, Var) else None
        if value is None:
            break
        node = value
    offset = 0
    if isinstance(node, Binary) and node.op in ("add", "sub"):
        right, left = node.right.constant, node.left.constant
        if right is not None:
            step = _signed(right, node.right.width)
            offset, node = (step if node.op == "add" else -step), node.left
        elif left is not None and node.op == "add":
            offset, node = _signed(left, node.left.width), node.right
    if isinstance(node, Binary) and node.op == "add":
        sides = (node.left, node.right)
        for at, side in enumerate(sides):
            scaled = _scaled(side)
            if scaled is not None:
                return sides[1 - at], scaled[0], scaled[1], offset
        for at, side in enumerate(sides):
            if _pointer_like(side) and not _pointer_like(sides[1 - at]):
                return side, sides[1 - at], 1, offset
    return node, None, None, offset


def _places(stmt: Stmt) -> tuple[Place, ...]:
    """Where `stmt` writes."""
    if isinstance(stmt, Assign):
        return (stmt.place,)
    if isinstance(stmt, (Call, Intrinsic, Escape)):
        return stmt.results
    if isinstance(stmt, VaStart):
        return (stmt.list,)
    return ()


def _is_address(child: Node, parent: Node | None) -> bool:
    """Whether `child` is the address `parent` accesses: a load's, a
    statement's place's, an atomic escape's."""
    if isinstance(parent, Load):
        return child is parent.address
    if isinstance(parent, Stmt):
        if any(isinstance(p, Memory) and p.address is child for p in _places(parent)):
            return True
        return (
            isinstance(parent, Escape)
            and (parent.escape == "atomic" or parent.escape.startswith("update"))
            and bool(parent.operands)
            and parent.operands[0] is child
        )
    return False


def _computes_address(child: Node, parent: Node | None) -> bool:
    """Whether `child` is the value `parent` assigns to a local the
    function then accesses memory through (`t = p + i * 4; *t = c`)."""
    return (
        isinstance(parent, Assign)
        and isinstance(parent.place, Variable)
        and child is parent.value
        and parent.place.id in parent._l2._address_locals()
    )


def _context(node: Expr) -> tuple[str, Call | CallExpr | None]:
    """What the read of a variable at `node` is for (:class:`Reference`),
    and the call it is an argument of."""
    path: list[Node] = [node]
    child: Node = node
    parent = node.parent
    while parent is not None:
        if isinstance(child, Expr) and (
            _is_address(child, parent) or _computes_address(child, parent)
        ):
            _, index, _, _ = _shape(child)
            inside = index is not None and any(n is index for n in path)
            return ("index" if inside else "dereference"), None
        if isinstance(parent, (Call, CallExpr)) and any(
            a is child for a in parent.call.arguments
        ):
            return "call argument", parent
        if isinstance(parent, Stmt):
            break
        path.append(parent)
        child, parent = parent, parent.parent
    child, parent = node, node.parent
    while isinstance(parent, (Cast, Extend, Extract)):
        child, parent = parent, parent.parent
    if isinstance(parent, Binary) and parent.op in _COMPARISONS:
        return "comparison", None
    if isinstance(parent, Logical) or (
        isinstance(parent, (If, While, DoWhile, For, Select)) and child is parent.condition
    ):
        return "condition", None
    if isinstance(parent, Switch) and child is parent.scrutinee:
        return "condition", None
    if isinstance(parent, Return):
        return "return", None
    if isinstance(parent, (Assign, AssignExpr)) and child is parent.value:
        return "assignment", None
    if isinstance(parent, (Binary, Unary, Flag, Lanes, Float)):
        return "arithmetic", None
    return "other", None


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
    assumptions: tuple[Assumption, ...]
    """The checks its assumptions hid (none under none)."""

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
        self._indices: dict[int, tuple[int, int]] = {
            expr: (lo, hi) for expr, (lo, hi) in payload["indices"].items()
        }
        self._strings: dict[int, str] = payload["strings"]
        self.assumptions = tuple(
            Assumption(kind, address) for kind, address in payload["assumptions"]
        )
        self._texts: dict[str, str | None] = {}
        self._values: dict[int, list[Expr | None]] | None = None
        self._accesses: tuple[MemoryAccess, ...] | None = None
        self._through: frozenset[int] | None = None
        self._references: dict[int, list[Reference]] | None = None
        self._globals: list[tuple[int, int, Variable]] | None = None
        self._reads: dict[int, int] | None = None
        self._locations: Locations | None = None
        self._located = False

    def __repr__(self) -> str:
        return f"<binbun.ir.L2 {self.document.function.entry:#x}, {len(self._stmts)} statements>"

    @property
    def function(self) -> Function:
        """The function."""
        return self.document.function

    @property
    def assume(self) -> frozenset[_enums.Assumption]:
        """The assumptions it was decompiled under."""
        return self.document.assume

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

    @property
    def frames(self) -> tuple[Variable, ...]:
        """The objects of its stack frame it uses (its ``"frame"``
        variables), by offset."""
        frame = [v for v in self._variables.values() if v.kind == "frame"]
        return tuple(sorted(frame, key=lambda v: v.offset or 0))

    @property
    def locations(self) -> Locations | None:
        """Where its variables are at each machine instruction, with its
        stack pointer and stack accesses (:class:`Locations`), made the
        first time (the function lifted again): ``None`` where it does
        not lift."""
        if not self._located:
            payload = self.document._locations()
            self._locations = None if payload is None else Locations(self, payload)
            self._located = True
        return self._locations

    def accesses(self) -> tuple[MemoryAccess, ...]:
        """Every memory access, in the order of :meth:`walk`: loads (of
        addresses, of variables in memory), and the stores of statements
        (assignments, call, intrinsic and escape results to memory) and
        atomic escapes."""
        if self._accesses is not None:
            return self._accesses
        out: list[MemoryAccess] = []

        def through(
            kind: str, node: Node, address: Expr, ty: Type | None, width: int | None
        ) -> None:
            base, index, scale, offset = _shape(address)
            values = None if index is None else self._indices.get(index.id)
            out.append(
                MemoryAccess(
                    kind, node, address, None, ty, width, base, index, scale, offset, values
                )
            )

        def held(kind: str, node: Node, var: Variable, width: int | None) -> None:
            out.append(
                MemoryAccess(kind, node, None, var, var.type, width, None, None, None, 0, None)
            )

        for node in self.walk():
            if isinstance(node, Load):
                through("load", node, node.address, node.type, node.width)
            elif isinstance(node, Var) and node.var.in_memory:
                held("load", node, node.var, node.width)
            elif isinstance(node, Stmt):
                for place in _places(node):
                    if isinstance(place, Memory):
                        through("store", node, place.address, place.type, place.type.width)
                    elif place.in_memory:
                        held("store", node, place, place.type.width)
                if isinstance(node, Escape) and node.operands:
                    width = node.operands[1].width if len(node.operands) > 1 else None
                    if node.escape.startswith("update"):
                        through("update", node, node.operands[0], None, width)
                    elif node.escape == "atomic":
                        kind = "store" if len(node.operands) > 1 else "load"
                        through(kind, node, node.operands[0], None, width)
        self._accesses = tuple(out)
        return self._accesses

    def _address_locals(self) -> frozenset[int]:
        """The locals, each assigned once, whose value an access's address
        is read through."""
        if self._through is None:
            through: set[int] = set()
            for access in self.accesses():
                node = access.address
                for _ in range(4):
                    while isinstance(node, Cast):
                        node = node.value
                    if not isinstance(node, Var):
                        break
                    value = self._only_value(node.var)
                    if value is None:
                        break
                    through.add(node.var.id)
                    node = value
            self._through = frozenset(through)
        return self._through

    def calls(self, target: int | str | Function | None = None) -> tuple[Call | CallExpr, ...]:
        """Every call, in order: call statements, and calls whose value is
        used; with ``target``, those of the function or import slot at an
        address, of a ``Function``, or by name (``"memcpy"``)."""
        if target is not None and not isinstance(target, (int, str)):
            target = target.entry
        out: list[Call | CallExpr] = []
        for node in self.walk():
            if isinstance(node, (Call, CallExpr)):
                info = node.call
                if (
                    target is None
                    or (isinstance(target, str) and info.name == target)
                    or (isinstance(target, int) and target in (info.target, info.slot))
                ):
                    out.append(node)
        return tuple(out)

    def references(self, of: Variable | CVariable | str) -> tuple[Reference, ...]:
        """Every use of a variable (one of this snapshot's, one found again
        by its identity, or by its name), in order, each with what it is
        for (:class:`Reference`)."""
        if isinstance(of, str):
            named = [v for v in self._variables.values() if v.name == of]
            if not named:
                raise LookupError(f"no variable {of} in this function")
            var = named[0]
        elif isinstance(of, Variable) and self._variables.get(of.id) is of:
            var = of
        else:
            var = self.variable(of)
        if self._references is None:
            self._references = self._index_references()
        return tuple(self._references.get(var.id, ()))

    def _index_references(self) -> dict[int, list[Reference]]:
        """Every variable's references, by its id, in one walk."""
        index: dict[int, list[Reference]] = {}
        for node in self.walk():
            if isinstance(node, (Var, AddressOf)):
                context, call = _context(node)
                access = "read" if isinstance(node, Var) else "address"
                index.setdefault(node.var.id, []).append(
                    Reference(access, context, node, call, None)
                )
            elif isinstance(node, AssignExpr):
                index.setdefault(node.var.id, []).append(
                    Reference("write", "assignment", node, None, node.value)
                )
            elif isinstance(node, Stmt):
                for place in _places(node):
                    if not isinstance(place, Variable):
                        continue
                    if isinstance(node, Assign):
                        ref = Reference("write", "assignment", node, None, node.value)
                    elif isinstance(node, Call):
                        ref = Reference("write", "call result", node, node, None)
                    else:
                        ref = Reference("write", "other", node, None, None)
                    index.setdefault(place.id, []).append(ref)
        return index

    def _text(self, ref: str) -> str | None:
        if ref not in self._texts:
            self._texts[ref] = self.document._l2_text(ref)
        return self._texts[ref]

    def range_at(self, statement: Stmt, expr: Expr) -> Bounds | None:
        """What the code before ``statement`` says of ``expr`` where the
        statement runs (the engine's range facts: the comparisons of the
        branches and loops it is in and of the ``if`` before it that
        leave, a variable's last write if it writes a constant), for a
        constant, a variable not in memory, or an extension or cast of
        one. ``None`` for anything else (arithmetic, a load: ``i & 63``
        too) or where nothing is known. :class:`StaleNodeError` for a
        node of another decompilation."""
        self._ref(statement)
        self._ref(expr)
        [found] = self.document._l2_ranges(statement.id, [expr.id])
        return None if found is None else Bounds(*found)

    def ranges_at(self, statement: Stmt) -> dict[Variable, Bounds]:
        """What is known of each variable not in memory that the function
        reads, where ``statement`` runs (as :meth:`range_at` says it);
        variables nothing is known of are left out."""
        self._ref(statement)
        if self._reads is None:
            reads: dict[int, int] = {}
            for node in self.walk():
                if isinstance(node, Var) and not node.var.in_memory:
                    reads.setdefault(node.var.id, node.id)
            self._reads = reads
        variables = [self._variables[v] for v in self._reads]
        found = self.document._l2_ranges(statement.id, list(self._reads.values()))
        return {var: Bounds(*known) for var, known in zip(variables, found) if known is not None}

    def _only_value(self, var: Variable) -> Expr | None:
        """The value assigned to local `var`, if one assignment is all
        that writes it."""
        if self._values is None:
            values: dict[int, list[Expr | None]] = {}
            for node in self.walk():
                if isinstance(node, AssignExpr):
                    values.setdefault(node.var.id, []).append(node.value)
                elif isinstance(node, Stmt):
                    for place in _places(node):
                        if isinstance(place, Variable):
                            value = node.value if isinstance(node, Assign) else None
                            values.setdefault(place.id, []).append(value)
            self._values = values
        written = self._values.get(var.id, [])
        if var.kind != "local" or len(written) != 1:
            return None
        return written[0]

    def _global_at(self, address: int) -> Variable | None:
        """The global it uses that holds `address`."""
        if self._globals is None:
            self._globals = [
                (v.address, v.address + v.type.size, v)
                for v in self._variables.values()
                if v.address is not None and v.type.size is not None
            ]
        for start, end, var in self._globals:
            if start <= address < end:
                return var
        return None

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
        (callee_kind, callee), arguments, signature, variadic, name = record
        return CallInfo(
            callee if callee_kind == "address" else None,
            callee if callee_kind == "import" else None,
            self._expr(callee) if callee_kind == "computed" else None,
            tuple(self._expr(a) for a in arguments),
            self._type(signature),
            tuple(self._type(t) for t in variadic),
            name,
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


class RunValue(NamedTuple):
    """Unstable. A value in a run: ``width`` bits; ``bits`` its value,
    unsigned, if every bit is known (else ``None``); ``text`` as ``binbun
    run`` prints it."""

    width: int
    bits: int | None
    text: str


class Occurrence(NamedTuple):
    """Unstable. One run of a statement: ``iteration`` of the innermost
    loop around it (from 1); ``values`` what it wrote (an assignment's
    value, a call's result, the value returned; a decision's: what its
    condition's assignments wrote); ``decided`` the way it went (an
    ``if``: 0 then, 1 else; a loop: 0 entering its body, 1 ending; a
    ``switch``'s arm); ``profile``: whether a value the processor profile
    gave went into it."""

    iteration: int | None
    values: tuple[RunValue, ...]
    decided: int | None
    profile: bool


class Trace(NamedTuple):
    """Unstable. A statement's runs: how many ``times`` it ran, and the
    first runs, kept (``occurrences``)."""

    times: int
    occurrences: tuple[Occurrence, ...]


class Callee(NamedTuple):
    """Unstable. What a call in a run called: its ``address``, ``name``
    and ``kind`` (``"function"``, ``"import"``, ``"system_call"`` or
    ``"unresolved"``)."""

    address: int
    name: str | None
    kind: str


def _node_of(l2: L2 | None, ref: str) -> Node | None:
    """Node `ref` of `l2`, if it is known and has it."""
    if l2 is None:
        return None
    found = l2._uses.get(ref)
    return found[0] if found else None


@dataclass(frozen=True, eq=False)
class RunStop:
    """Unstable. How a run ended: ``kind`` as ``Run.stop`` says it,
    ``detail`` in words; the statement it ended at (``statement_id``); a
    fault's ``address`` and whether it was a store (``write``); a call
    needing a stub's ``callee`` and why (``need``: ``"import"``,
    ``"system_call"``, ``"unresolved"``, ``"depth"`` or
    ``"interface"``); the value returned."""

    kind: str
    detail: str
    statement_id: int | None
    address: int | None
    write: bool | None
    callee: Callee | None
    need: str | None
    value: RunValue | None
    _l2: L2 | None = field(repr=False)

    @property
    def statement(self) -> Node | None:
        """The statement it ended at, where the run's L2 is known."""
        if self.statement_id is None:
            return None
        return _node_of(self._l2, f"stmt {self.statement_id}")


@dataclass(frozen=True, eq=False)
class RunCall:
    """Unstable. A call a run made: at ``site`` (``"stmt 3"``, ``"expr
    12"`` of its function's L2), to ``callee``, with ``arguments``,
    giving ``result``; ``how``: ``"stepped"`` (into: ``recording`` is the
    callee's run), ``"stubbed"`` (the state's stub) or ``"stopped"`` (the
    run stopped there)."""

    site: str
    callee: Callee
    arguments: tuple[RunValue, ...]
    result: RunValue | None
    how: str
    recording: Recording | None
    _l2: L2 | None = field(repr=False)

    @property
    def node(self) -> Node | None:
        """The call's node, where its function's L2 is known."""
        return _node_of(self._l2, self.site)


@dataclass(frozen=True, eq=False)
class Write:
    """Unstable. A store the C's run made: ``value`` at ``address``, by
    statement ``statement_id`` of the function at ``function`` (the one
    run, or a callee stepped into; a stub's copy: its call's)."""

    function: int
    statement_id: int | None
    address: int
    value: RunValue
    _l2: L2 | None = field(repr=False)

    @property
    def size(self) -> int:
        """How many bytes it stored."""
        return self.value.width // 8

    @property
    def statement(self) -> Node | None:
        """The statement that made it, where it is the function run's and
        its L2 is known."""
        if self.statement_id is None:
            return None
        return _node_of(self._l2, f"stmt {self.statement_id}")


@dataclass(frozen=True, eq=False)
class Recording:
    """Unstable. What a function's C did in a run (``run.recording``; a
    callee's stepped into, in its call's ``recording``): each statement's
    runs by id (``statements``), each loop's iterations, the calls made,
    how it ended; the run's stores (``writes``, the first kept of
    ``writes_count``: its own and its callees'; none in a callee's
    recording); and ``l2``, the L2 it ran (``None`` for a callee, or if
    the function was decompiled anew while it ran)."""

    entry: int
    stop: RunStop
    statements: dict[int, Trace]
    iterations: dict[int, int]
    calls: tuple[RunCall, ...]
    writes: tuple[Write, ...]
    writes_count: int
    l2: L2 | None = field(repr=False)

    def trace(self, statement: Stmt | int) -> Trace:
        """Statement ``statement``'s runs (a node of ``l2``, or an id); an
        empty trace if it did not run. :class:`StaleNodeError` for a node
        of another decompilation."""
        if isinstance(statement, Node):
            if self.l2 is None or statement._l2._stamp != self.l2._stamp:
                raise StaleNodeError(f"{statement.ref} is not of the L2 this run ran")
            statement = statement.id
        return self.statements.get(statement, Trace(0, ()))


def _recording(document: CDocument | None, payload: dict[str, Any]) -> Recording:
    """The :class:`Recording` of a run from the extension's `payload`
    (``Run.recording``), `document` the C of the decompilation it ran."""
    count, writes = payload["writes"]
    return _recorded(payload, None if document is None else document.l2, (count, writes))


def _recorded(
    payload: dict[str, Any], l2: L2 | None, writes: tuple[int, list[Any]] | None
) -> Recording:
    """One function's :class:`Recording` from `payload`."""

    def value(record: tuple[int, int | None, str]) -> RunValue:
        return RunValue(*record)

    entry = payload["entry"]
    kind, detail, at, address, write, callee, need, returned = payload["stop"]
    stop = RunStop(
        kind,
        detail,
        at,
        address,
        write,
        None if callee is None else Callee(*callee),
        need,
        None if returned is None else value(returned),
        l2,
    )
    statements = {
        stmt: Trace(
            count,
            tuple(
                Occurrence(iteration, tuple(value(v) for v in values), decided, profile)
                for iteration, values, decided, profile in shown
            ),
        )
        for stmt, (count, shown) in payload["statements"].items()
    }
    calls = tuple(
        RunCall(
            site,
            Callee(*target),
            tuple(value(a) for a in arguments),
            None if result is None else value(result),
            how,
            None if inner is None else _recorded(inner, None, None),
            l2,
        )
        for site, target, arguments, result, how, inner in payload["calls"]
    )
    count, kept = writes if writes is not None else (0, [])
    stores = tuple(
        Write(function, stmt, at_address, value(stored), l2 if function == entry else None)
        for function, stmt, at_address, stored in kept
    )
    return Recording(
        entry, stop, statements, dict(payload["iterations"]), calls, stores, count, l2
    )


__all__ = [
    "IR_SCHEMA",
    "IR_VERSION",
    "L2",
    "AddressOf",
    "Arm",
    "Assign",
    "AssignExpr",
    "Assumption",
    "Binary",
    "Bounds",
    "Break",
    "Call",
    "CallExpr",
    "CallInfo",
    "Callee",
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
    "Location",
    "Locations",
    "Logical",
    "Memory",
    "MemoryAccess",
    "Node",
    "Occurrence",
    "Other",
    "OtherExpr",
    "Place",
    "PointsTo",
    "Recording",
    "Reference",
    "RegisterPlace",
    "Return",
    "RunCall",
    "RunStop",
    "RunValue",
    "SaveSlot",
    "Select",
    "StackAccess",
    "StackPlace",
    "StackPointer",
    "StageText",
    "Stages",
    "StaleNodeError",
    "Stmt",
    "Switch",
    "Trace",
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
    "Write",
]
