#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "test helpers fail loudly"
)]

//! Duplicated tests ([`duplicated_tests`]) on hand-built goto-only
//! bodies: two blocks setting `x` each their way, then testing a flag of
//! `p` read through a temporary of their own, both going to blocks 3 and
//! 4.

use binbun_ast::ir::{
    Expr, ExprId, Function as Ast, LabelId, Origin, Place, Stmt, StmtId, VarId, VarKind, Variable,
};
use binbun_ast::types::{Evidence, Type, Types};
use binbun_decompile::structure::duplicated_tests;
use binbun_semantics::bits::Bits;
use binbun_semantics::ir::{Binary, RegisterId};
use binbun_ssa::ir::{BlockId, Unknown};

/// How the second block's test differs from the first's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Second {
    /// `t != 0`, to blocks 3 then 4.
    Same,
    /// `t == 0`, to blocks 4 then 3.
    Complement,
    /// Its edge to block 3 sets `y` to 6 where the first's sets it to 5.
    OtherCopy,
    /// Both blocks' temporaries load `p`'s flags from memory: the same
    /// tree, but a load.
    Loads,
    /// It tests `q`'s flag.
    OtherVariable,
    /// Neither block copies `y`; the second's ways each pass a block of
    /// their own (5 and 6) setting `y` to what a call left in its
    /// register, then go on to blocks 3 and 4.
    Clobbered,
}

struct Goto {
    f: Ast,
    labels: Vec<LabelId>,
    body: Vec<StmtId>,
    /// `p`, `q`, `x`, `y`, and each block's temporary.
    vars: [VarId; 6],
}

impl Goto {
    fn c(&mut self, value: u64) -> ExprId {
        self.f.add_expr(Expr::Const(Bits::from_u64(32, value)))
    }

    fn read(&mut self, var: VarId) -> ExprId {
        self.f.add_expr(Expr::Var(var))
    }

    fn bin(&mut self, op: Binary, a: ExprId, b: ExprId) -> ExprId {
        self.f.add_expr(Expr::Binary(op, a, b))
    }

    fn assign(&mut self, var: VarId, value: ExprId) -> StmtId {
        self.f.add_stmt(Stmt::Assign {
            place: Place::Var(var),
            value,
        })
    }

    fn push(&mut self, stmt: StmtId) {
        self.body.push(stmt);
    }

    fn label(&mut self, block: usize) {
        let stmt = self.f.add_stmt(Stmt::Label(self.labels[block]));
        self.push(stmt);
    }

    fn goto(&mut self, block: usize) -> StmtId {
        self.f.add_stmt(Stmt::Goto(self.labels[block]))
    }

    /// `if (condition) { copies; goto then } else { goto otherwise }`.
    fn branch(&mut self, condition: ExprId, copies: Vec<StmtId>, then: usize, otherwise: usize) {
        let mut yes = copies;
        yes.push(self.goto(then));
        let no = vec![self.goto(otherwise)];
        let stmt = self.f.add_stmt(Stmt::If {
            condition,
            then: yes,
            otherwise: no,
        });
        self.push(stmt);
    }

    /// One of blocks 1 and 2: `x = value; t = flag & 2;` then its test,
    /// `y = 5` (6 for another copy, none where clobbered) on the way to
    /// block 3 (5 and 6 for the second where clobbered).
    fn tester(&mut self, block: usize, value: u64, flag: VarId, loads: bool, second: Second) {
        self.label(block);
        let [_, _, x, y, ..] = self.vars;
        let temp = self.vars[3 + block];
        let constant = self.c(value);
        let stmt = self.assign(x, constant);
        self.push(stmt);
        let read = if loads {
            let address = self.read(flag);
            let ty = self.f.types.intern(Type::Int(32));
            self.f.add_expr(Expr::Load { address, ty })
        } else {
            self.read(flag)
        };
        let two = self.c(2);
        let masked = self.bin(Binary::And, read, two);
        let stmt = self.assign(temp, masked);
        self.push(stmt);
        let tested = self.read(temp);
        let zero = self.c(0);
        let clobbered = second == Second::Clobbered;
        if clobbered {
            let condition = self.bin(Binary::Ne, tested, zero);
            let (then, otherwise) = if block == 2 { (5, 6) } else { (3, 4) };
            self.branch(condition, Vec::new(), then, otherwise);
            return;
        }
        let copy = if second == Second::OtherCopy && block == 2 {
            6
        } else {
            5
        };
        let copy = self.c(copy);
        let copy = self.assign(y, copy);
        if second == Second::Complement && block == 2 {
            let condition = self.bin(Binary::Eq, tested, zero);
            let jump = self.goto(3);
            let mut no = vec![copy];
            no.push(jump);
            let yes = vec![self.goto(4)];
            let stmt = self.f.add_stmt(Stmt::If {
                condition,
                then: yes,
                otherwise: no,
            });
            self.push(stmt);
        } else {
            let condition = self.bin(Binary::Ne, tested, zero);
            self.branch(condition, vec![copy], 3, 4);
        }
    }
}

/// Block 0: `p == 0` ? 1 : 2; blocks 1 and 2 as [`Goto::tester`], the
/// second as `second` says; 3 returns `x`, 4 returns `y`; where
/// clobbered, 5 and 6 set `y` undefined and go to 3 and 4.
fn body(second: Second) -> Ast {
    let mut types = Types::new(64);
    let int32 = types.intern(Type::Int(32));
    let mut f = Ast::new(0x1000, types);
    f.returns = Some(int32);
    let vars = [0, 1, 2, 3, 4, 5].map(|index| {
        let kind = if index < 2 {
            VarKind::Parameter
        } else {
            VarKind::Local
        };
        let id = f.add_var(Variable {
            kind,
            name: None,
            ty: int32,
            evidence: Evidence::Default,
            origins: Vec::new(),
        });
        if index < 2 {
            f.parameters.push(id);
        }
        id
    });
    let labels = (0..7).map(|_| f.add_label()).collect();
    let mut b = Goto {
        f,
        labels,
        body: Vec::new(),
        vars,
    };
    let [p, q, x, y, ..] = vars;
    for var in [x, y] {
        let zero = b.c(0);
        let stmt = b.assign(var, zero);
        b.push(stmt);
    }
    let start = b.goto(0);
    b.push(start);
    b.label(0);
    let read = b.read(p);
    let zero = b.c(0);
    let condition = b.bin(Binary::Eq, read, zero);
    b.branch(condition, Vec::new(), 1, 2);
    let loads = second == Second::Loads;
    b.tester(1, 1, p, loads, second);
    let flag = if second == Second::OtherVariable {
        q
    } else {
        p
    };
    b.tester(2, 2, flag, loads, second);
    for (block, var) in [(3, x), (4, y)] {
        b.label(block);
        let read = b.read(var);
        let stmt = b.f.add_stmt(Stmt::Return(Some(read)));
        b.push(stmt);
    }
    if second == Second::Clobbered {
        for (block, next) in [(5, 3), (6, 4)] {
            b.label(block);
            let unknown = Unknown::Call {
                address: 0x2000,
                register: RegisterId(1),
            };
            let clobbered = b.f.add_expr(Expr::Undefined(32, unknown, None));
            let stmt = b.assign(y, clobbered);
            b.push(stmt);
            let jump = b.goto(next);
            b.push(jump);
        }
    }
    b.f.body = b.body;
    // As lowering makes them: a block's statements (not those in its
    // terminator's arms) stand for it, L1 block `i + 1` for block `i`.
    let mut block = 0;
    for &id in &b.f.body.clone() {
        let stmt = &b.f.stmts[id.0 as usize];
        if let Stmt::Label(label) = stmt {
            block = label.0 + 1;
        } else if !matches!(stmt, Stmt::Goto(_)) {
            b.f.provenance
                .set_stmt(id, &[Origin::Block(BlockId(block))]);
        }
    }
    b.f
}

#[test]
fn two_blocks_testing_one_flag_through_their_temporaries_are_duplicates() {
    let found = duplicated_tests(&body(Second::Same)).unwrap();
    let [duplicates] = &found[..] else {
        panic!("{found:?}");
    };
    // Nodes: 0 the start, 1 block 0, 2 and 3 blocks 1 and 2, to 4 and 5.
    assert_eq!(duplicates.nodes, [2, 3]);
    assert_eq!(duplicates.negated, [false, false]);
    assert_eq!(duplicates.targets, [4, 5]);
    assert_eq!(duplicates.blocks, [Some(BlockId(2)), Some(BlockId(3))]);
    assert!(duplicates.prefixes.iter().all(|prefix| prefix.len() == 2));
    assert!(duplicates.checkable);
}

#[test]
fn a_complement_with_its_targets_exchanged_is_a_duplicate() {
    let found = duplicated_tests(&body(Second::Complement)).unwrap();
    let [duplicates] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!(duplicates.nodes, [2, 3]);
    assert_eq!(duplicates.negated, [false, true]);
}

#[test]
fn different_copies_another_variable_or_a_load_make_no_duplicates() {
    for second in [Second::OtherCopy, Second::OtherVariable, Second::Loads] {
        let found = duplicated_tests(&body(second)).unwrap();
        assert!(found.is_empty(), "{found:?}");
    }
}

/// The second block's two ways each pass a block of their own setting `y`
/// to what a call left: the same copy, which the test does not read,
/// lifted ahead of it; both then go where the first block's ways go.
#[test]
fn copies_both_ways_of_a_test_begin_with_are_lifted_ahead_of_it() {
    let found = duplicated_tests(&body(Second::Clobbered)).unwrap();
    let [duplicates] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!(duplicates.nodes, [2, 3]);
    assert_eq!(duplicates.targets, [4, 5]);
    assert_eq!(duplicates.lifted[0], Vec::<StmtId>::new());
    assert_eq!(duplicates.lifted[1].len(), 1);
    assert!(duplicates.checkable);
}
