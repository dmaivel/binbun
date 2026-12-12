//! The hints' tests: calls and their arguments found on the tokens, the
//! rules leaving hints out, columns drawn and back, callees' names from
//! L2.

use std::collections::BTreeMap;

use binbun::cfg::FunctionId;
use binbun_ast::ir::{Call, Callee, Expr, ExprId, Function as Ast, Node, Stmt, VarId};
use binbun_ast::types::{Signature, Type, Types};
use binbun_decompile::prototype::{Prototype, Prototypes};
use binbun_print::document::TokenKind;
use binbun_semantics::core::Id as _;
use binbun_session::Assumptions;
use binbun_ssa::ir::Function as L1;

use super::{Inlay, Parameters, calls, drawn, drawn_end, drawn_ranges, text_column};
use crate::cdoc::{CDocument, CSpan, Field};

/// The types the lexer knows: one in parentheses (pointers to it too) is
/// a cast.
const TYPES: &[&str] = &["int64_t", "size_t", "char", "void"];

/// `text` as the printer's tokens: a name before `(` that `callees` has
/// is a callee, printed from call expression `k` (its index there); one
/// after `.` or `->` a member; one of [`TYPES`] a type, in parentheses
/// with its `*`s a cast; any other a local, each name its own variable.
fn lex(text: &str, callees: &[&str]) -> Vec<CSpan> {
    let bytes = text.as_bytes();
    let mut spans: Vec<CSpan> = Vec::new();
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let start = at;
        let kind = if b.is_ascii_whitespace() {
            at += 1;
            continue;
        } else if b == b'"' {
            at += 1;
            while let Some(&c) = bytes.get(at) {
                at += if c == b'\\' { 2 } else { 1 };
                if c == b'"' {
                    break;
                }
            }
            TokenKind::String
        } else if b.is_ascii_alphanumeric() || b == b'_' {
            while bytes
                .get(at)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                at += 1;
            }
            if b.is_ascii_digit() {
                TokenKind::Number
            } else {
                TokenKind::Local
            }
        } else if text[at..].starts_with("->") {
            at += 2;
            TokenKind::Operator
        } else {
            at += 1;
            if b"(),;[]{}".contains(&b) {
                TokenKind::Punctuation
            } else {
                TokenKind::Operator
            }
        };
        spans.push(CSpan {
            range: start..at,
            kind,
            node: None,
            automatic: false,
            cast: false,
        });
    }
    let word = |s: &CSpan| &text[s.range.clone()];
    let mut names: Vec<&str> = Vec::new();
    for i in 0..spans.len() {
        if spans[i].kind != TokenKind::Local {
            continue;
        }
        let name = word(&spans[i]);
        let after = |t: &str| i > 0 && word(&spans[i - 1]) == t;
        let called = callees.iter().position(|c| *c == name);
        spans[i].kind = if after(".") || after("->") {
            TokenKind::Field
        } else if TYPES.contains(&name) {
            TokenKind::BuiltinType
        } else if spans.get(i + 1).is_some_and(|s| word(s) == "(") && called.is_some() {
            TokenKind::Function
        } else {
            TokenKind::Local
        };
        let number = |k: usize| u32::try_from(k).unwrap();
        if spans[i].kind == TokenKind::Function {
            spans[i].node = called.map(|k| Node::Expr(ExprId(number(k))));
        } else if spans[i].kind == TokenKind::Local {
            let k = names.iter().position(|n| *n == name).unwrap_or_else(|| {
                names.push(name);
                names.len() - 1
            });
            spans[i].node = Some(Node::Var(VarId(number(k))));
        }
    }
    for i in 0..spans.len() {
        if word(&spans[i]) != "(" {
            continue;
        }
        let mut j = i + 1;
        while spans
            .get(j)
            .is_some_and(|s| s.kind == TokenKind::BuiltinType || word(s) == "*")
        {
            j += 1;
        }
        if j > i + 1 && spans.get(j).is_some_and(|s| word(s) == ")") {
            for span in &mut spans[i..=j] {
                span.cast = true;
            }
            spans[i].kind = TokenKind::Operator;
            spans[j].kind = TokenKind::Operator;
        }
    }
    spans
}

/// The document of `text`, its hints found with `callees`' parameters
/// (none: a callee not known) for the calls of their names.
fn document(text: &str, callees: &[(&str, &[Option<&str>])]) -> CDocument {
    let names: Vec<&str> = callees.iter().map(|(name, _)| *name).collect();
    let mut doc = CDocument::from_parts(
        FunctionId::from_raw(0),
        0,
        Assumptions::ALL,
        text.to_owned(),
        lex(text, &names),
        BTreeMap::new(),
        &Ast::new(0, Types::new(64)),
        &L1::default(),
    );
    doc.hints = calls(&doc, &mut |node| {
        let Node::Expr(ExprId(k)) = node else {
            return None;
        };
        let (_, parameters) = callees.get(k as usize)?;
        let parameters: Vec<Option<String>> = parameters
            .iter()
            .map(|name| name.map(str::to_owned))
            .collect();
        (!parameters.is_empty()).then_some(parameters)
    });
    doc
}

/// `document`'s text with each hint written before its argument.
fn hinted(document: &CDocument) -> String {
    let mut out = document.text.clone();
    for hint in document.hints.iter().rev() {
        out.insert_str(hint.at, &format!("{}: ", hint.label));
    }
    out
}

#[test]
fn a_known_callee_names_its_arguments() {
    let doc = document(
        "memcpy(p, q, 16);",
        &[("memcpy", &[Some("dest"), Some("src"), Some("n")])],
    );
    assert_eq!(hinted(&doc), "memcpy(dest: p, src: q, 16);");
}

#[test]
fn arguments_part_at_their_own_commas_only() {
    let doc = document(
        "f(g(a, b), (int64_t *)h(\"x, (y\", c[i]), d);",
        &[
            ("f", &[Some("xs"), Some("ys"), Some("zs")]),
            ("g", &[Some("first"), Some("second")]),
            ("h", &[Some("str"), Some("tail")]),
        ],
    );
    assert_eq!(
        hinted(&doc),
        "f(xs: g(first: a, second: b), ys: (int64_t *)h(str: \"x, (y\", tail: c[i]), zs: d);"
    );
}

#[test]
fn a_call_broken_over_lines_hints_each_line() {
    let doc = document(
        "f(\n    alpha,\n    beta);",
        &[("f", &[Some("xs"), Some("ys")])],
    );
    assert_eq!(hinted(&doc), "f(\n    xs: alpha,\n    ys: beta);");
    assert_eq!(doc.inlays(0, None), []);
    for (n, label) in [(1, "xs"), (2, "ys")] {
        let inlays = doc.inlays(n, None);
        assert_eq!(
            inlays,
            [Inlay {
                byte: 4,
                column: 4,
                label
            }]
        );
    }
}

#[test]
fn hints_are_left_out_where_they_say_nothing() {
    let doc = document(
        "f(x, size, &size, p->size, s.size, (size_t)size, size_2, *count, size + 1, y, w, z); \
         g(x);",
        &[
            (
                "f",
                &[
                    Some("a1"),
                    Some("__size"),
                    Some("size"),
                    Some("size"),
                    Some("size"),
                    Some("size"),
                    Some("size"),
                    Some("Count"),
                    Some("size"),
                    None,
                    Some("arg2"),
                    Some("s"),
                ],
            ),
            ("g", &[]),
        ],
    );
    assert_eq!(
        hinted(&doc),
        "f(x, size, &size, p->size, s.size, (size_t)size, size_2, *count, size: size + 1, y, w, \
         z); g(x);"
    );
}

#[test]
fn declared_underscores_are_dropped() {
    let doc = document("write(1, p);", &[("write", &[Some("__fd"), Some("__buf")])]);
    assert_eq!(hinted(&doc), "write(fd: 1, buf: p);");
}

#[test]
fn a_function_named_for_its_one_parameter_needs_no_hint() {
    let doc = document(
        "set_size(n); setSize(n); puts(x); resize(n); set_pair(n, m);",
        &[
            ("set_size", &[Some("size")]),
            ("setSize", &[Some("size")]),
            ("puts", &[Some("str")]),
            ("resize", &[Some("size")]),
            ("set_pair", &[Some("pair"), Some("second")]),
        ],
    );
    assert_eq!(
        hinted(&doc),
        "set_size(n); setSize(n); puts(str: x); resize(size: n); set_pair(pair: n, second: m);"
    );
}

#[test]
fn columns_map_to_the_columns_drawn_and_back() {
    // `ab|cd|e`: `xy: ` before column 2, `c: ` before column 4.
    let inlays = [
        Inlay {
            byte: 2,
            column: 2,
            label: "xy",
        },
        Inlay {
            byte: 4,
            column: 4,
            label: "c",
        },
    ];
    let starts: Vec<usize> = (0..=5).map(|c| drawn(&inlays, c)).collect();
    assert_eq!(starts, [0, 1, 6, 7, 11, 12]);
    let ends: Vec<usize> = (0..=5).map(|c| drawn_end(&inlays, c)).collect();
    assert_eq!(ends, [0, 1, 2, 7, 8, 12]);
    let back: Vec<(usize, bool)> = (0..=12).map(|d| text_column(&inlays, d)).collect();
    let hint = |c| (c, true);
    let text = |c| (c, false);
    assert_eq!(
        back,
        [
            text(0),
            text(1),
            hint(2),
            hint(2),
            hint(2),
            hint(2),
            text(2),
            text(3),
            hint(4),
            hint(4),
            hint(4),
            text(4),
            text(5),
        ]
    );
    for c in 0..10 {
        assert_eq!(text_column(&inlays, drawn(&inlays, c)), text(c));
    }
    // A wash over characters leaves the hints between them out, those
    // at its ends too.
    let washed = |from, to| -> Vec<(usize, usize)> {
        drawn_ranges(&inlays, from, to)
            .into_iter()
            .map(|r| (r.start, r.end))
            .collect()
    };
    assert_eq!(washed(0, 6), [(0, 2), (6, 8), (11, 13)]);
    assert_eq!(washed(2, 4), [(6, 8)]);
    assert_eq!(washed(3, 3), []);
}

#[test]
fn a_field_typed_moves_the_hints_after_it() {
    let doc = document("f(v, w);", &[("f", &[Some("xs"), Some("ys")])]);
    let columns =
        |inlays: Vec<Inlay<'_>>| -> Vec<usize> { inlays.iter().map(|i| i.column).collect() };
    assert_eq!(columns(doc.inlays(0, None)), [2, 5]);
    let mut field = Field::open(&doc, 2).expect("v is a variable");
    field.text = "longer".to_owned();
    let shown = doc.shown_line(0, Some(&field));
    assert_eq!(shown.text, "f(longer, w);");
    assert_eq!(columns(doc.inlays(0, Some(&shown))), [2, 10]);
}

/// Declarations naming parameters: `write(__fd, __buf)` at 0x2000, a
/// variadic `printf(__format, …)` through the slot at 0x3000 (two names,
/// one parameter), `nothing(…)` at 0x4000 naming none.
struct Declared;

impl Prototypes for Declared {
    fn of(&self, _: u64, _: &mut Types) -> Option<Prototype> {
        None
    }

    fn parameter_names(&self, address: u64) -> Vec<Option<String>> {
        match address {
            0x2000 => vec![Some("__fd".to_owned()), Some("__buf".to_owned())],
            0x4000 => vec![None, None],
            _ => Vec::new(),
        }
    }

    fn parameter_names_through(&self, slot: u64) -> Vec<Option<String>> {
        match slot {
            0x3000 => vec![Some("__format".to_owned()), Some("extra".to_owned())],
            _ => Vec::new(),
        }
    }
}

#[test]
fn a_callee_s_names_come_from_its_l2_call() {
    let mut types = Types::new(64);
    let int = types.intern(Type::Int(32));
    let two = types.intern(Type::Code(Signature {
        parameters: vec![int, int],
        returns: None,
        variadic: false,
    }));
    let printf = types.intern(Type::Code(Signature {
        parameters: vec![int],
        returns: Some(int),
        variadic: true,
    }));
    let mut l2 = Ast::new(0x1000, types);
    let argument = ExprId(0);
    let call = |callee, signature| Call {
        callee,
        arguments: vec![argument, argument],
        signature,
        variadic: Vec::new(),
    };
    let write = l2.add_stmt(Stmt::Call {
        results: Vec::new(),
        call: call(Callee::Address(0x2000), two),
    });
    let through = l2.add_call(call(Callee::Import(0x3000), printf));
    let through = l2.add_expr(Expr::Call(through));
    let pointer = l2.add_call(call(Callee::Expr(argument), two));
    let pointer = l2.add_expr(Expr::Call(pointer));
    let nothing = l2.add_stmt(Stmt::Call {
        results: Vec::new(),
        call: call(Callee::Address(0x4000), two),
    });
    let unknown = l2.add_stmt(Stmt::Call {
        results: Vec::new(),
        call: call(Callee::Address(0x5000), two),
    });
    let other = l2.add_stmt(Stmt::Unreachable);
    let mut parameters = Parameters::new(&l2, &Declared);
    let named = |names: &[&str]| Some(names.iter().map(|n| Some((*n).to_owned())).collect());
    assert_eq!(parameters.of(Node::Stmt(write)), named(&["__fd", "__buf"]));
    assert_eq!(parameters.of(Node::Expr(through)), named(&["__format"]));
    for node in [
        Node::Expr(pointer),
        Node::Stmt(nothing),
        Node::Stmt(unknown),
        Node::Stmt(other),
        Node::Var(VarId(0)),
    ] {
        assert_eq!(parameters.of(node), None, "{node:?}");
    }
}
