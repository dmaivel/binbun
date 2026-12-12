//! The folds' tests: regions found on printed text (nested blocks,
//! `else if` chains, `switch` arms, braces in strings and comments, the
//! preamble and definitions, Allman's braces), keys that find the same
//! blocks in another layout, rows and lines, and which folds a target
//! opens.

use std::collections::BTreeMap;
use std::ops::Range;

use binbun::cfg::FunctionId;
use binbun_ast::ir::{Function as Ast, Node, Origin, StmtId};
use binbun_ast::types::{TypeId, Types};
use binbun_print::document::TokenKind;
use binbun_semantics::core::Id as _;
use binbun_session::Assumptions;
use binbun_ssa::ir::Function as L1;

use super::{FoldKey, Folds, Region, Shown};
use crate::cdoc::{CDocument, CSpan};

/// The control keywords the printer marks.
const CONTROL: &[&str] = &[
    "if", "else", "for", "while", "do", "switch", "case", "default", "return", "break",
];

/// A document of `lines` (each its text and the instructions it is made
/// from) as the printer leaves one: words, strings and comments are
/// tokens, the braces text; a line made from instructions is a
/// statement (its first token's node), and `struct name {` at a line's
/// start opens a struct's definition.
fn doc(lines: &[(&str, &[u64])]) -> CDocument {
    let text = lines.iter().map(|(t, _)| *t).collect::<Vec<_>>().join("\n");
    let mut spans: Vec<CSpan> = Vec::new();
    let mut l2 = Ast::new(0, Types::new(64));
    let mut in_comment = false;
    let mut start = 0;
    for (k, (line, addresses)) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let first = spans.len();
        let mut at = 0;
        let mut push = |range: Range<usize>, kind| {
            spans.push(CSpan {
                range: start + range.start..start + range.end,
                kind,
                node: None,
                automatic: false,
                cast: false,
            });
        };
        while at < bytes.len() {
            let from = at;
            let b = bytes[at];
            if in_comment || line[at..].starts_with("/*") {
                at = line[at + 1..]
                    .find("*/")
                    .map_or(bytes.len(), |end| at + 1 + end + 2);
                in_comment = !line[from..at].ends_with("*/");
                push(from..at, TokenKind::Comment);
            } else if line[at..].starts_with("//") {
                at = bytes.len();
                push(from..at, TokenKind::Comment);
            } else if b == b'"' || b == b'\'' {
                at += 1;
                while at < bytes.len() && bytes[at] != b {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at = (at + 1).min(bytes.len());
                push(from..at, TokenKind::String);
            } else if b.is_ascii_alphanumeric() || b == b'_' || b == b'#' {
                at += 1;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let word = &line[from..at];
                let kind = if CONTROL.contains(&word) {
                    TokenKind::ControlKeyword
                } else if ["struct", "union", "#include"].contains(&word) {
                    TokenKind::Keyword
                } else if b.is_ascii_digit() {
                    TokenKind::Number
                } else {
                    TokenKind::Local
                };
                push(from..at, kind);
            } else if b.is_ascii_whitespace() || b == b'{' || b == b'}' {
                at += 1;
            } else {
                at += 1;
                push(from..at, TokenKind::Punctuation);
            }
        }
        if !addresses.is_empty()
            && let Some(span) = spans.get_mut(first)
        {
            let stmt = StmtId(u32::try_from(k).unwrap());
            span.node = Some(Node::Stmt(stmt));
            for &address in *addresses {
                l2.provenance
                    .add_stmt_origin(stmt, Origin::Instruction(address));
            }
        }
        if line.starts_with("struct ") && !line.trim_end().ends_with(';') {
            let of = Some(Node::Type(TypeId(u32::try_from(k).unwrap())));
            spans[first].node = of;
            spans[first + 1].kind = TokenKind::Type;
            spans[first + 1].node = of;
        }
        start += line.len() + 1;
    }
    CDocument::from_parts(
        FunctionId::from_raw(0),
        0x1000,
        Assumptions::NONE,
        text,
        spans,
        BTreeMap::new(),
        &l2,
        &L1::default(),
    )
}

/// The regions' headers and hidden lines, in order.
fn shapes(regions: &[Region]) -> Vec<(usize, Range<usize>)> {
    regions
        .iter()
        .map(|r| (r.header, r.hidden.clone()))
        .collect()
}

/// A function of nested blocks, an `else if` chain and a `switch`.
fn branches() -> CDocument {
    doc(&[
        ("int f(int a)", &[]),
        ("{", &[]),
        ("    if (a == 1) {", &[0x10]),
        ("        b = 1;", &[0x14]),
        ("        while (b) {", &[0x18]),
        ("            b--;", &[0x1c]),
        ("            c();", &[0x20]),
        ("        }", &[]),
        ("    } else if (a == 2) {", &[0x24]),
        ("        b = 2;", &[0x28]),
        ("    } else {", &[]),
        ("        b = 3;", &[0x2c]),
        ("    }", &[]),
        ("    switch (a) {", &[0x30]),
        ("    case 1:", &[]),
        ("    case 2:", &[]),
        ("        b = 4;", &[0x34]),
        ("        break;", &[0x38]),
        ("    default:", &[]),
        ("        if (b) {", &[0x3c]),
        ("            b = 5;", &[0x40]),
        ("        }", &[]),
        ("    }", &[]),
        ("    return b;", &[0x44]),
        ("}", &[]),
    ])
}

/// Blocks nest; an `else if` chain folds arm by arm (each to the line
/// closing it, which heads the next); a `switch` folds whole and by arms
/// (an arm with no lines of its own, none), the last arm to the brace
/// closing the `switch`; each block keyed by the first instruction from
/// its header on, which of that instruction's blocks it is.
#[test]
fn blocks_nest_else_if_chains_fold_arm_by_arm_and_switches_by_case() {
    let doc = branches();
    assert_eq!(
        shapes(&doc.regions),
        [
            (0, 1..24),
            (2, 3..8),
            (4, 5..7),
            (8, 9..10),
            (10, 11..12),
            (13, 14..22),
            (15, 16..18),
            (18, 19..22),
            (19, 20..21),
        ]
    );
    let keys: Vec<&FoldKey> = doc.regions.iter().map(|r| &r.key).collect();
    assert_eq!(
        keys,
        [
            &FoldKey::Block(0x10, 0),
            &FoldKey::Block(0x10, 1),
            &FoldKey::Block(0x18, 0),
            &FoldKey::Block(0x24, 0),
            &FoldKey::Block(0x2c, 0),
            &FoldKey::Block(0x30, 0),
            &FoldKey::Block(0x34, 0),
            &FoldKey::Block(0x3c, 0),
            &FoldKey::Block(0x3c, 1),
        ]
    );
    // Only the function's body is its body.
    let body: Vec<usize> = doc
        .regions
        .iter()
        .filter(|r| r.body)
        .map(|r| r.header)
        .collect();
    assert_eq!(body, [0]);
}

/// Braces in strings, characters and comments (one over two lines) open
/// nothing.
#[test]
fn braces_in_strings_characters_and_comments_are_no_blocks() {
    let doc = doc(&[
        ("int f(void)", &[]),
        ("{", &[]),
        ("    puts(\"{ not a block\");", &[0x10]),
        ("    c = '}';", &[0x14]),
        ("    /* { */ if (c) {", &[0x18]),
        ("        d = \"}\\\"{\"; // }", &[0x1c]),
        ("    }", &[]),
        ("    /* a comment {", &[]),
        ("       over } lines */", &[]),
        ("    return 0;", &[0x20]),
        ("}", &[]),
    ]);
    assert_eq!(shapes(&doc.regions), [(0, 1..10), (4, 5..6)]);
}

/// The preamble folds to its first line; a struct's definition is keyed
/// by its struct; braces on lines of their own (Allman's) fold under the
/// statement's line, the function's body under its signature.
#[test]
fn the_preamble_definitions_and_allman_braces_fold_under_their_statements() {
    let doc = doc(&[
        ("/* f @ 0x1000 */", &[]),
        ("#include <stdint.h>", &[]),
        ("", &[]),
        ("struct pair {", &[]),
        ("    int a;", &[]),
        ("    int b;", &[]),
        ("};", &[]),
        ("", &[]),
        ("int f(struct pair *p)", &[]),
        ("{", &[]),
        ("    if (p->a &&", &[0x10]),
        ("        p->b)", &[]),
        ("    {", &[]),
        ("        p->b = 1;", &[0x14]),
        ("    }", &[]),
        ("    return 0;", &[0x18]),
        ("}", &[]),
    ]);
    assert_eq!(
        shapes(&doc.regions),
        [(0, 1..8), (3, 4..6), (8, 9..16), (10, 11..14)]
    );
    let keys: Vec<&FoldKey> = doc.regions.iter().map(|r| &r.key).collect();
    assert_eq!(
        keys,
        [
            &FoldKey::Preamble,
            &FoldKey::Definition("struct pair".to_owned()),
            &FoldKey::Block(0x10, 0),
            &FoldKey::Block(0x10, 1),
        ]
    );
}

/// Folds made on one print fold the same blocks in a print of another
/// layout (Allman's braces, an `else` on its line, a blank line between
/// statements) with a variable renamed: every line moved.
#[test]
fn folds_find_their_blocks_again_in_another_layout_after_a_rename() {
    let attached = doc(&[
        ("int f(int a) {", &[]),
        ("    if (a) {", &[0x10]),
        ("        b = 1;", &[0x14]),
        ("    } else {", &[]),
        ("        b = 2;", &[0x18]),
        ("    }", &[]),
        ("    for (i = 0; i < a; i++) {", &[0x1c, 0x20, 0x24]),
        ("        g(i);", &[0x28]),
        ("    }", &[]),
        ("    return b;", &[0x2c]),
        ("}", &[]),
    ]);
    let allman = doc(&[
        ("int f(int a)", &[]),
        ("{", &[]),
        ("    if (a)", &[0x10]),
        ("    {", &[]),
        ("        count = 1;", &[0x14]),
        ("    }", &[]),
        ("    else", &[]),
        ("    {", &[]),
        ("        count = 2;", &[0x18]),
        ("    }", &[]),
        ("", &[]),
        ("    for (i = 0; i < a; i++)", &[0x1c, 0x20, 0x24]),
        ("    {", &[]),
        ("        g(i);", &[0x28]),
        ("    }", &[]),
        ("    return count;", &[0x2c]),
        ("}", &[]),
    ]);
    let mut folds = Folds::default();
    // The `else` and the loop, folded from inside them.
    assert_eq!(folds.fold_at(&attached.regions, 4), Some(3));
    assert_eq!(folds.fold_at(&attached.regions, 7), Some(6));
    let before = Shown::new(&attached.regions, &folds, attached.lines.len());
    assert_eq!(
        (before.folded(3), before.folded(6)),
        (Some(4..5), Some(7..8))
    );
    let after = Shown::new(&allman.regions, &folds, allman.lines.len());
    assert_eq!(after.folded(6), Some(7..9));
    assert_eq!(after.folded(11), Some(12..14));
    assert_eq!(after.folded(2), None);
    assert!(!after.hides(4) && after.hides(8) && after.hides(13));
    assert_eq!(after.rows(), allman.lines.len() - 4);
}

/// Rows skip the folded lines (the numbers never change); a hidden line
/// is on its outermost fold's header's row, and its marks go there.
#[test]
fn rows_skip_folded_lines_and_hidden_marks_go_to_the_header() {
    let doc = branches();
    let key = |header: usize| {
        doc.regions
            .iter()
            .find(|r| r.header == header)
            .unwrap()
            .key
            .clone()
    };
    // The loop, the `switch` and an arm inside it.
    let folds = Folds::new([key(4), key(13), key(18)]);
    let shown = Shown::new(&doc.regions, &folds, doc.lines.len());
    assert_eq!(shown.rows(), 25 - 2 - 8);
    let rows: Vec<usize> = [4, 5, 7, 13, 20, 22, 23].map(|n| shown.row(n)).to_vec();
    assert_eq!(rows, [4, 4, 5, 11, 11, 12, 13]);
    let lines: Vec<Option<usize>> = [4, 5, 11, 12, 14, 15].map(|r| shown.line(r)).to_vec();
    assert_eq!(
        lines,
        [Some(4), Some(7), Some(13), Some(22), Some(24), None]
    );
    for n in (0..doc.lines.len()).filter(|&n| !shown.hides(n)) {
        assert_eq!(shown.line(shown.row(n)), Some(n), "line {n}");
    }
    assert_eq!(shown.from(12).collect::<Vec<_>>(), [12, 13, 22, 23, 24]);
    assert_eq!(
        (shown.folded(4), shown.folded(13), shown.folded(18)),
        (Some(5..7), Some(14..22), None)
    );
    assert_eq!(
        (shown.shown(6), shown.shown(19), shown.shown(23)),
        (4, 13, 23)
    );
    let marks: BTreeMap<usize, String> = [(3, "a"), (5, "b"), (6, "c"), (20, "d"), (23, "e")]
        .map(|(n, m)| (n, m.to_owned()))
        .into();
    let moved = shown.onto(marks, |into, more| into.push_str(&more));
    assert_eq!(
        moved,
        [(3, "a"), (4, "bc"), (13, "d"), (23, "e")]
            .map(|(n, m)| (n, m.to_owned()))
            .into()
    );
    // Nothing folded: every line a row.
    let all = Shown::new(&doc.regions, &Folds::default(), doc.lines.len());
    assert_eq!((all.rows(), all.row(20), all.line(20)), (25, 20, Some(20)));
}

/// A target opens only the folds hiding it; Fold at a line folds the
/// innermost open region around it, then the next; Fold All leaves the
/// function's body open.
#[test]
fn a_target_opens_only_the_folds_hiding_it() {
    let doc = branches();
    let regions = &doc.regions;
    let mut folds = Folds::default();
    assert_eq!(folds.fold_at(regions, 5), Some(4));
    assert_eq!(folds.fold_at(regions, 5), Some(2));
    assert_eq!(folds.fold_at(regions, 11), Some(10));
    // Into the `if` but not its loop: the loop stays folded.
    assert!(folds.open_to(regions, 3));
    let shown = Shown::new(regions, &folds, doc.lines.len());
    assert!(!shown.hides(3) && shown.hides(5) && shown.hides(11));
    // Into the loop: it opens, the `else` stays folded.
    assert!(folds.open_to(regions, 6));
    assert!(!folds.open_to(regions, 6));
    let shown = Shown::new(regions, &folds, doc.lines.len());
    assert!(!shown.hides(6) && shown.hides(11));
    // A header is shown: nothing to open.
    assert!(!folds.open_to(regions, 10));
    // The chevron on a folded header opens it, on an open one folds it.
    folds.toggle_at(regions, 10);
    assert!(folds.is_empty());
    folds.toggle_at(regions, 13);
    assert!(Shown::new(regions, &folds, doc.lines.len()).hides(20));
    assert!(folds.fold_all(regions));
    let shown = Shown::new(regions, &folds, doc.lines.len());
    let lines: Vec<usize> = shown.from(0).collect();
    assert_eq!(lines, [0, 1, 2, 8, 10, 12, 13, 22, 23, 24]);
    assert!(folds.open_all(regions));
    assert!(folds.is_empty());
}

/// A key reads back from its text; the unified listing's folds (written
/// to the same list on a listing's tab) and anything else do not.
#[test]
fn keys_read_back_from_their_text() {
    for key in [
        FoldKey::Preamble,
        FoldKey::Definition("struct pair".to_owned()),
        FoldKey::Declaration("enum color {".to_owned()),
        FoldKey::Block(0x40_1020, 0),
        FoldKey::Block(0x40_1020, 2),
    ] {
        assert_eq!(FoldKey::read(&key.text()), Some(key));
    }
    assert_eq!(FoldKey::Block(0x40_1020, 0).text(), "block:0x401020");
    for odd in [
        "b:0x401020",
        "f:0x401000",
        "block:401020",
        "block:0x40:x",
        "",
    ] {
        assert_eq!(FoldKey::read(odd), None, "{odd}");
    }
}
