#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly"
)]

//! What a local pointer points to, and whether an address is a pointer or
//! an integer, chosen on the conversion plan: of the types its uses ask
//! for, a byte, `void` and the integers, the one that needs fewest casts;
//! a declared pointer keeps its type, one to more than a byte does not
//! come to count in bytes, and one loaded through stays a pointer.

mod common;

use binbun_ast::ir::{ExprId, VarKind};
use binbun_ast::types::{Evidence, Type};
use binbun_print::style::Style;
use binbun_semantics::ir::Binary;
use common::{Builder, print};

/// `int32_t` loads at `offsets` from local `v`, a copy of the parameter,
/// summed.
fn loads(evidence: Evidence, offsets: &[u64]) -> (String, usize) {
    let mut b = Builder::new(0x1000, "words");
    let void = b.ty(Type::Pointer(None));
    let int32 = b.int(32);
    b.f.returns = Some(int32);
    let parameter = b.var(VarKind::Parameter, void, Some("p"));
    b.f.parameters.push(parameter);
    let local = b.var(VarKind::Local, void, Some("v"));
    b.f.variables[local.0 as usize].evidence = evidence;
    let read = b.read(parameter);
    let set = b.assign(local, read);
    let mut total: Option<ExprId> = None;
    for &offset in offsets {
        let base = b.read(local);
        let value = b.load_at(base, offset, int32);
        total = Some(match total {
            Some(sum) => b.bin(Binary::Add, sum, value),
            None => value,
        });
    }
    let ret = b.ret(total.unwrap());
    let function = b.done(vec![set, ret]);
    let (c, counts) = print(&function, &Style::kr());
    (c, counts.casts)
}

#[test]
fn a_void_pointer_loaded_as_words_points_to_words() {
    let (c, casts) = loads(Evidence::Deduced, &[0, 4, 8]);
    // The no-assumption C's words are of alignment 1 (`binbun_i32_u`).
    assert!(c.contains("binbun_i32_u *v;"), "{c}");
    assert!(c.contains("return *v + v[1] + v[2];"), "{c}");
    assert_eq!(casts, 0, "{c}");
}

#[test]
fn an_offset_not_of_whole_words_stays_in_bytes() {
    // Words at 4 and 8, one at 6: `v[1] + v[2]` and the third through a
    // byte pointer, rather than three casts of a `void *`.
    let (c, casts) = loads(Evidence::Deduced, &[4, 8, 6]);
    assert!(
        c.contains("return v[1] + v[2] + *(binbun_i32_u *)((uint8_t *)v + 6);"),
        "{c}"
    );
    assert_eq!(casts, 2, "{c}");
}

#[test]
fn a_declared_pointer_keeps_its_type() {
    let (c, casts) = loads(Evidence::Declared, &[0, 4, 8]);
    assert!(c.contains("void *v"), "{c}");
    assert_eq!(casts, 3, "{c}");
}

/// Local `v` of type `ty`, a copy of the `void *` parameter, masked as an
/// integer `masks` times and, if `loaded`, loaded through once.
fn masked(ty: Type, masks: u64, loaded: bool) -> String {
    let mut b = Builder::new(0x1000, "masked");
    let void = b.ty(Type::Pointer(None));
    let int64 = b.int(64);
    let ty = b.ty(ty);
    b.f.returns = Some(int64);
    let parameter = b.var(VarKind::Parameter, void, Some("p"));
    b.f.parameters.push(parameter);
    let local = b.var(VarKind::Local, ty, Some("v"));
    b.f.variables[local.0 as usize].evidence = Evidence::Deduced;
    let read = b.read(parameter);
    let set = b.assign(local, read);
    let base = b.read(local);
    let mut total = if loaded {
        b.load_at(base, 8, int64)
    } else {
        base
    };
    for mask in 1..=masks {
        let read = b.read(local);
        let mask = b.c(64, mask * 16 - 1);
        let part = b.bin(Binary::And, read, mask);
        total = b.bin(Binary::Xor, total, part);
    }
    let ret = b.ret(total);
    let function = b.done(vec![set, ret]);
    print(&function, &Style::kr()).0
}

#[test]
fn a_pointer_only_computed_with_is_an_integer() {
    let c = masked(Type::Pointer(None), 3, false);
    assert!(c.contains("int64_t v"), "{c}");
}

#[test]
fn a_pointer_loaded_through_stays_a_pointer() {
    let c = masked(Type::Pointer(None), 3, true);
    assert!(!c.contains("int64_t v"), "{c}");
}

#[test]
fn an_integer_loaded_through_is_a_pointer() {
    let c = masked(Type::UInt(64), 0, true);
    assert!(c.contains(" *v"), "{c}");
    assert!(c.contains("return v[1]"), "{c}");
}
