//! The names the user's edits give the variables of a function's L2 in
//! one set of assumptions ([`ranked`]). A variable has candidates, in rank:
//!
//! 1. its own rename: an edit of its identity ([`Variable`]);
//! 2. if it is one frame slot, the slot's only variable here: the rename
//!    of a variable that is that slot, made under other assumptions;
//! 3. that slot's own name (the listing's);
//! 4. the member at that slot of the frame struct the user typed the
//!    frame as (the exact C's `struct main_frame`);
//! 5. the renames, made under other assumptions, of variables made from a
//!    value, an instruction or a register this one is made from too.
//!
//! It prints its own rename, else the name of the best rank whose
//! candidates agree (a rank naming it several ways names it nothing; the
//! next rank does); below these come the decompilation's own names (debug
//! information, a prototype's, a callee's parameter) and its default. The
//! candidates it does not print are its other names, best first, for a
//! front end to offer. A rename reaching no variable under the assumptions by any
//! rank does not resolve there.
//!
//! An edit made of these assumptions' variables (one of the same origins is
//! here, whatever its place among them) names its own variable or none:
//! it never reaches another by its slot or by what it shares. A slot that
//! holds several variables here (reuses) is named by none of the slot's
//! ranks: which of them a name means is not known.
//!
//! Only the variables the C prints take part: the decompiler keeps
//! variables it no longer uses (a value promoted into its slot keeps its
//! own), and a rename landing on one of those, unseen, would keep it from
//! the printed one. A rename of a variable kept but not printed reaches
//! nothing and is not reported unresolved either.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use binbun_ast::ir::{Function as Ast, VarId, VarKind};
use binbun_semantics::Declarations;

use crate::edits::{self, Edit, Edits, Unresolved, Variable};
use crate::types::FrameStruct;

/// The ranks below a variable's own rename (2 to 5 above).
const RANKS: usize = 4;

/// A variable's candidates, by rank below its own rename.
type Candidates = [Vec<String>; RANKS];

/// What the user's edits name a function's variables under one set of assumptions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ranked {
    /// Each variable's own rename.
    pub own: BTreeMap<VarId, String>,
    /// The name of the best rank below its own whose candidates agree,
    /// for each variable that has one: what it prints without its own.
    pub taken: BTreeMap<VarId, String>,
    /// Each variable's other names: the candidates it does not print,
    /// best first.
    pub others: BTreeMap<VarId, Vec<String>>,
    /// The renames that reach no variable.
    pub unresolved: Vec<Unresolved>,
}

/// Whether variables made from `origin` under two sets of assumptions hold the same: a
/// value, an instruction or a register (a slot is ranked apart; a block
/// or a proof says nothing of what is held).
fn shared(origin: &str) -> bool {
    ["value ", "instruction ", "register "]
        .iter()
        .any(|kind| origin.starts_with(kind))
}

/// Every variable of `l2`: those its C prints, short of printing it.
pub(crate) fn every(l2: &Ast) -> BTreeSet<VarId> {
    (0..l2.variables.len())
        .filter_map(|at| Some(VarId(u32::try_from(at).ok()?)))
        .collect()
}

/// The names `edits` give the variables of `l2` (registers named by
/// `declarations`) its C prints (`printed`), the frame structs of its
/// function `frames`.
pub(crate) fn ranked(
    l2: &Ast,
    edits: &Edits,
    declarations: &Declarations,
    frames: &[FrameStruct],
    printed: &BTreeSet<VarId>,
) -> Ranked {
    let entry = l2.address;
    let identities = edits::identities(l2, declarations);
    let vars = || {
        identities
            .iter()
            .enumerate()
            .filter_map(|(at, identity)| Some((VarId(u32::try_from(at).ok()?), identity.as_ref()?)))
    };
    // Named by the ranks below their own: a parameter or a local, a slot
    // of the frame, never the frame struct itself, a global (named by its
    // address) or a register's value on entry.
    let rankable = |var: VarId| {
        !l2.frames.contains(&var)
            && matches!(
                l2.var(var).map(|v| v.kind),
                Some(VarKind::Parameter | VarKind::Local | VarKind::Frame(_))
            )
    };
    let by_identity: HashMap<&Variable, VarId> = vars().map(|(var, id)| (id, var)).collect();
    let shown = || vars().filter(|(var, _)| printed.contains(var));
    let here: HashSet<&[String]> = shown().map(|(_, id)| id.origins.as_slice()).collect();
    let mut by_slot: HashMap<i64, Vec<VarId>> = HashMap::new();
    let mut by_origin: HashMap<&str, Vec<VarId>> = HashMap::new();
    for (var, identity) in shown().filter(|&(var, _)| rankable(var)) {
        if let Some(slot) = identity.slot() {
            by_slot.entry(slot).or_default().push(var);
        }
        for origin in identity.origins.iter().filter(|o| shared(o)) {
            by_origin.entry(origin).or_default().push(var);
        }
    }
    // A slot of several variables here (reuses) is named by none of the
    // slot's ranks.
    by_slot.retain(|_, vars| vars.len() == 1);
    let typed_frames: BTreeSet<&Variable> = frames.iter().map(|frame| &frame.variable).collect();
    let mut ranked = Ranked::default();
    let mut candidates: BTreeMap<VarId, Candidates> = BTreeMap::new();
    let mut offer = |var: VarId, rank: usize, name: &str| {
        if let Some(names) = candidates.entry(var).or_default().get_mut(rank) {
            names.push(name.to_owned());
        }
    };
    for (variable, name) in edits.variables_of(entry) {
        let kept = by_identity.get(variable);
        if let Some(&var) = kept.filter(|var| printed.contains(var)) {
            ranked.own.insert(var, name.to_owned());
            continue;
        }
        let mut reached = BTreeSet::new();
        // An edit of these assumptions' variables names its own or none; a frame
        // struct's own rename names the frame, not the slot it starts at
        // (its first member's).
        let elsewhere = !here.contains(variable.origins.as_slice());
        let slot = variable
            .slot()
            .filter(|_| elsewhere && !typed_frames.contains(variable));
        for &var in slot
            .and_then(|slot| by_slot.get(&slot))
            .into_iter()
            .flatten()
        {
            offer(var, 0, name);
            reached.insert(var);
        }
        for origin in variable.origins.iter().filter(|o| elsewhere && shared(o)) {
            for &var in by_origin.get(origin.as_str()).into_iter().flatten() {
                if reached.insert(var) {
                    offer(var, 3, name);
                }
            }
        }
        if reached.is_empty() && kept.is_none() {
            ranked.unresolved.push(Unresolved {
                edit: Edit::Variable {
                    variable: variable.clone(),
                    name: name.to_owned(),
                },
                why: format!(
                    "no variable of the function at {:#x} is made from {}",
                    variable.function,
                    variable.origins.join(", ")
                ),
            });
        }
    }
    for (&slot, vars) in &by_slot {
        let own = edits.slot(entry, slot);
        let members = frames.iter().filter_map(|frame| {
            let at = u64::try_from(slot.checked_sub(frame.base)?).ok()?;
            frame.members.get(&at)
        });
        for &var in vars {
            if let Some(name) = own {
                offer(var, 1, name);
            }
            for name in members.clone() {
                offer(var, 2, name);
            }
        }
    }
    choose(&mut ranked, candidates);
    ranked
}

/// Each variable's name of `candidates` without its own rename (the best
/// rank whose candidates agree) and its other names, into `ranked`.
fn choose(ranked: &mut Ranked, candidates: BTreeMap<VarId, Candidates>) {
    for (var, ranks) in candidates {
        let agreed = ranks.iter().find_map(|names| {
            let distinct: BTreeSet<&String> = names.iter().collect();
            (distinct.len() == 1)
                .then(|| names.first().cloned())
                .flatten()
        });
        let shown = ranked.own.get(&var).or(agreed.as_ref()).cloned();
        if !ranked.own.contains_key(&var)
            && let Some(name) = agreed
        {
            ranked.taken.insert(var, name);
        }
        let mut others: Vec<String> = Vec::new();
        for name in ranks.iter().flatten() {
            if shown.as_ref() != Some(name) && !others.contains(name) {
                others.push(name.clone());
            }
        }
        if !others.is_empty() {
            ranked.others.insert(var, others);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use binbun_ast::ir::{Function as Ast, Origin, VarId, VarKind, Variable as AstVariable};
    use binbun_ast::types::{Evidence, Type, Types};
    use binbun_semantics::{Declarations, RegisterInfo};
    use binbun_ssa::ir::Value;

    use super::Ranked;
    use crate::edits::{Edits, Variable};
    use crate::types::FrameStruct;

    const DECLARATIONS: Declarations = Declarations {
        registers: &[RegisterInfo {
            name: "rdi",
            width: 64,
        }],
        intrinsics: &[],
        sites: &[],
    };

    const ENTRY: u64 = 0x3449;

    /// A function of locals made from `origins` each.
    fn function(locals: &[Vec<Origin>]) -> Ast {
        let mut function = Ast::new(ENTRY, Types::new(64));
        let ty = function.types.intern(Type::Int(64));
        for origins in locals {
            function.add_var(AstVariable {
                kind: VarKind::Local,
                name: None,
                ty,
                evidence: Evidence::Default,
                origins: origins.clone(),
            });
        }
        function
    }

    fn slot(offset: i64) -> Origin {
        Origin::Slot { offset, slot: None }
    }

    /// A variable of the function made from `origins` (as text).
    fn made_from(origins: &[&str]) -> Variable {
        Variable {
            function: ENTRY,
            origins: origins.iter().map(|&o| o.to_owned()).collect(),
            ordinal: 0,
        }
    }

    fn renamed(edits: &mut Edits, origins: &[&str], name: &str) {
        edits.set_variable(made_from(origins), Some(name.to_owned()));
    }

    /// The frame struct typed on slot -216, `members` by offset.
    fn frame(members: &[(u64, &str)]) -> FrameStruct {
        FrameStruct {
            variable: made_from(&["slot -216"]),
            base: -216,
            members: members.iter().map(|&(at, n)| (at, n.to_owned())).collect(),
        }
    }

    fn names(of: &BTreeMap<VarId, String>) -> Vec<(u32, &str)> {
        of.iter()
            .map(|(var, name)| (var.0, name.as_str()))
            .collect()
    }

    /// What `edits` name in `l2`, every variable of which its C prints.
    fn ranked(
        l2: &Ast,
        edits: &Edits,
        declarations: &Declarations,
        frames: &[FrameStruct],
    ) -> Ranked {
        super::ranked(l2, edits, declarations, frames, &super::every(l2))
    }

    /// The slot -136 under every assumption keeps what the temporaries
    /// under none held, each renamed there: it takes the frame struct's
    /// member over the slot, the renames its other names; a local made
    /// from a renamed value and another takes that rename; a rename of a
    /// register the assumptions leave no variable of reaches nothing.
    #[test]
    fn a_slot_takes_its_frame_member_over_the_renames_of_what_it_held() {
        let reading = function(&[
            vec![
                slot(-136),
                Origin::Value(Value(1391)),
                Origin::Value(Value(1502)),
                Origin::Value(Value(1607)),
            ],
            vec![Origin::Value(Value(1379)), Origin::Value(Value(1380))],
        ]);
        let mut edits = Edits::default();
        renamed(&mut edits, &["value 1391"], "smbus_self");
        renamed(&mut edits, &["value 1502"], "smbus_self_2");
        renamed(&mut edits, &["value 1607"], "smbus_pci_dev");
        renamed(&mut edits, &["value 1379"], "smbus_connect_device");
        renamed(&mut edits, &["register r8"], "unused_r8");
        let frames = [frame(&[(0, "text_bg_color"), (80, "sm_bus")])];

        let ranked = ranked(&reading, &edits, &DECLARATIONS, &frames);
        assert_eq!(names(&ranked.own), []);
        assert_eq!(
            names(&ranked.taken),
            [(0, "sm_bus"), (1, "smbus_connect_device")]
        );
        assert_eq!(
            ranked.others.get(&VarId(0)).map(Vec::as_slice),
            Some(
                ["smbus_self", "smbus_self_2", "smbus_pci_dev"]
                    .map(String::from)
                    .as_slice()
            )
        );
        assert_eq!(ranked.others.get(&VarId(1)), None);
        let unresolved: Vec<String> = ranked
            .unresolved
            .iter()
            .map(|u| u.edit.to_string())
            .collect();
        assert_eq!(
            unresolved,
            ["variable of 0x3449 from register r8 named unused_r8"]
        );
    }

    /// Without a frame struct the renames disagree: the slot prints its
    /// default, every rename among its other names; its own rename prints
    /// over them.
    #[test]
    fn renames_that_disagree_name_nothing_and_its_own_rename_wins() {
        let reading = function(&[vec![
            slot(-136),
            Origin::Value(Value(1391)),
            Origin::Value(Value(1502)),
        ]]);
        let mut edits = Edits::default();
        renamed(&mut edits, &["value 1391"], "smbus_self");
        renamed(&mut edits, &["value 1502"], "smbus_self_2");
        let ranked = ranked(&reading, &edits, &DECLARATIONS, &[]);
        assert_eq!(names(&ranked.taken), []);
        assert_eq!(ranked.others.get(&VarId(0)).map(Vec::len), Some(2));

        renamed(
            &mut edits,
            &["slot -136", "value 1391", "value 1502"],
            "sm_bus",
        );
        let ranked = self::ranked(&reading, &edits, &DECLARATIONS, &[]);
        assert_eq!(names(&ranked.own), [(0, "sm_bus")]);
        assert_eq!(names(&ranked.taken), []);
        assert_eq!(
            ranked.others.get(&VarId(0)).map(Vec::as_slice),
            Some(["smbus_self", "smbus_self_2"].map(String::from).as_slice())
        );
        assert_eq!(ranked.unresolved.len(), 0);
    }

    /// At the slot a frame struct starts at: a rename of a variable that
    /// is the slot comes first, then the slot's own name, then the
    /// struct's first member; the frame struct's own rename (`locals`)
    /// names the frame, never the slot.
    #[test]
    fn a_slot_is_named_by_a_rename_of_it_then_its_own_name_then_its_member() {
        let reading = function(&[vec![slot(-216), Origin::Value(Value(9))]]);
        let frames = [frame(&[(0, "text_bg_color")])];
        let mut edits = Edits::default();
        renamed(&mut edits, &["slot -216"], "locals");
        let taken = |edits: &Edits| ranked(&reading, edits, &DECLARATIONS, &frames).taken;
        assert_eq!(names(&taken(&edits)), [(0, "text_bg_color")]);
        edits.set_slot(ENTRY, -216, Some("color".to_owned()));
        assert_eq!(names(&taken(&edits)), [(0, "color")]);
        renamed(&mut edits, &["slot -216", "value 7"], "background");
        assert_eq!(names(&taken(&edits)), [(0, "background")]);
        let ranked = ranked(&reading, &edits, &DECLARATIONS, &frames);
        assert_eq!(
            ranked.others.get(&VarId(0)).map(Vec::as_slice),
            Some(["color", "text_bg_color"].map(String::from).as_slice())
        );
        // The frame's rename reached nothing here.
        assert_eq!(ranked.unresolved.len(), 1);
    }

    /// A slot holding two variables here (reuses): a rename of a variable
    /// that is the slot, made under other assumptions, names neither; a rename
    /// of a third reuse here names none and does not resolve.
    #[test]
    fn a_slot_of_reuses_is_named_by_none_of_the_slots_ranks() {
        let reading = function(&[
            vec![slot(-16), Origin::Value(Value(4))],
            vec![slot(-16), Origin::Value(Value(8))],
        ]);
        let mut edits = Edits::default();
        renamed(&mut edits, &["slot -16"], "counter");
        edits.set_variable(
            Variable {
                ordinal: 2,
                ..made_from(&["slot -16", "value 4"])
            },
            Some("third".to_owned()),
        );
        let ranked = ranked(&reading, &edits, &DECLARATIONS, &[]);
        assert_eq!(names(&ranked.taken), []);
        assert_eq!(names(&ranked.own), []);
        assert_eq!(ranked.unresolved.len(), 2);
    }

    /// The decompiler keeps a variable for a value it promoted into its
    /// slot, unprinted: the value's rename, made under other assumptions, names
    /// the printed slot variable that holds it, and is not unresolved.
    #[test]
    fn a_rename_of_a_variable_kept_but_not_printed_names_the_printed_one() {
        let reading = function(&[
            vec![slot(-136), Origin::Value(Value(1391))],
            vec![Origin::Value(Value(1391))],
        ]);
        let mut edits = Edits::default();
        renamed(&mut edits, &["value 1391"], "smbus_self");
        let printed = BTreeSet::from([VarId(0)]);
        let ranked = super::ranked(&reading, &edits, &DECLARATIONS, &[], &printed);
        assert_eq!(names(&ranked.own), []);
        assert_eq!(names(&ranked.taken), [(0, "smbus_self")]);
        assert_eq!(ranked.unresolved.len(), 0);

        // Printed nowhere, it is no more unresolved than before.
        let ranked = super::ranked(&reading, &edits, &DECLARATIONS, &[], &BTreeSet::new());
        assert_eq!(names(&ranked.taken), []);
        assert_eq!(ranked.unresolved.len(), 0);
    }
}
