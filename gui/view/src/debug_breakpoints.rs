//! The Breakpoints panel's rows: each breakpoint in the order it was set,
//! its glyph and an enable checkbox, its place (the function and the
//! offset of its first instruction), its kind (a C line's, binding its
//! entry instructions, or an instruction's), how many times the program
//! stopped at it, and why it is unbound if it is. A click goes to its
//! place; removing it is among the row's actions. With none, how to set
//! one.

use binbun::decompile::Assumptions;
use binbun_session::debugger::Request;

use crate::debug::{BreakpointView, DebugView, Glyph};

/// What a breakpoint was set on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A C line (line `line` from 0 of the function at `entry`'s C in
    /// `view`), bound to its entry instructions.
    Line {
        /// The function's entry.
        entry: u64,
        /// The view of the C it was set in.
        view: Assumptions,
        /// The line, from 0.
        line: usize,
        /// How many entry instructions it binds.
        instructions: usize,
    },
    /// One instruction.
    Instruction,
}

impl Kind {
    /// Its words: `C line`, `C line · 2 instructions`, `Instruction`.
    pub fn text(self) -> String {
        match self {
            Self::Line { instructions, .. } if instructions > 1 => {
                format!("C line · {instructions} instructions")
            }
            Self::Line { .. } => "C line".to_owned(),
            Self::Instruction => "Instruction".to_owned(),
        }
    }
}

/// A breakpoint's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointRow {
    /// Its id (the session's).
    pub id: u64,
    /// Its glyph.
    pub glyph: Glyph,
    /// Whether it is enabled (its checkbox).
    pub enabled: bool,
    /// Its function's name, if its place is in one.
    pub name: Option<String>,
    /// The offset of its place in that function, binbun's way (`+12h`),
    /// past its entry.
    pub offset: Option<String>,
    /// Its place: its first instruction's static address, else (a C line
    /// with none) its function's entry. A click goes there; its second
    /// line shows the code there.
    pub address: Option<u64>,
    /// What it was set on.
    pub kind: Kind,
    /// Why it is unbound, if it is.
    pub reason: Option<String>,
    /// How many times the program stopped at it: `3 hits`, none before
    /// the first.
    pub hits: Option<String>,
}

impl BreakpointRow {
    /// Its checkbox clicked: enabled if it is not, else disabled.
    pub const fn toggle_request(&self) -> Request {
        Request::EnableBreakpoint {
            id: self.id,
            enabled: !self.enabled,
        }
    }

    /// Its Remove action.
    pub const fn remove_request(&self) -> Request {
        Request::RemoveBreakpoint(self.id)
    }

    /// Its place written: `count_request+12h`, the address alone outside
    /// a function, `?` with none.
    pub fn place(&self) -> String {
        match (&self.name, &self.offset, self.address) {
            (Some(name), Some(offset), _) => format!("{name}{offset}"),
            (Some(name), None, _) => name.clone(),
            (None, _, Some(address)) => format!("{address:X}"),
            (None, _, None) => "?".to_owned(),
        }
    }
}

/// What the panel shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BreakpointsBody {
    /// The breakpoints, in the order set.
    List(Vec<BreakpointRow>),
    /// None is set: F2 sets one.
    Empty,
}

/// The panel's body for `view`, `function_at` naming the function holding
/// a static address (its entry and its name as shown).
pub fn body(
    view: &DebugView,
    function_at: impl Fn(u64) -> Option<(u64, String)>,
) -> BreakpointsBody {
    if view.breakpoints.is_empty() {
        return BreakpointsBody::Empty;
    }
    BreakpointsBody::List(
        view.breakpoints
            .iter()
            .map(|breakpoint| row(breakpoint, &function_at))
            .collect(),
    )
}

/// `breakpoint`'s row.
fn row(
    breakpoint: &BreakpointView,
    function_at: &impl Fn(u64) -> Option<(u64, String)>,
) -> BreakpointRow {
    let kind = match breakpoint.line {
        Some((entry, view, line)) => Kind::Line {
            entry,
            view,
            line,
            instructions: breakpoint.addresses.len(),
        },
        None => Kind::Instruction,
    };
    let entry = match kind {
        Kind::Line { entry, .. } => Some(entry),
        Kind::Instruction => None,
    };
    let address = breakpoint.addresses.first().copied().or(entry);
    let function = address.and_then(function_at);
    let offset = match (address, &function) {
        (Some(address), Some((entry, _))) if address > *entry => {
            Some(format!("+{:X}h", address - entry))
        }
        _ => None,
    };
    let hits = match breakpoint.hits {
        0 => None,
        1 => Some("1 hit".to_owned()),
        n => Some(format!("{n} hits")),
    };
    BreakpointRow {
        id: breakpoint.id,
        glyph: breakpoint.glyph,
        enabled: breakpoint.glyph != Glyph::Disabled,
        name: function.map(|(_, name)| name),
        offset,
        address,
        kind,
        reason: breakpoint.reason.clone(),
        hits,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use binbun::decompile::Assumptions;
    use binbun_session::debugger::{Binding, Breakpoint, Debug, LineRef, ModuleId, Request};

    use super::{BreakpointsBody, Kind, body};
    use crate::debug::{DebugView, Glyph};

    fn breakpoint(id: u64, addresses: &[u64], line: Option<(u64, usize)>) -> Breakpoint {
        Breakpoint {
            id,
            module: ModuleId {
                name: "debuggee-O0-x86_64.elf".into(),
                build_id: None,
            },
            addresses: addresses.to_vec(),
            line: line.map(|(function, line)| LineRef {
                function,
                assume: Assumptions::NONE,
                line,
            }),
            enabled: true,
            binding: Binding::Bound,
            hits: 0,
        }
    }

    /// The fixture's functions: `count_request` at 0x14CD, `weigh` at
    /// 0x1189.
    fn function_at(address: u64) -> Option<(u64, String)> {
        match address {
            0x14cd..0x1540 => Some((0x14cd, "count_request".to_owned())),
            0x1189..0x11c0 => Some((0x1189, "weigh".to_owned())),
            _ => None,
        }
    }

    /// With none set, the panel says how to set one.
    #[test]
    fn with_no_breakpoint_the_panel_says_how_to_set_one() {
        assert_eq!(
            body(&DebugView::default(), function_at),
            BreakpointsBody::Empty
        );
    }

    /// An enabled C line's, a disabled instruction's and an unbound one,
    /// in the order set: each its glyph, checkbox, place, kind, hits and
    /// reason; the checkbox and Remove send their requests.
    #[test]
    fn each_breakpoint_says_its_state_place_kind_and_hits() {
        let mut line = breakpoint(1, &[0x14ed, 0x1510], Some((0x14cd, 12)));
        line.hits = 3;
        let mut disabled = breakpoint(2, &[0x1189], None);
        disabled.enabled = false;
        disabled.hits = 1;
        let mut unbound = breakpoint(3, &[0x2000], None);
        unbound.binding = Binding::Unbound("libfoo.so is not loaded".into());
        let mut view = DebugView::default();
        view.apply(&Debug::Breakpoints(Arc::from(vec![
            line, disabled, unbound,
        ])));
        let BreakpointsBody::List(rows) = body(&view, function_at) else {
            panic!("a list");
        };
        assert_eq!(rows.len(), 3);

        let [first, second, third] = [&rows[0], &rows[1], &rows[2]];
        assert_eq!(first.glyph, Glyph::Enabled);
        assert!(first.enabled);
        assert_eq!(first.place(), "count_request+20h");
        assert_eq!(first.address, Some(0x14ed));
        assert_eq!(
            first.kind,
            Kind::Line {
                entry: 0x14cd,
                view: Assumptions::NONE,
                line: 12,
                instructions: 2
            }
        );
        assert_eq!(first.kind.text(), "C line · 2 instructions");
        assert_eq!(first.hits.as_deref(), Some("3 hits"));
        assert_eq!(first.reason, None);

        // At its function's entry: the name alone.
        assert_eq!(second.glyph, Glyph::Disabled);
        assert!(!second.enabled);
        assert_eq!(second.place(), "weigh");
        assert_eq!(second.kind.text(), "Instruction");
        assert_eq!(second.hits.as_deref(), Some("1 hit"));
        assert!(matches!(
            second.toggle_request(),
            Request::EnableBreakpoint {
                id: 2,
                enabled: true
            }
        ));

        // Outside every function: its address; unbound, it says why and
        // is still enabled.
        assert_eq!(third.glyph, Glyph::Unbound);
        assert!(third.enabled);
        assert_eq!(third.place(), "2000");
        assert_eq!(third.reason.as_deref(), Some("libfoo.so is not loaded"));
        assert_eq!(third.hits, None);
        assert!(matches!(
            third.remove_request(),
            Request::RemoveBreakpoint(3)
        ));
        assert!(matches!(
            third.toggle_request(),
            Request::EnableBreakpoint {
                id: 3,
                enabled: false
            }
        ));
    }

    /// A C line with no instruction is placed at its function's entry,
    /// unbound with the reason.
    #[test]
    fn a_line_without_instructions_is_placed_at_its_function() {
        let mut empty = breakpoint(4, &[], Some((0x1189, 3)));
        empty.binding = Binding::Unbound("this line has no instruction".into());
        let mut view = DebugView::default();
        view.apply(&Debug::Breakpoints(Arc::from(vec![empty])));
        let BreakpointsBody::List(rows) = body(&view, function_at) else {
            panic!("a list");
        };
        assert_eq!(rows[0].address, Some(0x1189));
        assert_eq!(rows[0].place(), "weigh");
        assert_eq!(rows[0].kind.text(), "C line");
        assert_eq!(rows[0].glyph, Glyph::Unbound);
    }
}
