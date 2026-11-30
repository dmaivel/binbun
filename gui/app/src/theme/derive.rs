//! The roles a theme may leave out, derived from those it sets, and every
//! theme brought to the checks binbun's surfaces need:
//! text readable on every surface, controls visible at rest, adjacent
//! surfaces apart, and the meanings (red for removed and not taken, green
//! for added and taken, amber for warnings, blue for information) kept
//! whatever the theme.
//!
//! A theme's own colour that passes is kept exactly. One that fails is
//! moved as little as passes: along its CIE L\* (its hue kept, its chroma
//! cut only as far as sRGB needs), or, for a wash, its alpha raised. A
//! meaning whose colour is not of the meaning's hue at all takes the fixed
//! colour of that meaning (Zed's One), then is made readable the same way.
//! Adjusting is idempotent: a theme that passes is left as it is, so the
//! default theme a user's theme falls back on is adjusted once.

use super::{ON_DANGER, Tags, Theme, contrast, over, solid, tag_wash, with_alpha};

/// The least WCAG 2 contrast of text on its surface (success criterion
/// 1.4.3).
pub const TEXT: f64 = 4.5;
/// The least contrast of secondary text (times, counts, key bindings,
/// placeholders) and of what alone identifies a control or carries a
/// meaning as a mark: a checkbox's edge, a switch's track, a focus ring, a
/// graph's edge (1.4.11). A labelled control needs none on its edge: its
/// label identifies it (WCAG's Understanding 1.4.11), its fill shows it.
pub const NON_TEXT: f64 = 3.0;
/// The least CIEDE2000 difference between adjacent surface levels (the
/// panel and the editor, a menu and the code under it), and between a
/// resting, a hovered and a selected control. CIEDE2000 1 is about the
/// least difference seen between two patches side by side; large areas
/// two steps apart read as two surfaces at a glance on an ordinary
/// screen. Zed's One Dark and One Light, whose hierarchy reads, are 3.0
/// and 3.1.
pub const SURFACE_STEP: f64 = 2.0;
/// The least CIEDE2000 difference between a hovered control and the same
/// control at rest: the change happens under the eye, where about one step
/// (the least difference seen side by side) is seen.
pub const HOVER_STEP: f64 = 1.0;
/// The least CIEDE2000 difference between a wash that carries a meaning
/// (the selection, a search match, the current match, a selected row, an
/// added or removed line) and its ground, or another such wash it must not
/// be taken for: five steps, so it is found, not looked for.
pub const WASH_STEP: f64 = 5.0;
/// The least CIEDE2000 difference between the stop line
/// ([`Theme::debug_line`]) and what it is drawn on (the editor, a graph's
/// block): eight steps, so the stop is seen at a glance on any theme (at
/// five, Solarized Light's was a cream on a cream). From the other washes
/// it keeps [`WASH_STEP`].
pub const LINE_STEP: f64 = 8.0;
/// The least CIEDE2000 difference between a table's striped rows and the
/// panel: seen between flush rows, under a step.
pub const STRIPE_STEP: f64 = 1.5;
/// The most: a stripe never reads as a surface or a meaning.
pub const STRIPE_MOST: f64 = 3.0;
/// The least CIEDE2000 difference between the two colours of a pair of
/// meanings (added and removed, a branch taken and not, success and
/// error): a different colour, not a shade (past about 10 two colours are
/// named apart; twice that holds for a 1.5 px line or a glyph).
pub const PAIR_APART: f64 = 20.0;
/// The least CIEDE2000 difference between them as a deuteranope sees them
/// (Machado et al. 2009, full severity): red and green differ then by
/// lightness alone, and the graph's edges have no other cue. Deuteranomaly
/// and deuteranopia are the most common colour-vision deficiency (about
/// 5% of men).
pub const PAIR_APART_DEUTAN: f64 = 8.0;
/// The least chroma (CIE L\*a\*b\*) of a meaning's colour: below it, a
/// grey.
pub const MEANING_CHROMA: f64 = 25.0;
/// The least chroma (CIE L\*a\*b\*) of the stop line a theme leaves out
/// ([`Theme::debug_line`]), the accent's own if it has less: a wash whose
/// hue, the accent's, is seen at a glance on any editor (a tinted one's
/// own colour included), between One Dark's and One Light's selection
/// (13) and their search matches (18 and 22), well below a meaning's.
pub const LINE_CHROMA: f64 = 16.0;
/// The faintest wash of an added, removed or changed line ([`Theme::wash`]):
/// the IR view's tint before themes were checked.
pub const WASH_ALPHA: u8 = 0x1c;
/// The alpha of the Origin panel's wash a theme leaves out
/// ([`Theme::origin`]): the accent's, as the wash was drawn before it was
/// a role.
pub const ORIGIN_ALPHA: u8 = 0x30;
/// The alpha of a tag's wash ([`super::tag_wash`]): a soft tint of its
/// meaning's colour, a surface step off every surface a tag sits on. Its
/// text, the meaning's colour, is made to read on it ([`Theme::tags`]).
pub const TAG_ALPHA: u8 = 0x1f;
/// The least CIEDE2000 difference between what floats ([`Theme::elevated`])
/// and a surface it floats over, where a light theme's levels leave no
/// room for [`SURFACE_STEP`] on both sides of the fill (its editor near
/// white): one and a half of the least difference seen side by side, the
/// fill between its neighbours. Its edge and its shadow carry the rest.
pub const FLOAT_STEP_SQUEEZED: f64 = 1.5;
/// The ink of a floating surface's shadow just past its bottom edge,
/// where it is darkest: [`Theme::card_shadow`]'s two layers there (each a
/// gaussian of its blur, integrated to half a pixel past the edge), 16%
/// black on a light theme and 37% on a dark one. What floats is seen
/// against the surfaces under it as shaded so.
pub const EDGE_SHADE: (u8, u8) = (0x29, 0x5f);

/// A colour that means one thing in every theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meaning {
    /// Errors, removed lines, branches not taken, rejected.
    Red,
    /// Success, added lines, branches taken, agreed, confirmed.
    Green,
    /// Warnings, changed lines, conflicts.
    Amber,
    /// Information.
    Blue,
}

impl Meaning {
    /// Its hues (the CIE L\*a\*b\* hue angle, degrees), from and to
    /// (wrapping past 360).
    pub const fn hues(self) -> (f64, f64) {
        match self {
            Self::Red => (345.0, 45.0),
            Self::Amber => (45.0, 100.0),
            Self::Green => (100.0, 170.0),
            Self::Blue => (200.0, 320.0),
        }
    }

    /// Whether `c` (opaque) is of this meaning: of its hue and not grey.
    pub fn holds(self, c: u32) -> bool {
        let (h, chroma) = hue(c);
        let (from, to) = self.hues();
        let within = if from <= to {
            (from..to).contains(&h)
        } else {
            h >= from || h < to
        };
        within && chroma >= MEANING_CHROMA
    }

    /// The meaning's own colour, for a theme whose colour is not of it:
    /// Zed's One Dark's or One Light's.
    const fn fixed(self, dark: bool) -> u32 {
        match (self, dark) {
            (Self::Red, true) => 0xd072_77ff,
            (Self::Red, false) => 0xd361_51ff,
            (Self::Green, true) => 0xa1c1_81ff,
            (Self::Green, false) => 0x669f_59ff,
            (Self::Amber, true) => 0xdec1_84ff,
            (Self::Amber, false) => 0xa488_19ff,
            (Self::Blue, true) => 0x74ad_e8ff,
            (Self::Blue, false) => 0x5c78_e2ff,
        }
    }
}

/// The value of a role computed from the others when the theme leaves it
/// out (`None`: not a computed role). Called in [`super::ROLES`]' order,
/// so the roles it reads are set.
pub(super) fn computed(theme: &Theme, role: &str) -> Option<u32> {
    match role {
        "--element" => Some(tint_apart(
            with_alpha(theme.text, 0),
            &[theme.editor, theme.panel, theme.elevated].map(solid),
        )),
        "--on-accent" => Some(on(
            theme.accent,
            solid(theme.panel),
            [theme.editor, theme.text],
        )),
        "--warning" => Some(Meaning::Amber.fixed(theme.dark)),
        "--debug-line" => Some(stop_line(theme)),
        "--debug-frame-line" => Some(paler(
            theme.debug_line,
            solid(theme.editor),
            solid(theme.graph_surfaces().1),
        )),
        "--origin" => Some(with_alpha(theme.accent, ORIGIN_ALPHA)),
        "--row-stripe" => Some(stripe(theme, solid(theme.panel))),
        _ => None,
    }
}

/// `theme` brought to every check: see the module's documentation.
#[expect(
    clippy::too_many_lines,
    reason = "every check, in the order they build on"
)]
pub(super) fn adjust(theme: &mut Theme) {
    let dark = theme.dark;
    let t = theme;

    // Surfaces: the panel apart from the code; what floats apart from
    // every surface it floats over (the code, the panel, the title and
    // status bars), its edge seen against its fill and them.
    let editor = solid(t.editor);
    let off_editor = [(editor, SURFACE_STEP)];
    t.panel = keep_alpha(
        t.panel,
        apart(solid(t.panel), &off_editor, lies_up(t.panel, editor, dark)),
    );
    let (panel, background) = (solid(t.panel), solid(t.background));
    let under = [editor, panel, background];
    t.elevated = keep_alpha(t.elevated, floating(solid(t.elevated), under));
    let elevated = solid(t.elevated);
    t.border_elevated = apart(
        over(t.border_elevated, elevated),
        &edge_grounds(elevated, under, dark).map(|g| (g, SURFACE_STEP)),
        dark,
    );
    let surfaces = [editor, panel, elevated];
    let selected = control_states(t, surfaces);

    // The meanings: of their hue, readable as text wherever status is
    // written (the status bar included); the graph's edges as marks on
    // the surfaces the graph draws on.
    let every = |least: f64| [editor, panel, elevated, background].map(|g| (g, least));
    let status = every(TEXT);
    for (c, meaning) in [
        (&mut t.error, Meaning::Red),
        (&mut t.deleted, Meaning::Red),
        (&mut t.success, Meaning::Green),
        (&mut t.created, Meaning::Green),
        (&mut t.agreed, Meaning::Green),
        (&mut t.warning, Meaning::Amber),
        (&mut t.modified, Meaning::Amber),
        (&mut t.conflict, Meaning::Amber),
        (&mut t.info, Meaning::Blue),
    ] {
        *c = meant(*c, meaning, &status, dark);
    }
    let edge = [editor, panel, background].map(|g| (g, NON_TEXT));
    t.branch_taken = meant(t.branch_taken, Meaning::Green, &edge, dark);
    t.branch_not_taken = meant(t.branch_not_taken, Meaning::Red, &edge, dark);
    for (green, red) in [
        (&mut t.success, &mut t.error),
        (&mut t.created, &mut t.deleted),
        (&mut t.branch_taken, &mut t.branch_not_taken),
    ] {
        (*green, *red) = told_apart(*green, *red, dark);
    }

    // What destroys: a red fill white reads on, apart from the surfaces;
    // a step darker under the pointer.
    t.danger = danger(t.danger, &surfaces, dark);
    t.danger_hover = darker(t.danger, SURFACE_STEP);

    // Washes that carry a meaning: seen on the code, and not taken for
    // one another.
    t.selection = wash_apart(t.selection, editor, &[], dark);
    let selection = over(t.selection, editor);
    t.search_match = wash_apart(t.search_match, editor, &[selection], dark);
    let search = over(t.search_match, editor);
    t.active_match = wash_apart(t.active_match, editor, &[search], dark);
    t.wash_alpha = wash_alpha(t, &[editor, panel]);
    // The debugger's rows among those washes, its breakpoints on them.
    let debugging = debugger(t, editor, panel);

    // Text by tier, on every surface it is drawn on; the text on a
    // selected row, on a control's resting fill, on an added, removed or
    // changed line and on the debugger's rows (secondary text at 3:1) too.
    let on_fills = surfaces.map(|g| (over(t.element, g), TEXT));
    let mut on_washes = every(TEXT).to_vec();
    on_washes.push((selected, TEXT));
    on_washes.extend(on_fills);
    for c in [t.created, t.deleted, t.modified] {
        for g in [editor, panel] {
            on_washes.push((over(t.wash(c), g), TEXT));
        }
    }
    on_washes.extend(debugging.map(|g| (g, TEXT)));
    t.text = readable(t.text, &on_washes, dark);
    let secondary = &debugging.map(|g| (g, NON_TEXT));
    let muted = [every(TEXT).as_slice(), &on_fills, secondary].concat();
    t.text_muted = readable(t.text_muted, &muted, dark);
    let placeholder = [every(NON_TEXT).as_slice(), secondary].concat();
    t.text_placeholder = readable(t.text_placeholder, &placeholder, dark);

    // Tags: each tone's colour as text on its own wash over every surface
    // a tag sits on (the status bar's included), moved there if it is not.
    let ink = |c: u32, least: f64| {
        let washes = [editor, panel, elevated, background].map(|g| (over(tag_wash(c), g), least));
        readable(c, &washes, dark)
    };
    t.tags = Tags {
        info: ink(t.info, TEXT),
        success: ink(t.success, TEXT),
        agreed: ink(t.agreed, TEXT),
        error: ink(t.error, TEXT),
        warning: ink(t.warning, TEXT),
        conflict: ink(t.conflict, TEXT),
        muted: ink(t.text_muted, TEXT),
        faint: ink(t.text_placeholder, NON_TEXT),
    };

    // The accent: a fill and a mark on every surface a control sits on,
    // text where it is a link or a mention, and what is written on it.
    t.accent = readable(t.accent, &surfaces.map(|g| (g, NON_TEXT)), dark);
    // A switch's knob (the editor's colour) reads on the accent it sits
    // on when on, as drawn on each surface: a translucent accent gains
    // alpha until it does (opaque, it does: it reads on the editor).
    let knob_reads = |accent: u32| {
        surfaces
            .iter()
            .all(|&g| contrast(editor, over(accent, g)) >= NON_TEXT)
    };
    if !knob_reads(t.accent) {
        t.accent = (t.accent & 0xff..=0xff)
            .map(|alpha| with_alpha(t.accent, u8::try_from(alpha).unwrap_or(u8::MAX)))
            .find(|&a| knob_reads(a))
            .unwrap_or_else(|| solid(t.accent));
    }
    t.text_accent = readable(t.text_accent, &surfaces.map(|g| (g, TEXT)), dark);
    let fill = over(t.accent, panel);
    if contrast(t.on_accent, fill) < TEXT {
        t.on_accent = on(t.accent, panel, [t.editor, t.text]);
    }
    // The pc's arrow: the accent, a mark beside the code on the
    // debugger's rows too.
    let rows = [editor, panel, debugging[0], debugging[1]].map(|g| (g, NON_TEXT));
    t.pc_arrow = readable(solid(t.accent), &rows, dark);

    // Focus: the ring alone shows it.
    let edges = surfaces.map(|g| (g, NON_TEXT));
    t.border_focused = readable(t.border_focused, &edges, dark);

    // A table's alternate rows, on the text as it is now: a step off the
    // panel, no more.
    let set = solid(t.row_stripe);
    if !(STRIPE_STEP..=STRIPE_MOST).contains(&delta(set, panel)) || !stripe_holds(t, set, panel) {
        t.row_stripe = stripe(t, panel);
    }
}

/// A table's alternate rows' fill on `panel`: the text over it at the
/// least alpha a stripe step off it (lighter on a dark theme, darker on a
/// light one), opaque; the other way where that leaves the secondary text
/// too faint on it or the stop line too near it.
fn stripe(theme: &Theme, panel: u32) -> u32 {
    let away = if theme.dark { 0x0000_00ff } else { 0xffff_ffff };
    let toward = |ink: u32| {
        (1..=u8::MAX)
            .map(|alpha| over(with_alpha(ink, alpha), panel))
            .find(|&c| delta(c, panel) >= STRIPE_STEP + 0.3)
    };
    let candidates = [toward(solid(theme.text)), toward(away)];
    candidates
        .into_iter()
        .flatten()
        .find(|&c| stripe_holds(theme, c, panel))
        .or(candidates[0])
        .unwrap_or(panel)
}

/// Whether stripe `c` on `panel` keeps the secondary text readable and
/// the stop line a wash step off it.
fn stripe_holds(theme: &Theme, c: u32, panel: u32) -> bool {
    contrast(theme.text_muted, c) >= TEXT
        && contrast(theme.text_placeholder, c) >= NON_TEXT
        && delta(over(theme.debug_line, panel), c) >= WASH_STEP
}

/// The debugger's colours on `editor` and `panel`, and its rows as drawn
/// (the stop line, a caller frame's): the stop's a wash found among the
/// code's own (it replaces them on its row, and is never taken for them
/// on others) and on a graph's block; a caller frame's paler, a step off
/// it and off the editor and the block; a breakpoint a red mark beside
/// the code, on those rows too (the stop's, where it was hit, and a
/// caller's) and in a panel; the Origin panel's wash, of the accent's hue
/// too, never taken for the stop line.
fn debugger(t: &mut Theme, editor: u32, panel: u32) -> [u32; 2] {
    let dark = t.dark;
    let block = solid(t.graph_surfaces().1);
    let mut apart_from: Vec<(u32, f64)> = code_washes(t, editor)
        .into_iter()
        .map(|w| (w, WASH_STEP))
        .collect();
    apart_from.extend([(editor, LINE_STEP), (block, LINE_STEP)]);
    t.debug_line = wash_apart_by(t.debug_line, editor, &apart_from, dark);
    // A translucent line drawn on the block, not on the editor: opaque, it
    // is the same on both.
    if delta(over(t.debug_line, block), block) < LINE_STEP {
        t.debug_line = wash_apart_by(over(t.debug_line, editor), editor, &apart_from, dark);
    }
    let line = over(t.debug_line, editor);
    t.origin = wash_apart(t.origin, editor, &[line], dark);
    let on_block = over(t.debug_line, block);
    let frame = over(t.debug_frame_line, editor);
    let frame_on_block = over(t.debug_frame_line, block);
    if delta(frame, editor) < SURFACE_STEP
        || delta(frame, line) < SURFACE_STEP
        || delta(frame_on_block, block) < SURFACE_STEP
        || delta(frame_on_block, on_block) < SURFACE_STEP
    {
        t.debug_frame_line = paler(t.debug_line, editor, block);
    }
    let frame = over(t.debug_frame_line, editor);
    let mark = [editor, panel, line, frame].map(|g| (g, NON_TEXT));
    t.breakpoint = meant(t.breakpoint, Meaning::Red, &mark, dark);
    [line, frame]
}

/// Someone else's stop line, followed, in the hue of `colour` (their
/// avatar's): opaque, as near the editor's lightness and as pale as is a
/// wash step off `editor` and off this window's stop line, with the
/// text, the muted and the placeholder text reading on it. None found
/// (no bundled theme): their colour as a changed line's wash.
pub fn someones_line(t: &Theme, editor: u32, colour: u32) -> u32 {
    let (h, _) = hue(colour);
    let [l, ..] = lab(editor);
    let line = over(t.debug_line, editor);
    // Away from the text first: its contrast only grows.
    let away = if t.dark { -1.0 } else { 1.0 };
    let holds = |c: u32| {
        delta(c, editor) >= WASH_STEP
            && delta(c, line) >= WASH_STEP
            && contrast(t.text, c) >= TEXT
            && contrast(t.text_muted, c) >= NON_TEXT
            && contrast(t.text_placeholder, c) >= NON_TEXT
    };
    (0..=12u8)
        .flat_map(|step| [away, -away].map(|sign| l + sign * f64::from(step)))
        .filter(|l| (0.0..=100.0).contains(l))
        .find_map(|l| {
            (2..=30u8)
                .filter_map(|k| lch(l, h, f64::from(k) * 2.0))
                .find(|&c| holds(c))
        })
        .unwrap_or_else(|| over(t.wash(colour), editor))
}

/// `colour` as a mark on `ground` (at least [`NON_TEXT`] off it): kept
/// if it is one, else its lightness moved as little as makes it one,
/// away from the ground's first (its hue kept).
pub fn mark_on(colour: u32, ground: u32) -> u32 {
    if contrast(colour, ground) >= NON_TEXT {
        return colour;
    }
    let ([own, ..], [under, ..]) = (lab(colour), lab(ground));
    let away = if own < under { -1.0 } else { 1.0 };
    [away, -away]
        .into_iter()
        .find_map(|sign| {
            (1..=100u8)
                .map(|step| own + sign * f64::from(step))
                .take_while(|l| (0.0..=100.0).contains(l))
                .map(|l| with_lightness(colour, l))
                .find(|&c| contrast(c, ground) >= NON_TEXT)
        })
        .unwrap_or(colour)
}

/// A control's states on `surfaces` (the editor, the panel, what floats),
/// each apart; the selected one as drawn on the panel.
///
/// A labelled control's resting fill is a surface step off every surface
/// it sits on: a translucent one gains alpha, an opaque one moves. Then
/// resting, hovered and selected are drawn on the panel and kept apart
/// (one moved is drawn opaque, toward the text); selected is a meaning on
/// the surfaces, a step from resting and hovered.
fn control_states(t: &mut Theme, surfaces: [u32; 3]) -> u32 {
    let (dark, [editor, panel, _]) = (t.dark, surfaces);
    if surfaces
        .iter()
        .any(|&g| delta(over(t.element, g), g) < SURFACE_STEP)
    {
        t.element = if t.element & 0xff == 0xff {
            apart(
                t.element,
                &surfaces.map(|g| (g, SURFACE_STEP)),
                lies_up(t.element, panel, dark),
            )
        } else {
            tint_apart(t.element, &surfaces)
        };
    }
    let resting = over(t.element, panel);
    let state = |c: u32, from: &[(u32, f64)]| {
        let drawn = over(c, panel);
        if from.iter().all(|&(f, least)| delta(drawn, f) >= least) {
            c
        } else {
            apart(drawn, from, dark)
        }
    };
    t.element_hover = state(
        t.element_hover,
        &[(panel, SURFACE_STEP), (resting, HOVER_STEP)],
    );
    let hovered = over(t.element_hover, panel);
    t.element_selected = state(
        t.element_selected,
        &[
            (panel, WASH_STEP),
            (editor, WASH_STEP),
            (hovered, SURFACE_STEP),
            (resting, SURFACE_STEP),
        ],
    );
    over(t.element_selected, panel)
}

/// The fill of what floats from `c` (a theme's `--elevated`, else its
/// panel; opaque) over `under` (the editor, the panel, the chrome): `c` if
/// it is [`SURFACE_STEP`] off each, else the least lighter that is. Where
/// none is (a light theme whose editor is near white), between them, never
/// darker than the panel or the chrome: the least lightness from theirs up
/// that is [`FLOAT_STEP_SQUEEZED`] off each, else (levels closer still)
/// the one farthest from its nearest surface.
fn floating(c: u32, under: [u32; 3]) -> u32 {
    let least = |f: u32| {
        under
            .iter()
            .map(|&g| delta(f, g))
            .fold(f64::INFINITY, f64::min)
    };
    if least(c) >= SURFACE_STEP {
        return c;
    }
    let lightnesses = |from: f64| {
        // White's L* computes a hair over 100.
        let mut target = from.min(100.0) - STEP;
        std::iter::from_fn(move || {
            target += STEP;
            (target <= 100.0).then(|| with_lightness(c, target))
        })
    };
    if let Some(lighter) = lightnesses(lab(c)[0]).find(|&f| least(f) >= SURFACE_STEP) {
        return lighter;
    }
    let [_, panel, chrome] = under;
    let from = lab(panel)[0].max(lab(chrome)[0]);
    lightnesses(from)
        .find(|&f| least(f) >= FLOAT_STEP_SQUEEZED)
        .unwrap_or_else(|| {
            lightnesses(from)
                .fold((f64::NEG_INFINITY, c), |best, f| {
                    let apart = least(f);
                    if apart > best.0 { (apart, f) } else { best }
                })
                .1
        })
}

/// The black of [`EDGE_SHADE`] in a dark or a light theme.
pub fn edge_shade(dark: bool) -> u32 {
    with_alpha(0x0000_00ff, if dark { EDGE_SHADE.1 } else { EDGE_SHADE.0 })
}

/// What the edge of what floats ([`Theme::border_elevated`]) is seen
/// against: the `elevated` fill inside it, and outside each surface of
/// `under` it floats over, bare and as its shadow shades it beside the
/// edge ([`EDGE_SHADE`]). It is drawn opaque, a surface step off each:
/// quiet as the panes' edge, seen where a menu meets the shadow it casts.
pub fn edge_grounds(elevated: u32, under: [u32; 3], dark: bool) -> [u32; 7] {
    let shade = edge_shade(dark);
    let [a, b, c] = under;
    [
        elevated,
        a,
        b,
        c,
        over(shade, a),
        over(shade, b),
        over(shade, c),
    ]
}

/// The colour of text on an accent fill (`accent` over `ground`): the
/// first of `choices` (the editor's colour, then the text's) readable on
/// it, else black or white, whichever reads better (one of them reaches
/// 4.5:1 on any colour).
fn on(accent: u32, ground: u32, choices: [u32; 2]) -> u32 {
    let fill = over(accent, ground);
    choices
        .into_iter()
        .map(solid)
        .find(|&c| contrast(c, fill) >= TEXT)
        .unwrap_or_else(|| {
            let (black, white) = (0x0000_00ff, 0xffff_ffff);
            if contrast(black, fill) >= contrast(white, fill) {
                black
            } else {
                white
            }
        })
}

/// `c` as a meaning: its own colour if it is of `meaning`, else the
/// meaning's fixed one; readable on `needs`.
fn meant(c: u32, meaning: Meaning, needs: &[(u32, f64)], dark: bool) -> u32 {
    let own = if meaning.holds(solid(c)) {
        c
    } else {
        meaning.fixed(dark)
    };
    readable(own, needs, dark)
}

/// The fill of a danger button from `c` (a theme's `--danger`, else its
/// error): opaque, of the red meaning (else the red's own), kept if
/// [`ON_DANGER`] reads on it at [`TEXT`] and it is [`WASH_STEP`] off each
/// of `surfaces`; else moved darker (its hue kept) until both hold, or
/// failing that until the text reads.
fn danger(c: u32, surfaces: &[u32], dark: bool) -> u32 {
    let own = if Meaning::Red.holds(solid(c)) {
        solid(c)
    } else {
        Meaning::Red.fixed(dark)
    };
    let reads = |f: u32| contrast(ON_DANGER, f) >= TEXT;
    let stands = |f: u32| surfaces.iter().all(|&g| delta(f, g) >= WASH_STEP);
    if reads(own) && stands(own) {
        return own;
    }
    let [l, ..] = lab(own);
    let darker = || {
        let mut target = l;
        std::iter::from_fn(move || {
            target -= STEP;
            (target >= 0.0).then(|| with_lightness(own, target))
        })
    };
    darker()
        .find(|&f| reads(f) && stands(f))
        .or_else(|| darker().find(|&f| reads(f)))
        .unwrap_or(0x0000_00ff)
}

/// `c` (opaque) moved darker along L\*, its hue kept, until it is `least`
/// (CIEDE2000) off `c`.
fn darker(c: u32, least: f64) -> u32 {
    let [l, ..] = lab(c);
    let mut target = l;
    while target - STEP >= 0.0 {
        target -= STEP;
        let moved = with_lightness(c, target);
        if delta(moved, c) >= least {
            return moved;
        }
    }
    with_lightness(c, 0.0)
}

/// `green` and `red` told apart, by everyone and by a deuteranope: moved
/// further from the background (lighter on a dark theme, darker on a
/// light one, so it stays readable), the green on a dark theme (a red made
/// lighter turns pink), on a light one whichever needs the smaller move
/// (the green on a tie).
fn told_apart(green: u32, red: u32, dark: bool) -> (u32, u32) {
    let apart = |g: u32, r: u32| {
        delta(solid(g), solid(r)) >= PAIR_APART
            && delta(deutan(solid(g)), deutan(solid(r))) >= PAIR_APART_DEUTAN
    };
    if apart(green, red) {
        return (green, red);
    }
    let (g, r) = (lab(solid(green))[0], lab(solid(red))[0]);
    let sign = if dark { 1.0 } else { -1.0 };
    let moved = |c: u32, l: f64| keep_alpha(c, with_lightness(solid(c), l));
    let mut away = 0.0;
    while away <= 100.0 {
        away += STEP;
        let (to_g, to_r) = (g + sign * away, r + sign * away);
        if (0.0..=100.0).contains(&to_g) && apart(moved(green, to_g), red) {
            return (moved(green, to_g), red);
        }
        if !dark && (0.0..=100.0).contains(&to_r) && apart(green, moved(red, to_r)) {
            return (green, moved(red, to_r));
        }
    }
    (moved(green, if dark { 100.0 } else { 0.0 }), red)
}

/// The steps of L\* an adjustment takes.
const STEP: f64 = 0.25;

/// `c` brought to the contrast each ground needs: itself if it has it;
/// else, translucent, at the least alpha that has it; else, opaque, moved
/// along L\* away from the grounds (lighter on a dark theme, darker on a
/// light one) until it does.
fn readable(c: u32, needs: &[(u32, f64)], dark: bool) -> u32 {
    let passes = |c: u32| needs.iter().all(|&(g, least)| contrast(c, g) >= least);
    if passes(c) {
        return c;
    }
    if let Some(raised) = (c & 0xff..=0xff)
        .map(|alpha| with_alpha(c, u8::try_from(alpha).unwrap_or(u8::MAX)))
        .find(|&raised| passes(raised))
    {
        return raised;
    }
    let base = solid(c);
    let [l, ..] = lab(base);
    let step = if dark { STEP } else { -STEP };
    let mut target = l;
    while (0.0..=100.0).contains(&(target + step)) {
        target += step;
        let moved = with_lightness(base, target);
        if passes(moved) {
            return moved;
        }
    }
    if dark { 0xffff_ffff } else { 0x0000_00ff }
}

/// Whether `c` lies lighter than `from` (by more than half a step of L\*;
/// on it, whether the theme is dark): the way a surface moves off another.
fn lies_up(c: u32, from: u32, dark: bool) -> bool {
    let (l, first) = (lab(solid(c))[0], lab(from)[0]);
    if (l - first).abs() > 0.5 {
        l > first
    } else {
        dark
    }
}

/// `c` (opaque) moved along L\* as little as sets it apart (CIEDE2000)
/// from each colour of `from` by as much as that colour needs: lighter
/// (`up`) or darker, else the other way.
fn apart(c: u32, from: &[(u32, f64)], up: bool) -> u32 {
    let passes = |c: u32| from.iter().all(|&(f, least)| delta(c, f) >= least);
    if passes(c) {
        return c;
    }
    let [l, ..] = lab(c);
    for step in if up { [STEP, -STEP] } else { [-STEP, STEP] } {
        let mut target = l;
        while (0.0..=100.0).contains(&(target + step)) {
            target += step;
            let moved = with_lightness(c, target);
            if passes(moved) {
                return moved;
            }
        }
    }
    with_lightness(c, if up { 100.0 } else { 0.0 })
}

/// `c` at the least alpha (from its own) that sets it a surface step off
/// each of the opaque `grounds` it is drawn over; opaque if none does.
fn tint_apart(c: u32, grounds: &[u32]) -> u32 {
    (c & 0xff..=0xff)
        .map(|alpha| with_alpha(c, u8::try_from(alpha).unwrap_or(u8::MAX)))
        .find(|&tint| {
            grounds
                .iter()
                .all(|&g| delta(over(tint, g), g) >= SURFACE_STEP)
        })
        .unwrap_or_else(|| solid(c))
}

/// A wash over `ground` made strong enough to be seen on it and told from
/// each of `others` (washes as drawn over the same ground): its alpha
/// raised if it has one, else moved along L\* (toward the text).
fn wash_apart(c: u32, ground: u32, others: &[u32], dark: bool) -> u32 {
    let mut from = vec![(ground, WASH_STEP)];
    from.extend(others.iter().map(|&o| (o, WASH_STEP)));
    wash_apart_by(c, ground, &from, dark)
}

/// A wash over `ground` made strong enough that, drawn there, it is each
/// of `from`'s least difference off its colour (the ground among them):
/// its alpha raised if it has one, else moved along L\* (toward the
/// text).
fn wash_apart_by(c: u32, ground: u32, from: &[(u32, f64)], dark: bool) -> u32 {
    let passes = |c: u32| {
        let drawn = over(c, ground);
        from.iter().all(|&(f, least)| delta(drawn, f) >= least)
    };
    if passes(c) {
        return c;
    }
    if c & 0xff != 0xff
        && let Some(raised) = (c & 0xff..=0xff)
            .map(|alpha| with_alpha(c, u8::try_from(alpha).unwrap_or(u8::MAX)))
            .find(|&w| passes(w))
    {
        return raised;
    }
    apart(over(c, ground), from, dark)
}

/// The alpha of an added, removed or changed line's wash: the least from
/// [`WASH_ALPHA`] at which each of those colours shows on each of
/// `grounds`.
fn wash_alpha(t: &Theme, grounds: &[u32]) -> u8 {
    (WASH_ALPHA..=u8::MAX)
        .find(|&alpha| {
            [t.created, t.deleted, t.modified].iter().all(|&c| {
                grounds
                    .iter()
                    .all(|&g| delta(over(with_alpha(c, alpha), g), g) >= WASH_STEP)
            })
        })
        .unwrap_or(u8::MAX)
}

/// The washes a code view draws on its rows (over `editor`), which the
/// stop line replaces on its own row and must not be taken for on
/// others: the selection, a search match, the current match, the
/// listing's instructions behind the C's cursor line
/// ([`Theme::provenance`]), the function under the cursor
/// ([`Theme::lit`]).
pub fn code_washes(t: &Theme, editor: u32) -> [u32; 5] {
    [
        t.selection,
        t.search_match,
        t.active_match,
        t.provenance(),
        t.lit(),
    ]
    .map(|w| over(w, editor))
}

/// The stop line of a theme that leaves it out: of the accent's hue, its
/// chroma at least [`LINE_CHROMA`] (the accent's if less), a
/// [`LINE_STEP`] off the editor and a graph's block and a [`WASH_STEP`]
/// off every wash on the code ([`code_washes`]). The first such from the
/// editor's lightness toward the text's (at the editor's own, the text
/// reads on it as on the editor), its chroma the least that passes: the
/// quietest band that is found. One the text, the muted and the
/// placeholder text read on ([`TEXT`], [`NON_TEXT`]) as they are, where
/// there is one; else the first, and they are brought to it ([`adjust`]).
/// Opaque.
fn stop_line(t: &Theme) -> u32 {
    let editor = solid(t.editor);
    let washes = code_washes(t, editor);
    let block = solid(t.graph_surfaces().1);
    let (angle, chroma) = hue(solid(t.accent));
    let least = chroma.min(LINE_CHROMA);
    let found = |line: u32| {
        delta(line, editor) >= LINE_STEP
            && delta(line, block) >= LINE_STEP
            && washes.iter().all(|&w| delta(line, w) >= WASH_STEP)
    };
    let inks = [
        (t.text, TEXT),
        (t.text_muted, NON_TEXT),
        (t.text_placeholder, NON_TEXT),
    ];
    let reads = |line: u32| {
        inks.iter()
            .all(|&(ink, floor)| contrast(ink, line) >= floor)
    };
    let step = if t.dark { STEP } else { -STEP };
    // Each lightness from the editor's toward the text's, each chroma from
    // the least up to sRGB's edge; while `reads_only`, only lightnesses the
    // text reads on (it reads less the nearer the text's: none past the
    // first that fails).
    let first = |reads_only: bool| {
        let mut lightness = lab(editor)[0].clamp(0.0, 100.0);
        while (0.0..=100.0).contains(&lightness) {
            let mut amount = least;
            let mut candidate = lch(lightness, angle, amount);
            if reads_only && candidate.is_some_and(|line| !reads(line)) {
                return None;
            }
            while let Some(line) = candidate {
                if found(line) {
                    return Some(line);
                }
                amount += STEP;
                candidate = lch(lightness, angle, amount);
            }
            lightness += step;
        }
        None
    };
    first(true)
        .or_else(|| first(false))
        .unwrap_or_else(|| solid(t.accent))
}

/// A caller frame's line from the stop `line`: its wash over `editor` at
/// the least alpha that is a [`SURFACE_STEP`] off the editor, a graph's
/// `block` and the stop line on each (opaque).
fn paler(line: u32, editor: u32, block: u32) -> u32 {
    let grounds = [editor, block, over(line, editor), over(line, block)];
    let line = over(line, editor);
    (0..=u8::MAX)
        .map(|alpha| over(with_alpha(line, alpha), editor))
        .find(|&f| grounds.iter().all(|&g| delta(f, g) >= SURFACE_STEP))
        .unwrap_or(line)
}

/// `c`'s alpha on `rgb`'s colour.
fn keep_alpha(c: u32, rgb: u32) -> u32 {
    with_alpha(rgb, u8::try_from(c & 0xff).unwrap_or(u8::MAX))
}

/// An sRGB channel (0 to 255) as linear light.
fn linear(v: u32) -> f64 {
    let v = f64::from(v & 0xff) / 255.0;
    if v <= 0.040_45 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// Linear light as an sRGB channel, 0 to 1 (unclamped).
fn encode(v: f64) -> f64 {
    if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.max(0.0).powf(1.0 / 2.4) - 0.055
    }
}

/// D65's white, X and Z (Y is 1).
const WHITE: (f64, f64) = (0.950_47, 1.088_83);

/// CIE L\*a\*b\* (D65) of `c`'s colour (its alpha ignored).
#[expect(clippy::many_single_char_names, reason = "the formula's own names")]
pub fn lab(c: u32) -> [f64; 3] {
    let (r, g, b) = (linear(c >> 24), linear(c >> 16), linear(c >> 8));
    let x = (0.412_456_4 * r + 0.357_576_1 * g + 0.180_437_5 * b) / WHITE.0;
    let y = 0.212_672_9 * r + 0.715_152_2 * g + 0.072_175_0 * b;
    let z = (0.019_333_9 * r + 0.119_192_0 * g + 0.950_304_1 * b) / WHITE.1;
    let f = |t: f64| {
        if t > 0.008_856 {
            t.cbrt()
        } else {
            7.787 * t + 16.0 / 116.0
        }
    };
    [
        116.0 * f(y) - 16.0,
        500.0 * (f(x) - f(y)),
        200.0 * (f(y) - f(z)),
    ]
}

/// The sRGB channels (0 to 1, unclamped) of a CIE L\*a\*b\* colour.
#[expect(clippy::many_single_char_names, reason = "the formula's own names")]
fn from_lab([l, a, b]: [f64; 3]) -> [f64; 3] {
    let fy = (l + 16.0) / 116.0;
    let (fx, fz) = (fy + a / 500.0, fy - b / 200.0);
    let inverse = |f: f64| {
        if f > 6.0 / 29.0 {
            f * f * f
        } else {
            (f - 16.0 / 116.0) / 7.787
        }
    };
    let (x, y, z) = (inverse(fx) * WHITE.0, inverse(fy), inverse(fz) * WHITE.1);
    [
        encode(3.240_454_2 * x - 1.537_138_5 * y - 0.498_531_4 * z),
        encode(-0.969_266_0 * x + 1.876_010_8 * y + 0.041_556_0 * z),
        encode(0.055_643_4 * x - 0.204_025_9 * y + 1.057_225_2 * z),
    ]
}

/// sRGB channels (0 to 1) as an opaque `0xRRGGBBff`.
fn pack(rgb: [f64; 3]) -> u32 {
    rgb.iter().fold(0, |packed, &v| {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "clamped to 0..=255"
        )]
        let byte = (v.clamp(0.0, 1.0) * 255.0).round() as u32;
        (packed << 8) | byte
    }) << 8
        | 0xff
}

/// The opaque colour of `c`'s hue at lightness `l`, its chroma cut as
/// far as sRGB needs (the hue kept).
#[expect(clippy::many_single_char_names, reason = "the formula's own names")]
pub(super) fn with_lightness(c: u32, l: f64) -> u32 {
    let [_, a, b] = lab(c);
    let fits = |k: f64| {
        from_lab([l, a * k, b * k])
            .iter()
            .all(|v| (-0.000_5..=1.000_5).contains(v))
    };
    let k = if fits(1.0) {
        1.0
    } else {
        let (mut low, mut high) = (0.0, 1.0);
        for _ in 0..24 {
            let mid = f64::midpoint(low, high);
            if fits(mid) {
                low = mid;
            } else {
                high = mid;
            }
        }
        low
    };
    pack(from_lab([l, a * k, b * k]))
}

/// CIE LCh(ab) hue (degrees) and chroma of `c`.
pub fn hue(c: u32) -> (f64, f64) {
    let [_, a, b] = lab(c);
    (b.atan2(a).to_degrees().rem_euclid(360.0), a.hypot(b))
}

/// The opaque colour of CIE LCh(ab) lightness `l`, hue `h` (degrees) and
/// chroma `c`, if sRGB has it.
fn lch(l: f64, h: f64, c: f64) -> Option<u32> {
    let (sin, cos) = h.to_radians().sin_cos();
    let rgb = from_lab([l, c * cos, c * sin]);
    rgb.iter()
        .all(|v| (-0.000_5..=1.000_5).contains(v))
        .then(|| pack(rgb))
}

/// The CIEDE2000 difference of two colours (their alpha ignored).
#[expect(clippy::many_single_char_names, reason = "the formula's own names")]
pub fn delta(x: u32, y: u32) -> f64 {
    let ([l1, a1, b1], [l2, a2, b2]) = (lab(x), lab(y));
    let c_bar = f64::midpoint(a1.hypot(b1), a2.hypot(b2));
    let g = 0.5 * (1.0 - (c_bar.powi(7) / (c_bar.powi(7) + 25f64.powi(7))).sqrt());
    let (a1, a2) = (a1 * (1.0 + g), a2 * (1.0 + g));
    let (c1, c2) = (a1.hypot(b1), a2.hypot(b2));
    let angle = |b: f64, a: f64| {
        if a == 0.0 && b == 0.0 {
            0.0
        } else {
            b.atan2(a).to_degrees().rem_euclid(360.0)
        }
    };
    let (h1, h2) = (angle(b1, a1), angle(b2, a2));
    let dh = if c1 * c2 == 0.0 {
        0.0
    } else if (h2 - h1).abs() <= 180.0 {
        h2 - h1
    } else if h2 > h1 {
        h2 - h1 - 360.0
    } else {
        h2 - h1 + 360.0
    };
    let d_l = l2 - l1;
    let d_c = c2 - c1;
    let d_h = 2.0 * (c1 * c2).sqrt() * (dh / 2.0).to_radians().sin();
    let l_bar = f64::midpoint(l1, l2);
    let c_bar = f64::midpoint(c1, c2);
    let h_bar = if c1 * c2 == 0.0 {
        h1 + h2
    } else if (h1 - h2).abs() <= 180.0 {
        f64::midpoint(h1, h2)
    } else if h1 + h2 < 360.0 {
        (h1 + h2 + 360.0) / 2.0
    } else {
        (h1 + h2 - 360.0) / 2.0
    };
    let t = 1.0 - 0.17 * (h_bar - 30.0).to_radians().cos()
        + 0.24 * (2.0 * h_bar).to_radians().cos()
        + 0.32 * (3.0 * h_bar + 6.0).to_radians().cos()
        - 0.20 * (4.0 * h_bar - 63.0).to_radians().cos();
    let d_theta = 30.0 * (-((h_bar - 275.0) / 25.0).powi(2)).exp();
    let r_c = 2.0 * (c_bar.powi(7) / (c_bar.powi(7) + 25f64.powi(7))).sqrt();
    let s_l = 1.0 + 0.015 * (l_bar - 50.0).powi(2) / (20.0 + (l_bar - 50.0).powi(2)).sqrt();
    let s_c = 1.0 + 0.045 * c_bar;
    let s_h = 1.0 + 0.015 * c_bar * t;
    let r_t = -(2.0 * d_theta).to_radians().sin() * r_c;
    let (l, c, h) = (d_l / s_l, d_c / s_c, d_h / s_h);
    (l * l + c * c + h * h + r_t * c * h).sqrt()
}

/// `c` (opaque) as a deuteranope sees it: Machado, Oliveira and Fernandes
/// (2009), full severity, on linear sRGB.
pub fn deutan(c: u32) -> u32 {
    const M: [[f64; 3]; 3] = [
        [0.367_322, 0.860_646, -0.227_968],
        [0.280_085, 0.672_501, 0.047_413],
        [-0.011_820, 0.042_940, 0.968_881],
    ];
    let rgb = [linear(c >> 24), linear(c >> 16), linear(c >> 8)];
    pack(M.map(|row| encode((row[0] * rgb[0] + row[1] * rgb[1] + row[2] * rgb[2]).clamp(0.0, 1.0))))
}
