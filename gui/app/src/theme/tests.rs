use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use binbun_gui_view::collab::{PALETTE, avatar_rgb};
use binbun_gui_view::settings::{Backdrop, Settings, Theme as Mode};

use super::*;
use crate::hex_view::BAND;

/// The bundled themes, by name, and whether each is dark.
const NAMES: &[(&str, bool)] = &[
    ("One Dark", true),
    ("One Light", false),
    ("Dark Modern", true),
    ("Light Modern", false),
    ("GitHub Dark", true),
    ("GitHub Dark Dimmed", true),
    ("GitHub Light", false),
    ("Catppuccin Mocha", true),
    ("Catppuccin Macchiato", true),
    ("Catppuccin Frappé", true),
    ("Catppuccin Latte", false),
    ("Gruvbox Dark", true),
    ("Gruvbox Light", false),
    ("Nord", true),
    ("Dracula", true),
    ("Alucard", false),
    ("Tokyo Night", true),
    ("Tokyo Night Storm", true),
    ("Tokyo Night Moon", true),
    ("Tokyo Night Day", false),
    ("Solarized Dark", true),
    ("Solarized Light", false),
    ("Monokai", true),
];

#[test]
fn every_bundled_theme_loads_without_problems() {
    let themes = Themes::new(None);
    let listed: Vec<(String, bool)> = themes
        .list()
        .into_iter()
        .map(|l| (l.name, l.dark))
        .collect();
    let wanted: Vec<(String, bool)> = NAMES.iter().map(|&(n, d)| (n.to_owned(), d)).collect();
    assert_eq!(listed, wanted);
    for &(name, dark) in NAMES {
        let loaded = themes.load(name, !dark);
        assert!(loaded.problems.is_empty(), "{name}: {:#?}", loaded.problems);
        assert_eq!(loaded.theme.dark, dark, "{name}");
        // Every role set by the file: none left as built on.
        let alone = build(
            &themes
                .chain(
                    bundled()
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, s)| s.clone())
                        .unwrap(),
                    None,
                )
                .0,
            None,
        );
        assert!(alone.1.is_empty(), "{name}: {:#?}", alone.1);
        assert_eq!(&alone.0, loaded.theme, "{name}");
    }
}

/// One Dark and One Light as binbun drew them before themes were files:
/// its constants, and the roles it derived from them.
#[expect(
    clippy::too_many_lines,
    reason = "two themes' constants, one line each"
)]
fn before(dark: bool) -> Vec<(&'static str, u32)> {
    let (one, players, panel): (Vec<(&str, u32)>, [u32; 4], u32) = if dark {
        (
            vec![
                ("--background", 0x3b41_4dff),
                ("--gap", 0x2125_2bff),
                ("--tab-bar", 0x2125_2bff),
                ("--panel", 0x2f34_3eff),
                ("--editor", 0x282c_33ff),
                ("--border", 0x464b_57ff),
                ("--border-variant", 0x363c_46ff),
                ("--border-focused", 0x4767_9eff),
                ("--element-hover", 0x363c_46ff),
                ("--element-selected", 0x454a_56ff),
                ("--text", 0xdce0_e5ff),
                ("--text-muted", 0xa9af_bcff),
                ("--text-placeholder", 0x878a_98ff),
                ("--accent", 0x74ad_e8ff),
                ("--editor-foreground", 0xacb2_beff),
                ("--line-number", 0x4e5a_5fff),
                ("--active-line-number", 0xd0d4_daff),
                ("--active-line", 0x2f34_3ebf),
                ("--selection", 0x74ad_e83d),
                ("--search-match", 0x74ad_e866),
                ("--active-match", 0xe8af_7466),
                ("--scrollbar-thumb", 0xc8cc_d44c),
                ("--scrollbar-track-border", 0x2e33_3cff),
                ("--error", 0xd072_77ff),
                ("--success", 0xa1c1_81ff),
                ("--arrow", 0xb157_4bff),
                ("--keyword", 0xb477_cfff),
                ("--type", 0x6eb4_bfff),
                ("--function", 0x73ad_e9ff),
                ("--parameter", 0xd072_77ff),
                ("--string", 0xa1c1_81ff),
                ("--number", 0xbf95_6aff),
                ("--constant", 0xdfc1_84ff),
                ("--comment", 0x5d63_6fff),
                ("--comment-doc", 0x878e_98ff),
                ("--hint", 0x788c_a6ff),
                ("--punctuation", 0xb2b9_c6ff),
                ("--punctuation-special", 0xb157_4bff),
                ("--embedded", 0xdce0_e5ff),
                ("--variable", 0xacb2_beff),
                ("--label", 0x74ad_e8ff),
            ],
            [0x74ad_e8ff, 0xb477_cfff, 0xdec1_84ff, 0xa1c1_81ff],
            0x2f34_3eff,
        )
    } else {
        (
            vec![
                ("--background", 0xdcdc_ddff),
                ("--gap", 0xdcdc_ddff),
                ("--tab-bar", 0xebeb_ecff),
                ("--panel", 0xebeb_ecff),
                ("--editor", 0xfafa_faff),
                ("--border", 0xc9c9_caff),
                ("--border-variant", 0xdfdf_e0ff),
                ("--border-focused", 0x7d82_e8ff),
                ("--element-hover", 0xdfdf_e0ff),
                ("--element-selected", 0xcaca_caff),
                ("--text", 0x2425_29ff),
                ("--text-muted", 0x5858_5aff),
                ("--text-placeholder", 0x7e80_86ff),
                ("--accent", 0x5c78_e2ff),
                ("--editor-foreground", 0x2425_29ff),
                ("--line-number", 0xb4b4_bbff),
                ("--active-line-number", 0x4445_4bff),
                ("--active-line", 0xebeb_ecbf),
                ("--selection", 0x5c78_e23d),
                ("--search-match", 0x5c79_e266),
                ("--active-match", 0xd0a9_2366),
                ("--scrollbar-thumb", 0x383a_414c),
                ("--scrollbar-track-border", 0xeeee_eeff),
                ("--error", 0xd361_51ff),
                ("--success", 0x669f_59ff),
                ("--arrow", 0xa488_19ff),
                ("--keyword", 0xa449_abff),
                ("--type", 0x3882_b7ff),
                ("--function", 0x5b79_e3ff),
                ("--parameter", 0xd360_4fff),
                ("--string", 0x649f_57ff),
                ("--number", 0xad6e_25ff),
                ("--constant", 0xc184_01ff),
                ("--comment", 0xa2a3_a7ff),
                ("--comment-doc", 0x7c7e_86ff),
                ("--hint", 0x7274_a7ff),
                ("--punctuation", 0x4d4f_52ff),
                ("--punctuation-special", 0xb92b_46ff),
                ("--embedded", 0x2425_29ff),
                ("--variable", 0x2425_29ff),
                ("--label", 0x5c78_e2ff),
            ],
            [0x5c78_e2ff, 0xa349_abff, 0xa488_19ff, 0x669f_59ff],
            0xebeb_ecff,
        )
    };
    let of = |role: &str| one.iter().find(|(r, _)| *r == role).map_or(0, |(_, c)| *c);
    // The roles binbun derived: `Theme::role`, `prefix`, `tint`, `lit`,
    // `lit_edge` and the verification chip as they were.
    let derived = [
        ("--mnemonic", of("--embedded")),
        ("--register", of("--type")),
        ("--address-function", of("--comment")),
        ("--address-code", of("--parameter")),
        ("--address-data", of("--comment-doc")),
        ("--address-unexplored", of("--constant")),
        ("--code-xref", of("--punctuation-special")),
        ("--data-xref", of("--comment-doc")),
        ("--tint-1", with_alpha(players[0], 0x30)),
        ("--tint-2", with_alpha(players[1], 0x30)),
        ("--tint-3", with_alpha(players[2], 0x30)),
        ("--tint-4", with_alpha(players[3], 0x30)),
        ("--lit", with_alpha(panel, 0x80)),
        ("--lit-edge", of("--border-focused")),
        ("--agreed", of("--success")),
    ];
    one.iter().copied().chain(derived).collect()
}

#[test]
fn one_dark_and_one_light_are_as_before() {
    let themes = Themes::new(None);
    for (name, dark) in [("One Dark", true), ("One Light", false)] {
        let loaded = themes.load(name, dark).theme;
        // As the file gives it, before the checks ([`derive`]).
        let theme = &resolve(&[sheet(name)], None).0;
        let expected = before(dark);
        // Every role but the branch-arrow palette, the finer roles (new
        // with theme files) and the computed ones (new with the design's
        // roles).
        let computed = ROLES
            .iter()
            .filter(|r| derive::computed(theme, r).is_some())
            .count();
        assert_eq!(expected.len() + 8 + PARENTS.len() + computed, ROLES.len());
        for (role, colour) in expected {
            assert_eq!(theme.by_name(role), Some(colour), "{name} {role}");
        }
        assert_eq!(theme.dark, dark);
        // The checks move only the roles that fail them.
        let moved: Vec<&str> = ROLES
            .iter()
            .copied()
            .filter(|r| theme.by_name(r) != loaded.by_name(r))
            .collect();
        let listed: Vec<&str> = ONE_MOVED
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, r)| *r)
            .collect();
        assert_eq!(moved, listed, "{name}");
        // Opaque, the window draws them unchanged.
        let (window, appearance) = loaded.for_window(Backdrop::Theme, 1.0);
        assert_eq!(&window, loaded);
        assert_eq!(appearance, WindowBackgroundAppearance::Opaque);
    }
}

const BODY: &[&str] = &["--text", "--editor-foreground"];
const CODE: &[&str] = &[
    "--keyword",
    "--type",
    "--function",
    "--parameter",
    "--string",
    "--number",
    "--constant",
    "--comment",
    "--comment-doc",
    "--hint",
    "--punctuation",
    "--punctuation-special",
    "--embedded",
    "--variable",
    "--label",
    "--mnemonic",
    "--register",
    "--address-function",
    "--address-code",
    "--address-data",
    "--address-unexplored",
    "--code-xref",
    "--data-xref",
    "--arrow-1",
    "--arrow-2",
    "--arrow-3",
    "--arrow-4",
    "--arrow-5",
    "--arrow-6",
    "--arrow-7",
    "--arrow-8",
    "--keyword-control",
    "--type-builtin",
    "--global",
    "--field",
    "--macro",
    "--operator",
    "--mnemonic-jump",
    "--mnemonic-call",
    "--mnemonic-return",
    "--mnemonic-nop",
];

/// Where an upstream theme's own colours fall short, measured: theme,
/// role, ratio against its editor. binbun keeps upstream colours as they
/// are (One Dark and One Light as binbun drew them before, its address
/// roles included: function addresses took the comment colour, code
/// xrefs the special punctuation). Every other theme's own roles reach
/// 3:1. The code's colours are the theme's own; the interface's text is
/// brought to 4.5:1 ([`derive`]), so `--text` is never short.
const SHORT: &[(&str, &str, f64)] = &[
    ("One Dark", "--comment", 2.32),
    ("One Dark", "--punctuation-special", 2.89),
    ("One Dark", "--address-function", 2.32),
    ("One Dark", "--code-xref", 2.89),
    ("One Light", "--comment", 2.41),
    ("One Light", "--address-function", 2.41),
    ("Catppuccin Mocha", "--hint", 2.46),
    ("Catppuccin Macchiato", "--hint", 2.38),
    ("Catppuccin Frappé", "--hint", 2.23),
    ("Catppuccin Latte", "--type", 2.31),
    ("Catppuccin Latte", "--string", 2.96),
    ("Catppuccin Latte", "--number", 2.64),
    ("Catppuccin Latte", "--constant", 2.64),
    ("Catppuccin Latte", "--hint", 1.91),
    ("Nord", "--comment", 2.43),
    ("Alucard", "--hint", 1.56),
    ("Tokyo Night", "--comment", 2.5),
    ("Tokyo Night", "--comment-doc", 2.5),
    ("Tokyo Night Storm", "--comment", 2.74),
    ("Tokyo Night Storm", "--comment-doc", 2.74),
    ("Tokyo Night Storm", "--punctuation-special", 2.9),
    ("Tokyo Night Moon", "--comment", 2.47),
    ("Tokyo Night Moon", "--comment-doc", 2.47),
    ("Tokyo Night Moon", "--hint", 2.12),
    ("Tokyo Night Day", "--editor-foreground", 3.57),
    ("Tokyo Night Day", "--comment", 2.33),
    ("Tokyo Night Day", "--comment-doc", 2.33),
    ("Solarized Dark", "--comment", 2.79),
    ("Solarized Light", "--editor-foreground", 4.13),
    ("Solarized Light", "--string", 2.93),
    ("Solarized Light", "--constant", 2.98),
    ("Solarized Light", "--comment", 2.48),
    ("Solarized Light", "--hint", 2.74),
    ("Solarized Light", "--keyword-control", 2.97),
    ("Solarized Light", "--operator", 2.97),
];

#[test]
fn bundled_themes_keep_text_and_code_readable() {
    let themes = Themes::new(None);
    let mut found = Vec::new();
    for &(name, dark) in NAMES {
        let theme = themes.load(name, dark).theme;
        let bg = theme.editor;
        assert_eq!(bg & 0xff, 0xff, "{name}'s editor is opaque");
        for (roles, least) in [(BODY, 4.5), (CODE, 3.0)] {
            for &role in roles {
                let ratio = contrast(theme.by_name(role).unwrap(), bg);
                if ratio < least {
                    found.push((name, role, (ratio * 100.0).round() / 100.0));
                }
            }
        }
    }
    let listed: Vec<(&str, &str, f64)> = SHORT.to_vec();
    assert_eq!(
        found, listed,
        "measured shortfalls differ from the listed ones"
    );
}

#[test]
fn a_switch_reads_off_and_on_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let (track, knob) = t.switch_off();
        let mut fail = |what: String| found.push(format!("{name} {what}"));
        // Off, the track stands out on every surface a switch sits on and
        // the knob on the track; on, the knob on the accent.
        for &(ground, g) in &surfaces(t)[..3] {
            let ratio = contrast(track, g);
            if ratio < SWITCH_CONTRAST {
                fail(format!("off track on {ground}: {ratio:.2}"));
            }
        }
        let off = contrast(knob, track);
        if off < SWITCH_CONTRAST {
            fail(format!("knob on the off track: {off:.2}"));
        }
        let on = contrast(knob, over(t.accent, solid(t.panel)));
        if on < SWITCH_CONTRAST {
            fail(format!("knob on the accent: {on:.2}"));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// A scratch folder of this process's, removed when dropped.
struct Scratch(PathBuf);

/// CIE L*a*b* (D65) of an opaque sRGB colour.
fn lab(colour: u32) -> [f64; 3] {
    let linear = |shift: u32| {
        let value = f64::from((colour >> shift) & 0xff) / 255.0;
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let (red, green, blue) = (linear(24), linear(16), linear(8));
    let x_n = (0.4124 * red + 0.3576 * green + 0.1805 * blue) / 0.950_47;
    let y_n = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    let z_n = (0.0193 * red + 0.1192 * green + 0.9505 * blue) / 1.088_83;
    let curve = |ratio: f64| {
        if ratio > 0.008_856 {
            ratio.cbrt()
        } else {
            7.787 * ratio + 16.0 / 116.0
        }
    };
    [
        116.0 * curve(y_n) - 16.0,
        500.0 * (curve(x_n) - curve(y_n)),
        200.0 * (curve(y_n) - curve(z_n)),
    ]
}

#[test]
fn branch_arrows_are_eight_distinct_colours_neighbours_apart() {
    let themes = Themes::new(None);
    for &(name, dark) in NAMES {
        let arrows = themes.load(name, dark).theme.arrows();
        for (k, &c) in arrows.iter().enumerate() {
            assert_eq!(c & 0xff, 0xff, "{name} --arrow-{} is opaque", k + 1);
            assert!(
                !arrows[..k].contains(&c),
                "{name} --arrow-{} repeats",
                k + 1
            );
            // Lanes repeat: the eighth's neighbour is the first.
            let next = arrows[(k + 1) % 8];
            let [l1, a1, b1] = lab(c);
            let [l2, a2, b2] = lab(next);
            let delta = ((l1 - l2).powi(2) + (a1 - a2).powi(2) + (b1 - b2).powi(2)).sqrt();
            assert!(
                delta >= 20.0,
                "{name} --arrow-{} and its neighbour: ΔE {delta:.1}",
                k + 1
            );
        }
    }
}

#[test]
fn the_feature_maps_kinds_are_distinct_colours_off_the_panel() {
    let themes = Themes::new(None);
    let delta = |x: u32, y: u32| {
        let [l1, a1, b1] = lab(x);
        let [l2, a2, b2] = lab(y);
        ((l1 - l2).powi(2) + (a1 - a2).powi(2) + (b1 - b2).powi(2)).sqrt()
    };
    let mut found = Vec::new();
    for &(name, dark) in NAMES {
        let theme = themes.load(name, dark).theme;
        // As the strip draws them: at the bands' alpha over the panel.
        let panel = solid(theme.panel);
        let drawn = |c: u32| over(with_alpha(c, BAND), panel);
        let colours: Vec<(Feature, u32)> = Feature::ALL
            .iter()
            .map(|&k| (k, drawn(theme.feature(k))))
            .collect();
        for (i, &(kind, c)) in colours.iter().enumerate() {
            let on_panel = delta(c, panel);
            if on_panel < 15.0 {
                found.push(format!("{name} {kind:?} on the panel: ΔE {on_panel:.1}"));
            }
            for &(other, d) in &colours[..i] {
                let apart = delta(c, d);
                if apart < 15.0 {
                    found.push(format!("{name} {kind:?} and {other:?}: ΔE {apart:.1}"));
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_graphs_branches_are_a_green_and_a_red_in_every_theme() {
    let themes = Themes::new(None);
    // CIE L*a*b* hue angle (degrees) and chroma.
    let hue = |c: u32| {
        let [_, a, b] = lab(c);
        (b.atan2(a).to_degrees().rem_euclid(360.0), a.hypot(b))
    };
    let mut found = Vec::new();
    for &(name, dark) in NAMES {
        let theme = themes.load(name, dark).theme;
        let (taken, chroma) = hue(theme.branch_taken);
        if !(100.0..=170.0).contains(&taken) || chroma < 25.0 {
            found.push(format!("{name} taken: hue {taken:.0}, chroma {chroma:.0}"));
        }
        let (not_taken, chroma) = hue(theme.branch_not_taken);
        if (45.0..345.0).contains(&not_taken) || chroma < 25.0 {
            found.push(format!(
                "{name} not taken: hue {not_taken:.0}, chroma {chroma:.0}"
            ));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// A bundled theme's file, by name.
fn sheet(name: &str) -> Sheet {
    bundled()
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, s)| s.clone())
        .unwrap()
}

/// The roles the checks move in the default themes ([`derive`]): what
/// One Dark and One Light give and fails. One Dark: its placeholder text
/// (2.99:1 on the title bar), its red and its blue as information (3.10:1
/// and 4.34:1 on the title and status bars), its focus ring (below 3:1),
/// its hover (too near the resting fill), its green (told apart from the
/// lighter red by a
/// deuteranope); added and removed follow green and red. One Light: the
/// same, and its links (2.92:1), its amber, and its greens and reds, all
/// below 4.5:1 (its green 2.30:1) on its surfaces. Both: the danger fill
/// (their red, which white does not read on: 3.30:1 and 3.75:1)
/// darkened; what floats (their panel) lighter, off the panel and the
/// chrome (One Light's between its panel and its near-white editor), and
/// One Light's floating edge darker, seen where its shadow shades the
/// panel. One Light's stop line, its accent's blue a step off its
/// selection and search matches, lies darker than its editor: its
/// placeholder text a hair darker still, and its breakpoint (its red,
/// 2.73:1 there) darker.
const ONE_MOVED: &[(&str, &str)] = &[
    ("One Dark", "--border-focused"),
    ("One Dark", "--element-hover"),
    ("One Dark", "--text-placeholder"),
    ("One Dark", "--error"),
    ("One Dark", "--success"),
    ("One Dark", "--elevated"),
    ("One Dark", "--info"),
    ("One Dark", "--created"),
    ("One Dark", "--deleted"),
    ("One Dark", "--danger"),
    ("One Light", "--border-focused"),
    ("One Light", "--element-hover"),
    ("One Light", "--text-placeholder"),
    ("One Light", "--error"),
    ("One Light", "--success"),
    ("One Light", "--agreed"),
    ("One Light", "--branch-taken"),
    ("One Light", "--branch-not-taken"),
    ("One Light", "--elevated"),
    ("One Light", "--border-elevated"),
    ("One Light", "--text-accent"),
    ("One Light", "--warning"),
    ("One Light", "--info"),
    ("One Light", "--created"),
    ("One Light", "--deleted"),
    ("One Light", "--modified"),
    ("One Light", "--conflict"),
    ("One Light", "--danger"),
    ("One Light", "--breakpoint"),
];

/// Every bundled theme, as the window draws it.
fn every_theme() -> Vec<(&'static str, &'static Theme)> {
    let themes = Themes::new(None);
    NAMES
        .iter()
        .map(|&(name, dark)| (name, themes.load(name, dark).theme))
        .collect()
}

/// The opaque surfaces text and controls are drawn on: the editor, the
/// panel, what floats, the title and status bars.
fn surfaces(t: &Theme) -> [(&'static str, u32); 4] {
    [
        ("editor", solid(t.editor)),
        ("panel", solid(t.panel)),
        ("elevated", solid(t.elevated)),
        ("background", solid(t.background)),
    ]
}

#[test]
fn text_reads_on_every_surface_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let selected = over(t.element_selected, solid(t.panel));
        let mut grounds = surfaces(t).to_vec();
        grounds.push(("selected row", selected));
        for (role, c, least) in [
            ("--text", t.text, derive::TEXT),
            ("--text-muted", t.text_muted, derive::TEXT),
            ("--text-placeholder", t.text_placeholder, derive::NON_TEXT),
        ] {
            for &(ground, g) in &grounds {
                if ground == "selected row" && role != "--text" {
                    continue;
                }
                let ratio = contrast(c, g);
                if ratio < least {
                    found.push(format!("{name} {role} on {ground}: {ratio:.2}"));
                }
            }
        }
        // Links and mentions are text in the accent.
        for &(ground, g) in &surfaces(t)[..3] {
            let ratio = contrast(t.text_accent, g);
            if ratio < derive::TEXT {
                found.push(format!("{name} --text-accent on {ground}: {ratio:.2}"));
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn adjacent_surfaces_are_apart_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let apart = derive::delta(solid(t.panel), solid(t.editor));
        if apart < derive::SURFACE_STEP {
            found.push(format!("{name} panel and editor: ΔE00 {apart:.2}"));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// The themes whose levels are too close for what floats to be a surface
/// step off the editor, the panel and the chrome on both sides of its
/// fill (their editor near white), its fill 1.5 off each
/// ([`derive::FLOAT_STEP_SQUEEZED`]).
const FLOAT_SQUEEZED: &[&str] = &["One Light"];

/// The themes whose levels are closer still (a white editor and a white or
/// near-white chrome): no fill no darker than their panel and chrome is
/// 1.5 off each, so it is as far off its nearest as they allow.
const FLOAT_FLAT: &[&str] = &["Light Modern", "GitHub Light"];

#[test]
fn what_floats_stands_off_every_surface_under_it_in_every_theme() {
    // A menu, a submenu, a popover, a tooltip or a dialog is a surface
    // step (ΔE00 2) off every surface it floats over: the editor, the
    // panel, the title and status bars. Where a light theme's levels are
    // too close for 2 on both sides of it, its fill sits between them,
    // never darker than the panel or the chrome, 1.5 off each (its edge
    // and its shadow carry the rest); where they are closer still, as far
    // off its nearest as they allow.
    let (mut squeezed, mut flat, mut found) = (Vec::new(), Vec::new(), Vec::new());
    for (name, t) in every_theme() {
        let fill = solid(t.elevated);
        let under = [
            ("editor", solid(t.editor)),
            ("panel", solid(t.panel)),
            ("chrome", solid(t.background)),
        ];
        let least = |c: u32| {
            under
                .iter()
                .map(|&(_, g)| derive::delta(c, g))
                .fold(f64::INFINITY, f64::min)
        };
        if least(fill) >= derive::SURFACE_STEP {
            continue;
        }
        for &(ground, g) in &under[1..] {
            if derive::lab(fill)[0] < derive::lab(g)[0] - 0.5 {
                found.push(format!(
                    "{name}: what floats (#{fill:08x}) darker than the {ground} (#{g:08x})"
                ));
            }
        }
        if least(fill) >= derive::FLOAT_STEP_SQUEEZED {
            squeezed.push(name);
            continue;
        }
        flat.push(name);
        // No grey from the panel's and the chrome's lightness up is
        // farther off its nearest surface.
        let from = derive::lab(under[1].1)[0]
            .max(derive::lab(under[2].1)[0])
            .min(100.0);
        let best = (0..=400)
            .map(|k| from + f64::from(k) * 0.25)
            .take_while(|l| *l <= 100.0)
            .map(|l| least(derive::with_lightness(fill, l)))
            .fold(0.0, f64::max);
        if least(fill) + 0.05 < best {
            found.push(format!(
                "{name}: what floats {:.2} off its nearest, {best:.2} possible",
                least(fill)
            ));
        }
    }
    assert_eq!(squeezed, FLOAT_SQUEEZED);
    assert_eq!(flat, FLOAT_FLAT);
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_edge_of_what_floats_is_seen_in_every_theme() {
    // Opaque, a surface step off its fill and off every surface it floats
    // over, bare and as the shadow shades it just past the edge: where
    // the fill nears the surface under it, the edge is the cue.
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let edge = t.border_elevated;
        if solid(edge) != edge {
            found.push(format!("{name}: --border-elevated translucent"));
        }
        let under = [t.editor, t.panel, t.background].map(solid);
        for g in derive::edge_grounds(solid(t.elevated), under, t.dark) {
            let apart = derive::delta(edge, g);
            if apart < derive::SURFACE_STEP {
                found.push(format!(
                    "{name}: --border-elevated on #{g:08x}: ΔE00 {apart:.2}"
                ));
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// The loudest a pane's edge (`--border`, which labelled controls share)
/// may be on the panel and the editor, WCAG contrast. The themes' norm is
/// about 1.4:1 (One Dark 1.43, One Light 1.39, GitHub Light 1.35;
/// Catppuccin's and Dracula's own Zed ports 1.3 to 1.5), the loudest of
/// the others GitHub Dark Dimmed's 1.88; at 3:1 an edge alone marks a
/// control (a checkbox, the focus ring), so a pane's must stay well under
/// it: Dracula's purple (6.55:1) and Catppuccin's surface2 (2.5 to 2.6:1)
/// drew panes and buttons louder than the code.
const PANE_EDGE_LOUDEST: f64 = 2.0;

#[test]
fn a_panes_edge_is_quiet_but_there_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        for (ground, g) in [("panel", solid(t.panel)), ("editor", solid(t.editor))] {
            let drawn = over(t.border, g);
            // Seen at least as a surface step (CIEDE2000, as contrast
            // understates dark lines on dark grounds): a menu over a panel
            // of its own colour has no other edge.
            let apart = derive::delta(drawn, g);
            let ratio = contrast(t.border, g);
            if apart < derive::SURFACE_STEP || ratio > PANE_EDGE_LOUDEST {
                found.push(format!(
                    "{name} --border on the {ground}: ΔE00 {apart:.1}, {ratio:.2}:1"
                ));
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_control_looks_like_one_at_rest_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let panel = solid(t.panel);
        let mut fail = |what: String| found.push(format!("{name} {what}"));
        // A labelled control at rest (a secondary button, an unchosen
        // segment, a dropdown) shows by its fill, a surface step off every
        // surface it sits on, and its label (the text, or the muted text)
        // reads on that fill. Its edge is the panes' (`--border-control`
        // falls back on `--border`): no floor, the label identifies it.
        for &(ground, g) in &surfaces(t)[..3] {
            let fill = over(t.element, g);
            let apart = derive::delta(fill, g);
            if apart < derive::SURFACE_STEP {
                fail(format!("resting fill on {ground}: ΔE00 {apart:.2}"));
            }
            for (what, c) in [("label", t.text), ("muted label", t.text_muted)] {
                let ratio = contrast(c, fill);
                if ratio < derive::TEXT {
                    fail(format!(
                        "{what} on the resting fill on {ground}: {ratio:.2}"
                    ));
                }
            }
        }
        // The primary button's fill (the accent) and the focus ring on
        // every surface.
        for &(ground, g) in &surfaces(t)[..3] {
            for (what, c) in [
                ("--border-focused", t.border_focused),
                ("--accent", t.accent),
            ] {
                let ratio = contrast(c, g);
                if ratio < derive::NON_TEXT {
                    fail(format!("{what} on {ground}: {ratio:.2}"));
                }
            }
        }
        // What is written on the accent reads.
        let on = contrast(t.on_accent, over(t.accent, panel));
        if on < derive::TEXT {
            fail(format!("--on-accent: {on:.2}"));
        }
        // A checkbox at rest, whose edge is its only cue: binbun's own
        // (`ui::checkbox`, Review's and the pathfinder's), a square icon in
        // the muted text, checked in the accent, on every surface. No
        // widget relies on GPUI Kit's `input` colour (the panes' quiet edge)
        // for one.
        for &(ground, g) in &surfaces(t)[..3] {
            for (what, c) in [
                ("an unchecked icon box", t.text_muted),
                ("a checked box", t.accent),
            ] {
                let ratio = contrast(c, g);
                if ratio < derive::NON_TEXT {
                    fail(format!("{what} on {ground}: {ratio:.2}"));
                }
            }
        }
        // Resting, hovered and selected are three states.
        let resting = over(t.element, panel);
        let hovered = over(t.element_hover, panel);
        let selected = over(t.element_selected, panel);
        for (what, x, y, least) in [
            (
                "hovered and the panel",
                hovered,
                panel,
                derive::SURFACE_STEP,
            ),
            ("hovered and resting", hovered, resting, derive::HOVER_STEP),
            (
                "selected and hovered",
                selected,
                hovered,
                derive::SURFACE_STEP,
            ),
            (
                "selected and resting",
                selected,
                resting,
                derive::SURFACE_STEP,
            ),
            ("selected and the panel", selected, panel, derive::WASH_STEP),
            (
                "selected and the editor",
                selected,
                solid(t.editor),
                derive::WASH_STEP,
            ),
        ] {
            let apart = derive::delta(x, y);
            if apart < least {
                fail(format!("{what}: ΔE00 {apart:.2}"));
            }
        }
        // Disabled is not resting: no fill (the resting fill is a step off
        // the surface, above) and the placeholder's text against the
        // text.
        let quiet = derive::delta(over(t.text_placeholder, panel), over(t.text, panel));
        if quiet < derive::WASH_STEP {
            fail(format!("disabled and resting text: ΔE00 {quiet:.2}"));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn meanings_hold_in_every_theme() {
    use derive::Meaning::{Amber, Blue, Green, Red};
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let mut fail = |what: String| found.push(format!("{name} {what}"));
        // Of their meaning's hue, and readable as text wherever status is
        // written; the graph's edges as marks.
        for (role, c, meaning, least) in [
            ("--error", t.error, Red, derive::TEXT),
            ("--deleted", t.deleted, Red, derive::TEXT),
            ("--success", t.success, Green, derive::TEXT),
            ("--created", t.created, Green, derive::TEXT),
            ("--agreed", t.agreed, Green, derive::TEXT),
            ("--warning", t.warning, Amber, derive::TEXT),
            ("--modified", t.modified, Amber, derive::TEXT),
            ("--conflict", t.conflict, Amber, derive::TEXT),
            ("--info", t.info, Blue, derive::TEXT),
            ("--branch-taken", t.branch_taken, Green, derive::NON_TEXT),
            (
                "--branch-not-taken",
                t.branch_not_taken,
                Red,
                derive::NON_TEXT,
            ),
        ] {
            if !meaning.holds(solid(c)) {
                let (h, chroma) = derive::hue(solid(c));
                fail(format!(
                    "{role} is not {meaning:?}: hue {h:.0}, chroma {chroma:.0}"
                ));
            }
            let branch = role.starts_with("--branch");
            for (ground, g) in surfaces(t) {
                if branch && ground == "elevated" {
                    continue;
                }
                let ratio = contrast(c, g);
                if ratio < least {
                    fail(format!("{role} on {ground}: {ratio:.2}"));
                }
            }
        }
        // The pairs told apart, by everyone and by a deuteranope.
        for (pair, green, red) in [
            ("success and error", t.success, t.error),
            ("added and removed", t.created, t.deleted),
            ("taken and not taken", t.branch_taken, t.branch_not_taken),
        ] {
            let (green, red) = (solid(green), solid(red));
            let apart = derive::delta(green, red);
            let deutan = derive::delta(derive::deutan(green), derive::deutan(red));
            if apart < derive::PAIR_APART || deutan < derive::PAIR_APART_DEUTAN {
                fail(format!(
                    "{pair}: ΔE00 {apart:.1}, as a deuteranope {deutan:.1}"
                ));
            }
        }
        // The washes that carry a meaning are seen and not taken for one
        // another; the text on them reads.
        let editor = solid(t.editor);
        let selection = over(t.selection, editor);
        let search = over(t.search_match, editor);
        let current = over(t.active_match, editor);
        for (what, x, y) in [
            ("the selection on the editor", selection, editor),
            ("a search match on the editor", search, editor),
            ("a search match and the selection", search, selection),
            ("the current match on the editor", current, editor),
            ("the current match and a search match", current, search),
        ] {
            let apart = derive::delta(x, y);
            if apart < derive::WASH_STEP {
                fail(format!("{what}: ΔE00 {apart:.2}"));
            }
        }
        for (role, c) in [
            ("--created", t.created),
            ("--deleted", t.deleted),
            ("--modified", t.modified),
        ] {
            for (ground, g) in [("editor", editor), ("panel", solid(t.panel))] {
                let washed = over(t.wash(c), g);
                let apart = derive::delta(washed, g);
                let text = contrast(t.text, washed);
                if apart < derive::WASH_STEP || text < derive::TEXT {
                    fail(format!(
                        "{role}'s wash on the {ground}: ΔE00 {apart:.2}, text {text:.2}"
                    ));
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// A table's striped rows: seen on the panel, never loud; its text
/// readable; the changed wash a tag's step off it and the stop line a
/// wash step off it, as on the panel.
#[test]
fn table_stripes_hold_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let mut fail = |what: String| found.push(format!("{name} {what}"));
        let panel = solid(t.panel);
        let stripe = solid(t.row_stripe);
        let apart = derive::delta(stripe, panel);
        if !(derive::STRIPE_STEP..=derive::STRIPE_MOST).contains(&apart) {
            fail(format!("--row-stripe off the panel: ΔE00 {apart:.2}"));
        }
        for (what, ink, floor) in [
            ("text", t.text, derive::TEXT),
            ("muted text", t.text_muted, derive::TEXT),
            ("placeholder text", t.text_placeholder, derive::NON_TEXT),
        ] {
            let ratio = contrast(ink, stripe);
            if ratio < floor {
                fail(format!("{what} on --row-stripe: {ratio:.2}"));
            }
        }
        let changed = derive::delta(over(tag_wash(t.modified), stripe), stripe);
        if changed < derive::SURFACE_STEP {
            fail(format!(
                "the changed wash on --row-stripe: ΔE00 {changed:.2}"
            ));
        }
        let line = derive::delta(over(t.debug_line, panel), stripe);
        if line < derive::WASH_STEP {
            fail(format!("--debug-line and --row-stripe: ΔE00 {line:.2}"));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_debuggers_rows_and_breakpoints_hold_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let mut fail = |what: String| found.push(format!("{name} {what}"));
        let editor = solid(t.editor);
        let line = over(t.debug_line, editor);
        let frame = over(t.debug_frame_line, editor);
        // The stop line: seen at a glance on the code, never taken for one
        // of the washes it replaces on its row; of the accent's hue
        // (binbun's "current"), as no bundled theme sets it.
        let washes = derive::code_washes(t, editor);
        for (what, w) in [
            "the editor",
            "the selection",
            "a search match",
            "the current match",
            "the provenance wash",
            "the lit function",
        ]
        .into_iter()
        .zip([editor].into_iter().chain(washes))
        {
            let apart = derive::delta(line, w);
            let least = if w == editor {
                derive::LINE_STEP
            } else {
                derive::WASH_STEP
            };
            if apart < least {
                fail(format!("--debug-line and {what}: ΔE00 {apart:.2}"));
            }
        }
        let (accent, accent_chroma) = derive::hue(solid(t.accent));
        // The Origin panel's wash, of the accent's hue as the stop line:
        // found on the code, never taken for the stop line.
        let origin = over(t.origin, editor);
        for (what, w) in [("the editor", editor), ("--debug-line", line)] {
            let apart = derive::delta(origin, w);
            if apart < derive::WASH_STEP {
                fail(format!("--origin and {what}: ΔE00 {apart:.2}"));
            }
        }
        let (hue, chroma) = derive::hue(line);
        let turned = (hue - accent + 180.0).rem_euclid(360.0) - 180.0;
        // Rounded to sRGB's bytes, a chroma a hair under the least.
        if turned.abs() > 10.0 || chroma < derive::LINE_CHROMA.min(accent_chroma) - 1.0 {
            fail(format!(
                "--debug-line is not the accent's hue: turned {turned:.0}°, chroma {chroma:.0}"
            ));
        }
        // A caller frame's: paler, a step off the editor and the stop line.
        for (what, w) in [("the editor", editor), ("--debug-line", line)] {
            let apart = derive::delta(frame, w);
            if apart < derive::SURFACE_STEP {
                fail(format!("--debug-frame-line and {what}: ΔE00 {apart:.2}"));
            }
        }
        // On a graph's block (its fill, the code's there), as on the
        // editor: the stop line found, a caller's a step off both.
        let block = solid(t.graph_surfaces().1);
        let on_block = over(t.debug_line, block);
        let frame_on_block = over(t.debug_frame_line, block);
        let apart = derive::delta(on_block, block);
        if apart < derive::LINE_STEP {
            fail(format!("--debug-line and a graph block: ΔE00 {apart:.2}"));
        }
        for (what, w) in [("a graph block", block), ("--debug-line on it", on_block)] {
            let apart = derive::delta(frame_on_block, w);
            if apart < derive::SURFACE_STEP {
                fail(format!(
                    "--debug-frame-line on a graph block and {what}: ΔE00 {apart:.2}"
                ));
            }
        }
        if derive::delta(frame, editor) >= derive::delta(line, editor) {
            fail("--debug-frame-line is not paler than --debug-line".to_owned());
        }
        // The text on both reads; secondary text at 3:1.
        for (ground, g) in [("--debug-line", line), ("--debug-frame-line", frame)] {
            for (role, c, least) in [
                ("--text", t.text, derive::TEXT),
                ("--text-muted", t.text_muted, derive::NON_TEXT),
                ("--text-placeholder", t.text_placeholder, derive::NON_TEXT),
            ] {
                let ratio = contrast(c, g);
                if ratio < least {
                    fail(format!("{role} on {ground}: {ratio:.2}"));
                }
            }
        }
        // A breakpoint: red, a mark beside the code (on the stop's row
        // where it was hit, on a caller's) and in a panel.
        if !derive::Meaning::Red.holds(solid(t.breakpoint)) {
            let (h, chroma) = derive::hue(solid(t.breakpoint));
            fail(format!(
                "--breakpoint is not red: hue {h:.0}, chroma {chroma:.0}"
            ));
        }
        let rows = [("--debug-line", line), ("--debug-frame-line", frame)];
        for &(ground, g) in surfaces(t)[..2].iter().chain(&rows) {
            let ratio = contrast(t.breakpoint, g);
            if ratio < derive::NON_TEXT {
                fail(format!("--breakpoint on {ground}: {ratio:.2}"));
            }
            // The pc's arrow, the accent made a mark, on the same.
            let ratio = contrast(t.pc_arrow, g);
            if ratio < derive::NON_TEXT {
                fail(format!("the pc's arrow on {ground}: {ratio:.2}"));
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// Someone else's stop line, followed, in their avatar's hue
/// ([`derive::someones_line`]). For every avatar colour, in every theme,
/// it is found and never taken for this window's own stop line, its text
/// reads, and their arrow ([`derive::mark_on`]) is a mark on it, of their
/// hue.
#[test]
fn someones_stop_line_holds_for_every_avatar_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let editor = solid(t.editor);
        let line = over(t.debug_line, editor);
        for slot in 0..PALETTE {
            let mut fail = |what: String| found.push(format!("{name} avatar {slot}: {what}"));
            let theirs = (avatar_rgb(slot, t.dark) << 8) | 0xff;
            let band = derive::someones_line(t, editor, theirs);
            let (want, _) = derive::hue(theirs);
            let (got, chroma) = derive::hue(band);
            let turned = (got - want + 180.0).rem_euclid(360.0) - 180.0;
            if turned.abs() > 10.0 && chroma > 2.0 {
                fail(format!(
                    "their line is not of their hue: turned {turned:.0}°"
                ));
            }
            let arrow = derive::mark_on(theirs, band);
            for (what, w) in [("the editor", editor), ("--debug-line", line)] {
                let apart = derive::delta(band, w);
                if apart < derive::WASH_STEP {
                    fail(format!("their line and {what}: ΔE00 {apart:.2}"));
                }
            }
            for (role, c, least) in [
                ("--text", t.text, derive::TEXT),
                ("--text-muted", t.text_muted, derive::NON_TEXT),
                ("--text-placeholder", t.text_placeholder, derive::NON_TEXT),
                ("their arrow", arrow, derive::NON_TEXT),
            ] {
                let ratio = contrast(c, band);
                if ratio < least {
                    fail(format!("{role} on their line: {ratio:.2}"));
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_checks_keep_what_passes_and_settle() {
    for (name, t) in every_theme() {
        // Adjusting an adjusted theme changes nothing: a user's theme
        // falling back on the default adjusts it once.
        let mut again = t.clone();
        derive::adjust(&mut again);
        assert_eq!(&again, t, "{name}");
    }
    // A colour that passes is drawn as the theme sets it.
    let mut passing = default_theme(true).clone();
    passing.error = 0xffa0_a0ff;
    passing.danger = 0xb020_20ff;
    derive::adjust(&mut passing);
    assert_eq!(passing.error, 0xffa0_a0ff);
    assert_eq!(passing.danger, 0xb020_20ff);
    // A meaning of the wrong hue takes the meaning's own colour; one too
    // faint is moved along its lightness, its hue kept.
    let mut wrong = default_theme(true).clone();
    wrong.success = 0x4488_ffff;
    wrong.error = 0x6020_20ff;
    wrong.danger = 0xffa0_a0ff;
    derive::adjust(&mut wrong);
    assert!(derive::Meaning::Green.holds(wrong.success));
    assert!(contrast(wrong.error, solid(wrong.background)) >= derive::TEXT);
    let (before, _) = derive::hue(0x6020_20ff);
    let (after, _) = derive::hue(wrong.error);
    assert!((before - after).abs() < 3.0, "{before} {after}");
    // A danger fill too pale for white is darkened, its hue kept.
    assert!(contrast(ON_DANGER, wrong.danger) >= derive::TEXT);
    let (before, _) = derive::hue(0xffa0_a0ff);
    let (after, _) = derive::hue(wrong.danger);
    assert!((before - after).abs() < 3.0, "{before} {after}");
}

#[test]
fn a_danger_button_is_a_red_fill_white_reads_on_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        let mut fail = |what: String| found.push(format!("{name} {what}"));
        if solid(t.danger) != t.danger {
            fail("--danger is translucent".to_owned());
        }
        if !derive::Meaning::Red.holds(t.danger) {
            let (h, chroma) = derive::hue(t.danger);
            fail(format!(
                "--danger is not red: hue {h:.0}, chroma {chroma:.0}"
            ));
        }
        // White reads on it, at rest and under the pointer.
        for (what, fill) in [("--danger", t.danger), ("its hover", t.danger_hover)] {
            let ratio = contrast(ON_DANGER, fill);
            if ratio < derive::TEXT {
                fail(format!("white on {what}: {ratio:.2}"));
            }
        }
        // It stands apart from every surface a button sits on.
        for &(ground, g) in &surfaces(t)[..3] {
            let apart = derive::delta(t.danger, g);
            if apart < derive::WASH_STEP {
                fail(format!("--danger on {ground}: ΔE00 {apart:.2}"));
            }
        }
        // Hovered, a step darker.
        let step = derive::delta(t.danger_hover, t.danger);
        if step < derive::SURFACE_STEP || lab(t.danger_hover)[0] >= lab(t.danger)[0] {
            fail(format!("the hover is not a step darker: ΔE00 {step:.2}"));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_tags_text_reads_on_its_wash_in_every_theme() {
    let mut found = Vec::new();
    for (name, t) in every_theme() {
        // Every tone a tag takes (`ui::tag`): the statuses' colours, the
        // muted text (a plain state, closed) and the placeholder's (a
        // state that asks nothing, secondary text), each its wash under
        // its ink, an ink of its hue.
        let tags = &t.tags;
        for (tone, c, ink, least) in [
            ("--info", t.info, tags.info, derive::TEXT),
            ("--success", t.success, tags.success, derive::TEXT),
            ("--agreed", t.agreed, tags.agreed, derive::TEXT),
            ("--error", t.error, tags.error, derive::TEXT),
            ("--warning", t.warning, tags.warning, derive::TEXT),
            ("--conflict", t.conflict, tags.conflict, derive::TEXT),
            ("--text-muted", t.text_muted, tags.muted, derive::TEXT),
            (
                "--text-placeholder",
                t.text_placeholder,
                tags.faint,
                derive::NON_TEXT,
            ),
        ] {
            let (hue, chroma) = derive::hue(solid(c));
            let (ink_hue, _) = derive::hue(solid(ink));
            let turned = (hue - ink_hue + 180.0).rem_euclid(360.0) - 180.0;
            if chroma >= derive::MEANING_CHROMA && turned.abs() > 5.0 {
                found.push(format!("{name} {tone}'s ink turned {turned:.0}°"));
            }
            for (ground, g) in surfaces(t) {
                let wash = over(tag_wash(c), g);
                let apart = derive::delta(wash, g);
                let ratio = contrast(ink, wash);
                if apart < derive::SURFACE_STEP || ratio < least {
                    found.push(format!(
                        "{name} {tone}'s tag on the {ground}: ΔE00 {apart:.2}, text {ratio:.2}"
                    ));
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("binbun-themes-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, file: &str, text: &str) {
        fs::write(self.0.join(file), text).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_user_theme_overrides_its_import_and_reloads_when_saved() {
    let scratch = Scratch::new("user");
    scratch.write(
        "mine.css",
        "@import \"Dark Modern\";\n:root {\n  --name: \"Mine\";\n  --keyword: #ff0000;\n  --type: nonsense;\n}\n",
    );
    let mut themes = Themes::new(Some(scratch.0.clone()));
    let base = themes.load("Dark Modern", true).theme;
    let mine = themes.load("mine", true);
    assert_eq!(mine.theme.keyword, 0xff00_00ff);
    // The unusable value falls back to the base's, said where it is.
    assert_eq!(mine.theme.type_, base.type_);
    assert_eq!(mine.problems.len(), 1, "{:?}", mine.problems);
    let file = scratch.0.join("mine.css").display().to_string();
    assert!(
        mine.problems[0].starts_with(&format!("{file}:5:3: `--type` must be a colour")),
        "{:?}",
        mine.problems
    );
    assert!(
        themes
            .list()
            .iter()
            .any(|l| l.name == "Mine" && l.user && l.dark)
    );

    assert!(!themes.changed());
    scratch.write(
        "mine.css",
        "@import \"Dark Modern\";\n:root { --name: \"Mine\"; --keyword: #00ff00; }\n",
    );
    assert!(themes.changed());
    let mine = themes.load("Mine", true);
    assert_eq!(mine.theme.keyword, 0x00ff_00ff);
    assert!(mine.problems.is_empty(), "{:?}", mine.problems);
}

#[test]
fn broken_imports_are_reported_and_the_default_fills_in() {
    let scratch = Scratch::new("imports");
    scratch.write(
        "lost.css",
        "@import \"Nowhere\";\n:root { --appearance: light; --keyword: red; }",
    );
    scratch.write("a.css", "@import \"b.css\";\n:root { --name: \"A\"; }");
    scratch.write("b.css", "@import \"a.css\";\n:root { --name: \"B\"; }");
    let themes = Themes::new(Some(scratch.0.clone()));

    let lost = themes.load("lost", false);
    assert_eq!(lost.theme.keyword, 0xff00_00ff);
    // Everything else is the default light theme's.
    assert_eq!(lost.theme.editor, default_theme(false).editor);
    assert!(!lost.theme.dark);
    assert!(
        lost.problems
            .iter()
            .any(|p| p.contains(":1:1: `@import \"Nowhere\"`")),
        "{:?}",
        lost.problems
    );
    assert!(
        lost.problems
            .iter()
            .any(|p| p.contains("One Light's are used")),
        "{:?}",
        lost.problems
    );

    let a = themes.load("A", true);
    assert!(
        a.problems.iter().any(|p| p.contains("imports itself")),
        "{:?}",
        a.problems
    );

    let missing = themes.load("Nothing Of The Sort", false);
    assert!(std::ptr::eq(missing.theme, default_theme(false)));
    assert_eq!(missing.problems.len(), 1);
}

#[test]
fn window_opacity_scales_only_the_background_surfaces() {
    let theme = default_theme(true);
    let (window, appearance) = theme.for_window(Backdrop::Transparent, 0.85);
    assert_eq!(appearance, WindowBackgroundAppearance::Transparent);
    assert!(window.translucent);
    for (surface, original) in [
        (window.background, theme.background),
        (window.gap, theme.gap),
        (window.tab_bar, theme.tab_bar),
        (window.panel, theme.panel),
        (window.editor, theme.editor),
    ] {
        assert_eq!(surface, with_alpha(original, 0xd9));
    }
    // Text, code and highlights keep their alpha.
    for role in ROLES
        .iter()
        .filter(|r| !["--background", "--gap", "--tab-bar", "--panel", "--editor"].contains(r))
    {
        assert_eq!(window.by_name(role), theme.by_name(role), "{role}");
    }
    // A container under surfaces draws nothing; what floats is opaque.
    assert_eq!(window.under(window.editor), 0);
    assert_eq!(solid(window.panel), solid(theme.panel));
    assert_eq!(theme.under(theme.editor), theme.editor);
}

#[test]
fn the_setting_wins_over_the_themes_background() {
    let scratch = Scratch::new("backdrop");
    scratch.write(
        "glass.css",
        "@import \"Dark Modern\";\n:root { --name: \"Glass\"; --background-appearance: blurred; --editor: #10101080; }",
    );
    let themes = Themes::new(Some(scratch.0.clone()));
    let glass = themes.load("Glass", true).theme;
    assert_eq!(glass.backdrop, Some(Backdrop::Blurred));

    // As the theme says: blurred, its alpha scaled by the opacity.
    let (window, appearance) = glass.for_window(Backdrop::Theme, 0.5);
    assert_eq!(appearance, WindowBackgroundAppearance::Blurred);
    assert_eq!(window.editor, 0x1010_1040);
    // The setting wins: opaque makes every surface opaque.
    let (window, appearance) = glass.for_window(Backdrop::Opaque, 0.5);
    assert_eq!(appearance, WindowBackgroundAppearance::Opaque);
    assert_eq!(window.editor, 0x1010_10ff);
    assert!(!window.translucent);
    // Mica is blurred where there is no Mica.
    let (_, appearance) = glass.for_window(Backdrop::MicaAlt, 1.0);
    let expected = if cfg!(windows) {
        WindowBackgroundAppearance::MicaAltBackdrop
    } else {
        WindowBackgroundAppearance::Blurred
    };
    assert_eq!(appearance, expected);
    // Transparent at full opacity with opaque colours draws as opaque.
    let (window, _) = default_theme(true).for_window(Backdrop::Transparent, 1.0);
    assert!(!window.translucent);
}

#[test]
fn a_new_user_gets_one_dark() {
    let settings = Settings::default();
    assert_eq!(settings.theme, Mode::Dark);
    let loaded = Themes::new(None).load(&settings.dark_theme, true);
    assert_eq!(loaded.problems, Vec::<String>::new());
    assert!(std::ptr::eq(loaded.theme, default_theme(true)));
    let named = bundled()
        .iter()
        .find(|(_, s)| s.file == "one-dark.css")
        .map(|(n, _)| n.as_str());
    assert_eq!(named, Some(DEFAULT_DARK));
}

/// A theme file setting every role but the finer and the computed ones,
/// from `theme`'s colours, with `extra` declarations after them.
fn parents_only(theme: &Theme, extra: &str) -> String {
    let mut text = String::from(":root {\n  --name: \"Plain\";\n  --appearance: light;\n");
    for role in ROLES.iter().filter(|r| {
        !PARENTS.iter().any(|(child, _)| child == *r) && derive::computed(theme, r).is_none()
    }) {
        let colour = theme.by_name(role).unwrap();
        let _ = writeln!(text, "  {role}: #{colour:08x};");
    }
    text.push_str(extra);
    text.push_str("}\n");
    text
}

#[test]
fn finer_roles_left_out_are_their_parents() {
    let scratch = Scratch::new("parents");
    let source = default_theme(false);
    scratch.write("plain.css", &parents_only(source, ""));
    let themes = Themes::new(Some(scratch.0.clone()));
    let plain = themes.load("Plain", false);
    assert_eq!(plain.problems, Vec::<String>::new());
    // As the file gives them, before the checks move any.
    let raw = resolve(
        &themes.chain(themes.user[0].sheet.clone(), None).0,
        Some(default_theme(false)),
    )
    .0;
    for &(child, parent) in PARENTS {
        assert_eq!(
            raw.by_name(child),
            raw.by_name(parent),
            "{child} is {parent}"
        );
    }
    // The computed ones are computed from this theme, not the default's.
    for role in ROLES {
        if let Some(c) = derive::computed(&raw, role) {
            assert_eq!(raw.by_name(role), Some(c), "{role}");
        }
    }
    assert_eq!(
        plain.theme.auto_name_alpha.to_bits(),
        AUTO_NAME_ALPHA.to_bits()
    );
    assert_eq!(plain.theme.cast_alpha.to_bits(), CAST_ALPHA.to_bits());

    // Set, they are their own; a wrong one is said and falls back.
    scratch.write(
        "plain.css",
        &parents_only(
            source,
            "  --macro: #123456;\n  --operator: 12px;\n  --auto-name-alpha: 50%;\n  --cast-alpha: 2;\n",
        ),
    );
    let mut themes = themes;
    assert!(themes.changed());
    let set = themes.load("Plain", false);
    assert_eq!(set.theme.macro_, 0x1234_56ff);
    assert_eq!(set.theme.operator, set.theme.punctuation);
    assert_eq!(set.theme.auto_name_alpha.to_bits(), 0.5f32.to_bits());
    assert_eq!(set.theme.cast_alpha.to_bits(), CAST_ALPHA.to_bits());
    assert_eq!(set.problems.len(), 2, "{:?}", set.problems);
    assert!(
        set.problems.iter().any(|p| p.contains("`px`")),
        "{:?}",
        set.problems
    );
    assert!(
        set.problems.iter().any(|p| p.contains("from 0 to 1")),
        "{:?}",
        set.problems
    );
}
