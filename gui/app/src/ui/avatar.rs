//! Someone's avatar: a circle in their colour, their initials (an agent's
//! face instead) in the avatars' ink. The colour is one function of their
//! key ([`color`] of the slot `Colours` gives the key: the same on every
//! surface, chosen apart from the others' in a session), in a light and a
//! dark form for the theme. Sizes: 14 in meta lines, 16 in post headers
//! and menus, 20 in people rows, 32 in a person's card
//! ([`super::scale::face`]).
//!
//! A facepile: avatars overlapping, each ringed in the surface's colour,
//! the oldest beyond [`STACK`] counted as `+N`.
//!
//! While someone's program is stopped in a debugger (theirs, or an
//! agent's), their avatar carries the stop's arrow in their colour at its
//! bottom right ([`Ui::stop_badge_of`]): the debug column's sign of a
//! stop, edged in the surface's colour.

use std::rc::Rc;

use binbun_gui_view::agents::{self, Face};
use binbun_gui_view::collab::{AVATAR_INK, Avatar, STACK, avatar_rgb, initials_size};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Bounds, Div, Font, FontWeight, Hsla, Pixels, TextRenderingMode, TextRun, Window, canvas,
    div, font, img, point, px, rgba, svg,
};

use super::Ui;
use super::scale::{ICON_SMALL, PILE_OVERLAP, RING};
use crate::fonts::{AVATAR_FAMILY, avatar_ink};
use crate::icons::icon;
use crate::theme::{derive, hsla, solid};

/// How much of an avatar's size its debugging badge takes (a gutter's
/// icon at most).
const BADGE_SHARE: f32 = 0.625;

/// `avatar`'s colour on a dark theme or a light one.
pub fn color(avatar: &Avatar, dark: bool) -> Hsla {
    hsla(rgba_of(avatar, dark))
}

/// `avatar`'s colour on a dark theme or a light one, `0xRRGGBBff`.
pub fn rgba_of(avatar: &Avatar, dark: bool) -> u32 {
    (avatar_rgb(avatar.slot, dark) << 8) | 0xff
}

/// The ink on every avatar ([`AVATAR_INK`]).
fn ink() -> Hsla {
    rgba((AVATAR_INK << 8) | 0xff).into()
}

/// How much of an agent's avatar its Bot glyph takes.
const BOT: f32 = 0.6;

impl Ui {
    /// `avatar`, `size` logical pixels across (a [`super::scale::face`]):
    /// a filled circle in its colour, its initials centred
    /// ([`paint_initials`]). An agent's has its face in place of the
    /// initials, as large: its harness's mark in the initials' ink (its
    /// single-colour form drawn as a mask: rasterized at the device's
    /// scale, crisp), or in its own colours where every one reads on the
    /// circle; else the Bot glyph in the ink.
    pub fn avatar(self, avatar: &Avatar, size: f32) -> Div {
        let dark = self.theme.dark;
        let circle = div()
            .size(self.z(size))
            .flex_none()
            .rounded_full()
            .bg(color(avatar, dark));
        match avatar.agent {
            Some(Face::Mark(mark)) => {
                let drawn = agents::drawn(&mark, avatar.slot, dark);
                // The file is framed square on its ink (`icons.rs`): drawn
                // the circle's size, on the circle's device pixels, its ink
                // is centred on it.
                let face = match drawn.tint {
                    Some(rgb) => svg()
                        .path(drawn.file)
                        .size_full()
                        .text_color(Hsla::from(rgba((rgb << 8) | 0xff)))
                        .into_any_element(),
                    None => img(drawn.file).size_full().into_any_element(),
                };
                return circle.child(face);
            }
            Some(Face::Bot) => {
                return circle.flex().items_center().justify_center().child(icon(
                    IconName::Bot,
                    self.z(size * BOT),
                    ink(),
                ));
            }
            None => {}
        }
        circle.child(initials(avatar.initials.clone(), ink()))
    }

    /// `avatars` overlapping, newest last, each ringed in `surface`'s
    /// colour (the surface the pile sits on); past [`STACK`], the oldest
    /// counted as `+N`.
    pub fn facepile(self, avatars: &[Avatar], size: f32, surface: u32) -> Div {
        let hidden = if avatars.len() > STACK {
            avatars.len() - (STACK - 1)
        } else {
            0
        };
        let ring = |i: usize, face: Div| {
            div()
                .flex_none()
                .rounded_full()
                .border(self.z(RING))
                .border_color(hsla(surface))
                .when(i > 0, |d| d.ml(self.z(-PILE_OVERLAP)))
                .child(face)
        };
        let more = (hidden > 0).then(|| {
            let circle = div()
                .size(self.z(size))
                .rounded_full()
                .bg(hsla(self.theme.element_selected))
                .child(initials(format!("+{hidden}"), hsla(self.theme.text)));
            ring(0, circle)
        });
        div()
            .flex()
            .flex_none()
            .items_center()
            .children(more)
            .children(
                avatars.iter().skip(hidden).enumerate().map(|(i, avatar)| {
                    ring(i + usize::from(hidden > 0), self.avatar(avatar, size))
                }),
            )
    }

    /// The debugging badge of `avatar`, `size` across, to lay over its
    /// bottom right (the avatar's container relative): the stop's arrow
    /// in its colour, edged in `surface`'s, a third of it past the circle.
    pub fn stop_badge_of(self, avatar: &Avatar, size: f32, surface: u32) -> Div {
        let badge = (size * BADGE_SHARE).round().min(ICON_SMALL);
        let overhang = self.z(-(badge / 3.0).round());
        let mark = derive::mark_on(rgba_of(avatar, self.theme.dark), solid(surface));
        self.stop_badge(hsla(mark), surface, badge)
            .absolute()
            .right(overhang)
            .bottom(overhang)
    }
}

/// `text` (initials, a pile's `+N`) painted in `color` centred on the
/// circle it fills.
fn initials(text: String, color: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds, (), window, cx| {
            paint_initials(&text, color, bounds, window, cx);
        },
    )
    .size_full()
}

/// Paints `initials` (or a pile's `+N`) in `color` centred on the
/// avatar circle `bounds`, Gmail's way: across by their ink (the outlines'
/// bounds, not the advance), down by their capitals (the baseline half the
/// capitals' height below the centre, so descenders such as Q's tail hang
/// below); sized by [`initials_size`] so both land on pixel edges.
/// Antialiased in grey: the LCD antialiasing of the rest of the text
/// fringes them in colour on the circle (GPUI's mode is the
/// application's, read as each glyph is painted, so it is switched around
/// these alone).
pub fn paint_initials(
    initials: &str,
    color: Hsla,
    bounds: Bounds<Pixels>,
    window: &mut Window,
    cx: &mut App,
) {
    let text_system = Rc::clone(window.text_system());
    let face = Font {
        weight: FontWeight::MEDIUM,
        ..font(AVATAR_FAMILY)
    };
    let font_id = text_system.resolve_font(&face);
    let scale = window.scale_factor();
    let (size, cap) = initials_size(
        f32::from(bounds.size.height) * scale,
        f32::from(text_system.cap_height(font_id, px(1.0))),
        initials.chars().count(),
    );
    let size = px(size / scale);
    let run = TextRun {
        len: initials.len(),
        font: face,
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let line = text_system.shape_line(initials.to_owned().into(), size, &[run], None);
    // The ink's left and right edges from the pen's start.
    let (mut left, mut right) = (f32::INFINITY, f32::NEG_INFINITY);
    for glyph in line.runs.iter().flat_map(|run| &run.glyphs) {
        let letter = initials.get(glyph.index..).and_then(|s| s.chars().next());
        if let Some((l, r)) = letter.and_then(avatar_ink) {
            let x = f32::from(glyph.position.x);
            left = left.min(l.mul_add(f32::from(size), x));
            right = right.max(r.mul_add(f32::from(size), x));
        }
    }
    if left > right {
        (left, right) = (0.0, f32::from(line.width));
    }
    let centre = bounds.center();
    let pen = point(
        centre.x - px(f32::midpoint(left, right)),
        centre.y + px(cap / scale / 2.0),
    );
    let mode = cx.text_rendering_mode();
    cx.set_text_rendering_mode(TextRenderingMode::Grayscale);
    for run in &line.runs {
        for glyph in &run.glyphs {
            // A glyph the atlas cannot take is left out, as GPUI's text does.
            let _ = window.paint_glyph(pen + glyph.position, run.font_id, glyph.id, size, color);
        }
    }
    cx.set_text_rendering_mode(mode);
}

#[cfg(test)]
mod tests {
    use binbun_gui_view::collab::{Avatar, Colours, PALETTE};
    use binbun_session::journal::PublicKey;

    use super::color;
    use crate::theme::derive::{PAIR_APART, delta};
    use crate::theme::solid;
    use crate::ui::tests::every_theme;

    /// `avatar`'s colour as `0xRRGGBBAA` on a dark theme or a light one.
    fn rgba(avatar: &Avatar, dark: bool) -> u32 {
        let c = color(avatar, dark).to_rgb();
        let byte = |v: f32| {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "0..=255"
            )]
            let b = (v * 255.0).round().clamp(0.0, 255.0) as u32;
            b
        };
        (byte(c.r) << 24) | (byte(c.g) << 16) | (byte(c.b) << 8) | 0xff
    }

    #[test]
    fn a_persons_colour_is_their_keys_and_an_agents_its_harnesss_whatever_the_name() {
        let keys: Vec<PublicKey> = (0..24).map(|n| PublicKey([n; 32])).collect();
        for members in [&keys[..0], &keys[..3], &keys[..12]] {
            let agents = [(keys[20], "Codex"), (keys[21], "claude-code")];
            for colours in [
                Colours::of(members),
                Colours::of(members).with_agents(&agents),
            ] {
                for &key in &keys {
                    for dark in [true, false] {
                        // A person's, however they are named.
                        let person = rgba(&colours.avatar(key, "Ann Lee"), dark);
                        assert_eq!(person, rgba(&colours.avatar(key, "Zed"), dark));
                        // And whatever agents there are.
                        if agents.iter().all(|&(agent, _)| agent != key) {
                            let bare = Colours::of(members).avatar(key, "Ann Lee");
                            assert_eq!(person, rgba(&bare, dark));
                        }
                        // An agent's, however its harness is spelled.
                        let codex = rgba(&colours.agent_avatar(key, "Codex"), dark);
                        for alias in ["codex", "codex-mcp-client", "Codex (via mcp-remote 0.1)"] {
                            assert_eq!(codex, rgba(&colours.agent_avatar(key, alias), dark));
                        }
                        let claude = rgba(&colours.agent_avatar(key, "Claude Code"), dark);
                        assert_eq!(
                            claude,
                            rgba(&colours.agent_avatar(key, "claude_code"), dark)
                        );
                        // An unknown harness's: its key's, whatever it says.
                        assert_eq!(
                            rgba(&colours.agent_avatar(key, "my-bot"), dark),
                            rgba(&colours.agent_avatar(key, "Other Bot"), dark)
                        );
                    }
                }
            }
        }
    }

    /// Every avatar colour is a colour of its own on every surface of
    /// every theme (as far apart as a red from a green: `PAIR_APART`), so
    /// a face never fades into the panel it sits on. Its initials' ink on
    /// it is the palette's own check (`binbun_gui_view::collab`'s, by
    /// APCA: the same on every theme of a kind).
    #[test]
    fn avatars_stand_apart_from_every_surface_in_every_theme() {
        let mut found = Vec::new();
        for (name, t) in every_theme() {
            for slot in 0..PALETTE {
                let avatar = Avatar {
                    initials: "AL".to_owned(),
                    slot,
                    agent: None,
                };
                let circle = rgba(&avatar, t.dark);
                for ground in [t.panel, t.editor, t.elevated, t.background] {
                    let apart = delta(circle, solid(ground));
                    if apart < PAIR_APART {
                        found.push(format!(
                            "{name}: slot {slot} ΔE {apart:.1} from {ground:08x}"
                        ));
                    }
                }
            }
        }
        assert!(found.is_empty(), "{}", found.join("\n"));
    }
}
