//! The banners across the top of the workspace, one stack
//! (`binbun_gui_view::banners`): each one line, a notification's look,
//! dense, never blocking: an icon, the line, its buttons, a close
//! button where it can be put away; two at most, the rest behind a
//! "+N more" line that expands them. A text of several lines shows its
//! first, and Details opens the rest in a popover under it. Its
//! banners: the symbol server's (`symbols_bar`), the settings file's
//! problems, the first launch's
//! update question, the update offer (`binbun_gui_view::updates`) and
//! binbun's setup offered to a coding agent in a terminal (`terminal_view`),
//! and binbun's Python unable to run binbun (`python_setup`).
//!
//! Update checks run once agreed: every half second the window asks the
//! process's checks (shared by its windows) whether one is due (at
//! launch, then hourly); it is fetched off the UI thread, failures
//! silent, and every window draws the offer when it changes.

use std::f32::consts::TAU;
use std::time::{Duration, Instant};

use binbun_gui_view::banners::{self, Action, Banner, Kind, Shown, Stack, Tone, more_text};
use binbun_gui_view::session::Session;
use binbun_gui_view::settings::Setting;
use binbun_gui_view::updates::{self, Updates};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, Context, FontWeight, Global, MouseButton, SharedString, Transformation,
    Window, deferred, div, px, radians,
};

use crate::STARTED;
use crate::icons::icon;
use crate::theme::hsla;
use crate::ui::button::Kind as ButtonKind;
use crate::ui::popover::Dismiss;
use crate::ui::scale::{CODE_CARD, CONTROL_INSET, ICON_BUTTON, space};
use crate::workspace::{ICON, STATUS_PAD, Workspace};

/// A banner's Details popover's width.
const DETAILS_WIDTH: f32 = 560.0;
/// The most of it shown before it scrolls.
const DETAILS_HEIGHT: f32 = 320.0;

/// The banners of one window.
#[derive(Debug, Default)]
pub struct BannerUi {
    /// What was put away, whether the overflow is expanded.
    stack: Stack,
    /// The process's update offer last drawn ([`Updates::generation`]).
    seen: u64,
    /// The banner whose Details are open.
    details: Option<Kind>,
    /// The Details last closed by a press outside them, and when: a press
    /// on their own button closes them, not again open.
    dismissed: Option<(Kind, Instant)>,
}

impl BannerUi {
    /// Closes the Details open (Escape); whether they were.
    pub fn close_details(&mut self) -> bool {
        self.details.take().is_some()
    }

    /// Details pressed: open, unless this very press closed them.
    fn toggle_details(&mut self, kind: Kind) {
        let just = self
            .dismissed
            .is_some_and(|(was, at)| was == kind && at.elapsed() < Duration::from_millis(300));
        self.details = (self.details != Some(kind) && !just).then_some(kind);
    }

    /// A press outside the Details.
    fn dismiss_details(&mut self) {
        if let Some(kind) = self.details.take() {
            self.dismissed = Some((kind, Instant::now()));
        }
    }
}

/// The process's update checks, shared by its windows.
pub struct UpdateChecks(Updates);

impl Default for UpdateChecks {
    fn default() -> Self {
        Self(Updates::new(
            updates::build(),
            binbun_cli::update::url(),
            updates::skipped_path(),
        ))
    }
}

impl Global for UpdateChecks {}

impl Workspace {
    /// The banners offered now, in no order.
    fn offered_banners(&self, cx: &Context<Self>) -> Vec<Banner> {
        let mut offered = Vec::new();
        if let Some(bar) = self.session.as_ref().and_then(Session::symbols_bar) {
            offered.push(bar.banner());
        }
        if let Some(error) = &self.settings_error {
            offered.push(banners::settings_error(error));
        }
        offered.extend(self.analysis_banner());
        offered.extend(self.agent_banners());
        offered.extend(self.python_banner());
        let build = updates::build();
        if updates::asks(&build, self.settings.updates) {
            offered.push(updates::question());
        }
        if updates::checks(&build, self.settings.updates)
            && let Some(offer) = cx.try_global::<UpdateChecks>().and_then(|u| u.0.offer())
        {
            offered.push(updates::banner(&offer));
        }
        offered
    }

    /// The stack, when there is something to say.
    pub fn render_banners(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let shown = self.banners.stack.arrange(self.offered_banners(cx));
        if shown.banners.is_empty() {
            return None;
        }
        let more = (shown.more > 0).then(|| self.banners_more(&shown, cx));
        let rows: Vec<AnyElement> = shown
            .banners
            .iter()
            .enumerate()
            .map(|(index, banner)| self.render_banner(index, banner, window, cx))
            .collect();
        Some(
            div()
                .id("banners")
                .flex()
                .flex_col()
                .flex_none()
                .children(rows)
                .children(more)
                .into_any_element(),
        )
    }

    /// One banner's line.
    fn render_banner(
        &self,
        index: usize,
        banner: &Banner,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let (glyph, color) = match (banner.tone, banner.kind) {
            (Tone::Info, Kind::Update) => (IconName::CircleArrowUp, theme.accent),
            (Tone::Info, Kind::Agent) => (IconName::Bot, theme.accent),
            (
                Tone::Info,
                Kind::Settings
                | Kind::UpdateQuestion
                | Kind::Symbols
                | Kind::Analysis
                | Kind::Python,
            ) => (IconName::Info, theme.text_muted),
            (Tone::Busy, _) => (IconName::LoaderCircle, theme.text_muted),
            (Tone::Warning, _) => (IconName::ShieldAlert, theme.warning),
            (Tone::Error, _) => (IconName::CircleAlert, theme.error),
        };
        let mut glyph = icon(glyph, self.z(ICON), hsla(color));
        if banner.tone == Tone::Busy {
            window.request_animation_frame();
            let turn = STARTED.elapsed().as_secs_f32().fract();
            glyph = glyph.with_transformation(Transformation::rotate(radians(turn * TAU)));
        }
        let ui = self.ui();
        let details = banner
            .details()
            .filter(|_| self.banners.details == Some(banner.kind))
            .map(|rest| self.banner_details(banner.line(), rest, cx));
        // A toolbar: its controls one inset from its top, its bottom line
        // and the window's edge, its text on one line.
        div()
            .id(SharedString::from(format!("banner-{index}")))
            .relative()
            .flex()
            .flex_none()
            .items_center()
            .gap(ui.z(space::S6))
            .h(ui.z(ICON_BUTTON + 2.0 * CONTROL_INSET) + px(1.0))
            .pl(ui.z(space::S10))
            .pr(ui.z(CONTROL_INSET))
            .bg(hsla(theme.tab_bar))
            .border_b_1()
            .border_color(hsla(theme.border))
            .child(glyph)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_color(hsla(theme.text))
                    .child(banner.line().to_owned()),
            )
            .children(self.banner_buttons(index, banner, cx))
            .children(details)
            .into_any_element()
    }

    /// A banner's buttons: Details where its text has more than its line,
    /// its own, its close button where it can be put away.
    fn banner_buttons(
        &self,
        index: usize,
        banner: &Banner,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let ui = self.ui();
        let details = banner.details().is_some().then(|| {
            let kind = banner.kind;
            ui.button(
                SharedString::from(format!("banner-{index}-details")),
                ButtonKind::Secondary,
            )
            .label("Details")
            .keeps_focus()
            .build()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.banners.toggle_details(kind);
                cx.notify();
            }))
            .into_any_element()
        });
        let buttons: Vec<AnyElement> = banner
            .buttons
            .iter()
            .enumerate()
            .map(|(at, button)| {
                let action = button.action.clone();
                ui.button(
                    SharedString::from(format!("banner-{index}-{at}")),
                    ButtonKind::Secondary,
                )
                .label(button.label.clone())
                .keeps_focus()
                .build()
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.banner_action(&action, window, cx);
                }))
                .into_any_element()
            })
            .collect();
        let close = banner.closable.then(|| {
            let closed = banner.clone();
            ui.icon_button(
                SharedString::from(format!("banner-{index}-close")),
                IconName::X,
            )
            .keeps_focus()
            .build()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.close_banner(&closed);
                cx.notify();
            }))
            .into_any_element()
        });
        details.into_iter().chain(buttons).chain(close).collect()
    }

    /// A banner's Details: its `line` over the `rest` of its text (in the
    /// code font, as a parse error quotes lines), in a popover under the
    /// bar's right end; a press outside or Escape closes it.
    fn banner_details(&self, line: &str, rest: &str, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        let weak = cx.entity().downgrade();
        let popover = ui
            .popover()
            .id("banner-details")
            .w(ui.z(DETAILS_WIDTH))
            .dismissed_by(move |_, cx| {
                let _ = weak.update(cx, |this, cx| {
                    this.banners.dismiss_details();
                    cx.notify();
                });
            })
            .child(
                ui.popover_section(true)
                    .id("banner-details-text")
                    .max_h(ui.z(DETAILS_HEIGHT))
                    .overflow_y_scroll()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(line.to_owned()),
                    )
                    .child(
                        div()
                            .font_family(self.settings.code_font.clone())
                            .text_size(ui.z(CODE_CARD))
                            .child(rest.to_owned()),
                    ),
            );
        // Under the bar, a step apart from its bottom line, its right edge
        // the bar's controls'.
        let below = ICON_BUTTON + 2.0 * CONTROL_INSET + space::S4;
        deferred(
            div()
                .absolute()
                .top(ui.z(below) + px(1.0))
                .right(ui.z(CONTROL_INSET))
                .child(popover),
        )
        .with_priority(1)
        .into_any_element()
    }

    /// The "+N more" line under the banners shown: expands the rest, or
    /// folds them again.
    fn banners_more(&self, shown: &Shown, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme;
        let chevron = if shown.expanded {
            IconName::ChevronUp
        } else {
            IconName::ChevronDown
        };
        div()
            .id("banners-more")
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(6.0))
            .h(self.bar(STATUS_PAD))
            .pl(self.z(10.0))
            .pt(px(1.0))
            .bg(hsla(theme.tab_bar))
            .border_b_1()
            .border_color(hsla(theme.border))
            .text_color(hsla(theme.text_muted))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.banners.stack.toggle();
                cx.notify();
            }))
            .child(icon(chevron, self.z(ICON), hsla(theme.text_muted)))
            .child(more_text(shown))
            .into_any_element()
    }

    /// A banner's button.
    fn banner_action(&mut self, action: &Action, window: &mut Window, cx: &mut Context<Self>) {
        match action {
            Action::Command(command) => self.run(*command, window, cx),
            Action::Open(url) => cx.open_url(url),
            Action::FetchDebug(from) => self.fetch_debug(*from, cx),
            Action::SetUpAgent(name) => self.set_up_agent(name, window, cx),
            Action::QuietAgent(name) => self.quiet_agent(name),
            Action::SetUpPython => self.set_up_python(window, cx),
            Action::SkipVersion => {
                if let Err(error) = cx.default_global::<UpdateChecks>().0.skip() {
                    self.error = Some(error);
                }
            }
            Action::CheckUpdates(yes) => {
                let answer = if *yes { "always" } else { "never" };
                self.set_setting(
                    "updates.check",
                    &Setting::Text(answer.to_owned()),
                    window,
                    cx,
                );
                self.check_updates(cx);
            }
        }
        cx.notify();
    }

    /// A banner's close button: the symbol server's bar as Not now does,
    /// the others for the session (until what they say changes).
    fn close_banner(&mut self, banner: &Banner) {
        match banner.kind {
            Kind::Symbols => {
                if let Some(session) = &mut self.session {
                    session.dismiss_symbols();
                }
            }
            Kind::Settings
            | Kind::UpdateQuestion
            | Kind::Update
            | Kind::Analysis
            | Kind::Agent
            | Kind::Python => {
                self.banners.stack.close(banner);
            }
        }
    }

    /// Every half second: the update check due, if agreed, fetched off the
    /// UI thread; drawn again when the process's offer changed.
    pub fn check_updates(&mut self, cx: &mut Context<Self>) {
        let setting = self.settings.updates;
        let checks = cx.default_global::<UpdateChecks>();
        if let Some(request) = checks.0.start(Instant::now(), setting) {
            let fetched = cx
                .background_executor()
                .spawn(async move { request.send() });
            cx.spawn(async move |_, cx| {
                let result = fetched.await;
                if let Err(error) = &result {
                    trace!("update check: {error}");
                }
                cx.update_global::<UpdateChecks, _>(|checks, _| checks.0.finish(result));
            })
            .detach();
        }
        let generation = cx.global::<UpdateChecks>().0.generation();
        if generation != self.banners.seen {
            self.banners.seen = generation;
            cx.notify();
        }
    }
}
