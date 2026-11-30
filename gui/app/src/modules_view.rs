//! The Modules panel (in the right dock): the program's modules at its
//! stop, the main image first, each a two-line row: its chevron, its file
//! name and, for the project's binary, whether it is the project's build
//! (a tag), its base at the end; under them its size, slide and build-id.
//! A click opens its regions of the memory map under it as a table in
//! the tree (its guide line down their left): a column header
//! (Permissions, Range, Kind) over a hairline, then the rows flush,
//! every other one striped. The regions of no module (heap, stack,
//! anonymous memory) follow under their section header, as a table of
//! their own. What the stub cannot say
//! (the memory map, the library list) is said after them. Read at a stop
//! while the panel shows; the last stop's stay greyed while the program
//! runs and after it ended.

use binbun_gui_view::commands::Command;
use binbun_gui_view::debug_modules::{
    Entry, Identity, ModuleInfo, ModulesBody, RegionInfo, size_text,
};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, ClickEvent, Context, Div, FontWeight, Stateful, div, px};

use crate::icons::icon;
use crate::sidebar::tabular;
use crate::theme::hsla;
use crate::ui::button::Kind;
use crate::ui::scale::{CODE_CARD, ICON, INDENT, ROW_INSIDE, ROW_OUTSIDE, SMALL, space};
use crate::ui::status::Status;
use crate::ui::tag::Tone;
use crate::workspace::Workspace;

/// The digits of a build-id shown before its ellipsis (the whole in the
/// row's tooltip).
const BUILD_ID_SHOWN: usize = 8;

/// The permissions column's width (logical): its header's, and air.
const PERMISSIONS: f32 = 84.0;

/// The regions' column header's height (logical): the small text's line
/// and 2 above and below.
const HEADER: f32 = 19.0;

impl Workspace {
    /// The Modules panel; at a stop, the modules read if they were not.
    pub fn render_modules(&mut self, cx: &mut Context<Self>) -> AnyElement {
        if let Some(read) = self.debug.modules_request() {
            self.send_debug(read, cx);
        }
        let ui = self.ui();
        let list = div()
            .id("modules-panel")
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .pb(self.z(space::S8));
        match self.debug.modules_body() {
            ModulesBody::Empty { sentence, run } => {
                let action = run.then(|| self.modules_run(cx).into_any_element());
                list.pt(self.z(space::S4))
                    .child(ui.empty_state(IconName::Boxes, sentence, action))
                    .into_any_element()
            }
            ModulesBody::List {
                entries,
                notes,
                live,
            } => {
                // Each module's row, its regions (open) a table under it;
                // the regions of no module after their header.
                let mut rows = Vec::new();
                let mut regions = Vec::new();
                let mut others = Vec::new();
                let mut past_modules = false;
                for (at, entry) in entries.into_iter().enumerate() {
                    match entry {
                        Entry::Module {
                            index,
                            module,
                            open,
                        } => {
                            self.flush_regions(&mut rows, &mut regions, live);
                            rows.push(self.module_row(index, &module, open, live, cx));
                        }
                        Entry::Region(region) => regions.push((at, region)),
                        Entry::Others => {
                            self.flush_regions(&mut rows, &mut regions, live);
                            past_modules = true;
                        }
                        Entry::Other(region) => others.push((at, region)),
                    }
                }
                self.flush_regions(&mut rows, &mut regions, live);
                let others = (past_modules && !others.is_empty()).then(|| {
                    div()
                        .child(ui.section_header("Other regions").in_list().build())
                        .child(self.regions_table(others, 0, live))
                });
                list.pt(self.z(ROW_OUTSIDE))
                    .child(ui.rows(rows))
                    .children(others)
                    .children(notes.into_iter().map(|note| self.modules_note(note)))
                    .into_any_element()
            }
        }
    }

    /// The open module's `regions` gathered so far, as a table after its
    /// row in `rows`.
    fn flush_regions(
        &self,
        rows: &mut Vec<AnyElement>,
        regions: &mut Vec<(usize, RegionInfo)>,
        live: bool,
    ) {
        if regions.is_empty() {
            return;
        }
        let table = self.regions_table(std::mem::take(regions), 1, live);
        rows.push(table.into_any_element());
    }

    /// `regions` as a table at tree depth `depth` (1: under their
    /// module, its guide line down their left): a column header with a
    /// hairline under it, then the rows flush, every other one striped.
    fn regions_table(&self, regions: Vec<(usize, RegionInfo)>, depth: usize, live: bool) -> Div {
        let theme = self.theme;
        let inset = ROW_INSIDE - 1.0;
        #[expect(clippy::cast_precision_loss, reason = "a tree's depth")]
        let indent = INDENT * depth as f32;
        let guide = (depth > 0).then(|| {
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .left(self.z(inset + INDENT / 2.0))
                .w(px(1.0))
                .bg(hsla(theme.border_variant))
        });
        let header = div()
            .relative()
            .flex()
            .items_center()
            .h(self.z(HEADER))
            .pl(self.z(inset + indent))
            .pr(self.z(inset))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .text_size(self.z(SMALL))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(hsla(theme.text_placeholder))
            .children(guide)
            .child(
                div()
                    .flex_none()
                    .w(self.z(PERMISSIONS))
                    .child("Permissions"),
            )
            .child(div().flex_1().child("Range"))
            .child(div().flex_none().child("Kind"));
        div()
            .flex()
            .flex_col()
            .child(header)
            .children(regions.into_iter().enumerate().map(|(n, (at, region))| {
                let row = self.region_row(at, &region, depth, live);
                // Every other row striped, from the second.
                if n % 2 == 1 {
                    row.bg(hsla(theme.row_stripe))
                } else {
                    row
                }
            }))
    }

    /// Run… (the Run dialog).
    fn modules_run(&self, cx: &mut Context<Self>) -> Div {
        div().child(
            self.ui()
                .button("modules-run", Kind::Secondary)
                .icon(IconName::Play)
                .label("Run…")
                .build()
                .tooltip(self.key_tooltip("Run a Program…", Command::DebugRun))
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.run(Command::DebugRun, window, cx);
                })),
        )
    }

    /// Module `index`'s row: its chevron (a package where it has no
    /// regions to show), its name and identity, its base at the end;
    /// under them its size, slide and build-id. A click opens or folds
    /// its regions.
    fn module_row(
        &self,
        index: usize,
        module: &ModuleInfo,
        open: Option<bool>,
        live: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let ui = self.ui();
        let (strong, quiet) = if live {
            (theme.text, theme.text_muted)
        } else {
            (theme.text_muted, theme.text_placeholder)
        };
        let leading = icon(
            match open {
                Some(true) => IconName::ChevronDown,
                Some(false) => IconName::ChevronRight,
                None => IconName::Package,
            },
            self.z(ICON),
            hsla(quiet),
        );
        let tag = match module.identity {
            Identity::Project => Some((
                "project's build",
                Tone::Of(Status::Success),
                "The project's binary, the same build: breakpoints are set in it",
            )),
            Identity::AnotherBuild => Some((
                "another build",
                Tone::Of(Status::Warning),
                "The project's binary, another build: breakpoints are not set in it",
            )),
            Identity::Other => None,
        };
        let title = div()
            .flex()
            .items_center()
            .min_w_0()
            .gap(self.z(space::S6))
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(hsla(strong))
                    .child(module.name.clone()),
            )
            .children(tag.map(|(text, tone, why)| {
                div()
                    .id(("module-identity", index))
                    .flex_none()
                    .child(ui.tag(text, if live { tone } else { Tone::Faint }))
                    .tooltip(ui.tooltip(why, None))
            }));
        let end = div()
            .font_family(self.settings.code_font.clone())
            .font_features(tabular())
            .text_size(self.z(SMALL))
            .text_color(hsla(theme.text_placeholder))
            .child(format!("{:X}", module.base));
        let tip = module_tip(module);
        let path = module.path.clone();
        ui.list_row(("module", index))
            .leading(leading)
            .title(title)
            .end(end)
            .meta(self.module_meta(module, quiet))
            .open(open == Some(true))
            .build_with(|summary| {
                let summary = summary.tooltip(ui.tooltip(tip, None));
                if open.is_some() {
                    summary.cursor_pointer().on_click(cx.listener(
                        move |this, _: &ClickEvent, _, cx| {
                            this.debug.modules.toggle(&path);
                            cx.notify();
                        },
                    ))
                } else {
                    summary
                }
            })
            .into_any_element()
    }

    /// A module row's second line, in `quiet`: its size, its slide where
    /// it is not its base, its build-id (shortened).
    fn module_meta(&self, module: &ModuleInfo, quiet: u32) -> Div {
        let ui = self.ui();
        let code_font = self.settings.code_font.clone();
        let number = |text: String| {
            div()
                .flex_none()
                .font_family(code_font.clone())
                .text_size(self.z(CODE_CARD))
                .child(text)
        };
        let part = |label: &'static str, value: String| {
            div()
                .flex()
                .flex_none()
                .items_baseline()
                .gap(self.z(space::S4))
                .child(label)
                .child(number(value))
        };
        let build_id = match &module.build_id {
            Some(id) if id.len() > BUILD_ID_SHOWN => {
                format!("{}…", id.get(..BUILD_ID_SHOWN).unwrap_or(id))
            }
            Some(id) => id.clone(),
            None => "none".to_owned(),
        };
        // The slide where it is not the base (a PIE's and a library's is,
        // the base at the end saying both; a fixed image's is 0); always
        // in the tooltip.
        let slide = (module.slide != module.base).then_some(module.slide);
        div()
            .flex()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_color(hsla(quiet))
            .gap(self.z(space::S4))
            .children(module.size.map(|size| part("size", size_text(size))))
            .children(module.size.map(|_| ui.meta_dot()))
            .children(slide.map(|slide| part("slide", format!("{slide:X}"))))
            .children(slide.map(|_| ui.meta_dot()))
            .child(part("build-id", build_id))
    }

    /// A region's row of the tree at `depth`: its permissions and range
    /// in the code font, in their columns, its kind (a file's name) at
    /// the end.
    fn region_row(
        &self,
        at: usize,
        region: &RegionInfo,
        depth: usize,
        live: bool,
    ) -> Stateful<Div> {
        let theme = self.theme;
        let code_font = self.settings.code_font.clone();
        let (strong, quiet) = if live {
            (theme.text, theme.text_muted)
        } else {
            (theme.text_muted, theme.text_placeholder)
        };
        let kind = match (&region.path, region.kind) {
            (Some(path), "file") => path.rsplit('/').next().unwrap_or(path).to_owned(),
            _ => region.kind.to_owned(),
        };
        let code = || {
            div()
                .flex_none()
                .font_family(code_font.clone())
                .font_features(tabular())
                .text_size(self.z(CODE_CARD))
        };
        let columns = div()
            .flex()
            .items_center()
            .child(
                code()
                    .w(self.z(PERMISSIONS))
                    .text_color(hsla(strong))
                    .child(region.permissions.clone()),
            )
            .child(
                code()
                    .text_color(hsla(quiet))
                    .child(format!("{:X}–{:X}", region.start, region.end)),
            );
        self.ui()
            .tree_row(("module-region", at), depth)
            .flat()
            .name(columns)
            .end(kind)
            .build()
            .when_some(region.path.clone(), |row, path| {
                row.tooltip(self.ui().tooltip(path, None))
            })
    }

    /// What the stub cannot say, after the list: an info icon and the
    /// sentence, muted.
    fn modules_note(&self, note: String) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .items_start()
            .gap(self.z(space::S6))
            .px(self.z(ROW_INSIDE))
            .pt(self.z(space::S12))
            .text_size(self.z(SMALL))
            .text_color(hsla(theme.text_muted))
            .child(div().flex_none().pt(self.z(1.0)).child(icon(
                IconName::Info,
                self.z(ICON),
                hsla(theme.text_placeholder),
            )))
            .child(div().flex_1().min_w_0().child(note))
    }
}

/// A module row's tooltip: its path, base, size, slide and whole
/// build-id, a line each.
fn module_tip(module: &ModuleInfo) -> String {
    let mut tip = vec![module.path.clone(), format!("base {:X}", module.base)];
    tip.extend(module.size.map(|size| format!("size {}", size_text(size))));
    tip.push(format!("slide {:X}", module.slide));
    tip.push(
        module
            .build_id
            .as_ref()
            .map_or_else(|| "no build-id".to_owned(), |id| format!("build-id {id}")),
    );
    tip.join("\n")
}
