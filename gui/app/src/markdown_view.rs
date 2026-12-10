//! Markdown drawn: a post's, a finding's or a chat message's blocks
//! (`binbun_gui_view::markdown`) stacked, each paragraph selectable
//! styled text (a block's selection its own).
//!
//! - **Text**: strong bold, emphasis italic, struck through; code in the
//!   code font on the editor's background, as a quote of code is; links
//!   in the links' colour, a click opening them; the caller's marks (a
//!   mention, a chat's place) as the caller styles them.
//! - **Lists** with their bullets (hollow when nested) or numbers, a
//!   task's box, indented under their marker; **quotes** behind a rule;
//!   **code** in the code font on the editor's background, coloured as
//!   the C pane where it is C-like; **rules** a hairline.

use std::ops::Range;

use binbun_gui_view::markdown::{Block, Doc, Inline};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Div, ElementId, FontStyle, FontWeight, HighlightStyle, SharedString,
    StrikethroughStyle, StyledText, div, px,
};

use crate::highlight::Highlight;
use crate::icons::icon;
use crate::selectable_text::SelectableText;
use crate::theme::{hsla, solid};
use crate::ui::scale::{CODE_CARD, RADIUS, space};
use crate::workspace::Workspace;

/// How a text of a block draws: its id's stem and the text.
pub(crate) type DrawText<'a> = dyn FnMut(String, &Inline) -> AnyElement + 'a;

/// A run of Markdown text's styles as drawn: the highlights, the code
/// font's ranges, and its links' ranges with where each goes.
pub(crate) struct InlineStyle {
    /// The highlights, in order and apart.
    pub highlights: Vec<(Range<usize>, HighlightStyle)>,
    /// The code font's ranges.
    pub code: Vec<(Range<usize>, SharedString)>,
    /// The links' ranges and URLs.
    pub urls: Vec<(Range<usize>, String)>,
}

impl Workspace {
    /// `doc`'s blocks stacked, ids from `id`; `text` draws each text (a
    /// paragraph's, a code block's).
    pub(crate) fn markdown(&self, id: &str, doc: &Doc, text: &mut DrawText<'_>) -> Div {
        self.markdown_blocks(id, &doc.blocks, 0, text)
    }

    /// `blocks` stacked, `depth` lists deep.
    fn markdown_blocks(
        &self,
        id: &str,
        blocks: &[Block],
        depth: usize,
        text: &mut DrawText<'_>,
    ) -> Div {
        let ui = self.ui();
        let mut drawn = Vec::with_capacity(blocks.len());
        for (k, block) in blocks.iter().enumerate() {
            drawn.push(self.markdown_block(&format!("{id}-{k}"), block, depth, text));
        }
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(ui.z(space::S6))
            .children(drawn)
    }

    /// One block, `depth` lists deep.
    fn markdown_block(
        &self,
        id: &str,
        block: &Block,
        depth: usize,
        text: &mut DrawText<'_>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        match block {
            Block::Text(inline) => div()
                .w_full()
                .child(text(id.to_owned(), inline))
                .into_any_element(),
            Block::List(list) => {
                let mut items = Vec::with_capacity(list.items.len());
                for (k, item) in list.items.iter().enumerate() {
                    let marker = match list.start {
                        Some(start) => {
                            let n = u64::from(start) + u64::try_from(k).unwrap_or(u64::MAX);
                            div().child(format!("{n}."))
                        }
                        None if depth.is_multiple_of(2) => div().child("\u{2022}"),
                        None => div().child("\u{25e6}"),
                    };
                    let task = item.checked.map(|done| {
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .justify_center()
                            .size(ui.z(space::S12))
                            .rounded(ui.z(space::S2))
                            .border_1()
                            .border_color(hsla(if done { theme.accent } else { theme.text_muted }))
                            .when(done, |d| {
                                d.bg(hsla(theme.accent)).child(icon(
                                    IconName::Check,
                                    ui.z(space::S10),
                                    hsla(solid(theme.editor)),
                                ))
                            })
                    });
                    items.push(
                        div()
                            .flex()
                            .items_start()
                            .gap(ui.z(space::S6))
                            .child(
                                marker
                                    .flex_none()
                                    .min_w(ui.z(space::S10))
                                    .text_color(hsla(theme.text_muted)),
                            )
                            .children(task.map(|t| t.mt(ui.z(space::S2))))
                            .child(div().flex_1().min_w_0().child(self.markdown_blocks(
                                &format!("{id}-{k}"),
                                &item.blocks,
                                depth + 1,
                                text,
                            ))),
                    );
                }
                div()
                    .flex()
                    .flex_col()
                    .gap(ui.z(space::S2))
                    .children(items)
                    .into_any_element()
            }
            Block::Quote(blocks) => div()
                .w_full()
                .pl(ui.z(space::S8))
                .border_l_2()
                .border_color(hsla(theme.border))
                .text_color(hsla(theme.text_muted))
                .child(self.markdown_blocks(id, blocks, depth, text))
                .into_any_element(),
            Block::Code(code) => div()
                .w_full()
                .px(ui.z(space::S8))
                .py(ui.z(space::S4))
                .rounded(ui.z(RADIUS))
                .bg(hsla(theme.editor))
                .font_family(self.settings.code_font.clone())
                .text_size(ui.z(CODE_CARD))
                .text_color(hsla(theme.editor_foreground))
                .child(text(id.to_owned(), &code.body))
                .into_any_element(),
            Block::Rule => div()
                .w_full()
                .h(px(1.0))
                .my(ui.z(space::S2))
                .bg(hsla(theme.border_variant))
                .into_any_element(),
        }
    }

    /// `inline`'s styles as drawn, `mark` styling the caller's mark of a
    /// number over a range.
    pub(crate) fn inline_style(
        &self,
        inline: &Inline,
        mark: &mut dyn FnMut(usize, &Range<usize>, &mut HighlightStyle),
    ) -> InlineStyle {
        let theme = self.theme;
        let code_font = SharedString::from(self.settings.code_font.clone());
        let mut out = InlineStyle {
            highlights: Vec::new(),
            code: Vec::new(),
            urls: Vec::new(),
        };
        for piece in inline.pieces() {
            let mut style = HighlightStyle::default();
            if let Some(kind) = piece.c {
                style.color = Some(hsla(theme.c_kind(kind)));
            }
            if piece.strong {
                style.font_weight = Some(FontWeight::BOLD);
            }
            if piece.emphasis {
                style.font_style = Some(FontStyle::Italic);
            }
            if piece.strike {
                style.strikethrough = Some(StrikethroughStyle {
                    thickness: px(1.0),
                    color: None,
                });
            }
            if piece.code {
                style.background_color = Some(hsla(theme.editor));
                out.code.push((piece.range.clone(), code_font.clone()));
            }
            if let Some(url) = piece.link {
                style.color = Some(hsla(theme.text_accent));
                out.urls.push((piece.range.clone(), url.to_owned()));
            }
            if let Some(n) = piece.mark {
                mark(n, &piece.range, &mut style);
            }
            out.highlights.push((piece.range, style));
        }
        out
    }

    /// `inline` as selectable text (id `id`), its links opened on a
    /// click, `mark` styling the caller's marks.
    pub(crate) fn markdown_text(
        &self,
        id: String,
        inline: &Inline,
        mark: &mut dyn FnMut(usize, &Range<usize>, &mut HighlightStyle),
    ) -> AnyElement {
        let InlineStyle {
            highlights,
            code,
            urls,
        } = self.inline_style(inline, mark);
        let shown = SharedString::from(inline.text.clone());
        let styled = StyledText::new(shown.clone())
            .with_highlights(highlights)
            .with_font_family_overrides(code);
        SelectableText::new(
            ElementId::Name(id.into()),
            shown,
            styled,
            hsla(self.theme.selection),
            move |text| {
                if urls.is_empty() {
                    return text;
                }
                let ranges = urls.iter().map(|(range, _)| range.clone()).collect();
                text.on_click(ranges, move |ix, _, cx| {
                    if let Some((_, url)) = urls.get(ix) {
                        cx.open_url(url);
                    }
                })
            },
        )
        .into_any_element()
    }
}
