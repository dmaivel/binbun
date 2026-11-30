//! The Variables, Registers and Stack panels (in the right dock) at a stop,
//! each value drawn by the one value component (`ui::value`): its changed
//! state the `--modified` wash, greyed while the program runs and until a
//! new stop's reads come.
//!
//! - **Variables**: the selected frame's variables, a tree opened one
//!   level per click, one-line rows of name and value; the type and place
//!   (`long · rbp-8h`) on a second line where the panel is wide, else in
//!   the row's tooltip. "not live here" where no row of the location
//!   table covers the pc. Room above for the watches to come.
//! - **Registers**: those the frame's function reads or writes first,
//!   the rest folded by the target description's groups; hex in the code
//!   font, the flags as their named bits, where a value points as its
//!   chain; in a caller frame, those the unwinder did not recover greyed
//!   "not known in this frame".
//! - **Stack**: rows and rows from the frame's stack pointer up, one word
//!   each, no headings: the registers pointing at it, its address, its
//!   value and a note (the frame's variable there and its value, a return
//!   address's target, a saved frame pointer, a pointer's chain). The
//!   stack pointer's row lit (the stop line's colour, a caller's line's
//!   in a caller frame). Only the rows on screen are read.

use std::cell::Cell;
use std::rc::Rc;

use binbun_gui_view::debug_values::{
    Empty, Note, RegisterGroup, RegisterRow, RegistersBody, StackBody, StackRow, VariableRow,
    VariablesBody,
};
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Bounds, ClickEvent, Context, Div, FontWeight, Pixels, ScrollEvent, ScrollHandle,
    SharedString, Stateful, Window, div, relative,
};

use crate::panes::measured;
use crate::sidebar::tabular;
use crate::theme::{dim, hsla};
use crate::ui::scale::{CODE_CARD, INDENT, RADIUS, ROW, ROW_INSIDE, ROW_OUTSIDE, SMALL, space};
use crate::ui::tree_row::Disclosure;
use crate::ui::value::Size;
use crate::workspace::Workspace;

/// From this width (logical) Variables writes each variable's place
/// beside its type (else in its tooltip).
const WIDE: f32 = 460.0;

/// The longest name Variables' name column is wide for, in characters.
const NAME_CHARS: usize = 16;

/// The share of a Variables row a value takes at most, the type cut
/// first.
const VALUE_SHARE: f32 = 0.7;

/// The widest register name Registers lines its values up after
/// (`fs_base`), and its header's title, in characters.
const REGISTER_NAME: f32 = 8.0;

/// The registers Stack names on a row (`rsp rbp`), in characters.
const STACK_REGISTERS: f32 = 7.0;

/// A stack address's digits (a user-space address's 12).
const STACK_ADDRESS: f32 = 12.0;

/// A word's digits.
const WORD_DIGITS: f32 = 16.0;

/// What the panels keep of how they were drawn.
#[derive(Debug)]
pub struct ValuesUi {
    /// Variables' bounds: its width chooses one line or two.
    variables: Rc<Cell<Bounds<Pixels>>>,
    /// Stack's scroll: the rows on screen.
    stack: ScrollHandle,
}

impl Default for ValuesUi {
    fn default() -> Self {
        Self {
            variables: Rc::default(),
            stack: ScrollHandle::new(),
        }
    }
}

impl Workspace {
    /// A panel's list: the dock's insets, scrolling.
    fn values_list(&self, id: &'static str) -> Stateful<Div> {
        div()
            .id(id)
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .pt(self.z(space::S4))
            .pb(self.z(space::S8))
    }

    /// A panel with nothing to show: why, and Run… if it would fill it.
    fn values_empty(&self, glyph: IconName, empty: Empty, cx: &mut Context<Self>) -> Div {
        let action = empty.run.then(|| self.frames_run(cx).into_any_element());
        div().child(self.ui().empty_state(glyph, empty.sentence, action))
    }

    /// Why a panel's values do not read, as its one line.
    fn values_refused(&self, why: String) -> Div {
        div()
            .px(self.z(ROW_INSIDE))
            .text_color(hsla(self.theme.text_muted))
            .child(why)
    }

    /// The width of `chars` characters of the code font at the cards'
    /// size.
    fn card_chars(&mut self, window: &Window, chars: f32) -> Pixels {
        let advance = self.char_width(window) / self.code_size();
        self.z(CODE_CARD * advance * chars)
    }

    /// The Variables panel.
    pub fn render_variables(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        self.ask_debug_values();
        let wide = self.values_ui.variables.get().size.width >= self.z(WIDE);
        let char_width = self.card_chars(window, 1.0);
        let list = self.values_list("variables-panel");
        let body = match self.debug.variables_body() {
            VariablesBody::Empty(empty) => list
                .child(self.values_empty(IconName::Braces, empty, cx))
                .into_any_element(),
            VariablesBody::Refused(why) => list.child(self.values_refused(why)).into_any_element(),
            VariablesBody::Sections { parameters, locals } => {
                // One name column for both sections: the longest name shown
                // and its indent, capped.
                let column = parameters
                    .iter()
                    .chain(&locals)
                    .map(|row| {
                        #[expect(clippy::cast_precision_loss, reason = "a name's length")]
                        let chars = row.name.chars().count().min(NAME_CHARS) as f32;
                        self.indent(row.depth) + char_width * chars
                    })
                    .fold(Pixels::ZERO, Pixels::max);
                let mut index = 0;
                let mut elements: Vec<AnyElement> = Vec::new();
                for (title, rows) in [("Parameters", parameters), ("Locals", locals)] {
                    if rows.is_empty() {
                        continue;
                    }
                    let top_level = rows.iter().filter(|row| row.depth == 0).count();
                    elements.push(
                        self.ui()
                            .section_header(title)
                            .count(top_level)
                            .in_list()
                            .build()
                            .into_any_element(),
                    );
                    for row in rows {
                        elements.push(self.variable_row(index, row, column, wide, cx));
                        index += 1;
                    }
                }
                list.children(elements).into_any_element()
            }
        };
        div()
            .relative()
            .size_full()
            .child(
                measured(Rc::clone(&self.values_ui.variables))
                    .absolute()
                    .size_full(),
            )
            .child(body)
            .into_any_element()
    }

    /// A tree row's indent at `depth`.
    fn indent(&self, depth: usize) -> Pixels {
        #[expect(clippy::cast_precision_loss, reason = "a tree's depth")]
        let depth = depth as f32;
        self.z(INDENT * depth)
    }

    /// A variable's row: its name in the name column (`column` wide with
    /// its indent), its value after it, its type at the row's end (cut
    /// first), with its place if `wide`, else in its tooltip; a click
    /// opens it.
    fn variable_row(
        &self,
        index: usize,
        row: VariableRow,
        column: Pixels,
        wide: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let font = SharedString::from(self.settings.code_font.clone());
        let VariableRow {
            depth,
            path,
            name,
            value,
            state,
            type_name,
            place,
            why,
            open,
        } = row;
        let name_width = (column - self.indent(depth)).max(Pixels::ZERO);
        let kind = match (&place, wide) {
            (Some(place), true) => format!("{type_name} · {place}"),
            _ => type_name.clone(),
        };
        let line = div()
            .flex()
            .items_center()
            .min_w_0()
            .gap(self.z(space::S6))
            .font_family(font.clone())
            .text_size(self.z(CODE_CARD))
            .child(
                div()
                    .flex_none()
                    .w(name_width)
                    .overflow_hidden()
                    .text_ellipsis()
                    .text_color(hsla(theme.text))
                    .child(name),
            )
            .child(
                ui.value(value, state, font, Size::Panel)
                    .flex_none()
                    .max_w(relative(VALUE_SHARE)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .text_right()
                    .text_color(hsla(theme.text_placeholder))
                    .child(kind),
            );
        // The type and place in the tooltip, and why it does not read.
        let detail = match &place {
            Some(place) => format!("{type_name} · {place}"),
            None => type_name,
        };
        let tip = match why {
            Some(why) if detail.is_empty() => why,
            Some(why) => format!("{detail}: {why}"),
            None => detail,
        };
        let disclosure = match open {
            None => Disclosure::Leaf,
            Some(false) => Disclosure::Closed,
            Some(true) => Disclosure::Open,
        };
        let toggle = {
            let path = path.clone();
            cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.debug.toggle_value(&path);
                this.ask_debug_values();
                cx.notify();
            })
        };
        let opens = open.is_some();
        ui.tree_row(("variable", index), depth)
            .disclosure(disclosure)
            .name(line)
            .on_toggle(toggle)
            .build()
            .when(!tip.is_empty(), |row| row.tooltip(ui.tooltip(tip, None)))
            .when(opens, |row| {
                row.cursor_pointer()
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.debug.toggle_value(&path);
                        this.ask_debug_values();
                        cx.notify();
                    }))
            })
            .into_any_element()
    }

    /// The Registers panel.
    pub fn render_registers(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        self.ask_debug_values();
        let name_width = self.card_chars(window, REGISTER_NAME);
        let list = self.values_list("registers-panel");
        match self.debug.registers_body() {
            RegistersBody::Empty(empty) => list
                .child(self.values_empty(IconName::Cpu, empty, cx))
                .into_any_element(),
            RegistersBody::Refused(why) => list.child(self.values_refused(why)).into_any_element(),
            RegistersBody::Rows { used, groups } => {
                let value_width = self.card_chars(window, WORD_DIGITS) + self.z(2.0 * space::S4);
                let columns = [name_width, value_width];
                let header = self.table_header(&[
                    ("Register", Some(name_width), false),
                    ("Value", Some(value_width), true),
                    ("Points to", None, false),
                ]);
                let mut rows: Vec<AnyElement> = used
                    .into_iter()
                    .enumerate()
                    .map(|(index, row)| {
                        self.register_row(("register", index), 0, index, row, columns)
                    })
                    .collect();
                for (index, group) in groups.into_iter().enumerate() {
                    rows.extend(self.register_group(index, group, columns, cx));
                }
                list.child(header).children(rows).into_any_element()
            }
        }
    }

    /// A group of the registers the function does not use: its header (a
    /// click opens or folds it), its registers while open.
    fn register_group(
        &self,
        index: usize,
        group: RegisterGroup,
        columns: [Pixels; 2],
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let RegisterGroup { name, open, rows } = group;
        let title = capitalized(&name);
        let count = rows.len();
        let toggle =
            move |this: &mut Self, _: &ClickEvent, _: &mut Window, cx: &mut Context<Self>| {
                this.debug.toggle_group(&name);
                this.ask_debug_values();
                cx.notify();
            };
        // A tree row: its guide runs down its registers while open.
        let header = self
            .ui()
            .tree_row(("register-group", index), 0)
            .disclosure(if open {
                Disclosure::Open
            } else {
                Disclosure::Closed
            })
            .name(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(hsla(self.theme.text_muted))
                    .child(title),
            )
            .end(count.to_string())
            .on_toggle(cx.listener(toggle.clone()))
            .build()
            .cursor_pointer()
            .on_click(cx.listener(toggle))
            .into_any_element();
        let mut elements = vec![header];
        if open {
            elements.extend(rows.into_iter().enumerate().map(|(row_index, row)| {
                self.register_row(
                    ("register-in", index * 1000 + row_index),
                    1,
                    row_index,
                    row,
                    columns,
                )
            }));
        }
        elements
    }

    /// A register's row at `depth` (in an opened group: 1), the `stripe`th
    /// of its run (every other one striped): its name, its value, what it
    /// holds (its flags, where it points).
    fn register_row(
        &self,
        id: (&'static str, usize),
        depth: usize,
        stripe: usize,
        row: RegisterRow,
        columns: [Pixels; 2],
    ) -> AnyElement {
        let [name_width, value_width] = columns;
        let ui = self.ui();
        let theme = self.theme;
        let font = SharedString::from(self.settings.code_font.clone());
        let RegisterRow {
            name,
            value,
            state,
            note,
        } = row;
        let line = div()
            .flex()
            .items_center()
            .min_w_0()
            .gap(self.z(space::S6))
            .child(
                div()
                    .flex_none()
                    .w(name_width)
                    .font_family(font.clone())
                    .text_size(self.z(CODE_CARD))
                    .text_color(hsla(theme.text_muted))
                    .child(name),
            )
            .child(div().flex().flex_none().w(value_width).child(ui.value(
                value,
                state,
                font.clone(),
                Size::Panel,
            )))
            .children(note.clone().map(|note| {
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .font_family(font)
                    .text_size(self.z(CODE_CARD))
                    .text_color(hsla(theme.text_placeholder))
                    .child(note)
            }));
        ui.tree_row(id, depth)
            .flat()
            .name(line)
            .build()
            .when(stripe % 2 == 1, |row| row.bg(hsla(theme.row_stripe)))
            .when_some(note, |row, note| row.tooltip(ui.tooltip(note, None)))
            .into_any_element()
    }

    /// A table's header row: each column's title (small, semibold, the
    /// placeholder's colour) at its width (the last takes the rest), inset
    /// as the value wash is where its column holds values, the row's inset
    /// as its rows', one hairline under it.
    fn table_header(&self, columns: &[(&'static str, Option<Pixels>, bool)]) -> Div {
        let theme = self.theme;
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(space::S6))
            .h(self.z(ROW))
            .px(self.z(ROW_INSIDE))
            .border_b_1()
            .border_color(hsla(theme.border_variant))
            .text_size(self.z(SMALL))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(hsla(theme.text_placeholder))
            .whitespace_nowrap()
            .children(columns.iter().map(|&(title, width, values)| {
                let cell = div()
                    .overflow_hidden()
                    .when(values, |cell| cell.pl(self.z(space::S4)))
                    .child(title);
                match width {
                    Some(width) => cell.flex_none().w(width),
                    None => cell.flex_1().min_w_0(),
                }
            }))
    }

    /// The Stack panel: the rows on screen of the frame's stack, read as
    /// they show.
    pub fn render_stack(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let row = self.z(ROW);
        let scroll = self.values_ui.stack.clone();
        let top = -f32::from(scroll.offset().y);
        let height = f32::from(scroll.bounds().size.height);
        let height = if height > 0.0 { height } else { 1200.0 };
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rows of a scroll offset and a panel's height, at least 0"
        )]
        let (first, count) = (
            (top / f32::from(row)).floor().max(0.0) as usize,
            (height / f32::from(row)).ceil().max(0.0) as usize + 1,
        );
        self.debug.set_stack_window(first..first + count);
        self.ask_debug_values();
        let columns = [
            self.card_chars(window, STACK_REGISTERS),
            self.card_chars(window, STACK_ADDRESS),
            self.card_chars(window, WORD_DIGITS),
        ];
        let list = div()
            .id("stack-panel")
            .size_full()
            .overflow_y_scroll()
            .track_scroll(&scroll)
            .on_scroll(cx.listener(|_, _: &ScrollEvent, _, cx| cx.notify()))
            .px(self.z(ROW_OUTSIDE))
            .pt(self.z(space::S4));
        match self.debug.stack_body(first..first + count) {
            StackBody::Empty(empty) => list
                .child(self.values_empty(IconName::Rows3, empty, cx))
                .into_any_element(),
            StackBody::Refused(why) => list.child(self.values_refused(why)).into_any_element(),
            StackBody::Rows {
                rows,
                total,
                innermost,
                live,
            } => {
                #[expect(clippy::cast_precision_loss, reason = "at most 4096 rows")]
                let content = row * total as f32;
                let [registers, address, value] = columns;
                // The header stays over the rows as they scroll.
                let header = self.table_header(&[
                    ("", Some(registers), false),
                    ("Address", Some(address), false),
                    ("Value", Some(value + self.z(2.0 * space::S4)), true),
                    ("Note", None, false),
                ]);
                div()
                    .flex()
                    .flex_col()
                    .size_full()
                    .child(div().px(self.z(ROW_OUTSIDE)).child(header))
                    .child(list.flex_1().min_h_0().child(
                        div().relative().w_full().h(content).children(
                            rows.into_iter().map(|stack_row| {
                                self.stack_row(stack_row, innermost, live, columns)
                            }),
                        ),
                    ))
                    .into_any_element()
            }
        }
    }

    /// A stack word's row at its place: the registers pointing at it, its
    /// address, its value, its note; lit at the frame's stack pointer.
    fn stack_row(
        &self,
        row: StackRow,
        innermost: bool,
        live: bool,
        columns: [Pixels; 3],
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        let font = SharedString::from(self.settings.code_font.clone());
        let StackRow {
            index,
            registers,
            address,
            value,
            state,
            note,
            at_sp,
        } = row;
        let [registers_width, address_width, value_width] = columns;
        let lit = if innermost {
            theme.debug_line
        } else {
            theme.debug_frame_line
        };
        // Faded with the values while they are the last stop's.
        let lit = if live { lit } else { dim(lit) };
        let cell = |width: Pixels, color: u32, text: String| {
            div()
                .flex_none()
                .w(width)
                .overflow_hidden()
                .text_color(hsla(color))
                .child(text)
        };
        let note_color = match &note {
            Some(Note::Variable(_) | Note::Return(_)) => theme.text_muted,
            Some(Note::SavedFrame(_) | Note::Chain(_)) | None => theme.text_placeholder,
        };
        let tip = note.as_ref().map(|note| note.text().to_owned());
        #[expect(clippy::cast_precision_loss, reason = "at most 4096 rows")]
        let at = self.z(ROW) * index as f32;
        div()
            .id(("stack-word", index))
            .absolute()
            .top(at)
            .left_0()
            .right_0()
            .flex()
            .items_center()
            .gap(self.z(space::S6))
            .h(self.z(ROW))
            .px(self.z(ROW_INSIDE))
            .rounded(self.z(RADIUS))
            .when(at_sp, |d| d.bg(hsla(lit)))
            .when(!at_sp && index % 2 == 1, |d| d.bg(hsla(theme.row_stripe)))
            .font_family(font.clone())
            .font_features(tabular())
            .text_size(self.z(CODE_CARD))
            .whitespace_nowrap()
            .child(cell(registers_width, theme.text_muted, registers.join(" ")))
            .child(cell(
                address_width,
                theme.text_placeholder,
                format!("{address:X}"),
            ))
            .child(
                div()
                    .flex_none()
                    .w(value_width + self.z(2.0 * space::S4))
                    .child(ui.value(value.unwrap_or_default(), state, font, Size::Panel)),
            )
            .children(note.map(|note| {
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .text_color(hsla(note_color))
                    .child(note.text().to_owned())
            }))
            .when_some(tip, |row, tip| row.tooltip(ui.tooltip(tip, None)))
            .into_any_element()
    }
}

/// `name` with its first letter a capital (`general` → `General`).
fn capitalized(name: &str) -> String {
    let mut chars = name.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}
