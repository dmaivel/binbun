//! The people of a shared session in the window:
//!
//! - **Avatars**: one element everywhere (the title bar, the chat, the
//!   share's people, a request to join): a filled circle in the person's colour, their initials
//!   centred in the ink that reads best on it. In the title bar they stack,
//!   overlapping, newest last; the one followed is ringed in the accent;
//!   hovering says who and their role; a click opens their card (Follow,
//!   and for the owner Editor, Viewer, Remove). A button beside them,
//!   Share (Shared in a session), opens the share's popover; right of it, in a
//!   session, the chat's button: a small accent dot while messages came
//!   unseen, a red count instead of mentions of this person.
//!   An agent connected is among them, shared or not: its harness's mark
//!   on its circle (the Bot glyph for one unknown), its card the same.
//! - **Carets**: each other's cursor where it is, at its column in the
//!   listing and the C, a bar in their colour, their line washed in it;
//!   who is on the line, their avatar and name, muted, right after the
//!   line's text (the code is never covered; the pane's edge cuts them).
//! - **Where everyone is**: the share's popover and each one's card say
//!   where they are (function, address, view; a click goes there), and
//!   the listing's scrollbar and the hex overview strip carry a tick in
//!   each one's colour at their address (named in its tooltip; a click
//!   goes there), ticks at about one spot kept apart.
//! - **The status bar** says the session: how many are in it, the link (how
//!   it goes and its round trip; addresses only in its tooltip), a peer's
//!   last change for a while, and the conflicts and refused changes when
//!   there are any (a click opens their list).
//! - **The session panels** (right dock tabs) are the chat (under each
//!   day's header, messages grouped by author as Threads' posts, this
//!   person as `You`; the session's comings and goings as timed lines with
//!   their icon, one person leaving and joining again within minutes
//!   folded; the times in the user's zone; gaps, no lines, between them;
//!   a "New" label where unread starts; the places a message names as links, resolved when it was
//!   sent (`binbun_gui_view::chat`), Insert Location's as chips, code in
//!   the code font, mentions in the links' colour, `@You` washed and its
//!   message barred in the accent; the framed message box with `@`
//!   completion and Insert Location), or the conflicts or refused changes
//!   the status bar opened.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::{Range, RangeInclusive};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use binbun_gui_view::cdoc::CDocument;
use binbun_gui_view::chat::{self, Coming, Run};
use binbun_gui_view::collab::{
    Avatar, ChatGroup, ChatItem, ChatText, Colours, Cursor, Person, Place, Role, Selection, Trust,
    Whereabouts, fingerprint, group_chat, link_text, local_full, spread_ticks, stack,
};
use binbun_gui_view::commands::{self, Command};
use binbun_gui_view::feature_map::Across;
use binbun_gui_view::layout::PaneId;
use binbun_gui_view::listing::{Listing, Role as TokenRole, Token};
use binbun_gui_view::selection::{TextPos, item_lines};
use binbun_gui_view::session::Session;
use binbun_gui_view::sharing::{
    Admission, EditsOff, PeopleEntry, Presence, history_label, listed_text, listing_text,
    more_title, pending_text, people_list, person_meta, sends_summary,
};
use binbun_gui_view::talk::{Dot, Participant, YOU};
use binbun_gui_view::{Node, View};
use binbun_session::journal::{EngineVersion, Key, PublicKey};
use binbun_session::mention;
use gpui_kit::assets::IconName;
use gpui_kit::base::TextSelection;
use gpui_kit::component::input::TextareaState;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, ClickEvent, ClipboardItem, Context, Div, ElementId, Entity, Focusable, FontWeight,
    HighlightStyle, Hsla, InteractiveText, MouseButton, MouseDownEvent, MouseMoveEvent, Pixels,
    Point, ScrollAnchor, SharedString, Stateful, StyledText, UnderlineStyle, Window, div, px,
};
use jiff::civil::Date;
use jiff::tz::TimeZone;

use super::{CHAT, ChatJump, CollabUi, Copied, Popover, Tab, WAITING, unix_ms};
use crate::collab_net::Net;
use crate::context_menu::{Beside, OwnItem};
use crate::icons::icon;
use crate::listing_view::SCROLLBAR;
use crate::right_dock::Panel;
use crate::selectable_text::SelectableText;
use crate::theme::{hsla, solid, with_alpha};
use crate::threads_view::{Completion, MENTION_WASH, type_mention};
use crate::ui::avatar;
use crate::ui::button::Kind as ButtonKind;
use crate::ui::popover::Dismiss;
use crate::ui::scale::CODE_CARD;
use crate::ui::scale::{
    AVATAR_GAP, GROUP_GAP, HEADER_ABOVE, ICON_SMALL, INSET, ROW_OUTSIDE, SMALL, SMALL_LINE,
    STACK_GAP, face, space,
};
use crate::ui::scale::{CONTROL_INSET, ROW_INSIDE};
use crate::ui::scale::{PILE_OVERLAP, RADIUS, RING};
use crate::ui::status::Dot as StatusDot;
use crate::ui::status::Status;
use crate::ui::switch::switch;
use crate::ui::tag::Tone;
use crate::ui::tooltip::Tip;
use crate::workspace::{ICON, ICON_BUTTON, TITLE_PAD, Workspace};
use binbun_gui_view::collab::{count_text, session_text, shown_name, stop_text};
use gpui_kit::component::Disableable as _;

/// How long the status bar says a peer's change or a follow.
const NOTICE: Duration = Duration::from_secs(6);

/// The status bar's View only tag's height (logical): odd as the bar's
/// 25 inside its top edge, so it sits the same 4 from both (a pixel
/// above it makes up the bar's own pixel below its items).
const VIEW_ONLY_TAG: f32 = 17.0;

/// A person's card's width (logical).
pub(super) const CARD_WIDTH: f32 = 280.0;

/// The width of a person's card's property labels (logical).
const CARD_LABEL: f32 = 72.0;

/// The share's popover's width (logical).
pub(super) const SHARE_WIDTH: f32 = 380.0;

/// The width of a role's dropdown in the share's people (logical): every
/// role's name fits, and they line up.
const ROLE_WIDTH: f32 = 76.0;

/// The width of a field or a dropdown in the share's settings (logical).
const FIELD_WIDTH: f32 = 160.0;

/// The menu beside Copy ticket (its QR code).
const TICKET_MENU: &str = "share-ticket-menu";

/// The history dropdown's menu.
const HISTORY_MENU: &str = "share-history";

/// What holding a share's ticket means (Copy ticket's tooltip).
const TICKET_TIP: &str = "Members join with this ticket; anyone else holding it can ask to join, \
                          unless only members can. It holds no secret, but it carries your IP \
                          addresses.";

/// What Add does (its tooltip).
const ADD_TIP: &str = "Add the person whose identity card is pasted (File › Copy My Identity \
                       Card gives one's own), as an editor: members are in before anyone \
                       connects, and join with the ticket";

/// How the files sent go (the files' rows' tooltip).
const SEALED_TIP: &str = "Sealed before it leaves: only members can open it. Someone who has the binary never \
     fetches it.";

/// How long the chat message gone to from the chat icon stays washed.
const CHAT_WASH: Duration = Duration::from_millis(1500);

/// The width of the accent bar at the left of a chat message that
/// mentions this person.
const MENTION_BAR: f32 = 3.0;

/// The gap between a line's text and the badges of who is on it
/// (logical).
const BADGE_GAP: f32 = 24.0;

/// A map tick's height (logical); two are a pixel more apart at least.
const TICK: f32 = 4.0;

/// How a strip draws the others' ticks.
#[derive(Clone, Copy, Debug)]
pub enum TickStyle {
    /// A scrollbar's or the hex overview's: a short bar across the strip
    /// at its far edge.
    Bar,
    /// The feature map's: a tick across its band, edged in the panel's
    /// colour so it reads on any band, and an arrow in the lane beside it
    /// (where these lie across the strip).
    Band(Across),
}

/// The places of the last frame that show the others' cursors: the
/// strips with their ticks and the lines in view with their carets and
/// selections. A move of theirs that leaves what these show as it is
/// needs no frame (`Workspace::poll_collab`).
#[derive(Default)]
pub struct Drawn {
    sites: RefCell<Vec<Site>>,
}

impl Drawn {
    /// A new frame: none yet.
    pub fn clear(&self) {
        self.sites.borrow_mut().clear();
    }

    fn push(&self, site: Site) {
        self.sites.borrow_mut().push(site);
    }
}

/// Where a cursor is along a strip (0 to 1), if on it.
type Fraction = Rc<dyn Fn(&Cursor) -> Option<f32>>;

/// A place of a frame that shows the others' cursors.
enum Site {
    /// A strip `length` long, its ticks `long` along it, `fraction`
    /// placing a cursor on it.
    Ticks {
        length: f32,
        long: f32,
        fraction: Fraction,
    },
    /// A listing's lines in view.
    Listing {
        listing: Arc<Listing>,
        lines: Range<u64>,
    },
    /// A C document's lines in view.
    C {
        document: Arc<CDocument>,
        lines: Range<usize>,
    },
}

/// The column, in characters, of token `index` on a listing line of
/// `tokens` (of a gap between tokens, where the token after it starts);
/// with none, of the line's first token after its address (the mnemonic,
/// a label, a directive).
pub fn token_column(tokens: &[Token], index: Option<usize>) -> u32 {
    let chars = |tokens: &[Token]| tokens.iter().map(|t| t.text.chars().count()).sum::<usize>();
    let column = match index {
        Some(i) => {
            let gap = tokens.get(i).is_some_and(|t| t.role == TokenRole::Space);
            chars(tokens.get(..i + usize::from(gap)).unwrap_or(tokens))
        }
        None => tokens
            .iter()
            .position(|t| !matches!(t.role, TokenRole::Prefix | TokenRole::Space))
            .map_or(0, |i| chars(tokens.get(..i).unwrap_or(tokens))),
    };
    u32::try_from(column).unwrap_or(u32::MAX)
}

/// The column, in characters, of C line `line`'s span `span` (if it is on
/// it), else of the line's first character after its indentation.
pub fn c_column(document: &CDocument, line: usize, span: Option<usize>) -> u32 {
    let Some(l) = document.lines.get(line) else {
        return 0;
    };
    let start = span
        .and_then(|s| document.spans.get(s))
        .map(|s| s.range.start)
        .filter(|start| l.range.contains(start));
    let chars = match start {
        Some(start) => document
            .text
            .get(l.range.start..start)
            .map_or(0, |t| t.chars().count()),
        None => document
            .text
            .get(l.range.clone())
            .map_or(0, |t| t.chars().take_while(|c| c.is_whitespace()).count()),
    };
    u32::try_from(chars).unwrap_or(u32::MAX)
}

/// Someone's caret on a line: their column (`None`: where the line's code
/// starts), who, in their colour on the theme.
#[derive(Clone, Debug)]
pub struct RemoteCaret {
    /// Their column on the line.
    pub column: Option<u32>,
    /// Their avatar (colour, initials).
    pub avatar: Avatar,
    /// Their name.
    pub name: String,
    /// Their colour on the theme.
    pub color: Hsla,
}

impl RemoteCaret {
    /// `person`'s caret, at `column` if their cursor's column is known, in
    /// their colour of `colours` on a dark theme or a light one.
    fn of(person: &Person, column: Option<u32>, colours: &Colours, dark: bool) -> Self {
        let avatar = person.avatar(colours);
        Self {
            column,
            color: avatar::color(&avatar, dark),
            avatar,
            name: person.name.clone(),
        }
    }
}

/// A caret drawn at `x`, `y` (in its pane) on a line `row_h` high: a bar
/// in `color` (someone's, or the theme's caret colour for one's own); who
/// another's is says [`Workspace::line_badges`].
pub fn caret_bar(color: Hsla, (x, y, row_h): (f32, f32, f32)) -> AnyElement {
    div()
        .absolute()
        .left(px(x - 1.0))
        .top(px(y))
        .w(px(2.0))
        .h(px(row_h))
        .bg(color)
        .into_any_element()
}

/// A faint wash of `caret`'s colour over a line `row_h` high.
pub fn caret_wash(caret: &RemoteCaret, row_h: f32) -> AnyElement {
    div()
        .absolute()
        .top_0()
        .left_0()
        .right_0()
        .h(px(row_h))
        .bg(caret.color.opacity(0.12))
        .into_any_element()
}

/// A wash of `color` over a row `row_h` high from `left`, `width` wide
/// (none: to the row's end): a selection's, drawn under the row's text.
pub fn selection_wash(color: Hsla, (left, width): (f32, Option<f32>), row_h: f32) -> AnyElement {
    let wash = div()
        .absolute()
        .top_0()
        .left(px(left))
        .h(px(row_h))
        .bg(color);
    match width {
        Some(width) => wash.w(px(width)),
        None => wash.right_0(),
    }
    .into_any_element()
}

/// The colour of `avatar`'s selection on a dark theme or a light one: a
/// faint wash of theirs.
fn others_selection(avatar: &Avatar, dark: bool) -> Hsla {
    avatar::color(avatar, dark).opacity(0.10)
}

/// `role`'s name as a card writes it, capitalized (`Editor`).
fn role_title(role: Role) -> String {
    let name = role.name();
    let mut chars = name.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// The roles the owner may give `key` (an agent's too, for an agent), the
/// `current` one checked; a click sets it.
fn role_items(key: PublicKey, current: Option<Role>, agent: bool) -> Vec<OwnItem> {
    let mut roles = vec![Role::Editor, Role::Viewer];
    if agent {
        roles.push(Role::Agent);
    }
    roles
        .into_iter()
        .map(|to| OwnItem {
            checked: current == Some(to),
            ..OwnItem::new(role_title(to), move |this, _, cx| {
                this.set_person_role(key, to);
                cx.notify();
            })
        })
        .collect()
}

/// The tooltip of `person`'s face in the title bar's pile: `Ann —
/// editor`, `Codex 0.42 — agent`, `, debugging` after it while their
/// program is stopped, `, followed` while they are.
fn pile_tip(person: &Person, followed: bool) -> String {
    let debugging = if person.stop.is_some() {
        ", debugging"
    } else {
        ""
    };
    let followed = if followed { ", followed" } else { "" };
    let followed = format!("{debugging}{followed}");
    match &person.agent {
        Some(agent) => format!(
            "{}{} \u{2014} {}{followed}",
            person.name,
            agent
                .version
                .as_ref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default(),
            person.role.map_or("agent", Role::name),
        ),
        None => format!(
            "{} \u{2014} {}{followed}",
            person.name,
            person.role.map_or("joining", Role::name),
        ),
    }
}

/// What `person`'s card says under their name, and its version property
/// (its label and value; whether it is another build): an agent "Agent"
/// (and its role in a session if another) and its harness's version if
/// it said; a person their role ("Joining" before they have one) and
/// their binbun.
fn card_header(person: &Person) -> (String, Option<(&'static str, String)>, bool) {
    if let Some(agent) = &person.agent {
        (
            match person.role {
                None | Some(Role::Agent) => "Agent".to_owned(),
                Some(role) => format!("Agent \u{b7} {}", role_title(role)),
            },
            agent.version.clone().map(|v| ("Version", v)),
            false,
        )
    } else {
        let (version, other) = person.version(&EngineVersion::this());
        let version = version
            .strip_prefix("binbun ")
            .map_or_else(|| version.clone(), str::to_owned);
        (
            person.role.map_or_else(|| "Joining".to_owned(), role_title),
            Some(("binbun", version)),
            other,
        )
    }
}

impl CollabUi {
    /// Whether `which` was closed by this very press (its own button's).
    pub(crate) fn just_dismissed(&self, which: Popover) -> bool {
        self.dismissed.is_some_and(|(was, at)| {
            at.elapsed() < Duration::from_millis(300)
                && match (was, which) {
                    (Popover::Person(a), Popover::Person(b)) => a == b,
                    (Popover::Session { .. }, Popover::Session { .. }) => true,
                    (Popover::Person(_), Popover::Session { .. })
                    | (Popover::Session { .. }, Popover::Person(_)) => false,
                }
        })
    }

    /// Closes the popover (a press outside it), noting which and when.
    pub(crate) fn dismiss(&mut self) {
        if let Some(popover) = self.popover.take() {
            self.dismissed = Some((popover, Instant::now()));
        }
    }

    /// Keeps `item` in the chat (the last [`CHAT`]), in time order
    /// ([`chat::place_of`]).
    pub(crate) fn say(&mut self, item: ChatItem) {
        let at = chat::place_of(self.chat.iter(), item.time());
        self.chat.insert(at, item);
        while self.chat.len() > CHAT {
            self.chat.pop_front();
        }
    }
}

impl Workspace {
    // ---- presence's bookkeeping ----

    /// Where `cursor` is: its function (by the name shown), address and
    /// view.
    pub(crate) fn whereabouts(&self, cursor: &Cursor) -> Whereabouts {
        let function = match cursor.place {
            Place::C { function, .. } | Place::Graph { function } => Some(function),
            Place::Listing | Place::Hex | Place::Xrefs => self
                .listing
                .as_ref()
                .and_then(|l| l.function_of(cursor.address))
                .map(|(_, entry)| entry),
        };
        let name = function.map(|entry| {
            self.listing
                .as_ref()
                .zip(self.session.as_ref())
                .and_then(|(l, s)| l.shown_name(entry, s.overlay()).map(str::to_owned))
                .unwrap_or_else(|| format!("sub_{entry:X}"))
        });
        Whereabouts::of(cursor, name)
    }

    /// Goes where `key`'s cursor is, in the focused pane, as following
    /// would, without following them (following another stops).
    pub(crate) fn go_to_person(&mut self, key: PublicKey) {
        let Some(cursor) = self
            .collab
            .people
            .iter()
            .find(|p| p.key == key)
            .and_then(|p| p.cursor)
        else {
            return;
        };
        if self.collab.follow.leader() != Some(key) {
            self.unfollow();
        }
        self.land_on(cursor);
    }

    /// The column of the listing's cursor on line `line` (its token's).
    pub(crate) fn listing_column(&self, line: u64, token: Option<usize>) -> u32 {
        let (Some(listing), Some(session)) = (&self.listing, &self.session) else {
            return 0;
        };
        let Some(db) = session.database() else {
            return 0;
        };
        token_column(&listing.render(db, line, session.overlay()).tokens, token)
    }

    /// The name the engine gives `key` where the user gave none (`v15`,
    /// `g_1299a8`, `sub_1E680`), as the views showed it before a peer's
    /// change.
    pub(crate) fn engine_name(&self, key: &Key) -> Option<String> {
        let session = self.session.as_ref()?;
        match key {
            Key::FunctionName(entry) => Some(
                session
                    .database()
                    .and_then(|db| db.name(*entry).map(str::to_owned))
                    .unwrap_or_else(|| format!("sub_{entry:X}")),
            ),
            Key::GlobalName(address) => Some(
                session
                    .database()
                    .and_then(|db| db.name(*address).map(str::to_owned))
                    .unwrap_or_else(|| format!("g_{address:x}")),
            ),
            Key::VariableName(variable) => {
                // The C shown before the change, if kept: the variable's
                // token there.
                let (function, _) = self.listing.as_ref()?.function_of(variable.function)?;
                let core = session.core();
                [View::Reading, View::Exact].into_iter().find_map(|view| {
                    let document = session.document(function, view)?;
                    document.spans.iter().find_map(|span| {
                        let Some(Node::Var(var)) = span.node else {
                            return None;
                        };
                        (core.variable(function, view, var).ok().as_ref() == Some(variable))
                            .then(|| document.text.get(span.range.clone()).map(str::to_owned))
                            .flatten()
                    })
                })
            }
            Key::Slot(..)
            | Key::Comment(_)
            | Key::Bookmark(..)
            | Key::Number(..)
            | Key::Type(_)
            | Key::Definition(_)
            | Key::Item(_)
            | Key::Bounds(_)
            | Key::DebugFile
            | Key::Thread(_)
            | Key::Post(_)
            | Key::Suggestion(_)
            | Key::Signature(_)
            | Key::Finding(_)
            | Key::Reviewed(..) => None,
        }
    }

    /// The people came and gone since the last look (`before`: the people
    /// then, whose names those gone go by): the avatars' order kept
    /// (newest last), a line in the chat for each while in a session. In
    /// time linear in the people.
    pub(crate) fn note_comings_and_goings(&mut self, before: &[Person]) {
        let time = u64::try_from(unix_ms()).unwrap_or(u64::MAX);
        let live = self.collab.live();
        let now: HashSet<PublicKey> = self.collab.people.iter().map(|p| p.key).collect();
        let was: HashMap<PublicKey, &Person> = before.iter().map(|p| (p.key, p)).collect();
        let mut ordered: HashSet<PublicKey> = HashSet::with_capacity(now.len());
        let mut order = Vec::with_capacity(now.len());
        let mut comings = Vec::new();
        let me = self.collab.net.as_ref().map(Net::me);
        for key in &self.collab.order {
            if now.contains(key) {
                ordered.insert(*key);
                order.push(*key);
            } else if live {
                let person = was.get(key);
                comings.push(Coming {
                    key: *key,
                    name: person
                        .map_or_else(|| self.person_name(*key), |person| person.name.clone()),
                    role: person.and_then(|person| person.role),
                    came: false,
                    time,
                });
            }
        }
        for person in &self.collab.people {
            if ordered.insert(person.key) {
                order.push(person.key);
                if live {
                    comings.push(Coming {
                        key: person.key,
                        name: if me == Some(person.key) {
                            YOU.to_owned()
                        } else {
                            person.name.clone()
                        },
                        role: person.role,
                        came: true,
                        time,
                    });
                }
            }
        }
        self.collab.order = order;
        for coming in comings {
            self.collab.say(ChatItem::Coming(coming));
        }
    }

    /// Draws the window again once the status bar's notice is to go.
    pub(crate) fn drop_notice_later(&mut self, cx: &mut Context<Self>) {
        let Some((_, at)) = &self.collab.notice else {
            return;
        };
        let left = NOTICE.saturating_sub(at.elapsed());
        self.collab.notice_timer = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(left + Duration::from_millis(50))
                .await;
            let _ = this.update(cx, |_, cx| cx.notify());
        }));
    }

    /// The title bar's right side: the others' avatars (16 px, the newest
    /// three overlapping, each ringed in the bar's colour, the one
    /// followed in the accent, an impostor in red; a click shows their
    /// card) and `+N` for the rest; then Share, or once in a session
    /// Shared (its popover) and the chat. A tooltip shows only while what
    /// its control opens is closed.
    pub fn collab_titlebar(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = self.theme;
        let ui = self.ui();
        let leader = self.collab.follow.leader();
        let (shown, hidden) = stack(&self.collab.order, leader);
        let people: Vec<&Person> = shown
            .iter()
            .filter_map(|key| self.collab.people.iter().find(|p| p.key == *key))
            .collect();
        let mut avatars: Vec<AnyElement> = people
            .into_iter()
            .enumerate()
            .map(|(i, person)| {
                let key = person.key;
                let impostor = person.agent.is_none()
                    && matches!(self.trust_of(person), Trust::Impostor { .. });
                let ring = if impostor {
                    theme.error
                } else if leader == Some(key) {
                    theme.accent
                } else {
                    // A ring of the bar's own colour parts the overlapping
                    // circles.
                    theme.background
                };
                let tip = pile_tip(person, leader == Some(key));
                div()
                    .id(("avatar", i))
                    .relative()
                    .flex_none()
                    .rounded_full()
                    .border(self.z(RING))
                    .border_color(hsla(ring))
                    .when(i > 0, |d| d.ml(self.z(-PILE_OVERLAP)))
                    .cursor_pointer()
                    .tip(
                        self.collab.popover == Some(Popover::Person(key)),
                        ui.tooltip(tip, None),
                    )
                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        let card = Popover::Person(key);
                        this.collab.popover = if this.collab.popover == Some(card)
                            || this.collab.just_dismissed(card)
                        {
                            None
                        } else {
                            Some(card)
                        };
                        cx.notify();
                    }))
                    .child(ui.avatar(&person.avatar(&self.collab.colours), face::POST))
                    .children(self.stop_badge(person, face::POST, theme.background))
                    .into_any_element()
            })
            .collect();
        if hidden > 0 {
            avatars.push(self.more_chip(hidden, cx));
        }
        let live = self.collab.live();
        // Share; in a session, Shared: either opens the share's popover.
        let open = matches!(self.collab.popover, Some(Popover::Session { .. }));
        let enabled = live || self.session.is_some();
        let button = ui
            .button("collab-button", ButtonKind::Ghost)
            .icon(IconName::Users)
            .label(if live { "Shared" } else { "Share" })
            .lit(live)
            .selected(open)
            .enabled(enabled)
            .tall()
            .build()
            .tip(
                open,
                self.key_tooltip(
                    if live { "Session" } else { "Share" },
                    Command::ShareProject,
                ),
            )
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .when(enabled, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.run(Command::ShareProject, window, cx);
                }))
            });
        // Avatars · Shared · chat.
        let pile = (!avatars.is_empty()).then(|| {
            div()
                .flex()
                .items_center()
                .children(avatars)
                .into_any_element()
        });
        let mut out: Vec<AnyElement> = pile.into_iter().collect();
        out.push(button.into_any_element());
        if live {
            out.push(self.chat_button(cx));
        }
        out
    }

    /// A surface's notification dot on its button's top-right corner (over
    /// it, nothing moves): the accent for `Dot::Unread`, red for a mention.
    pub(crate) fn notification_dot(&self, dot: Dot) -> Div {
        let theme = self.theme;
        div()
            .absolute()
            .top(self.z(3.0))
            .right(self.z(3.0))
            .size(self.z(7.0))
            .rounded_full()
            .border_1()
            .border_color(hsla(theme.background))
            .bg(hsla(match dot {
                Dot::Mention => theme.error,
                Dot::Unread => theme.accent,
            }))
    }

    /// The title bar's chat button, in a session only, the chat's
    /// notification place: its dot in the accent while chat messages are
    /// unread, red while a mention of this person in the chat is not seen.
    /// A click goes to the newest mention, else shows or hides the chat (as
    /// Ctrl+K S).
    fn chat_button(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme;
        let open = self.panel_shown(Panel::Session(Tab::Chat));
        let mark = self
            .collab
            .unread
            .dot()
            .map(|dot| self.notification_dot(dot));
        div()
            .id("chat-button")
            .relative()
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(self.z(ICON_BUTTON))
            .rounded(self.z(4.0))
            .when(open, |d| d.bg(hsla(theme.element_selected)))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .tooltip(self.key_tooltip("Chat", Command::SessionPanel))
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                match this.collab.unread.newest() {
                    Some(id) => this.jump_to_chat(id, cx),
                    None => this.toggle_panel(Panel::Session(Tab::Chat)),
                }
                cx.notify();
            }))
            .child(icon(
                IconName::MessageSquare,
                self.z(ICON),
                hsla(if open { theme.text } else { theme.text_muted }),
            ))
            .children(mark)
            .into_any_element()
    }

    /// Shows the chat scrolled to message `id` (a mention of this person),
    /// the message washed in the accent for a moment.
    fn jump_to_chat(&mut self, id: u64, cx: &mut Context<Self>) {
        self.open_panel(Panel::Session(Tab::Chat));
        let timer = cx.spawn(async move |this, cx| {
            cx.background_executor().timer(CHAT_WASH).await;
            let _ = this.update(cx, |this, cx| {
                this.collab.chat_jump = None;
                cx.notify();
            });
        });
        self.collab.chat_jump = Some(ChatJump {
            id,
            anchor: ScrollAnchor::for_handle(self.collab.chat_scroll.clone()),
            pending: true,
            _timer: timer,
        });
    }

    /// Chat message `id`'s `line`, anchored for the chat's scroll and
    /// washed in the accent while it is the one gone to ([`ChatJump`]).
    fn jumped_to(&self, line: Stateful<Div>, id: u64) -> Stateful<Div> {
        match &self.collab.chat_jump {
            Some(jump) if jump.id == id => line
                .anchor_scroll(Some(jump.anchor.clone()))
                .bg(hsla(with_alpha(self.theme.accent, 0x30)))
                .rounded(self.z(3.0)),
            _ => line,
        }
    }

    /// The card of the avatar clicked (a person's, an agent's): their
    /// avatar with the online dot, name, role and where they are (a click
    /// goes there); their fingerprint (in the code font) and version; for
    /// the owner their role as a dropdown; Follow, and for the owner
    /// Remove… (asked again in its menu), in the footer. Its blocks are
    /// apart by space, not rules.
    pub fn render_avatar_popover(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Some(Popover::Person(key)) = self.collab.popover else {
            return None;
        };
        let person = self.collab.people.iter().find(|p| p.key == key)?;
        let owner = self.collab.net.as_ref().and_then(Net::role) == Some(Role::Owner);
        // The owner's say over the others.
        let managed = owner && person.role.is_some_and(|r| r != Role::Owner);
        Some(
            self.ui()
                .popover()
                .id("avatar-popover")
                .absolute()
                .top(self.bar(TITLE_PAD))
                .right(self.z(space::S8))
                .w(self.z(CARD_WIDTH))
                .on_any_mouse_down(|_, _, cx| cx.stop_propagation())
                .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                    this.collab.dismiss();
                    cx.notify();
                }))
                .child(self.person_card_head(person, cx))
                .child(self.person_card_properties(person))
                .children(managed.then(|| self.person_card_role(person, cx)))
                .child(self.person_card_footer(person, managed, cx))
                .into_any_element(),
        )
    }

    /// A person's card's head: their avatar, its online dot ringed in the
    /// card's fill; their name; their role and where they are (a click
    /// goes there).
    fn person_card_head(&self, person: &Person, cx: &mut Context<Self>) -> Div {
        let theme = self.theme;
        let ui = self.ui();
        let key = person.key;
        let (what, _, _) = card_header(person);
        let face = div()
            .relative()
            .flex_none()
            .child(ui.avatar(&person.avatar(&self.collab.colours), face::CARD))
            .child(
                ui.dot(StatusDot::Online, Some(solid(theme.elevated)))
                    .absolute()
                    .right(self.z(-1.0))
                    .bottom(self.z(-1.0)),
            );
        let place = person.cursor.map(|cursor| {
            let location = self.whereabouts(&cursor);
            let tip = format!("Go to {}", location.text());
            let at = location
                .function
                .clone()
                .unwrap_or_else(|| location.address.clone());
            div()
                .id("popover-where")
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .cursor_pointer()
                .hover(Styled::underline)
                .tooltip(ui.tooltip(tip, None))
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.collab.popover = None;
                    this.go_to_person(key);
                    cx.notify();
                }))
                .child(format!("at {at}"))
        });
        ui.popover_section(true).child(
            div()
                .flex()
                .items_center()
                .gap(self.z(AVATAR_GAP))
                .child(face)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .gap(self.z(STACK_GAP))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(person.name.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .min_w_0()
                                .gap(self.z(space::S4))
                                .text_size(self.z(SMALL))
                                .line_height(self.z(SMALL_LINE))
                                .text_color(hsla(theme.text_muted))
                                .whitespace_nowrap()
                                .child(div().flex_none().child(what))
                                .children(place.is_some().then(|| div().child("\u{b7}")))
                                .children(place),
                        ),
                ),
        )
    }

    /// One of a person's card's properties: `label` in its column, `value`
    /// beside it.
    fn person_card_property(&self, label: &str, value: Div) -> Div {
        div()
            .flex()
            .items_center()
            .gap(self.z(space::S8))
            .child(
                div()
                    .flex_none()
                    .w(self.z(CARD_LABEL))
                    .text_size(self.z(SMALL))
                    .text_color(hsla(self.theme.text_muted))
                    .child(label.to_owned()),
            )
            .child(value.min_w_0())
    }

    /// A person's card's properties: their fingerprint in the code font,
    /// their version (in the warning's colour if another build), why they
    /// are view-only if they are, where their program stopped if it is.
    fn person_card_properties(&self, person: &Person) -> Div {
        let theme = self.theme;
        let (_, version, other) = card_header(person);
        let small = |color: u32, text: String| {
            div()
                .text_size(self.z(SMALL))
                .text_color(hsla(color))
                .child(text)
        };
        self.ui()
            .popover_section(true)
            .gap(self.z(space::S4))
            .child(
                self.person_card_property(
                    "Fingerprint",
                    div()
                        .font_family(self.settings.code_font.clone())
                        .text_size(self.z(CODE_CARD))
                        .child(fingerprint(person.key)),
                ),
            )
            .children(version.map(|(label, version)| {
                let value = if other {
                    small(theme.warning, format!("{version}: another build"))
                } else {
                    small(theme.text, version)
                };
                self.person_card_property(label, value)
            }))
            .children(
                person
                    .view_only
                    .clone()
                    .map(|why| self.person_card_property("View-only", small(theme.warning, why))),
            )
            .children(
                self.stop_text(person)
                    .map(|text| self.person_card_property("Debugger", small(theme.text, text))),
            )
    }

    /// A person's card's role, for the owner: a dropdown of the roles
    /// they may have (Agent for an agent).
    fn person_card_role(&self, person: &Person, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let key = person.key;
        let current = person.role;
        let agent = person.agent.is_some();
        let label = current.map_or_else(|| "Joining".to_owned(), role_title);
        let dropdown = ui
            .dropdown("popover-role", &label, self.menu_opened_by("popover-role"))
            .relative()
            .child(self.menu_trigger("popover-role"))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    let items = role_items(key, current, agent);
                    this.toggle_menu_beside("popover-role", Beside::Under, items, window, cx);
                }),
            );
        ui.popover_section(true).py(self.z(space::S10)).child(
            div()
                .flex()
                .items_center()
                .gap(self.z(space::S8))
                .child(
                    div()
                        .flex_none()
                        .w(self.z(CARD_LABEL))
                        .text_color(hsla(self.theme.text_muted))
                        .child("Role"),
                )
                .child(dropdown),
        )
    }

    /// A person's card's footer: Follow (Stop Following while followed);
    /// for the owner (`managed`) Remove… at its right, asked again in its
    /// menu.
    fn person_card_footer(&self, person: &Person, managed: bool, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let key = person.key;
        let cursor = person.cursor;
        let following = self.collab.follow.leader() == Some(key);
        let follow = ui
            .button("popover-follow", ButtonKind::Ghost)
            .icon(IconName::Eye)
            .label(if following {
                "Stop Following"
            } else {
                "Follow"
            })
            .selected(following)
            .tall()
            .build()
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.collab.popover = None;
                this.follow_person(key, cursor);
                cx.notify();
            }));
        let name = person.name.clone();
        let remove = managed.then(|| {
            ui.button("popover-remove", ButtonKind::Danger)
                .label("Remove…")
                .build()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                        let items = vec![OwnItem {
                            danger: true,
                            ..OwnItem::new(
                                format!("Remove {name} from the Project"),
                                move |this, _, cx| {
                                    this.collab.popover = None;
                                    this.remove_person(key);
                                    cx.notify();
                                },
                            )
                        }];
                        this.toggle_own_menu("popover-remove", e.position, items, window, cx);
                    }),
                )
        });
        ui.popover_section(true).py(self.z(space::S10)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(follow)
                .children(remove),
        )
    }

    /// `key`'s role in the shared project set to `to` (the owner's say);
    /// why it was refused in the session's status.
    fn set_person_role(&mut self, key: PublicKey, to: Role) {
        if let Some(net) = &self.collab.net
            && let Err(error) = net.set_role(key, to)
        {
            self.collab.status = Some(error);
        }
        self.refresh_people();
    }

    /// `key` removed from the shared project (the owner's say); why it was
    /// refused in the session's status.
    fn remove_person(&mut self, key: PublicKey) {
        if let Some(net) = &self.collab.net
            && let Err(error) = net.remove(key)
        {
            self.collab.status = Some(error);
        }
        self.refresh_people();
    }

    /// The share's popover (the title bar's Share, or Shared once in a
    /// session): Copy ticket in its header (the ticket's QR code behind
    /// the menu beside it); the owner's field to add a member by their
    /// identity card; the people, this window's own row first, each with
    /// their role (the owner's dropdown); who can join beside the members;
    /// the name, reach, files sent and history, folded; Start sharing, or
    /// Stop sharing and the link, in its footer. A joiner's lists the
    /// people, Leave session and the link.
    pub fn render_session_popover(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let Some(Popover::Session { stopping }) = self.collab.popover else {
            return None;
        };
        let ui = self.ui();
        let net = self.collab.net.as_ref();
        let hosting = net.is_none_or(Net::hosting);
        let owner = net.is_none_or(|net| net.role() == Some(Role::Owner));
        let header = ui
            .popover_header(if hosting {
                "Share project"
            } else {
                "Shared project"
            })
            .children(self.ticket_actions(cx));
        let qr = self
            .collab
            .ticket
            .as_ref()
            .filter(|_| self.collab.show_qr)
            .map(|ticket| ui.popover_section(true).child(self.ticket_code(ticket)));
        let field = if owner && hosting {
            self.share_card_field(window, cx)
        } else {
            None
        };
        let body = div()
            .id("share-body")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .pb(self.z(space::S6))
            .children(field)
            .child(self.share_people(owner, cx))
            .children(hosting.then(|| self.share_admission(cx)))
            .children(hosting.then(|| self.share_more(window, cx)));
        // A press outside closes it (one on its own button too: that
        // button's click then leaves it closed, `just_dismissed`), but not
        // while one of its menus is open (a role's, the history's): the
        // press is the menu's. Escape, whatever has the focus
        // (`close_collab_dialog`).
        let this = cx.weak_entity();
        let tall = window.viewport_size().height - self.bar(TITLE_PAD) - self.z(space::S16);
        Some(
            ui.popover()
                .id("session-popover")
                .absolute()
                .top(self.bar(TITLE_PAD))
                .right(self.z(space::S8))
                .w(self.z(SHARE_WIDTH))
                .max_h(tall)
                .dismissed_by(move |_, cx| {
                    let _ = this.update(cx, |this, cx| {
                        if this.context_menu.is_none() {
                            this.collab.dismiss();
                            cx.notify();
                        }
                    });
                })
                .child(header)
                .children(qr)
                .child(body)
                .child(self.share_footer(stopping, cx))
                .into_any_element(),
        )
    }

    /// The share's header's actions once its ticket is made: Copy ticket
    /// (what holding the ticket means in its tooltip), and the menu that
    /// shows or hides the ticket's QR code.
    fn ticket_actions(&self, cx: &mut Context<Self>) -> Option<Div> {
        let ticket = self.collab.ticket.clone()?;
        let ui = self.ui();
        let (id, label) = Copied::Ticket.button();
        let label = if self.collab.copied == Some(Copied::Ticket) {
            "Copied"
        } else {
            label
        };
        let copy = ui
            .button(id, ButtonKind::Secondary)
            .icon(IconName::Copy)
            .label(label)
            .keeps_focus()
            .build()
            .tooltip(ui.tooltip(TICKET_TIP, None))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(ticket.clone()));
                this.collab.copied = Some(Copied::Ticket);
                cx.notify();
            }));
        let shown = self.collab.show_qr;
        let menu = ui
            .icon_button(TICKET_MENU, IconName::ChevronDown)
            .build()
            .tip(
                self.menu_opened_by(TICKET_MENU),
                ui.tooltip("More for the ticket", None),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    let label = if shown {
                        "Hide QR Code"
                    } else {
                        "Show QR Code"
                    };
                    let item = OwnItem::new(label, move |this, _, cx| {
                        this.collab.show_qr = !shown;
                        cx.notify();
                    });
                    this.toggle_own_menu(TICKET_MENU, e.position, vec![item], window, cx);
                }),
            );
        Some(
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(self.z(space::S6))
                .child(copy)
                .child(menu),
        )
    }

    /// The owner's field to add a member by their identity card, and Add
    /// (the member is an editor until their row's dropdown says
    /// otherwise); why a card was not added under it.
    fn share_card_field(&self, window: &Window, cx: &mut Context<Self>) -> Option<Div> {
        let input = self.collab.card_input.as_ref()?;
        let ui = self.ui();
        let add = ui
            .button("collab-add-member", ButtonKind::Secondary)
            .label("Add")
            .keeps_focus()
            .build()
            .tooltip(ui.tooltip(ADD_TIP, None))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.add_member(window, cx);
            }));
        Some(
            div()
                .flex()
                .flex_col()
                .gap(self.z(space::S4))
                .p(self.z(CONTROL_INSET))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(self.z(space::S6))
                        .child(ui.field(input, window, cx).flex_1())
                        .child(add),
                )
                .children(
                    self.collab
                        .member_error
                        .clone()
                        .map(|why| self.share_note(why, self.theme.error)),
                ),
        )
    }

    /// A small line of the share's popover in `color`, at its rows' inset.
    fn share_note(&self, text: impl Into<SharedString>, color: u32) -> Div {
        div()
            .min_w_0()
            .px(self.z(space::S4))
            .text_size(self.z(SMALL))
            .line_height(self.z(SMALL_LINE))
            .text_color(hsla(color))
            .child(text.into())
    }

    /// The share's People: this window's own row, those in the session as
    /// they came, the members away (before sharing, the cards to add).
    fn share_people(&self, owner: bool, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let net = self.collab.net.as_ref();
        let me = match net {
            Some(net) => Some((net.me(), net.role())),
            None => self.collab.me.map(|key| (key, Some(Role::Owner))),
        };
        let mut online: Vec<(PublicKey, Option<Role>)> = self
            .collab
            .order
            .iter()
            .filter_map(|key| self.collab.people.iter().find(|p| p.key == *key))
            .map(|p| (p.key, p.role))
            .collect();
        for person in &self.collab.people {
            if online.iter().all(|&(key, _)| key != person.key) {
                online.push((person.key, person.role));
            }
        }
        let members: Vec<(PublicKey, Role)> = if net.is_some() {
            self.collab.members.clone()
        } else {
            self.collab.adding.iter().map(|a| (a.key, a.role)).collect()
        };
        let whom = |key: PublicKey| {
            let person = self.collab.people.iter().find(|p| p.key == key);
            let name = person.map(|p| p.name.clone()).or_else(|| {
                self.collab
                    .adding
                    .iter()
                    .find(|a| a.key == key)
                    .map(|a| a.name.clone())
            });
            (
                name.unwrap_or_else(|| self.person_name(key)),
                person.is_some_and(|p| p.agent.is_some()) || self.is_agent(key),
            )
        };
        let entries = people_list(me, &online, &members, whom);
        let rows: Vec<Div> = entries
            .iter()
            .enumerate()
            .map(|(i, entry)| self.share_person(i, entry, owner, cx))
            .collect();
        div()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .child(
                ui.section_header("People")
                    .count(entries.len())
                    .in_list()
                    .build(),
            )
            .child(ui.rows(rows))
    }

    /// One of the share's people: their avatar (the online dot while in
    /// the session), name, where they are or that they follow this
    /// window; their role at the end, the owner's dropdown for the
    /// others. A click goes where they are.
    fn share_person(
        &self,
        i: usize,
        entry: &PeopleEntry,
        owner: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let key = entry.key;
        let sharing = self.collab.net.is_some();
        let person = self.collab.people.iter().find(|p| p.key == key);
        let queued = self
            .collab
            .adding
            .iter()
            .find(|a| a.key == key)
            .filter(|_| !sharing);
        let name = if entry.me {
            if self.collab.my_name.is_empty() {
                self.typed_name(cx)
            } else {
                self.collab.my_name.clone()
            }
        } else if let Some(person) = person {
            person.name.clone()
        } else if let Some(queued) = queued {
            queued.name.clone()
        } else {
            self.person_name(key)
        };
        let avatar = if entry.me {
            self.collab.colours.avatar(key, &name)
        } else if let Some(person) = person {
            person.avatar(&self.collab.colours)
        } else {
            self.face(key, &name)
        };
        let agent = person.is_some_and(|p| p.agent.is_some()) || entry.role == Some(Role::Agent);
        let place = if entry.me {
            self.presence_cursor(self.layout.focused())
        } else {
            person.and_then(|p| p.cursor)
        }
        .map(|cursor| self.whereabouts(&cursor));
        let meta = self.share_person_meta(entry, person, agent, place.as_ref());
        let managed = owner
            && !entry.me
            && (queued.is_some() || (sharing && entry.role.is_some_and(|r| r != Role::Owner)));
        let end = if managed {
            self.share_role(i, entry, &name, agent, queued.is_some(), cx)
                .into_any_element()
        } else {
            div()
                .text_color(hsla(theme.text_muted))
                .child(match entry.role {
                    Some(role) => role_title(role),
                    None if agent => "Agent".to_owned(),
                    None => "Joining".to_owned(),
                })
                .into_any_element()
        };
        // The online dot while in the session (before sharing, the agents
        // connected).
        let face = self.online_face(&avatar, entry.online && (sharing || !entry.me));
        let go = place
            .filter(|_| !entry.me)
            .map(|w| format!("Go to {}", w.text()));
        let click = go.map(|tip| {
            (
                ui.tooltip(tip, None),
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.collab.popover = None;
                    this.go_to_person(key);
                    cx.notify();
                }),
            )
        });
        ui.list_row(("share-person", i))
            .on(theme.elevated)
            .leading(face)
            .title(if entry.me {
                "You".to_owned()
            } else {
                shown_name(&name)
            })
            .meta(
                // Under the name, past the avatar (wider than an icon).
                div().ml(self.z(face::ROW - ICON)).child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .child(meta),
                ),
            )
            .end(end)
            .build_with(|lines| match click {
                Some((tip, go)) => lines.cursor_pointer().tooltip(tip).on_click(go),
                None => lines,
            })
    }

    /// A person's row's second line: where they are (`place`) and whether
    /// they follow this window; joining, offline, or (before sharing) a
    /// card to add.
    fn share_person_meta(
        &self,
        entry: &PeopleEntry,
        person: Option<&Person>,
        agent: bool,
        place: Option<&Whereabouts>,
    ) -> String {
        let sharing = self.collab.net.is_some();
        let at = place.map(|w| w.function.clone().unwrap_or_else(|| w.address.clone()));
        let mine = self.collab.net.as_ref().map(Net::me);
        let follows_me = mine.is_some() && person.and_then(|p| p.following) == mine;
        let presence = if entry.me {
            Presence::Here {
                place: at.as_deref(),
                follows_me: false,
            }
        } else if entry.online {
            if sharing && !agent && entry.role.is_none() {
                Presence::Joining
            } else {
                Presence::Here {
                    place: at.as_deref(),
                    follows_me,
                }
            }
        } else if sharing {
            Presence::Away
        } else {
            Presence::Queued
        };
        person_meta(agent, presence)
    }

    /// `avatar` in a row, the online dot on it (ringed in the popover's
    /// fill) if `online`.
    fn online_face(&self, avatar: &Avatar, online: bool) -> Div {
        let ui = self.ui();
        div()
            .relative()
            .flex_none()
            .child(ui.avatar(avatar, face::ROW))
            .when(online, |d| {
                d.child(
                    ui.dot(StatusDot::Online, Some(solid(self.theme.elevated)))
                        .absolute()
                        .right(self.z(-1.0))
                        .bottom(self.z(-1.0)),
                )
            })
    }

    /// The owner's dropdown of `entry`'s role: the roles they may have
    /// and Remove (before sharing, a card to add: editor or viewer, and
    /// Remove from the cards).
    fn share_role(
        &self,
        i: usize,
        entry: &PeopleEntry,
        name: &str,
        agent: bool,
        queued: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let key = entry.key;
        let current = entry.role;
        let opener = SharedString::from(format!("share-role-{i}"));
        let label = current.map_or_else(|| "Joining".to_owned(), role_title);
        let name = shown_name(name);
        self.ui()
            .dropdown(opener.clone(), &label, self.menu_opened_by(&opener))
            .w(self.z(ROLE_WIDTH))
            .justify_between()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    let items = if queued {
                        let mut items: Vec<OwnItem> = [Role::Editor, Role::Viewer]
                            .into_iter()
                            .map(|to| OwnItem {
                                checked: current == Some(to),
                                ..OwnItem::new(role_title(to), move |this, _, cx| {
                                    if let Some(adding) =
                                        this.collab.adding.iter_mut().find(|a| a.key == key)
                                    {
                                        adding.role = to;
                                    }
                                    cx.notify();
                                })
                            })
                            .collect();
                        items.push(OwnItem::separator());
                        items.push(OwnItem {
                            danger: true,
                            ..OwnItem::new("Remove", move |this, _, cx| {
                                this.collab.adding.retain(|a| a.key != key);
                                cx.notify();
                            })
                        });
                        items
                    } else {
                        let mut items = role_items(key, current, agent);
                        items.push(OwnItem::separator());
                        items.push(OwnItem {
                            danger: true,
                            ..OwnItem::new(
                                format!("Remove {name} from the Project"),
                                move |this, _, cx| {
                                    this.remove_person(key);
                                    cx.notify();
                                },
                            )
                        });
                        items
                    };
                    this.toggle_own_menu(opener.clone(), e.position, items, window, cx);
                }),
            )
    }

    /// Who can join beside the members: members only, or anyone with the
    /// ticket asks; then whether those admitted before come in unasked.
    fn share_admission(&self, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let chosen = self.collab.admission;
        let mut rows: Vec<AnyElement> = Admission::ALL
            .into_iter()
            .map(|admission| {
                let glyph = match admission {
                    Admission::Members => IconName::Lock,
                    Admission::Asks => IconName::Users,
                };
                ui.radio_row(
                    ("share-admission", admission as usize),
                    glyph,
                    admission.title(),
                    admission.description(),
                    chosen == admission,
                )
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.collab.admission = admission;
                    cx.notify();
                }))
                .into_any_element()
            })
            .collect();
        if chosen == Admission::Asks {
            let this = cx.entity().downgrade();
            rows.push(
                ui.setting_row(
                    "collab-admit-known",
                    "Admit those admitted before",
                    Some("Without asking, under the same name".into()),
                    switch("collab-admit-known-switch", self.collab.admit_known).on_click(
                        move |on, _, cx| {
                            let _ = this.update(cx, |this, cx| {
                                this.collab.admit_known = *on;
                                cx.notify();
                            });
                        },
                    ),
                )
                .px(self.z(ROW_INSIDE))
                .into_any_element(),
            );
        }
        div()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .child(ui.section_header("Who can join").in_list().build())
            .child(ui.rows(rows))
    }

    /// The share's fold of settings, its title and what they say while
    /// folded: before sharing the name, the reach, the files sent and the
    /// history; while sharing the files sent.
    fn share_more(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let sharing = self.collab.net.is_some();
        let open = self.collab.share_more;
        let chains = self
            .collab
            .history
            .as_ref()
            .filter(|chains| !sharing && !chains.is_empty());
        let sends = self.collab.sends;
        let reach = (!sharing).then(|| self.collab.mode.label(&self.settings.collab_relay));
        let head = div()
            .id("share-more")
            .cursor_pointer()
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.collab.share_more = !this.collab.share_more;
                cx.notify();
            }))
            .child(
                ui.section_header(more_title(sharing, chains.is_some()))
                    .folds(open)
                    .in_list()
                    .action(
                        div()
                            .text_color(hsla(theme.text_placeholder))
                            .child(sends_summary(reach, sends.binary, sends.debug)),
                    )
                    .build(),
            );
        let row = |row: Stateful<Div>| row.px(self.z(ROW_INSIDE)).into_any_element();
        let mut rows: Vec<AnyElement> = Vec::new();
        if open {
            if !sharing {
                if let Some(name) = &self.collab.name {
                    rows.push(row(ui.setting_row(
                        "share-name",
                        "Your name",
                        None,
                        ui.field(name, window, cx).w(self.z(FIELD_WIDTH)),
                    )));
                }
                rows.push(row(ui.setting_row(
                    "share-reach",
                    "Reach",
                    None,
                    self.render_modes(cx),
                )));
            }
            rows.extend(self.share_files(cx).map(row));
            if let Some(chains) = chains {
                let chosen = chains.iter().filter(|(_, on)| *on).count();
                rows.push(row(ui
                    .setting_row(
                        "share-history",
                        "History sent",
                        None,
                        ui.dropdown_field(
                            HISTORY_MENU,
                            &history_label(chains),
                            self.menu_opened_by(HISTORY_MENU),
                        )
                        .w(self.z(FIELD_WIDTH))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, e: &MouseDownEvent, window, cx| {
                                window.prevent_default();
                                cx.stop_propagation();
                                let items = this.history_items();
                                this.toggle_own_menu(HISTORY_MENU, e.position, items, window, cx);
                            }),
                        ),
                    )
                    .tooltip(ui.tooltip(listing_text(chosen, chains.len()), None))));
            }
        }
        div()
            .flex()
            .flex_col()
            .px(self.z(ROW_OUTSIDE))
            .child(head)
            .child(ui.rows(rows))
    }

    /// The share's files sent, as setting rows: the binary, the debug file
    /// the analysis read (off if it read none); how they go in their
    /// tooltip.
    fn share_files(&self, cx: &mut Context<Self>) -> [Stateful<Div>; 2] {
        let ui = self.ui();
        let sends = self.collab.sends;
        let this = cx.entity().downgrade();
        let binary = ui
            .setting_row(
                "share-binary",
                "Send the binary to people who join",
                None,
                switch("collab-send-binary", sends.binary).on_click(move |on, _, cx| {
                    let _ = this.update(cx, |this, cx| this.set_send(false, *on, cx));
                }),
            )
            .tooltip(ui.tooltip(SEALED_TIP, None));
        let file = self.session.as_ref().and_then(|session| {
            session
                .core()
                .debug_file()
                .and_then(|path| path.file_name())
                .map(|name| name.to_string_lossy().into_owned())
        });
        let this = cx.entity().downgrade();
        let send_debug = switch("collab-send-debug", sends.debug && file.is_some())
            .disabled(file.is_none())
            .on_click(move |on, _, cx| {
                let _ = this.update(cx, |this, cx| this.set_send(true, *on, cx));
            });
        let debug = ui
            .setting_row(
                "share-debug",
                "Send the debug file",
                Some(
                    file.unwrap_or_else(|| "The analysis read none".to_owned())
                        .into(),
                ),
                send_debug,
            )
            .tooltip(ui.tooltip(SEALED_TIP, None));
        [binary, debug]
    }

    /// The history dropdown's items: each chain of the project's history,
    /// whose and how long, checked while it goes; a click turns it.
    fn history_items(&self) -> Vec<OwnItem> {
        self.collab
            .history
            .iter()
            .flatten()
            .enumerate()
            .map(|(i, (chain, on))| OwnItem {
                checked: *on,
                ..OwnItem::new(
                    listed_text(chain, &self.person_name(chain.author)),
                    move |this, _, cx| {
                        if let Some(chain) = this.collab.history.as_mut().and_then(|c| c.get_mut(i))
                        {
                            chain.1 = !chain.1;
                        }
                        cx.notify();
                    },
                )
            })
            .collect()
    }

    /// The share's footer: before sharing, Start sharing (what of the
    /// history goes in its tooltip); while sharing, Stop sharing (asking
    /// first while others are linked: they would be disconnected) or a
    /// joiner's Leave session, and the link at the right (its addresses
    /// in its tooltip), else what the session last said; the error above.
    fn share_footer(&self, stopping: bool, cx: &mut Context<Self>) -> Div {
        let ui = self.ui();
        let theme = self.theme;
        let net = self.collab.net.as_ref();
        let paths: Vec<String> = self
            .collab
            .people
            .iter()
            .filter_map(|p| p.path.clone())
            .collect();
        let status = self.collab.status.clone();
        let right = match paths.first().map(|path| link_text(path)) {
            Some(link) => {
                // What the session last said (who linked, how) over the
                // paths.
                let tip = status
                    .filter(|s| s != WAITING)
                    .into_iter()
                    .chain(paths.iter().cloned())
                    .collect::<Vec<_>>()
                    .join("\n");
                Some(
                    div()
                        .id("share-link")
                        .flex_none()
                        .tooltip(ui.tooltip(tip, None))
                        .child(self.share_note(link, theme.text_muted))
                        .into_any_element(),
                )
            }
            None => status.map(|s| self.share_note(s, theme.text_muted).into_any_element()),
        };
        let linked: Vec<String> = self.collab.people.iter().map(|p| p.name.clone()).collect();
        let question = stop_text(&linked).filter(|_| stopping);
        let left = self.share_footer_button(cx);
        let cancel = question.is_some().then(|| {
            ui.button("collab-stop-cancel", ButtonKind::Secondary)
                .label("Cancel")
                .keeps_focus()
                .build()
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.collab.popover = Some(Popover::Session { stopping: false });
                    cx.notify();
                }))
        });
        // Before sharing, what the session said sits before Start sharing.
        let (before, after) = if net.is_none() {
            (right, None)
        } else {
            (None, right)
        };
        div()
            .flex()
            .flex_none()
            .flex_col()
            .gap(self.z(space::S6))
            .p(self.z(CONTROL_INSET))
            .border_t_1()
            .border_color(hsla(theme.border_variant))
            .children(
                self.collab
                    .error
                    .clone()
                    .map(|e| self.share_note(e, theme.error)),
            )
            .children(question.map(|q| self.share_note(q, theme.error)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(self.z(space::S6))
                    .when(net.is_none(), |d| {
                        d.child(div().flex_1().min_w_0().children(before))
                    })
                    .child(left)
                    .children(cancel)
                    .when(net.is_some(), |d| d.child(div().flex_1()))
                    .children(after),
            )
    }

    /// The share's footer's button: Start sharing (what of the history
    /// goes in its tooltip), Starting… until the ticket is made, then Stop
    /// sharing (asking first while others are linked: they would be
    /// disconnected); a joiner's Leave session.
    fn share_footer_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let ui = self.ui();
        match self.collab.net.as_ref() {
            None => {
                let listing = self
                    .collab
                    .history
                    .as_ref()
                    .filter(|c| !c.is_empty())
                    .map(|c| listing_text(c.iter().filter(|(_, on)| *on).count(), c.len()));
                ui.button("collab-start", ButtonKind::Primary)
                    .label("Start sharing")
                    .build()
                    .when_some(listing, |d, listing| d.tooltip(ui.tooltip(listing, None)))
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        if !this.collab.live() {
                            this.start_sharing(window, cx);
                        }
                    }))
            }
            Some(net) if !net.hosting() => ui
                .button("session-leave", ButtonKind::Secondary)
                .label("Leave session")
                .build()
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.leave_session(None, cx);
                    this.close_overlays(window, cx);
                })),
            Some(_) if self.collab.ticket.is_none() => ui
                .button("collab-start", ButtonKind::Primary)
                .label("Starting\u{2026}")
                .enabled(false)
                .build(),
            Some(_) => ui
                .button("collab-stop", ButtonKind::Danger)
                .label("Stop sharing")
                .keeps_focus()
                .build()
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    let linked: Vec<String> =
                        this.collab.people.iter().map(|p| p.name.clone()).collect();
                    let asked = matches!(
                        this.collab.popover,
                        Some(Popover::Session { stopping: true })
                    );
                    if asked || stop_text(&linked).is_none() {
                        this.leave_session(None, cx);
                        this.close_overlays(window, cx);
                    } else {
                        this.collab.popover = Some(Popover::Session { stopping: true });
                        cx.notify();
                    }
                })),
        }
    }

    // ---- carets ----

    /// `+N` after the title bar's pile when more came than it shows, small
    /// and muted; a click opens the session's popover (everyone).
    fn more_chip(&self, hidden: usize, cx: &mut Context<Self>) -> AnyElement {
        let theme = self.theme;
        let open = matches!(self.collab.popover, Some(Popover::Session { .. }));
        div()
            .id("avatar-more")
            .flex()
            .flex_none()
            .items_center()
            .h(self.z(ICON_BUTTON))
            .ml(self.z(space::S2))
            .px(self.z(space::S4))
            .rounded(self.z(RADIUS))
            .text_size(self.z(SMALL))
            .text_color(hsla(theme.text_muted))
            .hover(|s| s.bg(hsla(theme.element_hover)))
            .cursor_pointer()
            .tip(
                open,
                self.ui()
                    .tooltip(format!("{hidden} more in the session"), None),
            )
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            })
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.run(Command::ShareProject, window, cx);
            }))
            .child(format!("+{hidden}"))
            .into_any_element()
    }

    /// The colour of one's own caret: the theme's caret colour, at half
    /// strength in a pane without the focus.
    pub fn own_caret(&self, focused: bool) -> Hsla {
        let color = hsla(self.theme.accent);
        if focused { color } else { color.opacity(0.5) }
    }

    /// The others' carets on the listing's lines, by line: their column
    /// where their cursor is in the listing, else where the line starts.
    pub fn listing_carets(&self, listing: &Listing) -> HashMap<u64, Vec<RemoteCaret>> {
        let mut carets: HashMap<u64, Vec<RemoteCaret>> = HashMap::new();
        for person in &self.collab.people {
            if let Some(cursor) = person.cursor {
                let column = matches!(cursor.place, Place::Listing).then_some(cursor.column);
                carets
                    .entry(listing.line_of(cursor.address))
                    .or_default()
                    .push(RemoteCaret::of(
                        person,
                        column,
                        &self.collab.colours,
                        self.theme.dark,
                    ));
            }
        }
        carets
    }

    /// The others' carets on `document`'s lines, by line: their C line and
    /// column where they read the same function in the same view, else the
    /// line of their address if it is in it (where its code starts).
    pub fn c_carets(&self, document: &CDocument) -> HashMap<usize, Vec<RemoteCaret>> {
        let mut carets: HashMap<usize, Vec<RemoteCaret>> = HashMap::new();
        for person in &self.collab.people {
            let Some(cursor) = person.cursor else {
                continue;
            };
            let (line, column) = match cursor.place {
                Place::C {
                    function,
                    reading,
                    line,
                } if function == document.entry && reading == (document.view == View::Reading) => {
                    (usize::try_from(line).ok(), Some(cursor.column))
                }
                Place::Listing
                | Place::C { .. }
                | Place::Hex
                | Place::Graph { .. }
                | Place::Xrefs => (
                    self.listing
                        .as_ref()
                        .and_then(|l| l.function_of(cursor.address))
                        .filter(|(f, _)| *f == document.function)
                        .and_then(|_| document.line_for(cursor.address)),
                    None,
                ),
            };
            if let Some(line) = line {
                carets.entry(line).or_default().push(RemoteCaret::of(
                    person,
                    column,
                    &self.collab.colours,
                    self.theme.dark,
                ));
            }
        }
        carets
    }

    /// The others' selections of addresses on the listing: the lines of
    /// their items, each with its wash.
    pub fn listing_selections(&self, listing: &Listing) -> Vec<(RangeInclusive<u64>, Hsla)> {
        self.collab
            .people
            .iter()
            .filter_map(|person| {
                let Some(Selection::Addresses { first, last }) = person.cursor?.selection else {
                    return None;
                };
                let lines = item_lines(listing, first.min(last), first.max(last));
                Some((
                    lines,
                    others_selection(&person.avatar(&self.collab.colours), self.theme.dark),
                ))
            })
            .collect()
    }

    /// The others' selections of `document`'s text (theirs where they read
    /// its function in its view): where each starts and ends, with its
    /// wash.
    pub fn c_selections(&self, document: &CDocument) -> Vec<((TextPos, TextPos), Hsla)> {
        let reading = document.view == View::Reading;
        self.collab
            .people
            .iter()
            .filter_map(|person| {
                let cursor = person.cursor?;
                let Place::C {
                    function,
                    reading: theirs,
                    ..
                } = cursor.place
                else {
                    return None;
                };
                let Some(Selection::Text { from, to }) = cursor.selection else {
                    return None;
                };
                if function != document.entry || theirs != reading {
                    return None;
                }
                let pos = |(line, column): (u32, u32)| {
                    TextPos::new(
                        usize::try_from(line).unwrap_or(usize::MAX),
                        usize::try_from(column).unwrap_or(usize::MAX),
                    )
                };
                let (from, to) = (pos(from), pos(to));
                Some((
                    (from.min(to), from.max(to)),
                    others_selection(&person.avatar(&self.collab.colours), self.theme.dark),
                ))
            })
            .collect()
    }

    /// Who is on a line `row_h` high: each one's avatar and name, muted,
    /// side by side; the last of the line's row (after its text and
    /// anything at its end), so never over the code, cut by the pane's
    /// edge.
    pub fn line_badges(&self, carets: &[&RemoteCaret], row_h: f32) -> AnyElement {
        let size = (f32::from(self.z(16.0))).min(row_h - 2.0) / self.settings.ui_scale;
        div()
            .flex()
            .flex_none()
            .h_full()
            .items_center()
            .ml(self.z(BADGE_GAP))
            .gap(self.z(10.0))
            // Names, not code: in the interface's font.
            .font_family(self.settings.ui_font.clone())
            .children(carets.iter().map(|caret| {
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(self.z(4.0))
                    .child(self.ui().avatar(&caret.avatar, size))
                    .child(
                        div()
                            .text_color(hsla(self.theme.text_muted))
                            .text_size(self.z(11.0))
                            .whitespace_nowrap()
                            .child(caret.name.clone()),
                    )
            }))
            .into_any_element()
    }

    /// The others' ticks on a strip `h` long (pane `id`'s scrollbar or map
    /// strip, at its right, or the feature map; down it if `vertical`,
    /// else along it), drawn as `style` says: each in their colour at the
    /// `fraction` (0 to 1) of the strip their cursor is at, if it is on
    /// it, kept a pixel apart; named with where they are in its tooltip;
    /// a click goes there.
    pub(crate) fn person_ticks(
        &self,
        id: PaneId,
        h: f32,
        vertical: bool,
        style: TickStyle,
        fraction: impl Fn(&Cursor) -> Option<f32> + 'static,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let tick = f32::from(self.z(TICK));
        // How long along the strip each one's mark is.
        let long = match style {
            TickStyle::Bar => tick,
            TickStyle::Band(strip) => strip.arrow_base().max(tick.round() + 2.0),
        };
        let fraction: Fraction = Rc::new(fraction);
        let (on, tops) = self.tick_places(h, long, &*fraction);
        self.collab.drawn.push(Site::Ticks {
            length: h,
            long,
            fraction,
        });
        on.into_iter()
            .zip(tops)
            .enumerate()
            .map(|(i, ((person, cursor), top))| {
                let key = person.key;
                let tip = format!(
                    "{} \u{2014} {}",
                    person.name,
                    self.whereabouts(&cursor).text()
                );
                let color = avatar::color(&person.avatar(&self.collab.colours), self.theme.dark);
                let mark = div().id(("person-tick", i)).absolute();
                let mark = match style {
                    TickStyle::Bar => {
                        let across = self.z(SCROLLBAR) - px(4.0);
                        let mark = if vertical {
                            mark.top(px(top)).right(px(1.0)).w(across).h(px(tick))
                        } else {
                            mark.left(px(top)).bottom(px(1.0)).h(across).w(px(tick))
                        };
                        mark.rounded(px(1.0)).bg(color)
                    }
                    TickStyle::Band(strip) => self.band_mark(mark, strip, top, long, color),
                };
                mark.cursor_pointer()
                    .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                    // Not the strip's own press (a drag of its thumb).
                    .on_mouse_down(MouseButton::Left, |_, window, cx| {
                        window.prevent_default();
                        cx.stop_propagation();
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        this.focus_pane(id, window, cx);
                        this.go_to_person(key);
                        cx.notify();
                    }))
                    .into_any_element()
            })
            .collect()
    }

    /// Where the others' ticks are on a strip `h` long, marks `long` along
    /// it, `fraction` placing a cursor on it: who, at what cursor, and the
    /// tops, kept a pixel apart, on whole pixels (a move within one moves
    /// no tick).
    fn tick_places(
        &self,
        h: f32,
        long: f32,
        fraction: &dyn Fn(&Cursor) -> Option<f32>,
    ) -> (Vec<(&Person, Cursor)>, Vec<f32>) {
        let (on, at): (Vec<(&Person, Cursor)>, Vec<f32>) = self
            .collab
            .order
            .iter()
            .filter_map(|key| self.collab.people.iter().find(|p| p.key == *key))
            .filter_map(|p| {
                let cursor = p.cursor?;
                let at = fraction(&cursor)?.clamp(0.0, 1.0) * (h - long);
                Some(((p, cursor), at))
            })
            .unzip();
        let tops = spread_ticks(&at, long + 1.0, h)
            .into_iter()
            .map(f32::round)
            .collect();
        (on, tops)
    }

    /// Notes that this frame shows the others' carets and selections on
    /// `listing`'s lines `lines`.
    pub(crate) fn drawn_listing(&self, listing: &Arc<Listing>, lines: Range<u64>) {
        self.collab.drawn.push(Site::Listing {
            listing: Arc::clone(listing),
            lines,
        });
    }

    /// Notes that this frame shows the others' carets and selections on
    /// `document`'s lines `lines`.
    pub(crate) fn drawn_c(&self, document: &Arc<CDocument>, lines: Range<usize>) {
        self.collab.drawn.push(Site::C {
            document: Arc::clone(document),
            lines,
        });
    }

    /// What the last frame's places showing the others' cursors would show
    /// of them now, hashed: the same as when it was drawn if their moves
    /// since change nothing on screen.
    pub(crate) fn presence_shown(&self) -> u64 {
        let mut hash = DefaultHasher::new();
        let sites = self.collab.drawn.sites.borrow();
        for site in sites.iter() {
            match site {
                Site::Ticks {
                    length,
                    long,
                    fraction,
                } => {
                    let (on, tops) = self.tick_places(*length, *long, &**fraction);
                    for ((person, _), top) in on.iter().zip(tops) {
                        (person.key, top.to_bits()).hash(&mut hash);
                    }
                }
                Site::Listing { listing, lines } => {
                    let mut carets: Vec<(u64, &str, Option<u32>)> = Vec::new();
                    let found = self.listing_carets(listing);
                    for (line, on) in found.iter().filter(|(line, _)| lines.contains(line)) {
                        carets.extend(on.iter().map(|c| (*line, c.name.as_str(), c.column)));
                    }
                    carets.sort_unstable();
                    carets.hash(&mut hash);
                    for (selected, _) in self.listing_selections(listing) {
                        let from = (*selected.start()).max(lines.start);
                        let to = (*selected.end()).min(lines.end.saturating_sub(1));
                        (from <= to).then_some((from, to)).hash(&mut hash);
                    }
                }
                Site::C { document, lines } => {
                    let mut carets: Vec<(usize, &str, Option<u32>)> = Vec::new();
                    let found = self.c_carets(document);
                    for (line, on) in found.iter().filter(|(line, _)| lines.contains(line)) {
                        carets.extend(on.iter().map(|c| (*line, c.name.as_str(), c.column)));
                    }
                    carets.sort_unstable();
                    carets.hash(&mut hash);
                    for ((from, to), _) in self.c_selections(document) {
                        let seen = from.line < lines.end && to.line >= lines.start;
                        seen.then_some((from.line, from.column, to.line, to.column))
                            .hash(&mut hash);
                    }
                }
            }
        }
        hash.finish()
    }

    /// `mark` as a person's mark on the feature map, `long` along it from
    /// `at`, in `color`: a tick across `strip`'s band, edged in the
    /// panel's colour, and an arrow in its lane pointing at the tick.
    fn band_mark(
        &self,
        mark: Stateful<Div>,
        strip: Across,
        at: f32,
        long: f32,
        color: Hsla,
    ) -> Stateful<Div> {
        let width = f32::from(self.z(TICK)).round() + 2.0;
        let from = ((long - width) / 2.0).round();
        let total = strip.thickness + strip.depth;
        let tick = div()
            .absolute()
            .bg(color)
            .border_1()
            .border_color(hsla(solid(self.theme.panel)));
        let arrow = strip
            .arrow(long / 2.0)
            .into_iter()
            .map(|(start, length, row)| {
                let r = div().absolute().bg(color);
                if strip.vertical {
                    r.top(px(start)).left(px(row)).h(px(length)).w(px(1.0))
                } else {
                    r.left(px(start)).top(px(row)).w(px(length)).h(px(1.0))
                }
            });
        let (mark, tick) = if strip.vertical {
            (
                mark.top(px(at)).left_0().h(px(long)).w(px(total)),
                tick.top(px(from))
                    .left(px(strip.band))
                    .h(px(width))
                    .w(px(strip.thickness)),
            )
        } else {
            (
                mark.left(px(at)).top_0().w(px(long)).h(px(total)),
                tick.left(px(from))
                    .top(px(strip.band))
                    .w(px(width))
                    .h(px(strip.thickness)),
            )
        };
        mark.child(tick).children(arrow)
    }

    // ---- the status bar ----

    /// A status bar item's frame.
    fn status_item(&self, id: &'static str) -> Stateful<Div> {
        div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .gap(self.z(4.0))
            .h(self.z(ICON_BUTTON))
            .px(self.z(6.0))
            .rounded(self.z(4.0))
            .hover(|s| s.bg(hsla(self.theme.element_hover)))
    }

    /// The status bar's session item, status only (no badge: the title
    /// bar's chat button and the threads button carry those): sharing or
    /// joined, how many, the link (`Sharing · 3 people · loopback
    /// 0.7 ms`; its addresses in the tooltip only); a click shows the chat.
    fn status_session(&self, hosting: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        let theme = self.theme;
        let agents = self
            .collab
            .people
            .iter()
            .filter(|p| p.agent.is_some())
            .count();
        let count = self.collab.people.len() + 1;
        let paths: Vec<String> = self
            .collab
            .people
            .iter()
            .filter_map(|p| p.path.clone())
            .collect();
        let link = paths.first().map(|p| link_text(p));
        let text = session_text(
            hosting,
            self.collab.joining(),
            count - agents,
            agents,
            link.as_deref(),
        );
        let tip = if paths.is_empty() {
            format!("{count} in the session")
        } else {
            format!("{count} in the session\n{}", paths.join("\n"))
        };

        self.status_item("status-session")
            .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                this.run(Command::SessionPanel, window, cx);
            }))
            .child(icon(IconName::Users, self.z(ICON), hsla(theme.accent)))
            .child(self.muted(text))
    }

    /// The status bar's View only, while this window is view-only in the
    /// session (said before an edit is tried, for as long as it holds;
    /// why in its tooltip).
    fn status_view_only(&self) -> Option<Stateful<Div>> {
        let Some(EditsOff::ViewOnly(why)) = self.edits_off() else {
            return None;
        };
        let ui = self.ui();
        Some(
            div()
                .id("status-view-only")
                .flex()
                .flex_none()
                .items_center()
                .px(self.z(space::S6))
                .pt(px(1.0))
                .tooltip(ui.tooltip(format!("View only in this session: {why}"), None))
                // Centred to the pixel in the bar ([`VIEW_ONLY_TAG`]).
                .child(
                    ui.tag("View only", Tone::Of(Status::Warning))
                        .flex()
                        .items_center()
                        .h(self.z(VIEW_ONLY_TAG)),
                ),
        )
    }

    /// The status bar's session part: the people and the link, `threads`
    /// (the threads button) beside them; the conflicts, the edits not yet
    /// shared, those not in this project and the changes refused, each an
    /// icon and its number in its meaning's colour while there are any (a
    /// click opens their list; the tooltip says what); View only while
    /// this window may not edit the session; a peer's last change.
    pub fn render_collab_status(
        &self,
        threads: Option<AnyElement>,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let theme = self.theme;
        let ui = self.ui();
        let conflicts = self.session.as_ref().map_or(0, |s| s.conflicts().len());
        // What the Refused panel lists.
        let refused = self.refused().len();
        let net = self.collab.net.as_ref();
        let (pending, apart) = (
            self.collab.local.pending.len(),
            self.collab.local.apart.len(),
        );
        let view_only = self.status_view_only();
        if net.is_none()
            && conflicts == 0
            && threads.is_none()
            && pending == 0
            && apart == 0
            && view_only.is_none()
        {
            return None;
        }
        let session = net.map(|net| self.status_session(net.hosting(), cx));
        // Each counter in its meaning: conflicts and edits kept apart ask
        // for attention, refused edits failed, edits not yet shared wait.
        let counter =
            |id: &'static str, glyph: IconName, n: usize, color: u32, tip: String, tab: Tab| {
                (n > 0).then(|| {
                    self.status_item(id)
                        .tooltip(ui.tooltip(tip, None))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.open_panel(Panel::Session(tab));
                            cx.notify();
                        }))
                        .child(icon(glyph, self.z(ICON), hsla(color)))
                        .child(div().text_color(hsla(color)).child(n.to_string()))
                })
            };
        let conflicts = counter(
            "status-conflicts",
            IconName::GitMergeConflict,
            conflicts,
            theme.conflict,
            count_text(conflicts, "conflict", "conflicts"),
            Tab::Conflicts,
        );
        let refused = counter(
            "status-refused",
            IconName::Ban,
            refused,
            theme.error,
            count_text(refused, "change refused", "changes refused"),
            Tab::Refused,
        );
        let not_in = counter(
            "status-apart",
            IconName::Link2Off,
            apart,
            theme.warning,
            count_text(
                apart,
                "edit not in this project",
                "edits not in this project",
            ),
            Tab::Local,
        );
        let pending = counter(
            "status-pending",
            IconName::Upload,
            pending,
            theme.text_muted,
            pending_text(pending).unwrap_or_default(),
            Tab::Local,
        );
        Some(
            div()
                .flex()
                .items_center()
                .min_w_0()
                .children(session)
                .children(threads)
                .children(conflicts)
                .children(pending)
                .children(not_in)
                .children(refused)
                .children(view_only)
                .children(self.status_notice())
                .into_any_element(),
        )
    }

    /// The status bar's line of a peer's last change, for a while; it
    /// fades through its last second.
    fn status_notice(&self) -> Option<Div> {
        let (text, at) = self
            .collab
            .notice
            .as_ref()
            .filter(|(_, at)| at.elapsed() < NOTICE)?;
        let left = NOTICE.saturating_sub(at.elapsed()).as_secs_f32().min(1.0);
        Some(
            div()
                .min_w_0()
                .pl(self.z(6.0))
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .opacity(left.max(0.2))
                .child(text.clone()),
        )
    }

    // ---- the session panels ----

    /// Session panel `tab`'s content: the chat over its composer, or the
    /// conflicts, the refused changes, or this window's own edits.
    pub(crate) fn render_session_body(
        &mut self,
        tab: Tab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.collab.conflicts = self
            .session
            .as_ref()
            .map(Session::conflicts)
            .unwrap_or_default();
        if tab == Tab::Chat {
            self.collab.unread.seen();
            self.ensure_chat_input(window, cx);
        }
        let body = match tab {
            Tab::Chat => self.render_chat_panel(window.modifiers().secondary(cx), cx),
            Tab::Conflicts => self.render_conflicts(cx),
            Tab::Local => self.render_local(cx),
            Tab::Refused => self.render_refused(),
        };
        let input = (tab == Tab::Chat)
            .then(|| self.collab.chat_input.clone())
            .flatten()
            .map(|input| {
                self.render_composer(&input, window, cx)
                    .when(self.right_dock.lowest(Panel::Session(Tab::Chat)), |d| {
                        d.rounded_b(self.island_corner())
                    })
            });
        // The message gone to: scrolled to once this frame has placed it.
        if tab == Tab::Chat
            && let Some(jump) = &mut self.collab.chat_jump
            && std::mem::take(&mut jump.pending)
        {
            jump.anchor.scroll_to(window, cx);
            window.request_animation_frame();
        }
        div()
            .id("session-panel")
            .size_full()
            .flex()
            .flex_col()
            .child(
                div()
                    .id("session-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .when(tab == Tab::Chat, |d| {
                        d.track_scroll(&self.collab.chat_scroll)
                    })
                    // The lists (conflicts, own edits, refused) keep their
                    // rows' own inset from the panel.
                    .when(tab == Tab::Chat, |d| d.p(self.z(10.0)))
                    .child(body),
            )
            .children(input)
            .into_any_element()
    }

    /// The chat under its days' headers (space above, no rule): messages
    /// grouped by author (avatar, name, [`YOU`] for this person, time,
    /// then each message under the name; one mentioning this person marked
    /// by an accent bar at the panel's left), the comings and goings as
    /// timed lines with their icon, gaps and no lines between them; a short
    /// "New" label in the error's colour where unread starts (a state, not
    /// a separator).
    fn render_chat_panel(&mut self, ctrl: bool, cx: &mut Context<Self>) -> AnyElement {
        let ui = self.ui();
        if self.collab.chat.is_empty() {
            return div().into_any_element();
        }
        let zone = self
            .collab
            .zone
            .get_or_insert_with(TimeZone::system)
            .clone();
        let now = u64::try_from(unix_ms()).unwrap_or(u64::MAX);
        let today = chat::day_of(now, &zone);
        let groups = group_chat(&self.collab.chat, &zone, self.collab.unread.new_from());
        let heard = chat::heard_names(&self.collab.chat);
        // The air above each: 12 over a day's header, 10 between groups,
        // 4 between comings and goings and under a header or the divider
        // (the column's gap, 4, counted in).
        let above: Vec<f32> = groups
            .iter()
            .enumerate()
            .map(|(i, group)| {
                let before = i.checked_sub(1).and_then(|b| groups.get(b));
                match (group, before) {
                    (_, None | Some(ChatGroup::Day(_) | ChatGroup::New))
                    | (ChatGroup::Comings(_), Some(ChatGroup::Comings(_))) => 0.0,
                    (ChatGroup::Day(_), Some(_)) => HEADER_ABOVE - space::S4,
                    (_, Some(_)) => GROUP_GAP - space::S4,
                }
            })
            .collect();
        div()
            .flex()
            .flex_col()
            .gap(ui.z(space::S4))
            .children(
                groups
                    .into_iter()
                    .zip(above)
                    .enumerate()
                    .map(|(i, (group, above))| {
                        div()
                            .pt(ui.z(above))
                            .child(self.chat_group(i, group, today, &heard, ctrl, cx))
                    }),
            )
            .into_any_element()
    }

    /// Group `i` of the chat ([`Self::render_chat_panel`]), `today` the
    /// user's day, `heard` the names the chat heard its people by.
    fn chat_group(
        &self,
        i: usize,
        group: ChatGroup,
        today: Option<Date>,
        heard: &HashMap<PublicKey, String>,
        ctrl: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let ui = self.ui();
        let theme = self.theme;
        match group {
            ChatGroup::Day(day) => {
                let label =
                    today.map_or_else(|| day.to_string(), |today| chat::day_label(day, today));
                ui.section_header(label).build().into_any_element()
            }
            ChatGroup::New => div()
                .text_size(ui.z(SMALL))
                .line_height(ui.z(SMALL_LINE))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(hsla(theme.error))
                .child("New")
                .into_any_element(),
            ChatGroup::Comings(comings) => div()
                .flex()
                .items_center()
                .gap(ui.z(AVATAR_GAP))
                .text_size(ui.z(SMALL))
                .line_height(ui.z(SMALL_LINE))
                .text_color(hsla(theme.text_muted))
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .justify_center()
                        .w(ui.z(face::POST))
                        .child(icon(
                            if comings.came {
                                IconName::LogIn
                            } else {
                                IconName::LogOut
                            },
                            ui.z(ICON_SMALL),
                            hsla(theme.text_muted),
                        )),
                )
                .child(div().flex_1().min_w_0().child(comings.text()))
                .child(self.chat_clock(("chat-coming-time", i), comings.time))
                .into_any_element(),
            ChatGroup::Messages {
                from,
                name,
                time,
                texts,
            } => div()
                .flex()
                .flex_col()
                .gap(ui.z(STACK_GAP))
                .child(self.chat_header(
                    i,
                    from,
                    // One's own under the name one shares as.
                    &if self.session.as_ref().map(Session::identity) == Some(from) {
                        name
                    } else {
                        self.chat_name(from, heard)
                    },
                    time,
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(ui.z(STACK_GAP))
                        .pl(ui.z(face::POST + AVATAR_GAP))
                        .children(
                            texts
                                .into_iter()
                                .map(|text| self.chat_line(from, &text, heard, ctrl, cx)),
                        ),
                )
                .into_any_element(),
        }
    }

    /// A chat group's header: the author's avatar, name ([`YOU`] for this
    /// person), the time.
    fn chat_header(&self, i: usize, from: PublicKey, name: &str, time: u64) -> Div {
        let ui = self.ui();
        let me = self.session.as_ref().map(Session::identity);
        div()
            .flex()
            .items_center()
            .gap(ui.z(AVATAR_GAP))
            .min_w_0()
            .child(ui.avatar(&self.face(from, name), face::POST).flex_none())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(ui.z(space::S4))
                    .min_w_0()
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if me == Some(from) { YOU } else { name }.to_owned()),
                    )
                    .child(self.chat_clock(("chat-time", i), time)),
            )
    }

    /// What the chat calls `key` (not this person): the name known for
    /// them now, else the newest the chat heard them by (`heard`), else
    /// their fingerprint's start.
    fn chat_name(&self, key: PublicKey, heard: &HashMap<PublicKey, String>) -> String {
        chat::name_of(key, self.known_name(key), heard).unwrap_or_else(|| self.person_name(key))
    }

    /// A chat line's time of day, its whole date and zone in its tooltip.
    fn chat_clock(&self, id: (&'static str, usize), time: u64) -> Stateful<Div> {
        let zone = self.collab.zone.clone().unwrap_or_else(TimeZone::system);
        let full = local_full(time, &zone);
        div()
            .id(id)
            .flex_none()
            .text_size(self.z(SMALL))
            .text_color(hsla(self.theme.text_placeholder))
            .tooltip(move |window, cx| Tooltip::new(full.clone()).build(window, cx))
            .child(chat::clock(time, &zone))
    }

    /// Message `text` by `from` under its header: barred in the accent at
    /// the panel's left if it mentions this person, its menu on a right
    /// click; once removed, saying so.
    fn chat_line(
        &self,
        from: PublicKey,
        text: &ChatText,
        heard: &HashMap<PublicKey, String>,
        ctrl: bool,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let ui = self.ui();
        let theme = self.theme;
        let id = text.id;
        let me = self.session.as_ref().map(Session::identity);
        let mentioned = me.is_some_and(|me| me != from && text.mentions.contains(&me));
        let line = self
            .jumped_to(
                div().id(ElementId::Name(format!("chat-line-{id:x}").into())),
                id,
            )
            .relative()
            .when(mentioned, |d| {
                // At the panel's left, 4 from its edge, as a row's fill.
                d.child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .left(ui.z(-(INSET + face::POST + AVATAR_GAP - ROW_OUTSIDE)))
                        .w(ui.z(MENTION_BAR))
                        .rounded(ui.z(MENTION_BAR / 2.0))
                        .bg(hsla(theme.accent)),
                )
            });
        if text.removed {
            return line
                .italic()
                .text_color(hsla(theme.text_muted))
                .child(text.shown().to_owned());
        }
        let whole = text.text.clone();
        line.on_mouse_down(
            MouseButton::Right,
            cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                this.open_chat_menu(id, &whole, e.position, window, cx);
            }),
        )
        .child(self.chat_message(text, heard, ctrl, cx))
    }

    /// A chat message: its text ([`Self::chat_text`]), and each place
    /// Insert Location wrote as a chip on one line, a click going there,
    /// the pointer on it opening its peek card. `ctrl`: Ctrl (Cmd on
    /// macOS) is held.
    fn chat_message(
        &self,
        text: &ChatText,
        heard: &HashMap<PublicKey, String>,
        ctrl: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let me = self.session.as_ref().map(Session::identity);
        let mut marks: Vec<(Range<usize>, bool)> = Vec::new();
        for &key in &text.mentions {
            let name = if Some(key) == me {
                self.collab.my_name().to_owned()
            } else {
                self.chat_name(key, heard)
            };
            let handle = Participant {
                key,
                agent: None,
                name,
            }
            .handle();
            marks.extend(
                mention::ranges(&text.text, &handle)
                    .into_iter()
                    .map(|range| (range, Some(key) == me)),
            );
        }
        marks.sort_by_key(|(range, _)| range.start);
        let shown = chat::shown(&text.text, &text.links, &marks);
        let id = text.id;
        let mut runs = chat::runs(&shown);
        if let [Run::Text(_)] = runs.as_slice()
            && let Some(Run::Text(only)) = runs.pop()
        {
            return self.chat_text(id, 0, only, ctrl, cx);
        }
        let ui = self.ui();
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(ui.z(space::S4))
            .gap_y(ui.z(STACK_GAP))
            .children(runs.into_iter().enumerate().map(|(k, run)| {
                match run {
                    Run::Text(shown) => self.chat_text(id, k, shown, ctrl, cx),
                    Run::Place {
                        link,
                        address,
                        label,
                    } => ui
                        .place(
                            ElementId::Name(format!("chat-place-{id:x}-{k}").into()),
                            label,
                        )
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.jump(address, cx);
                        }))
                        .on_mouse_move(cx.listener(move |this, e: &MouseMoveEvent, window, cx| {
                            this.hover_chat_link(id, Some((link, address)), e.position, window, cx);
                        }))
                        .on_hover(cx.listener(move |this, &on: &bool, window, cx| {
                            if !on {
                                let at = window.mouse_position();
                                this.hover_chat_link(id, None, at, window, cx);
                            }
                        }))
                        .into_any_element(),
                }
            }))
            .into_any_element()
    }

    /// Run `k` of chat message `id`'s text, as `shown`: its links in the
    /// links' colour (an ordinary word that is a name only while Ctrl is
    /// held, underlined then), the one under the pointer underlined, a
    /// click going there (the focused pane and its sync group), the pointer
    /// resting on one opening its peek card; code in the code font;
    /// mentions in the links' colour, this person's (`@You`) on a wash of
    /// the accent, as in Threads.
    fn chat_text(
        &self,
        id: u64,
        k: usize,
        shown: chat::Shown,
        ctrl: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let theme = self.theme;
        let hovered = self
            .collab
            .hovered
            .and_then(|(message, n)| (message == id).then_some(n));
        let accent = hsla(theme.text_accent);
        let underline = UnderlineStyle {
            thickness: px(1.0),
            color: Some(accent),
            wavy: false,
        };
        let code_font = SharedString::from(self.settings.code_font.clone());
        let mut highlights = Vec::new();
        let mut code = Vec::new();
        let mut links: Vec<(Range<usize>, u64, usize)> = Vec::new();
        for piece in &shown.pieces {
            let mut style = HighlightStyle::default();
            if let Some(mine) = piece.mention {
                style.color = Some(accent);
                style.font_weight = Some(FontWeight::SEMIBOLD);
                if mine {
                    style.background_color = Some(hsla(with_alpha(theme.accent, MENTION_WASH)));
                }
            }
            if let Some((n, address, word)) = piece.link
                && (!word || ctrl)
            {
                style.color = Some(accent);
                if word || hovered == Some(n) {
                    style.underline = Some(underline);
                }
                links.push((piece.range.clone(), address, n));
            }
            if piece.code {
                code.push((piece.range.clone(), code_font.clone()));
            }
            highlights.push((piece.range.clone(), style));
        }
        let shown = SharedString::from(shown.text);
        let styled = StyledText::new(shown.clone())
            .with_highlights(highlights)
            .with_font_family_overrides(code);
        let ranges: Vec<Range<usize>> = links.iter().map(|(range, _, _)| range.clone()).collect();
        let goes: Vec<u64> = links.iter().map(|&(_, address, _)| address).collect();
        let this = cx.weak_entity();
        let hovering = this.clone();
        let interact = move |text: InteractiveText| {
            text.on_click(ranges, move |ix, _, cx| {
                if let Some(&address) = goes.get(ix) {
                    let _ = this.update(cx, |this, cx| this.jump(address, cx));
                }
            })
            .on_hover(move |index, event, window, cx| {
                let on = index
                    .and_then(|i| links.iter().find(|(range, _, _)| range.contains(&i)))
                    .map(|&(_, address, n)| (n, address));
                let _ = hovering.update(cx, |this, cx| {
                    this.hover_chat_link(id, on, event.position, window, cx);
                });
            })
        };
        SelectableText::new(
            ElementId::Name(format!("chat-text-{id:x}-{k}").into()),
            shown,
            styled,
            hsla(theme.selection),
            interact,
        )
        .into_any_element()
    }

    /// The pointer over link `on` (its number and address) of chat
    /// message `id`, or over none: the link underlined, its peek card.
    fn hover_chat_link(
        &mut self,
        id: u64,
        on: Option<(usize, u64)>,
        position: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let hovered = on.map(|(n, _)| (id, n));
        if self.collab.hovered != hovered {
            self.collab.hovered = hovered;
            cx.notify();
        }
        self.hover_peek(on.map(|(_, address)| address), None, position, window, cx);
    }

    /// A right click on chat message `id` (its text `whole`): Copy (the
    /// text selected, else the message), and for the owner Remove.
    fn open_chat_menu(
        &mut self,
        id: u64,
        whole: &str,
        position: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // The selection as it is now: the press on the menu clears it
        // before the item runs.
        let selected = TextSelection::selected_text(window, cx);
        let copied = if selected.is_empty() {
            whole.to_owned()
        } else {
            selected
        };
        let mut items = vec![OwnItem::new("Copy", move |_, _, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(copied.clone()));
        })];
        if self.collab.owner() {
            items.push(OwnItem::new("Remove", move |this, _, _| {
                if let Err(why) = this.collab.remove_chat(id) {
                    this.collab.notice = Some((why, Instant::now()));
                }
            }));
        }
        self.open_own_menu(position, items, window, cx);
    }

    /// The chat's message box ([`crate::ui::Ui::composer`]) with `@`,
    /// Insert Location and Send.
    fn render_composer(
        &self,
        input: &Entity<TextareaState>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let completion = self
            .collab
            .completion
            .as_ref()
            .map(|c| self.render_completion(c, Self::pick_chat, cx));
        let typed = !input.read(cx).value().trim().is_empty();
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        let mention = self
            .ui()
            .icon_button("chat-mention", IconName::AtSign)
            .keeps_focus()
            .build()
            .tooltip(self.ui().tooltip("Mention Someone", Some("@".to_owned())))
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                if let Some(input) = this.collab.chat_input.clone() {
                    type_mention(&input, window, cx);
                }
            }));
        let locate = commands::state(Command::InsertLocation, &self.facts()).enabled;
        let insert = self
            .ui()
            .icon_button("chat-insert-location", IconName::MapPin)
            .enabled(locate)
            .keeps_focus()
            .build()
            .tooltip(self.key_tooltip("Insert Location", Command::InsertLocation))
            .when(locate, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.run(Command::InsertLocation, window, cx);
                }))
            });
        let send = self
            .ui()
            .icon_button("chat-send", IconName::SendHorizontal)
            .enabled(typed)
            .lit(typed)
            .keeps_focus()
            .build()
            .tooltip(self.ui().tooltip("Send", Some("Enter".to_owned())))
            .when(typed, |d| {
                d.on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.send_chat(window, cx);
                }))
            });
        self.ui()
            .composer(input)
            .focused(focused)
            .completion(completion)
            .tool(mention)
            .tool(insert)
            .send(send, "\u{23ce} send")
            .build()
            .key_context("Chat")
    }

    /// Row `i` of the chat box's completion pressed.
    fn pick_chat(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(input) = self.collab.chat_input.clone() {
            Completion::pick(&mut self.collab.completion, i, &input, window, cx);
            cx.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use binbun_gui_view::agents::Agent;
    use binbun_gui_view::collab::{Person, Role as PersonRole};
    use binbun_gui_view::listing::{Role, Token};
    use binbun_session::journal::{EngineVersion, PublicKey};

    use super::{card_header, token_column};

    fn person(role: Option<PersonRole>, agent: Option<Agent>, engine: EngineVersion) -> Person {
        Person {
            key: PublicKey([7; 32]),
            name: "Alice".to_owned(),
            engine,
            analysis: None,
            cursor: None,
            following: None,
            role,
            path: None,
            view_only: None,
            agent,
            stop: None,
        }
    }

    /// A person's card names their role capitalized (Joining before they
    /// have one) and their binbun under its own label, saying whether it
    /// is another build; an agent's says Agent (and its role if another)
    /// and its harness's version.
    #[test]
    fn a_card_names_the_role_and_the_version_apart() {
        let mine = EngineVersion::this();
        let (role, version, other) =
            card_header(&person(Some(PersonRole::Editor), None, mine.clone()));
        assert_eq!(role, "Editor");
        let (label, value) = version.expect("a person's binbun");
        assert_eq!(label, "binbun");
        assert!(value.starts_with(&mine.release) && !value.starts_with("binbun"));
        assert!(!other);
        let another = EngineVersion {
            build: format!("{}x", mine.build),
            ..mine.clone()
        };
        let (role, _, other) = card_header(&person(None, None, another));
        assert_eq!(role, "Joining");
        assert!(other);
        let codex = Agent {
            version: Some("0.42".to_owned()),
        };
        let (role, version, _) = card_header(&person(
            Some(PersonRole::Viewer),
            Some(codex.clone()),
            mine.clone(),
        ));
        assert_eq!(role, "Agent \u{b7} Viewer");
        assert_eq!(version, Some(("Version", "0.42".to_owned())));
        let (role, ..) = card_header(&person(Some(PersonRole::Agent), Some(codex), mine));
        assert_eq!(role, "Agent");
    }

    fn token(text: &str, role: Role) -> Token {
        Token {
            text: text.to_owned(),
            role,
            target: None,
            automatic: false,
        }
    }

    #[test]
    fn a_listing_caret_sits_on_its_token_or_where_the_code_starts() {
        let tokens = [
            token(".text:01E6D5", Role::Prefix),
            token("    ", Role::Space),
            token("jz", Role::Mnemonic),
            token("      ", Role::Space),
            token("short", Role::Keyword),
            token(" ", Role::Space),
            token("loc_1E720", Role::CodeName),
        ];
        // On the label: past the prefix, the mnemonic and the spaces.
        assert_eq!(token_column(&tokens, Some(6)), 12 + 4 + 2 + 6 + 5 + 1);
        // On a gap (a click between the columns): where the next token
        // starts, not where the gap does.
        assert_eq!(token_column(&tokens, Some(3)), 12 + 4 + 2 + 6);
        assert_eq!(token_column(&tokens, Some(1)), 16);
        // No token: the mnemonic's column, not the address's.
        assert_eq!(token_column(&tokens, None), 16);
        assert_eq!(token_column(&tokens[..1], None), 0);
    }
}
