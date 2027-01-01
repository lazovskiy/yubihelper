//! The built-in dialogs: one small window, drawn by this program itself.
//!
//! The agent runs them as `yubihelper dialog touch|pin|confirm`, a process of
//! its own: closing the dialog is killing that process, and whatever goes
//! wrong in the graphics stack stays out of the agent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::{self, Align, Event, Key, Layout, RichText, Vec2, ViewportCommand};
use zeroize::Zeroizing;

use crate::alias::{self, ALIAS_MAX, Names};
use crate::i18n::{Lang, Texts, fill};
use crate::locked;
use crate::platform;
use crate::prompt;

/// Greatest width of the dialog content; longer lines wrap. The longest of
/// the usual lines, the warning about a host key with its fingerprint, fits
/// in every language. A dialog with shorter lines is as narrow as they are.
const CONTENT_WIDTH: f32 = 816.0;
/// Narrowest window: a few words and the buttons still look like a dialog.
const MIN_WIDTH: f32 = 440.0;
const HEADING_FONT: f32 = 18.0;
/// Space an empty line of the text stands for.
const PARAGRAPH_GAP: f32 = 8.0;
const MARGIN: f32 = 16.0;
/// Space between the text and the controls.
const GAP: f32 = 12.0;
/// Height of what is in the title bar.
const TITLE_HEIGHT: f32 = 24.0;
/// Space around what is in the title bar: above, below, and to the right of
/// the close button, which so sits at the same distance from all three edges.
const TITLE_PAD: f32 = 6.0;
const TITLE_FONT: f32 = 16.0;
/// How far inside its square the cross of the close button is drawn.
const CROSS_INSET: f32 = TITLE_HEIGHT * 0.3;
const BUTTON_FONT: f32 = 15.0;
/// Side of the window icon in pixels: enough for a dock.
const ICON_SIZE: u32 = 256;
/// What window systems know the dialogs by.
pub const APP_ID: &str = "yubihelper";
/// How far apart the two copies of a bold text are drawn.
const BOLD_SHIFT: f32 = 0.5;
/// The mark in the title bar: as tall as the bar lets it be.
const MARK_FONT: f32 = 18.0;
/// Tallest window asked for; a longer text scrolls.
const MAX_HEIGHT: f32 = 700.0;
/// How many times a window of the wrong size is asked to change it.
const MAX_RESIZE_REQUESTS: u32 = 20;
const CARET_BLINK: Duration = Duration::from_millis(500);
/// How often the bar of the touch dialog moves, and how thick it is. Once
/// in a frame of a usual screen: the bar is some six hundred points long
/// and loses forty of them in a second, so anything slower shows as steps.
const COUNTDOWN_TICK: Duration = Duration::from_millis(16);
const COUNTDOWN_HEIGHT: f32 = 3.0;
/// How long a dialog that asks a question is on screen before it takes a
/// yes, in seconds. The dialog comes up by itself, in the middle of whatever
/// the user is doing: a key or a click that was on its way to another
/// window must not answer it.
const ANSWER_DELAY: f64 = 0.5;

/// Length of a PIV PIN in bytes. A PIN outside these bounds is not sent: the
/// card would count it as a wrong attempt.
pub const PIN_MIN: usize = 6;
pub const PIN_MAX: usize = 8;
/// The longest secret that is not a PIN, in bytes: a passphrase.
pub const SECRET_MAX: usize = 1024;

const PIN_DOT: &str = "●";
/// The size of what is typed into the field of the PIN and into the fields
/// of the aliases, and the height of a line of it.
const PIN_FONT: f32 = 18.0;
const PIN_HEIGHT: f32 = 22.0;
/// The size of the names in front of the fields of the aliases.
const ALIAS_NAME_FONT: f32 = 16.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Shows its text and waits to be closed, by the cancel button or by
    /// whoever started it.
    Touch,
    /// Asks for the PIN.
    Pin,
    /// Asks to allow something: besides being closed it can be answered
    /// with a yes, see [`Outcome::Allowed`].
    Confirm,
}

/// What the dialog shows.
#[derive(Clone, Debug)]
pub struct View {
    /// Shown in the title bar, which the dialog draws itself.
    pub title: String,
    pub kind: Kind,
    /// The first line is the heading; lines with a warning stand out.
    pub body: String,
    /// The emoji the requesting `ssh` printed in its terminal; shown in the
    /// title bar.
    pub mark: Option<String>,
    /// The language of the buttons; the text comes as it is.
    pub lang: Lang,
}

#[derive(PartialEq, Eq)]
pub enum Outcome {
    Cancelled,
    /// The question of the dialog was answered with a yes.
    Allowed,
    /// A yes, and the user does not want to be asked this again.
    AllowedForGood,
    Pin(Zeroizing<String>),
    /// The PIN, and the aliases the user wants the key and its device to
    /// have once that PIN has been taken.
    PinAndNames(Zeroizing<String>, Names),
}

/// Without the PIN, wherever an outcome gets printed.
impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "Cancelled",
            Self::Allowed => "Allowed",
            Self::AllowedForGood => "AllowedForGood",
            Self::Pin(_) => "Pin(..)",
            Self::PinAndNames(..) => "PinAndNames(..)",
        })
    }
}

/// The aliases that the PIN dialog lets the user give to the key and to its
/// device.
struct Renaming {
    names: Names,
    /// How the device and the key are named without aliases. An empty
    /// field shows these, dimmed, until something is typed into it.
    defaults: Names,
    /// The fields are shown. Only then are the aliases part of the answer.
    open: bool,
    /// The fields were opened just now: typing goes to the first of them.
    opened_now: bool,
}

/// The wait of the key for a touch, counted down by the touch dialog.
struct Countdown {
    /// The whole wait and what was left of it when the dialog started, in
    /// seconds.
    total: f64,
    left: f64,
    /// When the dialog was drawn for the first time, on the clock of the
    /// window.
    since: Option<f64>,
}

impl Countdown {
    /// The seconds left at `now`, never below zero.
    fn left_at(&mut self, now: f64) -> f64 {
        let since = *self.since.get_or_insert(now);
        (self.left - (now - since)).max(0.0)
    }
}

/// The control of a question that Enter works on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Cancel,
    /// The box "do not ask again", in a question that has one.
    Accept,
    Allow,
}

pub struct State {
    pin: Zeroizing<String>,
    /// A question starts on "Cancel": a yes takes Tab and then Enter, a
    /// lone Enter that was meant for another window refuses.
    focus: Focus,
    /// When the dialog was drawn for the first time, on the clock of the
    /// window.
    shown_at: Option<f64>,
    /// Enter was down before the dialog would take it for an answer, and
    /// has not been let go since.
    enter_held: bool,
    /// The shortest and the longest of what may be typed, in bytes.
    length: (usize, usize),
    /// `None`: the dialog offers no aliases.
    renaming: Option<Renaming>,
    /// `None`: the dialog counts nothing down.
    countdown: Option<Countdown>,
    /// `None`: the question has no box "do not ask again". Otherwise
    /// whether the box is ticked.
    accepting: Option<bool>,
    /// For how many days a ticked box holds: the box says so.
    accept_days: u32,
    pub outcome: Option<Outcome>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            // Room for the longest PIN, so that typing never moves the
            // characters to a new buffer and leaves a copy behind.
            pin: Zeroizing::new(String::with_capacity(PIN_MAX)),
            focus: Focus::Cancel,
            shown_at: None,
            enter_held: false,
            length: (PIN_MIN, PIN_MAX),
            renaming: None,
            countdown: None,
            accepting: None,
            accept_days: 0,
            outcome: None,
        }
    }
}

impl State {
    /// The state of a dialog that takes a secret that is not the PIN of a
    /// YubiKey: a passphrase, the PIN of another device. Anything that is
    /// not empty will do, and the dialog says nothing of its length.
    pub fn secret() -> Self {
        Self {
            // As with the PIN: room for the longest, no copies while typing.
            pin: Zeroizing::new(String::with_capacity(SECRET_MAX)),
            length: (1, SECRET_MAX),
            ..Self::default()
        }
    }

    /// The state of a dialog that takes the PIN of a YubiKey and lets the
    /// user give aliases to the key and to its device. `names` are the ones
    /// to start from. `open`: the fields are shown from the start, for a
    /// user who was at them with a PIN that was then refused.
    pub fn with_names(names: Names, open: bool) -> Self {
        Self {
            renaming: Some(Renaming {
                names: Names {
                    device: alias::clean(&names.device),
                    key: alias::clean(&names.key),
                },
                defaults: Names::default(),
                open,
                opened_now: false,
            }),
            ..Self::default()
        }
    }

    /// Says how the device and the key are named without aliases: an alias
    /// field that is empty shows that name until something is typed into it.
    pub fn with_defaults(mut self, defaults: Names) -> Self {
        if let Some(renaming) = &mut self.renaming {
            renaming.defaults = Names {
                device: alias::clean(&defaults.device),
                key: alias::clean(&defaults.key),
            };
        }
        self
    }

    /// The state of a question with a box "I accept the risk, do not ask me
    /// again for `days` days". The box starts empty. A yes with the box
    /// ticked is [`Outcome::AllowedForGood`].
    pub fn with_acceptance(days: u32) -> Self {
        Self {
            accepting: Some(false),
            accept_days: days,
            ..Self::default()
        }
    }

    /// The yes of this question: for good when the box says so.
    fn allowed(&self) -> Outcome {
        match self.accepting {
            Some(true) => Outcome::AllowedForGood,
            _ => Outcome::Allowed,
        }
    }

    /// The state of a touch dialog that counts down the time the key waits:
    /// `total` is the whole wait, `left` what is left of it when the dialog
    /// starts.
    pub fn counting(total: Duration, left: Duration) -> Self {
        Self {
            countdown: Some(Countdown {
                total: total.as_secs_f64(),
                left: left.min(total).as_secs_f64(),
                since: None,
            }),
            ..Self::default()
        }
    }

    /// The view to work out the size of the window from: `view` with the
    /// line that is counted down as long as it ever gets, so that the
    /// window does not change its size as the seconds go. `None`: the
    /// dialog counts nothing down, and `view` is that view.
    fn view_to_size(&self, view: &View) -> Option<View> {
        let countdown = self.countdown.as_ref()?;
        if view.kind != Kind::Touch || countdown.total <= 0.0 {
            return None;
        }
        let texts = view.lang.texts();
        let fixed = prompt::touch_time_line(view.lang, Duration::from_secs_f64(countdown.total));
        // The most digits the number has is at the start.
        let longest = [
            fixed.clone(),
            fill(
                texts.touch_left,
                &[("secs", &countdown.total.ceil().to_string())],
            ),
            texts.touch_over.to_string(),
        ]
        .into_iter()
        .max_by_key(|line| line.chars().count())?;
        let body: Vec<&str> = view
            .body
            .lines()
            .map(|line| match line == fixed {
                true => longest.as_str(),
                false => line,
            })
            .collect();
        Some(View {
            body: body.join("\n"),
            ..view.clone()
        })
    }

    /// Whether what is typed is the PIN of a YubiKey.
    fn takes_pin(&self) -> bool {
        self.length == (PIN_MIN, PIN_MAX)
    }

    /// How long the dialog still has to be on screen before it takes a yes.
    /// Zero: it takes one now.
    fn answer_wait(&mut self, now: f64) -> f64 {
        let shown_at = *self.shown_at.get_or_insert(now);
        (ANSWER_DELAY - (now - shown_at)).max(0.0)
    }

    fn pin_is_complete(&self) -> bool {
        (self.length.0..=self.length.1).contains(&self.pin.len())
    }

    fn submit(&mut self) {
        if self.pin_is_complete() {
            let pin = std::mem::replace(&mut self.pin, Zeroizing::new(String::new()));
            self.outcome = Some(match &self.renaming {
                Some(renaming) if renaming.open => Outcome::PinAndNames(
                    pin,
                    Names {
                        device: alias::clean(&renaming.names.device),
                        key: alias::clean(&renaming.names.key),
                    },
                ),
                _ => Outcome::Pin(pin),
            });
        }
    }

    fn type_text(&mut self, text: &str) {
        for c in text.chars().filter(|c| !c.is_control()) {
            if self.pin.len() + c.len_utf8() <= self.length.1 {
                self.pin.push(c);
            }
        }
    }

    /// The keyboard works on the dialog as a whole: there is one field, and
    /// the two buttons of a question are told apart by `focus` alone.
    /// `answerable` tells whether Enter is taken for an answer yet,
    /// `at_an_alias` that what is typed goes to an alias and not to the PIN.
    fn keys(&mut self, kind: Kind, events: &[Event], answerable: bool, at_an_alias: bool) {
        for event in events {
            match event {
                Event::Key {
                    key: Key::Escape,
                    pressed: true,
                    ..
                } => self.outcome = Some(Outcome::Cancelled),
                Event::Key {
                    key: Key::Tab,
                    pressed: true,
                    ..
                } if kind == Kind::Confirm => {
                    self.focus = match (self.focus, self.accepting.is_some()) {
                        (Focus::Cancel, true) => Focus::Accept,
                        (Focus::Cancel, false) | (Focus::Accept, _) => Focus::Allow,
                        (Focus::Allow, _) => Focus::Cancel,
                    };
                }
                // The box is ticked with the space bar, as boxes are. That
                // answers nothing, so it needs no wait.
                Event::Key {
                    key: Key::Space,
                    pressed: true,
                    repeat: false,
                    ..
                } if kind == Kind::Confirm && self.focus == Focus::Accept => {
                    self.accepting = self.accepting.map(|ticked| !ticked);
                }
                // Enter that is held down since before the dialog came up
                // keeps arriving, and nothing tells it from a new press:
                // one that came too early counts for nothing until the key
                // is let go.
                Event::Key {
                    key: Key::Enter,
                    pressed,
                    ..
                } if kind == Kind::Confirm => match (*pressed, answerable) {
                    (true, true) if !self.enter_held => {
                        match self.focus {
                            Focus::Cancel => self.outcome = Some(Outcome::Cancelled),
                            Focus::Allow => self.outcome = Some(self.allowed()),
                            // Enter on the box ticks it and answers nothing.
                            Focus::Accept => {
                                self.accepting = self.accepting.map(|ticked| !ticked);
                            }
                        }
                    }
                    (true, true) => {}
                    (true, false) => self.enter_held = true,
                    (false, _) => self.enter_held = false,
                },
                _ if kind != Kind::Pin => {}
                Event::Text(text) | Event::Paste(text) if !at_an_alias => self.type_text(text),
                Event::Key {
                    key: Key::Backspace,
                    pressed: true,
                    ..
                } if !at_an_alias => {
                    self.pin.pop();
                }
                Event::Key {
                    key: Key::Enter,
                    pressed: true,
                    ..
                } => self.submit(),
                _ => {}
            }
        }
    }
}

/// Draws the dialog and reacts to input. Returns the size the window should
/// have to show all of it.
///
/// The controls are pinned to the bottom and the text scrolls above them:
/// whatever size the window ends up with, the buttons are in it.
pub fn draw(ui: &mut egui::Ui, view: &View, state: &mut State) -> Vec2 {
    let answer_wait = state.answer_wait(ui.input(|input| input.time));
    let answerable = answer_wait == 0.0;
    if view.kind == Kind::Confirm && !answerable {
        // Nothing else would draw the button as usable once the time is up.
        ui.ctx()
            .request_repaint_after(Duration::from_secs_f64(answer_wait));
    }
    let at_an_alias = ui
        .memory(|memory| memory.focused())
        .is_some_and(|focused| [alias_device_id(), alias_key_id()].contains(&focused));
    ui.input(|input| state.keys(view.kind, &input.events, answerable, at_an_alias));
    if view.kind == Kind::Confirm {
        // The dialog has taken these keys itself. Left in, they would press
        // the button in focus once more, with no regard for the wait.
        ui.input_mut(|input| {
            input.events.retain(|event| {
                !matches!(
                    event,
                    Event::Key {
                        key: Key::Enter | Key::Space,
                        ..
                    }
                )
            });
        });
    }

    let window = ui.max_rect();
    let texts = view.lang.texts();
    let title = title_bar(ui, view, state);
    // The time the key still waits, and the line of the text that says it.
    let now = ui.input(|input| input.time);
    let countdown = state
        .countdown
        .as_mut()
        .filter(|countdown| view.kind == Kind::Touch && countdown.total > 0.0)
        .map(|countdown| (countdown.left_at(now), countdown.total));
    let live_line = countdown.map(|(left, total)| {
        let fixed = prompt::touch_time_line(view.lang, Duration::from_secs_f64(total));
        let live = match left > 0.0 {
            true => fill(texts.touch_left, &[("secs", &left.ceil().to_string())]),
            false => texts.touch_over.to_string(),
        };
        (fixed, live)
    });
    if let Some((left, total)) = countdown {
        countdown_bar(ui, window, title, (left / total) as f32);
        if left > 0.0 {
            ui.ctx().request_repaint_after(COUNTDOWN_TICK);
        }
    }
    let background = egui::Frame::central_panel(ui.style());
    // What the row of a question with a box needs, zero for any other.
    let mut row_width: f32 = 0.0;
    let controls = egui::Panel::bottom("controls")
        .resizable(false)
        .show_separator_line(false)
        .frame(background.inner_margin(egui::Margin {
            left: MARGIN as i8,
            right: MARGIN as i8,
            top: 0,
            bottom: MARGIN as i8,
        }))
        .show(ui, |ui| {
            if view.kind == Kind::Pin {
                let hint = match state.takes_pin() {
                    true => texts.pin_hint,
                    false => "",
                };
                pin_field(ui, state, hint, !at_an_alias);
                if let Some(renaming) = state.renaming.as_mut().filter(|renaming| renaming.open) {
                    ui.add_space(GAP);
                    alias_fields(ui, renaming, texts);
                }
                ui.add_space(GAP);
            }
            // A row of its own height: a layout left to itself takes all
            // the room there is.
            let font = egui::FontId::proportional(BUTTON_FONT);
            let height =
                ui.fonts_mut(|fonts| fonts.row_height(&font)) + 2.0 * ui.spacing().button_padding.y;
            let row = Vec2::new(
                ui.available_width(),
                height.max(ui.spacing().interact_size.y),
            );
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                ui.style_mut().override_font_id = Some(font);
                if view.kind == Kind::Pin {
                    let submit =
                        ui.add_enabled(state.pin_is_complete(), egui::Button::new(texts.submit));
                    if submit.clicked() {
                        state.submit();
                    }
                }
                let allow = (view.kind == Kind::Confirm)
                    .then(|| ui.add_enabled(answerable, egui::Button::new(texts.submit)));
                if allow.as_ref().is_some_and(|allow| allow.clicked()) {
                    state.outcome = Some(state.allowed());
                }
                let cancel = ui.button(texts.cancel);
                if cancel.clicked() {
                    state.outcome = Some(Outcome::Cancelled);
                }
                if let Some(renaming) = state.renaming.as_mut().filter(|_| view.kind == Kind::Pin) {
                    // At the left edge, away from the buttons that answer.
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        if ui
                            .link(alias_link(texts.alias_link, renaming.open))
                            .clicked()
                        {
                            renaming.open = !renaming.open;
                            renaming.opened_now = renaming.open;
                        }
                    });
                }
                let days = state.accept_days.to_string();
                let accept = state
                    .accepting
                    .as_mut()
                    .filter(|_| view.kind == Kind::Confirm)
                    .map(|ticked| {
                        // At the left edge, away from the buttons that answer.
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.checkbox(ticked, fill(texts.accept_risk, &[("days", &days)]))
                        })
                        .inner
                    });
                if let (Some(accept), Some(allow)) = (&accept, &allow) {
                    // The box and the buttons in one row, with the margins
                    // of the window and a gap between the box and the rest.
                    let spacing = ui.spacing().item_spacing.x;
                    row_width = 2.0 * MARGIN
                        + accept.rect.width()
                        + GAP
                        + cancel.rect.width()
                        + spacing
                        + allow.rect.width()
                        + 1.0;
                }
                if let Some(allow) = allow {
                    // The control that Enter works on is drawn as the one
                    // in focus. Which one that is the dialog decides:
                    // wherever Tab or an arrow has moved it, it is put back
                    // here.
                    let focused = match (state.focus, &accept) {
                        (Focus::Accept, Some(accept)) => accept,
                        (Focus::Allow, _) => &allow,
                        _ => &cancel,
                    };
                    if !focused.enabled() {
                        // "OK" cannot be used yet, so it cannot be in focus
                        // either; no button is, until it can.
                        cancel.surrender_focus();
                    } else if !focused.has_focus() {
                        focused.request_focus();
                        ui.ctx().request_repaint();
                    }
                }
            });
        });
    let text = egui::CentralPanel::default()
        .frame(background.inner_margin(egui::Margin {
            left: MARGIN as i8,
            right: MARGIN as i8,
            top: MARGIN as i8,
            bottom: GAP as i8,
        }))
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    text_block(ui, view, live_line.as_ref());
                })
        });
    // Without a frame of the window system nothing else marks the edge.
    let border = ui.visuals().widgets.noninteractive.bg_stroke;
    ui.ctx()
        .layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            ui.scope_id().with("border"),
        ))
        .rect_stroke(window, 0.0, border, egui::StrokeKind::Inside);
    let width = match state.view_to_size(view) {
        Some(view) => wanted_width(ui, &view),
        None => wanted_width(ui, view),
    };
    Vec2::new(
        // A short question is still as wide as its row of controls.
        width.max(row_width.ceil()),
        title + MARGIN + text.inner.content_size.y + GAP + controls.response.rect.height(),
    )
}

/// The width of the window that shows every line unbroken, within the
/// bounds. It is worked out from the text alone, not from the window at
/// hand, so that the answer is the same whatever that window is.
fn wanted_width(ui: &egui::Ui, view: &View) -> f32 {
    let width = |text: &str, font: egui::FontId| {
        ui.painter()
            .layout_no_wrap(text.to_owned(), font, egui::Color32::PLACEHOLDER)
            .size()
            .x
    };
    let monospace = egui::TextStyle::Monospace.resolve(ui.style());
    let mut lines = view.body.lines();
    let heading = lines.next().map_or(0.0, |line| {
        width(line, egui::FontId::proportional(HEADING_FONT))
    });
    let text = lines
        .map(|line| match is_alert(line) {
            true => width(line, egui::FontId::proportional(HEADING_FONT)),
            false => width(line, monospace.clone()),
        })
        .fold(heading, f32::max);
    let mark = view.mark.as_deref().map_or(0.0, |mark| {
        GAP + ui.spacing().item_spacing.x + width(mark, egui::FontId::proportional(MARK_FONT))
    });
    let title = TITLE_PAD
        + CROSS_INSET
        + width(&view.title, egui::FontId::proportional(TITLE_FONT))
        + BOLD_SHIFT
        + mark
        + GAP
        + TITLE_HEIGHT
        + TITLE_PAD;
    // A point to spare: a line exactly as wide as its room may still wrap.
    let content = (text + 1.0).min(CONTENT_WIDTH) + 2.0 * MARGIN;
    content.max(title).max(MIN_WIDTH).ceil()
}

/// The title bar. The window has no frame of the window system: what such
/// a frame offers besides closing, minimizing and maximizing, is of no use
/// to a dialog, and not every window system lets a program leave it out.
/// Returns the height of the bar.
fn title_bar(ui: &mut egui::Ui, view: &View, state: &mut State) -> f32 {
    let bar = egui::Panel::top("title")
        .resizable(false)
        .show_separator_line(true)
        .frame(
            egui::Frame::NONE
                .fill(ui.visuals().extreme_bg_color)
                .inner_margin(egui::Margin {
                    // The title is as far from its edge as the cross, the
                    // part of the button one sees, is from the other.
                    left: (TITLE_PAD + CROSS_INSET).round() as i8,
                    right: TITLE_PAD as i8,
                    top: TITLE_PAD as i8,
                    bottom: TITLE_PAD as i8,
                }),
        )
        .show(ui, |ui| {
            let row = Vec2::new(ui.available_width(), TITLE_HEIGHT);
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                // Under the button, so that the button gets its clicks.
                let grip = ui.interact(
                    ui.max_rect().expand2(Vec2::new(MARGIN, TITLE_PAD)),
                    ui.scope_id().with("grip"),
                    egui::Sense::drag(),
                );
                if grip.drag_started_by(egui::PointerButton::Primary) {
                    ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
                }
                if close_button(ui, view.lang.texts().close).clicked() {
                    state.outcome = Some(Outcome::Cancelled);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    bold_label(ui, &view.title, TITLE_FONT);
                    if let Some(mark) = &view.mark {
                        ui.add_space(GAP);
                        ui.add(
                            egui::Label::new(RichText::new(mark).size(MARK_FONT)).selectable(false),
                        );
                    }
                });
            });
        });
    bar.response.rect.height()
}

/// A line of text in bold. The fonts that come with the program have one
/// weight, so the text is drawn twice, half a point apart.
fn bold_label(ui: &mut egui::Ui, text: &str, size: f32) {
    const SHIFT: f32 = BOLD_SHIFT;
    let color = ui.visuals().strong_text_color();
    let galley =
        ui.painter()
            .layout_no_wrap(text.to_owned(), egui::FontId::proportional(size), color);
    let (rect, response) =
        ui.allocate_exact_size(galley.size() + Vec2::new(SHIFT, 0.0), egui::Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text));
    ui.painter().galley(rect.min, galley.clone(), color);
    ui.painter()
        .galley(rect.min + Vec2::new(SHIFT, 0.0), galley, color);
}

/// A cross drawn with two lines: it does not depend on what the fonts have.
fn close_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(TITLE_HEIGHT), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
    let visuals = ui.style().interact(&response);
    if response.hovered() {
        ui.painter().rect_filled(rect, 4.0, visuals.bg_fill);
    }
    let cross = rect.shrink(CROSS_INSET);
    let stroke = egui::Stroke::new(1.5, visuals.fg_stroke.color);
    ui.painter()
        .line_segment([cross.left_top(), cross.right_bottom()], stroke);
    ui.painter()
        .line_segment([cross.right_top(), cross.left_bottom()], stroke);
    response.on_hover_text(label)
}

/// A line that says something is wrong with the request as a whole, not
/// with one of its facts. The text may be in another language than the
/// buttons, so the word of every language is looked for.
fn is_alert(line: &str) -> bool {
    Lang::ALL
        .iter()
        .any(|lang| line.starts_with(lang.texts().alert))
}

/// A bar along the lower edge of the title bar, as wide as the share of
/// the wait of the key that is left. It is painted over the window and
/// takes no room in it.
fn countdown_bar(ui: &egui::Ui, window: egui::Rect, title: f32, share: f32) {
    let bottom = window.top() + title;
    let track = egui::Rect::from_min_max(
        egui::pos2(window.left(), bottom - COUNTDOWN_HEIGHT),
        egui::pos2(window.right(), bottom),
    );
    let left = egui::Rect::from_min_size(
        track.min,
        Vec2::new(track.width() * share.clamp(0.0, 1.0), track.height()),
    );
    let painter = ui.ctx().layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        ui.scope_id().with("countdown"),
    ));
    painter.rect_filled(
        track,
        0.0,
        ui.visuals().widgets.noninteractive.bg_stroke.color,
    );
    painter.rect_filled(left, 0.0, ui.visuals().selection.stroke.color);
}

/// The text of the dialog. `live`: a line of the text and what is shown in
/// its place.
fn text_block(ui: &mut egui::Ui, view: &View, live: Option<&(String, String)>) {
    let mut lines = view.body.lines().map(|line| match live {
        Some((fixed, live)) if line == fixed => live.as_str(),
        _ => line,
    });
    if let Some(heading) = lines.next() {
        ui.label(RichText::new(heading).size(HEADING_FONT).strong());
        // As far from what follows as one paragraph is from the next.
        ui.add_space(PARAGRAPH_GAP);
    }
    let mut lines = lines.peekable();
    while let Some(line) = lines.next() {
        if line.is_empty() {
            ui.add_space(PARAGRAPH_GAP);
            continue;
        }
        if is_alert(line) {
            // As large as the heading and in the colour of an error: this
            // is what must not be read past.
            let color = ui.visuals().error_fg_color;
            ui.label(RichText::new(line).size(HEADING_FONT).color(color));
            // As far from what is said about it as from the heading above.
            // An empty line that follows is that distance already.
            if lines.peek().is_some_and(|next| !next.is_empty()) {
                ui.add_space(PARAGRAPH_GAP);
            }
            continue;
        }
        // The facts are laid out in columns with spaces.
        let text = RichText::new(line).monospace();
        // The text may be in another language than the buttons.
        if Lang::ALL
            .iter()
            .any(|lang| line.contains(lang.texts().warning))
        {
            ui.label(text.strong().color(ui.visuals().warn_fg_color));
        } else {
            ui.label(text);
        }
    }
}

/// The text of the link that opens the fields for the aliases and closes
/// them, with an arrow after it that says which of the two a click does. The arrow comes from the monospace font: the font of
/// the buttons has none.
fn alias_link(text: &str, open: bool) -> egui::text::LayoutJob {
    let part = |font| egui::TextFormat {
        font_id: font,
        color: egui::Color32::PLACEHOLDER,
        ..Default::default()
    };
    let mut job = egui::text::LayoutJob::default();
    job.append(text, 0.0, part(egui::FontId::proportional(BUTTON_FONT)));
    let arrow = match open {
        true => " ←",
        false => " →",
    };
    job.append(arrow, 0.0, part(egui::FontId::monospace(BUTTON_FONT)));
    job
}

fn alias_device_id() -> egui::Id {
    egui::Id::unique("alias of the device")
}

fn alias_key_id() -> egui::Id {
    egui::Id::unique("alias of the key")
}

/// The two fields for the aliases in one row, each with its name in front
/// and drawn as the field of the PIN is. A field without an alias shows the
/// name that is used instead, dimmed, until something is typed into it.
fn alias_fields(ui: &mut egui::Ui, renaming: &mut Renaming, texts: &Texts) {
    let opened_now = std::mem::take(&mut renaming.opened_now);
    let Renaming {
        names, defaults, ..
    } = renaming;
    let fields = [
        (
            texts.alias_device,
            alias_device_id(),
            &mut names.device,
            &defaults.device,
        ),
        (
            texts.alias_key,
            alias_key_id(),
            &mut names.key,
            &defaults.key,
        ),
    ];
    ui.columns(2, |columns| {
        for (at, (ui, (name, id, alias, default))) in columns.iter_mut().zip(fields).enumerate() {
            // A row as high as the field, so that the name is level with
            // the middle of it.
            let frame = egui::Frame::group(ui.style());
            let row = Vec2::new(
                ui.available_width(),
                PIN_HEIGHT + frame.inner_margin.sum().y,
            );
            ui.allocate_ui_with_layout(row, Layout::left_to_right(Align::Center), |ui| {
                let font = egui::FontId::proportional(ALIAS_NAME_FONT);
                let width = ui
                    .painter()
                    .layout_no_wrap(name.to_string(), font.clone(), egui::Color32::PLACEHOLDER)
                    .size()
                    .x;
                let label = ui.add_sized(
                    Vec2::new(width, row.y),
                    egui::Label::new(RichText::new(name).font(font)),
                );
                let focused = ui.memory(|memory| memory.has_focus(id));
                let stroke = match focused {
                    true => ui.visuals().selection.stroke,
                    false => ui.visuals().widgets.noninteractive.bg_stroke,
                };
                // The frame of the PIN field, margins and all.
                let frame = frame.stroke(stroke);
                let field = ui
                    .add(
                        egui::TextEdit::singleline(alias)
                            .id(id)
                            .frame(frame)
                            .margin(frame.inner_margin)
                            .font(egui::FontId::proportional(PIN_FONT))
                            .hint_text(RichText::new(default.as_str()).size(PIN_FONT).weak())
                            .char_limit(ALIAS_MAX)
                            .min_size(Vec2::new(0.0, PIN_HEIGHT))
                            .desired_width(f32::INFINITY),
                    )
                    .labelled_by(label.id);
                if at == 0 && opened_now {
                    field.request_focus();
                }
            });
        }
    });
}

/// The PIN as dots, with a caret that shows where typing goes. `active`:
/// typing goes here and not to another field.
fn pin_field(ui: &mut egui::Ui, state: &State, hint: &str, active: bool) {
    let stroke = match active {
        true => ui.visuals().selection.stroke,
        false => ui.visuals().widgets.noninteractive.bg_stroke,
    };
    egui::Frame::group(ui.style())
        .stroke(stroke)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                if !state.pin.is_empty() {
                    let dots = PIN_DOT.repeat(state.pin.chars().count());
                    ui.label(RichText::new(dots).monospace().size(PIN_FONT));
                }
                let (caret, _) =
                    ui.allocate_exact_size(Vec2::new(2.0, PIN_HEIGHT), egui::Sense::hover());
                let shown = ui.input(|input| {
                    ((input.time / CARET_BLINK.as_secs_f64()) as u64).is_multiple_of(2)
                });
                if shown && active {
                    ui.painter()
                        .rect_filled(caret, 0.0, ui.visuals().text_color());
                }
                if state.pin.is_empty() {
                    ui.label(RichText::new(hint).size(PIN_FONT).weak());
                }
            });
        });
    ui.ctx().request_repaint_after(CARET_BLINK);
}

/// The fonts of the dialog, when they differ from what comes with egui:
/// the colour emoji font of the system, which is what the terminal draws the
/// mark with, goes before the one-colour emoji.
fn fonts() -> Option<egui::FontDefinitions> {
    let font = platform::color_emoji_fonts()
        .iter()
        .find_map(|path| std::fs::read(path).ok())?;
    Some(with_emoji_font(font))
}

/// Font definitions in which `font` is the first choice for emoji.
pub fn with_emoji_font(font: Vec<u8>) -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "system-emoji".to_owned(),
        Arc::new(egui::FontData::from_owned(font)),
    );
    for names in fonts.families.values_mut() {
        // After the text font, before the emoji fallbacks.
        names.insert(names.len().min(1), "system-emoji".to_owned());
    }
    fonts
}

/// The size [`draw`] asks for, found by laying the dialog out off screen.
///
/// The window is created with this size. Asking for another size later is
/// not something every window system honours.
pub fn measure(view: &View, fonts: Option<&egui::FontDefinitions>) -> Vec2 {
    measure_for(view, fonts, &State::default())
}

/// The size of the window for `view` when the dialog starts in `state`.
fn measure_for(view: &View, fonts: Option<&egui::FontDefinitions>, state: &State) -> Vec2 {
    // What `state` adds to the text is measured as text.
    let sized = state.view_to_size(view);
    let view = sized.as_ref().unwrap_or(view);
    let ctx = egui::Context::default();
    if let Some(fonts) = fonts {
        ctx.set_fonts(fonts.clone());
    }
    // The box of a question takes room in the row of the buttons.
    let mut state = State {
        accepting: state.accepting,
        accept_days: state.accept_days,
        ..State::default()
    };
    let mut size = Vec2::new(CONTENT_WIDTH + 2.0 * MARGIN, MAX_HEIGHT);
    // The first pass tells the width, and the height is that of the text
    // laid out in a window of this width. Sizes settle on the second pass
    // of a layout; one more costs nothing.
    for _ in 0..4 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(size.x, MAX_HEIGHT),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| size = draw(ui, view, &mut state));
        // Nothing is painted here, so the font textures have nowhere to go.
        output.textures_delta.clear();
    }
    fit(size)
}

/// A window never taller than the screen is likely to be: beyond that the
/// text scrolls.
fn fit(size: Vec2) -> Vec2 {
    Vec2::new(size.x, size.y.min(MAX_HEIGHT)).ceil()
}

struct App {
    view: View,
    state: State,
    /// Whoever started the dialog; without it the dialog has no purpose.
    parent: u32,
    resize_requests: u32,
    /// The size the dialog asked for at the last frame.
    wanted: Vec2,
    result: Arc<Mutex<Option<Outcome>>>,
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let wanted = fit(draw(ui, &self.view, &mut self.state));
        if wanted != self.wanted {
            // The dialog itself has changed, by showing the fields for the
            // aliases: that is a new size to ask for, as many times.
            self.wanted = wanted;
            self.resize_requests = 0;
        }
        // The window was created with the measured size. Should the real
        // layout differ, or the window system have chosen otherwise, ask
        // again: a request made before the window is settled can get lost.
        let actual = ctx.content_rect().size();
        let pinned = ctx.input(|input| {
            let viewport = input.viewport();
            viewport.maximized == Some(true) || viewport.fullscreen == Some(true)
        });
        if !pinned
            && (wanted - actual).abs().max_elem() > 1.0
            && self.resize_requests < MAX_RESIZE_REQUESTS
        {
            self.resize_requests += 1;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(wanted));
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if std::os::unix::process::parent_id() != self.parent {
            self.state.outcome.get_or_insert(Outcome::Cancelled);
        }
        if let Some(outcome) = self.state.outcome.take() {
            *locked(&self.result) = Some(outcome);
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        // Nothing else moves by itself; this is for noticing a lost parent.
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

/// Runs `show` and turns a panic in it into an error that carries what the
/// panic said.
fn no_panic(show: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(show)).unwrap_or_else(|panic| {
        let said = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("no reason given");
        Err(format!("the window system could not be used: {said}"))
    })
}

/// Shows the dialog and returns when it is closed. `state` is
/// [`State::default`], or [`State::secret`] for a dialog that takes a
/// secret other than the PIN of a YubiKey.
pub fn run(title: &str, view: View, state: State) -> Result<Outcome, String> {
    let result = Arc::new(Mutex::new(None));
    let fonts = fonts();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_app_id(APP_ID)
            .with_inner_size(measure_for(&view, fonts.as_ref(), &state))
            // Where the window system takes the icon from the window: X11
            // and macOS. A Wayland desktop finds it by the application id,
            // through a desktop entry; see `yubihelper desktop-entry`.
            .with_icon(egui::IconData {
                rgba: crate::icon::rgba(ICON_SIZE),
                width: ICON_SIZE,
                height: ICON_SIZE,
            })
            .with_resizable(false)
            // The dialog draws its own title bar, see `title_bar`.
            .with_decorations(false)
            .with_always_on_top(),
        ..Default::default()
    };
    let app = App {
        view,
        state,
        parent: std::os::unix::process::parent_id(),
        resize_requests: 0,
        wanted: Vec2::ZERO,
        result: result.clone(),
    };
    // The libraries of the window system are loaded when the window is
    // opened, and the code that loads them panics when one is missing:
    // X11 without libxkbcommon-x11 does. That is a window that cannot be
    // shown, like any other, and is reported as one.
    no_panic(|| {
        eframe::run_native(
            title,
            options,
            Box::new(move |creation| {
                if let Some(fonts) = fonts {
                    creation.egui_ctx.set_fonts(fonts);
                }
                Ok(Box::new(app))
            }),
        )
        .map_err(|e| e.to_string())
    })?;
    // A window closed in any other way is a cancellation.
    let outcome = locked(&result).take();
    Ok(outcome.unwrap_or(Outcome::Cancelled))
}

#[cfg(test)]
mod tests {
    use super::no_panic;

    #[test]
    fn panic_while_the_window_opens_is_an_error_with_its_reason() {
        let shown = no_panic(|| panic!("Library libxkbcommon-x11.so could not be loaded."));
        assert_eq!(
            shown,
            Err("the window system could not be used: Library libxkbcommon-x11.so could not be loaded.".to_string())
        );
        let library = "libfoo";
        let shown = no_panic(|| panic!("no {library}"));
        assert_eq!(
            shown,
            Err("the window system could not be used: no libfoo".to_string())
        );
    }

    #[test]
    fn what_the_window_returns_is_passed_on() {
        assert_eq!(no_panic(|| Ok(())), Ok(()));
        assert_eq!(
            no_panic(|| Err("no display".into())),
            Err("no display".to_string())
        );
    }
}
