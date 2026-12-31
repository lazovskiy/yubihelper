//! The built-in dialogs: one small window, drawn by this program itself.
//!
//! The agent runs them as `yubihelper dialog touch|pin|confirm`, a process of
//! its own: closing the dialog is killing that process, and whatever goes
//! wrong in the graphics stack stays out of the agent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::{self, Align, Event, Key, Layout, RichText, Vec2, ViewportCommand};
use zeroize::Zeroizing;

use crate::i18n::Lang;
use crate::locked;
use crate::platform;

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
    Pin(Zeroizing<String>),
}

/// Without the PIN, wherever an outcome gets printed.
impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "Cancelled",
            Self::Allowed => "Allowed",
            Self::Pin(_) => "Pin(..)",
        })
    }
}

/// The button of a question that Enter presses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Cancel,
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
            self.outcome = Some(Outcome::Pin(std::mem::replace(
                &mut self.pin,
                Zeroizing::new(String::new()),
            )));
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
    /// `answerable` tells whether Enter is taken for an answer yet.
    fn keys(&mut self, kind: Kind, events: &[Event], answerable: bool) {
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
                    self.focus = match self.focus {
                        Focus::Cancel => Focus::Allow,
                        Focus::Allow => Focus::Cancel,
                    };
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
                        self.outcome = Some(match self.focus {
                            Focus::Cancel => Outcome::Cancelled,
                            Focus::Allow => Outcome::Allowed,
                        });
                    }
                    (true, true) => {}
                    (true, false) => self.enter_held = true,
                    (false, _) => self.enter_held = false,
                },
                _ if kind != Kind::Pin => {}
                Event::Text(text) | Event::Paste(text) => self.type_text(text),
                Event::Key {
                    key: Key::Backspace,
                    pressed: true,
                    ..
                } => {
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
    ui.input(|input| state.keys(view.kind, &input.events, answerable));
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
    let background = egui::Frame::central_panel(ui.style());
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
                pin_field(ui, state, hint);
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
                    state.outcome = Some(Outcome::Allowed);
                }
                let cancel = ui.button(texts.cancel);
                if cancel.clicked() {
                    state.outcome = Some(Outcome::Cancelled);
                }
                if let Some(allow) = allow {
                    // The button that Enter presses is drawn as the one in
                    // focus. Which one that is the dialog decides: wherever
                    // Tab or an arrow has moved it, it is put back here.
                    let focused = match state.focus {
                        Focus::Cancel => &cancel,
                        Focus::Allow => &allow,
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
                    text_block(ui, view);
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
    Vec2::new(
        wanted_width(ui, view),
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

fn text_block(ui: &mut egui::Ui, view: &View) {
    let mut lines = view.body.lines();
    if let Some(heading) = lines.next() {
        ui.label(RichText::new(heading).size(HEADING_FONT).strong());
        // As far from what follows as one paragraph is from the next.
        ui.add_space(PARAGRAPH_GAP);
    }
    for line in lines {
        if line.is_empty() {
            ui.add_space(PARAGRAPH_GAP);
            continue;
        }
        if is_alert(line) {
            // As large as the heading and in the colour of an error: this
            // is what must not be read past.
            let color = ui.visuals().error_fg_color;
            ui.label(RichText::new(line).size(HEADING_FONT).color(color));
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

/// The PIN as dots, with a caret that shows where typing goes.
fn pin_field(ui: &mut egui::Ui, state: &State, hint: &str) {
    let focused = ui.visuals().selection.stroke;
    egui::Frame::group(ui.style())
        .stroke(focused)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                if !state.pin.is_empty() {
                    let dots = PIN_DOT.repeat(state.pin.chars().count());
                    ui.label(RichText::new(dots).monospace().size(18.0));
                }
                let (caret, _) = ui.allocate_exact_size(Vec2::new(2.0, 22.0), egui::Sense::hover());
                let shown = ui.input(|input| {
                    ((input.time / CARET_BLINK.as_secs_f64()) as u64).is_multiple_of(2)
                });
                if shown {
                    ui.painter()
                        .rect_filled(caret, 0.0, ui.visuals().text_color());
                }
                if state.pin.is_empty() {
                    ui.label(RichText::new(hint).size(18.0).weak());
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
    let ctx = egui::Context::default();
    if let Some(fonts) = fonts {
        ctx.set_fonts(fonts.clone());
    }
    let mut state = State::default();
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
    result: Arc<Mutex<Option<Outcome>>>,
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let wanted = fit(draw(ui, &self.view, &mut self.state));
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
            .with_inner_size(measure(&view, fonts.as_ref()))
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
        result: result.clone(),
    };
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
    .map_err(|e| e.to_string())?;
    // A window closed in any other way is a cancellation.
    let outcome = locked(&result).take();
    Ok(outcome.unwrap_or(Outcome::Cancelled))
}
