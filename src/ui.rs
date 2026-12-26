//! The built-in dialogs: one small window, drawn by this program itself.
//!
//! The agent runs them as `yubihelper dialog touch|pin`, a process of its
//! own: closing the dialog is killing that process, and whatever goes wrong
//! in the graphics stack stays out of the agent.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::{self, Align, Event, Key, Layout, RichText, Vec2, ViewportCommand};
use zeroize::Zeroizing;

use crate::i18n::Lang;
use crate::platform;

/// Width of the dialog content; longer lines wrap. The longest of the usual
/// lines, the warning about a host key with its fingerprint, fits in every
/// language.
const CONTENT_WIDTH: f32 = 816.0;
const MARGIN: f32 = 16.0;
/// Space between the text and the controls.
const GAP: f32 = 12.0;
/// Height of what is in the title bar.
const TITLE_HEIGHT: f32 = 22.0;
/// Tallest window asked for; a longer text scrolls.
const MAX_HEIGHT: f32 = 700.0;
/// How many times a window of the wrong size is asked to change it.
const MAX_RESIZE_REQUESTS: u32 = 20;
const CARET_BLINK: Duration = Duration::from_millis(500);

/// Length of a PIV PIN in bytes. A PIN outside these bounds is not sent: the
/// card would count it as a wrong attempt.
pub const PIN_MIN: usize = 6;
pub const PIN_MAX: usize = 8;

const PIN_DOT: &str = "●";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Waits to be closed: by the cancel button or by whoever started it.
    Touch,
    /// Asks for the PIN.
    Pin,
}

/// What the dialog shows.
#[derive(Clone, Debug)]
pub struct View {
    /// Shown in the title bar, which the dialog draws itself.
    pub title: String,
    pub kind: Kind,
    /// The first line is the heading; lines with a warning stand out.
    pub body: String,
    /// The emoji the requesting `ssh` printed in its terminal.
    pub mark: Option<String>,
    /// The language of the buttons; the text comes as it is.
    pub lang: Lang,
}

#[derive(PartialEq, Eq)]
pub enum Outcome {
    Cancelled,
    Pin(Zeroizing<String>),
}

/// Without the PIN, wherever an outcome gets printed.
impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "Cancelled",
            Self::Pin(_) => "Pin(..)",
        })
    }
}

pub struct State {
    pin: Zeroizing<String>,
    pub outcome: Option<Outcome>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            // Room for the longest PIN, so that typing never moves the
            // characters to a new buffer and leaves a copy behind.
            pin: Zeroizing::new(String::with_capacity(PIN_MAX)),
            outcome: None,
        }
    }
}

impl State {
    fn pin_is_complete(&self) -> bool {
        (PIN_MIN..=PIN_MAX).contains(&self.pin.len())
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
            if self.pin.len() + c.len_utf8() <= PIN_MAX {
                self.pin.push(c);
            }
        }
    }

    /// The keyboard works on the dialog as a whole: there is one field.
    fn keys(&mut self, kind: Kind, events: &[Event]) {
        for event in events {
            match event {
                Event::Key {
                    key: Key::Escape,
                    pressed: true,
                    ..
                } => self.outcome = Some(Outcome::Cancelled),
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
    ui.input(|input| state.keys(view.kind, &input.events));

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
                pin_field(ui, state, texts.pin_hint);
                ui.add_space(GAP);
            }
            // A row of its own height: a layout left to itself takes all
            // the room there is.
            let row = Vec2::new(ui.available_width(), ui.spacing().interact_size.y);
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                if view.kind == Kind::Pin {
                    let submit =
                        ui.add_enabled(state.pin_is_complete(), egui::Button::new(texts.submit));
                    if submit.clicked() {
                        state.submit();
                    }
                }
                if ui.button(texts.cancel).clicked() {
                    state.outcome = Some(Outcome::Cancelled);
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
        CONTENT_WIDTH + 2.0 * MARGIN,
        title + MARGIN + text.inner.content_size.y + GAP + controls.response.rect.height(),
    )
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
                .inner_margin(egui::Margin::symmetric(MARGIN as i8, 6)),
        )
        .show(ui, |ui| {
            let row = Vec2::new(ui.available_width(), TITLE_HEIGHT);
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                // Under the button, so that the button gets its clicks.
                let grip = ui.interact(
                    ui.max_rect().expand2(Vec2::new(MARGIN, 6.0)),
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
                    ui.add(egui::Label::new(RichText::new(&view.title).strong()).selectable(false));
                });
            });
        });
    bar.response.rect.height()
}

/// A cross drawn with two lines: it does not depend on what the fonts have.
fn close_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(TITLE_HEIGHT), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
    let visuals = ui.style().interact(&response);
    if response.hovered() {
        ui.painter().rect_filled(rect, 4.0, visuals.bg_fill);
    }
    let cross = rect.shrink(TITLE_HEIGHT * 0.3);
    let stroke = egui::Stroke::new(1.5, visuals.fg_stroke.color);
    ui.painter()
        .line_segment([cross.left_top(), cross.right_bottom()], stroke);
    ui.painter()
        .line_segment([cross.right_top(), cross.left_bottom()], stroke);
    response.on_hover_text(label)
}

fn text_block(ui: &mut egui::Ui, view: &View) {
    if let Some(mark) = &view.mark {
        ui.vertical_centered(|ui| ui.label(RichText::new(mark).size(44.0)));
        ui.add_space(8.0);
    }
    let mut lines = view.body.lines();
    if let Some(heading) = lines.next() {
        ui.label(RichText::new(heading).size(18.0).strong());
    }
    for line in lines {
        if line.is_empty() {
            ui.add_space(8.0);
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
    let mut size = Vec2::ZERO;
    // Sizes settle on the second pass; one more costs nothing.
    for _ in 0..3 {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(CONTENT_WIDTH + 2.0 * MARGIN, MAX_HEIGHT),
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
            *self.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        // Nothing else moves by itself; this is for noticing a lost parent.
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

/// Shows the dialog and returns when it is closed.
pub fn run(title: &str, view: View) -> Result<Outcome, String> {
    let result = Arc::new(Mutex::new(None));
    let fonts = fonts();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_app_id("yubihelper")
            .with_inner_size(measure(&view, fonts.as_ref()))
            .with_resizable(false)
            // The dialog draws its own title bar, see `title_bar`.
            .with_decorations(false)
            .with_always_on_top(),
        ..Default::default()
    };
    let app = App {
        view,
        state: State::default(),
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
    let outcome = result.lock().unwrap_or_else(|e| e.into_inner()).take();
    Ok(outcome.unwrap_or(Outcome::Cancelled))
}
