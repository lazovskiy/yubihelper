//! The built-in dialogs, driven without a window.

use eframe::egui::{self, Event, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;
use yubihelper::alias::Names;
use yubihelper::i18n::Lang;
use yubihelper::tags::ALPHABET;
use yubihelper::ui::{Kind, Outcome, State, View, draw, measure, with_emoji_font};
use zeroize::Zeroizing;

const TOUCH_BODY: &str = "Коснись ключа, чтобы разрешить подпись.\n\
    На касание около 14 с. После «Отмены» ключ занят, пока это время не выйдет.\n\
    \n\
    Метка: 🐢 🍌 🔑\n\
    Кто:  ssh db (pid 41202)\n\
    \x20     ← bash (pid 40977)\n\
    Куда: root@db.example.com\n\
    \x20     ВНИМАНИЕ: host key SHA256:abc нет в known_hosts\n\
    Ключ: YubiKey #12345678 PIV 9a (SHA256:def)";

const PIN_BODY: &str = "Введите PIN для ключа YubiKey #12345678 PIV 9a (YubiKey #12345678).\n\
    ВНИМАНИЕ: неверный PIN, осталось попыток: 2\n\
    \n\
    Метка: 🐢 🍌 🔑\n\
    Кто:  ssh db (pid 41202)\n\
    Куда: root@<имя скрыто хэшем>\n\
    Ключ: YubiKey #12345678 PIV 9a (SHA256:def)";

fn view(kind: Kind) -> View {
    View {
        title: "yubihelper".to_string(),
        kind,
        body: match kind {
            Kind::Touch => TOUCH_BODY,
            Kind::Pin => PIN_BODY,
            Kind::Confirm => QUESTION_BODY,
        }
        .to_string(),
        mark: Some("🐢 🍌 🔑".to_string()),
        lang: Lang::Ru,
    }
}

/// Width of the window: the content and its margins.
const WIDTH: f32 = 848.0;

fn dialog(kind: Kind) -> Harness<'static, State> {
    sized(view(kind), [WIDTH, 420.0])
}

/// The harness keeps a margin of its own around what it shows; a real
/// window has none.
const HARNESS_MARGIN: f32 = 8.0;

/// The dialog in a window of the given size.
fn sized(view: View, size: [f32; 2]) -> Harness<'static, State> {
    watched(view, size).0
}

/// The same, with the size the dialog last asked for.
fn watched(view: View, size: [f32; 2]) -> (Harness<'static, State>, Rc<Cell<egui::Vec2>>) {
    let asked = Rc::new(Cell::new(egui::Vec2::ZERO));
    let seen = asked.clone();
    let harness = Harness::builder()
        .with_size(egui::Vec2::from(size) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| seen.set(draw(ui, &view, state)),
            State::default(),
        );
    (harness, asked)
}

/// Where a window of the given size is in the harness.
fn window(size: [f32; 2]) -> egui::Rect {
    egui::Rect::from_min_size(egui::Pos2::new(HARNESS_MARGIN, HARNESS_MARGIN), size.into())
}

fn press(harness: &mut Harness<'_, State>, key: Key) {
    harness.key_press(key);
    harness.run();
}

fn type_text(harness: &mut Harness<'_, State>, text: &str) {
    harness.event(Event::Text(text.to_string()));
    harness.run();
}

fn pin(text: &str) -> Option<Outcome> {
    Some(Outcome::Pin(Zeroizing::new(text.to_string())))
}

#[test]
fn outcome_of_the_pin_dialog_does_not_show_the_pin_when_printed() {
    assert!(!format!("{:?}", pin("123456")).contains("123456"));
}

#[test]
fn touch_dialog_is_cancelled_by_its_button() {
    let mut harness = dialog(Kind::Touch);
    assert_eq!(harness.state().outcome, None);
    harness.get_by_label("Отмена").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn touch_dialog_is_cancelled_by_escape_and_by_nothing_else_on_the_keyboard() {
    let mut harness = dialog(Kind::Touch);
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None);
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn touch_dialog_has_no_way_to_approve() {
    let harness = dialog(Kind::Touch);
    assert!(harness.query_by_label("OK").is_none());
}

#[test]
fn typed_pin_is_returned_on_enter() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456");
    assert_eq!(harness.state().outcome, None);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("123456"));
}

#[test]
fn typed_pin_is_returned_by_the_ok_button() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "12345678");
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, pin("12345678"));
}

#[test]
fn pin_shorter_than_six_characters_cannot_be_sent() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "12345");
    press(&mut harness, Key::Enter);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, None);
}

#[test]
fn pin_stops_at_eight_characters() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456789");
    type_text(&mut harness, "0");
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("12345678"));
}

#[test]
fn backspace_removes_the_last_character() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "1234569");
    press(&mut harness, Key::Backspace);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("123456"));
}

#[test]
fn pin_dialog_is_cancelled_by_escape_or_its_button() {
    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));

    let mut harness = dialog(Kind::Pin);
    type_text(&mut harness, "123456");
    harness.get_by_label("Отмена").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn typed_pin_is_not_shown() {
    let mut harness = dialog(Kind::Pin);
    // Digits that the text of the dialog does not have.
    type_text(&mut harness, "987650");
    assert!(harness.query_by_label_contains("987650").is_none());
    assert!(harness.query_by_label("●●●●●●").is_some());
    // A control key held while typing is not part of the PIN.
    harness.key_press_modifiers(Modifiers::CTRL, Key::A);
    harness.run();
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("987650"));
}

#[test]
fn dialog_takes_only_the_room_its_content_needs() {
    for kind in [Kind::Touch, Kind::Pin] {
        let view = View {
            title: String::new(),
            kind,
            body: "Заголовок.\nКто:  ssh db (pid 41202)".to_string(),
            mark: None,
            lang: Lang::Ru,
        };
        // Much more room than two lines and a row of buttons need.
        let (mut harness, size) = watched(view, [WIDTH, 600.0]);
        harness.run();
        // Narrower too, since the width follows the text.
        assert!(size.get().x < WIDTH, "{kind:?}: {:?}", size.get());
        assert!(size.get().y < 220.0, "{kind:?}: {:?}", size.get());
    }
}

/// The dialog has a title bar of its own, with the title and nothing to
/// press but the cross, which is one more way to cancel.
#[test]
fn own_title_bar_has_the_title_and_only_closes() {
    for kind in [Kind::Touch, Kind::Pin, Kind::Confirm] {
        let mut harness = dialog(kind);
        harness.run();
        let title = harness.get_by_label("yubihelper").rect();
        let close = harness.get_by_label("Закрыть").rect();
        // The first line of the text; the mark used to be above it.
        let heading = match kind {
            Kind::Touch => TOUCH_BODY,
            Kind::Pin => PIN_BODY,
            Kind::Confirm => QUESTION_BODY,
        }
        .lines()
        .next()
        .unwrap();
        let text_top = harness.get_by_label(heading).rect().top();
        assert!(
            title.bottom() <= text_top && close.bottom() <= text_top,
            "{kind:?}"
        );
        let buttons = harness
            .query_all_by_role(egui::accesskit::Role::Button)
            .count();
        let expected = match kind {
            // The cross and «Отмена».
            Kind::Touch => 2,
            // And «OK».
            Kind::Pin | Kind::Confirm => 3,
        };
        assert_eq!(buttons, expected, "{kind:?}");
        harness.get_by_label("Закрыть").click();
        harness.run();
        assert_eq!(
            harness.state().outcome,
            Some(Outcome::Cancelled),
            "{kind:?}"
        );
    }
}

/// A window lower than its content must still show the controls: the window
/// system, not the program, has the last word on the size of a window.
#[test]
fn controls_stay_in_a_window_too_small_for_the_text() {
    for kind in [Kind::Touch, Kind::Pin] {
        let size = [WIDTH, 150.0];
        let mut harness = sized(view(kind), size);
        harness.run();
        let window = window(size);
        let mut controls = vec!["Отмена"];
        if kind == Kind::Pin {
            controls.extend(["OK", "PIN: от 6 до 8 символов"]);
        }
        for label in controls {
            let rect = harness.get_by_label(label).rect();
            assert!(
                window.contains_rect(rect),
                "{kind:?}: «{label}» at {rect:?}"
            );
        }
        harness.get_by_label("Отмена").click();
        harness.run();
        assert_eq!(
            harness.state().outcome,
            Some(Outcome::Cancelled),
            "{kind:?}"
        );
    }
}

/// What the dialog asks for depends on its content, not on the window it
/// happens to be in: otherwise a window of a wrong size would stay that way.
#[test]
fn size_asked_for_does_not_depend_on_the_window() {
    for kind in [Kind::Touch, Kind::Pin] {
        let asked = |height: f32| {
            let (mut harness, size) = watched(view(kind), [WIDTH, height]);
            harness.run();
            size.get()
        };
        let (small, tall) = (asked(150.0), asked(650.0));
        assert_eq!(small, tall, "{kind:?}");
        assert!(small.y > 150.0, "{kind:?}: {small:?}");
    }
}

/// The window is created with the measured size, so everything must be
/// visible in a window of exactly that size.
#[test]
fn window_of_the_measured_size_shows_everything() {
    for kind in [Kind::Touch, Kind::Pin] {
        let size = measure(&view(kind), None);
        assert!(size.x <= WIDTH, "{kind:?}: {size:?}");
        let mut harness = sized(view(kind), size.into());
        harness.run();
        let window = window(size.into());
        for label in [
            "Закрыть",
            "Отмена",
            "Ключ: YubiKey #12345678 PIV 9a (SHA256:def)",
        ] {
            let rect = harness.get_by_label(label).rect();
            assert!(
                window.contains_rect(rect),
                "{kind:?}: «{label}» at {rect:?}"
            );
        }
        // Not a line of spare room either: the controls follow the text.
        let text = harness
            .get_by_label("Ключ: YubiKey #12345678 PIV 9a (SHA256:def)")
            .rect();
        let first_control = match kind {
            Kind::Touch | Kind::Confirm => "Отмена",
            Kind::Pin => "PIN: от 6 до 8 символов",
        };
        let gap = harness.get_by_label(first_control).rect().top() - text.bottom();
        assert!(
            (0.0..30.0).contains(&gap),
            "{kind:?}: {gap} between text and controls"
        );
    }
}

/// The lines a real request produces are not broken in the middle. The
/// longest of them warns about a host key and carries its fingerprint.
#[test]
fn longest_usual_line_fits_the_width() {
    let line = "      ВНИМАНИЕ: host key SHA256:g2x0o/z6I1ybGitG7EJi8eT7L7L0rWcFjwntzobCsMY нет в known_hosts";
    let short = "Куда: root@db.example.com";
    let view = View {
        title: String::new(),
        kind: Kind::Touch,
        body: format!("Коснись ключа.\n{short}\n{line}"),
        mark: None,
        lang: Lang::Ru,
    };
    let mut harness = sized(view, [WIDTH, 300.0]);
    harness.run();
    let height = |label: &str| harness.get_by_label(label).rect().height();
    assert_eq!(height(line), height(short));
}

/// The fonts that come with the program must cover what the dialogs say:
/// they are all there is on a machine without the system emoji font.
#[test]
fn bundled_fonts_cover_the_dialog_text_and_every_mark() {
    let fonts = egui::FontDefinitions::default();
    let faces: Vec<ttf_parser::Face<'_>> = fonts
        .font_data
        .values()
        .map(|data| ttf_parser::Face::parse((*data.font).as_ref(), data.index).expect("a font"))
        .collect();
    let needed = format!("{TOUCH_BODY}{PIN_BODY}PIN: от 6 до 8 символов●ОтменаOK…")
        .chars()
        .chain(ALPHABET)
        .filter(|c| !c.is_whitespace())
        .collect::<std::collections::BTreeSet<char>>();
    let missing: Vec<char> = needed
        .into_iter()
        .filter(|&c| faces.iter().all(|face| face.glyph_index(c).is_none()))
        .collect();
    assert!(missing.is_empty(), "no glyph for {missing:?}");
}

/// In every language: the warning about a host key that is not known, with
/// a fingerprint of the real length, stays on one line.
#[test]
fn longest_usual_line_fits_the_width_in_every_language() {
    use yubihelper::prompt::{Details, Host, Target, render};
    for lang in Lang::ALL {
        let text = render(&Details {
            key: "YubiKey #12345678 PIV 9a".into(),
            key_fingerprint: "SHA256:g2x0o/z6I1ybGitG7EJi8eT7L7L0rWcFjwntzobCsMY".into(),
            certificate: None,
            chain: Vec::new(),
            target: Target::Login {
                user: "root".into(),
                host: Host::NotKnown {
                    fingerprint: "SHA256:g2x0o/z6I1ybGitG7EJi8eT7L7L0rWcFjwntzobCsMY".into(),
                },
                host_is_signed: true,
            },
            forwarded: false,
            touch_timeout: std::time::Duration::from_secs(14),
            mark: yubihelper::tags::Mark::Unused,
            lang,
        });
        let warning = text
            .body
            .lines()
            .find(|line| line.contains(lang.texts().warning))
            .expect("the warning line")
            .to_owned();
        let first = text.body.lines().next().unwrap().to_owned();
        let view = View {
            title: text.title,
            kind: Kind::Touch,
            body: format!("{first}\nroot@db\n{warning}"),
            mark: None,
            lang,
        };
        let mut harness = sized(view, [WIDTH, 300.0]);
        harness.run();
        let height = |label: &str| harness.get_by_label(label).rect().height();
        assert_eq!(height(&warning), height("root@db"), "{lang:?}: {warning}");
    }
}

/// The same for every language the program speaks.
#[test]
fn bundled_fonts_cover_the_texts_of_every_language() {
    let fonts = egui::FontDefinitions::default();
    let faces: Vec<ttf_parser::Face<'_>> = fonts
        .font_data
        .values()
        .map(|data| ttf_parser::Face::parse((*data.font).as_ref(), data.index).expect("a font"))
        .collect();
    for lang in Lang::ALL {
        let missing: Vec<char> = lang
            .texts()
            .all()
            .concat()
            .chars()
            .filter(|c| !c.is_whitespace())
            .filter(|&c| faces.iter().all(|face| face.glyph_index(c).is_none()))
            .collect();
        assert!(missing.is_empty(), "{lang:?}: no glyph for {missing:?}");
    }
}

#[test]
fn buttons_speak_the_language_of_the_dialog() {
    for (lang, cancel, close, hint) in [
        (Lang::En, "Cancel", "Close", "PIN: 6 to 8 characters"),
        (Lang::Ru, "Отмена", "Закрыть", "PIN: от 6 до 8 символов"),
        (Lang::Fi, "Peruuta", "Sulje", "PIN: 6-8 merkkiä"),
    ] {
        let mut harness = sized(
            View {
                lang,
                ..view(Kind::Pin)
            },
            [WIDTH, 420.0],
        );
        harness.run();
        for label in [cancel, close, hint, "OK"] {
            harness.get_by_label(label);
        }
        harness.get_by_label(cancel).click();
        harness.run();
        assert_eq!(
            harness.state().outcome,
            Some(Outcome::Cancelled),
            "{lang:?}"
        );
    }
}

/// Not a check: draws both dialogs to PNG files for a human to look at.
/// Runs only when `YKH_SNAPSHOT_DIR` names a directory.
#[test]
fn draw_for_inspection() {
    let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") else {
        return;
    };
    let fonts = std::env::var_os("YKH_EMOJI_FONT")
        .map(|font| with_emoji_font(std::fs::read(font).expect("the emoji font")));
    for (name, kind, typed) in [("touch", Kind::Touch, ""), ("pin", Kind::Pin, "1234")] {
        let view = view(kind);
        let size = measure(&view, fonts.as_ref());
        let mut harness = Harness::builder()
            .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
            .wgpu()
            .build_ui_state(
                move |ui, state| {
                    draw(ui, &view, state);
                },
                State::default(),
            );
        if let Some(fonts) = &fonts {
            harness.ctx.set_fonts(fonts.clone());
            harness.run();
        }
        if !typed.is_empty() {
            type_text(&mut harness, typed);
        }
        let image = harness.render().expect("rendering");
        image
            .save(std::path::Path::new(&dir).join(format!("{name}.png")))
            .expect("saving the picture");
    }
}

/// The mark is part of the title bar: to the right of the title, above the
/// text, and no taller than the bar.
#[test]
fn mark_is_in_the_title_bar() {
    for kind in [Kind::Touch, Kind::Pin, Kind::Confirm] {
        let mut harness = dialog(kind);
        harness.run();
        let title = harness.get_by_label("yubihelper").rect();
        let close = harness.get_by_label("Закрыть").rect();
        let mark = harness.get_by_label("🐢 🍌 🔑").rect();
        let heading = match kind {
            Kind::Touch => TOUCH_BODY,
            Kind::Pin => PIN_BODY,
            Kind::Confirm => QUESTION_BODY,
        }
        .lines()
        .next()
        .unwrap();
        let text_top = harness.get_by_label(heading).rect().top();
        assert!(title.right() <= mark.left(), "{kind:?}");
        assert!(mark.right() <= close.left(), "{kind:?}");
        assert!(mark.bottom() <= text_top, "{kind:?}");
        assert!(
            mark.top() >= close.top() && mark.bottom() <= close.bottom(),
            "{kind:?}: mark {mark:?}, close button {close:?}"
        );
    }
}

/// The close button is as far from the top and the bottom of its bar as from
/// the right edge of the window.
#[test]
fn close_button_has_the_same_space_on_three_sides() {
    let mut harness = dialog(Kind::Touch);
    harness.run();
    let close = harness.get_by_label("Закрыть").rect();
    let top = close.top() - HARNESS_MARGIN;
    let right = HARNESS_MARGIN + WIDTH - close.right();
    assert_eq!(top, right);
    let heading = TOUCH_BODY.lines().next().unwrap();
    let text_top = harness.get_by_label(heading).rect().top();
    // Below the button: the same space, the line under the bar and the
    // margin above the text.
    assert!(text_top - close.bottom() >= top);
}

fn lines(body: &str) -> View {
    View {
        title: "YubiKey: коснись ключа".to_string(),
        kind: Kind::Touch,
        body: body.to_string(),
        mark: Some("🐢 🍌 🔑".to_string()),
        lang: Lang::Ru,
    }
}

/// The window is as wide as its longest line: short lines leave no empty
/// room to their right, and none of them is broken.
#[test]
fn window_is_as_wide_as_the_longest_line() {
    let short = "Кто:  ssh db (pid 41202)";
    let long = "Куда: root@db.example.com, host key SHA256:abcdefgh есть в known_hosts";
    let narrow = measure(&lines(&format!("Коснись ключа.\n{short}")), None);
    let wider = measure(&lines(&format!("Коснись ключа.\n{short}\n{long}")), None);
    assert!(narrow.x < wider.x, "{narrow:?}, {wider:?}");
    assert!(wider.x < WIDTH, "{wider:?}");

    let view = lines(&format!("Коснись ключа.\n{short}\n{long}"));
    let mut harness = sized(view, wider.into());
    harness.run();
    let rect = |label: &str| harness.get_by_label(label).rect();
    // One line each: the long one is not broken in a window of this size.
    assert_eq!(rect(long).height(), rect(short).height());
    // And the room to its right is the margin, not more than a few points.
    let spare = HARNESS_MARGIN + wider.x - rect(long).right();
    assert!((16.0..=20.0).contains(&spare), "spare room {spare}");
}

/// A line longer than the widest window does not widen it: it wraps.
#[test]
fn window_is_never_wider_than_the_limit() {
    let short = "Кто:  ssh db (pid 41202)";
    let endless = format!("Кто:  {}", "очень-длинная-команда ".repeat(12));
    let view = lines(&format!("Коснись ключа.\n{short}\n{endless}"));
    let size = measure(&view, None);
    assert_eq!(size.x, WIDTH);
    let mut harness = sized(view, size.into());
    harness.run();
    let height = |label: &str| harness.get_by_label(label).rect().height();
    assert!(height(endless.as_str()) > height(short));
}

/// Even two words get a window wide enough for the title bar and the mark.
#[test]
fn narrowest_window_holds_the_title_bar() {
    let view = lines("Да.");
    let size = measure(&view, None);
    let mut harness = sized(view, size.into());
    harness.run();
    let title = harness.get_by_label("YubiKey: коснись ключа").rect();
    let mark = harness.get_by_label("🐢 🍌 🔑").rect();
    let close = harness.get_by_label("Закрыть").rect();
    assert!(title.right() <= mark.left() && mark.right() <= close.left());
    assert!(close.right() <= HARNESS_MARGIN + size.x);
}

/// The width asked for comes from the text, not from the window at hand.
#[test]
fn width_asked_for_does_not_depend_on_the_window() {
    let asked = |width: f32| {
        let (mut harness, size) = watched(view(Kind::Touch), [width, 400.0]);
        harness.run();
        size.get().x
    };
    assert_eq!(asked(500.0), asked(WIDTH));
}

/// The heading stands as far from the line under it as a paragraph does
/// from the next one.
#[test]
fn heading_is_set_apart_like_a_paragraph() {
    let view = lines("Коснись ключа.\nНа касание около 14 с.\n\nКто:  ssh db (pid 41202)");
    let size = measure(&view, None);
    let mut harness = sized(view, size.into());
    harness.run();
    let rect = |label: &str| harness.get_by_label(label).rect();
    let after_heading = rect("На касание около 14 с.").top() - rect("Коснись ключа.").bottom();
    let between_paragraphs =
        rect("Кто:  ssh db (pid 41202)").top() - rect("На касание около 14 с.").bottom();
    assert_eq!(after_heading, between_paragraphs);
}

const QUESTION_BODY: &str = "Разрешить использовать ключ work laptop?\n\
    ОПАСНО: агент этого ключа не спрашивал yubihelper\n\
    \n\
    Метка: 🐢 🍌 🔑\n\
    Кто:  ssh db (pid 41202)\n\
    Куда: root@db.example.com\n\
    Ключ: work laptop (SHA256:def)";

fn question_view() -> View {
    view(Kind::Confirm)
}

/// A dialog that asks to allow something. Every frame moves its clock on by
/// `step` seconds.
fn question(step: f32) -> Harness<'static, State> {
    let view = question_view();
    Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(step)
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::default(),
        )
}

/// A question that has been on screen for a second: well past the half
/// second in which it takes no yes.
fn question_on_screen() -> Harness<'static, State> {
    let mut harness = question(0.25);
    harness.run_steps(4);
    harness
}

#[test]
fn question_is_answered_with_a_yes_by_its_ok_button() {
    let mut harness = question_on_screen();
    assert_eq!(harness.state().outcome, None);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

#[test]
fn question_is_answered_with_a_yes_by_tab_and_enter() {
    let mut harness = question_on_screen();
    press(&mut harness, Key::Tab);
    assert_eq!(harness.state().outcome, None, "Tab alone answers nothing");
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

/// A lone Enter is the key most likely meant for another window: it must
/// never be a yes.
#[test]
fn enter_alone_refuses_the_question() {
    let mut harness = question_on_screen();
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn second_tab_brings_enter_back_to_cancel() {
    let mut harness = question_on_screen();
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn shift_tab_moves_between_the_buttons_as_tab_does() {
    let mut harness = question_on_screen();
    harness.key_press_modifiers(Modifiers::SHIFT, Key::Tab);
    harness.run();
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

/// The button that Enter presses is the one shown as in focus.
#[test]
fn question_shows_which_button_enter_presses() {
    let mut harness = question_on_screen();
    assert!(harness.get_by_label("Отмена").is_focused());
    assert!(!harness.get_by_label("OK").is_focused());
    press(&mut harness, Key::Tab);
    assert!(harness.get_by_label("OK").is_focused());
    assert!(!harness.get_by_label("Отмена").is_focused());
    press(&mut harness, Key::Tab);
    assert!(harness.get_by_label("Отмена").is_focused());
    assert_eq!(harness.state().outcome, None);
}

/// Tab goes between the two buttons only: the cross of the title bar and
/// the arrows take no part.
#[test]
fn focus_of_a_question_goes_nowhere_but_its_two_buttons() {
    let mut harness = question_on_screen();
    for key in [
        Key::ArrowLeft,
        Key::ArrowRight,
        Key::ArrowUp,
        Key::ArrowDown,
    ] {
        press(&mut harness, key);
        assert!(harness.get_by_label("Отмена").is_focused(), "{key:?}");
    }
    for round in 0..3 {
        press(&mut harness, Key::Tab);
        assert!(harness.get_by_label("OK").is_focused(), "round {round}");
        press(&mut harness, Key::Tab);
        assert!(harness.get_by_label("Отмена").is_focused(), "round {round}");
    }
    assert!(!harness.get_by_label("Закрыть").is_focused());
}

/// Space presses the button in focus in most dialogs. Here it does not:
/// a word typed for another window has spaces in it.
#[test]
fn space_presses_neither_button_of_a_question() {
    let mut harness = question_on_screen();
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None, "on Cancel");
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None, "on OK");
}

/// "OK" cannot be used in the first half second, so it is not shown as
/// the button in focus before that, and neither is "Cancel" after Tab.
#[test]
fn tab_in_the_first_half_second_is_kept_and_shown_when_ok_can_be_used() {
    let mut harness = question(0.01);
    harness.key_press(Key::Tab);
    harness.run_steps(3);
    assert!(!harness.get_by_label("OK").is_focused());
    assert!(!harness.get_by_label("Отмена").is_focused());
    harness.run_steps(60);
    assert!(harness.get_by_label("OK").is_focused());
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

/// Tab and Enter typed for another window, one after the other, in the
/// first half second: neither the yes nor the no is taken.
#[test]
fn tab_and_enter_in_the_first_half_second_answer_nothing() {
    let mut harness = question(0.01);
    harness.key_press(Key::Tab);
    harness.step();
    harness.key_press(Key::Enter);
    harness.run_steps(60);
    assert_eq!(harness.state().outcome, None);

    let mut harness = question(0.01);
    harness.key_press(Key::Enter);
    harness.run_steps(60);
    assert_eq!(harness.state().outcome, None, "no early no either");
}

#[test]
fn question_is_refused_by_cancel_by_escape_and_by_closing() {
    for label in ["Отмена", "Закрыть"] {
        let mut harness = question_on_screen();
        harness.get_by_label(label).click();
        harness.run();
        assert_eq!(harness.state().outcome, Some(Outcome::Cancelled), "{label}");
    }
    let mut harness = question_on_screen();
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn nothing_but_enter_says_yes_on_the_keyboard() {
    let mut harness = question_on_screen();
    type_text(&mut harness, "y");
    type_text(&mut harness, "yes");
    press(&mut harness, Key::Space);
    press(&mut harness, Key::Tab);
    assert_eq!(harness.state().outcome, None);
}

/// The dialog appears in the middle of other work. A key or a click that
/// was meant for the window under it must not allow anything.
#[test]
fn question_takes_no_yes_in_its_first_half_second() {
    // A hundredth of a second per frame.
    let mut harness = question(0.01);
    press(&mut harness, Key::Enter);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, None, "answered at once");

    // Refusing needs no waiting.
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));

    let mut harness = question(0.01);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, None);
    // 0.6 s later.
    harness.run_steps(60);
    assert_eq!(harness.state().outcome, None, "an early key is not kept");
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

#[test]
fn ok_button_works_once_the_half_second_is_over() {
    let mut harness = question(0.01);
    harness.run_steps(60);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

/// Enter held down since before the dialog came up keeps arriving, and
/// the dialog cannot tell that from a new press: such a key allows nothing
/// until it has been let go.
#[test]
fn key_held_down_since_before_the_dialog_is_not_an_answer() {
    let enter = |pressed| Event::Key {
        key: Key::Enter,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    // A hundredth of a second per frame, the key arrives with each one:
    // for the first half second and for another half after it.
    let mut harness = question(0.01);
    for _ in 0..100 {
        harness.event(enter(true));
        harness.step();
    }
    assert_eq!(harness.state().outcome, None);

    harness.event(enter(false));
    harness.step();
    assert_eq!(harness.state().outcome, None, "letting go allows nothing");
    harness.key_press(Key::Tab);
    harness.event(enter(true));
    harness.step();
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

#[test]
fn allowed_outcome_is_printed_as_such() {
    assert_eq!(format!("{:?}", Outcome::Allowed), "Allowed");
}

/// The line that says what is wrong with the request as a whole is as
/// large as the heading, and larger than a line that warns about a fact.
#[test]
fn alert_is_as_large_as_the_heading() {
    let mut harness = question(0.25);
    harness.run();
    let height = |label: &str| harness.get_by_label(label).rect().height();
    let mut lines = QUESTION_BODY.lines();
    let heading = lines.next().unwrap();
    let alert = lines.next().unwrap();
    assert_eq!(height(alert), height(heading));
    assert!(height(alert) > height("Кто:  ssh db (pid 41202)"));
}

/// An alert in any language stands out in a dialog of any language, and a
/// line that only warns is not taken for one.
#[test]
fn alert_is_told_by_its_first_word_in_every_language() {
    for lang in Lang::ALL {
        let texts = lang.texts();
        let alert = format!("{}: что-то не так", texts.alert);
        let warning = format!("      {}: что-то не так", texts.warning);
        let fact = "Кто:  ssh db (pid 41202)";
        let view = View {
            body: format!("Вопрос?\n{alert}\n\n{fact}\n{warning}"),
            ..view(Kind::Touch)
        };
        let mut harness = sized(view, [WIDTH, 420.0]);
        harness.run();
        let height = |label: &str| harness.get_by_label(label).rect().height();
        assert!(height(&alert) > height(fact), "{lang:?}");
        assert_eq!(height(&warning), height(fact), "{lang:?}");
    }
}

/// The window is made wide enough for the alert, which is drawn in a larger
/// font than the lines of facts.
#[test]
fn window_is_wide_enough_for_the_alert() {
    let alert = "ОПАСНО: агент этого ключа не спрашивал yubihelper, ключом может воспользоваться кто угодно";
    let view = View {
        body: format!("Вопрос?\n{alert}\n\nКто:  ssh db (pid 41202)"),
        mark: None,
        ..view(Kind::Touch)
    };
    let narrow = measure(&lines("Вопрос?\nКто:  ssh db (pid 41202)"), None);
    let size = measure(&view, None);
    assert!(narrow.x < size.x && size.x <= WIDTH, "{narrow:?}, {size:?}");
    let mut harness = sized(view, size.into());
    harness.run();
    let height = |label: &str| harness.get_by_label(label).rect().height();
    // On one line: as tall as the heading, which is one line.
    assert_eq!(height(alert), height("Вопрос?"));
}

/// What is said about the alert stands as far under it as the heading
/// stands above it. An empty line after the alert is that distance already
/// and is not doubled.
#[test]
fn alert_is_as_far_from_what_follows_as_from_the_heading() {
    let alert = "ОПАСНО: этот ключ подписывает без касания";
    let advice = "Подпись тогда получит любая ваша программа.";
    let fact = "Кто:  ssh db (pid 41202)";
    let gaps = |body: String| {
        let view = View {
            body,
            mark: None,
            ..view(Kind::Confirm)
        };
        let size = measure(&view, None);
        let mut harness = sized(view, size.into());
        harness.run();
        let rect = |label: &str| harness.get_by_label(label).rect();
        let next = if harness.query_by_label(advice).is_some() {
            advice
        } else {
            fact
        };
        (
            rect(alert).top() - rect("Вопрос?").bottom(),
            rect(next).top() - rect(alert).bottom(),
        )
    };
    let (above, below) = gaps(format!("Вопрос?\n{alert}\n{advice}\n\n{fact}"));
    assert!(above > 0.0);
    assert_eq!(below, above, "a line right under the alert");
    let (above, below) = gaps(format!("Вопрос?\n{alert}\n\n{fact}"));
    assert_eq!(below, above, "an empty line under the alert");
}

/// Not a check: draws the dialog that asks a question to a PNG file for a
/// human to look at. Runs only when `YKH_SNAPSHOT_DIR` names a directory.
#[test]
fn draw_question_for_inspection() {
    let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") else {
        return;
    };
    let fonts = std::env::var_os("YKH_EMOJI_FONT")
        .map(|font| with_emoji_font(std::fs::read(font).expect("the emoji font")));
    let view = question_view();
    let size = measure(&view, fonts.as_ref());
    let mut harness = Harness::builder()
        .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .wgpu()
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::default(),
        );
    if let Some(fonts) = &fonts {
        harness.ctx.set_fonts(fonts.clone());
    }
    // Past the time in which the button cannot be used yet.
    harness.run_steps(4);
    let image = harness.render().expect("rendering");
    image
        .save(std::path::Path::new(&dir).join("confirm.png"))
        .expect("saving the picture");
}

/// What the agent of another key asks for through `yubihelper-askpass`.
const SECRET_BODY: &str = "Enter passphrase for key work laptop:";

/// A dialog that takes a secret that is not the PIN of a YubiKey.
fn secret_dialog() -> Harness<'static, State> {
    let view = View {
        title: "SSH-агент: вопрос".to_string(),
        kind: Kind::Pin,
        body: SECRET_BODY.to_string(),
        mark: None,
        lang: Lang::Ru,
    };
    Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::secret(),
        )
}

/// A passphrase is as long as its owner made it.
#[test]
fn secret_that_is_no_pin_may_be_short_or_long() {
    let mut harness = secret_dialog();
    type_text(&mut harness, "a");
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("a"));

    let passphrase = "correct horse battery staple, и ещё немного";
    let mut harness = secret_dialog();
    type_text(&mut harness, passphrase);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, pin(passphrase));
}

#[test]
fn empty_secret_cannot_be_sent() {
    let mut harness = secret_dialog();
    press(&mut harness, Key::Enter);
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, None);
}

#[test]
fn secret_stops_at_its_greatest_length() {
    let mut harness = secret_dialog();
    type_text(&mut harness, &"x".repeat(yubihelper::ui::SECRET_MAX + 10));
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        pin(&"x".repeat(yubihelper::ui::SECRET_MAX))
    );
}

/// What the dialog says of the length of a PIN is true of a YubiKey only.
#[test]
fn secret_dialog_says_nothing_of_the_length_of_a_pin() {
    let harness = dialog(Kind::Pin);
    assert!(harness.query_by_label("PIN: от 6 до 8 символов").is_some());

    let harness = secret_dialog();
    assert!(harness.query_by_label_contains("от 6 до 8").is_none());
}

#[test]
fn typed_secret_is_not_shown() {
    let mut harness = secret_dialog();
    type_text(&mut harness, "hunter2");
    assert!(harness.query_by_label_contains("hunter2").is_none());
    assert!(harness.query_by_label("●●●●●●●").is_some());
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

fn names(device: &str, key: &str) -> Names {
    Names {
        device: device.to_string(),
        key: key.to_string(),
    }
}

/// The PIN dialog of a key that can be given aliases. `open`: the fields
/// are shown from the start.
fn pin_dialog_with_names(names: Names, open: bool) -> Harness<'static, State> {
    let view = view(Kind::Pin);
    Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 520.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::with_names(names, open),
        )
}

const ALIAS_LINK: &str = "Задать алиас →";
/// The link while the fields are open.
const ALIAS_LINK_BACK: &str = "Задать алиас ←";
const DEVICE_FIELD: &str = "Алиас устройства";
const KEY_FIELD: &str = "Алиас слота";

fn field<'a>(harness: &'a Harness<'_, State>, label: &'a str) -> egui_kittest::Node<'a> {
    harness.get_by_role_and_label(egui::accesskit::Role::TextInput, label)
}

fn has_field(harness: &Harness<'_, State>, label: &str) -> bool {
    harness
        .query_by_role_and_label(egui::accesskit::Role::TextInput, label)
        .is_some()
}

fn open_the_aliases(harness: &mut Harness<'_, State>) {
    harness.get_by_label(ALIAS_LINK).click();
    harness.run();
}

#[test]
fn only_a_pin_dialog_that_was_told_of_aliases_offers_them() {
    let harness = dialog(Kind::Pin);
    assert!(harness.query_by_label(ALIAS_LINK).is_none());
    let harness = secret_dialog();
    assert!(harness.query_by_label(ALIAS_LINK).is_none());

    let harness = pin_dialog_with_names(Names::default(), false);
    assert!(harness.query_by_label(ALIAS_LINK).is_some());
}

#[test]
fn fields_for_the_aliases_are_hidden_until_the_link_is_clicked() {
    let mut harness = pin_dialog_with_names(Names::default(), false);
    assert!(!has_field(&harness, DEVICE_FIELD));
    assert!(!has_field(&harness, KEY_FIELD));
    open_the_aliases(&mut harness);
    assert!(has_field(&harness, DEVICE_FIELD));
    assert!(has_field(&harness, KEY_FIELD));
    // The link closes them as it opened them, and its arrow says so.
    assert!(harness.query_by_label(ALIAS_LINK).is_none());
    harness.get_by_label(ALIAS_LINK_BACK).click();
    harness.run();
    assert!(!has_field(&harness, DEVICE_FIELD));
    assert!(harness.query_by_label(ALIAS_LINK_BACK).is_none());
    assert!(harness.query_by_label(ALIAS_LINK).is_some());
}

#[test]
fn pin_alone_is_the_answer_when_the_aliases_were_not_opened() {
    let mut harness = pin_dialog_with_names(names("work", "prod"), false);
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, pin("123456"));
}

#[test]
fn typed_aliases_come_with_the_pin() {
    let mut harness = pin_dialog_with_names(Names::default(), false);
    type_text(&mut harness, "123456");
    open_the_aliases(&mut harness);
    // Typing goes to the first of the fields that were opened.
    assert!(field(&harness, DEVICE_FIELD).is_focused());
    type_text(&mut harness, "work");
    press(&mut harness, Key::Tab);
    assert!(field(&harness, KEY_FIELD).is_focused());
    type_text(&mut harness, "prod");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names("work", "prod"),
        ))
    );
}

/// What is typed for an alias is not typed into the PIN, and the other way
/// round.
#[test]
fn alias_and_pin_do_not_get_into_each_other() {
    let mut harness = pin_dialog_with_names(Names::default(), false);
    open_the_aliases(&mut harness);
    type_text(&mut harness, "987650");
    press(&mut harness, Key::Backspace);
    // Nothing was typed as the PIN, so there is nothing to send.
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, None);
    assert!(harness.query_by_label_contains("●").is_none());

    // A click on the text takes the typing away from the alias.
    harness.get_by_label_contains("PIN:").click();
    harness.run();
    assert!(!field(&harness, DEVICE_FIELD).is_focused());
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names("98765", ""),
        ))
    );
}

#[test]
fn aliases_the_key_has_are_there_to_be_changed() {
    let mut harness = pin_dialog_with_names(names("work", "prod"), false);
    open_the_aliases(&mut harness);
    assert_eq!(
        field(&harness, DEVICE_FIELD).value().as_deref(),
        Some("work")
    );
    assert_eq!(field(&harness, KEY_FIELD).value().as_deref(), Some("prod"));
    // The caret is at the end of what is there.
    type_text(&mut harness, "2");
    harness.get_by_label_contains("PIN:").click();
    harness.run();
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names("work2", "prod"),
        ))
    );
}

/// After a PIN that the key refused the dialog comes again with the
/// aliases the user had typed: the fields are open, and typing goes to the
/// PIN, which is what has to be typed anew.
#[test]
fn dialog_that_comes_again_shows_the_aliases_and_takes_the_pin() {
    let mut harness = pin_dialog_with_names(names("work", "prod"), true);
    harness.run();
    assert_eq!(
        field(&harness, DEVICE_FIELD).value().as_deref(),
        Some("work")
    );
    assert!(!field(&harness, DEVICE_FIELD).is_focused());
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names("work", "prod"),
        ))
    );
}

#[test]
fn alias_is_cut_at_its_greatest_length_and_has_no_spaces_around() {
    let mut harness = pin_dialog_with_names(Names::default(), false);
    open_the_aliases(&mut harness);
    type_text(&mut harness, &"я".repeat(40));
    press(&mut harness, Key::Tab);
    type_text(&mut harness, "  prod  ");
    harness.get_by_label_contains("PIN:").click();
    harness.run();
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names(&"я".repeat(24), "prod"),
        ))
    );
}

#[test]
fn emptied_alias_is_sent_as_empty() {
    let mut harness = pin_dialog_with_names(names("w", ""), false);
    open_the_aliases(&mut harness);
    press(&mut harness, Key::Backspace);
    harness.get_by_label_contains("PIN:").click();
    harness.run();
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names("", ""),
        ))
    );
}

#[test]
fn outcome_with_aliases_does_not_show_the_pin_when_printed() {
    let outcome = Outcome::PinAndNames(Zeroizing::new("123456".to_string()), names("a", "b"));
    assert!(!format!("{outcome:?}").contains("123456"));
}

#[test]
fn touch_dialog_and_question_offer_no_aliases() {
    for kind in [Kind::Touch, Kind::Confirm] {
        let view = view(kind);
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
            .build_ui_state(
                move |ui, state| {
                    draw(ui, &view, state);
                },
                State::with_names(Names::default(), true),
            );
        harness.run();
        assert!(harness.query_by_label(ALIAS_LINK).is_none());
        assert!(!has_field(&harness, DEVICE_FIELD));
    }
}

/// The PIN dialog of a key whose device is YubiKey #40777423 and whose slot
/// is 9a, with the fields of the aliases open and typing going to the PIN.
fn pin_dialog_with_defaults(aliases: Names) -> Harness<'static, State> {
    let view = view(Kind::Pin);
    let mut harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 520.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::with_names(aliases, true).with_defaults(names("YubiKey #40777423", "PIV 9a")),
        );
    harness.run();
    harness
}

/// What a field shows, dimmed, in place of what is typed into it.
fn shown_instead(harness: &Harness<'_, State>, label: &str) -> String {
    use egui_kittest::kittest::NodeT;
    field(harness, label)
        .accesskit_node()
        .placeholder()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn field_without_an_alias_shows_how_the_key_is_named_now() {
    let harness = pin_dialog_with_defaults(names("", ""));
    assert_eq!(shown_instead(&harness, DEVICE_FIELD), "YubiKey #40777423");
    assert_eq!(shown_instead(&harness, KEY_FIELD), "PIV 9a");
    // It is shown, not typed: the field itself is empty.
    assert_eq!(
        field(&harness, DEVICE_FIELD).value().unwrap_or_default(),
        ""
    );
    assert_eq!(field(&harness, KEY_FIELD).value().unwrap_or_default(), "");
}

/// As with the PIN: the name goes away with the first character typed,
/// not when the field is gone to.
#[test]
fn name_in_an_empty_field_stays_until_something_is_typed() {
    let mut harness = pin_dialog_with_defaults(names("", ""));
    field(&harness, DEVICE_FIELD).click();
    harness.run();
    assert!(field(&harness, DEVICE_FIELD).is_focused());
    assert_eq!(shown_instead(&harness, DEVICE_FIELD), "YubiKey #40777423");
    type_text(&mut harness, "w");
    assert_eq!(field(&harness, DEVICE_FIELD).value().as_deref(), Some("w"));
    assert_eq!(shown_instead(&harness, DEVICE_FIELD), "");
    // The other field is as it was.
    assert_eq!(shown_instead(&harness, KEY_FIELD), "PIV 9a");
    // Emptied again, the field shows the name again.
    press(&mut harness, Key::Backspace);
    assert_eq!(shown_instead(&harness, DEVICE_FIELD), "YubiKey #40777423");
}

#[test]
fn going_to_a_field_with_an_alias_keeps_the_alias() {
    let mut harness = pin_dialog_with_defaults(names("work", ""));
    field(&harness, DEVICE_FIELD).click();
    harness.run();
    assert_eq!(
        field(&harness, DEVICE_FIELD).value().as_deref(),
        Some("work")
    );
}

/// The name shown in an empty field is not an alias: the answer has none.
#[test]
fn name_shown_in_an_empty_field_is_not_sent_as_an_alias() {
    let mut harness = pin_dialog_with_defaults(names("", ""));
    type_text(&mut harness, "123456");
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::PinAndNames(
            Zeroizing::new("123456".to_string()),
            names("", ""),
        ))
    );
}

#[test]
fn fields_of_the_aliases_are_side_by_side() {
    let harness = pin_dialog_with_defaults(names("work", "prod"));
    let device = field(&harness, DEVICE_FIELD).rect();
    let key = field(&harness, KEY_FIELD).rect();
    assert_eq!(device.top(), key.top());
    assert_eq!(device.bottom(), key.bottom());
    assert!(device.right() < key.left());
}

/// A dialog of `kind` that was told the key waits 14 seconds in all and
/// `left` seconds more. Every frame moves its clock on by `step` seconds.
fn counting(kind: Kind, left: f32, step: f32) -> (Harness<'static, State>, Rc<Cell<egui::Vec2>>) {
    let view = view(kind);
    let asked = Rc::new(Cell::new(egui::Vec2::ZERO));
    let seen = asked.clone();
    let harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(step)
        .build_ui_state(
            move |ui, state| seen.set(draw(ui, &view, state)),
            State::counting(Duration::from_secs(14), Duration::from_secs_f32(left)),
        );
    (harness, asked)
}

const FIXED_TIME: &str = "На касание около 14 с.";
const AFTER_CANCEL: &str = "После «Отмены» ключ занят, пока это время не выйдет.";

fn shows(harness: &Harness<'_, State>, text: &str) -> bool {
    harness.query_by_label_contains(text).is_some()
}

/// The whole seconds the dialog says are left, if it says any.
fn seconds_left(harness: &Harness<'_, State>) -> Option<u32> {
    (0..=14).find(|secs| shows(harness, &format!("На касание осталось {secs} с.")))
}

/// With a clock that stands still the dialog says what it was told.
#[test]
fn touch_dialog_says_the_time_left_in_the_line_about_the_time() {
    let (harness, _) = counting(Kind::Touch, 14.0, 0.0);
    assert!(shows(
        &harness,
        &format!("На касание осталось 14 с. {AFTER_CANCEL}")
    ));
    assert!(!shows(&harness, FIXED_TIME));
}

#[test]
fn touch_dialog_counts_the_seconds_down() {
    // The harness draws a few frames of its own when it is built.
    let (mut harness, _) = counting(Kind::Touch, 14.0, 1.0);
    let at_first = seconds_left(&harness).expect("a number of seconds");
    assert!((10..=14).contains(&at_first), "{at_first}");
    harness.step();
    assert_eq!(seconds_left(&harness), Some(at_first - 1));
    harness.step();
    harness.step();
    assert_eq!(seconds_left(&harness), Some(at_first - 3));
}

/// A second that has begun is still there: the number goes down once in
/// two frames of half a second, and the dialog never says zero while the
/// key waits.
#[test]
fn part_of_a_second_is_shown_as_a_whole_one() {
    let (mut harness, _) = counting(Kind::Touch, 14.0, 0.5);
    let mut seen = vec![seconds_left(&harness).expect("a number of seconds")];
    for _ in 0..4 {
        harness.step();
        seen.push(seconds_left(&harness).expect("a number of seconds"));
    }
    assert_eq!(seen[0] - seen[4], 2, "{seen:?}");
    assert!(
        seen.windows(2).all(|pair| pair[0] - pair[1] <= 1),
        "{seen:?}"
    );

    let (harness, _) = counting(Kind::Touch, 0.2, 0.0);
    assert_eq!(seconds_left(&harness), Some(1));
}

/// The dialog of a key that tells of no touch policy comes up some time
/// after the key began to wait.
#[test]
fn dialog_that_starts_late_counts_from_what_is_left() {
    let (harness, _) = counting(Kind::Touch, 9.0, 0.0);
    assert_eq!(seconds_left(&harness), Some(9));
}

#[test]
fn dialog_says_when_the_time_to_touch_is_up() {
    let (mut harness, _) = counting(Kind::Touch, 2.0, 0.25);
    assert!(seconds_left(&harness).is_some());
    assert!(!shows(&harness, "Время на касание вышло."));
    for _ in 0..8 {
        harness.step();
    }
    assert!(shows(&harness, "Время на касание вышло."));
    assert_eq!(seconds_left(&harness), None);
    // And stays so.
    harness.step();
    assert!(shows(&harness, "Время на касание вышло."));
}

#[test]
fn dialog_that_was_told_no_time_shows_its_text_as_it_came() {
    let mut harness = dialog(Kind::Touch);
    harness.run();
    assert!(shows(&harness, &format!("{FIXED_TIME} {AFTER_CANCEL}")));
    assert!(!shows(&harness, "осталось"));
}

/// Only the line that says this very time is taken for the line to count
/// in: a text that says another keeps every line.
#[test]
fn text_without_the_line_about_the_time_is_shown_as_it_came() {
    let view = View {
        body: TOUCH_BODY.replace("около 14 с", "около 20 с"),
        ..view(Kind::Touch)
    };
    let mut harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::counting(Duration::from_secs(14), Duration::from_secs(14)),
        );
    harness.step();
    assert!(shows(&harness, "На касание около 20 с."));
    assert!(!shows(&harness, "осталось"));
}

#[test]
fn only_the_touch_dialog_counts_down() {
    for kind in [Kind::Pin, Kind::Confirm] {
        let (mut harness, _) = counting(kind, 14.0, 1.0);
        harness.step();
        harness.step();
        assert!(!shows(&harness, "осталось 1"), "{kind:?}");
        assert!(!shows(&harness, "Время на касание вышло."), "{kind:?}");
    }
}

/// The bar of the countdown is painted over the title bar and takes no
/// room, and the window is as wide as the line gets: the dialog asks for
/// one size all the way down.
#[test]
fn countdown_keeps_the_window_at_one_size() {
    let (mut plain, plain_size) = watched(view(Kind::Touch), [WIDTH, 420.0]);
    plain.run();
    let (mut harness, size) = counting(Kind::Touch, 14.0, 1.0);
    let at_first = size.get();
    assert_eq!(at_first.y, plain_size.get().y);
    assert!(at_first.x >= plain_size.get().x);
    // From two digits to one, and to the line that says the time is up.
    for _ in 0..16 {
        harness.step();
        assert_eq!(size.get(), at_first);
    }
    assert!(shows(&harness, "Время на касание вышло."));
}

/// The longest line of this text is the one that is counted down, and what
/// is shown in its place is longer: the window is wide enough for that.
#[test]
fn window_is_wide_enough_for_the_line_that_counts_down() {
    let view = View {
        body: "Коснись ключа.\nНа касание около 14 с. После «Отмены» ключ занят, пока это время не выйдет.".to_string(),
        mark: None,
        ..view(Kind::Touch)
    };
    let plain = measure(&view, None);
    let asked = Rc::new(Cell::new(egui::Vec2::ZERO));
    let seen = asked.clone();
    let _harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(0.0)
        .build_ui_state(
            move |ui, state| seen.set(draw(ui, &view, state)),
            State::counting(Duration::from_secs(14), Duration::from_secs(14)),
        );
    assert!(asked.get().x > plain.x, "{:?} {plain:?}", asked.get());
}

/// With `YKH_SNAPSHOT_DIR` set, draws the touch dialog in the middle of
/// its countdown.
#[test]
fn draw_countdown_for_inspection() {
    let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") else {
        return;
    };
    let view = view(Kind::Touch);
    // Wider than the text as it came: the line that counts is longer.
    let size = measure(&view, None) + egui::Vec2::new(30.0, 0.0);
    let mut harness = Harness::builder()
        .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(0.0)
        .wgpu()
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::counting(Duration::from_secs(14), Duration::from_secs(9)),
        );
    harness.run_steps(4);
    let image = harness.render().expect("rendering");
    image
        .save(std::path::Path::new(&dir).join("touch-countdown.png"))
        .expect("saving the picture");
}

/// With `YKH_SNAPSHOT_DIR` set, draws the PIN dialog with the aliases open.
#[test]
fn draw_aliases_for_inspection() {
    let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") else {
        return;
    };
    let view = view(Kind::Pin);
    let size = measure(&view, None) + egui::Vec2::new(0.0, 80.0);
    for (name, open, aliases) in [
        ("pin-aliases-closed.png", false, names("work", "prod")),
        ("pin-aliases-open.png", true, names("work", "prod")),
        ("pin-aliases-unset.png", true, names("", "")),
        ("pin-aliases-half.png", true, names("work", "")),
    ] {
        let view = view.clone();
        let mut harness = Harness::builder()
            .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
            .wgpu()
            .build_ui_state(
                move |ui, state| {
                    draw(ui, &view, state);
                },
                State::with_names(aliases.clone(), open)
                    .with_defaults(names("YubiKey #40777423", "PIV 9a")),
            );
        harness.run_steps(4);
        let image = harness.render().expect("rendering");
        image
            .save(std::path::Path::new(&dir).join(name))
            .expect("saving the picture");
    }
}

const ACCEPT_BOX: &str = "Принимаю риск, не спрашивать 90 дн.";

/// The question about a key that signs without a touch: it has the box
/// "do not ask me again". On screen for a second, as `question_on_screen`.
fn question_with_the_box() -> Harness<'static, State> {
    let view = question_view();
    let mut harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(0.25)
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::with_acceptance(90),
        );
    harness.run_steps(4);
    harness
}

#[test]
fn box_is_in_the_question_that_asks_for_it_and_in_no_other_dialog() {
    let harness = question_with_the_box();
    assert!(harness.query_by_label(ACCEPT_BOX).is_some());

    assert!(question_on_screen().query_by_label(ACCEPT_BOX).is_none());
    for kind in [Kind::Touch, Kind::Pin] {
        let mut harness = dialog(kind);
        harness.run();
        assert!(harness.query_by_label(ACCEPT_BOX).is_none(), "{kind:?}");
    }
}

/// The box says for how long the answer holds.
#[test]
fn box_says_for_how_many_days_it_holds() {
    let view = question_view();
    let mut harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::with_acceptance(7),
        );
    harness.run();
    assert!(
        harness
            .query_by_label("Принимаю риск, не спрашивать 7 дн.")
            .is_some()
    );
    assert!(harness.query_by_label(ACCEPT_BOX).is_none());
}

/// A box the state asks for is of a question alone: a touch or PIN dialog
/// given that state by mistake does not grow one.
#[test]
fn only_a_question_shows_the_box() {
    for kind in [Kind::Touch, Kind::Pin] {
        let view = view(kind);
        let mut harness = Harness::builder()
            .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
            .build_ui_state(
                move |ui, state| {
                    draw(ui, &view, state);
                },
                State::with_acceptance(90),
            );
        harness.run();
        assert!(harness.query_by_label(ACCEPT_BOX).is_none(), "{kind:?}");
    }
}

#[test]
fn yes_without_the_box_is_a_yes_for_this_once() {
    let mut harness = question_with_the_box();
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

#[test]
fn yes_with_the_box_ticked_is_a_yes_for_good() {
    let mut harness = question_with_the_box();
    harness.get_by_label(ACCEPT_BOX).click();
    harness.run();
    assert_eq!(harness.state().outcome, None, "the box answers nothing");
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::AllowedForGood));
}

#[test]
fn box_that_is_ticked_and_cleared_again_counts_for_nothing() {
    let mut harness = question_with_the_box();
    harness.get_by_label(ACCEPT_BOX).click();
    harness.run();
    harness.get_by_label(ACCEPT_BOX).click();
    harness.run();
    harness.get_by_label("OK").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));
}

#[test]
fn no_with_the_box_ticked_is_still_a_no() {
    let mut harness = question_with_the_box();
    harness.get_by_label(ACCEPT_BOX).click();
    harness.run();
    harness.get_by_label("Отмена").click();
    harness.run();
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));

    let mut harness = question_with_the_box();
    harness.get_by_label(ACCEPT_BOX).click();
    harness.run();
    press(&mut harness, Key::Escape);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

/// As in every question: a lone Enter, most likely meant for another
/// window, refuses.
#[test]
fn enter_alone_refuses_the_question_with_the_box() {
    let mut harness = question_with_the_box();
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

/// Tab goes from "Cancel" to the box, then to "OK", then back.
#[test]
fn tab_goes_over_the_box_on_its_way_to_ok() {
    // One Tab: the box. Enter there answers nothing.
    let mut harness = question_with_the_box();
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, None);

    // Two: "OK".
    let mut harness = question_with_the_box();
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Allowed));

    // Three: "Cancel" again.
    let mut harness = question_with_the_box();
    for _ in 0..3 {
        press(&mut harness, Key::Tab);
    }
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::Cancelled));
}

#[test]
fn box_is_ticked_from_the_keyboard_with_the_space_bar() {
    let mut harness = question_with_the_box();
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None, "the box answers nothing");
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Enter);
    assert_eq!(harness.state().outcome, Some(Outcome::AllowedForGood));
}

/// The space bar is for the box alone: on a button it neither answers nor
/// ticks anything.
#[test]
fn space_bar_away_from_the_box_does_nothing() {
    let mut harness = question_with_the_box();
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None);
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Tab);
    press(&mut harness, Key::Space);
    assert_eq!(harness.state().outcome, None);
    press(&mut harness, Key::Enter);
    assert_eq!(
        harness.state().outcome,
        Some(Outcome::Allowed),
        "the box was not ticked"
    );
}

/// The box is no way around the half second in which a question takes no
/// yes.
#[test]
fn box_does_not_let_a_yes_through_in_the_first_half_second() {
    let view = question_view();
    let mut harness = Harness::builder()
        .with_size(egui::Vec2::new(WIDTH, 420.0) + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(0.01)
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::with_acceptance(90),
        );
    harness.key_press(Key::Tab);
    harness.step();
    harness.key_press(Key::Space);
    harness.step();
    harness.key_press(Key::Tab);
    harness.step();
    harness.key_press(Key::Enter);
    harness.run_steps(20);
    assert_eq!(harness.state().outcome, None);
}

/// The box and the two buttons share a row: in a window of the size the
/// dialog asks for they do not run into each other.
#[test]
fn box_and_buttons_fit_the_row_of_a_short_question() {
    let view = View {
        kind: Kind::Confirm,
        ..lines("Разрешить ключ?\n\nКлюч: a")
    };
    // The size the dialog asks for, as the window is given it: what
    // `draw` returns once the layout has settled.
    let wanted = Rc::new(Cell::new(egui::Vec2::ZERO));
    let build = |size: egui::Vec2| {
        let view = view.clone();
        let wanted = wanted.clone();
        let mut harness = Harness::builder()
            .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
            .build_ui_state(
                move |ui, state| wanted.set(draw(ui, &view, state)),
                State::with_acceptance(90),
            );
        harness.run();
        harness
    };
    build(egui::Vec2::new(WIDTH, 420.0));
    let harness = build(wanted.get());

    let the_box = harness.get_by_label(ACCEPT_BOX).rect();
    let cancel = harness.get_by_label("Отмена").rect();
    let ok = harness.get_by_label("OK").rect();
    assert!(
        the_box.right() < cancel.left() && cancel.right() < ok.left(),
        "box {the_box:?}, cancel {cancel:?}, ok {ok:?}"
    );
    // The label of the box is on one line, as tall as the buttons at most.
    assert!(
        the_box.height() <= cancel.height(),
        "box {the_box:?}, cancel {cancel:?}"
    );
}

/// Not a check: draws the question with the box to a PNG file for a human
/// to look at. Runs only when `YKH_SNAPSHOT_DIR` names a directory.
#[test]
fn draw_question_with_the_box_for_inspection() {
    let Some(dir) = std::env::var_os("YKH_SNAPSHOT_DIR") else {
        return;
    };
    let view = View {
        body: "Разрешить использовать ключ YubiKey #12345678 PIV 9c?\n\
               ОПАСНО: этот ключ подписывает без касания\n\
               Подпись тогда получит любая ваша программа, и ключ не мигнёт. Ей мешает только \
               этот вопрос. Надёжнее ключ, созданный с политикой касания «always».\n\
               \n\
               Кто:  ssh db (pid 41202)\n\
               Куда: root@db.example.com\n\
               Ключ: YubiKey #12345678 PIV 9c (SHA256:def)"
            .to_string(),
        ..question_view()
    };
    let size = measure(&view, None);
    let mut harness = Harness::builder()
        .with_size(size + egui::Vec2::splat(2.0 * HARNESS_MARGIN))
        .with_step_dt(0.25)
        .wgpu()
        .build_ui_state(
            move |ui, state| {
                draw(ui, &view, state);
            },
            State::with_acceptance(90),
        );
    harness.run_steps(4);
    harness.get_by_label(ACCEPT_BOX).click();
    harness.run();
    let image = harness.render().expect("rendering");
    image
        .save(std::path::Path::new(&dir).join("question-with-the-box.png"))
        .expect("saving the picture");
}
