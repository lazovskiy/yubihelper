//! The built-in dialogs, driven without a window.

use eframe::egui::{self, Event, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use std::cell::Cell;
use std::rc::Rc;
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
    for kind in [Kind::Touch, Kind::Pin] {
        let mut harness = dialog(kind);
        harness.run();
        let title = harness.get_by_label("yubihelper").rect();
        let close = harness.get_by_label("Закрыть").rect();
        // The first line of the text; the mark used to be above it.
        let heading = match kind {
            Kind::Touch => TOUCH_BODY,
            Kind::Pin => PIN_BODY,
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
            Kind::Pin => 3,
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
            Kind::Touch => "Отмена",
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
    for kind in [Kind::Touch, Kind::Pin] {
        let mut harness = dialog(kind);
        harness.run();
        let title = harness.get_by_label("yubihelper").rect();
        let close = harness.get_by_label("Закрыть").rect();
        let mark = harness.get_by_label("🐢 🍌 🔑").rect();
        let heading = match kind {
            Kind::Touch => TOUCH_BODY,
            Kind::Pin => PIN_BODY,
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
