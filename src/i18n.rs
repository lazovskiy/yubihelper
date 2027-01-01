//! What the program says to the user, in the languages it speaks.
//!
//! The language is taken from the environment the way gettext does it:
//! `LC_ALL`, `LC_MESSAGES`, `LANG`, with `LANGUAGE` as a list of preferences
//! on top. For the agent that is the environment of the terminal it was
//! started from. Anything else than the languages here is English.

use std::ffi::OsString;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    Ru,
    Fi,
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Ru, Lang::Fi];

    /// `en`, `ru`, `fi`: how the language is named in `YKH_LANG`.
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
            Self::Fi => "fi",
        }
    }

    /// The language of a locale name such as `ru_RU.UTF-8`, `fi` or
    /// `fi_FI@euro`, if it is one of ours.
    pub fn from_locale(locale: &str) -> Option<Self> {
        let language = locale
            .split(['_', '.', '@', '-'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        Self::ALL.into_iter().find(|lang| lang.code() == language)
    }

    /// The language the process environment asks for.
    pub fn from_env() -> Self {
        Self::detect(|name| std::env::var_os(name))
    }

    /// The same for any source of variables.
    pub fn detect(var: impl Fn(&str) -> Option<OsString>) -> Self {
        let get = |name: &str| {
            var(name)
                .and_then(|value| value.into_string().ok())
                .filter(|value| !value.is_empty())
        };
        let Some(locale) = ["LC_ALL", "LC_MESSAGES", "LANG"].into_iter().find_map(get) else {
            return Self::En;
        };
        // In the C locale programs speak English whatever LANGUAGE says.
        if matches!(locale.split('.').next(), Some("C" | "POSIX")) {
            return Self::En;
        }
        if let Some(preferences) = get("LANGUAGE") {
            // The first one somebody can speak; "C" in the list is English.
            for preference in preferences.split(':') {
                if preference == "C" {
                    return Self::En;
                }
                if let Some(lang) = Self::from_locale(preference) {
                    return lang;
                }
            }
        }
        Self::from_locale(&locale).unwrap_or_default()
    }

    pub fn texts(self) -> &'static Texts {
        match self {
            Self::En => &EN,
            Self::Ru => &RU,
            Self::Fi => &FI,
        }
    }
}

/// Puts values into a text: `{name}` becomes the value given for `name`.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut text = template.to_owned();
    for (name, value) in values {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

/// Every text in one language. The four labels (`who`, `where_to`, `what`,
/// `key`) are of one width, so that what follows them stands in a column.
pub struct Texts {
    pub title_touch: &'static str,
    pub title_pin: &'static str,
    pub title_confirm: &'static str,
    pub touch_heading: &'static str,
    /// `{key}`.
    pub confirm_heading: &'static str,
    /// `{secs}`.
    pub touch_timeout: &'static str,
    /// What the built-in dialog shows in place of `touch_timeout` while it
    /// counts the time down. `{secs}`.
    pub touch_left: &'static str,
    /// The same when the time is up.
    pub touch_over: &'static str,
    /// Starts a line that must stand out.
    pub warning: &'static str,
    /// Starts a line about the request as a whole that must not be read
    /// past: the dialog draws it large and red.
    pub alert: &'static str,
    /// Title of what an agent asks through `yubihelper-askpass` and that
    /// is not about the use of a key.
    pub title_askpass: &'static str,
    /// Follows `alert`: the agent that has the key signed without asking.
    pub alert_not_asked: &'static str,
    /// What to do about `alert_not_asked`.
    pub advice_askpass: &'static str,
    /// Follows `alert`: the request did not come through this agent.
    pub alert_direct: &'static str,
    /// Follows `alert`: the key never waits for a touch.
    pub alert_no_touch: &'static str,
    /// Follows `alert`: the key remembers a touch for a while.
    pub alert_cached_touch: &'static str,
    /// What to do about the two above.
    pub advice_touch: &'static str,
    /// The box of that question: `{days}` is for how long the answer holds.
    pub accept_risk: &'static str,
    pub mark: &'static str,
    pub mark_missing: &'static str,
    pub who: &'static str,
    pub who_unknown: &'static str,
    pub where_to: &'static str,
    pub host_hashed: &'static str,
    pub host_any: &'static str,
    pub host_unknown: &'static str,
    pub host_unbound: &'static str,
    pub host_mismatch: &'static str,
    /// `{fp}`.
    pub host_key_known: &'static str,
    /// `{fp}`.
    pub host_key_unknown: &'static str,
    /// `{ca}`.
    pub cert_trusted: &'static str,
    /// `{ca}`.
    pub cert_bad: &'static str,
    /// `{fp}`.
    pub key_revoked: &'static str,
    pub session_mismatch: &'static str,
    pub host_unsigned: &'static str,
    /// Before the hosts behind a jump host.
    pub onward: &'static str,
    /// `{repo}`.
    pub git_fetch: &'static str,
    /// `{repo}`.
    pub git_push: &'static str,
    /// `{repo}`.
    pub git_archive: &'static str,
    pub what: &'static str,
    /// `{ns}`.
    pub what_signature: &'static str,
    /// `{len}`.
    pub what_other: &'static str,
    pub forwarded: &'static str,
    pub key: &'static str,
    /// `{id}`.
    pub certificate: &'static str,
    /// `{principals}`.
    pub certificate_for: &'static str,
    pub certificate_no_principals: &'static str,
    /// `{left}`.
    pub certificate_left: &'static str,
    /// `{left}`.
    pub certificate_expiring: &'static str,
    /// `{ago}`.
    pub certificate_expired: &'static str,
    /// `{left}`.
    pub certificate_not_yet: &'static str,
    /// `{file}`.
    pub certificate_file: &'static str,
    pub title_refused: &'static str,
    pub refused_heading: &'static str,
    pub title_busy: &'static str,
    /// `{key}`.
    pub busy_heading: &'static str,
    /// `{secs}`.
    pub busy_wait: &'static str,
    /// `{key}`.
    pub pin_blocked_heading: &'static str,
    pub pin_blocked_advice: &'static str,
    pub title_stale: &'static str,
    pub stale_heading: &'static str,
    /// The units a span of time is written in, the largest first.
    pub unit_day: &'static str,
    pub unit_hour: &'static str,
    pub unit_minute: &'static str,
    pub unit_second: &'static str,
    /// `{key}`.
    pub pin_request: &'static str,
    /// `{tries}`.
    pub pin_wrong: &'static str,
    pub pin_empty: &'static str,
    pub pin_hint: &'static str,
    /// Opens the fields for the aliases in the PIN dialog; an arrow is
    /// drawn after it.
    pub alias_link: &'static str,
    pub alias_device: &'static str,
    pub alias_key: &'static str,
    pub cancel: &'static str,
    pub close: &'static str,
    pub submit: &'static str,
}

impl Texts {
    /// All of them, for checks that go over every text.
    pub fn all(&self) -> [&'static str; 75] {
        [
            self.title_touch,
            self.title_pin,
            self.title_confirm,
            self.touch_heading,
            self.confirm_heading,
            self.touch_timeout,
            self.touch_left,
            self.touch_over,
            self.warning,
            self.alert,
            self.title_askpass,
            self.alert_not_asked,
            self.advice_askpass,
            self.alert_direct,
            self.alert_no_touch,
            self.alert_cached_touch,
            self.advice_touch,
            self.accept_risk,
            self.mark,
            self.mark_missing,
            self.who,
            self.who_unknown,
            self.where_to,
            self.host_hashed,
            self.host_any,
            self.host_unknown,
            self.host_unbound,
            self.host_mismatch,
            self.host_key_known,
            self.host_key_unknown,
            self.cert_trusted,
            self.cert_bad,
            self.key_revoked,
            self.session_mismatch,
            self.host_unsigned,
            self.onward,
            self.git_fetch,
            self.git_push,
            self.git_archive,
            self.what,
            self.what_signature,
            self.what_other,
            self.forwarded,
            self.key,
            self.certificate,
            self.certificate_for,
            self.certificate_no_principals,
            self.certificate_left,
            self.certificate_expiring,
            self.certificate_expired,
            self.certificate_not_yet,
            self.certificate_file,
            self.title_refused,
            self.refused_heading,
            self.title_busy,
            self.busy_heading,
            self.busy_wait,
            self.pin_blocked_heading,
            self.pin_blocked_advice,
            self.title_stale,
            self.stale_heading,
            self.unit_day,
            self.unit_hour,
            self.unit_minute,
            self.unit_second,
            self.pin_request,
            self.pin_wrong,
            self.pin_empty,
            self.pin_hint,
            self.alias_link,
            self.alias_device,
            self.alias_key,
            self.cancel,
            self.close,
            self.submit,
        ]
    }
}

static EN: Texts = Texts {
    title_touch: "YubiKey: touch the key",
    title_pin: "YubiKey: PIN",
    title_confirm: "SSH key: allow its use",
    touch_heading: "Touch the key {key} to sign.",
    confirm_heading: "Allow use of key {key}?",
    touch_timeout: "About {secs} s to touch. After \"Cancel\" the key stays busy until that time runs out.",
    touch_left: "{secs} s left to touch. After \"Cancel\" the key stays busy until that time runs out.",
    touch_over: "The time to touch has run out.",
    warning: "WARNING",
    alert: "DANGER",
    title_askpass: "SSH agent: a question",
    alert_not_asked: "the agent of this key did not ask yubihelper",
    advice_askpass: "Add the key with ssh-add -c and give its agent yubihelper-askpass as SSH_ASKPASS: then no program gets a signature without this question.",
    alert_direct: "this key is used directly, not through yubihelper",
    alert_no_touch: "this key signs without a touch",
    alert_cached_touch: "for 15 seconds after a touch this key signs without one",
    advice_touch: "Any program of yours can then get a signature, and the key does not blink. This question is what stands in its way. Safer: a key made with the touch policy \"always\".",
    accept_risk: "I accept the risk, don't ask me again for {days} days",
    mark: "Mark:  ",
    mark_missing: "none — the request is not from an ssh that showed a mark in the terminal",
    who: "Who:   ",
    who_unknown: "process not identified",
    where_to: "Where: ",
    host_hashed: "<name hidden by a hash>",
    host_any: "<any host: the certificate names none>",
    host_unknown: "<unknown host>",
    host_unbound: "<host not named by the client>",
    host_mismatch: "<host not determined>",
    host_key_known: "host key {fp} is in known_hosts",
    host_key_unknown: "host key {fp} is not in known_hosts",
    cert_trusted: "host certificate is signed by the trusted CA {ca}",
    cert_bad: "host certificate from CA {ca} did not pass the check",
    key_revoked: "the key {fp} is revoked in known_hosts",
    session_mismatch: "the client announced a session other than the one it signs",
    host_unsigned: "the host is named by the client, the signature itself does not have it",
    onward: "then on to: ",
    git_fetch: "git: fetch from {repo}",
    git_push: "git: push to {repo}",
    git_archive: "git: archive of {repo}",
    what: "What:  ",
    what_signature: "signature of data, namespace \"{ns}\"",
    what_other: "signature of arbitrary data, {len} bytes",
    forwarded: "the request came through a forwarded agent",
    key: "Key:   ",
    certificate: "Certificate: {id}",
    certificate_for: "Issued for: {principals}",
    certificate_no_principals: "no names",
    certificate_left: "Valid for: {left}",
    certificate_expiring: "the certificate expires in {left}",
    certificate_expired: "the certificate expired {ago} ago",
    certificate_not_yet: "the certificate is not valid yet, it starts in {left}",
    certificate_file: "File: {file}",
    title_refused: "YubiKey: request refused",
    refused_heading: "The request was refused. The key was not used.",
    title_busy: "YubiKey: the key is busy",
    busy_heading: "The key {key} is still busy with a request that was cancelled. Do not touch it.",
    busy_wait: "This request goes on when the key is free, in about {secs} s.",
    pin_blocked_heading: "The PIN of the key {key} is blocked. The request was refused.",
    pin_blocked_advice: "Too many wrong PINs were entered. Unblock the PIN with the PUK: ykman piv access unblock-pin",
    title_stale: "SSH certificate: time to renew",
    stale_heading: "A certificate for a key of the YubiKey is out of date. It is not offered to servers.",
    unit_day: "d",
    unit_hour: "h",
    unit_minute: "min",
    unit_second: "s",
    pin_request: "Enter the PIN of the key {key}.",
    pin_wrong: "wrong PIN, tries left: {tries}",
    pin_empty: "The PIN cannot be empty",
    pin_hint: "PIN: 6 to 8 characters",
    alias_link: "Set alias",
    alias_device: "Device alias",
    alias_key: "Slot alias",
    cancel: "Cancel",
    close: "Close",
    submit: "OK",
};

static RU: Texts = Texts {
    title_touch: "YubiKey: коснись ключа",
    title_pin: "YubiKey: PIN",
    title_confirm: "SSH-ключ: разрешить использование",
    touch_heading: "Коснись ключа {key} для подписи.",
    confirm_heading: "Разрешить использовать ключ {key}?",
    touch_timeout: "На касание около {secs} с. После «Отмены» ключ занят, пока это время не выйдет.",
    touch_left: "На касание осталось {secs} с. После «Отмены» ключ занят, пока это время не выйдет.",
    touch_over: "Время на касание вышло.",
    warning: "ВНИМАНИЕ",
    alert: "ОПАСНО",
    title_askpass: "SSH-агент: вопрос",
    alert_not_asked: "агент этого ключа не спрашивал yubihelper",
    advice_askpass: "Добавьте ключ через ssh-add -c и задайте его агенту yubihelper-askpass в SSH_ASKPASS: тогда без этого вопроса подпись не получит ни одна программа.",
    alert_direct: "ключом пользуются напрямую, в обход yubihelper",
    alert_no_touch: "этот ключ подписывает без касания",
    alert_cached_touch: "15 секунд после касания этот ключ подписывает без него",
    advice_touch: "Подпись тогда получит любая ваша программа, и ключ не мигнёт. Ей мешает только этот вопрос. Надёжнее ключ, созданный с политикой касания «always».",
    accept_risk: "Принимаю риск, не спрашивать {days} дн.",
    mark: "Метка: ",
    mark_missing: "нет — запрос не от ssh, показавшего метку в терминале",
    who: "Кто:  ",
    who_unknown: "процесс не определён",
    where_to: "Куда: ",
    host_hashed: "<имя скрыто хэшем>",
    host_any: "<любой хост: в сертификате имён нет>",
    host_unknown: "<неизвестный хост>",
    host_unbound: "<хост не указан клиентом>",
    host_mismatch: "<хост не определён>",
    host_key_known: "host key {fp} есть в known_hosts",
    host_key_unknown: "host key {fp} нет в known_hosts",
    cert_trusted: "сертификат хоста подписан доверенным CA {ca}",
    cert_bad: "сертификат хоста от CA {ca} не прошёл проверку",
    key_revoked: "ключ {fp} отозван в known_hosts",
    session_mismatch: "клиент заявил другую сессию, чем подписывает",
    host_unsigned: "хост назван клиентом, в самой подписи его нет",
    onward: "дальше: ",
    git_fetch: "git: fetch из {repo}",
    git_push: "git: push в {repo}",
    git_archive: "git: archive из {repo}",
    what: "Что:  ",
    what_signature: "подпись данных, namespace «{ns}»",
    what_other: "подпись произвольных данных, {len} байт",
    forwarded: "запрос пришёл через проброшенный агент",
    key: "Ключ: ",
    certificate: "Сертификат: {id}",
    certificate_for: "Выдан для: {principals}",
    certificate_no_principals: "имён нет",
    certificate_left: "Действует ещё: {left}",
    certificate_expiring: "сертификат истекает через {left}",
    certificate_expired: "сертификат истёк {ago} назад",
    certificate_not_yet: "сертификат ещё не действует, начнёт через {left}",
    certificate_file: "Файл: {file}",
    title_refused: "YubiKey: запрос отклонён",
    refused_heading: "Запрос отклонён. Ключ не использовался.",
    title_busy: "YubiKey: ключ занят",
    busy_heading: "Ключ {key} ещё занят отменённым запросом. Не касайся его.",
    busy_wait: "Этот запрос продолжится, когда ключ освободится: примерно через {secs} с.",
    pin_blocked_heading: "PIN ключа {key} заблокирован. Запрос отклонён.",
    pin_blocked_advice: "Слишком много раз введён неверный PIN. Разблокируйте PIN с помощью PUK: ykman piv access unblock-pin",
    title_stale: "SSH-сертификат: пора обновить",
    stale_heading: "Сертификат для ключа на YubiKey не действует. Серверам он не предлагается.",
    unit_day: "д",
    unit_hour: "ч",
    unit_minute: "мин",
    unit_second: "с",
    pin_request: "Введите PIN для ключа {key}.",
    pin_wrong: "неверный PIN, осталось попыток: {tries}",
    pin_empty: "PIN не может быть пустым",
    pin_hint: "PIN: от 6 до 8 символов",
    alias_link: "Задать алиас",
    alias_device: "Алиас устройства",
    alias_key: "Алиас слота",
    cancel: "Отмена",
    close: "Закрыть",
    submit: "OK",
};

static FI: Texts = Texts {
    title_touch: "YubiKey: kosketa avainta",
    title_pin: "YubiKey: PIN",
    title_confirm: "SSH-avain: salli käyttö",
    touch_heading: "Kosketa avainta {key} allekirjoittaaksesi.",
    confirm_heading: "Sallitaanko avaimen {key} käyttö?",
    touch_timeout: "Kosketukseen on aikaa noin {secs} s. Peruutuksen jälkeen avain on varattu, kunnes aika kuluu umpeen.",
    touch_left: "Kosketukseen on aikaa jäljellä {secs} s. Peruutuksen jälkeen avain on varattu, kunnes aika kuluu umpeen.",
    touch_over: "Kosketusaika on kulunut umpeen.",
    warning: "VAROITUS",
    alert: "VAARA",
    title_askpass: "SSH-agentti: kysymys",
    alert_not_asked: "tämän avaimen agentti ei kysynyt yubihelperiltä",
    advice_askpass: "Lisää avain komennolla ssh-add -c ja anna sen agentille yubihelper-askpass muuttujassa SSH_ASKPASS: silloin mikään ohjelma ei saa allekirjoitusta ilman tätä kysymystä.",
    alert_direct: "avainta käytetään suoraan, yubihelperin ohi",
    alert_no_touch: "tämä avain allekirjoittaa ilman kosketusta",
    alert_cached_touch: "15 sekuntia kosketuksen jälkeen tämä avain allekirjoittaa ilman kosketusta",
    advice_touch: "Silloin mikä tahansa ohjelmasi saa allekirjoituksen, eikä avain vilku. Vain tämä kysymys on sen tiellä. Turvallisempi on avain, joka on luotu kosketuskäytännöllä \"always\".",
    accept_risk: "Hyväksyn riskin, älä kysy {days} päivään",
    mark: "Merkki: ",
    mark_missing: "ei ole — pyyntö ei tule ssh:lta, joka näytti merkin päätteessä",
    who: "Kuka:   ",
    who_unknown: "prosessia ei tunnistettu",
    where_to: "Minne:  ",
    host_hashed: "<nimi on tiivisteen takana>",
    host_any: "<mikä tahansa palvelin: varmenteessa ei ole nimiä>",
    host_unknown: "<tuntematon palvelin>",
    host_unbound: "<asiakas ei ilmoittanut palvelinta>",
    host_mismatch: "<palvelinta ei voitu määrittää>",
    host_key_known: "host key {fp} on known_hosts:ssa",
    host_key_unknown: "host key {fp} puuttuu known_hosts:sta",
    cert_trusted: "palvelimen varmenteen on allekirjoittanut luotettu CA {ca}",
    cert_bad: "palvelimen varmenne (CA {ca}) ei läpäissyt tarkistusta",
    key_revoked: "avain {fp} on mitätöity known_hosts:ssa",
    session_mismatch: "asiakas ilmoitti eri istunnon kuin sen, jota se allekirjoittaa",
    host_unsigned: "palvelimen ilmoitti asiakas, itse allekirjoituksessa sitä ei ole",
    onward: "sieltä edelleen: ",
    git_fetch: "git: fetch kohteesta {repo}",
    git_push: "git: push kohteeseen {repo}",
    git_archive: "git: archive kohteesta {repo}",
    what: "Mitä:   ",
    what_signature: "tietojen allekirjoitus, namespace \"{ns}\"",
    what_other: "mielivaltaisten tietojen allekirjoitus, {len} tavua",
    forwarded: "pyyntö tuli välitetyn agentin kautta",
    key: "Avain:  ",
    certificate: "Varmenne: {id}",
    certificate_for: "Myönnetty nimille: {principals}",
    certificate_no_principals: "ei nimiä",
    certificate_left: "Voimassa vielä: {left}",
    certificate_expiring: "varmenne vanhenee {left} kuluttua",
    certificate_expired: "varmenne vanheni {ago} sitten",
    certificate_not_yet: "varmenne ei ole vielä voimassa, alkaa {left} kuluttua",
    certificate_file: "Tiedosto: {file}",
    title_refused: "YubiKey: pyyntö hylätty",
    refused_heading: "Pyyntö hylättiin. Avainta ei käytetty.",
    title_busy: "YubiKey: avain on varattu",
    busy_heading: "Avain {key} on vielä varattu peruutetulle pyynnölle. Älä kosketa sitä.",
    busy_wait: "Tämä pyyntö jatkuu, kun avain vapautuu: noin {secs} s kuluttua.",
    pin_blocked_heading: "Avaimen {key} PIN on lukittu. Pyyntö hylättiin.",
    pin_blocked_advice: "Väärä PIN annettiin liian monta kertaa. Avaa PIN PUK-koodilla: ykman piv access unblock-pin",
    title_stale: "SSH-varmenne: aika uusia",
    stale_heading: "YubiKeyn avaimen varmenne ei ole voimassa. Sitä ei tarjota palvelimille.",
    unit_day: "pv",
    unit_hour: "t",
    unit_minute: "min",
    unit_second: "s",
    pin_request: "Anna avaimen {key} PIN-koodi.",
    pin_wrong: "väärä PIN-koodi, yrityksiä jäljellä: {tries}",
    pin_empty: "PIN-koodi ei voi olla tyhjä",
    pin_hint: "PIN: 6-8 merkkiä",
    alias_link: "Aseta alias",
    alias_device: "Laitteen alias",
    alias_key: "Paikan alias",
    cancel: "Peruuta",
    close: "Sulje",
    submit: "OK",
};

#[cfg(test)]
mod tests {
    use super::*;

    fn lang(vars: &[(&str, &str)]) -> Lang {
        Lang::detect(|name| {
            vars.iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| OsString::from(value))
        })
    }

    #[test]
    fn english_unless_the_environment_asks_for_another_language() {
        assert_eq!(lang(&[]), Lang::En);
        assert_eq!(lang(&[("LANG", "")]), Lang::En);
        assert_eq!(lang(&[("LANG", "C")]), Lang::En);
        assert_eq!(lang(&[("LANG", "C.UTF-8")]), Lang::En);
        assert_eq!(lang(&[("LANG", "POSIX")]), Lang::En);
        assert_eq!(lang(&[("LANG", "en_US.UTF-8")]), Lang::En);
        // A language the program does not speak.
        assert_eq!(lang(&[("LANG", "de_DE.UTF-8")]), Lang::En);
    }

    #[test]
    fn language_is_the_one_of_the_locale() {
        assert_eq!(lang(&[("LANG", "ru_RU.UTF-8")]), Lang::Ru);
        assert_eq!(lang(&[("LANG", "fi_FI.UTF-8")]), Lang::Fi);
        assert_eq!(lang(&[("LANG", "fi")]), Lang::Fi);
        assert_eq!(lang(&[("LANG", "fi_FI@euro")]), Lang::Fi);
        assert_eq!(lang(&[("LANG", "RU_ru")]), Lang::Ru);
    }

    #[test]
    fn more_specific_variables_win() {
        let all = [
            ("LC_ALL", "fi_FI.UTF-8"),
            ("LC_MESSAGES", "ru_RU.UTF-8"),
            ("LANG", "en_US.UTF-8"),
        ];
        assert_eq!(lang(&all), Lang::Fi);
        assert_eq!(lang(&all[1..]), Lang::Ru);
        assert_eq!(lang(&all[2..]), Lang::En);
        // An empty variable is as good as none.
        assert_eq!(lang(&[("LC_ALL", ""), ("LANG", "ru_RU.UTF-8")]), Lang::Ru);
        // Other categories are not about messages.
        assert_eq!(
            lang(&[("LC_TIME", "ru_RU.UTF-8"), ("LANG", "en_US.UTF-8")]),
            Lang::En
        );
    }

    #[test]
    fn language_list_is_a_preference_over_the_locale() {
        let with = |language: &str, locale: &str| lang(&[("LANGUAGE", language), ("LANG", locale)]);
        assert_eq!(with("fi:ru", "ru_RU.UTF-8"), Lang::Fi);
        assert_eq!(with("ru", "en_US.UTF-8"), Lang::Ru);
        // The first one the program speaks.
        assert_eq!(with("de:fi:ru", "en_US.UTF-8"), Lang::Fi);
        assert_eq!(with("en_GB:ru", "ru_RU.UTF-8"), Lang::En);
        // None of them: the locale decides.
        assert_eq!(with("de:fr", "ru_RU.UTF-8"), Lang::Ru);
        // As with gettext: the list means nothing in the C locale or alone.
        assert_eq!(with("ru", "C"), Lang::En);
        assert_eq!(with("ru", "C.UTF-8"), Lang::En);
        assert_eq!(lang(&[("LANGUAGE", "ru")]), Lang::En);
    }

    #[test]
    fn values_are_put_in_by_name() {
        assert_eq!(
            fill("{a} and {b}, {a} again", &[("a", "1"), ("b", "2")]),
            "1 and 2, 1 again"
        );
    }

    fn placeholders(text: &str) -> Vec<&str> {
        let mut names: Vec<&str> = text
            .split('{')
            .skip(1)
            .filter_map(|rest| rest.split_once('}'))
            .map(|(name, _)| name)
            .collect();
        names.sort_unstable();
        names
    }

    /// A translation that drops or misnames a value would show the user a
    /// text with a hole in it.
    #[test]
    fn every_language_has_every_text_with_the_same_values() {
        for lang in Lang::ALL {
            for (text, english) in lang.texts().all().into_iter().zip(EN.all()) {
                assert!(
                    !text.is_empty(),
                    "{lang:?}: empty where English has {english:?}"
                );
                assert_eq!(
                    placeholders(text),
                    placeholders(english),
                    "{lang:?}: {text:?}"
                );
            }
        }
    }

    #[test]
    fn labels_of_one_language_make_a_column() {
        for lang in Lang::ALL {
            let texts = lang.texts();
            let width = texts.who.chars().count();
            for label in [texts.where_to, texts.what, texts.key] {
                assert_eq!(label.chars().count(), width, "{lang:?}: {label:?}");
                assert!(label.ends_with(' '), "{lang:?}: {label:?}");
            }
        }
    }

    /// The dialog tells an alert by the word its line starts with, whatever
    /// the language of the process that draws it: no other text may start
    /// with one, and a line that only warns must not be taken for an alert.
    #[test]
    fn alert_words_start_no_other_text() {
        for lang in Lang::ALL {
            let texts = lang.texts();
            for text in texts.all() {
                for other in Lang::ALL {
                    let word = other.texts().alert;
                    assert!(
                        text == word || !text.starts_with(word),
                        "{lang:?}: {text:?}"
                    );
                }
            }
            assert!(!texts.alert.contains(texts.warning), "{lang:?}");
        }
    }

    /// The dialog tells a warning by this word, whatever the language of
    /// the process that draws it.
    #[test]
    fn warning_words_do_not_occur_in_other_texts() {
        for lang in Lang::ALL {
            let texts = lang.texts();
            for text in texts.all() {
                for other in Lang::ALL {
                    let word = other.texts().warning;
                    assert!(text == word || !text.contains(word), "{lang:?}: {text:?}");
                }
            }
        }
    }
}
