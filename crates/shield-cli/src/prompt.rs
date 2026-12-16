//! Interactive completion of missing `protect` arguments.
//!
//! All interaction happens before the protection run starts:
//! missing required values are asked for up front (input APK,
//! keystore, keystore password and key password with hidden
//! input -- the key password is asked up front, empty means it
//! equals the store password -- and key alias, chosen from the
//! aliases in the keystore when they can be listed), prebuilt
//! runtime artifacts under `dist/` are auto-detected, and the
//! caller then presents one summary checklist. The checklist
//! asks for a confirmation only when values were filled in by
//! prompting (see [`Filled::prompted`]); a fully specified
//! command line is itself the intent, so it prints the summary
//! and proceeds without waiting for a yes. Either way the run
//! is never interrupted by a prompt once it starts.
//!
//! Non-terminal stdin (CI, pipes) never prompts: the caller keeps
//! the existing missing-argument errors. Explicit options always
//! win; prompting only fills gaps. Passwords entered here live in
//! memory only and are never printed or written to disk.

use std::io::{BufRead, IsTerminal, Write};

/// Source of interactive answers. The terminal implementation is
/// [`TerminalPrompter`]; tests inject a scripted one.
pub trait Prompter {
    /// Ask a plain-text question, returning the trimmed answer.
    fn ask(&mut self, label: &str) -> Result<String, String>;
    /// Ask a question without echoing the answer to the terminal.
    fn ask_secret(&mut self, label: &str) -> Result<Vec<u8>, String>;
    /// Show informational text (the summary checklist) without
    /// expecting an answer.
    fn notify(&mut self, text: &str) {
        eprintln!("{text}");
    }
    /// Ask a yes/no question; empty answer means yes.
    fn confirm(&mut self, label: &str) -> Result<bool, String> {
        loop {
            let answer = self.ask(&format!("{label} [Y/n]"))?;
            match answer.to_ascii_lowercase().as_str() {
                "" | "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => continue,
            }
        }
    }
}

/// Whether interactive prompting may run: stdin must be a terminal
/// and `--no-interactive` must not be set.
pub fn interactive_allowed(no_interactive: bool) -> bool {
    !no_interactive && std::io::stdin().is_terminal()
}

/// Prompter reading from stdin, writing prompts to stderr so
/// stdout stays machine-readable.
pub struct TerminalPrompter;

impl TerminalPrompter {
    fn read_line(&mut self, label: &str) -> Result<String, String> {
        let mut stderr = std::io::stderr().lock();
        write!(stderr, "{label}: ").map_err(|e| e.to_string())?;
        stderr.flush().map_err(|e| e.to_string())?;
        drop(stderr);
        let mut line = String::new();
        let read = std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("cannot read interactive input: {e}"))?;
        if read == 0 {
            return Err("interactive input closed (EOF)".to_string());
        }
        Ok(line.trim().to_string())
    }
}

impl Prompter for TerminalPrompter {
    fn ask(&mut self, label: &str) -> Result<String, String> {
        self.read_line(label)
    }

    fn ask_secret(&mut self, label: &str) -> Result<Vec<u8>, String> {
        // Zero-dependency hidden input: turn terminal echo off via
        // stty for the duration of the read, then restore it.
        // The password itself never reaches a command line, a file,
        // or the terminal scrollback.
        #[cfg(unix)]
        let echo_disabled = set_terminal_echo(false);
        #[cfg(not(unix))]
        let echo_disabled = false;
        if !echo_disabled {
            eprintln!("warning: cannot disable terminal echo; password input will be visible");
        }
        let result = self.read_line(label);
        #[cfg(unix)]
        if echo_disabled {
            set_terminal_echo(true);
            eprintln!();
        }
        result.map(String::into_bytes)
    }
}

#[cfg(unix)]
fn set_terminal_echo(enabled: bool) -> bool {
    std::process::Command::new("stty")
        .arg(if enabled { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Lists private-key aliases in a keystore given its path and
/// store password.
pub type AliasLister<'a> = &'a dyn Fn(&str, &[u8], Option<&[u8]>) -> Result<Vec<String>, String>;

/// Values already supplied on the command line.
pub struct Current<'a> {
    pub input: Option<&'a str>,
    pub keystore: Option<&'a str>,
    /// PEM signing (`--cert` + `--key`) supplied; no keystore
    /// questions are needed then.
    pub pem_signing: bool,
    /// Store password already resolved from `--ks-pass`.
    pub store_password: Option<Vec<u8>>,
    /// Key password already resolved from `--key-pass`.
    pub key_password: Option<Vec<u8>>,
    pub alias: Option<&'a str>,
    pub bridge_dex: Option<&'a str>,
    pub native_lib_dir: Option<&'a str>,
    /// `--no-bridge-dex`: do not auto-detect the prebuilt bridge.
    pub decline_bridge_dex: bool,
    /// `--no-native-lib-dir`: do not auto-detect prebuilt natives.
    pub decline_native_lib_dir: bool,
}

/// Values obtained interactively; `None` means "not asked" (the
/// command line already supplied it, or it stays absent).
#[derive(Default)]
pub struct Filled {
    pub input: Option<String>,
    pub keystore: Option<String>,
    pub store_password: Option<Vec<u8>>,
    /// Key password entered interactively; `None` means the answer
    /// was empty (same as the store password) or it was not asked.
    pub key_password: Option<Vec<u8>>,
    pub alias: Option<String>,
    pub bridge_dex: Option<String>,
    pub native_lib_dir: Option<String>,
    /// At least one value was obtained by asking the user.
    /// Unambiguous auto-detection (a single key alias, prebuilts
    /// under `dist/`) does not set this: only an actual question
    /// makes the summary checklist ask for confirmation.
    pub prompted: bool,
}

impl std::fmt::Debug for Filled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Filled")
            .field("input", &self.input)
            .field("keystore", &self.keystore)
            .field(
                "store_password",
                &self.store_password.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "key_password",
                &self.key_password.as_ref().map(|_| "<redacted>"),
            )
            .field("alias", &self.alias)
            .field("bridge_dex", &self.bridge_dex)
            .field("native_lib_dir", &self.native_lib_dir)
            .field("prompted", &self.prompted)
            .finish()
    }
}

/// Default prebuilt locations auto-detected when the
/// corresponding option is absent (listed in the summary
/// checklist; `--no-bridge-dex` / `--no-native-lib-dir` opt out).
pub const DEFAULT_BRIDGE_DEX: &str = "dist/bridge/vmp-bridge.dex";
pub const DEFAULT_NATIVE_LIB_DIR: &str = "dist/native";

/// Fill missing values by prompting.
///
/// `list_aliases(keystore_path, store_password, key_password)`
/// returns the
/// private-key aliases in a keystore; when it fails or returns a
/// single alias, alias selection degrades to auto-select or a
/// free-text question. `probe(path)` reports whether a default
/// prebuilt location exists.
pub fn fill_missing(
    current: &Current<'_>,
    prompter: &mut dyn Prompter,
    list_aliases: AliasLister<'_>,
    probe: &dyn Fn(&str) -> bool,
    validate_input: &dyn Fn(&str) -> Result<(), String>,
) -> Result<Filled, String> {
    let mut filled = Filled::default();

    if current.input.is_none() {
        filled.prompted = true;
        let input = ask_non_empty(prompter, "Input APK path")?;
        // Validate before asking for passwords, so an unusable
        // input (for example an already-protected APK) fails fast.
        validate_input(&input)?;
        filled.input = Some(input);
    }

    if current.pem_signing {
        // Encrypted PEM keys need a key password; ask up front so
        // loading never fails first and asks afterwards. Empty
        // means the key is not encrypted.
        if current.key_password.is_none() {
            filled.prompted = true;
            let password =
                prompter.ask_secret("Key password (leave empty if the key is not encrypted)")?;
            if !password.is_empty() {
                filled.key_password = Some(password);
            }
        }
    } else {
        let keystore = match current.keystore {
            Some(path) => path.to_string(),
            None => {
                filled.prompted = true;
                let path = ask_non_empty(prompter, "Keystore path (JKS or PKCS#12)")?;
                filled.keystore = Some(path.clone());
                path
            }
        };
        let store_password = match &current.store_password {
            Some(password) => password.clone(),
            None => {
                filled.prompted = true;
                let password = prompter.ask_secret("Keystore password")?;
                filled.store_password = Some(password.clone());
                password
            }
        };
        // Ask for the key password up front: it may differ from
        // the store password, and asking only after a failed load
        // reads like an error. Empty means "same as store".
        let key_password = match &current.key_password {
            Some(password) => Some(password.clone()),
            None => {
                filled.prompted = true;
                let password =
                    prompter.ask_secret("Key password (leave empty if same as store password)")?;
                if password.is_empty() {
                    None
                } else {
                    filled.key_password = Some(password.clone());
                    Some(password)
                }
            }
        };
        if current.alias.is_none() {
            let (alias, prompted) = ask_alias(
                prompter,
                &keystore,
                &store_password,
                key_password.as_deref(),
                list_aliases,
            )?;
            filled.alias = alias;
            filled.prompted |= prompted;
        }
    }

    // Prebuilt runtime artifacts are auto-detected, not confirmed
    // one by one: they appear in the summary checklist. Finding
    // them is unambiguous, so it does not set `prompted` and
    // never by itself triggers the confirmation. Explicit
    // opt-out flags (`--no-bridge-dex` / `--no-native-lib-dir`)
    // disable this.
    if current.bridge_dex.is_none() && !current.decline_bridge_dex && probe(DEFAULT_BRIDGE_DEX) {
        filled.bridge_dex = Some(DEFAULT_BRIDGE_DEX.to_string());
    }
    if current.native_lib_dir.is_none()
        && !current.decline_native_lib_dir
        && probe(DEFAULT_NATIVE_LIB_DIR)
    {
        filled.native_lib_dir = Some(DEFAULT_NATIVE_LIB_DIR.to_string());
    }

    Ok(filled)
}

/// Whether the summary checklist must ask for confirmation:
/// only when the user was actually prompted for missing values
/// (interactive completion or an ambiguous choice), and never
/// when `--yes` was given. A fully specified command line --
/// including unambiguous auto-detection such as a single key
/// alias or `dist/` prebuilts -- proceeds straight after the
/// summary; overwriting existing outputs is stated in the
/// summary lines, not gated separately.
pub fn confirmation_required(yes: bool, prompted: bool) -> bool {
    !yes && prompted
}

/// Present the resolved run as one checklist. Everything the
/// run will use or overwrite must already be listed in `lines`.
/// `confirming` only changes the header wording; asking the
/// question itself is [`confirm_proceed`].
pub fn show_summary(prompter: &mut dyn Prompter, lines: &[String], confirming: bool) {
    if confirming {
        prompter.notify("protect summary (confirm once; the run then proceeds without prompts):");
    } else {
        prompter.notify("protect summary:");
    }
    for line in lines {
        prompter.notify(&format!("  {line}"));
    }
}

/// Ask the single confirmation that gates a prompted run; after
/// a yes, the caller must not prompt again.
pub fn confirm_proceed(prompter: &mut dyn Prompter) -> Result<bool, String> {
    prompter.confirm("Proceed with protection?")
}

/// Show the checklist and ask for confirmation in one step.
#[cfg(test)]
pub fn confirm_summary(prompter: &mut dyn Prompter, lines: &[String]) -> Result<bool, String> {
    show_summary(prompter, lines, true);
    confirm_proceed(prompter)
}

fn ask_non_empty(prompter: &mut dyn Prompter, label: &str) -> Result<String, String> {
    loop {
        let answer = prompter.ask(label)?;
        if !answer.is_empty() {
            return Ok(answer);
        }
    }
}

fn ask_alias(
    prompter: &mut dyn Prompter,
    keystore: &str,
    store_password: &[u8],
    key_password: Option<&[u8]>,
    list_aliases: AliasLister<'_>,
) -> Result<(Option<String>, bool), String> {
    // The bool reports whether the user was asked: a single
    // alias auto-selects without a question, several aliases or
    // a listing failure need one.
    match list_aliases(keystore, store_password, key_password) {
        Ok(aliases) if aliases.len() == 1 => {
            eprintln!("note: using the only key alias {:?}", aliases[0]);
            Ok((Some(aliases.into_iter().next().unwrap()), false))
        }
        Ok(aliases) if aliases.len() > 1 => loop {
            eprintln!("Key aliases in keystore:");
            for (index, alias) in aliases.iter().enumerate() {
                eprintln!("  {}) {alias}", index + 1);
            }
            let answer = prompter.ask("Select alias number (or type alias)")?;
            if let Ok(number) = answer.parse::<usize>() {
                if (1..=aliases.len()).contains(&number) {
                    return Ok((Some(aliases[number - 1].clone()), true));
                }
                continue;
            }
            if answer.is_empty() {
                continue;
            }
            return Ok((Some(answer), true));
        },
        // Listing failed (unreadable keystore, wrong password, or
        // no aliases): fall back to free text; empty keeps the
        // loader's own single-entry auto-selection and errors.
        _ => {
            let answer = prompter.ask("Key alias (empty for auto)")?;
            Ok(((!answer.is_empty()).then_some(answer), true))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct Scripted {
        answers: VecDeque<String>,
        asked: Vec<String>,
        shown: Vec<String>,
    }

    impl Scripted {
        fn new(answers: &[&str]) -> Self {
            Scripted {
                answers: answers.iter().map(|s| s.to_string()).collect(),
                asked: Vec::new(),
                shown: Vec::new(),
            }
        }
    }

    impl Prompter for Scripted {
        fn notify(&mut self, text: &str) {
            self.shown.push(text.to_string());
        }
        fn ask(&mut self, label: &str) -> Result<String, String> {
            self.asked.push(label.to_string());
            self.answers
                .pop_front()
                .ok_or_else(|| "script exhausted".to_string())
        }
        fn ask_secret(&mut self, label: &str) -> Result<Vec<u8>, String> {
            self.ask(label).map(String::into_bytes)
        }
    }

    fn current() -> Current<'static> {
        Current {
            input: None,
            keystore: None,
            pem_signing: false,
            store_password: None,
            key_password: None,
            alias: None,
            bridge_dex: None,
            native_lib_dir: None,
            decline_bridge_dex: false,
            decline_native_lib_dir: false,
        }
    }

    #[test]
    fn fills_everything_and_selects_alias_by_number() {
        let mut prompter = Scripted::new(&["app.apk", "release.p12", "secret", "keysecret", "2"]);
        let filled = fill_missing(
            &current(),
            &mut prompter,
            &|_, password, key_password| {
                assert_eq!(password, b"secret");
                assert_eq!(key_password, Some(b"keysecret".as_slice()));
                Ok(vec!["debug".to_string(), "release".to_string()])
            },
            &|_| true,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(filled.input.as_deref(), Some("app.apk"));
        assert_eq!(filled.keystore.as_deref(), Some("release.p12"));
        assert_eq!(filled.store_password.as_deref(), Some(b"secret".as_slice()));
        assert_eq!(
            filled.key_password.as_deref(),
            Some(b"keysecret".as_slice())
        );
        assert_eq!(filled.alias.as_deref(), Some("release"));
        // Prebuilts are auto-detected without per-item confirms.
        assert_eq!(filled.bridge_dex.as_deref(), Some(DEFAULT_BRIDGE_DEX));
        assert_eq!(
            filled.native_lib_dir.as_deref(),
            Some(DEFAULT_NATIVE_LIB_DIR)
        );
        assert_eq!(prompter.asked.len(), 5);
        assert!(filled.prompted);
        assert!(confirmation_required(false, filled.prompted));
        assert!(!confirmation_required(true, filled.prompted));
        // Password is redacted in Debug output.
        assert!(!format!("{filled:?}").contains("secret"));
        assert!(!format!("{filled:?}").contains("keysecret"));
    }

    #[test]
    fn supplied_values_are_not_asked_again() {
        let current = Current {
            input: Some("app.apk"),
            keystore: Some("release.p12"),
            pem_signing: false,
            store_password: Some(b"from-env".to_vec()),
            key_password: Some(b"key-from-env".to_vec()),
            alias: Some("release"),
            bridge_dex: None,
            native_lib_dir: None,
            decline_bridge_dex: false,
            decline_native_lib_dir: false,
        };
        let mut prompter = Scripted::new(&[]);
        let filled = fill_missing(
            &current,
            &mut prompter,
            &|_, _, _| unreachable!(),
            &|_| true,
            &|_| Ok(()),
        )
        .unwrap();
        assert!(prompter.asked.is_empty());
        assert!(filled.input.is_none() && filled.alias.is_none());
        // Fully specified values plus unambiguous auto-detection
        // of the dist/ prebuilts: no question was asked, so the
        // summary must not wait for a confirmation.
        assert_eq!(filled.bridge_dex.as_deref(), Some(DEFAULT_BRIDGE_DEX));
        assert_eq!(
            filled.native_lib_dir.as_deref(),
            Some(DEFAULT_NATIVE_LIB_DIR)
        );
        assert!(!filled.prompted);
        assert!(!confirmation_required(false, filled.prompted));
        assert!(!confirmation_required(true, filled.prompted));
    }

    #[test]
    fn pem_signing_skips_keystore_questions() {
        let current = Current {
            input: Some("app.apk"),
            pem_signing: true,
            ..current()
        };
        let mut prompter = Scripted::new(&[""]);
        let filled = fill_missing(
            &current,
            &mut prompter,
            &|_, _, _| unreachable!(),
            &|_| false,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(prompter.asked.len(), 1);
        assert!(prompter.asked[0].starts_with("Key password"));
        assert!(filled.keystore.is_none());
        assert!(filled.key_password.is_none());
    }

    #[test]
    fn single_alias_auto_selects_and_empty_input_reasks() {
        let mut prompter = Scripted::new(&["", "app.apk", "release.jks", "pw", ""]);
        let filled = fill_missing(
            &current(),
            &mut prompter,
            &|_, _, _| Ok(vec!["only".to_string()]),
            &|_| false,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(filled.input.as_deref(), Some("app.apk"));
        assert_eq!(filled.alias.as_deref(), Some("only"));
        // Empty key-password answer means "same as store".
        assert!(filled.key_password.is_none());
        assert!(filled.bridge_dex.is_none() && filled.native_lib_dir.is_none());
    }

    #[test]
    fn alias_listing_failure_falls_back_to_free_text() {
        let mut prompter = Scripted::new(&["app.apk", "release.p12", "pw", "", ""]);
        let filled = fill_missing(
            &current(),
            &mut prompter,
            &|_, _, _| Err("cannot read".to_string()),
            &|_| false,
            &|_| Ok(()),
        )
        .unwrap();
        // Empty free-text alias keeps loader auto-selection.
        assert_eq!(filled.alias, None);
    }

    #[test]
    fn invalid_input_fails_before_password_prompts() {
        let mut prompter = Scripted::new(&["protected.apk"]);
        let error = fill_missing(
            &current(),
            &mut prompter,
            &|_, _, _| unreachable!(),
            &|_| false,
            &|_| Err("already protected".to_string()),
        )
        .unwrap_err();
        assert_eq!(error, "already protected");
        assert_eq!(prompter.asked.len(), 1);
    }

    #[test]
    fn declined_prebuilts_are_not_auto_detected() {
        let current = Current {
            input: Some("app.apk"),
            keystore: Some("release.p12"),
            store_password: Some(b"pw".to_vec()),
            key_password: Some(b"pw".to_vec()),
            alias: Some("release"),
            decline_bridge_dex: true,
            decline_native_lib_dir: true,
            ..current()
        };
        let mut prompter = Scripted::new(&[]);
        let filled = fill_missing(
            &current,
            &mut prompter,
            &|_, _, _| unreachable!(),
            &|_| true,
            &|_| Ok(()),
        )
        .unwrap();
        assert!(filled.bridge_dex.is_none());
        assert!(filled.native_lib_dir.is_none());
        assert!(prompter.asked.is_empty());
    }

    #[test]
    fn summary_is_shown_once_and_confirmed_once() {
        let lines = vec![
            "input: app.apk".to_string(),
            "output: app-protected.apk".to_string(),
        ];
        let mut prompter = Scripted::new(&[""]);
        assert!(confirm_summary(&mut prompter, &lines).unwrap());
        // Header plus both lines shown; exactly one question asked.
        assert_eq!(prompter.shown.len(), 3);
        assert!(prompter.shown[1].contains("input: app.apk"));
        assert_eq!(prompter.asked.len(), 1);

        let mut prompter = Scripted::new(&["n"]);
        assert!(!confirm_summary(&mut prompter, &lines).unwrap());
        assert_eq!(prompter.asked.len(), 1);
    }

    #[test]
    fn summary_without_confirmation_asks_nothing() {
        let lines = vec!["input: app.apk".to_string()];
        let mut prompter = Scripted::new(&[]);
        show_summary(&mut prompter, &lines, false);
        assert_eq!(prompter.shown.len(), 2);
        assert!(prompter.asked.is_empty());
    }

    #[test]
    fn no_interactive_flag_disables_prompting() {
        assert!(!interactive_allowed(true));
    }
}
