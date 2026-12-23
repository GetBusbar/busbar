// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Command-line argument parsing, standalone subcommands, and exit codes.

use std::{fmt::Write as _, io::Write as _, process::ExitCode};

use busbar_host::errors::Refusal;
use busbar_host::Linked;

use crate::Build;

const FAILURE: u8 = 1;
const USAGE: u8 = 2;
const PATH_VALUES: &str = "configuration path flags require explicit values";
const LOG_VALUE: &str = "--log requires a filter value, e.g. --log debug";
const TRANSITION_VALUES: &str = "principal transition flags require explicit values";
/// The principal-transition flags, in [`Argv::transition`] order; the first one's value may be `-`.
const TRANSITION: [&str; 4] = [
    "--principal-transition",
    "--transition-action",
    "--transition-attestation",
    "--fresh-record-bootstrap",
];
const ACTIONS: &str =
    "inspect prepare check apply verify initialize-fresh initialize-fresh-and-serve reauthorize";
/// The commands that take no further word: a mistyped option after one must not pass for a run that honoured it.
const ALONE: &str = "--validate --list-plugins --print-metadata-blocklist --generate-signing-key";
/// Flags removed in favor of `--config-only`.
const REMOVED: [&str; 2] = ["--safe-mode", "--ignore-overlay"];
const HELP: &str = include_str!("cli/help.txt");
const SIGNING_KEY_GUIDE: &str = include_str!("cli/signing-key.txt");

/// Parsed CLI options; every flag consumes its own value so flag-shaped values are not misparsed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Argv {
    pub config: Option<String>,
    pub providers: Option<String>,
    pub config_only: bool,
    pub stdio: bool,
    pub log: Option<String>,
    pub transition: [Option<String>; 4],
    pub words: Vec<String>,
    pub refusal: Option<&'static str>,
}

impl Argv {
    /// Parses CLI `args` (excluding the program name).
    pub fn parse(args: &[String]) -> Self {
        let mut argv = Self::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            // `--name=value` splits; `--`, `-` and short clusters (`-cfoo`, `-c=x`) stay whole words.
            let (name, mut attached) = match arg.strip_prefix("--").and_then(|n| n.split_once('='))
            {
                Some((name, value)) => (&arg[..name.len() + 2], Some(value.to_owned())),
                None => (arg.as_str(), None),
            };
            let slot = TRANSITION.iter().position(|flag| *flag == name);
            let refusal = match (name, slot) {
                ("--config" | "-c" | "--providers", _) => PATH_VALUES,
                ("--log", _) => LOG_VALUE,
                (_, Some(_)) => TRANSITION_VALUES,
                ("--stdio", _) => {
                    let again = argv.stdio.then_some("--stdio is given more than once");
                    let wrong = attached.is_some().then_some("--stdio takes no value");
                    argv.refuse(wrong.or(again));
                    argv.stdio = true;
                    continue;
                }
                _ => {
                    if attached.is_none() && name == "--config-only" {
                        argv.config_only = true;
                    } else {
                        let short = name.starts_with("-c=");
                        argv.refuse(short.then_some("use -c <path> or --config=<path>"));
                        argv.words.push(arg.clone());
                    }
                    continue;
                }
            };
            let value = attached.take().or_else(|| rest.next().cloned());
            let value = value.unwrap_or_default();
            let dash = slot == Some(0) && value == "-";
            argv.refuse((value.is_empty() || (value.starts_with('-') && !dash)).then_some(refusal));
            let again = match (name, slot) {
                (_, Some(slot)) => argv.transition[slot]
                    .replace(value)
                    .map(|_| "duplicate principal transition flag"),
                ("--log", _) => argv
                    .log
                    .replace(value)
                    .map(|_| "--log is given more than once"),
                ("--providers", _) => {
                    argv.providers = Some(value);
                    None
                }
                _ => {
                    argv.config = Some(value);
                    None
                }
            };
            argv.refuse(again);
        }
        argv
    }

    impl_one! { fn refuse(&mut self, refusal: Option<&'static str>) { if let Some(refusal) = refusal { self.refusal.get_or_insert(refusal); } } }

    /// The command line's shape: `Err` is the usage refusal to print; `Ok(true)` means a principal transition
    /// owns the whole command line.
    fn usage(&self) -> Result<bool, String> {
        let invalid = |reason: &str| {
            let text = format!("{reason}; try 'busbar --help'");
            format!("[error] {}", Refusal::new(9102, text))
        };
        if let Some(refusal) = self.refusal {
            return Err(invalid(refusal));
        }
        if self.transition.iter().any(Option::is_some) {
            return self.transition().map(|()| true).map_err(invalid);
        }
        if let (true, Some(word)) = (self.stdio, self.words.first()) {
            let reason = format!("--stdio serves and does not combine with '{word}'");
            return Err(invalid(&reason));
        }
        match REMOVED
            .iter()
            .find(|flag| self.words.iter().any(|w| w == *flag))
        {
            Some(flag) => Err(format!(
                "busbar: the flag '{flag}' is removed, use --config-only. Try 'busbar --help'."
            )),
            None => Ok(false),
        }
    }

    fn transition(&self) -> Result<(), &'static str> {
        let [input, action, attestation, bootstrap] = &self.transition;
        if self.config_only || self.stdio || !self.words.is_empty() {
            return Err(
                "principal transition accepts only --config and --providers alongside its flags",
            );
        }
        let input = input
            .as_deref()
            .ok_or("--transition-action requires --principal-transition")?;
        let action = action.as_deref().filter(|a| ACTIONS.split(' ').any(|w| w == *a)).ok_or(
            "--transition-action must be inspect, prepare, check, apply, verify, initialize-fresh, initialize-fresh-and-serve or reauthorize",
        )?;
        if action == "inspect" && input != "-" {
            Err("inspect requires --principal-transition - (no input document)")
        } else if (action == "apply") != attestation.is_some() {
            Err("--transition-attestation is required only for apply")
        } else if bootstrap.is_some() && action != "initialize-fresh-and-serve" {
            Err("--fresh-record-bootstrap requires initialize-fresh-and-serve")
        } else {
            Ok(())
        }
    }
}

impl_one! { pub(crate) fn help() -> String { format!("busbar {}\n\n{} {}\n", busbar_artifact_verifier::metadata::release::RELEASE, HELP.trim_end(), env!("CARGO_PKG_REPOSITORY")) } }

/// `--generate-signing-key`: a fresh ed25519 seed as 64 hex chars on stdout, the wiring guidance on stderr.
fn signing_key() -> (String, String, u8) {
    match busbar_crypto::ed25519::SigningKey::generate() {
        Ok(key) => {
            let mut hex = String::with_capacity(65);
            for byte in key.seed() {
                let _ = write!(hex, "{byte:02x}");
            }
            hex.push('\n');
            (hex, format!("\n{SIGNING_KEY_GUIDE}"), 0)
        }
        Err(error) => {
            let text = format!("could not generate a signing key: {error}");
            let body = format!("[error] {}\n", Refusal::new(9011, text));
            (String::new(), body, FAILURE)
        }
    }
}

impl_one! {
    /// `--print-metadata-blocklist`: the built-in metadata denylist, then the operator's `security.blocked_metadata_hosts`, one
    /// entry a line. A config file that does not parse adds nothing and is named on stderr (never its text); one that
    /// cannot be read is also a failure, unless none was named and none is at the default path.
    fn metadata_blocklist(argv: &Argv) -> (String, String, u8) { let path = busbar_config::locate(argv.config.as_deref()); let read = std::fs::read_to_string(&path); let default = std::path::Path::new(busbar_config::load::DEFAULT_PATH); let (added, skipped, code) = match read.as_deref().map(busbar_admin::blocked_hosts) { Ok(Some(added)) => (added, None, 0), Ok(None) => (Vec::new(), Some("did not parse".to_owned()), 0), Err(_) if path == default && !path.exists() => (Vec::new(), None, 0), Err(error) => (Vec::new(), Some(format!("cannot be read ({error})")), FAILURE), }; let warned = |why: String| { let path = path.display(); let text = format!("config at {path} {why}; printing the built-in metadata denylist only (security.blocked_metadata_hosts skipped). Run busbar --validate to see why"); format!("warning: {}\n", Refusal::new(3014, text)) }; let stderr = skipped.map(warned).unwrap_or_default(); let mut stdout = String::new(); let added = added.iter().map(String::as_str); for entry in busbar_admin::METADATA.iter().copied().chain(added) { stdout.push_str(entry); stdout.push('\n'); } (stdout, stderr, code) }
}

/// `--list-plugins`: the plugins directory's inventory under the config's `plugins:` block, from the manifests
/// alone (nothing is loaded, nothing written). Informational: it succeeds over untrusted or invalid tarballs.
fn list_plugins(argv: &Argv) -> (String, String, u8) {
    let path = busbar_config::locate(argv.config.as_deref());
    let listed = busbar_config::load(&path, argv.providers.as_deref())
        .map_err(|refusal| refusal.to_string())
        .and_then(|settled| {
            busbar_host::image::dir::inventory(&settled.plugins)
                .map_err(|why| Refusal::new(6010, why).to_string())
        });
    match listed {
        Ok(text) => (text, String::new(), 0),
        Err(why) => (String::new(), format!("[error] {why}\n"), FAILURE),
    }
}

/// `--restore <config.yaml>`: direct operators to the standalone rollback command.
fn restore_config(argv: &Argv) -> (String, String, u8) {
    let usage = |msg: &str| {
        let body = format!("[error] {}\n", Refusal::new(9102, msg));
        (String::new(), body, USAGE)
    };
    if argv.words.len() > 2 || (argv.words.len() == 2 && argv.config.is_some()) {
        return usage("--restore accepts exactly one <config.yaml>; try 'busbar --help'");
    }
    let word = argv.words.get(1).map(String::as_str);
    let Some(target) = word.or(argv.config.as_deref()) else {
        return usage("--restore requires <config.yaml>; try 'busbar --help'");
    };
    let refusal = Refusal::new(9102, format!("run `busbar-migrate --restore {target}`"));
    (String::new(), format!("[error] {refusal}\n"), FAILURE)
}

fn prepare_transition(
    rows: &[Linked],
    argv: &Argv,
) -> Result<(busbar_config::Settled, Vec<busbar_host::Image>), Refusal> {
    let settled = busbar_config::load(
        &busbar_config::locate(argv.config.as_deref()),
        argv.providers.as_deref(),
    )?;
    let mut images = crate::admit_all(rows)?;
    if settled.plugins.enabled {
        busbar_host::image::dir::preflight(&settled.plugins, &images)
            .map_err(|w| Refusal::new(9007, w))?;
        let start = u32::try_from(images.len()).unwrap_or(0);
        images.extend(busbar_host::image::dir::load_ready(
            &settled.plugins,
            start,
            &images,
            &busbar_host::image::dir::LoadFloors::default(),
        )?);
        busbar_engine::transition::verify_release_pins(&images)?;
    }
    Ok((settled, images))
}

/// `--principal-transition`: dispatches to `busbar_engine::transition::run`.
fn principal_transition(rows: &[Linked], build: Build, argv: &Argv) -> (String, String, u8, bool) {
    let (settled, images) = match prepare_transition(rows, argv) {
        Ok(pair) => pair,
        Err(r) => return (String::new(), format!("[error] {r}\n"), FAILURE, false),
    };
    let [input, action, attestation, bootstrap] = &argv.transition;
    let res = busbar_engine::transition::run(
        &images,
        &settled,
        input.as_deref().unwrap_or_default(),
        action.as_deref().unwrap_or_default(),
        attestation.as_deref(),
        bootstrap.as_deref(),
    );
    if res.should_serve {
        let code = crate::boot::serve_with_store(rows, build, argv, res.store);
        return (String::new(), String::new(), code, true);
    }
    (res.stdout, res.stderr, res.code, false)
}

impl_one! { fn unrecognized(word: &str) -> (String, String, u8) { let text = format!("unrecognized argument '{word}'; try 'busbar --help'"); (String::new(), format!("[error] {}\n", Refusal::new(9101, text)), USAGE) } }

/// The process's command line: answers what needs no configuration and refuses the rest.
pub(crate) fn run(linked: &[Linked], build: Build, args: &[String]) -> ExitCode {
    let argv = Argv::parse(args);
    let (stdout, mut stderr, mut code) =
        match (argv.usage(), argv.words.first().map(String::as_str)) {
            (Err(text), _) => (String::new(), format!("{text}\n"), USAGE),
            (Ok(true), _) => {
                let (out, err, code, served) = principal_transition(linked, build, &argv);
                if served {
                    return ExitCode::from(code);
                }
                (out, err, code)
            }
            (_, Some(word)) if argv.words.len() > 1 && ALONE.split(' ').any(|w| w == word) => {
                unrecognized(&argv.words[1])
            }
            (_, Some("--version" | "-V")) => (crate::version_text(build, linked), String::new(), 0),
            (_, Some("--build-info")) => (format!("{}\n", build.info), String::new(), 0),
            (_, Some("--help" | "-h")) => (help(), String::new(), 0),
            (_, Some("--generate-signing-key")) => signing_key(),
            (_, Some("--validate")) => crate::boot::validate(linked, &argv),
            (_, Some("--print-metadata-blocklist")) => metadata_blocklist(&argv),
            (_, Some("--list-plugins")) => list_plugins(&argv),
            (_, Some("--restore")) => restore_config(&argv),
            (_, None) => {
                let code = crate::boot::serve_with_store(linked, build, &argv, None);
                return ExitCode::from(code);
            }
            (_, Some(word)) => unrecognized(word),
        };
    crate::self_test_passed();
    let mut out = std::io::stdout().lock();
    if let Err(error) = out.write_all(stdout.as_bytes()).and_then(|()| out.flush()) {
        let _ = writeln!(stderr, "[error] cannot write to stdout: {error}");
        code = code.max(FAILURE);
    }
    let _ = std::io::stderr().lock().write_all(stderr.as_bytes());
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Argv {
        Argv::parse(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
    }

    fn usage(args: &[&str]) -> Result<bool, String> {
        parse(args).usage()
    }

    #[test]
    fn options_take_their_values_in_every_spelling() {
        let argv = parse(&[
            "-c",
            "a.yaml",
            "--providers=p.yaml",
            "--config-only",
            "--validate",
        ]);
        assert_eq!(argv.config.as_deref(), Some("a.yaml"));
        assert_eq!(argv.providers.as_deref(), Some("p.yaml"));
        assert!(argv.config_only);
        assert_eq!(argv.words, ["--validate"]);
        assert_eq!(argv.refusal, None);
        assert_eq!(parse(&["--config=x"]).config.as_deref(), Some("x"));
    }

    #[test]
    fn a_missing_empty_or_flag_like_value_is_refused() {
        for args in [
            &["--config"][..],
            &["-c"],
            &["--providers"],
            &["--config", "--version"],
            &["--config="],
            &["--validate", "--config"],
        ] {
            let refused = usage(args).expect_err("refused");
            assert!(refused.contains(PATH_VALUES), "{args:?}: {refused}");
            assert!(refused.starts_with("[error] BUSBAR-9102: "), "{refused}");
        }
        assert_eq!(parse(&["--log"]).refusal, Some(LOG_VALUE));
        assert_eq!(
            parse(&["-c=x"]).refusal,
            Some("use -c <path> or --config=<path>")
        );
    }

    #[test]
    fn removed_flags_name_config_only_in_any_position() {
        for args in [
            &["--safe-mode"][..],
            &["--validate", "--safe-mode"],
            &["--config-only", "--safe-mode"],
        ] {
            let refused = usage(args).expect_err("refused");
            assert_eq!(
                refused,
                "busbar: the flag '--safe-mode' is removed, use --config-only. Try 'busbar --help'."
            );
        }
        assert!(usage(&["--ignore-overlay"])
            .expect_err("refused")
            .contains("'--ignore-overlay' is removed"));
    }

    #[test]
    fn stdio_is_stated_once_and_combines_with_no_command() {
        assert_eq!(
            parse(&["--stdio", "--stdio"]).refusal,
            Some("--stdio is given more than once")
        );
        assert_eq!(
            parse(&["--stdio=1"]).refusal,
            Some("--stdio takes no value")
        );
        assert!(usage(&["--stdio", "--validate"])
            .expect_err("refused")
            .contains("does not combine with '--validate'"));
        assert_eq!(usage(&["--stdio", "-c", "x"]), Ok(false));
    }

    #[test]
    fn a_principal_transition_owns_the_command_line() {
        assert_eq!(
            usage(&[
                "--principal-transition",
                "-",
                "--transition-action",
                "inspect"
            ]),
            Ok(true)
        );
        let apply = usage(&[
            "--principal-transition",
            "p.json",
            "--transition-action",
            "apply",
        ]);
        assert!(apply
            .expect_err("refused")
            .contains("--transition-attestation is required only for apply"));
        let extra = usage(&[
            "--principal-transition",
            "-",
            "--transition-action",
            "inspect",
            "--validate",
        ]);
        assert!(extra
            .expect_err("refused")
            .contains("accepts only --config and --providers"));
        let twice = parse(&[
            "--transition-action",
            "check",
            "--transition-action",
            "check",
        ]);
        assert_eq!(twice.refusal, Some("duplicate principal transition flag"));
    }

    #[test]
    fn unknown_words_and_values_stay_words() {
        let argv = parse(&["--migrate-config", "x", "--validate=1", "--", "-Vx"]);
        assert_eq!(
            argv.words,
            ["--migrate-config", "x", "--validate=1", "--", "-Vx"]
        );
        assert_eq!(argv.usage(), Ok(false));
    }

    #[test]
    fn the_help_is_rc1s_text() {
        let help = help();
        assert!(help.starts_with(&format!(
            "busbar {}\n\nUSAGE:\n",
            busbar_artifact_verifier::metadata::release::RELEASE
        )));
        assert!(help.contains("\n    --config-only       boot from the config file alone"));
        assert!(help.contains("(the Store overlay is left untouched)\n\nENDPOINTS (once running"));
        assert!(help.contains("[--fresh-record-bootstrap <bootstrap.json>]"));
        // `/metrics` is served by the admin listener alone.
        let (data, admin) = help
            .split_once("listen address from config.yaml `listen`):")
            .and_then(|(_, served)| served.split_once("`admin_listen`"))
            .expect("the endpoints of both listeners");
        assert!(data.contains("/stats") && !data.contains("/metrics"));
        assert!(admin.contains("/metrics"));
        assert!(help.ends_with(
            "healthz\n\nDocs: https://getbusbar.com   ·   Source: https://github.com/GetBusbar/busbar\n"
        ));
    }

    #[test]
    fn the_signing_key_is_64_hex_and_the_guide_names_no_key() {
        let (key, guide, code) = signing_key();
        assert_eq!(code, 0);
        assert_eq!(key.trim_end().len(), 64);
        assert!(key.trim_end().bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!guide.contains(key.trim_end()));
        assert!(guide.starts_with("\n# ed25519 signing key") && guide.ends_with("virtual key.\n"));
    }

    #[test]
    fn fix1_the_guide_writes_the_key_file_for_its_owner_alone() {
        let (_, guide, _) = signing_key();
        let line = guide
            .lines()
            .find(|line| line.contains("--generate-signing-key >"))
            .expect("the guide writes the key to a file");
        assert!(line.contains("umask 077"), "{line}");
    }

    #[test]
    fn fix1_a_word_after_a_command_that_takes_none_is_refused() {
        let build = Build {
            info: "",
            package: "busbar",
            retired_header: None,
            plane_names: &[],
        };
        let args = ["--print-metadata-blocklist", "--confg"].map(str::to_owned);
        assert_eq!(
            format!("{:?}", run(&[], build, &args)),
            format!("{:?}", ExitCode::from(USAGE))
        );
    }
}
