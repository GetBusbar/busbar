// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel::{config, config_validate, diagnostics};
use busbar_kernel::{DEFAULT_CONFIG_PATH, ENV_CONFIG};

use crate::{build_info_line, distribution_line};

const EXIT_SUCCESS: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

const OPTION_VERSION: &str = "--version";
const OPTION_VERSION_SHORT: &str = "-V";
const OPTION_BUILD_INFO: &str = "--build-info";
const OPTION_METADATA_BLOCKLIST: &str = "--print-metadata-blocklist";
const OPTION_VALIDATE: &str = "--validate";
const OPTION_GENERATE_SIGNING_KEY: &str = "--generate-signing-key";
const OPTION_LIST_PLUGINS: &str = "--list-plugins";
const OPTION_HELP: &str = "--help";
const OPTION_HELP_SHORT: &str = "-h";
const OPTION_CONFIG: &str = "--config";
const OPTION_CONFIG_SHORT: &str = "-c";
const OPTION_PROVIDERS: &str = "--providers";
const OPTION_STDIO: &str = "--stdio";
/// `--log <filter>`: the console log filter for this run, over config.yaml's `log:`.
const OPTION_LOG: &str = "--log";
const LOG_VALUE: &str = "--log requires a filter value, e.g. --log debug";
/// `--store-kit` (DES-STOREKIT r2): the harness build's store-kit runner; absent from a shipped build.
#[cfg(feature = "test-harness")]
const OPTION_STORE_KIT: &str = "--store-kit";
const PATH_VALUES: &str = "configuration path flags require explicit values";

const HELP_HEAD: &str = "

USAGE:
    busbar [-c <path>] [--providers <path>]
                        run the gateway (configured via environment + YAML; the two optional flags
                        point busbar at its config.yaml / providers.yaml — see CONFIG INPUTS below)
    busbar --stdio [-c <path>] [--providers <path>]
                        serve the one configured plane line route on THIS PROCESS's stdin/stdout
                        instead of binding any listener, for a host that runs busbar as a child
                        process. stdout carries only that route's lines; every log goes to stderr.
                        Refused (exit 1) unless exactly one admitted plane serves a line route.
                        With a configured `auth.chain`, BUSBAR_<INSTANCE>_STDIO_CREDENTIAL must
                        carry a credential the chain admits; the whole session runs as that key
    busbar --help       print this help
    busbar --version    print the version (and the build-provenance stamp)
    busbar --build-info print the build-provenance stamp alone (profile / opt-level / lto /
                        debug-assertions / pgo / target / target-cpu) — how this binary was built,
                        for correlating a perf number to a build and for CI's build-parity gate
    busbar --validate   parse + validate config.yaml/providers.yaml AND every plugin manifest
                        (structure, signature/trust, conflicts, abi, version floors) and exit
                        (0 = offline checks passed, 1 = errors); no server or network;
                        no application Store opening or overlay recovery. Authorized native
                        grammar/check callbacks may run. Passing does not guarantee boot,
                        plugin readiness or backend reachability
    busbar --list-plugins
                        manifest-only inventory of the plugins dir (name/alias/kind/version,
                        signature verdict, load status + exact reason); never loads plugin code
    busbar --principal-transition <spec-or-plan.json>
           --transition-action inspect|prepare|check|apply|verify|initialize-fresh|
                               initialize-fresh-and-serve|reauthorize
           [--transition-attestation <attestation.json>]
                        principal maintenance using the configured Store.
                        inspect requires --principal-transition - (no input) and prints only
                        config, key, group, overlay and receipt hashes plus admitted auth bindings.
                        prepare reads a specification and prints a plan; initialize-fresh reads
                        a namespace creation receipt. apply requires a fresh cold attestation.
                        initialize-fresh-and-serve requires an explicit exclusive ephemeral-instance
                        creation receipt, initializes that opened Store, then runs ordinary boot.
                        All other actions exit after maintenance; initialize-fresh requires a
                        durable namespace witness and never authorizes an ephemeral instance.
                        reauthorize requires explicit evidence that a new artifact/settings
                        vector leaves all principal outputs unchanged; never infers issuer continuity.
    busbar --restore <config.yaml>
                        restore the authenticated 1.5.5 rollback copy using the external key
                        named by BUSBAR_MIGRATION_RECOVERY_KEY_FILE, then exit.
    busbar --generate-signing-key
                        mint a fresh ed25519 signing key (64 hex chars) to stdout with a paste-
                        ready auth.signing_key snippet on stderr; ZERO side effects, nothing is
                        written — you place it in config.yaml (or wire it as a shared secret)
    busbar --print-metadata-blocklist
                        print the effective cloud-metadata SSRF denylist and exit

CONFIG INPUTS:
    -c, --config <path> path to config.yaml. Precedence: this flag > BUSBAR_CONFIG env >
                        /etc/busbar/config.yaml (default). Accepts `-c <path>`, `--config <path>`,
                        and `--config=<path>`.
    --providers <path>  path to providers.yaml, the providers library document (named upstream
                        connections any plane may reference). Precedence: this flag > `providers_file:` in
                        config.yaml > providers.yaml next to the resolved config.yaml (default).
                        Accepts `--providers <path>` and `--providers=<path>`.

ENVIRONMENT:
    BUSBAR_CONFIG       path to config.yaml     (default: /etc/busbar/config.yaml; overridden by
                        -c/--config)

LOGGING:
    --log <filter>      the console log filter for this run; overrides config.yaml `log:` (which is
                        reloadable) and a reload does not replace it. A filter is one level
                        (off|error|warn|info|debug|trace) or comma-separated target=level
                        directives, e.g. busbar=debug,hyper=warn (default: info). A filter that
                        does not read is a warning and info. RUST_LOG is not read.

Flags:
    --config-only       boot from the config file alone: the admin overlay is not read at boot
                        (the Store overlay is left untouched)
";

const HELP_ENDPOINTS_HEAD: &str = "
ENDPOINTS (once running, listen address from config.yaml `listen`):
";

const HELP_TAIL: &str = "    GET  /stats  /livez  /readyz  /healthz  /metrics

Docs: https://getbusbar.com   ·   Source: ";

/// The source repository the help points at: the package manifest's `repository` field (data the
/// build declares), not a literal in core.
const HELP_SOURCE: &str = env!("CARGO_PKG_REPOSITORY");

/// The command-line help. Core owns the whole CLI (owner ruling 2026-11-17; WP1-GAP r3 §1.1): no
/// plugin states a row, so the help reads no plugin, file or configuration.
pub(crate) fn render_help(ver: &str) -> String {
    format!("busbar {ver}{HELP_HEAD}{HELP_ENDPOINTS_HEAD}{HELP_TAIL}{HELP_SOURCE}\n")
}

pub(crate) enum Parsed {
    Exit(i32),
    /// `--validate`: `main` awaits [`validate_config_command`] under its one validation runtime.
    Validate,
    Serve,
}

/// The command line, read once by one lexopt parser. Every option takes its own value, so a value
/// spelled like a flag (`--config --providers`) is never read as one.
#[derive(Default)]
pub(crate) struct Argv {
    pub(crate) config: Option<String>,
    pub(crate) providers: Option<String>,
    /// `--providers` was on the command line. `providers` may instead hold a 1.5.5 launcher's
    /// `BUSBAR_PROVIDERS` path, which is not the flag (1.5.5 had none).
    providers_flag: bool,
    pub(crate) ignore_overlay: bool,
    /// `--stdio`: serve the one configured plane line route on stdin/stdout (WP1-GAP r3 §1.3).
    pub(crate) stdio: bool,
    /// `--log <filter>`: this run's console log filter, as given; read by the logging install.
    pub(crate) log: Option<String>,
    /// Every other argument, in order: the first one is the command.
    pub(crate) words: Vec<String>,
    /// The principal-transition values, in `principal_transition::FLAGS` order.
    pub(crate) transition: [Option<String>; 4],
    /// The first malformed option; nothing runs past it.
    pub(crate) refusal: Option<&'static str>,
}

impl Argv {
    /// Whether `--providers` was given (1.5.5 had no such flag).
    pub(crate) fn providers_flag_given(&self) -> bool {
        self.providers_flag
    }

    pub(crate) fn parse(args: impl IntoIterator<Item = impl Into<std::ffi::OsString>>) -> Self {
        use super::principal_transition::{FLAGS, INPUT_FLAG};
        let mut parser = lexopt::Parser::from_args(args);
        let mut argv = Self::default();
        loop {
            // `--` and short clusters (`-cfoo`, `-c=x`, `-Vx`) stay whole words, as they always were.
            let whole = parser.try_raw_args().and_then(|mut raw| {
                raw.next_if(|arg| {
                    let arg = arg.as_encoded_bytes();
                    arg == b"--" || (arg.len() > 2 && arg[0] == b'-' && arg[1] != b'-')
                })
            });
            let name = match whole {
                Some(word) => word.to_string_lossy().into_owned(),
                None => match parser.next() {
                    Ok(Some(lexopt::Arg::Short(short))) => format!("-{short}"),
                    Ok(Some(lexopt::Arg::Long(long))) => format!("--{long}"),
                    Ok(Some(lexopt::Arg::Value(word))) => word.to_string_lossy().into_owned(),
                    _ => break,
                },
            };
            match (name.as_str(), FLAGS.iter().position(|flag| *flag == name)) {
                (_, Some(slot)) => {
                    let refusal = "principal transition flags require explicit values";
                    let value = argv.value(&mut parser, refusal, name == INPUT_FLAG);
                    if argv.transition[slot].replace(value).is_some() {
                        argv.refusal
                            .get_or_insert("duplicate principal transition flag");
                    }
                }
                (OPTION_CONFIG | OPTION_CONFIG_SHORT, _) => {
                    argv.config = Some(argv.value(&mut parser, PATH_VALUES, false));
                }
                (OPTION_PROVIDERS, _) => {
                    argv.providers = Some(argv.value(&mut parser, PATH_VALUES, false));
                    argv.providers_flag = true;
                }
                (OPTION_LOG, _) => {
                    let value = argv.value(&mut parser, LOG_VALUE, false);
                    if argv.log.replace(value).is_some() {
                        argv.refusal.get_or_insert("--log is given more than once");
                    }
                }
                (OPTION_STDIO, _) => {
                    // B-N9: `--stdio` takes no value and is stated once; either is a usage refusal.
                    if parser.optional_value().is_some() {
                        argv.refusal.get_or_insert("--stdio takes no value");
                    } else if argv.stdio {
                        argv.refusal
                            .get_or_insert("--stdio is given more than once");
                    }
                    argv.stdio = true;
                }
                _ => match parser.optional_value() {
                    Some(value) => argv
                        .words
                        .push(format!("{name}={}", value.to_string_lossy())),
                    None if name == crate::OPTION_CONFIG_ONLY => argv.ignore_overlay = true,
                    None => {
                        if name.starts_with("-c=") {
                            argv.refusal
                                .get_or_insert("use -c <path> or --config=<path>");
                        }
                        argv.words.push(name);
                    }
                },
            }
        }
        argv
    }

    /// The option's value; a missing, empty, non-UTF-8 or flag-like one is refused.
    fn value(&mut self, parser: &mut lexopt::Parser, refusal: &'static str, dash: bool) -> String {
        let value = parser
            .value()
            .ok()
            .and_then(|value| value.into_string().ok());
        let value = value.unwrap_or_default();
        if value.is_empty() || (value.starts_with('-') && !(dash && value == "-")) {
            self.refusal.get_or_insert(refusal);
        }
        value
    }
}

/// This process's command line.
pub(crate) fn argv() -> &'static Argv {
    static ARGV: std::sync::OnceLock<Argv> = std::sync::OnceLock::new();
    ARGV.get_or_init(|| argv_with_env(std::env::args_os().skip(1), |n| std::env::var_os(n)))
}

/// The command line, then a 1.5.5 launcher's environment folded in under it.
pub(crate) fn argv_with_env(
    args: impl IntoIterator<Item = impl Into<std::ffi::OsString>>,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Argv {
    let mut argv = Argv::parse(args);
    // A 1.5.5 launcher's catalog path, read as 1.5.5 read it, unless the command line names one.
    if argv.providers.is_none() {
        argv.providers = crate::root::retired_env::providers_path(env);
    }
    argv
}

/// Explicit informational commands exit; ordinary startup owns data upgrades.
pub(crate) fn handle_cli_flags() -> Parsed {
    let argv = argv();
    if let Some(code) = early_cli_flags_of(argv) {
        return Parsed::Exit(code);
    }
    // `--validate` opens the linked secret and auth instances: it is one async judgement that
    // `main` runs under the process's runtime entry, never a runtime of its own here.
    if usage(argv) == Ok(false) && argv.words.first().map(String::as_str) == Some(OPTION_VALIDATE) {
        return Parsed::Validate;
    }
    ordinary_cli_flags_of(argv).map_or(Parsed::Serve, Parsed::Exit)
}

/// The exiting arms that need no plugin state (WP1-GAP r3 §1.2, B-N1, B2): usage refusals,
/// `--help`, `--version`, `--build-info` and `--generate-signing-key`. `main` runs them before any
/// plugin image is scanned, any file or configuration is read and any diagnostic catalogue is
/// registered, so an unreadable plugins dir or a missing config cannot change their answer.
pub(crate) fn early_cli_flags() -> Option<i32> {
    early_cli_flags_of(argv())
}

pub(crate) fn early_cli_flags_of(argv: &Argv) -> Option<i32> {
    match usage(argv) {
        Err(code) => return Some(code),
        Ok(true) => return None,
        Ok(false) => {}
    }
    match argv.words.first().map(String::as_str) {
        Some(OPTION_VERSION | OPTION_VERSION_SHORT) => {
            // CRYPTO-SEAM §2.4, ENT-AUDIT-A8 §2.1 (#287): the backend NAME and its module identity, verbatim.
            println!(
                "busbar {} (crypto: {}; module: {})",
                busbar_contract::release::RELEASE,
                busbar_contract::crypto::BACKEND,
                busbar_contract::crypto::module_version()
            );
            println!("build: {}", build_info_line());
            println!("{}", distribution_line());
            Some(EXIT_SUCCESS)
        }
        Some(OPTION_BUILD_INFO) => {
            println!("{}", build_info_line());
            Some(EXIT_SUCCESS)
        }
        Some("--restore") => {
            let [_, config] = argv.words.as_slice() else {
                eprintln!("usage: busbar --restore <config.yaml>");
                return Some(EXIT_USAGE);
            };
            if argv.config.is_some() || argv.providers.is_some() || argv.ignore_overlay {
                eprintln!("usage: busbar --restore <config.yaml>");
                return Some(EXIT_USAGE);
            }
            let Some(key) = std::env::var_os(busbar_migrate::RECOVERY_KEY_FILE) else {
                eprintln!(
                    "set {} to the external recovery key file",
                    busbar_migrate::RECOVERY_KEY_FILE
                );
                return Some(EXIT_FAILURE);
            };
            match busbar_migrate::restore_original(
                std::path::Path::new(config),
                std::path::Path::new(&key),
            ) {
                Ok(()) => Some(EXIT_SUCCESS),
                Err(refusal) => {
                    eprintln!("{refusal}");
                    Some(EXIT_FAILURE)
                }
            }
        }
        Some(OPTION_GENERATE_SIGNING_KEY) => Some(generate_signing_key_command()),
        Some(OPTION_HELP | OPTION_HELP_SHORT) => {
            print!("{}", render_help(busbar_contract::release::RELEASE));
            Some(EXIT_SUCCESS)
        }
        _ => None,
    }
}

/// The command line's shape. `Err` is the usage status, already reported; `Ok(true)` means a
/// maintenance mode owns the whole command line and boot runs it once the Store is open.
/// Flags 1.6 removed in favour of `--config-only`; each is a usage error that names it.
const REMOVED_FLAGS: [&str; 2] = ["--safe-mode", "--ignore-overlay"];

fn usage(argv: &Argv) -> Result<bool, i32> {
    match super::principal_transition::command(argv) {
        Ok(Some(_)) => return Ok(true),
        Ok(None) => {}
        Err(error) => {
            eprintln!(
                "[error] {}",
                diagnostics::coded::cli_invalid_arguments(error)
            );
            return Err(EXIT_USAGE);
        }
    }
    // B-N9: `--stdio` serves; it never combines with a command that exits.
    if let (true, Some(word)) = (argv.stdio, argv.words.first()) {
        let reason = format!("--stdio serves and does not combine with '{word}'");
        eprintln!(
            "[error] {}",
            diagnostics::coded::cli_invalid_arguments(reason.as_str())
        );
        return Err(EXIT_USAGE);
    }
    for removed in REMOVED_FLAGS {
        if argv.words.iter().any(|a| a == removed) {
            eprintln!(
                "busbar: the flag '{removed}' is removed, use --config-only. Try 'busbar --help'."
            );
            return Err(EXIT_USAGE);
        }
    }
    Ok(false)
}

/// The exiting arms that read the start grammar, the plugins dir or the configuration; they run
/// after the start scan. The unknown-argument refusal stays here (B2).
fn ordinary_cli_flags_of(argv: &Argv) -> Option<i32> {
    if usage(argv) != Ok(false) {
        return None;
    }
    match argv.words.first().map(String::as_str) {
        None => None,
        Some(OPTION_METADATA_BLOCKLIST) => {
            if let Some(refusal) = crate::root::boot::start_refusal() {
                eprintln!("[error] {}", diagnostics::BOOT_FATAL_ERROR.coded(refusal));
                return Some(EXIT_FAILURE);
            }
            let mut entries = config_validate::metadata_enforced_entries();
            let config_path = resolve_config_path(argv.config.as_deref());
            // Old settings are migrated, never refused (UD-66): an unstamped (1.5.5) config.yaml is
            // read as the document boot's upgrade plans in memory; nothing is written, and the plan's
            // report is not printed (stdout is the denylist alone). A refused plan leaves the file as
            // written, whose read then fails into the warning below.
            let path = std::path::Path::new(&config_path);
            let _ = crate::root::migrate::plan_for_validate(
                path,
                argv.providers_flag_given(),
                false,
                "read",
            );
            if path.exists() {
                // Read as `--list-plugins` reads it: the held plan in place of the file, typed under
                // the grammar process start judged (the planes' sections among it).
                match inventory_read(
                    path,
                    argv.providers.as_deref().map(std::path::Path::new),
                    config::EnvSubst::Strict,
                ) {
                    Ok(loaded) => {
                        if let Some(sec) = loaded.deploy.security {
                            entries.extend(sec.blocked_metadata_hosts);
                        }
                    }
                    Err(_) => {
                        eprintln!(
                            "warning: {}",
                            diagnostics::CLI_METADATA_BLOCKLIST_CONFIG_UNREADABLE.coded(
                                format_args!(
                                    "config at {config_path} did not parse; printing the built-in \
                                     metadata denylist only (security.blocked_metadata_hosts \
                                     skipped). Run busbar normally to see the parse error"
                                )
                            )
                        );
                    }
                }
            }
            for entry in entries {
                println!("{entry}");
            }
            Some(EXIT_SUCCESS)
        }
        Some(OPTION_LIST_PLUGINS) => Some(list_plugins_command()),
        #[cfg(feature = "test-harness")]
        Some(OPTION_STORE_KIT) => Some(super::store_kit_run::command(&argv.words[1..])),
        Some(other) => {
            eprintln!(
                "[error] {}",
                diagnostics::coded::cli_unrecognized_argument(other)
            );
            Some(EXIT_USAGE)
        }
    }
}

/// A refusal that carries a list: the coded head line (`[error] BUSBAR-NNNN: <head>. See <link>`)
/// and one `  - <item>` line per error, each item already carrying its own code and link.
fn refusal_list(
    code: &busbar_contract::diagnostic::Diagnostic,
    head: &str,
    items: &[String],
) -> String {
    let mut out = format!("[error] {}", code.coded(head));
    for item in items {
        out.push_str("\n  - ");
        out.push_str(item);
    }
    out
}

/// What `--validate`'s offline judgement established about the authored (unmigrated) bytes.
pub(crate) struct Validated {
    pub cfg: config::RootCfg,
    /// The loaded documents; the overlay document has already been merged into `cfg`.
    pub loaded: busbar_kernel::LoadedConfig,
    /// `config_validate::check`'s registry.
    pub registry: std::sync::Arc<dyn busbar_contract::plugin_rows::PluginRows>,
    /// The warning lines the resolution raised that `--validate` prints itself: it runs before any
    /// log subscriber exists, so their log lines reach no one.
    pub said: Vec<String>,
}

/// Which step of `--validate`'s judgement refused, with the refusal it carried.
#[derive(Debug)]
pub(crate) enum ValidateRefusal {
    /// Process start refused the plugins directory: boot refuses the same condition with the same
    /// code and message.
    Start(String),
    /// `load_config_from_disk` refused the files.
    Load(String),
    /// `config::resolve` refused the loaded documents.
    Resolve(Vec<String>),
    /// `config_validate::check` refused the resolved configuration.
    Check(config_validate::Refusal),
}

impl ValidateRefusal {
    /// The coded refusal `--validate` prints for this outcome.
    pub(crate) fn render(&self) -> String {
        match self {
            Self::Start(e) => format!("[error] {}", diagnostics::BOOT_FATAL_ERROR.coded(e)),
            Self::Load(e) => format!(
                "[error] {}",
                diagnostics::CLI_VALIDATE_CONFIG_INVALID.coded(e)
            ),
            Self::Resolve(errs) => refusal_list(
                &diagnostics::CLI_VALIDATE_CONFIG_INVALID,
                "config errors",
                errs,
            ),
            Self::Check(config_validate::Refusal::Config(errs)) => refusal_list(
                &diagnostics::CLI_VALIDATE_CONFIG_INVALID,
                "config validation failed",
                errs,
            ),
            Self::Check(config_validate::Refusal::Root(e)) => refusal_list(
                &diagnostics::CLI_VALIDATE_CONFIG_INVALID,
                "config validation failed",
                std::slice::from_ref(e),
            ),
            Self::Check(config_validate::Refusal::Plugins(e)) => format!(
                "[error] {}",
                diagnostics::CLI_VALIDATE_PLUGIN_PREFLIGHT_FAILED.coded(e)
            ),
            Self::Check(config_validate::Refusal::Unresolved(e)) => format!(
                "[error] {}",
                diagnostics::CLI_VALIDATE_CONFIG_INVALID.coded(e)
            ),
        }
    }
}

/// `--validate`'s offline judgement of the authored bytes: load, overlay, resolve, overlay merge
/// and `config_validate::check`. Reads files only; never opens a Store or loads plugin code.
/// Runs on a multi-thread runtime: `check`'s synchronous secret reads dispatch onto its worker.
pub(crate) async fn validate_judged(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
) -> Result<Validated, ValidateRefusal> {
    if let Some(validated) = validate_read(config_path, providers_override, ignore_overlay).await? {
        return Ok(validated);
    }
    // The held upgrade now carries step 5's operator token digest: judge that document, read again.
    validate_read(config_path, providers_override, ignore_overlay)
        .await?
        .ok_or_else(|| {
            ValidateRefusal::Load(
                "the upgraded config.yaml changed twice while it was judged".to_owned(),
            )
        })
}

/// One read and judgement of [`validate_judged`]. `None` when the held 1.5.5 upgrade had its admin
/// token digest applied once the secret instances opened ([`crate::root::migrate::digest_held`]):
/// what was read is not the document boot writes, so the caller reads again.
async fn validate_read(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
) -> Result<Option<Validated>, ValidateRefusal> {
    if let Some(refusal) = crate::root::boot::start_refusal() {
        return Err(ValidateRefusal::Start(refusal));
    }
    // Read under the boot's own rules: the start stage's native image prepare supplies the grammar (the linked
    // secret images' shorthand and sources), as every boot read does. The kernel's default rules prepare no
    // image, so `{ env: .. }` was refused here (BUSBAR-3121) while the same config booted.
    let process = crate::root::boot::images::process().map_err(ValidateRefusal::Load)?;
    let rules = crate::root::boot_app::ConfigRules { process };
    let mut loaded = busbar_kernel::load_config_from_disk_judged(
        config_path,
        providers_override,
        ignore_overlay,
        config::EnvSubst::Lenient,
        &rules,
    )
    .map_err(ValidateRefusal::Load)?;
    let unset_env_vars = loaded.unset_env_vars.clone();

    let process = crate::root::boot::images::process().map_err(ValidateRefusal::Load)?;
    let images = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&loaded.deploy.plugins),
    )
    .map_err(|refusal| ValidateRefusal::Load(refusal.0))?;
    // The full resolution reads references (an export sink's `{ env: .. }` settings among them)
    // through the kernel's secret axis, so the linked secret instances open first, over the
    // Store-bootstrap projection of the file as boot's step 2a opens them before boot resolves
    // (1.5.5 resolved these at validate and boot alike). They close once the resolution is made;
    // the judgement below opens its own over the resolved configuration.
    let base =
        crate::root::boot_app::store_bootstrap(&loaded.deploy).map_err(ValidateRefusal::Resolve)?;
    // Boot requires an admitted Store image before opening its bootstrap instances. Apply the
    // same admission here so an unknown module is reported even if later policy checks fail. The
    // plugin preflight's store steps answer first, so the refusal names its precise cause (the
    // `plugins.enabled` switch, the archive's trust verdict, a plugin of another kind), coded as
    // the preflight's refusal is (BUSBAR-6009).
    busbar_kernel::preflight::store_preflight(base.store.as_ref(), &loaded.deploy.plugins)
        .map_err(|e| ValidateRefusal::Check(config_validate::Refusal::Plugins(e)))?;
    images
        .store_identity(&base)
        .map_err(ValidateRefusal::Load)?;
    let base_guard = crate::root::connector::dest_judge(&base).guard().clone();
    let resolving = crate::root::min3_boot::ValidateOpened::open(
        &process,
        images.images.clone(),
        &base,
        base_guard,
    )
    .await
    .map_err(ValidateRefusal::Load)?;
    // The operator token migration: boot's step 5 resolves a 1.5.5 operator `token:` through these instances
    // and writes its digest before the stamped document is judged; `--validate` judges that document.
    if crate::root::migrate::digest_held().map_err(ValidateRefusal::Load)? {
        drop(resolving);
        return Ok(None);
    }

    if let Some(doc) = loaded.overlay_doc.as_ref() {
        config::overlay::apply_root_to_deploy(&mut loaded.deploy, doc)
            .map_err(ValidateRefusal::Load)?;
    }
    let (resolved, mut said) = config::resolve_saying(&loaded.deploy, &loaded.defs);
    drop(resolving);
    let mut cfg = resolved.map_err(ValidateRefusal::Resolve)?;

    if let Some(doc) = loaded.overlay_doc.take() {
        config::overlay::merge_into(&mut cfg, doc);
    }
    // A hosted login boot leaves unserved for want of a pinned origin (BUSBAR-3177): the line boot's
    // bind warns, judged by each image's describe (its login kind) without opening an instance.
    let described = |module: &str| {
        let identity = images.images.identity_of(module)?;
        let described = images.images.described(&identity)?;
        Some((described.methods, described.facts))
    };
    said.extend(busbar_kernel::auth::login::unserved_at_validate(
        cfg.auth.as_ref(),
        &described,
    ));

    let destination_guard = |c: &config::RootCfg| {
        // The composition root's offline rules boot's build runs (public_url among them), so
        // `--validate` refuses what boot refuses.
        crate::root::door_steps::offline_root_rules(c).map_err(|errors| errors.join("\n  - "))?;
        crate::root::connector::guard_for(&c.destinations())?;
        crate::root::connector::trust_store_of(&c.outbound_tls)
            .map(|_| ())
            .map_err(|errors| errors.join("\n  - "))
    };
    // LEDGER S-R38 (P077): the linked secret instances (env, file) open offline as boot's step 2a opens them,
    // so every reference boot resolves through them resolves here too (`resolve_builtins` below), and each
    // provider credential is judged by its auth image's `open` as boot judges it. The caller's runtime drives
    // the opens and every later resolution; the opened instances close when this function returns.
    let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
    let opened =
        crate::root::min3_boot::ValidateOpened::open(&process, images.images.clone(), &cfg, guard)
            .await
            .map_err(ValidateRefusal::Load)?;
    // The native secret images the start stage prepared (WP3 step 2): one source for every reader.
    let checked = config_validate::check(
        &cfg,
        config_validate::Check {
            plugins: &loaded.deploy.plugins,
            unset_env_vars: &unset_env_vars,
            root: &destination_guard,
            fetch: None,
            resolve_builtins: true,
            secret_axis: Some(&crate::root::native_secrets::NATIVE),
        },
    );
    let registry = match checked {
        Ok(registry) => registry,
        // The semantic pass lists every error at once; the export images' own settings refusals
        // (boot's) are listed with them, after the limits', not hidden behind them.
        Err(config_validate::Refusal::Config(mut errors)) => {
            errors.extend(opened.export_refusals(&cfg).await);
            return Err(ValidateRefusal::Check(config_validate::Refusal::Config(
                errors,
            )));
        }
        Err(other) => return Err(ValidateRefusal::Check(other)),
    };
    let mut refusals = opened.outbound_refusals(&cfg, &unset_env_vars).await;
    refusals.extend(opened.export_refusals(&cfg).await);
    // A stamped config's plane sections are judged by each plane's own check over the bag boot opens it with, so
    // `--validate` refuses what boot refuses. An unstamped (1.5.5) config's planes are converted by the upgrade
    // boot, which judges them there.
    if loaded.deploy.config_version == Some(busbar_contract::upgrade::CONFIG_FORMAT) {
        refusals.extend(opened.plane_refusals(&cfg, &images).await);
    }
    if loaded.deploy.plugins.enabled {
        said.extend(fips_validate_warnings(registry.as_ref()));
    }
    if !refusals.is_empty() {
        return Err(ValidateRefusal::Check(config_validate::Refusal::Config(
            refusals,
        )));
    }
    drop(opened);
    Ok(Some(Validated {
        cfg,
        loaded,
        registry,
        said,
    }))
}

/// The `--validate` line naming every crypto feature the linked backend refuses (A8, the engine side
/// of D8): each `alg::ALL` name `supports` answers false for, in that order, by the name the backend's
/// own refusal carries (`<alg> is not available in crypto backend <backend>`). `EXTERNAL_PLUGINS` is
/// not one (owner rule, 1 Dec): a FIPS build loads the third-party plugins `plugins.trust` admits and
/// names each as not Busbar-FIPS-attested (BUSBAR-6022). A configured feature that needs one of them
/// is refused when it is used, so the operator learns it here, before the deploy. `None`: the backend
/// refuses nothing (the software backend), and `--validate` says nothing about crypto.
pub(crate) fn refused_crypto_line(
    backend: &str,
    supports: impl Fn(&str) -> bool,
) -> Option<String> {
    let refused: Vec<&str> = busbar_contract::crypto::alg::ALL
        .iter()
        .copied()
        .filter(|name| !supports(name))
        .collect();
    if refused.is_empty() {
        return None;
    }
    Some(format!(
        "  crypto:    {backend} refuses {} (a configured feature that needs one is refused when it is used)",
        refused.join(", ")
    ))
}

pub(crate) async fn validate_config_command() -> i32 {
    for note in crate::root::retired_env::check_launch_env(|n| std::env::var_os(n)) {
        eprintln!("[warn] {note}");
    }
    let argv = argv();
    let config_path = std::path::PathBuf::from(resolve_config_path(argv.config.as_deref()));
    let ignore_overlay = argv.ignore_overlay;

    // The refusals of the stages boot runs before it reads the configuration (process start, the
    // operator credential) are boot's own: the same condition prints the same code and message here
    // as at boot.
    // Old settings are migrated, never refused: an unstamped (1.5.5) config.yaml is judged as boot
    // runs it, the document boot's migration plans in memory, and the plan's report is said. Nothing
    // is written. A refused plan is a refused configuration (BUSBAR-3015, as every --validate config
    // refusal), unless process start refused the plugins directory the plan read under: that is
    // boot's start refusal and keeps its code (BUSBAR-9007).
    match crate::root::migrate::plan_for_validate(
        &config_path,
        argv.providers_flag_given(),
        ignore_overlay,
        "validated",
    ) {
        Ok(lines) => {
            for line in lines {
                println!("migration: {line}");
            }
        }
        Err(refusal) => {
            let code = if crate::root::boot::start_refusal().is_some() {
                &diagnostics::BOOT_FATAL_ERROR
            } else {
                &diagnostics::CLI_VALIDATE_CONFIG_INVALID
            };
            eprintln!("[error] {}", code.coded(refusal));
            return EXIT_FAILURE;
        }
    }
    // As boot binds it (OPERATOR-FROM-ADMITTED-AUTH §3.4.1): a `plugins:` block in a pre-1.6 shape defers
    // the operator credential at process start, and it is judged from the planned document's block, so a
    // 1.5.5 `plugins:` block the upgrade converts is never refused as not yet converted.
    if let Err(refusal) = crate::root::auth_bindings::bind_from_planned(&config_path) {
        eprintln!("[error] {}", diagnostics::BOOT_FATAL_ERROR.coded(refusal));
        return EXIT_FAILURE;
    }

    let providers_override = crate::root::migrate::catalog_override(argv);
    let Validated {
        cfg,
        loaded,
        registry,
        said,
    } = match validate_judged(&config_path, providers_override.as_deref(), ignore_overlay).await {
        Ok(v) => v,
        Err(refusal) => {
            eprintln!("{}", refusal.render());
            return EXIT_FAILURE;
        }
    };
    let providers_path = loaded.providers_path.clone();
    let unset_env_vars = loaded.unset_env_vars.clone();

    let Some(registry) = crate::root::loader::rows::registry_arc(registry) else {
        eprintln!(
            "[error] {}",
            diagnostics::CLI_VALIDATE_PLUGIN_PREFLIGHT_FAILED
                .coded("the plugin rows are not this root's registry")
        );
        return EXIT_FAILURE;
    };

    let root = crate::root::boot::RootListens {
        listen: &cfg.listen,
        admin_listen: &cfg.admin_listen,
    };
    let stages = match crate::root::boot::validate(
        &config_path,
        &registry,
        &root,
        cfg.listen_explicit || cfg.tls.is_some(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "[error] {}",
                diagnostics::CLI_VALIDATE_PLUGIN_PREFLIGHT_FAILED.coded(e)
            );
            return EXIT_FAILURE;
        }
    };
    // Validation runs before any log subscriber exists, so the warnings boot logs would be lost; a
    // valid config still reports them: the resolution's own (an inert library entry's), then the
    // unpriced-class advisory.
    for line in &said {
        eprintln!("[warn] {line}");
    }
    for advisory in config_validate::rate_card_advisories(&cfg) {
        eprintln!(
            "[warn] {}: {advisory}",
            diagnostics::CONFIG_RATE_CARD_MISSING.banner()
        );
    }
    // Members and member groups are the planes' own: counted over every plane's resolved provider
    // catalog (a direct walk per member, a named walk per member group).
    let (members, groups) = cfg
        .grammar
        .provider_catalogs()
        .into_iter()
        .flat_map(|catalogs| catalogs.values())
        .flat_map(|plan| plan.member_sets().values())
        .fold((0usize, 0usize), |(members, groups), route| {
            match route.kind {
                busbar_kernel::plane_driver::provider_catalog::RouteKind::DirectMember(_) => {
                    (members + 1, groups)
                }
                busbar_kernel::plane_driver::provider_catalog::RouteKind::NamedMemberSet(_) => {
                    (members, groups + 1)
                }
            }
        });
    println!(
        "ok: config valid — {} provider(s), {} member(s), {} member group(s)\n  config:    {}\n  providers: {}",
        cfg.providers.len(),
        members,
        groups,
        config_path.display(),
        providers_path.display(),
    );
    if let Some(line) = refused_crypto_line(
        busbar_contract::crypto::BACKEND,
        busbar_contract::crypto::supports,
    ) {
        println!("{line}");
    }
    // R1-CHECK-ENDPOINTS points 1 and 4 (INTERFACE-MOVE row 17): per instance, which endpoint setting grants
    // private reach to which host, and what was left to the open.
    for note in busbar_plugin_loader::instance::operator_hosts::take_reach_notes() {
        use busbar_plugin_loader::instance::operator_hosts::Reach;
        let host = match &note.reach {
            Reach::Host(host) => Some(&**host),
            Reach::NotJudged => None,
        };
        println!(
            "  {}",
            config_validate::private_reach::private_reach_line(
                &note.instance,
                &note.module,
                &note.setting,
                host
            )
        );
    }
    // INTERFACE-MOVE row 26: per auth instance, where its browser login's origin comes from (a setting the
    // operator wrote, or the authorization endpoint its plugin states at open).
    for note in busbar_plugin_loader::instance::authorization::take_origin_notes() {
        use busbar_plugin_loader::instance::authorization::OriginSource;
        let (setting, origin) = match &note.source {
            OriginSource::Setting { setting, origin } => (Some(&**setting), Some(&**origin)),
            OriginSource::Unusable { setting } => (Some(&**setting), None),
            OriginSource::AtOpen => (None, None),
        };
        println!(
            "  {}",
            config_validate::authorization_origin::authorization_origin_line(
                &note.instance,
                &note.module,
                setting,
                origin
            )
        );
    }
    if loaded.deploy.plugins.enabled {
        println!(
            "  plugins:   enabled — {} validated, {} skipped (untrusted) in '{}'",
            registry.loadable().len(),
            registry.skipped().len(),
            loaded.deploy.plugins.dir,
        );
        for s in registry.skipped() {
            println!(
                "    skipped: {} ({}) — {}",
                s.manifest.name, s.file, s.reason
            );
        }
        for row in registry.loadable() {
            use busbar_contract::plugin_rows::PluginRows as _;
            let Some(fips) = registry.fips_status(&row.manifest.name) else {
                continue;
            };
            if !fips.status.is_compliant() {
                println!(
                    "    non-fips ({}): {} ({}) — {}",
                    fips.status.as_str(),
                    row.manifest.name,
                    row.file,
                    fips.reason
                        .as_deref()
                        .unwrap_or("not verified as FIPS-compliant"),
                );
            }
        }

        for line in stages.lines() {
            tracing::debug!(target: "busbar::validate", "{}", line.trim_start());
        }
    } else {
        println!("  plugins:   disabled (plugins.enabled is false; no plugin will load)");
    }
    if !unset_env_vars.is_empty() {
        println!(
            "  note: {} env var(s) referenced but unset here — required at runtime: {}",
            unset_env_vars.len(),
            unset_env_vars.join(", "),
        );
    }
    EXIT_SUCCESS
}

const LIST_PLUGINS_HEADER: &str = "FILE                               NAME                     ALIAS        KIND   VERSION   SIGNATURE                STATUS";

struct PluginInventoryRow<'a>([&'a str; 7]);

impl std::fmt::Display for PluginInventoryRow<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [file, name, alias, kind, version, signature, status] = self.0;
        write!(
            f,
            "{file:<34} {name:<24} {alias:<12} {kind:<6} {version:<9} {signature:<24} {status}"
        )
    }
}

/// `--list-plugins`'s read rules: the document boot runs in place of config.yaml (an unstamped
/// config's upgrade, planned and held in memory by [`crate::root::migrate::plan_for_validate`]), else
/// the file. The inventory judges no configuration.
struct InventoryRead;

impl busbar_kernel::appbuild::RootRules for InventoryRead {
    fn check(&self, _: &config::RootCfg) -> Result<(), String> {
        Ok(())
    }

    fn held_document(
        &self,
        path: &std::path::Path,
    ) -> Option<busbar_contract::secure::SecureString> {
        crate::root::migrate::held(path)
    }
}

/// The plugins block and store reference `--list-plugins` inventories against.
///
/// A config file that exists but cannot be read, parsed or env-substituted is refused (BUSBAR-3016):
/// inventorying the default plugins dir would describe a directory the deployment does not use. The
/// default block applies only when there is no config file at the resolved path (a bare inventory).
/// Old settings are migrated, never refused (UD-66): an unstamped (1.5.5) config.yaml is inventoried as
/// boot runs it, the document boot's migration plans in memory, and nothing is written.
fn list_plugins_config(
    config_path: &std::path::Path,
    providers: Option<&std::path::Path>,
    providers_flag: bool,
) -> Result<(config::PluginsCfg, Option<String>), String> {
    if !config_path.exists() {
        eprintln!(
            "[info] no config file at {}; inventorying the default plugins block",
            config_path.display()
        );
        return Ok((config::PluginsCfg::default(), None));
    }
    // Report mode: a plan the migration refuses (boot would refuse it in the same words) is printed as
    // an inventory line, and the document is then read as written.
    match crate::root::migrate::plan_for_validate(config_path, providers_flag, false, "inventoried")
    {
        Ok(lines) => {
            for line in lines {
                println!("migration: {line}");
            }
        }
        Err(refusal) => println!("migration: {refusal}"),
    }
    // Report mode: the inventory never refuses for the grammar and runs no phase 1 of its own (it is
    // manifest-only, docs/plugins.md "Inspecting and validating"). The config is typed under the grammar
    // process start judged for this same file; when start refused (an invalid archive, a conflict) it is
    // typed under the linked images' words alone, and the refusal is printed as an inventory line
    // ([`list_plugins_command`] prints the start refusal).
    let loaded = inventory_read(config_path, providers, config::EnvSubst::Lenient);
    match loaded {
        Ok(l) => {
            let store = l.deploy.store.as_ref().map(|g| g.module.clone());
            Ok((l.deploy.plugins, store))
        }
        // Start refused the plugins directory, so the document may name words only a dropped-in
        // module declares (`store.module: <plugin>`): the inventory still reads its own `plugins:`
        // block and `store.module` without any module's words (the start refusal is printed as an
        // inventory line by [`list_plugins_command`]). A file that does not read even so is refused.
        Err(e) => crate::root::boot::start_refusal()
            .and_then(|_| crate::root::boot::inventory_block(config_path))
            .ok_or_else(|| {
                diagnostics::CLI_LIST_PLUGINS_CONFIG_UNREADABLE
                    .coded(format_args!(
                        "config {} exists but is not readable ({e}); refusing to inventory the \
                         default plugins block",
                        config_path.display()
                    ))
                    .to_string()
            }),
    }
}

/// config.yaml (and its catalog) as the inventory commands read it: the document boot's upgrade plans
/// in memory in place of an unstamped file ([`InventoryRead`]), typed under the grammar process start
/// judged for this same file; when start refused (an invalid archive, a conflict) it is typed under the
/// linked images' words alone, and the refusal is printed as an inventory line.
fn inventory_read(
    config_path: &std::path::Path,
    providers: Option<&std::path::Path>,
    env_mode: config::EnvSubst,
) -> Result<busbar_kernel::LoadedConfig, String> {
    busbar_kernel::appbuild::read_config_documents(
        config_path,
        providers,
        false,
        env_mode,
        &InventoryRead,
        busbar_kernel::appbuild::DocumentPatchLoad {
            patch: None,
            providers_patch: None,
            admission: None,
        },
    )
    .and_then(|raw| {
        // The boot reads under the image prepare's grammar (its native plane sections,
        // secret words and items); the inventory reads the deployment under the same one.
        let grammar = match crate::root::boot::images::start_images_grammar() {
            Some(grammar) => grammar.clone(),
            None => match crate::root::boot::start_grammar() {
                Ok(grammar) => grammar.clone(),
                Err(refusal) => {
                    println!("grammar: {refusal}");
                    crate::root::boot::linked_grammar()
                }
            },
        };
        raw.typed(&grammar)
    })
}

fn list_plugins_command() -> i32 {
    let argv = argv();
    let config_path = std::path::PathBuf::from(resolve_config_path(argv.config.as_deref()));

    let (plugins_cfg, store_ref) = match list_plugins_config(
        &config_path,
        argv.providers.as_deref().map(std::path::Path::new),
        argv.providers_flag_given(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[error] {e}");
            return EXIT_FAILURE;
        }
    };
    plugins_cfg.warn_invalid_floors();
    if let Some(refusal) = crate::root::boot::start_refusal() {
        println!("process start: {refusal}");
    }
    let policy =
        match crate::root::boot::trust_policy(&plugins_cfg, busbar_contract::release::RELEASE) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "[error] {}",
                    diagnostics::CLI_LIST_PLUGINS_TRUST_INVALID
                        .coded(format_args!("plugins.trust is invalid: {e}"))
                );
                return EXIT_FAILURE;
            }
        };
    let dir = std::path::PathBuf::from(&plugins_cfg.dir);
    println!(
        "plugins dir: {} (plugins.enabled: {})",
        dir.display(),
        plugins_cfg.enabled
    );
    // Which image carries each outbound carrier: two builds may answer differently, so it is printed.
    match crate::root::min3_framers::listing() {
        Ok(lines) => {
            println!("outbound carriers:");
            for line in lines {
                println!("{line}");
            }
        }
        Err(e) => println!("outbound carriers: {e}"),
    }
    let rows = crate::root::loader::inventory_tarballs(&dir, &policy);
    if rows.is_empty() {
        println!("no plugin tarballs found");
        return EXIT_SUCCESS;
    }
    println!("{LIST_PLUGINS_HEADER}");
    for row in rows {
        let (name, alias, kind, version) = row
            .manifest
            .as_ref()
            .map(|m| {
                (
                    m.name.clone(),
                    m.alias.clone(),
                    m.kind.clone(),
                    m.version.clone(),
                )
            })
            .unwrap_or_else(|| ("-".into(), "-".into(), "-".into(), "-".into()));

        let selected = store_ref.as_deref().filter(|s| {
            plugins_cfg.enabled
                && row.status == "ready"
                && row.manifest.as_ref().is_some_and(|m| m.answers_to(s))
        });
        let status = if let Some(store_ref) = selected {
            format!("LOADS (store.module: {store_ref})")
        } else if !plugins_cfg.enabled && row.status == "ready" {
            "ready (inert: plugins.enabled is false)".to_string()
        } else {
            row.status.clone()
        };
        let status = match &row.fips {
            Some(fips) if fips.status.is_compliant() => format!("{status} [fips_verified]"),
            Some(fips) => format!(
                "{status} [WARN {}: {} — not verified FIPS-compliant]",
                diagnostics::PLUGIN_FIPS_NONCOMPLIANT.banner(),
                fips.status.as_str()
            ),
            None => status,
        };
        let line = PluginInventoryRow([
            &row.file,
            &name,
            &alias,
            &kind,
            &version,
            &row.signature,
            &status,
        ]);
        println!("{line}");
    }
    EXIT_SUCCESS
}

/// Compliance warnings emitted by `--validate` for plugins loaded under a FIPS crypto backend
/// without verified FIPS compliance.
pub(crate) fn fips_validate_warnings(
    rows: &dyn busbar_contract::plugin_rows::PluginRows,
) -> Vec<String> {
    let mut out = Vec::new();
    for row in rows.loadable() {
        let Some(fips) = rows.fips_status(&row.name) else {
            continue;
        };
        if fips.status.is_compliant() {
            continue;
        }
        let detail = fips
            .reason
            .as_deref()
            .unwrap_or("plugin is not verified as FIPS-compliant");
        out.push(
            diagnostics::PLUGIN_FIPS_NONCOMPLIANT
                .coded(format_args!(
                    "plugin '{}' (alias '{}', file '{}', status={}): {detail}",
                    row.name,
                    row.alias,
                    row.file,
                    fips.status.as_str()
                ))
                .to_string(),
        );
    }
    out
}

pub(crate) fn resolve_config_path(cli: Option<&str>) -> String {
    match cli {
        Some(p) => p.to_string(),
        None => std::env::var(ENV_CONFIG).unwrap_or_else(|_| DEFAULT_CONFIG_PATH.into()),
    }
}

pub(crate) fn config_override_notice(flag: Option<&str>, env: Option<&str>) -> Option<String> {
    match (flag, env) {
        (Some(f), Some(e)) if f != e => Some(format!(
            "config: using --config '{f}' (overrides BUSBAR_CONFIG='{e}')"
        )),
        _ => None,
    }
}

pub(crate) fn providers_override_notice(
    flag: Option<&str>,
    providers_file: Option<&str>,
) -> Option<String> {
    match (flag, providers_file) {
        (Some(f), Some(pf)) if f != pf => Some(format!(
            "providers library: using --providers '{f}' (overrides providers_file: '{pf}' from config.yaml)"
        )),
        _ => None,
    }
}

fn generate_signing_key_command() -> i32 {
    generate_signing_key_with(
        busbar_kernel::boot::generate_signing_key_hex,
        &mut Unwrapped(std::io::stdout()),
        &mut Unwrapped(std::io::stderr()),
    )
}

/// A sink whose write failures panic, as `println!` and `eprintln!` do.
struct Unwrapped<W>(W);

impl<W: std::io::Write> std::io::Write for Unwrapped<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(self.0.write(bytes).expect("failed printing"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush().expect("failed flushing");
        Ok(())
    }
}

/// The command over an injectable key source and sinks (the test seam for BUSBAR-9011).
pub(crate) fn generate_signing_key_with(
    generate: impl FnOnce() -> Result<String, String>,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> i32 {
    let hex = match generate() {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(
                err,
                "[error] {}",
                diagnostics::SIGNING_KEY_GENERATION_FAILED
                    .coded(format_args!("could not generate a signing key: {e}"))
            );
            return EXIT_FAILURE;
        }
    };
    let (secret_line, guidance) = signing_key_command_output(&hex);

    let _ = writeln!(out, "{secret_line}");
    let _ = writeln!(err, "{guidance}");
    EXIT_SUCCESS
}

pub(crate) fn signing_key_command_output(hex: &str) -> (String, String) {
    let secret_line = hex.to_string();
    let guidance = "\n# ed25519 signing key for busbar-signed virtual keys (64 hex chars, printed above on stdout).\n\
         # auth.signing_key is a secret REFERENCE, not an inline value - wire the key like so:\n\
         #\n\
         #   # write it to a file, then reference the file:\n\
         #   busbar --generate-signing-key > /run/secrets/busbar-signing.key\n\
         #   auth:\n\
         #     signing_key: { file: /run/secrets/busbar-signing.key }\n\
         #\n\
         #   # or export it and reference the env var (fleet: SAME value on every node).\n\
         #   # paste the 64-hex key printed above on stdout (NOT shown here, so this guidance stays\n\
         #   # secret-free and safe to capture in a journal/CI log):\n\
         #   export BUSBAR_SIGNING_KEY=<paste-the-64-hex-key-printed-above>\n\
         #   auth:\n\
         #     signing_key: { env: BUSBAR_SIGNING_KEY }\n\
         #\n\
         # Fleet-shared so every node verifies the same tokens; rotating it REVOKES every \
         outstanding virtual key."
        .to_string();
    (secret_line, guidance)
}

#[cfg(test)]
#[path = "tests/cli.rs"]
mod tests;
