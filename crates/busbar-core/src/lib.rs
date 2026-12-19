// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: the busbar process (RC3-DESIGN §1.1, budget 1,000): the CLI, the frozen boot order and shutdown. The
//! binary (`src/main.rs`, compiled by dist/corev3) hands [`main`] the linked-plugin table and build facts its
//! build script wrote.

#![forbid(unsafe_code)]

/// Emits each function as written, one line each (one-expression helpers kept on one line, as host and engine do).
macro_rules! impl_one {
    ($($(#[$m:meta])* $vis:vis fn $f:ident($($args:tt)*) $(-> $r:ty)? $body:block)*) => {
        $($(#[$m])* $vis fn $f($($args)*) $(-> $r)? $body)*
    };
}

mod boot;
pub mod cli;

use std::path::Path;
use std::process::ExitCode;

use busbar_errors::Refusal;
use busbar_host::Linked;

/// What the build script knows: the build-provenance stamp and the distribution package.
#[derive(Clone, Copy, Debug)]
pub struct Build {
    /// rc1's `--build-info` line (`profile=.. opt-level=.. lto=.. debug-assertions=.. ..`).
    pub info: &'static str,
    /// The distribution package that linked the plugins.
    pub package: &'static str,
    /// Retired operator auth header from `[package.metadata.busbar.operator-auth] retired_header`.
    pub retired_header: Option<&'static str>,
    /// Linked plane `(root_term, instance_name)` pairs from `[package.metadata.busbar.linked-*]`.
    pub plane_names: &'static [(&'static str, &'static str)],
}

/// `busbar --version`: rc1's three lines (the release with the crypto backend and its module identity, verbatim;
/// the build-provenance stamp; the distribution and its linked plugins).
pub fn version_text(build: Build, linked: &[Linked]) -> String {
    let names: Vec<&str> = linked.iter().map(|l| l.alias).collect();
    format!(
        "busbar {} (crypto: {}; module: {})\nbuild: {}\ndistribution: {} linked={} {}\n",
        busbar_artifact_metadata::release::RELEASE,
        busbar_crypto::BACKEND,
        busbar_crypto::module_version(),
        build.info,
        build.package,
        names.len(),
        names.join(" ")
    )
}

/// Admits every linked image, in table order; the first refusal stops boot.
pub fn admit_all(linked: &[Linked]) -> Result<Vec<busbar_host::Image>, busbar_errors::Refusal> {
    let images: Vec<_> = linked
        .iter()
        .zip(0u32..)
        .map(|(l, slot)| busbar_host::admit(*l, slot))
        .collect::<Result<_, _>>()?;
    busbar_engine::transition::verify_release_pins(&images)?;
    Ok(images)
}

fn self_test_failed(error: busbar_crypto::Error) -> ! {
    let why = busbar_errors::Refusal::new(9007, error.to_string());
    eprintln!("[error] {why}");
    std::process::exit(1)
}

pub(crate) fn self_test_passed() {
    if let Err(error) = busbar_crypto::power_on::passed() {
        self_test_failed(error);
    }
}

pub type PlannedUpgrade = (String, Vec<String>, Vec<String>, String);
pub type PlanUpgradeFn = fn(&Path, Option<&str>, bool) -> Result<Option<PlannedUpgrade>, Refusal>;

/// Committed migration write-back result: `(committed_config, committed_catalog, committed_catalog_path)`.
pub type CommittedMigration = (String, String, std::path::PathBuf);
/// Returns `Ok(Some(CommittedMigration))` when an unstamped config was atomically stamped, or `Ok(None)` otherwise.
pub type WriteBackFn = fn(&Path, bool, &str) -> Result<Option<CommittedMigration>, Refusal>;

/// 1.5.5 -> 1.6.0 config migration hooks supplied by the `busbar` binary entrypoints.
#[derive(Clone, Copy)]
pub struct MigrationHooks {
    pub plan: PlanUpgradeFn,
    pub write_back: WriteBackFn,
    pub restore: fn(&Path) -> Result<(), Refusal>,
}

#[cfg(test)]
impl Default for MigrationHooks {
    fn default() -> Self {
        Self {
            plan: |_, _, _| Ok(None),
            write_back: |_, _, _| Ok(None),
            restore: |p| {
                Err(busbar_errors::Refusal::new(
                    9102,
                    format!("run `busbar-migrate --restore {}`", p.display()),
                ))
            },
        }
    }
}

/// The process: `args` without the program name, with 1.5.5 migration hooks supplied by the binary.
pub fn main(linked: &[Linked], build: Build, args: &[String], hooks: MigrationHooks) -> ExitCode {
    busbar_crypto::power_on::start(self_test_failed);
    busbar_host::crypto::install();
    busbar_engine::audit::register_plane_names(build.plane_names);
    cli::run(linked, build, args, hooks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILD: Build = Build {
        info: "profile=debug opt-level=0",
        package: "busbar-corev3",
        retired_header: None,
        plane_names: &[],
    };

    #[test]
    fn the_version_text_is_rc1s_three_lines() {
        let text = version_text(BUILD, &[]);
        let first = text.lines().next().expect("a first line");
        assert!(first.starts_with("busbar "), "{first}");
        assert!(
            first.ends_with(&format!(
                " (crypto: {}; module: {})",
                busbar_crypto::BACKEND,
                busbar_crypto::module_version()
            )),
            "{first}"
        );
        assert!(
            text.contains("\nbuild: profile=debug opt-level=0\n"),
            "{text}"
        );
        assert!(
            text.contains("\ndistribution: busbar-corev3 linked=0"),
            "{text}"
        );
    }

    #[test]
    fn an_empty_table_admits_nothing() {
        assert!(admit_all(&[]).expect("empty").is_empty());
    }

    #[test]
    fn main_runs_the_crypto_self_test_before_anything_else() {
        let strip = |src: &str| -> String {
            src.lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(str::chars)
                .filter(|c| !c.is_whitespace())
                .collect()
        };
        let lib = strip(include_str!("lib.rs"));
        let main_at = lib.find("pubfnmain(").expect("busbar_core::main");
        let body_at = main_at
            + lib[main_at..]
                .find("->ExitCode{")
                .expect("busbar_core::main body");
        assert!(
            lib[body_at..]
                .starts_with("->ExitCode{busbar_crypto::power_on::start(self_test_failed);"),
            "busbar_core::main must start the crypto power-on self-test first"
        );
        assert!(
            lib.contains("fnself_test_failed(error:busbar_crypto::Error)->!{"),
            "busbar_core must define a diverging self_test_failed boot refusal"
        );
        assert!(
            lib.contains(
                "pub(crate)fnself_test_passed(){\
                 ifletErr(error)=busbar_crypto::power_on::passed(){\
                 self_test_failed(error);"
            ),
            "busbar_core::self_test_passed must join power_on::passed() and refuse on Err"
        );
        let cli = strip(include_str!("cli.rs"));
        let run_at = cli.find("pub(crate)fnrun(").expect("cli::run");
        let passed_cli = cli[run_at..]
            .find("crate::self_test_passed();")
            .expect("cli::run must join self_test_passed before returning");
        assert!(passed_cli > 0);
        let boot = strip(include_str!("boot.rs"));
        let val_at = boot.find("pub(crate)fnvalidate(").expect("boot::validate");
        let next_at = boot[val_at + 1..]
            .find("pub(crate)fn")
            .map(|o| val_at + 1 + o)
            .unwrap_or(boot.len());
        assert!(
            boot[val_at..next_at].contains("crate::self_test_passed();"),
            "boot::validate must join self_test_passed"
        );
        let boot_at = boot.find("fnboot(").expect("boot::boot");
        let boot_body = &boot[boot_at..];
        let joined_at = boot_body
            .find("crate::self_test_passed();")
            .expect("boot::boot must join self_test_passed");
        let bind_at = boot_body
            .find("carriers::bind(")
            .expect("boot::boot binds listeners");
        assert!(
            joined_at < bind_at,
            "boot::boot must join self_test_passed before binding any listener"
        );
    }
}
