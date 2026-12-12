// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: the busbar process (RC3-DESIGN §1.1, budget 1,000): the CLI, the frozen boot order and shutdown. The
//! binary (`src/main.rs`, compiled by dist/corev3) hands [`main`] the linked-plugin table and build facts its
//! build script wrote.

#![forbid(unsafe_code)]

mod boot;
pub mod cli;

use std::process::ExitCode;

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

/// The process: `args` without the program name.
pub fn main(linked: &[Linked], build: Build, args: &[String]) -> ExitCode {
    busbar_host::crypto::install();
    busbar_engine::audit::register_plane_names(build.plane_names);
    cli::run(linked, build, args)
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
}
