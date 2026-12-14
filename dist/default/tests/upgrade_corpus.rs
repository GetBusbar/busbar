// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATION FRAMEWORK M6 (MG-4, money): the golden corpus on the real binary with the real plugins.
//!
//! The cases are crates/busbar-migrate/corpus/<release>/<case>/ (their layout is in that crate's
//! tests/corpus.rs, which asserts the library's output against each golden). Here every case is
//! judged by the shipped binary: `busbar --validate` plans the boot's upgrade in memory with the
//! linked plugins' declarations and the boot's own strict parse, and must accept it writing
//! nothing. The case that names its listeners and upstream through the launcher's environment
//! (`serve_llm`) is booted: the first boot upgrades it in place and re-executes, the node serves one
//! request on its one configured plane, and the directory a crash left at each write point (the
//! files written before the stamped document, the stamped document's temporary beside config.yaml,
//! the kept original, the attempt's mark) boots to the same bytes and serves again.

#![cfg(unix)]

use crate::common;

#[cfg(linked_section_pools)]
mod corpus {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use busbar_contract::json::{self, JsonValueTrait as _};
    use busbar_contract::yaml::{self, Value, ValueExt as _};

    use super::common;

    const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/upgrade-corpus");
    /// The case booted on the real binary: its ports, its upstream and its state directory are the
    /// launcher's environment.
    const SERVED: &str = "1.5.5/serve_llm";
    /// What the scripted upstream reports for every call.
    const PROMPT: i64 = 7;
    const COMPLETION: i64 = 3;
    /// A temporary of a holder that died before its rename: no live process has this pid.
    const DEAD_TEMP: &str = "config.yaml.busbar-new.4194305";
    /// The node's own files in its directory, which are not the upgrade's.
    const OWN: [&str; 2] = ["gateway.log", "signing.key"];

    struct Case {
        name: String,
        inputs: BTreeMap<String, Vec<u8>>,
        env: Vec<(String, String)>,
        /// The codes the shipped binary may refuse the planned document with, by design.
        refuses: Vec<String>,
    }

    fn workdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "busbar-upgrade-corpus-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("the deployment's directory");
        dir
    }

    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(dir)
            .expect("the deployment's directory")
            .map(|entry| entry.expect("an entry"))
            .filter(|entry| entry.path().is_file())
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    std::fs::read(entry.path()).expect("a deployment file"),
                )
            })
            .collect()
    }

    /// The case's environment (facts `env`).
    fn case_env(facts: &str) -> Vec<(String, String)> {
        let doc: Value = yaml::from_str(facts).expect("facts.yaml is YAML");
        doc.get("env")
            .and_then(|env| env.as_mapping())
            .map(|pairs| {
                pairs
                    .iter()
                    .filter_map(|(key, value)| {
                        Some((key.as_str()?.to_owned(), value.as_str()?.to_owned()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The codes this binary may refuse the case's planned document with, by design: its target
    /// format's expected output `to-<N>/refuses.txt`, one code per line (none: it accepts it). The
    /// judgment is this binary's, so it lives beside the format's other expected output, never in
    /// the released case's facts.
    fn case_refuses(dir: &Path) -> Vec<String> {
        let path = dir.join(format!(
            "to-{}/refuses.txt",
            busbar_contract::upgrade::CONFIG_FORMAT
        ));
        match std::fs::read_to_string(&path) {
            Ok(text) => text
                .lines()
                .map(str::trim)
                .filter(|code| !code.is_empty())
                .map(str::to_owned)
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("{}: {error}", path.display()),
        }
    }

    fn cases() -> Vec<Case> {
        let mut out = Vec::new();
        let mut releases: Vec<PathBuf> = std::fs::read_dir(CORPUS)
            .expect("the corpus")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.is_dir())
            .collect();
        releases.sort();
        for release in releases {
            let mut dirs: Vec<PathBuf> = std::fs::read_dir(&release)
                .expect("a release")
                .map(|entry| entry.expect("an entry").path())
                .filter(|path| path.is_dir())
                .collect();
            dirs.sort();
            for dir in dirs {
                let mut inputs = files(&dir);
                let env = inputs
                    .remove("facts.yaml")
                    .map(|facts| case_env(&String::from_utf8_lossy(&facts)))
                    .unwrap_or_default();
                let refuses = case_refuses(&dir);
                inputs.remove("records.tsv");
                out.push(Case {
                    name: format!(
                        "{}/{}",
                        release.file_name().unwrap_or_default().to_string_lossy(),
                        dir.file_name().unwrap_or_default().to_string_lossy()
                    ),
                    inputs,
                    env,
                    refuses,
                });
            }
        }
        out
    }

    fn lay_out(case: &Case, tag: &str) -> PathBuf {
        let dir = workdir(tag);
        for (name, bytes) in &case.inputs {
            std::fs::write(dir.join(name), bytes).expect("a case file");
        }
        dir
    }

    /// The host path the case's document names for the signing key (`auth.signing_key: { file: }`),
    /// as written, when it is an absolute path or a `${VAR}` template the case's env makes one: the
    /// deployment's secret, which no test host holds.
    fn host_key_path(case: &Case) -> Option<String> {
        let config = String::from_utf8_lossy(case.inputs.get("config.yaml")?).into_owned();
        let doc: Value = yaml::from_str(&config).ok()?;
        let path = doc
            .get("auth")?
            .get("signing_key")?
            .get("file")?
            .as_str()?
            .to_owned();
        let resolved = match path
            .strip_prefix("${")
            .and_then(|rest| rest.split_once('}'))
        {
            Some((name, tail)) => {
                let (_, value) = case.env.iter().find(|(key, _)| key == name)?;
                format!("{value}{tail}")
            }
            None => path.clone(),
        };
        resolved.starts_with('/').then_some(path)
    }

    /// Whether the deployment's signing key exists where the case's document names it.
    #[derive(Clone, Copy)]
    enum HostKey {
        /// The named path is remapped to a per-run temp key file of the shape `--generate-signing-key` writes.
        Present,
        /// The named path is remapped to a temp path where no file exists.
        Absent,
    }

    /// Run standalone `busbar-migrate` with `env` temporarily set in process environment.
    fn migrate_with_env(config: &Path, env: &[(&str, &str)]) -> Result<(), String> {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _ = common::boot::recovery_key();
        let saved: Vec<(&str, Option<std::ffi::OsString>)> =
            env.iter().map(|(k, _)| (*k, std::env::var_os(k))).collect();
        for (k, v) in env {
            std::env::set_var(k, v);
        }
        let result = busbar_migrate::migrate_file(config, false)
            .map(|_| ())
            .map_err(|e| e.to_string());
        for (k, prior) in saved {
            match prior {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        result
    }

    /// `busbar --validate` on the case in a fresh directory; `Err` says it wrote to the directory.
    fn run_validate(case: &Case, key: HostKey) -> Result<std::process::Output, String> {
        let dir = lay_out(case, "validate");
        // A case that takes its state directory from the launcher (`CORPUS_STATE`) is judged in its
        // own directory with the deployment's signing key there, as the served boot holds it: the
        // key is the host's secret, never part of the document, and --validate resolves it strictly.
        let state = case
            .env
            .iter()
            .any(|(key, _)| key == "CORPUS_STATE")
            .then(|| {
                common::chat_spend::signing_key(&dir);
                dir.display().to_string()
            });
        // A case that names the key at a fixed host path is judged with that path remapped into its
        // own directory, so the key is as present (or absent) there as the run states.
        if let Some(host) = host_key_path(case) {
            let temp = dir.join("host-signing.key");
            if matches!(key, HostKey::Present) {
                let generated = common::chat_spend::signing_key(&dir);
                std::fs::rename(generated, &temp).expect("the case's signing key");
            }
            let config = dir.join("config.yaml");
            let text = std::fs::read_to_string(&config).expect("the case's config");
            std::fs::write(&config, text.replace(&host, &temp.display().to_string()))
                .expect("the remapped config");
        }
        let mut mig_env: Vec<(&str, &str)> = case
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if let Some(state) = &state {
            mig_env.push(("CORPUS_STATE", state.as_str()));
        }
        let config_path = dir.join("config.yaml");
        if let Err(err) = migrate_with_env(&config_path, &mig_env) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("busbar-migrate refused: {err}"));
        }
        let before = files(&dir);
        let mut command = Command::new(common::boot::exe());
        command
            .current_dir(&dir)
            .arg("--validate")
            .env("BUSBAR_CONFIG", &config_path)
            .env_remove("BUSBAR_PROVIDERS")
            .env_remove("BUSBAR_CONFIG_OVERLAY")
            .env("RUST_LOG", "warn");
        for (key, value) in &case.env {
            command.env(key, value);
        }
        if let Some(state) = &state {
            command.env("CORPUS_STATE", state);
        }
        let out = command.output().expect("run busbar --validate");
        let after = files(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        if after != before {
            return Err(format!(
                "--validate wrote to the directory: {:?} became {:?}",
                before.keys().collect::<Vec<_>>(),
                after.keys().collect::<Vec<_>>()
            ));
        }
        Ok(out)
    }

    /// `busbar --validate` on the case with its signing key present: `Err` carries why it is red.
    fn validate(case: &Case) -> Result<(), String> {
        let out = match run_validate(case, HostKey::Present) {
            Ok(out) => out,
            Err(why) => {
                let codes = refusal_codes(&why);
                if !case.refuses.is_empty()
                    && !codes.is_empty()
                    && codes.iter().all(|code| case.refuses.contains(code))
                {
                    return Ok(());
                }
                return Err(why);
            }
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        let codes = refusal_codes(&stderr);
        if out.status.success() && !case.refuses.is_empty() {
            return Err(format!(
                "--validate accepted the case, which states it is refused with {:?}: drop the stale `to-<N>/refuses.txt`",
                case.refuses
            ));
        }
        if !out.status.success()
            && !case.refuses.is_empty()
            && !codes.is_empty()
            && codes.iter().all(|code| case.refuses.contains(code))
        {
            return Ok(());
        }
        if !out.status.success() {
            return Err(format!(
                "--validate refused ({:?}): stdout={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    }

    /// The codes a refusal names: the first code of each listed error (`- BUSBAR-NNNN: ...`, or
    /// `- <text> (BUSBAR-NNNN): ...`), else the one error line's own code (`[error] BUSBAR-NNNN: ...`).
    fn refusal_codes(stderr: &str) -> Vec<String> {
        let code = |text: &str| -> Option<String> {
            let rest = &text[text.find("BUSBAR-")? + "BUSBAR-".len()..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            (!digits.is_empty()).then(|| format!("BUSBAR-{digits}"))
        };
        let listed: Vec<String> = stderr
            .lines()
            .filter_map(|line| code(line.trim_start().strip_prefix("- ")?))
            .collect();
        if !listed.is_empty() {
            return listed;
        }
        stderr
            .lines()
            .filter_map(|line| code(line.trim_start().strip_prefix("[error] ")?))
            .collect()
    }

    /// Every corpus case's planned upgrade is accepted by the shipped binary, which writes nothing.
    #[test]
    fn every_corpus_case_validates_on_the_real_binary() {
        let mut red = Vec::new();
        let cases = cases();
        assert!(!cases.is_empty(), "the corpus holds no case");
        for case in &cases {
            match validate(case) {
                Ok(()) => println!("UPGRADE-CORPUS {} green", case.name),
                Err(why) => {
                    println!("UPGRADE-CORPUS {} red: {why}", case.name);
                    red.push(format!("{}: {why}", case.name));
                }
            }
        }
        assert!(
            red.is_empty(),
            "{} red of {}:\n{}",
            red.len(),
            cases.len(),
            red.join("\n")
        );
    }

    /// The refusal the remap hides stays shown: with no key where the document names it, the shipped
    /// binary refuses it, as the last check of the judged document, and nothing else.
    #[test]
    fn a_missing_signing_key_is_refused_as_busbar_3015() {
        let case = cases()
            .into_iter()
            .find(|case| case.name == "1.5.5/clean_config")
            .expect("the clean_config case");
        let out = run_validate(&case, HostKey::Absent).expect("--validate wrote nothing");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "a missing signing key is refused: {stderr}"
        );
        assert_eq!(
            refusal_codes(&stderr),
            ["BUSBAR-3015"],
            "the missing key is the one refusal: {stderr}"
        );
    }

    /// One boot of the served case in `dir`: it upgrades (when unstamped), comes up and serves one
    /// priced chat request through a key granted every pool.
    fn boot_and_serve(case: &Case, dir: &Path, upstream: u16) -> Result<(), String> {
        let (data, admin) = (common::boot::free_port(), common::boot::free_port());
        let (data_port, admin_port, upstream_port) =
            (data.to_string(), admin.to_string(), upstream.to_string());
        let state = dir.display().to_string();
        let mut env: Vec<(&str, &str)> = case
            .env
            .iter()
            .filter(|(key, _)| !key.starts_with("CORPUS_"))
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        env.extend([
            ("CORPUS_DATA_PORT", data_port.as_str()),
            ("CORPUS_ADMIN_PORT", admin_port.as_str()),
            ("CORPUS_UPSTREAM_PORT", upstream_port.as_str()),
            ("CORPUS_STATE", state.as_str()),
            ("BUSBAR_ADMIN_TOKEN", common::chat_spend::ADMIN_TOKEN),
        ]);
        let config = dir.join("config.yaml");
        if std::fs::read_to_string(&config)
            .map(|s| !s.contains("config_version:"))
            .unwrap_or(false)
        {
            migrate_with_env(&config, &env).map_err(|e| format!("busbar-migrate failed: {e}"))?;
        }
        let mut gateway = common::chat_spend::Gateway::spawn(
            dir,
            &config,
            &dir.join("providers.yaml"),
            data,
            admin,
            &env,
        );
        gateway
            .ready()
            .map_err(|log| format!("the node did not come up; log:\n{log}"))?;
        let (status, minted) = gateway.admin(
            "POST",
            "/api/v1/admin/keys",
            Some(r#"{"name":"corpus","allowed_pools":["*"]}"#),
        );
        if status >= 300 {
            return Err(format!(
                "mint a key: {status} {minted}\nlog:\n{}",
                gateway.log()
            ));
        }
        let token = json::parse_value(minted.as_bytes())
            .map_err(|_| format!("the minted key is not JSON: {minted}"))?["token"]
            .as_str()
            .ok_or_else(|| format!("the admin API minted no token: {minted}"))?
            .to_owned();
        let (status, answer) = common::chat_spend::http(
            data,
            "POST",
            "/v1/chat/completions",
            Some(&token),
            Some(r#"{"model":"priced","messages":[{"role":"user","content":"hi"}]}"#),
        );
        if status != 200 {
            return Err(format!(
                "the chat request: {status} {answer}\nlog:\n{}",
                gateway.log()
            ));
        }
        Ok(())
    }

    /// The served case's directory before a boot: its files, its signing key.
    fn served_dir(case: &Case, tag: &str) -> PathBuf {
        let dir = lay_out(case, tag);
        let key = common::chat_spend::signing_key(&dir);
        assert_eq!(key, dir.join("signing.key"));
        dir
    }

    /// The served case upgrades on its first boot, serves, and every crash state converges to the
    /// same document and serves again.
    #[test]
    fn a_1_5_5_node_upgrades_boots_serves_and_converges_after_a_crash_at_each_write_point() {
        let case = cases()
            .into_iter()
            .find(|case| case.name == SERVED)
            .unwrap_or_else(|| panic!("the corpus holds {SERVED}"));
        let upstream = common::chat_spend::chat_upstream(
            json::parse_foreign(
                &json::to_vec(&json::json!({
                    "prompt_tokens": PROMPT, "completion_tokens": COMPLETION,
                    "total_tokens": PROMPT + COMPLETION
                }))
                .expect("the usage is JSON"),
            )
            .expect("the usage reads as the upstream's"),
        );

        let dir = served_dir(&case, "clean");
        let before = files(&dir);
        boot_and_serve(&case, &dir, upstream).unwrap_or_else(|why| panic!("{SERVED}: {why}"));
        let after = files(&dir);
        let upgraded = after.get("config.yaml").expect("config.yaml").clone();
        let text = String::from_utf8_lossy(&upgraded).into_owned();
        assert_eq!(
            busbar_contract::upgrade::config_version(&text),
            Ok(busbar_contract::upgrade::CONFIG_FORMAT),
            "the first boot stamped the document:\n{text}"
        );
        // The original is kept as the sealed rollback copy (aee062fd: sealed with the deployment recovery key,
        // never the plaintext), and the product's own restore brings back exactly its bytes (below).
        let kept = after
            .get("config.yaml.1.5.5")
            .expect("the original is kept beside config.yaml");
        assert!(
            kept.starts_with(b"\0busbar-config-rollback-v1\0v1:aead:"),
            "the kept original is the sealed rollback copy: {}",
            String::from_utf8_lossy(kept)
        );
        let original = case
            .inputs
            .get("config.yaml")
            .expect("the case's config.yaml");
        assert_ne!(kept, original, "the original is never kept in the clear");
        // What the upgrade wrote before the stamped document (a planned catalog, lifted secrets),
        // and the attempt's mark beside config.yaml.
        let written_first: BTreeMap<&String, &Vec<u8>> = after
            .iter()
            .filter(|(name, _)| {
                !before.contains_key(*name)
                    && !OWN.contains(&name.as_str())
                    && !name.starts_with("config.yaml")
            })
            .collect();
        let mark = after
            .iter()
            .find(|(name, _)| name.ends_with(".busbar-attempt"));
        // The node is stopped: the operator's restore opens the sealed copy with the recovery key and puts the
        // original back byte-identical.
        let config = dir.join("config.yaml");
        let _ = common::boot::recovery_key();
        busbar_migrate::restore_file(&config).unwrap_or_else(|e| {
            panic!("the sealed rollback copy opens with the deployment recovery key: {e}")
        });
        assert_eq!(
            std::fs::read(&config).ok().as_ref(),
            Some(original),
            "the restored original is byte-identical"
        );
        let _ = std::fs::remove_dir_all(&dir);

        for point in 0..4 {
            let dir = served_dir(&case, &format!("crash-{point}"));
            for (name, bytes) in &written_first {
                std::fs::write(dir.join(name), bytes).expect("a file written before the crash");
            }
            if point >= 1 {
                std::fs::write(dir.join(DEAD_TEMP), &upgraded).expect("the dead temporary");
            }
            if point >= 2 {
                std::fs::write(dir.join("config.yaml.1.5.5"), &case.inputs["config.yaml"])
                    .expect("the kept original");
            }
            if point >= 3 {
                if let Some((name, bytes)) = mark {
                    std::fs::write(dir.join(name), bytes).expect("the attempt's mark");
                }
            }
            boot_and_serve(&case, &dir, upstream)
                .unwrap_or_else(|why| panic!("{SERVED}, crash at write point {point}: {why}"));
            let again = files(&dir);
            assert_eq!(
                again.get("config.yaml"),
                Some(&upgraded),
                "{SERVED}, crash at write point {point}: the next boot converges on the same \
                 document\n{}",
                String::from_utf8_lossy(again.get("config.yaml").map_or(&[][..], Vec::as_slice))
            );
            assert!(
                !again.contains_key(DEAD_TEMP),
                "{SERVED}, crash at write point {point}: the dead holder's temporary is removed"
            );
            assert!(
                again
                    .get("config.yaml.1.5.5")
                    .is_some_and(|kept| kept.starts_with(b"\0busbar-config-rollback-v1\0v1:aead:")),
                "{SERVED}, crash at write point {point}: the kept original is the sealed rollback copy"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
