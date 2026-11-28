// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! install.sh (served byte-identical at https://getbusbar.com/install.sh) downloads from our own host,
//! https://getbusbar.com/download/busbar/, and installs only what it verified: SHA256SUMS signed by the
//! release key this repository publishes (release/engine-artifacts.pub), and the archive's sha256 as listed
//! there. The behaviour runs drive the real script under `sh` against a fixture host (a stub `curl`), with
//! the pinned key swapped for a key made here with openssl.

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn script() -> String {
    std::fs::read_to_string(repo_root().join("install.sh"))
        .expect("install.sh at the repository root")
}

/// The `RELEASE_KEY='...'` block of install.sh: (start, end) byte offsets of the PEM inside the quotes.
fn key_span(s: &str) -> (usize, usize) {
    let start = s
        .find("RELEASE_KEY='")
        .expect("install.sh pins RELEASE_KEY")
        + "RELEASE_KEY='".len();
    let end = start + s[start..].find('\'').expect("the key block is closed");
    (start, end)
}

/// The `QA_RELEASE_KEY='...'` block of install.sh (the key an rc, BUSBAR_STAGE=qa, is verified with).
fn qa_key_span(s: &str) -> (usize, usize) {
    let start = s
        .find("QA_RELEASE_KEY='")
        .expect("install.sh pins QA_RELEASE_KEY")
        + "QA_RELEASE_KEY='".len();
    let end = start + s[start..].find('\'').expect("the qa key block is closed");
    (start, end)
}

#[test]
fn install_sh_pins_the_qa_key_this_repository_publishes() {
    let s = script();
    let (a, b) = qa_key_span(&s);
    let published =
        std::fs::read_to_string(repo_root().join("release/engine-artifacts.qa.pub")).unwrap();
    assert_eq!(
        &s[a..b],
        published.trim_end(),
        "install.sh's QA_RELEASE_KEY is release/engine-artifacts.qa.pub"
    );
    let (p, q) = key_span(&s);
    assert!(
        p < a && q < a,
        "RELEASE_KEY comes first, so key_span never finds the QA block"
    );
}

#[test]
fn install_sh_pins_the_release_key_this_repository_publishes() {
    let s = script();
    let (a, b) = key_span(&s);
    let published =
        std::fs::read_to_string(repo_root().join("release/engine-artifacts.pub")).unwrap();
    assert_eq!(
        &s[a..b],
        published.trim_end(),
        "install.sh's RELEASE_KEY is release/engine-artifacts.pub"
    );
}

#[test]
fn install_sh_downloads_only_from_getbusbar_com_download() {
    let s = script();
    assert!(s.contains("\nDOWNLOAD=\"https://getbusbar.com/download/busbar\"\n"));
    assert!(
        !s.contains("github.com/GetBusbar/busbar/releases"),
        "no GitHub release is read"
    );
    for switch in ["SKIP", "INSECURE", "NO_VERIFY", "PUBKEY"] {
        assert!(
            !s.contains(&format!("BUSBAR_{switch}")) && !s.contains(&format!("_{switch}=")),
            "no switch turns verification off: {switch}"
        );
    }
}

const TOOLS: &[&str] = &[
    "openssl",
    "mktemp",
    "rm",
    "sed",
    "head",
    "wc",
    "tr",
    "grep",
    "cat",
    "awk",
    "cut",
    "sha256sum",
    "shasum",
    "tar",
    "gzip",
    "find",
    "mkdir",
    "ln",
    "cp",
    "chmod",
    "mv",
];

fn sh(dir: &Path, cmd: &str) {
    let out = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Runs install.sh against a fixture release; `tamper` replaces the archive after it was summed and signed.
fn run(tag: &str, tamper: bool) -> (bool, String, Option<String>) {
    let root = std::env::temp_dir().join(format!("busbar-install-sh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let rel = root.join("host/busbar/v1.6.0");
    for d in [
        rel.clone(),
        root.join("bin"),
        root.join("arch"),
        root.join("installed"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(root.join("arch/busbar"), "#!/bin/sh\necho busbar 1.6.0\n").unwrap();
    std::fs::write(root.join("arch/providers.yaml"), CATALOG).unwrap();
    let asset = "busbar-x86_64-apple-darwin.tar.gz";
    sh(
        &root,
        &format!("chmod 755 arch/busbar && tar -czf host/busbar/v1.6.0/{asset} -C arch busbar providers.yaml"),
    );
    sh(&root, "openssl ecparam -name prime256v1 -genkey -noout -out k.pem && openssl ec -in k.pem -pubout -out k.pub 2>/dev/null");
    sh(
        &root,
        &format!(
            "cd host/busbar/v1.6.0 && (sha256sum {asset} 2>/dev/null || shasum -a 256 {asset}) > SHA256SUMS && openssl dgst -sha256 -sign ../../../k.pem -out ../../../sig SHA256SUMS && printf '{{\"base64Signature\":\"%s\",\"cert\":\"\",\"rekorBundle\":{{}}}}' \"$(openssl base64 -A -in ../../../sig)\" > SHA256SUMS.sigstore.json"
        ),
    );
    if tamper {
        std::fs::write(root.join("arch/busbar"), "#!/bin/sh\necho evil\n").unwrap();
        sh(
            &root,
            &format!("tar -czf host/busbar/v1.6.0/{asset} -C arch busbar"),
        );
    }
    std::fs::write(root.join("host/busbar/latest.json"), "{\n  \"schema\": 1,\n  \"name\": \"busbar\",\n  \"version\": \"1.6.0\",\n  \"tag\": \"v1.6.0\"\n}\n").unwrap();
    std::fs::write(
        root.join("bin/uname"),
        "#!/bin/sh\ncase \"$1\" in -s) echo Darwin;; -m) echo x86_64;; esac\n",
    )
    .unwrap();
    std::fs::write(
        root.join("bin/curl"),
        "#!/bin/sh\nout=\"\"; url=\"\"; prev=\"\"\nfor a in \"$@\"; do [ \"$prev\" != \"-o\" ] || out=\"$a\"; case \"$a\" in https://*) url=\"$a\";; esac; prev=\"$a\"; done\ncase \"$url\" in\n  https://getbusbar.com/download/*) f=\"$HOST/${url#https://getbusbar.com/download/}\";;\n  https://getbusbar.com/providers.yaml) f=\"$HOST/providers.yaml\";;\n  *) exit 6;;\nesac\n[ -f \"$f\" ] || exit 22\nif [ -n \"$out\" ]; then cp \"$f\" \"$out\"; else cat \"$f\"; fi\n",
    )
    .unwrap();
    sh(&root, "chmod 755 bin/uname bin/curl");
    let s = script();
    let (a, b) = key_span(&s);
    let test_key = std::fs::read_to_string(root.join("k.pub")).unwrap();
    std::fs::write(
        root.join("install.sh"),
        format!("{}{}{}", &s[..a], test_key.trim_end(), &s[b..]),
    )
    .unwrap();
    // A PATH of only the tools the script uses: openssl is the verifier (no cosign on it), curl and uname are stubs.
    for tool in TOOLS {
        let found = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
            .unwrap();
        let p = String::from_utf8_lossy(&found.stdout).trim().to_owned();
        if p.starts_with('/') {
            std::os::unix::fs::symlink(&p, root.join("bin").join(tool)).unwrap();
        }
    }
    let path = root.join("bin").display().to_string();
    let out = Command::new("/bin/sh")
        .arg(root.join("install.sh"))
        .current_dir(&root)
        .env("PATH", path)
        .env("HOST", root.join("host"))
        .env("BUSBAR_INSTALL_DIR", root.join("installed"))
        .env_remove("BUSBAR_VERSION")
        .output()
        .unwrap();
    let installed = std::fs::read_to_string(root.join("installed/busbar")).ok();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&root);
    (out.status.success(), text, installed)
}

#[test]
fn install_sh_installs_a_signed_release_with_a_matching_checksum() {
    let (ok, out, installed) = run("ok", false);
    assert!(ok, "{out}");
    assert!(out.contains("signature verified"), "{out}");
    assert_eq!(installed.as_deref(), Some("#!/bin/sh\necho busbar 1.6.0\n"));
}

#[test]
fn install_sh_refuses_an_archive_whose_checksum_does_not_match() {
    let (ok, out, installed) = run("tamper", true);
    assert!(!ok, "{out}");
    assert!(installed.is_none(), "nothing is installed: {out}");
}

const RC: &str = "1.6.0-rc.1";
const INSTALL_ASSET: &str = "busbar-x86_64-apple-darwin.tar.gz";
const CATALOG: &str = "providers: {}\n";

struct StageFixture {
    root: PathBuf,
}

struct StageResult {
    ok: bool,
    output: String,
    requests: Vec<String>,
    binary: String,
    catalog: String,
}

impl StageFixture {
    fn new(name: &str, archived_catalog: Option<&str>, sidecar: bool) -> Self {
        Self::with_reported_version(name, archived_catalog, sidecar, None)
    }

    fn with_reported_version(
        name: &str,
        archived_catalog: Option<&str>,
        sidecar: bool,
        reported_version: Option<&str>,
    ) -> Self {
        let root = std::env::temp_dir().join(format!(
            "busbar-install-stage-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        for dir in ["bin", "arch", "installed"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        sh(&root, "openssl ecparam -name prime256v1 -genkey -noout -out k.pem && openssl ec -in k.pem -pubout -out k.pub 2>/dev/null");
        // An rc is signed by the QA key, never the release key (D-REL-RC): getbusbar.qa gets its own key pair.
        sh(&root, "openssl ecparam -name prime256v1 -genkey -noout -out kq.pem && openssl ec -in kq.pem -pubout -out kq.pub 2>/dev/null");
        // Both hosts are fully populated. A fallback can succeed, so assertions must catch it.
        for (host, version) in [("getbusbar.com", "1.6.0"), ("getbusbar.qa", RC)] {
            let rel = format!("host/{host}/download/busbar/v{version}");
            std::fs::create_dir_all(root.join(&rel)).unwrap();
            std::fs::write(
                root.join("arch/busbar"),
                format!(
                    "#!/bin/sh\necho busbar {}\n",
                    reported_version.unwrap_or(version)
                ),
            )
            .unwrap();
            let members = if let Some(contents) = archived_catalog {
                std::fs::write(root.join("arch/providers.yaml"), contents).unwrap();
                "busbar providers.yaml"
            } else {
                "busbar"
            };
            sh(
                &root,
                &format!(
                    "chmod 755 arch/busbar && tar -czf {rel}/{INSTALL_ASSET} -C arch {members}"
                ),
            );
            let sums = if sidecar {
                std::fs::write(root.join(&rel).join("providers.yaml"), CATALOG).unwrap();
                format!("{INSTALL_ASSET} providers.yaml")
            } else {
                INSTALL_ASSET.to_owned()
            };
            sh(
                &root.join(&rel),
                &format!("(sha256sum {sums} 2>/dev/null || shasum -a 256 {sums}) > SHA256SUMS"),
            );
            let signer = if host == "getbusbar.qa" {
                "kq.pem"
            } else {
                "k.pem"
            };
            sh(&root, &format!("openssl dgst -sha256 -sign {signer} -out sig {rel}/SHA256SUMS && printf '{{\"base64Signature\":\"%s\"}}' \"$(openssl base64 -A -in sig)\" > {rel}/SHA256SUMS.sigstore.json"));
            std::fs::write(
                root.join(format!("host/{host}/download/busbar/latest.json")),
                "{\"tag\":\"v1.6.0\"}\n",
            )
            .unwrap();
            std::fs::write(root.join(format!("host/{host}/providers.yaml")), CATALOG).unwrap();
        }
        std::fs::write(root.join("installed/busbar"), "previous binary").unwrap();
        std::fs::write(root.join("installed/providers.yaml"), "previous catalog").unwrap();
        std::fs::write(
            root.join("bin/uname"),
            "#!/bin/sh\ncase \"$1\" in -s) echo Darwin;; -m) echo x86_64;; esac\n",
        )
        .unwrap();
        std::fs::write(
            root.join("bin/curl"),
            r#"#!/bin/sh
out=""; url=""; prev=""
for a in "$@"; do
  [ "$prev" != "-o" ] || out="$a"
  case "$a" in https://*) url="$a";; esac
  prev="$a"
done
printf '%s\n' "$url" >> "$REQUESTS"
case "$url" in
  https://raw.githubusercontent.com/GetBusbar/busbar/*)
    f="$HOST/${url#https://}"
    if [ -f "$f" ]; then cp "$f" "$out"; printf 200; else printf 404; fi
    exit 0;;
  https://getbusbar.com/*|https://getbusbar.qa/*) f="$HOST/${url#https://}";;
  *) exit 6;;
esac
[ -f "$f" ] || exit 22
cp "$f" "$out"
"#,
        )
        .unwrap();
        sh(&root, "chmod 755 bin/uname bin/curl");
        for tool in TOOLS {
            let found = Command::new("sh")
                .arg("-c")
                .arg(format!("command -v {tool}"))
                .output()
                .unwrap();
            let path = String::from_utf8_lossy(&found.stdout).trim().to_owned();
            if path.starts_with('/') {
                std::os::unix::fs::symlink(path, root.join("bin").join(tool)).unwrap();
            }
        }
        let source = script();
        let (start, end) = key_span(&source);
        let key = std::fs::read_to_string(root.join("k.pub")).unwrap();
        let source = format!("{}{}{}", &source[..start], key.trim_end(), &source[end..]);
        let (start, end) = qa_key_span(&source);
        let qa_key = std::fs::read_to_string(root.join("kq.pub")).unwrap();
        std::fs::write(
            root.join("install.sh"),
            format!(
                "{}{}{}",
                &source[..start],
                qa_key.trim_end(),
                &source[end..]
            ),
        )
        .unwrap();
        Self { root }
    }

    fn candidate(&self, file: &str) -> PathBuf {
        self.root
            .join(format!("host/getbusbar.qa/download/busbar/v{RC}/{file}"))
    }

    fn run(&self, stage: Option<&str>, version: Option<&str>) -> StageResult {
        let mut command = Command::new("/bin/sh");
        command
            .arg(self.root.join("install.sh"))
            .current_dir(&self.root)
            .env("PATH", self.root.join("bin"))
            .env("HOST", self.root.join("host"))
            .env("REQUESTS", self.root.join("requests"))
            .env("RENAME_INJECTED", self.root.join("rename-injected"))
            .env("BUSBAR_INSTALL_DIR", self.root.join("installed"))
            .env_remove("BUSBAR_STAGE")
            .env_remove("BUSBAR_VERSION");
        if let Some(stage) = stage {
            command.env("BUSBAR_STAGE", stage);
        }
        if let Some(version) = version {
            command.env("BUSBAR_VERSION", version);
        }
        let out = command.output().unwrap();
        StageResult {
            ok: out.status.success(),
            output: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            requests: std::fs::read_to_string(self.root.join("requests"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect(),
            binary: std::fs::read_to_string(self.root.join("installed/busbar")).unwrap(),
            catalog: std::fs::read_to_string(self.root.join("installed/providers.yaml")).unwrap(),
        }
    }
}

impl Drop for StageFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

fn assert_qa_requests(requests: &[String]) {
    let base = format!("https://getbusbar.qa/download/busbar/v{RC}/");
    assert!(
        requests.iter().all(|url| url.starts_with(&base)),
        "{requests:?}"
    );
}

fn assert_refused(result: &StageResult) {
    assert!(!result.ok, "{}", result.output);
    assert_eq!(result.binary, "previous binary", "{}", result.output);
    assert_eq!(result.catalog, "previous catalog", "{}", result.output);
}

#[test]
fn install_sh_qa_installs_only_the_explicit_signed_rc() {
    let fixture = StageFixture::new("qa-ok", Some(CATALOG), false);
    let out = fixture.run(Some("qa"), Some(RC));
    assert!(out.ok, "{}", out.output);
    assert_eq!(out.binary, format!("#!/bin/sh\necho busbar {RC}\n"));
    assert_eq!(out.catalog, CATALOG);
    assert_eq!(out.requests.len(), 3);
    assert_qa_requests(&out.requests);
}

#[test]
fn install_sh_qa_accepts_only_a_verified_versioned_sidecar_catalog() {
    let fixture = StageFixture::new("qa-sidecar", None, true);
    let out = fixture.run(Some("qa"), Some(RC));
    assert!(out.ok, "{}", out.output);
    assert_eq!(out.binary, format!("#!/bin/sh\necho busbar {RC}\n"));
    assert_eq!(out.catalog, CATALOG);
    assert_eq!(out.requests.len(), 4);
    assert_qa_requests(&out.requests);
}

#[test]
fn install_sh_qa_refuses_missing_or_unverified_candidate_assets_without_replacing_files() {
    for fault in [
        "SHA256SUMS",
        "SHA256SUMS.sigstore.json",
        INSTALL_ASSET,
        "missing-catalog",
        "empty-catalog",
        "bad-signature",
        "bad-archive",
        "missing-sidecar",
        "bad-sidecar",
        "unsigned-sidecar",
    ] {
        let catalog = match fault {
            "missing-catalog" | "missing-sidecar" | "bad-sidecar" | "unsigned-sidecar" => None,
            "empty-catalog" => Some(""),
            _ => Some(CATALOG),
        };
        let fixture = StageFixture::new(
            fault,
            catalog,
            matches!(fault, "missing-sidecar" | "bad-sidecar"),
        );
        match fault {
            "SHA256SUMS" | "SHA256SUMS.sigstore.json" | INSTALL_ASSET => {
                std::fs::remove_file(fixture.candidate(fault)).unwrap()
            }
            "bad-signature" => std::fs::write(
                fixture.candidate("SHA256SUMS.sigstore.json"),
                "{\"base64Signature\":\"AAAA\"}",
            )
            .unwrap(),
            "bad-archive" => std::fs::write(fixture.candidate(INSTALL_ASSET), "tampered").unwrap(),
            "missing-sidecar" => std::fs::remove_file(fixture.candidate("providers.yaml")).unwrap(),
            "bad-sidecar" | "unsigned-sidecar" => {
                std::fs::write(fixture.candidate("providers.yaml"), "unverified catalog").unwrap()
            }
            _ => {}
        }
        let out = fixture.run(Some("qa"), Some(RC));
        assert_refused(&out);
        assert_qa_requests(&out.requests);
        assert!(!out.requests.is_empty(), "{}", out.output);
    }
}

#[test]
fn install_sh_qa_refuses_unpinned_or_non_launch_candidates_before_fetching() {
    for (name, version) in [
        ("absent", None),
        ("empty", Some("")),
        ("final", Some("1.6.0")),
        ("old", Some("1.5.5")),
        ("other", Some("1.7.0-rc.1")),
        ("zero", Some("1.6.0-rc.0")),
        ("beta", Some("1.6.0-beta.1")),
        ("path", Some("1.6.0-rc.1/evil")),
    ] {
        let fixture = StageFixture::new(name, Some(CATALOG), false);
        let out = fixture.run(Some("qa"), version);
        assert_refused(&out);
        assert_eq!(out.requests, Vec::<String>::new());
    }
}

#[test]
fn install_sh_qa_does_not_substitute_another_rc_or_latest_for_a_missing_pin() {
    let fixture = StageFixture::new("missing-pin", Some(CATALOG), false);
    let out = fixture.run(Some("qa"), Some("1.6.0-rc.2"));
    assert_refused(&out);
    assert_eq!(
        out.requests,
        ["https://getbusbar.qa/download/busbar/v1.6.0-rc.2/SHA256SUMS"]
    );
}

#[test]
fn install_sh_production_defaults_to_latest_final_and_rejects_rcs() {
    let fixture = StageFixture::new("production", Some(CATALOG), false);
    let out = fixture.run(None, None);
    assert!(out.ok, "{}", out.output);
    assert_eq!(out.binary, "#!/bin/sh\necho busbar 1.6.0\n");
    assert_eq!(out.catalog, CATALOG);
    assert_eq!(
        out.requests[0],
        "https://getbusbar.com/download/busbar/latest.json"
    );
    assert!(out
        .requests
        .iter()
        .all(|url| url.starts_with("https://getbusbar.com/download/busbar/")));

    for (name, stage, version) in [
        ("default-rc", None, Some(RC)),
        ("main-rc", Some("main"), Some(RC)),
        ("bad-stage", Some("qaa"), None),
    ] {
        let fixture = StageFixture::new(name, Some(CATALOG), false);
        let out = fixture.run(stage, version);
        assert_refused(&out);
        assert_eq!(out.requests, Vec::<String>::new());
    }
    let fixture = StageFixture::new("latest-rc", Some(CATALOG), false);
    std::fs::write(
        fixture
            .root
            .join("host/getbusbar.com/download/busbar/latest.json"),
        format!("{{\"tag\":\"v{RC}\"}}\n"),
    )
    .unwrap();
    let out = fixture.run(None, None);
    assert_refused(&out);
    assert_eq!(
        out.requests,
        ["https://getbusbar.com/download/busbar/latest.json"]
    );
}

#[test]
fn production_prefers_a_signed_catalog_and_refuses_a_bad_signed_sidecar() {
    let fixture = StageFixture::new("main-sidecar", None, true);
    let result = fixture.run(None, Some("1.6.0"));
    assert!(result.ok, "{}", result.output);
    assert_eq!(result.catalog, CATALOG);
    assert!(result
        .requests
        .contains(&"https://getbusbar.com/download/busbar/v1.6.0/providers.yaml".into()));

    std::fs::write(
        fixture
            .root
            .join("host/getbusbar.com/download/busbar/v1.6.0/providers.yaml"),
        "wrong catalog",
    )
    .unwrap();
    let result = fixture.run(None, Some("1.6.0"));
    assert!(!result.ok);
    assert!(result.output.contains("checksum mismatch"));
    assert!(result
        .requests
        .iter()
        .all(|url| url.starts_with("https://getbusbar.com/download/")));
}

#[test]
fn binary_only_releases_prefer_the_embedded_source_commit_then_the_legacy_tag() {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let receipt = format!("1.6.0\necho build: source-clean=true source-commit={commit}");
    for (name, version, reference) in [
        ("source-commit", Some(receipt.as_str()), commit),
        ("source-tag", None, "refs/tags/v1.6.0"),
    ] {
        let fixture = StageFixture::with_reported_version(name, None, false, version);
        let raw = format!("raw.githubusercontent.com/GetBusbar/busbar/{reference}");
        let dir = fixture.root.join("host").join(&raw);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("providers.yaml"), "source catalog").unwrap();
        let result = fixture.run(None, Some("1.6.0"));
        assert!(result.ok, "{}", result.output);
        assert_eq!(result.catalog, "source catalog");
        assert_eq!(
            result.requests.last().unwrap(),
            &format!("https://{raw}/providers.yaml")
        );
        assert!(result.output.contains("no separate release checksum"));
    }
}

#[test]
fn only_a_missing_legacy_tag_catalog_uses_the_site_wide_copy() {
    let fixture = StageFixture::new("main-legacy-catalog", None, false);
    let result = fixture.run(None, Some("1.6.0"));
    assert!(result.ok, "{}", result.output);
    assert_eq!(
        result.requests.last().unwrap(),
        "https://getbusbar.com/providers.yaml"
    );
    assert!(result.output.contains("legacy site-wide HTTPS catalog"));

    let fixture = StageFixture::new("main-missing-catalog", None, false);
    std::fs::remove_file(fixture.root.join("host/getbusbar.com/providers.yaml")).unwrap();
    assert_refused(&fixture.run(None, Some("1.6.0")));
}

#[test]
fn an_explicit_pin_must_match_the_version_reported_by_the_signed_binary() {
    let fixture =
        StageFixture::with_reported_version("wrong-version", Some(CATALOG), false, Some("1.6.1"));
    let result = fixture.run(None, Some("1.6.0"));
    assert_refused(&result);
    assert!(
        result.output.contains("expected busbar 1.6.0"),
        "{}",
        result.output
    );
}

#[test]
fn a_failed_binary_rename_restores_the_previous_catalog() {
    let fixture = StageFixture::new("rename-error", Some(CATALOG), false);
    let mv = fixture.root.join("bin/mv");
    std::fs::rename(&mv, fixture.root.join("bin/real-mv")).unwrap();
    std::fs::write(
        &mv,
        r#"#!/bin/sh
case "$3" in */installed/busbar) printf '%s\n' binary-rename-injected > "$RENAME_INJECTED"; exit 1 ;; esac
exec real-mv "$@"
"#,
    )
    .unwrap();
    sh(&fixture.root, "chmod 755 bin/mv");
    let result = fixture.run(None, Some("1.6.0"));
    assert_refused(&result);
    assert!(
        result.output.contains("could not install busbar"),
        "{}",
        result.output
    );
    assert_eq!(
        std::fs::read_to_string(fixture.root.join("rename-injected"))
            .unwrap()
            .trim(),
        "binary-rename-injected"
    );
}

#[test]
fn install_sh_qa_refuses_an_rc_signed_by_the_release_key() {
    // getbusbar.qa re-signed with the release (prod) key: a qa install verifies with the QA key only.
    let fixture = StageFixture::new("qa-prod-signed", Some(CATALOG), false);
    let rel = format!("host/getbusbar.qa/download/busbar/v{RC}");
    sh(&fixture.root, &format!("openssl dgst -sha256 -sign k.pem -out sig {rel}/SHA256SUMS && printf '{{\"base64Signature\":\"%s\"}}' \"$(openssl base64 -A -in sig)\" > {rel}/SHA256SUMS.sigstore.json"));
    let out = fixture.run(Some("qa"), Some(RC));
    assert_refused(&out);
    assert_qa_requests(&out.requests);
}

#[test]
fn install_sh_production_refuses_a_final_signed_by_the_qa_key() {
    let fixture = StageFixture::new("prod-qa-signed", Some(CATALOG), false);
    let rel = "host/getbusbar.com/download/busbar/v1.6.0";
    sh(&fixture.root, &format!("openssl dgst -sha256 -sign kq.pem -out sig {rel}/SHA256SUMS && printf '{{\"base64Signature\":\"%s\"}}' \"$(openssl base64 -A -in sig)\" > {rel}/SHA256SUMS.sigstore.json"));
    let out = fixture.run(None, None);
    assert_refused(&out);
}
