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
    "install",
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
    let asset = "busbar-x86_64-apple-darwin.tar.gz";
    sh(
        &root,
        &format!("chmod 755 arch/busbar && tar -czf host/busbar/v1.6.0/{asset} -C arch busbar"),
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
    std::fs::write(root.join("host/providers.yaml"), "providers: {}\n").unwrap();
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
