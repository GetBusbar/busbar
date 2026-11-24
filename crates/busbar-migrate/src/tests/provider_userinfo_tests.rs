// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::path::Path;

use busbar_contract::yaml::{Value, ValueExt};

use super::*;

const PASSWORD: &str = "s3cr%40t";

fn lifted(text: &str) -> (Value, Vec<String>, Vec<SecretFile>) {
    let resolved = busbar_contract::yaml::from_str::<Value>(text).expect("yaml");
    let Value::Map(mut root) = resolved.clone() else {
        panic!("a mapping");
    };
    let mut report = Vec::new();
    let mut secrets = Vec::new();
    lift(
        &mut root,
        &resolved,
        &Value::Null,
        Path::new("/etc/busbar/config.yaml"),
        &mut report,
        &mut secrets,
    )
    .expect("lifted");
    (Value::Map(root), report, secrets)
}

#[test]
fn a_userinfo_with_no_credential_becomes_a_basic_binding_and_a_0600_secret_file() {
    let (after, report, secrets) = lifted(&format!(
        "providers:\n  lan:\n    base_url: https://alice:{PASSWORD}@api.example.com/v1\n"
    ));
    let lan = after.at("providers").at("lan");
    assert_eq!(
        lan.at("base_url").as_str(),
        Some("https://api.example.com/v1")
    );
    assert_eq!(lan.at("auth").as_str(), Some("lan-basic"));
    let instance = after.at("identity-providers").at("lan-basic");
    assert_eq!(instance.at("module").as_str(), Some("auth-header"));
    assert_eq!(instance.at("settings").at("style").as_str(), Some("basic"));
    assert_eq!(
        instance.at("settings").at("settings").at("user").as_str(),
        Some("alice")
    );
    assert_eq!(secrets.len(), 1);
    assert_eq!(
        secrets[0].bytes(),
        b"s3cr@t",
        "the password, percent-decoded"
    );
    let file = secrets[0].path().to_str().expect("utf-8");
    // In config.yaml's directory, made absolute (on Windows, `<drive>:\etc\busbar`).
    let dir = std::path::absolute(Path::new("/etc/busbar")).expect("absolute");
    assert!(secrets[0].path().starts_with(&dir), "{file}");
    assert_eq!(
        instance.at("settings").at("credential").at("file").as_str(),
        Some(file)
    );
    assert_eq!(report.len(), 1, "{report:?}");
    for line in &report {
        assert!(
            !line.contains("s3cr") && !line.contains(PASSWORD),
            "never the password: {line}"
        );
    }
}

#[test]
fn a_legacy_https_authority_moves_only_the_decoded_password_to_the_secret_file() {
    for document in [
        "providers:\n  lan:\n    base_url: https:///alice:sample%20code@llm.example:8443/v1\n",
        // The YAML escape becomes a literal tab. URL preprocessing removes it before %20 decodes.
        r#"providers:
  lan:
    base_url: "https://alice:sample%2\t0code@llm.example:8443/v1"
"#,
    ] {
        let (after, report, secrets) = lifted(document);
        let lan = after.at("providers").at("lan");
        assert!(lan.at("base_url").as_str() == Some("https://llm.example:8443/v1"));
        assert_eq!(lan.at("auth").as_str(), Some("lan-basic"));
        let settings = after
            .at("identity-providers")
            .at("lan-basic")
            .at("settings");
        assert_eq!(settings.at("settings").at("user").as_str(), Some("alice"));
        assert_eq!(secrets.len(), 1);
        let file = secrets[0].path().to_str().expect("UTF-8 path");
        assert_eq!(settings.at("credential").at("file").as_str(), Some(file));
        assert!(secrets[0].bytes() == b"sample code");
        assert_eq!(report.len(), 1);
        assert!(!report[0].contains("sample"));
    }
}

#[test]
fn unrepresentable_passwords_are_removed_and_the_report_explains_the_legacy_header() {
    for (document, explanation) in [
        (
            "providers:\n  lan:\n    base_url: https://alice:sample%FF@llm.example/v1\n",
            "treated the non-UTF-8 password as absent and sent Basic with an empty password",
        ),
        (
            "providers:\n  lan:\n    base_url: https://alice:@llm.example/v1\n",
            "sent Basic with an empty password",
        ),
        (
            "providers:\n  lan:\n    base_url: https://alice:%20%09@llm.example/v1\n",
            "sent the whitespace-only password as written",
        ),
    ] {
        let (after, report, secrets) = lifted(document);
        let lan = after.at("providers").at("lan");
        assert!(lan.at("base_url").as_str() == Some("https://llm.example/v1"));
        assert!(lan.get("auth").is_none());
        assert!(after.get("identity-providers").is_none());
        assert!(secrets.is_empty());
        assert_eq!(report.len(), 1);
        assert!(report[0].contains(explanation));
        assert!(report[0].contains("the current credential must be nonblank"));
        assert!(!report[0].contains("sample") && !report[0].contains("%20%09"));
    }
}

#[cfg(unix)]
#[test]
fn an_unreferenceable_path_leaves_the_password_with_its_wiping_owner() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let config = Path::new(OsStr::from_bytes(b"/fixture/\xff/config.yaml"));
    let mut parts = split("https://alice:sample@llm.example").expect("userinfo");
    let instance = [SECTION.to_owned(), "lan-basic".to_owned()];
    let result = SecretFile::lifted(config, &instance, CREDENTIAL_AT, &mut parts.password);
    assert!(
        matches!(result, Err(Refusal::Config(ref text)) if text.contains("is not UTF-8") && !text.contains("sample"))
    );
    assert!(parts.password.as_slice() == b"sample");
}

#[test]
fn a_userinfo_beside_an_api_key_or_an_authorization_header_is_dropped_and_reported() {
    for entry in ["api_key: {env: KEY}", "Authorization: Bearer x"] {
        let (after, report, secrets) = lifted(&format!(
            "providers:\n  lan:\n    base_url: http://bob:{PASSWORD}@10.0.0.5:8080/v1\n    {entry}\n"
        ));
        let lan = after.at("providers").at("lan");
        assert_eq!(
            lan.at("base_url").as_str(),
            Some("http://10.0.0.5:8080/v1"),
            "{entry}"
        );
        assert!(lan.get("auth").is_none(), "{entry}");
        assert!(after.get("identity-providers").is_none(), "{entry}");
        assert!(secrets.is_empty(), "{entry}");
        assert_eq!(report.len(), 1, "{entry}: {report:?}");
        assert!(report[0].contains("providers.lan.base_url"), "{report:?}");
        assert!(
            !report[0].contains("s3cr"),
            "never the password: {report:?}"
        );
    }
}

#[test]
fn a_url_with_no_userinfo_is_left_as_written() {
    let text = "providers:\n  cloud:\n    base_url: https://api.example.com/v1\n";
    let (after, report, secrets) = lifted(text);
    assert_eq!(
        after,
        busbar_contract::yaml::from_str::<Value>(text).expect("yaml")
    );
    assert!(report.is_empty() && secrets.is_empty(), "{report:?}");
}

#[test]
fn a_taken_instance_name_is_refused_naming_it() {
    let resolved = busbar_contract::yaml::from_str::<Value>(&format!(
        "providers:\n  lan:\n    base_url: https://alice:{PASSWORD}@api.example.com\n\
         identity-providers:\n  lan-basic: {{module: auth-header}}\n"
    ))
    .expect("yaml");
    let Value::Map(mut root) = resolved.clone() else {
        panic!("a mapping");
    };
    let refused = lift(
        &mut root,
        &resolved,
        &Value::Null,
        Path::new("config.yaml"),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("taken");
    let shown = format!("{refused:?}");
    assert!(shown.contains("identity-providers.lan-basic"), "{shown}");
    assert!(!shown.contains("s3cr"), "{shown}");
}
