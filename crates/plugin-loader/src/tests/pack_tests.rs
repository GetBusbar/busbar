// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_loader::sign::HookNeeds;

static PACK_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn native_library() -> std::path::PathBuf {
    let executable = std::env::current_exe().unwrap();
    let path = executable
        .parent()
        .and_then(std::path::Path::parent)
        .unwrap()
        .join("examples")
        // The platform's library file name (what `plugin_library_filename` answers; that helper is
        // test-support only, and this binary's test build does not enable the feature).
        .join(format!(
            "{}native_pack_fixture{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        ));
    assert!(
        path.is_file(),
        "the native_pack_fixture example must be built by CI"
    );
    path
}

fn native_args(library: &std::path::Path, output: &std::path::Path) -> Vec<String> {
    [
        "--lib",
        library.to_str().unwrap(),
        "--name",
        "native-pack-fixture",
        "--alias",
        "native",
        "--kind",
        "secret",
        "--publisher",
        "fixture",
        "--out",
        output.to_str().unwrap(),
    ]
    .map(str::to_owned)
    .into()
}

#[test]
fn pack_refuses_unstamped_images_without_a_native_flag_or_output() {
    let dir = std::env::temp_dir().join(format!("plugin-pack-unstamped-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let library = dir.join("legacy.so");
    let output = dir.join("legacy.tar.gz");
    std::fs::write(&library, b"not a native image").unwrap();
    let _ = std::fs::remove_file(&output);
    let args = [
        "--lib",
        library.to_str().unwrap(),
        "--name",
        "legacy",
        "--alias",
        "old",
        "--kind",
        "secret",
        "--version",
        "1.6.0",
        "--publisher",
        "fixture",
        "--out",
        output.to_str().unwrap(),
        "--allow-unsigned",
    ]
    .map(str::to_owned);
    assert_eq!(pack(&args), ExitCode::FAILURE);
    assert!(
        !output.exists(),
        "an unstamped image must never be packaged"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pack_refuses_unknown_and_duplicate_scalar_flags() {
    for args in [
        vec!["--needs-promt", "rw"],
        vec!["--setings-schema-file", "schema.json"],
        vec!["--name", "first", "--name", "second"],
        vec!["--schema-derived", "--schema-derived"],
        vec!["--allow-unsigned", "--allow-unsigned"],
        vec!["--native", "--native"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        assert!(parse_flags(&args).is_err(), "{args:?}");
    }
    let args = [
        "--needs-prompt",
        "rw",
        "--former-name",
        "old-a",
        "--former-name",
        "old-b",
    ];
    let flags = parse_flags(&args.map(str::to_owned)).unwrap();
    assert_eq!(flags.map["needs-prompt"], "rw");
    assert_eq!(flags.former_names, ["old-a", "old-b"]);
    assert!(parse_flags(&["--native".into()]).unwrap().native);
}

#[test]
fn pack_user_need_has_no_rewrite_level() {
    for level in ["rw", "readwrite", "read-write", " RW "] {
        assert!(parse_flags(&["--needs-user".to_owned(), level.to_owned()]).is_err());
    }
    for level in ["no", "none", "ro", "read", "RO"] {
        assert!(parse_flags(&["--needs-user".to_owned(), level.to_owned()]).is_ok());
    }
}

#[test]
fn packed_tarball_verifies_end_to_end() {
    let seed = [7u8; 32];
    let key = SigningKey::from_bytes(&seed);
    let lib = b"pretend cdylib bytes";
    let m = Manifest {
        name: "acme-store-x".into(),
        alias: "x".into(),
        kind: "store".into(),
        version: "1.0.0".into(),
        publisher: "acme".into(),
        abi_version: busbar_plugin_loader::supported_abi("store").unwrap(),
        sha256: String::new(),
        signature: String::new(),
        description: String::new(),
        homepage: String::new(),
        license: String::new(),
        needs: Default::default(),
        settings_schema: None,
        schema_derived: false,
        host: None,
        declares: Default::default(),
        statement: None,
        former_names: Vec::new(),
    };
    let signed = sign(&key, m, lib);
    busbar_plugin_loader::sign::validate_structure(
        &signed,
        lib,
        &busbar_plugin_loader::supported_abi,
        busbar_plugin_loader::sign::HOST_IDENTITY,
    )
    .expect("structural");
    let tarball = busbar_plugin_loader::tarball::package(&signed, "lib.so", lib).unwrap();
    let up = busbar_plugin_loader::tarball::unpack(&tarball).unwrap();
    let mut policy = busbar_plugin_loader::sign::TrustPolicy::default();
    policy.publishers.insert(
        "acme".into(),
        busbar_plugin_loader::sign::PublisherTrust {
            plugins: [up.manifest.name.clone()].into_iter().collect(),
            keys: vec![busbar_plugin_loader::sign::PublisherKey {
                key: key.verifying_key(),
                revoked: false,
            }],
        },
    );
    assert!(matches!(
        busbar_plugin_loader::sign::evaluate(&up.lib_bytes, &up.manifest, &policy).unwrap(),
        busbar_plugin_loader::sign::Verdict::Trusted { .. }
    ));
}

#[test]
fn pack_cli_respects_allow_untrusted_and_returns_the_right_exit_code() {
    let _environment = PACK_ENV.lock().unwrap();
    std::env::remove_var(SIGN_KEY_ENV);
    let dir = std::env::temp_dir().join(format!("plugin-pack-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let lib_path = native_library();
    let out_path = dir.join("out.tar.gz");
    let args = |out: &std::path::Path, extra: &[&str]| -> Vec<String> {
        let mut args = native_args(&lib_path, out);
        args.extend(extra.iter().map(|s| s.to_string()));
        args
    };
    let _ = std::fs::remove_file(&out_path);
    assert_eq!(pack(&args(&out_path, &[])), ExitCode::FAILURE);
    assert!(
        !out_path.exists(),
        "a failed pack must not leave a tarball behind"
    );
    assert_eq!(
        pack(&args(&out_path, &["--allow-unsigned"])),
        ExitCode::SUCCESS
    );
    assert!(
        out_path.exists(),
        "a successful pack must write the tarball"
    );
    let up = busbar_plugin_loader::tarball::unpack(&std::fs::read(&out_path).unwrap()).unwrap();
    assert!(
        up.manifest.signature.is_empty(),
        "--allow-unsigned must produce an UNSIGNED manifest"
    );
    assert_eq!(up.lib_bytes, std::fs::read(&lib_path).unwrap());
    assert_eq!(up.manifest.sha256, sha256_hex(&up.lib_bytes));
    assert_eq!(up.manifest.version, env!("CARGO_PKG_VERSION"));
    let stated = up
        .manifest
        .stated()
        .unwrap()
        .expect("a native pack signs the image's own statement");
    assert_eq!(
        (
            stated.name.as_str(),
            stated.version.as_str(),
            stated.kind_abi
        ),
        (
            up.manifest.name.as_str(),
            up.manifest.version.as_str(),
            up.manifest.abi_version
        )
    );
    assert!(
        busbar_plugin_loader::sign::evaluate(&up.lib_bytes, &up.manifest, &Default::default())
            .is_err()
    );
    let policy = busbar_plugin_loader::sign::TrustPolicy {
        allow_untrusted: true,
        ..Default::default()
    };
    assert!(matches!(
        busbar_plugin_loader::sign::evaluate(&up.lib_bytes, &up.manifest, &policy).unwrap(),
        busbar_plugin_loader::sign::Verdict::Allowed { .. }
    ));
    {
        use std::os::unix::ffi::OsStringExt;
        let bad_out = dir.join("bad-key.tar.gz");
        std::env::set_var(SIGN_KEY_ENV, std::ffi::OsString::from_vec(vec![0xff, 0xfe]));
        let code = pack(&args(&bad_out, &["--allow-unsigned"]));
        std::env::remove_var(SIGN_KEY_ENV);
        assert_eq!(
            code,
            ExitCode::FAILURE,
            "a set-but-unreadable signing key must not fall back to an unsigned tarball"
        );
        assert!(!bad_out.exists(), "no tarball for an unreadable key");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pack_cli_refuses_external_operational_metadata() {
    let dir = std::env::temp_dir().join(format!("plugin-pack-declares-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let library = native_library();
    let output = dir.join("out.tar.gz");
    let _ = std::fs::remove_file(&output);
    let declares = dir.join("declares.json");
    std::fs::write(
        &declares,
        serde_json::json!({
            "metrics": [{"name": "busbar_x_total", "type": "counter", "shed": true}],
            "diagnostics": [{"code": 7999, "slug": "x", "title": "X", "severity": "actionable",
                              "summary": "s", "action": "a", "since": "1.6.0"}],
            "destinations": ["path"],
        })
        .to_string(),
    )
    .unwrap();
    for extra in [
        vec!["--declares-file", declares.to_str().unwrap()],
        vec![
            "--settings-schema-file",
            "a-file-that-must-not-be-read.json",
        ],
        vec!["--schema-derived"],
        vec!["--needs-prompt", "rw"],
        vec!["--needs-user", "ro"],
    ] {
        let mut args = native_args(&library, &output);
        args.push("--allow-unsigned".into());
        args.extend(extra.iter().map(|flag| (*flag).to_owned()));
        assert_eq!(pack(&args), ExitCode::FAILURE, "{extra:?}");
        assert!(!output.exists(), "a refused pack must not leave a tarball");
    }
    std::fs::write(&declares, r#"{"metrics": [], "series": []}"#).unwrap();
    let mut args = native_args(&library, &output);
    args.extend([
        "--declares-file".into(),
        declares.to_str().unwrap().into(),
        "--allow-unsigned".into(),
    ]);
    assert_eq!(pack(&args), ExitCode::FAILURE);
    assert!(
        !output.exists(),
        "a malformed external declaration cannot produce a tarball"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pack_cli_leaves_operational_metadata_in_the_signed_image() {
    let _environment = PACK_ENV.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("plugin-pack-needs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let library = native_library();
    let output = dir.join("out.tar.gz");
    let _ = std::fs::remove_file(&output);
    let mut args = native_args(&library, &output);
    args.push("--allow-unsigned".into());
    assert_eq!(pack(&args), ExitCode::SUCCESS);
    let unpacked = busbar_plugin_loader::tarball::unpack(&std::fs::read(&output).unwrap()).unwrap();
    let manifest = unpacked.manifest;
    assert_eq!(manifest.declares, Default::default());
    assert_eq!(manifest.needs, Default::default());
    assert!(manifest.settings_schema.is_none());
    assert!(!manifest.schema_derived);
    let stated = manifest
        .stated()
        .unwrap()
        .expect("a native pack signs the image's own statement");
    assert_eq!(
        (
            stated.name.as_str(),
            stated.version.as_str(),
            stated.kind_abi
        ),
        (
            manifest.name.as_str(),
            manifest.version.as_str(),
            manifest.abi_version
        )
    );
    assert_eq!(unpacked.lib_bytes, std::fs::read(&library).unwrap());
    assert_eq!(manifest.sha256, sha256_hex(&unpacked.lib_bytes));
    let signed = serde_json::to_value(&manifest).unwrap();
    assert!(
        signed["declares"].get("needs").is_none(),
        "the signed manifest carries no needs: {signed}"
    );
    std::fs::remove_file(&output).unwrap();
    let declarations = dir.join("declares.json");
    for value in [
        r#"{"destinations":["url"],"needs":["scheme-a","scheme-b"]}"#,
        r#"{"needs":"scheme-a"}"#,
        r#"{"needs":[7]}"#,
        r#"{"needs":[""]}"#,
        r#"{"needs":["scheme-a"],"series":[]}"#,
    ] {
        std::fs::write(&declarations, value).unwrap();
        let mut overridden = args.clone();
        overridden.extend([
            "--declares-file".into(),
            declarations.to_str().unwrap().into(),
        ]);
        assert_eq!(
            pack(&overridden),
            ExitCode::FAILURE,
            "{value} must be refused"
        );
        assert!(
            !output.exists(),
            "{value}: a refused pack must not leave a tarball"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pack_cli_signs_the_former_names() {
    let _environment = PACK_ENV.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("plugin-pack-former-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let library = native_library();
    let pack_with = |former: &[&str]| {
        let output = dir.join("out.tar.gz");
        let _ = std::fs::remove_file(&output);
        let mut args = native_args(&library, &output);
        args.push("--allow-unsigned".into());
        for word in former {
            args.extend(["--former-name".into(), (*word).into()]);
        }
        let code = pack(&args);
        let unpacked = std::fs::read(&output).ok().map(|bytes| {
            busbar_plugin_loader::tarball::unpack(&bytes)
                .unwrap()
                .manifest
        });
        (code, unpacked)
    };
    for former in [&["old-native"][..], &[]] {
        let (code, packed) = pack_with(former);
        assert_eq!(code, ExitCode::SUCCESS);
        let manifest = packed.expect("the tarball was written");
        assert_eq!(manifest.former_names, ["old-native", "native"]);
        assert!(manifest.answers_to("old-native") && manifest.answers_to("native"));
        assert!(String::from_utf8(canonical_manifest_bytes(&manifest))
            .unwrap()
            .contains("former_names"));
    }
    for bad in [
        "Old_Native",
        "native-pack-fixture",
        "native",
        "other-native",
    ] {
        let (code, packed) = pack_with(&[bad]);
        assert_eq!(code, ExitCode::FAILURE, "{bad}");
        assert!(
            packed.is_none(),
            "a refused pack must not leave a tarball ({bad})"
        );
    }
    for bad in [&["old-native", "native"][..], &["old-native", "old-native"]] {
        let (code, packed) = pack_with(bad);
        assert_eq!(code, ExitCode::FAILURE, "{bad:?}");
        assert!(
            packed.is_none(),
            "a refused pack must not leave a tarball ({bad:?})"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn need_level_parsing() {
    assert_eq!(parse_need_level("no").unwrap(), NeedLevel::No);
    assert_eq!(parse_need_level("").unwrap(), NeedLevel::No);
    assert_eq!(parse_need_level("RO").unwrap(), NeedLevel::Ro);
    assert_eq!(parse_need_level("read").unwrap(), NeedLevel::Ro);
    assert_eq!(parse_need_level(" rw ").unwrap(), NeedLevel::Rw);
    assert_eq!(parse_need_level("read-write").unwrap(), NeedLevel::Rw);
    assert!(parse_need_level("maybe").is_err());
}

#[test]
fn packed_hook_needs_prompt_rw_is_signed() {
    let seed = [3u8; 32];
    let key = SigningKey::from_bytes(&seed);
    let lib = b"pretend compress cdylib";
    let m = Manifest {
        name: "busbar-compress".into(),
        alias: "compress".into(),
        kind: "hook".into(),
        version: "1.5.0".into(),
        publisher: "busbar".into(),
        abi_version: busbar_plugin_loader::supported_abi("hook").unwrap(),
        sha256: String::new(),
        signature: String::new(),
        description: String::new(),
        homepage: String::new(),
        license: String::new(),
        needs: HookNeeds {
            prompt: NeedLevel::Rw,
            user: NeedLevel::No,
        },
        settings_schema: None,
        schema_derived: false,
        host: None,
        declares: Default::default(),
        statement: None,
        former_names: Vec::new(),
    };
    let signed = busbar_plugin_loader::sign::seal_test_artifact(&key, m, lib);
    assert_eq!(signed.needs.prompt, NeedLevel::Rw);
    busbar_plugin_loader::sign::validate_structure(
        &signed,
        lib,
        &busbar_plugin_loader::supported_abi,
        busbar_plugin_loader::sign::HOST_IDENTITY,
    )
    .expect("structural");

    let tarball = busbar_plugin_loader::tarball::package(&signed, "lib.so", lib).unwrap();
    let up = busbar_plugin_loader::tarball::unpack(&tarball).unwrap();
    let policy = busbar_plugin_loader::sign::TrustPolicy {
        first_party_key: Some(key.verifying_key()),
        binary_version: "1.5.0".into(),
        ..Default::default()
    };
    assert!(matches!(
        busbar_plugin_loader::sign::evaluate(&up.lib_bytes, &up.manifest, &policy).unwrap(),
        busbar_plugin_loader::sign::Verdict::Trusted { .. }
    ));
}

#[test]
fn flag_parsing() {
    let args: Vec<String> = ["--lib", "a.so", "--allow-unsigned", "--name", "n"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let Flags {
        map: flags,
        allow_unsigned: unsigned,
        schema_derived,
        former_names,
        native,
    } = parse_flags(&args).unwrap();
    assert!(unsigned);
    assert!(!schema_derived);
    assert!(!native);
    assert!(former_names.is_empty());
    assert_eq!(flags["lib"], "a.so");
    assert_eq!(flags["name"], "n");
    assert!(parse_flags(&["--dangling".to_string()]).is_err());
    assert!(parse_flags(&["bare".to_string()]).is_err());

    let with_derived: Vec<String> = ["--schema-derived", "--lib", "a.so"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(parse_flags(&with_derived).unwrap().schema_derived);

    let former: Vec<String> = [
        "--former-name",
        "busbar-sample-hook",
        "--name",
        "busbar-hook-sample-hook",
        "--former-name",
        "busbar-sample-hook-hook",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let f = parse_flags(&former).unwrap();
    assert_eq!(
        f.former_names,
        ["busbar-sample-hook", "busbar-sample-hook-hook"]
    );
    assert!(!f.map.contains_key(FORMER_NAME));
    assert_eq!(f.map["name"], "busbar-hook-sample-hook");
    assert!(parse_flags(&["--former-name".to_string()]).is_err());
}

#[test]
fn settings_schema_requires_exact_2020_12_draft() {
    let dir = std::env::temp_dir().join(format!(
        "busbar-plugin-pack-schema-draft-{}-{}",
        std::process::id(),
        line!()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let missing = dir.join("missing.json");
    std::fs::write(&missing, r#"{"type":"object","properties":{}}"#).unwrap();
    let err = read_and_validate_settings_schema(missing.to_str().unwrap()).unwrap_err();
    assert!(err.contains("\"$schema\""), "{err}");

    let old_draft = dir.join("draft07.json");
    std::fs::write(
        &old_draft,
        r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{}}"#,
    )
    .unwrap();
    let err = read_and_validate_settings_schema(old_draft.to_str().unwrap()).unwrap_err();
    assert!(err.contains("\"$schema\""), "{err}");

    let ok = dir.join("ok.json");
    std::fs::write(
            &ok,
            format!(
                r#"{{"$schema":"{SCHEMA_2020_12}","type":"object","properties":{{"url":{{"type":"string"}}}}}}"#
            ),
        )
        .unwrap();
    read_and_validate_settings_schema(ok.to_str().unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_field_must_be_string_or_base64_string() {
    let ok = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"url": {"type": "string", "x-busbar-secret": true}},
    });
    validate_secret_fields(&ok).unwrap();

    let ok_binary = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "cert": {"type": "string", "contentEncoding": "base64", "x-busbar-secret": true},
        },
    });
    validate_secret_fields(&ok_binary).unwrap();

    let bad_type = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"count": {"type": "integer", "x-busbar-secret": true}},
    });
    assert!(validate_secret_fields(&bad_type).is_err());
}

#[test]
fn nested_secret_field_is_rejected_inline_and_via_ref() {
    let inline_nested = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "tls": {
                "type": "object",
                "properties": {"key": {"type": "string", "x-busbar-secret": true}},
            },
        },
    });
    assert!(validate_secret_fields(&inline_nested).is_err());

    let ref_nested = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"tls": {"$ref": "#/$defs/TlsConfig"}},
        "$defs": {
            "TlsConfig": {
                "type": "object",
                "properties": {"key": {"type": "string", "x-busbar-secret": true}},
            },
        },
    });
    assert!(validate_secret_fields(&ref_nested).is_err());

    let flattened = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"tls_key": {"type": "string", "x-busbar-secret": true}},
    });
    validate_secret_fields(&flattened).unwrap();
}

#[test]
fn a_nested_secret_marker_is_refused_in_1_5_5_words() {
    let nested = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "held": {
                "type": "object",
                "properties": {"value": {"type": "string", "x-busbar-secret": true}},
            },
        },
    });
    assert_eq!(
        validate_secret_fields(&nested).unwrap_err(),
        "x-busbar-secret: true is only allowed on a direct root-level property (found at nesting \
         depth 2) — flatten the field to a root property instead"
    );
}

#[test]
fn cyclic_ref_is_rejected_not_infinitely_recursed() {
    let cyclic = serde_json::json!({
        "$schema": SCHEMA_2020_12,
        "$ref": "#/$defs/A",
        "$defs": {
            "A": {"$ref": "#/$defs/B"},
            "B": {"$ref": "#/$defs/A"},
        },
    });
    let err = validate_secret_fields(&cyclic).unwrap_err();
    assert!(err.contains("cyclic"), "got {err}");
}

#[test]
fn ref_sibling_keys_survive_the_merge() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "tls": {
                "$ref": "#/$defs/TlsConfig",
                "x-busbar-secret": true,
            },
        },
        "$defs": {
            "TlsConfig": {"type": "string"},
        },
    });

    validate_secret_fields(&schema).unwrap();

    let bad_type = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "tls": {
                "$ref": "#/$defs/TlsConfig",
                "x-busbar-secret": true,
            },
        },
        "$defs": {
            "TlsConfig": {"type": "integer"},
        },
    });
    assert!(
        validate_secret_fields(&bad_type).is_err(),
        "the sibling x-busbar-secret marker must have been merged in and enforced"
    );
}

#[test]
fn all_of_branch_properties_are_merged_and_scanned() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "allOf": [
            {"type": "object", "properties": {"password": {"type": "string"}}},
        ],
    });
    let err = validate_secret_fields(&schema).unwrap_err();
    assert!(err.contains("password"), "got {err}");

    let clean = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "allOf": [
            {"type": "object", "properties": {"note": {"type": "string"}}},
        ],
    });
    validate_secret_fields(&clean).unwrap();
}

#[test]
fn all_of_branch_non_properties_keys_are_merged_in() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "token": {
                "x-busbar-secret": true,
                "allOf": [{"type": "string"}],
            },
        },
    });
    validate_secret_fields(&schema).unwrap_or_else(|e| {
        panic!("allOf branch's `type` must be merged into the effective schema: {e}")
    });
}

#[test]
fn a_secret_marker_under_pattern_properties_is_rejected() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "patternProperties": {
            "^backend_": {"type": "string", "x-busbar-secret": true},
        },
    });
    assert!(
        validate_secret_fields(&schema).is_err(),
        "a marker one level down but NOT in the root `properties` map must be rejected"
    );
}

#[test]
fn a_root_oneof_alternative_may_mark_its_top_level_property() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12,
        "oneOf": [
            {
                "type": "object",
                "properties": {"api_key": {"type": "string", "x-busbar-secret": true}},
                "required": ["api_key"],
            },
            {
                "type": "object",
                "properties": {"anonymous": {"type": "boolean"}},
                "required": ["anonymous"],
            },
        ],
    });
    validate_secret_fields(&schema)
        .expect("a root oneOf alternative's own top-level property IS a root property");
}

#[test]
fn a_self_recursive_defs_schema_is_refused_rather_than_overflowing_the_stack() {
    let recursive = serde_json::json!({
        "$schema": SCHEMA_2020_12,
        "$ref": "#/$defs/Node",
        "$defs": {
            "Node": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "child": {"$ref": "#/$defs/Node"},
                },
            },
        },
    });
    let err = validate_secret_fields(&recursive).unwrap_err();
    assert!(
        err.contains("nests deeper"),
        "a self-recursive schema must be refused with a diagnostic, got: {err}"
    );
}

#[test]
fn oneof_anyof_prefixitems_are_scanned_for_secret_violations() {
    let one_of_marked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "oneOf": [
                    {"type": "object", "properties": {"token": {"type": "string", "x-busbar-secret": true}}},
                    {"type": "object", "properties": {"anonymous": {"type": "boolean"}}},
                ],
            },
        },
    });
    assert!(validate_secret_fields(&one_of_marked).is_err());

    let any_of_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "anyOf": [
                    {"type": "object", "properties": {"password": {"type": "string"}}},
                ],
            },
        },
    });
    assert!(validate_secret_fields(&any_of_unmarked).is_err());

    let prefix_items_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "pair": {
                "type": "array",
                "prefixItems": [
                    {"type": "object", "properties": {"api_key": {"type": "string"}}},
                ],
            },
        },
    });
    assert!(validate_secret_fields(&prefix_items_unmarked).is_err());

    let one_of_clean = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "oneOf": [
                    {"type": "object", "properties": {"mode": {"type": "string"}}},
                ],
            },
        },
    });
    validate_secret_fields(&one_of_clean).unwrap();
}

#[test]
fn remaining_subschema_keywords_are_scanned_for_secret_violations() {
    let if_then_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "if": {"properties": {"mode": {"const": "basic"}}},
                "then": {"type": "object", "properties": {"password": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&if_then_unmarked).is_err());

    let if_else_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "if": {"properties": {"mode": {"const": "anon"}}},
                "else": {"type": "object", "properties": {"api_key": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&if_else_unmarked).is_err());

    let not_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "not": {"type": "object", "properties": {"secret": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&not_unmarked).is_err());

    let additional_props_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "type": "object",
                "additionalProperties": {"type": "object", "properties": {"token": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&additional_props_unmarked).is_err());

    let additional_props_bool_true = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"auth": {"type": "object", "additionalProperties": true}},
    });
    validate_secret_fields(&additional_props_bool_true).unwrap();
    let additional_props_bool_false = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"auth": {"type": "object", "additionalProperties": false}},
    });
    validate_secret_fields(&additional_props_bool_false).unwrap();

    let pattern_props_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "type": "object",
                "patternProperties": {
                    "^cred_": {"type": "object", "properties": {"client_secret": {"type": "string"}}},
                },
            },
        },
    });
    assert!(validate_secret_fields(&pattern_props_unmarked).is_err());

    let contains_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "items": {
                "type": "array",
                "contains": {"type": "object", "properties": {"password": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&contains_unmarked).is_err());

    let dependent_schemas_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "type": "object",
                "dependentSchemas": {
                    "mode": {"type": "object", "properties": {"private_key": {"type": "string"}}},
                },
            },
        },
    });
    assert!(validate_secret_fields(&dependent_schemas_unmarked).is_err());

    let unevaluated_props_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "type": "object",
                "unevaluatedProperties": {"type": "object", "properties": {"apikey": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&unevaluated_props_unmarked).is_err());
    let unevaluated_props_bool = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"auth": {"type": "object", "unevaluatedProperties": false}},
    });
    validate_secret_fields(&unevaluated_props_bool).unwrap();

    let additional_props_marked_nested = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "type": "object",
                "additionalProperties": {"type": "object", "properties": {"token": {"type": "string", "x-busbar-secret": true}}},
            },
        },
    });
    assert!(validate_secret_fields(&additional_props_marked_nested).is_err());

    let content_schema_unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "blob": {
                "type": "string",
                "contentMediaType": "application/json",
                "contentSchema": {"type": "object", "properties": {"password": {"type": "string"}}},
            },
        },
    });
    assert!(validate_secret_fields(&content_schema_unmarked).is_err());

    let clean = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {
            "auth": {
                "if": {"properties": {"mode": {"const": "basic"}}},
                "then": {"type": "object", "properties": {"greeting": {"type": "string"}}},
                "not": {"type": "object", "properties": {"nope": {"type": "boolean"}}},
                "additionalProperties": {"type": "string"},
                "patternProperties": {"^x_": {"type": "string"}},
            },
        },
    });
    validate_secret_fields(&clean).unwrap();
}

#[test]
fn every_keyword_but_the_root_properties_map_refuses_a_marker() {
    for (label, schema) in [
        (
            "items",
            serde_json::json!({
                "$schema": SCHEMA_2020_12, "type": "array",
                "items": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "oneOf",
            serde_json::json!({
                "$schema": SCHEMA_2020_12,
                "oneOf": [{"type": "string", "x-busbar-secret": true}],
            }),
        ),
        (
            "prefixItems",
            serde_json::json!({
                "$schema": SCHEMA_2020_12, "type": "array",
                "prefixItems": [{"type": "string", "x-busbar-secret": true}],
            }),
        ),
        (
            "if",
            serde_json::json!({
                "$schema": SCHEMA_2020_12,
                "if": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "then",
            serde_json::json!({
                "$schema": SCHEMA_2020_12,
                "then": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "else",
            serde_json::json!({
                "$schema": SCHEMA_2020_12,
                "else": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "not",
            serde_json::json!({
                "$schema": SCHEMA_2020_12,
                "not": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "contentSchema",
            serde_json::json!({
                "$schema": SCHEMA_2020_12,
                "contentSchema": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "contains",
            serde_json::json!({
                "$schema": SCHEMA_2020_12, "type": "array",
                "contains": {"type": "string", "x-busbar-secret": true},
            }),
        ),
        (
            "patternProperties",
            serde_json::json!({
                "$schema": SCHEMA_2020_12, "type": "object",
                "patternProperties": {"^x": {"type": "string", "x-busbar-secret": true}},
            }),
        ),
    ] {
        assert!(
            validate_secret_fields(&schema).is_err(),
            "{label}: a marker reached through this keyword is not on a root property and must be \
             refused"
        );
    }

    let root_property = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"api_key": {"type": "string", "x-busbar-secret": true}},
    });
    validate_secret_fields(&root_property)
        .expect("a direct member of the root properties map is exactly where a marker belongs");
}

#[test]
fn x_busbar_ref_passes_pack_time_validation_untouched() {
    for value in BUSBAR_REF_VALUES {
        let schema = serde_json::json!({
            "$schema": SCHEMA_2020_12, "type": "object",
            "properties": {
                "target": {"type": "string", "x-busbar-ref": value},
            },
        });
        validate_secret_fields(&schema).unwrap_or_else(|e| {
            panic!("x-busbar-ref: {value:?} must not be rejected as an unknown extension: {e}")
        });
        jsonschema::validator_for(&schema)
            .unwrap_or_else(|e| panic!("x-busbar-ref: {value:?} schema must validate: {e}"));
    }
}

#[test]
fn derives_secret_ref_oneof_from_the_shared_type() {
    let oneof = busbar_contract::secret_ref::oneof_schema();
    let alts = oneof["oneOf"].as_array().expect("oneOf array");
    // db6f4149aa retired the built-in env/file sugar: a shorthand is a source's declaration, not
    // core grammar, so the shared type is the `none` scalar, module/settings and a template.
    assert_eq!(
        alts.len(),
        3,
        "the `none` scalar + module/settings + template, nothing else"
    );
    assert_eq!(
        alts[0],
        serde_json::json!({"const": busbar_contract::secret_ref::SECRET_MODULE_NONE})
    );
    assert_eq!(alts[1]["required"], serde_json::json!(["module"]));
    assert_eq!(alts[2]["required"], serde_json::json!(["template"]));

    let mut full = serde_json::json!({});
    for (k, v) in oneof.as_object().unwrap() {
        full[k] = v.clone();
    }
    jsonschema::validator_for(&full).expect("derived oneOf is a valid JSON Schema fragment");
}

#[test]
fn unmarked_secret_looking_field_name_is_rejected() {
    let unmarked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"api_key": {"type": "string"}},
    });
    assert!(validate_secret_fields(&unmarked).is_err());

    let marked = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"api_key": {"type": "string", "x-busbar-secret": true}},
    });
    validate_secret_fields(&marked).unwrap();

    let renamed = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"pool_size": {"type": "integer"}},
    });
    validate_secret_fields(&renamed).unwrap();
}

#[test]
fn the_ref_resolver_caps_its_own_depth() {
    const LINKS: usize = 200;
    let mut defs = serde_json::Map::new();
    for i in 0..LINKS {
        let body = if i + 1 == LINKS {
            serde_json::json!({"type": "object", "properties": {"leaf": {"type": "string"}}})
        } else {
            serde_json::json!({"allOf": [{"$ref": format!("#/$defs/L{}", i + 1)}]})
        };
        defs.insert(format!("L{i}"), body);
    }
    let deep = serde_json::json!({
        "$schema": SCHEMA_2020_12,
        "$ref": "#/$defs/L0",
        "$defs": serde_json::Value::Object(defs),
    });
    let err = validate_secret_fields(&deep)
        .expect_err("a chain past the cap must be refused, not resolved");
    assert!(
        err.contains("while resolving"),
        "the RESOLVER's own cap must be what stops this — `scan`'s counter never advances inside a \
         resolve chain, so a refusal from there would mean the test is not exercising this cap at \
         all; got: {err}"
    );

    let mut defs = serde_json::Map::new();
    for i in 0..8 {
        let body = if i == 7 {
            serde_json::json!({"type": "object", "properties": {"leaf": {"type": "string"}}})
        } else {
            serde_json::json!({"allOf": [{"$ref": format!("#/$defs/S{}", i + 1)}]})
        };
        defs.insert(format!("S{i}"), body);
    }
    let shallow = serde_json::json!({
        "$schema": SCHEMA_2020_12,
        "$ref": "#/$defs/S0",
        "$defs": serde_json::Value::Object(defs),
    });
    validate_secret_fields(&shallow).expect("an ordinary nested schema still validates");
}

#[test]
fn pack_refuses_a_version_the_native_stamp_does_not_state() {
    let _environment = PACK_ENV.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("plugin-pack-version-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let library = native_library();
    let output = dir.join("out.tar.gz");
    for version in [None, Some(env!("CARGO_PKG_VERSION"))] {
        let mut args = native_args(&library, &output);
        args.push("--allow-unsigned".into());
        if let Some(version) = version {
            args.extend(["--version".into(), version.into()]);
        }
        assert_eq!(pack(&args), ExitCode::SUCCESS, "its own version packs");
        let unpacked =
            busbar_plugin_loader::tarball::unpack(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(
            unpacked.manifest.version,
            env!("CARGO_PKG_VERSION"),
            "an absent --version is the stamp's"
        );
        std::fs::remove_file(&output).unwrap();
    }
    let mut args = native_args(&library, &output);
    args.extend([
        "--version".into(),
        "999.0.0".into(),
        "--allow-unsigned".into(),
    ]);
    assert_eq!(pack(&args), ExitCode::FAILURE, "another version is refused");
    assert!(!output.exists());
    let manifest = Manifest {
        name: "native-pack-fixture".into(),
        alias: "native".into(),
        kind: "secret".into(),
        version: "999.0.0".into(),
        publisher: "fixture".into(),
        ..Default::default()
    };
    let refusal = busbar_plugin_loader::pack_native::complete(
        &std::fs::read(&library).unwrap(),
        manifest.clone(),
        None,
    )
    .unwrap_err();
    assert!(
        refusal.contains("--version 999.0.0")
            && refusal.contains(&format!("({})", env!("CARGO_PKG_VERSION"))),
        "names both versions: {refusal}"
    );
    assert!(
        busbar_plugin_loader::pack_native::complete(b"not a native image", manifest, None).is_err(),
        "an unreadable native stamp is refused, never passed"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pack_refuses_a_credential_declared_public() {
    let schema = |properties: serde_json::Value| {
        serde_json::json!({
            "$schema": SCHEMA_2020_12, "type": "object", "properties": properties,
        })
    };
    validate_secret_fields(&schema(serde_json::json!({
        "url": {"type": "string", "x-busbar-public": true},
        "timeout_ms": {"type": "integer", "x-busbar-public": true},
    })))
    .unwrap();
    let refused = |properties: serde_json::Value| {
        validate_secret_fields(&schema(properties)).expect_err("refused")
    };
    assert!(refused(serde_json::json!({
        "api_token": {"type": "string", "x-busbar-public": true}
    }))
    .starts_with("field 'api_token' looks like a credential and cannot be declared"));
    assert!(refused(serde_json::json!({
        "dsn": {"type": "string", "x-busbar-secret": true, "x-busbar-public": true}
    }))
    .starts_with("field 'dsn' looks like a credential"));
    assert!(refused(serde_json::json!({
        "tls": {"type": "object", "properties": {"ca": {"type": "string", "x-busbar-public": true}}}
    }))
    .contains("only allowed on a direct root-level property"));
    assert!(refused(serde_json::json!({
        "url": {"type": "string", "x-busbar-public": "yes"}
    }))
    .contains("is `true` or absent"));
}

fn unsigned_first_party(name: &str, lib: &[u8]) -> Vec<u8> {
    let m = Manifest {
        name: name.into(),
        alias: name.trim_start_matches("busbar-store-").into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: busbar_plugin_loader::sign::FIRST_PARTY_PUBLISHER.into(),
        abi_version: busbar_plugin_loader::supported_abi("store").unwrap(),
        sha256: busbar_plugin_loader::sign::sha256_hex(lib),
        ..Default::default()
    };
    busbar_plugin_loader::tarball::package(&m, "lib.so", lib).unwrap()
}

struct P256(busbar_contract::crypto::ecdsa_p256::KeyPair);

impl P256 {
    fn new() -> Self {
        use busbar_contract::crypto::ecdsa_p256;
        let pkcs8 = ecdsa_p256::generate_pkcs8().unwrap();
        P256(ecdsa_p256::from_pkcs8(&pkcs8).unwrap())
    }
    fn spec(&self) -> String {
        format!("p256:{}", hex::encode(self.0.public_key()))
    }
    fn key(&self) -> ReleaseKey {
        public_key(&self.spec()).unwrap()
    }

    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        self.0.sign_asn1(bytes).unwrap()
    }
    fn root(&self, id: &str) -> FirstPartyKey {
        FirstPartyKey {
            id: id.into(),
            key: self.key(),
        }
    }
}

const TARGET_A: &str = "x86_64-unknown-linux-gnu";
const TARGET_B: &str = "aarch64-apple-darwin";

fn keys_envelope(root: &P256, signer: &P256) -> Vec<u8> {
    let spec = format!(
        r#"{{"version": 1, "expires": "2099-01-01T00:00:00Z", "signers": ["{}"]}}"#,
        signer.spec()
    );
    let signed = keys_doc_bytes(spec.as_bytes()).unwrap();
    envelope(&signed, &root.key(), &root.sign(&signed)).unwrap()
}

#[test]
fn one_signature_seals_every_tarball_of_a_release() {
    let (kms, piv, signer) = (P256::new(), P256::new(), P256::new());
    let roots = vec![
        kms.root("busbar-plugins-root"),
        piv.root("busbar-plugins-2026a"),
    ];
    let tarballs = [
        (unsigned_first_party("busbar-store-x", b"x on a"), TARGET_A),
        (unsigned_first_party("busbar-store-x", b"x on b"), TARGET_B),
        (unsigned_first_party("busbar-store-y", b"y on a"), TARGET_A),
        (
            unsigned_first_party("busbar-store-z", b"z here"),
            release_trust::PLUGIN_TARGET,
        ),
    ];
    let entries = tarballs
        .iter()
        .map(|(t, target)| release_entry(t, target).unwrap())
        .collect::<Vec<_>>();
    let signed = release_manifest_bytes(
        1,
        wire::parse_time("2099-01-01T00:00:00Z").unwrap(),
        entries,
    )
    .unwrap();
    let release = envelope(&signed, &signer.key(), &signer.sign(&signed)).unwrap();
    let keys = keys_envelope(&kms, &signer);
    for (unsigned, target) in &tarballs {
        let (sealed, root) = seal(unsigned, &keys, &release, target, &roots).unwrap();
        assert_eq!(root, "busbar-plugins-root");
        assert_eq!(verify_first_party(&sealed, &roots, target).unwrap(), root);
        if *target == release_trust::PLUGIN_TARGET {
            let up = busbar_plugin_loader::tarball::unpack(&sealed).unwrap();
            let policy = busbar_plugin_loader::sign::TrustPolicy {
                first_party_keys: roots.clone(),
                ..Default::default()
            };
            assert!(matches!(
                busbar_plugin_loader::sign::evaluate(&up.lib_bytes, &up.manifest, &policy),
                Ok(busbar_plugin_loader::sign::Verdict::Trusted {
                    first_party: true,
                    ..
                })
            ));
        }
    }
}

#[test]
fn the_release_tooling_refuses_what_would_not_load_as_first_party() {
    let (kms, signer, stranger) = (P256::new(), P256::new(), P256::new());
    let roots = vec![kms.root("busbar-plugins-root")];
    let x = unsigned_first_party("busbar-store-x", b"x");
    let y = unsigned_first_party("busbar-store-y", b"y");
    let far = wire::parse_time("2099-01-01T00:00:00Z").unwrap();
    let signed =
        release_manifest_bytes(1, far, vec![release_entry(&x, TARGET_A).unwrap()]).unwrap();
    let release = envelope(&signed, &signer.key(), &signer.sign(&signed)).unwrap();
    let keys = keys_envelope(&kms, &signer);

    let e = envelope(&signed, &signer.key(), &stranger.sign(&signed)).unwrap_err();
    assert!(
        e.contains("does not verify"),
        "a signature by another key: {e}"
    );

    let e = seal(&y, &keys, &release, TARGET_A, &roots).unwrap_err();
    assert!(
        e.contains("does not list 'busbar-store-y'"),
        "unlisted: {e}"
    );

    let e = seal(&x, &keys, &release, TARGET_B, &roots).unwrap_err();
    assert!(
        e.contains("not for this binary's target"),
        "wrong target: {e}"
    );

    let other = vec![P256::new().root("other-root")];
    let e = seal(&x, &keys, &release, TARGET_A, &other).unwrap_err();
    assert!(
        e.contains("[other-root]"),
        "a keys document no listed root signed: {e}"
    );
    assert!(
        seal(&x, &keys, &release, TARGET_A, &[]).is_err(),
        "no root verifies nothing"
    );

    let (sealed, _) = seal(&x, &keys, &release, TARGET_A, &roots).unwrap();
    assert!(
        seal(&sealed, &keys, &release, TARGET_A, &roots)
            .unwrap_err()
            .contains("already"),
        "an already-sealed tarball is refused"
    );
    let mut third = busbar_plugin_loader::tarball::unpack(&x).unwrap().manifest;
    third.publisher = "acme".into();
    let third = busbar_plugin_loader::tarball::package(&third, "lib.so", b"x").unwrap();
    assert!(
        release_entry(&third, TARGET_A).is_err(),
        "a release lists first-party plugins only"
    );
    assert!(
        release_manifest_bytes(
            1,
            far,
            vec![
                release_entry(&x, TARGET_A).unwrap(),
                release_entry(&x, TARGET_A).unwrap()
            ]
        )
        .is_err(),
        "an entry listed twice is refused"
    );
    assert!(
        keys_doc_bytes(br#"{"version":1,"expires":"2099-01-01T00:00:00Z","signers":[]}"#).is_err()
    );
    assert!(keys_doc_bytes(
        format!(
            r#"{{"version":1,"expires":"2099-01-01T00:00:00Z","signers":["{}"],"threshold":0}}"#,
            signer.spec()
        )
        .as_bytes()
    )
    .is_err());
}

/// Busbar artifacts carry a release seal; a bare signature over the manifest is refused before
/// any key is tried, whoever made it. Where a key is still looked up (the root that signed the
/// seal's keys document), an unlisted key is refused naming the ids this build trusts.
#[test]
fn verify_refuses_an_unlisted_key_naming_the_trusted_ids() {
    use busbar_plugin_loader::sign::Signer as _;
    const NO_SEAL: &str =
        "Busbar artifacts require a release seal; embedded roots sign keys documents, not artifacts";
    let unsigned = unsigned_first_party("busbar-store-x", b"cdylib");
    let up = busbar_plugin_loader::tarball::unpack(&unsigned).unwrap();
    let bare = |key: &SigningKey| {
        let manifest = Manifest {
            signature: hex::encode(key.sign(&canonical_manifest_bytes(&up.manifest)).to_bytes()),
            ..up.manifest.clone()
        };
        busbar_plugin_loader::tarball::package(&manifest, "lib.so", &up.lib_bytes).unwrap()
    };

    let stranger = SigningKey::from_bytes(&[13; 32]);
    let roots = vec![P256::new().root("busbar-plugins-root")];
    assert_eq!(
        verify_first_party(&bare(&stranger), &roots, TARGET_A).unwrap_err(),
        NO_SEAL,
        "a bare signature by an unlisted key"
    );

    let root = SigningKey::from_bytes(&[14; 32]);
    let roots = vec![FirstPartyKey {
        id: "busbar-plugins-root".into(),
        key: ReleaseKey::Ed25519(root.verifying_key()),
    }];
    assert_eq!(
        verify_first_party(&bare(&root), &roots, TARGET_A).unwrap_err(),
        NO_SEAL,
        "a bare signature by a trusted root is refused too: roots sign keys documents only"
    );

    let (kms, signer, stranger) = (P256::new(), P256::new(), P256::new());
    let far = wire::parse_time("2099-01-01T00:00:00Z").unwrap();
    let signed =
        release_manifest_bytes(1, far, vec![release_entry(&unsigned, TARGET_A).unwrap()]).unwrap();
    let release = envelope(&signed, &signer.key(), &signer.sign(&signed)).unwrap();
    let manifest = Manifest {
        signature: wire::write_seal(&keys_envelope(&stranger, &signer), &release).unwrap(),
        ..up.manifest.clone()
    };
    let sealed =
        busbar_plugin_loader::tarball::package(&manifest, "lib.so", &up.lib_bytes).unwrap();
    let roots = vec![
        kms.root("busbar-plugins-root"),
        P256::new().root("busbar-plugins-2026a"),
    ];
    let e = verify_first_party(&sealed, &roots, TARGET_A).unwrap_err();
    assert!(
        e.contains("keys-signature") && e.contains("[busbar-plugins-root, busbar-plugins-2026a]"),
        "a seal whose keys document an unlisted root signed names the trusted ids: {e}"
    );
}

#[test]
fn the_release_cli_names_the_canonical_bytes_and_key_ids() {
    let unsigned = unsigned_first_party("busbar-store-x", b"cdylib");
    let dir = std::env::temp_dir().join(format!("pack-release-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let tgz = dir.join("u.tar.gz");
    std::fs::write(&tgz, &unsigned).unwrap();
    let canon = dir.join("u.canonical");
    let line = canonical_cli(&[
        tgz.display().to_string(),
        "--out".into(),
        canon.display().to_string(),
    ])
    .unwrap();
    let bytes = std::fs::read(&canon).unwrap();
    assert!(
        line.starts_with(&format!("canonical-sha256={} ", sha256_hex(&bytes))),
        "{line}"
    );
    assert!(
        line.contains(" publisher=busbar ") && line.ends_with(" signed=false"),
        "{line}"
    );
    let k = P256::new();
    assert_eq!(keyid_cli(&[k.spec()]).unwrap(), wire::key_id(&k.key()));
    assert!(
        release_args(&["x".into(), "--bogus".into(), "1".into()], &["out"]).is_err(),
        "an unknown flag is refused"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn release_commands_refuse_duplicate_flags_and_signers() {
    for args in [
        vec!["--out", "one", "--out", "two"],
        vec!["--bogus", "one"],
        vec!["--out"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        assert!(flag_args(&args, &["out"]).is_err(), "{args:?}");
    }
    let signer = P256::new();
    let spec = format!(
        r#"{{"version":1,"expires":"2099-01-01T00:00:00Z","signers":["{0}","{0}"],"threshold":2}}"#,
        signer.spec()
    );
    assert!(keys_doc_bytes(spec.as_bytes())
        .unwrap_err()
        .contains("more than once"));
}

#[test]
fn release_entry_and_verifier_keep_the_current_structural_gate() {
    let unsigned = unsigned_first_party("busbar-store-x", b"cdylib");
    let up = busbar_plugin_loader::tarball::unpack(&unsigned).unwrap();
    let root = P256::new().root("root");
    let mut invalid = Vec::new();
    let mut m = up.manifest.clone();
    m.sha256 = "0".repeat(64);
    invalid.push(m);
    let mut m = up.manifest.clone();
    m.host = Some("another-product".into());
    invalid.push(m);
    let mut m = up.manifest.clone();
    m.statement = Some("00".into());
    invalid.push(m);
    let mut m = up.manifest;
    m.abi_version = u32::MAX;
    invalid.push(m);
    for m in invalid {
        let bad = busbar_plugin_loader::tarball::package(&m, "lib.so", &up.lib_bytes).unwrap();
        assert!(release_entry(&bad, TARGET_A)
            .unwrap_err()
            .starts_with("structural validation:"));
        assert!(
            verify_first_party(&bad, std::slice::from_ref(&root), TARGET_A)
                .unwrap_err()
                .starts_with("structural validation:")
        );
    }
}

#[test]
fn release_envelopes_accept_ed25519_and_refuse_noncanonical_bytes() {
    use busbar_plugin_loader::sign::Signer as _;
    let key = SigningKey::from_bytes(&[0x32; 32]);
    let public = ReleaseKey::Ed25519(key.verifying_key());
    let signed = keys_doc_bytes(
        format!(
            r#"{{"version":1,"expires":"2099-01-01T00:00:00Z","signers":["ed25519:{}"]}}"#,
            hex::encode(key.verifying_key().as_bytes())
        )
        .as_bytes(),
    )
    .unwrap();
    let signature = key.sign(&signed).to_bytes();
    let bytes = envelope(&signed, &public, &signature).unwrap();
    assert_eq!(wire::read_keys(&bytes).unwrap().signed_bytes, signed);
    let mut noncanonical = signed.clone();
    noncanonical.push(b'\n');
    assert!(envelope(&noncanonical, &public, &signature)
        .unwrap_err()
        .contains("not canonical"));
}

#[test]
fn release_cli_refuses_the_public_retired_root() {
    let key = "b18395a332803151b9cd40a71489a86a96d8bea3ee6a37a45f59dec197bacba7";
    let error = release_keys(&[("keys".into(), format!("retired:ed25519:{key}"))]).unwrap_err();
    assert!(error.contains("retired"), "{error}");
}

#[test]
fn pack_schema_accepts_opaque_secret_slots_without_weakening_privacy() {
    let dir = std::env::temp_dir().join(format!("busbar-opaque-schema-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("settings.schema.json");
    let schema = |property: serde_json::Value| {
        serde_json::json!({
            "$schema": SCHEMA_2020_12,
            "type": "object",
            "properties": {"token": property}
        })
    };
    let opaque = serde_json::json!({"x-busbar-secret": true, "writeOnly": true});
    let accepted = schema(opaque.clone());
    std::fs::write(&path, serde_json::to_vec(&accepted).unwrap()).unwrap();
    let published = read_and_validate_settings_schema(path.to_str().unwrap()).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&published).unwrap(),
        accepted
    );
    let validator = jsonschema::validator_for(&accepted).unwrap();
    for value in [
        serde_json::Value::Null,
        serde_json::json!(42),
        serde_json::json!({"$secret": 0}),
        serde_json::json!({"env": "VAULT_TOKEN"}),
    ] {
        assert!(validator.is_valid(&serde_json::json!({"token": value})));
    }
    assert!(
        busbar_plugin_loader::settings_schema::public_settings_of_schema(published.as_bytes())
            .unwrap()
            .is_empty()
    );
    for bad in [
        serde_json::json!({"writeOnly": true}),
        serde_json::json!({"x-busbar-secret": true}),
        serde_json::json!({"x-busbar-secret": true, "writeOnly": false}),
        serde_json::json!({"x-busbar-secret": true, "writeOnly": true, "x-busbar-public": true}),
        serde_json::json!({"x-busbar-secret": true, "writeOnly": true, "type": "integer"}),
        serde_json::json!({"x-busbar-secret": true, "writeOnly": true, "type": "object"}),
        serde_json::json!({"x-busbar-secret": true, "writeOnly": true, "type": null}),
        serde_json::json!({"x-busbar-secret": true, "writeOnly": true, "contentEncoding": "base64"}),
    ] {
        std::fs::write(&path, serde_json::to_vec(&schema(bad.clone())).unwrap()).unwrap();
        assert!(
            read_and_validate_settings_schema(path.to_str().unwrap()).is_err(),
            "{bad}"
        );
    }
    let nested = serde_json::json!({"properties":{"nested":{"properties":{"token":opaque}}}});
    assert!(validate_secret_fields(&nested).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
    // The lifecycle shape does not weaken the separate user-input reference parser.
    assert!(
        serde_json::from_value::<busbar_contract::secret_ref::SecretRef>(serde_json::json!(42))
            .is_err()
    );
    // db6f4149aa: with no admitted source declaring it, `{env: …}` is no reference at all.
    assert!(
        serde_json::from_value::<busbar_contract::secret_ref::SecretRef>(
            serde_json::json!({"env":"VAULT_TOKEN"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<busbar_contract::secret_ref::SecretRef>(
            serde_json::json!({"module":"fixture-source","settings":{"slot":"VAULT_TOKEN"}})
        )
        .is_ok()
    );
}

#[test]
fn the_settings_validator_preserves_profile_refusals() {
    for (schema, accepted) in [
        (&br#"{"x-busbar-settings-profile":"integer-token-v1","type":"integer","x-busbar-integer-token":"unsigned"}"#[..], true),
        (&br#"{"type":"integer","x-busbar-integer-token":"unsigned"}"#[..], false),
        (&br#"{"x-busbar-settings-profile":"future"}"#[..], false),
        (&br#"{"x-busbar-settings-profile":"integer-token-v1","type":"integer","x-busbar-integer-token":true}"#[..], false),
    ] {
        let schema = serde_json::from_slice(schema).unwrap();
        assert_eq!(busbar_plugin_loader::integer_token::validator(&schema).is_ok(), accepted);
    }
}

#[test]
fn statement_schema_privacy_uses_declared_paths_without_legacy_pack_shape_rules() {
    use busbar_plugin_loader::settings_schema::{
        public_settings_of_statement, validate_secret_fields,
    };
    let schema = serde_json::json!({
        "$defs": {"Nested": {"type": "object", "properties": {
            "secret": {"x-busbar-secret": true, "writeOnly": true}
        }}},
        "type": "object", "properties": {
            "subject_token_type": {"type": ["string", "null"]},
            "token_endpoint": {"type": ["string", "null"]},
            "default_max_tokens": {"type": "integer"},
            "bind_service_password": {"type": "null", "writeOnly": true},
            "upstream_credentials": {"enum": ["own", "passthrough", null]},
            "entries": {"type": "array", "items": {"$ref": "#/$defs/Nested"}},
            "region": {"type": "string", "x-busbar-public": true}
        }
    });
    let refs = vec![
        "entries.*.secret".to_owned(),
        "bind_service_password".to_owned(),
    ];
    let bytes = serde_json::to_vec(&schema).unwrap();
    assert_eq!(
        public_settings_of_statement(&bytes, &refs).unwrap(),
        ["region".to_owned()].into_iter().collect()
    );
    assert!(
        validate_secret_fields(&schema).is_err(),
        "legacy pack contract stays strict"
    );
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&serde_json::json!({"subject_token_type":"urn:ietf:params:oauth:token-type:access_token", "token_endpoint":null, "bind_service_password":null, "default_max_tokens":42, "upstream_credentials":"own"})));
    assert!(!validator.is_valid(&serde_json::json!({"bind_service_password":"literal"})));
    assert!(!validator.is_valid(&serde_json::json!({"subject_token_type":42})));

    for property in ["subject_token_type", "entries", "bind_service_password"] {
        let mut leaky = schema.clone();
        leaky["properties"][property]["x-busbar-public"] = true.into();
        assert!(
            public_settings_of_statement(&serde_json::to_vec(&leaky).unwrap(), &refs).is_err(),
            "{property}"
        );
    }
    for path in ["region", "region.child", "*.child"] {
        assert!(
            public_settings_of_statement(&bytes, &[path.to_owned()]).is_err(),
            "{path}"
        );
    }
    for bad in [
        serde_json::json!({"properties":{"region":{"x-busbar-public":false}}}),
        serde_json::json!({"properties":{"region":{"x-busbar-public":true,"x-busbar-secret":true}}}),
        serde_json::json!({"properties":{"region":{"x-busbar-public":true,"properties":{"password":{}}}}}),
        serde_json::json!({"properties":{"region":{"x-busbar-public":true,"items":{"x-busbar-secret":true}}}}),
        serde_json::json!({"properties":{"region":{"properties":{"nested":{"x-busbar-public":true}}}}}),
        serde_json::json!({"properties":{"region":{"$ref":"https://external.invalid/schema"}}}),
        serde_json::json!({"properties":{"region":{"$ref":"#/$defs/Missing"}}}),
        serde_json::json!({"$defs":{"Cycle":{"$ref":"#/$defs/Cycle"}},"properties":{"region":{"$ref":"#/$defs/Cycle"}}}),
    ] {
        assert!(
            public_settings_of_statement(&serde_json::to_vec(&bad).unwrap(), &[]).is_err(),
            "{bad}"
        );
    }
    // A previously scanned private definition must be rechecked when a public field refers to it.
    let reused = serde_json::json!({"$defs":{"Shared":{"properties":{"password":{}}}}, "properties":{
        "a_private":{"$ref":"#/$defs/Shared"}, "z_public":{"$ref":"#/$defs/Shared","x-busbar-public":true}
    }});
    assert!(public_settings_of_statement(&serde_json::to_vec(&reused).unwrap(), &[]).is_err());
    assert!(
        serde_json::from_value::<busbar_contract::secret_ref::SecretRef>(serde_json::json!(
            "literal"
        ))
        .is_err()
    );
}

#[test]
fn statement_schema_privacy_unions_original_reference_and_combinator_branches() {
    use busbar_plugin_loader::settings_schema::{
        public_settings_of_statement, validate_secret_fields,
    };
    let hidden = serde_json::json!({"properties":{"foo":{"properties":{"bar":{"x-busbar-secret":true,"writeOnly":true}}}}});
    for schema in [
        serde_json::json!({"properties":{"foo":{"type":"object","x-busbar-public":true}},"allOf":[hidden.clone()]}),
        serde_json::json!({"properties":{"foo":{"type":"object","x-busbar-public":true}},"$ref":"#/$defs/Base","$defs":{"Base":hidden}}),
    ] {
        assert!(public_settings_of_statement(&serde_json::to_vec(&schema).unwrap(), &[]).is_err());
        assert!(validate_secret_fields(&schema).is_err());
    }
    let unreachable = serde_json::json!({"properties":{"region":{"type":"string","x-busbar-public":true}},"$defs":{"Unused":{"x-busbar-secret":true,"properties":{"password":{}}}}});
    assert_eq!(
        public_settings_of_statement(&serde_json::to_vec(&unreachable).unwrap(), &[]).unwrap(),
        ["region".to_owned()].into_iter().collect()
    );
}

#[test]
fn statement_schema_privacy_admits_the_34_pinned_product_schemas() {
    use busbar_plugin_loader::settings_schema::public_settings_of_statement;
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/statement_schema_privacy.json")).unwrap();
    let rows = corpus.as_array().unwrap();
    assert_eq!(rows.len(), 34);
    for row in rows {
        let refs: Vec<String> = serde_json::from_value(row["secret_refs"].clone()).unwrap();
        let schema = serde_json::to_vec(&row["schema"]).unwrap();
        let public = public_settings_of_statement(&schema, &refs)
            .unwrap_or_else(|e| panic!("{} at {}: {e}", row["repo"], row["commit"]));
        assert_eq!(
            public,
            busbar_contract::settings_public::public_settings(&row["schema"])
        );
    }
}

#[test]
fn statement_schema_privacy_rejects_unsupported_reference_scopes() {
    use busbar_plugin_loader::settings_schema::{
        public_settings_of_statement, validate_secret_fields,
    };
    for keyword in ["$dynamicRef", "$recursiveRef"] {
        for target in ["#/$defs/Hidden", "https://example.invalid/hidden"] {
            let schema = serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$defs": {"Hidden": {"type":"string", "writeOnly":true, "x-busbar-secret":true}},
                "properties": {"foo": {"x-busbar-public":true, (keyword):target}}
            });
            let refusal = public_settings_of_statement(&serde_json::to_vec(&schema).unwrap(), &[])
                .unwrap_err();
            assert!(refusal.contains(keyword), "{refusal}");
            assert!(validate_secret_fields(&schema).is_err());
        }
    }
    for id in ["$id", "id"] {
        for inner in [
            serde_json::json!({}),
            serde_json::json!({"writeOnly":true, "x-busbar-secret":true}),
        ] {
            let schema = serde_json::json!({
                "$id":"https://example.test/root",
                "$defs":{"Hidden":{}},
                "properties":{"foo":{
                    (id):"https://example.test/nested", "x-busbar-public":true,
                    "$defs":{"Hidden":inner}, "$ref":"#/$defs/Hidden"
                }}
            });
            let refusal = public_settings_of_statement(&serde_json::to_vec(&schema).unwrap(), &[])
                .unwrap_err();
            assert!(refusal.contains("nested resource id"), "{refusal}");
            assert!(validate_secret_fields(&schema).is_err());
        }
    }
    // URI decoding would select Hidden; a literal JSON Pointer lookup would select %48idden.
    let encoded = serde_json::json!({
        "$defs":{"Hidden":{"x-busbar-secret":true}, "%48idden":{}},
        "properties":{"foo":{"x-busbar-public":true,"$ref":"#/$defs/%48idden"}}
    });
    assert!(
        public_settings_of_statement(&serde_json::to_vec(&encoded).unwrap(), &[])
            .unwrap_err()
            .contains("encoded reference fragment")
    );
    assert!(validate_secret_fields(&encoded).is_err());
    let ordinary = serde_json::json!({
        "$id":"https://example.test/root", "$defs":{"Text":{"type":"string"}},
        "properties":{"region":{"x-busbar-public":true,"$ref":"#/$defs/Text"}}
    });
    assert_eq!(
        public_settings_of_statement(&serde_json::to_vec(&ordinary).unwrap(), &[]).unwrap(),
        ["region".to_owned()].into_iter().collect()
    );
}

#[test]
fn statement_schema_privacy_checks_legacy_schema_dependencies() {
    use busbar_plugin_loader::settings_schema::{
        public_settings_of_statement, validate_secret_fields,
    };
    let schema = serde_json::json!({
        "$schema":"http://json-schema.org/draft-07/schema#",
        "properties":{"foo":{"x-busbar-public":true}},
        "dependencies":{"foo":{"properties":{"foo":{"writeOnly":true,"x-busbar-secret":true}}}}
    });
    assert!(public_settings_of_statement(&serde_json::to_vec(&schema).unwrap(), &[]).is_err());
    assert!(validate_secret_fields(&schema).is_err());
    for dependency in [
        serde_json::json!(["required_peer"]),
        serde_json::json!({"required":["required_peer"]}),
        serde_json::json!(true),
    ] {
        let mut harmless = schema.clone();
        harmless["dependencies"]["foo"] = dependency;
        assert_eq!(
            public_settings_of_statement(&serde_json::to_vec(&harmless).unwrap(), &[]).unwrap(),
            ["foo".to_owned()].into_iter().collect()
        );
    }
    for dependency in [
        serde_json::json!([42]),
        serde_json::json!("not a schema"),
        serde_json::json!(42),
    ] {
        let mut malformed = schema.clone();
        malformed["dependencies"]["foo"] = dependency;
        assert!(
            public_settings_of_statement(&serde_json::to_vec(&malformed).unwrap(), &[]).is_err()
        );
    }
}

#[test]
fn statement_schema_privacy_checks_resource_scope_along_pointer_ancestors() {
    use busbar_plugin_loader::settings_schema::{
        public_settings_of_statement, validate_secret_fields,
    };
    for defs in ["$defs", "definitions"] {
        for id in ["$id", "id"] {
            let mut schema = serde_json::json!({
                "$id":"https://example.test/root",
                (defs): {
                    "Hidden":{},
                    "Scoped": {
                        (id):"https://example.test/nested",
                        (defs):{"Hidden":{"writeOnly":true,"x-busbar-secret":true}},
                        "properties":{"slot":{"$ref":format!("#/{defs}/Hidden")}}
                    }
                },
                "properties":{"foo":{"x-busbar-public":true,"$ref":format!("#/{defs}/Scoped/properties/slot")}}
            });
            let refusal = public_settings_of_statement(&serde_json::to_vec(&schema).unwrap(), &[])
                .unwrap_err();
            assert!(
                refusal.contains("crosses an unsupported nested resource id"),
                "{refusal}"
            );
            assert!(validate_secret_fields(&schema).is_err());

            // Without a nested resource, the same pointer correctly uses the document definition.
            schema[defs]["Scoped"].as_object_mut().unwrap().remove(id);
            schema[defs]["Hidden"] = serde_json::json!({"type":"string"});
            assert_eq!(
                public_settings_of_statement(&serde_json::to_vec(&schema).unwrap(), &[]).unwrap(),
                ["foo".to_owned()].into_iter().collect()
            );
        }
    }
    let array_ancestor = serde_json::json!({
        "$defs":{"Hidden":{}, "Scopes":{"allOf":[{
            "$id":"https://example.test/nested",
            "$defs":{"Hidden":{"writeOnly":true}},
            "properties":{"slot":{"$ref":"#/$defs/Hidden"}}
        }]}},
        "properties":{"foo":{"x-busbar-public":true,"$ref":"#/$defs/Scopes/allOf/0/properties/slot"}}
    });
    assert!(
        public_settings_of_statement(&serde_json::to_vec(&array_ancestor).unwrap(), &[])
            .unwrap_err()
            .contains("crosses an unsupported nested resource id")
    );

    // Schema map keys and escaped pointer tokens do not establish a resource scope.
    let ordinary = serde_json::json!({
        "$id":"https://example.test/root",
        "$defs":{"id":{"type":"string"}, "$id":{"type":"string"}, "slash/name":{"type":"string"}},
        "properties":{
            "a":{"x-busbar-public":true,"$ref":"#/$defs/id"},
            "b":{"x-busbar-public":true,"$ref":"#/$defs/$id"},
            "c":{"x-busbar-public":true,"$ref":"#/$defs/slash~1name"}
        }
    });
    assert_eq!(
        public_settings_of_statement(&serde_json::to_vec(&ordinary).unwrap(), &[]).unwrap(),
        ["a".to_owned(), "b".to_owned(), "c".to_owned()]
            .into_iter()
            .collect()
    );
}

#[test]
fn ref_sibling_properties_do_not_hide_the_targets_secret_looking_field() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "$defs": {"c": {"properties": {"password": {"type": "string"}}}},
        "$ref": "#/$defs/c",
        "properties": {"region": {}},
    });
    let err = validate_secret_fields(&schema).unwrap_err();
    assert!(err.contains("password"), "got {err}");
}

#[test]
fn all_of_branch_versions_of_a_property_are_scanned_on_their_own() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"conn": {}},
        "allOf": [{"properties": {"conn": {"properties": {"api_key": {"type": "string"}}}}}],
    });
    let err = validate_secret_fields(&schema).unwrap_err();
    assert!(err.contains("api_key"), "got {err}");
}

#[test]
fn a_ref_may_name_a_definitions_entry_when_defs_also_exists() {
    let schema = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "$defs": {"a": {"type": "string"}},
        "definitions": {"b": {"type": "integer"}},
        "properties": {"count": {"$ref": "#/definitions/b"}},
    });
    validate_secret_fields(&schema).unwrap();
}

#[test]
fn a_tuple_form_items_array_is_scanned_element_by_element() {
    let ok = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"pair": {"type": "array", "items": [{"type": "string"}, {"type": "integer"}]}},
    });
    validate_secret_fields(&ok).unwrap();
    let bad = serde_json::json!({
        "$schema": SCHEMA_2020_12, "type": "object",
        "properties": {"pair": {"type": "array", "items": [
            {"type": "string"},
            {"type": "object", "properties": {"token": {"type": "string"}}},
        ]}},
    });
    let err = validate_secret_fields(&bad).unwrap_err();
    assert!(err.contains("token"), "got {err}");
}

fn read_and_validate_settings_schema(path: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read --settings-schema-file '{path}': {e}"))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("--settings-schema-file '{path}' is not valid JSON: {e}"))?;

    let schema_uri = value.get("$schema").and_then(|s| s.as_str());
    if schema_uri != Some(SCHEMA_2020_12) {
        return Err(format!(
            "--settings-schema-file '{path}': \"$schema\" must be exactly \"{SCHEMA_2020_12}\" \
             (found {schema_uri:?}) — busbar-ui's form renderer only understands JSON Schema \
             2020-12, an older/missing draft can silently misrender"
        ));
    }
    busbar_plugin_loader::integer_token::validator(&value).map_err(|e| {
        format!("--settings-schema-file '{path}' is not a valid JSON Schema document: {e}")
    })?;
    validate_secret_fields(&value).map_err(|e| format!("--settings-schema-file '{path}': {e}"))?;
    Ok(text)
}

/// #260: `release-manifest --attest` reads the gate claim by the release manifest's own wire rules,
/// so it never writes a claim the loader would refuse, and the claim round-trips into each entry.
#[test]
fn the_attest_file_is_read_by_the_wire_rules_and_written_into_every_entry() {
    let (a, b) = ("a".repeat(40), "b".repeat(40));
    let good =
        format!(r#"{{"backend":"fips","gates":{{"crypto-graph":"{a}","fips-verify":"{b}"}}}}"#);
    let claim = read_attest_file(good.as_bytes()).expect("a well-formed claim reads");
    assert_eq!(claim.backend, "fips");
    assert_eq!(claim.gates.get("fips-verify"), Some(&b));
    for bad in [
        "not json".to_string(),
        format!(r#"{{"backend":"fips","gates":{{"crypto-graph":"{a}"}},"by":"me"}}"#),
        format!(
            r#"{{"backend":"fips","gates":{{"crypto-graph":"{}"}}}}"#,
            "A".repeat(40)
        ),
        r#"{"backend":"fips","gates":{}}"#.to_string(),
    ] {
        assert!(read_attest_file(bad.as_bytes()).is_err(), "{bad}");
    }
    let mut entry =
        release_entry(&unsigned_first_party("busbar-store-x", b"x on a"), TARGET_A).unwrap();
    entry.attest = Some(claim.clone());
    let signed = release_manifest_bytes(
        1,
        wire::parse_time("2099-01-01T00:00:00Z").unwrap(),
        vec![entry],
    )
    .unwrap();
    let read = wire::read_targets(
        &wire::write_envelope(&busbar_contract::json::parse_value(&signed).unwrap(), &[]).unwrap(),
    )
    .unwrap();
    assert_eq!(read.doc.targets[0].attest, Some(claim));
}

/// A plugin's settings schema could hang the packaging tool: a NON-cyclic `$ref` chain (200
/// `$defs` entries, each referring to the next) closes no cycle, so only the resolver's own depth
/// bound stops it. Such a schema is refused with a diagnostic naming the cause.
#[test]
fn a_non_cyclic_ref_chain_deeper_than_the_bound_is_refused_not_walked() {
    let mut defs = serde_json::Map::new();
    for at in 0..200 {
        let body = if at == 199 {
            serde_json::json!({"type": "string"})
        } else {
            serde_json::json!({"$ref": format!("#/$defs/D{}", at + 1)})
        };
        defs.insert(format!("D{at}"), body);
    }
    let chain = serde_json::json!({
        "$schema": SCHEMA_2020_12,
        "$ref": "#/$defs/D0",
        "$defs": serde_json::Value::Object(defs),
    });
    let err = validate_secret_fields(&chain).unwrap_err();
    assert!(err.contains("nests deeper than 64 levels"), "got {err}");
}

/// DOC-SNIP plugins.md "Signing and packaging" and verify.md "A plugin": the documented `pack` run
/// (`BUSBAR_SIGN_KEY` and the flags --lib --name --alias --kind --publisher --out) writes
/// a signed tarball at --out, and the documented `verify <tarball> --keys <list> --target --name
/// --version` accepts a sealed first-party tarball and refuses a wrong --name or --version.
#[test]
fn the_documented_pack_and_verify_invocations_round_trip() {
    let _environment = PACK_ENV.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("plugin-pack-documented-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // pack: the signing key in the environment, the documented flags, the tarball at --out.
    let out = dir.join("acme-native-1.0.0-x86_64-linux.tar.gz");
    let _ = std::fs::remove_file(&out);
    let args = native_args(&native_library(), &out);
    std::env::set_var(SIGN_KEY_ENV, hex::encode([7u8; 32]));
    let code = pack(&args);
    std::env::remove_var(SIGN_KEY_ENV);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.is_file(), "the tarball is written at --out");
    let packed = busbar_plugin_loader::tarball::unpack(&std::fs::read(&out).unwrap()).unwrap();
    assert!(
        !packed.manifest.signature.trim().is_empty(),
        "BUSBAR_SIGN_KEY signs the packed manifest"
    );

    // verify: a sealed first-party tarball, the documented flags.
    let (kms, signer) = (P256::new(), P256::new());
    let roots = vec![kms.root("busbar-plugins-root")];
    let unsigned = unsigned_first_party("busbar-store-x", b"cdylib");
    let far = wire::parse_time("2099-01-01T00:00:00Z").unwrap();
    let signed =
        release_manifest_bytes(1, far, vec![release_entry(&unsigned, TARGET_A).unwrap()]).unwrap();
    let release = envelope(&signed, &signer.key(), &signer.sign(&signed)).unwrap();
    let keys = keys_envelope(&kms, &signer);
    let (sealed, _) = seal(&unsigned, &keys, &release, TARGET_A, &roots).unwrap();
    let tarball = dir.join("busbar-store-x-1.6.0-x86_64-unknown-linux-gnu.tar.gz");
    std::fs::write(&tarball, sealed).unwrap();
    let verify = |name: &str, version: &str| {
        verify_cli(&[
            tarball.to_str().unwrap().to_owned(),
            "--keys".to_owned(),
            format!("busbar-plugins-root:{}", kms.spec()),
            "--target".to_owned(),
            TARGET_A.to_owned(),
            "--name".to_owned(),
            name.to_owned(),
            "--version".to_owned(),
            version.to_owned(),
        ])
    };
    assert_eq!(verify("busbar-store-x", "1.6.0"), ExitCode::SUCCESS);
    assert_eq!(
        verify("busbar-store-x", "9.9.9"),
        ExitCode::FAILURE,
        "a wrong --version is refused"
    );
    assert_eq!(
        verify("busbar-store-other", "1.6.0"),
        ExitCode::FAILURE,
        "a wrong --name is refused"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn bounded_inspector_kills_on_timeout_and_output_overflow() {
    let sh = |script: &str| {
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    };
    let pid_file = std::env::temp_dir().join(format!("busbar-reap-{}", std::process::id()));
    let _ = std::fs::remove_file(&pid_file);
    let t0 = std::time::Instant::now();
    let timed = run_bounded_command(
        sh(&format!(
            "echo $$ > '{p}.tmp' && mv '{p}.tmp' '{p}'; sleep 5",
            p = pid_file.display()
        )),
        b"",
        1024,
        std::time::Duration::from_millis(400),
    );
    let elapsed = t0.elapsed();
    assert!(
        timed.as_ref().is_err_and(|e| e.contains("timed out")),
        "expected timeout error, got {timed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "timeout must not block; took {elapsed:?}"
    );
    let pid = std::fs::read_to_string(&pid_file).expect("child must write pid before timeout");
    let pid = pid.trim();
    assert!(!pid.is_empty(), "pid file must be non-empty");
    let ps = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .expect("ps");
    let stat = String::from_utf8_lossy(&ps.stdout);
    assert!(
        !ps.status.success() || stat.trim().is_empty(),
        "timed-out child pid {pid} must be reaped (ps stat={stat:?})"
    );
    let _ = std::fs::remove_file(&pid_file);
    // Descendant holding inherited stdout/stderr/stdin with a large unread payload must not block completion or write to disk after exit.
    let big_payload = vec![b'x'; 256 * 1024];
    let t1 = std::time::Instant::now();
    let descendant = run_bounded_command(
        sh("(sleep 1; printf after-exit) & printf ok"),
        &big_payload,
        1024,
        std::time::Duration::from_secs(2),
    );
    assert!(
        descendant
            .as_ref()
            .is_ok_and(|(st, out, _)| st.success() && out == b"ok"),
        "descendant holding stdio must not block socket capture: {descendant:?}"
    );
    assert!(
        t1.elapsed() < std::time::Duration::from_secs(1),
        "descendant stdio retention must complete immediately"
    );
    let flooded = run_bounded_command(
        sh("head -c 4096 /dev/zero"),
        b"",
        256,
        std::time::Duration::from_secs(5),
    );
    assert!(
        flooded.as_ref().is_err_and(|e| e.contains("exceeded")),
        "expected overflow error, got {flooded:?}"
    );
}
