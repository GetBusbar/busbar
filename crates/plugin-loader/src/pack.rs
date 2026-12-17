// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar-plugin-pack` - the packaging + signing command for busbar plugins.
//!
//! A busbar plugin ships as ONE signed `.tar.gz` containing exactly the cdylib and its signed
//! `manifest.json`. This command builds that artifact:
//!
//! ```text
//! busbar-plugin-pack pack \
//!     --lib target/release/libbusbar_store_example_plugin.so \
//!     --name busbar-store-example-plugin --alias example --kind store \
//!     --version 1.5.0 --publisher busbar \
//!     --out busbar-store-example-1.5.0-x86_64-linux.tar.gz
//! ```
//!
//! The ed25519 SIGNING key is read from the `BUSBAR_SIGN_KEY` environment variable (64 hex chars:
//! the 32-byte seed) - in CI this is the release secret; a third-party publisher uses their own.
//! With no key set, `--allow-unsigned` produces an UNSIGNED tarball (dev only: busbar loads it
//! solely under `plugins.trust.allow_untrusted: true`).
//!
//! `busbar-plugin-pack keygen` generates a fresh keypair and prints both halves (hex). The PUBLIC
//! half goes in `plugins.trust.publishers` (third-party) or is embedded into the busbar binary at
//! build time via `BUSBAR_RELEASE_PUBKEY` (first-party); the PRIVATE half is the signing secret.

//!
//! FIRST-PARTY RELEASES ARE SEALED, ONE SIGNATURE PER RELEASE (`docs/design/release-trust.md`). A
//! release packs every plugin UNSIGNED; `release-manifest` writes the bytes of the one release
//! manifest listing every tarball for its target; the release signer signs those bytes once;
//! `envelope` wraps them with that signature (refusing one that does not verify); `seal` puts the
//! keys document and the release manifest into each tarball, refusing unless the result verifies
//! through the chain against the ROOT key list (`--keys`, or the `BUSBAR_RELEASE_PUBKEY` list this
//! binary was built with, the same list the engine embeds); `verify` re-checks a sealed tarball.
//! `keys-doc` writes the bytes of a keys document a root signs. The byte encoding of every
//! document is `busbar_plugin_loader::release_trust::wire`'s alone; the release gate
//! (`busbar-publish-gate`, owner release tooling) drives these commands and never spells a byte.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use busbar_plugin_loader::release_trust::{self, wire, ReleaseKey};
#[cfg(test)]
use busbar_plugin_loader::settings_schema::validate_secret_fields;
use busbar_plugin_loader::sign::{
    canonical_manifest_bytes, first_party_signer_for, parse_release_keys, sha256_hex, sign,
    try_embedded_release_keys, FirstPartyKey, Manifest, NeedLevel, SigningKey,
    FIRST_PARTY_PUBLISHER,
};
use busbar_plugin_loader::{pack_native, tarball};
use std::collections::HashMap;
use std::path::Path;
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const SIGN_KEY_ENV: &str = "BUSBAR_SIGN_KEY";

#[cfg(test)]
const SCHEMA_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

#[cfg(test)]
const BUSBAR_REF_VALUES: &[&str] = &["pool", "group", "model", "provider"];

fn parse_need_level(s: &str) -> Result<NeedLevel, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "no" | "none" | "" => Ok(NeedLevel::No),
        "ro" | "read" => Ok(NeedLevel::Ro),
        "rw" | "readwrite" | "read-write" => Ok(NeedLevel::Rw),
        other => Err(format!("need level '{other}' is not one of no|ro|rw")),
    }
}

fn usage() -> &'static str {
    "busbar-plugin-pack - package + sign a busbar plugin tarball

USAGE:
    busbar-plugin-pack pack --lib <cdylib> --name <name> --alias <alias> --kind <store|auth|hook|secret|export|plane|transport>
                            [--version <semver>] [--abi-version <number>] --publisher <publisher> --out <file.tar.gz>
                            [--description <text>] [--homepage <url>] [--license <spdx>]
                            [--former-name <name>]...
                            [--native] [--allow-unsigned]
    busbar-plugin-pack keygen
    busbar-plugin-pack canonical <tarball> [--out <file>]
    busbar-plugin-pack release-manifest --version <n> --expires <time> [--attest <attest.json>] --out <file> <tarball>=<target>...
    busbar-plugin-pack keys-doc --spec <spec.json> --out <file>
    busbar-plugin-pack envelope --signed <file> --key <alg>:<hex> --signature <file> --out <file>
    busbar-plugin-pack keyid <alg>:<hex>
    busbar-plugin-pack seal <tarball> --keys-doc <file> --release <file> --target <triple> [--keys <list>] --out <file>
    busbar-plugin-pack verify <tarball> [--keys <list>] [--target <triple>] [--name <name>] [--version <semver>]

    pack     builds manifest.json over the cdylib (sha256 binding), signs it with the ed25519 seed
             in $BUSBAR_SIGN_KEY (64 hex chars), and writes the {cdylib + manifest.json} .tar.gz.
             Native images supply identity/version/ABI from their stamp and the complete ordered
             former_names from their header. CLI identity values are equality assertions; an explicit
             --former-name list asserts the historical names excluding --alias. Native describe data
             is authenticated by the image digest; legacy declares/schema/needs flags are refused.
             Every artifact must carry a native stamp; --native is an optional explicit assertion.
             Legacy and unstamped images are refused before loading. Inspection runs on a compatible native host.
             --allow-unsigned permits packaging WITHOUT a signature (dev only; busbar loads such a
             tarball only under plugins.trust.allow_untrusted: true).
             --former-name (repeatable) names a manifest name an EARLIER release of the plugin
             carried (plugins.yaml `former_names:`): busbar resolves a config naming it to this
             plugin, as it resolves the alias. SIGNED; lowercase [a-z0-9-]+, never the plugin's own
             name or alias.
    keygen   generates a fresh ed25519 keypair and prints both halves as hex. Keep the private half
             secret (it becomes $BUSBAR_SIGN_KEY); publish/allowlist the public half.
    canonical
             writes the tarball manifest's canonical signed bytes (every field but `signature`) to
             --out, and prints one k=v line: canonical-sha256, name, version, kind, publisher,
             lib-sha256, signed. The canonical bytes are what a first-party signature is made over.
    release-manifest
             writes the SIGNED BYTES of one release manifest listing each <tarball> (first-party,
             unsigned) for its <target>: name, version, target, canonical-manifest sha256 and
             length. <time> is YYYY-MM-DDTHH:MM:SSZ. The release signer signs exactly these bytes.
             --attest writes the gate claim into every entry (`custom.attest`): {\"backend\": \"<name>\",
             \"gates\": {\"crypto-graph\": \"<commit>\", \"fips-verify\": \"<commit>\"}}. Give it only from
             the gate receipts of this pipeline, after both gates passed: a FIPS build loads a
             first-party plugin only when its release attests both gates for its backend.
    keys-doc writes the SIGNED BYTES of a keys document from a JSON spec: version, expires,
             signers ([\"<alg>:<hex>\"...]), threshold, revoked_keyids, revoked_digests
             ({\"<sha256>\": \"<why>\"}). A root key signs exactly these bytes.
    envelope wraps signed bytes with one signature (raw: DER for p256, 64 bytes for ed25519) by the
             key <alg>:<hex>, refusing a signature that does not verify over them.
    keyid    prints the key id of <alg>:<hex> (alg: p256 | ed25519).
    seal     puts the keys document and the release manifest into an UNSIGNED first-party tarball
             and writes the sealed one, refusing unless it verifies through the chain for
             --target against the root keys: --keys <list> (the BUSBAR_RELEASE_PUBKEY format), or
             the list this binary was built with.
    verify   checks a sealed (or per-plugin signed) first-party tarball against those keys, for
             --target (default: this binary's own) and --name/--version when given: prints VERIFIED
             ... and exits 0, or REFUSED <path>: <reason> and exits 1."
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => keygen(),
        Some("pack") => pack(&args[1..]),
        Some("inspect-native") => inspect_native_cli(&args[1..]),
        Some("canonical") => report(canonical_cli(&args[1..])),
        Some("release-manifest") => report(release_manifest_cli(&args[1..])),
        Some("keys-doc") => report(keys_doc_cli(&args[1..])),
        Some("envelope") => report(envelope_cli(&args[1..])),
        Some("keyid") => report(keyid_cli(&args[1..])),
        Some("seal") => report(seal_cli(&args[1..])),
        Some("verify") => verify_cli(&args[1..]),
        Some("--help" | "-h") | None => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command '{other}'\n\n{}", usage());
            ExitCode::from(2)
        }
    }
}

fn report(outcome: Result<String, String>) -> ExitCode {
    match outcome {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn release_args(args: &[String], known: &[&str]) -> Result<(String, FlagPairs), String> {
    let (mut pos, flags) = flag_args(args, known)?;
    match pos.len() {
        0 => Err("missing <tarball>".into()),
        1 => Ok((pos.remove(0), flags)),
        _ => Err(format!(
            "unexpected argument '{}' (one tarball per call)",
            pos[1]
        )),
    }
}

fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read '{path}': {e}"))
}

fn release_keys(flags: &[(String, String)]) -> Result<Vec<FirstPartyKey>, String> {
    match flag(flags, "keys") {
        Some(spec) => parse_release_keys(spec).map_err(|e| format!("--keys: {e}")),
        None => try_embedded_release_keys(),
    }
}

fn canonical_cli(args: &[String]) -> Result<String, String> {
    let (path, flags) = release_args(args, &["out"])?;
    let p = tarball::unpack(&read_file(&path)?)
        .map_err(|e| format!("'{path}' is not a plugin tarball: {e}"))?;
    let bytes = canonical_manifest_bytes(&p.manifest);
    if let Some(out) = flag(&flags, "out") {
        write_file(out, &bytes)?;
    }
    let m = &p.manifest;
    Ok(format!(
        "canonical-sha256={} name={} version={} kind={} publisher={} lib-sha256={} signed={}",
        sha256_hex(&bytes),
        m.name,
        m.version,
        m.kind,
        m.publisher,
        m.sha256,
        !m.signature.trim().is_empty(),
    ))
}

fn public_key(spec: &str) -> Result<ReleaseKey, String> {
    parse_release_keys(&format!("key:{}", spec.trim()))
        .map(|mut k| k.remove(0).key)
        .map_err(|e| format!("key '{spec}': {e}"))
}

type FlagPairs = Vec<(String, String)>;

fn flag_args(args: &[String], known: &[&str]) -> Result<(Vec<String>, FlagPairs), String> {
    let (mut pos, mut flags) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if !known.contains(&name) {
                return Err(format!("unknown flag --{name}"));
            }
            if flags.iter().any(|(k, _)| k == name) {
                return Err(format!("--{name} given twice"));
            }
            let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            flags.push((name.to_string(), v.clone()));
        } else {
            pos.push(a.clone());
        }
    }
    Ok((pos, flags))
}

fn need<'a>(flags: &'a [(String, String)], name: &str) -> Result<&'a str, String> {
    flag(flags, name).ok_or_else(|| format!("missing --{name}"))
}

fn write_file(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("cannot write '{path}': {e}"))
}

fn validate_manifest_structure(m: &Manifest, lib: &[u8], prefix: &str) -> Result<(), String> {
    use busbar_plugin_loader::{sign, supported_abi};
    sign::validate_structure(m, lib, &supported_abi, sign::HOST_IDENTITY)
        .map_err(|e| format!("{prefix}: {e}"))
}

pub(crate) fn release_entry(
    tarball_bytes: &[u8],
    target: &str,
) -> Result<release_trust::Target, String> {
    let up = tarball::unpack(tarball_bytes)?;
    let m = &up.manifest;
    validate_manifest_structure(m, &up.lib_bytes, "structural validation")?;
    if m.publisher != FIRST_PARTY_PUBLISHER {
        return Err(format!(
            "publisher is '{}', not '{FIRST_PARTY_PUBLISHER}': a release lists first-party plugins only",
            m.publisher
        ));
    }
    if !m.signature.trim().is_empty() {
        return Err("already signed or sealed; a release lists the UNSIGNED tarballs".to_string());
    }
    let bytes = canonical_manifest_bytes(m);
    let (name, version, target, sha256) = (
        m.name.clone(),
        m.version.clone(),
        target.to_string(),
        sha256_hex(&bytes),
    );
    Ok(release_trust::Target {
        name,
        version,
        target,
        sha256,
        length: bytes.len() as u64,
        attest: None,
    })
}

pub(crate) fn release_manifest_bytes(
    version: u64,
    expires: u64,
    targets: Vec<release_trust::Target>,
) -> Result<Vec<u8>, String> {
    let mut seen = std::collections::BTreeSet::new();
    for t in &targets {
        if !seen.insert((t.name.clone(), t.version.clone(), t.target.clone())) {
            return Err(format!(
                "{}/{}/{} is listed twice",
                t.name, t.version, t.target
            ));
        }
    }
    wire::canonical(&wire::targets_signed(&release_trust::TargetsDoc {
        role: release_trust::PLUGINS_ROLE.to_string(),
        version,
        expires,
        targets,
    }))
}

fn release_manifest_cli(args: &[String]) -> Result<String, String> {
    let (pos, flags) = flag_args(args, &["version", "expires", "attest", "out"])?;
    let version: u64 = need(&flags, "version")?
        .parse()
        .map_err(|e| format!("--version: {e}"))?;
    let expires = wire::parse_time(need(&flags, "expires")?)?;
    if pos.is_empty() {
        return Err("no <tarball>=<target> given".into());
    }
    let mut targets = Vec::new();
    for p in &pos {
        let (path, target) = p
            .rsplit_once('=')
            .ok_or_else(|| format!("'{p}' is not <tarball>=<target>"))?;
        targets
            .push(release_entry(&read_file(path)?, target).map_err(|e| format!("'{path}': {e}"))?);
    }
    if let Some(path) = flag(&flags, "attest") {
        let attest =
            read_attest_file(&read_file(path)?).map_err(|e| format!("--attest '{path}': {e}"))?;
        for t in &mut targets {
            t.attest = Some(attest.clone());
        }
    }
    let (n, out) = (targets.len(), need(&flags, "out")?);
    let bytes = release_manifest_bytes(version, expires, targets)?;
    write_file(out, &bytes)?;
    Ok(format!(
        "release-manifest version={version} entries={n} signed-sha256={} -> {out}",
        sha256_hex(&bytes)
    ))
}

/// The keys-document spec `keys-doc --spec` reads.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysSpec {
    version: u64,
    expires: String,
    signers: Vec<String>,
    #[serde(default = "one")]
    threshold: u64,
    #[serde(default)]
    revoked_keyids: Vec<String>,
    #[serde(default)]
    revoked_digests: std::collections::BTreeMap<String, String>,
}

fn one() -> u64 {
    1
}

pub(crate) fn keys_doc_bytes(spec: &[u8]) -> Result<Vec<u8>, String> {
    let spec: KeysSpec = serde_json::from_slice(spec).map_err(|e| format!("the spec: {e}"))?;
    if spec.signers.is_empty() || spec.threshold == 0 || spec.threshold > spec.signers.len() as u64
    {
        return Err(format!("the spec names {} signer(s) with threshold {}; it must name at least one and a threshold between 1 and their number", spec.signers.len(), spec.threshold));
    }
    let mut keys = std::collections::BTreeMap::new();
    for s in &spec.signers {
        let k = public_key(s)?;
        if keys.insert(wire::key_id(&k), k).is_some() {
            return Err("the spec names a signer more than once".to_string());
        }
    }
    let keyids: Vec<String> = keys.keys().cloned().collect();
    wire::canonical(&wire::keys_signed(&release_trust::KeysDoc {
        version: spec.version,
        expires: wire::parse_time(&spec.expires)?,
        keys,
        roles: [(
            release_trust::PLUGINS_ROLE.to_string(),
            release_trust::Role {
                keyids,
                threshold: spec.threshold,
            },
        )]
        .into(),
        revoked_keyids: spec.revoked_keyids.into_iter().collect(),
        revoked_digests: spec.revoked_digests,
    }))
}

fn keys_doc_cli(args: &[String]) -> Result<String, String> {
    let (pos, flags) = flag_args(args, &["spec", "out"])?;
    if let Some(a) = pos.first() {
        return Err(format!("unexpected argument '{a}'"));
    }
    let (bytes, out) = (
        keys_doc_bytes(&read_file(need(&flags, "spec")?)?)?,
        need(&flags, "out")?,
    );
    write_file(out, &bytes)?;
    Ok(format!(
        "keys-doc signed-sha256={} -> {out}",
        sha256_hex(&bytes)
    ))
}

pub(crate) fn envelope(signed: &[u8], key: &ReleaseKey, sig: &[u8]) -> Result<Vec<u8>, String> {
    let value = busbar_contract::json::parse_value(signed)
        .map_err(|e| format!("the signed bytes are not JSON: {e}"))?;
    if wire::canonical(&value)? != signed {
        return Err(
            "the signed bytes are not canonical; sign what release-manifest or keys-doc wrote"
                .into(),
        );
    }
    if !wire::verify(key, signed, sig).map_err(|e| e.to_string())? {
        return Err(format!(
            "the signature does not verify over the signed bytes with {} key {}",
            key.algorithm(),
            wire::key_id(key)
        ));
    }
    wire::write_envelope(&value, &[(wire::key_id(key), sig.to_vec())])
}

fn envelope_cli(args: &[String]) -> Result<String, String> {
    let (pos, flags) = flag_args(args, &["signed", "key", "signature", "out"])?;
    if let Some(a) = pos.first() {
        return Err(format!("unexpected argument '{a}'"));
    }
    let (key, out) = (public_key(need(&flags, "key")?)?, need(&flags, "out")?);
    let env = envelope(
        &read_file(need(&flags, "signed")?)?,
        &key,
        &read_file(need(&flags, "signature")?)?,
    )?;
    write_file(out, &env)?;
    Ok(format!("envelope keyid={} -> {out}", wire::key_id(&key)))
}

fn keyid_cli(args: &[String]) -> Result<String, String> {
    match args {
        [spec] => Ok(wire::key_id(&public_key(spec)?)),
        _ => Err("keyid takes one <alg>:<hex>".to_string()),
    }
}

pub(crate) fn seal(
    unsigned: &[u8],
    keys: &[u8],
    release: &[u8],
    target: &str,
    roots: &[FirstPartyKey],
) -> Result<(Vec<u8>, String), String> {
    release_entry(unsigned, target)?;
    let up = tarball::unpack(unsigned)?;
    let manifest = Manifest {
        signature: wire::write_seal(keys, release)?,
        ..up.manifest
    };
    let sealed = tarball::package(&manifest, &up.lib_name, &up.lib_bytes)?;
    Ok((sealed.clone(), verify_first_party(&sealed, roots, target)?))
}

fn seal_cli(args: &[String]) -> Result<String, String> {
    let (path, flags) = release_args(args, &["keys-doc", "release", "target", "keys", "out"])?;
    let (roots, target, out) = (
        release_keys(&flags)?,
        need(&flags, "target")?,
        need(&flags, "out")?,
    );
    let (sealed, root) = seal(
        &read_file(&path)?,
        &read_file(need(&flags, "keys-doc")?)?,
        &read_file(need(&flags, "release")?)?,
        target,
        &roots,
    )
    .map_err(|e| format!("'{path}': {e}"))?;
    let m = tarball::unpack(&sealed)?.manifest;
    write_file(out, &sealed)?;
    Ok(format!(
        "sealed {} v{} target={target} root={root} canonical-sha256={} tarball-sha256={} -> {out}",
        m.name,
        m.version,
        sha256_hex(&canonical_manifest_bytes(&m)),
        sha256_hex(&sealed)
    ))
}

pub(crate) fn verify_first_party(
    tb: &[u8],
    roots: &[FirstPartyKey],
    target: &str,
) -> Result<String, String> {
    if roots.is_empty() {
        return Err("no first-party root key to verify against (pass --keys, or build this binary with BUSBAR_RELEASE_PUBKEY set to the key list)".into());
    }
    let up = tarball::unpack(tb)?;
    let m = &up.manifest;
    validate_manifest_structure(m, &up.lib_bytes, "structural validation")?;
    if m.publisher != FIRST_PARTY_PUBLISHER {
        return Err(format!(
            "publisher is '{}', not '{FIRST_PARTY_PUBLISHER}': not a first-party plugin",
            m.publisher
        ));
    }
    if m.signature.trim().is_empty() {
        return Err("the manifest carries no seal or signature".into());
    }
    let checks = release_trust::Checks {
        now: release_trust::try_now().map_err(|e| e.to_string())?,
        keys_floor: 0,
        enforce_expiry: true,
    };
    first_party_signer_for(m, &up.lib_bytes, roots, checks, target)
        .map(|k| k.id.clone())
        .map_err(|unverified| unverified.naming_trusted_keys())
}

fn verify_cli(args: &[String]) -> ExitCode {
    let mut path = String::new();
    let mut run = || -> Result<String, String> {
        let (p, flags) = release_args(args, &["keys", "target", "name", "version"])?;
        path.clone_from(&p);
        let (keys, target, bytes) = (
            release_keys(&flags)?,
            flag(&flags, "target").unwrap_or(release_trust::PLUGIN_TARGET),
            read_file(&p)?,
        );
        let key_id = verify_first_party(&bytes, &keys, target)?;
        let m = busbar_plugin_loader::tarball::unpack(&bytes)?.manifest;
        for (k, have) in [("name", m.name.as_str()), ("version", m.version.as_str())] {
            if let Some(want) = flag(&flags, k).filter(|w| *w != have) {
                return Err(format!("manifest {k} is '{have}', expected '{want}'"));
            }
        }
        Ok(format!(
            "VERIFIED {p} name={} version={} kind={} target={target} root={key_id} lib-sha256={} canonical-sha256={}",
            m.name, m.version, m.kind, m.sha256.to_ascii_lowercase(), sha256_hex(&canonical_manifest_bytes(&m))
        ))
    };
    match run() {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("REFUSED {path}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn keygen() -> ExitCode {
    let run = || -> Result<String, String> {
        let mut seed = [0u8; 32];
        busbar_contract::crypto::fill(&mut seed).map_err(|e| format!("OS RNG unavailable: {e}"))?;
        let key = SigningKey::try_from_seed(&seed)
            .map_err(|_| "crypto backend refused the signing seed".to_string())?;
        Ok(format!(
            "private (BUSBAR_SIGN_KEY, keep secret): {}\npublic  (publishers allowlist / BUSBAR_RELEASE_PUBKEY): {}",
            hex::encode(seed),
            hex::encode(key.verifying_key().to_bytes())
        ))
    };
    report(run())
}

struct Flags {
    map: HashMap<String, String>,
    allow_unsigned: bool,
    schema_derived: bool,
    former_names: Vec<String>,
    native: bool,
}

const FORMER_NAME: &str = "former-name";

fn parse_flags(args: &[String]) -> Result<Flags, String> {
    let mut map = HashMap::new();
    let (mut allow_unsigned, mut schema_derived, mut native) = (false, false, false);
    let mut former_names = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let bool_flag = match a.as_str() {
            "--native" => Some(&mut native),
            "--allow-unsigned" => Some(&mut allow_unsigned),
            "--schema-derived" => Some(&mut schema_derived),
            _ => None,
        };
        if let Some(slot) = bool_flag {
            if std::mem::replace(slot, true) {
                return Err(format!("{a} was supplied more than once"));
            }
            continue;
        }
        let Some(name) = a.strip_prefix("--") else {
            return Err(format!("unexpected argument '{a}'"));
        };
        if name != "license"
            && !"lib name alias kind version publisher out abi-version description homepage needs-prompt needs-user settings-schema-file declares-file former-name"
                .split(' ')
                .any(|k| k == name)
        {
            return Err(format!("unknown flag --{name}"));
        }
        let Some(v) = it.next() else {
            return Err(format!("--{name} requires a value"));
        };
        if name == FORMER_NAME {
            former_names.push(v.clone());
            continue;
        }
        if name == "needs-user" && parse_need_level(v)? == NeedLevel::Rw {
            return Err("--needs-user is no|ro; caller identity cannot be rewritten".into());
        }
        if map.insert(name.to_string(), v.clone()).is_some() {
            return Err(format!("--{name} was supplied more than once"));
        }
    }
    Ok(Flags {
        map,
        allow_unsigned,
        schema_derived,
        former_names,
        native,
    })
}

fn pack(args: &[String]) -> ExitCode {
    let Flags {
        map: flags,
        allow_unsigned,
        schema_derived,
        former_names,
        native: require_native,
    } = match parse_flags(args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };
    let required = |k: &str| -> Result<String, String> {
        flags
            .get(k)
            .cloned()
            .ok_or_else(|| format!("missing required --{k}"))
    };
    let run = || -> Result<String, String> {
        let (lib_path, out, kind) = (required("lib")?, required("out")?, required("kind")?);
        let lib_bytes = pack_native::read_image(Path::new(&lib_path))?;
        if !pack_native::is_native(&lib_bytes)? {
            let op = if require_native { "--native" } else { "pack" };
            return Err(format!(
                "{op} requires a native stamp; this artifact is legacy or unstamped"
            ));
        }
        if schema_derived
            || [
                "declares-file",
                "settings-schema-file",
                "needs-prompt",
                "needs-user",
            ]
            .iter()
            .any(|flag| flags.contains_key(*flag))
        {
            return Err("native metadata comes from the signed image; legacy declares/schema/needs flags are not accepted".into());
        }
        let abi_assertion = flags
            .get("abi-version")
            .map(|v| v.parse::<u32>().map_err(|e| format!("--abi-version: {e}")))
            .transpose()?;
        let opt = |k| flags.get(k).cloned().unwrap_or_default();
        let manifest = Manifest {
            name: required("name")?,
            alias: required("alias")?,
            kind,
            version: opt("version"),
            publisher: required("publisher")?,
            abi_version: abi_assertion.unwrap_or_default(),
            sha256: String::new(),
            signature: String::new(),
            description: opt("description"),
            homepage: opt("homepage"),
            license: opt("license"),
            needs: Default::default(),
            settings_schema: None,
            schema_derived: false,
            host: None,
            declares: Default::default(),
            statement: None,
            former_names,
        };
        let manifest = complete_manifest(&lib_path, &lib_bytes, manifest, abi_assertion)?;

        let manifest = match std::env::var(SIGN_KEY_ENV) {
            Ok(hex_seed) => {
                let seed = hex::decode(hex_seed.trim()).map_err(|e| {
                    let why = match e {
                        hex::FromHexError::InvalidHexCharacter { .. } => {
                            "it contains a character outside 0-9, a-f and A-F"
                        }
                        hex::FromHexError::OddLength => "it has an odd number of hex digits",
                        hex::FromHexError::InvalidStringLength => "its length is not a key's",
                    };
                    format!("{SIGN_KEY_ENV} is not valid hex: {why} (the seed itself is withheld)")
                })?;
                let seed: [u8; 32] = seed
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("{SIGN_KEY_ENV} must be 32 bytes (64 hex chars)"))?;
                let key = SigningKey::try_from_seed(&seed)
                    .map_err(|_| "crypto backend refused the signing seed".to_string())?;
                sign(&key, manifest, &lib_bytes)
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!(
                    "{SIGN_KEY_ENV} is set but is not valid UTF-8 hex (the seed itself is withheld)"
                ));
            }
            Err(_) if allow_unsigned => {
                let mut m = manifest;
                m.sha256 = busbar_plugin_loader::sign::sha256_hex(&lib_bytes);
                m
            }
            Err(_) => {
                return Err(format!("{SIGN_KEY_ENV} is not set. Set it to the 64-hex ed25519 seed to sign, or pass --allow-unsigned to package an UNSIGNED tarball (dev only; busbar loads it only under plugins.trust.allow_untrusted: true)."));
            }
        };

        validate_manifest_structure(
            &manifest,
            &lib_bytes,
            "manifest would fail busbar's structural validation",
        )?;

        let lib_file = Path::new(&lib_path)
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("plugin-lib");
        let tb = tarball::package(&manifest, lib_file, &lib_bytes)?;
        write_file(&out, &tb)?;
        let sig_label = if manifest.signature.is_empty() {
            "UNSIGNED"
        } else {
            "signed"
        };
        Ok(format!(
            "packaged {} ({} v{}, kind {}, publisher {}, {sig_label}) -> {out}",
            manifest.name, manifest.alias, manifest.version, manifest.kind, manifest.publisher,
        ))
    };
    report(run())
}

/// Runs native inspection in a child process with `BUSBAR_SIGN_KEY` removed whenever the signing
/// key is present in the environment, so candidate library initializers and `describe` never run
/// with the signing secret in their environment or address space.
fn complete_manifest(
    lib_path: &str,
    lib_bytes: &[u8],
    manifest: Manifest,
    abi_assertion: Option<u32>,
) -> Result<Manifest, String> {
    if std::env::var_os(SIGN_KEY_ENV).is_none() {
        return pack_native::complete(lib_bytes, manifest, abi_assertion);
    }
    // Re-exec the running image, never a path someone could swap: on Linux the kernel's
    // /proc/self/exe link; elsewhere the canonical (symlink-free) path of this binary.
    let exe = if cfg!(target_os = "linux") {
        Ok(std::path::PathBuf::from("/proc/self/exe"))
    } else {
        std::env::current_exe().and_then(std::fs::canonicalize)
    }
    .map_err(|e| format!("cannot locate busbar-plugin-pack for isolated inspection: {e}"))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["inspect-native", "--lib", lib_path])
        .env_remove(SIGN_KEY_ENV);
    if let Some(abi) = abi_assertion {
        cmd.args(["--abi-version", &abi.to_string()]);
    }
    let payload = busbar_contract::json::to_vec(&manifest)
        .map_err(|e| format!("cannot encode manifest for inspection: {e}"))?;
    let (status, stdout, stderr) =
        run_bounded_command(cmd, &payload, 1024 * 1024, Duration::from_secs(30))?;
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr).trim().to_owned();
        return Err(if msg.is_empty() {
            "isolated native inspection failed".into()
        } else {
            msg
        });
    }
    let val = busbar_contract::json::parse_value(&stdout)
        .map_err(|e| format!("isolated inspector returned invalid JSON: {e}"))?;
    let completed: Manifest = busbar_contract::json::from_value(&val)
        .map_err(|e| format!("isolated inspector returned invalid manifest: {e}"))?;
    let id_ok = completed.name == manifest.name
        && completed.alias == manifest.alias
        && completed.kind == manifest.kind
        && completed.publisher == manifest.publisher
        && completed.sha256 == sha256_hex(lib_bytes);
    if !id_ok {
        return Err("isolated inspector returned mismatched manifest identity".into());
    }
    Ok(completed)
}

struct InspectTempDir(std::path::PathBuf);

impl Drop for InspectTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(not(unix))]
type PipeCap = (
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    std::sync::mpsc::Receiver<Result<(), String>>,
);

#[cfg(not(unix))]
fn spawn_pipe_reader<R: std::io::Read + Send + 'static>(
    mut r: R,
    max: usize,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    over: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> PipeCap {
    use std::sync::{atomic::Ordering, mpsc, Arc, Mutex};
    let (buf, (tx, rx)) = (Arc::new(Mutex::new(Vec::new())), mpsc::sync_channel(1));
    let b = Arc::clone(&buf);
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        let res = loop {
            if stop.load(Ordering::Acquire) {
                break Ok(());
            }
            match r.read(&mut chunk) {
                Ok(0) => break Ok(()),
                Ok(_) if stop.load(Ordering::Acquire) => break Ok(()),
                Ok(n) => {
                    let mut g = b.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if g.len().saturating_add(n) > max {
                        over.store(true, Ordering::Release);
                        break Err(format!(
                            "isolated native inspector output exceeded {max} bytes"
                        ));
                    }
                    g.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(format!("isolated native inspector read failed: {e}")),
            }
        };
        drop(r);
        let _ = tx.send(res);
    });
    (buf, rx)
}

fn kill_reap(child: &mut Child, err: String) -> String {
    let _ = child.kill();
    let _ = child.wait();
    err
}

#[cfg(unix)]
fn drain_stream(
    s: &mut std::os::unix::net::UnixStream,
    buf: &mut Vec<u8>,
    max: usize,
) -> Result<bool, String> {
    use std::io::{ErrorKind, Read as _};
    let mut chunk = [0u8; 8192];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max {
                    return Err(format!(
                        "isolated native inspector output exceeded {max} bytes"
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("isolated native inspector read failed: {e}")),
        }
    }
}

fn wait_bounded(
    child: &mut Child,
    deadline: Instant,
    timeout: Duration,
    mut poll: impl FnMut() -> Result<(), String>,
) -> Result<ExitStatus, String> {
    loop {
        if let Err(e) = poll() {
            return Err(kill_reap(child, e));
        }
        match child.try_wait() {
            Ok(Some(st)) => return Ok(st),
            Ok(None) if Instant::now() >= deadline => {
                return Err(kill_reap(
                    child,
                    format!(
                        "isolated native inspector timed out after {}s",
                        timeout.as_secs()
                    ),
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => {
                return Err(kill_reap(
                    child,
                    format!("isolated native inspector wait failed: {e}"),
                ));
            }
        }
    }
}

fn run_bounded_command(
    mut cmd: Command,
    payload: &[u8],
    max: usize,
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "busbar-inspect-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(&dir)
        .map_err(|e| format!("inspector tempdir: {e}"))?;
    let _guard = InspectTempDir(dir.clone());
    let in_p = dir.join("in");
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&in_p)
        .and_then(|mut f| f.write_all(payload))
        .map_err(|e| format!("inspector stdin write: {e}"))?;
    let in_ro = std::fs::File::open(&in_p).map_err(|e| format!("inspector stdin open: {e}"))?;
    let deadline = Instant::now() + timeout;
    #[cfg(unix)]
    {
        use std::os::{fd::OwnedFd, unix::net::UnixStream};
        let mk = |tag| {
            let (p, c) = UnixStream::pair().map_err(|e| format!("inspector {tag} socket: {e}"))?;
            p.set_nonblocking(true)
                .map_err(|e| format!("inspector {tag} nonblock: {e}"))?;
            Ok::<_, String>((p, Stdio::from(OwnedFd::from(c))))
        };
        let (p_out, c_out) = mk("stdout")?;
        let (p_err, c_err) = mk("stderr")?;
        let (mut p_out, mut p_err) = (p_out, p_err);
        let mut child = cmd
            .stdin(Stdio::from(in_ro))
            .stdout(c_out)
            .stderr(c_err)
            .spawn()
            .map_err(|e| format!("cannot spawn isolated native inspector: {e}"))?;
        let (mut stdout, mut stderr, mut oe, mut ee) = (Vec::new(), Vec::new(), false, false);
        let mut drain = || -> Result<(), String> {
            oe = oe || drain_stream(&mut p_out, &mut stdout, max)?;
            ee = ee || drain_stream(&mut p_err, &mut stderr, max)?;
            Ok(())
        };
        let status = wait_bounded(&mut child, deadline, timeout, &mut drain)?;
        drain()?;
        Ok((status, stdout, stderr))
    }
    #[cfg(not(unix))]
    {
        use std::sync::{atomic::AtomicBool, Arc};
        let mut child = cmd
            .stdin(Stdio::from(in_ro))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot spawn isolated native inspector: {e}"))?;
        let (stop, over) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let (ob, orx) = spawn_pipe_reader(
            child.stdout.take().ok_or("stdout pipe")?,
            max,
            Arc::clone(&stop),
            Arc::clone(&over),
        );
        let (eb, erx) = spawn_pipe_reader(
            child.stderr.take().ok_or("stderr pipe")?,
            max,
            Arc::clone(&stop),
            Arc::clone(&over),
        );
        let over_err = || format!("isolated native inspector output exceeded {max} bytes");
        let status = wait_bounded(&mut child, deadline, timeout, || {
            (!over.load(Ordering::Acquire))
                .then_some(())
                .ok_or_else(over_err)
        })
        .inspect_err(|_| stop.store(true, Ordering::Release))?;
        for rx in [&orx, &erx] {
            let res = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
            let err = match res {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => e,
                Err(_) => format!(
                    "isolated native inspector timed out after {}s",
                    timeout.as_secs()
                ),
            };
            stop.store(true, Ordering::Release);
            return Err(err);
        }
        stop.store(true, Ordering::Release);
        let take = |b: Arc<std::sync::Mutex<Vec<u8>>>| {
            std::mem::take(&mut *b.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
        };
        Ok((status, take(ob), take(eb)))
    }
}

fn inspect_native_cli(args: &[String]) -> ExitCode {
    if std::env::var_os(SIGN_KEY_ENV).is_some() {
        eprintln!(
            "inspect-native refused: {SIGN_KEY_ENV} must not be set in inspector environment"
        );
        return ExitCode::FAILURE;
    }
    let run = || -> Result<Vec<u8>, String> {
        let (pos, flags) = flag_args(args, &["lib", "abi-version"])?;
        if let Some(arg) = pos.first() {
            return Err(format!("unknown inspect-native argument '{arg}'"));
        }
        let abi = flag(&flags, "abi-version")
            .map(|r| r.parse::<u32>().map_err(|e| format!("--abi-version: {e}")))
            .transpose()?;
        let mut stdin_bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut stdin_bytes)
            .map_err(|e| format!("cannot read manifest from stdin: {e}"))?;
        let val = busbar_contract::json::parse_value(&stdin_bytes)
            .map_err(|e| format!("invalid manifest JSON: {e}"))?;
        let manifest: Manifest = busbar_contract::json::from_value(&val)
            .map_err(|e| format!("invalid manifest: {e}"))?;
        let lib_bytes = pack_native::read_image(Path::new(need(&flags, "lib")?))?;
        let completed = pack_native::complete(&lib_bytes, manifest, abi)?;
        busbar_contract::json::to_vec(&completed)
            .map_err(|e| format!("cannot serialize completed manifest: {e}"))
    };
    match run() {
        Ok(b) if std::io::Write::write_all(&mut std::io::stdout(), &b).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The `--attest` file of `release-manifest`: one `attest` object, read by the release
/// manifest's own wire rules so the CLI never writes a claim the loader would refuse to read.
pub(crate) fn read_attest_file(bytes: &[u8]) -> Result<release_trust::Attest, String> {
    let v = busbar_contract::json::parse_value(bytes).map_err(|e| format!("not JSON: {e}"))?;
    wire::read_attest(&v)
}

#[cfg(test)]
#[path = "tests/pack_tests.rs"]
mod tests;
