// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Lowest-precedence, boot-shaped document edits. Sequence edits use strict indices
//! from the request snapshot. No field is presumed safe to print.

use std::fmt;

use busbar_contract::secure::{
    JsonKind, Overflow, SecretText, SecureJson, SecureJsonView as View, SecureString, SecureVec,
    SecureYaml,
};
use busbar_contract::yaml::{MappingExt, Value as Yaml, ValueExt};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use zeroize::Zeroize;

#[path = "document_source.rs"]
mod source;

/// Private composition metadata; never serialized or exposed as an admin digest. Hash only the
/// exact preprocessed operator text consumed by the loader, before durable stages are applied.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SourceFingerprints {
    config: [u8; 32],
    catalog: [u8; 32],
}
impl fmt::Debug for SourceFingerprints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SourceFingerprints([PRIVATE])")
    }
}
impl SourceFingerprints {
    /// Private binding for startup/recovery custody, never an admin-visible digest.
    pub fn binding_digest(&self) -> [u8; 32] {
        let mut digest = crate::hashing::Sha256::new();
        digest.update(b"busbar.configuration.sources.1\0");
        digest.update(self.config);
        digest.update(self.catalog);
        digest.finalize()
    }

    pub fn from_sources(config: &str, catalog: &str) -> Self {
        Self {
            config: source_digest(config),
            catalog: source_digest(catalog),
        }
    }
}
fn source_digest(text: &str) -> [u8; 32] {
    crate::hashing::Sha256::digest(text.as_bytes())
}

/// A loader-local refusal flag lets the admin boundary distinguish source drift (409) from
/// invalid configuration (400), without comparing error strings or revealing source hashes.
pub struct SourceAdmission {
    expected: SourceFingerprints,
    config: bool,
    catalog: bool,
    drifted: bool,
}
impl SourceAdmission {
    pub fn new(expected: SourceFingerprints, config: bool, catalog: bool) -> Self {
        Self {
            expected,
            config,
            catalog,
            drifted: false,
        }
    }
    pub fn drifted(&self) -> bool {
        self.drifted
    }
    pub(crate) fn check_config(&mut self, text: &str) -> Result<(), String> {
        self.check(!self.config || self.expected.config == source_digest(text))
    }
    pub(crate) fn check_catalog(&mut self, text: &str) -> Result<(), String> {
        self.check(!self.catalog || self.expected.catalog == source_digest(text))
    }
    fn check(&mut self, matches: bool) -> Result<(), String> {
        if matches {
            return Ok(());
        }
        self.drifted = true;
        Err("operator source changed since the installed generation; reload and refresh before indexed edits".into())
    }
}

/// A raw patch held in a custody tree ([`SecureJson`]): its text (keys included) is wiped when
/// the patch is dropped, and an edited, replaced or removed member is wiped at once.
///
/// Wire form: `{"set":{"/path":value},"remove":["/other/path"]}`.
/// Omitted fields are untouched; setting null never means removal. Paths use
/// RFC 6901 escaping and must name a member below the document root.
/// The kernel owns this type; it must never appear in a public config response.
///
/// Serde: written as raw JSON through serde_json's raw-value token (the Store writer), and read
/// only as a borrowed raw token (serde_json's `from_slice`, which both the Store and the admin
/// request use); a reader that cannot hand one is refused, never read through a copying tree.
#[derive(Clone)]
pub struct DocumentPatch(SecureJson);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchError {
    Shape,
    Path,
    Overlap,
    Traversal,
    Encoding,
    Limit,
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "invalid document patch shape",
            Self::Path => "invalid document patch pointer",
            Self::Overlap => "overlapping document patch paths",
            Self::Traversal => "document patch target or sequence index is invalid",
            Self::Encoding => "document patch encoding failed",
            Self::Limit => {
                "document patch exceeds bounded history, operation, depth, or byte limit"
            }
        })
    }
}

impl std::error::Error for PatchError {}

impl fmt::Debug for DocumentPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DocumentPatch([REDACTED])")
    }
}

/// serde_json's raw-value token (its `raw_value` protocol, on in every build: the contract crate
/// turns the feature on). A serializer that knows it writes the string verbatim; a deserializer
/// that knows it hands the original span of the document, borrowed.
const RAW_TOKEN: &str = "$serde_json::private::RawValue";

/// The refusal of a reader that cannot hand a borrowed raw token.
const NOT_RAW: &str =
    "a document patch is read only as borrowed raw JSON bytes; this reader cannot hand them";

impl serde::Serialize for DocumentPatch {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error as _, SerializeStruct as _};
        // The tree's bytes go straight from custody into the writer: no string writer stages them.
        let bytes = self
            .0
            .to_secure_vec()
            .map_err(|_| S::Error::custom("document patch encoding failed"))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| S::Error::custom("document patch encoding failed"))?;
        let mut raw = serializer.serialize_struct(RAW_TOKEN, 1)?;
        raw.serialize_field(RAW_TOKEN, text)?;
        raw.end()
    }
}

impl<'de> serde::Deserialize<'de> for DocumentPatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = raw_json(deserializer)?;
        let tree = SecureJson::parse(raw.as_bytes())
            .map_err(|_| <D::Error as de::Error>::custom(PatchError::Shape))?;
        Self::from_stored(tree).map_err(de::Error::custom)
    }
}

/// The patch's original JSON span, borrowed from the reader's input.
fn raw_json<'de, D: Deserializer<'de>>(deserializer: D) -> Result<&'de str, D::Error> {
    deserializer.deserialize_newtype_struct(RAW_TOKEN, RawJson)
}

struct RawJson;
impl<'de> Visitor<'de> for RawJson {
    type Value = &'de str;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(NOT_RAW)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<&'de str, A::Error> {
        if map.next_key::<RawKey>()?.is_none() {
            return Err(de::Error::custom(NOT_RAW));
        }
        let RawText(text) = map.next_value::<RawText<'de>>()?;
        Ok(text)
    }
}

/// The raw-value protocol's one key.
struct RawKey;
impl<'de> serde::Deserialize<'de> for RawKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = RawKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(NOT_RAW)
            }
            fn visit_str<E: de::Error>(self, key: &str) -> Result<RawKey, E> {
                if key == RAW_TOKEN {
                    Ok(RawKey)
                } else {
                    Err(E::custom(NOT_RAW))
                }
            }
        }
        deserializer.deserialize_identifier(KeyVisitor)
    }
}

/// The raw span itself: borrowed, or refused (an owned span is a copy this patch does not own).
struct RawText<'de>(&'de str);
impl<'de> serde::Deserialize<'de> for RawText<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;
        impl<'de> Visitor<'de> for TextVisitor {
            type Value = RawText<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(NOT_RAW)
            }
            fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<RawText<'de>, E> {
                Ok(RawText(text))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<RawText<'de>, E> {
                Err(E::custom(NOT_RAW))
            }
        }
        deserializer.deserialize_str(TextVisitor)
    }
}

/// An arena that cannot grow: the patch is over its bound.
fn overflow(_: Overflow) -> PatchError {
    PatchError::Limit
}

/// One custody tree read back from JSON written into custody.
fn reread(bytes: &SecureVec) -> Result<SecureJson, PatchError> {
    SecureJson::parse(bytes).map_err(|_| PatchError::Encoding)
}

/// `{"$stages":[...]}` of `stages`, unvalidated.
fn staged_tree(stages: &[SecureJson]) -> Result<SecureJson, PatchError> {
    let mut out = SecureVec::new();
    out.extend(b"{\"$stages\":[").map_err(overflow)?;
    for (index, stage) in stages.iter().enumerate() {
        if index > 0 {
            out.push(b',').map_err(overflow)?;
        }
        stage.write_into(&mut out).map_err(overflow)?;
    }
    out.extend(b"]}").map_err(overflow)?;
    reread(&out)
}

/// A JSON array of `items` (copies of other trees' nodes).
fn array_of<'a>(items: impl Iterator<Item = View<'a>>) -> Result<SecureJson, PatchError> {
    let mut out = SecureVec::new();
    out.push(b'[').map_err(overflow)?;
    for (index, item) in items.enumerate() {
        if index > 0 {
            out.push(b',').map_err(overflow)?;
        }
        item.write_into(&mut out).map_err(overflow)?;
    }
    out.push(b']').map_err(overflow)?;
    reread(&out)
}

impl DocumentPatch {
    /// Field paths present in a typed overlay's serialized shape. The temporary values may
    /// contain secrets, so only keys escape their wiping guard. Serde's skip-none policy is the
    /// authority for which optional patch fields actually override their base values.
    pub fn object_field_paths<T: serde::Serialize>(
        root: &str,
        value: &T,
    ) -> Result<Vec<String>, PatchError> {
        let value = SecureYaml::new(
            busbar_contract::yaml::to_value(value).map_err(|_| PatchError::Encoding)?,
        );
        let map = value.as_mapping().ok_or(PatchError::Shape)?;
        map.keys()
            .map(|key| {
                let key = key.as_str().ok_or(PatchError::Shape)?;
                Ok(format!(
                    "{root}/{}",
                    key.replace('~', "~0").replace('/', "~1")
                ))
            })
            .collect()
    }

    /// The empty patch (`{}`): it edits nothing.
    #[must_use]
    pub fn empty() -> Self {
        Self(SecureJson::object())
    }

    /// A request-shaped patch read from JSON bytes into custody, then validated (a refused
    /// patch is wiped with its tree).
    pub fn parse(bytes: &[u8]) -> Result<Self, PatchError> {
        let tree = SecureJson::parse(bytes).map_err(|_| PatchError::Shape)?;
        Self::from_secure(tree)
    }

    /// A request-shaped patch from a tree already in custody. Takes ownership before
    /// validation, so a rejected tree is also wiped.
    pub fn from_secure(tree: SecureJson) -> Result<Self, PatchError> {
        let patch = Self(tree);
        patch.validate()?;
        Ok(patch)
    }

    /// A request-shaped patch core built (non-secret facts only: paths and core values).
    pub fn from_json(value: &busbar_contract::json::Value) -> Result<Self, PatchError> {
        Self::from_secure(SecureJson::from_value(value).map_err(overflow)?)
    }

    /// Public requests never accept the internal ordered Store representation.
    pub fn deserialize_request<'de, D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = raw_json(de)?;
        Self::parse(raw.as_bytes()).map_err(de::Error::custom)
    }

    pub fn deserialize_optional_request<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Self>, D::Error> {
        struct Optional;
        impl<'de> Visitor<'de> for Optional {
            type Value = Option<DocumentPatch>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a document patch or null")
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
                DocumentPatch::deserialize_request(de).map(Some)
            }
        }
        de.deserialize_option(Optional)
    }

    fn from_stored(tree: SecureJson) -> Result<Self, PatchError> {
        let patch = Self(tree);
        let root = patch.0.view();
        if let Some(stages) = root.get("$stages") {
            if root.len() != 1 || !stages.is_array() {
                return Err(PatchError::Shape);
            }
            patch.check_limits()?;
            for stage in stages.items() {
                validate_stage(stage)?;
                if stage_paths(stage).next().is_none() {
                    return Err(PatchError::Shape);
                }
            }
        } else {
            patch.validate()?;
        }
        Ok(patch)
    }

    fn is_staged(&self) -> bool {
        self.0.view().get("$stages").is_some()
    }

    fn stages(&self) -> impl Iterator<Item = View<'_>> {
        let root = self.0.view();
        let staged = root.get("$stages").filter(|stages| stages.is_array());
        std::iter::once(root)
            .filter(move |_| staged.is_none())
            .chain(staged.into_iter().flat_map(|stages| stages.items()))
    }

    /// Each stage as a tree of its own, in order.
    fn stage_trees(&self) -> Result<Vec<SecureJson>, PatchError> {
        self.stages()
            .map(|stage| stage.subtree().map_err(overflow))
            .collect()
    }

    fn check_limits(&self) -> Result<(), PatchError> {
        if self.paths().count() > 4096 || self.stages().count() > 4096 {
            return Err(PatchError::Limit);
        }
        let bytes = self.0.to_secure_vec().map_err(overflow)?;
        if bytes.len() > 1024 * 1024 {
            return Err(PatchError::Limit);
        }
        Ok(())
    }

    /// Compact only with the actual preprocessed operator source. Array cycles are removed
    /// only when the guarded emitted subtree is byte-identical, including scalar/key spellings.
    pub fn compacted_against_yaml(&self, yaml: &str) -> Result<Self, String> {
        source::compact(self, yaml)
    }

    /// Returns secret-bearing Store bytes under zeroizing ownership.
    #[cfg(test)]
    pub(crate) fn to_json_bytes(&self) -> Result<SecureVec, PatchError> {
        self.0.to_secure_vec().map_err(|_| PatchError::Encoding)
    }

    /// Encoded paths only. Callers must not log paths: keys may be sensitive.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.stages().flat_map(stage_paths)
    }

    /// Every decoded segment of the paths this patch sets or removes: the keys the caller itself
    /// submitted. Only such a name may be quoted back in a refusal of the patched document (PM
    /// ruling D-REDACT, 2026-11-17); no value is ever quoted. Kept in custody, never logged.
    pub fn submitted_keys(&self) -> Vec<SecureString> {
        self.paths()
            .filter_map(|path| pointer(path).ok())
            .flatten()
            .collect()
    }

    /// True for an identical, ancestor, or descendant pointer.
    pub fn overlaps_path(&self, path: &str) -> Result<bool, PatchError> {
        let target = pointer(path)?;
        for existing in self.paths() {
            let existing = pointer(existing)?;
            if overlaps(&existing, &target) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Reset exactly the named operations. Unknown pointers are no-ops;
    /// descendants are retained unless explicitly named as well.
    pub fn without_paths(&self, paths: &[String]) -> Result<Self, PatchError> {
        for path in paths {
            pointer(path)?;
        }
        let mut result = self.clone();
        for path in paths {
            result.remove_operation(path)?;
        }
        Ok(result)
    }

    fn remove_operation(&mut self, path: &str) -> Result<(), PatchError> {
        if self.is_staged() {
            let mut stages = self.stage_trees()?;
            for stage in &mut stages {
                remove_from_stage(stage, path)?;
            }
            self.0 = staged_tree(&stages)?;
            return Ok(());
        }
        remove_from_stage(&mut self.0, path)
    }

    /// Ordered composition: this patch's stages, then `next`'s, as one staged patch that replays
    /// them in that order (each stage addresses the document the stages before it produced).
    pub fn then(&mut self, next: &DocumentPatch) -> Result<(), PatchError> {
        let stages = self
            .stages()
            .chain(next.stages())
            .map(|stage| stage.subtree().map_err(overflow))
            .collect::<Result<Vec<_>, _>>()?;
        let composed = Self::from_stored(staged_tree(&stages)?)?;
        *self = composed;
        Ok(())
    }

    /// Preserve legacy object-only exact-path merging. Index-bearing requests use ordered
    /// stages so each request addresses the current authored document, including after restart.
    pub fn updated(&self, next: &Self) -> Result<Self, PatchError> {
        if self.is_staged() || next.is_staged() || next.paths().any(indexed_path) {
            let mut stages = self
                .stages()
                .filter(|stage| stage_paths(*stage).next().is_some())
                .map(|stage| stage.subtree().map_err(overflow))
                .collect::<Result<Vec<_>, _>>()?;
            for stage in next
                .stages()
                .filter(|stage| stage_paths(*stage).next().is_some())
            {
                let stage_patch = Self(stage.subtree().map_err(overflow)?);
                // Exact independent edits can dominate the preceding edit, but never compact
                // across an append/removal that changes current-view indices.
                let merged = match stages.last() {
                    Some(prior) if !shifts_indices(prior.view()) && !shifts_indices(stage) => {
                        Self(prior.clone()).updated_flat(&stage_patch).ok()
                    }
                    _ => None,
                };
                match merged {
                    Some(merged) => {
                        // The dominated stage's tree wipes as it drops.
                        drop(stages.pop());
                        stages.push(merged.0);
                    }
                    None => stages.push(stage_patch.0),
                }
            }
            let mut result = Self(staged_tree(&stages)?);
            result.compact_dominated()?;
            result.check_limits()?;
            return Ok(result);
        }
        self.updated_flat(next)
    }

    fn compact_dominated(&mut self) -> Result<(), PatchError> {
        if !self.is_staged() {
            return Ok(());
        }
        let mut stages = self.stage_trees()?;
        for index in 0..stages.len() {
            let paths = stage_paths(stages[index].view())
                .filter(|path| !indexed_path(path))
                .map(SecureString::from)
                .collect::<Vec<_>>();
            for path in &paths {
                let prefix = pointer(path)?;
                for prior in &mut stages[..index] {
                    remove_below(prior, &prefix)?;
                }
            }
        }
        // An emptied stage's tree wipes as it drops.
        stages.retain(|stage| stage_paths(stage.view()).next().is_some());
        self.0 = staged_tree(&stages)?;
        Ok(())
    }

    fn updated_flat(&self, next: &Self) -> Result<Self, PatchError> {
        for path in next.paths() {
            let decoded = pointer(path)?;
            for prior in self.paths() {
                let prior = pointer(prior)?;
                if *prior != *decoded && overlaps(&prior, &decoded) {
                    return Err(PatchError::Overlap);
                }
            }
        }
        let mut merged = self.0.clone();
        for path in next.paths() {
            remove_from_stage(&mut merged, path)?;
        }
        let incoming = next.0.view();
        if let Some(set) = incoming.get("set").filter(|set| set.is_object()) {
            let mut root = merged.root_mut();
            let mut target = root
                .entry("set")
                .map_err(overflow)?
                .ok_or(PatchError::Shape)?;
            target.make_object();
            for (path, value) in set.members() {
                target.insert(path.expose(), value).map_err(overflow)?;
            }
        }
        if let Some(remove) = incoming.get("remove").filter(|remove| remove.is_array()) {
            let combined = {
                let existing = merged.view().get("remove");
                array_of(
                    existing
                        .into_iter()
                        .flat_map(|list| list.items())
                        .chain(remove.items()),
                )?
            };
            let mut root = merged.root_mut();
            if let Some(mut slot) = root.entry("remove").map_err(overflow)? {
                slot.set(combined.view()).map_err(overflow)?;
            }
        }
        let merged = Self(merged);
        merged.check_limits()?;
        Ok(merged)
    }

    fn validate(&self) -> Result<(), PatchError> {
        self.check_limits()?;
        validate_stage(self.0.view())
    }

    /// Parse a patched source through the shared incremental boot reader. Both the transient
    /// source tree and serialized bytes are guarded and wiped on success and error paths.
    /// A borrowed YAML Value reader is not equivalent: it refuses scalar-to-string coercions
    /// that the file reader accepts, and has different null/default handling.
    #[cfg(test)]
    pub(crate) fn parse_deploy_yaml(&self, yaml: &str) -> Result<super::DeployCfg, String> {
        self.parse_deploy_yaml_checked(yaml, |_| Ok(()), &super::Grammar::empty())
    }

    /// Catalog edits share the exact reader used for the operator's providers.yaml.
    #[cfg(test)]
    pub(crate) fn parse_catalog_yaml(
        &self,
        yaml: &str,
        grammar: &super::Grammar,
    ) -> Result<std::collections::HashMap<String, super::ProviderDef>, String> {
        let mut document = source::SourceDocument::parse(yaml)?;
        document.apply(self)?;
        let bytes = document.to_yaml_bytes()?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| "patched provider catalog encoding failed".to_owned())?;
        super::providers::catalog_from_str(text, grammar)
            .map_err(|_| "patched provider catalog failed boot parsing".to_owned())
    }

    /// `Self::parse_catalog_yaml`, with what the patched catalog used of `grammar` (§3.8).
    pub fn parse_catalog_yaml_used(
        &self,
        yaml: &str,
        grammar: &super::Grammar,
    ) -> Result<
        (
            std::collections::HashMap<String, super::ProviderDef>,
            super::grammar::Used,
        ),
        String,
    > {
        let mut document = source::SourceDocument::parse(yaml)?;
        document.apply(self)?;
        let bytes = document.to_yaml_bytes()?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| "patched provider catalog encoding failed".to_owned())?;
        super::providers::catalog_from_str_used(text, grammar)
            .map_err(|_| "patched provider catalog failed boot parsing".to_owned())
    }

    /// Deployment values have established precedence over catalog defaults. Refuse a catalog
    /// edit that overlaps one rather than claim the shadowed value was installed. No raw copied
    /// deployment leaves the wiping guard, including credential references.
    pub fn shadowed_catalog_path(
        &self,
        deployments: &std::collections::HashMap<String, super::ProviderDeploy>,
    ) -> Result<Option<String>, PatchError> {
        for path in self.paths() {
            let parts = pointer(path)?;
            let Some(deploy) = deployments.get(parts[0].as_str()) else {
                continue;
            };
            let typed = SecureYaml::new(
                busbar_contract::yaml::to_value(deploy.authoring(&crate::seal::acquire()))
                    .map_err(|_| PatchError::Encoding)?,
            );
            let typed = typed.as_mapping().ok_or(PatchError::Encoding)?;
            let overrides = typed
                .iter()
                .filter_map(|(key, value)| {
                    let key = key.as_str()?;
                    (key != "api_key" && !value.is_null()).then_some(key)
                })
                .chain(deploy.options.keys().map(String::as_str));
            for key in overrides {
                if parts.len() == 1 || parts[1].as_str() == key {
                    return Ok(Some(path.to_owned()));
                }
            }
        }
        Ok(None)
    }

    /// Check the effective top-level keys before constructing typed config.
    /// Key references borrow the guarded tree and must not be retained.
    #[cfg(test)]
    fn parse_deploy_yaml_checked(
        &self,
        yaml: &str,
        check_keys: impl FnOnce(&[&str]) -> Result<(), String>,
        grammar: &super::Grammar,
    ) -> Result<super::DeployCfg, String> {
        let text = self.patched_text(yaml, check_keys)?;
        super::deploy_from_yaml_str(&text, grammar)
            .map_err(|_| "patched configuration failed boot parsing".to_owned())
    }

    /// The deployment document with this patch applied, as guarded text, after `check_keys` judged
    /// its effective top-level keys: what a read computes its grammar from before the typed parse.
    pub fn patched_text(
        &self,
        yaml: &str,
        check_keys: impl FnOnce(&[&str]) -> Result<(), String>,
    ) -> Result<SecureString, String> {
        let mut document = source::SourceDocument::parse(yaml)?;
        document.apply(self)?;
        if let Some(refusal) = super::prepass::reserved_key_refusal(&document.value) {
            return Err(refusal);
        }
        let mapping = document
            .value
            .as_mapping()
            .ok_or_else(|| "configuration document must be an object".to_owned())?;
        let keys = mapping
            .keys()
            .map(|key| {
                key.as_str()
                    .ok_or_else(|| "configuration keys must be strings".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        check_keys(&keys)?;
        let bytes = document.to_yaml_bytes()?;
        std::str::from_utf8(&bytes)
            .map(SecureString::from)
            .map_err(|_| "patched configuration encoding failed".to_owned())
    }

    /// Validate and prepare every edit before mutation. Sequence indices address the input
    /// snapshot: sets replace existing elements, terminal `-` appends, and removals run in
    /// descending index order after sets. Missing object parents are created; missing array
    /// indices, leading zeroes, signed indices, and traversal through `-` are refused.
    pub fn apply_to(&self, document: &mut Yaml) -> Result<(), PatchError> {
        if self.is_staged() {
            let mut guarded = SecureYaml::new(document.clone());
            for stage in self.stages() {
                prepare(stage, &guarded)?.apply(&mut guarded);
            }
            SecureYaml::wipe_yaml(document);
            *document = guarded.take();
        } else {
            prepare(self.0.view(), document)?.apply(document);
        }
        Ok(())
    }
}

/// Remove the operation on `path` from one flat stage: its `set` member (wiped by the tree) and
/// its first `remove` entry (the list rebuilt in custody, the old one wiped).
fn remove_from_stage(stage: &mut SecureJson, path: &str) -> Result<(), PatchError> {
    let mut root = stage.root_mut();
    if let Some(mut set) = root.get_mut("set") {
        set.remove(path);
    }
    let rebuilt = match root.view().get("remove") {
        Some(list) => {
            match list
                .items()
                .position(|item| item.as_text().is_some_and(|text| text.eq_str(path)))
            {
                Some(at) => Some(array_of(
                    list.items()
                        .enumerate()
                        .filter(|(index, _)| *index != at)
                        .map(|(_, item)| item),
                )?),
                None => None,
            }
        }
        None => None,
    };
    if let Some(rebuilt) = rebuilt {
        if let Some(mut slot) = root.get_mut("remove") {
            slot.set(rebuilt.view()).map_err(overflow)?;
        }
    }
    Ok(())
}

/// Remove every operation of one flat stage at or below `prefix`.
fn remove_below(stage: &mut SecureJson, prefix: &[SecureString]) -> Result<(), PatchError> {
    let paths = stage_paths(stage.view())
        .filter(|path| pointer(path).is_ok_and(|parts| parts.starts_with(prefix)))
        .map(SecureString::from)
        .collect::<Vec<_>>();
    for path in &paths {
        remove_from_stage(stage, path)?;
    }
    Ok(())
}

fn stage_paths<'t>(stage: View<'t>) -> impl Iterator<Item = &'t str> + 't {
    stage
        .get("set")
        .into_iter()
        .flat_map(|set| set.members().map(|(key, _)| key.expose()))
        .chain(stage.get("remove").into_iter().flat_map(|remove| {
            remove
                .items()
                .filter_map(|item| item.as_text().map(SecretText::expose))
        }))
}

fn indexed_path(path: &str) -> bool {
    path.split('/')
        .skip(1)
        .any(|part| part == "-" || sequence_index(part).is_ok())
}

fn shifts_indices(stage: View<'_>) -> bool {
    stage
        .get("set")
        .is_some_and(|set| set.members().any(|(path, _)| path.expose().ends_with("/-")))
        || stage.get("remove").is_some_and(|paths| {
            paths.items().filter_map(|path| path.as_text()).any(|path| {
                path.expose()
                    .rsplit('/')
                    .next()
                    .is_some_and(|last| sequence_index(last).is_ok())
            })
        })
}

fn validate_stage(value: View<'_>) -> Result<(), PatchError> {
    if !value.is_object()
        || value
            .members()
            .any(|(key, _)| !key.eq_str("set") && !key.eq_str("remove"))
        || value.get("set").is_some_and(|v| !v.is_object())
        || value
            .get("remove")
            .is_some_and(|v| !v.is_array() || v.items().any(|v| !v.is_string()))
    {
        return Err(PatchError::Shape);
    }
    let mut seen = Vec::new();
    for path in stage_paths(value) {
        let decoded = pointer(path)?;
        if seen
            .iter()
            .any(|prior: &Vec<SecureString>| overlaps(prior, &decoded))
        {
            return Err(PatchError::Overlap);
        }
        seen.push(decoded);
    }
    Ok(())
}

fn pointer(path: &str) -> Result<Vec<SecureString>, PatchError> {
    let tail = path.strip_prefix('/').ok_or(PatchError::Path)?;
    let mut parts = Vec::new();
    for part in tail.split('/') {
        if parts.len() == 128 {
            return Err(PatchError::Limit);
        }
        // Decoding never lengthens a part: one exact allocation, never grown (LINT-RULES LR-117).
        let mut decoded = SecureString::with_capacity(part.len());
        let mut chars = part.chars();
        while let Some(ch) = chars.next() {
            let ch = match ch {
                '~' => match chars.next() {
                    Some('0') => '~',
                    Some('1') => '/',
                    _ => return Err(PatchError::Path),
                },
                ch => ch,
            };
            decoded.push(ch);
        }
        parts.push(decoded);
    }
    Ok(parts)
}

fn overlaps(a: &[SecureString], b: &[SecureString]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// One stage's edits, prepared against `document` before anything is mutated.
fn prepare(stage: View<'_>, document: &Yaml) -> Result<Prepared, PatchError> {
    let mut prepared = Prepared {
        set: Vec::new(),
        remove: Vec::new(),
    };
    if let Some(set) = stage.get("set") {
        for (path, value) in set.members() {
            let mut path = pointer(path.expose())?;
            check_target(document, &mut path, true)?;
            prepared
                .set
                .push((path, SecureYaml::new(json_to_yaml(value)?)));
        }
    }
    if let Some(remove) = stage.get("remove") {
        for path in remove.items() {
            let mut path = pointer(path.as_text().ok_or(PatchError::Shape)?.expose())?;
            check_target(document, &mut path, false)?;
            prepared.remove.push(path);
        }
    }
    // At the first different segment, numeric order preserves original sequence indices.
    // Object key removal order is immaterial. Ancestor overlaps were already rejected.
    prepared.remove.sort_by(|a, b| {
        for (a, b) in a.iter().zip(b.iter()) {
            let order = match (sequence_index(a), sequence_index(b)) {
                (Ok(a), Ok(b)) => b.cmp(&a),
                (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                (Err(_), Err(_)) => b.as_str().cmp(a.as_str()),
            };
            if !order.is_eq() {
                return order;
            }
        }
        b.len().cmp(&a.len())
    });
    Ok(prepared)
}

struct Prepared {
    set: Vec<(Vec<SecureString>, SecureYaml)>,
    remove: Vec<Vec<SecureString>>,
}
impl Prepared {
    fn apply(mut self, document: &mut Yaml) {
        for (path, value) in &mut self.set {
            set_at(document, path, value);
        }
        for path in &self.remove {
            remove_at(document, path);
        }
    }
}

fn sequence_index(key: &str) -> Result<usize, PatchError> {
    if key.is_empty()
        || (key.len() > 1 && key.starts_with('0'))
        || !key.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(PatchError::Traversal);
    }
    key.parse().map_err(|_| PatchError::Traversal)
}

fn check_target(
    mut document: &Yaml,
    path: &mut [SecureString],
    set: bool,
) -> Result<(), PatchError> {
    let last = path.len() - 1;
    for (depth, key) in path.iter_mut().enumerate() {
        if let Some(map) = document.as_mapping() {
            match map.get_key(key.as_str()) {
                Some(value) => document = value,
                None => return Ok(()),
            }
        } else if let Some(seq) = document.as_sequence() {
            if set && depth == last && key.as_str() == "-" {
                key.zeroize();
                *key = SecureString::from(seq.len().to_string());
                return Ok(());
            }
            document = seq.get(sequence_index(key)?).ok_or(PatchError::Traversal)?;
        } else {
            return Err(PatchError::Traversal);
        }
    }
    Ok(())
}

fn set_at(document: &mut Yaml, path: &[SecureString], value: &mut Yaml) {
    if let Some(seq) = document.as_sequence_mut() {
        let index = sequence_index(&path[0]).expect("index checked");
        if path.len() == 1 {
            if index == seq.len() {
                seq.push(std::mem::replace(value, Yaml::Null));
            } else {
                SecureYaml::wipe_yaml(&mut seq[index]);
                seq[index] = std::mem::replace(value, Yaml::Null);
            }
        } else {
            set_at(&mut seq[index], &path[1..], value);
        }
        return;
    }
    let map = document.as_mapping_mut().expect("traversal checked");
    if path.len() == 1 {
        if let Some(old) = map.get_key_mut(path[0].as_str()) {
            SecureYaml::wipe_yaml(old);
            *old = std::mem::replace(value, Yaml::Null);
        } else {
            map.insert_key(
                Yaml::Text(path[0].as_str().to_owned()),
                std::mem::replace(value, Yaml::Null),
            );
        }
    } else {
        if !map.contains_key(path[0].as_str()) {
            map.insert_key(
                Yaml::Text(path[0].as_str().to_owned()),
                Yaml::Map(Vec::new()),
            );
        }
        set_at(
            map.get_key_mut(path[0].as_str()).expect("parent inserted"),
            &path[1..],
            value,
        );
    }
}

fn remove_at(document: &mut Yaml, path: &[SecureString]) {
    if let Some(seq) = document.as_sequence_mut() {
        let index = sequence_index(&path[0]).expect("index checked");
        if path.len() == 1 {
            SecureYaml::wipe_yaml(&mut seq.remove(index));
        } else {
            remove_at(&mut seq[index], &path[1..]);
        }
        return;
    }
    let Some(map) = document.as_mapping_mut() else {
        return;
    };
    if path.len() == 1 {
        for (mut key, mut value) in std::mem::take(map) {
            if key.as_str() == Some(path[0].as_str()) {
                SecureYaml::wipe_yaml(&mut key);
                SecureYaml::wipe_yaml(&mut value);
            } else {
                map.push((key, value));
            }
        }
    } else if let Some(child) = map.get_key_mut(path[0].as_str()) {
        remove_at(child, &path[1..]);
    }
}

/// The YAML scalar of a number lexeme, by the rules the serde_json `arbitrary_precision` reader
/// applied before the custody tree: `u64` when the lexeme parses as one, else `i64`, else a finite
/// `f64`, else the lexeme as text. The incremental bridge retains the exact numeric text
/// separately (`collect_numbers`); its intermediate tree needs only a scalar, and it must not
/// reject or round a wider integer on the wire.
fn number_to_yaml(lexeme: &str) -> Yaml {
    if let Ok(value) = lexeme.parse::<u64>() {
        Yaml::from(value)
    } else if let Ok(value) = lexeme.parse::<i64>() {
        Yaml::from(value)
    } else if let Some(value) = lexeme.parse::<f64>().ok().filter(|value| value.is_finite()) {
        Yaml::Float(value)
    } else {
        Yaml::Text(lexeme.to_owned())
    }
}

// Convert the data shape directly (this is not the contract's `json::to_yaml`, whose plugin
// migration rules refuse what an edit keeps); each partially built container stays under wiping
// custody.
fn json_to_yaml(value: View<'_>) -> Result<Yaml, PatchError> {
    Ok(match value.kind() {
        JsonKind::Null => Yaml::Null,
        JsonKind::Bool => Yaml::Bool(value.as_bool().unwrap_or_default()),
        JsonKind::Number => number_to_yaml(
            value
                .number_text()
                .map(SecretText::expose)
                .unwrap_or_default(),
        ),
        // Each text is copied once, into wiping custody, and handed to the tree being built (itself guarded).
        JsonKind::String => Yaml::Text(
            SecureString::from(value.as_text().map(SecretText::expose).unwrap_or_default())
                .into_string(),
        ),
        JsonKind::Array => {
            let mut result = SecureYaml::new(Yaml::Array(Vec::with_capacity(value.len())));
            for item in value.items() {
                let item = json_to_yaml(item)?;
                result.as_sequence_mut().expect("sequence").push(item);
            }
            result.take()
        }
        JsonKind::Object => {
            let mut result = SecureYaml::new(Yaml::Map(Vec::new()));
            for (key, value) in value.members() {
                let value = json_to_yaml(value)?;
                result.as_mapping_mut().expect("mapping").insert_key(
                    Yaml::Text(SecureString::from(key.expose()).into_string()),
                    value,
                );
            }
            result.take()
        }
    })
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod tests {
    #[test]
    fn explicit_numeric_edits_preserve_wide_integer_precision_for_the_boot_reader() {
        for text in ["18446744073709551617", "-0", "1e3"] {
            let number: Value = serde_json::from_str(text).unwrap();
            let expected = number.to_string();
            let edited = patch(json!({"set": {"/admin_listen": number}}))
                .parse_deploy_yaml("providers: {}\n")
                .unwrap();
            assert_eq!(edited.admin_listen, expected);
        }
        let base = "providers: {}\ngroups:\n  '18446744073709551617': {}\n  child:\n    parent: 18446744073709551617\n";
        let original =
            super::super::deploy_from_yaml_str(base, &super::super::Grammar::empty()).unwrap();
        let edited = patch(json!({"set": {"/config_version": 1}}))
            .parse_deploy_yaml(base)
            .unwrap();
        assert_eq!(
            edited.groups["child"].parent,
            original.groups["child"].parent
        );
    }

    #[test]
    fn source_bridge_preserves_scalar_types_empty_nodes_sequences_and_tags() {
        let base = "flag: TRUE\nnumber: 0x10\nempty:\nseq:\n  - TRUE\n  - 0x20\n  -\nquoted: \"TRUE\"\ntagged: !Variant TRUE\n!Key 'name: part': value\n";
        let mut document = source::SourceDocument::parse(base).unwrap();
        document
            .apply(&patch(json!({"set": {"/added": 8}})))
            .unwrap();
        let bytes = document.to_yaml_bytes().unwrap();
        let mut expected: Yaml = busbar_contract::yaml::from_str(base).unwrap();
        expected
            .as_mapping_mut()
            .unwrap()
            .insert_key(Yaml::Text("added".into()), Yaml::from(8u64));
        let actual: Yaml = busbar_contract::yaml::from_slice(&bytes).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn unrelated_edits_preserve_implicit_scalar_string_spellings_and_aliases() {
        let base = "providers: {}\npublic_url: TRUE\nadmin_listen: 0x10\ngroups:\n  TRUE: {}\n  0x20: {}\n";
        let original =
            super::super::deploy_from_yaml_str(base, &super::super::Grammar::empty()).unwrap();
        let edited = patch(json!({"set": {"/config_version": 1}}))
            .parse_deploy_yaml(base)
            .unwrap();
        assert_eq!(original.public_url.as_deref(), Some("TRUE"));
        assert_eq!(original.admin_listen, "0x10");
        assert_eq!(edited.public_url, original.public_url);
        assert_eq!(edited.admin_listen, original.admin_listen);
        assert_eq!(
            edited.groups.keys().collect::<Vec<_>>(),
            original.groups.keys().collect::<Vec<_>>()
        );
        assert!(edited.groups.contains_key("TRUE"));
        assert!(edited.groups.contains_key("0x20"));
        assert_eq!(edited.config_version, Some(1));
        let changed = patch(json!({"set": {"/admin_listen": 32}}))
            .parse_deploy_yaml(base)
            .unwrap();
        assert_eq!(
            changed.admin_listen, "32",
            "an explicit edit replaces the old scalar spelling"
        );
    }

    #[test]
    fn catalog_edits_preserve_implicit_alias_and_omitted_scalar_spellings() {
        let base = "TRUE:\n  protocol: TRUE\n  base_url: 0x10\n  path: 0x20\n";
        let original =
            super::super::providers::catalog_from_str(base, &super::super::Grammar::empty())
                .unwrap();
        let edited = patch(json!({"set": {"/TRUE/scope": "updated"}}))
            .parse_catalog_yaml(base, &super::super::Grammar::empty())
            .unwrap();
        assert_eq!(edited["TRUE"].protocol, original["TRUE"].protocol);
        assert_eq!(edited["TRUE"].base_url, "0x10");
        assert_eq!(edited["TRUE"].path.as_deref(), Some("0x20"));
        assert_eq!(edited["TRUE"].scope.as_deref(), Some("updated"));
    }

    #[test]
    fn catalog_edits_use_boot_grammar_and_preserve_omitted_fields() {
        let patch = from_value(serde_json::json!({
            "set": {"/example/base_url": "opaque:edited"}
        }))
        .unwrap();
        let catalog = patch
            .parse_catalog_yaml(
                "example:\n  protocol: test-wire\n  base_url: opaque:base\n  path: /kept\n",
                &super::super::Grammar::empty(),
            )
            .unwrap();
        assert_eq!(catalog["example"].base_url, "opaque:edited");
        assert_eq!(catalog["example"].path.as_deref(), Some("/kept"));
        assert!(from_value(serde_json::json!({
            "remove": ["/example/protocol"]
        }))
        .unwrap()
        .parse_catalog_yaml(
            "example:\n  protocol: test-wire\n  base_url: opaque:base\n",
            &super::super::Grammar::empty()
        )
        .is_err());
    }

    #[test]
    fn catalog_edits_refuse_shadowed_deployment_fields_without_exposing_credentials() {
        let deploy = super::super::deploy_from_yaml_str(
            "providers:\n  example:\n    api_key: {module: fixture-source, settings: {slot: PRIVATE_KEY}}\n    base_url: opaque:deployment\n",
            &super::super::Grammar::empty(),
        ).unwrap();
        let patch =
            |path: &str| from_value(serde_json::json!({"set": {path: "opaque:catalog"}})).unwrap();
        assert_eq!(
            patch("/example/base_url")
                .shadowed_catalog_path(&deploy.providers)
                .unwrap()
                .as_deref(),
            Some("/example/base_url")
        );
        assert_eq!(
            patch("/example/path")
                .shadowed_catalog_path(&deploy.providers)
                .unwrap(),
            None
        );
        assert_eq!(
            patch("/unused/base_url")
                .shadowed_catalog_path(&deploy.providers)
                .unwrap(),
            None
        );
    }
    use super::*;
    use serde_json::{json, Value};

    /// A request-shaped patch from a test tree, through its JSON bytes (the public parse door).
    fn from_value(value: Value) -> Result<DocumentPatch, PatchError> {
        DocumentPatch::parse(&serde_json::to_vec(&value).unwrap())
    }
    /// A stored patch from a test tree, through the Store codec (serde_json, borrowed raw).
    fn stored(value: Value) -> Result<DocumentPatch, serde_json::Error> {
        serde_json::from_slice(&serde_json::to_vec(&value).unwrap())
    }
    fn patch(value: Value) -> DocumentPatch {
        from_value(value).unwrap()
    }
    fn yaml(text: &str) -> Yaml {
        busbar_contract::yaml::from_str(text).unwrap()
    }

    #[test]
    fn config_admin_parity_keeps_every_boot_field_on_the_generic_document_route() {
        let frozen: Value =
            serde_json::from_str(include_str!("config-schema.snapshot.json")).unwrap();
        let mut fields: std::collections::BTreeSet<String> = frozen["types"]["DeployCfg"]["fields"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        // Include new fields immediately, before anyone updates a schema inventory. Skipped
        // internal carriers are harmless: both front doors must refuse their non-wire names.
        let source = include_str!("mod.rs");
        let deploy = source
            .split_once("pub struct DeployCfg {")
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        for line in deploy.lines() {
            if let Some(field) = line
                .trim()
                .strip_prefix("pub ")
                .and_then(|line| line.split_once(':').map(|(name, _)| name))
            {
                fields.insert(field.to_owned());
            }
        }
        fields.extend(
            super::super::recognizer::core_keys()
                .iter()
                .map(|key| (*key).to_owned()),
        );
        assert!(
            fields.len() > 25,
            "the parity gate must enumerate the real config surface"
        );
        let mut accepted = 0;
        for field in fields {
            for value in [
                Value::Null,
                json!(true),
                json!(17),
                json!([]),
                json!({}),
                json!("127.0.0.1:8088"),
            ] {
                let mut direct = json!({"providers": {}});
                direct[&field] = value.clone();
                let mut base = yaml("providers: {}\n");
                let edit = patch(
                    json!({"set": {format!("/{}", field.replace('~', "~0").replace('/', "~1")): value}}),
                );
                edit.apply_to(&mut base).unwrap();
                assert_eq!(
                    serde_json::to_value(&base).unwrap(),
                    direct,
                    "admin path dropped or rewrote config field {field}"
                );
                // Boot consumes YAML text, not serde_json's in-memory representation (whose
                // arbitrary_precision numbers use a private map marker). JSON text is a YAML
                // subset and gives an independent file-side input without using our converter.
                let file_text = serde_json::to_string(&direct).unwrap();
                let boot =
                    super::super::deploy_from_yaml_str(&file_text, &super::super::Grammar::empty())
                        .is_ok();
                let admin = edit.parse_deploy_yaml("providers: {}\n").is_ok();
                assert_eq!(admin, boot, "file/admin schema drift for {field}");
                accepted += usize::from(boot);
            }
        }
        assert!(
            accepted > 20,
            "unregistered or wholly refused fixtures cannot prove parity"
        );
    }

    #[test]
    fn omission_preserves_secret_and_null_is_not_removal() {
        let mut doc = yaml("pool:\n  secret: keep-me\n  timeout: 2\n  stale: true\n");
        patch(json!({"set":{"/pool/timeout":null},"remove":["/pool/stale"]}))
            .apply_to(&mut doc)
            .unwrap();
        assert_eq!(doc.at("pool").at("secret").as_str(), Some("keep-me"));
        let pool = doc.at("pool").as_mapping().unwrap();
        assert!(pool.contains_key("timeout"));
        assert_eq!(*doc.at("pool").at("timeout"), Yaml::Null);
        assert!(!pool.contains_key("stale"));
    }

    #[test]
    fn pointers_escape_segments_and_create_missing_objects() {
        let mut doc = yaml("{}");
        patch(json!({"set":{"/a~1b/~0key":7,"/":true}}))
            .apply_to(&mut doc)
            .unwrap();
        assert_eq!(doc.at("a/b").at("~key").as_u64(), Some(7));
        assert_eq!(doc.at("").as_bool(), Some(true));
    }

    #[test]
    fn invalid_shapes_and_overlapping_paths_are_rejected() {
        for value in [
            json!([]),
            json!({"unknown":true}),
            json!({"set":[]}),
            json!({"remove":[4]}),
            json!({"set":{"":1}}),
            json!({"set":{"/bad~2":1}}),
        ] {
            assert!(from_value(value).is_err());
        }
        for value in [
            json!({"set":{"/a":1,"/a/b":2}}),
            json!({"set":{"/a":1},"remove":["/a"]}),
            json!({"remove":["/a","/a"]}),
            json!({"set":{"/a/b":1},"remove":["/a"]}),
        ] {
            assert_eq!(from_value(value).unwrap_err(), PatchError::Overlap);
        }
        assert!(from_value(json!({"set":{"/a":1,"/ab":2}})).is_ok());
    }

    #[test]
    fn whole_array_replacements_and_failed_traversal_remain_atomic() {
        let mut doc = yaml("a: 1\nz: [old]\nn: null");
        let before = doc.clone();
        assert_eq!(
            patch(json!({"set":{"/a":2,"/z/9":"new"}})).apply_to(&mut doc),
            Err(PatchError::Traversal)
        );
        assert_eq!(doc, before);
        assert_eq!(
            patch(json!({"set":{"/n/child":1}})).apply_to(&mut doc),
            Err(PatchError::Traversal)
        );
        patch(json!({"set":{"/z":["new"]},"remove":["/missing/child"]}))
            .apply_to(&mut doc)
            .unwrap();
        assert_eq!(doc.at("z").at(0).as_str(), Some("new"));
    }

    #[test]
    fn sequence_member_edits_preserve_hidden_fields_and_strict_indices() {
        let base = "members: [{model: first, weight: 1, tags: {private: CANARY}}, {model: second}]";
        let mut doc = yaml(base);
        patch(json!({"set": {"/members/0/weight": 3, "/members/-": {"model": "third"}}}))
            .apply_to(&mut doc)
            .unwrap();
        assert_eq!(doc.at("members").at(0).at("weight").as_u64(), Some(3));
        assert_eq!(
            doc.at("members").at(0).at("tags").at("private").as_str(),
            Some("CANARY")
        );
        assert_eq!(doc.at("members").at(2).at("model").as_str(), Some("third"));
        for path in [
            "/members/01",
            "/members/-1",
            "/members/+1",
            "/members/3",
            "/members/184467440737095516160",
            "/members/-/model",
        ] {
            let before = doc.clone();
            assert_eq!(
                patch(json!({"set": {"/unrelated": true, path: null}})).apply_to(&mut doc),
                Err(PatchError::Traversal)
            );
            assert_eq!(doc, before);
        }
        for path in ["/members/-", "/members/3"] {
            let before = doc.clone();
            assert_eq!(
                patch(json!({"remove": [path]})).apply_to(&mut doc),
                Err(PatchError::Traversal)
            );
            assert_eq!(doc, before);
        }
    }

    #[test]
    fn multiple_sequence_removals_use_original_snapshot_indices() {
        let mut doc = yaml("members: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]");
        patch(json!({"set": {"/members/3": 30, "/members/-": 12}, "remove": ["/members/1", "/members/10", "/members/2"]}))
            .apply_to(&mut doc).unwrap();
        assert_eq!(
            serde_json::to_value(doc).unwrap(),
            json!({"members": [0, 30, 4, 5, 6, 7, 8, 9, 11, 12]})
        );
        assert!(
            from_value(json!({"set": {"/members/1/weight": 2}, "remove": ["/members/1"]})).is_err()
        );
    }

    fn source_text(patch: &DocumentPatch, base: &str) -> busbar_contract::secure::SecureVec {
        let mut source = source::SourceDocument::parse(base).unwrap();
        source.apply(patch).unwrap();
        source.to_yaml_bytes().unwrap()
    }

    /// SA-15 B2: a config scalar or key spelled `<redacted>` at a non-secret position is ordinary
    /// text and loads; only a secret position refuses the marker.
    #[test]
    fn a_config_scalar_spelled_the_serialized_marker_loads() {
        let base = "public_url: <redacted>\ngroups:\n  <redacted>: {}\n";
        assert!(
            source::SourceDocument::parse(base).is_ok(),
            "a scalar spelled the marker is ordinary text at a non-secret position"
        );
        let marker = busbar_contract::secure::SERIALIZED_MARKER;
        let bytes = source_text(&patch(json!({"set": {"/added": 1}})), base);
        let text = std::str::from_utf8(&bytes).unwrap();
        // The bridge writes every string scalar and key in its quoted spelling, so the edit is
        // judged by what it reads back as: the marker stays the same text, scalar and key alike.
        assert!(source::SourceDocument::parse(text).is_ok(), "{text}");
        let mut expected = yaml(base);
        expected
            .as_mapping_mut()
            .unwrap()
            .insert_key(Yaml::Text("added".into()), Yaml::from(1u64));
        let actual: Yaml = busbar_contract::yaml::from_slice(&bytes).unwrap();
        assert_eq!(actual, expected, "{text}");
        assert_eq!(actual.at("public_url").as_str(), Some(marker), "{text}");
        assert!(
            actual
                .at("groups")
                .as_mapping()
                .unwrap()
                .get_key(marker)
                .is_some(),
            "{text}"
        );
    }

    #[test]
    fn sequence_shifts_keep_untouched_scalar_and_key_spellings() {
        let base = "members:\n  - {name: removed}\n  - name: TRUE\n    code: 0x10\n    wide: 18446744073709551617\n    tags: {TRUE: CANARY}\n  - {name: third}\n";
        let edit = patch(
            json!({"set": {"/members/1/weight": 3, "/members/-": {"name": "fourth", "wide": serde_json::from_str::<Value>("18446744073709551619").unwrap()}}, "remove": ["/members/0"]}),
        );
        let bytes = source_text(&edit, base);
        let text = std::str::from_utf8(&bytes).unwrap();
        #[derive(serde::Deserialize)]
        struct Member {
            name: String,
            code: Option<String>,
            wide: Option<String>,
            tags: Option<std::collections::BTreeMap<String, String>>,
        }
        #[derive(serde::Deserialize)]
        struct Members {
            members: Vec<Member>,
        }
        let parsed: Members = busbar_contract::yaml::from_str(text).unwrap();
        assert_eq!(parsed.members[0].name, "TRUE");
        assert_eq!(parsed.members[0].code.as_deref(), Some("0x10"));
        assert_eq!(
            parsed.members[0].wide.as_deref(),
            Some("18446744073709551617")
        );
        assert_eq!(parsed.members[0].tags.as_ref().unwrap()["TRUE"], "CANARY");
        assert_eq!(
            parsed.members[2].wide.as_deref(),
            Some("18446744073709551619")
        );
    }

    #[test]
    fn persisted_sequence_stages_address_current_members_after_restart() {
        let base = "members: [{model: first}, {model: second, tags: {private: CANARY}, code: 0x10}]\nhooks: [one, two]";
        let mut edit = patch(json!({}));
        for next in [
            json!({"set": {"/members/-": {"model": "third", "weight": 1}}}),
            json!({"set": {"/members/2/weight": 7}}),
            json!({"set": {"/members/-": {"model": "fourth"}}}),
            json!({"remove": ["/members/0"]}),
            json!({"set": {"/members/0/weight": 9, "/hooks/0": "two", "/hooks/1": "one"}}),
        ] {
            edit = edit
                .updated(&patch(next))
                .unwrap()
                .compacted_against_yaml(base)
                .unwrap();
            // Every request boundary is also a restart boundary: use exactly the Store codec.
            edit = serde_json::from_slice(&edit.to_json_bytes().unwrap()).unwrap();
        }
        let bytes = source_text(&edit, base);
        let doc: Yaml = busbar_contract::yaml::from_slice(&bytes).unwrap();
        assert_eq!(doc.at("members").as_sequence().unwrap().len(), 3);
        assert_eq!(doc.at("members").at(0).at("model").as_str(), Some("second"));
        assert_eq!(doc.at("members").at(0).at("weight").as_u64(), Some(9));
        assert_eq!(
            doc.at("members").at(0).at("tags").at("private").as_str(),
            Some("CANARY")
        );
        assert_eq!(doc.at("members").at(1).at("weight").as_u64(), Some(7));
        assert_eq!(doc.at("members").at(2).at("model").as_str(), Some("fourth"));
        assert_eq!(*doc.at("hooks"), yaml("[two, one]"));
        assert!(std::str::from_utf8(&bytes).unwrap().contains("0x10"));
    }

    #[test]
    fn late_sequence_failure_is_atomic_for_values_and_lexical_source() {
        let base = "members: [{name: TRUE, secret: CANARY}]";
        let first = patch(json!({"set": {"/members/-": {"name": "second"}}}));
        let edit = first
            .updated(&patch(json!({"set": {"/members/9/name": "bad"}})))
            .unwrap();
        let mut doc = yaml(base);
        let before = doc.clone();
        assert_eq!(edit.apply_to(&mut doc), Err(PatchError::Traversal));
        assert_eq!(doc, before);
        let mut source = source::SourceDocument::parse(base).unwrap();
        let before = source.to_yaml_bytes().unwrap();
        assert!(source.apply(&edit).is_err());
        assert_eq!(
            source.to_yaml_bytes().unwrap().as_slice(),
            before.as_slice()
        );
        assert!(edit.compacted_against_yaml(base).is_err());
    }

    #[test]
    fn routine_sequence_cycles_compact_without_lifetime_edit_quota() {
        let base = "members: [{name: TRUE, secret: CANARY, code: 0x10}]";
        let mut edit = patch(json!({}));
        let baseline = source_text(&edit, base);
        for _ in 0..160 {
            for next in [
                json!({"set": {"/members/-": {"name": "temporary"}}}),
                json!({"set": {"/members/1/name": "changed"}}),
                json!({"remove": ["/members/1"]}),
            ] {
                edit = edit
                    .updated(&patch(next))
                    .unwrap()
                    .compacted_against_yaml(base)
                    .unwrap();
            }
            assert_eq!(source_text(&edit, base).as_slice(), baseline.as_slice());
            assert_eq!(edit.paths().count(), 0);
            assert!(edit.to_json_bytes().unwrap().len() < 32);
        }
        for weight in 0..160 {
            edit = edit
                .updated(&patch(json!({"set": {"/members/0/weight": weight}})))
                .unwrap();
        }
        assert_eq!(edit.paths().count(), 1);
        let replaced = edit
            .updated(&patch(json!({"set": {"/members": []}})))
            .unwrap();
        assert_eq!(replaced.paths().count(), 1);
        assert_eq!(
            source_text(&replaced, base).as_slice(),
            source_text(&patch(json!({"set": {"/members": []}})), base).as_slice()
        );
    }

    #[test]
    fn source_admission_binds_consumed_text_without_exposing_digest() {
        let fingerprints = SourceFingerprints::from_sources("members: [a, b]", "catalog: original");
        assert_eq!(format!("{fingerprints:?}"), "SourceFingerprints([PRIVATE])");
        let mut check = SourceAdmission::new(fingerprints, true, true);
        check.check_config("members: [a, b]").unwrap();
        check.check_catalog("catalog: original").unwrap();
        assert!(!check.drifted());
        assert!(check.check_config("members: [b, a]").is_err());
        assert!(check.drifted());
        let mut check = SourceAdmission::new(fingerprints, false, true);
        check.check_config("unindexed source may change").unwrap();
        assert!(check.check_catalog("catalog: changed").is_err());
        let refreshed = SourceFingerprints::from_sources("members: [b, a]", "catalog: changed");
        let mut check = SourceAdmission::new(refreshed, true, true);
        check.check_config("members: [b, a]").unwrap();
        check.check_catalog("catalog: changed").unwrap();
    }

    #[test]
    fn internal_stage_wire_and_patch_budgets_are_checked() {
        assert!(from_value(json!({"$stages": []})).is_err());
        assert!(stored(json!({"$stages": [{"$stages": []}]})).is_err());
        assert!(stored(json!({"$stages": [{"set": {"/a": 1}}], "set": {}})).is_err());
        assert_eq!(
            from_value(json!({"set": {"/a": "x".repeat(1024 * 1024)}})).unwrap_err(),
            PatchError::Limit
        );
        assert_eq!(
            from_value(json!({"remove": vec!["/a"; 4097]})).unwrap_err(),
            PatchError::Limit
        );
        assert_eq!(
            from_value(json!({"set": {format!("/{}", vec!["a"; 129].join("/")): null}}))
                .unwrap_err(),
            PatchError::Limit
        );
    }

    #[test]
    fn sequential_updates_preserve_unrelated_edits_and_replace_exact_paths() {
        let first = patch(json!({"set":{"/a":"secret","/b":2},"remove":["/c"]}));
        let next = patch(json!({"set":{"/c":null},"remove":["/a"]}));
        let merged = first.updated(&next).unwrap();
        let mut doc = yaml("a: old\nc: old\nd: keep");
        merged.apply_to(&mut doc).unwrap();
        assert!(!doc.as_mapping().unwrap().contains_key("a"));
        assert_eq!(doc.at("b").as_u64(), Some(2));
        assert!(doc.as_mapping().unwrap().contains_key("c"));
        assert_eq!(*doc.at("c"), Yaml::Null);
        assert_eq!(doc.at("d").as_str(), Some("keep"));
        assert!(first
            .updated(&patch(json!({"set":{"/a/child":1}})))
            .is_err());
        assert!(first
            .updated(&patch(json!({"remove":["/b/child"]})))
            .is_err());
    }

    #[test]
    fn store_roundtrip_and_debug_redaction() {
        let original = patch(json!({"set":{"/secret":"CANARY","/nested":{"key":["CANARY"]}}}));
        assert_eq!(format!("{original:?}"), "DocumentPatch([REDACTED])");
        let bytes = original.to_json_bytes().unwrap();
        let decoded: DocumentPatch = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(&*bytes, &*decoded.to_json_bytes().unwrap());
        assert!(decoded.overlaps_path("/nested/key").unwrap());
        assert!(!decoded.overlaps_path("/nested-other").unwrap());
        assert!(decoded.overlaps_path("/bad~").is_err());
    }

    #[test]
    fn patched_yaml_uses_shared_boot_types_and_safe_diagnostics() {
        let patch = patch(json!({"set":{"/listen":"127.0.0.1:9876"}}));
        // This kernel-only fixture declares no plane sections. Its base must independently
        // pass boot before the test can attribute any failure to the document edit.
        let base = "providers: {}\n";
        super::super::deploy_from_yaml_str(base, &super::super::Grammar::empty())
            .expect("boot accepts the kernel-only base");
        let deploy = patch
            .parse_deploy_yaml(base)
            .expect("shared deployment reader");
        assert_eq!(deploy.listen, "127.0.0.1:9876");
        assert!(deploy.listen_explicit);
        for malformed in [
            "providers: {}\nadmin_require_mtls: CANARY\n",
            "providers: [CANARY",
        ] {
            let error = patch.parse_deploy_yaml(malformed).unwrap_err();
            assert!(!error.contains("CANARY"));
            assert!(
                error == "invalid configuration YAML"
                    || error == "patched configuration failed boot parsing"
            );
        }
    }

    #[test]
    fn explicit_reset_allows_child_edit_and_keeps_unrelated_secret() {
        let prior = patch(json!({"set":{"/parent":{"old":true},"/secret":"KEEP"},
            "remove":["/stale"]}));
        let reset = prior
            .without_paths(&["/parent".into(), "/missing".into(), "/stale".into()])
            .unwrap();
        let updated = reset
            .updated(&patch(json!({"set":{"/parent/child":true}})))
            .unwrap();
        let mut doc = yaml("parent: {}\nstale: keep");
        updated.apply_to(&mut doc).unwrap();
        assert_eq!(doc.at("parent").at("child").as_bool(), Some(true));
        assert_eq!(doc.at("secret").as_str(), Some("KEEP"));
        assert_eq!(doc.at("stale").as_str(), Some("keep"));
        assert!(prior.without_paths(&["invalid".into()]).is_err());
        assert!(prior.paths().any(|path| path == "/parent"));
    }

    #[test]
    fn patched_keys_are_checked_before_typed_parsing() {
        let edits = patch(json!({"set":{"/new_section":{}},"remove":["/old_section"]}));
        let mut checked = false;
        let result = edits.parse_deploy_yaml_checked(
            "old_section: {}\nadmin_require_mtls: invalid",
            |keys| {
                checked = true;
                assert!(keys.contains(&"new_section"));
                assert!(!keys.contains(&"old_section"));
                Err("key policy refused".into())
            },
            &super::super::Grammar::empty(),
        );
        assert!(checked);
        assert_eq!(result.unwrap_err(), "key policy refused");
    }

    #[test]
    fn yaml_guard_uses_recursive_wiping() {
        let mut document = SecureYaml::new(yaml("secret-key: [CANARY, {inner: CANARY}]"));
        document.zeroize();
        assert!(document.as_mapping().unwrap().is_empty());
        // Drop uses the same operation and remains safe after an explicit wipe.
        drop(document);
    }

    #[test]
    fn recursive_wipe_clears_string_values_and_object_keys() {
        let mut value = yaml("secret-key: [CANARY, {inner: CANARY}]");
        SecureYaml::wipe_yaml(&mut value);
        assert!(value.as_mapping().unwrap().is_empty());
        let mut value = yaml("[CANARY]");
        SecureYaml::wipe_yaml(&mut value);
        assert_eq!(value, Yaml::Array(vec![Yaml::Text(String::new())]));
    }

    #[test]
    fn stores_through_a_raw_token_and_refuses_a_copying_reader() {
        let original = patch(json!({"set":{"/secret":"CANARY"}}));
        let wire = serde_json::to_vec(&original).unwrap();
        assert_eq!(
            wire.as_slice(),
            original.to_json_bytes().unwrap().as_slice()
        );
        assert!(stored(json!({"set":{"/secret":"CANARY"}})).is_ok());
        let refused = serde_json::from_value::<DocumentPatch>(json!({"set":{"/a":1}}));
        assert!(refused.is_err());
        let mut composed = patch(json!({"set":{"/a":1}}));
        composed.then(&patch(json!({"set":{"/b":2}}))).unwrap();
        assert_eq!(composed.paths().collect::<Vec<_>>(), ["/a", "/b"]);
        assert!(composed
            .to_json_bytes()
            .unwrap()
            .starts_with(b"{\"$stages\":["));
    }
}
