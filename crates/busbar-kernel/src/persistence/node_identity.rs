// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STABLE NODE IDENTITY (NODE-IDENTITY-STABLE, designer 2A 14:54): one value per node that
//! survives every restart, decided once at boot and read by every user through
//! [`LiveIdentity::identity`](super::boot_identity::LiveIdentity::identity).
//!
//! Source order: the value kept in the node's data directory (`BUSBAR_DATA_DIR`), minted from 128
//! random bits at the first boot that finds none and read back on every later one; with no data
//! directory, a fresh value per boot (the node keeps no node-local state). Never derived from a
//! secret, a hostname or a clock.
//!
//! The operator may name the node instead (`node.id`, designer 2A-sec 25 Nov 11:18): 1 to 63
//! characters of `[a-z0-9-]`, alphanumeric first and last, never with a generated prefix (`node_`,
//! `nid_`); anything else is refused (BUSBAR-1058). The first boot keeps the configured id in the
//! data directory like a minted one. A configured id that differs from the one the data directory
//! keeps, including a `node.id` changed between boots, refuses the boot (BUSBAR-1059): the
//! configuration never wins over the kept identity and the file is never rewritten. With `node.id`
//! unset, the kept identity is the node's.
//!
//! It sits BESIDE the node's incarnation, never in its place: the incarnation is the fresh journal
//! node [`BootIdentity::take_node`](super::boot_identity::BootIdentity::take_node) allocates at
//! every boot (a restart is a fresh node), and money keys on it. The stable identity is drawn from
//! its own random fill and spelled `nid_` + hex where an incarnation is `node_` + hex, so it is
//! never derived from, or equal to, any incarnation; an operator id can take neither prefix.
//!
//! A persisted identity that does not read refuses the boot (BUSBAR-1049): minting a new one in
//! its place would start a second chain for the same node and hide where the first one ended.

/// The file the stable identity lives in, inside the node's data directory.
pub const FILE: &str = "node-identity";
/// A minted identity: the magic, its 16 random bytes, the check.
const MAGIC: &[u8; 8] = b"BBNID001";
/// An operator-named identity (`node.id`): the magic, the id's length, the id, the check.
const NAMED_MAGIC: &[u8; 8] = b"BBNID002";
const CHECK: usize = 8;
const LEN: usize = MAGIC.len() + 16 + CHECK;
/// The longest stable identity a node row or claim key carries.
pub const MAX_LEN: usize = 63;
/// The spellings of generated identities (an incarnation, a minted stable identity): an operator
/// `node.id` never takes one.
pub const GENERATED_PREFIXES: [&str; 2] = ["node_", "nid_"];

/// The node's stable identity as every reader sees it: `nid_` + 32 lowercase hex when minted, the
/// operator's `node.id` when configured.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StableNodeId(Box<str>);

impl StableNodeId {
    fn of_random(bytes: [u8; 16]) -> Self {
        Self(format!("nid_{}", hex::encode(bytes)).into_boxed_str())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The identity a node row carries, `None` when the bytes are not one.
    #[must_use]
    pub fn from_row(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        (!text.is_empty() && text.len() <= MAX_LEN && !text.starts_with("node_"))
            .then(|| Self(text.into()))
    }
}

impl std::fmt::Display for StableNodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for StableNodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where this boot's stable identity came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StableSource {
    /// Kept in the node's data directory: the same on every boot.
    Persisted,
    /// No data directory, and `node.id` names the node: the configured id, kept nowhere.
    Configured,
    /// No data directory: minted for this boot only.
    Ephemeral,
}

/// THE ONE NODE IDENTITY TYPE: what this process is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentity {
    /// The identity that survives restarts (the audit chain's, A2/A3).
    pub stable: StableNodeId,
    pub source: StableSource,
    /// This boot's journal node (`take_node`): fresh at every boot, the key money writes under.
    pub incarnation: u64,
}

impl NodeIdentity {
    /// The incarnation as the admin surface names it (`node_` + 16 lowercase hex).
    #[must_use]
    pub fn incarnation_id(&self) -> String {
        format!("node_{:016x}", self.incarnation)
    }
}

/// Whether `id` is an operator `node.id`: 1 to [`MAX_LEN`] characters of `[a-z0-9-]`,
/// alphanumeric first and last, with no generated prefix. A refusal is coded BUSBAR-1058.
pub fn check_operator_id(id: &str) -> Result<(), String> {
    if let Some(prefix) = GENERATED_PREFIXES
        .iter()
        .find(|prefix| id.starts_with(**prefix))
    {
        return Err(crate::diagnostics::coded(
            &crate::diagnostics::NODE_ID_INVALID,
            format_args!(
                "node.id {id:?} starts with `{prefix}`, which is reserved for the identities the \
                 engine generates (`node_` an incarnation, `nid_` a minted stable identity); name \
                 the node without it"
            ),
        ));
    }
    if id == "admin" {
        // The audit chain is named by the stable identity: `admin` is the closed chain a 1.5.5
        // store carried, which no node appends to.
        return Err(crate::diagnostics::coded(
            &crate::diagnostics::NODE_ID_INVALID,
            format_args!(
                "node.id {id:?} is reserved: `admin` names the closed audit chain a 1.5.5 store \
                 carried, and a node's audit chain is named by its node.id; name the node \
                 otherwise"
            ),
        ));
    }
    let alphanumeric = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let bytes = id.as_bytes();
    let admitted = (1..=MAX_LEN).contains(&bytes.len())
        && bytes.iter().all(|&c| alphanumeric(c) || c == b'-')
        && bytes.first().copied().is_some_and(alphanumeric)
        && bytes.last().copied().is_some_and(alphanumeric);
    if admitted {
        return Ok(());
    }
    Err(crate::diagnostics::coded(
        &crate::diagnostics::NODE_ID_INVALID,
        format_args!(
            "node.id {id:?} is not a node id: it takes 1 to {MAX_LEN} characters of lowercase \
             letters, digits and `-`, starting and ending with a letter or a digit"
        ),
    ))
}

/// The operator's `node.id` as a stable identity, refused (BUSBAR-1058) outside its grammar.
pub fn operator_id(id: &str) -> Result<StableNodeId, String> {
    check_operator_id(id).map(|()| StableNodeId(id.into()))
}

/// This boot's stable identity for a node whose configuration states `configured` (`node.id`):
/// kept in `BUSBAR_DATA_DIR` when it is set ([`keep_as`]); otherwise the configured id, or one
/// minted for this boot.
pub fn at_boot_as(
    configured: Option<&StableNodeId>,
) -> Result<(StableNodeId, StableSource), String> {
    match (crate::preflight::fleet_data_dir(), configured) {
        (Some(dir), _) => keep_as(&dir, configured).map(|id| (id, StableSource::Persisted)),
        (None, Some(configured)) => Ok((configured.clone(), StableSource::Configured)),
        (None, None) => Ok((ephemeral()?, StableSource::Ephemeral)),
    }
}

/// A fresh identity for a node that keeps no node-local state.
pub fn ephemeral() -> Result<StableNodeId, String> {
    random_id().map(StableNodeId::of_random)
}

/// The stable identity kept in `dir`: the one the file holds, or a fresh one written there when
/// there is no file yet. A file that does not read is refused, never replaced.
pub fn keep(dir: &std::path::Path) -> Result<StableNodeId, String> {
    keep_as(dir, None)
}

/// The stable identity kept in `dir` for a node whose configuration states `configured`
/// (`node.id`, already judged by [`operator_id`]). The file's identity when `configured` is unset
/// or names the same id; with no file yet, `configured` (or a minted identity when unset) is
/// written there. A configured id that differs from the kept one refuses the boot (BUSBAR-1059)
/// and the file is never rewritten; a file that does not read is refused (BUSBAR-1049).
pub fn keep_as(
    dir: &std::path::Path,
    configured: Option<&StableNodeId>,
) -> Result<StableNodeId, String> {
    let path = dir.join(FILE);
    let kept = match read(&path)? {
        Some(kept) => kept,
        None => match configured {
            Some(configured) => write_new(dir, &path, &named_bytes(configured), configured)?,
            None => mint(dir, &path)?,
        },
    };
    match configured {
        Some(configured) if *configured != kept => Err(mismatch(&path, &kept, configured)),
        _ => Ok(kept),
    }
}

fn mismatch(path: &std::path::Path, kept: &StableNodeId, configured: &StableNodeId) -> String {
    crate::diagnostics::coded(
        &crate::diagnostics::NODE_ID_MISMATCH,
        format_args!(
            "node.id is `{configured}` but the node identity {} kept in this node's data \
             directory is `{kept}`; boot refuses to start rather than run this node under another \
             identity or rewrite the kept one. Remove node.id (or set it to `{kept}`) to boot as \
             this node, or point BUSBAR_DATA_DIR at the data directory of node `{configured}`",
            path.display()
        ),
    )
}

fn random_id() -> Result<[u8; 16], String> {
    loop {
        let mut id = [0; 16];
        busbar_contract::crypto::fill(&mut id)
            .map_err(|error| format!("node identity could not be minted: {error:?}"))?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

fn check_of(body: &[u8]) -> [u8; CHECK] {
    let digest = busbar_contract::digest::sha256(body);
    let mut check = [0; CHECK];
    check.copy_from_slice(&digest[..CHECK]);
    check
}

fn check(id: &[u8; 16]) -> [u8; CHECK] {
    check_of(&[MAGIC.as_slice(), id].concat())
}

fn file_bytes(id: &[u8; 16]) -> Vec<u8> {
    [MAGIC.as_slice(), id, &check(id)].concat()
}

/// An operator-named identity's file: `NAMED_MAGIC`, one length byte, the id, the check over all
/// of them.
fn named_bytes(id: &StableNodeId) -> Vec<u8> {
    let text = id.as_str().as_bytes();
    let length = u8::try_from(text.len()).expect("a node id is at most 63 bytes");
    let body = [NAMED_MAGIC.as_slice(), &[length], text].concat();
    let check = check_of(&body);
    [body.as_slice(), &check].concat()
}

fn parse(bytes: &[u8]) -> Option<StableNodeId> {
    if bytes.len() < MAGIC.len() {
        return None;
    }
    let (magic, rest) = bytes.split_at(MAGIC.len());
    if magic == NAMED_MAGIC {
        return parse_named(bytes, rest);
    }
    if bytes.len() != LEN || magic != MAGIC {
        return None;
    }
    let id: [u8; 16] = rest[..16].try_into().ok()?;
    (id != [0; 16] && rest[16..] == check(&id)).then(|| StableNodeId::of_random(id))
}

fn parse_named(bytes: &[u8], rest: &[u8]) -> Option<StableNodeId> {
    let (&length, rest) = rest.split_first()?;
    let length = usize::from(length);
    if rest.len() != length + CHECK {
        return None;
    }
    let (text, check) = rest.split_at(length);
    if check != check_of(&bytes[..bytes.len() - CHECK]).as_slice() {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?;
    operator_id(text).ok()
}

fn refused(path: &std::path::Path, why: impl std::fmt::Display) -> String {
    crate::diagnostics::coded(
        &crate::diagnostics::NODE_IDENTITY_UNREADABLE,
        format_args!(
            "the node identity {} {why}; boot refuses to start rather than mint a second identity \
             for this node",
            path.display()
        ),
    )
}

/// The identity the file holds; `None` only when there is no file.
fn read(path: &std::path::Path) -> Result<Option<StableNodeId>, String> {
    match std::fs::read(path) {
        Ok(bytes) => parse(&bytes)
            .map(Some)
            .ok_or_else(|| refused(path, "does not read")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(refused(path, format_args!("could not be read: {error}"))),
    }
}

/// Write a fresh minted identity ([`write_new`]).
fn mint(dir: &std::path::Path, path: &std::path::Path) -> Result<StableNodeId, String> {
    let id = random_id().map_err(|why| refused(path, why))?;
    write_new(dir, path, &file_bytes(&id), &StableNodeId::of_random(id))
}

/// Write `bytes` (the file of `id`) as the node's identity: staged whole under a unique name,
/// flushed, then linked to the file name, which never replaces a file already there (a concurrent
/// first boot's identity wins and is read back).
fn write_new(
    dir: &std::path::Path,
    path: &std::path::Path,
    bytes: &[u8],
    id: &StableNodeId,
) -> Result<StableNodeId, String> {
    use std::io::Write as _;
    let mut nonce = [0; 8];
    busbar_contract::crypto::fill(&mut nonce)
        .map_err(|error| refused(path, format_args!("could not be minted: {error:?}")))?;
    let staged = dir.join(format!("{FILE}.{}.next", hex::encode(nonce)));
    let written = (|| {
        std::fs::create_dir_all(dir)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        let linked = std::fs::hard_link(&staged, path);
        let _ = std::fs::remove_file(&staged);
        linked?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok::<_, std::io::Error>(())
    })();
    let _ = std::fs::remove_file(&staged);
    match written {
        Ok(()) => Ok(id.clone()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            read(path)?.ok_or_else(|| refused(path, "vanished while it was written"))
        }
        Err(error) => Err(refused(path, format_args!("could not be written: {error}"))),
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/node_identity_tests.rs"]
mod tests;
