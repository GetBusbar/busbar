// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! (u) the patch writer is byte-exact: the stamp is the only change.

use busbar_contract::yaml::{self, MappingExt, Pairs, Value, ValueExt};

use super::*;

#[test]
fn the_stamp_opens_the_document_after_its_leading_comments() {
    let source =
        "%YAML 1.2\n---\n# fleet A\n\n# keys:\nlisten: \"0.0.0.0:8080\"\nhooks: &h {a: 1}\n";
    let written = stamp(source, 1).unwrap();
    assert_eq!(
        written,
        "%YAML 1.2\n---\n# fleet A\n\n# keys:\nconfig_version: 1\nlisten: \"0.0.0.0:8080\"\nhooks: &h {a: 1}\n"
    );
    assert!(proof_two(source, &written, 33, "config_version: 1\n".len()));
}

#[test]
fn a_document_with_no_key_gets_the_stamp_alone() {
    assert_eq!(
        stamp("# only a comment", 1).unwrap(),
        "# only a comment\nconfig_version: 1\n"
    );
    assert_eq!(stamp("", 1).unwrap(), "config_version: 1\n");
}

#[test]
fn a_root_the_stamp_cannot_open_is_refused_by_proof_one() {
    for source in ["- a\n- b\n", "  listen: x\n  admin_listen: y\n"] {
        let refused = stamp(source, 1).unwrap_err();
        assert_eq!(refused.word(), "CONFIG", "{source:?}");
    }
}

/// docs/migration-1.6.md "One boot, one write": the finished file has the new `config_version` as
/// its first key (MIG-format-position). A legal stamp written after other keys moves there; a
/// stamp that is already first keeps its line and is replaced in place.
#[test]
fn a_late_stamp_becomes_the_first_key() {
    assert_eq!(
        stamp("listen: x\nconfig_version: 0\n", 1).unwrap(),
        "config_version: 1\nlisten: x\n"
    );
    assert_eq!(
        stamp(
            "# a site\nlisten: x\nconfig_version: 0\nstore: {module: memory}\n",
            1
        )
        .unwrap(),
        "# a site\nconfig_version: 1\nlisten: x\nstore: {module: memory}\n"
    );
    assert_eq!(
        stamp("config_version: 0 # kept\nlisten: x\n", 1).unwrap(),
        "config_version: 1 # kept\nlisten: x\n"
    );
}

/// RULES A6 (migrate, never refuse): a config.yaml written as one flow mapping (a 1.5.5 document
/// written as JSON, which is YAML; the core conformance suites write theirs so, job 160581) is
/// stamped like a block one. The stamp opens the flow mapping, every authored key and scalar copied
/// from its source slice, and the document reads back as the stamp followed by the source's tree.
#[test]
fn a_whole_document_flow_mapping_is_stamped_in_flow() {
    assert_eq!(
        stamp("{listen: x}\n", 1).unwrap(),
        "{config_version: 1, listen: x}\n"
    );
    let source = "# written by a rig\n{\n  \"listen\": \"127.0.0.1:1\",\n  \"store\": {\"module\": \"memory\"},\n  \"providers\": {}\n}\n";
    let written = stamp(source, 1).unwrap();
    assert!(
        written.starts_with("# written by a rig\n{config_version: 1, "),
        "{written}"
    );
    assert!(written.contains("\"listen\": \"127.0.0.1:1\""), "{written}");
    assert!(
        written.contains("\"store\": {\"module\": \"memory\"}"),
        "{written}"
    );
    let reread = tree_of(&written);
    let (first, rest) = reread.as_mapping().unwrap().split_first().unwrap();
    assert_eq!(first.0.as_str(), Some("config_version"));
    assert_eq!(first.1.as_u64(), Some(1));
    assert!(
        yaml::same_tree(&Value::Map(rest.to_vec()), &tree_of(source)),
        "{written}"
    );
}

/// RULES A6: the chain's edits of a whole-document flow mapping (job 160581: BUSBAR-9007 VERIFY at
/// `(the document)` for the h2 and evidence-audit-trail subjects' JSON config.yaml) re-emit it in
/// flow style, as an edit inside any flow collection does: unchanged keys and scalars keep their
/// source text, the document reads back as planned.
#[test]
fn a_whole_document_flow_mapping_is_rewritten_in_flow_from_its_source_slices() {
    let source = "{\"listen\": \"127.0.0.1:1\", \"store\": {\"module\": \"memory\"},\n \"providers\": {}, \"auth\": {\"chain\": [], \"admin_auth\": []}}\n";
    let mut planned = tree_of(source);
    remove(&mut planned, &["store"]);
    set(
        &mut planned,
        &["governance"],
        tree_of("store: {module: memory}\n"),
    );
    // `auth.chain` is a sequence: built as a value, never through `tree_of` (a config.yaml whose
    // top level is a sequence is CONFIG, as in 1.5.5).
    set(
        &mut planned,
        &["auth", "chain"],
        yaml::Value::Array(vec![yaml::Value::Text("keys".to_owned())]),
    );
    let written = rewrite(source, &tree_of(source), &planned, "config.yaml")
        .unwrap_or_else(|refusal| panic!("a flow document is migrated, never refused: {refusal}"));
    assert!(yaml::same_tree(&tree_of(&written), &planned), "{written}");
    for kept in [
        "\"listen\": \"127.0.0.1:1\"",
        "\"providers\": {}",
        "\"admin_auth\": []",
    ] {
        assert!(written.contains(kept), "`{kept}` keeps its text: {written}");
    }
    assert!(!written.contains("\"store\""), "{written}");
    assert!(
        written.starts_with('{') && written.ends_with("}\n"),
        "{written}"
    );
}

/// Rewrite `source` to its tree after `change`, through the patch writer.
fn patched(source: &str, change: impl FnOnce(&mut Pairs)) -> Result<String, Refusal> {
    let before: Value = yaml::from_str(source).unwrap();
    let mut after = before.clone();
    change(after.as_mapping_mut().unwrap());
    rewrite(source, &before, &after, "config.yaml")
}

fn module(word: &str) -> Value {
    Value::Map(vec![(Value::from("module"), Value::from(word))])
}

/// (u)(2): an added top-level key lands where the 1.6.0 schema declares it, after the last key the
/// schema orders before it, at the siblings' indentation; nothing else moves.
#[test]
fn an_added_key_lands_at_the_schema_position() {
    let source = "# keys\nlisten: x\nadmin_listen: y   # none yet\n\nsecurity: {}\n";
    let out = patched(source, |root| schema_insert(root, "store", module("m"))).unwrap();
    assert_eq!(
        out,
        "# keys\nlisten: x\nadmin_listen: y   # none yet\nstore:\n  module: m\n\nsecurity: {}\n"
    );
    // A nested entry lands after its preceding sibling, at that sibling's indentation.
    let source = "auth:\n    chain: [sso]   # one\n\nmodels: {}\n";
    let out = patched(source, |root| {
        let Some(Value::Map(auth)) = root.get_key_mut("auth") else {
            panic!("auth")
        };
        auth.push((Value::from("role_bindings"), Value::Map(Vec::new())));
    })
    .unwrap();
    assert_eq!(
        out,
        "auth:\n    chain: [sso]   # one\n    role_bindings: {}\n\nmodels: {}\n"
    );
}

/// (u)(3): proof one, the written bytes re-read as the planned tree; proof two, the written bytes
/// outside the changed spans are the source's: comments, quoting, anchors and blank lines survive.
/// A re-serialize of the planned tree (the planted bad writer) would lose them.
#[test]
fn the_patch_writer_changes_only_the_changed_spans() {
    let source = "\
# fleet
listen: \"0.0.0.0:8080\" # data
base: &b {url: 'https://x'}

security:
  allow_all_metadata: true # retired
  blocked_metadata_hosts:
    - 169.254.169.254
    - db.1
    - metadata.corp
store:
  module: sqlite
";
    let mut planned = None;
    let out = patched(source, |root| {
        let Some(Value::Map(security)) = root.get_key_mut("security") else {
            panic!("security")
        };
        security.retain(|(key, _)| key.as_str() != Some("allow_all_metadata"));
        let Some(Value::Array(hosts)) = security.get_key_mut("blocked_metadata_hosts") else {
            panic!("hosts")
        };
        hosts.retain(|host| host.as_str() != Some("db.1"));
        let Some(Value::Map(store)) = root.get_key_mut("store") else {
            panic!("store")
        };
        store.insert_key("module", Value::from("postgres"));
        planned = Some(Value::Map(root.clone()));
    })
    .unwrap();
    assert_eq!(
        out,
        "\
# fleet
listen: \"0.0.0.0:8080\" # data
base: &b {url: 'https://x'}

security:
  blocked_metadata_hosts:
    - 169.254.169.254
    - metadata.corp
store:
  module: postgres
"
    );
    let planned = planned.unwrap();
    let reread: Value = yaml::from_str(&out).unwrap();
    assert!(yaml::same_tree(&reread, &planned), "proof one");
    let reserialized = yaml::to_string(&planned).unwrap();
    assert_ne!(reserialized, out, "a re-serialize is not the patch");
    assert!(
        !reserialized.contains("# fleet"),
        "a re-serialize loses the comments"
    );
}

/// An edit inside a flow collection re-emits that collection, copying every unchanged key and
/// scalar from its source slice.
#[test]
fn an_edit_inside_a_flow_collection_reemits_it_from_its_source_slices() {
    let out = patched("store: {token: 'x y', size: 0x10}\n", |root| {
        let Some(Value::Map(store)) = root.get_key_mut("store") else {
            panic!("store")
        };
        store.insert(0, (Value::from("module"), Value::from("m")));
    })
    .unwrap();
    assert_eq!(out, "store: {module: m, token: 'x y', size: 0x10}\n");
}

/// An edit the writer cannot place keeps nothing and says where: VERIFY.
#[test]
fn an_edit_the_writer_cannot_place_is_refused_verify() {
    let refused = patched("pools:\n  - a: 1\n    b: 2\n", |root| {
        let Some(Value::Array(sets)) = root.get_key_mut("pools") else {
            panic!("pools")
        };
        let Some(Value::Map(first)) = sets.get_mut(0) else {
            panic!("first")
        };
        first.retain(|(key, _)| key.as_str() != Some("a"));
    })
    .unwrap_err();
    assert_eq!(refused.word(), "VERIFY", "{refused}");
    assert!(refused.to_string().contains("`pools.0`"), "{refused}");
}

/// RULES A6 (migrate, never refuse; TABLE-47): a flow mapping written as an item of a block
/// sequence (`- { model: m }`, the 1.5.5 member spelling) whose keys the chain changes is
/// re-emitted in place in flow style, its unchanged scalars copied from their source slices; every
/// other line keeps its bytes.
#[test]
fn a_flow_item_of_a_block_sequence_is_rewritten_in_place() {
    let source = "\
models:
  test-model:
    provider: mock
pools:
  pool-a:   # the one pool
    members:
      - { model: test-model }
      - { model: other, weight: 'w 2' }   # second
      - plain
";
    let mut planned = None;
    let out = patched(source, |root| {
        let Some(Value::Map(sets)) = root.get_key_mut("pools") else {
            panic!("pools")
        };
        let Some(Value::Map(set)) = sets.get_key_mut("pool-a") else {
            panic!("pool-a")
        };
        let Some(Value::Array(members)) = set.get_key_mut("members") else {
            panic!("members")
        };
        for member in members.iter_mut() {
            let Some(fields) = member.as_mapping_mut() else {
                continue;
            };
            for (key, _) in fields.iter_mut() {
                if key.as_str() == Some("model") {
                    *key = Value::from("name");
                }
            }
        }
        planned = Some(Value::Map(root.clone()));
    })
    .unwrap();
    assert_eq!(
        out,
        "\
models:
  test-model:
    provider: mock
pools:
  pool-a:   # the one pool
    members:
      - {name: test-model}
      - {name: other, weight: 'w 2'}   # second
      - plain
"
    );
    let reread: Value = yaml::from_str(&out).unwrap();
    assert!(yaml::same_tree(&reread, &planned.unwrap()), "proof one");
}

/// RULES A6 (migrate, never refuse; UPG-TRIAGE2, upgrade-1-6 job 71248: every baseline boot refused
/// VERIFY at `pools.oracle-unused.members.0`): a block mapping written as an item of a block
/// sequence (`- model: m`, the 1.5.5 member spelling) whose key the chain renames in place has that
/// key's text replaced where it is written; its value, its other keys, comments and every other
/// line keep their bytes.
#[test]
fn a_block_item_key_renamed_in_place_keeps_its_text() {
    let source = "\
pools:
  oracle-unused:
    members:
      - model: m-openai-chat
  pool-a:   # the one pool
    members:
      - model: other   # first
        weight: 'w 2'
      - tier: 1
        model: third
";
    let mut planned = None;
    let out = patched(source, |root| {
        let Some(Value::Map(sets)) = root.get_key_mut("pools") else {
            panic!("pools")
        };
        for (_, set) in sets.iter_mut() {
            let Value::Map(set) = set else { panic!("pool") };
            let Some(Value::Array(members)) = set.get_key_mut("members") else {
                panic!("members")
            };
            for member in members.iter_mut() {
                let Some(fields) = member.as_mapping_mut() else {
                    continue;
                };
                for (key, _) in fields.iter_mut() {
                    if key.as_str() == Some("model") {
                        *key = Value::from("member");
                    }
                }
            }
        }
        planned = Some(Value::Map(root.clone()));
    })
    .unwrap();
    assert_eq!(
        out,
        "\
pools:
  oracle-unused:
    members:
      - member: m-openai-chat
  pool-a:   # the one pool
    members:
      - member: other   # first
        weight: 'w 2'
      - tier: 1
        member: third
"
    );
    let reread: Value = yaml::from_str(&out).unwrap();
    assert!(yaml::same_tree(&reread, &planned.unwrap()), "proof one");
}

/// RULES A6 (migrate, never refuse; UPG-WRITER-KEEP, R32 job 72805: a 1.5.5 document refused
/// VERIFY at `models.test-model.provider`): a root the chain moves under a new parent written at
/// its place (`models:` adopted as `pools: {models: ..}`, no `pools:` before) is no rename of
/// `models` to `pools`: the moved entry's lines go, the new parent is added in block style where
/// the moved root stood, and every other line keeps its bytes, comments included.
#[test]
fn a_root_moved_under_a_new_parent_at_its_place_is_written() {
    let head = "\
providers:
  mock:
    api_key: none   # keyless
";
    let tail = "listen: x   # the data listener\n";
    let source = format!("{head}models:\n  test-model:\n    provider: mock\n{tail}");
    let mut planned = None;
    let out = patched(&source, |root| {
        let at = root
            .iter()
            .position(|(key, _)| key.as_str() == Some("models"))
            .expect("models");
        let (_, members) = root.remove(at);
        root.insert(
            at,
            (
                Value::from("pools"),
                Value::Map(vec![(Value::from("models"), members)]),
            ),
        );
        planned = Some(Value::Map(root.clone()));
    })
    .unwrap();
    let reread: Value = yaml::from_str(&out).unwrap();
    assert!(
        yaml::same_tree(&reread, &planned.unwrap()),
        "proof one: {out}"
    );
    assert!(out.starts_with(head), "{out}");
    assert!(out.ends_with(tail), "{out}");
}

/// RULES A6 (UPG-WRITER-KEEP, R32 job 72805: a stamped default-distribution document refused VERIFY
/// at `tools.authorization_servers`): a key the chain removes while it adds a new key of another
/// kind at the same position is no rename: the old entry's lines go, the new key is added in block
/// style, and every other line keeps its bytes.
#[test]
fn a_removed_key_beside_an_added_key_of_another_kind_is_written() {
    let source = "\
tools:
  canonical_uri: \"http://127.0.0.1:1/mcp\"   # the audience
  authorization_servers: [\"http://127.0.0.1:2\"]
agents: {}
";
    let mut planned = None;
    let out = patched(source, |root| {
        let Some(Value::Map(tools)) = root.get_key_mut("tools") else {
            panic!("tools")
        };
        let at = tools
            .iter()
            .position(|(key, _)| key.as_str() == Some("authorization_servers"))
            .expect("authorization_servers");
        let (_, servers) = tools.remove(at);
        tools.insert(
            at,
            (
                Value::from("servers"),
                Value::Map(vec![(Value::from("authorization_servers"), servers)]),
            ),
        );
        planned = Some(Value::Map(root.clone()));
    })
    .unwrap();
    let reread: Value = yaml::from_str(&out).unwrap();
    assert!(
        yaml::same_tree(&reread, &planned.unwrap()),
        "proof one: {out}"
    );
    assert!(
        out.starts_with("tools:\n  canonical_uri: \"http://127.0.0.1:1/mcp\"   # the audience\n"),
        "{out}"
    );
    assert!(out.ends_with("agents: {}\n"), "{out}");
}

/// RULES A6 (migrate, never refuse; LINE-T4, card R32 job 72805: a 1.5.5 document refused VERIFY at
/// `models.test-model.provider`): the chain removes root `models:` and `pools:` and adds the plane
/// block that holds them at `models:`'s position. That is a removal and an addition, not a rename
/// of `models:`: the removed entries take their lines, the block lands after `providers:`, and
/// every other line keeps its bytes.
#[test]
fn a_root_moved_into_a_plane_block_at_its_position_is_removed_and_added() {
    let source = "\
listen: x   # data
providers:
  mock:
    api_key: none
models:
  test-model:
    provider: mock
pools:
  pool-a:
    members:
      - model: test-model
";
    let before = tree_of(source);
    let planned = tree_of(
        "\
listen: x
providers:
  mock:
    api_key: none
llm:
  models:
    test-model:
      provider: mock
  pools:
    pool-a:
      members:
        - name: test-model
",
    );
    let written = rewrite(source, &before, &planned, "config.yaml").unwrap();
    assert!(yaml::same_tree(&tree_of(&written), &planned), "{written}");
    assert!(
        written.starts_with("listen: x   # data\nproviders:\n  mock:\n    api_key: none\nllm:\n"),
        "{written}"
    );
}

/// RULES A6 (LINE-T4, card R32 job 72805: the stamped default config refused VERIFY at
/// `tools.authorization_servers`): a key the chain moves into a new sibling written at its position
/// (`authorization_servers:` under `resource:`) is removed and the sibling added; the kept key and
/// its comment keep their bytes.
#[test]
fn a_key_moved_into_a_new_sibling_at_its_position_is_removed_and_added() {
    let source = "\
tools:
  canonical_uri: \"http://127.0.0.1:1/mcp\"   # the audience
  authorization_servers: [\"http://127.0.0.1:2\"]
agents: {}
";
    let before = tree_of(source);
    let planned = tree_of(
        "\
tools:
  canonical_uri: \"http://127.0.0.1:1/mcp\"
  resource:
    authorization_servers: [\"http://127.0.0.1:2\"]
agents: {}
",
    );
    let written = rewrite(source, &before, &planned, "config.yaml").unwrap();
    assert!(yaml::same_tree(&tree_of(&written), &planned), "{written}");
    assert!(
        written
            .starts_with("tools:\n  canonical_uri: \"http://127.0.0.1:1/mcp\"   # the audience\n"),
        "{written}"
    );
    assert!(written.ends_with("agents: {}\n"), "{written}");
}

// ---- rewrite: the operator's text edited to a planned tree --------------------------------------

fn tree_of(text: &str) -> yaml::Value {
    document(text).unwrap()
}

fn set(tree: &mut yaml::Value, path: &[&str], value: yaml::Value) {
    let (last, parents) = path.split_last().unwrap();
    let mut at = tree;
    for key in parents {
        at = at.as_mapping_mut().unwrap().get_key_mut(*key).unwrap();
    }
    at.as_mapping_mut().unwrap().insert_key(*last, value);
}

fn remove(tree: &mut yaml::Value, path: &[&str]) {
    let (last, parents) = path.split_last().unwrap();
    let mut at = tree;
    for key in parents {
        at = at.as_mapping_mut().unwrap().get_key_mut(*key).unwrap();
    }
    at.as_mapping_mut()
        .unwrap()
        .retain(|(key, _)| key.as_str() != Some(*last));
}

/// An unchanged tree writes the source back byte for byte.
#[test]
fn an_unchanged_tree_is_the_source() {
    let source = "# c\nlisten: x   # here\nlimits:\n  a: 1\n";
    assert_eq!(
        rewrite(source, &tree_of(source), &tree_of(source), "t").unwrap(),
        source
    );
}

/// A changed nested scalar is the only span rewritten: comments, quoting and every other line
/// stay the operator's.
#[test]
fn a_nested_change_rewrites_only_its_entry() {
    let source = "# top\nlimits:   # tuned\n  max_inbound_concurrent: 100   # old\n  request_body_max_bytes: \"1048576\"\nlisten: 0.0.0.0:8080\n";
    let mut planned = tree_of(source);
    set(
        &mut planned,
        &["limits", "max_inbound_concurrent"],
        yaml::Value::from(512u64),
    );
    assert_eq!(
        rewrite(source, &tree_of(source), &planned, "t").unwrap(),
        "# top\nlimits:   # tuned\n  max_inbound_concurrent: 512   # old\n  request_body_max_bytes: \"1048576\"\nlisten: 0.0.0.0:8080\n"
    );
}

/// Removing entries deletes exactly their lines (at any depth); trailing comments stay.
#[test]
fn a_removed_entry_takes_only_its_lines() {
    let source = "hooks:\n  a:\n    module: x\n  # about b\n  b:\n    module: y\npools:\n  hooks: [a, b]\n# end\n";
    let mut planned = tree_of(source);
    remove(&mut planned, &["hooks", "a"]);
    remove(&mut planned, &["pools"]);
    assert_eq!(
        rewrite(source, &tree_of(source), &planned, "t").unwrap(),
        "hooks:\n  # about b\n  b:\n    module: y\n# end\n"
    );
}

/// Inserted entries land after the last entry of their mapping, in the planned order, and read
/// back as planned; the source's lines are kept.
#[test]
fn inserted_entries_read_back_as_planned() {
    let source = "listen: x\nhooks:\n  a:\n    module: x\n";
    let mut planned = tree_of(source);
    set(
        &mut planned,
        &["hooks", "b"],
        tree_of("module: y\nphase: [request]\nsettings:\n  k: v\n"),
    );
    set(&mut planned, &["groups"], tree_of("G:\n  enabled: true\n"));
    let written = rewrite(source, &tree_of(source), &planned, "t").unwrap();
    assert!(written.starts_with(source), "{written}");
    assert!(yaml::same_tree(&tree_of(&written), &planned), "{written}");
    let no_newline = "listen: x";
    let mut planned = tree_of(no_newline);
    set(
        &mut planned,
        &["admin_listen"],
        yaml::Value::Text("y".to_owned()),
    );
    let written = rewrite(no_newline, &tree_of(no_newline), &planned, "t").unwrap();
    assert!(yaml::same_tree(&tree_of(&written), &planned), "{written}");
}

/// A value whose text is not a block mapping (a flow mapping, an indentless sequence beside a
/// change) is rewritten whole and reads back as planned; the untouched siblings keep their bytes.
#[test]
fn a_flow_value_is_rewritten_whole() {
    let source = "limits: {a: 1, b: 2}\npools:\n  hooks:\n  - a\n  main:\n    hooks: [x]\n";
    let mut planned = tree_of(source);
    set(&mut planned, &["limits", "a"], yaml::Value::from(5u64));
    set(
        &mut planned,
        &["pools", "main", "hooks"],
        yaml::Value::Array(vec![yaml::Value::Text("y".to_owned())]),
    );
    let written = rewrite(source, &tree_of(source), &planned, "t").unwrap();
    assert!(yaml::same_tree(&tree_of(&written), &planned), "{written}");
    assert!(
        written.contains("pools:\n  hooks:\n  - a\n  main:\n"),
        "{written}"
    );
}

/// An edit whose rewritten text does not read back as planned (here the anchor another entry
/// aliases would be lost) refuses CONFIG naming the pass (proof one); nothing is guessed.
#[test]
fn an_unplaceable_edit_is_refused() {
    let source = "base: &b\n  x: 1\nother: *b\n";
    let mut planned = tree_of(source);
    set(&mut planned, &["base", "x"], yaml::Value::from(2u64));
    let refused = rewrite(source, &tree_of(source), &planned, "the test pass").unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(refused.to_string().contains("the test pass"), "{refused}");
}
