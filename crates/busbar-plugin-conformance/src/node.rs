// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The cases file as plain data: a TOML document read through `toml_edit` into one small tree ([`Node`]), with
//! typed accessors that name the key path of every error, and the JSON rendering settings fixtures are handed to
//! the plugin in. Nothing here knows a plugin kind.

/// One TOML value. Tables keep their key order.
#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    /// A TOML date or time, kept as its text.
    Datetime(String),
    Array(Vec<Node>),
    Table(Vec<(String, Node)>),
}

/// A cases file error: the key path it is at and what is wrong there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub at: String,
    pub what: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.at.is_empty() {
            write!(f, "{}", self.what)
        } else {
            write!(f, "{}: {}", self.at, self.what)
        }
    }
}

pub fn error(at: &str, what: impl Into<String>) -> Error {
    Error {
        at: at.to_owned(),
        what: what.into(),
    }
}

/// Parse `text` as a TOML document into its root table.
///
/// # Errors
/// The TOML parser's message.
pub fn parse(text: &str) -> Result<Node, Error> {
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| error("", format!("not TOML: {e}")))?;
    Ok(table(doc.as_table()))
}

fn table(t: &toml_edit::Table) -> Node {
    Node::Table(
        t.iter()
            .filter_map(|(k, item)| item_node(item).map(|n| (k.to_owned(), n)))
            .collect(),
    )
}

fn item_node(item: &toml_edit::Item) -> Option<Node> {
    match item {
        toml_edit::Item::None => None,
        toml_edit::Item::Value(v) => Some(value(v)),
        toml_edit::Item::Table(t) => Some(table(t)),
        toml_edit::Item::ArrayOfTables(a) => Some(Node::Array(a.iter().map(table).collect())),
    }
}

fn value(v: &toml_edit::Value) -> Node {
    match v {
        toml_edit::Value::String(s) => Node::Str(s.value().clone()),
        toml_edit::Value::Integer(i) => Node::Int(*i.value()),
        toml_edit::Value::Float(f) => Node::Float(*f.value()),
        toml_edit::Value::Boolean(b) => Node::Bool(*b.value()),
        toml_edit::Value::Datetime(d) => Node::Datetime(d.value().to_string()),
        toml_edit::Value::Array(a) => Node::Array(a.iter().map(value).collect()),
        toml_edit::Value::InlineTable(t) => {
            Node::Table(t.iter().map(|(k, v)| (k.to_owned(), value(v))).collect())
        }
    }
}

/// `at.key`, for error paths.
pub fn join(at: &str, key: &str) -> String {
    if at.is_empty() {
        key.to_owned()
    } else {
        format!("{at}.{key}")
    }
}

/// `at[n]`, for error paths.
pub fn index(at: &str, n: usize) -> String {
    format!("{at}[{n}]")
}

impl Node {
    fn word(&self) -> &'static str {
        match self {
            Node::Str(_) => "a string",
            Node::Int(_) => "an integer",
            Node::Float(_) => "a float",
            Node::Bool(_) => "a boolean",
            Node::Datetime(_) => "a date",
            Node::Array(_) => "an array",
            Node::Table(_) => "a table",
        }
    }

    /// The member `key` of a table (None for any other node or an absent key).
    pub fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Table(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Every member key of a table that is not in `known`, as an error: a misspelt key never passes silently.
    ///
    /// # Errors
    /// The first unknown key, or a node that is not a table.
    pub fn only(&self, at: &str, known: &[&str]) -> Result<(), Error> {
        let Node::Table(members) = self else {
            return Err(error(at, format!("must be a table, is {}", self.word())));
        };
        for (k, _) in members {
            if !known.contains(&k.as_str()) {
                return Err(error(
                    &join(at, k),
                    format!("unknown key (known here: {})", known.join(", ")),
                ));
            }
        }
        Ok(())
    }

    /// # Errors
    /// A node that is not a string.
    pub fn as_str(&self, at: &str) -> Result<&str, Error> {
        match self {
            Node::Str(s) => Ok(s),
            other => Err(error(at, format!("must be a string, is {}", other.word()))),
        }
    }

    /// # Errors
    /// A node that is not a non-negative integer that fits `u64`.
    pub fn as_u64(&self, at: &str) -> Result<u64, Error> {
        match self {
            Node::Int(i) => u64::try_from(*i).map_err(|_| error(at, "must not be negative")),
            other => Err(error(
                at,
                format!("must be an integer, is {}", other.word()),
            )),
        }
    }

    /// # Errors
    /// A node that is not a boolean.
    pub fn as_bool(&self, at: &str) -> Result<bool, Error> {
        match self {
            Node::Bool(b) => Ok(*b),
            other => Err(error(at, format!("must be a boolean, is {}", other.word()))),
        }
    }

    /// # Errors
    /// A node that is not an array.
    pub fn as_array(&self, at: &str) -> Result<&[Node], Error> {
        match self {
            Node::Array(items) => Ok(items),
            other => Err(error(at, format!("must be an array, is {}", other.word()))),
        }
    }

    /// The bytes a node stands for: a string is its UTF-8 bytes; `{ hex = ".." }` is the decoded hex;
    /// `{ json = <value> }` is that value rendered as JSON text.
    ///
    /// # Errors
    /// Any other node, bad hex, or a JSON rendering error.
    pub fn as_bytes(&self, at: &str) -> Result<Vec<u8>, Error> {
        match self {
            Node::Str(s) => Ok(s.as_bytes().to_vec()),
            Node::Table(_) => {
                self.only(at, &["hex", "json"])?;
                match (self.get("hex"), self.get("json")) {
                    (Some(h), None) => {
                        let text = h.as_str(&join(at, "hex"))?;
                        let compact: String = text.split_whitespace().collect();
                        hex::decode(compact)
                            .map_err(|e| error(&join(at, "hex"), format!("not hex: {e}")))
                    }
                    (None, Some(j)) => Ok(j.to_json(&join(at, "json"))?.into_bytes()),
                    _ => Err(error(
                        at,
                        "a bytes table holds exactly one of `hex` or `json`",
                    )),
                }
            }
            other => Err(error(
                at,
                format!(
                    "must be bytes (a string, {{ hex = \"..\" }} or {{ json = .. }}), is {}",
                    other.word()
                ),
            )),
        }
    }

    /// The node as JSON text (tables keep their key order).
    ///
    /// # Errors
    /// A float that is not finite (JSON has no such number).
    pub fn to_json(&self, at: &str) -> Result<String, Error> {
        let mut out = String::new();
        self.write_json(at, &mut out)?;
        Ok(out)
    }

    fn write_json(&self, at: &str, out: &mut String) -> Result<(), Error> {
        match self {
            Node::Str(s) | Node::Datetime(s) => out.push_str(&json_string(s)),
            Node::Int(i) => out.push_str(&i.to_string()),
            Node::Float(f) => {
                if !f.is_finite() {
                    return Err(error(at, "a JSON number must be finite"));
                }
                out.push_str(&format!("{f:?}"));
            }
            Node::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Node::Array(items) => {
                out.push('[');
                for (n, item) in items.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    item.write_json(&index(at, n), out)?;
                }
                out.push(']');
            }
            Node::Table(members) => {
                out.push('{');
                for (n, (k, v)) in members.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_string(k));
                    out.push(':');
                    v.write_json(&join(at, k), out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

/// `s` as a JSON string literal.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_render_as_json_in_key_order() {
        let doc = parse("a = { z = 1, b = \"x\\\"y\", c = [true, 1.5] }\n").expect("toml");
        let a = doc.get("a").expect("a");
        assert_eq!(
            a.to_json("a").expect("json"),
            r#"{"z":1,"b":"x\"y","c":[true,1.5]}"#
        );
    }

    #[test]
    fn bytes_are_text_hex_or_json() {
        let doc = parse("t = \"ab\"\nh = { hex = \"00 ff\" }\nj = { json = { name = \"db\" } }\n")
            .expect("toml");
        assert_eq!(doc.get("t").expect("t").as_bytes("t").expect("t"), b"ab");
        assert_eq!(
            doc.get("h").expect("h").as_bytes("h").expect("h"),
            [0, 0xff]
        );
        assert_eq!(
            doc.get("j").expect("j").as_bytes("j").expect("j"),
            br#"{"name":"db"}"#
        );
        let bad = parse("b = { hex = \"zz\" }\n").expect("toml");
        assert!(bad.get("b").expect("b").as_bytes("b").is_err());
    }

    #[test]
    fn an_unknown_key_is_an_error_naming_its_path() {
        let doc = parse("[open]\nnmae = 1\n").expect("toml");
        let e = doc
            .get("open")
            .expect("open")
            .only("open", &["name"])
            .expect_err("unknown key");
        assert_eq!(e.at, "open.nmae");
    }
}
