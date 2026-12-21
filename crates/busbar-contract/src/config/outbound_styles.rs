// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's outbound binding settings (IF §12.18). A binding is `{style, settings}` in auth-KIND vocabulary: the
//! style word is opaque to core (it names whichever admitted auth image declares it as a D_OUTBOUND_STYLE item)
//! and so are the settings a serving plane states for one of its protocol words (`D_PROTOCOL_AUTH`), which core
//! hands the auth instance verbatim. `CORE_UPSTREAM_STYLES` turns an `upstreams.<name>.auth` core-vocabulary form
//! into a binding (C-STYLE-VOCAB). Nothing here names a plugin, a vendor or a protocol word.

use crate::json;

/// Style `bearer`: `Authorization: Bearer <credential>` (the `upstreams.<name>.auth: {bearer: ..}` form).
pub const BEARER: &str = "bearer";
/// Style `api-key`: `<settings.header>: <credential>` (the `upstreams.<name>.auth: {api_key: ..}` form).
pub const API_KEY: &str = "api-key";
/// Style `token-exchange`: RFC 8693 (`settings.token_url`, `resource`, `subject_token_type`).
pub const TOKEN_EXCHANGE: &str = "token-exchange";
/// The connection-grant style: the verified caller's own grant (the `connection` form's keys, stated verbatim).
pub const CONNECTION: &str = "caller-connection";

/// The class of an `upstreams.<name>.auth` core-vocabulary form, the key of [`CORE_UPSTREAM_STYLES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamForm {
    /// `bearer`: no settings.
    Bearer,
    /// `api_key`: `{header, ..}`.
    ApiKey,
    /// `token_exchange`: RFC 8693 exchange.
    TokenExchange,
    /// `connection`: the verified caller's own grant.
    Connection,
}

/// The one fixed table from an upstream form to its style word (round 21).
pub const CORE_UPSTREAM_STYLES: [(UpstreamForm, &str); 4] = [
    (UpstreamForm::Bearer, BEARER),
    (UpstreamForm::ApiKey, API_KEY),
    (UpstreamForm::TokenExchange, TOKEN_EXCHANGE),
    (UpstreamForm::Connection, CONNECTION),
];

/// The style word of an upstream form.
#[must_use]
pub fn upstream_style(form: UpstreamForm) -> &'static str {
    CORE_UPSTREAM_STYLES
        .iter()
        .find(|(k, _)| *k == form)
        .map_or("", |(_, word)| word)
}

/// The settings core writes for a binding. Key order is the document order of [`Settings::entries`]. `Debug`
/// names only the variant: some forms carry URLs (credential typecheck `printable-url`), so no field value is
/// ever formatted.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Settings {
    /// Settings core holds as a JSON object and hands to the auth instance verbatim: the ones a serving plane
    /// states for one of its protocol words (`D_PROTOCOL_AUTH`), as the plane wrote them, and the keys of an
    /// `upstreams.<n>.auth: {connection: ..}` form, as the operator wrote them (less its `credential`, plus the
    /// `resource` default, [`Settings::with_default`]). Core reads no key of it.
    Stated(Box<str>),
    /// A catalog style word's binding: the forwarded keys of the resolved provider entry (§8.6 item 2).
    Forwarded {
        /// The provider's token endpoint.
        token_url: Option<Box<str>>,
        /// The provider's scope.
        scope: Option<Box<str>>,
        /// The provider's subject token type.
        subject: Option<Box<str>>,
    },
    /// `upstreams.<n>.auth: {bearer: ..}`: no settings.
    Empty,
    /// `upstreams.<n>.auth: {api_key: {header, ..}}`.
    ApiKey {
        /// The header the key is written to.
        header: Box<str>,
    },
    /// `upstreams.<n>.auth: {token_exchange: ..}` (the subject token is the credential).
    TokenExchange {
        /// The exchange endpoint.
        token_url: Box<str>,
        /// The target resource.
        resource: Box<str>,
        /// The subject token type, when declared.
        subject_token_type: Option<Box<str>>,
    },
}

impl core::fmt::Debug for Settings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let variant = match self {
            Settings::Stated(_) => "Stated",
            Settings::Forwarded { .. } => "Forwarded",
            Settings::Empty => "Empty",
            Settings::ApiKey { .. } => "ApiKey",
            Settings::TokenExchange { .. } => "TokenExchange",
        };
        f.debug_struct("Settings")
            .field("variant", &variant)
            .finish_non_exhaustive()
    }
}

/// A JSON string literal (RFC 8259 escaping).
fn quote(s: &str) -> String {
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

fn object(entries: &[(String, String)]) -> String {
    let body: Vec<String> = entries
        .iter()
        .map(|(k, v)| format!("{}:{v}", quote(k)))
        .collect();
    format!("{{{}}}", body.join(","))
}

fn opt(out: &mut Vec<(String, String)>, key: &str, value: &Option<Box<str>>) {
    if let Some(v) = value {
        out.push((key.to_owned(), quote(v)));
    }
}

fn put(out: &mut Vec<(String, String)>, key: &str, value: String) {
    out.push((key.to_owned(), value));
}

/// Whether `text` is one JSON object (what a stated binding's settings must be).
#[must_use]
pub fn is_settings_object(text: &str) -> bool {
    json::parse_value(text.as_bytes()).is_ok_and(|value| value.as_object().is_some())
}

impl Settings {
    /// Every key of the settings, in document order, each with its canonical JSON value text. The
    /// explicit-binding fill adds the ones a binding's own settings do not hold (§12.18). A stated object that
    /// does not read as one JSON object has no entries (it is refused where it is read).
    #[must_use]
    pub fn entries(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        match self {
            Settings::Stated(text) => {
                struct DocOrderObject(Vec<(String, json::Value)>);
                impl<'de> serde::Deserialize<'de> for DocOrderObject {
                    fn deserialize<D: serde::Deserializer<'de>>(
                        deserializer: D,
                    ) -> Result<Self, D::Error> {
                        struct ObjectVisitor;
                        impl<'de> serde::de::Visitor<'de> for ObjectVisitor {
                            type Value = DocOrderObject;
                            fn expecting(
                                &self,
                                f: &mut std::fmt::Formatter<'_>,
                            ) -> std::fmt::Result {
                                f.write_str("a JSON object")
                            }
                            fn visit_map<A: serde::de::MapAccess<'de>>(
                                self,
                                mut map: A,
                            ) -> Result<Self::Value, A::Error> {
                                let mut entries = Vec::new();
                                while let Some((k, v)) = map.next_entry::<String, json::Value>()? {
                                    entries.push((k, v));
                                }
                                Ok(DocOrderObject(entries))
                            }
                        }
                        deserializer.deserialize_map(ObjectVisitor)
                    }
                }
                if let Ok(DocOrderObject(entries)) = json::parse::<DocOrderObject>(text.as_bytes())
                {
                    let keys: Vec<&str> = entries.iter().map(|(key, _)| key.as_str()).collect();
                    for (at, (key, value)) in entries.iter().enumerate() {
                        if keys[at + 1..].contains(&key.as_str()) {
                            continue;
                        }
                        if let Ok(text) = json::to_string(value) {
                            put(&mut out, key, text);
                        }
                    }
                }
            }
            Settings::Forwarded {
                token_url,
                scope,
                subject,
            } => {
                opt(&mut out, "token_url", token_url);
                opt(&mut out, "scope", scope);
                opt(&mut out, "subject", subject);
            }
            Settings::Empty => {}
            Settings::ApiKey { header } => put(&mut out, "header", quote(header)),
            Settings::TokenExchange {
                token_url,
                resource,
                subject_token_type,
            } => {
                put(&mut out, "token_url", quote(token_url));
                put(&mut out, "resource", quote(resource));
                opt(&mut out, "subject_token_type", subject_token_type);
            }
        }
        out
    }

    /// The settings with `key` added as the JSON string `value` when they do not already hold `key`: a default
    /// only core knows (a `connection` form's `resource` is its registration's own URL). A stated object that
    /// holds `key` (even as `null`), and every typed variant, is returned unchanged; a stated object that does
    /// not is rewritten in [`Settings::entries`] order with `key` last.
    #[must_use]
    pub fn with_default(self, key: &str, value: &str) -> Settings {
        match self {
            Settings::Stated(_) => {
                let mut entries = self.entries();
                if entries.iter().any(|(k, _)| k == key) || !is_settings_object(&self.to_json()) {
                    return self;
                }
                entries.push((key.to_owned(), quote(value)));
                Settings::Stated(object(&entries).into())
            }
            other => other,
        }
    }

    /// The settings object as JSON text: a stated object exactly as its plane wrote it, any other in
    /// [`Settings::entries`] order.
    #[must_use]
    pub fn to_json(&self) -> String {
        match self {
            Settings::Stated(text) => text.to_string(),
            other => object(&other.entries()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Guards that a plane's stated settings reach the auth instance byte for byte: core rewrites, reorders and
    /// interprets none of its keys (D-CORE-KNOWS-KINDS: the keys are the plane's and the auth image's).
    #[test]
    fn stated_settings_are_handed_on_verbatim() {
        let text = r#"{"z":1,"a":{"b":[true,"x"]},"m":"v"}"#;
        let settings = Settings::Stated(text.into());
        assert_eq!(settings.to_json(), text);
        let keys: Vec<String> = settings.entries().into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["z", "a", "m"]);
        let twice = Settings::Stated(r#"{"k":1,"j":2,"k":3}"#.into());
        assert_eq!(
            twice.entries(),
            [
                ("j".to_owned(), "2".to_owned()),
                ("k".to_owned(), "3".to_owned())
            ],
            "of duplicate keys the last is kept, at its own position"
        );
        assert!(is_settings_object(text));
        assert!(!is_settings_object("[1]"));
        assert!(!is_settings_object("{"));
    }

    /// Guards the default core adds to stated settings (a `connection` form's `resource`): added only when
    /// absent, escaped, and never over a stated value or into a typed variant.
    #[test]
    fn a_default_is_added_only_where_the_settings_hold_no_such_key() {
        let absent = Settings::Stated(r#"{"redirect_uri":"https://gw/cb"}"#.into());
        assert_eq!(
            absent.with_default("resource", "https://a\"b").to_json(),
            r#"{"redirect_uri":"https://gw/cb","resource":"https://a\"b"}"#
        );
        let stated = r#"{"resource":"https://kept","x":[1]}"#;
        assert_eq!(
            Settings::Stated(stated.into())
                .with_default("resource", "https://other")
                .to_json(),
            stated
        );
        assert_eq!(
            Settings::Empty.with_default("resource", "https://other"),
            Settings::Empty
        );
    }

    /// Guards the upstream form table (C-STYLE-VOCAB's two auth-oauth styles included).
    #[test]
    fn every_upstream_form_maps_to_its_core_style_word() {
        assert_eq!(upstream_style(UpstreamForm::Bearer), "bearer");
        assert_eq!(upstream_style(UpstreamForm::ApiKey), "api-key");
        assert_eq!(
            upstream_style(UpstreamForm::TokenExchange),
            "token-exchange"
        );
        assert_eq!(
            upstream_style(UpstreamForm::Connection),
            "caller-connection"
        );
    }

    /// Guards escaping of core-written text (a header name or label can never break the settings document).
    #[test]
    fn written_text_is_escaped_as_json() {
        let s = Settings::ApiKey {
            header: "a\"b\\c\n".into(),
        };
        assert_eq!(s.to_json(), r#"{"header":"a\"b\\c\n"}"#);
    }
}
