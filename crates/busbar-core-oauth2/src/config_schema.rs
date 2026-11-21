// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Raw user input, owned beside OauthAsCfg. Native validation remains authoritative for URLs,
//! scope/issuer identity, PEM/secret resolution and public-key cryptography.
use serde_json::{json, Value};

fn nullable(schema: Value) -> Value {
    json!({"anyOf":[schema,{"type":"null"}],"default":null})
}
fn strings() -> Value {
    json!({"type":"array","items":{"type":"string"},"default":[]})
}
fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
}
fn ttl(max: u64, default: u64) -> Value {
    let mut value = nullable(
        json!({"type":"integer","minimum":1,"maximum":max,"x-busbar-integer-token":"unsigned"}),
    );
    value["x-busbar-effective-default"] = json!(default);
    value
}

pub(super) fn schema() -> Value {
    let mut secret = busbar_contract::secret_ref::oneof_schema();
    secret["writeOnly"] = json!(true);
    let mut jwk = object(
        json!({"kty":{"enum":["EC","RSA"]},"crv":nullable(json!({"type":"string"})),"x":nullable(json!({"type":"string"})),"y":nullable(json!({"type":"string"})),"n":nullable(json!({"type":"string"})),"e":nullable(json!({"type":"string"})),"kid":nullable(json!({"type":"string"})),"alg":nullable(json!({"type":"string"})),"d":{"type":"null","description":"Private key material is refused by the owner. Only absent/null is valid user input."}}),
        &["kty"],
    );
    jwk["additionalProperties"] = json!(true);
    jwk["x-busbar-runtime-validation"]=json!(["only EC P-256/ES256 or RSA/PS256 public keys; correct coordinate/modulus/exponent encoding","all keys of one client share one algorithm; no private d value"]);
    let client = object(
        json!({"client_id":{"type":"string"},"redirect_uris":strings(),"device_authorization":{"type":"boolean","default":false},"jwks":object(json!({"keys":{"type":"array","items":jwk,"minItems":1}}),&["keys"])}),
        &["client_id", "jwks"],
    );
    let mut schema = object(
        json!({
            "issuer":nullable(json!({"type":"string","description":"1.6-dev spelling of the issuer identity, kept so such a block loads unchanged. The identity is public_url; a value naming anything else leaves the issuer serving nothing until the two agree."})),
            "signing_key":nullable(secret),"key_id":nullable(json!({"type":"string"})),
            "default_grant":strings(),"access_token_ttl_secs":ttl(super::MAX_ACCESS_TOKEN_TTL_SECS,super::DEFAULT_ACCESS_TOKEN_TTL.as_secs()),
            "refresh_token_ttl_secs":ttl(super::MAX_REFRESH_TOKEN_TTL_SECS,super::DEFAULT_REFRESH_TOKEN_TTL.as_secs()),
            "fapi2":{"type":"boolean","default":false},"clients":{"type":"array","items":client,"default":[]}
        }),
        &[],
    );
    schema["x-busbar-settings-profile"] = json!("integer-token-v1");
    schema["x-busbar-input-owner"] = json!("busbar-core-oauth2::config::OauthAsCfg/AsIdentity");
    schema["x-busbar-runtime-validation"] = json!([
        "issuer identity is public_url (an origin with no path); a written issuer must equal it",
        "legal RFC6749 scope tokens",
        "unique nonempty client IDs, redirect URI semantics and device-grant exception",
        "public key encoding, algorithm and minimum RSA strength",
        "SecretRef resolution and ES256 signing-key decoding",
        "canonical configuration validation/current semantic security policy"
    ]);
    schema["x-busbar-edit"] = json!({"operation":"PUT /api/v1/admin/config/settings document_patch","root":"/oauth_as","source_fence":"configuration.source_revision and config ETag","private_values":"signing_key is explicit keep/set/remove/reset; sanitized configured readback is never a full replacement","activation":"follow actual mutation restart/activation receipt; configured presence alone is not live AS proof"});
    schema["description"]=json!("Optional settings of core's issuer of OAuth grants; every key has a safe default and an absent block is every default. The issuer's identity is public_url. Omitted signing_key: one key is generated for the deployment and kept in the core store sealed under core's at-rest key; with no at-rest key none is generated and nothing is issued. This is independent of identity-provider module settings and is not an admin credential issuer promise.");
    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    const PUBLIC_URL: &str = "https://gateway.example";
    #[test]
    fn oauth_authoring_schema_matches_owned_structs_and_identity_constraints() {
        let schema = schema();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for value in [
            json!({}),
            json!({"issuer":PUBLIC_URL}),
            json!({"issuer":null}),
            json!({"signing_key":{"env":"KEY"},"default_grant":["read"],"fapi2":true}),
            json!({"access_token_ttl_secs":null,"refresh_token_ttl_secs":1}),
            json!({"access_token_ttl_secs":0}),
            json!({"refresh_token_ttl_secs":31536001_u64}),
            json!({"clients":null}),
            json!({"signing_key":"literal"}),
            json!({"unknown":true}),
        ] {
            let accepted = serde_json::from_value::<super::super::OauthAsCfg>(value.clone())
                .is_ok_and(|cfg| super::super::AsIdentity::from_cfg(&cfg, PUBLIC_URL).is_ok());
            assert_eq!(validator.is_valid(&value), accepted, "{value}");
        }
        let parsed: super::super::OauthAsCfg = serde_json::from_value(json!({})).unwrap();
        let identity = super::super::AsIdentity::from_cfg(&parsed, PUBLIC_URL).unwrap();
        assert_eq!(
            schema["properties"]["access_token_ttl_secs"]["x-busbar-effective-default"],
            identity.access_token_ttl.as_secs()
        );
        assert_eq!(
            schema["properties"]["refresh_token_ttl_secs"]["x-busbar-effective-default"],
            identity.refresh_token_ttl.as_secs()
        );
    }
}
