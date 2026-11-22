// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub(crate) fn install_test_seam() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(crate::install::<crate::NoConnections>);
}

/// The admin origin the default `admin_listen` (`127.0.0.1:8081`, no `admin_tls`) derives.
pub(crate) const ADMIN_ORIGIN: &str = "http://127.0.0.1:8081";

/// The deployment's `public_url` in tests: the issuer's identity.
pub(crate) const PUBLIC_URL: &str = "https://as.example.com";

/// A resource the tests' routes admit core-issued credentials on.
pub(crate) const RESOURCE: &str = "https://gw.example.com/resource/a";

/// Core's at-rest custody in tests: a fixed test key.
pub(crate) fn custody() -> busbar_kernel::governance::at_rest::AtRestKeys {
    busbar_kernel::governance::at_rest::AtRestKeys::new(&[7_u8; 32], None)
}

/// The issuer identity `cfg` validates to under [`PUBLIC_URL`].
pub(crate) fn identity(cfg: &crate::config::OauthAsCfg) -> crate::config::AsIdentity {
    crate::config::AsIdentity::from_cfg(cfg, PUBLIC_URL).expect("a valid issuer identity")
}

/// Everything a generation is built from, every precondition met: `block`, [`PUBLIC_URL`], the
/// core `store`, `resources`, `prior`, and the loopback admin origin.
pub(crate) fn awake(
    block: Option<&crate::config::OauthAsCfg>,
    resources: Vec<String>,
    prior: Option<busbar_kernel::issuer::seam::IssuerHandle>,
    store: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
) -> busbar_kernel::issuer::seam::IssuerBuild {
    busbar_kernel::issuer::seam::IssuerBuild {
        block: block.map(|cfg| {
            busbar_contract::yaml::to_value(
                cfg.authoring(&busbar_kernel::test_hooks::tokens::seal()),
            )
            .expect("the owner config serializes")
        }),
        secrets: Vec::new(),
        public_url: Some(PUBLIC_URL.to_string()),
        resources,
        prior,
        store: Some(store),
        admin_origin: Ok(ADMIN_ORIGIN.to_string()),
        custody: None,
    }
}

/// One generation built from `build` with `custody`, as core's handle, or the owner's refusal.
pub(crate) async fn built_in(
    build: busbar_kernel::issuer::seam::IssuerBuild,
    custody: Option<std::sync::Arc<crate::issuer::KeyCustody>>,
) -> Result<busbar_kernel::issuer::seam::IssuerHandle, String> {
    // As core makes it: built, then settled once with the routes' audiences.
    let resources = build.resources.clone();
    let handle = crate::issuer::seam_build::<crate::NoConnections>(
        busbar_kernel::issuer::seam::IssuerBuild { custody, ..build },
    )
    .await?;
    crate::issuer::seam_settle::<crate::NoConnections>(&handle, resources).await?;
    Ok(handle)
}

/// One generation built from `build` with [`custody`], as core's handle, or the owner's refusal.
pub(crate) async fn built(
    build: busbar_kernel::issuer::seam::IssuerBuild,
) -> Result<busbar_kernel::issuer::seam::IssuerHandle, String> {
    built_in(build, Some(std::sync::Arc::new(custody()))).await
}

/// One generation built from `build` with [`custody`], as core's handle.
pub(crate) async fn generation(
    build: busbar_kernel::issuer::seam::IssuerBuild,
) -> busbar_kernel::issuer::seam::IssuerHandle {
    built(build)
        .await
        .unwrap_or_else(|why| panic!("the generation builds: {why}"))
}

/// The public client [`code_token`] obtains its tokens as.
pub(crate) const CLIENT_ID: &str = "issuer-test-client";
const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Register [`CLIENT_ID`], a public authorization-code client allowed `read`.
pub(crate) async fn register_client(issuer: &crate::issuer::Issuer) {
    let scope = oauth_as::scope::ScopeSet::parse("read").expect("scope");
    issuer
        .server()
        .register_client(oauth_as::client::Client {
            client_id: oauth_as::client::ClientId::new(CLIENT_ID),
            auth: oauth_as::client::ClientAuth::Public,
            grant_types: vec![
                oauth_as::grant::GrantType::AuthorizationCode,
                oauth_as::grant::GrantType::RefreshToken,
            ],
            redirect_uris: vec![REDIRECT_URI.into()],
            allowed_scopes: scope.clone(),
            default_scopes: scope,
            name: None,
            registration: None,
        })
        .await
        .expect("the store registers the client");
}

/// An access token for [`CLIENT_ID`] from an operator-approved authorization code: granted for
/// `resource` (RFC 8707) or for none, and bound to the key of `proof` (RFC 9449) when one is given.
pub(crate) async fn code_token(
    issuer: &crate::issuer::Issuer,
    resource: Option<&str>,
    proof: Option<&str>,
) -> String {
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    if let Some(resource) = resource {
        pairs.push(("resource", resource));
    }
    let request = oauth_as::authorization::AuthorizationRequest::from_pairs(pairs);
    let validated = issuer
        .server()
        .validate_authorization_request(&request)
        .await
        .expect("request validates");
    let code = issuer
        .server()
        .issue_authorization_code(oauth_as::server::UserApproval::granted(
            &validated,
            "busbar-operator",
        ))
        .await
        .expect("the approved request mints a code");
    let mut context = oauth_as::server::TokenRequestContext::default();
    if let Some(proof) = proof {
        context = context.with_dpop_proof(proof);
    }
    issuer
        .server()
        .token_with_context(
            oauth_as::server::TokenRequest::AuthorizationCode {
                client_id: oauth_as::client::ClientId::new(CLIENT_ID),
                client_secret: None,
                code: code.code,
                redirect_uri: Some(REDIRECT_URI.into()),
                code_verifier: Some(VERIFIER.into()),
            },
            context,
        )
        .await
        .expect("the approved code exchanges")
        .access_token
}

/// A serving generation, held by a test as core holds it, and used as its issuer.
pub(crate) struct Serving(busbar_kernel::issuer::seam::IssuerHandle);

impl Serving {
    /// The serving generation every precondition of which holds: `block`, [`RESOURCE`] and
    /// `store`.
    pub(crate) async fn over(
        block: Option<&crate::config::OauthAsCfg>,
        store: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
    ) -> Self {
        Self::naming(block, &[RESOURCE], store).await
    }

    /// [`Serving::over`] with the routes' audiences `resources`.
    pub(crate) async fn naming(
        block: Option<&crate::config::OauthAsCfg>,
        resources: &[&str],
        store: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
    ) -> Self {
        let resources = resources.iter().map(|r| (*r).to_string()).collect();
        let handle = generation(awake(block, resources, None, store)).await;
        serving_of(&handle);
        Self(handle)
    }

    /// What core's one question gets about `fields` presented with `method` at `url`.
    pub(crate) async fn judge(
        &self,
        method: &str,
        url: &str,
        fields: &[(&str, &str)],
    ) -> busbar_kernel::issuer::seam::IssuerVerdict {
        crate::issuer::seam_judge(
            &self.0,
            busbar_kernel::issuer::seam::Presentation {
                method,
                url,
                fields,
            },
        )
        .await
    }
}

impl std::ops::Deref for Serving {
    type Target = crate::issuer::Issuer;
    fn deref(&self) -> &crate::issuer::Issuer {
        serving_of(&self.0)
    }
}

/// The serving issuer of a handle [`generation`] built, owned for the test.
pub(crate) fn serving_of(
    handle: &busbar_kernel::issuer::seam::IssuerHandle,
) -> &crate::issuer::Issuer {
    crate::issuer::serving(handle).expect("every precondition holds, so the issuer serves")
}

#[path = "tests/memory_store.rs"]
mod memory;
pub(crate) use memory::{lose_next_reply, memory_store, memory_store_on, MemoryBackend};
