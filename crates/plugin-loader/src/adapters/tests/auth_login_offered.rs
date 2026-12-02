// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A login step the declared login kind does not offer is refused by core and never sent: a redirect-kind
//! image is never handed LOGIN_CREDENTIAL, a credential-kind image is never handed LOGIN_BEGIN or
//! LOGIN_COMPLETE. The image is a real linked auth image counting its `login` calls; the offered step is the
//! control (it does reach the plugin).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::host_fns::HOST;
use busbar_plugin_sdk::auth::{self as abi, Marker};
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::caller::{CallStack, InstanceLimits};
use busbar_plugin_sdk::host_side::driver::{Image, Instance, InstanceParts};
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::records::{Records, Reply};
use busbar_plugin_sdk::types::{KindCode, Status};
use busbar_ports::auth::{AuthPort, LoginIn};
use busbar_ports::{CallCx, PortError};

use crate::adapters::auth::AuthAdapter;
use crate::call::kinds::auth::Proxy;
use crate::chains::DeniedNeeds;
use crate::instance::{ErrorBook, SlotRecord};

const MAX_OUT: usize = 1 << 16;

/// How many `login` calls reached the image.
static LOGIN_CALLS: AtomicUsize = AtomicUsize::new(0);

mod counting {
    use super::*;

    pub struct Counting;

    impl busbar_plugin_sdk::Auth for Counting {
        async fn login(
            &self,
            _h: &'static Host,
            _step: u32,
            _input: ChainBytes,
        ) -> Result<Reply, Fail> {
            LOGIN_CALLS.fetch_add(1, Ordering::SeqCst);
            Err(Fail::refused(refused::R_CONFIG))
        }
    }

    impl Open for Counting {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Counting)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Auth, Counting);
}

/// The counting image as an auth adapter whose instance declares `M_LOGIN` and the one login `facts` bit.
fn adapter(facts: u64) -> AuthAdapter<DeniedNeeds> {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let lease = process.slots().alloc(
        SlotRecord {
            kind: KindCode::Auth,
            name: Arc::from("login-offered"),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        },
        &crate::watchdog::describe_row(),
    );
    let admitted = Admitted::linked(&counting::PLUGIN).expect("the linked auth image admits");
    let mut out = OutLease::new(vec![0; 4096], MAX_OUT).expect("a free ACTIVE slot");
    let OpenAnswer::Done(Status::OK, Some(live)) =
        admitted.open::<Marker>(&HOST, b"{}".to_vec(), 0, &mut out)
    else {
        panic!("open answers OK with INSTANCE");
    };
    drop(out);
    let inst = Instance::new(
        InstanceParts {
            image: Arc::new(Image::Linked),
            identity: Arc::from(env!("CARGO_PKG_NAME")),
            name: Arc::from("login-offered"),
            id: 1,
            slot: lease.slot(),
            cell: Arc::clone(lease.cell()),
            epoch: lease.epoch(),
            limits: InstanceLimits::default(),
            max_out: MAX_OUT,
            methods: abi::M_LOGIN,
            facts,
            scrub: Arc::new(Scrub::new()),
            tether: Box::new(lease),
        },
        live,
    );
    let proxy = Proxy::bind(inst).expect("an auth instance");
    AuthAdapter::new(
        proxy,
        Arc::new(DeniedNeeds),
        Records::new(&[]),
        &ErrorBook::None,
    )
    .unwrap_or_else(|_| panic!("an empty describe decodes"))
}

fn cx() -> CallCx {
    CallCx {
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

fn begin() -> LoginIn<'static> {
    LoginIn::Begin {
        return_to: "/",
        redirect_uri: "https://gw.example/cb",
        state_key: "k",
        nonce: "n",
        connect: None,
        scope: None,
        challenge: None,
        prior_grant: None,
    }
}

fn complete() -> LoginIn<'static> {
    LoginIn::Complete {
        callback_query: "code=c",
        state: b"s",
        redirect_uri: "https://gw.example/cb",
        nonce: "n",
        connect: None,
    }
}

fn credential() -> LoginIn<'static> {
    LoginIn::Credential {
        username: "u",
        password: b"p",
    }
}

/// Whether `step` was refused as unsupported, and how many calls reached the image meanwhile.
fn refused_unsupported(a: &AuthAdapter<DeniedNeeds>, step: LoginIn<'_>) -> (bool, usize) {
    let before = LOGIN_CALLS.load(Ordering::SeqCst);
    let answer = futures::executor::block_on(a.login(cx(), step));
    let unsupported = matches!(
        answer,
        Err(PortError::Refused { code, .. }) if code == refused::R_UNSUPPORTED
    );
    (unsupported, LOGIN_CALLS.load(Ordering::SeqCst) - before)
}

#[test]
fn a_login_step_the_kind_does_not_offer_is_never_sent() {
    let redirect = adapter(abi::FB_LOGIN_REDIRECT);
    assert_eq!(refused_unsupported(&redirect, credential()), (true, 0));
    // The control: the redirect kind's own steps reach the image (which then answers as it likes).
    let (unsupported, calls) = refused_unsupported(&redirect, begin());
    assert!(
        !unsupported,
        "an offered step is not refused as unsupported"
    );
    assert_eq!(calls, 1);
    assert_eq!(refused_unsupported(&redirect, complete()).1, 1);

    let credential_kind = adapter(abi::FB_LOGIN_CREDENTIAL);
    assert_eq!(refused_unsupported(&credential_kind, begin()), (true, 0));
    assert_eq!(refused_unsupported(&credential_kind, complete()), (true, 0));
    let (unsupported, calls) = refused_unsupported(&credential_kind, credential());
    assert!(
        !unsupported,
        "an offered step is not refused as unsupported"
    );
    assert_eq!(calls, 1);
}
