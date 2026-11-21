// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin projection of a transport's verified admission: what the operator adapter reads off the
//! identity the admission verified, with no second verifier call. No route is rematched here; a
//! plane line is admitted by the native data chain alone (BA-F-9).

impl crate::inbound::RequestAdmission {
    /// Metadata from this same admitted identity, without a second verifier call.
    pub(crate) fn admin_who(&self) -> Option<super::AdminWho> {
        let app = self.app();
        let cap = self
            .inner
            .admitted
            .as_ref()
            .and_then(|admitted| super::module_admin_scope_cap(&app, &admitted.provider));
        super::admin_who_of(&app, self.verdict(), cap, None)
    }

    /// Project the first-hand identity through the pinned admin bindings and provider cap.
    /// This never verifies credentials again or spends replay before the admin approve step.
    #[must_use]
    pub fn admin_verdict(&self) -> super::AdminVerdict {
        let app = self.app();
        if self.inner.admitted.as_ref().is_some_and(|admitted| {
            super::admin_sender_constraint::downgraded(
                &app,
                &admitted.provider,
                self.original_headers(),
            )
        }) {
            return super::AdminVerdict {
                door: super::AdminDoor::Denied,
                claim: None,
            };
        }
        let cap = self
            .inner
            .admitted
            .as_ref()
            .and_then(|admitted| super::module_admin_scope_cap(&app, &admitted.provider));
        super::AdminVerdict {
            door: super::admin_door_of(&app, self.verdict(), cap),
            // The host admin bridge claims through claim_admin_replay after approve.
            claim: None,
        }
    }
}
