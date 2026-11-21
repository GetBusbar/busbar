// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ABSENT-STORE (ABI-MIN3-INTERFACE §14): A 1.5.5 config with no `store:` block boots on the FB_EPHEMERAL store.
//!
//! The arm boots the real binary, so it runs in the distribution:
//! dist/default/tests/c_absent_store_boots_ephemeral.rs::no_store_block_boots_on_the_ephemeral_store. The
//! selection rule itself runs in busbar-migrate (tests/absent_store_tests.rs).
