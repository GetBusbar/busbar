// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub async fn admit(chain: &Middleware) {
    chain.run_chain_on_request_path().await;
}
