// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub fn pick(spec: &Spec, wanted: &str) -> bool {
    spec.module == wanted
}
