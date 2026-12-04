// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::fs;
use std::path::PathBuf;

struct FixtureKey(PathBuf);

impl Drop for FixtureKey {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

thread_local! {
    static CUSTODY: FixtureKey = {
        let id = u128::from_le_bytes(busbar_contract::crypto::random().expect("fixture directory id"));
        let dir = std::env::temp_dir().join(format!("busbar-recovery-{id:032x}"));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).expect("private fixture custody directory");
        fs::write(dir.join("key"), busbar_contract::crypto::random::<32>().expect("test recovery key")).unwrap();
        FixtureKey(dir)
    };
}

pub fn key() -> PathBuf {
    CUSTODY.with(|custody| custody.0.join("key"))
}
