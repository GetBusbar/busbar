// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::process::Child;
use std::time::{Duration, Instant};

pub fn try_wait_bounded(child: &mut Child, bound: Duration) -> Result<i32, String> {
    let deadline = Instant::now() + bound;
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("cannot wait on the child: {e}"))?
        {
            return Ok(status.code().unwrap_or(-1));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("the child did not exit within {bound:?}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
