// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn stdout_writer_drain_distinguishes_success_failure_panic_and_timeout() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        let (tx, rx) = oneshot::channel();
        let h = thread("test-out-ok", move || {
            let _ = tx.send(Ok(()));
        })
        .expect("spawn");
        assert!(await_writer_drain(rx, h, Duration::from_secs(1))
            .await
            .is_ok());

        let (tx, rx) = oneshot::channel();
        let h = thread("test-out-err", move || {
            let _ = tx.send(Err("broken pipe".to_owned()));
        })
        .expect("spawn");
        let err = await_writer_drain(rx, h, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("broken pipe"), "{err}");

        let (tx, rx) = oneshot::channel();
        let h = thread("test-out-drop", move || {
            drop(tx);
        })
        .expect("spawn");
        let err = await_writer_drain(rx, h, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("unexpectedly"), "{err}");

        let (tx, rx) = oneshot::channel::<Result<(), String>>();
        let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
        let h = thread("test-out-timeout", move || {
            let _ = unblock_rx.recv();
            drop(tx);
        })
        .expect("spawn");
        let err = await_writer_drain(rx, h, Duration::from_millis(20))
            .await
            .unwrap_err();
        let _ = unblock_tx.send(());
        assert!(err.contains("timed out"), "{err}");
    });
}
