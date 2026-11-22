// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The root's owners of its prepared MIN3 export pumps. Each pump appends through the kernel's
//! `BoundDisk` over the kernel binder and the host's one disk lane (tested here with the real binder).

use std::sync::Arc;

/// The exact prepared export pumps. Routing borrows their ExportCalls handles; shutdown
/// retains these concrete owners to observe worker quiescence before Store retirement.
pub(crate) struct Exports {
    pub(crate) doors:
        std::collections::BTreeMap<String, Arc<busbar_kernel::export::pump::PortDoor>>,
}

#[cfg(test)]
mod tests {
    use busbar_kernel::export::pump::{AppendBytes, AppendDenied, BoundDisk};
    use busbar_ports::binder::ConfigBinder;
    use std::sync::Arc;

    #[test]
    fn append_uses_only_its_reserved_instances_bound_destination() {
        let path = std::env::temp_dir().join(format!(
            "busbar-min3-export-bound-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let config = busbar_contract::json::to_vec(
            &busbar_contract::json::json!({"path": path.to_str().unwrap(), "keep": 0}),
        )
        .unwrap();
        let binder: Arc<dyn ConfigBinder> = Arc::new(busbar_kernel::plugin_config::Binder::new(
            Arc::default(),
            Vec::new(),
        ));
        binder.bind(41, &config, &[], &[], &[""], &[]).unwrap();
        let lane = Arc::new(busbar_kernel::host_disk::DiskLane::default());
        let own = BoundDisk::new(41, binder.clone(), lane.clone());
        let other = BoundDisk::new(42, binder.clone(), lane);
        assert_eq!(
            other.append(1, AppendBytes::Owned(b"foreign".to_vec())),
            Err(AppendDenied::Foreign)
        );
        assert_eq!(
            own.append(0, AppendBytes::Owned(b"zero".to_vec())),
            Err(AppendDenied::Foreign)
        );
        assert!(!path.exists());
        own.append(1, AppendBytes::Batch(&[b"first", b"second"]))
            .unwrap();
        own.append(1, AppendBytes::Owned(b"encoded".to_vec()))
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first\nsecond\nencoded");
        binder.unbind(41);
        assert_eq!(
            own.append(1, AppendBytes::Owned(b"retired".to_vec())),
            Err(AppendDenied::Foreign)
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first\nsecond\nencoded");
        std::fs::remove_file(path).unwrap();
    }
}
