// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared distribution test rig (CORE-ARCHITECTURE-DIET W0.4).

/// The shared native admin serving fixture (ADMIN-SERVED-HARNESS).
#[path = "native_admin_fixture.rs"]
pub(crate) mod native_admin;

/// Re-run the calling test alone in a child process and return its verdict.
///
/// The parent (no `$child` in the environment) re-executes this test binary with `--exact` on
/// the current test thread's name and `$child=1`, kills the child if the parent unwinds, fails
/// when the child fails, times out, or never prints `$witness`, and returns from the calling
/// test. The child (the variable set) falls through and runs the test body.
///
/// `isolated!(CHILD, WITNESS)` is an actual-root case (90 s); `isolated!(CHILD, WITNESS,
/// witness = "usage")` is an actual-root witness named "usage" (60 s).
macro_rules! isolated {
    ($child:expr, $witness:expr) => {
        if std::env::var_os($child).is_none() {
            crate::distribution::rig::run_isolated(
                $child,
                $witness,
                crate::distribution::rig::Isolation {
                    thread: "the test runner names its exact test thread",
                    spawn: "start the isolated actual-root case",
                    timeout: std::time::Duration::from_secs(90),
                    failed: "the actual-root child failed",
                    timed_out: "the actual-root child timed out",
                },
            );
            return;
        }
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .try_init();
    };
    ($child:expr, $witness:expr, witness = $noun:literal) => {
        if std::env::var_os($child).is_none() {
            crate::distribution::rig::run_isolated(
                $child,
                $witness,
                crate::distribution::rig::Isolation {
                    thread: "the test runner names its test thread",
                    spawn: "start the isolated actual-root test",
                    timeout: std::time::Duration::from_secs(60),
                    failed: concat!("the actual-root ", $noun, " witness failed"),
                    timed_out: concat!("the actual-root ", $noun, " witness timed out"),
                },
            );
            return;
        }
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .try_init();
    };
    // The child owns the process-global tracing dispatcher itself (it installs its own observer),
    // so the rig must not install the stderr formatter first.
    ($child:expr, $witness:expr, own_dispatcher) => {
        if std::env::var_os($child).is_none() {
            crate::distribution::rig::run_isolated(
                $child,
                $witness,
                crate::distribution::rig::Isolation {
                    thread: "the test runner names its exact test thread",
                    spawn: "start the isolated actual-root case",
                    timeout: std::time::Duration::from_secs(90),
                    failed: "the actual-root child failed",
                    timed_out: "the actual-root child timed out",
                },
            );
            return;
        }
    };
}

/// The messages and deadline of one isolated re-run.
pub(crate) struct Isolation {
    pub(crate) thread: &'static str,
    pub(crate) spawn: &'static str,
    pub(crate) timeout: std::time::Duration,
    pub(crate) failed: &'static str,
    pub(crate) timed_out: &'static str,
}

/// The parent side of `isolated!`: run this exact test in a child and judge it.
pub(crate) fn run_isolated(child_var: &str, witness: &str, isolation: Isolation) {
    use std::io::Read as _;
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let name = std::thread::current()
        .name()
        .expect(isolation.thread)
        .to_string();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(child_var, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect(isolation.spawn),
    );
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_string(&mut text);
            }
            text
        })
    };
    let out = drain(child.0.stdout.take().map(|p| Box::new(p) as _));
    let err = drain(child.0.stderr.take().map(|p| Box::new(p) as _));
    let until = std::time::Instant::now() + isolation.timeout;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            let output = out.join().unwrap();
            let errors = err.join().unwrap();
            assert!(
                status.success(),
                "{}: {status}: {output}\n{errors}",
                isolation.failed
            );
            assert!(
                output.contains(witness)
                    || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                "the exact child did not complete its assertions: {output}"
            );
            return;
        }
        assert!(std::time::Instant::now() < until, "{}", isolation.timed_out);
        std::thread::park_timeout(std::time::Duration::from_millis(5));
    }
}

/// Install the distribution root and stage the signed actual Store plugin in scratch `tag`.
///
/// Returns the Store module name, the plugin directory, and the Store settings.
pub(crate) fn actual_store(
    tag: &str,
) -> (String, std::path::PathBuf, busbar_contract::json::Value) {
    crate::dist_root_install::install();
    let directory = crate::root::test_plugins::scratch(tag);
    let [module] = <[String; 1]>::try_from(crate::root::test_plugins::stage(
        &directory,
        &[crate::root::test_plugins::STORE_IMAGE],
    ))
    .expect("one staged Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    (module, directory, settings)
}

/// [`actual_store`] with the separately built ws transport DROPPED INTO the same folder beside the
/// Store, the process started over that folder's `plugins:` block (`start_with_plugins`) as a node
/// whose config.yaml names the folder starts: its start prepare admits the transport, so the scheme
/// table fixed for the process is the one every later read of the same folder builds.
///
/// Returns the Store module name, the plugin directory, the Store settings and the transport's module.
pub(crate) fn actual_store_with_dropped_in_transport(
    tag: &str,
) -> (
    String,
    std::path::PathBuf,
    busbar_contract::json::Value,
    String,
) {
    let directory = crate::root::test_plugins::scratch(tag);
    let [module] = <[String; 1]>::try_from(crate::root::test_plugins::stage(
        &directory,
        &[crate::root::test_plugins::STORE_IMAGE],
    ))
    .expect("one staged Store");
    let transport = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "transport",
        "BUSBAR_TEST_TRANSPORT_WS_CDYLIB",
    );
    crate::root::test_plugins::start_with_plugins(crate::root::test_plugins::trusted_config(
        &directory,
    ));
    crate::dist_root_install::install();
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    (module, directory, settings, transport)
}

/// The served actual root: its admin address, its admin server task, and everything the served
/// deployment keeps (its node book among it).
type Served = (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    native_admin::Kept,
);

/// Boot the real root over the actual Store staged in `directory` (module `module`) from
/// `document` in the production order, and serve it on its native listeners
/// ([`native_admin::serve`]): every admin request is judged by the native admin authority.
pub(super) async fn actual_root(
    document: busbar_contract::json::Value,
    directory: &std::path::Path,
    module: &str,
) -> Served {
    use busbar_contract::json::JsonValueTrait as _;
    assert_eq!(
        document["store"]["module"].as_str(),
        Some(module),
        "the document configures the Store staged for it"
    );
    native_admin::serve(native_admin::AdminServing::new(
        document,
        crate::root::test_plugins::trusted_config(directory),
    ))
    .await
    .into_parts()
}

/// Every line the process logs at `INFO` and above, as the fmt layer prints them: for a test that
/// asserts a diagnostic code was emitted by a served deployment (whose handlers run on any runtime
/// worker). [`LogCapture::install_global`] takes the process-global dispatcher, so only an isolated
/// child that declared `own_dispatcher` may call it.
#[derive(Clone, Default)]
pub(crate) struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogCapture {
    /// Install the capture as the process-global dispatcher.
    pub(crate) fn install_global() -> Self {
        let logs = Self::default();
        let writer = logs.clone();
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(move || writer.clone())
                .finish(),
        )
        .expect("the isolated child owns the process-global dispatcher");
        tracing::callsite::rebuild_interest_cache();
        logs
    }

    /// Every line captured so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }

    /// The first captured line carrying `diagnostic`'s code; fails with everything captured when
    /// none does.
    pub(crate) fn line_with(&self, diagnostic: &busbar_kernel::diagnostics::Diagnostic) -> String {
        let banner = diagnostic.banner().to_string();
        let text = self.text();
        text.lines()
            .find(|line| line.contains(&banner))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("no line carries {banner}: {text}"))
    }
}
