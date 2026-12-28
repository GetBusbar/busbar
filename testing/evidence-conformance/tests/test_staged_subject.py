"""Confined RBAC source intake and offline build commands; no product builds."""
import importlib.util
import os
from pathlib import Path
import hashlib
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).parents[1] / "evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

FORGE = "https://github.com/GetBusbar/busbar-auth-oidc"
LOCK = 'version = 4\n\n[[package]]\nname = "busbar-auth-oidc-plugin"\nversion = "1.6.0"\n'


def pin(rev):
    """oidf.oidc_pin: the busbar-auth-oidc row of scripts/ci-product-pins.json."""
    return {"name": "busbar-auth-oidc", "alias": "oidc", "kind": "auth",
            "url": FORGE, "rev": rev, "package": "busbar-auth-oidc-plugin",
            "image": "libbusbar_auth_oidc_plugin.so",
            "lock_sha256": hashlib.sha256(LOCK.encode()).hexdigest(), "sdk": "c" * 40}


def plugin_source(destination):
    root = Path(destination)
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text("fixture")
    (root / "Cargo.lock").write_text(LOCK)
    (root / ".busbar-ref").write_text("c" * 40 + "\n")
    return True


class StagedSubject(unittest.TestCase):
    def test_signature_optimization_is_scoped_to_functional_host_build(self):
        with mock.patch.object(evidence, "cargo_target", return_value="/unused/target"), \
                mock.patch.object(evidence, "run", return_value=0) as run:
            evidence.build_subject("unused")
        argv = run.call_args.args[0]
        self.assertEqual(argv, evidence.oidf.subject_build.busbar_argv(evidence.REPO, "/unused/target"))
        self.assertEqual(argv[:3], ["cargo", "build", "--locked"])
        self.assertEqual(argv[-4:], ["--config", "profile.dev.package.ed25519-dalek.opt-level=3",
                                    "--config", "profile.dev.package.curve25519-dalek.opt-level=3"])
        self.assertNotIn("--release", argv)
        self.assertFalse(any("debug-assertions" in arg or "overflow-checks" in arg for arg in argv))

    def test_rbac_fixtures_enable_bounded_local_telemetry_for_declared_operation(self):
        issuer = mock.Mock(url="https://127.0.0.1:4444/jwks")
        with mock.patch.object(evidence.oidf, "sha256_file", return_value="a" * 64):
            for ceiling in ("full", None):
                cfg = evidence.rbac_config(8000, 8001, "/fixture/plugins", issuer,
                                           "fixture CA", "/fixture/key", {"get_keys"}, ceiling)
                self.assertEqual(cfg["export"], {
                    "rbac-metrics": {"module": "prometheus", "settings": {"buffer_seconds": 60}}})
                provider = cfg["identity-providers"]["rig"]
                self.assertEqual(provider.get("max_admin_scope"), ceiling)
                self.assertEqual(cfg["auth"]["admin_auth"], ["rig"])
        self.assertNotIn("export", evidence.base_config(8000, 8001))

    def test_staged_oidc_uses_offline_builds_without_fetching(self):
        with tempfile.TemporaryDirectory() as directory:
            def staged(row, destination):
                self.assertEqual((row["url"], row["rev"]), (FORGE, "a" * 40))
                root = Path(destination)
                self.assertEqual(root, Path(directory) / "oidc-module-src" / ("a" * 12))
                self.assertEqual(list(root.iterdir()), [])
                return plugin_source(root)
            with mock.patch.dict(os.environ, CONFORMANCE_CAPABILITIES="manifest"), \
                    mock.patch.object(evidence, "cargo_target", return_value=directory), \
                    mock.patch.object(evidence.oidf, "oidc_pin", return_value=pin("a" * 40)), \
                    mock.patch.object(evidence.oidf, "staged_oidc_source", side_effect=staged), \
                    mock.patch.object(evidence.oidf, "contract_patches", return_value=[]), \
                    mock.patch.object(evidence, "run", return_value=0) as run, \
                    mock.patch.object(evidence.oidf, "run", return_value=0) as module_run:
                bins = evidence.build_subject("unused", oidc=True)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(module_run.call_count, 1)
                for call in run.call_args_list + module_run.call_args_list:
                    self.assertEqual(call.args[0][0], "cargo")
                    self.assertEqual(call.kwargs["env"]["CARGO_NET_OFFLINE"], "true")
                # test-libs.sh's build: the dropped-in image, from this tree's root (its .cargo/config.toml).
                self.assertEqual(module_run.call_args.args[0][4:9],
                                 ["-p", "busbar-auth-oidc-plugin", "--lib", "--features", "dropped-in"])
                self.assertEqual(module_run.call_args.kwargs["cwd"], evidence.REPO)
            self.assertEqual(bins["oidc_version"], "1.6.0")

    def test_absent_or_wrong_pinned_source_fails_before_any_build_or_fetch(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, CONFORMANCE_CAPABILITIES="manifest"), \
                mock.patch.object(evidence, "cargo_target", return_value=directory), \
                mock.patch.object(evidence.oidf, "oidc_pin", return_value=pin("a" * 40)), \
                mock.patch.object(evidence.oidf, "staged_oidc_source", side_effect=evidence.oidf.Refused("staged source mismatch")), \
                mock.patch.object(evidence, "run") as run, \
                mock.patch.object(evidence.oidf, "run") as module_run:
            with self.assertRaisesRegex(evidence.Refused, "staged source mismatch"):
                evidence.build_subject("unused", oidc=True)
            run.assert_not_called()
            module_run.assert_not_called()

    def test_every_suite_shares_one_build_of_each_subject_artefact(self):
        """oidf-oauth2 and the evidence suites build each artefact with one argv into one
        directory, so only the first suite compiles it (Cargo fingerprints flags, dirs and paths)."""
        sb = evidence.oidf.subject_build

        def staged(_pin, destination):
            return plugin_source(destination)

        with tempfile.TemporaryDirectory() as directory:
            target = directory
            oidf_calls, evidence_calls = [], []
            common = (mock.patch.object(evidence.oidf, "oidc_pin", return_value=pin("b" * 40)),
                      mock.patch.object(evidence.oidf, "staged_oidc_source", side_effect=staged),
                      mock.patch.object(evidence.oidf, "contract_patches", return_value=["--config", "patch"]))
            with common[0], common[1], common[2], \
                    mock.patch.object(evidence.oidf, "run", side_effect=lambda argv, *a, **k: oidf_calls.append(argv) or 0):
                evidence.oidf.build_subject(evidence.REPO, target, os.path.join(directory, "work"),
                                            os.path.join(directory, "oidf.log"))
            with common[0], common[1], common[2], \
                    mock.patch.object(evidence, "cargo_target", return_value=target), \
                    mock.patch.object(evidence, "run", side_effect=lambda argv, *a, **k: evidence_calls.append(argv) or 0), \
                    mock.patch.object(evidence.oidf, "run", side_effect=lambda argv, *a, **k: evidence_calls.append(argv) or 0):
                evidence.build_subject(os.path.join(directory, "rbac.log"), oidc=True)
                evidence.build_subject(os.path.join(directory, "audit.log"))
        cargo = lambda calls: sorted(map(tuple, (c for c in calls if c[0] == "cargo")))
        # oidf-oauth2 and evidence-rbac: the same three builds; evidence-audit: the busbar build.
        self.assertEqual(cargo(oidf_calls), cargo(evidence_calls[:3]))
        self.assertEqual(evidence_calls[3], sb.busbar_argv(evidence.REPO, target))
        self.assertEqual(len(set(cargo(oidf_calls))), 3)
        # subject_build.py's own CLI builds the same busbar argv.
        with mock.patch.dict(os.environ, CARGO_TARGET_DIR=target), \
                mock.patch.object(sb.subprocess, "call", return_value=0) as call, \
                mock.patch("sys.stdout"):
            self.assertEqual(sb.main(["busbar"]), 0)
        self.assertEqual(call.call_args.args[0], sb.busbar_argv(evidence.REPO, target))
        self.assertEqual(call.call_args.kwargs["cwd"], evidence.REPO)

    def test_certified_pack_skips_in_tree_packer_build_and_verifies_sha256(self):
        sb = evidence.oidf.subject_build
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subject = root / "busbar-aarch64"
            subject.write_bytes(b"subject-bytes")
            subject_sha = hashlib.sha256(b"subject-bytes").hexdigest()
            packer = root / "busbar-plugin-pack-aarch64"
            packer.write_bytes(b"packer-bytes")
            packer_sha = hashlib.sha256(b"packer-bytes").hexdigest()

            env = {
                "CONFORMANCE_CAPABILITIES": "manifest",
                "BUSBAR_CONFORMANCE_SUBJECT": str(subject),
                "BUSBAR_CONFORMANCE_SUBJECT_SHA256": subject_sha,
                "BUSBAR_CONFORMANCE_PACK": str(packer),
                "BUSBAR_CONFORMANCE_PACK_SHA256": packer_sha,
            }
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(evidence, "cargo_target", return_value=directory), \
                    mock.patch.object(evidence.oidf, "oidc_pin", return_value=pin("a" * 40)), \
                    mock.patch.object(evidence.oidf, "staged_oidc_source", side_effect=lambda _r, d: plugin_source(d)), \
                    mock.patch.object(evidence.oidf, "contract_patches", return_value=[]), \
                    mock.patch.object(evidence, "run", return_value=0) as run, \
                    mock.patch.object(evidence.oidf, "run", return_value=0) as module_run:
                self.assertEqual(sb.subject_argvs(evidence.REPO, directory, pack=True), [])
                bins = evidence.build_subject("unused", oidc=True)
                run.assert_not_called()
                self.assertEqual(module_run.call_count, 1)
                self.assertEqual(bins["busbar"], str(subject))
                self.assertEqual(bins["pack"], str(packer))

            # Tampered sha256 and symlinked packer are refused.
            with mock.patch.dict(os.environ, {
                "BUSBAR_CONFORMANCE_PACK": str(packer),
                "BUSBAR_CONFORMANCE_PACK_SHA256": "0" * 64,
            }):
                with self.assertRaisesRegex(SystemExit, "certified packer sha256"):
                    sb.certified_pack()

            link = root / "packer-link"
            link.symlink_to(packer)
            with mock.patch.dict(os.environ, {
                "BUSBAR_CONFORMANCE_PACK": str(link),
                "BUSBAR_CONFORMANCE_PACK_SHA256": packer_sha,
            }):
                with self.assertRaisesRegex(SystemExit, "certified packer is missing, indirect"):
                    sb.certified_pack()


if __name__ == "__main__":
    unittest.main()
