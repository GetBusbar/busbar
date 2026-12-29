# SPDX-License-Identifier: Apache-2.0
"""python3 -I testing/oidf-conformance/test_oidf.py: the OIDF rig builds busbar's OIDC module from the
busbar-auth-oidc row of the product vector (scripts/ci-product-pins.json), fetched from the forge and
built `--features dropped-in` against this tree, exactly as scripts/test-libs.sh builds its `oidc` row."""
import json
import hashlib
import io
import os
import re
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oidf  # noqa: E402

CHECKOUT = Path(__file__).resolve().parents[2]
REV = "82b88d5f331a31124cdfccc65fa3d7e9d78fb8ab"
SDK = "c" * 40
COHORT = "d" * 40
URL = "https://github.com/GetBusbar/busbar-auth-oidc"

PLUGIN_LOCK = f'''version = 4

[[package]]
name = "busbar-auth-oidc-plugin"
version = "1.6.0"
dependencies = [
 "busbar-contract",
 "busbar-plugin-abi",
]

[[package]]
name = "busbar-contract"
version = "1.6.0"
source = "git+https://github.com/GetBusbar/busbar.git?rev={SDK}#{SDK}"

[[package]]
name = "busbar-plugin-abi"
version = "1.6.0"
source = "git+https://github.com/GetBusbar/busbar?rev={SDK}#{SDK}"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
'''
LOCK_SHA = hashlib.sha256(PLUGIN_LOCK.encode()).hexdigest()


def row(**over):
    """The busbar-auth-oidc row of scripts/ci-product-pins.json."""
    pin = {"repo": "busbar-auth-oidc", "url": URL, "commit": REV, "package": "busbar-auth-oidc-plugin",
           "kind": "auth", "alias": "oidc", "image": "libbusbar_auth_oidc_plugin.so",
           "lock_sha256": LOCK_SHA, "former_names": ["busbar-auth-oidc-plugin"], "sdk": SDK}
    pin.update(over)
    return {k: v for k, v in pin.items() if v is not None}


PIN = {"url": URL, "rev": REV, "package": "busbar-auth-oidc-plugin",
       "image": "libbusbar_auth_oidc_plugin.so", "lock_sha256": LOCK_SHA, "sdk": SDK,
       # The pack identity: the stamp names the logic crate (the row's repo), as test-libs.sh packs.
       "name": "busbar-auth-oidc", "alias": "oidc", "kind": "auth"}


def tree(root=None, products=None, crates=("busbar-contract", "busbar-plugin-abi")):
    """An engine checkout: the product vector and the crates a plugin lock reaches."""
    root = Path(root or tempfile.mkdtemp())
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    vector = {"sdk": COHORT, "products": [row()] if products is None else products}
    (root / "scripts" / "ci-product-pins.json").write_text(json.dumps(vector))
    for crate in crates:
        (root / "crates" / crate).mkdir(parents=True, exist_ok=True)
        (root / "crates" / crate / "Cargo.toml").write_text(f'[package]\nname = "{crate}"\nversion = "1.6.0"\n')
    return root


def plugin_source(destination, lock=PLUGIN_LOCK, ref=SDK):
    """The pinned plugin source as staged or fetched: manifest, pinned lock, .busbar-ref."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "Cargo.toml").write_text('[workspace]\nmembers = ["plugin"]\n')
    (destination / "Cargo.lock").write_text(lock)
    (destination / ".busbar-ref").write_text(f"{ref}\n")
    return True


class ComposeTool(unittest.TestCase):
    def test_existing_plugin_needs_no_download(self):
        with mock.patch.object(oidf, "run", return_value=0), mock.patch.object(oidf.urllib.request, "urlopen") as fetch:
            self.assertEqual(oidf.compose_command("unused", "unused"), ["docker", "compose"])
            fetch.assert_not_called()

    def test_missing_plugin_uses_only_digest_verified_run_local_binary(self):
        payload = b"official-compose-fixture"
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(oidf.platform, "system", return_value="Linux"), \
                mock.patch.object(oidf.platform, "machine", return_value="x86_64"), \
                mock.patch.dict(oidf.COMPOSE_SHA256, {"x86_64": hashlib.sha256(payload).hexdigest()}), \
                mock.patch.object(oidf.urllib.request, "urlopen", return_value=io.BytesIO(payload)) as fetch, \
                mock.patch.object(oidf, "run", side_effect=[1, 0]) as run:
            binary = str(Path(directory) / "docker-compose")
            self.assertEqual(oidf.compose_command(directory, "log"), [binary])
            self.assertEqual(Path(binary).read_bytes(), payload)
            self.assertTrue(Path(binary).stat().st_mode & 0o100)
            self.assertIn("/v2.39.4/docker-compose-linux-x86_64", fetch.call_args.args[0])
            self.assertEqual(run.call_args.args[0], [binary, "version"])

    def test_wrong_digest_is_never_executed(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(oidf.platform, "system", return_value="Linux"), \
                mock.patch.object(oidf.platform, "machine", return_value="x86_64"), \
                mock.patch.object(oidf.urllib.request, "urlopen", return_value=io.BytesIO(b"tampered")), \
                mock.patch.object(oidf, "run", return_value=1) as run:
            with self.assertRaisesRegex(oidf.Refused, "unexpected sha256"):
                oidf.compose_command(directory, "log")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_fallback_applies_to_operations_and_review_images(self):
        with mock.patch.object(oidf, "compose_file", return_value="compose.json"), \
                mock.patch.object(oidf, "run", return_value=0) as run, \
                mock.patch.object(oidf, "capture", return_value=(0, "[]", "")) as capture:
            suite = oidf.Suite("work", "pki", "source", "wheels", "log", compose=["/run/docker-compose"])
            suite.compose("down")
            suite.images("test-id")
            self.assertEqual(run.call_args.args[0][0], "/run/docker-compose")
            self.assertEqual(capture.call_args.args[0][0], "/run/docker-compose")


class ContainedPaths(unittest.TestCase):
    """Every file the rig reads or writes under a checkout or source tree is validated to stay inside it."""

    def test_a_path_inside_the_root_resolves(self):
        with tempfile.TemporaryDirectory() as directory:
            root = os.path.realpath(directory)
            self.assertEqual(oidf.inside(root, "scripts", "x.json"), os.path.join(root, "scripts", "x.json"))

    def test_escapes_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = os.path.realpath(directory)
            for parts in (("..", "etc", "passwd"), ("/etc/passwd",), ("a", "..", "..", "b")):
                with self.assertRaises(oidf.Refused):
                    oidf.inside(root, *parts)

    def test_a_symlink_out_of_the_root_is_refused(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            os.symlink(outside, os.path.join(directory, "link"))
            with self.assertRaises(oidf.Refused):
                oidf.inside(directory, "link", "Cargo.lock")


class VectorPin(unittest.TestCase):
    def test_the_pin_is_the_product_vector_row(self):
        root = tree()
        # dist/default no longer carries OIDC; a stale lock there is never read.
        (root / "dist" / "default").mkdir(parents=True)
        (root / "dist" / "default" / "Cargo.lock").write_text("version = 4\n")
        self.assertEqual(oidf.oidc_pin(str(root)), PIN)

    def test_a_row_without_its_own_sdk_takes_the_cohort(self):
        self.assertEqual(oidf.oidc_pin(str(tree(products=[row(sdk=None)])))["sdk"], COHORT)

    def test_not_exactly_one_row_is_refused(self):
        other = row(repo="busbar-auth-oauth", url="https://github.com/GetBusbar/busbar-auth-oauth")
        for products in ([], [other], [row(), row()]):
            with self.subTest(rows=len(products)), self.assertRaisesRegex(oidf.Refused, "exactly one"):
                oidf.oidc_pin(str(tree(products=products)))

    def test_a_source_off_the_forge_is_refused(self):
        for url in ("https://github.com/GetBusbar/busbar-auth-oidc",
                    "https://example.invalid/GetBusbar/busbar-auth-oidc",
                    "https://github.com/GetBusbar/busbar-auth-oauth"):
            with self.subTest(url=url), self.assertRaises(oidf.Refused):
                oidf.oidc_pin(str(tree(products=[row(url=url)])))

    def test_a_malformed_row_is_refused(self):
        for bad in ({"commit": "82b88d5"}, {"lock_sha256": "x" * 64}, {"sdk": "short"},
                    {"package": None}, {"image": None}, {"alias": None}, {"kind": None}):
            with self.subTest(bad=bad), self.assertRaises(oidf.Refused):
                oidf.oidc_pin(str(tree(products=[row(**bad)])))

    def test_an_unreadable_vector_is_refused(self):
        root = tree()
        (root / "scripts" / "ci-product-pins.json").write_text("{")
        with self.assertRaisesRegex(oidf.Refused, "ci-product-pins.json"):
            oidf.oidc_pin(str(root))

    def test_this_checkout_pins_oidc_on_the_forge(self):
        pin = oidf.oidc_pin(str(CHECKOUT))
        self.assertEqual(pin["url"], URL)
        self.assertRegex(pin["rev"], r"^[0-9a-f]{40}$")
        self.assertEqual(pin["package"], "busbar-auth-oidc-plugin")


class ContractPatches(unittest.TestCase):
    def test_every_busbar_crate_the_lock_reaches_is_patched_to_this_tree_under_both_urls(self):
        root = tree()
        expected = [f'--config=patch."{url}".{crate}.path="{root / "crates" / crate}"'
                    for crate in ("busbar-contract", "busbar-plugin-abi")
                    for url in ("https://github.com/GetBusbar/busbar",
                                "https://github.com/GetBusbar/busbar.git")]
        self.assertEqual(oidf.contract_patches(str(root), PLUGIN_LOCK), expected)

    def test_a_crate_carried_under_third_party_is_patched_too(self):
        root = tree()
        (root / "third_party" / "dimpl").mkdir(parents=True)
        (root / "third_party" / "dimpl" / "Cargo.toml").write_text('[package]\nname = "dimpl"\n')
        lock = PLUGIN_LOCK + f'\n[[package]]\nname = "dimpl"\nversion = "0.1.0"\nsource = "git+https://github.com/GetBusbar/busbar.git#{SDK}"\n'
        self.assertIn(f'--config=patch."https://github.com/GetBusbar/busbar".dimpl.path="{root / "third_party" / "dimpl"}"',
                      oidf.contract_patches(str(root), lock))

    def test_a_crate_this_tree_does_not_carry_is_refused(self):
        with self.assertRaisesRegex(oidf.Refused, "busbar-plugin-abi"):
            oidf.contract_patches(str(tree(crates=("busbar-contract",))), PLUGIN_LOCK)

    def test_a_lock_reaching_no_busbar_crate_is_refused(self):
        lock = 'version = 4\n\n[[package]]\nname = "serde"\nversion = "1.0.228"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        with self.assertRaises(oidf.Refused):
            oidf.contract_patches(str(tree()), lock)


class Stage(unittest.TestCase):
    def stage(self, root, target, **source):
        with mock.patch.object(oidf, "staged_oidc_source",
                               side_effect=lambda pin, destination: plugin_source(destination, **source)):
            return oidf.stage_oidc_module(str(root), str(target), "log", {})

    def test_the_build_is_test_libs_dropped_in_build(self):
        root, target = tree(), Path(tempfile.mkdtemp())
        argv, version = self.stage(root, target)
        source = target / "oidc-module-src" / REV[:12]
        self.assertEqual(argv, ["cargo", "build", "--manifest-path", str(source / "Cargo.toml"),
                                "-p", "busbar-auth-oidc-plugin", "--lib", "--features", "dropped-in",
                                *oidf.contract_patches(str(root), PLUGIN_LOCK),
                                "--target-dir", str(target / "oidf-oidc-plugin")])
        self.assertNotIn("--locked", argv)
        self.assertEqual(version, "1.6.0")

    def test_a_source_lock_other_than_the_pinned_lock_is_refused(self):
        with self.assertRaisesRegex(oidf.Refused, "lock"):
            self.stage(tree(), tempfile.mkdtemp(), lock=PLUGIN_LOCK + "\n")

    def test_a_source_off_the_cohort_is_refused_and_candidate_is_admitted(self):
        with self.assertRaisesRegex(oidf.Refused, "SDK"):
            self.stage(tree(), tempfile.mkdtemp(), ref="e" * 40)
        self.assertEqual(self.stage(tree(), tempfile.mkdtemp(), ref="candidate")[1], "1.6.0")

    def test_engine_green_ref_is_admitted_when_tag_matches_cohort_and_refused_otherwise(self):
        with mock.patch.object(oidf, "capture", return_value=(0, SDK + "\n", "")):
            self.assertEqual(self.stage(tree(), tempfile.mkdtemp(), ref="engine-green")[1], "1.6.0")
        # Shallow clone fallback via git ls-remote origin.
        with mock.patch.object(oidf, "native_mode", return_value=False), \
                mock.patch.object(oidf, "capture", side_effect=[
                    (1, "", ""),
                    (0, f"{SDK}\trefs/tags/engine-green\n", ""),
                ]):
            self.assertEqual(self.stage(tree(), tempfile.mkdtemp(), ref="engine-green")[1], "1.6.0")
        # Mismatched engine-green (and not an ancestor) is refused.
        with mock.patch.object(oidf, "capture", side_effect=[
            (0, "e" * 40 + "\n", ""),
            (1, "", ""),
        ]):
            with self.assertRaisesRegex(oidf.Refused, "SDK"):
                self.stage(tree(), tempfile.mkdtemp(), ref="engine-green")

    def test_the_source_is_fetched_from_the_forge_at_the_pinned_commit(self):
        root, target = tree(), Path(tempfile.mkdtemp())
        source = target / "oidc-module-src" / REV[:12]
        calls = []

        def run(argv, log, **kwargs):
            calls.append(argv)
            if "checkout" in argv:
                plugin_source(source)
            return 0

        with mock.patch.object(oidf, "staged_oidc_source", return_value=False), \
                mock.patch.object(oidf, "run", side_effect=run), \
                mock.patch.object(oidf, "capture", return_value=(0, REV + "\n", "")):
            oidf.stage_oidc_module(str(root), str(target), "log", {})
        self.assertEqual(calls[1], ["git", "-C", str(source), "fetch", "-q", "--depth", "1", URL, REV])

    def test_the_build_runs_from_this_tree_and_puts_the_pinned_lock_back(self):
        root, target = tree(), Path(tempfile.mkdtemp())
        argv, _ = self.stage(root, target)
        lock = target / "oidc-module-src" / REV[:12] / "Cargo.lock"
        for rc in (0, 101):
            def run(argv, log, **kwargs):
                self.assertEqual(kwargs["cwd"], str(root))
                lock.write_text("re-resolved by the patches")
                return rc

            with self.subTest(rc=rc), mock.patch.object(oidf, "run", side_effect=run):
                if rc:
                    with self.assertRaises(oidf.Refused):
                        oidf.build_oidc_module(str(root), argv, str(target), "log", {})
                else:
                    self.assertEqual(oidf.build_oidc_module(str(root), argv, str(target), "log", {}),
                                     oidf.subject_build.oidc_library(str(target)))
                self.assertEqual(lock.read_text(), PLUGIN_LOCK)


class Subject(unittest.TestCase):
    def record(self, result, reason=""):
        return {"control": {"ok": True}, "subject": {"modules": [("subject", "FINISHED", result, reason)]},
                "negative": {"modules": [(name, "FINISHED", "FAILED", "expected")
                                         for name in oidf.NEGATIVE_MUST_FAIL]}}

    def test_a_reasonless_skipped_module_is_a_failure(self):
        for info, results in (({"result": "SKIPPED"}, []),
                              ({"result": "SKIPPED", "summary": "  "}, [{"result": "SKIPPED", "src": "label", "msg": ""}]),
                              ({"result": "SKIPPED"}, [{"result": "FAILURE", "msg": "another condition"}])):
            reason = oidf.why(info, results)
            self.assertEqual(reason, "")
            status, armed, text = oidf.decide(self.record("SKIPPED", reason), signoff={})
            self.assertEqual((status, armed), ("fail", True))
            self.assertIn("0/1 PASSED", text)

    def test_a_suite_supplied_skip_reason_is_preserved_and_skipped_is_not_a_pass(self):
        for info, results, expected in (({"result": "SKIPPED", "summary": "not applicable to plain OAuth"}, [], "not applicable to plain OAuth"),
                                        ({"result": "SKIPPED"}, [{"result": "SKIPPED", "msg": "the suite's condition"}], "the suite's condition")):
            reason = oidf.why(info, results)
            self.assertEqual(reason, expected)
            status, _, text = oidf.decide(self.record("SKIPPED", reason), signoff={})
            self.assertEqual(status, "fail")
            self.assertIn(expected, text)

    def test_skip_handling_does_not_waive_warning_or_unsigned_review(self):
        for result in ("WARNING", "REVIEW"):
            self.assertEqual(oidf.decide(self.record(result, "suite finding"), signoff={})[0], "fail")

    def test_an_owner_signed_review_is_an_annotation_not_a_pass(self):
        record = self.record("REVIEW", "owner must inspect this page")
        record["subject"]["review_pages"] = {"subject": ["a" * 64]}
        status, _, text = oidf.decide(record, signoff={"subject": "a" * 64})
        self.assertEqual(status, "fail")
        self.assertIn("annotation, not a pass: 1 owner-signed: subject", text)
        self.assertEqual(oidf.decide(record, signoff={"subject": "b" * 64})[0], "fail")

    def test_the_subject_is_the_shipped_binary(self):
        # The root workspace's `busbar` is core alone (no transport, so no listener); the binary busbar
        # ships is the distribution's, dist/default.
        argv = oidf.subject_builds("/c", "/target")[0]
        self.assertIn("--manifest-path", argv)
        self.assertEqual(argv[argv.index("--manifest-path") + 1], "/c/dist/default/Cargo.toml")
        self.assertEqual(argv[argv.index("--bin") + 1], "busbar")
        self.assertIn("--locked", argv)
        self.assertEqual(argv[argv.index("--target-dir") + 1], "/target/dist-default")

    def test_subject_readback_requires_current_locked_build_in_tls_h2_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target, work = [root / name for name in ("source", "target", "work")]
            tree(source)
            work.mkdir()
            wrong_binary = target / "debug/busbar"
            binary = target / "dist-default/debug/busbar"
            for path in (wrong_binary, binary):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("stale artifact from another build")
            calls, cwds = [], []

            def run(argv, log, **kwargs):
                calls.append(argv)
                cwds.append(kwargs.get("cwd"))
                if argv[0] != "cargo":
                    return 0
                env = kwargs["env"]
                self.assertEqual(env["RUSTUP_TOOLCHAIN"], "1.98.0")
                self.assertEqual(env["CARGO_PROFILE_DEV_DEBUG"], "0")
                self.assertEqual(env["CARGO_BUILD_JOBS"], "1")
                self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
                self.assertEqual(env["CARGO_TARGET_DIR"], str(target))
                if len(calls) == 1:
                    self.assertEqual(argv, ["cargo", "build", "--locked", "--manifest-path",
                        str(source / "dist/default/Cargo.toml"), "--target-dir",
                        str(target / "dist-default"), "--bin", "busbar",
                        "--config", "profile.dev.package.ed25519-dalek.opt-level=3",
                        "--config", "profile.dev.package.curve25519-dalek.opt-level=3"])
                    self.assertEqual(kwargs["cwd"], str(source))
                    binary.write_text("current locked distribution")
                return 0

            def stage(pin, destination):
                self.assertEqual(pin, PIN)
                return plugin_source(destination)

            with mock.patch.dict(oidf.os.environ, {"RUSTUP_TOOLCHAIN": "1.98.0",
                    "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_BUILD_JOBS": "1"}), \
                    mock.patch.object(oidf, "native_mode", return_value=True), \
                    mock.patch.object(oidf, "run", side_effect=run), \
                    mock.patch.object(oidf, "staged_oidc_source", side_effect=stage):
                actual, plugins = oidf.build_subject(str(source), str(target), str(work), "log")
            self.assertEqual(actual, str(binary))
            self.assertEqual(Path(actual).read_text(), "current locked distribution")
            self.assertEqual(wrong_binary.read_text(), "stale artifact from another build")
            self.assertEqual(plugins, str(work / "plugins"))
            self.assertEqual(calls[1], ["cargo", "build", "--locked", "--target-dir", str(target),
                                       "-p", "busbar-plugin-loader", "--features", "pack",
                                       "--bin", "busbar-plugin-pack"])
            self.assertEqual(calls[2][-2:], ["--target-dir", str(target / "oidf-oidc-plugin")])
            self.assertEqual(calls[2][calls[2].index("--manifest-path") + 1],
                             str(target / "oidc-module-src" / REV[:12] / "Cargo.toml"))
            self.assertEqual(calls[2][4:9], ["-p", "busbar-auth-oidc-plugin", "--lib", "--features", "dropped-in"])
            self.assertEqual(cwds[2], str(source))
            self.assertEqual(calls[3][0], str(target / "debug/busbar-plugin-pack"))
            # The packer refuses a --name/--kind other than the native stamp's ("pack identity
            # assertion disagrees with the native image stamp", nightly 41553): the stamp names the
            # logic crate busbar-auth-oidc; oidc is the alias, a former_names word.
            self.assertEqual(calls[3][1:], ["pack", "--lib", oidf.subject_build.oidc_library(str(target)),
                                            "--name", "busbar-auth-oidc", "--alias", "oidc", "--kind", "auth",
                                            "--version", "1.6.0", "--publisher", "busbar-oidf-conformance",
                                            "--out", str(work / "plugins" / "oidc.tar.gz"), "--allow-unsigned"])
            self.assertEqual(len(calls), 4)

    def test_existing_binary_cannot_bypass_failed_locked_rebuild(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "dist-default/debug/busbar"
            binary.parent.mkdir(parents=True)
            binary.write_text("stale artifact")
            log = root / "build.log"
            log.write_text("current locked source refused")
            with mock.patch.object(oidf, "run", return_value=101) as run, \
                    mock.patch.object(oidf, "staged_oidc_source") as stage:
                with self.assertRaisesRegex(oidf.Refused, "current locked source refused"):
                    oidf.build_subject("/current-checkout", str(root), str(root / "work"), str(log))
            run.assert_called_once()
            stage.assert_not_called()

    def test_a_subject_that_did_not_boot_is_not_reported_as_unbuilt(self):
        record = {"control": {"ok": True}, "subject_error": "busbar exited during boot (2): x"}
        status, armed, reason = oidf.decide(record, signoff={})
        self.assertEqual((status, armed), ("fail", True))
        self.assertNotIn("could not be built", reason)
        self.assertIn("busbar exited during boot", reason)
        status, _, reason = oidf.decide({"control": {"ok": True}, "build_error": "cargo exited 101"}, signoff={})
        self.assertEqual(status, "fail")
        self.assertIn("the subject could not be built: cargo exited 101", reason)


class InstrumentFailure(unittest.TestCase):
    def test_control_without_a_module_list_is_a_recordable_instrument_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            suite = mock.Mock()
            suite.runner.return_value = (125, "docker runner failed before the official plan started")
            with self.assertRaises(oidf.Refused) as caught:
                oidf.leg_control(suite, directory)
            self.assertTrue(caught.exception.instrument)
            self.assertIn("control runner exited 125", str(caught.exception))
            self.assertIn("runner.log", str(caught.exception))
            self.assertEqual(oidf.decide({"instrument_error": str(caught.exception)})[:2],
                             ("not-run", False))


class AdminAuth(unittest.TestCase):
    """1.6.0 refuses `auth.admin_auth: []` at boot (BUSBAR-3115): the subject boots with an
    admin-tokens admin chain over a per-run random BUSBAR_ADMIN_TOKEN, as evidence.py does."""

    def config(self, directory):
        return oidf.subject_config(fapi2=False, data=1234, admin=1235, issuer="https://issuer.example",
                                   pki=directory, plugins=directory, jwks_url="https://jwks.example",
                                   clients=[], callback="https://callback.example")

    def test_generated_config_has_an_admin_tokens_admin_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "ca.pem").write_text("fixture CA")
            (Path(directory) / "oidc.tar.gz").write_bytes(b"archive")
            cfg = self.config(directory)
        self.assertEqual(cfg["auth"]["admin_auth"], ["admin-tokens"])
        self.assertEqual(cfg["auth"]["chain"], [oidf.IDP])
        self.assertEqual(cfg["identity-providers"]["admin-tokens"],
                         {"module": "admin-tokens", "token": {"env": "BUSBAR_ADMIN_TOKEN"}})
        self.assertEqual(cfg["identity-providers"][oidf.IDP]["module"], "oidc")

    def test_admin_token_is_random_per_run(self):
        self.assertRegex(oidf.ADMIN_TOKEN, r"^[0-9a-f]{64}$")

    def test_the_subject_and_its_inspection_get_the_admin_token(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "ca.pem").write_text("fixture CA")
            (Path(directory) / "oidc.tar.gz").write_bytes(b"archive")
            cfg = self.config(directory)
            with mock.patch.object(oidf, "fresh_start", return_value=["/busbar"]) as fresh, \
                    mock.patch.object(oidf.ssl, "create_default_context"), \
                    mock.patch.object(oidf.subprocess, "Popen") as popen:
                oidf.Subject("/busbar", directory, "subject", cfg, 1234)
        self.assertEqual(fresh.call_args.args[4]["BUSBAR_ADMIN_TOKEN"], oidf.ADMIN_TOKEN)
        self.assertEqual(popen.call_args.kwargs["env"]["BUSBAR_ADMIN_TOKEN"], oidf.ADMIN_TOKEN)


class FreshStartup(unittest.TestCase):
    def test_generated_config_pins_the_exact_installed_oidc_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ca.pem").write_text("fixture CA")
            archive = root / "oidc.tar.gz"
            archive.write_bytes(b"actual installed fixture archive")
            cfg = oidf.subject_config(fapi2=True, data=1234, admin=1235,
                                      issuer="https://issuer.example", pki=directory,
                                      plugins=directory, jwks_url="https://jwks.example",
                                      clients=[], callback="https://callback.example")
            self.assertEqual(cfg["plugins"]["fetch"], [{
                "url": "https://plugins.example/oidc.tar.gz",
                "sha256": oidf.sha256_file(str(archive)),
            }])
            self.assertEqual(cfg["auth"]["role_bindings"], {oidf.IDP: {oidf.SCOPE: {}}})
            self.assertEqual(cfg["issuer"]["signing_key"], {
                "module": "file", "settings": {"path": str(root / "as.key.b64")},
            })
            archive.write_bytes(b"a different archive")
            self.assertNotEqual(cfg["plugins"]["fetch"][0]["sha256"], oidf.sha256_file(str(archive)))

    def test_fresh_receipt_binds_actual_inspection_and_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            inspection = {"store_ephemeral": True, "principal_receipt_head_sha256": None,
                          "store_config_sha256": "a" * 64, "requirements": [{"actual": "requirement"}]}
            completed = mock.Mock(returncode=0, stdout=json.dumps(inspection).encode(), stderr=b"")
            with mock.patch.object(oidf.subprocess, "run", return_value=completed) as run:
                argv = oidf.fresh_start("/binary", "/config", "/providers", directory, {})
            self.assertEqual(run.call_args.args[0][-4:],
                             ["--principal-transition", "-", "--transition-action", "inspect"])
            self.assertEqual(argv[-1], "initialize-fresh-and-serve")
            receipt = json.loads(Path(argv[-3]).read_text())
            self.assertEqual(receipt["requirements"], inspection["requirements"])
            self.assertEqual(receipt["store_config_sha256"], inspection["store_config_sha256"])
            self.assertEqual(receipt["creation_evidence_sha256"],
                             oidf.sha256_file(str(Path(directory) / "creation.json")))
            self.assertTrue(receipt["exclusive_instance"])

    def test_retained_store_or_existing_baseline_cannot_be_initialized_fresh(self):
        for state in ({"store_ephemeral": False, "principal_receipt_head_sha256": None},
                      {"store_ephemeral": True, "principal_receipt_head_sha256": "existing"}):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                completed = mock.Mock(returncode=0, stdout=json.dumps(state).encode(), stderr=b"")
                with mock.patch.object(oidf.subprocess, "run", return_value=completed):
                    with self.assertRaises(oidf.Refused):
                        oidf.fresh_start("/binary", "/config", "/providers", directory, {})
                self.assertFalse((Path(directory) / "fresh.json").exists())

    def test_failed_boot_cleans_up_process_and_jwks_server(self):
        stub, subject = mock.Mock(port=42), mock.Mock()
        subject.wait.side_effect = oidf.Refused("boot refused")
        with mock.patch.object(oidf, "JwksStub", return_value=stub), \
                mock.patch.object(oidf, "subject_config", return_value={}), \
                mock.patch.object(oidf, "Subject", return_value=subject):
            with self.assertRaises(oidf.Refused):
                oidf.boot("/binary", "/work", "subject", fapi2=True, pki="/pki", plugins="/plugins",
                          jwks={}, clients=[], callback="/callback")
        subject.stop.assert_called_once()
        stub.stop.assert_called_once()

    def test_changed_inputs_do_not_reuse_a_previous_green_run(self):
        with mock.patch.object(oidf, "capture", side_effect=[(0, "a" * 40, ""), (0, "", ""),
                                                           (0, "a" * 40, ""), (0, "changed config", "")]):
            self.assertNotEqual(oidf.run_identity("/checkout"), oidf.run_identity("/checkout"))


if __name__ == "__main__":
    unittest.main()
