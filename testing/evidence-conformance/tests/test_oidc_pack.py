"""The capability-RBAC row packs the OIDC module under its native stamp's identity (nightly 41553:
"pack identity assertion disagrees with the native image stamp")."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).parents[1] / "evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class OidcPack(unittest.TestCase):
    def test_pack_names_the_stamp_not_the_alias(self):
        with tempfile.TemporaryDirectory() as work:
            bins = {"pack": "/t/debug/busbar-plugin-pack", "oidc": "/t/libbusbar_auth_oidc_plugin.so",
                    "oidc_version": "1.6.0"}
            with mock.patch.object(evidence, "run", return_value=0) as run:
                plugins = evidence.pack_oidc(bins, work, "log")
            argv = run.call_args.args[0]
            self.assertEqual(argv, ["/t/debug/busbar-plugin-pack", "pack", "--lib", bins["oidc"],
                                    "--name", "busbar-auth-oidc", "--alias", "oidc", "--kind", "auth",
                                    "--version", "1.6.0", "--publisher", "busbar-evidence-rbac",
                                    "--out", str(Path(plugins) / "oidc.tar.gz"), "--allow-unsigned"])


if __name__ == "__main__":
    unittest.main()
