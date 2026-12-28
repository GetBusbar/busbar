"""The rig's base config boots on 1.6.0 (no empty admin_auth) and its admin calls carry the admin token."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).parents[1] / "evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class AdminAuth(unittest.TestCase):
    def test_base_config_has_no_empty_admin_auth(self):
        cfg = evidence.base_config(1, 2)
        self.assertEqual(cfg["config_version"], 1, "BUSBAR-9007: 1.6.0 requires config_version: 1")
        auth = cfg["auth"]
        self.assertTrue(auth["admin_auth"], "BUSBAR-3115: admin_auth: [] is refused at boot")
        self.assertEqual(auth["admin_auth"], ["admin-tokens"])
        self.assertTrue(auth["chain"], "an empty auth.chain warns BUSBAR-8014")
        self.assertEqual(
            auth["signing_key"],
            {"env": "BUSBAR_SIGNING_KEY"},
            "BUSBAR-3115: auth.chain: [keys] requires auth.signing_key",
        )

    def test_base_config_names_the_admin_tokens_provider(self):
        provider = evidence.base_config(1, 2)["identity-providers"]["admin-tokens"]
        self.assertEqual(provider["module"], "admin-tokens")
        self.assertEqual(provider["token"], {"env": "BUSBAR_ADMIN_TOKEN"})

    def test_admin_token_and_signing_key_are_random_per_run(self):
        self.assertGreaterEqual(len(evidence.ADMIN_TOKEN), 32)
        self.assertRegex(evidence.SIGNING_KEY, r"^[0-9a-f]{64}$")

    def test_busbar_passes_admin_token_and_signing_key_env(self):
        with tempfile.TemporaryDirectory() as work, \
                mock.patch.object(evidence.subprocess, "Popen") as popen:
            evidence.Busbar("/busbar", work, "audit", evidence.base_config(8000, 8001))
            popen.call_args.kwargs["stdout"].close()
        env = popen.call_args.kwargs["env"]
        self.assertEqual(env["BUSBAR_ADMIN_TOKEN"], evidence.ADMIN_TOKEN)
        self.assertEqual(env["BUSBAR_SIGNING_KEY"], evidence.SIGNING_KEY)

    def test_rbac_capped_config_has_non_empty_data_chain(self):
        issuer = mock.Mock(url="https://127.0.0.1:4444/jwks")
        with mock.patch.object(evidence.oidf, "sha256_file", return_value="a" * 64):
            full_cfg = evidence.rbac_config(8000, 8001, "/fixture/plugins", issuer,
                                            "fixture CA", "/fixture/key", {"get_keys"}, "full")
            capped_cfg = evidence.rbac_config(8000, 8001, "/fixture/plugins", issuer,
                                              "fixture CA", "/fixture/key", {"get_keys"}, None)
        self.assertEqual(full_cfg["auth"]["chain"], ["keys"])
        self.assertEqual(capped_cfg["auth"]["chain"], ["rig"],
                         "BUSBAR-8014: stamped 1.6.0 configs refuse auth.chain: []")
        self.assertEqual(full_cfg["auth"]["signing_key"], {"file": "/fixture/key"})
        self.assertEqual(capped_cfg["auth"]["signing_key"], {"file": "/fixture/key"})

    def test_admin_request_sends_the_bearer_token(self):
        with mock.patch.object(evidence, "request", return_value=(200, {})) as request:
            evidence.admin_request(2, "GET", "/api/v1/admin/audit/head")
        headers = request.call_args.kwargs["headers"]
        self.assertEqual(headers["authorization"], f"Bearer {evidence.ADMIN_TOKEN}")


if __name__ == "__main__":
    unittest.main()
