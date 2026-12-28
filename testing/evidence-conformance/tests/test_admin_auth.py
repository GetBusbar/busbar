"""The rig's base config boots on 1.6.0 (no empty admin_auth) and its admin calls carry the admin token."""
import importlib.util
from pathlib import Path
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

    def test_base_config_names_the_admin_tokens_provider(self):
        provider = evidence.base_config(1, 2)["identity-providers"]["admin-tokens"]
        self.assertEqual(provider["module"], "admin-tokens")
        self.assertEqual(provider["token"], {"env": "BUSBAR_ADMIN_TOKEN"})

    def test_admin_token_is_random_per_run(self):
        self.assertGreaterEqual(len(evidence.ADMIN_TOKEN), 32)

    def test_admin_request_sends_the_bearer_token(self):
        with mock.patch.object(evidence, "request", return_value=(200, {})) as request:
            evidence.admin_request(2, "GET", "/api/v1/admin/audit/head")
        headers = request.call_args.kwargs["headers"]
        self.assertEqual(headers["authorization"], f"Bearer {evidence.ADMIN_TOKEN}")


if __name__ == "__main__":
    unittest.main()
