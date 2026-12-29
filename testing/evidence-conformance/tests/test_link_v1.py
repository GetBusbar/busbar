#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
"""Verify 1.6.0 busbar.audit.link.v1, notary_delegation, stamp.v1, and RBAC config."""
import copy
import hashlib
import importlib.util
import os
import pathlib
import secrets
import tempfile
import unittest
from unittest import mock

_HERE = pathlib.Path(__file__).parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


chain = _load("chain")
evidence = _load("evidence")


def _seal_link_v1_fixture(n_events=4):
    boot_seed = secrets.token_bytes(32)
    boot_pk = chain.ed25519.public_key(boot_seed)
    boot_kid = chain.key_id(boot_pk)

    notary_seed = secrets.token_bytes(32)
    notary_pk = chain.ed25519.public_key(notary_seed)
    notary_kid = chain.key_id(notary_pk)

    node = 42
    cert_node_seq = 2
    cert_sig_msg = b"".join([
        chain.NOTARY_DOMAIN.encode() + b"\x00",
        chain._frame("42", "number", "node"),
        chain._frame("1", "number", "seq"),
        chain._frame("", "bytes32", "prev_hash"),
        chain._frame(notary_kid, "text", "key_id"),
        chain._frame("ed25519", "text", "sig_alg"),
        chain._frame(notary_pk, "bytes", "public_key"),
    ])
    cert_sig = chain.ed25519.sign(boot_seed, cert_sig_msg).hex()
    cert = {
        "kind": "notary_key",
        "recipe": chain.NOTARY_RECORD,
        "node_seq": cert_node_seq,
        "node": str(node),
        "seq": "1",
        "linked_ms": "1798558523000",
        "prev_hash": "",
        "key_id": notary_kid,
        "sig_alg": "ed25519",
        "public_key": notary_pk.hex(),
        "signed_by": boot_kid,
        "signature": cert_sig,
    }
    cert["hash"] = chain.digest(cert)

    recs = [cert]
    stamps = []

    def make_stamp(seq, fp, nseq):
        st = {
            "node_seq": nseq,
            "node": node,
            "from": seq,
            "to": seq,
            "fingerprint": fp,
            "kind": "live",
            "sealer": node,
            "host": "test-host",
            "every": 1,
            "stamped_ms": 1798558523000 + seq,
            "down_from_ms": 0,
            "down_to_ms": 0,
            "crypto": "software",
            "sig_alg": "ed25519",
            "key_id": notary_kid,
            "key_cert": cert_node_seq,
        }
        smsg = b"".join([
            chain.STAMP_DOMAIN.encode() + b"\x00",
            chain._frame_u64(st["node"], "node"),
            chain._frame_u64(st["from"], "from"),
            chain._frame_u64(st["to"], "to"),
            chain._frame(st["fingerprint"], "bytes32", "fingerprint"),
            chain._frame(st["kind"], "text", "kind"),
            chain._frame_u64(st["sealer"], "sealer"),
            chain._frame(st["host"], "text", "host"),
            chain._frame_u64(st["every"], "every"),
            chain._frame_u64(st["stamped_ms"], "stamped_ms"),
            chain._frame_u64(st["down_from_ms"], "down_from_ms"),
            chain._frame_u64(st["down_to_ms"], "down_to_ms"),
            chain._frame(st["crypto"], "text", "crypto"),
            chain._frame(st["sig_alg"], "text", "sig_alg"),
            chain._frame(st["key_id"], "text", "key_id"),
            chain._frame_u64(st["key_cert"], "key_cert"),
        ])
        st["signature"] = chain.ed25519.sign(notary_seed, smsg).hex()
        return st

    stamps.append(make_stamp(1, cert["hash"], 3))
    prev = cert["hash"]
    for i in range(n_events):
        seq = i + 2
        r = {
            "subject_tag": "arrival",
            "subject_value": "",
            "unit_key": "0",
            "incarnation": "0",
            "op_class": "admin",
            "destination": "admin\x1f",
            "parent": "0",
            "pre_hook_head": "",
            "post_hook_head": "",
            "wall": str(1798558523 + i),
            "mono": "0",
            "node": str(node),
            "origin_kind": "request",
            "outcome": "Completed",
            "step": "",
            "finish": "Complete",
            "hook_failed": "0",
            "emission_delta": "0",
            "stale_policy": "0",
            "lines_count": "0",
            "lines": [],
            "tier_bp": "0",
            "fee_count": "0",
            "rate_card_key_present": "0",
            "rate_card_version": "",
            "bucket_chain_ref": "",
            "hold_ref": "",
            "settle_ref": "",
            "slice_ref": "",
            "lease_ref": "",
            "lease_epoch": "0",
            "policy_epoch": "0",
            "hooks_count": "0",
            "hooks": [],
            "replayed": "0",
            "children_count": "0",
            "children": [],
            "correlation_hash": "",
            "wall_ms": str(1798558523500 + i),
            "attribution": "\x1f\x1f",
            "boot_nonce": "0" * 32,
            "status": "201",
            "ttft_us": "0",
            "total_us": "0",
            "attempts_count": "0",
            "attempts": [],
            "attempts_total": "0",
            "delivery_state": "whole",
            "delivery_reason": "",
            "delivery_body_bytes": "0",
            "linked_ms": str(1798558523500 + i),
            "seq": str(seq),
            "prev_hash": prev,
            "signature": None,
            "key_id": None,
            "recipe": chain.LINK_RECIPE,
        }
        r["hash"] = chain.digest(r)
        recs.append(r)
        stamps.append(make_stamp(seq, r["hash"], 3 + seq))
        prev = r["hash"]

    top = len(recs)
    range_body = {
        "recipe": chain.LINK_RECIPE,
        "signature_domain": chain.STAMP_DOMAIN,
        "algorithm": "ed25519",
        "from": 1,
        "to": top,
        "records": recs,
        "stamps": stamps,
        "certs": [cert],
        "anchor": stamps[-1],
    }
    keys_body = {
        "recipe": chain.KEYS_V7,
        "signature_domain": chain.DOMAIN,
        "algorithm": "ed25519",
        "items": [{"key_id": boot_kid, "algorithm": "ed25519", "public_key": boot_pk.hex()}],
    }
    head_body = {
        "recipe": chain.KEYS_V7,
        "signature_domain": chain.DOMAIN,
        "algorithm": "ed25519",
        "next_seq": top + 1,
        "head": {"seq": top, "hash": recs[-1]["hash"], "signature": None, "key_id": None, "wall": 1798558523},
    }
    return range_body, keys_body, head_body


class LinkV1EvidenceTests(unittest.TestCase):
    def test_link_v1_verifies_and_refuses_all_mutations(self):
        rng, keys, head = _seal_link_v1_fixture(5)
        self.assertEqual(chain.verify(rng, keys, head, want_from=1, want_to=6), [])
        self.assertEqual(evidence.judge_mutations("link_v1", rng, keys, head, want_to=6), [])

    def test_link_v1_refuses_tampered_stamp(self):
        rng, keys, head = _seal_link_v1_fixture(4)
        bad = copy.deepcopy(rng)
        bad["stamps"][-1]["host"] = "evil-host"
        found = chain.verify(bad, keys, head, want_from=1, want_to=5)
        self.assertTrue(any("signature does not verify" in f for f in found), found)

    def test_rbac_config_uses_allow_untrusted_for_160(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as directory:
            (pathlib.Path(directory) / "oidc.tar.gz").write_bytes(b"fixture")
            issuer = mock.Mock(url="https://localhost/jwks")
            cfg = evidence.rbac_config(10001, 10002, directory, issuer, "ca", "/sk", {"get_keys"}, "full")
            self.assertTrue(cfg["plugins"]["trust"].get("allow_untrusted"))

    def test_isolation_audit_link_v1_accepts_empty_and_effect_free_404_only(self):
        self.assertEqual(evidence.isolation_audit_findings([], [], "vk_1", "obs", "obs2", link_v1=True), [])
        ok_404 = dict(op_class="", status="404", destination="", lines_count="0", lines=[],
                      fee_count="0", children_count="0", children=[], emission_delta="0",
                      hold_ref="", settle_ref="", slice_ref="", lease_ref="")
        self.assertEqual(evidence.isolation_audit_findings([], [ok_404, ok_404], "vk_1", "obs", "obs2", link_v1=True), [])
        bad_admin = dict(ok_404, op_class="admin", status="201")
        self.assertTrue(evidence.isolation_audit_findings([], [bad_admin], "vk_1", "obs", "obs2", link_v1=True))


if __name__ == "__main__":
    unittest.main()
