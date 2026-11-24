# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors

"""Local doubles for release smoke judges; no Docker, artifact, service, or network is used."""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("artifact_smoke", SCRIPTS / "verify-artifact.py")
artifact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifact)


class ImageSmoke(unittest.TestCase):
    def context(self):
        return types.SimpleNamespace(image="example.invalid/busbar@sha256:" + "a" * 64,
                                     spec={"platform": "linux/amd64"}, version="1.6.0")

    def test_complete_digest_is_required(self):
        ctx = self.context()
        self.assertEqual(artifact._image_ref(ctx), ctx.image)
        for ref in ("example.invalid/busbar:1.6.0", "example.invalid/busbar@sha256:a",
                    ctx.image + "0", ctx.image + "\n"):
            ctx.image = ref
            with self.assertRaises((artifact.RowFailure, AssertionError)):
                artifact._image_ref(ctx)

    def test_nonroot_checks_uid_independent_of_group(self):
        for user, accepted in (("root:65532", False), ("0:1000", False), ("000:1000", False), ("+0:1000", False), ("-0:1000", False),
                               (":1000", False), ("65532:0", True), ("worker:root", True)):
            with self.subTest(user=user), patch.object(artifact, "run", return_value=
                    subprocess.CompletedProcess([], 0, stdout=user, stderr="")):
                if accepted:
                    artifact.row_image_runs_as_nonroot(self.context())
                else:
                    with self.assertRaises(AssertionError):
                        artifact.row_image_runs_as_nonroot(self.context())

    def test_version_requires_success_and_exact_program_version(self):
        for status, output, accepted in ((0, "busbar 1.6.0\nbuild: fixture", True),
                                         (1, "busbar 1.6.0", False),
                                         (0, "busbar 1.6.0-rc.1", False),
                                         (0, "busbar 1.6.00", False),
                                         (0, "some failure mentions 1.6.0", False)):
            with self.subTest(status=status, output=output), patch.object(artifact, "_docker", return_value=
                    subprocess.CompletedProcess([], status, stdout=output, stderr="")):
                if accepted:
                    artifact.row_image_version_anchored(self.context())
                else:
                    with self.assertRaises(AssertionError):
                        artifact.row_image_version_anchored(self.context())

    def test_timed_out_docker_run_removes_its_unique_name(self):
        calls = []

        def run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[1] == "run":
                raise subprocess.TimeoutExpired(cmd, 1)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(artifact, "run", side_effect=run):
            with self.assertRaises(subprocess.TimeoutExpired):
                artifact._docker(self.context(), [self.context().image, "--version"], timeout=1)
        name = calls[0][calls[0].index("--name") + 1]
        self.assertTrue(name.startswith("busbar-verify-"))
        self.assertEqual(calls[1], ["docker", "rm", "-f", name])
        self.assertNotIn("--rm", calls[0])


class ValkeyErrors(unittest.TestCase):
    def client(self):
        # Load only the imports, argument binding, and raw() definition from the actual heredoc.
        shell = (SCRIPTS / "store-migration-fixture.sh").read_text()
        start = shell.index('import json, subprocess, sys', shell.index('    valkey)\n'))
        text = shell[start:shell.index('\nPY', start)]
        tree = ast.parse(text)
        declarations = []
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "out" for t in node.targets):
                break
            declarations.append(node)
        scope = {}
        with patch.object(sys, "argv", ["fixture", "redis://fixture-user:fixture-password@invalid/0", "", "valkey-cli"]):
            exec(compile(ast.Module(body=declarations, type_ignores=[]), "valkey-fixture", "exec"), scope)
        return scope["raw"]

    def test_nonzero_status_and_timeout_do_not_print_credentials(self):
        raw = self.client()
        for outcome in (subprocess.CompletedProcess([], 1, stdout="", stderr="fixture-password"),
                        subprocess.TimeoutExpired(["-u", "redis://fixture-password@invalid"], 1)):
            with self.subTest(outcome=type(outcome).__name__):
                kwargs = {"side_effect": outcome} if isinstance(outcome, Exception) else {"return_value": outcome}
                with patch.object(subprocess, "run", **kwargs), self.assertRaises(SystemExit) as failed:
                    raw("TYPE", "fixture-key")
                self.assertNotIn("fixture-password", str(failed.exception))
                self.assertNotIn("redis://", str(failed.exception))


if __name__ == "__main__":
    unittest.main()
