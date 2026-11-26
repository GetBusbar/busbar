"""Startup diagnostics survive private-work cleanup without fixture credentials."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

import zap


class StartupFailure(unittest.TestCase):
    def runner(self, root, code):
        runtime = root / "runtime"
        runtime.mkdir()
        (runtime / "xml").mkdir()
        (runtime / "xml/config.xml").write_text("<config><default>retained</default></config>")
        (runtime / "xml/config.xml").chmod(0o444)
        java = root / "java"
        java.write_text(
            "#!" + sys.executable + "\n"
            "import sys, time\n"
            "if '-version' in sys.argv: sys.exit(0)\n" + code
        )
        java.chmod(0o700)
        runner = zap.ExternalRBAC(root / "private", root / "reports")

        def bootstrap(work):
            work.mkdir(parents=True)
            return runtime, java

        return runner, bootstrap

    def test_exited_process_diagnostic_survives_cleanup_and_redacts_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, bootstrap = self.runner(
                root,
                "key=next(a.split('=',1)[1] for a in sys.argv if a.startswith('api.key='))\n"
                "print('api.key=' + key, file=sys.stderr)\n"
                "print('echo ' + key, file=sys.stderr)\n"
                "print('Authorization: Bearer credential', file=sys.stderr)\n"
                "print('java.nio.file.AccessDeniedException: /fixture/path', file=sys.stderr)\n"
                "sys.exit(23)\n",
            )
            captured = io.StringIO()
            with mock.patch.object(zap, "bootstrap", bootstrap), \
                    mock.patch.object(zap, "Credentials") as credentials, \
                    contextlib.redirect_stderr(captured):
                with self.assertRaisesRegex(zap.Refused, "exited during startup"):
                    runner.__enter__()
                credentials.assert_not_called()
            diagnostic = json.loads((runner.output / "startup-failure.json").read_text())
            self.assertEqual(diagnostic["exit_code"], 23)
            self.assertIn("AccessDeniedException", diagnostic["tail"])
            self.assertNotIn(runner.key, captured.getvalue())
            self.assertNotIn("Bearer credential", captured.getvalue())
            self.assertIn("ZAP_STARTUP_FAILURE ", captured.getvalue())
            self.assertFalse(runner.work.exists())
            self.assertEqual(runner.proc.returncode, 23)

    def test_readonly_runtime_default_becomes_private_writable_home_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, bootstrap = self.runner(
                root,
                "import pathlib, shutil, stat, xml.etree.ElementTree as ET\n"
                "home=pathlib.Path(sys.argv[sys.argv.index('-dir')+1])\n"
                "home.mkdir(exist_ok=True)\n"
                "config=home/'config.xml'\n"
                "if not config.exists(): shutil.copy2(pathlib.Path.cwd()/'xml/config.xml', config)\n"
                "if stat.S_IMODE(config.stat().st_mode) != 0o600: sys.exit(67)\n"
                "if stat.S_IMODE(home.stat().st_mode) != 0o700: sys.exit(68)\n"
                "tree=ET.parse(config)\n"
                "if tree.findtext('version') != '20017000': sys.exit(69)\n"
                "if tree.findtext('default') != 'retained': sys.exit(70)\n"
                "tree.getroot().set('saved', 'true')\n"
                "tree.write(config)\n"
                "print('private config save succeeded', flush=True)\n"
                "sys.exit(23)\n",
            )
            source = root / "runtime/xml/config.xml"
            original = source.read_bytes()
            with mock.patch.object(zap, "bootstrap", bootstrap), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(zap.Refused, "exited during startup"):
                    runner.__enter__()
            diagnostic = json.loads((runner.output / "startup-failure.json").read_text())
            self.assertEqual(diagnostic["exit_code"], 23)
            self.assertIn("private config save succeeded", diagnostic["tail"])
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(source.stat().st_mode & 0o777, 0o444)
            self.assertFalse(runner.work.exists())

    def test_deadline_diagnostic_is_bounded_and_child_is_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, bootstrap = self.runner(root, "time.sleep(30)\n")

            def api(*args):
                # A large, unterminated first line must not escape the tail cap.
                runner.stream.write(b"sensitive-prefix" + b"x" * 100000 + b"\n")
                runner.stream.write(b"startup waiting for fixture\n")
                runner.stream.flush()
                runner.deadline = time.monotonic() - 1
                raise zap.Refused("not ready")

            runner.deadline = time.monotonic() - 1
            captured = io.StringIO()
            with mock.patch.object(zap, "bootstrap", bootstrap), \
                    mock.patch.object(runner, "api", api), \
                    contextlib.redirect_stderr(captured):
                with self.assertRaisesRegex(zap.Refused, "startup deadline exceeded"):
                    runner.__enter__()
            diagnostic = json.loads((runner.output / "startup-failure.json").read_text())
            self.assertEqual(diagnostic["reason"], "startup-deadline-exceeded")
            self.assertIsNone(diagnostic["exit_code"])
            self.assertGreater(diagnostic["log_bytes"], 100000)
            self.assertEqual(diagnostic["tail"], "startup waiting for fixture")
            self.assertLess(len(captured.getvalue()), 20000)
            self.assertIsNotNone(runner.proc.returncode)
            self.assertFalse(runner.work.exists())


# A stand-in ZAP that binds its API port only after a delay, as the real JVM does: until then every
# startup probe is refused at the transport.
SLOW_ZAP = (
    "import http.server, json\n"
    "port=int(sys.argv[sys.argv.index('-port')+1])\n"
    "time.sleep(0.8)\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def do_POST(self):\n"
    "        self.rfile.read(int(self.headers.get('content-length') or 0))\n"
    "        ok = self.path == '/JSON/core/view/version/'\n"
    "        body = json.dumps({'version': '2.17.0'} if ok else {'code': 'fixture_stop'}).encode()\n"
    "        self.send_response(200)\n"
    "        self.send_header('content-type', 'application/json')\n"
    "        self.send_header('content-length', str(len(body)))\n"
    "        self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    def log_message(self, *_):\n"
    "        pass\n"
    "http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()\n"
)


class StartupProbe(unittest.TestCase):
    """Nightly 41553: ten ZAP_API_FAILURE lines (startup_probe true) and an api-failure.json were
    published while the probe was only waiting for ZAP to bind, and the row read as a ZAP failure."""

    runner = StartupFailure.runner

    def test_waiting_for_zap_to_bind_is_not_an_api_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, bootstrap = self.runner(root, SLOW_ZAP)
            captured = io.StringIO()
            with mock.patch.object(zap, "bootstrap", bootstrap), \
                    contextlib.redirect_stderr(captured):
                # Startup got past the version probe: the next call is the fixture's stop.
                with self.assertRaisesRegex(zap.Refused, "installedAddons: fixture_stop"):
                    runner.__enter__()
            self.assertNotIn("ZAP_API_FAILURE", captured.getvalue())
            self.assertFalse((runner.output / "api-failure.json").exists())
            self.assertFalse((runner.output / "startup-failure.json").exists())
            self.assertIsNotNone(runner.proc.returncode)

    def test_a_zap_that_never_binds_is_one_startup_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner, bootstrap = self.runner(root, "time.sleep(30)\n")
            runner.deadline = time.monotonic() + 1.5
            captured = io.StringIO()
            with mock.patch.object(zap, "bootstrap", bootstrap), \
                    contextlib.redirect_stderr(captured):
                with self.assertRaisesRegex(zap.Refused, "startup deadline exceeded"):
                    runner.__enter__()
            diagnostic = json.loads((runner.output / "startup-failure.json").read_text())
            self.assertEqual(diagnostic["reason"], "startup-deadline-exceeded")
            self.assertGreater(diagnostic["probe_failures"], 0)
            self.assertEqual(diagnostic["last_probe_error_class"], "URLError")
            self.assertNotIn("ZAP_API_FAILURE", captured.getvalue())
            self.assertEqual(captured.getvalue().count("ZAP_STARTUP_FAILURE "), 1)
            self.assertFalse((runner.output / "api-failure.json").exists())


if __name__ == "__main__":
    unittest.main()
