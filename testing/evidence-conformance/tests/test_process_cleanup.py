"""The evidence fixture must reap an owned subject that ignores graceful shutdown."""
import importlib.util
from pathlib import Path
import os
import queue
import threading
import signal
import subprocess
import sys
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('evidence_cleanup', Path(__file__).parents[1] / 'evidence.py')
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class ProcessCleanup(unittest.TestCase):
    def test_diagnostic_copy_failure_still_removes_work(self):
        with mock.patch.object(evidence.os, 'walk', return_value=[('/work/subject', [], ['busbar.log'])]), \
             mock.patch.object(evidence.os.path, 'exists', return_value=False), \
             mock.patch.object(evidence.shutil, 'copy', side_effect=OSError('full disk')), \
             mock.patch.object(evidence.shutil, 'rmtree') as remove:
            errors = evidence.collect_diagnostics('/work', '/out')
        remove.assert_called_once_with('/work')
        self.assertEqual(len(errors), 1)
        self.assertIn('full disk', errors[0])

    def test_failed_cleanup_reports_recoverable_work_path(self):
        with mock.patch.object(evidence.os, 'walk', return_value=[]), \
             mock.patch.object(evidence.os.path, 'exists', return_value=False), \
             mock.patch.object(evidence.shutil, 'rmtree', side_effect=OSError('busy')):
            errors = evidence.collect_diagnostics('/work', '/out')
        self.assertIn('work directory retained at /work', errors[0])

    def test_forced_shutdown_reaps_the_actual_child(self):
        process = subprocess.Popen([sys.executable, '-u', '-c',
            'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '
            'print("ready", flush=True); time.sleep(60)'],
            stdout=subprocess.PIPE, text=True, start_new_session=True)
        original_wait = process.wait
        try:
            ready = queue.Queue()
            threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
            self.assertEqual(ready.get(timeout=2).strip(), 'ready')
            subject = evidence.Busbar.__new__(evidence.Busbar)
            subject.proc = process
            # Exercise the real timeout and SIGKILL without spending the full grace interval.
            def bounded_wait(timeout=None):
                return original_wait(timeout=0.1 if timeout == 15 else timeout)
            with mock.patch.object(process, 'wait', side_effect=bounded_wait):
                subject.stop()
            self.assertEqual(process.returncode, -signal.SIGKILL)
            with self.assertRaises(ChildProcessError):
                os.waitpid(process.pid, os.WNOHANG)
        finally:
            if process.poll() is None:
                process.kill()
            original_wait(timeout=5)
            process.stdout.close()


if __name__ == '__main__':
    unittest.main()
