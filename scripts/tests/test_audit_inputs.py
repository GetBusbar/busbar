# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors

"""Coverage for the checked-in audit inventory tools."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
COUNTS = "total\tengine_crates\t10\ntotal\tplugins\t5\ntotal\tall\t15\n"


class InventoryInputs(unittest.TestCase):
    def test_truncated_counts_never_report_lines_removed(self):
        with tempfile.TemporaryDirectory() as work:
            before = Path(work) / "before.tsv"
            after = Path(work) / "after.tsv"
            before.write_text(COUNTS)
            for partial in ("", COUNTS.rsplit("total", 1)[0], COUNTS.replace("15", "invalid")):
                with self.subTest(partial=partial):
                    after.write_text(partial)
                    result = subprocess.run(
                        ["sh", "ci/lean/round.sh", before, after], cwd=ROOT,
                        capture_output=True, text=True, check=False,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("REMOVED 15", result.stdout)

    def test_header_only_ledger_is_incomplete(self):
        with tempfile.TemporaryDirectory() as work:
            ledger = Path(work) / "LEDGER.tsv"
            ledger.write_text("id\ttable\trow\tcloses_by\tproof\tstate\tneeds\n")
            result = subprocess.run(
                ["sh", "ci/owed/ledger-check.sh", "HEAD", ledger], cwd=ROOT,
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)

    def test_root_layout_retains_a_test_name_with_slashes(self):
        with tempfile.TemporaryDirectory() as work:
            table = Path(work) / "TESTS.tsv"
            table.write_text("test\tfile\tfate\twhy\n(group) a/b\tcrates/example.rs\tunmounted\towed\n")
            result = subprocess.run(
                ["sh", "ci/owed/sweep.sh", "HEAD", table], cwd=ROOT,
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(result.stdout.splitlines()[1].split("\t")[:4],
                             ["(group) a/b", "crates/example.rs", "unmounted", "none-named"])
