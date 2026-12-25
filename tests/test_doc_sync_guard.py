#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Guard tests ensuring `make docs-check` stays decoupled from `make gate` and docs stay synced."""
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import gen_syscall_board  # noqa: E402


class DocSyncGuardTests(unittest.TestCase):
    def test_makefile_docs_check_is_separate_from_gate(self):
        mk = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertRegex(mk, r"(?m)^docs-check:\s*\n\tpython3 scripts/gen_syscall_board\.py --check\b")
        m_gate = re.search(r"(?ms)^gate:.*?(?=^\S|\Z)", mk)
        self.assertIsNotNone(m_gate)
        self.assertNotIn("docs-check", m_gate.group(0))
        self.assertNotIn("gen_syscall_board", m_gate.group(0))

    def test_count_security_tests_matches_discovery(self):
        discovered = unittest.TestLoader().discover(str(REPO_ROOT / "tests"), pattern="test_*.py").countTestCases()
        counted = gen_syscall_board.count_security_tests()
        self.assertEqual(counted, discovered)
        self.assertGreaterEqual(counted, 190)

    def test_gen_syscall_board_check_passes(self):
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "gen_syscall_board.py"), "--check"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("[SYSCALL BOARD OK]", r.stdout)


if __name__ == "__main__":
    unittest.main()
