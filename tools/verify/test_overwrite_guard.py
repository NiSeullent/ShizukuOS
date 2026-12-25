#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run overwrite_guard against small throwaway repositories."""
import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import overwrite_guard  # noqa: E402


def block(tag, count=30):
    return "".join(f"int {tag}_value_{i} = {i};\n" for i in range(count))


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        self.git("init", "-q", "-b", "main")
        self.commit("first", {"a.c": block("base"), "b.c": block("other")})
        self.fix = self.commit("fix", {"a.c": block("base") + block("fix")})

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                               *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, message, files):
        for name, text in files.items():
            Path(self.repo, name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def guard(self, base, head="HEAD"):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = overwrite_guard.main(["--repo", self.repo, "--base", base, "--head", head])
        return status, out.getvalue()

    def test_stale_copy_of_a_file_is_rejected(self):
        self.commit("publish old tree plus new work", {"a.c": block("base"), "c.c": block("new")})
        status, text = self.guard(self.fix)
        self.assertEqual(status, 1, text)
        self.assertIn("a.c", text)

    def test_stale_edit_that_also_adds_lines_is_rejected(self):
        self.commit("old file with an extra feature", {"a.c": block("base") + block("feature", 5)})
        status, text = self.guard(self.fix)
        self.assertEqual(status, 1, text)

    def test_ordinary_edit_of_recent_code_passes(self):
        edited = block("base") + block("fix").replace("int fix_value_3 = 3;", "int fix_value_3 = 33;")
        self.commit("tune one value", {"a.c": edited + block("more", 5)})
        status, text = self.guard(self.fix)
        self.assertEqual(status, 0, text)

    def test_declared_revert_passes(self):
        self.commit("back out\n\nReverts-Intentionally: a.c", {"a.c": block("base")})
        status, text = self.guard(self.fix)
        self.assertEqual(status, 0, text)

    def test_repairing_an_overwrite_passes(self):
        broken = self.commit("overwrite", {"a.c": block("base") + block("feature", 5)})
        self.commit("repair", {"a.c": block("base") + block("fix") + block("feature", 5)})
        status, text = self.guard(broken)
        self.assertEqual(status, 0, text)

    def test_branch_that_is_merely_behind_passes(self):
        self.git("checkout", "-q", "-b", "side", self.fix + "^")
        self.commit("unrelated", {"b.c": block("other") + block("side", 5)})
        status, text = self.guard("main", "side")
        self.assertEqual(status, 0, text)

    def test_conflict_markers_are_rejected(self):
        self.commit("bad merge", {"b.c": "<" * 7 + " HEAD\n" + block("other")})
        status, text = self.guard(self.fix)
        self.assertEqual(status, 1, text)
        self.assertIn("CONFLICT-MARKER b.c", text)


if __name__ == "__main__":
    unittest.main()
