# Copyright 2026 Chainguard, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests mono_write_scopes.py against policy directories built per case."""

import datetime
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mono_write_scopes  # noqa: E402

TODAY = datetime.date(2027, 1, 15)
WRITER = """\
issuer: https://accounts.google.com
subject: "1"
permissions:
  contents: write
  issues: read
{scope}
"""
LISTED = """\
write:
  bot:
    grants: ["contents: write"]
    reason: Pushes the bot's branch.
"""


class CheckTest(unittest.TestCase):
    def run_check(self, policies, allowlist, today=TODAY):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in policies.items():
                (root / f"{name}.sts.yaml").write_text(textwrap.dedent(text))
            allow = root / "mono-write-scopes.yaml"
            allow.write_text(textwrap.dedent(allowlist))
            return mono_write_scopes.check(root, allow, today)

    def test_scopes_that_reach_mono_need_an_entry(self):
        for name, scope in [
            ("names mono", "repositories: [stereo, mono]"),
            ("names mono in another case", "repositories: [Mono]"),
            ("names no repositories", ""),
            ("an empty repositories list", "repositories: []"),
            ("mono's repository ID", "repository_ids: [1, 411469677]"),
            ("the caller's repository", "caller_repository: true"),
        ]:
            with self.subTest(name):
                errors, _ = self.run_check({"bot": WRITER.format(scope=scope)}, "write: {}\n")
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("bot can grant contents: write on mono", errors[0][1])
                errors, _ = self.run_check({"bot": WRITER.format(scope=scope)}, LISTED)
                self.assertEqual(errors, [])

    def test_ignores_policies_that_cant_write_to_mono(self):
        for name, policy in [
            ("other repositories", WRITER.format(scope="repositories: [stereo]")),
            ("other repository IDs", WRITER.format(scope="repository_ids: [1, 2]")),
            ("read only", "issuer: x\nsubject: '1'\npermissions:\n  contents: read\n"),
        ]:
            with self.subTest(name):
                errors, warnings = self.run_check({"bot": policy}, "write: {}\n")
                self.assertEqual((errors, warnings), ([], []))

    def test_admin_counts_as_write(self):
        policy = "issuer: x\nsubject: '1'\npermissions:\n  administration: admin\n"
        errors, _ = self.run_check({"bot": policy}, "write: {}\n")
        self.assertEqual(len(errors), 1)

    def test_grants_must_match(self):
        policy = WRITER.format(scope="repositories: [mono]").replace("issues: read", "workflows: write")
        errors, _ = self.run_check({"bot": policy}, LISTED)
        self.assertEqual(len(errors), 1)
        self.assertIn("but its policy grants", errors[0][1])

    def test_entries_need_a_reason_or_a_dated_grandfather(self):
        policy = {"bot": WRITER.format(scope="repositories: [mono]")}
        for name, entry, want in [
            ("reason", "reason: x", None),
            ("grandfathered until a later day", "grandfathered: x\n    until: '2027-03-31'", None),
            ("grandfathered on its last day", "grandfathered: x\n    until: '2027-01-15'", None),
            ("neither", "", "needs a reason"),
            ("both", "reason: x\n    grandfathered: x\n    until: '2027-03-31'", "both reason and grandfathered"),
            ("grandfathered with no date", "grandfathered: x", "no until date"),
            ("expired", "grandfathered: x\n    until: '2027-01-14'", "expired on 2027-01-14"),
            ("expired with a reason", "reason: x\n    until: '2027-01-14'", "expired on 2027-01-14"),
            ("bad date", "grandfathered: x\n    until: soon", "not YYYY-MM-DD"),
        ]:
            with self.subTest(name):
                allowlist = f'write:\n  bot:\n    grants: ["contents: write"]\n    {entry}\n'
                errors, _ = self.run_check(policy, allowlist)
                if want is None:
                    self.assertEqual(errors, [])
                else:
                    self.assertTrue(any(want in m for _, m in errors), errors)

    def test_stale_entry_warns(self):
        errors, warnings = self.run_check({"bot": WRITER.format(scope="repositories: [stereo]")}, LISTED)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("no longer grants", warnings[0][1])


class MainTest(unittest.TestCase):
    def test_exit_code_and_escaped_annotations(self):
        script = Path(mono_write_scopes.__file__)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "50%.sts.yaml").write_text(WRITER.format(scope=""))
            allow = root / "mono-write-scopes.yaml"
            allow.write_text("write: {}\n")
            result = subprocess.run([sys.executable, str(script), str(root), str(allow), "2027-01-15"],
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error file=", result.stdout)
        self.assertIn("50%25 can grant", result.stdout)


class RepositoryTest(unittest.TestCase):
    """The committed allowlist must pass against this repository's policies."""

    def test_repository_passes(self):
        root = Path(__file__).resolve().parents[1] / "chainguard"
        errors, _ = mono_write_scopes.check(root, root / "mono-write-scopes.yaml", TODAY)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
