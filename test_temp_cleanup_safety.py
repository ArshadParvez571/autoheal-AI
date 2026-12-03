"""Safety, approval and verification tests for bounded temporary cleanup."""

import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from healing import auto_repair
from healing.repair_approval import build_approval_request
from dashboard.approval_dispatch import dispatch_approved_repair


class TemporaryCleanupSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp_context = tempfile.TemporaryDirectory()
        self.root = self.temp_context.name
        self.addCleanup(self.temp_context.cleanup)
        self.old_time = time.time() - auto_repair.TEMP_CLEANUP_MIN_AGE_SECONDS - 60

    def _make_file(self, name, size=64, old=True):
        path = os.path.join(self.root, name)
        with open(path, "wb") as handle:
            handle.write(b"x" * size)
        if old:
            os.utime(path, (self.old_time, self.old_time))
        return path

    def test_preview_and_cleanup_only_remove_old_small_regular_temp_file(self):
        eligible = self._make_file("eligible.tmp")
        recent = self._make_file("recent.tmp", old=False)
        large = self._make_file("large.tmp", size=2048)
        hidden = self._make_file(".hidden.tmp")
        outside_context = tempfile.TemporaryDirectory()
        self.addCleanup(outside_context.cleanup)
        outside = os.path.join(outside_context.name, "outside-test-file.tmp")
        with open(outside, "wb") as handle:
            handle.write(b"outside")
        symlink = os.path.join(self.root, "linked.tmp")
        try:
            os.symlink(outside, symlink)
        except (OSError, NotImplementedError):
            symlink = None

        with patch.object(auto_repair, "TEMP_CLEANUP_MAX_FILE_SIZE_BYTES", 1024), \
             patch.object(auto_repair, "_approved_temp_cleanup_root", return_value=(self.root, None)):
            preview = auto_repair.preview_temp_cleanup()
            self.assertEqual(preview["file_count"], 1)
            with patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                SimpleNamespace(free=1000), SimpleNamespace(free=1064),
            ]):
                result = auto_repair.cleanup_temp_files(
                    confirm=True,
                    approval={**build_approval_request("temp_cleanup"), "approved": True},
                )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["verification_outcome"], "verified")
        self.assertTrue(result["free_after_bytes"] > result["free_before_bytes"])
        self.assertFalse(os.path.exists(eligible))
        self.assertTrue(os.path.exists(recent))
        self.assertTrue(os.path.exists(large))
        self.assertTrue(os.path.exists(hidden))
        if symlink:
            self.assertTrue(os.path.islink(symlink))
        self.assertTrue(os.path.exists(outside))

    def test_cleanup_requires_exact_approval_and_does_not_delete(self):
        candidate = self._make_file("candidate.tmp")
        with patch.object(auto_repair, "_approved_temp_cleanup_root", return_value=(self.root, None)):
            result = auto_repair.cleanup_temp_files(confirm=False, approval=None)
        self.assertEqual(result["status"], "awaiting_approval")
        self.assertEqual(result["deleted_count"], 0)
        self.assertTrue(os.path.exists(candidate))

    def test_approved_cleanup_dispatch_rechecks_preview_and_returns_verification(self):
        decision = {"selected_action": "temp_cleanup", "issue": "Low Disk Space"}
        approval = {**build_approval_request("temp_cleanup"), "approved": True}
        with patch.object(auto_repair, "preview_temp_cleanup",
                          return_value={"file_count": 1, "errors": []}), \
             patch.object(auto_repair, "cleanup_temp_files", return_value={
                 "status": "completed", "action": "temp_cleanup",
                 "verification_outcome": "verified",
             }) as cleanup:
            result = dispatch_approved_repair(decision, {}, approval, "OS")
        self.assertEqual(result["verification_outcome"], "verified")
        cleanup.assert_called_once_with(confirm=True, approval=approval)

    def test_unapproved_cleanup_dispatch_never_reaches_deletion_handler(self):
        decision = {"selected_action": "temp_cleanup", "issue": "Low Disk Space"}
        with patch.object(auto_repair, "cleanup_temp_files") as cleanup:
            result = dispatch_approved_repair(decision, {}, None, "OS")
        self.assertEqual(result["status"], "awaiting_approval")
        cleanup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
