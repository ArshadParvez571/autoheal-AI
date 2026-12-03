"""Mocked safety and verification tests for temporary-file disk cleanup."""

import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import call, patch

from healing import auto_repair
from healing.repair_approval import build_approval_request


def approved_cleanup():
    request = build_approval_request("temp_cleanup")
    request["approved"] = True
    return request


class DiskCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp_context = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_context.cleanup)
        self.root = self.temp_context.name
        self.now = time.time()
        self.gettempdir_patch = patch.object(
            auto_repair.tempfile, "gettempdir", return_value=self.root
        )
        self.gettempdir_patch.start()
        self.addCleanup(self.gettempdir_patch.stop)

    def _file(self, name, content, *, age_seconds=8 * 24 * 60 * 60):
        path = os.path.join(self.root, name)
        with open(path, "wb") as stream:
            stream.write(content)
        timestamp = self.now - age_seconds
        os.utime(path, (timestamp, timestamp))
        return path

    def _fixed_time(self):
        return patch.object(auto_repair.time, "time", return_value=self.now)

    def test_preview_and_cleanup_share_age_size_and_regular_file_rules(self):
        eligible = self._file("eligible.tmp", b"1234")
        oversized = self._file("oversized.tmp", b"12345")
        recent = self._file("recent.tmp", b"old?", age_seconds=60)
        hidden = self._file(".protected.tmp", b"hide")

        with patch.object(auto_repair, "TEMP_CLEANUP_MAX_FILE_SIZE_BYTES", 4), \
             self._fixed_time():
            preview = auto_repair.preview_temp_cleanup()

        self.assertEqual(preview["file_count"], 1)
        self.assertEqual(preview["potential_space_bytes"], 4)
        self.assertEqual(preview["potential_space_mb"], round(4 / (1024 * 1024), 2))

        with patch.object(auto_repair, "TEMP_CLEANUP_MAX_FILE_SIZE_BYTES", 4), \
             self._fixed_time(), \
             patch.object(auto_repair.os, "remove") as remove, \
             patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                 SimpleNamespace(free=1000), SimpleNamespace(free=1004)
             ]):
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )

        remove.assert_called_once_with(eligible)
        self.assertNotIn(call(oversized), remove.call_args_list)
        self.assertNotIn(call(recent), remove.call_args_list)
        self.assertNotIn(call(hidden), remove.call_args_list)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["recovered_bytes"], 4)

    def test_unapproved_cleanup_does_not_scan_or_remove_files(self):
        self._file("eligible.tmp", b"old")
        with patch.object(auto_repair.os, "walk") as walk, \
             patch.object(auto_repair.os, "remove") as remove:
            result = auto_repair.cleanup_temp_files(confirm=True)

        self.assertEqual(result["status"], "awaiting_approval")
        walk.assert_not_called()
        remove.assert_not_called()

    def test_incomplete_scan_blocks_deletion(self):
        errors = ["Directory scan failed: PermissionError"]
        with patch.object(
            auto_repair, "_eligible_temp_files", return_value=[], side_effect=None
        ) as scan, \
             patch.object(auto_repair.os, "remove") as remove, \
             patch.object(auto_repair.shutil, "disk_usage") as disk_usage:
            scan.side_effect = lambda _root, _cutoff, collected_errors: (
                collected_errors.extend(errors) or []
            )
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )

        self.assertEqual(result["status"], "blocked")
        remove.assert_not_called()
        disk_usage.assert_not_called()

    def test_cleanup_reports_no_improvement_when_free_space_does_not_increase(self):
        self._file("eligible.tmp", b"old")
        with self._fixed_time(), \
             patch.object(auto_repair.os, "remove"), \
             patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                 SimpleNamespace(free=5000), SimpleNamespace(free=5000)
             ]):
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )

        self.assertEqual(result["status"], "not_improved")
        self.assertEqual(result["recovered_bytes"], 0)
        verification = auto_repair.verify_disk_cleanup(result)
        self.assertTrue(verification["verified"])
        self.assertFalse(verification["improved"])
        unrelated_free_increase = auto_repair.verify_disk_cleanup({
            "free_before_bytes": 5000,
            "free_after_bytes": 5001,
            "recovered_bytes": 1,
            "deleted_count": 0,
        })
        self.assertTrue(unrelated_free_increase["verified"])
        self.assertFalse(unrelated_free_increase["improved"])
        self.assertIn(
            "no cleanup deletion can be credited",
            unrelated_free_increase["reason"],
        )

    def test_cleanup_permission_error_is_reported_without_force_delete(self):
        self._file("protected.tmp", b"old")
        with self._fixed_time(), \
             patch.object(auto_repair.os, "remove", side_effect=PermissionError("denied")) as remove, \
             patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                 SimpleNamespace(free=5000), SimpleNamespace(free=5000)
             ]):
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )

        remove.assert_called_once()
        self.assertEqual(result["status"], "not_improved")
        self.assertEqual(result["failed_count"], 1)
        self.assertTrue(any("PermissionError" in item for item in result["errors"]))

    def test_failure_to_measure_after_cleanup_is_not_reported_as_success(self):
        self._file("eligible.tmp", b"old")
        with self._fixed_time(), \
             patch.object(auto_repair.os, "remove"), \
             patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                 SimpleNamespace(free=5000), OSError("measurement failed")
             ]):
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )

        self.assertEqual(result["status"], "not_verified")
        self.assertIsNone(result["recovered_bytes"])
        self.assertFalse(auto_repair.verify_disk_cleanup(result)["verified"])

    def test_file_replaced_after_scan_is_skipped_before_unlink(self):
        path = self._file("eligible.tmp", b"old")
        original = SimpleNamespace(
            st_mode=os.stat(path).st_mode,
            st_dev=1,
            st_ino=10,
            st_mtime=self.now - 8 * 24 * 60 * 60,
            st_size=3,
        )
        replacement = SimpleNamespace(
            st_mode=original.st_mode,
            st_dev=1,
            st_ino=11,
            st_mtime=original.st_mtime,
            st_size=original.st_size,
            st_file_attributes=0,
        )
        with self._fixed_time(), \
             patch.object(auto_repair, "_approved_temp_cleanup_root", return_value=(self.root, None)), \
             patch.object(auto_repair, "_eligible_temp_files", return_value=[(path, original)]), \
             patch.object(auto_repair.os, "stat", return_value=replacement), \
             patch.object(auto_repair.os, "remove") as remove, \
             patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                 SimpleNamespace(free=5000), SimpleNamespace(free=5000)
             ]):
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )

        remove.assert_not_called()
        self.assertEqual(result["skipped_count"], 1)
        self.assertEqual(result["status"], "not_improved")

    def test_symlinked_file_and_directory_are_excluded(self):
        external_context = tempfile.TemporaryDirectory()
        self.addCleanup(external_context.cleanup)
        external = os.path.join(external_context.name, "external.tmp")
        with open(external, "wb") as stream:
            stream.write(b"outside")
        link_file = os.path.join(self.root, "external-link.tmp")
        link_directory = os.path.join(self.root, "external-directory")
        try:
            os.symlink(external, link_file)
            os.symlink(external_context.name, link_directory, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symbolic links unavailable in this test environment: {error}")

        with self._fixed_time():
            preview = auto_repair.preview_temp_cleanup()
        self.assertEqual(preview["file_count"], 0)
        self.assertTrue(os.path.exists(external))

        with self._fixed_time(), \
             patch.object(auto_repair.os, "remove") as remove, \
             patch.object(auto_repair.shutil, "disk_usage", side_effect=[
                 SimpleNamespace(free=5000), SimpleNamespace(free=5000)
             ]):
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )
        remove.assert_not_called()
        self.assertEqual(result["deleted_count"], 0)
        self.assertTrue(os.path.exists(external))

    def test_symlinked_cleanup_root_is_rejected(self):
        actual_context = tempfile.TemporaryDirectory()
        self.addCleanup(actual_context.cleanup)
        actual = actual_context.name
        link = os.path.join(self.root, "temp-root-link")
        try:
            os.symlink(actual, link, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Directory symbolic links unavailable: {error}")

        with patch.object(auto_repair.tempfile, "gettempdir", return_value=link), \
             patch.object(auto_repair.os, "remove") as remove:
            result = auto_repair.cleanup_temp_files(
                confirm=True, approval=approved_cleanup()
            )
        self.assertEqual(result["status"], "blocked")
        remove.assert_not_called()


if __name__ == "__main__":
    unittest.main()
