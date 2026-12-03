"""Mock-only Windows activation status monitoring tests."""
import json
import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_activation_monitor
from diagnosis.os_update_diagnosis import diagnose_windows_activation


class WindowsActivationTests(unittest.TestCase):
    @patch.object(os_activation_monitor.platform, "system", return_value="Windows")
    @patch.object(os_activation_monitor.subprocess, "run")
    def test_activated_status_does_not_query_or_return_product_keys(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"edition_id": "Professional", "products": [{"name": "Windows(R), Professional edition", "license_status": 1,
                                             "license_status_reason": "0x00000000",
                                             "partial_product_key": "XXXXX"}]}), stderr="")
        result = os_activation_monitor.get_windows_activation_status()
        self.assertEqual(result["status"], "activated")
        self.assertNotIn("partial_product_key", result["products"][0])
        script = run.call_args.args[0][-1]
        self.assertNotIn("OA3xOriginalProductKey", script)
        self.assertNotIn("PartialProductKey", script)

    @patch.object(os_activation_monitor.platform, "system", return_value="Windows")
    @patch.object(os_activation_monitor.subprocess, "run")
    def test_not_activated_status_preserves_error_code_without_keys(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"edition_id": "Professional", "products": [{"name": "Windows(R), Professional edition", "license_status": 5,
                                             "license_status_reason": "0xC004F074"}]}), stderr="")
        result = os_activation_monitor.get_windows_activation_status()
        diagnosis = diagnose_windows_activation(result)
        self.assertEqual(result["status"], "not_activated")
        self.assertEqual(diagnosis["error_code"], "0xC004F074")
        self.assertIn("will not change keys", diagnosis["next_step"])

    @patch.object(os_activation_monitor.platform, "system", return_value="Windows")
    @patch.object(os_activation_monitor.subprocess, "run")
    def test_installed_edition_product_is_selected_instead_of_first_unrelated_product(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"edition_id": "Professional", "products": [
                {"name": "Windows(R), Core edition", "license_status": 0,
                 "license_status_reason": "0xC004F014"},
                {"name": "Windows(R), Professional edition", "license_status": 1,
                 "license_status_reason": "0x00000000"},
            ]}), stderr="",
        )
        result = os_activation_monitor.get_windows_activation_status()
        self.assertEqual(result["status"], "activated")
        self.assertEqual(result["license_status"], 1)
        self.assertEqual(result["edition_id"], "Professional")
        self.assertIn("EditionID", run.call_args.args[0][-1])

    def test_unknown_or_ambiguous_installed_edition_products_are_not_guessed(self):
        product = {"name": "Windows(R), Professional edition", "license_status": 0}
        selected, error = os_activation_monitor._select_installed_edition_product([product], "Education")
        self.assertIsNone(selected)
        self.assertIn("No licensing product matched", error)
        selected, error = os_activation_monitor._select_installed_edition_product(
            [product, dict(product, description="Professional channel")], "Professional"
        )
        self.assertIsNone(selected)
        self.assertIn("Multiple licensing products", error)

    @patch.object(os_activation_monitor.platform, "system", return_value="Windows")
    @patch.object(os_activation_monitor.subprocess, "run")
    def test_missing_installed_edition_reports_unavailable(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"products": [{"name": "Windows(R), Professional edition",
                                             "license_status": 1}]}), stderr="",
        )
        result = os_activation_monitor.get_windows_activation_status()
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("edition", result["errors"][0].lower())

    @patch.object(os_activation_monitor.platform, "system", return_value="Windows")
    @patch.object(os_activation_monitor.subprocess, "run")
    def test_permission_denial_is_not_reported_as_unactivated(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"error": "Access denied", "category": "PermissionDenied"}), stderr="")
        result = os_activation_monitor.get_windows_activation_status()
        self.assertEqual(result["status"], "permission_denied")
        self.assertIsNone(result["license_status"])

    @patch.object(os_activation_monitor.platform, "system", return_value="Windows")
    @patch.object(os_activation_monitor.subprocess, "run", side_effect=subprocess.TimeoutExpired("powershell", 20))
    def test_timeout_is_reported_as_unavailable(self, _run, _platform):
        result = os_activation_monitor.get_windows_activation_status()
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("timed out", result["errors"][0])


if __name__ == "__main__":
    unittest.main()
