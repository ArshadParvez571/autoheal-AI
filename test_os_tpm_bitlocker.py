"""Mocked tests for read-only TPM and BitLocker health probes."""

import json
import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_tpm_bitlocker


class TpmBitLockerMonitorTests(unittest.TestCase):
    def test_tpm_ready_and_bitlocker_volume_states_are_normalized(self):
        payload = {
            "tpm": {"present": True, "ready": True, "enabled": True, "activated": True,
                    "specification_version": "2.0", "manufacturer": "Example"},
            "volumes": [
                {"mount_point": "C:", "volume_status": "FullyEncrypted",
                 "protection_status": "On", "encryption_percentage": 100,
                 "encryption_method": "XtsAes256"},
                {"mount_point": "D:", "volume_status": "FullyEncrypted",
                 "protection_status": "Off", "encryption_percentage": 100},
                {"mount_point": "E:", "volume_status": "EncryptionInProgress",
                 "protection_status": "Off", "encryption_percentage": 42},
                {"mount_point": "F:", "volume_status": "FullyDecrypted",
                 "protection_status": "Off", "encryption_percentage": 0},
            ],
        }
        with patch.object(os_tpm_bitlocker.platform, "system", return_value="Windows"), \
             patch.object(os_tpm_bitlocker.subprocess, "run", return_value=subprocess.CompletedProcess(
                 args=[], returncode=0, stdout=json.dumps(payload), stderr="")):
            result = os_tpm_bitlocker.get_tpm_bitlocker_health()
        self.assertEqual(result["tpm"]["status"], "Ready")
        self.assertEqual([item["status"] for item in result["volumes"]], [
            "Protected", "Protection off", "Encryption incomplete", "Not encrypted",
        ])
        self.assertEqual(result["volumes"][0]["encryption_method"], "XtsAes256")

    def test_tpm_not_ready_and_absent_fields_are_handled(self):
        for tpm, expected in (
            ({"present": True, "ready": False, "enabled": True, "activated": True}, "Not ready"),
            ({"present": True, "ready": True, "enabled": False, "activated": True}, "Disabled or not activated"),
            (None, None),
        ):
            payload = {"tpm": tpm, "volumes": [], "tpm_error": "TPM info unavailable" if tpm is None else None}
            result = os_tpm_bitlocker._normalize_payload(payload)
            if expected is None:
                self.assertIsNone(result["tpm"])
                self.assertTrue(result["tpm_errors"])
            else:
                self.assertEqual(result["tpm"]["status"], expected)

    def test_permission_failure_is_reported_without_querying_real_system(self):
        with patch.object(os_tpm_bitlocker.platform, "system", return_value="Windows"), \
             patch.object(os_tpm_bitlocker.subprocess, "run", side_effect=PermissionError):
            result = os_tpm_bitlocker.get_tpm_bitlocker_health()
        self.assertIn("Permission denied", result["errors"][0])
        self.assertEqual(result["volumes"], [])

    def test_recovery_key_shaped_error_text_is_redacted(self):
        key = "123456-123456-123456-123456-123456-123456-123456-123456"
        safe = os_tpm_bitlocker._safe_error("Failure " + key)
        self.assertNotIn(key, safe)
        self.assertIn("[redacted key material]", safe)

    def test_probe_script_never_requests_recovery_keys_or_protectors(self):
        script = os_tpm_bitlocker._POWERSHELL_SCRIPT.casefold()
        self.assertNotIn("recoverypassword", script)
        self.assertNotIn("keyprotector", script)
        self.assertNotIn("keymaterial", script)


if __name__ == "__main__":
    unittest.main()
