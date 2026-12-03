"""Evidence and safety tests for TPM/BitLocker diagnosis."""

import unittest

from diagnosis.os_security_diagnosis import diagnose_tpm_bitlocker


class OsSecurityDiagnosisTests(unittest.TestCase):
    def test_not_ready_tpm_has_manual_guidance_and_no_repair(self):
        findings = diagnose_tpm_bitlocker({
            "tpm": {"present": True, "ready": False, "enabled": True,
                    "activated": True, "status": "Not ready"},
            "volumes": [], "tpm_errors": [], "bitlocker_errors": ["No volumes"],
        })
        tpm = next(item for item in findings if item["kind"] == "TPM")
        self.assertIn("not ready", tpm["diagnosis"])
        self.assertEqual(tpm["repairability"], "Manual investigation; no safe automated TPM repair")
        self.assertIn("Do not clear", tpm["next_step"])
        self.assertFalse(any("action" in item for item in tpm))

    def test_protection_off_and_incomplete_encryption_are_manual(self):
        findings = diagnose_tpm_bitlocker({
            "tpm": {"present": True, "ready": True, "enabled": True,
                    "activated": True, "status": "Ready"},
            "volumes": [
                {"mount_point": "C:", "status": "Protection off", "volume_status": "FullyEncrypted"},
                {"mount_point": "D:", "status": "Encryption incomplete", "volume_status": "EncryptionInProgress"},
            ], "errors": [],
        })
        volume_findings = [item for item in findings if item["kind"] == "BitLocker"]
        self.assertEqual(len(volume_findings), 2)
        self.assertTrue(all("Manual" in item["repairability"] for item in volume_findings))
        self.assertTrue(all("protector" not in item["next_step"].casefold() for item in volume_findings))

    def test_missing_evidence_is_reported_without_inventing_a_fault(self):
        findings = diagnose_tpm_bitlocker({
            "tpm": None, "volumes": [], "tpm_errors": ["Permission denied"],
            "bitlocker_errors": ["Permission denied"],
        })
        self.assertEqual(len(findings), 2)
        self.assertEqual({item["status"] for item in findings}, {"Unavailable"})
        self.assertTrue(all(not item["confirmed_evidence"] for item in findings))

    def test_nearby_event_and_restart_is_context_only(self):
        findings = diagnose_tpm_bitlocker(
            {"tpm": {"present": True, "ready": True, "enabled": True,
                     "activated": True, "status": "Ready"},
             "volumes": [{"mount_point": "C:", "status": "Protection off",
                          "volume_status": "FullyEncrypted"}]},
            events=[{"source": "Microsoft-Windows-BitLocker-Driver", "event_id": 24641,
                     "severity": "Error", "timestamp": "2026-12-01T10:01:00Z",
                     "message": "BitLocker reported an error."}],
            restart_incidents=[{"timestamp": "2026-12-01T10:00:00Z",
                                "classification": "unexpected"}],
        )
        finding = next(item for item in findings if item["kind"] == "BitLocker")
        self.assertEqual(finding["nearby_restart_incidents"][0]["causal_link_confirmed"], False)
        self.assertIn("timing does not establish", finding["nearby_restart_incidents"][0]["note"])
        self.assertTrue(any(item.get("event_id") == 24641 for item in finding["confirmed_evidence"]))

    def test_bitlocker_event_evidence_redacts_recovery_key_shaped_text(self):
        key = "123456-123456-123456-123456-123456-123456-123456-123456"
        findings = diagnose_tpm_bitlocker(
            {"tpm": None, "volumes": [{"mount_point": "C:", "status": "Protection off"}]},
            events=[{"source": "BitLocker-Driver", "event_id": 24641,
                     "severity": "Error", "message": "Sensitive value " + key}],
        )
        volume = next(item for item in findings if item["kind"] == "BitLocker")
        event = next(item for item in volume["confirmed_evidence"] if item.get("event_id") == 24641)
        self.assertNotIn(key, event["message"])
        self.assertIn("[redacted key material]", event["message"])


if __name__ == "__main__":
    unittest.main()
