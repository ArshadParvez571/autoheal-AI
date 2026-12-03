"""Disk and VSS diagnosis evidence tests."""

import unittest

from diagnosis.os_disk_diagnosis import diagnose_disk_restore


class DiskRestoreDiagnosisTests(unittest.TestCase):
    def test_low_logical_space_is_separate_from_physical_disk_health(self):
        findings = diagnose_disk_restore(
            {"volumes": [{"drive_letter": "C:", "filesystem": "NTFS",
                          "free_percent": 4, "critical_low_space": True, "status": "OK"}],
             "physical_disks": [{"name": "Disk 0", "health_status": "Healthy"}]},
            {"shadow_storage": [], "restore_points": [], "errors": []},
        )
        disk = next(item for item in findings if item["kind"] == "disk_volume")
        self.assertEqual(disk["status"], "Critical low space")
        self.assertFalse(any(item["kind"] == "physical_disk" for item in findings))

    def test_unavailable_physical_health_is_not_claimed_healthy(self):
        findings = diagnose_disk_restore(
            {"volumes": [], "physical_disks": []},
            {"shadow_storage": [{"source_volume": "C:", "used_bytes": 10,
                                  "max_bytes": 100, "near_limit": False}],
             "restore_points": []},
        )
        self.assertFalse(any(item["kind"] == "physical_disk" for item in findings))

    def test_shadow_quota_and_volsnap_event_are_reported_without_causal_claim(self):
        findings = diagnose_disk_restore(
            {"volumes": [], "physical_disks": []},
            {"shadow_storage": [{"source_volume": "C:", "used_bytes": 95,
                                  "max_bytes": 100, "near_limit": True}],
             "shadow_copies": [], "restore_points": []},
            events=[{"source": "Volsnap", "event_id": 36, "severity": "Error",
                     "timestamp": "2026-12-01T10:00:00Z",
                     "message": "Shadow copy storage could not grow."}],
        )
        finding = next(item for item in findings if item["kind"] == "restore_health")
        self.assertEqual(finding["status"], "Shadow storage near limit")
        self.assertIn("may be unable", finding["diagnosis"])
        self.assertIn("does not prove", finding["diagnosis"])
        self.assertEqual(finding["evidence"]["events"][0]["event_id"], 36)
        self.assertIn("does not delete restore points", finding["repairability"])

    def test_volsnap_event_is_deduplicated_and_disk_events_are_manual(self):
        disk_event = {"source": "Disk", "event_id": 7, "severity": "Error",
                      "message": "Bad block."}
        findings = diagnose_disk_restore(
            {"volumes": [], "physical_disks": []},
            {"shadow_storage": [{"source_volume": "C:", "used_bytes": 1,
                                  "max_bytes": 100, "near_limit": False}],
             "restore_points": []},
            events=[disk_event, dict(disk_event)],
        )
        history = next(item for item in findings if item["kind"] == "disk_events")
        self.assertEqual(history["status"], "1 historical event(s)")
        self.assertIn("Manual investigation", history["repairability"])


if __name__ == "__main__":
    unittest.main()
