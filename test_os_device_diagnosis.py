"""Tests for evidence-bound device identity and driver diagnosis."""

import unittest

from diagnosis.os_device_diagnosis import diagnose_device
from healing.os_device_healing import classify_device


class DeviceDiagnosisTests(unittest.TestCase):
    def test_missing_driver_uses_vendor_and_known_device_id_without_install_action(self):
        device = {
            "name": "Multimedia Controller", "device_class": "Unknown", "status": "Problem",
            "config_manager_error_code": 28, "instance_id": r"PCI\VEN_1022&DEV_15E2\MOCK",
            "hardware_ids": [r"PCI\VEN_1022&DEV_15E2"],
        }
        recovery = classify_device(device)
        result = diagnose_device(device, recovery)
        self.assertEqual(result["hardware_vendor"], "Advanced Micro Devices (AMD)")
        self.assertEqual(result["device_model"], "AMD Audio CoProcessor")
        self.assertEqual(result["driver_state"], "missing")
        self.assertIn("no compatible driver", result["problem_explanation"])
        self.assertEqual(result["repairability"], "Manual driver recovery")
        self.assertNotEqual(recovery.get("action"), "install_driver")

    def test_reinstall_required_reports_incomplete_driver_and_installed_details(self):
        device = {
            "name": "PCI Device", "device_class": "MTD", "status": "Problem",
            "config_manager_error_code": 18,
            "hardware_ids": [r"PCI\VEN_10EC&DEV_522A"],
            "manufacturer": "Realtek Semiconduct Corp.",
            "installed_driver": {"inf_path": r"C:\Windows\INF\oem5.inf",
                                 "description": "RTS522A.Inst", "version": "6.3.9600.21275"},
        }
        result = diagnose_device(device, classify_device(device),
                                 system_manufacturer="Lenovo", system_model="MockBook 14")
        self.assertEqual(result["hardware_vendor"], "Realtek Semiconduct Corp.")
        self.assertEqual(result["device_model"], "Realtek RTS522A controller")
        self.assertEqual(result["driver_state"], "incomplete")
        self.assertIn("Lenovo's official support page for MockBook 14", result["next_step"])
        self.assertIn("will not install", result["next_step"])

    def test_unknown_hardware_and_problem_code_are_not_guessed(self):
        device = {"name": "PCI Device", "device_class": "Unknown", "status": "Problem",
                  "config_manager_error_code": 99, "hardware_ids": [r"PCI\VEN_FFFF&DEV_EEEE"]}
        result = diagnose_device(device, classify_device(device))
        self.assertEqual(result["hardware_vendor"], "Not identified from the available hardware IDs")
        self.assertEqual(result["device_model"], "Not identified from the available device metadata")
        self.assertEqual(result["problem_explanation"], "Windows reports device problem code 99.")
        self.assertEqual(result["driver_state"], "unknown")

    def test_healthy_device_is_not_diagnosed_as_a_problem(self):
        device = {"name": "Keyboard", "device_class": "Keyboard", "status": "OK",
                  "config_manager_error_code": 0, "hardware_ids": [r"HID\VID_1234"]}
        recovery = classify_device(device)
        self.assertEqual(recovery["state"], "healthy")
        result = diagnose_device(device, recovery)
        self.assertEqual(result["problem_code"], 0)
        self.assertEqual(result["driver_state"], "unknown")

    def test_invalid_system_model_uses_generic_oem_and_hardware_id_guidance(self):
        device = {
            "name": "Unidentified PCI Device", "device_class": "System",
            "status": "Problem", "config_manager_error_code": 28,
            "hardware_ids": [r"PCI\VEN_FFFF&DEV_EEEE"],
        }
        result = diagnose_device(
            device, classify_device(device),
            system_manufacturer="Lenovo", system_model="INVALID",
        )
        self.assertNotIn("INVALID", result["next_step"])
        self.assertIn("Lenovo's official support information", result["next_step"])
        self.assertIn(r"PCI\VEN_FFFF&DEV_EEEE", result["next_step"])
        self.assertIn("device class System", result["next_step"])
        self.assertNotIn("for INVALID", result["next_step"])


if __name__ == "__main__":
    unittest.main()
