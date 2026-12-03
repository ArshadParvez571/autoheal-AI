"""Mocked tests for read-only Windows hardware inventory."""

import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from monitoring import os_hardware_info


class HardwareInfoTests(unittest.TestCase):
    @patch.object(os_hardware_info.platform, "system", return_value="Windows")
    @patch.object(os_hardware_info.platform, "machine", return_value="AMD64")
    @patch.object(os_hardware_info.psutil, "cpu_count", side_effect=[8, 16])
    @patch.object(os_hardware_info.psutil, "virtual_memory",
                  return_value=SimpleNamespace(total=32_000_000_000))
    @patch.object(os_hardware_info.subprocess, "run")
    def test_returns_hardware_inventory(self, run, _memory, _cpu_count, _machine, _system):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"cpu_name": "Example CPU", "manufacturer": "Maker",
                               "system_model": "Model X", "bios": {"version": "1.0"},
                               "query_errors": []}), stderr="",
        )
        result = os_hardware_info.get_hardware_info()
        self.assertEqual(result["cpu_name"], "Example CPU")
        self.assertEqual(result["cpu_core_count"], 8)
        self.assertEqual(result["logical_processor_count"], 16)
        self.assertEqual(result["installed_ram_bytes"], 32_000_000_000)
        self.assertEqual(result["bios"]["version"], "1.0")

    @patch.object(os_hardware_info.platform, "system", return_value="Windows")
    @patch.object(os_hardware_info.psutil, "cpu_count", return_value=None)
    @patch.object(os_hardware_info.psutil, "virtual_memory", side_effect=OSError("unavailable"))
    @patch.object(os_hardware_info.subprocess, "run")
    def test_missing_hardware_fields_are_safe(self, run, _memory, _cpu_count, _system):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps({"query_errors": []}), stderr="",
        )
        result = os_hardware_info.get_hardware_info()
        self.assertIsNone(result["cpu_name"])
        self.assertIsNone(result["bios"])
        self.assertTrue(result["errors"])

    @patch.object(os_hardware_info.platform, "system", return_value="Windows")
    @patch.object(os_hardware_info.subprocess, "run", side_effect=PermissionError)
    def test_command_failure_is_reported(self, _run, _system):
        result = os_hardware_info.get_hardware_info()
        self.assertTrue(result["errors"])

    @patch.object(os_hardware_info.platform, "system", return_value="Linux")
    def test_unsupported_platform_is_reported(self, _system):
        result = os_hardware_info.get_hardware_info()
        self.assertTrue(result["errors"])
        self.assertIsNone(result["cpu_name"])


if __name__ == "__main__":
    unittest.main()
