"""Mocked tests for read-only Windows PnP device health monitoring."""

import subprocess
import unittest
from unittest.mock import patch

from monitoring import os_device_health


PNPUTIL_XML = """<?xml version="1.0" encoding="utf-8"?>
<PnpUtil>
  <Device InstanceId="PCI\\VEN_1022&amp;DEV_15E2\\INSTANCE">
    <DeviceDescription>Multimedia Controller</DeviceDescription><ClassName>Unknown</ClassName>
    <ManufacturerName>Unknown</ManufacturerName><Status>Problem</Status>
    <ProblemCode Problem="CM_PROB_FAILED_INSTALL">28</ProblemCode>
    <ProblemStatus>0xC0000490</ProblemStatus>
    <HardwareIds><HardwareId>PCI\\VEN_1022&amp;DEV_15E2</HardwareId></HardwareIds>
  </Device>
  <Device InstanceId="PCI\\VEN_10EC&amp;DEV_522A\\INSTANCE">
    <DeviceDescription>PCI Device</DeviceDescription><ClassName>MTD</ClassName>
    <ManufacturerName>Realtek Semiconduct Corp.</ManufacturerName><Status>Problem</Status>
    <ProblemCode Problem="CM_PROB_REINSTALL">18</ProblemCode>
    <HardwareIds><HardwareId>PCI\\VEN_10EC&amp;DEV_522A</HardwareId></HardwareIds>
    <MatchingDrivers><DriverName DriverName="oem5.inf"><OriginalName>rtsperx.inf</OriginalName>
      <ProviderName>Realtek Semiconduct Corp.</ProviderName><DriverVersion>6.3.9600.21275</DriverVersion>
      <SignerName>Microsoft Windows Hardware Compatibility Publisher</SignerName><Status>BestRanked</Status>
    </DriverName></MatchingDrivers>
    <Properties>
      <Property Key="{83da6326-97a6-4088-9453-a1923f573b29}[3]"><Value>oem5.inf:hash:RTS522A.Inst:6.3.9600.21275:pci\\ven_10ec</Value></Property>
      <Property Key="{83da6326-97a6-4088-9453-a1923f573b29}[7]"><Value>C:\\Windows\\INF\\oem5.inf</Value></Property>
    </Properties>
  </Device>
  <Device InstanceId="HID\\VID_1234&amp;PID_5678\\HEALTHY">
    <DeviceDescription>Keyboard</DeviceDescription><ClassName>Keyboard</ClassName>
    <ManufacturerName>Example</ManufacturerName><Status>OK</Status>
    <ProblemCode>0</ProblemCode><HardwareIds><HardwareId>HID\\VID_1234&amp;PID_5678</HardwareId></HardwareIds>
  </Device>
</PnpUtil>"""


class DeviceHealthTests(unittest.TestCase):
    def test_parser_returns_nonzero_problems_and_driver_metadata(self):
        devices = os_device_health.parse_pnputil_devices(PNPUTIL_XML)
        self.assertEqual(len(devices), 2)
        self.assertEqual([item["config_manager_error_code"] for item in devices], [28, 18])
        self.assertEqual(devices[0]["hardware_ids"], [r"PCI\VEN_1022&DEV_15E2"])
        self.assertEqual(devices[1]["manufacturer"], "Realtek Semiconduct Corp.")
        self.assertEqual(devices[1]["installed_driver"]["inf_path"], r"C:\Windows\INF\oem5.inf")
        self.assertEqual(devices[1]["installed_driver"]["version"], "6.3.9600.21275")
        self.assertEqual(devices[1]["matching_drivers"][0]["status"], "BestRanked")

    @patch.object(os_device_health.platform, "system", return_value="Windows")
    @patch.object(os_device_health.subprocess, "run")
    def test_monitor_reports_missing_and_reinstall_driver_devices(self, run, _platform):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=PNPUTIL_XML, stderr="",
        )
        result = os_device_health.get_device_health()
        self.assertEqual(result["summary"], {"device_count": 2, "error_count": 2})
        self.assertTrue(all(item["has_error"] for item in result["devices"]))
        self.assertEqual(result["devices"][0]["problem_status"], "0xC0000490")
        self.assertEqual(run.call_args.args[0][0], "pnputil.exe")
        self.assertIn("/problem", run.call_args.args[0])

    @patch.object(os_device_health.platform, "system", return_value="Windows")
    @patch.object(os_device_health.subprocess, "run")
    def test_permission_failure_is_reported_without_fabricating_devices(self, run, _platform):
        run.side_effect = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="Access is denied."),
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="Access is denied."),
        ]
        result = os_device_health.get_device_health()
        self.assertEqual(result["devices"], [])
        self.assertTrue(any("Permission denied" in error for error in result["errors"]))

    @patch.object(os_device_health.platform, "system", return_value="Windows")
    @patch.object(os_device_health.subprocess, "run", side_effect=OSError("unavailable"))
    def test_unavailable_device_query_is_reported(self, _run, _platform):
        result = os_device_health.get_device_health()
        self.assertTrue(result["errors"])
        self.assertEqual(result["devices"], [])

    @patch.object(os_device_health.platform, "system", return_value="Linux")
    def test_unsupported_platform_is_reported(self, _platform):
        result = os_device_health.get_device_health()
        self.assertTrue(result["errors"])
        self.assertEqual(result["devices"], [])


if __name__ == "__main__":
    unittest.main()
