"""Read-only inventory and health status for present Windows PnP devices."""

import json
import platform
import subprocess
import xml.etree.ElementTree as ET


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_DEVICE_DRIVER_PROPERTIES = "{83da6326-97a6-4088-9453-a1923f573b29}"


def _property_values(device, key):
    properties = device.find("Properties")
    if properties is None:
        return []
    prop = next((item for item in properties.findall("Property")
                 if item.get("Key") == key), None)
    return [value.text for value in prop.findall("Value") if value.text] if prop is not None else []


def _property_problem_code(device):
    """Read DEVPKEY_Device_ProblemCode ("0x00000016" or "22"); None if missing or unreadable."""
    values = _property_values(device, "DEVPKEY_Device_ProblemCode")
    if not values:
        return None
    text = values[0].strip()
    try:
        code = int(text, 16) if text.casefold().startswith("0x") else int(text, 10)
    except ValueError:
        return None
    return code if code >= 0 else None


def _node_problem_code(node):
    code_node = node.find("ProblemCode")
    try:
        code = int(code_node.text) if code_node is not None and code_node.text else None
    except (TypeError, ValueError):
        code = None
    if code_node is None:
        # Disabled devices (code 22) carry no <ProblemCode> element; PnPUtil
        # reports the code only as a device property.
        code = _property_problem_code(node)
    return code


def parse_pnputil_devices(output):
    """Parse PnPUtil's read-only XML inventory into problem-device records."""
    root = ET.fromstring(output)
    devices = []
    for node in root.findall("Device"):
        code = _node_problem_code(node)
        if code is None or code == 0:
            continue
        devices.append({**_device_record(node, code), "has_error": True})
    return devices


def _device_record(node, code):
    """One PnPUtil <Device> node as an AutoHeal device record (no state change)."""
    hardware_ids = [value.text for value in node.findall("./HardwareIds/HardwareId")
                    if value.text]
    if not hardware_ids:
        hardware_ids = _property_values(node, "DEVPKEY_Device_HardwareIds")
    instance_id = node.get("InstanceId") or next(
        iter(_property_values(node, "DEVPKEY_Device_InstanceId")), None
    )
    matching_drivers = []
    for driver in node.findall("./MatchingDrivers/DriverName"):
        matching_drivers.append({
            "inf_name": driver.get("DriverName"),
            "original_name": driver.findtext("OriginalName"),
            "provider": driver.findtext("ProviderName"),
            "class_name": driver.findtext("ClassName"),
            "description": driver.findtext("DriverDescription") or driver.findtext("OriginalName"),
            "version": driver.findtext("DriverVersion"),
            "signer": driver.findtext("SignerName"),
            "matching_device_id": driver.findtext("MatchingDeviceId"),
            "rank": driver.findtext("Rank"),
            "status": driver.findtext("Status"),
        })

    driver_values = _property_values(node, _DEVICE_DRIVER_PROPERTIES + "[3]")
    inf_paths = _property_values(node, _DEVICE_DRIVER_PROPERTIES + "[7]")
    installed_driver = None
    if driver_values or inf_paths:
        identity = driver_values[0] if driver_values else None
        version = None
        description = None
        if identity:
            parts = identity.split(":")
            if len(parts) >= 5:
                description, version = parts[-3], parts[-2]
        installed_driver = {
            "inf_path": inf_paths[0] if inf_paths else None,
            "identity": identity,
            "description": description,
            "version": version,
        }

    manufacturer = (node.findtext("ManufacturerName")
                    or next(iter(_property_values(node, "DEVPKEY_Device_Manufacturer")), None))
    problem_status = node.findtext("ProblemStatus")
    if not problem_status:
        problem_values = _property_values(node, "DEVPKEY_Device_ProblemStatus")
        problem_status = problem_values[0] if problem_values else None
    return {
        "name": node.findtext("DeviceDescription") or node.findtext("./Properties/Property[@Key='DEVPKEY_Device_DeviceDesc']/Value"),
        "device_class": node.findtext("ClassName"),
        "status": node.findtext("Status") or "Problem",
        "config_manager_error_code": code,
        "problem_status": problem_status,
        "instance_id": instance_id,
        "hardware_ids": hardware_ids,
        "manufacturer": manufacturer,
        "installed_driver": installed_driver,
        "matching_drivers": matching_drivers,
    }


def _powershell_fallback():
    """Query detailed PnP properties on systems without PnPUtil XML support."""
    script = r"""
$ErrorActionPreference = 'Stop'
$wanted = @('DEVPKEY_Device_HardwareIds','DEVPKEY_Device_Manufacturer',
  'DEVPKEY_Device_DriverProvider','DEVPKEY_Device_DriverVersion',
  'DEVPKEY_Device_DriverDate','DEVPKEY_Device_DriverInfPath',
  'DEVPKEY_Device_DriverDesc','DEVPKEY_Device_BusReportedDeviceDesc',
  'DEVPKEY_Device_ProblemStatus')
$devices = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | ForEach-Object {
  $device = $_
  $props = @{}
  Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName $wanted -ErrorAction SilentlyContinue |
    ForEach-Object { $props[$_.KeyName] = $_.Data }
  $code = $null
  if ($device.PSObject.Properties['ConfigManagerErrorCode']) { $code = $device.ConfigManagerErrorCode }
  if ($null -ne $code -and [int]$code -ne 0) {
    [pscustomobject]@{
      name = $device.FriendlyName
      bus_reported_name = $props['DEVPKEY_Device_BusReportedDeviceDesc']
      device_class = $device.Class
      status = $device.Status
      config_manager_error_code = $code
      problem_status = $props['DEVPKEY_Device_ProblemStatus']
      instance_id = $device.InstanceId
      hardware_ids = @($props['DEVPKEY_Device_HardwareIds'])
      manufacturer = $props['DEVPKEY_Device_Manufacturer']
      installed_driver = @{
        provider = $props['DEVPKEY_Device_DriverProvider']
        version = $props['DEVPKEY_Device_DriverVersion']
        date = $props['DEVPKEY_Device_DriverDate']
        inf_path = $props['DEVPKEY_Device_DriverInfPath']
        description = $props['DEVPKEY_Device_DriverDesc']
      }
      matching_drivers = @()
      has_error = $true
    }
  }
})
$devices | ConvertTo-Json -Depth 5 -Compress
"""
    completed = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, errors="replace", timeout=20,
        creationflags=_CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "PowerShell PnP query failed.").strip()
        raise RuntimeError(detail[:500])
    output = (completed.stdout or "").strip()
    data = json.loads(output) if output else []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("Unexpected PnP device response format.")
    return [item for item in data if isinstance(item, dict)]


def get_device_health():
    """Return present non-zero problem-code devices and available driver metadata.

    PnPUtil's XML output is preferred because it works for standard users on
    supported Windows versions. Older Windows versions fall back to the
    read-only PnP PowerShell cmdlets. Neither path changes device state.
    """
    devices = []
    errors = []
    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        is_windows = False
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")
    if not is_windows:
        errors.append("PnP device health monitoring is supported only on Windows.")
        return {"devices": devices, "summary": {"device_count": 0, "error_count": 0},
                "errors": errors}

    pnputil_error = None
    try:
        completed = subprocess.run(
            ["pnputil.exe", "/enum-devices", "/connected", "/problem",
             "/deviceids", "/drivers", "/properties", "/format", "xml"],
            capture_output=True, text=True, errors="replace", timeout=15,
            creationflags=_CREATE_NO_WINDOW,
        )
        output = (completed.stdout or "").strip().lstrip("\ufeff")
        if completed.returncode == 0 and (output.startswith("<?xml") or output.startswith("<PnpUtil")):
            devices = parse_pnputil_devices(output)
        else:
            pnputil_error = (completed.stderr or output or "PnPUtil XML output is unavailable.").strip()
    except (OSError, subprocess.TimeoutExpired, ET.ParseError, ValueError) as error:
        pnputil_error = f"{type(error).__name__}: {error}"

    if pnputil_error is not None:
        try:
            devices = _powershell_fallback()
        except PermissionError:
            errors.append("Permission denied while reading PnP device information.")
        except subprocess.TimeoutExpired:
            errors.append("PnP device query timed out.")
        except Exception as error:
            message = str(error)
            if "access is denied" in message.casefold() or "permission" in message.casefold():
                errors.append("Permission denied while reading PnP device information.")
            else:
                errors.append(f"Could not query PnP devices: {type(error).__name__}: {message[:400]}")
            if pnputil_error:
                errors.append(f"PnPUtil inventory was unavailable: {pnputil_error[:250]}")

    normalized = []
    for item in devices:
        try:
            code = int(item.get("config_manager_error_code"))
        except (TypeError, ValueError):
            code = None
        # PnPUtil's /problem query returns only non-zero problems. Apply the
        # same rule to PowerShell fallback data and never flag code zero.
        if code is None or code == 0:
            continue
        driver = item.get("installed_driver")
        normalized.append({
            **item,
            "config_manager_error_code": code,
            "hardware_ids": item.get("hardware_ids") or [],
            "installed_driver": driver if isinstance(driver, dict) and any(driver.values()) else None,
            "matching_drivers": item.get("matching_drivers") or [],
            "has_error": True,
        })

    return {
        "devices": normalized,
        "summary": {"device_count": len(normalized), "error_count": len(normalized)},
        "errors": errors,
    }



# ---- Driver Health Intelligence: full read-only inventory (healthy devices too) ----
INVENTORY_TIMEOUT_SECONDS = 30


def _installed_driver_entry(node):
    """The matching driver PnPUtil marks as installed for this device, if any."""
    for driver in node.findall("./MatchingDrivers/DriverName"):
        if "installed" in str(driver.findtext("Status") or "").casefold():
            return {"inf_name": driver.get("DriverName"), "signer": driver.findtext("SignerName"),
                    "provider": driver.findtext("ProviderName"), "version": driver.findtext("DriverVersion")}
    return None


def parse_pnputil_inventory(output):
    """Every present device in PnPUtil's XML, healthy ones included. Read-only.

    ``config_manager_error_code`` is the reported problem code (0 when Windows
    reports none). ``pnputil_status`` is PnPUtil's own status word
    (Started, Stopped, Problem, Disabled, ...).
    """
    root = ET.fromstring(output)
    devices = []
    for node in root.findall("Device"):
        code = _node_problem_code(node)
        record = _device_record(node, code if code is not None else 0)
        record.update({
            "pnputil_status": node.findtext("Status"),
            "driver_name": node.findtext("DriverName"),
            "installed_driver_package": _installed_driver_entry(node),
            "has_error": code not in (None, 0),
        })
        devices.append(record)
    return devices


def get_device_inventory():
    """Read-only inventory of every connected device (one PnPUtil call, no properties)."""
    from datetime import datetime
    errors = []
    try:
        is_windows = platform.system().lower() == "windows"
    except Exception as error:
        is_windows = False
        errors.append(f"Could not determine platform: {type(error).__name__}: {error}")
    result = {"read_only": True, "devices": [], "summary": {"device_count": 0}, "errors": errors,
              "collected_at": datetime.now().astimezone().isoformat(timespec="seconds")}
    if not is_windows:
        errors.append("The device inventory is supported only on Windows.")
        return result
    try:
        completed = subprocess.run(
            ["pnputil.exe", "/enum-devices", "/connected", "/deviceids", "/drivers", "/format", "xml"],
            capture_output=True, text=True, errors="replace", timeout=INVENTORY_TIMEOUT_SECONDS,
            creationflags=_CREATE_NO_WINDOW,
        )
        output = (completed.stdout or "").strip().lstrip("\ufeff")
        if completed.returncode != 0 or not (output.startswith("<?xml") or output.startswith("<PnpUtil")):
            errors.append("PnPUtil device inventory is unavailable: "
                          + (completed.stderr or output or "no XML output").strip()[:250])
            return result
        result["devices"] = parse_pnputil_inventory(output)
    except (OSError, subprocess.TimeoutExpired, ET.ParseError, ValueError) as error:
        errors.append(f"PnPUtil device inventory failed: {type(error).__name__}: {str(error)[:250]}")
        return result
    result["summary"] = {"device_count": len(result["devices"])}
    return result


get_windows_device_health = get_device_health
