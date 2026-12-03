"""Read-only Windows activation state without collecting product keys."""

import json
import platform
import re
import subprocess

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_PRODUCT_KEY = re.compile(r"\b(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}\b", re.I)
_RECOVERY_KEY = re.compile(r"(?<!\d)(?:\d{6}-){7}\d{6}(?!\d)|(?<!\d)\d{48}(?!\d)")


def _safe_error(value):
    text = _PRODUCT_KEY.sub("[redacted]", str(value or ""))
    return _RECOVERY_KEY.sub("[redacted sensitive value]", text)[:300]

_LICENSE_STATES = {
    0: "unlicensed", 1: "licensed", 2: "out_of_box_grace",
    3: "out_of_tolerance_grace", 4: "non_genuine_grace",
    5: "notification", 6: "extended_grace",
}


def _normalize_edition(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").casefold())


def _select_installed_edition_product(products, edition_id):
    """Select only an unambiguous licensing record matching Windows EditionID."""
    edition = _normalize_edition(edition_id)
    if not edition:
        return None, "Windows edition could not be identified."
    candidates = []
    for item in products if isinstance(products, list) else []:
        if not isinstance(item, dict):
            continue
        identity = _normalize_edition(" ".join((
            str(item.get("name") or ""), str(item.get("description") or "")
        )))
        if edition in identity:
            candidates.append(item)
    if not candidates:
        return None, f"No licensing product matched the installed Windows edition ({edition_id})."
    licensed = [item for item in candidates if item.get("license_status") == 1]
    if len(licensed) == 1:
        return licensed[0], None
    if len(candidates) == 1:
        return candidates[0], None
    return None, f"Multiple licensing products matched Windows edition ({edition_id}); status is uncertain."


def get_windows_activation_status():
    """Read SoftwareLicensingProduct status fields only; never read key values."""
    if platform.system().lower() != "windows":
        return {"status": "unavailable", "license_status": None,
                "error_code": None, "products": [],
                "errors": ["Windows activation monitoring is supported only on Windows."]}
    script = r"""
$ErrorActionPreference='Stop'
try {
    $editionId = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction Stop).EditionID
    $appId='55c92734-d682-4d71-983e-d6ec3f16059f'
    $items=@(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationID='$appId'" -ErrorAction Stop |
        Where-Object { $_.LicenseStatus -ne $null -and ($_.Name -match 'Windows' -or $_.Description -match 'Windows') } |
        ForEach-Object {
            [pscustomobject]@{
                name=[string]$_.Name
                description=[string]$_.Description
                license_status=[int]$_.LicenseStatus
                license_status_reason=('0x{0:X8}' -f [BitConverter]::ToUInt32([BitConverter]::GetBytes([long]$_.LicenseStatusReason), 0))
                grace_period_minutes=[long]$_.GracePeriodRemaining
            }
        })
    [pscustomobject]@{edition_id=$editionId; products=$items} | ConvertTo-Json -Depth 3 -Compress
} catch {
    [pscustomobject]@{error=$_.Exception.Message; category=$_.CategoryInfo.Category.ToString()} | ConvertTo-Json -Compress
}
"""
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", timeout=20,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "Licensing query failed.").strip()
            denied = "access is denied" in detail.casefold() or "unauthorized" in detail.casefold()
            return {"status": "permission_denied" if denied else "unavailable",
                    "license_status": None, "error_code": None, "products": [],
                    "errors": ["Permission denied while reading activation status." if denied
                    else f"Activation status query failed ({_safe_error(detail)})."]}
        data = json.loads((completed.stdout or "{}").strip() or "{}")
        if not isinstance(data, dict):
            raise ValueError("Unexpected activation response format.")
        if data.get("error"):
            denied = ("access is denied" in str(data["error"]).casefold()
                      or str(data.get("category") or "").casefold() in {"permissiondenied", "authorizationerror"})
            return {"status": "permission_denied" if denied else "unavailable",
                    "license_status": None, "error_code": None, "products": [],
                    "errors": ["Permission denied while reading activation status." if denied
                               else f"Activation status query failed ({_safe_error(data['error'])})."]}
        products = data.get("products") or []
        edition_id = data.get("edition_id")
        if isinstance(products, dict): products = [products]
        if not isinstance(products, list): products = []
        products = [item for item in products if isinstance(item, dict)]
        # Select a licensed Windows installation when present; do not return
        # partial/full product-key fields even if a provider supplies them.
        products = [{key: item.get(key) for key in (
            "name", "description", "license_status", "license_status_reason",
            "grace_period_minutes") if key in item} for item in products]
        if not products or not edition_id:
            return {"status": "unavailable", "license_status": None,
                    "error_code": None, "edition_id": edition_id, "products": products,
                    "errors": ["Windows edition or activation information was not returned by the licensing provider."]}
        product, selection_error = _select_installed_edition_product(products, edition_id)
        if product is None:
            return {"status": "unavailable", "license_status": None,
                    "error_code": None, "edition_id": edition_id, "products": products,
                    "errors": [selection_error]}
        code = product.get("license_status")
        if code == 1:
            status = "activated"
        elif code in _LICENSE_STATES:
            status = "not_activated"
        else:
            status = "unavailable"
        return {"status": status, "license_status": code,
                "license_status_name": _LICENSE_STATES.get(code, "unknown"),
                "error_code": product.get("license_status_reason"),
                "edition_id": edition_id, "products": products, "errors": []}
    except subprocess.TimeoutExpired:
        return {"status": "unavailable", "license_status": None,
                "error_code": None, "products": [],
                "errors": ["Activation status query timed out."]}
    except PermissionError:
        return {"status": "permission_denied", "license_status": None,
                "error_code": None, "products": [],
                "errors": ["Permission denied while reading activation status."]}
    except (OSError, json.JSONDecodeError, ValueError) as error:
        return {"status": "unavailable", "license_status": None,
                "error_code": None, "products": [],
                "errors": [f"Activation status unavailable ({type(error).__name__})."]}
    except Exception as error:
        return {"status": "unavailable", "license_status": None,
                "error_code": None, "products": [],
                "errors": [f"Activation status unavailable ({type(error).__name__})."]}


get_activation_status = get_windows_activation_status
