"""App-specific cache cleanup for known apps. Frees DISK space, not RAM.

Browsers and Electron apps keep large caches (downloaded page files, compiled
code, GPU shaders). They rebuild them automatically, so emptying them is safe,
but the first start afterwards can be a little slower. Emptying a cache does
not lower RAM use; this is labelled as a disk repair everywhere.

Only the cache folders listed in ``CACHE_APPS`` are touched, inside each app's
own data folder: never cookies, logins, history, bookmarks, extensions or
settings. Safety rules:
- the app must be fully closed (including background copies), so no file is
  in use and nothing is corrupted;
- only regular files are deleted; links/junctions (reparse points) are never
  followed, and every file must still resolve inside its cache folder;
- hidden, system and read-only files are skipped;
- files are deleted, not moved to the Recycle Bin. A preview runs first.
"""

import os

import psutil

import config


ACTION = "clean_app_cache"
_CHROMIUM = ("Cache", "Code Cache", "GPUCache")
_ELECTRON = ("Cache", "Code Cache", "GPUCache")

# key -> where the app keeps its data and which subfolders are pure cache.
CACHE_APPS = {
    "chrome": {"label": "Google Chrome", "env": "LOCALAPPDATA", "base": r"Google\Chrome\User Data",
               "layout": "chromium", "folders": _CHROMIUM, "processes": ("chrome.exe",)},
    "edge": {"label": "Microsoft Edge", "env": "LOCALAPPDATA", "base": r"Microsoft\Edge\User Data",
             "layout": "chromium", "folders": _CHROMIUM, "processes": ("msedge.exe",)},
    "brave": {"label": "Brave", "env": "LOCALAPPDATA", "base": r"BraveSoftware\Brave-Browser\User Data",
              "layout": "chromium", "folders": _CHROMIUM, "processes": ("brave.exe",)},
    "firefox": {"label": "Mozilla Firefox", "env": "LOCALAPPDATA", "base": r"Mozilla\Firefox\Profiles",
                "layout": "firefox", "folders": ("cache2",), "processes": ("firefox.exe",)},
    "vscode": {"label": "Visual Studio Code", "env": "APPDATA", "base": "Code", "layout": "flat",
               "folders": ("Cache", "CachedData", "Code Cache", "GPUCache"), "processes": ("code.exe",)},
    "discord": {"label": "Discord", "env": "APPDATA", "base": "discord", "layout": "flat",
                "folders": _ELECTRON, "processes": ("discord.exe",)},
    "slack": {"label": "Slack", "env": "APPDATA", "base": "Slack", "layout": "flat",
              "folders": _ELECTRON, "processes": ("slack.exe",)},
    "spotify": {"label": "Spotify", "env": "LOCALAPPDATA", "base": "Spotify", "layout": "flat",
                "folders": ("Data",), "processes": ("spotify.exe",)},
}


def _safety():
    from healing import auto_repair
    return auto_repair


def _base_dir(app):
    root = os.environ.get(app["env"])
    if not root:
        return None
    base = os.path.abspath(os.path.join(root, app["base"]))
    safety = _safety()
    if not os.path.isdir(base) or safety._is_reparse_path(base):
        return None
    if os.path.normcase(os.path.realpath(base)) != os.path.normcase(base):
        return None                                      # redirected base: not trusted
    return base


def _profiles(base, layout):
    if layout == "flat":
        return [base]
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    if layout == "chromium":
        names = [name for name in names if name == "Default" or name.startswith("Profile ")]
    return [os.path.join(base, name) for name in names if os.path.isdir(os.path.join(base, name))]


def cache_folders(key):
    """Existing, trusted cache folders for one app (empty list if not installed)."""
    app = CACHE_APPS.get(key)
    base = _base_dir(app) if app else None
    if not base:
        return [], None
    safety = _safety()
    folders = []
    for profile in _profiles(base, app["layout"]):
        for name in app["folders"]:
            folder = os.path.join(profile, name)
            if os.path.isdir(folder) and safety._is_within_approved_root(base, folder):
                folders.append(folder)
    return folders, base


def _cache_files(folder, base, errors):
    """(path, size) of deletable regular files inside one cache folder."""
    safety = _safety()
    files = []
    for current, dirs, names in os.walk(folder, followlinks=False):
        dirs[:] = [name for name in dirs if not safety._is_reparse_path(os.path.join(current, name))]
        for name in names:
            path = os.path.join(current, name)
            try:
                metadata = os.lstat(path)
            except OSError as error:
                errors.append(f"{path}: {error.strerror or error}")
                continue
            if safety._metadata_is_reparse(path, metadata) or not os.path.isfile(path):
                continue
            if getattr(metadata, "st_file_attributes", 0) & safety._PROTECTED_FILE_ATTRIBUTES:
                continue
            if safety._is_within_approved_root(base, path):
                files.append((path, metadata.st_size))
    return files


def running_pids(key):
    names = {name.lower() for name in CACHE_APPS[key]["processes"]}
    pids = []
    for process in psutil.process_iter(["pid", "name"]):
        if (process.info.get("name") or "").lower() in names:
            pids.append(process.info.get("pid"))
    return pids


def preview_app_cache(key):
    """Read-only: how much one app's cache holds and whether it can be cleaned now."""
    app = CACHE_APPS[key]
    folders, base = cache_folders(key)
    errors = []
    files = []
    for folder in folders:
        files.extend(_cache_files(folder, base, errors))
    return {"key": key, "label": app["label"], "installed": base is not None, "base": base,
            "folders": folders, "file_count": len(files),
            "size_mb": round(sum(size for _path, size in files) / (1024 * 1024), 1),
            "running_pids": running_pids(key) if base else [], "errors": errors[:5]}


def preview_all():
    """Read-only preview for every known app that is installed."""
    rows = [preview_app_cache(key) for key in CACHE_APPS]
    return [row for row in rows if row["installed"]]


def _free_gb(path):
    try:
        return round(psutil.disk_usage(path).free / (1024 ** 3), 2)
    except OSError:
        return None


def clean_app_cache(key):
    """Empty one closed app's cache folders and measure the space freed."""
    blocked = {"status": "blocked", "action": ACTION, "app_key": key, "execution_attempted": False}
    if getattr(config, "APP_CACHE_CLEANUP_ENABLED", False) is not True:
        return {**blocked, "reason": "App cache cleanup is disabled in config.py."}
    if key not in CACHE_APPS:
        return {**blocked, "reason": "Unknown app; only the built-in list of app caches can be cleaned."}
    preview = preview_app_cache(key)
    label = preview["label"]
    if not preview["installed"]:
        return {**blocked, "status": "stale_target", "reason": f"{label} data was not found."}
    if preview["running_pids"]:
        return {**blocked, "reason": f"Close {label} completely first ({len(preview['running_pids'])} process(es) "
                                     "still running, possibly in the background). Nothing was deleted."}
    if not preview["file_count"]:
        return {**blocked, "status": "skipped", "reason": f"{label}'s cache is already empty."}

    base = preview["base"]
    safety = _safety()
    free_before = _free_gb(base)
    deleted, freed, failed = 0, 0, []
    errors = []
    for folder in preview["folders"]:
        for path, size in _cache_files(folder, base, errors):
            if running_pids(key) and deleted == 0:
                return {**blocked, "reason": f"{label} started again; nothing was deleted."}
            if not safety._is_within_approved_root(base, path):
                continue
            try:
                os.remove(path)
                deleted += 1
                freed += size
            except OSError as error:
                failed.append(f"{os.path.basename(path)}: {error.strerror or error}")

    remaining = preview_app_cache(key)
    result = {"action": ACTION, "app_key": key, "label": label, "execution_attempted": True,
              "deleted_files": deleted, "failed_files": len(failed), "failed_examples": failed[:5],
              "size_before_mb": preview["size_mb"], "size_after_mb": remaining["size_mb"],
              "freed_mb": round(freed / (1024 * 1024), 1),
              "disk_free_before_gb": free_before, "disk_free_after_gb": _free_gb(base),
              "frees": "disk", "ram_effect": "none"}
    if deleted == 0:
        return {**result, "status": "failed", "reason": "No cache file could be deleted."}
    if failed:
        return {**result, "status": "partial",
                "reason": f"Freed {result['freed_mb']} MB of disk space; {len(failed)} file(s) could not be "
                          "deleted (probably in use)."}
    return {**result, "status": "completed",
            "message": f"Emptied {label}'s cache: {result['freed_mb']} MB of disk space freed "
                       f"({preview['size_mb']} -> {remaining['size_mb']} MB). RAM is not affected; "
                       f"{label} rebuilds its cache as needed."}
