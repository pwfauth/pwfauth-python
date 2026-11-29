"""A stable per-machine identifier

Mirrors the .NET and Node clients exactly, so the same machine produces the same
HWID under any of the three SDKs. That parity is not cosmetic: a licence counts
distinct hardware IDs against its device limit, so a mismatch would burn a second
seat the moment a customer switched SDKs

Windows reads the cryptography MachineGuid straight from the registry, from its
64-bit view, so a 32-bit Python on 64-bit Windows reads the same value as a 64-bit
one. Linux reads ``/etc/machine-id``, macOS the IOPlatformUUID

1.8.0: no stand-in. When Windows gives no MachineGuid, :func:`get_hardware_id` raises
:class:`PwfHardwareIdError` instead of sending the host name, or "unknown-host" when
even that failed: other PCs can share those. A Linux or macOS system without a
machine id (some containers) sends its host name, and raises when it has none either
"""

from __future__ import annotations

import os
import platform
import re
import socket
import subprocess

from .errors import PwfHardwareIdError

_CRYPTOGRAPHY_KEY = r"SOFTWARE\Microsoft\Cryptography"
_NO_WINDOWS_ID = ("This PC has no Windows machine id (MachineGuid in HKLM\\" + _CRYPTOGRAPHY_KEY
                  + "), so a license cannot be bound to it")
_NO_OTHER_ID = ("This system has no machine id (/etc/machine-id) and no host name, so a license "
                "cannot be bound to it")

_cached: str | None = None
_previous: str | None = None
_previous_known = False


def get_hardware_id() -> str:
    """Return this machine's hardware ID, computing it once per process

    :raises PwfHardwareIdError: Windows gave no MachineGuid, or a Linux or macOS
        system has neither a machine id nor a host name
    """
    global _cached
    if _cached is not None:
        return _cached

    windows = platform.system() == "Windows"
    try:
        value = _resolve().strip()
    except Exception:
        value = ""
    if not value and not windows:
        value = _hostname()
    if not value:
        raise PwfHardwareIdError(_NO_WINDOWS_ID if windows else _NO_OTHER_ID)
    _cached = value
    return _cached


def get_previous_hardware_id() -> str | None:
    """The id pwfauth 1.7.0 and older sent from this machine, when it is not the one
    :func:`get_hardware_id` gives; otherwise None

    Only Windows can differ. Those versions ran ``reg`` from the PATH, and in a 32-bit
    Python on 64-bit Windows that reads the 32-bit view of the registry, where
    MachineGuid is missing, so they sent the host name. The client sends this id as
    ``hwid_prev`` when it signs in, and the server moves a key, an account or a trial
    still bound to it to the new id once, so the customer keeps the same device seat
    """
    global _previous, _previous_known
    if _previous_known:
        return _previous

    previous = None
    if platform.system() == "Windows":
        try:
            current = get_hardware_id()
        except PwfHardwareIdError:
            current = ""
        old = _legacy_windows_id() if current else ""
        if old and old != current:
            previous = old
    _previous, _previous_known = previous, True
    return _previous


def reset_hardware_id_cache() -> None:
    """Clear the cache. Only useful in tests"""
    global _cached, _previous, _previous_known
    _cached = None
    _previous, _previous_known = None, False


def _resolve() -> str:
    system = platform.system()
    if system == "Windows":
        return _windows_machine_guid()
    if system == "Darwin":
        return _mac_platform_uuid()
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                return fh.read().strip()
    return ""


def _windows_machine_guid() -> str:
    # The registry API itself, no reg.exe: nothing found on the PATH or in the working
    # folder can answer in its place. KEY_WOW64_64KEY is ignored on 32-bit Windows
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _CRYPTOGRAPHY_KEY, 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        value, kind = winreg.QueryValueEx(key, "MachineGuid")
    return value.strip() if kind == winreg.REG_SZ and isinstance(value, str) else ""


def _legacy_windows_id() -> str:
    """What 1.7.0 and older computed on Windows: reg.exe's answer, else the host name.
    reg.exe now comes from the system folder by its full path, and their "unknown-host"
    is never sent"""
    try:
        reg = os.path.join(_windows_system_dir(), "reg.exe")
    except OSError:
        return ""
    out = _run([reg, "query", "HKLM\\" + _CRYPTOGRAPHY_KEY, "/v", "MachineGuid"])
    # "    MachineGuid    REG_SZ    2f5a1c8e-..."
    marker = out.upper().find("REG_SZ")
    value = "" if marker < 0 else out[marker + len("REG_SZ"):].strip()
    return value or _hostname()


def _windows_system_dir() -> str:
    # GetSystemDirectoryW rather than %SystemRoot%, which is easier to change. A 32-bit
    # Python gets System32 too, and Windows maps it to SysWOW64 for that process: the
    # same reg.exe the PATH found before
    import ctypes

    buf = ctypes.create_unicode_buffer(512)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not n or n >= len(buf):
        raise OSError("GetSystemDirectoryW failed")
    return buf.value


def _mac_platform_uuid() -> str:
    out = _run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
    return m.group(1) if m else ""


def _run(args: list[str]) -> str:
    try:
        # CREATE_NO_WINDOW keeps a console from flashing over a GUI app, the same
        # concern as windowsHide in the Node client
        flags = 0x08000000 if platform.system() == "Windows" else 0
        out = subprocess.run(
            args,
            capture_output=True,
            timeout=5,
            creationflags=flags,
            check=False,
        )
        return out.stdout.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _hostname() -> str:
    try:
        return (socket.gethostname() or "").strip()
    except Exception:
        return ""
