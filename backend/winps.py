"""CyberShield Lab & Auditor - Safe, read-only Windows command runner (shared by all backend modules).

Design notes
------------
* Commands are launched WITHOUT ``-ExecutionPolicy Bypass``. Inline ``-Command`` scripts are not
  governed by the execution policy anyway, and the Bypass flag is a classic malware heuristic that
  EDR/antivirus products flag. Leaving it out keeps the auditor quiet and honest.
* PowerShell writes to stdout using the console OEM code page by default, which garbles non-ASCII
  text (Arabic usernames, localized process names, accented hostnames). Every script is prefixed
  with a UTF-8 output-encoding switch so Python can decode it reliably.
* On Windows the child console window is suppressed (CREATE_NO_WINDOW) so no black windows flash
  during an audit.
"""
from __future__ import annotations

import subprocess
import sys

IS_WINDOWS = sys.platform.startswith("win")

_UTF8_PREFIX = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$ProgressPreference='SilentlyContinue';"
)

_CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


def run_ps(script: str, timeout: int = 15) -> tuple[bool, str]:
    """Execute a read-only PowerShell snippet. Returns (ok, stdout). Never raises."""
    if not IS_WINDOWS:
        return False, "powershell-unavailable"
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _UTF8_PREFIX + script],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
        )
        return completed.returncode == 0, (completed.stdout or "").strip()
    except Exception as exc:  # timeout, missing binary, permission error...
        return False, str(exc)


def run_cmd(args: list[str], timeout: int = 10) -> tuple[bool, str]:
    """Execute a plain read-only system command (e.g. ``arp -a``). Never raises."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="oem" if IS_WINDOWS else "utf-8",  # console tools write in the OEM code page
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
        )
        return completed.returncode == 0, (completed.stdout or "").strip()
    except Exception as exc:
        return False, str(exc)
