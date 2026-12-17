"""CyberShield Lab & Auditor - Persistent Branding & Configuration Store.

Thread-safe (the HTTP server is multi-threaded) and crash-safe (atomic replace on write).
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

CONFIG_FILE = Path(__file__).resolve().parent.parent / "config.json"
_LOCK = threading.Lock()
_MAX_FIELD_LEN = 160

DEFAULT_CONFIG = {
    "platform_name_en": "CyberShield Lab & Auditor",
    "platform_name_ar": "منصة CyberShield للمختبر وتدقيق الأمان",
    "college_en": "CyberShield Open-Source Project",
    "college_ar": "مشروع CyberShield مفتوح المصدر",
    "department_en": "Interactive Security Lab & System Auditor",
    "department_ar": "المختبر التفاعلي ومدقق أمان الأنظمة",
    "student_en": "Mohammed",
    "student_ar": "محمد",
    "stage_en": "Open Source Edition",
    "stage_ar": "الإصدار المفتوح",
    "default_lang": "en",
}


def _clean(value: str) -> str:
    # Strip control characters and cap the length so a pasted blob cannot bloat the UI or the PDF.
    value = "".join(ch for ch in value if ch >= " " or ch == "\t").strip()
    return value[:_MAX_FIELD_LEN]


def _read_file() -> dict:
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_file(data: dict) -> None:
    tmp = CONFIG_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, CONFIG_FILE)


def load_config() -> dict:
    with _LOCK:
        merged = dict(DEFAULT_CONFIG)
        if CONFIG_FILE.exists():
            merged.update({k: v for k, v in _read_file().items() if k in DEFAULT_CONFIG and isinstance(v, str) and v.strip()})
        else:
            try:
                _write_file(merged)
            except OSError:
                pass  # read-only USB stick: run with defaults
        if merged.get("default_lang") not in ("en", "ar"):
            merged["default_lang"] = "en"
        return merged


def save_config(new_data: dict) -> dict:
    if not isinstance(new_data, dict):
        new_data = {}
    with _LOCK:
        current = dict(DEFAULT_CONFIG)
        current.update({k: v for k, v in _read_file().items() if k in DEFAULT_CONFIG and isinstance(v, str)})
        for key in DEFAULT_CONFIG:
            val = new_data.get(key)
            if isinstance(val, str):
                val = _clean(val)
                if val:
                    current[key] = val
        if current.get("default_lang") not in ("en", "ar"):
            current["default_lang"] = "en"
        try:
            _write_file(current)
        except OSError:
            pass
        return current
