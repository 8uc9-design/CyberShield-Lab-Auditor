"""CyberShield Lab & Auditor - Persistent Branding & Configuration Store."""
import json
from pathlib import Path

CONFIG_FILE = Path(__file__).resolve().parent.parent / "config.json"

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


def load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            merged = dict(DEFAULT_CONFIG)
            merged.update({k: v for k, v in data.items() if k in DEFAULT_CONFIG and isinstance(v, str)})
            return merged
        except Exception:
            pass
    return dict(DEFAULT_CONFIG)


def save_config(new_data: dict) -> dict:
    current = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            current.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
        except Exception:
            pass
    for key in DEFAULT_CONFIG:
        if key in new_data and isinstance(new_data[key], str):
            val = new_data[key].strip()
            if val:
                current[key] = val
    CONFIG_FILE.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
    return current
