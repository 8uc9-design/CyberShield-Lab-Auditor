"""CyberShield Lab & Auditor - Real SQLite In-Memory SQL Injection Educational Sandbox.

Every request builds a brand-new ``:memory:`` database, so nothing a student injects can persist,
escape the process, or touch the disk. A SQLite progress handler aborts runaway queries
(e.g. ``WITH RECURSIVE`` loops or huge ``randomblob()`` calls) so one payload cannot freeze the server.
"""
from __future__ import annotations

import re
import sqlite3
import time
from datetime import datetime

WAF_PATTERNS = [
    (r"(\bOR\b|\bAND\b)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?", "Boolean-based Tautology Injection", "حقن منطقي (Tautology)"),
    (r"\bUNION\b[\s\S]*\bSELECT\b", "UNION-based Data Extraction", "استخراج بيانات عبر UNION"),
    (r"(--|#|/\*)", "SQL Comment Truncation", "اقتطاع الاستعلام بالتعليقات"),
    (r";\s*\w+", "Stacked Query Injection", "حقن استعلامات متتالية"),
    (r"'\s*(OR|AND)\s*'", "String Tautology Bypass", "تجاوز منطقي نصي"),
    (r"\b(SLEEP|RANDOMBLOB|LOAD_EXTENSION|SQLITE_VERSION)\s*\(", "Dangerous SQL Function Call", "استدعاء دالة SQL خطرة"),
]

_MAX_INPUT = 180
_QUERY_BUDGET_SECONDS = 1.5

SAMPLE_USERS = [
    ("admin", "Cyber@Admin#2026!", "System Administrator", "Admin", "Security Operations"),
    ("analyst_01", "SecOps$99", "SOC Analyst", "Security Analyst", "Blue Team"),
    ("mohammed", "LabUser#301", "Mohammed", "Developer", "Cyber Lab"),
    ("demo_user", "NetLab2026*", "Demo Account", "Standard User", "Testing"),
    ("lab_monitor", "SOC_Watch!44", "Lab Monitor", "SOC Operator", "Cyber Lab 01"),
]


def _create_sandbox_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            department TEXT NOT NULL
        )
        """
    )
    cur.executemany(
        "INSERT INTO users (username, password, full_name, role, department) VALUES (?, ?, ?, ?, ?)",
        SAMPLE_USERS,
    )
    conn.commit()
    deadline = time.monotonic() + _QUERY_BUDGET_SECONDS
    # Returning a truthy value aborts the running statement (raises sqlite3.OperationalError: interrupted).
    conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10_000)
    return conn


def _check_waf(value: str) -> tuple[bool, str | None, str | None]:
    for pattern, reason_en, reason_ar in WAF_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE):
            return True, reason_en, reason_ar
    return False, None, None


def _cell(row: tuple, idx: int) -> str:
    return "" if idx >= len(row) or row[idx] is None else str(row[idx])[:120]


def run_sqli_simulation(username: str, password: str, defense_enabled: bool) -> dict:
    """
    Runs a real SQLite query against a fresh ephemeral in-memory database.
    - defense_enabled False: intentionally executes unsafe string interpolation inside the isolated
      sandbox to demonstrate how SQL Injection works.
    - defense_enabled True: WAF signature inspection + safe parameterized query.
    """
    timestamp = datetime.now().strftime("%H:%M:%S")
    username = str(username or "")[:_MAX_INPUT]
    password = str(password or "")[:_MAX_INPUT]

    trig_u, reason_u_en, reason_u_ar = _check_waf(username)
    trig_p, reason_p_en, reason_p_ar = _check_waf(password)
    waf_triggered = trig_u or trig_p
    waf_reason = reason_u_en or reason_p_en
    waf_reason_ar = reason_u_ar or reason_p_ar

    conn = _create_sandbox_db()
    cur = conn.cursor()
    base = {"timestamp": timestamp, "defense_enabled": defense_enabled, "waf_triggered": waf_triggered,
            "waf_reason": waf_reason, "waf_reason_ar": waf_reason_ar}
    try:
        if defense_enabled:
            parameterized_sql = (
                "SELECT id, username, full_name, role, department FROM users WHERE username = ? AND password = ?"
            )
            if waf_triggered:
                return {
                    **base,
                    "status": "blocked_by_waf",
                    "authenticated": False,
                    "executed_sql": parameterized_sql,
                    "bound_params": [username, "***"],
                    "rows_returned": [],
                    "message_en": f"WAF blocked the payload ({waf_reason}) before it reached the database. Zero records leaked.",
                    "message_ar": f"حجب جدار تطبيقات الويب (WAF) الحمولة ({waf_reason_ar}) قبل وصولها إلى قاعدة البيانات. لم يُسرَّب أي سجل.",
                }

            cur.execute(parameterized_sql, (username, password))
            rows = [
                {"id": str(r[0]), "username": r[1], "full_name": r[2], "role": r[3], "password": ""}
                for r in cur.fetchall()
            ]
            auth_ok = bool(rows)
            return {
                **base,
                "status": "authenticated" if auth_ok else "denied",
                "authenticated": auth_ok,
                "executed_sql": parameterized_sql,
                "bound_params": [username, "***"],
                "rows_returned": rows,
                "message_en": (
                    f"Legitimate login verified safely via parameterized query for '{rows[0]['username']}'."
                    if auth_ok
                    else "Invalid credentials. The parameterized query treated the input as plain text and safely rejected it."
                ),
                "message_ar": (
                    f"تم التحقق من تسجيل الدخول الشرعي بأمان عبر الاستعلام المُعامَل للمستخدم '{rows[0]['username']}'."
                    if auth_ok
                    else "بيانات الدخول غير صحيحة. عامل الاستعلام المُعامَل المدخلات كنص عادي ورفضها بأمان."
                ),
            }

        # ---------- Vulnerable educational mode (ephemeral in-memory DB only) ----------
        unsafe_sql = (
            "SELECT id, username, full_name, role, password FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        try:
            cur.execute(unsafe_sql)
            raw_rows = cur.fetchmany(50)
        except sqlite3.Error as err:
            msg = str(err)
            if "interrupted" in msg.lower():
                msg = "query aborted: exceeded the sandbox time budget"
            return {
                **base,
                "status": "sql_error",
                "authenticated": False,
                "executed_sql": unsafe_sql,
                "bound_params": None,
                "rows_returned": [],
                "sql_error": msg,
                "message_en": f"The database error was leaked to the client: \"{msg}\". Verbose errors help attackers map the query (Information Disclosure).",
                "message_ar": f"تم كشف رسالة خطأ قاعدة البيانات للمستخدم: \"{msg}\". الأخطاء المفصّلة تساعد المهاجم على فهم بنية الاستعلام (كشف معلومات).",
            }

        rows = [
            {"id": _cell(r, 0), "username": _cell(r, 1), "full_name": _cell(r, 2), "role": _cell(r, 3), "password": _cell(r, 4)}
            for r in raw_rows
        ]
        legit = any(u == username and p == password for u, p, *_ in SAMPLE_USERS)
        compromised = bool(rows) and not legit
        return {
            **base,
            "status": "compromised" if compromised else ("authenticated" if rows else "denied"),
            "authenticated": bool(rows),
            "executed_sql": unsafe_sql,
            "bound_params": None,
            "rows_returned": rows,
            "message_en": (
                f"CRITICAL BREACH! The injected input rewrote the SQL logic, bypassed authentication and exposed {len(rows)} record(s) including passwords."
                if compromised
                else (
                    "Logged in with valid credentials — but the query is still built by string concatenation and remains injectable."
                    if rows
                    else "Query returned 0 rows. Try an injection payload such as:  ' OR '1'='1' --"
                )
            ),
            "message_ar": (
                f"اختراق حرج! أعادت المدخلات المحقونة كتابة منطق الاستعلام وتجاوزت المصادقة وكشفت {len(rows)} سجل مع كلمات المرور."
                if compromised
                else (
                    "تم الدخول ببيانات صحيحة، لكن الاستعلام ما زال مبنياً بدمج النصوص ويبقى قابلاً للحقن."
                    if rows
                    else "لم يُرجع الاستعلام أي صف. جرّب حمولة حقن مثل:  ' OR '1'='1' --"
                )
            ),
        }
    finally:
        conn.close()
