"""CyberShield Lab & Auditor - Real SQLite In-Memory SQL Injection Educational Sandbox."""
import re
import sqlite3
from datetime import datetime


WAF_PATTERNS = [
    (r"(\bOR\b|\bAND\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?", "Boolean-based Tautology Injection"),
    (r"\bUNION\b.+\bSELECT\b", "UNION-based Data Extraction"),
    (r"(--|#|/\*)", "SQL Comment Truncation"),
    (r";\s*(DROP|DELETE|UPDATE|INSERT|ALTER)\b", "Stacked Query Modification"),
    (r"'\s*(OR|AND)\s*'", "String Tautology Bypass"),
]


def _create_sandbox_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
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
    sample_users = [
        ("admin", "Cyber@Admin#2026!", "System Administrator", "Admin", "Security Operations"),
        ("analyst_01", "SecOps$99", "SOC Analyst", "Security Analyst", "Blue Team"),
        ("mohammed", "LabUser#301", "Mohammed", "Developer", "Cyber Lab"),
        ("demo_user", "NetLab2026*", "Demo Account", "Standard User", "Testing"),
        ("lab_monitor", "SOC_Watch!44", "Lab Monitor", "SOC Operator", "Cyber Lab 01"),
    ]
    cur.executemany(
        "INSERT INTO users (username, password, full_name, role, department) VALUES (?, ?, ?, ?, ?)",
        sample_users,
    )
    conn.commit()
    return conn


def _check_waf(value: str) -> tuple[bool, str | None]:
    for pattern, reason in WAF_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE):
            return True, reason
    return False, None


def run_sqli_simulation(username: str, password: str, defense_enabled: bool) -> dict:
    """
    Runs a real SQLite query against a fresh ephemeral in-memory database.
    - When defense_enabled is False: intentionally executes unsafe string interpolation
      inside the isolated sandbox to demonstrate how SQL Injection works.
    - When defense_enabled is True: runs WAF signature inspection + safe parameterized query.
    """
    timestamp = datetime.now().strftime("%H:%M:%S")
    username = (username or "")[:180]
    password = (password or "")[:180]

    waf_triggered_u, waf_reason_u = _check_waf(username)
    waf_triggered_p, waf_reason_p = _check_waf(password)
    waf_triggered = waf_triggered_u or waf_triggered_p
    waf_reason = waf_reason_u or waf_reason_p

    conn = _create_sandbox_db()
    cur = conn.cursor()

    try:
        if defense_enabled:
            parameterized_sql = "SELECT id, username, full_name, role, department FROM users WHERE username = ? AND password = ?"
            if waf_triggered:
                return {
                    "timestamp": timestamp,
                    "defense_enabled": True,
                    "status": "blocked_by_waf",
                    "authenticated": False,
                    "waf_triggered": True,
                    "waf_reason": waf_reason,
                    "executed_sql": parameterized_sql,
                    "bound_params": [username, password],
                    "rows_returned": [],
                    "message_en": f"WAF & Parameterized Defense blocked malicious SQLi payload ({waf_reason}). Zero records leaked.",
                    "message_ar": f"تم صد الهجوم بواسطة جدار تطبيقات الويب (WAF) والاستعلامات المُعاملَة ({waf_reason}). لم يتم تسريب أي بيانات.",
                }

            cur.execute(parameterized_sql, (username, password))
            rows = [
                {
                    "id": r[0],
                    "username": r[1],
                    "full_name": r[2],
                    "role": r[3],
                    "department": r[4],
                }
                for r in cur.fetchall()
            ]
            auth_ok = len(rows) > 0
            return {
                "timestamp": timestamp,
                "defense_enabled": True,
                "status": "authenticated" if auth_ok else "denied",
                "authenticated": auth_ok,
                "waf_triggered": False,
                "waf_reason": None,
                "executed_sql": parameterized_sql,
                "bound_params": [username, "***"],
                "rows_returned": rows,
                "message_en": (
                    f"Legitimate login verified safely via parameterized query for {rows[0]['username']}."
                    if auth_ok
                    else "Invalid credentials. Parameterized query safely rejected authentication."
                ),
                "message_ar": (
                    f"تم التحقق من تسجيل الدخول الشرعي بأمان عبر الاستعلام المُعامَل للمستخدم {rows[0]['username']}."
                    if auth_ok
                    else "بيانات الدخول غير صحيحة. تم رفض الدخول بأمان عبر الاستعلامات المُعاملَة."
                ),
            }

        # Vulnerable educational sandbox mode (ephemeral in-memory DB only)
        unsafe_sql = (
            f"SELECT id, username, full_name, role, password FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        try:
            cur.execute(unsafe_sql)
            raw_rows = cur.fetchall()
            rows = []
            for r in raw_rows:
                # Handle UNION queries that might have fewer/different columns safely
                rows.append(
                    {
                        "id": str(r[0]) if len(r) > 0 else "",
                        "username": str(r[1]) if len(r) > 1 else "",
                        "full_name": str(r[2]) if len(r) > 2 else "",
                        "role": str(r[3]) if len(r) > 3 else "",
                        "password": str(r[4]) if len(r) > 4 else "",
                    }
                )
            compromised = len(rows) > 0 and (waf_triggered or len(rows) > 1 or "'" in username or "'" in password)
            return {
                "timestamp": timestamp,
                "defense_enabled": False,
                "status": "compromised" if compromised else ("authenticated" if rows else "denied"),
                "authenticated": len(rows) > 0,
                "waf_triggered": waf_triggered,
                "waf_reason": waf_reason,
                "executed_sql": unsafe_sql,
                "bound_params": None,
                "rows_returned": rows,
                "message_en": (
                    f"CRITICAL BREACH! SQL Injection bypassed authentication and exposed {len(rows)} database record(s)!"
                    if compromised
                    else (
                        "Logged in with valid credentials (system still vulnerable to SQLi)."
                        if rows
                        else "Query returned 0 rows. Try an injection payload like ' OR '1'='1' --"
                    )
                ),
                "message_ar": (
                    f"اختراق حرج! نجح حقن SQL في تجاوز المصادقة وكشف {len(rows)} سجل من قاعدة البيانات!"
                    if compromised
                    else (
                        "تم تسجيل الدخول ببيانات صحيحة (النظام لا يزال عرضة لحقن SQL)."
                        if rows
                        else "الاستعلام لم يُرجع أي صفوف. جرّب حمولة اختراق مثل: ' OR '1'='1' --"
                    )
                ),
            }
        except sqlite3.Error as err:
            return {
                "timestamp": timestamp,
                "defense_enabled": False,
                "status": "sql_error",
                "authenticated": False,
                "waf_triggered": waf_triggered,
                "waf_reason": waf_reason,
                "executed_sql": unsafe_sql,
                "bound_params": None,
                "rows_returned": [],
                "sql_error": str(err),
                "message_en": f"SQL Syntax Error leaked internal DB error: {err} (Information Disclosure vulnerability!)",
                "message_ar": f"خطأ SQL كشف تفاصيل قاعدة البيانات الداخلية: {err} (ثغرة كشف المعلومات!)",
            }
    finally:
        conn.close()
