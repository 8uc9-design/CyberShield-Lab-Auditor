"""CyberShield Lab & Auditor - Real Read-Only Windows System & Network Security Auditor.

Every check is read-only. Checks run in parallel (each PowerShell start-up costs ~0.5 s), so a full
audit finishes in a few seconds instead of 10-15 s.

On non-Windows machines (e.g. a professor's Mac used only for the classroom lab demos) the auditor
returns a clearly labelled DEMO dataset (``"demo": true``) instead of pretending to scan.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import platform
import re
import socket
import threading
from datetime import date, datetime
from pathlib import Path

from .winps import IS_WINDOWS, run_cmd, run_ps

HISTORY_FILE = Path(__file__).resolve().parent.parent / "audit_history.json"
HISTORY_LIMIT = 20
_HISTORY_LOCK = threading.Lock()

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Pass": 4}

RISKY_PORTS = {
    21: ("FTP", "High", "Cleartext file transfer protocol exposes credentials.", "بروتوكول نقل ملفات غير مشفّر يكشف بيانات الدخول."),
    23: ("Telnet", "Critical", "Unencrypted remote terminal protocol; replace with SSH.", "طرفية بعيدة غير مشفّرة؛ استبدلها بـ SSH."),
    25: ("SMTP", "Medium", "Mail relay service exposed on a workstation.", "خدمة ترحيل بريد مكشوفة على محطة عمل."),
    135: ("MSRPC", "Medium", "RPC Endpoint Mapper listening on the network.", "خدمة RPC Endpoint Mapper تستمع على الشبكة."),
    139: ("NetBIOS", "High", "Legacy NetBIOS session service exposed.", "خدمة جلسات NetBIOS القديمة مكشوفة."),
    445: ("SMB", "High", "Windows file sharing exposed; a common lateral-movement target.", "مشاركة ملفات Windows مكشوفة؛ هدف شائع للانتشار الجانبي."),
    1433: ("MSSQL", "High", "Database engine listening on a network interface.", "محرك قاعدة بيانات يستمع على واجهة الشبكة."),
    3306: ("MySQL", "High", "MySQL database listening on a network interface.", "قاعدة MySQL تستمع على واجهة الشبكة."),
    3389: ("RDP", "Critical", "Remote Desktop exposed; prime brute-force target.", "سطح المكتب البعيد مكشوف؛ هدف رئيسي لهجمات التخمين."),
    5900: ("VNC", "Critical", "VNC remote desktop service exposed.", "خدمة VNC لسطح المكتب البعيد مكشوفة."),
    5985: ("WinRM HTTP", "Medium", "Windows Remote Management unencrypted HTTP listener.", "مستمع إدارة Windows عن بُعد عبر HTTP غير مشفّر."),
}


def _finding(fid, cis, name_en, name_ar, cat_en, cat_ar, severity, impact, st_en, st_ar, desc_en, desc_ar, fix, **extra) -> dict:
    return {
        "id": fid, "cis": cis, "name_en": name_en, "name_ar": name_ar, "category_en": cat_en, "category_ar": cat_ar,
        "severity": severity, "passed": severity == "Pass", "score_impact": impact if severity != "Pass" else 0,
        "status_en": st_en, "status_ar": st_ar, "description_en": desc_en, "description_ar": desc_ar,
        "fix_command": fix, **extra,
    }


def _json(out: str):
    try:
        return json.loads(out)
    except (ValueError, TypeError):
        return None


# ------------------------------------------------------------------ host
def _get_host_metadata() -> dict:
    hostname = socket.gethostname()
    local_ip = "127.0.0.1"
    try:
        # UDP "connect" sends no packet; it only asks the OS which interface would route outward.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            local_ip = s.getsockname()[0]
    except OSError:
        try:
            local_ip = socket.gethostbyname(hostname)
        except OSError:
            pass
    os_caption = f"{platform.system()} {platform.release()}"
    ok, out = run_ps("(Get-CimInstance Win32_OperatingSystem).Caption")
    if ok and out:
        os_caption = out.splitlines()[0].strip()
    return {
        "hostname": hostname,
        "ip_address": local_ip,
        "os_name": os_caption,
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "username": os.environ.get("USERNAME") or os.environ.get("USER") or "Unknown",
    }


# ------------------------------------------------------------------ checks
def _check_firewall():
    ok, out = run_ps("Get-NetFirewallProfile | Select-Object Name, @{N='Enabled';E={[string]$_.Enabled}} | ConvertTo-Json -Compress")
    parsed = _json(out) if ok else None
    profiles = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    fix = "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"
    desc_en = "Host-based firewall filters unauthorized inbound traffic and limits lateral movement inside university labs."
    desc_ar = "جدار الحماية المحلي يمنع الاتصالات غير المصرح بها ويحدّ من انتشار الهجمات داخل مختبرات الجامعة."
    if not profiles:
        return ({"status": "unknown", "active_count": 0, "total": 3, "disabled": []},
                _finding("fw_profiles", "CIS 9.1 - 9.3", "Windows Defender Firewall Profiles", "ملفات تعريف جدار حماية Windows",
                         "Network & Firewall", "الشبكة وجدار الحماية", "Medium", 8,
                         "Unable to query firewall status", "تعذّرت قراءة حالة جدار الحماية", desc_en, desc_ar, fix, unverified=True))
    on = [str(p.get("Name")) for p in profiles if str(p.get("Enabled")).lower() in ("true", "1")]
    off = [str(p.get("Name")) for p in profiles if str(p.get("Enabled")).lower() not in ("true", "1")]
    sev = "Pass" if not off else ("Critical" if not on else "High")
    summary = {"status": "active" if not off else ("partial" if on else "disabled"), "active_count": len(on), "total": len(profiles), "disabled": off}
    return summary, _finding(
        "fw_profiles", "CIS 9.1 - 9.3", "Windows Defender Firewall Profiles", "ملفات تعريف جدار حماية Windows",
        "Network & Firewall", "الشبكة وجدار الحماية", sev, 20 if not on else 12,
        f"All {len(profiles)} profiles active ({', '.join(on)})" if not off else f"Disabled on: {', '.join(off)}",
        f"جميع الملفات ({len(profiles)}) مفعّلة ({', '.join(on)})" if not off else f"معطّل في: {', '.join(off)}",
        desc_en, desc_ar, fix)


def _check_defender():
    fix = "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature"
    desc_en = "Real-time endpoint protection detects malware, ransomware and malicious scripts as they run."
    desc_ar = "الحماية الفورية لنقطة النهاية تكتشف البرمجيات الخبيثة وبرامج الفدية والسكربتات الضارة لحظة تشغيلها."
    ok, out = run_ps("Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge | ConvertTo-Json -Compress")
    data = _json(out) if ok else None
    data = data if isinstance(data, dict) else {}
    av_on = bool(data.get("AntivirusEnabled"))
    rtp_on = bool(data.get("RealTimeProtectionEnabled"))
    sig_age = data.get("AntivirusSignatureAge")
    sig_age = sig_age if isinstance(sig_age, int) else None

    if not (av_on and rtp_on):
        # Defender is passive/disabled when a third-party AV is registered: ask Security Center before failing.
        ok2, out2 = run_ps("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | "
                           "Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' } | Select-Object -ExpandProperty displayName")
        names = [ln.strip() for ln in out2.splitlines() if ln.strip()] if ok2 and out2 else []
        if names:
            return ({"status": "protected", "product": names[0], "sig_age": None},
                    _finding("av_defender", "CIS 18.10.43", "Endpoint Antivirus & Real-Time Protection", "مضاد الفيروسات والحماية الفورية",
                             "Endpoint Security", "أمن نقطة النهاية", "Pass", 0,
                             f"Protected by {names[0]}", f"محمي بواسطة {names[0]}", desc_en, desc_ar, fix))
        if not data:
            return ({"status": "unknown", "product": "Windows Defender", "sig_age": None},
                    _finding("av_defender", "CIS 18.10.43", "Windows Defender Real-Time Protection", "الحماية الفورية لـ Windows Defender",
                             "Endpoint Security", "أمن نقطة النهاية", "High", 12,
                             "No active antivirus could be verified", "تعذّر التحقق من وجود مضاد فيروسات فعّال", desc_en, desc_ar, fix, unverified=True))

    protected = av_on and rtp_on
    stale = sig_age is not None and sig_age > 7
    sev = "Critical" if not protected else ("Medium" if stale else "Pass")
    if not protected:
        st_en, st_ar = "Real-time protection is OFF", "الحماية الفورية متوقفة!"
    elif sig_age is not None:
        st_en = f"Active - definitions {sig_age} day(s) old" + (" (outdated)" if stale else "")
        st_ar = f"مفعّل - عمر التعريفات {sig_age} يوم" + (" (قديمة)" if stale else "")
    else:
        st_en, st_ar = "Active & protected", "مفعّل ومحمي"
    return ({"status": "protected" if protected and not stale else "at_risk", "product": "Microsoft Defender", "sig_age": sig_age},
            _finding("av_defender", "CIS 18.10.43", "Microsoft Defender Real-Time Protection", "الحماية الفورية لـ Microsoft Defender",
                     "Endpoint Security", "أمن نقطة النهاية", sev, 18 if not protected else 6, st_en, st_ar, desc_en, desc_ar, fix))


def _check_open_ports():
    ok, out = run_ps("Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort | ConvertTo-Json -Compress")
    parsed = _json(out) if ok else None
    rows = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    exposed: dict[int, str] = {}
    listening = set()
    for c in rows:
        try:
            port = int(c.get("LocalPort") or 0)
        except (TypeError, ValueError):
            continue
        addr = str(c.get("LocalAddress", ""))
        listening.add(port)
        loopback_only = addr.startswith("127.") or addr == "::1"
        if not loopback_only and port in RISKY_PORTS:
            exposed.setdefault(port, addr)

    findings, flagged = [], []
    for port in sorted(exposed):
        svc, sev, d_en, d_ar = RISKY_PORTS[port]
        addr = exposed[port]
        flagged.append({"port": port, "service": svc, "address": addr, "severity": sev})
        findings.append(_finding(
            f"port_{port}", "CIS 9.x / Attack Surface", f"{svc} Port {port} Exposed", f"المنفذ {port} ({svc}) مكشوف على الشبكة",
            "Network & Ports", "الشبكة والمنافذ", sev, 12 if sev == "Critical" else (7 if sev == "High" else 4),
            f"Listening on {addr}:{port}", f"يستمع على {addr}:{port}", d_en, d_ar,
            f"New-NetFirewallRule -DisplayName 'CyberShield - Block {svc} {port}' -Direction Inbound -LocalPort {port} -Protocol TCP -Action Block"))
    if not findings:
        unverified = not rows
        findings.append(_finding(
            "ports_clean", "CIS 9.x / Attack Surface", "High-Risk Network Ports Exposure", "فحص المنافذ الشبكية عالية الخطورة",
            "Network & Ports", "الشبكة والمنافذ", "Low" if unverified else "Pass", 2,
            "Listening ports could not be enumerated" if unverified else f"0 risky ports exposed ({len(listening)} listeners in total)",
            "تعذّر حصر المنافذ المستمعة" if unverified else f"لا توجد منافذ خطرة مكشوفة ({len(listening)} منفذ مستمع إجمالاً)",
            "No high-risk services (Telnet, FTP, RDP, SMB, exposed databases) should listen on network interfaces.",
            "يجب ألا تستمع أي خدمة عالية الخطورة (Telnet أو FTP أو RDP أو SMB أو قواعد بيانات) على واجهات الشبكة.",
            "Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Format-Table LocalAddress,LocalPort,OwningProcess",
            unverified=unverified))
    return {"total_listening": len(listening), "flagged_count": len(flagged), "flagged_ports": flagged}, findings


_NET_ACCOUNTS_KEYS = {
    "min_len": ("minimum password length",),
    "lockout": ("lockout threshold",),
    "max_age": ("maximum password age",),
}


def _parse_net_accounts(out: str) -> tuple[int | None, int | None, int | None]:
    """Parse `net accounts`. English labels first; positional fallback for localized Windows (e.g. Arabic UI)."""
    lines = [ln for ln in out.splitlines() if ln.strip()]
    vals: dict[str, int | None] = {"min_len": None, "lockout": None, "max_age": None}
    found_label = False
    for ln in lines:
        low = ln.lower()
        for key, labels in _NET_ACCOUNTS_KEYS.items():
            if any(lbl in low for lbl in labels):
                found_label = True
                m = re.search(r"(\d+)\s*$", ln.strip())
                vals[key] = int(m.group(1)) if m else 0  # "Never" / "Unlimited" -> 0
    if not found_label and len(lines) >= 6:
        # Fixed order on every Windows language: force logoff, min age, MAX AGE, MIN LENGTH, history, LOCKOUT THRESHOLD...
        def num(i):
            m = re.search(r"(\d+)\s*$", lines[i].strip())
            return int(m.group(1)) if m else 0
        vals = {"max_age": num(2), "min_len": num(3), "lockout": num(5)}
    return vals["min_len"], vals["lockout"], vals["max_age"]


def _check_password_policy():
    ok, out = run_cmd(["net", "accounts"])
    min_len, lockout, max_age = _parse_net_accounts(out) if ok and out else (None, None, None)
    fix = "net accounts /minpwlen:12 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15"
    desc_en = "A minimum length of 12+ characters and an account lockout threshold (1-10 attempts) defeat online brute-force attacks."
    desc_ar = "حدّ أدنى لطول كلمة المرور (12 حرفاً فأكثر) مع قفل الحساب بعد 1-10 محاولات فاشلة يُحبط هجمات التخمين."
    if min_len is None:
        return ({"passed": False, "unverified": True, "min_length": None, "lockout_threshold": None, "max_age": None},
                _finding("password_policy", "CIS 1.1.4 & 1.2.2", "Password Length & Account Lockout Policy", "سياسة طول كلمة المرور وقفل الحساب",
                         "Identity & Auth", "الهوية والمصادقة", "Low", 3, "Policy could not be read", "تعذّرت قراءة السياسة",
                         desc_en, desc_ar, fix, unverified=True))
    strong_len = min_len >= 12
    ok_len = min_len >= 8
    has_lockout = lockout is not None and 0 < lockout <= 10
    if strong_len and has_lockout:
        sev, impact = "Pass", 0
    elif not ok_len and not has_lockout:
        sev, impact = "High", 12
    else:
        sev, impact = "Medium", 6
    lock_en = f"{lockout} attempts" if lockout else "Never"
    lock_ar = f"بعد {lockout} محاولات" if lockout else "غير مفعّل"
    return ({"passed": sev == "Pass", "min_length": min_len, "lockout_threshold": lockout, "max_age": max_age},
            _finding("password_policy", "CIS 1.1.4 & 1.2.2", "Password Length & Account Lockout Policy", "سياسة طول كلمة المرور وقفل الحساب",
                     "Identity & Auth", "الهوية والمصادقة", sev, impact,
                     f"Min length: {min_len} chars | Lockout: {lock_en}", f"أقل طول: {min_len} أحرف | القفل: {lock_ar}",
                     desc_en, desc_ar, fix))


def _check_uac():
    ok, out = run_ps(
        "$p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction SilentlyContinue; "
        "if ($p) { [pscustomobject]@{EnableLUA=$p.EnableLUA; Consent=$p.ConsentPromptBehaviorAdmin; Secure=$p.PromptOnSecureDesktop} | ConvertTo-Json -Compress }"
    )
    d = _json(out) if ok else None
    fix = ("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1; "
           "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'ConsentPromptBehaviorAdmin' -Value 2")
    desc_en = "UAC stops software from silently elevating to Administrator privileges."
    desc_ar = "يمنع التحكم بحساب المستخدم (UAC) البرامج من رفع صلاحياتها إلى مدير النظام بصمت."
    args = ("uac_level", "CIS 2.3.17.1", "User Account Control (UAC) Protection", "حماية التحكم بحساب المستخدم (UAC)", "Access Control", "التحكم بالوصول")
    if not isinstance(d, dict):
        return _finding(*args, "Low", 3, "UAC settings could not be read", "تعذّرت قراءة إعدادات UAC", desc_en, desc_ar, fix, unverified=True)
    lua = d.get("EnableLUA")
    consent = d.get("Consent")
    lua = 1 if lua is None else int(lua)          # absent value = Windows default (enabled)
    consent = 5 if consent is None else int(consent)
    # ConsentPromptBehaviorAdmin: 0 = elevate WITHOUT prompting (insecure); 1-5 = some form of prompt (1 and 2 are the strictest).
    if lua != 1:
        return _finding(*args, "High", 12, "UAC is DISABLED (silent privilege escalation possible)", "التحكم بحساب المستخدم (UAC) معطّل!", desc_en, desc_ar, fix)
    if consent == 0:
        return _finding(*args, "Medium", 6, "UAC on, but admins are elevated without any prompt", "مفعّل لكن المدير يُرفَع دون أي نافذة تأكيد", desc_en, desc_ar, fix)
    level = {1: "credentials on secure desktop", 2: "consent on secure desktop", 3: "credentials", 4: "consent", 5: "consent for non-Windows binaries (default)"}
    level_ar = {1: "كلمة المرور على سطح مكتب آمن", 2: "موافقة على سطح مكتب آمن", 3: "كلمة المرور", 4: "موافقة", 5: "موافقة للبرامج غير التابعة لـ Windows (افتراضي)"}
    return _finding(*args, "Pass", 0, f"Enabled - admin prompt: {level.get(consent, consent)}", f"مفعّل - نافذة المدير: {level_ar.get(consent, consent)}", desc_en, desc_ar, fix)


def _check_smbv1():
    ok, out = run_ps(
        "$p = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name SMB1 -ErrorAction SilentlyContinue; "
        "$c = Get-Service -Name mrxsmb10 -ErrorAction SilentlyContinue; "
        "[pscustomobject]@{Server= if ($null -eq $p) { 'default' } else { [string]$p.SMB1 }; Client= if ($c) { [string]$c.StartType } else { 'absent' } } | ConvertTo-Json -Compress"
    )
    d = _json(out) if ok else None
    d = d if isinstance(d, dict) else {"Server": "default", "Client": "absent"}
    server_on = str(d.get("Server")) == "1"
    client_on = str(d.get("Client")).lower() not in ("absent", "disabled", "4")
    enabled = server_on or client_on
    where_en = " + ".join(x for x, on in (("server", server_on), ("client driver", client_on)) if on)
    where_ar = " + ".join(x for x, on in (("الخادم", server_on), ("مشغّل العميل", client_on)) if on)
    return _finding(
        "smbv1_protocol", "CIS 18.4.4", "Legacy SMBv1 Protocol Disabled", "تعطيل بروتوكول SMBv1 القديم", "Network Protocol", "بروتوكولات الشبكة",
        "Critical" if enabled else "Pass", 15,
        f"SMBv1 ENABLED ({where_en}) - EternalBlue / WannaCry risk!" if enabled else "Disabled (modern SMBv2/v3 only)",
        f"SMBv1 مفعّل ({where_ar}) - خطر EternalBlue / WannaCry!" if enabled else "معطّل (يعمل بـ SMBv2/v3 الحديث فقط)",
        "SMBv1 is an obsolete protocol exploited by the EternalBlue exploit and the WannaCry / NotPetya worms.",
        "بروتوكول قديم استُغلّ عبر ثغرة EternalBlue في هجمات WannaCry و NotPetya ويجب تعطيله تماماً.",
        "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart")


def _check_rdp():
    ok, out = run_ps(
        "$p = Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -ErrorAction SilentlyContinue; "
        "$n = Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -ErrorAction SilentlyContinue; "
        "[pscustomobject]@{Deny= if ($p) { $p.fDenyTSConnections } else { 1 }; NLA= if ($n) { $n.UserAuthentication } else { 1 } } | ConvertTo-Json -Compress"
    )
    d = _json(out) if ok else None
    d = d if isinstance(d, dict) else {"Deny": 1, "NLA": 1}
    deny = str(d.get("Deny")) != "0"
    nla = str(d.get("NLA")) == "1"
    if deny:
        sev, st_en, st_ar = "Pass", "Disabled (remote attack surface minimized)", "معطّل (تقليل سطح الهجوم عن بُعد)"
    elif nla:
        sev, st_en, st_ar = "Medium", "RDP enabled with NLA - restrict it to VPN / admin hosts", "مفعّل مع NLA - قيّده عبر VPN أو أجهزة الإدارة"
    else:
        sev, st_en, st_ar = "High", "RDP enabled WITHOUT Network Level Authentication", "مفعّل بدون مصادقة مستوى الشبكة (NLA)"
    return _finding(
        "rdp_policy", "CIS 18.10.57", "Remote Desktop (RDP) Service State", "حالة خدمة سطح المكتب البعيد (RDP)", "Remote Access", "الوصول عن بُعد",
        sev, 6 if sev == "Medium" else 10, st_en, st_ar,
        "Disabling unnecessary Remote Desktop access on lab workstations removes a top brute-force and ransomware entry point.",
        "تعطيل سطح المكتب البعيد غير الضروري في حاسبات المختبر يغلق أحد أشهر مداخل هجمات التخمين وبرامج الفدية.",
        "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1")


def _check_guest_account():
    # Match the built-in Guest by its well-known RID (-501): the account NAME is localized ("Invité", "ضيف"...).
    ok, out = run_ps("$g = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1; "
                     "if ($g) { [string]$g.Enabled } else { 'absent' }")
    val = out.strip().lower() if ok else "unknown"
    enabled = val == "true"
    unknown = val not in ("true", "false", "absent")
    return _finding(
        "guest_account", "CIS 2.3.1.2", "Built-in Guest Account Status", "حالة حساب الضيف الافتراضي (Guest)", "Identity & Auth", "الهوية والمصادقة",
        "High" if enabled else ("Low" if unknown else "Pass"), 10 if enabled else 2,
        "Guest account is ENABLED!" if enabled else ("Could not be verified" if unknown else "Disabled (compliant)"),
        "حساب الضيف مفعّل!" if enabled else ("تعذّر التحقق" if unknown else "معطّل (متوافق مع المعيار)"),
        "The built-in Guest account allows anonymous local access and must stay disabled.",
        "حساب الضيف يسمح بالدخول المجهول إلى النظام ويجب أن يبقى معطّلاً دائماً.",
        "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser", unverified=unknown)


def _check_bitlocker():
    ok, out = run_ps(
        "$v = Get-CimInstance -Namespace 'Root\\CIMV2\\Security\\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DriveLetter -eq $env:SystemDrive }; if ($v) { [string]$v.ProtectionStatus } else { 'unknown' }"
    )
    status = out.strip() if ok else "unknown"
    args = ("bitlocker_c", "CIS 18.10.9", "System Drive Encryption (BitLocker)", "تشفير قرص النظام (BitLocker)", "Data Protection", "حماية البيانات")
    desc = ("Full-disk encryption protects academic data if a laptop or lab drive is stolen.",
            "التشفير الكامل للقرص يحمي البيانات الأكاديمية في حال سرقة الجهاز أو القرص الصلب.")
    fix = "Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector"
    if status == "1":
        return _finding(*args, "Pass", 0, "BitLocker protection is ON for the system drive", "حماية BitLocker مفعّلة على قرص النظام", *desc, fix)
    if status in ("0", "2"):
        return _finding(*args, "Medium", 6, "System drive is NOT encrypted (BitLocker off)", "قرص النظام غير مشفّر (BitLocker متوقف)", *desc, fix)
    return _finding(*args, "Low", 2, "Unverified - run the platform as Administrator to read BitLocker",
                    "غير مؤكد - شغّل المنصة كمسؤول لقراءة حالة BitLocker", *desc, fix, unverified=True)


_EP_SCOPES = ("MachinePolicy", "UserPolicy", "CurrentUser", "LocalMachine")  # "Process" is skipped: it is our own child process.
_EP_RISK = {"Unrestricted": "High", "Bypass": "High", "RemoteSigned": "Pass", "AllSigned": "Pass", "Restricted": "Pass"}


def _check_execution_policy():
    ok, out = run_ps("Get-ExecutionPolicy -List | ForEach-Object { [pscustomobject]@{Scope=[string]$_.Scope; Policy=[string]$_.ExecutionPolicy} } | ConvertTo-Json -Compress")
    parsed = _json(out) if ok else None
    rows = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    by_scope = {str(r.get("Scope")): str(r.get("Policy")) for r in rows if isinstance(r, dict)}
    args = ("ps_exec_policy", "CIS 18.10.88 / MS Baseline", "PowerShell Execution Policy", "سياسة تنفيذ PowerShell", "Scripting & Hardening", "السكربتات والتقوية")
    desc = ("The execution policy is a safety net that stops unsigned or downloaded scripts from running by accident. "
            "Unrestricted/Bypass lets any malicious .ps1 run silently; RemoteSigned or AllSigned is recommended.",
            "سياسة التنفيذ شبكة أمان تمنع تشغيل السكربتات غير الموقّعة أو المحمّلة من الإنترنت عن طريق الخطأ. "
            "القيمة Unrestricted أو Bypass تسمح بتشغيل أي سكربت خبيث بصمت، ويُوصى بـ RemoteSigned أو AllSigned.")
    fix = "Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force"
    if not by_scope:
        return _finding(*args, "Low", 2, "Execution policy could not be read", "تعذّرت قراءة سياسة التنفيذ", *desc, fix, unverified=True)
    effective, source = "Restricted", "Windows default"
    for scope in _EP_SCOPES:
        pol = by_scope.get(scope, "Undefined")
        if pol and pol != "Undefined":
            effective, source = pol, scope
            break
    sev = _EP_RISK.get(effective, "Medium")
    gpo = source in ("MachinePolicy", "UserPolicy")
    return _finding(*args, sev, 8,
                    f"Effective: {effective} (set by {source}{' - Group Policy' if gpo else ''})",
                    f"الفعّالة: {effective} (مصدرها {source}{' - سياسة المجموعة' if gpo else ''})",
                    *desc, fix, details={"effective": effective, "source": source, "scopes": by_scope})


def _check_windows_update():
    script = (
        "$d = $null; "
        "try { $d = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate } catch {}; "
        "if (-not $d -or $d.Year -lt 2000) { "
        "  $h = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; "
        "  if ($h) { $d = $h.InstalledOn; $src = 'Get-HotFix ' + $h.HotFixID } "
        "} else { $src = 'Windows Update Agent' }; "
        "if ($d) { [pscustomobject]@{Date=$d.ToString('yyyy-MM-dd'); Source=$src} | ConvertTo-Json -Compress } else { 'unknown' }"
    )
    ok, out = run_ps(script, timeout=25)
    d = _json(out) if ok else None
    args = ("win_update", "CIS 18.10.92 / Patch Mgmt", "Windows Update Recency", "حداثة تحديثات Windows", "Patch Management", "إدارة التحديثات")
    desc = ("Most real-world compromises exploit vulnerabilities that already have a patch. Security updates should be installed at least every 30 days.",
            "معظم الاختراقات الحقيقية تستغل ثغرات صدرت لها تحديثات بالفعل. يجب تثبيت التحديثات الأمنية مرة كل 30 يوماً على الأقل.")
    fix = "Start-Process 'ms-settings:windowsupdate'; UsoClient.exe StartInteractiveScan"
    if not isinstance(d, dict) or not d.get("Date"):
        return _finding(*args, "Low", 3, "Last update date could not be determined", "تعذّر تحديد تاريخ آخر تحديث", *desc, fix, unverified=True)
    try:
        last = date.fromisoformat(str(d["Date"]))
    except ValueError:
        return _finding(*args, "Low", 3, "Last update date could not be determined", "تعذّر تحديد تاريخ آخر تحديث", *desc, fix, unverified=True)
    days = (date.today() - last).days
    sev = "Pass" if days <= 30 else ("Medium" if days <= 60 else ("High" if days <= 120 else "Critical"))
    impact = {"Medium": 6, "High": 10, "Critical": 14}.get(sev, 0)
    return _finding(*args, sev, impact,
                    f"Last successful update: {last.isoformat()} ({days} day(s) ago)",
                    f"آخر تحديث ناجح: {last.isoformat()} (قبل {days} يوم)",
                    *desc, fix, details={"last_update": last.isoformat(), "days_ago": days, "source": d.get("Source")})


# ------------------------------------------------------------------ orchestration
def _grade_from_score(score: int) -> str:
    for limit, grade in ((95, "A+"), (88, "A"), (80, "B+"), (72, "B"), (62, "C"), (50, "D")):
        if score >= limit:
            return grade
    return "F"


def _finalize(host: dict, summaries: dict, findings: list[dict], demo: bool = False) -> dict:
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 5), -f["score_impact"]))
    score = max(0, min(100, 100 - sum(f["score_impact"] for f in findings)))
    counts = {k: sum(1 for f in findings if f["severity"] == k) for k in SEV_ORDER}
    now = datetime.now()
    return {
        "audit_id": f"AUD-{now.strftime('%Y%m%d-%H%M%S')}",
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
        "engine": "CyberShield Auditor 3.1",
        "demo": demo,
        "host": host,
        "score": score,
        "grade": _grade_from_score(score),
        "total_checks": len(findings),
        "passed_checks": counts["Pass"],
        "failed_checks": len(findings) - counts["Pass"],
        "severity_counts": counts,
        "summary": summaries,
        "findings": findings,
    }


def run_full_system_audit() -> dict:
    """Run all safe, read-only Windows checks in parallel and compute a CIS-aligned posture score."""
    if not IS_WINDOWS:
        result = _demo_audit()
        _save_history(result)
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        f_host = ex.submit(_get_host_metadata)
        f_fw = ex.submit(_check_firewall)
        f_av = ex.submit(_check_defender)
        f_ports = ex.submit(_check_open_ports)
        f_pwd = ex.submit(_check_password_policy)
        singles = [ex.submit(fn) for fn in (_check_uac, _check_smbv1, _check_rdp, _check_guest_account,
                                            _check_bitlocker, _check_execution_policy, _check_windows_update)]
        fw_sum, fw_f = f_fw.result()
        av_sum, av_f = f_av.result()
        ports_sum, port_fs = f_ports.result()
        pwd_sum, pwd_f = f_pwd.result()
        findings = [fw_f, av_f, *port_fs, pwd_f, *(f.result() for f in singles)]
        host = f_host.result()

    by_id = {f["id"]: f for f in findings}
    summaries = {
        "firewall": fw_sum, "defender": av_sum, "ports": ports_sum, "password_policy": pwd_sum,
        "execution_policy": by_id["ps_exec_policy"].get("details", {}),
        "windows_update": by_id["win_update"].get("details", {}),
    }
    result = _finalize(host, summaries, findings)
    _save_history(result)
    return result


def _demo_audit() -> dict:
    """Clearly-labelled sample data for non-Windows presentation machines."""
    host = {"hostname": "DEMO-LAB-PC-07", "ip_address": "10.10.20.57", "os_name": "Demo data - Windows 11 Education (not a real scan)",
            "os_version": "10.0.22631", "architecture": "AMD64", "username": "lab-student"}
    findings = [
        _finding("fw_profiles", "CIS 9.1 - 9.3", "Windows Defender Firewall Profiles", "ملفات تعريف جدار حماية Windows", "Network & Firewall", "الشبكة وجدار الحماية",
                 "High", 12, "Disabled on: Public", "معطّل في: Public", "Host-based firewall filters unauthorized inbound traffic.", "جدار الحماية المحلي يمنع الاتصالات غير المصرح بها.",
                 "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"),
        _finding("av_defender", "CIS 18.10.43", "Microsoft Defender Real-Time Protection", "الحماية الفورية لـ Microsoft Defender", "Endpoint Security", "أمن نقطة النهاية",
                 "Pass", 0, "Active - definitions 1 day(s) old", "مفعّل - عمر التعريفات 1 يوم", "Real-time endpoint protection.", "الحماية الفورية لنقطة النهاية.",
                 "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature"),
        _finding("port_3389", "CIS 9.x / Attack Surface", "RDP Port 3389 Exposed", "المنفذ 3389 (RDP) مكشوف على الشبكة", "Network & Ports", "الشبكة والمنافذ",
                 "Critical", 12, "Listening on 0.0.0.0:3389", "يستمع على 0.0.0.0:3389", RISKY_PORTS[3389][2], RISKY_PORTS[3389][3],
                 "New-NetFirewallRule -DisplayName 'CyberShield - Block RDP 3389' -Direction Inbound -LocalPort 3389 -Protocol TCP -Action Block"),
        _finding("password_policy", "CIS 1.1.4 & 1.2.2", "Password Length & Account Lockout Policy", "سياسة طول كلمة المرور وقفل الحساب", "Identity & Auth", "الهوية والمصادقة",
                 "Medium", 6, "Min length: 8 chars | Lockout: Never", "أقل طول: 8 أحرف | القفل: غير مفعّل", "Length + lockout defeat brute force.", "الطول والقفل يُحبطان التخمين.",
                 "net accounts /minpwlen:12 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15"),
        _check_ep_demo(),
        _finding("win_update", "CIS 18.10.92 / Patch Mgmt", "Windows Update Recency", "حداثة تحديثات Windows", "Patch Management", "إدارة التحديثات",
                 "High", 10, "Last successful update: 74 day(s) ago", "آخر تحديث ناجح: قبل 74 يوم", "Install security updates at least every 30 days.", "ثبّت التحديثات الأمنية كل 30 يوماً على الأقل.",
                 "Start-Process 'ms-settings:windowsupdate'; UsoClient.exe StartInteractiveScan"),
        _finding("uac_level", "CIS 2.3.17.1", "User Account Control (UAC) Protection", "حماية التحكم بحساب المستخدم (UAC)", "Access Control", "التحكم بالوصول",
                 "Pass", 0, "Enabled - admin prompt: consent on secure desktop", "مفعّل - نافذة المدير: موافقة على سطح مكتب آمن", "UAC blocks silent elevation.", "UAC يمنع رفع الصلاحيات بصمت.",
                 "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1"),
        _finding("smbv1_protocol", "CIS 18.4.4", "Legacy SMBv1 Protocol Disabled", "تعطيل بروتوكول SMBv1 القديم", "Network Protocol", "بروتوكولات الشبكة",
                 "Pass", 0, "Disabled (modern SMBv2/v3 only)", "معطّل (يعمل بـ SMBv2/v3 الحديث فقط)", "SMBv1 was exploited by WannaCry.", "استُغلّ SMBv1 في هجوم WannaCry.",
                 "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"),
        _finding("guest_account", "CIS 2.3.1.2", "Built-in Guest Account Status", "حالة حساب الضيف الافتراضي (Guest)", "Identity & Auth", "الهوية والمصادقة",
                 "Pass", 0, "Disabled (compliant)", "معطّل (متوافق مع المعيار)", "Guest must stay disabled.", "يجب أن يبقى حساب الضيف معطّلاً.",
                 "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser"),
        _finding("bitlocker_c", "CIS 18.10.9", "System Drive Encryption (BitLocker)", "تشفير قرص النظام (BitLocker)", "Data Protection", "حماية البيانات",
                 "Low", 2, "Unverified - run as Administrator", "غير مؤكد - شغّل كمسؤول", "Disk encryption protects stolen devices.", "تشفير القرص يحمي الأجهزة المسروقة.",
                 "Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector", unverified=True),
    ]
    summaries = {
        "firewall": {"status": "partial", "active_count": 2, "total": 3, "disabled": ["Public"]},
        "defender": {"status": "protected", "product": "Microsoft Defender", "sig_age": 1},
        "ports": {"total_listening": 23, "flagged_count": 1, "flagged_ports": [{"port": 3389, "service": "RDP", "address": "0.0.0.0", "severity": "Critical"}]},
        "password_policy": {"passed": False, "min_length": 8, "lockout_threshold": 0, "max_age": 42},
        "execution_policy": {"effective": "Unrestricted", "source": "LocalMachine"},
        "windows_update": {"last_update": None, "days_ago": 74},
    }
    return _finalize(host, summaries, findings, demo=True)


def _check_ep_demo() -> dict:
    return _finding("ps_exec_policy", "CIS 18.10.88 / MS Baseline", "PowerShell Execution Policy", "سياسة تنفيذ PowerShell", "Scripting & Hardening", "السكربتات والتقوية",
                    "High", 8, "Effective: Unrestricted (set by LocalMachine)", "الفعّالة: Unrestricted (مصدرها LocalMachine)",
                    "Unrestricted lets any downloaded .ps1 run silently.", "القيمة Unrestricted تسمح بتشغيل أي سكربت محمّل بصمت.",
                    "Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force")


# ------------------------------------------------------------------ history
def _save_history(result: dict) -> None:
    with _HISTORY_LOCK:
        history = [h for h in _read_history() if h.get("audit_id") != result["audit_id"]]
        history.insert(0, result)
        try:
            tmp = HISTORY_FILE.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(history[:HISTORY_LIMIT], ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, HISTORY_FILE)
        except OSError:
            pass


def _read_history() -> list[dict]:
    try:
        data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        return [h for h in data if isinstance(h, dict) and "audit_id" in h and "findings" in h] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def load_audit_history() -> list[dict]:
    with _HISTORY_LOCK:
        return _read_history()


def get_audit(audit_id: str | None) -> dict | None:
    history = load_audit_history()
    if not history:
        return None
    if not audit_id:
        return history[0]
    return next((h for h in history if h.get("audit_id") == audit_id), None)


def clear_history() -> None:
    with _HISTORY_LOCK:
        try:
            HISTORY_FILE.unlink()
        except OSError:
            pass
