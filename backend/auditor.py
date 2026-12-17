"""CyberShield Lab & Auditor - Real Read-Only Windows System & Network Security Auditor."""
import json
import os
import platform
import re
import socket
import subprocess
from datetime import datetime
from pathlib import Path

HISTORY_FILE = Path(__file__).resolve().parent.parent / "audit_history.json"

RISKY_PORTS = {
    21: ("FTP", "High", "Cleartext file transfer protocol exposes credentials."),
    23: ("Telnet", "Critical", "Unencrypted remote terminal protocol; replace with SSH."),
    25: ("SMTP", "Medium", "Mail relay service exposed on workstation."),
    135: ("MSRPC", "Medium", "RPC Endpoint Mapper listening externally."),
    139: ("NetBIOS", "High", "Legacy NetBIOS session service exposed."),
    445: ("SMB", "High", "Windows File Sharing exposed; common lateral movement target."),
    1433: ("MSSQL", "High", "Database engine listening on network interface."),
    3306: ("MySQL", "High", "MySQL database listening on network interface."),
    3389: ("RDP", "Critical", "Remote Desktop Protocol exposed; prime brute-force target."),
    5900: ("VNC", "Critical", "VNC remote desktop service exposed."),
    5985: ("WinRM HTTP", "Medium", "Windows Remote Management unencrypted HTTP listener."),
}


def _run_ps(script: str, timeout: int = 12) -> tuple[bool, str]:
    """Execute a safe, read-only PowerShell command and return (ok, stdout)."""
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        return completed.returncode == 0, completed.stdout.strip()
    except Exception as exc:
        return False, str(exc)


def _get_host_metadata() -> dict:
    hostname = socket.gethostname()
    local_ip = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        try:
            local_ip = socket.gethostbyname(hostname)
        except Exception:
            pass

    os_caption = f"{platform.system()} {platform.release()}"
    ok, out = _run_ps("(Get-CimInstance Win32_OperatingSystem | Select-Object -ExpandProperty Caption)")
    if ok and out:
        os_caption = out.splitlines()[0].strip()

    return {
        "hostname": hostname,
        "ip_address": local_ip,
        "os_name": os_caption,
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "username": os.environ.get("USERNAME", "Unknown"),
    }


def _check_firewall() -> tuple[dict, dict]:
    ok, out = _run_ps(
        "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json -Compress"
    )
    profiles = []
    if ok and out:
        try:
            parsed = json.loads(out)
            profiles = parsed if isinstance(parsed, list) else [parsed]
        except Exception:
            pass

    if not profiles:
        return (
            {"status": "unknown", "active_count": 0, "total": 3, "profiles": []},
            {
                "id": "fw_profiles",
                "cis": "CIS 9.1 - 9.3",
                "name_en": "Windows Defender Firewall Profiles",
                "name_ar": "ملفات تعريف جدار حماية Windows",
                "category_en": "Network & Firewall",
                "category_ar": "الشبكة وجدار الحماية",
                "severity": "Medium",
                "passed": False,
                "score_impact": 10,
                "status_en": "Unable to query firewall status",
                "status_ar": "تعذر قراءة حالة جدار الحماية",
                "description_en": "Windows Firewall should be enabled across Domain, Private, and Public network profiles.",
                "description_ar": "يجب تفعيل جدار حماية Windows لجميع الشبكات (Domain و Private و Public).",
                "fix_command": "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
            },
        )

    enabled_names = [p["Name"] for p in profiles if p.get("Enabled") in (True, 1, "True")]
    disabled_names = [p["Name"] for p in profiles if p.get("Enabled") not in (True, 1, "True")]
    all_enabled = len(disabled_names) == 0

    summary = {
        "status": "active" if all_enabled else ("partial" if enabled_names else "disabled"),
        "active_count": len(enabled_names),
        "total": len(profiles),
        "disabled": disabled_names,
    }
    finding = {
        "id": "fw_profiles",
        "cis": "CIS 9.1 - 9.3",
        "name_en": "Windows Defender Firewall Profiles",
        "name_ar": "ملفات تعريف جدار حماية Windows",
        "category_en": "Network & Firewall",
        "category_ar": "الشبكة وجدار الحماية",
        "severity": "Pass" if all_enabled else ("Critical" if not enabled_names else "High"),
        "passed": all_enabled,
        "score_impact": 0 if all_enabled else (20 if not enabled_names else 12),
        "status_en": (
            f"All {len(profiles)} profiles active ({', '.join(enabled_names)})"
            if all_enabled
            else f"Disabled on: {', '.join(disabled_names)}"
        ),
        "status_ar": (
            f"جميع الملفات ({len(profiles)}) مفعّلة ({', '.join(enabled_names)})"
            if all_enabled
            else f"معطّل في: {', '.join(disabled_names)}"
        ),
        "description_en": "Host-based firewall filters unauthorized inbound/outbound traffic and limits lateral movement in university labs.",
        "description_ar": "جدار الحماية المحلي يمنع الاتصالات غير المصرح بها ويحد من انتشار الهجمات داخل مختبرات الجامعة.",
        "fix_command": "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
    }
    return summary, finding


def _check_defender() -> tuple[dict, dict]:
    ok, out = _run_ps(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge | ConvertTo-Json -Compress"
    )
    data = {}
    if ok and out:
        try:
            data = json.loads(out)
        except Exception:
            pass

    av_enabled = bool(data.get("AntivirusEnabled", False))
    rtp_enabled = bool(data.get("RealTimeProtectionEnabled", False))
    sig_age = data.get("AntivirusSignatureAge", None)

    if not data:
        # Fallback check via SecurityCenter2 for third-party or Defender AV
        ok2, out2 = _run_ps(
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName"
        )
        av_names = [line.strip() for line in out2.splitlines() if line.strip()] if ok2 and out2 else []
        if av_names:
            return (
                {"status": "protected", "product": av_names[0], "sig_age": None},
                {
                    "id": "av_defender",
                    "cis": "CIS 18.10.43",
                    "name_en": "Endpoint Antivirus & Real-Time Protection",
                    "name_ar": "مضاد الفيروسات والحماية الفورية",
                    "category_en": "Endpoint Security",
                    "category_ar": "أمن نقطة النهاية",
                    "severity": "Pass",
                    "passed": True,
                    "score_impact": 0,
                    "status_en": f"Protected ({av_names[0]})",
                    "status_ar": f"محمي ({av_names[0]})",
                    "description_en": "Active endpoint protection detects malware, ransomware, and suspicious scripts in real time.",
                    "description_ar": "الحماية الفورية تكتشف البرمجيات الخبيثة وبرامج الفدية والسكربتات المشبوهة لحظياً.",
                    "fix_command": "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature",
                },
            )

    fully_protected = av_enabled and rtp_enabled
    sig_warning = isinstance(sig_age, int) and sig_age > 7

    summary = {
        "status": "protected" if fully_protected else "at_risk",
        "product": "Windows Defender",
        "sig_age": sig_age,
    }
    finding = {
        "id": "av_defender",
        "cis": "CIS 18.10.43",
        "name_en": "Windows Defender Real-Time Protection",
        "name_ar": "الحماية الفورية لـ Windows Defender",
        "category_en": "Endpoint Security",
        "category_ar": "أمن نقطة النهاية",
        "severity": (
            "Medium" if (fully_protected and sig_warning) else ("Pass" if fully_protected else "Critical")
        ),
        "passed": fully_protected and not sig_warning,
        "score_impact": 0 if (fully_protected and not sig_warning) else (6 if sig_warning else 18),
        "status_en": (
            f"Active (Definitions {sig_age}d old)" if fully_protected and sig_age is not None
            else ("Active & Protected" if fully_protected else "Real-time protection is OFF")
        ),
        "status_ar": (
            f"مفعّل (عمر التحديثات {sig_age} يوم)" if fully_protected and sig_age is not None
            else ("مفعّل ومحمي" if fully_protected else "الحماية الفورية متوقفة!")
        ),
        "description_en": "Ensures Windows Defender real-time malware scanning and up-to-date threat signatures are active.",
        "description_ar": "يضمن تفعيل الفحص الفوري للبرمجيات الخبيثة وتحديث قواعد التوقيعات الأمنية باستمرار.",
        "fix_command": "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature",
    }
    return summary, finding


def _check_open_ports() -> tuple[dict, list[dict]]:
    ok, out = _run_ps(
        "Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json -Compress"
    )
    connections = []
    if ok and out:
        try:
            parsed = json.loads(out)
            connections = parsed if isinstance(parsed, list) else [parsed]
        except Exception:
            pass

    # Filter unique listening ports exposed beyond localhost or notable ports
    exposed_ports = {}
    all_listening = set()
    for c in connections:
        port = int(c.get("LocalPort", 0))
        addr = str(c.get("LocalAddress", ""))
        all_listening.add(port)
        is_external = addr in ("0.0.0.0", "::") or (not addr.startswith("127.") and addr != "::1")
        if is_external and port in RISKY_PORTS:
            exposed_ports[port] = addr

    findings = []
    flagged_list = []
    for port in sorted(exposed_ports.keys()):
        svc, sev, desc = RISKY_PORTS[port]
        addr = exposed_ports[port]
        flagged_list.append({"port": port, "service": svc, "address": addr, "severity": sev})
        findings.append(
            {
                "id": f"port_{port}",
                "cis": "CIS 9.x / Attack Surface",
                "name_en": f"{svc} Port {port} Exposed",
                "name_ar": f"المنفذ {port} ({svc}) مكشوف على الشبكة",
                "category_en": "Network & Ports",
                "category_ar": "الشبكة والمنافذ",
                "severity": sev,
                "passed": False,
                "score_impact": 12 if sev == "Critical" else (7 if sev == "High" else 4),
                "status_en": f"Listening on {addr}:{port}",
                "status_ar": f"يستمع على {addr}:{port}",
                "description_en": desc,
                "description_ar": f"الخدمة {svc} مفتوحة على واجهة الشبكة مما يزيد سطح الهجوم في المختبر.",
                "fix_command": f"New-NetFirewallRule -DisplayName 'Block {svc} {port}' -Direction Inbound -LocalPort {port} -Protocol TCP -Action Block",
            }
        )

    if not findings:
        findings.append(
            {
                "id": "ports_clean",
                "cis": "CIS 9.x / Attack Surface",
                "name_en": "High-Risk Network Ports Exposure",
                "name_ar": "فحص المنافذ الشبكية عالية الخطورة",
                "category_en": "Network & Ports",
                "category_ar": "الشبكة والمنافذ",
                "severity": "Pass",
                "passed": True,
                "score_impact": 0,
                "status_en": f"0 risky ports exposed ({len(all_listening)} total listeners)",
                "status_ar": f"لا توجد منافذ خطرة مكشوفة ({len(all_listening)} منفذ نشط إجمالاً)",
                "description_en": "No high-risk services (Telnet, FTP, RDP, exposed DBs, SMB) are exposed externally.",
                "description_ar": "لا توجد خدمات خطرة (مثل Telnet أو FTP أو RDP) مكشوفة على واجهات الشبكة.",
                "fix_command": "Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Format-Table LocalAddress,LocalPort,OwningProcess",
            }
        )

    summary = {
        "total_listening": len(all_listening),
        "flagged_count": len(flagged_list),
        "flagged_ports": flagged_list,
    }
    return summary, findings


def _check_password_policy() -> tuple[dict, dict]:
    ok, out = _run_ps("net accounts")
    min_len = 0
    lockout_thresh = None
    max_age = None

    if ok and out:
        for line in out.splitlines():
            low = line.lower()
            if "minimum password length" in low:
                m = re.search(r"(\d+)", line)
                if m:
                    min_len = int(m.group(1))
            elif "lockout threshold" in low:
                if "never" in low:
                    lockout_thresh = 0
                else:
                    m = re.search(r"(\d+)", line)
                    if m:
                        lockout_thresh = int(m.group(1))
            elif "maximum password age" in low:
                m = re.search(r"(\d+)", line)
                if m:
                    max_age = int(m.group(1))

    strong_len = min_len >= 8
    has_lockout = lockout_thresh is not None and 0 < lockout_thresh <= 10
    passed = strong_len and has_lockout

    if passed:
        sev, impact = "Pass", 0
        status_en = f"Min Length: {min_len} chars | Lockout: {lockout_thresh} attempts"
        status_ar = f"أقل طول: {min_len} أحرف | القفل بعد: {lockout_thresh} محاولات"
    elif not strong_len and not has_lockout:
        sev, impact = "High", 12
        status_en = f"Min Length: {min_len} chars | Account Lockout: Never"
        status_ar = f"أقل طول: {min_len} أحرف | قفل الحساب: غير مفعّل"
    else:
        sev, impact = "Medium", 7
        status_en = f"Min Length: {min_len} chars | Lockout: {lockout_thresh or 'Never'}"
        status_ar = f"أقل طول: {min_len} أحرف | القفل: {lockout_thresh or 'غير مفعّل'}"

    summary = {
        "passed": passed,
        "min_length": min_len,
        "lockout_threshold": lockout_thresh,
        "max_age": max_age,
    }
    finding = {
        "id": "password_policy",
        "cis": "CIS 1.1.4 & 1.2.2",
        "name_en": "Password Complexity & Account Lockout Policy",
        "name_ar": "سياسة طول كلمة المرور وقفل الحساب",
        "category_en": "Identity & Auth",
        "category_ar": "الهوية والمصادقة",
        "severity": sev,
        "passed": passed,
        "score_impact": impact,
        "status_en": status_en,
        "status_ar": status_ar,
        "description_en": "Enforcing minimum password length (>=8–14) and account lockout prevents brute-force credential attacks.",
        "description_ar": "فرض حد أدنى لطول كلمة المرور وقفل الحساب بعد محاولات فاشلة يمنع هجمات التخمين (Brute Force).",
        "fix_command": "net accounts /minpwlen:12 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15",
    }
    return summary, finding


def _check_uac() -> dict:
    ok, out = _run_ps(
        "$p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction SilentlyContinue; "
        "if ($p) { @{EnableLUA=$p.EnableLUA; Consent=$p.ConsentPromptBehaviorAdmin} | ConvertTo-Json -Compress }"
    )
    enable_lua = 1
    consent = 5
    if ok and out:
        try:
            d = json.loads(out)
            enable_lua = int(d.get("EnableLUA", 0))
            consent = int(d.get("Consent", 0))
        except Exception:
            pass

    if enable_lua == 1 and consent >= 2:
        passed, sev, impact = True, "Pass", 0
        st_en = f"Enabled (Secure Prompt Level {consent})"
        st_ar = f"مفعّل (مستوى تنبيه آمن {consent})"
    elif enable_lua == 1:
        passed, sev, impact = False, "Medium", 6
        st_en = "UAC enabled but Admin Prompt is silent"
        st_ar = "مفعّل لكن بدون نافذة تأكيد للمدير"
    else:
        passed, sev, impact = False, "High", 12
        st_en = "UAC is DISABLED (High privilege escalation risk)"
        st_ar = "التحكم بحساب المستخدم (UAC) معطّل!"

    return {
        "id": "uac_level",
        "cis": "CIS 2.3.17.1",
        "name_en": "User Account Control (UAC) Protection",
        "name_ar": "حماية التحكم بحساب المستخدم (UAC)",
        "category_en": "Access Control",
        "category_ar": "التحكم بالوصول",
        "severity": sev,
        "passed": passed,
        "score_impact": impact,
        "status_en": st_en,
        "status_ar": st_ar,
        "description_en": "UAC prevents unauthorized software from silently elevating to Administrator privileges.",
        "description_ar": "يمنع البرامج غير المصرح لها من رفع صلاحياتها إلى مدير النظام بصمت.",
        "fix_command": "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1",
    }


def _check_smbv1() -> dict:
    ok, out = _run_ps(
        "$p = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name SMB1 -ErrorAction SilentlyContinue; "
        "if ($null -eq $p) { 'disabled_default' } else { $p.SMB1 }"
    )
    val = out.strip().lower() if ok else "disabled_default"
    enabled = val == "1"
    return {
        "id": "smbv1_protocol",
        "cis": "CIS 18.4.4",
        "name_en": "Legacy SMBv1 Protocol Disabled",
        "name_ar": "تعطيل بروتوكول SMBv1 القديم",
        "category_en": "Network Protocol",
        "category_ar": "بروتوكولات الشبكة",
        "severity": "Critical" if enabled else "Pass",
        "passed": not enabled,
        "score_impact": 15 if enabled else 0,
        "status_en": "SMBv1 ENABLED (EternalBlue / WannaCry risk!)" if enabled else "Disabled (Modern SMBv2/v3 only)",
        "status_ar": "مفعّل (خطر ثغرة EternalBlue / WannaCry!)" if enabled else "معطّل (يعمل ببروتوكول SMBv2/v3 الآمن)",
        "description_en": "SMBv1 is an obsolete protocol exploited by EternalBlue/WannaCry ransomware worms.",
        "description_ar": "بروتوكول قديم وغير آمن استُغل في هجمات WannaCry و EternalBlue ويجب تعطيله تماماً.",
        "fix_command": "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
    }


def _check_rdp_setting() -> dict:
    ok, out = _run_ps(
        "$p = Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue; "
        "if ($p) { $p.fDenyTSConnections } else { 1 }"
    )
    deny = out.strip() != "0"
    return {
        "id": "rdp_policy",
        "cis": "CIS 18.9.65",
        "name_en": "Remote Desktop (RDP) Service State",
        "name_ar": "حالة خدمة سطح المكتب البعيد (RDP)",
        "category_en": "Remote Access",
        "category_ar": "الوصول عن بُعد",
        "severity": "Pass" if deny else "Medium",
        "passed": deny,
        "score_impact": 0 if deny else 6,
        "status_en": "Disabled (Minimized remote attack surface)" if deny else "RDP Enabled (Ensure NLA + VPN required)",
        "status_ar": "معطّل (تقليل سطح الهجوم عن بُعد)" if deny else "مفعّل (يُفضل تقييده بـ NLA أو تعطيله بالمختبر)",
        "description_en": "Disabling unnecessary Remote Desktop access on lab workstations eliminates RDP brute-force vectors.",
        "description_ar": "تعطيل RDP غير الضروري في حاسبات المختبرات يمنع هجمات التخمين والاختراق عن بُعد.",
        "fix_command": "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1",
    }


def _check_guest_account() -> dict:
    ok, out = _run_ps(
        "(Get-LocalUser -Name Guest -ErrorAction SilentlyContinue).Enabled"
    )
    enabled = ok and out.strip().lower() == "true"
    return {
        "id": "guest_account",
        "cis": "CIS 2.3.1.2",
        "name_en": "Built-in Guest Account Status",
        "name_ar": "حالة حساب الضيف الافتراضي (Guest)",
        "category_en": "Identity & Auth",
        "category_ar": "الهوية والمصادقة",
        "severity": "High" if enabled else "Pass",
        "passed": not enabled,
        "score_impact": 10 if enabled else 0,
        "status_en": "Guest account is ENABLED!" if enabled else "Disabled (Compliant)",
        "status_ar": "حساب الضيف مفعّل!" if enabled else "معطّل (متوافق مع المعيار)",
        "description_en": "The built-in Guest account allows unauthenticated anonymous local access and must remain disabled.",
        "description_ar": "حساب الضيف يسمح بالدخول المجهول للنظام ويجب أن يبقى معطلاً دائماً.",
        "fix_command": "Disable-LocalUser -Name 'Guest'",
    }


def _check_bitlocker() -> dict:
    ok, out = _run_ps(
        "$v = Get-CimInstance -Namespace 'Root\\CIMV2\\Security\\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -eq 'C:' }; "
        "if ($v) { $v.ProtectionStatus } else { 'unknown' }"
    )
    status_val = out.strip() if ok else "unknown"
    if status_val == "1":
        passed, sev, impact = True, "Pass", 0
        st_en = "BitLocker Active on C:"
        st_ar = "تشفير القرص BitLocker مفعّل على C:"
    elif status_val == "0":
        passed, sev, impact = False, "Medium", 6
        st_en = "Drive C: is NOT encrypted (BitLocker Off)"
        st_ar = "القرص C: غير مشفر (BitLocker متوقف)"
    else:
        passed, sev, impact = False, "Low", 3
        st_en = "Unverified (Requires Admin privilege to query BitLocker)"
        st_ar = "غير مؤكد (يتطلب صلاحية مسؤول لفحص BitLocker)"

    return {
        "id": "bitlocker_c",
        "cis": "CIS 18.10.9",
        "name_en": "System Drive Encryption (BitLocker)",
        "name_ar": "تشفير قرص النظام (BitLocker)",
        "category_en": "Data Protection",
        "category_ar": "حماية البيانات",
        "severity": sev,
        "passed": passed,
        "score_impact": impact,
        "status_en": st_en,
        "status_ar": st_ar,
        "description_en": "Full-disk encryption protects sensitive academic data if a laptop or lab drive is stolen.",
        "description_ar": "التشفير الكامل للقرص يحمي البيانات الأكاديمية الحساسة في حال سرقة الجهاز أو القرص الصلب.",
        "fix_command": "Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector",
    }


def _grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 72:
        return "B"
    if score >= 62:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def run_full_system_audit() -> dict:
    """Run all safe, read-only Windows security checks and compute a CIS-aligned posture score."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    host = _get_host_metadata()

    fw_summary, fw_finding = _check_firewall()
    av_summary, av_finding = _check_defender()
    ports_summary, port_findings = _check_open_ports()
    pwd_summary, pwd_finding = _check_password_policy()

    findings = [
        fw_finding,
        av_finding,
        *port_findings,
        pwd_finding,
        _check_uac(),
        _check_smbv1(),
        _check_rdp_setting(),
        _check_guest_account(),
        _check_bitlocker(),
    ]

    # Sort findings by severity priority so critical/high issues appear at the top
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Pass": 4}
    findings.sort(key=lambda x: sev_order.get(x["severity"], 5))

    total_deduction = sum(f["score_impact"] for f in findings)
    score = max(15, min(100, 100 - total_deduction))
    grade = _grade_from_score(score)

    passed_count = sum(1 for f in findings if f["passed"])
    failed_count = len(findings) - passed_count

    result = {
        "audit_id": f"AUD-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        "timestamp": timestamp,
        "host": host,
        "score": score,
        "grade": grade,
        "total_checks": len(findings),
        "passed_checks": passed_count,
        "failed_checks": failed_count,
        "summary": {
            "firewall": fw_summary,
            "defender": av_summary,
            "ports": ports_summary,
            "password_policy": pwd_summary,
        },
        "findings": findings,
    }
    _save_history(result)
    return result


def _save_history(result: dict) -> None:
    history = load_audit_history()
    history.insert(0, result)
    history = history[:10]
    try:
        HISTORY_FILE.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def load_audit_history() -> list[dict]:
    if HISTORY_FILE.exists():
        try:
            data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return []
