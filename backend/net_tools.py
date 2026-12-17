"""
CyberShield Lab & Auditor - Real Live Network, TLS, and Cryptography Toolkit.

All functions are real, zero-dependency Python stdlib + safe read-only OS inspection.
Port scanning is strictly scoped to loopback, RFC1918 private and link-local IPv4 targets.
Every user-facing message is returned in English AND Arabic (``*_en`` / ``*_ar``).
"""
from __future__ import annotations

import base64
import binascii
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .winps import IS_WINDOWS, run_cmd, run_ps

COMMON_PORTS = [
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"), (80, "HTTP"),
    (110, "POP3"), (135, "MSRPC"), (139, "NetBIOS"), (143, "IMAP"), (443, "HTTPS"), (445, "SMB"),
    (1433, "MSSQL"), (3306, "MySQL"), (3389, "RDP"), (5432, "PostgreSQL"), (5900, "VNC"),
    (5985, "WinRM"), (6379, "Redis"), (8000, "HTTP-Alt"), (8080, "HTTP-Proxy"), (8443, "HTTPS-Alt"),
    (8765, "CyberShield"),
]
HIGH_RISK_PORTS = {21, 23, 139, 445, 3389, 5900}
MEDIUM_RISK_PORTS = {135, 1433, 3306, 5432, 5985, 6379}

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", 20,
     "Enforces HTTPS and prevents SSL stripping / downgrade attacks.",
     "يفرض HTTPS ويمنع هجمات تجريد التشفير (SSL Stripping) والتخفيض."),
    ("content-security-policy", "CSP", 25,
     "Mitigates Cross-Site Scripting (XSS) and unauthorized script injection.",
     "يحدّ من هجمات XSS ويمنع تشغيل السكربتات غير المصرح بها."),
    ("x-frame-options", "X-Frame-Options", 15,
     "Prevents clickjacking via malicious iframes (or use CSP frame-ancestors).",
     "يمنع هجمات النقر الخادع (Clickjacking) عبر الإطارات الخبيثة."),
    ("x-content-type-options", "X-Content-Type-Options", 15,
     "Prevents MIME-type sniffing attacks (nosniff).",
     "يمنع المتصفح من تخمين نوع المحتوى (nosniff)."),
    ("referrer-policy", "Referrer-Policy", 15,
     "Controls leakage of sensitive URLs in the Referer header.",
     "يتحكم بتسريب الروابط الحساسة في ترويسة Referer."),
    ("permissions-policy", "Permissions-Policy", 10,
     "Restricts browser access to camera, microphone and geolocation.",
     "يقيّد وصول الصفحة إلى الكاميرا والميكروفون والموقع الجغرافي."),
]

TCP_STATE_MAP = {
    "1": "Closed", "2": "Listen", "3": "SynSent", "4": "SynReceived", "5": "Established", "6": "FinWait1",
    "7": "FinWait2", "8": "CloseWait", "9": "Closing", "10": "LastAck", "11": "TimeWait", "12": "DeleteTCB",
}
SUSPICIOUS_REMOTE_PORTS = {23, 4444, 1337, 6667, 31337}


def get_local_ip() -> str:
    """Best-effort primary IPv4 of this host (a UDP 'connect' sends no packet)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _err(code: str, en: str, ar: str) -> dict:
    return {"ok": False, "error_code": code, "error": en, "error_en": en, "error_ar": ar}


# ============================================================ LIVE NETWORK SNAPSHOT
def _collect_arp() -> tuple[list[dict], list[dict]]:
    ok, out = run_cmd(["arp", "-a"])
    entries: list[dict] = []
    mac_to_ips: dict[str, set[str]] = {}
    if ok and out:
        for line in out.splitlines():
            m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\S+)", line)
            if not m:
                continue
            ip, mac, kind = m.group(1), m.group(2).upper().replace(":", "-"), m.group(3).lower()
            first_octet = int(ip.split(".")[0])
            is_broadcast = (
                mac == "FF-FF-FF-FF-FF-FF"
                or 224 <= first_octet <= 239
                or ip.endswith(".255")
                or mac.startswith("01-00-5E")  # IPv4 multicast MAC block
                or mac.startswith("33-33")     # IPv6 multicast MAC block
            )
            kind_norm = "static" if kind.startswith("stat") else ("dynamic" if kind.startswith("dyn") else kind)
            entries.append({"ip": ip, "mac": mac, "type": kind_norm, "broadcast": is_broadcast})
            if not is_broadcast:
                # A set: the same IP often appears once per interface; that is not spoofing.
                mac_to_ips.setdefault(mac, set()).add(ip)

    alerts = []
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            ip_list = ", ".join(sorted(ips, key=lambda x: tuple(int(o) for o in x.split("."))))
            alerts.append({
                "mac": mac,
                "ips": sorted(ips),
                "message_en": f"Duplicate MAC {mac} answers for several IPs ({ip_list}) - possible ARP spoofing / MITM (or a legitimate multi-homed router: verify).",
                "message_ar": f"عنوان MAC المكرر {mac} يجيب عن عدة عناوين IP ({ip_list}) - احتمال انتحال ARP / هجوم MITM (أو راوتر متعدد الواجهات: تحقّق منه).",
            })
    return entries, alerts


def _collect_connections() -> list[dict]:
    script = (
        "$procs=@{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[[int]$_.Id]=$_.ProcessName }; "
        "Get-NetTCPConnection -ErrorAction SilentlyContinue | "
        "Where-Object { $_.State -in @('Established','Listen','SynSent','CloseWait') } | "
        "Select-Object -First 80 LocalAddress, LocalPort, RemoteAddress, RemotePort, "
        "@{N='State';E={[string]$_.State}}, OwningProcess, "
        "@{N='ProcessName';E={ $p=[int]$_.OwningProcess; if ($procs.ContainsKey($p)) { $procs[$p] } else { 'System' } }} | "
        "ConvertTo-Json -Compress"
    )
    ok, out = run_ps(script, timeout=15)
    conns: list[dict] = []
    if not (ok and out):
        return conns
    try:
        parsed = json.loads(out)
    except ValueError:
        return conns
    for c in parsed if isinstance(parsed, list) else [parsed]:
        try:
            rport = int(c.get("RemotePort") or 0)
            lport = int(c.get("LocalPort") or 0)
        except (TypeError, ValueError):
            continue
        state = str(c.get("State", ""))
        state = TCP_STATE_MAP.get(state, state)
        flagged = rport in SUSPICIOUS_REMOTE_PORTS or (state == "Listen" and lport in (21, 23, 139, 445, 3389, 5900))
        conns.append({
            "process": str(c.get("ProcessName") or "Unknown"),
            "pid": int(c.get("OwningProcess") or 0),
            "local": f"{c.get('LocalAddress', '')}:{lport}",
            "remote": f"{c.get('RemoteAddress', '')}:{rport}",
            "state": state,
            "flagged": flagged,
        })
    conns.sort(key=lambda x: (0 if x["flagged"] else 1, 0 if x["state"] == "Established" else 1, x["process"].lower()))
    return conns


def _collect_interfaces() -> list[dict]:
    script = (
        "Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4Address -ne $null } | "
        "Select-Object InterfaceAlias, @{N='IPv4';E={($_.IPv4Address | Select-Object -First 1).IPAddress}}, "
        "@{N='Gateway';E={ if ($_.IPv4DefaultGateway) { ($_.IPv4DefaultGateway | Select-Object -First 1).NextHop } else { 'N/A' } }}, "
        "@{N='DNS';E={ ($_.DNSServer.ServerAddresses | Where-Object { $_ -notmatch ':' }) -join ', ' }} | "
        "ConvertTo-Json -Compress"
    )
    ok, out = run_ps(script, timeout=12)
    if not (ok and out):
        return []
    try:
        parsed = json.loads(out)
    except ValueError:
        return []
    items = parsed if isinstance(parsed, list) else [parsed]
    clean = [
        {"InterfaceAlias": str(i.get("InterfaceAlias") or ""), "IPv4": str(i.get("IPv4") or ""),
         "Gateway": str(i.get("Gateway") or "N/A"), "DNS": str(i.get("DNS") or "")}
        for i in items if isinstance(i, dict)
    ]
    # Interfaces with a default gateway (the "real" uplink) first.
    clean.sort(key=lambda i: 0 if i["Gateway"] not in ("", "N/A") else 1)
    return clean


def get_live_network_snapshot() -> dict:
    """REAL Windows network telemetry: interfaces, ARP table + spoofing detector, TCP connections."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        f_arp = ex.submit(_collect_arp)
        f_conn = ex.submit(_collect_connections)
        f_if = ex.submit(_collect_interfaces)
        arp_entries, arp_alerts = f_arp.result()
        connections = f_conn.result()
        interfaces = f_if.result()

    return {
        "timestamp": timestamp,
        "platform_supported": IS_WINDOWS,
        "interfaces": interfaces,
        "arp_entries": arp_entries[:60],
        "arp_alerts": arp_alerts,
        "connections": connections[:60],
        "established_count": sum(1 for c in connections if c["state"] == "Established"),
        "listening_count": sum(1 for c in connections if c["state"] == "Listen"),
        "flagged_count": sum(1 for c in connections if c["flagged"]),
    }


# ============================================================ AUTHORIZED PORT SCANNER
def _is_authorized_private_target(target: str) -> tuple[bool, str, dict | None]:
    """Socket scanning is restricted to loopback, RFC1918 private and link-local IPv4 lab targets."""
    clean = (target or "127.0.0.1").strip()
    if clean.lower() == "localhost":
        clean = "127.0.0.1"
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False, "", _err("invalid_ip",
                               "Please enter a valid IPv4 address (e.g. 127.0.0.1 or 192.168.1.1).",
                               "يرجى إدخال عنوان IPv4 صالح (مثل 127.0.0.1 أو 192.168.1.1).")
    if ip_obj.version != 4:
        return False, "", _err("ipv6_unsupported",
                               "Only IPv4 lab targets are supported by this scanner.",
                               "هذا الماسح يدعم أهداف IPv4 فقط داخل المختبر.")
    in_scope = (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or any(ip_obj in net for net in (ipaddress.ip_network("10.0.0.0/8"),
                                          ipaddress.ip_network("172.16.0.0/12"),
                                          ipaddress.ip_network("192.168.0.0/16")))
    )
    if not in_scope or ip_obj.is_unspecified or ip_obj.is_multicast or str(ip_obj).endswith(".255"):
        return False, "", _err(
            "out_of_scope",
            "Ethical lab policy: scanning is restricted to Loopback (127.x), Private LAN (RFC1918: 10.x, 172.16-31.x, 192.168.x) and link-local targets you are authorized to test.",
            "سياسة المختبر الأخلاقية: الفحص مسموح فقط على عنوان الجهاز المحلي (127.x) وعناوين الشبكة الخاصة (10.x و172.16-31.x و192.168.x) التي لديك إذن بفحصها.",
        )
    return True, str(ip_obj), None


def _probe_single_port(ip: str, port: int, service: str, timeout: float = 0.5) -> dict:
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip, port))
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        if err != 0:
            # A fast refusal (RST) means CLOSED; silence until timeout means a firewall dropped it.
            state = "FILTERED" if latency_ms >= timeout * 1000 * 0.95 else "CLOSED"
            return {"port": port, "service": service, "state": state, "latency_ms": latency_ms, "banner": "", "risk": "Pass"}
        banner = ""
        try:
            sock.settimeout(0.6)
            if port in (80, 8000, 8080, 8765, 5985):
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}:{port}\r\n\r\n".encode())
            raw = sock.recv(256)
            if raw:
                text = raw.decode("utf-8", errors="ignore")
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                server = next((ln for ln in lines if ln.lower().startswith("server:")), "")
                banner = " | ".join(x for x in (lines[0] if lines else "", server) if x)[:110]
        except OSError:
            pass
        risk = "High" if port in HIGH_RISK_PORTS else ("Medium" if port in MEDIUM_RISK_PORTS else "Info")
        return {"port": port, "service": service, "state": "OPEN", "latency_ms": latency_ms, "banner": banner, "risk": risk}
    except OSError:
        return {"port": port, "service": service, "state": "FILTERED", "latency_ms": 0.0, "banner": "", "risk": "Pass"}
    finally:
        sock.close()


def run_authorized_port_scan(target: str) -> dict:
    """Real multi-threaded TCP connect scan + banner grabbing against an authorized local/LAN IP."""
    ok, ip, err = _is_authorized_private_target(target)
    if not ok:
        return err  # type: ignore[return-value]

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as executor:
        results = list(executor.map(lambda ps: _probe_single_port(ip, ps[0], ps[1]), COMMON_PORTS))

    results.sort(key=lambda r: (0 if r["state"] == "OPEN" else 1, r["port"]))
    open_ports = [r for r in results if r["state"] == "OPEN"]
    return {
        "ok": True,
        "target": ip,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "scanned_count": len(results),
        "open_count": len(open_ports),
        "high_risk_count": sum(1 for r in open_ports if r["risk"] == "High"),
        "results": results,
    }


# ============================================================ TLS + SECURITY HEADERS
def _grade(score: int) -> str:
    return "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"


def inspect_tls_and_headers(raw_target: str) -> dict:
    """Real live SSL/TLS certificate + HTTP security headers grader."""
    cleaned = (raw_target or "").strip()
    if not cleaned:
        return _err("empty", "Please enter a domain name (e.g. github.com).", "يرجى إدخال اسم نطاق (مثل github.com).")
    cleaned = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", cleaned)
    host = cleaned.split("/")[0].split("?")[0].split("#")[0].split("@")[-1].split(":")[0].strip().lower().rstrip(".")
    if len(host) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
        return _err("invalid_domain", "Please enter a valid public domain name (e.g. github.com, cloudflare.com).",
                    "يرجى إدخال اسم نطاق عام صالح (مثل github.com أو cloudflare.com).")

    tls_info: dict = {}
    cert_error = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=7) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                version = ssock.version()
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after = cert.get("notAfter", "")
        days_left = None
        if not_after:
            exp_dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        tls_info = {
            "connected": True,
            "verified": True,
            "protocol": version or "Unknown",
            "cipher_suite": cipher[0] if cipher else "Unknown",
            "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
            "common_name": subject.get("commonName", host),
            "issuer_org": issuer.get("organizationName", issuer.get("commonName", "Unknown CA")),
            "expires_on": not_after,
            "days_remaining": days_left,
            "san_count": len(sans),
        }
    except ssl.SSLCertVerificationError as exc:
        cert_error = getattr(exc, "verify_message", None) or str(exc)
    except (OSError, ssl.SSLError) as exc:
        return _err("tls_failed",
                    f"Could not complete a TLS handshake with {host}:443 ({exc}). Check the internet connection or the domain name.",
                    f"تعذّر إكمال مصافحة TLS مع {host}:443 ({exc}). تحقّق من الاتصال بالإنترنت أو من اسم النطاق.")

    if cert_error:
        # Educational: show that the certificate is INVALID, while still reporting the negotiated protocol.
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, 443), timeout=7) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher = ssock.cipher()
                    version = ssock.version()
        except (OSError, ssl.SSLError):
            cipher, version = None, None
        tls_info = {
            "connected": True, "verified": False, "verify_error": cert_error,
            "protocol": version or "Unknown", "cipher_suite": cipher[0] if cipher else "Unknown",
            "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
            "common_name": "-", "issuer_org": "-", "expires_on": "-", "days_remaining": None, "san_count": 0,
        }

    resp_headers: dict[str, str] = {}
    http_status = 0
    if not cert_error:
        req = urllib.request.Request(f"https://{host}/", method="GET",
                                     headers={"User-Agent": "CyberShield-Academic-Inspector/3.1"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                http_status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            http_status = e.code
            resp_headers = {k.lower(): v for k, v in e.headers.items()}
        except Exception:
            pass

    score = 0
    headers_report = []
    for key, label, weight, desc_en, desc_ar in SECURITY_HEADERS:
        val = resp_headers.get(key, "")
        present = bool(val)
        # frame-ancestors in CSP is the modern equivalent of X-Frame-Options.
        if key == "x-frame-options" and not present and "frame-ancestors" in resp_headers.get("content-security-policy", ""):
            present, val = True, "via CSP frame-ancestors"
        weak = False
        if key == "strict-transport-security" and present:
            m = re.search(r"max-age=(\d+)", val)
            weak = not m or int(m.group(1)) < 15552000  # < 180 days
        if present:
            score += weight // 2 if weak else weight
        headers_report.append({
            "header": label,
            "present": present,
            "weak": weak,
            "value": (val[:110] + "...") if len(val) > 110 else val,
            "weight": weight,
            "description": desc_en,
            "description_en": desc_en,
            "description_ar": desc_ar,
        })

    server_header = resp_headers.get("server", "")
    return {
        "ok": True,
        "host": host,
        "http_status": http_status,
        "tls": tls_info,
        "header_score": score,
        "header_grade": _grade(score) if not cert_error else "F",
        "headers": headers_report,
        "server_header": server_header,
        "server_leaks_version": bool(re.search(r"\d+\.\d+", server_header)),
    }


# ============================================================ CRYPTO / PASSWORD / JWT
COMMON_PATTERNS = re.compile(
    r"(1234|2345|3456|4567|5678|6789|password|passw0rd|p@ssw0rd|admin|qwerty|asdf|zxcv|letmein|welcome|iloveyou|"
    r"cybershield|welcome|letmein|student|abc123|111111|000000|(19|20)\d\d)",
    re.IGNORECASE,
)
GUESSES_PER_SECOND = 1e10  # offline GPU cluster against a fast, unsalted hash


def _password_report(pwd: str) -> dict:
    has_lower = any(c.islower() for c in pwd)
    has_upper = any(c.isupper() for c in pwd)
    has_digit = any(c.isdigit() for c in pwd)
    has_sym = any(not c.isalnum() and c.isascii() for c in pwd)
    has_other = any(not c.isascii() and c.isalpha() and not (c.islower() or c.isupper()) for c in pwd)  # Arabic etc.
    pool = 26 * has_lower + 26 * has_upper + 10 * has_digit + 33 * has_sym + 36 * has_other
    length = len(pwd)
    entropy = length * math.log2(pool) if (pwd and pool) else 0.0

    weaknesses = []
    if length < 12:
        weaknesses.append(("short", "Length is below 12 characters (NIST SP 800-63B / CIS recommendation).",
                           "الطول أقل من 12 حرفاً (توصية NIST SP 800-63B و CIS)."))
    if not has_upper and not has_other:
        weaknesses.append(("no_upper", "Missing uppercase letters (A-Z).", "لا تحتوي على أحرف كبيرة (A-Z)."))
    if not has_digit:
        weaknesses.append(("no_digit", "Missing numeric digits (0-9).", "لا تحتوي على أرقام (0-9)."))
    if not has_sym:
        weaknesses.append(("no_symbol", "Missing special symbols (!@#$%).", "لا تحتوي على رموز خاصة (!@#$%)."))
    if COMMON_PATTERNS.search(pwd):
        weaknesses.append(("dictionary", "Contains a dictionary word, keyboard walk, sequence or year - cracking tools try these first!",
                           "تحتوي على كلمة شائعة أو تسلسل لوحة مفاتيح أو سنة، وهذه أول ما تجرّبه أدوات الكسر!"))
        entropy = max(min(entropy, 10.0), entropy * 0.5)
    if length and len(set(pwd)) <= max(2, length // 4):
        weaknesses.append(("repetitive", "Too many repeated characters.", "تكرار مفرط للأحرف نفسها."))
        entropy *= 0.6

    entropy = round(entropy, 1)
    # log10 of seconds avoids overflow for very long passwords (previous version reported "Instant" above 64 chars).
    log10_seconds = (entropy * math.log10(2)) - math.log10(GUESSES_PER_SECOND) - math.log10(2) if entropy else -9.0
    rating = "very_strong" if entropy >= 80 else "strong" if entropy >= 60 else "moderate" if entropy >= 42 else "weak"
    labels = {"very_strong": ("Very Strong", "قوية جداً"), "strong": ("Strong", "قوية"),
              "moderate": ("Moderate", "متوسطة"), "weak": ("Weak", "ضعيفة")}
    return {
        "ok": True,
        "length": length,
        "pool_size": pool,
        "entropy_bits": entropy,
        "rating_code": rating,
        "rating": labels[rating][0],
        "rating_ar": labels[rating][1],
        "crack_log10_seconds": round(log10_seconds, 2),
        "crack_time_gpu": _fmt_time_en(log10_seconds),
        "crack_time_gpu_ar": _fmt_time_ar(log10_seconds),
        "guesses_per_second": GUESSES_PER_SECOND,
        "weaknesses": [w[1] for w in weaknesses],
        "weaknesses_ar": [w[2] for w in weaknesses],
        "weakness_codes": [w[0] for w in weaknesses],
    }


def _fmt_time_en(log10_sec: float) -> str:
    if log10_sec < 0:
        return "Instant (< 1 second)"
    sec = 10 ** min(log10_sec, 300)
    for limit, div, unit in ((60, 1, "seconds"), (3600, 60, "minutes"), (86400, 3600, "hours"), (31557600, 86400, "days")):
        if sec < limit:
            return f"{sec / div:.1f} {unit}"
    years = sec / 31557600
    if years < 1e6:
        return f"{years:,.0f} years"
    return "Millions+ years (computationally infeasible)"


def _fmt_time_ar(log10_sec: float) -> str:
    if log10_sec < 0:
        return "فوري (أقل من ثانية)"
    sec = 10 ** min(log10_sec, 300)
    for limit, div, unit in ((60, 1, "ثانية"), (3600, 60, "دقيقة"), (86400, 3600, "ساعة"), (31557600, 86400, "يوم")):
        if sec < limit:
            return f"{sec / div:.1f} {unit}"
    years = sec / 31557600
    if years < 1e6:
        return f"{years:,.0f} سنة"
    return "ملايين السنين أو أكثر (غير ممكن حسابياً)"


def _b64url_json(segment: str):
    pad = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + pad)
    return json.loads(raw.decode("utf-8"))


def _jwt_report(token: str, secret: str) -> dict:
    token = re.sub(r"^\s*Bearer\s+", "", token or "", flags=re.IGNORECASE).strip()
    parts = token.split(".")
    if len(parts) != 3:
        return _err("jwt_format", "Invalid JWT format. Expected header.payload.signature (3 dot-separated parts).",
                    "صيغة JWT غير صالحة. المتوقع: header.payload.signature (ثلاثة أجزاء مفصولة بنقاط).")
    try:
        header = _b64url_json(parts[0])
        claims = _b64url_json(parts[1])
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        return _err("jwt_decode", f"Failed to decode JWT JSON: {exc}", f"تعذّر فك ترميز JSON داخل JWT: {exc}")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return _err("jwt_decode", "JWT header and payload must both be JSON objects.", "يجب أن يكون رأس JWT وحمولته كائنات JSON.")

    warnings = []

    def warn(level, en, ar):
        warnings.append({"level": level, "en": en, "ar": ar})

    alg = str(header.get("alg", "none"))
    if alg.lower() == "none":
        warn("critical", "CRITICAL: 'alg: none' - the token is unsigned; servers that accept it are vulnerable to signature bypass.",
             "حرج: 'alg: none' - الرمز غير موقّع، والخوادم التي تقبله عرضة لتجاوز التوقيع.")
    elif alg.upper().startswith("HS"):
        warn("info", f"Symmetric algorithm ({alg}): the secret must be long and random; weak secrets can be brute-forced offline.",
             f"خوارزمية متماثلة ({alg}): يجب أن يكون المفتاح السري طويلاً وعشوائياً، فالمفاتيح الضعيفة تُكسر دون اتصال.")
    if header.get("jku") or header.get("x5u"):
        warn("high", "Header points to a remote key URL (jku/x5u): validate it against an allow-list to avoid key injection.",
             "الرأس يشير إلى رابط مفتاح خارجي (jku/x5u): تحقّق منه عبر قائمة سماح لتجنّب حقن المفاتيح.")
    if "kid" in header and re.search(r"[./\\'\"]", str(header.get("kid"))):
        warn("high", "Suspicious 'kid' value (path or quote characters): possible path traversal / injection.",
             "قيمة 'kid' مشبوهة (تحتوي مسارات أو علامات اقتباس): احتمال اجتياز مسار أو حقن.")
    now = int(time.time())
    if "exp" in claims:
        try:
            if int(claims["exp"]) < now:
                warn("high", "Token is EXPIRED (exp is in the past).", "الرمز منتهي الصلاحية (قيمة exp في الماضي).")
        except (TypeError, ValueError):
            warn("high", "The 'exp' claim is not a number.", "قيمة 'exp' ليست رقماً.")
    else:
        warn("high", "Missing 'exp' (expiration) claim - this token never expires!", "لا يحتوي على 'exp' (تاريخ الانتهاء) - هذا الرمز لا تنتهي صلاحيته!")
    for k in ("password", "pwd", "secret", "ssn", "credit_card"):
        if k in claims:
            warn("high", f"Sensitive data '{k}' stored in the payload - JWT payloads are only encoded, not encrypted.",
                 f"بيانات حساسة '{k}' داخل الحمولة - حمولة JWT مُرمَّزة فقط وليست مشفّرة.")

    signature_valid = None
    if secret and alg.upper() in ("HS256", "HS384", "HS512"):
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg.upper()]
        expected = base64.urlsafe_b64encode(hmac.new(secret.encode(), f"{parts[0]}.{parts[1]}".encode(), digest).digest()).rstrip(b"=").decode()
        signature_valid = hmac.compare_digest(expected, parts[2])

    readable_times = {}
    for k in ("iat", "nbf", "exp"):
        try:
            readable_times[k] = datetime.fromtimestamp(int(claims[k]), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            pass

    return {
        "ok": True,
        "header": header,
        "payload": claims,
        "algorithm": alg,
        "has_signature": bool(parts[2]),
        "signature_valid": signature_valid,
        "times": readable_times,
        "warnings": [w["en"] for w in warnings],
        "warnings_ar": [w["ar"] for w in warnings],
        "warning_levels": [w["level"] for w in warnings],
    }


def analyze_crypto_tool(mode: str, payload: dict) -> dict:
    """Real cryptographic hashing, integrity verification, password entropy and JWT inspection."""
    if mode == "hash":
        text = str(payload.get("text", ""))[:200_000]
        expected = re.sub(r"\s+", "", str(payload.get("expected_hash", ""))).lower()
        raw = text.encode("utf-8")
        hashes = {
            "md5": hashlib.md5(raw).hexdigest(),
            "sha1": hashlib.sha1(raw).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sha512": hashlib.sha512(raw).hexdigest(),
            "sha3_256": hashlib.sha3_256(raw).hexdigest(),
        }
        matched = next((alg.upper().replace("_", "-") for alg, d in hashes.items() if expected and hmac.compare_digest(d, expected)), None)
        return {"ok": True, "bytes": len(raw), "hashes": hashes, "integrity_checked": bool(expected), "integrity_match": matched}

    if mode == "password":
        return _password_report(str(payload.get("password", ""))[:256])

    if mode == "jwt":
        return _jwt_report(str(payload.get("token", ""))[:8192], str(payload.get("secret", ""))[:512])

    return _err("unsupported", "Unsupported crypto mode.", "وضع تشفير غير مدعوم.")
