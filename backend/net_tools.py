"""
CyberShield Lab & Auditor — Real Live Network, TLS, and Cryptography Toolkit
All functions are 100% real, zero-dependency Python stdlib + safe read-only OS inspection.
Port scanning is strictly scoped to Loopback and RFC1918 Private LAN addresses for ethical lab safety.
"""
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

COMMON_PORTS = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (110, "POP3"),
    (135, "MSRPC"),
    (139, "NetBIOS"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (1433, "MSSQL"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (8000, "HTTP-Alt"),
    (8080, "HTTP-Proxy"),
    (8443, "HTTPS-Alt"),
    (8765, "CyberShield"),
]

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", 20, "Enforces HTTPS and prevents SSL stripping / downgrade attacks."),
    ("content-security-policy", "CSP", 25, "Mitigates Cross-Site Scripting (XSS) and unauthorized script injection."),
    ("x-frame-options", "X-Frame-Options", 15, "Prevents Clickjacking attacks via malicious iframes."),
    ("x-content-type-options", "X-Content-Type-Options", 15, "Prevents MIME-type sniffing attacks (nosniff)."),
    ("referrer-policy", "Referrer-Policy", 15, "Controls leakage of sensitive URLs in Referer headers."),
    ("permissions-policy", "Permissions-Policy", 10, "Restricts browser access to camera, microphone, and geolocation."),
]


def _run_ps(script: str, timeout: int = 10) -> tuple[bool, str]:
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


def get_live_network_snapshot() -> dict:
    """
    Collects REAL Windows network telemetry:
    1. Active IPv4 interfaces & gateways
    2. Real ARP table with automatic Duplicate-MAC (ARP Spoofing) detection
    3. Real Active TCP Connections mapped to Windows Process Names & PIDs
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 1. Real ARP Table + Duplicate MAC Spoofing Detector
    ok_arp, out_arp = _run_ps("arp -a")
    arp_entries = []
    mac_to_ips: dict[str, list[str]] = {}
    if ok_arp and out_arp:
        for line in out_arp.splitlines():
            m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F\-]{17})\s+(\w+)", line)
            if m:
                ip, mac, kind = m.group(1), m.group(2).lower(), m.group(3).lower()
                # Ignore multicast/broadcast addresses for spoofing detection
                is_broadcast = mac == "ff-ff-ff-ff-ff-ff" or ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255")
                arp_entries.append({"ip": ip, "mac": mac.upper(), "type": kind, "broadcast": is_broadcast})
                if not is_broadcast:
                    mac_to_ips.setdefault(mac.upper(), []).append(ip)

    arp_alerts = []
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            arp_alerts.append(
                {
                    "mac": mac,
                    "ips": ips,
                    "message_en": f"Duplicate MAC {mac} mapped to multiple IPs ({', '.join(ips)}) — Potential ARP Spoofing or Multi-homed Router!",
                    "message_ar": f"تم اكتشاف عنوان MAC مكرر ({mac}) مرتبط بعدة عناوين IP ({', '.join(ips)}) — احتمال هجوم ARP Spoofing أو راوتر متعدد الواجهات!",
                }
            )

    # 2. Real Live TCP Connections + Process Names
    ps_conn = (
        "$procs = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }; "
        "Get-NetTCPConnection | Where-Object { $_.State -in @('Established','Listen','SynSent','CloseWait') } | "
        "Select-Object -First 45 LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, "
        "@{Name='ProcessName';Expression={ if ($procs.ContainsKey([int]$_.OwningProcess)) { $procs[[int]$_.OwningProcess] } else { 'System' } }} | "
        "ConvertTo-Json -Compress"
    )
    ok_conn, out_conn = _run_ps(ps_conn, timeout=12)
    connections = []
    if ok_conn and out_conn:
        try:
            parsed = json.loads(out_conn)
            raw_list = parsed if isinstance(parsed, list) else [parsed]
            for c in raw_list:
                rport = int(c.get("RemotePort", 0) or 0)
                lport = int(c.get("LocalPort", 0) or 0)
                state = str(c.get("State", ""))
                # State enum integers occasionally appear in PS 5.1 (2=Listen, 5=Established)
                state_map = {"2": "Listen", "5": "Established", "3": "SynSent", "8": "CloseWait"}
                state = state_map.get(state, state)
                flagged = rport in (23, 4444, 1337, 6667, 3389) or (state == "Listen" and lport in (21, 23, 139, 445, 3389))
                connections.append(
                    {
                        "process": str(c.get("ProcessName", "Unknown")),
                        "pid": int(c.get("OwningProcess", 0) or 0),
                        "local": f"{c.get('LocalAddress', '')}:{lport}",
                        "remote": f"{c.get('RemoteAddress', '')}:{rport}",
                        "state": state,
                        "flagged": flagged,
                    }
                )
        except Exception:
            pass

    # Sort established connections first
    connections.sort(key=lambda x: (0 if x["state"] == "Established" else 1, 0 if x["flagged"] else 1, x["process"]))

    # 3. Active Network Adapters
    ps_net = (
        "Get-NetIPConfiguration | Where-Object { $_.IPv4Address -ne $null } | "
        "Select-Object InterfaceAlias, @{Name='IPv4';Expression={$_.IPv4Address.IPAddress}}, "
        "@{Name='Gateway';Expression={if($_.IPv4DefaultGateway){$_.IPv4DefaultGateway.NextHop}else{'N/A'}}}, "
        "@{Name='DNS';Expression={($_.DNSServer.ServerAddresses | Where-Object {$_ -notmatch ':'}) -join ', '}} | "
        "ConvertTo-Json -Compress"
    )
    ok_net, out_net = _run_ps(ps_net, timeout=10)
    interfaces = []
    if ok_net and out_net:
        try:
            parsed = json.loads(out_net)
            interfaces = parsed if isinstance(parsed, list) else [parsed]
        except Exception:
            pass

    return {
        "timestamp": timestamp,
        "interfaces": interfaces,
        "arp_entries": arp_entries[:40],
        "arp_alerts": arp_alerts,
        "connections": connections[:40],
        "established_count": sum(1 for c in connections if c["state"] == "Established"),
        "listening_count": sum(1 for c in connections if c["state"] == "Listen"),
    }


def _is_authorized_private_target(target: str) -> tuple[bool, str, str]:
    """Ensure socket scanning is strictly restricted to loopback or private RFC1918 lab IPs."""
    clean = (target or "127.0.0.1").strip()
    if clean.lower() == "localhost":
        clean = "127.0.0.1"
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False, "", "Please enter a valid IPv4 address (e.g., 127.0.0.1 or 192.168.1.1)."

    if not (ip_obj.is_loopback or ip_obj.is_private):
        return (
            False,
            "",
            "Ethical Lab Safety Policy: Socket scanning is restricted to Loopback (127.0.0.1) and Private LAN (RFC1918: 10.x, 172.16-31.x, 192.168.x) targets only.",
        )
    return True, str(ip_obj), ""


def _probe_single_port(ip: str, port: int, service: str, timeout: float = 0.45) -> dict:
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((ip, port))
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        if err == 0:
            banner = ""
            try:
                sock.settimeout(0.35)
                if port in (80, 8000, 8080, 8765):
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                raw = sock.recv(160)
                banner = raw.decode("utf-8", errors="ignore").splitlines()[0][:90].strip() if raw else ""
            except Exception:
                pass
            risk = "High" if port in (21, 23, 139, 445, 3389, 5900) else ("Medium" if port in (135, 1433, 3306, 5432, 6379) else "Info")
            return {
                "port": port,
                "service": service,
                "state": "OPEN",
                "latency_ms": latency_ms,
                "banner": banner or "Service active (no cleartext banner)",
                "risk": risk,
            }
        return {"port": port, "service": service, "state": "CLOSED", "latency_ms": latency_ms, "banner": "", "risk": "Pass"}
    except Exception:
        return {"port": port, "service": service, "state": "FILTERED", "latency_ms": 0.0, "banner": "", "risk": "Pass"}
    finally:
        sock.close()


def run_authorized_port_scan(target: str) -> dict:
    """Real multi-threaded TCP connect scan + banner grabbing against authorized local/LAN IP."""
    ok, ip, err_msg = _is_authorized_private_target(target)
    if not ok:
        return {"ok": False, "error": err_msg}

    t0 = time.perf_counter()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=22) as executor:
        futs = [executor.submit(_probe_single_port, ip, port, svc) for port, svc in COMMON_PORTS]
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())

    results.sort(key=lambda r: (0 if r["state"] == "OPEN" else 1, r["port"]))
    open_ports = [r for r in results if r["state"] == "OPEN"]

    return {
        "ok": True,
        "target": ip,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "scanned_count": len(results),
        "open_count": len(open_ports),
        "results": results,
    }


def inspect_tls_and_headers(raw_target: str) -> dict:
    """Real live SSL/TLS certificate + HTTP Security Headers grader."""
    cleaned = (raw_target or "").strip()
    if not cleaned:
        return {"ok": False, "error": "Please enter a domain name (e.g., google.com or github.com)."}

    cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
    host = cleaned.split("/")[0].split(":")[0].strip()
    if not re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", host):
        return {"ok": False, "error": "Please enter a valid domain name (e.g., github.com, cloudflare.com, google.com)."}

    tls_info = {}
    headers_report = []
    score = 0

    # 1. Real SSL/TLS Handshake & Certificate Inspection
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                not_after_str = cert.get("notAfter", "")
                days_left = None
                if not_after_str:
                    exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days

                tls_info = {
                    "connected": True,
                    "protocol": version,
                    "cipher_suite": cipher[0] if cipher else "Unknown",
                    "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
                    "common_name": subject.get("commonName", host),
                    "issuer_org": issuer.get("organizationName", issuer.get("commonName", "Unknown CA")),
                    "expires_on": not_after_str,
                    "days_remaining": days_left,
                }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Could not complete TLS handshake with {host}:443 ({exc}). Check internet connectivity or domain name.",
        }

    # 2. Real HTTP Security Headers Check
    req = urllib.request.Request(
        f"https://{host}/",
        method="GET",
        headers={"User-Agent": "CyberShield-Academic-Inspector/2.4"},
    )
    resp_headers = {}
    http_status = 0
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            http_status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        http_status = e.code
        resp_headers = {k.lower(): v for k, v in e.headers.items()}
    except Exception:
        pass

    for hdr_key, label, weight, desc in SECURITY_HEADERS:
        val = resp_headers.get(hdr_key)
        present = bool(val)
        if present:
            score += weight
        headers_report.append(
            {
                "header": label,
                "present": present,
                "value": (val[:110] + "...") if val and len(val) > 110 else (val or "Missing"),
                "weight": weight,
                "description": desc,
            }
        )

    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 50 else "D")))
    return {
        "ok": True,
        "host": host,
        "http_status": http_status,
        "tls": tls_info,
        "header_score": score,
        "header_grade": grade,
        "headers": headers_report,
        "server_header": resp_headers.get("server", "Hidden (Good)"),
    }


def analyze_crypto_tool(mode: str, payload: dict) -> dict:
    """Real Cryptography, Hashing Integrity, Password Entropy & JWT Decoder."""
    if mode == "hash":
        text = str(payload.get("text", ""))
        expected = str(payload.get("expected_hash", "")).strip().lower()
        raw = text.encode("utf-8")
        hashes = {
            "md5": hashlib.md5(raw).hexdigest(),
            "sha1": hashlib.sha1(raw).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sha512": hashlib.sha512(raw).hexdigest(),
        }
        matched = None
        if expected:
            for alg, digest in hashes.items():
                if digest == expected:
                    matched = alg.upper()
                    break
        return {
            "ok": True,
            "hashes": hashes,
            "integrity_checked": bool(expected),
            "integrity_match": matched,
        }

    if mode == "password":
        pwd = str(payload.get("password", ""))
        pool = 0
        has_lower = any(c.islower() for c in pwd)
        has_upper = any(c.isupper() for c in pwd)
        has_digit = any(c.isdigit() for c in pwd)
        has_sym = any(not c.isalnum() for c in pwd)
        if has_lower:
            pool += 26
        if has_upper:
            pool += 26
        if has_digit:
            pool += 10
        if has_sym:
            pool += 32

        entropy = round(len(pwd) * math.log2(pool), 1) if (pwd and pool > 0) else 0.0
        # Estimate brute-force crack time against 10 Billion hashes/sec (offline GPU cluster on fast hash)
        combinations = (pool ** len(pwd)) if (pwd and pool > 0 and len(pwd) <= 64) else 0
        seconds = combinations / 1e10 if combinations else 0

        def fmt_time(sec: float) -> str:
            if sec < 1:
                return "Instant (< 1 second)"
            if sec < 60:
                return f"{sec:.1f} seconds"
            if sec < 3600:
                return f"{sec / 60:.1f} minutes"
            if sec < 86400:
                return f"{sec / 3600:.1f} hours"
            if sec < 31536000:
                return f"{sec / 86400:.1f} days"
            years = sec / 31536000
            if years < 1e6:
                return f"{years:,.1f} years"
            return "Millions+ years (Computationally infeasible)"

        weaknesses = []
        if len(pwd) < 12:
            weaknesses.append("Length is below 12 characters (NIST/CIS recommendation).")
        if not has_upper:
            weaknesses.append("Missing uppercase letters (A-Z).")
        if not has_digit:
            weaknesses.append("Missing numeric digits (0-9).")
        if not has_sym:
            weaknesses.append("Missing special symbols (!@#$%).")
        if re.search(r"(1234|password|admin|qwerty|cybershield|2025|2026)", pwd, re.IGNORECASE):
            weaknesses.append("Contains predictable dictionary word or sequential pattern!")
            entropy = max(10.0, round(entropy * 0.55, 1))

        rating = (
            "Very Strong" if entropy >= 80 else ("Strong" if entropy >= 60 else ("Moderate" if entropy >= 42 else "Weak"))
        )
        return {
            "ok": True,
            "length": len(pwd),
            "pool_size": pool,
            "entropy_bits": entropy,
            "rating": rating,
            "crack_time_gpu": fmt_time(seconds),
            "weaknesses": weaknesses,
        }

    if mode == "jwt":
        token = str(payload.get("token", "")).strip()
        parts = token.split(".")
        if len(parts) < 2:
            return {"ok": False, "error": "Invalid JWT format. Expected header.payload.signature (3 dot-separated parts)."}

        def b64url_decode(segment: str) -> dict:
            pad = "=" * (-len(segment) % 4)
            decoded = base64.urlsafe_b64decode(segment + pad).decode("utf-8", errors="replace")
            return json.loads(decoded)

        try:
            header = b64url_decode(parts[0])
            claims = b64url_decode(parts[1])
            warnings = []
            alg = str(header.get("alg", "none"))
            if alg.lower() == "none":
                warnings.append("CRITICAL: JWT uses 'alg: none' — vulnerable to Signature Bypass Attack!")
            elif alg.upper().startswith("HS"):
                warnings.append(f"Symmetric algorithm ({alg}) — ensure strong high-entropy secret key.")
            if "exp" in claims:
                try:
                    exp_ts = int(claims["exp"])
                    if exp_ts < int(time.time()):
                        warnings.append("Token is EXPIRED (exp claim is in the past).")
                except Exception:
                    pass
            else:
                warnings.append("Missing 'exp' (Expiration) claim — token never expires!")

            return {
                "ok": True,
                "header": header,
                "payload": claims,
                "has_signature": len(parts) == 3 and bool(parts[2]),
                "warnings": warnings,
            }
        except Exception as exc:
            return {"ok": False, "error": f"Failed to decode JWT JSON: {exc}"}

    return {"ok": False, "error": "Unsupported crypto mode."}
