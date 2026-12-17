# CyberShield Lab & Auditor (v3.1)

An open-source, **100% offline-capable**, **zero-dependency** interactive cybersecurity learning lab, Windows CIS security posture auditor, and live network/TLS/cryptography toolkit built with Python 3 standard library + vanilla HTML5 Canvas/JS.

**Created by:** Mohammed  
**License:** MIT  
**Languages & Themes:** Bilingual English / Arabic (`AR / EN` instant switch with full RTL & mirrored Canvas) + Dark / Light Executive Theme Toggle

---

## What's Inside (v3.1)

### 1. Interactive Attack & Defense Cyber Lab (5 Live Modules + Missions & Quizzes)
Every lab features a redesigned 60fps High-DPI HTML5 Canvas network topology, live Defense Mode toggles, real-time SOC event logs, hands-on **Class Missions**, and a 3-question bilingual **Quick Quiz** with progress tracking:
- **DDoS / SYN Flood vs Rate Limiting & SYN Cookies:** Live botnet traffic flood, server SLA & backlog telemetry, real-time scrolling traffic chart, and instant firewall mitigation.
- **SQL Injection vs WAF & Parameterized Queries:** Backed by a **real ephemeral in-memory SQLite database** (`:memory:`), live SQL query inspector, 1-click payloads, and parameterized defense.
- **ARP Spoofing / MITM vs TLS 1.3 & Dynamic ARP Inspection (DAI):** Visual traffic interception comparing cleartext HTTP credential leaks against AES-256 TLS encryption and DAI protection.
- **TCP SYN Port Scanning vs Default-Deny Firewall & IDS/IPS Auto-Ban:** Real-time virtual target port matrix demonstrating reconnaissance scanning and automated IPS IP blocking.
- **Reflected XSS vs Output Encoding & CSP:** Real local victim search page loaded in a sandboxed `<iframe>`, testing live script execution vs HTML output encoding and nonce-based `Content-Security-Policy` blocking.

### 2. Real Windows System Security Auditor (13 CIS-Aligned Checks)
Safe, **read-only** local Windows inspection via PowerShell & Registry (with localized Windows support):
- Windows Firewall profiles (Domain, Private, Public)
- Windows Defender Antivirus, Real-Time Protection & signature age
- Exposed TCP Listening Ports & high-risk services
- Password Complexity & Account Lockout Policy
- User Account Control (UAC), Legacy SMBv1, RDP, Built-in Guest Account, BitLocker
- **PowerShell Execution Policy** & **Windows Update Recency**
- Animated radial **Security Score (0–100 & Grade A+–F)**, severity filter pills & search, copyable CIS remediation commands, **interactive `-WhatIf` Hardening Script (`.ps1`)**, and **Official Printable PDF Report**.

### 3. Live Network, TLS & Cryptography Toolkit
- **Live Connections & ARP Spoofing Detector:** Reads active network adapters, real OS TCP connections mapped to Process Names/PIDs, and inspects the real `arp -a` cache for duplicate MAC addresses.
- **Authorized Local / LAN TCP Socket Port Scanner & Banner Grabber:** Multi-threaded Python socket scanner ethically scoped strictly to Loopback (`127.0.0.1`) and Private RFC1918 LAN ranges.
- **Live SSL/TLS & OWASP HTTP Security Headers Grader:** Real TLS handshake & certificate inspection + OWASP header grading (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).
- **Cryptography, Hashing & JWT Forensics:** MD5 / SHA-1 / SHA-256 / SHA-512 hash calculator & integrity verifier, password Shannon entropy & GPU crack-time analyzer, and JWT decoder/signature & vulnerability inspector.

---

## Quick Start (Zero Dependencies)

1. Ensure **Python 3.10+** is installed on Windows.
2. Double-click **`start.bat`** or run:
   ```bash
   py server.py
   ```
3. Open **`http://127.0.0.1:8765`** in your browser.

---

## Security & Ethical Use Notice
- Binds strictly to **`127.0.0.1`** with CSRF & DNS-Rebinding origin protection on all local API routes.
- The Windows Auditor runs **read-only** checks and never modifies system settings automatically.
- The TCP Port Scanner enforces an ethical scope restricted to Loopback (`127.0.0.1`) and Private RFC1918 LAN addresses.
- Local audit results (`audit_history.json`) and custom settings (`config.json`) are ignored via `.gitignore` to protect host privacy.
