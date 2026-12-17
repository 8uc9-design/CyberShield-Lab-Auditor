# CyberShield Lab & Auditor

An open-source, **100% offline-capable**, **zero-dependency** interactive cybersecurity learning lab, Windows CIS security posture auditor, and live network/TLS/cryptography toolkit built with Python 3 standard library + HTML5 Canvas/JS.

**Created by:** Mohammed  
**License:** MIT  
**Languages:** Bilingual English / Arabic (`AR / EN` instant switch with full RTL support)

---

## Features

### 1. Interactive Attack & Defense Cyber Lab (4 Live Modules)
- **DDoS / SYN Flood vs Rate Limiting & SYN Cookies:** 60fps HTML5 Canvas animated network topology, live `[BLOCKED]` packet mitigation sparks, server SLA tracker, and scrolling 60s traffic monitor chart.
- **SQL Injection vs WAF & Parameterized Queries:** Powered by a **real ephemeral in-memory SQLite database** (`:memory:`), showing raw SQL execution, authentication bypass, data extraction, and instant WAF + parameterized query blocking.
- **ARP Spoofing / MITM vs TLS 1.3 & Dynamic ARP Inspection (DAI):** Visual traffic interception comparing unencrypted HTTP credential leaks against AES-256 TLS encryption and DAI protection.
- **TCP SYN Port Scanning vs Default-Deny Firewall & IDS/IPS Auto-Ban:** Real-time virtual target port matrix demonstrating reconnaissance scanning and automated IPS IP blocking.

### 2. Real Windows System Security Auditor (CIS Benchmarks)
- Safe, **read-only** local Windows inspection via PowerShell & Registry:
  - Windows Firewall profiles (Domain, Private, Public)
  - Windows Defender Antivirus & Real-Time Protection
  - Exposed TCP Listening Ports & high-risk services
  - Password Complexity & Account Lockout Policy
  - User Account Control (UAC), Legacy SMBv1, RDP, Built-in Guest Account, BitLocker
- Animated radial **Security Score (0–100 & Grade A+–F)**.
- Copyable **PowerShell Remediation Commands** mapped to CIS Benchmarks.
- **1-Click Hardening Script Export (`.ps1`)** and **Official Printable PDF Report**.

### 3. Live Network, TLS & Cryptography Toolkit
- **Live Connections & ARP Spoofing Detector:** Reads active network adapters, real OS TCP connections mapped to Process Names/PIDs, and inspects the real `arp -a` table for duplicate MAC addresses.
- **Authorized Local / LAN TCP Socket Port Scanner & Banner Grabber:** Multi-threaded Python socket scanner ethically scoped strictly to Loopback (`127.0.0.1`) and Private RFC1918 LAN IP ranges.
- **Live SSL/TLS & OWASP HTTP Security Headers Grader:** Real TLS handshake inspection (protocol version, cipher suite, issuer, certificate expiry) + grading for `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Cryptography, Hashing & JWT Forensics:** MD5 / SHA-1 / SHA-256 / SHA-512 hash calculator & integrity verifier, password Shannon entropy & GPU crack-time analyzer, and JWT decoder/vulnerability auditor (`alg: none`, expiry check).

---

## Quick Start (Zero Dependencies)

1. Make sure **Python 3.10+** is installed on Windows.
2. Double-click **`start.bat`** or run:
   ```bash
   py server.py
   ```
3. Open **`http://127.0.0.1:8765`** in your browser.

---

## Security & Ethical Use Notice
- This platform binds strictly to **`127.0.0.1`** (local machine only).
- The Windows Auditor runs **read-only** checks and never modifies system settings automatically.
- The TCP Port Scanner enforces an ethical scope restricted to Loopback (`127.0.0.1`) and Private RFC1918 LAN addresses.
- Local audit results (`audit_history.json`) and custom settings (`config.json`) are ignored in `.gitignore` to protect host privacy.
