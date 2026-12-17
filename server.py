"""
CyberShield Lab & Auditor - Local Portable Web Server (v3.1)
Created by: Mohammed

Zero external dependencies: Python 3.10+ standard library only.

Local-API hardening (the platform practises what it teaches):
* Binds to 127.0.0.1 only.
* Host-header allow-list -> blocks DNS-rebinding attacks from malicious websites.
* State-changing / OS-touching endpoints are POST-only and require ``Content-Type: application/json``
  plus a same-origin ``Origin`` (when present) -> blocks cross-site request forgery from other tabs.
* Strict Content-Security-Policy, nosniff, no-referrer and frame-ancestors on every response.
"""
from __future__ import annotations

import json
import mimetypes
import os
import socket
import sys
import traceback
import urllib.request
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

if sys.version_info < (3, 10):
    sys.exit("CyberShield requires Python 3.10 or newer.")

from backend.auditor import clear_history, get_audit, load_audit_history, run_full_system_audit
from backend.config_store import load_config, save_config
from backend.hardening import build_hardening_script
from backend.net_tools import analyze_crypto_tool, get_local_ip, get_live_network_snapshot, inspect_tls_and_headers, run_authorized_port_scan
from backend.sqli_lab import run_sqli_simulation
from backend.winps import IS_WINDOWS
from backend.xss_lab import render_xss_page

VERSION = "3.1.0"
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = (BASE_DIR / "static").resolve()
HOST = "127.0.0.1"
PORT = int(os.environ.get("CYBERSHIELD_PORT", "8765"))
MAX_BODY = 256 * 1024
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}

APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; frame-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
MIME_OVERRIDES = {".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
                  ".html": "text/html; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json; charset=utf-8"}


class CyberShieldHandler(BaseHTTPRequestHandler):
    server_version = f"CyberShield-Local-SOC/{VERSION}"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ plumbing
    def log_message(self, format: str, *args) -> None:  # noqa: A002 - signature from BaseHTTPRequestHandler
        sys.stdout.write(f"[CyberShield] {self.log_date_time_string()} {format % args}\n")

    def _common_headers(self, csp: str | None = APP_CSP) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if csp:
            self.send_header("Content-Security-Policy", csp)

    def _send_bytes(self, body: bytes, ctype: str, status: int = 200, extra: dict | None = None, csp: str | None = APP_CSP) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._common_headers(csp)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, payload, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(body, "application/json; charset=utf-8", status, {"Cache-Control": "no-store"})

    def _error_json(self, status: int, code: str, en: str, ar: str) -> None:
        self._send_json({"ok": False, "error_code": code, "error": en, "error_en": en, "error_ar": ar}, status)

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host in ALLOWED_HOSTS:
            return True
        self._error_json(421, "bad_host", "Rejected: unexpected Host header (DNS-rebinding protection).",
                         "تم الرفض: ترويسة Host غير متوقعة (حماية من هجوم DNS Rebinding).")
        return False

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin and origin not in ALLOWED_ORIGINS:
            self._error_json(403, "bad_origin", "Rejected: cross-origin request (CSRF protection).",
                             "تم الرفض: طلب من مصدر خارجي (حماية من CSRF).")
            return False
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site and fetch_site not in ("same-origin", "none"):
            self._error_json(403, "bad_origin", "Rejected: cross-site request (CSRF protection).",
                             "تم الرفض: طلب من موقع خارجي (حماية من CSRF).")
            return False
        return True

    def _read_json_body(self) -> dict | None:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._error_json(415, "bad_content_type", "Requests must use Content-Type: application/json.",
                             "يجب إرسال الطلبات بنوع المحتوى application/json.")
            return None
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._error_json(413, "bad_length", "Request body is missing or too large.", "جسم الطلب مفقود أو كبير جداً.")
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, ValueError):
            self._error_json(400, "bad_json", "Malformed JSON body.", "صيغة JSON غير صالحة.")
            return None
        return data if isinstance(data, dict) else {}

    def _serve_static(self, rel_path: str) -> None:
        rel = rel_path.lstrip("/") or "index.html"
        target = (STATIC_DIR / rel).resolve()
        if not target.is_relative_to(STATIC_DIR) or not target.is_file():
            self._error_json(404, "not_found", "File not found.", "الملف غير موجود.")
            return
        ctype = MIME_OVERRIDES.get(target.suffix.lower()) or mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self._send_bytes(target.read_bytes(), ctype, extra={"Cache-Control": "no-cache"})

    def _dispatch(self, fn) -> None:
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # never leak a stack trace to the browser; log it locally
            traceback.print_exc()
            try:
                self._error_json(500, "server_error", f"Internal error: {type(exc).__name__}", f"خطأ داخلي: {type(exc).__name__}")
            except Exception:
                pass

    # ------------------------------------------------------------------ verbs
    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        self._dispatch(self._get)

    def do_POST(self) -> None:
        self._dispatch(self._post)

    def _get(self) -> None:
        if not self._host_ok():
            return
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json({"status": "ok", "engine": f"CyberShield Local Engine v{VERSION}", "version": VERSION,
                             "windows": IS_WINDOWS, "python": sys.version.split()[0],
                             "local_ip": get_local_ip(), "bind": f"{HOST}:{PORT}"})
        elif path == "/api/config":
            self._send_json(load_config())
        elif path == "/api/audit/history":
            self._send_json(load_audit_history())
        elif path == "/api/audit/hardening-script":
            audit_id = (qs.get("id") or [None])[0]
            audit = get_audit(audit_id)
            if audit_id and audit is None:
                self._error_json(404, "audit_not_found", "Audit not found.", "لم يُعثر على التدقيق.")
                return
            name = f"CyberShield_Hardening_{audit['audit_id'] if audit else 'empty'}.ps1"
            body = build_hardening_script(audit, load_config(), name)
            self._send_bytes(body, "text/plain; charset=utf-8",
                             extra={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
        elif path == "/lab/xss/search":
            # Real reflected-XSS target page (loaded in a sandboxed iframe by the XSS lab).
            if self.headers.get("Sec-Fetch-Dest") not in (None, "iframe", "empty") or \
                    self.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
                self._error_json(403, "frame_only", "This lab page may only be loaded inside the CyberShield lab.",
                                 "يمكن تحميل صفحة المختبر هذه داخل منصة CyberShield فقط.")
                return
            body, headers = render_xss_page((qs.get("q") or [""])[0], (qs.get("enc") or ["0"])[0], (qs.get("csp") or ["0"])[0])
            self._send_bytes(body.encode("utf-8"), "text/html; charset=utf-8", extra=headers, csp=None)
        elif path.startswith("/api/"):
            self._error_json(405 if path in POST_ONLY else 404, "not_found", "Unknown or POST-only endpoint.", "نقطة نهاية غير معروفة أو تقبل POST فقط.")
        else:
            self._serve_static(path)

    def _post(self) -> None:
        if not self._host_ok() or not self._origin_ok():
            return
        path = urlparse(self.path).path
        if path not in POST_ONLY:
            self._error_json(404, "not_found", "Unknown endpoint.", "نقطة نهاية غير معروفة.")
            return
        body = self._read_json_body()
        if body is None:
            return

        if path == "/api/config":
            self._send_json(save_config(body))
        elif path == "/api/lab/sqli":
            self._send_json(run_sqli_simulation(str(body.get("username", "")), str(body.get("password", "")),
                                                bool(body.get("defense_enabled", False))))
        elif path == "/api/audit/run":
            self._send_json(run_full_system_audit())
        elif path == "/api/audit/clear":
            clear_history()
            self._send_json({"ok": True})
        elif path == "/api/net/snapshot":
            self._send_json(get_live_network_snapshot())
        elif path == "/api/net/portscan":
            self._send_json(run_authorized_port_scan(str(body.get("target", "127.0.0.1"))))
        elif path == "/api/net/tls":
            self._send_json(inspect_tls_and_headers(str(body.get("domain", ""))))
        elif path == "/api/net/crypto":
            self._send_json(analyze_crypto_tool(str(body.get("mode", "hash")), body))


POST_ONLY = {"/api/config", "/api/lab/sqli", "/api/audit/run", "/api/audit/clear", "/api/net/snapshot",
             "/api/net/portscan", "/api/net/tls", "/api/net/crypto"}


def _already_running(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=1.5) as r:
            return b"CyberShield" in r.read()
    except Exception:
        return False


def main() -> None:
    open_browser = "--no-browser" not in sys.argv
    url = f"http://{HOST}:{PORT}"
    try:
        server = ThreadingHTTPServer((HOST, PORT), CyberShieldHandler)
    except OSError as exc:
        if _already_running(url):
            print(f"[CyberShield] Already running at {url} - opening it in the browser.")
            if open_browser:
                webbrowser.open(url)
            return
        print(f"[CyberShield] Port {PORT} is busy ({exc}). Set CYBERSHIELD_PORT to another port, e.g.:")
        print("             set CYBERSHIELD_PORT=8780 && py server.py")
        sys.exit(1)
    server.daemon_threads = True

    print("=" * 66)
    print(f"  CyberShield Lab & Auditor v{VERSION} - Local SOC Sandbox & System Auditor")
    print("  CyberShield Lab & Auditor - Open-Source Edition")
    print("  Created by: Mohammed")
    print(f"  Running at : {url}   (bound to loopback only)")
    print(f"  Platform   : {'Windows - real auditing enabled' if IS_WINDOWS else 'non-Windows - auditor runs in DEMO mode'}")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 66)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CyberShield] Shutting down cleanly...")
    finally:
        server.server_close()


if __name__ == "__main__":
    socket.setdefaulttimeout(None)
    main()
