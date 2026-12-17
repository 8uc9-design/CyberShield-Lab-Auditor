"""
CyberShield Lab & Auditor - Local Portable Web Server
Created by: Mohammed

Zero external dependencies! Runs on Python 3.10+ standard library.
"""
import json
import mimetypes
import os
import sys
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from backend.auditor import load_audit_history, run_full_system_audit
from backend.config_store import load_config, save_config
from backend.net_tools import (
    analyze_crypto_tool,
    get_live_network_snapshot,
    inspect_tls_and_headers,
    run_authorized_port_scan,
)
from backend.sqli_lab import run_sqli_simulation

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
HOST = "127.0.0.1"
PORT = int(os.environ.get("CYBERSHIELD_PORT", "8765"))


class CyberShieldHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        # Clean console output
        sys.stdout.write(f"[CyberShield] {self.address_string()} - {format % args}\n")

    def _send_json(self, payload: dict | list, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "index.html"
        rel_path = rel_path.lstrip("/")
        target = (STATIC_DIR / rel_path).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        mime, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".js":
            mime = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            mime = "text/css; charset=utf-8"
        elif target.suffix == ".html":
            mime = "text/html; charset=utf-8"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Server", "CyberShield-Local-SOC/2.4")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json({"status": "ok", "engine": "CyberShield Local Engine v2.4"})
            return
        if path == "/api/config":
            self._send_json(load_config())
            return
        if path == "/api/audit/history":
            self._send_json(load_audit_history())
            return
        if path == "/api/audit/run":
            result = run_full_system_audit()
            self._send_json(result)
            return
        if path == "/api/audit/hardening-script":
            history = load_audit_history()
            cfg = load_config()
            latest = history[0] if history else None
            lines = [
                "# ======================================================================",
                f"# {cfg.get('platform_name_en', 'CyberShield Lab & Auditor')} - CIS Hardening Script",
                f"# {cfg.get('college_en', '')} | {cfg.get('department_en', '')}",
                f"# Prepared by: {cfg.get('student_en', '')} ({cfg.get('stage_en', '')})",
                "# IMPORTANT: Review every command before running as Administrator!",
                "# ======================================================================",
                "",
            ]
            if not latest:
                lines.append("Write-Host 'No audit data found. Run a system audit first.' -ForegroundColor Yellow")
            else:
                failed = [f for f in latest.get("findings", []) if not f.get("passed")]
                lines.append(f"# Target Host: {latest['host']['hostname']} ({latest['host']['ip_address']})")
                lines.append(f"# Audit ID: {latest['audit_id']} | Score: {latest['score']}/100 ({latest['grade']})")
                lines.append("")
                if not failed:
                    lines.append("Write-Host 'All CIS checks passed! No remediation required.' -ForegroundColor Green")
                else:
                    for item in failed:
                        lines.append(f"# [{item['severity']}] {item['name_en']} ({item['cis']})")
                        lines.append(f"# Current: {item['status_en']}")
                        lines.append(f"# Uncomment the line below after administrator review:")
                        lines.append(f"# {item['fix_command']}")
                        lines.append("")
            script_bytes = "\r\n".join(lines).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="CyberShield_Hardening_Script.ps1"')
            self.send_header("Content-Length", str(len(script_bytes)))
            self.end_headers()
            self.wfile.write(script_bytes)
            return
        if path == "/api/net/snapshot":
            self._send_json(get_live_network_snapshot())
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/config":
            updated = save_config(body)
            self._send_json(updated)
            return
        if path == "/api/lab/sqli":
            res = run_sqli_simulation(
                username=str(body.get("username", "")),
                password=str(body.get("password", "")),
                defense_enabled=bool(body.get("defense_enabled", False)),
            )
            self._send_json(res)
            return
        if path == "/api/audit/run":
            result = run_full_system_audit()
            self._send_json(result)
            return
        if path == "/api/net/portscan":
            self._send_json(run_authorized_port_scan(str(body.get("target", "127.0.0.1"))))
            return
        if path == "/api/net/tls":
            self._send_json(inspect_tls_and_headers(str(body.get("domain", ""))))
            return
        if path == "/api/net/crypto":
            self._send_json(analyze_crypto_tool(str(body.get("mode", "hash")), body))
            return

        self._send_json({"error": "Not found"}, status=404)


def main() -> None:
    open_browser = "--no-browser" not in sys.argv
    server = ThreadingHTTPServer((HOST, PORT), CyberShieldHandler)
    url = f"http://{HOST}:{PORT}"
    print("=" * 64)
    print("  CyberShield Lab & Auditor - Local SOC Sandbox & System Auditor")
    print("  Created by: Mohammed")
    print(f"  Running at: {url}")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 64)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CyberShield] Shutting down cleanly...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
