"""CyberShield Lab & Auditor - PowerShell hardening script generator.

The generated script is SAFE BY DEFAULT:
* ``#Requires -RunAsAdministrator`` - fixes need admin rights, so it refuses to half-run without them.
* ``SupportsShouldProcess`` + ``ConfirmImpact = 'High'`` - every fix asks Yes/No before it runs, and
  ``-WhatIf`` previews all changes without touching the system.
* Each fix runs in its own try/catch so one failure (e.g. a Group Policy override) does not stop the rest.
* Written as UTF-8 *with BOM*: Windows PowerShell 5.1 reads BOM-less files as ANSI and would garble
  non-ASCII host or user names.
"""
from __future__ import annotations


def _ps_single_quote(text: str) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def build_hardening_script(audit: dict | None, cfg: dict, filename: str = "CyberShield_Hardening.ps1") -> bytes:
    lines = [
        "#Requires -RunAsAdministrator",
        "<#",
        f"  {cfg.get('platform_name_en', 'CyberShield Lab & Auditor')} - CIS Hardening Script",
        f"  {cfg.get('college_en', '')} | {cfg.get('department_en', '')}",
        f"  Prepared by: {cfg.get('student_en', '')} ({cfg.get('stage_en', '')})",
        "",
        "  HOW TO USE (from an elevated PowerShell window):",
        f"    Unblock-File .\\{filename}",
        f"    .\\{filename} -WhatIf      # preview every change, modify nothing",
        f"    .\\{filename}              # apply - you will be asked to confirm EACH fix",
        f"    .\\{filename} -Confirm:$false   # apply all without prompts (lab images only)",
        "",
        "  If script execution is blocked, run once for this window only:",
        "    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned",
        "",
        "  Review every command before applying it on production machines.",
        "#>",
        "[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
        "param()",
        "",
        "$ErrorActionPreference = 'Stop'",
        "$script:Fixed = 0; $script:Failed = 0; $script:Skipped = 0",
        "",
        "function Invoke-CSFix {",
        "    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]",
        "    param([string]$Id, [string]$Title, [string]$Severity, [scriptblock]$Action)",
        "    if ($PSCmdlet.ShouldProcess($Title, \"Apply CIS remediation [$Severity]\")) {",
        "        try {",
        "            & $Action",
        "            Write-Host \"[FIXED]  $Title\" -ForegroundColor Green",
        "            $script:Fixed++",
        "        } catch {",
        "            Write-Warning \"[FAILED] $Title :: $($_.Exception.Message)\"",
        "            $script:Failed++",
        "        }",
        "    } else {",
        "        $script:Skipped++",
        "    }",
        "}",
        "",
    ]
    if not audit:
        lines.append("Write-Host 'No audit data found. Run a system audit in CyberShield first.' -ForegroundColor Yellow")
    else:
        host = audit.get("host", {})
        lines += [
            f"# Target host : {host.get('hostname', '?')} ({host.get('ip_address', '?')}) - {host.get('os_name', '')}",
            f"# Audit ID    : {audit.get('audit_id')} | Score {audit.get('score')}/100 (Grade {audit.get('grade')})",
            f"# Generated   : {audit.get('timestamp')}",
        ]
        if audit.get("demo"):
            lines.append("# NOTE: this audit was DEMO data (non-Windows presenter machine). Do not apply blindly.")
        lines += [
            "Write-Host ''",
            f"Write-Host {_ps_single_quote('CyberShield hardening for ' + str(host.get('hostname', '')))} -ForegroundColor Cyan",
            "",
        ]
        failed = [f for f in audit.get("findings", []) if not f.get("passed") and f.get("fix_command")]
        informational = {"ports_clean"}
        failed = [f for f in failed if f.get("id") not in informational]
        if not failed:
            lines.append("Write-Host 'All CIS checks passed - no remediation required.' -ForegroundColor Green")
        for f in failed:
            lines += [
                f"# [{f.get('severity')}] {f.get('name_en')} ({f.get('cis')})",
                f"# Current: {f.get('status_en')}",
                f"Invoke-CSFix -Id {_ps_single_quote(f.get('id'))} -Title {_ps_single_quote(f.get('name_en'))} "
                f"-Severity {_ps_single_quote(f.get('severity'))} -Action {{",
                f"    {f.get('fix_command')}",
                "}",
                "",
            ]
        lines += [
            "Write-Host ''",
            "Write-Host (\"Done. Fixed: {0} | Failed: {1} | Skipped: {2}\" -f $script:Fixed, $script:Failed, $script:Skipped) -ForegroundColor Cyan",
            "Write-Host 'Re-run the CyberShield audit to verify the new score.' -ForegroundColor Cyan",
        ]
    return "\ufeff".encode("utf-8") + "\r\n".join(lines).encode("utf-8") + b"\r\n"
