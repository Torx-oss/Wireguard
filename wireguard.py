
#!/usr/bin/env python3
"""
WIREGUARD SCANNER - HYBRID EDITION
Cross-platform local security triage + responsive web dashboard.

Requirements:
    pip install psutil

Run:
    python wireguard_scanner.py
    python wireguard_scanner.py --cli
    python wireguard_scanner.py --host 0.0.0.0 --token YOUR_SECRET

Read-only defensive scanner.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

try:
    import psutil
except ImportError:
    psutil = None


APP_NAME = "WireGuard Scanner"
VERSION = "2.0.0"

KNOWN_REMOTE_TOOLS = {
    "anydesk.exe", "teamviewer.exe", "rustdesk.exe",
    "screenconnect.client.exe", "connectwisecontrol.client.exe",
    "dwagent.exe", "supremo.exe", "ateraagent.exe",
    "remoting_host.exe", "parsecd.exe",
    "anydesk", "teamviewer", "rustdesk", "dwagent",
    "sshd", "xrdp", "vncserver"
}

SUSPICIOUS_HINTS = (
    "keylog", "spy", "stealer", "ratclient",
    "logger", "screenrec", "keylogger"
)

REMOTE_SERVICES = (
    "TermService", "RemoteRegistry", "WinRM", "sshd"
)

STARTUP_RUN_KEYS = [
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
     "HKCU Policy Run"),
]

STATE = {
    "running": False,
    "progress": "Siap",
    "results": [],
    "started": None,
    "finished": None,
    "error": None
}

STATE_LOCK = threading.Lock()
SCAN_LOCK = threading.Lock()


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def system_name():
    return platform.system()


def add(level, title, detail):
    return {
        "level": level,
        "title": str(title),
        "detail": str(detail),
        "time": now()
    }


def run_command(command, timeout=12):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace"
        )
        return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def run_powershell(command, timeout=15):
    if system_name() != "Windows":
        return ""

    return run_command([
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        command
    ], timeout)


def scan_processes():
    findings = []

    if psutil is None:
        return [add("ERROR", "psutil tidak tersedia",
                    "Install dengan: python -m pip install psutil")]

    for proc in psutil.process_iter(
        ["pid", "name", "exe", "username"]
    ):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            exe = info.get("exe") or "Path tidak tersedia"

            if name in KNOWN_REMOTE_TOOLS:
                findings.append(add(
                    "REVIEW",
                    f"Remote access tool: {name}",
                    f"PID {info['pid']} | {exe}. "
                    "Pastikan aplikasi ini dikenal dan diizinkan."
                ))

            elif any(hint in name for hint in SUSPICIOUS_HINTS):
                findings.append(add(
                    "REVIEW",
                    f"Nama proses perlu diperiksa: {name}",
                    f"PID {info['pid']} | {exe}. "
                    "Nama saja bukan bukti malware."
                ))

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    return findings


def scan_network():
    findings = []

    if psutil is None:
        return findings

    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
                continue

            try:
                ip = ipaddress.ip_address(conn.raddr.ip)

                if not ip.is_global:
                    continue

                try:
                    process = (
                        psutil.Process(conn.pid).name()
                        if conn.pid else "Unknown"
                    )
                except (psutil.Error, OSError):
                    process = "Unknown"

                findings.append(add(
                    "INFO",
                    f"Koneksi eksternal: {process}",
                    f"{conn.raddr.ip}:{conn.raddr.port} | "
                    f"PID {conn.pid or '-'} | "
                    "Koneksi eksternal tidak otomatis mencurigakan."
                ))

            except ValueError:
                continue

    except (psutil.AccessDenied, OSError) as exc:
        findings.append(add(
            "INFO", "Akses koneksi terbatas", str(exc)
        ))

    return findings


def scan_dns_network():
    findings = []

    if system_name() == "Windows":
        dns = run_powershell(
            "Get-DnsClientServerAddress -AddressFamily IPv4 "
            "| Where-Object {$_.ServerAddresses} "
            "| Select-Object InterfaceAlias,ServerAddresses "
            "| ConvertTo-Json -Compress"
        )

        cache = run_powershell(
            "Get-DnsClientCache | Select-Object -First 30 "
            "Entry,RecordType,Data | ConvertTo-Json -Compress"
        )

    elif system_name() == "Linux":
        try:
            dns = Path("/etc/resolv.conf").read_text(
                encoding="utf-8", errors="replace"
            )[:2000]
        except OSError:
            dns = "Tidak dapat membaca resolv.conf"

        cache = "Cache DNS tidak tersedia secara universal."

    elif system_name() == "Darwin":
        dns = run_command(["scutil", "--dns"])[:2000]
        cache = "Cache DNS tidak tersedia melalui pemeriksaan standar."

    else:
        dns = "Platform tidak didukung."
        cache = "Tidak tersedia."

    findings.append(add("INFO", "Konfigurasi DNS", dns))
    findings.append(add("INFO", "Cache DNS", cache))
    findings.extend(scan_network())

    return findings


def scan_startup():
    findings = []
    os_name = system_name()

    if os_name == "Windows":
        try:
            import winreg

            for path, label in STARTUP_RUN_KEYS:
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER,
                        path,
                        0,
                        winreg.KEY_READ
                    ) as key:

                        index = 0

                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(
                                    key, index
                                )

                                findings.append(add(
                                    "INFO",
                                    f"Startup ({label}): {name}",
                                    value
                                ))

                                index += 1

                            except OSError:
                                break

                except OSError:
                    continue

        except ImportError:
            findings.append(add(
                "INFO", "Registry", "winreg tidak tersedia."
            ))

        folders = [
            Path(os.environ.get("APPDATA", "")) /
            "Microsoft/Windows/Start Menu/Programs/Startup",

            Path(os.environ.get("PROGRAMDATA", "")) /
            "Microsoft/Windows/Start Menu/Programs/Startup"
        ]

        for folder in folders:
            if folder.is_dir():
                for item in folder.iterdir():
                    findings.append(add(
                        "INFO",
                        f"Startup item: {item.name}",
                        str(item)
                    ))

    elif os_name == "Linux":
        folders = [
            Path.home() / ".config/autostart",
            Path("/etc/xdg/autostart"),
            Path("/etc/init.d")
        ]

        for folder in folders:
            if folder.is_dir():
                try:
                    for item in list(folder.iterdir())[:100]:
                        findings.append(add(
                            "INFO",
                            f"Startup item: {item.name}",
                            str(item)
                        ))
                except OSError:
                    pass

        services = run_command([
            "systemctl", "list-unit-files",
            "--type=service", "--no-pager"
        ])

        if services:
            findings.append(add(
                "INFO", "Systemd services", services[:3000]
            ))

    elif os_name == "Darwin":
        folders = [
            Path.home() / "Library/LaunchAgents",
            Path("/Library/LaunchAgents"),
            Path("/Library/LaunchDaemons")
        ]

        for folder in folders:
            if folder.is_dir():
                try:
                    for item in list(folder.iterdir())[:100]:
                        findings.append(add(
                            "INFO",
                            f"Launch item: {item.name}",
                            str(item)
                        ))
                except OSError:
                    pass

    if not findings:
        findings.append(add(
            "INFO", "Startup", "Tidak ada item yang terbaca."
        ))

    return findings


def scan_services():
    findings = []
    os_name = system_name()

    if os_name == "Windows":
        for service in REMOTE_SERVICES:
            output = run_command(["sc", "query", service])

            if output:
                state = (
                    "RUNNING"
                    if "RUNNING" in output.upper()
                    else "Terdaftar / tidak aktif"
                )

                findings.append(add(
                    "REVIEW",
                    f"Remote service: {service}",
                    f"Status: {state}. Periksa apakah layanan memang digunakan."
                ))

    elif os_name == "Linux":
        services = ["ssh", "sshd", "xrdp", "vncserver"]

        for service in services:
            output = run_command([
                "systemctl", "is-active", service
            ])

            if output == "active":
                findings.append(add(
                    "REVIEW",
                    f"Remote service: {service}",
                    "Layanan aktif. Pastikan memang digunakan."
                ))

    elif os_name == "Darwin":
        output = run_command(["launchctl", "list"])

        for line in output.splitlines():
            if any(term in line.lower() for term in (
                "ssh", "remote", "vnc", "screensharing"
            )):
                findings.append(add(
                    "REVIEW", "Service terkait remote", line
                ))

    if not findings:
        findings.append(add(
            "INFO", "Remote services",
            "Tidak ditemukan layanan remote yang cocok dengan pemeriksaan."
        ))

    return findings


def scan_defender():
    if system_name() != "Windows":
        return [add(
            "INFO",
            "Microsoft Defender",
            "Modul khusus Windows. Tidak berlaku untuk platform ini."
        )]

    output = run_powershell(
        "$s=Get-MpComputerStatus -ErrorAction Stop; "
        "[pscustomobject]@{"
        "AMServiceEnabled=$s.AMServiceEnabled;"
        "AntivirusEnabled=$s.AntivirusEnabled;"
        "RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled;"
        "AntivirusSignatureLastUpdated=$s.AntivirusSignatureLastUpdated"
        "} | ConvertTo-Json -Compress"
    )

    if not output:
        return [add(
            "INFO",
            "Defender tidak tersedia",
            "Periksa Windows Security secara manual."
        )]

    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return [add("INFO", "Defender output", output[:1000])]

    findings = []

    for key, label in [
        ("AMServiceEnabled", "Layanan antimalware"),
        ("AntivirusEnabled", "Antivirus aktif"),
        ("RealTimeProtectionEnabled", "Perlindungan real-time")
    ]:
        value = data.get(key)

        findings.append(add(
            "REVIEW" if value is False else "INFO",
            f"Defender: {label}",
            f"Status: {value}"
        ))

    findings.append(add(
        "INFO",
        "Defender signature",
        str(data.get("AntivirusSignatureLastUpdated"))
    ))

    threats = run_powershell(
        "Get-MpThreatDetection -ErrorAction SilentlyContinue "
        "| Select-Object -First 10 ThreatID,InitialDetectionTime,"
        "ActionSuccess | ConvertTo-Json -Compress"
    )

    if threats and threats not in ("null", "[]"):
        findings.append(add(
            "REVIEW", "Riwayat deteksi Defender", threats[:1500]
        ))
    else:
        findings.append(add(
            "INFO", "Riwayat deteksi Defender",
            "Tidak ada deteksi yang dikembalikan oleh cmdlet."
        ))

    return findings


def scan_executable_signatures():
    findings = []

    if system_name() != "Windows":
        return [add(
            "INFO",
            "Executable signatures",
            "Pemeriksaan Authenticode hanya diimplementasikan untuk Windows."
        )]

    if psutil is None:
        return findings

    checked = set()

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            exe = info.get("exe")

            if (
                not exe
                or exe in checked
                or not exe.lower().endswith(".exe")
            ):
                continue

            checked.add(exe)
            safe_path = exe.replace("'", "''")

            output = run_powershell(
                f"$s=Get-AuthenticodeSignature "
                f"-LiteralPath '{safe_path}'; "
                "if($s){[pscustomobject]@{"
                "Status=[string]$s.Status;"
                "Signer=$s.SignerCertificate.Subject"
                "} | ConvertTo-Json -Compress}",
                timeout=8
            )

            if not output:
                continue

            try:
                signature = json.loads(output)
            except json.JSONDecodeError:
                continue

            status = signature.get("Status", "Unknown")

            if status != "Valid":
                findings.append(add(
                    "REVIEW",
                    f"Signature: {info.get('name')}",
                    f"PID {info.get('pid')} | {status} | {exe}. "
                    "Signature tidak valid bukan bukti otomatis malware."
                ))

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError
        ):
            continue

    if not findings:
        findings.append(add(
            "INFO",
            "Executable signatures",
            f"{len(checked)} executable aktif diperiksa."
        ))

    return findings


def scan_mic_camera():
    findings = []

    if system_name() != "Windows":
        return [add(
            "INFO",
            "Microphone / Camera",
            "Riwayat privasi Windows tidak tersedia pada platform ini."
        )]

    try:
        import winreg

        roots = [
            (
                r"Software\Microsoft\Windows\CurrentVersion"
                r"\CapabilityAccessManager\ConsentStore\webcam",
                "Kamera"
            ),
            (
                r"Software\Microsoft\Windows\CurrentVersion"
                r"\CapabilityAccessManager\ConsentStore\microphone",
                "Mikrofon"
            )
        ]

        for path, label in roots:
            try:
                key = winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, path
                )
            except OSError:
                continue

            with key:
                index = 0

                while True:
                    try:
                        app, _, _ = winreg.EnumKey(key, index)
                        index += 1

                        try:
                            with winreg.OpenKey(key, app) as appkey:
                                try:
                                    value, _ = winreg.QueryValueEx(
                                        appkey, "LastUsedTimeStart"
                                    )
                                except OSError:
                                    value = None

                            if value:
                                findings.append(add(
                                    "INFO",
                                    f"Riwayat {label}: {app}",
                                    f"Windows FILETIME: {value}"
                                ))

                        except OSError:
                            pass

                    except OSError:
                        break

    except Exception as exc:
        findings.append(add(
            "INFO", "Riwayat kamera/mikrofon terbatas", str(exc)
        ))

    if not findings:
        findings.append(add(
            "INFO",
            "Microphone / Camera",
            "Tidak ada riwayat yang terbaca."
        ))

    return findings


def scan_scheduled_tasks():
    os_name = system_name()
    findings = []

    if os_name == "Windows":
        output = run_powershell(
            "Get-ScheduledTask | ForEach-Object { "
            "$a=($_.Actions | ForEach-Object { "
            "$_.Execute + ' ' + $_.Arguments }) -join '; '; "
            "[pscustomobject]@{TaskPath=$_.TaskPath;"
            "TaskName=$_.TaskName;State=[string]$_.State;Action=$a}"
            "} | ConvertTo-Json -Compress",
            timeout=25
        )

        if not output:
            return [add(
                "INFO", "Scheduled Tasks",
                "Tidak dapat membaca Scheduled Tasks."
            )]

        try:
            tasks = json.loads(output)
            if isinstance(tasks, dict):
                tasks = [tasks]

            terms = (
                "\\appdata\\", "\\temp\\",
                "powershell -enc", "wscript",
                "cscript", "mshta"
            )

            for task in tasks[:300]:
                action = str(task.get("Action") or "")
                name = (
                    str(task.get("TaskPath", ""))
                    + str(task.get("TaskName", ""))
                )

                if any(term in (name + action).lower() for term in terms):
                    findings.append(add(
                        "REVIEW",
                        f"Scheduled Task: {name}",
                        f"Action: {action[:500]}"
                    ))

            findings.append(add(
                "INFO",
                "Scheduled Tasks diperiksa",
                f"{len(tasks)} task dibaca."
            ))

        except (json.JSONDecodeError, TypeError):
            findings.append(add(
                "INFO", "Scheduled Tasks", "Output tidak dapat diproses."
            ))

    elif os_name == "Linux":
        output = run_command([
            "systemctl", "list-timers", "--all", "--no-pager"
        ])

        if output:
            findings.append(add(
                "INFO", "Systemd timers", output[:4000]
            ))

        cron_paths = [
            Path("/etc/crontab"),
            Path("/etc/cron.d")
        ]

        for path in cron_paths:
            if path.is_file():
                try:
                    findings.append(add(
                        "INFO", "Cron configuration",
                        path.read_text(errors="replace")[:2000]
                    ))
                except OSError:
                    pass

            elif path.is_dir():
                try:
                    for item in list(path.iterdir())[:50]:
                        findings.append(add(
                            "INFO", f"Cron item: {item.name}", str(item)
                        ))
                except OSError:
                    pass

    elif os_name == "Darwin":
        output = run_command([
            "launchctl", "list"
        ])

        findings.append(add(
            "INFO", "Launch Agents", output[:4000] or "Tidak tersedia."
        ))

    if not findings:
        findings.append(add(
            "INFO", "Scheduled tasks",
            "Tidak ada data yang berhasil dibaca."
        ))

    return findings


def scan_hidden_monitoring():
    findings = []

    if psutil is None:
        return findings

    suspicious_locations = (
        "\\appdata\\local\\temp\\",
        "\\users\\public\\",
        "\\programdata\\",
        "/tmp/",
        "/var/tmp/"
    )

    for proc in psutil.process_iter(
        ["pid", "name", "exe", "cmdline"]
    ):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            exe = info.get("exe") or ""
            path = exe.lower()
            cmd = " ".join(info.get("cmdline") or []).lower()

            reasons = []

            if name in KNOWN_REMOTE_TOOLS:
                reasons.append("Remote access tool")

            if any(hint in name or hint in cmd
                   for hint in SUSPICIOUS_HINTS):
                reasons.append("Nama/argumen perlu ditinjau")

            if exe and any(
                loc in path for loc in suspicious_locations
            ):
                reasons.append("Lokasi executable perlu diverifikasi")

            if reasons:
                findings.append(add(
                    "REVIEW",
                    f"Monitoring indicator: {name}",
                    f"PID {info.get('pid')} | {exe} | "
                    + "; ".join(reasons)
                ))

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    if not findings:
        findings.append(add(
            "INFO",
            "Monitoring indicators",
            "Tidak ditemukan kecocokan heuristik. "
            "Ini bukan jaminan bebas malware."
        ))

    return findings


CHECKS = [
    ("Active Processes", scan_processes),
    ("Windows Defender", scan_defender),
    ("Executable Signatures", scan_executable_signatures),
    ("Microphone & Camera", scan_mic_camera),
    ("DNS & Network", scan_dns_network),
    ("Scheduled Tasks", scan_scheduled_tasks),
    ("Hidden Monitoring", scan_hidden_monitoring),
    ("Startup & Persistence", scan_startup),
    ("Remote Services", scan_services)
]


def run_scan():
    if not SCAN_LOCK.acquire(blocking=False):
        return False

    try:
        with STATE_LOCK:
            STATE.update({
                "running": True,
                "progress": "Memulai pemindaian...",
                "results": [],
                "started": now(),
                "finished": None,
                "error": None
            })

        results = []

        for index, (label, function) in enumerate(CHECKS, 1):
            with STATE_LOCK:
                STATE["progress"] = (
                    f"Memeriksa {label} ({index}/{len(CHECKS)})"
                )

            try:
                findings = function()
                results.extend(findings)

            except Exception as exc:
                results.append(add(
                    "ERROR",
                    f"Scanner error: {label}",
                    str(exc)
                ))

            with STATE_LOCK:
                STATE["results"] = list(results)

        with STATE_LOCK:
            STATE.update({
                "running": False,
                "progress": "Pemindaian selesai",
                "finished": now(),
                "results": results
            })

        return True

    finally:
        SCAN_LOCK.release()


def report_data():
    with STATE_LOCK:
        results = list(STATE["results"])

    counts = {
        level: sum(1 for item in results if item["level"] == level)
        for level in ("INFO", "REVIEW", "ERROR")
    }

    return {
        "application": APP_NAME,
        "version": VERSION,
        "timestamp": now(),
        "platform": platform.platform(),
        "hostname": socket.gethostname(),
        "summary": counts,
        "results": results,
        "limitations": [
            "Hasil bersih bukan jaminan bebas malware atau penyadapan.",
            "Pemeriksaan kamera/mikrofon membaca riwayat privasi Windows.",
            "Koneksi eksternal tidak otomatis mencurigakan.",
            "Signature executable yang tidak valid perlu verifikasi.",
            "Modul tertentu tidak tersedia pada semua sistem operasi.",
            "Jangan menghapus proses atau service hanya berdasarkan laporan."
        ]
    }


def report_text():
    data = report_data()

    lines = [
        f"{APP_NAME} {VERSION}",
        "SECURITY TRIAGE REPORT",
        f"Date: {data['timestamp']}",
        f"System: {data['platform']}",
        f"Hostname: {data['hostname']}",
        "",
        "SUMMARY"
    ]

    for key, value in data["summary"].items():
        lines.append(f"{key}: {value}")

    lines.append("")
    lines.append("FINDINGS")

    for index, item in enumerate(data["results"], 1):
        lines.append(
            f"{index}. [{item['level']}] {item['title']}"
        )
        lines.append(f"   {item['detail']}")

    lines.extend(["", "LIMITATIONS"])

    for item in data["limitations"]:
        lines.append("- " + item)

    return "\n".join(lines)


HTML = r"""
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="theme-color" content="#0b1220">
<title>WireGuard Scanner</title>
<style>
:root {
    color-scheme: dark;
    --bg: #0b1220;
    --panel: #111c2e;
    --border: #26364f;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --cyan: #22d3ee;
    --blue: #0891b2;
    --yellow: #fbbf24;
    --red: #fb7185;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    min-height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: Inter, system-ui, sans-serif;
}
button, input { font: inherit; }
button { cursor: pointer; }
header {
    padding: 24px clamp(16px, 4vw, 42px);
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
}
.logo {
    color: var(--cyan);
    font-size: 21px;
    font-weight: 850;
    letter-spacing: 1px;
}
.subtitle {
    color: var(--muted);
    font-size: 11px;
    margin-top: 5px;
    letter-spacing: 1px;
}
.status-pill {
    padding: 8px 12px;
    background: #123047;
    border: 1px solid #155e75;
    border-radius: 30px;
    color: var(--cyan);
    font-size: 12px;
}
main {
    max-width: 1250px;
    margin: auto;
    padding: 25px clamp(14px, 3vw, 35px);
}
.hero {
    background: linear-gradient(120deg, #132b45, #111c2e);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 25px;
    margin-bottom: 20px;
}
.hero h1 { margin: 0 0 8px; font-size: clamp(23px, 4vw, 34px); }
.hero p { color: var(--muted); margin: 0; font-size: 14px; }
.system {
    color: var(--cyan);
    font-size: 12px;
    margin-top: 15px;
}
.actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin: 20px 0;
}
.btn {
    border: 1px solid var(--border);
    background: #1d2b42;
    color: var(--text);
    padding: 12px 18px;
    border-radius: 10px;
    font-weight: 700;
}
.btn.primary { background: var(--blue); border-color: var(--blue); }
.btn:disabled { opacity: .5; cursor: not-allowed; }
.stats {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 12px;
    margin: 20px 0;
}
.card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 13px;
    padding: 18px;
    min-width: 0;
}
.card small { color: var(--muted); font-weight: 700; }
.number { font-size: 30px; font-weight: 850; margin-top: 8px; }
.review { color: var(--yellow); }
.info { color: var(--cyan); }
.error { color: var(--red); }
.progress-wrap {
    height: 7px;
    background: #26364f;
    border-radius: 20px;
    overflow: hidden;
    margin-top: 14px;
}
.progress {
    height: 100%;
    width: 0%;
    background: var(--cyan);
    transition: width .3s;
}
.section-title {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin: 30px 0 13px;
}
.section-title h2 { font-size: 17px; margin: 0; }
.filters { display: flex; gap: 7px; flex-wrap: wrap; }
.filter {
    background: #1d2b42;
    border: 1px solid var(--border);
    color: var(--muted);
    padding: 7px 11px;
    border-radius: 20px;
    font-size: 11px;
}
.filter.active { color: var(--cyan); border-color: var(--cyan); }
.findings { display: grid; gap: 10px; }
.finding {
    background: var(--panel);
    border: 1px solid var(--border);
    padding: 15px;
    border-radius: 12px;
    overflow-wrap: anywhere;
}
.finding-top {
    display: flex;
    gap: 10px;
    align-items: center;
    margin-bottom: 8px;
}
.tag {
    font-size: 10px;
    font-weight: 850;
    padding: 5px 8px;
    border-radius: 5px;
}
.tag.INFO { color: var(--cyan); background: #164e63; }
.tag.REVIEW { color: var(--yellow); background: #713f12; }
.tag.ERROR { color: var(--red); background: #881337; }
.finding-title { font-size: 13px; font-weight: 750; }
.finding-detail {
    font-size: 12px;
    line-height: 1.65;
    color: var(--muted);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
}
.empty {
    padding: 35px;
    text-align: center;
    border: 1px dashed var(--border);
    border-radius: 12px;
    color: var(--muted);
}
footer {
    color: var(--muted);
    text-align: center;
    font-size: 11px;
    padding: 30px 15px;
}
.token-area {
    display: flex;
    gap: 8px;
    margin-top: 12px;
}
.token-area input {
    min-width: 0;
    flex: 1;
    padding: 10px;
    border-radius: 8px;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
}
@media(max-width:600px) {
    header { align-items: flex-start; }
    .logo { font-size: 17px; }
    .status-pill { font-size: 10px; }
    .stats { gap: 7px; }
    .card { padding: 12px 9px; }
    .card small { font-size: 9px; }
    .number { font-size: 25px; }
    .hero { padding: 20px; }
    .btn { flex: 1; font-size: 12px; padding: 12px 9px; }
    .section-title { align-items: flex-start; flex-direction: column; }
}
</style>
</head>
<body>
<header>
    <div>
        <div class="logo">◈ WIREGUARD SCANNER</div>
        <div class="subtitle">HYBRID SECURITY TRIAGE PLATFORM</div>
    </div>
    <div class="status-pill" id="connection">CONNECTING...</div>
</header>

<main>
    <section class="hero">
        <h1>Security Overview</h1>
        <p>Local device inspection and security indicator analysis.</p>
        <div class="system" id="system">Detecting system...</div>
        <div class="progress-wrap">
            <div class="progress" id="progress"></div>
        </div>
        <p id="progressText" style="margin-top:10px">Ready to scan.</p>
    </section>

    <section class="actions">
        <button class="btn primary" id="scanBtn" onclick="startScan()">
            ▶ START SCAN
        </button>
        <button class="btn" onclick="downloadReport('txt')">
            ↓ EXPORT TXT
        </button>
        <button class="btn" onclick="downloadReport('json')">
            ↓ EXPORT JSON
        </button>
    </section>

    <section class="stats">
        <div class="card">
            <small>NEEDS REVIEW</small>
            <div class="number review" id="reviewCount">0</div>
        </div>
        <div class="card">
            <small>INFORMATION</small>
            <div class="number info" id="infoCount">0</div>
        </div>
        <div class="card">
            <small>ERRORS</small>
            <div class="number error" id="errorCount">0</div>
        </div>
    </section>

    <div class="section-title">
        <h2>Scan Findings</h2>
        <div class="filters">
            <button class="filter active" onclick="setFilter('ALL',this)">ALL</button>
            <button class="filter" onclick="setFilter('REVIEW',this)">REVIEW</button>
            <button class="filter" onclick="setFilter('INFO',this)">INFO</button>
            <button class="filter" onclick="setFilter('ERROR',this)">ERROR</button>
        </div>
    </div>

    <section class="findings" id="findings">
        <div class="empty">Belum ada hasil pemindaian.</div>
    </section>

    <section class="card" style="margin-top:22px">
        <small>REMOTE DASHBOARD AUTHENTICATION</small>
        <p style="font-size:12px;color:var(--muted)">
            Isi token jika dashboard dibuka melalui jaringan lokal
            dan server menggunakan opsi --token.
        </p>
        <div class="token-area">
            <input id="token" type="password" placeholder="Scanner access token">
            <button class="btn" onclick="saveToken()">SAVE</button>
        </div>
    </section>

    <section class="card" style="margin-top:15px">
        <small>IMPORTANT SECURITY NOTICE</small>
        <p style="font-size:12px;color:var(--muted);line-height:1.7">
            Hasil scanner adalah indikator untuk ditinjau, bukan
            bukti pasti adanya atau tidak adanya penyadapan.
            Jangan menghapus proses atau service hanya berdasarkan
            hasil heuristik.
        </p>
    </section>
</main>

<footer>
    WIREGUARD SCANNER v2.0.0 · LOCAL DEFENSIVE ANALYSIS
</footer>

<script>
let results = [];
let currentFilter = "ALL";
let isRunning = false;
let token = "";

try {
    token = sessionStorage.getItem("wg_token") || "";
} catch(e) {}

document.getElementById("token").value = token;

function saveToken() {
    token = document.getElementById("token").value.trim();
    try {
        sessionStorage.setItem("wg_token", token);
    } catch(e) {}
    refresh();
}

async function api(path, options = {}) {
    const response = await fetch(path, {
        ...options,
        headers: {
            "Content-Type": "application/json",
            "X-Scanner-Token": token,
            ...(options.headers || {})
        }
    });

    if (!response.ok) {
        throw new Error(
            response.status === 401
                ? "Token tidak valid."
                : "HTTP " + response.status
        );
    }

    return response.json();
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[c]);
}

async function refresh() {
    try {
        const data = await api("/api/status");

        document.getElementById("connection").textContent = "CONNECTED";
        document.getElementById("system").textContent =
            data.platform + " · " + data.hostname;

        isRunning = data.running;

        document.getElementById("scanBtn").disabled = isRunning;
        document.getElementById("progressText").textContent =
            data.progress;

        document.getElementById("progress").style.width =
            data.running ? "65%" : data.finished ? "100%" : "0%";

        results = data.results || [];

        const counts = data.summary || {};
        document.getElementById("reviewCount").textContent =
            counts.REVIEW || 0;
        document.getElementById("infoCount").textContent =
            counts.INFO || 0;
        document.getElementById("errorCount").textContent =
            counts.ERROR || 0;

        renderFindings();

    } catch(error) {
        document.getElementById("connection").textContent = "OFFLINE";
        document.getElementById("progressText").textContent = error.message;
    }
}

function renderFindings() {
    const container = document.getElementById("findings");

    const filtered = results.filter(item =>
        currentFilter === "ALL" || item.level === currentFilter
    );

    if (!filtered.length) {
        container.innerHTML =
            '<div class="empty">Tidak ada temuan untuk filter ini.</div>';
        return;
    }

    container.innerHTML = filtered.map(item => `
        <article class="finding">
            <div class="finding-top">
                <span class="tag ${escapeHTML(item.level)}">
                    ${escapeHTML(item.level)}
                </span>
                <span class="finding-title">
                    ${escapeHTML(item.title)}
                </span>
            </div>
            <div class="finding-detail">
                ${escapeHTML(item.detail)}
            </div>
        </article>
    `).join("");
}

function setFilter(filter, button) {
    currentFilter = filter;
    document.querySelectorAll(".filter").forEach(el =>
        el.classList.remove("active")
    );
    button.classList.add("active");
    renderFindings();
}

async function startScan() {
    if (isRunning) return;

    try {
        await api("/api/scan", {method:"POST"});
        isRunning = true;
        refresh();
    } catch(error) {
        alert(error.message);
    }
}

async function downloadReport(format) {
    try {
        const response = await fetch(
            "/api/report?format=" + format,
            {headers: {"X-Scanner-Token":token}}
        );

        if (!response.ok) throw new Error("Gagal mengambil laporan.");

        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");

        a.href = url;
        a.download = "wireguard_report." + format;
        a.click();

        URL.revokeObjectURL(url);
    } catch(error) {
        alert(error.message);
    }
}

refresh();
setInterval(refresh, 1200);
</script>
</body>
</html>
"""


class ScannerHandler(BaseHTTPRequestHandler):

    server_version = "WireGuardScanner/2.0"

    def log_message(self, format, *args):
        print("[HTTP]", format % args)

    def authorized(self):
        expected = self.server.access_token

        if not expected:
            return True

        supplied = self.headers.get("X-Scanner-Token", "")
        return (
            len(supplied) == len(expected)
            and __import__("hmac").compare_digest(
                supplied.encode(), expected.encode()
            )
        )

    def send_json(self, data, status=200):
        body = json.dumps(
            data, ensure_ascii=False
        ).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header(
                "Content-Type", "text/html; charset=utf-8"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if not self.authorized():
            self.send_json({"error": "Unauthorized"}, 401)
            return

        if path == "/api/status":
            with STATE_LOCK:
                snapshot = dict(STATE)

            data = report_data()

            snapshot.update({
                "platform": platform.platform(),
                "hostname": socket.gethostname(),
                "summary": data["summary"]
            })

            self.send_json(snapshot)
            return

        if path == "/api/report":
            fmt = urlparse(self.path).query

            if "format=json" in fmt:
                body = json.dumps(
                    report_data(), ensure_ascii=False, indent=2
                ).encode("utf-8")

                content_type = "application/json"

                filename = "wireguard_report.json"

            else:
                body = report_text().encode("utf-8")
                content_type = "text/plain; charset=utf-8"
                filename = "wireguard_report.txt"

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{filename}"'
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path

        if not self.authorized():
            self.send_json({"error": "Unauthorized"}, 401)
            return

        if path == "/api/scan":
            with STATE_LOCK:
                if STATE["running"]:
                    self.send_json({
                        "message": "Scan already running"
                    }, 409)
                    return

            thread = threading.Thread(
                target=run_scan,
                daemon=True
            )
            thread.start()

            self.send_json({
                "message": "Scan started"
            }, 202)
            return

        self.send_json({"error": "Not found"}, 404)


def start_server(args):
    if args.host != "127.0.0.1" and not args.token:
        print("[!] Remote binding requires --token.")
        return 1

    try:
        server = ThreadingHTTPServer(
            (args.host, args.port),
            ScannerHandler
        )
    except OSError as exc:
        print("[!] Server failed:", exc)
        return 1

    server.access_token = args.token or ""

    print()
    print("=" * 55)
    print(f"  {APP_NAME} v{VERSION}")
    print("  HYBRID WEB SCANNER")
    print("=" * 55)
    print(f"  Dashboard: http://127.0.0.1:{args.port}")
    print(f"  Bind: {args.host}:{args.port}")
    print(f"  Platform: {platform.platform()}")
    print("  Stop: CTRL+C")
    print("=" * 55)

    if args.host != "127.0.0.1":
        print("[!] Network access enabled.")
        print("[!] Use only on a trusted network.")
        print("[!] HTTP does not encrypt traffic.")
        print("[!] Do not expose this server to the public internet.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Shutting down...")
    finally:
        server.server_close()

    return 0


def cli_mode(args):
    print(f"\n{APP_NAME} v{VERSION}")
    print("Cross-platform defensive security triage\n")

    if psutil is None:
        print("[!] Install psutil first.")
        return 1

    def progress(label):
        print("[*]", label)

    results = []

    for index, (label, function) in enumerate(CHECKS, 1):
        progress(f"{label} ({index}/{len(CHECKS)})")

        try:
            results.extend(function())
        except Exception as exc:
            results.append(add("ERROR", label, str(exc)))

    with STATE_LOCK:
        STATE["results"] = results

    print("\n" + report_text())

    if args.output:
        Path(args.output).write_text(
            report_text(), encoding="utf-8"
        )
        print("\n[+] Saved:", args.output)

    return 0


def main():
    parser = argparse.ArgumentParser(
        description=APP_NAME
    )

    parser.add_argument(
        "--cli",
        action="store_true",
        help="Run terminal scanner"
    )

    parser.add_argument(
        "--output", "-o",
        help="Save CLI report"
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Server bind address"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Web server port"
    )

    parser.add_argument(
        "--token",
        default="",
        help="Required when binding to non-localhost"
    )

    args = parser.parse_args()

    if args.cli:
        return cli_mode(args)

    if not 1 <= args.port <= 65535:
        print("[!] Invalid port.")
        return 1

    if psutil is None:
        print("[!] Missing dependency: pip install psutil")
        return 1

    return start_server(args)


if __name__ == "__main__":
    raise SystemExit(main())
