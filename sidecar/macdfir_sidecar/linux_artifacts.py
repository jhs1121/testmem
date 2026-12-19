from __future__ import annotations

import base64
import gzip
import os
import json
import hashlib
import re
import shlex
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .disk import evidence_container_path, scan_disk_image, sleuthkit_image
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import venv_python
from .linux_desktop import is_desktop_linux_candidate, parse_desktop_file
try:
    from .browser_cache import scan_browser_caches
    from .browser_extensions import scan_browser_extensions
    from .browser_bookmarks import scan_chromium_bookmarks
    from .mobile_apps import parse_mobile_browser_database
    from .browser_behavior import analyze_browser_behavior
except ImportError:
    scan_browser_caches = scan_browser_extensions = scan_chromium_bookmarks = parse_mobile_browser_database = None
    analyze_browser_behavior = None

SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")
AUTH_EVENT = re.compile(r"(Accepted|Failed)\s+(password|publickey|keyboard-interactive/pam)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([0-9a-fA-F:.]+)")
SYSTEMD_EXEC = re.compile(r"^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecReload)\s*=\s*(.*)$")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\b")

LINUX_TABLES = {
    "linux_systemd_units.jsonl": ("linux_systemd", "Linux systemd Units"),
    "linux_auth_events.jsonl": ("linux_auth", "Linux Authentication Events"),
    "linux_config_rows.jsonl": ("linux_config", "Linux Configuration Rows"),
    "linux_accounts.jsonl": ("linux_accounts", "Linux Accounts"),
    "linux_persistence.jsonl": ("linux_persistence", "Linux Persistence Entries"),
    "linux_server_indicators.jsonl": ("linux_server", "Linux Server Indicators"),
    "linux_containers.jsonl": ("linux_containers", "Linux Containers"),
    "linux_virtualization.jsonl": ("linux_virtualization", "Linux Virtualization and LXC/PVE"),
    "linux_openwrt.jsonl": ("linux_openwrt", "OpenWrt Router Configuration"),
    "linux_kubernetes.jsonl": ("linux_kubernetes", "Kubernetes Manifests"),
    "linux_blind_sql_injection.jsonl": ("linux_blind_sql_injection", "Blind SQL Injection Reconstruction"),
    "linux_cups_printing.jsonl": ("linux_cups_printing", "Linux CUPS Printer Activity"),
    "linux_remote_access.jsonl": ("linux_remote_access", "Linux Remote Access Software Logs"),
    "linux_gitlab.jsonl": ("linux_gitlab", "GitLab Server Artifacts"),
    "linux_nas.jsonl": ("linux_nas", "NAS/Synology/QNAP Artifacts"),
    "linux_elasticsearch.jsonl": ("linux_elasticsearch", "Elasticsearch Artifacts"),
    "linux_desktop_apps.jsonl": ("linux_desktop_apps", "Linux Desktop Application Artifacts"),
    "linux_browser_cache.jsonl": ("linux_browser_cache", "Linux Browser Cache Entries"),
    "linux_browser_extensions.jsonl": ("linux_browser_extensions", "Linux Browser Extensions"),
    "linux_browser_bookmarks.jsonl": ("linux_browser_bookmarks", "Linux Browser Bookmarks"),
    "linux_browser_sqlite.jsonl": ("linux_browser_sqlite", "Linux Browser SQLite Records"),
    "linux_browser_behavior.jsonl": ("linux_browser_behavior", "Linux Browser Behavior Analysis"),
    "linux_journal.jsonl": ("linux_journal", "Linux systemd Journal Entries"),
    "linux_audit.jsonl": ("linux_audit", "Linux auditd Events"),
    "linux_ssh.jsonl": ("linux_ssh", "Linux SSH Keys and Configuration"),
    "linux_packages.jsonl": ("linux_packages", "Linux Package Inventory and History"),
    "linux_logins.jsonl": ("linux_logins", "Linux wtmp/btmp Login Records"),
    "linux_usb_devices.jsonl": ("linux_usb_devices", "Linux USB Device History"),
    "linux_leveldb_inventory.jsonl": ("linux_leveldb_inventory", "Linux LevelDB Storage Inventory"),
    "linux_leveldb_records.jsonl": ("linux_leveldb_records", "Linux LevelDB Records"),
    "linux_hidden_files.jsonl": ("linux_hidden_files", "Linux Hidden Files"),
    "linux_tokens.jsonl": ("linux_tokens", "Linux Tokens and JWTs"),
    "linux_security_assessment.jsonl": ("linux_security_assessment", "Linux Security Assessment"),
    "linux_artifact_sources.jsonl": ("linux_artifact_sources", "Linux Artifact Sources"),
}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def rotated_log_base(name: str) -> str:
    lowered = name.lower()
    if lowered.endswith(".gz"):
        lowered = lowered[:-3]
    while lowered.rsplit(".", 1)[-1].isdigit() and "." in lowered:
        lowered = lowered.rsplit(".", 1)[0]
    return lowered


def safe_rel_path(path: str) -> str:
    parts = [part for part in path.replace("\\", "/").split("/") if part not in {"", ".", ".."}]
    return "/".join(parts)


def is_linux_candidate(relative: str) -> bool:
    path = "/" + relative.strip("/")
    lowered = path.lower()
    name = lowered.rsplit("/", 1)[-1]
    if lowered.startswith(("/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/")) and lowered.endswith((".service", ".timer", ".target", ".path", ".socket")):
        return True
    if lowered in {"/etc/fstab", "/etc/os-release", "/usr/lib/os-release", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "/etc/crontab", "/etc/ssh/sshd_config", "/etc/hostname", "/proc/mounts", "/proc/version", "/proc/sys/kernel/osrelease", "/etc/issue", "/etc/banner"}:
        return True
    if lowered.startswith(("/etc/cups/", "/var/log/cups/", "/var/log/sunlogin", "/var/log/todesk")):
        return True
    if lowered.startswith(("/etc/gitlab/", "/var/log/gitlab/")) and lowered.endswith((".rb", ".log", ".json", ".yml", ".yaml")):
        return True
    if lowered in {"/etc/synoinfo.conf", "/etc.defaults/synoinfo.conf", "/etc/smb.conf", "/etc/config/smb.conf", "/etc/config/user.conf"}:
        return True
    if lowered.startswith(("/var/log/synolog/", "/volume1/@appstore/")) and lowered.endswith((".log", ".conf", ".json")):
        return True
    if lowered.startswith(("/etc/elasticsearch/", "/var/log/elasticsearch/", "/var/lib/elasticsearch/")) and lowered.endswith((".yml", ".yaml", ".json", ".log", ".si", ".cfe", ".cfs", ".fdt", ".fdx", ".tim", ".tip", ".doc", ".pos", ".pay", ".nvd", ".nvm")):
        return True
    if name.startswith(("sunlogin", "todesk")) and (".log" in name or name.endswith((".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8", ".9"))):
        return True
    if lowered.startswith("/etc/cron") or lowered.startswith("/var/spool/cron"):
        return True
    if lowered.startswith("/etc/sudoers.d/"):
        return True
    if lowered.startswith("/etc/nginx/") and (lowered.endswith(".conf") or "/sites-enabled/" in lowered or "/sites-available/" in lowered or name in {"nginx.conf", "default"}):
        return True
    if lowered.startswith(("/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages")):
        return True
    if rotated_log_base(name) in {"access.log", "error.log", "modsec_audit.log", "other_vhosts_access.log", "audit.log"}:
        return True
    if lowered in {"/var/log/apt/history.log", "/var/lib/dpkg/status"}:
        return True
    if name in {"wtmp", "btmp", "utmp"} or name.startswith(("wtmp.", "btmp.")):
        return True
    if name in {".bash_history", ".zsh_history", ".mysql_history", ".python_history", "fish_history", ".ssh_config"}:
        return True
    if lowered.endswith(("/.bashrc", "/.profile", "/.zshrc")):
        return True
    if "/.ssh/" in lowered and name in {"authorized_keys", "known_hosts", "config", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_rsa.pub", "id_ed25519.pub", "id_ecdsa.pub"}:
        return True
    if "/docker/" in lowered or "/containerd/" in lowered or lowered.startswith(("/etc/kubernetes/", "/var/lib/kubelet/")):
        return lowered.endswith((".json", ".yaml", ".yml", ".conf", ".config", "-json.log"))
    if lowered.startswith("/etc/config/"):
        return True
    if re.fullmatch(r"/var/lib/lxc/[^/]+/config", lowered):
        return True
    if lowered.startswith(("/etc/pve/", "/var/lib/pve/")) and lowered.endswith((".conf", ".cfg", ".dat")):
        return True
    if lowered.endswith((".yaml", ".yml")):
        return True
    if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", ".env", "config.php", "database.php", "wp-config.php"}:
        return True
    if lowered.startswith("/var/www/") and lowered.endswith((".php", ".phtml")):
        return True
    if lowered.startswith(("/etc/mysql/", "/var/lib/mysql/")) and name in {"my.cnf", "binlog.index", "mysql-bin.index"}:
        return True
    if lowered.startswith("/var/lib/dpkg/info/") and lowered.endswith((".preinst", ".postinst", ".prerm", ".postrm")):
        return True
    if lowered in {"/etc/bash.bashrc", "/etc/profile"} or lowered.startswith("/etc/profile.d/") and lowered.endswith(".sh"):
        return True
    if lowered in {"/etc/sysctl.conf", "/etc/vsftpd.conf"} or lowered.startswith(("/etc/sysctl.d/", "/etc/ufw/", "/etc/xinetd.d/")):
        return lowered.endswith((".conf", ".rules", ".rules6")) or lowered in {"/etc/sysctl.conf", "/etc/vsftpd.conf"} or lowered.startswith("/etc/xinetd.d/")
    if "psreadline" in lowered and name == "consolehost_history.txt":
        return True
    if lowered.startswith("/etc/pam.d/"):
        return True
    if is_desktop_linux_candidate(path):
        return True
    return False


def parse_key_value(text: str, separator: str = "=") -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or separator not in stripped:
            continue
        key, value = stripped.split(separator, 1)
        values[key.strip()] = value.strip().strip('"')
    return values


def b64url_json(segment: str) -> dict[str, Any]:
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        value = json.loads(decoded.decode("utf-8"))
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def jwt_rows(full_path: str, text: str, output_dir: Path, max_matches: int = 20) -> list[dict[str, Any]]:
    rows = []
    export_dir = output_dir / "linux_token_exports"
    for match_index, match in enumerate(JWT_RE.finditer(text), 1):
        if match_index > max_matches:
            break
        token = match.group(0)
        parts = token.split(".")
        header = b64url_json(parts[0]) if len(parts) > 0 else {}
        payload = b64url_json(parts[1]) if len(parts) > 1 else {}
        def epoch_iso(value: Any) -> str:
            try:
                return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
            except Exception:
                return ""
        digest = hashlib.sha256(token.encode()).hexdigest()
        export_dir.mkdir(parents=True, exist_ok=True)
        export_path = export_dir / f"jwt-{digest[:16]}.txt"
        if not export_path.exists():
            export_path.write_text(token + "\n", encoding="utf-8")
            os.chmod(export_path, 0o600)
        rows.append({
            "record_type": "jwt",
            "path": full_path,
            "offset": match.start(),
            "token_sha256": digest,
            "token_preview": token[:28] + "…",
            "algorithm": header.get("alg", ""),
            "header": header,
            "payload": payload,
            "subject": payload.get("sub", ""),
            "issuer": payload.get("iss", ""),
            "username": payload.get("username", payload.get("user", "")),
            "role": payload.get("role", ""),
            "issued_at_epoch": payload.get("iat", ""),
            "issued_at_utc": epoch_iso(payload.get("iat")),
            "expires_epoch": payload.get("exp", ""),
            "expires_utc": epoch_iso(payload.get("exp")),
            "not_before_utc": epoch_iso(payload.get("nbf")),
            "controlled_token_export": str(export_path),
            "manual_next_step": "JWT signature is not validated offline; claims are decoded unverified. Expiration/identity fields are forensic leads. The complete token is preserved only in a chmod-600 controlled export because bearer tokens can remain live credentials.",
        })
    return rows


def decode_piped_base64(command: str) -> str:
    match = re.search(r"([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*base64\s+-d", command)
    if not match:
        return ""
    token = match.group(1)
    try:
        return base64.b64decode(token + "=" * (-len(token) % 4), validate=False).decode("utf-8", "replace")[:2000]
    except Exception:
        return ""


def cron_row(full_path: str, line_number: int, stripped: str) -> dict[str, Any]:
    decoded = decode_piped_base64(stripped)
    return {
        "type": "cron",
        "path": full_path,
        "line_number": line_number,
        "command": stripped,
        "decoded_base64_command": decoded,
        "decoded_ips": re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", decoded),
        "reverse_shell": "/dev/tcp/" in decoded,
        "suspicious": any(token in stripped.lower() for token in ["curl ", "wget ", "bash -c", "base64", "/tmp/"]) or "/dev/tcp/" in decoded,
        "shutdown_related": any(token in stripped.lower() for token in ["poweroff", "shutdown", "reboot"]),
        "manual_next_step": "Cron active-line inventory. Base64 payloads piped to base64 -d are decoded as forensic hypotheses; validate quoting/multiple commands in the original crontab before executing anything.",
    }


def parse_systemd(path: str, text: str) -> dict[str, Any]:
    section = ""
    values: dict[str, str] = {}
    directive_values: dict[str, list[str]] = {}
    exec_rows = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        qualified_key = f"{section}.{key}" if section else key
        values[qualified_key] = value
        directive_values.setdefault(qualified_key, []).append(value)
        match = SYSTEMD_EXEC.match(f"{key}={value}")
        if match:
            exec_rows.append({"directive": match.group(1), "command": match.group(2)})
    commands = " ; ".join(row["command"] for row in exec_rows)
    lowered = commands.lower()
    shutdown_related = any(token in lowered for token in ["poweroff", "shutdown", "halt", "reboot", "systemctl poweroff"])
    suspicious = any(token in lowered for token in ["curl ", "wget ", "bash -c", "sh -c", "python -c", "base64", "/tmp/", "chmod +x"])
    return {
        "path": path,
        "unit_name": path.rsplit("/", 1)[-1],
        "description": values.get("Unit.Description", ""),
        "after": values.get("Unit.After", ""),
        "wants": values.get("Unit.Wants", ""),
        "required_by": values.get("Install.RequiredBy", ""),
        "wanted_by": values.get("Install.WantedBy", ""),
        "listen_stream": values.get("Socket.ListenStream", ""),
        "listen_datagram": values.get("Socket.ListenDatagram", ""),
        "listen_fifo": values.get("Socket.ListenFIFO", ""),
        "socket_service": values.get("Socket.Service", values.get("Service", "")),
        "default_activation_service": path.rsplit("/", 1)[-1].removesuffix(".socket") + ".service" if path.endswith(".socket") else "",
        "user": values.get("Service.User", ""),
        "working_directory": values.get("Service.WorkingDirectory", ""),
        "environment_file": values.get("Service.EnvironmentFile", ""),
        "environment_files": directive_values.get("Service.EnvironmentFile", []),
        "exec_start": values.get("Service.ExecStart", ""),
        "exec_rows": exec_rows,
        "shutdown_related": shutdown_related,
        "suspicious": suspicious,
    }


USB_PORT_RE = re.compile(r"\busb(?:-storage)?\s+([0-9]+-[0-9]+(?:\.[0-9]+)?)")


def parse_usb_log(path: str, text: str, year: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    devices: dict[str, dict[str, Any]] = {}

    def syslog_parts(line: str) -> tuple[str, str, str]:
        match = SYSLOG_TS.match(line)
        if not match:
            return "", "", line.strip()
        timestamp_text, host, message = match.groups()
        try:
            timestamp = datetime.strptime(f"{year} {timestamp_text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            timestamp = ""
        return timestamp, host, message

    def device_row(port: str, state: dict[str, Any], event_type: str, timestamp: str, host: str, line_number: int, message: str) -> dict[str, Any]:
        return {
            "record_type": "linux_usb_device",
            "path": path,
            "line_number": line_number,
            "timestamp": timestamp,
            "host": host,
            "usb_port": port,
            "event_type": event_type,
            "device_number": state.get("device_number", ""),
            "speed": state.get("speed", ""),
            "id_vendor": state.get("id_vendor", ""),
            "id_product": state.get("id_product", ""),
            "manufacturer": state.get("manufacturer", ""),
            "product": state.get("product", ""),
            "serial_number": state.get("serial_number", ""),
            "mass_storage": state.get("mass_storage", False),
            "block_device": state.get("block_device", ""),
            "first_seen": state.get("first_seen", ""),
            "message": message[:500],
            "manual_next_step": "Linux kernel USB history reconstructed from syslog/messages. Correlate usb port, device number, serial, block device and disconnect events before attribution; kernel logs can rotate away and a serial number can be absent or spoofed.",
        }

    def flush(port: str, state: dict[str, Any], timestamp: str = "", host: str = "", line_number: int = 0) -> None:
        if state.get("emitted"):
            return
        if any(state.get(key) for key in ("id_vendor", "product", "serial_number", "device_number", "mass_storage")):
            rows.append(device_row(port, state, "usb-device-summary", timestamp or state.get("last_seen", ""), host or state.get("host", ""), line_number or state.get("last_line", 0), state.get("last_message", "")))
            state["emitted"] = True

    for line_number, line in enumerate(text.splitlines(), 1):
        timestamp, host, message = syslog_parts(line)
        match = USB_PORT_RE.search(message)
        if match:
            port = match.group(1)
            state = devices.setdefault(port, {})
            state.setdefault("first_seen", timestamp)
            state["last_seen"] = timestamp
            state["host"] = host
            state["last_line"] = line_number
            state["last_message"] = message[:500]
            if "new " in message and "USB device number" in message:
                number = re.search(r"device number\s+(\d+)", message, re.I)
                speed = re.search(r"new\s+([^ ]+)\s+USB device", message, re.I)
                state.update({"device_number": number.group(1) if number else state.get("device_number", ""), "speed": speed.group(1) if speed else state.get("speed", "")})
                rows.append(device_row(port, state, "usb-connect", timestamp, host, line_number, message))
                state["emitted"] = False
            ids = re.search(r"idVendor=([0-9a-fA-F]{4}),\s*idProduct=([0-9a-fA-F]{4})", message)
            if ids:
                state["id_vendor"], state["id_product"] = ids.groups()
            if message.startswith(f"usb {port}: Product:") or " Product:" in message:
                state["product"] = message.split("Product:", 1)[1].strip()
            if " Manufacturer:" in message:
                state["manufacturer"] = message.split("Manufacturer:", 1)[1].strip()
            if " SerialNumber:" in message:
                state["serial_number"] = message.split("SerialNumber:", 1)[1].strip()
            if "USB Mass Storage device detected" in message:
                state["mass_storage"] = True
            if "USB disconnect" in message:
                rows.append(device_row(port, state, "usb-disconnect", timestamp, host, line_number, message))
                flush(port, state, timestamp, host, line_number)
        else:
            for port, state in devices.items():
                if state.get("mass_storage") and not state.get("block_device"):
                    block = re.search(r"\[(sd[a-z0-9]+)\]", message)
                    if block and (state.get("device_number") or state.get("id_vendor")):
                        # Kernel logs do not always carry the USB port on scsi/sd lines; preserve this as a correlation hint, not proof.
                        state["block_device"] = block.group(1)
                        rows.append(device_row(port, state, "usb-block-device-correlation-hint", timestamp, host, line_number, message))
    for port, state in devices.items():
        flush(port, state)
    return rows


def parse_auth_log(path: str, text: str, year: int) -> list[dict[str, Any]]:
    rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        match = SYSLOG_TS.match(line)
        if not match:
            continue
        timestamp_text, host, message = match.groups()
        try:
            parsed = datetime.strptime(f"{year} {timestamp_text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            timestamp = parsed.isoformat()
        except ValueError:
            timestamp = ""
        event = AUTH_EVENT.search(message)
        if event:
            outcome, method, user, source_ip = event.groups()
            rows.append({
                "timestamp": timestamp,
                "host": host,
                "event_type": "login_success" if outcome == "Accepted" else "login_failed",
                "auth_method": method,
                "user": user,
                "source_ip": source_ip,
                "message": message[:500],
                "path": path,
                "line_number": line_number,
            })
        elif "USER_CMD" in message:
            pid_match = re.search(r"audit\[(\d+)\]", message)
            cmd_match = re.search(r'cmd="((?:[^"\\]|\\.)*)"', message)
            uid_match = re.search(r"uid=(\d+)", message)
            encoded_command = cmd_match.group(1).replace('\\"', '"') if cmd_match else ""
            decoded_text = ""
            decode_error = ""
            b64_match = re.search(r"echo\s+([A-Za-z0-9+/=]{8,})\s*\|\s*base64\s+-d", encoded_command)
            if b64_match:
                token = b64_match.group(1)
                try:
                    decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
                    decoded_text = decoded.decode("utf-8", "replace")[:4000]
                except Exception as exc:
                    decode_error = str(exc)[:200]
            redirect_match = re.search(r">\s*([^\s;|&]+)", encoded_command)
            rows.append({
                "timestamp": timestamp,
                "host": host,
                "event_type": "audit_user_cmd",
                "auth_method": "",
                "user": "",
                "audit_pid": int(pid_match.group(1)) if pid_match else 0,
                "uid": int(uid_match.group(1)) if uid_match else 0,
                "sudo_target_user": "",
                "sudo_command": "",
                "audit_command": encoded_command[:4000],
                "base64_decoded_text": decoded_text,
                "base64_decode_error": decode_error,
                "redirect_target": redirect_match.group(1) if redirect_match else "",
                "source_ip": "",
                "message": message[:500],
                "path": path,
                "line_number": line_number,
                "manual_next_step": "Linux audit USER_CMD row correlated by audit PID. Decode embedded base64 as a hypothesis and preserve original cmd text; validate surrounding session/authentication rows before attributing execution.",
            })
        elif "sudo:" in message or "session opened" in message or "session closed" in message:
            sudo_user = ""
            sudo_target = ""
            sudo_command = ""
            session_user = ""
            if "sudo:" in message:
                user_match = re.search(r"sudo:\s*([A-Za-z0-9_.-]+)\s*:", message)
                if user_match:
                    sudo_user = user_match.group(1)
                target_match = re.search(r"USER=([^ ;]+)", message)
                if target_match:
                    sudo_target = target_match.group(1)
                command_match = re.search(r"COMMAND=(.*)$", message)
                if command_match:
                    sudo_command = command_match.group(1)[:1000]
            else:
                session_match = re.search(r"session (?:opened|closed) for user ([A-Za-z0-9_.-]+)", message)
                if session_match:
                    session_user = session_match.group(1)
            rows.append({
                "timestamp": timestamp,
                "host": host,
                "event_type": "sudo" if "sudo:" in message else "session",
                "auth_method": "",
                "user": sudo_user or session_user,
                "sudo_target_user": sudo_target,
                "sudo_command": sudo_command,
                "source_ip": "",
                "message": message[:500],
                "path": path,
                "line_number": line_number,
                "manual_next_step": "Linux auth sudo/session row. Sudo command strings are truncated for pivoting and do not prove successful completion without surrounding audit/journal evidence; session rows require matching open/close events.",
            })
    failures: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if row.get("event_type") == "login_failed" and row.get("source_ip"):
            failures.setdefault((str(row.get("source_ip")), str(row.get("user") or "")), []).append(row)
    for row in rows:
        if row.get("event_type") == "login_success":
            pid_match = re.search(r"sshd\[(\d+)\]", str(row.get("message") or ""))
            row["sshd_pid"] = int(pid_match.group(1)) if pid_match else 0
    audit_rows = [row for row in rows if row.get("event_type") == "audit_user_cmd" and row.get("audit_pid")]
    for success in [row for row in rows if row.get("event_type") == "login_success"]:
        source_ip = str(success.get("source_ip") or "")
        user = str(success.get("user") or "")
        same_user_failures = failures.get((source_ip, user), [])
        related_failures = [item for items in [value for (ip, _user), value in failures.items() if ip == source_ip] for item in items]
        pid = int(success.get("sshd_pid") or 0)
        commands = [row for row in audit_rows if int(row.get("audit_pid") or 0) == pid]
        if str(success.get("auth_method")) == "password" and len(related_failures) >= 5:
            decoded_payloads = [row.get("base64_decoded_text") or "" for row in commands if row.get("base64_decoded_text")]
            answer_candidate = ""
            for payload in decoded_payloads:
                flag_match = re.search(r"[A-Za-z0-9_]+\{[^}\r\n]{4,200}\}", payload)
                if flag_match:
                    answer_candidate = flag_match.group(0)
                    break
            rows.append({
                "timestamp": success.get("timestamp"),
                "host": success.get("host"),
                "event_type": "suspected_ssh_bruteforce_compromise",
                "severity": "critical" if commands else "high",
                "auth_method": success.get("auth_method"),
                "user": user,
                "source_ip": source_ip,
                "sshd_pid": pid,
                "failed_attempts_same_source": len(related_failures),
                "failed_attempts_same_user": len(same_user_failures),
                "failed_attempt_lines": [row.get("line_number") for row in related_failures[:80]],
                "accepted_line": success.get("line_number"),
                "audit_command_lines": [row.get("line_number") for row in commands],
                "audit_commands": [row.get("audit_command") for row in commands[:10]],
                "base64_decoded_text": "\n".join(decoded_payloads[:10]),
                "redirect_targets": [row.get("redirect_target") for row in commands if row.get("redirect_target")],
                "answer_candidate": answer_candidate,
                "path": success.get("path"),
                "line_number": success.get("line_number"),
                "manual_next_step": "High-confidence correlation lead: repeated password failures from the same source, followed by accepted password login. Validate ordering in raw syslog (some challenge logs are intentionally shuffled), then inspect same-PID USER_CMD rows and decoded payloads manually before treating them as attacker-executed commands.",
            })
    return rows


def load_yaml_documents(text: str) -> list[dict[str, Any]]:
    try:
        import yaml  # type: ignore
    except Exception:
        yaml = None
    documents: list[dict[str, Any]] = []
    if yaml is not None:
        try:
            for document in yaml.safe_load_all(text):
                if isinstance(document, dict):
                    documents.append(document)
            if documents:
                return documents
        except Exception:
            pass
    for chunk in re.split(r"^---\s*$", text, flags=re.MULTILINE):
        if "apiVersion" not in chunk and "kind" not in chunk:
            continue
        document: dict[str, Any] = {"metadata": {}, "spec": {}}
        section = ""
        for line in chunk.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            stripped = line.strip()
            if indent == 0 and stripped.endswith(":"):
                section = stripped[:-1]
                continue
            match = re.match(r"([A-Za-z0-9_.-]+):\s*(.*)$", stripped)
            if not match:
                continue
            key, value = match.groups()
            value = value.strip().strip('"').strip("'")
            if indent == 0:
                document[key] = value
            elif section in {"metadata", "spec"} and key not in {"containers", "volumes", "ports", "env"}:
                document.setdefault(section, {})[key] = value
        if document.get("kind") or document.get("apiVersion"):
            documents.append(document)
    return documents


def find_yaml_values(value: Any, key: str) -> list[Any]:
    found = []
    if isinstance(value, dict):
        for current_key, current_value in value.items():
            if current_key == key:
                found.append(current_value)
            found.extend(find_yaml_values(current_value, key))
    elif isinstance(value, list):
        for item in value:
            found.extend(find_yaml_values(item, key))
    return found


def parse_kubernetes_document(path: str, document: dict[str, Any], document_index: int) -> dict[str, Any] | None:
    kind = str(document.get("kind") or "")
    api_version = str(document.get("apiVersion") or "")
    if not kind or not api_version:
        return None
    metadata = document.get("metadata") if isinstance(document.get("metadata"), dict) else {}
    spec = document.get("spec") if isinstance(document.get("spec"), dict) else {}
    data = document.get("data") if isinstance(document.get("data"), dict) else {}
    string_data = document.get("stringData") if isinstance(document.get("stringData"), dict) else {}
    containers = []
    for item in find_yaml_values(spec, "containers"):
        if isinstance(item, list):
            containers.extend(container for container in item if isinstance(container, dict))
    images = sorted({str(container.get("image")) for container in containers if container.get("image")})
    container_names = sorted({str(container.get("name")) for container in containers if container.get("name")})
    env_values = []
    for container in containers:
        env = container.get("env")
        if isinstance(env, list):
            for item in env:
                if isinstance(item, dict) and item.get("name"):
                    env_values.append({"container": container.get("name", ""), "name": item.get("name"), "value": item.get("value", ""), "value_from": item.get("valueFrom", "")})
    ports = []
    for container in containers:
        value = container.get("ports")
        if isinstance(value, list):
            ports.extend(item for item in value if isinstance(item, dict))
    service_ports = spec.get("ports") if isinstance(spec.get("ports"), list) else []
    volumes = []
    for item in find_yaml_values(spec, "volumes"):
        if isinstance(item, list):
            volumes.extend(volume for volume in item if isinstance(volume, dict))
    volume_summaries = []
    nfs_sources = []
    host_paths = []
    for volume in volumes:
        if not isinstance(volume, dict):
            continue
        summary = {"name": volume.get("name", "")}
        nfs = volume.get("nfs") if isinstance(volume.get("nfs"), dict) else None
        host_path = volume.get("hostPath") if isinstance(volume.get("hostPath"), dict) else None
        if nfs:
            summary["nfs"] = nfs
            nfs_sources.append({"server": nfs.get("server", ""), "path": nfs.get("path", "")})
        if host_path:
            summary["hostPath"] = host_path
            host_paths.append(host_path.get("path", ""))
        volume_summaries.append(summary)
    secret_values = []
    if kind.lower() == "secret":
        for source, encoded in ((data, True), (string_data, False)):
            for key, value in source.items():
                text_value = str(value)
                decoded = ""
                if encoded:
                    try:
                        decoded = base64.b64decode(text_value, validate=True).decode("utf-8", "replace")
                    except Exception:
                        decoded = ""
                secret_value = decoded or text_value
                secret_values.append({"key": key, "value": "", "secret_present": bool(secret_value), "secret_length": len(secret_value), "secret_sha256": hashlib.sha256(secret_value.encode(errors="ignore")).hexdigest() if secret_value else "", "base64_encoded": encoded})
    return {
        "path": path,
        "document_index": document_index,
        "api_version": api_version,
        "kind": kind,
        "name": metadata.get("name", ""),
        "namespace": metadata.get("namespace", ""),
        "labels": metadata.get("labels", {}),
        "annotations": metadata.get("annotations", {}),
        "container_names": container_names,
        "images": images,
        "env": env_values,
        "container_ports": ports,
        "service_type": spec.get("type", ""),
        "cluster_ip": spec.get("clusterIP", ""),
        "selector": spec.get("selector", {}),
        "service_ports": service_ports,
        "volume_name": spec.get("volumeName", ""),
        "storage_class": spec.get("storageClassName", ""),
        "access_modes": spec.get("accessModes", []),
        "capacity": (spec.get("capacity") or {}).get("storage", "") if isinstance(spec.get("capacity"), dict) else "",
        "volumes": volume_summaries,
        "nfs_sources": nfs_sources,
        "host_paths": host_paths,
        "data_keys": sorted(str(key) for key in data),
        "string_data_keys": sorted(str(key) for key in string_data),
        "secret_values": secret_values,
    }


def parse_openwrt_uci(path: str, text: str) -> list[dict[str, Any]]:
    rows = []
    current: dict[str, Any] | None = None
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"config\s+(\S+)(?:\s+['\"]?([^'\"\s]+)['\"]?)?", line)
        if match:
            if current:
                rows.append(current)
            current = {"path": path, "config_type": match.group(1), "section_name": match.group(2) or "", "options": {}, "line_number": line_number}
            continue
        match = re.match(r"(option|list)\s+(\S+)\s+['\"]?(.*?)['\"]?\s*$", line)
        if match and current is not None:
            kind, key, value = match.groups()
            if kind == "list":
                current["options"].setdefault(key, []).append(value)
            else:
                current["options"][key] = value
    if current:
        rows.append(current)
    for row in rows:
        options = row.get("options") or {}
        row["summary"] = " ".join(f"{key}={value}" for key, value in list(options.items())[:8])[:500]
        lowered_type = str(row.get("config_type") or "").lower()
        row["security_relevant"] = lowered_type in {"wireless", "firewall", "dropbear", "openvpn", "wireguard"} or any(key in str(options).lower() for key in ["key", "password", "secret", "ssid"])
    return rows


def parse_lxc_config(path: str, text: str) -> dict[str, Any]:
    values = parse_key_value(text)
    parts = path.strip("/").split("/")
    name = parts[-2] if len(parts) >= 2 else ""
    network_keys = {key: value for key, value in values.items() if key.startswith("lxc.net.")}
    return {
        "runtime": "lxc",
        "name": name,
        "path": path,
        "rootfs": values.get("lxc.rootfs.path", values.get("lxc.rootfs", "")),
        "arch": values.get("lxc.arch", ""),
        "hostname": values.get("lxc.uts.name", values.get("lxc.utsname", "")),
        "autostart": values.get("lxc.start.auto", ""),
        "network": network_keys,
        "idmap": [value for key, value in values.items() if key.startswith("lxc.idmap")],
        "config": values,
    }


def parse_pve_config(path: str, text: str) -> dict[str, Any]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        values[key.strip()] = value.strip()
    parts = path.strip("/").split("/")
    vmid = Path(parts[-1]).stem if parts else ""
    runtime = "pve-lxc" if "/lxc/" in path else "pve-qemu"
    return {
        "runtime": runtime,
        "name": values.get("hostname", values.get("name", "")),
        "vmid": vmid,
        "path": path,
        "memory_mb": values.get("memory", ""),
        "cores": values.get("cores", values.get("cpulimit", "")),
        "rootfs": values.get("rootfs", ""),
        "net0": values.get("net0", ""),
        "storage": values.get("storage", ""),
        "config": values,
    }


MODSEC_BOUNDARY_RE = re.compile(r"^--[0-9A-Za-z]+-([A-Z])--")
BLIND_COMPARISON_RE = re.compile(r"ORD\(MID\((.+),(\d+),1\)\)([=<>])(\d+)")
FLAG_VALUE_RE = re.compile(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n\t\x00{}]{4,180}\}")


def parse_modsec_transactions(text: str, max_transactions: int = 100000) -> list[dict[str, str]]:
    transactions: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    section = ""
    for line in text.splitlines():
        match = MODSEC_BOUNDARY_RE.match(line)
        if match:
            new_section = match.group(1)
            if new_section == "A" or current is None:
                if current:
                    transactions.append(current)
                    if len(transactions) >= max_transactions:
                        return transactions
                current = {}
            section = new_section
            current[section] = ""
            continue
        if current is not None and section:
            current[section] = current.get(section, "") + line + "\n"
    if current and len(transactions) < max_transactions:
        transactions.append(current)
    return transactions


def modsec_response_truth(response: str) -> bool | None:
    lowered = response.lower()
    positive = any(marker in lowered for marker in ["exists in the database", "user exists", "record found", "login successful"])
    negative = any(marker in lowered for marker in ["missing from the database", "does not exist", "not found", "login failed"])
    if positive and not negative:
        return True
    if negative and not positive:
        return False
    return None


def clean_reconstructed_text(text: str, length_mode: bool = False) -> str:
    # sqlmap commonly probes one byte beyond the end.  NULL/empty comparisons
    # materialize as control bytes or the explicit 0x20 fallback rather than a
    # trustworthy extra character, so trim those sentinels.
    cleaned = text.rstrip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f")
    if length_mode:
        match = re.fullmatch(r"(\d{1,6})\?*", cleaned)
        if match:
            return match.group(1)
    return cleaned.rstrip(" ") if cleaned.endswith(" \x01") or cleaned.endswith(" ") and len(cleaned.strip()) == 0 else cleaned


def reconstruct_blind_sqli_from_modsec(path: str, text: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    from urllib.parse import unquote_plus

    groups: dict[str, dict[int, dict[str, Any]]] = {}
    expression_order: list[str] = []
    transaction_count = 0
    truth_counts = {"true": 0, "false": 0, "unknown": 0}
    comparison_count = 0
    for transaction_index, transaction in enumerate(parse_modsec_transactions(text), 1):
        transaction_count += 1
        body = (transaction.get("C") or "").strip()
        if not body:
            continue
        for _ in range(3):
            body = unquote_plus(body)
        truth = modsec_response_truth(transaction.get("E") or "")
        truth_counts["true" if truth is True else "false" if truth is False else "unknown"] += 1
        match = BLIND_COMPARISON_RE.search(body)
        if not match or truth is None:
            continue
        expression, position_text, operator, threshold_text = match.groups()
        position = int(position_text)
        threshold = int(threshold_text)
        comparison_count += 1
        if expression not in groups:
            groups[expression] = {}
            expression_order.append(expression)
        state = groups[expression].setdefault(position, {"lo": 1, "hi": 255, "eq": [], "queries": [], "true": 0, "false": 0})
        state["queries"].append({"transaction_index": transaction_index, "operator": operator, "threshold": threshold, "truth": truth, "payload": body[:500]})
        state["true" if truth else "false"] += 1
        if operator == "=" and truth:
            state["eq"].append(threshold)
        elif operator == ">":
            if truth:
                state["lo"] = max(int(state["lo"]), threshold + 1)
            else:
                state["hi"] = min(int(state["hi"]), threshold)
    rows: list[dict[str, Any]] = []
    extracted_values: list[dict[str, Any]] = []
    for expression_index, expression in enumerate(expression_order):
        positions = groups[expression]
        chars = []
        unresolved = []
        resolved_positions = 0
        evidence = []
        for position in sorted(positions):
            state = positions[position]
            value = None
            if state["eq"]:
                value = int(state["eq"][0])
            elif int(state["lo"]) == int(state["hi"]):
                value = int(state["lo"])
            if value is not None and 0 <= value <= 255:
                chars.append(chr(value))
                resolved_positions += 1
            else:
                chars.append("?")
                unresolved.append({"position": position, "lower_bound": state["lo"], "upper_bound": state["hi"]})
            if len(evidence) < 3 and state["queries"]:
                evidence.append(state["queries"][0])
            if state["queries"] and len(evidence) < 6:
                evidence.append(state["queries"][-1])
        raw_text = "".join(chars)
        length_mode = "CHAR_LENGTH" in expression.upper()
        reconstructed = clean_reconstructed_text(raw_text, length_mode)
        target_field = ""
        field_match = re.search(r"CAST\((?:CHAR_LENGTH\()?(`?\w+`?)(?:\)\s+AS|\s+AS)", expression, re.I)
        if field_match:
            target_field = field_match.group(1).strip("`")
        table = ""
        table_match = re.search(r"\bFROM\s+([`\w.]+)", expression, re.I)
        if table_match:
            table = table_match.group(1).strip("`")
        limit_match = re.search(r"\bLIMIT\s+(\d+)\s*,\s*1\b", expression, re.I)
        row = {
            "kind": "blind_sqli_reconstructed_value",
            "path": path,
            "expression": expression,
            "target_table": table,
            "target_field": target_field,
            "row_offset": int(limit_match.group(1)) if limit_match else "",
            "length_expression": length_mode,
            "reconstructed_text": reconstructed,
            "raw_reconstructed_text": raw_text,
            "resolved_positions": resolved_positions,
            "positions_tested": len(positions),
            "unresolved_positions": unresolved[:30],
            "query_count": sum(len(state["queries"]) for state in positions.values()),
            "evidence_queries": evidence[:6],
            "expression_order": expression_index,
        }
        direct_flag = FLAG_VALUE_RE.search(reconstructed)
        if direct_flag:
            row["flag_candidate"] = direct_flag.group(0)
        rows.append(row)
        extracted_values.append({"text": reconstructed, "expression": expression, "order": expression_index, "table": table, "field": target_field, "row_offset": row["row_offset"], "length_expression": length_mode})
    # Reassemble secrets split across adjacent extracted database values.  This
    # is common when an attacker stores a long token across two password fields.
    joined = []
    field_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for value in extracted_values:
        if value.get("field") and value.get("row_offset") != "" and not value.get("length_expression"):
            field_groups.setdefault((str(value.get("table") or ""), str(value.get("field") or "")), []).append(value)
    for (_table, _field), values in field_groups.items():
        values.sort(key=lambda item: (int(item.get("row_offset") or 0), int(item.get("order") or 0)))
        for index, current in enumerate(values[:-1]):
            first = str(current["text"])
            following = values[index + 1]
            second = str(following["text"])
            if re.match(r"(?i)^(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^}]{4,180}$", first) and re.fullmatch(r"[0-9A-Za-z_-]{4,180}\}", second):
                candidate = first + second
                joined.append({"kind": "blind_sqli_joined_secret", "path": path, "reconstructed_text": candidate, "flag_candidate": candidate, "left_expression": current["expression"], "right_expression": following["expression"], "left_row_offset": current["row_offset"], "right_row_offset": following["row_offset"], "method": "same-field-consecutive-row-flag-fragment-concatenation"})
    rows.extend(joined)
    stats = {"transactions": transaction_count, "truth_counts": truth_counts, "comparisons": comparison_count, "expressions": len(expression_order), "reconstructed_values": len(rows), "joined_secrets": len(joined)}
    return rows, stats


def write_blind_sqli_handoff(output_dir: Path, rows: list[dict[str, Any]], stats: dict[str, Any]) -> str:
    if not rows:
        return ""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "blind_sqli_analyst_handoff.md"
    lines = [
        "# Blind SQL injection reconstruction handoff",
        "",
        f"Parsed {stats.get('transactions', 0)} ModSecurity transactions and {stats.get('comparisons', 0)} ORD/MID comparison probes. Truth values came from positive/negative response markers; each reconstructed character includes binary-search lower/upper evidence.",
        "",
        "| table | field | row offset | reconstructed | resolved | unresolved |",
        "|---|---|---:|---|---:|---:|",
    ]
    for row in rows:
        if row.get("kind") != "blind_sqli_reconstructed_value":
            continue
        reconstructed_cell = str(row.get('reconstructed_text', '')).replace('|', '&#124;')
        lines.append(f"| `{row.get('target_table','')}` | `{row.get('target_field','')}` | {row.get('row_offset','')} | `{reconstructed_cell}` | {row.get('resolved_positions')}/{row.get('positions_tested')} | {len(row.get('unresolved_positions') or [])} |")
    secrets = [row for row in rows if row.get("flag_candidate")]
    if secrets:
        lines.extend(["", "## Secret candidates"])
        for row in secrets:
            lines.append(f"- `{row.get('flag_candidate')}` ({row.get('kind')}, method `{row.get('method', 'direct-reconstruction')}`)")
    lines.extend(["", "Manual next step: use `evidence_queries` in the JSONL rows to replay individual boolean probes against the response markers, then verify any multi-row secret concatenation ordering against the LIMIT offsets."])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)




def parse_gitlab_rows(path: str, text: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    lowered = path.lower()
    if lowered.endswith("gitlab.rb") or lowered.endswith((".yml", ".yaml")) and "/etc/gitlab/" in lowered:
        for line_number, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            interesting = any(token in stripped.lower() for token in ("external_url", "listen", "port", "gitlab_rails", "nginx", "registry", "pages"))
            if interesting:
                rows.append({
                    "record_type": "gitlab_config",
                    "path": path,
                    "line_number": line_number,
                    "raw": stripped[:1000],
                    "external_url": next((match.group(1) for match in [re.search(r"external_url\s+[\"']([^\"']+)", stripped)] if match), ""),
                    "port": next((match.group(1) for match in [re.search(r"(?:port\D+|:)(\d{2,5})\b", stripped)] if match), ""),
                    "manual_next_step": "GitLab configuration preserves external_url, reverse proxy/listen ports and feature settings; correlate with nginx/unicorn/puma logs for exact exposed service port.",
                })
        return rows
    failed_login_count = 0
    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        record: dict[str, Any] = {}
        if stripped.startswith("{"):
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                record = {}
        joined = json.dumps(record, ensure_ascii=False) if record else stripped
        lowered_line = joined.lower()
        failed = any(token in lowered_line for token in ("failed login", "failed signin", "failed sign in", "invalid login", "unauthenticated", "401")) or (record.get("status") in {401, "401"} and any(token in lowered_line for token in ("sign_in", "login", "session")))
        if failed:
            failed_login_count += 1
        interesting = failed or any(token in lowered_line for token in ("sign_in", "login", "download", "archive", "repository", "git-upload-pack", "clone"))
        if not interesting:
            continue
        rows.append({
            "record_type": "gitlab_http_event",
            "path": path,
            "line_number": line_number,
            "time": record.get("time") or record.get("timestamp") or "",
            "method": record.get("method") or record.get("verb") or "",
            "request_path": record.get("path") or record.get("uri") or record.get("request") or "",
            "status": record.get("status") or "",
            "remote_ip": record.get("remote_ip") or record.get("ip") or "",
            "username": record.get("username") or record.get("user") or ((record.get("params") or {}).get("username") if isinstance(record.get("params"), dict) else ""),
            "action": record.get("action") or record.get("controller") or "",
            "event_type": "failed_login" if failed else "repository_or_login_activity",
            "raw": stripped[:1500],
            "manual_next_step": "GitLab rails JSON logs preserve login failures, usernames, source IP and repository download/archive activity. Sort by path/line/time and correlate with repository refs and account database rows.",
        })
        if len(rows) >= max_rows:
            break
    if failed_login_count:
        rows.insert(0, {"record_type": "gitlab_failed_login_summary", "path": path, "failed_login_count": failed_login_count, "manual_next_step": "Bounded count of log lines matching failed-login indicators; validate exact semantics because Rails status/message formats vary by GitLab version."})
    return rows


def parse_remote_access_rows(path: str, software: str, text: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
    filename_pattern = re.compile(r"[\w\u4e00-\u9fff .()（）_-]+\.(?:docx?|xlsx?|pptx?|pdf|txt|zip|rar|7z|jpg|jpeg|png|exe|dll|apk|csv|json|mxt)", re.I)
    ts_pattern = re.compile(r"(20\d{2}[-/]\d{1,2}[-/]\d{1,2}[T ]\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)")
    for line_number, line in enumerate(text.splitlines(), 1):
        if len(rows) >= max_rows:
            break
        stripped = line.strip()
        if not stripped:
            continue
        endpoints = ip_pattern.findall(stripped)
        filenames = [re.sub(r"^(?:\d{1,2}\s+)?(?:(?:recv|send|download|upload|file|transfer)\s+)+", "", item, flags=re.I).strip() for item in filename_pattern.findall(stripped)]
        lowered = stripped.lower()
        interesting = endpoints or filenames or any(token in lowered for token in ["connect", "login", "remote", "control", "file", "transfer", "recv", "send", "session"])
        if not interesting:
            continue
        timestamp_match = ts_pattern.search(stripped)
        event_type = "file_transfer" if filenames and any(token in lowered for token in ["file", "transfer", "recv", "send", "download", "upload"]) else "remote_control_event"
        rows.append({
            "record_type": "remote_access_log_event",
            "software": software,
            "timestamp_text": timestamp_match.group(1) if timestamp_match else "",
            "event_type": event_type,
            "endpoints": endpoints[:12],
            "public_endpoint": endpoints[0] if endpoints else "",
            "filenames": filenames[:12],
            "raw": stripped[:1000],
            "path": path,
            "line_number": line_number,
            "manual_next_step": "Remote access logs often answer controller endpoint, session time, and transferred filenames. Sort by timestamp_text/path/line_number and correlate endpoints with firewall/auth logs.",
        })
    return rows


def parse_cups_rows(path: str, name: str, text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if name == "page_log":
            match = re.match(r"^(\S+)\s+(\S+)\s+(\d+)\s+\[([^\]]+)\](?:\s+(.*))?$", stripped)
            if match:
                printer, user, job_id, timestamp_text, remainder = match.groups()
                tokens = remainder.split() if remainder else []
                rows.append({
                    "record_type": "cups_print_job",
                    "printer": printer,
                    "user": user,
                    "job_id": int(job_id),
                    "timestamp_text": timestamp_text,
                    "copies": tokens[0] if len(tokens) > 0 else "",
                    "pages": tokens[1] if len(tokens) > 1 else "",
                    "billing": tokens[2] if len(tokens) > 2 else "",
                    "originating_host": tokens[3] if len(tokens) > 3 else "",
                    "job_name": " ".join(tokens[4:]) if len(tokens) > 4 else "",
                    "raw": stripped[:800],
                    "path": path,
                    "line_number": line_number,
                    "manual_next_step": "CUPS page_log rows tie printer, user, job id, time, host and document name; correlate with spool directories and file contents for exact printed material.",
                })
        elif name == "access_log":
            match = re.match(r"^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+\"([^\"]*)\"\s+(\d+)\s+(\S+)", stripped)
            if match:
                host, timestamp_text, request, status, size = match.groups()
                rows.append({"record_type": "cups_http_access", "host": host, "timestamp_text": timestamp_text, "request": request, "status": int(status), "bytes": size, "raw": stripped[:800], "path": path, "line_number": line_number})
        elif name in {"cupsd.conf", "cups-files.conf"} or stripped.startswith(("PageLog", "AccessLog", "ErrorLog", "DocumentRoot", "ServerRoot", "DataDir", "Printcap")):
            key_value = stripped.split(None, 1)
            rows.append({"record_type": "cups_config", "directive": key_value[0], "value": key_value[1] if len(key_value) > 1 else "", "raw": stripped[:800], "path": path, "line_number": line_number})
    return rows



def parse_nas_rows(path: str, name: str, text: str, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    lowered = path.lower()
    if name in {"synoinfo.conf", "smb.conf", "user.conf"}:
        section = ""
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            if len(rows) >= max_rows:
                break
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped[1:-1]
                if section and name == "smb.conf":
                    rows.append({"record_type": "nas_share_section", "nas_platform": "qnap" if "/etc/config/" in lowered else "synology", "share_name": section, "path": path, "line_number": line_number, "manual_next_step": "Inspect following path/valid-users/read-only rows inside this share section; exported config preserves exact line numbers."})
                continue
            if "=" in stripped:
                key, value = stripped.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"')
                record_type = "nas_config"
                if key.lower() in {"upnpmodelname", "modelname", "unique", "version", "buildnumber", "serial", "hostname"} or "serial" in key.lower():
                    record_type = "nas_identity"
                elif "path" in key.lower() or key.lower() in {"validusers", "readonly", "writeable", "guestok"}:
                    record_type = "nas_share_setting"
                rows.append({"record_type": record_type, "nas_platform": "qnap" if "/etc/config/" in lowered else "synology", "section": section, "key": key, "value": value, "path": path, "line_number": line_number, "raw": stripped[:800]})
    elif lowered.endswith(".log"):
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            if len(rows) >= max_rows:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", stripped)
            user_match = re.search(r"(?:user|account|username)[=: ]+([A-Za-z0-9_.@-]{2,64})", stripped, re.I)
            rows.append({"record_type": "nas_log_event", "nas_platform": "synology" if "synolog" in lowered else "qnap", "timestamp_text": stripped[:32], "ip": ip_match.group(0) if ip_match else "", "user": user_match.group(1) if user_match else "", "event": stripped[:1000], "path": path, "line_number": line_number, "manual_next_step": "NAS log formats vary; this row preserves exact text, line number, IP/user candidates and source for manual interpretation."})
    else:
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            if len(rows) >= max_rows:
                break
            stripped = raw_line.strip()
            if stripped:
                rows.append({"record_type": "nas_file_row", "path": path, "line_number": line_number, "raw": stripped[:800]})
    return rows



def printable_strings(data: bytes, min_length: int = 5, max_strings: int = 200) -> list[str]:
    strings: list[str] = []
    for match in re.finditer(rb"[ -~]{%d,}" % min_length, data):
        value = match.group().decode("ascii", "replace")
        if value not in strings:
            strings.append(value[:300])
        if len(strings) >= max_strings:
            break
    return strings


def parse_elasticsearch_rows(path: str, name: str, text: str, data: bytes, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    lowered = path.lower()
    index_match = re.search(r"/indices/([A-Za-z0-9_-]{8,})/", path)
    index_uuid = index_match.group(1) if index_match else ""
    common = {"path": path, "index_uuid": index_uuid, "file_extension": Path(name).suffix.lower()}
    if name in {"elasticsearch.yml", "elasticsearch.yaml"}:
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or ":" not in stripped:
                continue
            key, value = stripped.split(":", 1)
            rows.append({**common, "record_type": "elasticsearch_config", "key": key.strip(), "value": value.strip().strip('\"'), "line_number": line_number, "raw": stripped[:800]})
    elif lowered.endswith(".log"):
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            if len(rows) >= max_rows:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            index_names = re.findall(r"\[([A-Za-z0-9_.-]{2,120})\]", stripped)
            rows.append({**common, "record_type": "elasticsearch_log_event", "timestamp_text": stripped[:32], "index_candidates": index_names[:5], "event": stripped[:1200], "line_number": line_number, "manual_next_step": "Elasticsearch logs preserve index lifecycle, recovery and indexing errors with exact timestamps. Correlate index_candidates with /var/lib/elasticsearch/nodes/*/indices UUID directories."})
    else:
        strings = printable_strings(data[:4 * 1024 * 1024])
        interesting = [item for item in strings if any(token in item.lower() for token in ["message", "index", "http", "user", "email", "flag{", "content", "title", "body"])]
        rows.append({**common, "record_type": "elasticsearch_lucene_file", "file_size": len(data), "printable_string_count": len(strings), "interesting_strings": interesting[:80], "string_preview": strings[:80], "manual_next_step": "Lucene segment files are preserved as binary evidence. interesting_strings/string_preview may expose uncompressed stored fields or terms, but full semantic decoding requires Lucene version-aware tools; use exact path/index UUID and hashes when continuing manually."})
    return rows


def redact_secret_assignment(text_value: str) -> tuple[str, dict[str, Any]]:
    """Redact obvious secret assignment values while retaining correlation metadata."""
    match = re.search(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key)([A-Za-z0-9_.-]*)\s*[:=]\s*([^\s;#]+)", text_value)
    if not match:
        return text_value, {}
    value = match.group(3).strip().strip('"\'')
    replacement = "<redacted sha256=" + hashlib.sha256(value.encode(errors="ignore")).hexdigest()[:16] + " len=" + str(len(value)) + ">"
    return text_value[:match.start(3)] + replacement + text_value[match.end(3):], {"secret_redacted": True, "secret_key": match.group(1) + match.group(2), "secret_length": len(value), "secret_sha256": hashlib.sha256(value.encode(errors="ignore")).hexdigest()}


def parse_lastlog_file(path: Path, passwd_text: str = "", max_rows: int = 2000) -> list[dict[str, Any]]:
    users: dict[int, str] = {}
    for line in passwd_text.splitlines():
        parts = line.split(":")
        if len(parts) > 2:
            try:
                users[int(parts[2])] = parts[0]
            except ValueError:
                pass
    try:
        data = path.read_bytes()
    except OSError:
        return []
    rows: list[dict[str, Any]] = []
    for width, label, fmt in ((296, "64-bit", "<q32s256s"), (292, "32-bit", "<i32s256s")):
        if len(data) < width or len(data) % width:
            continue
        candidate_rows=[]
        for uid in range(min(len(data)//width, max_rows)):
            chunk=data[uid*width:(uid+1)*width]
            try:
                timestamp,line_raw,host_raw=struct.unpack(fmt,chunk)
            except struct.error:
                continue
            if timestamp<=0:
                continue
            line=line_raw.split(b"\x00",1)[0].decode("utf-8","replace")
            host=host_raw.split(b"\x00",1)[0].decode("utf-8","replace")
            candidate_rows.append({"record_type":"linux_lastlog_record","uid":uid,"user":users.get(uid,""),"line":line,"host":host,"timestamp_utc":datetime.fromtimestamp(timestamp,timezone.utc).isoformat(),"record_offset":uid*width,"record_format":label,"source_path":str(path),"manual_next_step":"lastlog is sparse UID-indexed binary data. UID-to-user resolution uses the evidence passwd file when present; sparse zero regions are not individual logins."})
        if candidate_rows:
            rows.extend(candidate_rows)
            break
    return rows[:max_rows]


def linux_browser_behavior_rows(browser_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if analyze_browser_behavior is None:
        return []
    history: list[dict[str, Any]] = []
    cookies: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    for row in browser_rows:
        record_type = str(row.get("record_type") or "")
        if "cookie" in record_type:
            cookies.append({
                "browser": row.get("browser") or ("firefox" if "firefox" in record_type else "chromium"),
                "host_key": row.get("host_key") or row.get("host") or "",
                "name": row.get("name") or "",
                "expires": row.get("expires") or row.get("expires_time_utc") or row.get("expiry_utc") or "",
                "last_access": row.get("last_access") or row.get("last_access_time_utc") or row.get("last_accessed_utc") or "",
                "is_secure": row.get("is_secure") if "is_secure" in row else row.get("secure"),
                "source_file": row.get("source_file") or row.get("database") or "",
            })
        elif row.get("url") and any(token in record_type for token in ("visit", "history")):
            history.append({
                "browser": row.get("browser") or ("firefox" if "firefox" in record_type else "chromium"),
                "timestamp": row.get("timestamp") or row.get("visit_time_utc") or row.get("last_visit_time_utc") or "",
                "url": row.get("url") or "",
                "title": row.get("title") or "",
                "visit_count": row.get("visit_count") or "",
                "typed_count": row.get("typed_count") or "",
                "source_file": row.get("source_file") or row.get("database") or "",
            })
    rows = analyze_browser_behavior(history, downloads, cookies)
    for row in rows:
        row["record_type"] = "linux_" + str(row.get("kind") or "browser_behavior")
    return rows


def scan_linux_root(root_path: Path, output_dir: Path, max_file_bytes: int = 20 * 1024 * 1024) -> dict[str, Any]:
    root_path = root_path.expanduser().resolve()
    tables: dict[str, list[dict[str, Any]]] = {filename: [] for filename in LINUX_TABLES}
    indicators: dict[str, Any] = {"docker_files": 0, "kubernetes_files": 0, "mysql_files": 0, "nginx_configs": 0, "openwrt_configs": 0, "virtualization_configs": 0, "candidate_files": 0}
    for path in sorted(root_path.rglob("*")):
        if not path.is_file():
            continue
        try:
            relative = path.relative_to(root_path).as_posix()
        except ValueError:
            continue
        normalized = safe_rel_path(relative)
        if not is_linux_candidate(normalized):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        indicators["candidate_files"] += 1
        source_row = {"path": "/" + normalized, "size_bytes": size, "truncated": size > max_file_bytes}
        tables["linux_artifact_sources.jsonl"].append(source_row)
        lowered = normalized.lower()
        name = lowered.rsplit("/", 1)[-1]
        if name.endswith(".gz"):
            source_row["gzip_compressed"] = True
        if "docker" in lowered:
            indicators["docker_files"] += 1
        if "kubernetes" in lowered or "kubelet" in lowered:
            indicators["kubernetes_files"] += 1
        if "mysql" in lowered:
            indicators["mysql_files"] += 1
        if lowered.startswith("etc/nginx/"):
            indicators["nginx_configs"] += 1
        if lowered.startswith("etc/config/"):
            indicators["openwrt_configs"] += 1
        if lowered.startswith(("etc/pve/", "var/lib/pve/", "var/lib/lxc/")):
            indicators["virtualization_configs"] += 1
        try:
            effective_limit = 256 * 1024 * 1024 if name == "modsec_audit.log" else max_file_bytes
            with path.open("rb") as handle:
                data = handle.read(effective_limit + 1)
            compressed_source = name.endswith(".gz")
            if compressed_source:
                try:
                    data = gzip.decompress(data)
                except Exception:
                    pass
            text = data[:effective_limit].decode("utf-8", "replace")
        except OSError:
            continue
        full_path = "/" + normalized
        lines_for_obfuscation = text.splitlines()
        leading_blank = 0
        for obfuscation_line in lines_for_obfuscation:
            if obfuscation_line.strip():
                break
            leading_blank += 1
        control_counts = {
            "carriage_return": text.count("\r"),
            "backspace": text.count("\x08"),
            "ansi_escape": text.count("\x1b"),
            "zero_width": sum(text.count(char) for char in ["\u200b", "\u200c", "\u200d", "\ufeff"]),
        }
        if len(text) > 0 and (leading_blank >= 20 or any(control_counts.values())):
            nonblank = [line.strip() for line in lines_for_obfuscation if line.strip()]
            tables["linux_config_rows.jsonl"].append({
                "config_type": "text_obfuscation",
                "path": full_path,
                "leading_blank_lines": leading_blank,
                **control_counts,
                "nonblank_line_count": len(nonblank),
                "visible_preview": "\n".join(nonblank[:8])[:1000],
                "interesting": True,
                "manual_next_step": "File uses visual obfuscation such as large blank padding, carriage returns, backspaces, ANSI escapes or zero-width characters. Terminal display can hide active configuration; inspect raw bytes and the visible_preview lines rather than trusting cat/less output.",
            })
        try:
            tables["linux_tokens.jsonl"].extend(jwt_rows(full_path, text, output_dir))
        except Exception:
            pass
        if is_desktop_linux_candidate(normalized):
            try:
                tables["linux_desktop_apps.jsonl"].extend(parse_desktop_file(path, full_path))
            except Exception as exc:
                tables["linux_desktop_apps.jsonl"].append({"record_type": "linux_desktop_parse_error", "source_file": full_path, "error": str(exc)[:300]})
        if lowered.startswith(("etc/elasticsearch/", "var/log/elasticsearch/", "var/lib/elasticsearch/")):
            tables["linux_elasticsearch.jsonl"].extend(parse_elasticsearch_rows(full_path, name, text, data[:max_file_bytes]))
        elif lowered in {"etc/synoinfo.conf", "etc.defaults/synoinfo.conf", "etc/smb.conf", "etc/config/smb.conf", "etc/config/user.conf"} or lowered.startswith(("var/log/synolog/", "volume1/@appstore/")):
            tables["linux_nas.jsonl"].extend(parse_nas_rows(full_path, name, text))
        elif rotated_log_base(name) == "modsec_audit.log":
            blind_rows, blind_stats = reconstruct_blind_sqli_from_modsec(full_path, text)
            tables["linux_blind_sql_injection.jsonl"].extend(blind_rows)
            handoff = write_blind_sqli_handoff(output_dir, blind_rows, blind_stats)
            if handoff:
                tables["linux_artifact_sources.jsonl"].append({"path": handoff, "kind": "analyst_handoff", "size_bytes": Path(handoff).stat().st_size})
        elif lowered.startswith(("etc/gitlab/", "var/log/gitlab/")):
            tables["linux_gitlab.jsonl"].extend(parse_gitlab_rows(full_path, text))
        elif lowered.startswith(("var/log/sunlogin", "var/log/todesk")) or name.startswith(("sunlogin", "todesk")):
            software = "sunlogin" if "sunlogin" in lowered else "todesk"
            tables["linux_remote_access.jsonl"].extend(parse_remote_access_rows(full_path, software, text))
        elif name in {"wtmp", "btmp", "utmp"} or name.startswith(("wtmp.", "btmp.")):
            fmt="<h2xi32s4s32s256shhiii4i20s";size=struct.calcsize(fmt);type_names={1:"runlevel",2:"boot_time",5:"init_process",6:"login_process",7:"user_process",8:"dead_process",9:"accounting"}
            for offset in range(0,min(len(data)-size+1,size*5000),size):
                try:part=struct.unpack_from(fmt,data,offset)
                except Exception:break
                def clean(blob):return bytes(blob).split(b"\0",1)[0].decode("utf-8","replace")
                timestamp=""
                try:timestamp=datetime.fromtimestamp(int(part[9]),tz=timezone.utc).isoformat()
                except Exception:pass
                record_kind=type_names.get(part[0],str(part[0]))
                tables["linux_logins.jsonl"].append({"record_type":"linux_utmp_record","path":full_path,"offset":offset,"utmp_type":part[0],"type_name":record_kind,"pid":part[1],"line":clean(part[2]),"terminal_id":clean(part[3]),"user":clean(part[4]),"host":clean(part[5]),"session":part[8],"timestamp_utc":timestamp,"raw_time":part[9],"exit_status":part[7],"source_kind":name.split('.',1)[0],"manual_next_step":"Linux utmp/wtmp/btmp fixed-size record decoded using glibc 384-byte layout. btmp rows are failed-login attempts, wtmp rows include boot/login/session lifecycle; corroborate usernames/hosts with auth.log because utmp can be tampered with."})
        elif lowered == "var/lib/dpkg/status":
            for paragraph in text.split("\n\n")[:20000]:
                fields={}
                key=""
                for raw_line in paragraph.splitlines():
                    if raw_line.startswith((" ", "\t")) and key:
                        fields[key]+=" "+raw_line.strip()
                    elif ":" in raw_line:
                        key,value=raw_line.split(":",1);fields[key.strip()]=value.strip()
                if fields.get("Package"):
                    tables["linux_packages.jsonl"].append({"record_type":"dpkg_installed_package","path":full_path,"package":fields.get("Package",""),"version":fields.get("Version",""),"status":fields.get("Status",""),"architecture":fields.get("Architecture",""),"section":fields.get("Section",""),"description":fields.get("Description","")[:300],"manual_next_step":"dpkg status inventory row. Status should normally be 'install ok installed'; unusual half-installed/config-files states are evidence of failed or removed package operations."})
        elif lowered.rsplit("/",1)[-1].startswith("history.log") or lowered == "var/log/apt/history.log":
            block={}
            def flush_apt(block):
                if not block:return
                for action in ("Install","Upgrade","Remove","Purge"):
                    if block.get(action):
                        packages=[]
                        for match in re.finditer(r"([^(),\s]+)(?:\s*\(([^)]*)\))?",block[action]):
                            name=match.group(1)
                            if name and name not in {",":""}:packages.append({"name":name,"detail":match.group(2) or ""})
                        tables["linux_packages.jsonl"].append({"record_type":"apt_transaction","path":full_path,"start_date":block.get("Start-Date",""),"end_date":block.get("End-Date",""),"action":action.lower(),"packages":packages[:500],"package_count":len(packages),"commandline":block.get("Commandline",""),"requested_by":block.get("Requested-By",""),"manual_next_step":"APT transaction row. Install/upgrade/remove/purge package lists preserve version detail tuples; correlate exact dates and command lines with shell history and audit logs."})
            for line in text.splitlines()+[""]:
                if not line.strip():
                    flush_apt(block);block={};continue
                if ":" in line:
                    key,value=line.split(":",1);block[key.strip()]=value.strip()
            flush_apt(block)
        elif "/.ssh/" in lowered or lowered.endswith("/.ssh/config"):
            ssh_file = lowered.rsplit("/.ssh/",1)[-1]
            if ssh_file == "authorized_keys":
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped_line=line.strip()
                    if not stripped_line or stripped_line.startswith("#"):continue
                    parts=stripped_line.split()
                    key_index=next((idx for idx,part in enumerate(parts) if part.startswith("ssh-") or part.startswith("ecdsa-") or part.startswith("sk-")),None)
                    if key_index is None or key_index+1>=len(parts):continue
                    key_type=parts[key_index];key_body=parts[key_index+1];comment=" ".join(parts[key_index+2:])
                    fingerprint=""
                    try:
                        import base64
                        fingerprint="SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(key_body+"="*((4-len(key_body)%4)%4))).digest()).decode().rstrip("=")
                    except Exception:pass
                    tables["linux_ssh.jsonl"].append({"record_type":"ssh_authorized_key","path":full_path,"line_number":line_number,"key_type":key_type,"fingerprint_sha256":fingerprint,"comment":comment[:500],"options":" ".join(parts[:key_index])[:500],"key_sha256":hashlib.sha256(key_body.encode()).hexdigest(),"manual_next_step":"SSH authorized key inventoried without duplicating full public key material in derived output. Use fingerprint/comment/options to correlate with client infrastructure and return to original file for exact key comparison."})
            elif ssh_file == "known_hosts":
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped_line=line.strip()
                    if not stripped_line or stripped_line.startswith("#"):continue
                    parts=stripped_line.split()
                    if len(parts)>=3:
                        tables["linux_ssh.jsonl"].append({"record_type":"ssh_known_host","path":full_path,"line_number":line_number,"hosts":parts[0][:500],"key_type":parts[1],"key_sha256":hashlib.sha256(parts[2].encode()).hexdigest(),"hashed_host":parts[0].startswith("|1|"),"manual_next_step":"known_hosts row. Preserve hashed host marker as evidence; correlate key fingerprint and host list rather than assuming hostname visibility."})
            elif ssh_file == "config":
                host=""
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped_line=line.strip()
                    if not stripped_line or stripped_line.startswith("#"):continue
                    key_value=stripped_line.split(None,1)
                    if len(key_value)<2:continue
                    key,value=key_value[0].lower(),key_value[1]
                    if key=="host":host=value
                    if key in {"host","hostname","user","port","identityfile","proxyjump","proxycommand"}:
                        tables["linux_ssh.jsonl"].append({"record_type":"ssh_client_config","path":full_path,"line_number":line_number,"host":host,"directive":key,"value":value[:500],"manual_next_step":"SSH client config directive. IdentityFile/ProxyJump/ProxyCommand reveal authentication material and pivot infrastructure; preserve host context when reconstructing access."})
            elif ssh_file in {"id_rsa","id_ed25519","id_ecdsa","id_dsa"} or ssh_file.endswith((".pem",".key")):
                tables["linux_ssh.jsonl"].append({"record_type":"ssh_private_key_file","path":full_path,"line_number":1,"size_bytes":len(data),"encrypted":"ENCRYPTED" in text[:500],"key_sha256":hashlib.sha256(data).hexdigest(),"manual_next_step":"Private SSH key file detected. Presence/hash/encryption status only is exported; controlled use of the original key requires case authorization and is not automated here."})
            elif ssh_file.endswith(".pub"):
                tables["linux_ssh.jsonl"].append({"record_type":"ssh_public_key_file","path":full_path,"line_number":1,"key_sha256":hashlib.sha256(text.strip().encode()).hexdigest(),"preview":text.strip()[:160],"manual_next_step":"Public key file detected; compare comment/fingerprint against authorized_keys and known_hosts inventories."})
        elif rotated_log_base(name) == "audit.log":
            audit_events = []
            for line_number, line in enumerate(text.splitlines(), 1):
                if line_number > 20000:
                    break
                if not line.startswith("type="):
                    continue
                fields: dict[str, str] = {}
                for token in line.split():
                    if "=" in token:
                        key, value = token.split("=", 1)
                        fields[key] = value
                timestamp_utc = ""
                serial = ""
                msg = fields.get("msg", "")
                match = re.search(r"audit\((\d+)(?:\.\d+)?:(\d+)\)", msg)
                if match:
                    serial = match.group(2)
                    try:
                        timestamp_utc = datetime.fromtimestamp(int(match.group(1)), tz=timezone.utc).isoformat()
                    except (OverflowError, ValueError):
                        timestamp_utc = ""
                record_type = fields.get("type", "")
                row = {"record_type": "linux_auditd_event", "path": full_path, "line_number": line_number, "audit_type": record_type, "timestamp_utc": timestamp_utc, "serial": serial, "node": fields.get("node", ""), "pid": fields.get("pid", ""), "uid": fields.get("uid", ""), "auid": fields.get("auid", ""), "euid": fields.get("euid", ""), "comm": fields.get("comm", "").strip(chr(34)), "exe": fields.get("exe", "").strip(chr(34)), "command": fields.get("cmd", "").strip(chr(34)), "syscall": fields.get("syscall", ""), "success": fields.get("success", ""), "terminal": fields.get("terminal", ""), "raw": line[:2000], "manual_next_step": "Linux auditd event. Fields are key/value decoded conservatively; EXECVE argv entries and hex-encoded cmd/exe values may require concatenating adjacent audit records sharing the same serial number for complete reconstruction."}
                if record_type == "EXECVE":
                    argv = []
                    numbered = sorted((int(key[1:]), value) for key, value in fields.items() if re.fullmatch(r"a\d+", key))
                    for _, value in numbered:
                        if len(value) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", value or ""):
                            try:
                                decoded = bytes.fromhex(value).decode("utf-8", "replace")
                                argv.append(decoded if decoded.isprintable() else value)
                            except ValueError:
                                argv.append(value)
                        else:
                            argv.append(value.strip(chr(34)))
                    row["argv"] = argv
                    row["command"] = " ".join(argv)
                audit_events.append(row)
                tables["linux_audit.jsonl"].append(row)
            serial_groups: dict[str, list[dict[str, Any]]] = {}
            for event in audit_events:
                if event.get("serial"):
                    serial_groups.setdefault(str(event["serial"]), []).append(event)
            for serial, group in serial_groups.items():
                commands = [event.get("command") for event in group if event.get("command")]
                types = sorted({str(event.get("audit_type") or "") for event in group})
                tables["linux_audit.jsonl"].append({"record_type": "linux_auditd_serial_summary", "path": full_path, "serial": serial, "timestamp_utc": next((event.get("timestamp_utc") for event in group if event.get("timestamp_utc")), ""), "audit_types": types, "event_count": len(group), "commands": commands[:10], "comm": next((event.get("comm") for event in group if event.get("comm")), ""), "exe": next((event.get("exe") for event in group if event.get("exe")), ""), "manual_next_step": "Auditd events grouped by shared serial. Treat this as a correlation pivot, then inspect raw constituent rows because type-specific fields such as syscall result, process metadata and EXECVE argv live in separate audit records."})
        elif lowered.startswith(("etc/cups/", "var/log/cups/")):
            tables["linux_cups_printing.jsonl"].extend(parse_cups_rows(full_path, name, text))
        elif lowered in {"proc/mounts", "proc/version", "proc/sys/kernel/osrelease", "etc/issue", "etc/banner"}:
            if lowered == "proc/mounts":
                for line_number, line in enumerate(text.splitlines(), 1):
                    parts = line.split()
                    if len(parts) >= 4:
                        tables["linux_config_rows.jsonl"].append({"config_type": "proc_mount", "path": full_path, "line_number": line_number, "device": parts[0], "mount_point": parts[1], "filesystem": parts[2], "options": parts[3], "raw": line[:800]})
                tables["linux_config_rows.jsonl"].append({"config_type": "proc_mount_summary", "path": full_path, "key": "mount_count", "value": sum(1 for line in text.splitlines() if line.strip()), "raw": "count of non-empty /proc/mounts rows"})
            elif lowered == "proc/sys/kernel/osrelease":
                tables["linux_config_rows.jsonl"].append({"config_type": "kernel_release", "path": full_path, "key": "osrelease", "value": text.strip(), "raw": text.strip()})
            elif lowered == "proc/version":
                tables["linux_config_rows.jsonl"].append({"config_type": "kernel_version", "path": full_path, "key": "version", "value": text.strip(), "raw": text.strip()})
            else:
                tables["linux_config_rows.jsonl"].append({"config_type": "login_banner", "path": full_path, "key": "banner", "value": text.strip(), "raw": text.strip()[:1000]})
        elif lowered == "etc/hostname":
            hostname = next((line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")), "")
            tables["linux_config_rows.jsonl"].append({"config_type": "hostname", "path": full_path, "key": "hostname", "value": hostname, "raw": hostname})
        elif lowered.endswith((".service", ".timer", ".path", ".socket")) and ("systemd/" in lowered):
            row = parse_systemd(full_path, text)
            row["source_size_bytes"] = size
            tables["linux_systemd_units.jsonl"].append(row)
            if row.get("exec_start"):
                tables["linux_persistence.jsonl"].append({"type": "systemd", "path": full_path, "command": row.get("exec_start", ""), "unit": row.get("unit_name", ""), "suspicious": row.get("suspicious", False), "shutdown_related": row.get("shutdown_related", False)})
        elif lowered.startswith(("var/log/auth.log", "var/log/secure", "var/log/syslog", "var/log/messages")):
            year = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).year
            tables["linux_auth_events.jsonl"].extend(parse_auth_log(full_path, text, year))
            tables["linux_usb_devices.jsonl"].extend(parse_usb_log(full_path, text, year))
        elif lowered == "etc/shadow":
            for line_number, line in enumerate(text.splitlines(), 1):
                parts=line.split(":")
                if len(parts)<2 or not parts[0]:continue
                secret=parts[1]
                algorithm=""
                if secret.startswith("$6$"):algorithm="sha512crypt"
                elif secret.startswith("$5$"):algorithm="sha256crypt"
                elif secret.startswith("$y$"):algorithm="yescrypt"
                elif secret.startswith("$1$"):algorithm="md5crypt"
                elif secret in {"!","*","!!",""}:algorithm="locked-or-no-password-marker"
                tables["linux_accounts.jsonl"].append({"type":"shadow_user","name":parts[0],"path":full_path,"line_number":line_number,"password_hash_present":bool(secret and secret not in {"!","*","!!"}),"password_hash_algorithm":algorithm,"password_hash_length":len(secret),"password_hash_sha256":hashlib.sha256(secret.encode()).hexdigest() if secret else "","last_change_days":parts[2] if len(parts)>2 else "","min_days":parts[3] if len(parts)>3 else "","max_days":parts[4] if len(parts)>4 else "","warn_days":parts[5] if len(parts)>5 else "","inactive_days":parts[6] if len(parts)>6 else "","expire_days":parts[7] if len(parts)>7 else "","manual_next_step":"Linux shadow metadata row. Password hashes are fingerprinted/typed but not duplicated into derived output; controlled cracking must use original evidence with authorization."})
        elif lowered == "etc/sudoers" or lowered.startswith("etc/sudoers.d/"):
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped=line.strip()
                if not stripped or stripped.startswith("#"):continue
                if any(token in stripped for token in ["ALL", "NOPASSWD", "%sudo", "%wheel", "root"]) or re.match(r"^[A-Za-z0-9_%.-]+\s+",stripped):
                    tables["linux_accounts.jsonl"].append({"type":"sudoers_rule","path":full_path,"line_number":line_number,"rule":stripped[:1000],"nopasswd":"NOPASSWD" in stripped,"all_commands":re.search(r"\bALL\b",stripped) is not None,"manual_next_step":"Sudoers rule inventory. Include directives, aliases and nested sudoers.d ordering are not fully expanded; inspect original ordered files before concluding exact privilege scope."})
        elif lowered in {"etc/passwd", "etc/group"}:
            for line in text.splitlines():
                parts = line.split(":")
                if lowered == "etc/passwd" and len(parts) >= 7:
                    tables["linux_accounts.jsonl"].append({"type": "user", "name": parts[0], "uid": parts[2], "gid": parts[3], "home": parts[5], "shell": parts[6], "path": full_path})
                elif lowered == "etc/group" and len(parts) >= 4:
                    tables["linux_accounts.jsonl"].append({"type": "group", "name": parts[0], "gid": parts[2], "members": parts[3], "path": full_path})
        elif lowered in {"etc/fstab", "etc/os-release", "usr/lib/os-release", "etc/ssh/sshd_config", "etc/crontab"} or lowered.startswith("etc/nginx/"):
            if lowered == "etc/fstab":
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    parts = stripped.split()
                    if len(parts) >= 4:
                        tables["linux_config_rows.jsonl"].append({"config_type": "fstab", "path": full_path, "line_number": line_number, "device": parts[0], "mount_point": parts[1], "filesystem": parts[2], "options": parts[3], "raw": stripped})
            elif lowered.endswith("os-release"):
                values = parse_key_value(text)
                for key, value in values.items():
                    tables["linux_config_rows.jsonl"].append({"config_type": "os-release", "path": full_path, "key": key, "value": value, "raw": f"{key}={value}"})
            elif lowered.startswith("etc/nginx/"):
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if "server_name" in stripped or "listen" in stripped or "root" in stripped or "proxy_pass" in stripped:
                        tables["linux_config_rows.jsonl"].append({"config_type": "nginx", "path": full_path, "line_number": line_number, "directive": stripped.split(None, 1)[0] if stripped else "", "value": stripped, "raw": stripped})
            elif lowered == "etc/crontab":
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        tables["linux_persistence.jsonl"].append(cron_row(full_path, line_number, stripped))
            else:
                for line_number, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        tables["linux_config_rows.jsonl"].append({"config_type": "config", "path": full_path, "line_number": line_number, "raw": stripped[:500]})
        elif lowered.startswith("etc/cron") or lowered.startswith("var/spool/cron"):
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    tables["linux_persistence.jsonl"].append(cron_row(full_path, line_number, stripped))
        elif lowered.startswith("etc/config/"):
            tables["linux_openwrt.jsonl"].extend(parse_openwrt_uci(full_path, text))
        elif re.fullmatch(r"var/lib/lxc/[^/]+/config", lowered):
            row = parse_lxc_config(full_path, text)
            tables["linux_virtualization.jsonl"].append(row)
            tables["linux_containers.jsonl"].append({"runtime": "lxc", "name": row.get("name", ""), "hostname": row.get("hostname", ""), "rootfs": row.get("rootfs", ""), "path": full_path})
        elif lowered.startswith(("etc/pve/", "var/lib/pve/")) and lowered.endswith(".conf"):
            row = parse_pve_config(full_path, text)
            if row.get("config"):
                tables["linux_virtualization.jsonl"].append(row)
                tables["linux_containers.jsonl"].append({"runtime": row.get("runtime", "pve"), "name": row.get("name", ""), "vmid": row.get("vmid", ""), "rootfs": row.get("rootfs", ""), "path": full_path})
        elif name.endswith("-json.log") and "/docker/containers/" in lowered:
            container_id=normalized.split("/containers/",1)[-1].split("/",1)[0]
            for line_number,line in enumerate(text.splitlines(),1):
                if line_number>10000:break
                try:event=json.loads(line)
                except Exception:continue
                tables["linux_containers.jsonl"].append({"runtime":"docker","record_type":"docker_container_log","container_id":container_id,"path":full_path,"line_number":line_number,"timestamp":event.get("time",""),"stream":event.get("stream",""),"log":str(event.get("log",""))[:2000],"manual_next_step":"Docker container json-log row. Logs are capped at 10000 rows per file automatically; original -json.log remains authoritative for full output and log rotation reconstruction."})
        elif name == "config.v2.json" and "/docker/containers/" in lowered:
            try:
                config = json.loads(text)
                container_id = normalized.split("/containers/", 1)[-1].split("/", 1)[0]
                state = config.get("State") if isinstance(config.get("State"), dict) else {}
                container_config = config.get("Config") if isinstance(config.get("Config"), dict) else {}
                tables["linux_containers.jsonl"].append({
                    "runtime": "docker",
                    "container_id": container_id,
                    "name": str(config.get("Name", "")).lstrip("/"),
                    "image": container_config.get("Image", config.get("Image", "")),
                    "created": config.get("Created", ""),
                    "cmd": container_config.get("Cmd", ""),
                    "entrypoint": container_config.get("Entrypoint", ""),
                    "env": [redact_secret_assignment(str(item))[0] for item in (container_config.get("Env", []) if isinstance(container_config.get("Env"), list) else [])],
                    "working_dir": container_config.get("WorkingDir", ""),
                    "user": container_config.get("User", ""),
                    "running": state.get("Running", ""),
                    "started_at": state.get("StartedAt", ""),
                    "finished_at": state.get("FinishedAt", ""),
                    "exit_code": state.get("ExitCode", ""),
                    "mounts": config.get("Mounts", []),
                    "path": full_path,
                })
            except json.JSONDecodeError:
                pass
        elif lowered.endswith((".yaml", ".yml")) and name not in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} and "apiversion" in text[:2000].lower():
            for document_index, document in enumerate(load_yaml_documents(text), 1):
                row = parse_kubernetes_document(full_path, document, document_index)
                if row:
                    tables["linux_kubernetes.jsonl"].append(row)
                    if row.get("images"):
                        for image in row["images"]:
                            tables["linux_containers.jsonl"].append({"runtime": "kubernetes", "name": row.get("name", ""), "namespace": row.get("namespace", ""), "kind": row.get("kind", ""), "image": image, "path": full_path})
        elif name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            current_service = ""
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if re.match(r"^\s{2}[A-Za-z0-9_.-]+:\s*$", line):
                    current_service = stripped.rstrip(":")
                    tables["linux_containers.jsonl"].append({"runtime": "docker-compose", "service": current_service, "path": full_path, "line_number": line_number})
                if current_service and any(token in stripped for token in ["image:", "command:", "environment:", "volumes:", "ports:"]):
                    tables["linux_config_rows.jsonl"].append({"config_type": "docker-compose", "path": full_path, "service": current_service, "line_number": line_number, "raw": stripped[:500]})
        elif lowered.startswith("var/www/") and lowered.endswith((".php", ".phtml")):
            auth_assignments = re.findall(r"\$auth\s*=\s*['\"]([^'\"]{3,200})['\"]", text)
            dangerous_calls = sorted({match.group(1) for match in re.finditer(r"\b(system|exec|shell_exec|passthru|eval|assert)\s*\(", text)})
            request_params = sorted(set(re.findall(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]([^'\"]{1,80})['\"]\s*\]", text)))
            webshell_score = len(dangerous_calls) * 2 + len(request_params) + (3 if auth_assignments else 0)
            tables["linux_config_rows.jsonl"].append({
                "config_type": "php_webshell_analysis",
                "path": full_path,
                "auth_values": auth_assignments[:10],
                "request_parameters": request_params[:40],
                "dangerous_calls": dangerous_calls,
                "webshell_score": webshell_score,
                "interesting": webshell_score >= 5,
                "raw_preview": text[:1000],
                "manual_next_step": "Static PHP webshell analysis. Extracted auth/request parameters come directly from source and may be answer-bearing evidence, but include files and runtime input routing are not fully modeled; inspect original PHP before attribution.",
            })
        elif name in {".env", "config.php", "database.php", "wp-config.php"}:
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//")):
                    continue
                if any(token in stripped.upper() for token in ["DB_", "DATABASE", "REDIS", "PASSWORD", "USER", "HOST", "PORT", "SECRET", "KEY"]):
                    safe_raw, secret_meta_row = redact_secret_assignment(stripped[:500])
                    tables["linux_config_rows.jsonl"].append({"config_type": "application_config", "path": full_path, "line_number": line_number, "raw": safe_raw, **secret_meta_row, "manual_next_step": "Application configuration secret assignments are redacted in derived rows; return to original evidence for controlled recovery. Non-secret configuration values remain inline." if secret_meta_row else "Application configuration row."})
        elif lowered.endswith(("my.cnf", "binlog.index", "mysql-bin.index")):
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    tables["linux_config_rows.jsonl"].append({"config_type": "mysql", "path": full_path, "line_number": line_number, "raw": stripped[:500]})
        elif lowered.startswith("var/lib/dpkg/info/") and lowered.endswith((".preinst", ".postinst", ".prerm", ".postrm")):
            script_kind = lowered.rsplit(".", 1)[-1]
            package_name = name.rsplit(".", 1)[0]
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                suspicious = any(token in stripped.lower() for token in ["apt", "dpkg", "systemctl", "service ", "curl", "wget", "bash -c", "/tmp/", "reinstall", "install --reinstall"])
                tables["linux_persistence.jsonl"].append({"type": "dpkg_maintainer_script", "path": full_path, "package": package_name, "script_kind": script_kind, "line_number": line_number, "command": stripped[:800], "suspicious": suspicious, "shutdown_related": any(token in stripped.lower() for token in ["poweroff", "shutdown", "reboot"]), "manual_next_step": "Debian package maintainer script line. preinst/postinst/prerm/postrm execute with package-manager privileges and can re-install or resist removal; inspect the complete script and package ownership rather than judging one shell line alone."})
        elif lowered.endswith(("/.bashrc", "/.profile", "/.zshrc")) or lowered in {"etc/bash.bashrc", "etc/profile"} or lowered.startswith("etc/profile.d/"):
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and any(token in stripped for token in ["export ", "alias ", "curl", "wget", "ssh", "nohup"]):
                    tables["linux_persistence.jsonl"].append({"type": "shell_startup", "path": full_path, "line_number": line_number, "command": stripped[:500], "suspicious": any(token in stripped.lower() for token in ["curl ", "wget ", "bash -c", "base64", "/tmp/"]), "shutdown_related": False})
        elif lowered in {"etc/sysctl.conf", "etc/vsftpd.conf"} or lowered.startswith(("etc/sysctl.d/", "etc/ufw/", "etc/xinetd.d/")):
            config_kind = "sysctl" if "sysctl" in lowered else "ufw_rule" if lowered.startswith("etc/ufw/") else "xinetd_service" if lowered.startswith("etc/xinetd.d/") else "vsftpd"
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                key = ""
                value = ""
                if "=" in stripped:
                    key, value = (part.strip() for part in stripped.split("=", 1))
                elif stripped.startswith(("-A", "-I")):
                    parts = stripped.split()
                    key = parts[1] if len(parts) > 1 else ""
                    value = stripped
                tables["linux_config_rows.jsonl"].append({"config_type": config_kind, "path": full_path, "line_number": line_number, "key": key, "value": value[:500], "raw": stripped[:800], "interesting": any(token in stripped.lower() for token in ["ip_forward", "suid_dumpable", "allow", "disable", "anonymous_enable", "listen", "port"]), "manual_next_step": "Security-relevant service/network configuration row. This inventories active text lines but does not evaluate include ordering or runtime state."})
        elif lowered.startswith("etc/pam.d/"):
            for line_number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split()
                module = next((part for part in parts if part.startswith("pam_") or part.endswith(".so")), "")
                options = [part for part in parts[3:] if "=" in part or part in {"use_authtok", "shadow", "remember"}]
                interesting = any(token in stripped for token in ["pam_pwquality", "pam_cracklib", "minlen", "dcredit", "ucredit", "lcredit", "ocredit", "remember", "sha512", "yescrypt"])
                tables["linux_config_rows.jsonl"].append({"config_type": "pam_policy", "path": full_path, "line_number": line_number, "facility": parts[0] if parts else "", "control": parts[1] if len(parts) > 1 else "", "module": module, "options": options[:40], "raw": stripped[:800], "interesting": interesting, "manual_next_step": "PAM active-line inventory. Included files/control flags can alter effective ordering; inspect the complete /etc/pam.d chain manually before concluding exact password or authentication policy."})
        elif lowered.endswith((".bash_history", ".zsh_history", ".mysql_history", ".python_history", "fish_history", "consolehost_history.txt")):
            lines = text.splitlines()
            if name == "fish_history":
                current_command = ""
                current_line = 0
                fish_time = ""
                for source_line_number, line in enumerate(lines + ["- cmd: __end__"], 1):
                    stripped_line = line.strip()
                    if stripped_line.startswith("- cmd:"):
                        if current_command:
                            command_value = current_command[:500]
                            interesting_fish = any(token in command_value.lower() for token in ["ssh", "mysql", "docker", "kubectl", "curl", "wget", "veracrypt", "cryptsetup", "poweroff", "shutdown"])
                            tables["linux_config_rows.jsonl"].append({"config_type": "shell_history", "path": full_path, "line_number": current_line, "raw": command_value, "command": command_value, "timestamp_utc": fish_time, "interesting": interesting_fish, "manual_next_step": "Fish shell history row parsed from '- cmd' plus 'when' YAML-ish blocks; multiline escaped commands may need original-file manual validation."})
                        if stripped_line == "- cmd: __end__":
                            break
                        current_command = stripped_line[len("- cmd:"):].strip()
                        current_line = source_line_number
                        fish_time = ""
                    elif current_command and stripped_line.startswith("when:"):
                        try:
                            fish_time = datetime.fromtimestamp(int(stripped_line.split(":",1)[1].strip()), tz=timezone.utc).isoformat()
                        except (OverflowError, ValueError):
                            fish_time = ""
                continue
            pending_bash_timestamp = ""
            emitted = 0
            for source_line_number, line in enumerate(lines, 1):
                stripped = line.rstrip("\n")
                if not stripped:
                    continue
                timestamp_utc = ""
                command = stripped
                if name == ".bash_history" and re.fullmatch(r"#\d{9,12}", stripped):
                    pending_bash_timestamp = stripped[1:]
                    continue
                zsh_match = re.match(r"^: (\d{9,12}):(\d+);(.*)$", stripped)
                if zsh_match:
                    timestamp_utc = datetime.fromtimestamp(int(zsh_match.group(1)), tz=timezone.utc).isoformat()
                    command = zsh_match.group(3)
                elif pending_bash_timestamp:
                    try:
                        timestamp_utc = datetime.fromtimestamp(int(pending_bash_timestamp), tz=timezone.utc).isoformat()
                    except (OverflowError, ValueError):
                        timestamp_utc = ""
                    pending_bash_timestamp = ""
                interesting = any(token in command.lower() for token in ["ssh", "mysql", "docker", "kubectl", "curl", "wget", "veracrypt", "cryptsetup", "poweroff", "shutdown"])
                if emitted < 1000:
                    emitted += 1
                    tables["linux_config_rows.jsonl"].append({"config_type": "powershell_history" if name == "consolehost_history.txt" else "shell_history", "path": full_path, "line_number": source_line_number, "raw": stripped[:500], "command": command[:500], "timestamp_utc": timestamp_utc, "interesting": interesting, "manual_next_step": "Linux shell history row. Bash timestamps are only present when HISTTIMEFORMAT was enabled and appear as preceding #epoch lines; zsh extended history uses ': epoch:duration;command'. Untimed rows still preserve original line order."})
    def add_assessment(check: str, severity: str, path: str, line_number: Any, evidence: str, value: str, why: str) -> None:
        tables["linux_security_assessment.jsonl"].append({"record_type": "linux_security_assessment", "check": check, "severity": severity, "path": path, "line_number": line_number, "evidence": evidence[:800], "value": value[:500], "assessment": why, "manual_next_step": "Host-hardening assessment derived from static configuration. It is a risk/persistence lead, not proof of compromise; verify runtime state, include ordering, authorized-user documentation and change timeline before remediation or attribution."})

    service_accounts = {"mysql", "postgres", "redis", "www-data", "nginx", "apache", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "backup", "list", "irc", "gnats", "nobody", "systemd-network", "systemd-resolve", "messagebus", "sshd"}
    for account in tables.get("linux_accounts.jsonl", []):
        if account.get("type") != "user":
            continue
        username = str(account.get("name") or "")
        shell = str(account.get("shell") or "")
        if username != "root" and str(account.get("uid")) == "0":
            add_assessment("uid0-nonroot-account", "critical", account.get("path", ""), "", f"user={username} uid=0", username, "Non-root account with UID 0 has full root-equivalent privileges and is a classic backdoor-account indicator.")
        if username in {".", "..", "...", " "}:
            add_assessment("hidden-backdoor-username", "high", account.get("path", ""), "", f"user={username}", username, "Username visually resembles directory traversal or whitespace and can hide in casual ls/output review.")
        if username in service_accounts and shell.endswith(("/bash", "/sh", "/zsh")):
            add_assessment("service-account-login-shell", "medium", account.get("path", ""), "", f"user={username} shell={shell}", shell, "Service account has an interactive shell, increasing lateral-movement and persistence risk.")

    for config in list(tables.get("linux_config_rows.jsonl", [])):
        path_value = str(config.get("path") or "")
        raw = str(config.get("raw") or config.get("value") or "")
        lowered_raw = raw.lower()
        line_no = config.get("line_number", "")
        if path_value == "/etc/ssh/sshd_config":
            parts = raw.split(None, 1)
            if len(parts) == 2:
                key, value = parts[0].lower(), parts[1].strip()
                if key == "permitrootlogin" and value.lower() in {"yes", "without-password", "prohibit-password"}:
                    add_assessment("ssh-root-login-enabled", "high", path_value, line_no, raw, value, "SSH configuration permits some form of direct root authentication.")
                if key == "permitemptypasswords" and value.lower() == "yes":
                    add_assessment("ssh-empty-passwords-enabled", "critical", path_value, line_no, raw, value, "SSH permits empty passwords, enabling unauthenticated login where account state also permits it.")
                if key == "port":
                    try:
                        port = int(value.split()[0])
                        if port != 22:
                            add_assessment("ssh-nonstandard-port", "medium", path_value, line_no, raw, value, "Additional/nonstandard SSH port may represent legitimate administration or a hidden listener; correlate systemd sockets, firewall rules and documentation.")
                    except ValueError:
                        pass
        if config.get("config_type") == "sysctl":
            key = str(config.get("key") or "").lower()
            value = str(config.get("value") or "")
            if key == "net.ipv4.ip_forward" and value == "1":
                add_assessment("ip-forwarding-enabled", "high", path_value, line_no, raw, value, "IPv4 forwarding can bridge network boundaries and support attacker pivoting.")
            if key == "fs.suid_dumpable" and value not in {"0", ""}:
                add_assessment("suid-core-dumps-enabled", "medium", path_value, line_no, raw, value, "SUID core dumps can expose sensitive process memory/credentials.")
        if config.get("config_type") == "ufw_rule" and raw.lower().startswith(("-a", "-i")) and (" allow" in raw.lower() or "-j accept" in raw.lower()):
            add_assessment("ufw-allow-rule", "medium", path_value, line_no, raw, raw, "Firewall allow rule requires correlation with documented services; attacker-added broad source allow rules are common persistence evidence.")
        if config.get("config_type") == "xinetd_service" and str(config.get("key") or "").lower() == "disable" and str(config.get("value") or "").lower() == "no":
            add_assessment("xinetd-insecure-service-enabled", "high", path_value, line_no, raw, str(config.get("value") or ""), "xinetd service is explicitly enabled; legacy services such as telnet are high-risk remote access surfaces.")
        if config.get("config_type") == "vsftpd":
            key = str(config.get("key") or "").lower()
            value = str(config.get("value") or "").lower()
            if key in {"anonymous_enable", "write_enable"} and value == "yes":
                add_assessment("vsftpd-risky-option", "high", path_value, line_no, raw, value, f"vsftpd option {key}=YES expands unauthenticated or writable file-transfer exposure.")
        if config.get("config_type") == "nginx" and str(config.get("directive") or "") == "user" and "root" in raw:
            add_assessment("nginx-worker-root-user", "medium", path_value, line_no, raw, "root", "Nginx configured with root user rather than an isolated service account.")

    systemd_env_export_dir = output_dir / "linux_systemd_environment_exports"
    for unit_row in tables.get("linux_systemd_units.jsonl", []):
        exec_start = str(unit_row.get("exec_start") or "")
        hidden_exec = bool(re.search(r"/\.[^/\s]+", exec_start))
        if hidden_exec:
            unit_row["suspicious"] = True
            unit_row["hidden_exec_path"] = True
            add_assessment("systemd-hidden-executable-path", "high", str(unit_row.get("path") or ""), 0, exec_start, exec_start, "systemd unit executes a program beneath a hidden dot-directory or dot-file path. This is a common masquerading/persistence lead, not proof by itself.")
        resolved_environment_files = []
        for environment_ref in unit_row.get("environment_files") or []:
            optional = str(environment_ref).startswith("-")
            environment_path_text = str(environment_ref)[1:] if optional else str(environment_ref)
            candidates = []
            if any(char in environment_path_text for char in "*?["):
                candidates = sorted(root_path.glob(environment_path_text.lstrip("/")))[:20]
            else:
                candidates = [root_path / environment_path_text.lstrip("/")]
            file_seen = False
            for candidate in candidates:
                if not candidate.exists() or not candidate.is_file():
                    continue
                file_seen = True
                try:
                    environment_bytes = candidate.read_bytes()[:1024 * 1024]
                    environment_text = environment_bytes.decode("utf-8", "replace")
                except OSError:
                    continue
                systemd_env_export_dir.mkdir(exist_ok=True)
                digest = hashlib.sha256(environment_bytes).hexdigest()
                export_name = safe_rel_path(str(candidate.relative_to(root_path))).replace("/", "__") or candidate.name
                export_path = systemd_env_export_dir / f"{export_name}-{digest[:12]}.env"
                export_path.write_bytes(environment_bytes)
                export_path.chmod(0o600)
                resolved_environment_files.append({"reference": str(environment_ref), "path": "/" + safe_rel_path(str(candidate.relative_to(root_path))), "optional": optional, "sha256": digest, "export_path": str(export_path)})
                for line_number, raw in enumerate(environment_text.splitlines(), 1):
                    stripped = raw.strip()
                    if not stripped or stripped.startswith("#") or "=" not in stripped:
                        continue
                    key, value = stripped.split("=", 1)
                    key = key.strip().removeprefix("export ").strip()
                    value = value.strip().strip('"').strip("'")
                    secret_like = any(token in key.lower() for token in ["key", "secret", "token", "password", "credential", "auth"])
                    tables["linux_config_rows.jsonl"].append({
                        "config_type": "systemd_environment_variable",
                        "path": "/" + safe_rel_path(str(candidate.relative_to(root_path))),
                        "line_number": line_number,
                        "unit": unit_row.get("unit_name", ""),
                        "key": key,
                        "value": "[controlled-export-redacted]" if secret_like else value[:1000],
                        "value_length": len(value),
                        "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
                        "secret_like": secret_like,
                        "controlled_env_export": str(export_path),
                        "interesting": secret_like or bool(re.search(r"(?:flag|ctf)\{[^}]+\}", value, re.I)),
                        "manual_next_step": "systemd EnvironmentFile key/value resolved through the unit reference. Secret-looking values are redacted from row output but preserved byte-for-byte in the controlled .env export; validate optional '-' prefixes, duplicate directives and shell-style quoting before operational use.",
                    })
                    if secret_like or re.search(r"(?:flag|ctf)\{[^}]+\}", value, re.I):
                        add_assessment("systemd-environment-secret", "high", "/" + safe_rel_path(str(candidate.relative_to(root_path))), line_number, stripped[:500], key, "systemd service EnvironmentFile contains a secret/token/key-like value. This can explain beacon authentication or C2 configuration; inspect the controlled export and correlate ExecStart/endpoints.")
            if not file_seen and not optional:
                add_assessment("systemd-missing-environment-file", "medium", str(unit_row.get("path") or ""), 0, str(environment_ref), str(environment_ref), "systemd unit references an EnvironmentFile absent from the acquired root filesystem. It may be outside the evidence scope, deleted, generated at runtime, or intentionally concealed.")
        unit_row["resolved_environment_files"] = resolved_environment_files

    unit_names = {str(row.get("unit_name") or "") for row in tables.get("linux_systemd_units.jsonl", [])}
    for unit_row in tables.get("linux_systemd_units.jsonl", []):
        unit_name = str(unit_row.get("unit_name") or "")
        if not unit_name.endswith(".socket"):
            continue
        activation = str(unit_row.get("socket_service") or unit_row.get("default_activation_service") or "")
        exists = bool(activation and activation in unit_names)
        unit_row["activation_service"] = activation
        unit_row["activation_service_seen"] = exists
        listen_values = " ".join(str(unit_row.get(key) or "") for key in ("listen_stream", "listen_datagram", "listen_fifo"))
        ports = []
        for token in re.findall(r"(?:^|[\s:])(\d{1,5})(?:\s|$)", listen_values):
            try:
                ports.append(int(token))
            except ValueError:
                pass
        unit_row["listen_ports"] = ports
        unit_row["nonstandard_service_port"] = any(port not in {20, 21, 22, 25, 53, 80, 110, 143, 443, 587, 993, 995} for port in ports)
        unit_row["interesting"] = bool((activation and not exists) or unit_row["nonstandard_service_port"])
        unit_row["manual_next_step"] = "systemd socket metadata. Default activation is normally the same basename with .socket changed to .service unless Socket.Service overrides it; a missing service file or nonstandard port is a lead, not proof, because units may be generated or outside scanned roots."
    failed_by_ip: dict[str, int] = {}
    accepted_by_ip: dict[str, int] = {}
    for auth_row in tables.get("linux_auth_events.jsonl", []):
        ip = str(auth_row.get("source_ip") or "")
        if not ip:
            continue
        if auth_row.get("event_type") == "login_failed":
            failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1
        elif auth_row.get("event_type") == "login_success":
            accepted_by_ip[ip] = accepted_by_ip.get(ip, 0) + 1
    for rank, (ip, count) in enumerate(sorted(failed_by_ip.items(), key=lambda item: item[1], reverse=True)[:50], 1):
        tables["linux_auth_events.jsonl"].append({"record_type": "failed_login_source_summary", "source_ip": ip, "failed_count": count, "accepted_count": accepted_by_ip.get(ip, 0), "rank_by_failed_count": rank, "interesting": rank == 1 or count >= 5, "manual_next_step": "Aggregate count of parsed failed SSH authentication events. Rotated logs and unparsed lines may be missing, so corroborate with raw auth.log coverage before declaring the true maximum."})
    hidden_export_dir = output_dir / "linux_hidden_file_exports"
    hidden_count = 0
    copied_hidden = 0
    for hidden_path in sorted(root_path.rglob("*")):
        if hidden_count >= 2000:
            break
        try:
            rel_hidden = hidden_path.relative_to(root_path).as_posix()
        except ValueError:
            continue
        parts = [part for part in rel_hidden.split("/") if part]
        if not parts or ".git" in parts:
            continue
        hidden_parts = [part for part in parts if part.startswith(".") and part not in {".", ".."}]
        if not hidden_parts:
            continue
        hidden_count += 1
        try:
            stat = hidden_path.stat()
        except OSError:
            continue
        export_path = ""
        digest = ""
        preview = ""
        if hidden_path.is_file():
            try:
                with hidden_path.open("rb") as handle:
                    hidden_data = handle.read(min(stat.st_size, 1024 * 1024) + 1)
                digest = hashlib.sha256(hidden_data[:1024 * 1024]).hexdigest()
                if stat.st_size <= 1024 * 1024 and copied_hidden < 200:
                    hidden_export_dir.mkdir(parents=True, exist_ok=True)
                    safe_hidden = re.sub(r"[^A-Za-z0-9_.-]+", "_", rel_hidden)[:180]
                    target = hidden_export_dir / safe_hidden
                    target.write_bytes(hidden_data)
                    export_path = str(target)
                    copied_hidden += 1
                try:
                    decoded = hidden_data[:4096].decode("utf-8")
                    if sum(character.isprintable() or character in "\t\r\n" for character in decoded) / max(1, len(decoded)) > 0.85:
                        preview = decoded[:500]
                except UnicodeDecodeError:
                    pass
            except OSError:
                pass
        tables["linux_hidden_files.jsonl"].append({
            "record_type": "linux_hidden_file",
            "path": "/" + safe_rel_path(rel_hidden),
            "hidden_components": hidden_parts,
            "file_type": "directory" if hidden_path.is_dir() else "file" if hidden_path.is_file() else "other",
            "size_bytes": stat.st_size,
            "mtime_epoch": int(stat.st_mtime),
            "sha256_first_1mib": digest,
            "export_path": export_path,
            "text_preview": preview,
            "manual_next_step": "Hidden dotfile inventory from the reconstructed filesystem tree. Dotfiles are normal in Linux, so use path context and timestamps; exported copies are convenience evidence under linux_hidden_file_exports and original paths remain authoritative.",
        })
    if scan_browser_caches is not None:
        try:
            tables["linux_browser_cache.jsonl"].extend(scan_browser_caches(root_path, output_dir))
        except Exception as exc:
            tables["linux_browser_cache.jsonl"].append({"record_type": "linux_browser_cache_error", "error": str(exc)[:300]})
    if scan_browser_extensions is not None:
        try:
            tables["linux_browser_extensions.jsonl"].extend(scan_browser_extensions(root_path, output_dir))
        except Exception as exc:
            tables["linux_browser_extensions.jsonl"].append({"record_type": "linux_browser_extensions_error", "error": str(exc)[:300]})
    try:
        tables["linux_browser_bookmarks.jsonl"].extend(scan_chromium_bookmarks(root_path) if scan_chromium_bookmarks is not None else [])
    except Exception as exc:
        tables["linux_browser_bookmarks.jsonl"].append({"record_type": "linux_browser_bookmarks_error", "error": str(exc)[:300]})
    if parse_mobile_browser_database is not None:
        browser_names={"history","cookies","login data","web data","places.sqlite","favicons.sqlite","formhistory.sqlite"}
        for candidate in sorted(root_path.rglob("*"))[:50000]:
            if len(tables["linux_browser_sqlite.jsonl"])>20000:break
            if candidate.is_file() and candidate.name.lower() in browser_names:
                try:
                    relative=candidate.relative_to(root_path).as_posix()
                except Exception:relative=candidate.name
                try:
                    browser_rows=parse_mobile_browser_database(candidate,relative)
                    for row in browser_rows:
                        row["linux_browser_source"]=relative
                    tables["linux_browser_sqlite.jsonl"].extend(browser_rows)
                except Exception:
                    continue
    try:
        lastlog=root_path/"var/log/lastlog"
        passwd_path=root_path/"etc/passwd"
        if lastlog.exists() and lastlog.is_file():
            passwd_text=passwd_path.read_text(encoding="utf-8",errors="replace") if passwd_path.exists() else ""
            tables["linux_logins.jsonl"].extend(parse_lastlog_file(lastlog,passwd_text))
    except Exception:
        pass
    leveldb_dirs=[]
    try:
        current_files=list(root_path.rglob("CURRENT"))[:200]
    except Exception:
        current_files=[]
    for current in current_files:
        directory=current.parent
        if not directory.is_dir() or directory in leveldb_dirs:continue
        try:
            children=list(directory.iterdir())
            if not any(child.name.startswith("MANIFEST-") or child.suffix in {".log",".ldb",".sst"} for child in children):continue
            relative=directory.relative_to(root_path).as_posix()
            size=sum(child.stat().st_size for child in children if child.is_file())
            lowered=relative.lower()
            application="discord" if "discord" in lowered else "chrome/chromium/electron" if any(token in lowered for token in ["chrome","chromium","electron"]) else "firefox" if "firefox" in lowered else "unknown-application"
            context="local_storage" if "local storage" in lowered else "session_storage" if "session storage" in lowered else "indexeddb" if "indexeddb" in lowered else "raw_leveldb"
            tables["linux_leveldb_inventory.jsonl"].append({"record_type":"linux_leveldb_directory","path":"/"+relative,"application_hint":application,"storage_context":context,"file_count":sum(1 for child in children if child.is_file()),"size_bytes":size,"log_files":[child.name for child in children if child.suffix==".log"][:20],"ldb_files":sum(1 for child in children if child.suffix in {".ldb",".sst"}),"manual_next_step":"LevelDB directory inventoried for manual/deep parsing. ccl_chromium_reader semantic parsing is available in the Windows artifact worker environment; this Linux inventory preserves path/context/file provenance for Discord/Electron/Chrome Local Storage, Session Storage and IndexedDB handoff."})
            leveldb_dirs.append(directory)
        except OSError:
            continue
    try:
        output_dir.mkdir(parents=True,exist_ok=True)
        leveldb_python=venv_python("windows-artifacts")
        if leveldb_python and leveldb_dirs:
            worker=Path(__file__).with_name("leveldb_worker.py")
            result_path=output_dir/"leveldb_worker_results.json"
            proc=subprocess.run([str(leveldb_python),str(worker),str(root_path),str(output_dir),str(result_path)],capture_output=True,text=True,timeout=180)
            if result_path.exists():
                try:
                    worker_result=json.loads(result_path.read_text(encoding="utf-8"))
                    tables["linux_leveldb_records.jsonl"].extend(worker_result.get("rows") or [])
                    for error in (worker_result.get("errors") or [])[:100]:
                        tables["linux_leveldb_records.jsonl"].append({"record_type":"linux_leveldb_parse_error",**error,"manual_next_step":"LevelDB semantic/raw parsing reported an error; inventory row remains available for manual return-to-evidence."})
                except Exception as exc:
                    tables["linux_leveldb_records.jsonl"].append({"record_type":"linux_leveldb_worker_error","error":str(exc)[:300]})
            elif proc.returncode:
                tables["linux_leveldb_records.jsonl"].append({"record_type":"linux_leveldb_worker_error","error":(proc.stderr or proc.stdout)[:400]})
    except Exception as exc:
        tables["linux_leveldb_records.jsonl"].append({"record_type":"linux_leveldb_worker_error","error":str(exc)[:300]})
    journal_files=[]
    for candidate in sorted(root_path.rglob("*.journal"))[:200]:
        if candidate.is_file():
            journal_files.append(candidate)
    for journal_path in journal_files:
        try:
            relative=journal_path.relative_to(root_path).as_posix()
        except Exception:
            relative=journal_path.name
        try:
            proc=subprocess.run(["journalctl","--file",str(journal_path),"-o","json","--no-pager","-n","5000"],capture_output=True,text=True,timeout=30,errors="replace")
            parsed=0
            for line in proc.stdout.splitlines():
                if parsed>=5000:break
                try:entry=json.loads(line)
                except Exception:continue
                parsed+=1
                timestamp=""
                realtime=entry.get("__REALTIME_TIMESTAMP")
                try:timestamp=datetime.fromtimestamp(int(realtime)/1_000_000,tz=timezone.utc).isoformat()
                except Exception:pass
                tables["linux_journal.jsonl"].append({"record_type":"systemd_journal_entry","journal_file":relative,"timestamp_utc":timestamp,"boot_id":entry.get("_BOOT_ID",""),"priority":entry.get("PRIORITY",""),"unit":entry.get("_SYSTEMD_UNIT") or entry.get("UNIT") or entry.get("_SYSTEMD_USER_UNIT") or "","service":entry.get("_COMM",""),"pid":entry.get("_PID",""),"uid":entry.get("_UID",""),"hostname":entry.get("_HOSTNAME",""),"message":str(entry.get("MESSAGE",""))[:2000],"executable":entry.get("_EXE",""),"command_line":str(entry.get("_CMDLINE",""))[:1000],"manual_next_step":"systemd journal entry decoded read-only with journalctl --file. Only the most recent 5000 entries per file are parsed automatically; original .journal path remains authoritative for full timeline/manual export."})
            if proc.returncode and parsed==0:
                tables["linux_journal.jsonl"].append({"record_type":"systemd_journal_error","journal_file":relative,"error":(proc.stderr or proc.stdout)[:400],"manual_next_step":"journalctl could not decode this journal file; retain it for version-matched systemd analysis."})
        except Exception as exc:
            tables["linux_journal.jsonl"].append({"record_type":"systemd_journal_error","journal_file":relative,"error":str(exc)[:400]})
    tables["linux_browser_behavior.jsonl"].extend(linux_browser_behavior_rows(tables.get("linux_browser_sqlite.jsonl", [])))
    tables["linux_server_indicators.jsonl"].append({**indicators, "root_path": str(root_path)})
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_counts={filename.removesuffix(".jsonl"):len(rows) for filename,rows in tables.items() if rows}
    review_rows=[]
    for filename in ("linux_security_assessment.jsonl","linux_hidden_files.jsonl","linux_config_rows.jsonl","linux_audit.jsonl","linux_ssh.jsonl","linux_journal.jsonl","linux_persistence.jsonl","linux_authlog.jsonl","linux_browser_sqlite.jsonl","linux_browser_cache.jsonl","linux_browser_bookmarks.jsonl"):
        for row in tables.get(filename,[]):
            text_value=row.get("command") or row.get("message") or row.get("raw") or row.get("url") or row.get("title") or row.get("value") or ""
            interesting=row.get("interesting") or row.get("suspicious") or row.get("answer_candidate") or any(token in str(text_value).lower() for token in ["curl ","wget ","ssh ","base64","nc ","chmod +x","kubectl","docker ","veracrypt","cryptsetup"])
            if interesting or len(review_rows)<30:
                review_rows.append({"table":filename.removesuffix(".jsonl"),"timestamp_utc":row.get("timestamp_utc") or row.get("visit_time_utc") or row.get("last_visit_time_utc") or "","path":row.get("path") or row.get("journal_file") or row.get("database") or row.get("source_file") or "","summary":str(text_value)[:500],"record_type":row.get("record_type") or row.get("config_type") or ""})
    review_rows=review_rows[:300]
    handoff_payload={"evidence_root":str(root_path),"artifact_counts":artifact_counts,"review_rows":review_rows,"notes":"JSONL files beside this handoff are primary row-level evidence. Original config/log/database paths are preserved in rows for manual return-to-evidence."}
    (output_dir/"linux_analyst_handoff.json").write_text(json.dumps(handoff_payload,ensure_ascii=False,indent=2),encoding="utf-8")
    lines=["# Linux analyst handoff","","## Artifact counts"]
    for table,count in sorted(artifact_counts.items()):
        lines.append(f"- `{table}` — `{count}` rows")
    lines.extend(["","## High-value review rows"])
    for row in review_rows[:120]:
        lines.append(f"- `{row['table']}` `{row['timestamp_utc']}` `{row['path']}` — `{row['summary']}`")
    lines.extend(["","## Manual continuation notes","","- Shell/PowerShell history timestamps depend on shell configuration; untimed rows preserve original line order.", "- Hidden-file copies under `linux_hidden_file_exports/` are convenience exports for small files; original reconstructed paths remain authoritative.", "- PAM rows inventory active lines but do not expand include/control semantics.", "- Security assessment rows are hardening/persistence leads, not compromise proof; verify authorized configuration and runtime state.","- auditd `serial` values group syscall/process/EXECVE records into one event.","- systemd journals are parsed read-only and capped per file; original `.journal` remains authoritative.","- Browser rows use browser-specific epoch conventions documented in each row; validate before attribution."])
    (output_dir/"linux_analyst_handoff.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    tables["linux_artifact_sources.jsonl"].append({"path":str(output_dir/"linux_analyst_handoff.md"),"kind":"analyst_handoff","size_bytes":(output_dir/"linux_analyst_handoff.md").stat().st_size})
    tables["linux_artifact_sources.jsonl"].append({"path":str(output_dir/"linux_analyst_handoff.json"),"kind":"analyst_handoff","size_bytes":(output_dir/"linux_analyst_handoff.json").stat().st_size})
    counts = {}
    for filename, rows in tables.items():
        write_jsonl(output_dir / filename, rows)
        counts[filename.removesuffix(".jsonl")] = len(rows)
    summary = {"status": "completed", **indicators, **counts}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def ingest_linux_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for filename, (artifact_type, name) in LINUX_TABLES.items():
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as table_file:
            row_count = sum(1 for line in table_file if line.strip())
        if not row_count and filename != "linux_server_indicators.jsonl":
            continue
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "linux-artifacts", name, row_count, str(table_path), utc_now(), json.dumps({"source_table": str(table_path)}, ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}


def latest_disk_rows(conn, evidence_id: int) -> list[dict[str, Any]]:
    row = conn.execute("SELECT storage_path FROM artifacts WHERE evidence_id=? AND artifact_type='disk_files' ORDER BY id DESC LIMIT 1", (evidence_id,)).fetchone()
    if not row:
        return []
    path = Path(row["storage_path"])
    if not path.exists():
        return []
    output = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                output.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return output


def extract_linux_files_from_disk(case_path: str, evidence_id: int, staging: Path, max_files: int = 300, max_file_bytes: int = 10 * 1024 * 1024) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    rows = latest_disk_rows(conn, evidence_id)
    if not rows:
        scan_disk_image(case_path, evidence_id)
        rows = latest_disk_rows(conn, evidence_id)
    candidates = []
    for row in rows:
        if row.get("entry_type") != "file":
            continue
        normalized = safe_rel_path(str(row.get("path") or ""))
        if is_linux_candidate(normalized):
            candidates.append({"inode": str(row.get("inode") or ""), "offset": int(row.get("partition_offset") or 0), "path": normalized})
        if len(candidates) >= max_files:
            break
    if not candidates:
        return {"candidate_files": 0, "staging": str(staging)}
    staging.mkdir(parents=True, exist_ok=True)
    commands = []
    for index, item in enumerate(candidates):
        target = staging / item["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        container_target = f"/output/{item['path']}"
        commands.append(f"mkdir -p {shlex.quote(str(Path(container_target).parent))}")
        commands.append(f"(icat -o {item['offset']} {shlex.quote(evidence_container_path(evidence_path))} {shlex.quote(item['inode'])} 2>/dev/null || true) | head -c {max_file_bytes} > {shlex.quote(container_target)}")
    script = staging / "extract-linux.sh"
    script.write_text("set -u\n" + "\n".join(commands) + "\n", encoding="utf-8")
    command = [
        "docker", "run", "--rm",
        "-v", f"{evidence_path.parent}:/evidence:ro",
        "-v", f"{staging}:/output",
        sleuthkit_image(),
        "sh", "/output/extract-linux.sh",
    ]
    completed = subprocess.run(command, text=True, capture_output=True, timeout=1800)
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "Linux artifact 批量提取失败")[-1500:])
    return {"candidate_files": len(candidates), "staging": str(staging)}


def run_linux_artifact_scan(case_path: str, evidence_id: int, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "linux:artifact_scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="扫描 Linux/服务器 artifact")
    try:
        if evidence_path.is_dir():
            scan_root = evidence_path
            extraction = {"candidate_files": 0, "staging": str(scan_root)}
        else:
            staging = root / "tmp" / f"linux-artifacts-{evidence_id}"
            extraction = extract_linux_files_from_disk(case_path, evidence_id, staging)
            scan_root = staging
        update_job(conn, job_id, status="running", progress=45, message="解析 systemd/auth/nginx/fstab/持久化")
        summary = scan_linux_root(scan_root, output_dir)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Linux artifact 解析失败", error=str(exc)[-3000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-3000:]}
    ingestion = ingest_linux_outputs(conn, case_id, evidence_id, job_id, output_dir)
    result = {"output_dir": str(output_dir), "summary": summary, "extraction": extraction, **ingestion}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，systemd {summary.get('linux_systemd_units', 0)} 行，认证 {summary.get('linux_auth_events', 0)} 行", result=result)
    audit(conn, "linux.scan_artifacts", {"job_id": job_id, "rows": ingestion["total_rows"], "candidate_files": summary.get("candidate_files", 0)})
    return {"job_id": job_id, "status": "completed", **result}
