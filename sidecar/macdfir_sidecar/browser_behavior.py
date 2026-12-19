from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def parse_browser_timestamp(value: Any) -> float | None:
    if value in {None, ""}:
        return None
    try:
        if isinstance(value, (int, float)):
            return float(value)
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        return datetime.fromisoformat(text).timestamp()
    except Exception:
        return None


def browser_host(value: str) -> str:
    try:
        return (urlparse(str(value or "")).hostname or "").lower().strip(".")
    except Exception:
        return ""


def base_browser_domain(host: str) -> str:
    host = str(host or "").lower().strip(".")
    if not host:
        return ""
    if re.fullmatch(r"[0-9a-fA-F:.]+", host) and ":" in host:
        return host
    parts = host.split(".")
    if len(parts) <= 2 or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        return host
    return ".".join(parts[-2:])


def cookie_class(row: dict[str, Any]) -> str:
    name = str(row.get("name") or "").lower()
    host = str(row.get("host_key") or "").lower()
    combined = name + " " + host
    if any(token in combined for token in ("session", "sess", "jwt", "auth", "token", "sid", "csrf", "xsrf")):
        return "auth_or_session"
    if any(token in combined for token in ("_ga", "_gid", "analytics", "utm", "amplitude", "mixpanel")):
        return "analytics"
    if any(token in combined for token in ("ads", "doubleclick", "facebook", "fbp", "tracking", "tracker", "advert")):
        return "tracking_or_advertising"
    if any(token in combined for token in ("preference", "theme", "lang", "locale", "consent")):
        return "preference_or_consent"
    return "unknown_or_application"


def load_jsonl_rows(path: Path, limit: int = 200000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if len(rows) >= limit:
                    break
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        pass
    return rows


def analyze_browser_behavior(history_rows: list[dict[str, Any]], download_rows: list[dict[str, Any]], cookie_rows: list[dict[str, Any]], max_rows: int = 2000) -> list[dict[str, Any]]:
    """Cross-correlate browser artifacts into risk and anti-forensic behavior rows."""
    output: list[dict[str, Any]] = []
    now_epoch = datetime.now(timezone.utc).timestamp()
    history_domains: set[str] = set()
    history_hosts: set[str] = set()
    visits_by_host: dict[str, list[tuple[float, dict[str, Any]]]] = {}
    paste_sites = {"pastebin.com", "hastebin.com", "rentry.co", "paste.ee", "controlc.com"}
    share_sites = {"filebin.net", "file.io", "gofile.io", "mega.nz", "anonfiles.com", "transfer.sh"}
    microsoft_identity_cookie_names = {"estsauth", "estsauthpersistent", "estsauthlight", "signinstatecookie", "mosauth", "ccstate"}
    google_identity_cookie_names = {"sid", "ssid", "hsid", "apisid", "sapisid", "__secure-1psid", "__secure-3psid"}
    github_identity_cookie_names = {"_gh_sess", "user_session"}

    for row in history_rows:
        url = str(row.get("url") or "")
        host = browser_host(url)
        domain = base_browser_domain(host)
        if host:
            history_hosts.add(host)
            history_domains.add(domain)
        epoch = parse_browser_timestamp(row.get("timestamp"))
        if host and epoch is not None:
            visits_by_host.setdefault(host, []).append((epoch, row))

    for row in cookie_rows[:max_rows]:
        host = str(row.get("host_key") or "").lower().lstrip(".")
        domain = base_browser_domain(host)
        expires_epoch = parse_browser_timestamp(row.get("expires"))
        expired = expires_epoch is not None and expires_epoch < now_epoch
        risk = 0
        reasons = []
        if expired:
            risk += 10
            reasons.append("expired cookie remains in browser store")
        if row.get("is_secure") in {0, "0", False, ""}:
            risk += 10
            reasons.append("Secure flag missing")
        if host and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            risk += 25
            reasons.append("cookie set by bare IP host")
        if domain and domain not in history_domains:
            risk += 20
            reasons.append("no surviving history visit for cookie domain")
        classification = cookie_class(row)
        cookie_name = str(row.get("name") or "")
        cookie_name_lower = cookie_name.lower()
        identity_provider = ""
        if cookie_name_lower in microsoft_identity_cookie_names or any(host.endswith(domain) for domain in ("login.microsoftonline.com", "login.live.com", "microsoftonline.com")):
            identity_provider = "microsoft_entra"
        elif cookie_name_lower in google_identity_cookie_names or host.endswith("google.com"):
            identity_provider = "google"
        elif cookie_name_lower in github_identity_cookie_names or host.endswith("github.com"):
            identity_provider = "github"
        if identity_provider and classification == "auth_or_session":
            output.append({
                "kind": "browser_anomaly",
                "anomaly": "identity_session_cookie_present",
                "severity": "critical" if row.get("encrypted_base64") else "high",
                "identity_provider": identity_provider,
                "domain": domain,
                "host_key": row.get("host_key", ""),
                "cookie_name": cookie_name,
                "encrypted": bool(row.get("encrypted_base64")),
                "plaintext_value_present": bool(row.get("value_preview") or row.get("value_present")),
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Identity session cookies are high-value theft/forgery evidence. Do not treat presence as compromise by itself: preserve encrypted bytes/hash, decrypt only in controlled output when DPAPI keys are available, compare expiry/last access with cloud sign-in/session telemetry and revoke server-side sessions if theft is corroborated.",
            })
        if len(output) < max_rows:
            output.append({
                "kind": "browser_cookie_classification",
                "browser": row.get("browser", ""),
                "host_key": row.get("host_key", ""),
                "domain": domain,
                "name": row.get("name", ""),
                "cookie_class": classification,
                "expired": expired,
                "risk_score": min(100, risk),
                "risk_reasons": reasons,
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Pivot from this cookie to the matching browser history, LevelDB localStorage, cache and credential artifacts; encrypted values are intentionally preserved rather than inferred.",
            })
        if domain and domain not in history_domains:
            output.append({
                "kind": "browser_anomaly",
                "anomaly": "history_cleared_cookies_survive",
                "severity": "critical" if classification == "auth_or_session" else "high",
                "domain": domain,
                "host_key": row.get("host_key", ""),
                "cookie_class": classification,
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Treat the cookie as a surviving pivot for deleted or cleared browsing history; correlate cache, localStorage, downloads, bookmarks and synchronous browser-session records for the same domain.",
            })
        elif expired:
            output.append({
                "kind": "browser_anomaly",
                "anomaly": "zombie_cookie",
                "severity": "low",
                "domain": domain,
                "host_key": row.get("host_key", ""),
                "cookie_class": classification,
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Expired cookies can establish historical account/service usage even when current history is sparse.",
            })

    for host, visits in sorted(visits_by_host.items()):
        visits.sort(key=lambda item: item[0])
        best_count = 0
        best_window: tuple[float, float] | None = None
        left = 0
        for right, (epoch, _row) in enumerate(visits):
            while epoch - visits[left][0] > 300:
                left += 1
            count = right - left + 1
            if count > best_count:
                best_count = count
                best_window = (visits[left][0], epoch)
        if best_count >= 8 and best_window is not None:
            sample = next((row for epoch, row in visits if epoch == best_window[1]), {})
            output.append({
                "kind": "browser_anomaly",
                "anomaly": "burst_activity",
                "severity": "moderate",
                "host": host,
                "domain": base_browser_domain(host),
                "visit_count_5min": best_count,
                "window_start": datetime.fromtimestamp(best_window[0], timezone.utc).isoformat(),
                "window_end": datetime.fromtimestamp(best_window[1], timezone.utc).isoformat(),
                "sample_url": sample.get("url", ""),
                "source_file": sample.get("source_file", ""),
                "manual_next_step": "Review the five-minute burst as a possible automated download, brute-force, OAuth callback, or scripted browsing sequence; pivot into exact visit rows and downloads in the same window.",
            })

    for row in history_rows[:max_rows * 2]:
        url = str(row.get("url") or "")
        host = browser_host(url)
        domain = base_browser_domain(host)
        score = 0
        reasons = []
        if url.lower().startswith("http://") and host not in {"localhost", "127.0.0.1"}:
            score += 20
            reasons.append("plaintext HTTP")
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            score += 25
            reasons.append("bare IP host")
        if domain in paste_sites:
            score += 30
            reasons.append("paste/exfiltration text-sharing site")
        if domain in share_sites:
            score += 30
            reasons.append("ephemeral file-sharing site")
        epoch = parse_browser_timestamp(row.get("timestamp"))
        if epoch is not None:
            hour = datetime.fromtimestamp(epoch, timezone.utc).hour
            if hour >= 23 or hour < 5:
                score += 15
                reasons.append("visit during 23:00-05:00 UTC")
        if domain and domain not in history_domains:
            score += 25
            reasons.append("domain absent from aggregate surviving history")
        if row.get("typed_count") not in {None, "", 0, "0"} and score >= 31:
            score += 10
            reasons.append("typed/direct URL")
        if score >= 31 and len(output) < max_rows:
            output.append({
                "kind": "browser_history_risk",
                "browser": row.get("browser", ""),
                "timestamp": row.get("timestamp", ""),
                "url": url,
                "title": row.get("title", ""),
                "host": host,
                "domain": domain,
                "risk_score": min(100, score),
                "risk_reasons": reasons,
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Open the original history row and correlate same-domain cookies, cache objects, downloads and LevelDB storage before treating the URL as malicious.",
            })

    executable_exts = {".exe", ".msi", ".ps1", ".bat", ".cmd", ".sh", ".dmg", ".apk", ".jar", ".scr"}
    archive_exts = {".zip", ".rar", ".7z", ".tar", ".gz"}
    for row in download_rows[:max_rows]:
        url = str(row.get("url") or row.get("tab_url") or row.get("download_url") or "")
        target_path = str(row.get("target_path") or row.get("full_path") or row.get("current_path") or "")
        host = browser_host(url)
        domain = base_browser_domain(host)
        score = 0
        reasons = []
        if domain and domain not in history_domains:
            score += 30
            reasons.append("download source domain absent from surviving history")
        suffix = Path(target_path or url.split("?", 1)[0]).suffix.lower()
        if suffix in executable_exts:
            score += 20
            reasons.append("executable/script download type")
        elif suffix in archive_exts:
            score += 10
            reasons.append("archive download type")
        if str(row.get("danger_type") or "") not in {"", "0", "None"}:
            score += 20
            reasons.append("browser danger_type flag set")
        if score >= 30:
            output.append({
                "kind": "browser_download_risk",
                "browser": row.get("browser", ""),
                "url": url,
                "target_path": target_path,
                "host": host,
                "domain": domain,
                "risk_score": min(100, score),
                "risk_reasons": reasons,
                "source_file": row.get("source_file", ""),
                "manual_next_step": "Recover the downloaded file if present, hash it, scan/archive-extract it, then correlate the source domain with deleted-history cookie and cache evidence.",
            })
    severity_rank = {"critical": 0, "high": 1, "moderate": 2, "low": 3}
    output.sort(key=lambda row: (severity_rank.get(str(row.get("severity") or ""), 4), -int(row.get("risk_score") or 0), str(row.get("domain") or row.get("host") or "")))
    return output[:max_rows]


def analyze_browser_behavior_files(output_paths: dict[str, Path], max_rows: int = 2000) -> list[dict[str, Any]]:
    return analyze_browser_behavior(
        load_jsonl_rows(output_paths.get("browser", Path()), limit=80000),
        load_jsonl_rows(output_paths.get("downloads", Path()), limit=50000),
        load_jsonl_rows(output_paths.get("cookies", Path()), limit=50000),
        max_rows=max_rows,
    )

