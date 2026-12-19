"""Microsoft Teams IndexedDB semantic forensic analysis.

Normalizes Teams v1/v2 replychains, people/buddylist contacts, meetings,
messages, calls and reactions extracted from Chromium/Electron IndexedDB.
Parsing logic is independently reimplemented from the publicly documented
Forensics.im schema (MIT-licensed reference project by Alexander Bilz), with
MacDFIR provenance, deduplication and analyst-handoff outputs.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


class TextAndLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            for key, value in attrs:
                if key.lower() == "href" and value:
                    self.links.append(value)

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_entityref(self, name: str) -> None:
        self.parts.append(html.unescape(f"&{name};"))


def strip_html(value: str) -> tuple[str, list[str]]:
    parser = TextAndLinks()
    try:
        parser.feed(value or "")
        text = "".join(parser.parts)
    except Exception:
        text = re.sub(r"<[^>]+>", " ", value or "")
    text = html.unescape(re.sub(r"\s+", " ", text)).strip()
    return text, sorted(set(parser.links))


def decode_jsonish(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return decode_jsonish(json.loads(stripped), depth + 1)
            except Exception:
                return value
        return value
    if isinstance(value, dict):
        return {str(key): decode_jsonish(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [decode_jsonish(item, depth + 1) for item in value]
    return value


def iso_timestamp(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 10_000_000_000:
            number /= 1000
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except Exception:
            return ""
    text = str(value).strip()
    if not text:
        return ""
    if re.fullmatch(r"\d{12,16}(?:\.\d+)?", text):
        return iso_timestamp(float(text))
    try:
        normalized = text.replace("Z", "+00:00")
        # Teams may emit seven fractional digits; Python accepts at most six.
        normalized = re.sub(r"(\.\d{6})\d+", r"\1", normalized)
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return text


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def get_any(row: dict[str, Any], names: list[str], default: Any = None) -> Any:
    for name in names:
        if name in row and row[name] not in (None, ""):
            return row[name]
    lower = {str(key).lower(): key for key in row}
    for name in names:
        key = lower.get(name.lower())
        if key is not None and row[key] not in (None, ""):
            return row[key]
    return default


def source_meta(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "origin_file": record.get("origin_file", ""),
        "leveldb_path": record.get("leveldb_path", ""),
        "object_store": record.get("object_store") or record.get("store", ""),
        "leveldb_sequence": record.get("sequence", ""),
        "leveldb_deleted": bool(record.get("deleted", False)),
    }


def normalize_input_record(row: dict[str, Any]) -> dict[str, Any]:
    if "store" in row or "value" in row:
        full_path = row.get("full_value_export_path")
        if full_path and Path(str(full_path)).is_file():
            try:
                row = dict(row)
                row["value"] = json.loads(Path(str(full_path)).read_text(encoding="utf-8"))
            except Exception:
                pass
        return row
    value = row.get("value")
    full_path = row.get("full_value_export_path")
    if full_path and Path(str(full_path)).is_file():
        try:
            value = json.loads(Path(str(full_path)).read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "origin_file": row.get("origin_file") or row.get("leveldb_path", ""),
        "store": row.get("object_store") or row.get("store", ""),
        "value": value,
        "leveldb_path": row.get("leveldb_path", ""),
        "sequence": row.get("sequence", ""),
        "deleted": row.get("deleted", False),
    }


def identify_version(replychains: list[dict[str, Any]]) -> str:
    for record in replychains:
        value = record.get("value") or {}
        if isinstance(value, dict):
            if value.get("messages"):
                return "v1"
            if value.get("messageMap"):
                return "v2"
    return "unknown"


def parse_people(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        value = record.get("value") or {}
        candidates: list[dict[str, Any]] = []
        if isinstance(value, dict) and value.get("mri"):
            candidates.append(value)
        if isinstance(value, dict):
            for buddy in value.get("buddies") or []:
                if isinstance(buddy, dict):
                    candidates.append(buddy)
        for contact in candidates:
            mri = str(contact.get("mri") or "")
            key = mri or json.dumps(contact, sort_keys=True, default=str)
            if not mri or key in seen:
                continue
            seen.add(key)
            rows.append({
                "kind": "teams_contact",
                "severity": "info",
                "display_name": contact.get("displayName") or contact.get("display_name") or "",
                "email": contact.get("email") or "",
                "mri": mri,
                "user_principal_name": contact.get("userPrincipalName") or contact.get("user_principal_name") or "",
                "raw_contact": contact,
                **source_meta(record),
                "answer_candidate": contact.get("userPrincipalName") or contact.get("email") or contact.get("displayName") or mri,
                "manual_next_step": "Use MRI/UPN/display name to attribute message creator IDs and correlate with Entra/local account evidence. Presence in the cache is not proof of recent communication by itself.",
            })
    return rows


def parse_meetings(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        value = record.get("value") or {}
        if not isinstance(value, dict) or value.get("type") != "Meeting":
            continue
        thread_properties = decode_jsonish(value.get("threadProperties") or {})
        if not isinstance(thread_properties, dict) or "meeting" not in thread_properties:
            continue
        meeting_id = str(value.get("id") or value.get("cachedDeduplicationKey") or "")
        if meeting_id in seen:
            continue
        seen.add(meeting_id)
        rows.append({
            "kind": "teams_meeting",
            "severity": "medium",
            "timestamp": iso_timestamp(value.get("clientUpdateTime")),
            "meeting_id": meeting_id,
            "members": value.get("members") or [],
            "thread_properties": thread_properties,
            "meeting_url": thread_properties.get("meeting", {}).get("joinUrl") if isinstance(thread_properties.get("meeting"), dict) else thread_properties.get("meeting", ""),
            "raw_meeting": value,
            **source_meta(record),
            "answer_candidate": meeting_id,
            "manual_next_step": "Correlate meeting id/join URL/member MRIs with messages and call records. Cached meeting metadata proves presence in local client state, not necessarily attendance for the full meeting.",
        })
    return rows


def extract_attachments(message: dict[str, Any], properties: dict[str, Any]) -> tuple[list[Any], list[str]]:
    attachments = message.get("attachments") or []
    if not isinstance(attachments, list):
        attachments = [attachments]
    links: list[str] = []
    for key in ["links", "urls", "files", "fileShare", "card"]:
        value = properties.get(key)
        if value:
            attachments.append({"property": key, "value": value})
    serialized = json.dumps({"attachments": attachments, "properties": properties}, ensure_ascii=False, default=str)
    links.extend(URL_RE.findall(serialized))
    return attachments[:100], sorted(set(links))[:100]


def parse_messages(records: list[dict[str, Any]], version: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        chain = record.get("value") or {}
        if not isinstance(chain, dict):
            continue
        message_map = chain.get("messages") if version == "v1" else chain.get("messageMap") if version == "v2" else chain.get("messages") or chain.get("messageMap")
        if not isinstance(message_map, dict):
            continue
        for message_key, message in message_map.items():
            if not isinstance(message, dict):
                continue
            message_type = message.get("messagetype") or message.get("messageType") or ""
            if message_type not in {"RichText/Html", "Text"}:
                continue
            properties = decode_jsonish(message.get("properties") or {})
            if not isinstance(properties, dict):
                properties = {"raw_properties": properties}
            if version == "v2":
                dedupe_key = message.get("dedupeKey")
                clientmessageid = message.get("clientMessageId")
                compose = message.get("clientArrivalTime")
                created = message.get("clientArrivalTime")
                is_from_me = message.get("isSentByCurrentUser")
            else:
                dedupe_key = message.get("cachedDeduplicationKey")
                clientmessageid = message.get("clientmessageid")
                compose = message.get("composetime")
                created = message.get("createdTime")
                is_from_me = message.get("isFromMe")
            content_html = str(message.get("content") or "")
            content_text, html_links = strip_html(content_html)
            hydrated = str(message.get("hydratedContent") or "")
            if not content_text and hydrated:
                content_text, hydrated_links = strip_html(hydrated)
                html_links.extend(hydrated_links)
            attachments, property_links = extract_attachments(message, properties)
            links = sorted(set(html_links + property_links))[:100]
            creator_profile = message.get("creatorProfile") or {}
            if not isinstance(creator_profile, dict):
                creator_profile = {"raw": creator_profile}
            key = str(dedupe_key or clientmessageid or message_key or sha256_text(json.dumps(message, sort_keys=True, default=str)))
            if key in seen:
                continue
            seen.add(key)
            record_type = "message"
            if "call-log" in properties:
                record_type = "call"
            elif "activity" in properties:
                record_type = "reaction"
            call_log = properties.get("call-log") if isinstance(properties.get("call-log"), dict) else {}
            activity = properties.get("activity") if isinstance(properties.get("activity"), (dict, str)) else properties.get("activity")
            timestamp = iso_timestamp(compose) or iso_timestamp(created) or iso_timestamp(message.get("clientArrivalTime"))
            base = {
                "timestamp": timestamp,
                "client_arrival_time": iso_timestamp(message.get("clientArrivalTime")),
                "created_time": iso_timestamp(created),
                "message_key": str(message_key),
                "dedupe_key": str(dedupe_key or ""),
                "client_message_id": str(clientmessageid or ""),
                "conversation_id": str(message.get("conversationId") or chain.get("conversationId") or ""),
                "creator": str(message.get("creator") or ""),
                "creator_profile": creator_profile,
                "creator_display_name": creator_profile.get("displayName") or creator_profile.get("fullName") or creator_profile.get("givenName") or "",
                "creator_upn": creator_profile.get("userPrincipalName") or creator_profile.get("upn") or creator_profile.get("email") or "",
                "is_from_me": bool(is_from_me),
                "direction": "outgoing" if is_from_me else "incoming",
                "message_type": message_type,
                "content_html": content_html[:20000],
                "content_text": content_text[:20000],
                "hydrated_content": hydrated[:20000],
                "attachments": attachments,
                "links": links,
                "email_indicators": sorted(set(EMAIL_RE.findall(content_text + "\n" + json.dumps(creator_profile, default=str))))[:30],
                "properties": properties,
                "raw_message": message,
                **source_meta(record),
                "manual_next_step": "Validate sender attribution by joining creator MRI with contacts/creatorProfile, then inspect the raw HTML/properties and conversation id. IndexedDB cache direction is a local-client view; use server/exported audit evidence when available for legal attribution.",
            }
            if record_type == "call":
                rows.append({
                    **base,
                    "kind": "teams_call",
                    "severity": "high",
                    "call_direction": call_log.get("callDirection", ""),
                    "originator": call_log.get("originator", ""),
                    "target": call_log.get("target", ""),
                    "start_time": iso_timestamp(call_log.get("startTime")),
                    "end_time": iso_timestamp(call_log.get("endTime")),
                    "answer_candidate": call_log.get("target") or call_log.get("originator") or base["conversation_id"],
                })
            elif record_type == "reaction":
                rows.append({
                    **base,
                    "kind": "teams_reaction",
                    "severity": "medium",
                    "activity": activity,
                    "answer_candidate": str(activity)[:300],
                })
            else:
                rows.append({
                    **base,
                    "kind": "teams_message",
                    "severity": "high" if is_from_me else "medium",
                    "answer_candidate": content_text[:500],
                })
    rows.sort(key=lambda row: row.get("timestamp", ""))
    return rows


def parse_teams_records(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    normalized = [normalize_input_record(row) for row in records]
    stores: dict[str, list[dict[str, Any]]] = {"people": [], "buddylist": [], "replychains": [], "conversations": []}
    for row in normalized:
        store = str(row.get("store") or row.get("object_store") or "")
        if store in stores:
            stores[store].append(row)
    version = identify_version(stores["replychains"])
    rows = parse_people(stores["people"] + stores["buddylist"]) + parse_messages(stores["replychains"], version) + parse_meetings(stores["conversations"])
    rows.sort(key=lambda row: row.get("timestamp", ""))
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["kind"]] = counts.get(row["kind"], 0) + 1
    return rows, {"teams_version": version, "counts": counts, "input_records": len(normalized)}


def write_teams_outputs(rows: list[dict[str, Any]], summary: dict[str, Any], output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "teams_forensics.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    csv_path = output_dir / "teams_timeline.csv"
    with csv_path.open("w", encoding="utf-8") as handle:
        handle.write("timestamp,kind,direction,creator,display_name,conversation_id,content,call_target,links\n")
        def esc(value: Any) -> str:
            return '"' + str(value or "").replace('"', '""').replace("\n", " ") + '"'
        for row in rows:
            if row.get("kind") not in {"teams_message", "teams_call", "teams_reaction"}:
                continue
            handle.write(",".join([esc(row.get("timestamp")), esc(row.get("kind")), esc(row.get("direction")), esc(row.get("creator")), esc(row.get("creator_display_name")), esc(row.get("conversation_id")), esc(str(row.get("content_text", ""))[:500]), esc(row.get("target", "")), esc(";".join(row.get("links", [])[:5]))]) + "\n")
    handoff = output_dir / "teams_analyst_handoff.md"
    messages = [row for row in rows if row.get("kind") == "teams_message"]
    calls = [row for row in rows if row.get("kind") == "teams_call"]
    contacts = [row for row in rows if row.get("kind") == "teams_contact"]
    meetings = [row for row in rows if row.get("kind") == "teams_meeting"]
    conversations: dict[str, list[dict[str, Any]]] = {}
    for row in messages:
        conversations.setdefault(str(row.get("conversation_id") or "unknown"), []).append(row)
    lines = [
        "# Microsoft Teams analyst handoff",
        "",
        f"- JSONL rows: `{rows_path}`",
        f"- CSV timeline: `{csv_path}`",
        f"- Teams cache format: `{summary.get('teams_version')}`; contacts `{len(contacts)}`; messages `{len(messages)}`; calls `{len(calls)}`; meetings `{len(meetings)}`",
        "",
        "Rows preserve IndexedDB origin file/store/sequence/deletion state, raw HTML, decoded text, creator IDs/profiles, attachments, links and call properties. Direction is from the local client cache. Use contact MRI/UPN mappings before naming a person, and corroborate important messages with server-side audit/export evidence.",
        "",
        "## Conversations",
    ]
    for conversation, items in sorted(conversations.items(), key=lambda item: len(item[1]), reverse=True)[:30]:
        lines.append(f"- `{conversation}`: {len(items)} messages, {items[0].get('timestamp', '')} → {items[-1].get('timestamp', '')}")
    lines.extend(["", "## High-value messages"])
    for row in messages[:100]:
        lines.append(f"- `{row.get('timestamp')}` `{row.get('direction')}` `{row.get('creator_display_name') or row.get('creator')}`: {str(row.get('content_text', ''))[:300]}")
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"rows_path": str(rows_path), "csv_path": str(csv_path), "handoff_md": str(handoff), "messages": len(messages), "calls": len(calls), "contacts": len(contacts), "meetings": len(meetings)}


def analyze_teams_records(records: list[dict[str, Any]], output_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows, summary = parse_teams_records(records)
    summary.update(write_teams_outputs(rows, summary, output_dir))
    return rows, summary
