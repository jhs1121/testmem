from __future__ import annotations

import hashlib
import html
import re
import sqlite3
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MESSAGE_TYPES = {
    1: "text", 3: "image", 34: "voice", 43: "video", 47: "emoji", 48: "location",
    49: "app/link/payment", 50: "voip", 62: "short-video", 10000: "system",
}


def timestamp_text(value: Any) -> str:
    try:
        number = int(value or 0)
    except Exception:
        return ""
    if number > 10_000_000_000:
        number //= 1000
    if not 946684800 <= number <= 4102444800:
        return ""
    return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()


def parse_xml_summary(content: str) -> dict[str, str]:
    text = html.unescape(str(content or "")).strip()
    if not text.startswith("<"):
        return {}
    try:
        root = ET.fromstring(text[:1024 * 1024])
    except Exception:
        return {}
    output: dict[str, str] = {}
    template_node = root.find(".//content_template/template")
    if template_node is not None and template_node.text:
        template = template_node.text.strip()
        links = {}
        for link in root.iter("link"):
            members = []
            for member in link.iter("member"):
                value = (member.findtext("nickname") or member.findtext("username") or "").strip()
                if value:
                    members.append(value)
            title = (link.findtext("title") or "").strip()
            links[link.get("name") or ""] = (link.findtext("separator") or ", ").join(members) or title
        rendered = re.sub(r"\$(\w+)\$", lambda match: links.get(match.group(1)) or match.group(0), template)
        output["system_template"] = rendered[:2000]
        output["content_element"] = "sysmsgtemplate"
    appmsg = root.find(".//appmsg")
    if appmsg is not None:
        output["app_type"] = appmsg.attrib.get("type", "")
        for tag in ["title", "des", "url", "type", "appname"]:
            node = appmsg.find(tag)
            if node is not None and node.text:
                output[f"app_{tag}"] = node.text.strip()[:500]
    refer = root.find(".//refermsg")
    if refer is not None:
        for tag in ["svrid", "fromusr", "displayname", "content"]:
            node = refer.find(tag)
            if node is not None and node.text:
                output[f"quote_{tag}"] = node.text.strip()[:500]
    pay = root.find(".//wcpayinfo")
    if pay is not None:
        for tag in ["paymsgid", "feedesc", "pay_memo", "receiver_username", "payer_username", "nativeurl"]:
            node = pay.find(tag)
            if node is not None and node.text:
                output[f"payment_{tag}"] = node.text.strip()[:500]
    record = root.find(".//recordxml")
    if record is not None:
        output["merged_forward_items"] = str(len(record.findall(".//dataitem")))
    return output


def safe_int(value: Any) -> int:
    try:
        return int(value or 0)
    except Exception:
        return 0


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        return [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table.replace(chr(34), chr(34)*2)}")')]
    except Exception:
        return []


def quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def normalize_message_row(source: str, table: str, row: sqlite3.Row, mapping: dict[str, str], platform_hint: str) -> dict[str, Any]:
    data = dict(row)
    get = lambda logical: data.get(mapping.get(logical, ""))
    content = str(get("content") or "")
    message_type = safe_int(get("type"))
    output: dict[str, Any] = {
        "record_type": "wechat_message",
        "source_database": source,
        "source_table": table,
        "platform_hint": platform_hint,
        "message_id": get("message_id"),
        "server_message_id": get("server_message_id"),
        "timestamp": timestamp_text(get("time")),
        "talker": str(get("talker") or ""),
        "sender_hint": "self" if safe_int(get("direction")) == 0 else "peer" if safe_int(get("direction")) == 1 else str(get("direction") or ""),
        "message_type": MESSAGE_TYPES.get(message_type, str(message_type)),
        "message_type_id": message_type,
        "content": content[:4000],
        "content_sha256": hashlib.sha256(content.encode()).hexdigest() if content else "",
        "media_path": str(get("media_path") or ""),
    }
    if str(output.get("talker") or "").endswith("@chatroom"):
        group_match = re.match(r"^([A-Za-z0-9_.+\-@]{1,128}):\r?\n", content)
        if group_match:
            output["group_sender_wxid"] = group_match.group(1)
            output["content"] = content[group_match.end():][:4000]
    output.update(parse_xml_summary(content))
    output["manual_next_step"] = "Correlate talker/server_message_id with contacts and media_path with exported image2/voice2/video/FileStorage files. group_sender_wxid is the version-specific prefixed sender when present. type=49 XML fields preserve payment, quote, link and merged-forward metadata for manual reconstruction."
    return output


def load_blackboxprotobuf():
    try:
        import sys
        vendor = Path(__file__).resolve().parents[1] / "vendor" / "biome"
        if str(vendor) not in sys.path:
            sys.path.insert(0, str(vendor))
        from scripts import blackboxprotobuf
        return blackboxprotobuf
    except Exception:
        return None


def float32_from_int(value: Any) -> float:
    import struct
    return struct.unpack("<f", struct.pack("<I", int(value) & 0xffffffff))[0]


def protobuf_bytes(value: Any) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else ""


ATTR_ENTRY_TYPEDEF = {"type": "message", "seen_repeated": True, "message_typedef": {
    "1": {"type": "bytes"}, "2": {"type": "bytes"}, "5": {"type": "bytes"}, "9": {"type": "bytes"}}}
ATTR_TYPEDEF = {"2": {"type": "bytes"}, "3": {"type": "bytes"}, "9": ATTR_ENTRY_TYPEDEF, "12": ATTR_ENTRY_TYPEDEF}


def decode_wechat_moment_reactions(attr: Any) -> list[dict[str, Any]]:
    if not isinstance(attr, (bytes, bytearray)):
        return []
    blackbox = load_blackboxprotobuf()
    if blackbox is None:
        return []
    try:
        message, _ = blackbox.decode_message(bytes(attr), ATTR_TYPEDEF)
    except Exception:
        return []
    rows = []
    for field, kind in (("9", "like"), ("12", "comment")):
        entries = message.get(field) or []
        if not isinstance(entries, list):
            entries = [entries]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            timestamp = entry.get("6") if isinstance(entry.get("6"), int) else 0
            rows.append({"reaction_type": kind, "timestamp": timestamp_text(timestamp), "actor": protobuf_bytes(entry.get("1")), "actor_display_name": protobuf_bytes(entry.get("2")), "text": protobuf_bytes(entry.get("5")), "reply_to": protobuf_bytes(entry.get("9")), "entry_type_stored": entry.get("4", "")})
    return rows


MOMENT_TYPEDEF = {
    "5": {"type": "bytes"},
    "6": {"type": "message", "message_typedef": {
        "1": {"type": "fixed32"}, "2": {"type": "fixed32"},
        "3": {"type": "bytes"}, "4": {"type": "bytes"}, "5": {"type": "bytes"}}},
}


def decode_wechat_moment_content(content: Any) -> dict[str, Any]:
    if not isinstance(content, (bytes, bytearray)):
        return {}
    blackbox = load_blackboxprotobuf()
    if blackbox is None:
        return {"protobuf_decode_error": "vendored blackboxprotobuf unavailable"}
    try:
        message, _ = blackbox.decode_message(bytes(content), MOMENT_TYPEDEF)
    except Exception as exc:
        return {"protobuf_decode_error": str(exc)[:200], "content_sha256": hashlib.sha256(bytes(content)).hexdigest(), "content_hex_preview": bytes(content[:256]).hex()}
    output: dict[str, Any] = {"text": protobuf_bytes(message.get("5"))}
    location = message.get("6")
    if isinstance(location, dict):
        if location.get("1") is not None and location.get("2") is not None and (location.get("1") or location.get("2")):
            output["longitude"] = round(float32_from_int(location["1"]), 6)
            output["latitude"] = round(float32_from_int(location["2"]), 6)
        place_parts = [protobuf_bytes(location.get(key)) for key in ("3", "4", "5")]
        output["location_text"] = " | ".join(part for part in place_parts if part)
    content_object = message.get("8")
    media = content_object.get("5") if isinstance(content_object, dict) else None
    output["media_count"] = len(media) if isinstance(media, list) else (1 if isinstance(media, dict) else 0)
    output["content_sha256"] = hashlib.sha256(bytes(content)).hexdigest()
    return output


def parse_wechat_sqlite_database(path: Path, source: str, max_rows: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception:
        return rows
    try:
        tables = [str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        table_set = set(tables)
        contacts: dict[str, dict[str, str]] = {}
        for contact_table in ["rcontact", "Contact", "contact", "Friend"]:
            if contact_table not in table_set:
                continue
            columns = table_columns(conn, contact_table)
            username_col = next((item for item in columns if item.lower() in {"username", "user_name"}), "")
            if not username_col:
                continue
            nickname_col = next((item for item in columns if item.lower() in {"nickname", "nicknameinit", "displayname"}), "")
            remark_col = next((item for item in columns if item.lower() in {"conremark", "remark", "displayname"}), "")
            try:
                for row in conn.execute(f"SELECT * FROM {quote_identifier(contact_table)} LIMIT 5000"):
                    data = dict(row)
                    username = str(data.get(username_col) or "")
                    if not username:
                        continue
                    contact = {"username": username, "nickname": str(data.get(nickname_col) or "") if nickname_col else "", "remark": str(data.get(remark_col) or "") if remark_col else ""}
                    contacts[username] = contact
                    user_md5 = hashlib.md5(username.encode()).hexdigest()
                    rows.append({"record_type": "wechat_contact", "source_database": source, "source_table": contact_table, **contact, "avatar_expected_names": [f"user_{user_md5}.png", f"user_hd_{user_md5}.png"], "manual_next_step": "Use username to correlate message talker values and MsgAttach MD5 buckets; avatar expected names follow the common avatar/<aa>/<bb>/ cache layout but must be verified by file magic. Remark is user-assigned and nickname is profile display text."})
            except Exception:
                pass

        if "chatroom" in table_set:
            columns = table_columns(conn, "chatroom")
            if "username" in columns and "memberlist" in columns:
                select = [name for name in ("username", "roomowner", "memberlist", "memberCount", "chatroomnick") if name in columns]
                try:
                    for row in conn.execute("SELECT " + ",".join(quote_identifier(name) for name in select) + " FROM chatroom LIMIT 1000"):
                        data = dict(row); room = str(data.get("username") or "")
                        members = [item for item in str(data.get("memberlist") or "").split(";") if item]
                        for member in members[:500]:
                            contact = contacts.get(member, {})
                            rows.append({"record_type": "wechat_group_member", "source_database": source, "source_table": "chatroom", "room": room, "room_nickname": str(data.get("chatroomnick") or ""), "member": member, "member_nickname": contact.get("nickname", ""), "member_remark": contact.get("remark", ""), "is_owner": member == str(data.get("roomowner") or ""), "member_count_stored": data.get("memberCount"), "manual_next_step": "chatroom memberlist is extraction-time membership, not join/leave history. roomdata protobuf/invite attribution remains manual intermediate evidence."})
                except Exception:
                    pass

        if "userinfo" in table_set:
            columns = table_columns(conn, "userinfo")
            id_col = next((item for item in columns if item.lower() in {"id", "type"}), "")
            value_col = next((item for item in columns if item.lower() in {"value", "content"}), "")
            if id_col and value_col:
                try:
                    for row in conn.execute(f"SELECT {quote_identifier(id_col)},{quote_identifier(value_col)} FROM userinfo LIMIT 500"):
                        field_id = str(row[0]); value = str(row[1] or "")
                        rows.append({"record_type": "wechat_account_field", "source_database": source, "source_table": "userinfo", "field_id": field_id, "field_meaning_hint": {"2": "wechat-id", "4": "display-name", "6": "bound-phone"}.get(field_id, "application-defined"), "value": value[:2000], "value_sha256": hashlib.sha256(value.encode()).hexdigest() if value else "", "manual_next_step": "userinfo row preserved as stored. ids 2/4/6 are commonly observed account id/display/phone hints but the full id map is version-specific; do not treat unmapped rows as identified fields."})
                except Exception:
                    pass
        if "rconversation" in table_set:
            columns = table_columns(conn, "rconversation")
            if "username" in columns:
                select = [name for name in ("username", "msgCount", "unReadCount", "conversationTime", "digest", "digestUser", "status") if name in columns]
                try:
                    for row in conn.execute("SELECT " + ",".join(quote_identifier(name) for name in select) + " FROM rconversation LIMIT 5000"):
                        data = dict(row)
                        username = str(data.get("username") or "")
                        contact = contacts.get(username, {})
                        rows.append({"record_type": "wechat_conversation", "source_database": source, "source_table": "rconversation", "username": username, "conversation_nickname": contact.get("nickname", ""), "conversation_remark": contact.get("remark", ""), "message_count": data.get("msgCount"), "unread_count": data.get("unReadCount"), "last_message_time": timestamp_text(data.get("conversationTime")), "digest": str(data.get("digest") or "")[:1000], "digest_user": str(data.get("digestUser") or ""), "status_stored": data.get("status"), "manual_next_step": "rconversation row preserved as stored. Use digest/count/time as conversation inventory and verify semantics against decrypted message rows before attribution."})
                except Exception:
                    pass

        contact_by_md5 = {hashlib.md5(username.encode()).hexdigest().lower(): contact for username, contact in contacts.items()}

        # Android decrypted EnMicroMsg.db.
        if "message" in table_set:
            columns = table_columns(conn, "message")
            if {"createTime", "talker"}.issubset(set(columns)):
                mapping = {
                    "message_id": "msgId" if "msgId" in columns else "",
                    "server_message_id": "msgSvrId" if "msgSvrId" in columns else "",
                    "time": "createTime",
                    "talker": "talker",
                    "direction": "isSend" if "isSend" in columns else "",
                    "type": "type" if "type" in columns else "",
                    "content": "content" if "content" in columns else "",
                    "media_path": "imgPath" if "imgPath" in columns else "",
                }
                order = "createTime"
                try:
                    query = f"SELECT * FROM message ORDER BY {order} DESC LIMIT {int(max_rows)}"
                    for row in conn.execute(query):
                        item = normalize_message_row(source, "message", row, mapping, "android-enmicromsg")
                        contact = contacts.get(str(item.get("talker") or ""), {})
                        item.update({"talker_nickname": contact.get("nickname", ""), "talker_remark": contact.get("remark", "")})
                        sender_contact = contacts.get(str(item.get("group_sender_wxid") or ""), {})
                        if sender_contact:
                            item["group_sender_nickname"] = sender_contact.get("nickname", "")
                            item["group_sender_remark"] = sender_contact.get("remark", "")
                        # Android isSend uses 1 for self, unlike iOS Des semantics.
                        item["sender_hint"] = "self" if str(row["isSend"] if "isSend" in row.keys() else "") == "1" else "peer"
                        rows.append(item)
                except Exception:
                    pass

        # iOS MM.sqlite stores one Chat_<md5(talker)> table per conversation.
        for table in [name for name in tables if name.startswith("Chat_")][:250]:
            columns = table_columns(conn, table)
            if not {"CreateTime", "Message"}.issubset(set(columns)):
                continue
            mapping = {
                "message_id": "MesLocalID" if "MesLocalID" in columns else "",
                "server_message_id": "MesSvrID" if "MesSvrID" in columns else "",
                "time": "CreateTime",
                "talker": "Talker" if "Talker" in columns else "",
                "direction": "Des" if "Des" in columns else "",
                "type": "Type" if "Type" in columns else "",
                "content": "Message",
                "media_path": "ImgPath" if "ImgPath" in columns else "",
            }
            try:
                for row in conn.execute(f"SELECT * FROM {quote_identifier(table)} ORDER BY CreateTime DESC LIMIT {int(max_rows // 4 or 1)}"):
                    item = normalize_message_row(source, table, row, mapping, "ios-mm-sqlite")
                    if not item.get("talker"):
                        item["conversation_table"] = table
                        suffix = table[5:].lower()
                        contact = contact_by_md5.get(suffix, {})
                        if contact:
                            item["talker"] = contact.get("username", "")
                            item["talker_nickname"] = contact.get("nickname", "")
                            item["talker_remark"] = contact.get("remark", "")
                    rows.append(item)
            except Exception:
                pass

        # PC WeChat MSG0.db-style MSG table.
        if "MSG" in table_set:
            columns = table_columns(conn, "MSG")
            if {"CreateTime", "StrContent"}.issubset(set(columns)):
                mapping = {
                    "message_id": "localId" if "localId" in columns else "",
                    "server_message_id": "MsgSvrID" if "MsgSvrID" in columns else "",
                    "time": "CreateTime",
                    "talker": "StrTalker" if "StrTalker" in columns else "",
                    "direction": "IsSender" if "IsSender" in columns else "",
                    "type": "Type" if "Type" in columns else "",
                    "content": "StrContent",
                    "media_path": "",
                }
                try:
                    for row in conn.execute(f"SELECT * FROM MSG ORDER BY CreateTime DESC LIMIT {int(max_rows)}"):
                        item = normalize_message_row(source, "MSG", row, mapping, "pc-wechat")
                        item["sender_hint"] = "self" if str(row["IsSender"] if "IsSender" in row.keys() else "") == "1" else "peer"
                        rows.append(item)
                except Exception:
                    pass
        if "SnsInfo" in table_set:
            columns = table_columns(conn, "SnsInfo")
            if {"createTime", "userName", "content", "snsId"}.issubset(set(columns)):
                select = [name for name in ("createTime", "userName", "content", "type", "sourceType", "snsId", "attrBuf") if name in columns]
                try:
                    for row in conn.execute("SELECT " + ",".join(quote_identifier(name) for name in select) + " FROM SnsInfo ORDER BY createTime LIMIT " + str(int(max_rows))):
                        data = dict(row)
                        moment = decode_wechat_moment_content(data.pop("content", b""))
                        attr = data.pop("attrBuf", None)
                        rows.append({"record_type": "wechat_moment", "source_database": source, "source_table": "SnsInfo", "timestamp": timestamp_text(data.get("createTime")), "author": str(data.get("userName") or ""), "sns_id": data.get("snsId"), "type_stored": data.get("type"), "source_type_stored": data.get("sourceType"), **moment, "attrbuf_sha256": hashlib.sha256(bytes(attr)).hexdigest() if isinstance(attr, (bytes, bytearray)) else "", "attrbuf_hex_preview": bytes(attr[:256]).hex() if isinstance(attr, (bytes, bytearray)) else "", "manual_next_step": "SnsInfo content decoded schema-less. Text/location/media-count are conservative projections; attrBuf like/comment lists and exact protobuf field semantics require manual validation against the raw hex preview/hash."})
                except Exception:
                    pass
                try:
                    for row in conn.execute("SELECT snsId,userName,attrBuf FROM SnsInfo ORDER BY createTime LIMIT " + str(int(max_rows))):
                        for reaction in decode_wechat_moment_reactions(row[2]):
                            rows.append({"record_type": "wechat_moment_reaction", "source_database": source, "source_table": "SnsInfo.attrBuf", "post_id": row[0], "post_author": str(row[1] or ""), **reaction, "manual_next_step": "attrBuf reaction decoded schema-less. Cached like/comment lists are not guaranteed complete history; validate actor/reply fields against contacts and raw attrBuf before attribution."})
                except Exception:
                    pass
    finally:
        conn.close()
    return rows[: max_rows * 3]
