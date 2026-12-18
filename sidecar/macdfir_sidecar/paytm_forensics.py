from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

TXN_DIRECTION = {1: "credit", 2: "debit"}
TXN_STATUS = {1: "pending", 2: "success", 3: "failed", 4: "refunded"}
TXN_CATEGORY = {1: "food_and_beverages", 2: "money_in", 9: "cashback"}
RRN_RE = re.compile(r"\b\d{12}\b")
MOBILE_RE = re.compile(r"\b[6-9]\d{9}\b")


def epoch_ms_iso(value: Any) -> str:
    try:
        number = int(value)
    except Exception:
        return ""
    if number > 10_000_000_000:
        number //= 1000
    if not 946684800 <= number <= 4102444800:
        return ""
    return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()


def parse_json(value: Any) -> Any:
    if not isinstance(value, str) or not value.strip().startswith(("{", "[")):
        return value
    try:
        return json.loads(value)
    except Exception:
        return value


def first_dict(value: Any) -> dict[str, Any]:
    value = parse_json(value)
    if isinstance(value, list):
        return value[0] if value and isinstance(value[0], dict) else {}
    return value if isinstance(value, dict) else {}


@contextmanager
def wal_copy(path: Path) -> Iterator[Path]:
    wal = Path(str(path) + "-wal")
    if not wal.exists() or wal.stat().st_size == 0:
        yield path
        return
    with tempfile.TemporaryDirectory(prefix="macdfir-paytm-wal-") as temp:
        target = Path(temp) / path.name
        shutil.copy2(path, target)
        shutil.copy2(wal, Path(str(target) + "-wal"))
        shm = Path(str(path) + "-shm")
        if shm.exists():
            shutil.copy2(shm, Path(str(target) + "-shm"))
        yield target


def table_rows(db: Path, table: str, limit: int = 2000) -> list[dict[str, Any]]:
    with wal_copy(db) as opened:
        conn = sqlite3.connect(f"file:{opened}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in conn.execute(f'SELECT rowid AS _rowid,* FROM "{table}" LIMIT ?', (limit,))]
        finally:
            conn.close()


def has_table(db: Path, table: str) -> bool:
    try:
        with wal_copy(db) as opened:
            conn = sqlite3.connect(f"file:{opened}?mode=ro", uri=True)
            try:
                return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())
            finally:
                conn.close()
    except Exception:
        return False


def paytm_root_candidates(root_path: Path) -> list[Path]:
    if not root_path.is_dir():
        return []
    candidates=[]
    if (root_path / "databases" / "passbook.db").exists() or (root_path / "databases" / "chatDb.db").exists():
        candidates.append(root_path)
    try:
        for marker in root_path.rglob("passbook.db"):
            if marker.parent.name == "databases":
                candidates.append(marker.parent.parent)
    except OSError:
        pass
    unique=[]
    for item in candidates:
        if item not in unique:
            unique.append(item)
    return unique[:3]


def instrument_details(value: Any) -> dict[str, Any]:
    parsed=parse_json(value)
    if isinstance(parsed,list) and parsed:
        first=first_dict(parsed[0])
    else:
        first=first_dict(parsed)
    return {
        "instrument_name": first.get("instrumentName") or "",
        "instrument_identifier": first.get("identifier") or "",
        "instrument_account_type": first.get("accountType") or "",
    }


def scan_paytm_root(root_path: Path, max_rows: int = 1000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]]=[]
    meta={"detected": False, "roots": [], "errors": []}
    for app_root in paytm_root_candidates(root_path):
        meta["detected"]=True
        meta["roots"].append(str(app_root))
        databases=app_root/"databases"
        passbook=databases/"passbook.db"
        if passbook.exists() and has_table(passbook,"UthListingEntity"):
            instruments={}
            try:
                if has_table(passbook,"UthInstrumentEntity"):
                    for inst in table_rows(passbook,"UthInstrumentEntity",max_rows):
                        if inst.get("sourceTxnId"):
                            instruments[str(inst["sourceTxnId"])]=inst
                for row in table_rows(passbook,"UthListingEntity",max_rows):
                    second=first_dict(row.get("secondPartyInfo"))
                    details=instrument_details(row.get("userInstrumentInfo"))
                    linked=instruments.get(str(row.get("sourceTxnId") or ""),{})
                    searchable=str(row.get("searchableStrings") or "")
                    status_raw=row.get("statusKey")
                    indicator=row.get("txnIndicator")
                    rows.append({
                        "record_type":"paytm_passbook_transaction",
                        "database":str(passbook),
                        "table":"UthListingEntity",
                        "rowid":row.get("_rowid"),
                        "txn_id":row.get("txnId"),
                        "source_txn_id":row.get("sourceTxnId"),
                        "amount":row.get("amount"),
                        "currency":"INR",
                        "direction_code":indicator,
                        "direction":TXN_DIRECTION.get(int(indicator),f"code:{indicator}") if indicator is not None else "",
                        "status_code":status_raw,
                        "status":TXN_STATUS.get(int(status_raw),f"code:{status_raw}") if status_raw is not None else "",
                        "settled":str(status_raw)=="2",
                        "category_code":row.get("txnCategory"),
                        "category":TXN_CATEGORY.get(int(row.get("txnCategory") or -1),f"code:{row.get('txnCategory')}") if row.get("txnCategory") is not None else "",
                        "timestamp_ms":row.get("txnDate"),
                        "timestamp_utc":epoch_ms_iso(row.get("txnDate")),
                        "counterparty_vpa":row.get("identifier"),
                        "counterparty_name":second.get("name") or "",
                        "counterparty_mobile":row.get("mobileNumber") or (MOBILE_RE.search(searchable).group(0) if MOBILE_RE.search(searchable) else ""),
                        "rrn":(RRN_RE.search(searchable).group(0) if RRN_RE.search(searchable) else ""),
                        "payment_mode":row.get("streamSource"),
                        "narration":row.get("narration") or row.get("remarks"),
                        "tag":row.get("txnTag"),
                        "instrument_name":linked.get("instrumentName") or details.get("instrument_name"),
                        "instrument_identifier":linked.get("identifier") or details.get("instrument_identifier"),
                        "instrument_account_type":linked.get("accountType") or details.get("instrument_account_type"),
                        "error_code":row.get("errorCode"),
                        "manual_next_step":"Passbook transaction decoded using observed Paytm enum meanings (1 credit/2 debit; status 2 success). Validate unit/currency, direction and RRN against sourceTxnId-linked chat or NPCI/bank evidence before reporting financial facts.",
                    })
            except Exception as exc:
                meta["errors"].append({"database":str(passbook),"error":str(exc)[:400]})
        chatdb=databases/"chatDb.db"
        if chatdb.exists():
            try:
                users=table_rows(chatdb,"TBL_USERS",max_rows) if has_table(chatdb,"TBL_USERS") else []
                subject_ids={str(u.get("sendbirdUserId")) for u in users if str(u.get("isMe"))=="1"}
                for user in users:
                    rows.append({"record_type":"paytm_chat_user","database":str(chatdb),"table":"TBL_USERS","rowid":user.get("_rowid"),"is_self":str(user.get("isMe"))=="1","name":user.get("name") or user.get("sendbirdUserName"),"phone_number":user.get("phoneNumber"),"identifier":user.get("identifier"),"vpa":user.get("vpa"),"bank_name":user.get("bankName"),"masked_account":user.get("maskedAccNo"),"sendbird_user_id":user.get("sendbirdUserId"),"manual_next_step":"Paytm Sendbird user identity row exported with raw identifiers. Treat masked bank/account fields as masked evidence, not recovered full values."})
                channels={str(c.get("channelUrl")):c for c in table_rows(chatdb,"TBL_CHANNELS",max_rows)} if has_table(chatdb,"TBL_CHANNELS") else {}
                if has_table(chatdb,"ChatMessageEntity"):
                    for msg in table_rows(chatdb,"ChatMessageEntity",max_rows*2):
                        data=first_dict(msg.get("data"))
                        channel=channels.get(str(msg.get("channelUrl")),{})
                        is_self=str(msg.get("senderId")) in subject_ids
                        row={"record_type":"paytm_chat_message","database":str(chatdb),"table":"ChatMessageEntity","rowid":msg.get("_rowid"),"channel_url":msg.get("channelUrl"),"channel_name":channel.get("name"),"sender_name":msg.get("senderName"),"sender_id":msg.get("senderId"),"sender_is_self":is_self,"message_content":msg.get("messageContent"),"message_type":msg.get("messageType") or msg.get("customType"),"timestamp_ms":msg.get("createdAt"),"timestamp_utc":epoch_ms_iso(msg.get("createdAt")),"manual_next_step":"Chat payment payloads are application evidence; deduplicate uniqueKey/sourceTxnId against the passbook ledger and use senderIsSelf direction rather than guessing from message wording."}
                        if data:
                            row.update({"payment_amount":data.get("amount"),"payment_status":data.get("msgStatus") or data.get("status"),"payment_rrn":data.get("rrn"),"payment_mode":data.get("paymentMode"),"payment_unique_key":data.get("uniqueKey"),"payment_payload":data})
                        rows.append(row)
            except Exception as exc:
                meta["errors"].append({"database":str(chatdb),"error":str(exc)[:400]})
        for name,table,kind in (("bank_signal","SignalEventDb","paytm_signal_event"),("PaytmMessageDatabase","NotificationData","paytm_notification"),("search_db","recent_Search_Tbl","paytm_search")):
            db=databases/name
            if not db.exists() or not has_table(db,table):
                continue
            try:
                for item in table_rows(db,table,max_rows):
                    payload=parse_json(item.get("signalEvent") or item.get("item") or "")
                    row={"record_type":kind,"database":str(db),"table":table,"rowid":item.get("_rowid"),"raw":item,"decoded_payload":payload,"timestamp_ms":item.get("deviceDateTime") or item.get("receiveTime") or item.get("timestamp"),"timestamp_utc":epoch_ms_iso(item.get("deviceDateTime") or item.get("receiveTime") or item.get("timestamp")),"manual_next_step":"Paytm auxiliary artifact decoded as stored application data; validate nested JSON payload timestamps/coordinates against the outer row before using them as location or notification evidence."}
                    if isinstance(payload,dict):
                        inner=parse_json(payload.get("payload")) if isinstance(payload.get("payload"),str) else payload.get("payload")
                        row["event_type"]=payload.get("eventType")
                        row["inner_payload"]=inner
                        if isinstance(inner,dict):
                            row["latitude"]=inner.get("latitude")
                            row["longitude"]=inner.get("longitude")
                    rows.append(row)
            except Exception as exc:
                meta["errors"].append({"database":str(db),"error":str(exc)[:400]})
    return rows,meta
