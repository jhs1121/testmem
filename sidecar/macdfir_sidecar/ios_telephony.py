from __future__ import annotations

import sqlite3
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

APPLE_EPOCH=978307200


def readonly(path:Path)->sqlite3.Connection:
    conn=sqlite3.connect('file:'+urllib.parse.quote(str(path),safe='/')+'?mode=ro',uri=True)
    conn.row_factory=sqlite3.Row
    return conn


def apple_time(value:Any)->str:
    try:number=float(value)
    except (TypeError,ValueError):return ''
    if number>10_000_000_000:number/=1_000_000_000
    try:return datetime.fromtimestamp(number+APPLE_EPOCH,tz=timezone.utc).isoformat()
    except (OSError,OverflowError,ValueError):return ''


def tables(conn:sqlite3.Connection)->dict[str,str]:
    return {str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def cols(conn:sqlite3.Connection,table:str)->list[str]:
    return [str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')]


def pick(row:dict[str,Any],*names:str)->Any:
    lower={str(key).lower():key for key in row}
    for name in names:
        key=lower.get(name.lower())
        if key is not None and row.get(key) not in {None,''}:return row.get(key)
    return ''


def parse_ios_telephony_database(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    try:
        names=tables(conn)
        # iOS sms.db: message/handle/chat plus joins. Preserve raw row ids for manual joins.
        if 'message' in names:
            table=names['message'];columns=cols(conn,table);lower={c.lower():c for c in columns}
            selected=[c for c in ['ROWID','rowid','guid','text','handle_id','service','account','date','date_read','date_delivered','is_from_me','is_read','item_type','group_title','associated_message_type','payload_data','attributedBody'] if c.lower() in lower]
            selected=[lower[c.lower()] for c in selected]
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                    row=dict(rec)
                    body=pick(row,'text')
                    blob=pick(row,'attributedBody','payload_data')
                    rows.append({'record_type':'ios_sms_message','database':source,'row_id':pick(row,'rowid'),'guid':pick(row,'guid'),'handle_id':pick(row,'handle_id'),'text':str(body)[:12000] if body else '','attributed_body_length':len(blob) if isinstance(blob,(bytes,bytearray,memoryview)) else 0,'service':pick(row,'service'),'account':pick(row,'account'),'timestamp_utc':apple_time(pick(row,'date')),'date_read_utc':apple_time(pick(row,'date_read')),'date_delivered_utc':apple_time(pick(row,'date_delivered')),'is_from_me':bool(pick(row,'is_from_me')),'is_read':bool(pick(row,'is_read')),'item_type':pick(row,'item_type'),'group_title':pick(row,'group_title'),'manual_next_step':'iOS sms.db message row. join handle_id to handle.ROWID and inspect chat_message_join/attachment for participants/media; attributedBody/payload_data length is preserved but rich binary payloads are not falsely flattened into plaintext.'})
        if 'handle' in names:
            table=names['handle'];columns=cols(conn,table)
            if columns:
                selected=','.join(chr(34)+c+chr(34) for c in columns)
                for rec in conn.execute(f'SELECT {selected} FROM "{table}" LIMIT ?',(max_rows,)):
                    row=dict(rec)
                    rows.append({'record_type':'ios_sms_handle','database':source,'row_id':pick(row,'rowid'),'identifier':pick(row,'id','uncanonicalized_id'),'country':pick(row,'country'),'service':pick(row,'service'),'uncanonicalized_id':pick(row,'uncanonicalized_id'),'raw_subset':{key:row.get(key) for key in list(row.keys())[:30]},'manual_next_step':'iOS sms.db handle row. ROWID joins message.handle_id; id and uncanonicalized_id must be preserved for phone/email attribution.'})
        if 'attachment' in names:
            table=names['attachment'];columns=cols(conn,table);lower={c.lower():c for c in columns}
            selected=[lower[c.lower()] for c in ['ROWID','rowid','guid','filename','mime_type','total_bytes','created_date','start_date'] if c.lower() in lower]
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" LIMIT ?",(max_rows,)):
                    row=dict(rec)
                    rows.append({'record_type':'ios_sms_attachment','database':source,'row_id':pick(row,'rowid'),'guid':pick(row,'guid'),'filename':pick(row,'filename'),'mime_type':pick(row,'mime_type'),'total_bytes':pick(row,'total_bytes'),'created_utc':apple_time(pick(row,'created_date')),'manual_next_step':'iOS sms attachment metadata. filename is normally Library/SMS/Attachments-relative inside the backup/device; use iOS backup Manifest.db mapping or filesystem extraction to recover exact bytes.'})
        # iOS CallHistory.storedata CoreData schema.
        if 'zcallrecord' in names:
            table=names['zcallrecord'];columns=cols(conn,table);lower={c.lower():c for c in columns}
            wanted=['z_pk','zaddress','zdate','zduration','zanswered','zoutgoing','zoriginated','ziso_country_code','zlocation','zservice_provider','zcall_type','zname','zface_time_data','zunique_id']
            selected=[lower[c.lower()] for c in wanted if c.lower() in lower]
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" ORDER BY \"{selected[0]}\" DESC LIMIT ?",(max_rows,)):
                    row=dict(rec)
                    rows.append({'record_type':'ios_call_record','database':source,'row_id':pick(row,'z_pk'),'number':pick(row,'zaddress'),'timestamp_utc':apple_time(pick(row,'zdate')),'duration_seconds':pick(row,'zduration'),'answered':bool(pick(row,'zanswered')),'outgoing':bool(pick(row,'zoutgoing')),'originated':bool(pick(row,'zoriginated')),'country_code':pick(row,'ziso_country_code'),'location':pick(row,'zlocation'),'provider':pick(row,'zservice_provider'),'call_type':pick(row,'zcall_type'),'name':pick(row,'zname'),'unique_id':pick(row,'zunique_id'),'manual_next_step':'iOS CoreData call record. ZDATE uses Apple 2001 epoch seconds in this parser; validate direction using answered/outgoing/originated flags because schema semantics vary by iOS version.'})
        elif 'call' in names:
            table=names['call'];columns=cols(conn,table)
            selected=','.join(chr(34)+c+chr(34) for c in columns)
            for rec in conn.execute(f'SELECT {selected} FROM "{table}" LIMIT ?',(max_rows,)):
                row=dict(rec)
                rows.append({'record_type':'ios_call_record_legacy','database':source,'row_id':pick(row,'rowid'),'number':pick(row,'address'),'timestamp_utc':apple_time(pick(row,'date')),'duration_seconds':pick(row,'duration'),'flags':pick(row,'flags'),'raw_subset':{key:row.get(key) for key in list(row.keys())[:40]},'manual_next_step':'Legacy iOS call table row. direction is encoded in version-specific flags rather than modern answered/outgoing booleans.'})
        # iOS AddressBook.sqlitedb.
        if 'abperson' in names:
            table=names['abperson'];columns=cols(conn,table);lower={c.lower():c for c in columns}
            wanted=['rowid','first','last','middle','organization','nickname','creationdate','modificationdate','personlink','firstsort','lastsort']
            selected=[lower[c.lower()] for c in wanted if c.lower() in lower]
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" LIMIT ?",(max_rows,)):
                    row=dict(rec)
                    rows.append({'record_type':'ios_contact_person','database':source,'row_id':pick(row,'rowid'),'first_name':pick(row,'first'),'last_name':pick(row,'last'),'middle_name':pick(row,'middle'),'organization':pick(row,'organization'),'nickname':pick(row,'nickname'),'created_utc':apple_time(pick(row,'creationdate')),'modified_utc':apple_time(pick(row,'modificationdate')),'manual_next_step':'iOS AddressBook person row. Join ROWID to ABMultiValue/ABPersonFullTextSearch_content carefully; property ids determine phone/email/address semantics and must be manually validated per schema.'})
        if 'abmultivalue' in names:
            table=names['abmultivalue'];columns=cols(conn,table);lower={c.lower():c for c in columns}
            wanted=['rowid','record_id','property','identifier','label','value']
            selected=[lower[c.lower()] for c in wanted if c.lower() in lower]
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" LIMIT ?",(max_rows,)):
                    row=dict(rec)
                    rows.append({'record_type':'ios_contact_value','database':source,'row_id':pick(row,'rowid'),'person_row_id':pick(row,'record_id'),'property_id':pick(row,'property'),'identifier':pick(row,'identifier'),'label_id':pick(row,'label'),'value':str(pick(row,'value'))[:2000],'manual_next_step':'iOS AddressBook multi-value row. property_id values distinguish phone/email/URL/address depending on schema; join person_row_id to ios_contact_person row_id.'})
    except Exception:
        return rows
    finally:
        conn.close()
    return rows
