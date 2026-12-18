from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import readonly


def iso_ms(value:Any)->str:
    from datetime import datetime,timezone
    try:number=float(value)
    except (TypeError,ValueError):return ''
    if number>10_000_000_000:number/=1000
    try:return datetime.fromtimestamp(number,tz=timezone.utc).isoformat()
    except (OSError,OverflowError,ValueError):return ''


def parse_android_gmail_database(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    try:
        tables={str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        def cols(table):return {str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        def sel(table,wanted):
            available=cols(table);return [available[name.lower()] for name in wanted if name.lower() in available]
        def fetch(table,selected,order='rowid'):
            if not selected:return
            quoted=','.join('"'+c+'"' for c in selected)
            for rec in conn.execute(f'SELECT {quoted} FROM "{table}" ORDER BY {order} DESC LIMIT ?',(max_rows,)):
                yield {str(k).lower():v for k,v in dict(rec).items()}
        if 'messages' in tables:
            table=tables['messages'];selected=sel(table,['messageid','message_id','conversation','conversationid','fromaddress','from_address','toaddresses','to_addresses','ccaddresses','bccaddresses','subject','snippet','body','bodycompressed','datesentms','datereceivedms','dateSentMs','dateReceivedMs','read','starred','joinedattachmentinfos','syncrationale'])
            for item in fetch(table,selected) or []:
                body=item.get('body') or item.get('bodycompressed') or b''
                rows.append({'record_type':'gmail_message','database':source,'message_id':item.get('messageid') or item.get('message_id') or '','conversation_id':item.get('conversation') or item.get('conversationid') or '','from_address':item.get('fromaddress') or item.get('from_address') or '','to_addresses':item.get('toaddresses') or item.get('to_addresses') or '','cc_addresses':item.get('ccaddresses') or '','bcc_addresses':item.get('bccaddresses') or '','subject':item.get('subject') or '','snippet':item.get('snippet') or '','body_length':len(body) if isinstance(body,(bytes,bytearray,str)) else 0,'body_preview':str(body)[:2000] if isinstance(body,str) else '','sent_utc':iso_ms(item.get('datesentms')),'received_utc':iso_ms(item.get('datereceivedms')),'read':bool(item.get('read')),'starred':bool(item.get('starred')),'raw_subset':{key:item.get(key) for key in list(item.keys())[:40]},'manual_next_step':'Gmail message row. Gmail schemas are version/account-specific; preserve server ids/conversation joins and inspect body/attachment tables manually before treating snippet/body preview as complete message content.'})
        if 'conversations' in tables:
            table=tables['conversations'];selected=sel(table,['_id','conversationid','subject','snippet','nummessages','maxmessagedate','lastmessagetimestamp','personal_level','importance','error'])
            for item in fetch(table,selected) or []:
                rows.append({'record_type':'gmail_conversation','database':source,'conversation_id':item.get('_id') or item.get('conversationid') or '','subject':item.get('subject') or '','snippet':item.get('snippet') or '','num_messages':item.get('nummessages'),'last_message_utc':iso_ms(item.get('lastmessagetimestamp') or item.get('maxmessagedate')),'personal_level':item.get('personal_level'),'importance':item.get('importance'),'error':item.get('error') or '','raw_subset':{key:item.get(key) for key in list(item.keys())[:30]},'manual_next_step':'Gmail conversation cache row. Snippets are cached summaries and may omit deleted/unsynced messages; join conversation id to message rows manually.'})
        for label_table in ['labels','label_counts']:
            if label_table not in tables:continue
            table=tables[label_table];selected=sel(table,['_id','canonicalname','name','unreadcount','totalcount','visibility','labelcountdisplaybehavior','syncenabled'])
            for item in fetch(table,selected) or []:
                rows.append({'record_type':'gmail_label','database':source,'label_id':item.get('_id'),'canonical_name':item.get('canonicalname') or '','name':item.get('name') or '','unread_count':item.get('unreadcount'),'total_count':item.get('totalcount'),'visibility':item.get('visibility'),'sync_enabled':item.get('syncenabled'),'manual_next_step':'Gmail label/inventory row preserving canonical names and counts; label IDs often join through message_labels/conversation_labels mapping tables.'})
    except Exception:
        return rows
    finally:conn.close()
    return rows
