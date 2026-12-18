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


def parse_google_messages_bugle(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    try:
        tables={str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        def columns(table):
            return {str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        def select(table,wanted):
            cols=columns(table)
            return [cols[name.lower()] for name in wanted if name.lower() in cols],cols
        if 'participants' in tables:
            table=tables['participants'];wanted=['_id','sub_id','sim_slot_id','normalized_destination','send_destination','display_destination','full_name','first_name','contact_id','lookup_key','blocked','subscription_name','contact_destination']
            selected,cols=select(table,wanted)
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" LIMIT ?",(max_rows,)):
                    item={str(k).lower():v for k,v in dict(rec).items()}
                    rows.append({'record_type':'google_messages_participant','database':source,'participant_id':item.get('_id'),'normalized_destination':item.get('normalized_destination') or '','send_destination':item.get('send_destination') or '','display_destination':item.get('display_destination') or '','full_name':item.get('full_name') or '','first_name':item.get('first_name') or '','contact_id':item.get('contact_id'),'blocked':bool(item.get('blocked')),'subscription_name':item.get('subscription_name') or '','raw_subset':{key:item.get(key) for key in list(item.keys())[:30]},'manual_next_step':'Google Messages/Bugle participant row. participant_id joins conversation_participants and messages.sender_id; normalized/send/display destinations may represent self or remote endpoints depending sub_id/signage.'})
        if 'conversation_participants' in tables:
            table=tables['conversation_participants'];selected,cols=select(table,['_id','conversation_id','participant_id'])
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" LIMIT ?",(max_rows,)):
                    item={str(k).lower():v for k,v in dict(rec).items()}
                    rows.append({'record_type':'google_messages_conversation_participant','database':source,'row_id':item.get('_id'),'conversation_id':item.get('conversation_id'),'participant_id':item.get('participant_id'),'manual_next_step':'Bugle conversation-participant join row. Join conversation_id/participant_id manually to participant and conversation/message rows before attribution.'})
        if 'conversations' in tables:
            table=tables['conversations'];wanted=['_id','sms_thread_id','name','latest_message_id','snippet_text','subject_text','preview_uri','preview_content_type','sort_timestamp','last_read_timestamp','participant_normalized_destination','participant_count','archive_status']
            selected,cols=select(table,wanted)
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" LIMIT ?",(max_rows,)):
                    item={str(k).lower():v for k,v in dict(rec).items()}
                    rows.append({'record_type':'google_messages_conversation','database':source,'conversation_id':item.get('_id'),'sms_thread_id':item.get('sms_thread_id'),'name':item.get('name') or '','latest_message_id':item.get('latest_message_id'),'snippet_text':item.get('snippet_text') or '','subject_text':item.get('subject_text') or '','participant_normalized_destination':item.get('participant_normalized_destination') or '','participant_count':item.get('participant_count'),'sort_timestamp_utc':iso_ms(item.get('sort_timestamp')),'last_read_timestamp_utc':iso_ms(item.get('last_read_timestamp')),'archive_status':item.get('archive_status'),'manual_next_step':'Bugle conversation summary row. Snippets/previews may reflect cached latest content rather than authoritative messages; join exact message ids manually.'})
        if 'messages' in tables:
            table=tables['messages'];wanted=['_id','conversation_id','sender_id','sent_timestamp','received_timestamp','message_protocol','message_status','seen','read','sms_message_uri','sms_message_size','mms_subject','mms_content_location','mms_expiry','raw_status','self_id']
            selected,cols=select(table,wanted)
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                    item={str(k).lower():v for k,v in dict(rec).items()}
                    rows.append({'record_type':'google_messages_message','database':source,'message_id':item.get('_id'),'conversation_id':item.get('conversation_id'),'sender_id':item.get('sender_id'),'sent_timestamp_utc':iso_ms(item.get('sent_timestamp')),'received_timestamp_utc':iso_ms(item.get('received_timestamp')),'protocol':item.get('message_protocol'),'status':item.get('message_status'),'seen':bool(item.get('seen')),'read':bool(item.get('read')),'sms_message_uri':item.get('sms_message_uri') or '','mms_subject':item.get('mms_subject') or '','mms_content_location':item.get('mms_content_location') or '','raw_subset':{key:item.get(key) for key in list(item.keys())[:40]},'manual_next_step':'Bugle message metadata row. Message body is often in parts keyed by message_id; protocol/status integers are version-specific and must be manually validated.'})
        if 'parts' in tables:
            table=tables['parts'];wanted=['_id','message_id','text','uri','content_type','width','height','timestamp','conversation_id']
            selected,cols=select(table,wanted)
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" ORDER BY rowid DESC LIMIT ?",(max_rows,)):
                    item={str(k).lower():v for k,v in dict(rec).items()}
                    rows.append({'record_type':'google_messages_part','database':source,'part_id':item.get('_id'),'message_id':item.get('message_id'),'conversation_id':item.get('conversation_id'),'text':str(item.get('text') or '')[:12000],'uri':item.get('uri') or '','content_type':item.get('content_type') or '','width':item.get('width'),'height':item.get('height'),'timestamp_utc':iso_ms(item.get('timestamp')),'answer_candidate':str(item.get('text') or '')[:4000],'manual_next_step':'Bugle message part row. text/plain rows may be bodies; uri/content-type rows are attachment references requiring controlled recovery from app files. Join message_id/conversation_id before attribution.'})
    except Exception:
        return rows
    finally:conn.close()
    return rows
