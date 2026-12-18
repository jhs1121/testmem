import json
import sqlite3
import tempfile
import unittest
import plistlib
from pathlib import Path

from macdfir_sidecar.geointel import enrich_location_row
from macdfir_sidecar.ios_knowledgec import parse_ios_knowledgec_database
from macdfir_sidecar.android_notifications import parse_android_notification_database
from macdfir_sidecar.ios_datausage import parse_ios_datausage_database
from macdfir_sidecar.ios_interactionc import parse_ios_interactionc_database
from macdfir_sidecar.ios_calendar import parse_ios_calendar_database
from macdfir_sidecar.ios_appstate import parse_ios_application_state_database
from macdfir_sidecar.ios_reminders import parse_ios_reminders_database
from macdfir_sidecar.android_samsung_secure_folder import parse_samsung_secure_folder_historylog
from macdfir_sidecar.ios_accounts import parse_ios_accounts_database
from macdfir_sidecar.ios_wifi import parse_ios_wifi_plist
from macdfir_sidecar.ios_bluetooth import parse_ios_bluetooth_plist
from macdfir_sidecar.ios_device_plist import parse_ios_device_plist
from macdfir_sidecar.leapp import flatten_cached_json
from macdfir_sidecar.mobile_apps import carve_printable_text, correlate_x_signal_transitions, parse_mobile_analytics_events, parse_signal_log_file, parse_session_extension_cache, parse_x_dmv2_database, parse_mobile_browser_database
from macdfir_sidecar.mobile_zip_scan import scan_text_root


class MobileEnrichmentTest(unittest.TestCase):
    def test_geointel_identifies_nearest_airport(self):
        row = enrich_location_row({"Latitude": "40.81182098", "Longitude": "-73.07979583"})
        self.assertIn("Mac Arthur", row["nearest_airport_name"])
        self.assertEqual(row["nearest_airport_iata"], "ISP")
        self.assertLess(row["nearest_airport_distance_km"], 5)

    def test_leapp_json_flattens_geolocation(self):
        rows, locations = flatten_cached_json({"response": {"venue": {"location": {"lat": 40.1, "lng": -73.2}}}}, "x.json")
        self.assertTrue(rows)
        self.assertEqual(locations[0]["coordinate_pair_spaced"], "40.1, -73.2")

    def test_carved_mobile_analytics_events(self):
        payload = b'prefix{"query":"fun festive sweater","title":"Fun festive sweater","eventTime":"2025-12-11T18:43:26.729Z"}suffix'
        carved = []
        for hit in carve_printable_text(payload):
            hit["database"] = "app.sqlite"
            hit["source"] = "wal"
            carved.append(hit)
        events = parse_mobile_analytics_events(carved)
        self.assertTrue(any(row.get("query") == "fun festive sweater" for row in events))

    def test_x_dmv2_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "account-dmv2.db"
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE dm_entry(entry_id TEXT, conversation_id TEXT, sequence_number INTEGER, timestamp INTEGER, entry_type TEXT, sender_id INTEGER, plain_text TEXT, message_status TEXT)")
            conn.execute("CREATE TABLE dm_mark_read_event(event_sequence_number INTEGER, conversation_id TEXT, timestamp INTEGER, seen_until_sequence_number INTEGER)")
            conn.execute("INSERT INTO dm_entry VALUES('id','conv',10,1765500054490,'message',1,'phone +18024954197','Sent')")
            conn.execute("INSERT INTO dm_mark_read_event VALUES(11,'conv',1765500054490,10)")
            conn.commit()
            conn.close()
            rows = parse_x_dmv2_database(path, "account-dmv2.db")
        self.assertEqual(len([row for row in rows if row["record_type"] == "x_dm_message"]), 1)
        receipt = next(row for row in rows if row["record_type"] == "x_dm_read_receipt")
        self.assertEqual(receipt["message_timestamp_utc"], "2025-12-12T00:40:54.490000+00:00")

    def test_text_log_scan_extracts_uuid_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            out = Path(tmp) / "out"
            target = root / "private" / "var" / "db" / "diagnostics"
            target.mkdir(parents=True)
            (target / "logd_helper.0.log").write_text("2025-11-04 logd_helper[106]: Harvesting: 7FF3F498-1C03-3CB5-B102-51CC57580B9C\n", encoding="utf-8")
            result = scan_text_root(root, out)
            text = (out / "mobile_text_evidence.jsonl").read_text(encoding="utf-8")
        self.assertEqual(result["files"], 1)
        self.assertIn("7FF3F498-1C03-3CB5-B102-51CC57580B9C", text)


    def test_signal_log_and_cross_platform_elapsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "org.whispersystems.signal.SignalNSE test.log"
            log.write_text("2025/12/12 00:43:27:133  INF [MessageReceiver:198 handleRequest]: Received (-> PNI) 1765500206567 (serverTimestamp: 1765500206639) w/[data [body, profileKey]] from <ACI:xxxx> (isUrgent: true)\n", encoding="utf-8")
            signal_rows = parse_signal_log_file(log, log.name)
        x_rows = [{"record_type": "x_dm_read_receipt", "plain_text": "my number is +18024954197", "read_timestamp": 1765500054490}]
        transitions = correlate_x_signal_transitions(x_rows + signal_rows)
        self.assertTrue(any(row.get("event_type") == "data" for row in signal_rows))
        self.assertEqual(transitions[0]["elapsed_hhmmss_ms"], "00:02:32.077")


    def test_session_extension_cache_estimates_external_contacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "private/var/mobile/Containers/Shared/AppGroup/x/extensionCache/conversations"
            for conv, sub in [("a" * 64, "dedupe/x"), ("b" * 64, "dedupe/x"), ("c" * 64, "dedupe/x"), ("d" * 64, "dumps/x")]:
                target = base / conv / sub
                target.parent.mkdir(parents=True)
                target.write_bytes(b"x")
            rows = parse_session_extension_cache(sorted(path for path in root.rglob("*") if path.is_file()), root)
        overview = next(row for row in rows if row["record_type"] == "session_conversation_overview")
        self.assertEqual(overview["conversation_count"], 4)
        self.assertEqual(overview["estimated_external_contact_count"], 3)



if __name__ == "__main__":
    unittest.main()


def test_mobile_scan_writes_analyst_handoff():
    import sqlite3
    import tempfile
    from pathlib import Path
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        out = Path(tmp) / "out"
        root.mkdir()
        db = root / "app.sqlite"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE messages(sender TEXT, body TEXT, timestamp INTEGER)")
        conn.execute("INSERT INTO messages VALUES('alice','hello manual handoff',1765500054490)")
        conn.commit()
        conn.close()
        result = scan_mobile_root(root, out)
        handoff = (out / "mobile_analyst_handoff.md").read_text(encoding="utf-8")
        assert result["analyst_handoff"]["databases"] == 1
        assert "app.sqlite" in handoff
        assert "mobile_app_records.jsonl" in handoff


def test_wechat_key_material_extracts_imei_uin_and_derives_candidate():
    import tempfile
    from pathlib import Path
    from macdfir_sidecar.mobile_apps import extract_wechat_key_material
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        prefs=root/'data/data/com.tencent.mm/shared_prefs'
        prefs.mkdir(parents=True)
        (prefs/'com.tencent.mm_preferences.xml').write_text('<map><int name="last_login_uin" value="987654321"/><string name="imei">123456789012345</string></map>',encoding='utf-8')
        result=extract_wechat_key_material(sorted(root.rglob('*')),root)
        assert result['candidates']
        row=result['candidates'][0]
        assert row['imei']=='123456789012345'
        assert row['uin']=='987654321'
        assert len(row['_derived_key'])==7
        assert 'derived_key' not in row


def test_wechat_sqlite_semantic_messages_and_payment_xml(tmp_path):
    import sqlite3
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';base=root/'data/data/com.tencent.mm/MicroMsg/abc'
    base.mkdir(parents=True)
    db=base/'EnMicroMsg-decrypted.sqlite'
    conn=sqlite3.connect(db)
    conn.execute('create table rcontact(username text,nickname text,conRemark text)')
    conn.execute('insert into rcontact values(?,?,?)',('wxid_peer','Peer Nick','Peer Remark'))
    conn.execute('insert into rcontact values(?,?,?)',('wxid_sender','Sender Nick','Sender Remark'))
    import hashlib
    avatar_dir=base/'avatar'/hashlib.md5(b'wxid_peer').hexdigest()[:2]/hashlib.md5(b'wxid_peer').hexdigest()[2:4];avatar_dir.mkdir(parents=True)
    (avatar_dir/('user_'+hashlib.md5(b'wxid_peer').hexdigest()+'.png')).write_bytes(b'\x89PNG\r\n\x1a\navatar')
    conn.execute('create table message(msgId int,msgSvrId int,type int,isSend int,createTime int,talker text,content text,imgPath text)')
    xml='<msg><appmsg type="2000"><title>transfer</title><wcpayinfo><paymsgid>p1</paymsgid><feedesc>￥100.00</feedesc></wcpayinfo></appmsg></msg>'
    conn.execute('insert into message values(?,?,?,?,?,?,?,?)',(1,99,49,0,1765500000000,'wxid_peer',xml,'img1'))
    conn.execute('insert into message values(?,?,?,?,?,?,?,?)',(2,100,1,1,1765500001000,'wxid_peer','hello',''))
    conn.execute('insert into message values(?,?,?,?,?,?,?,?)',(3,101,1,0,1765500002000,'room@chatroom','wxid_sender:\ngroup hello',''))
    sysxml='<sysmsgtemplate><content_template><template>$names$ 加入群聊</template></content_template><link name="names"><member><nickname>Alice</nickname></member></link></sysmsgtemplate>'
    conn.execute('insert into message values(?,?,?,?,?,?,?,?)',(4,102,10000,0,1765500003000,'room@chatroom',sysxml,''))
    conn.execute('create table chatroom(username text,roomowner text,memberlist text,memberCount int,chatroomnick text)')
    conn.execute('insert into chatroom values(?,?,?,?,?)',('room@chatroom','wxid_sender','wxid_sender;wxid_peer',2,'Test Room'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    import json
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    messages=[row for row in rows if row.get('record_type')=='wechat_message']
    assert len(messages)==4
    payment=next(row for row in messages if row.get('server_message_id')==99)
    assert payment['payment_feedesc']=='￥100.00'
    assert payment['talker_nickname']=='Peer Nick'
    assert payment['sender_hint']=='peer'
    group=next(row for row in messages if row.get('server_message_id')==101)
    assert group['group_sender_wxid']=='wxid_sender'
    assert group['group_sender_remark']=='Sender Remark'
    assert group['content']=='group hello'
    contact=next(row for row in rows if row.get('record_type')=='wechat_contact' and row.get('username')=='wxid_peer')
    assert contact['correlated_avatars'][0]['sha256']
    system=next(row for row in messages if row.get('server_message_id')==102)
    assert system['system_template']=='Alice 加入群聊'
    member=next(row for row in rows if row.get('record_type')=='wechat_group_member' and row.get('member')=='wxid_peer')
    assert member['room']=='room@chatroom' and member['member_remark']=='Peer Remark'


def test_android_build_fingerprint_marketing_model_mapping(tmp_path):
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';(root/'system').mkdir(parents=True)
    (root/'system/build.prop').write_text('ro.product.device=violet\nro.product.brand=xiaomi\nro.build.fingerprint=xiaomi/violet/violet:10/QKQ1.190915.002/V12.0.1.0:user/release-keys\n')
    out=tmp_path/'out';scan_mobile_root(root,out)
    import json
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    row=next(row for row in rows if row.get('record_type')=='android_device_properties')
    assert row['fingerprint_device']=='violet'
    assert row['marketing_model_guess']=='Redmi Note 7 Pro'
    assert row['marketing_model_confidence']=='codename-mapping-heuristic'


def test_whatsapp_semantic_contacts_and_messages(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';root.mkdir()
    db=root/'msgstore.db';conn=sqlite3.connect(db)
    conn.execute('create table jid(_id integer primary key,raw_string text,user text,server text)')
    conn.execute('insert into jid values(1,?,?,?)',('8613800138000@s.whatsapp.net','8613800138000','s.whatsapp.net'))
    conn.execute('create table chat(_id integer primary key,jid_row_id integer,subject text,sort_timestamp integer)')
    conn.execute('insert into chat values(1,1,NULL,1700000000000)')
    conn.execute('create table message(_id integer primary key,chat_row_id integer,from_me integer,key_id text,sender_jid_row_id integer,timestamp integer,text_data text,message_type integer)')
    conn.execute('insert into message values(1,1,0,?,1,1700000000000,?,0)',('abc','flag{whatsapp-semantic}'))
    conn.execute('create table wa_contacts(jid text,number text,display_name text,wa_name text)')
    conn.execute('insert into wa_contacts values(?,?,?,?)',('8613800138000@s.whatsapp.net','8613800138000','Alice','Ali'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    message=next(row for row in rows if row.get('record_type')=='whatsapp_message')
    contact=next(row for row in rows if row.get('record_type')=='whatsapp_contact')
    assert message['text']=='flag{whatsapp-semantic}'
    assert message['sender']=='8613800138000@s.whatsapp.net'
    assert message['timestamp_utc']=='2023-11-14T22:13:20+00:00'
    assert contact['display_name']=='Alice'


def test_safari_history_and_bookmarks(tmp_path):
    import sqlite3,plistlib,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    safari=tmp_path/'phone/Library/Safari';safari.mkdir(parents=True)
    db=safari/'History.db';conn=sqlite3.connect(db)
    conn.execute('create table history_items(id integer primary key,url text,domain_expansion text,visit_count integer,daily_recounts integer,weekly_recounts integer,autocomplete_triggers integer,should_recompute integer,visit_count_score integer,status_code integer)')
    conn.execute('insert into history_items values(1,?,?,1,0,0,0,0,0,200)',('https://example.com/safari','example.com'))
    conn.execute('create table history_visits(id integer primary key,history_item integer,visit_time real,title text,load_successful integer,http_non_get integer,attributes integer,score integer,snapshotBitmapCacheItemID integer)')
    conn.execute('insert into history_visits values(1,1,?,?,1,0,0,0,0)',(720000000,'Safari Test'))
    conn.commit();conn.close()
    (safari/'Bookmarks.plist').write_bytes(plistlib.dumps({'Children':[{'Title':'Favorites','Children':[{'URLString':'https://example.com/bookmark','URlDictionary':{'title':'BookmarkTitle'}}]}]}))
    out=tmp_path/'out';scan_mobile_root(tmp_path/'phone',out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    history=next(row for row in rows if row.get('record_type')=='safari_history_visit')
    bookmark=next(row for row in rows if row.get('record_type')=='safari_bookmark')
    assert history['url']=='https://example.com/safari'
    assert history['timestamp_utc']=='2023-10-26T08:00:00+00:00'
    assert bookmark['title']=='BookmarkTitle'
    assert bookmark['folder']=='Favorites'


def test_android_sms_contacts_and_call_log(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'data';root.mkdir()
    conn=sqlite3.connect(root/'mmssms.db')
    conn.execute('create table sms(_id integer primary key,thread_id integer,address text,date integer,date_sent integer,type integer,read integer,body text,service_center text)')
    conn.execute('insert into sms values(1,1,?,1700000000000,1700000000000,2,1,?,?)',('10086','flag{sms-body}','+8613800000000'))
    conn.execute('create table pdu(_id integer,thread_id integer,date integer,m_type integer,sub text,ct_t text)')
    conn.execute('insert into pdu values(1,1,1700000000,128,?,?)',('MMS subject','application/vnd.wap.multipart.related'))
    conn.execute('create table addr(msg_id integer,address text,type integer,charset integer)')
    conn.execute('insert into addr values(1,?,137,106)',('+8613800138000',))
    conn.execute('insert into addr values(1,?,151,106)',('+8613900139000',))
    conn.execute('create table part(_id integer,mid integer,seq integer,ct text,name text,text text,data blob)')
    conn.execute('insert into part values(1,1,0,?,?,?,?)',('image/jpeg','photo.jpg','',b'\xff\xd8JPEGDATA'))
    conn.commit();conn.close()
    conn=sqlite3.connect(root/'contacts2.db')
    conn.execute('create table mimetypes(_id integer,mimetype text)')
    conn.execute("insert into mimetypes values(1,'vnd.android.cursor.item/phone_v2')")
    conn.execute('create table raw_contacts(_id integer,contact_id integer,display_name text,deleted integer,account_id integer,times_contacted integer,last_time_contacted integer,starred integer)')
    conn.execute('insert into raw_contacts values(1,1,?,0,1,3,1700000000000,1)',('Alice',))
    conn.execute('create table data(_id integer,raw_contact_id integer,mimetype_id integer,data1 text,data2 text,data3 text)')
    conn.execute('insert into data values(1,1,1,?,?,?)',('13800138000','mobile','x'))
    conn.execute('create table calls(_id integer,number text,name text,date integer,duration integer,type integer,is_read integer)')
    conn.execute('insert into calls values(1,?,?,1700000000000,32,3,0)',('13800138000','Alice'))
    conn.commit();conn.close()
    conn=sqlite3.connect(root/'downloads.db')
    conn.execute('create table downloads(_id integer,uri text,title text,description text,local_uri text,media_type text,status integer,current_bytes integer,total_bytes integer,lastmod integer,deleted integer,destination integer,notificationpackage text)')
    conn.execute('insert into downloads values(1,?,?,?,?,?,?,?,?,?,?,?,?)',('https://example.com/evidence.apk','evidence.apk','download','file:///sdcard/Download/evidence.apk','application/vnd.android.package-archive',200,100,100,1700000000000,0,0,'com.android.chrome'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    sms=next(row for row in rows if row.get('record_type')=='android_sms_message')
    contact=next(row for row in rows if row.get('record_type')=='android_contact_data')
    call=next(row for row in rows if row.get('record_type')=='android_call_log')
    assert sms['body']=='flag{sms-body}' and sms['direction']=='outgoing'
    assert contact['value']=='13800138000' and contact['kind']=='phone'
    assert call['call_type']=='missed' and call['duration_seconds']==32
    pdu=next(row for row in rows if row.get('record_type')=='android_mms_pdu')
    part=next(row for row in rows if row.get('record_type')=='android_mms_part')
    assert pdu['sender']=='+8613800138000' and pdu['recipients']==['+8613900139000']
    assert part['content_type']=='image/jpeg' and part['export_path'] and (tmp_path/'out'/'android_mms_parts'/'mms_1_1_photo.jpg').exists()
    download=next(row for row in rows if row.get('record_type')=='android_download')
    assert download['url']=='https://example.com/evidence.apk' and download['bytes_so_far']==100


def test_qq_contacts_groups_and_ciphertext_handoff(tmp_path):
    import sqlite3
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';base=root/'data/data/com.tencent.mobileqq/databases';base.mkdir(parents=True)
    db=base/'123456789.db';conn=sqlite3.connect(db)
    conn.execute('create table mr_friend_123456789_New(uin text,name text,remark text)')
    conn.execute('insert into mr_friend_123456789_New values(?,?,?)',('111','Friend Nick','Friend Remark'))
    conn.execute('create table mr_troop_123456789(troopuin text,troopname text)')
    conn.execute('insert into mr_troop_123456789 values(?,?)',('222','Group Name'))
    conn.execute('create table mr_msg_123456789_111(msgData blob,time int,senderuin text,msgtype int)')
    conn.execute('insert into mr_msg_123456789_111 values(?,?,?,?)',(b'\x01\x02\x03',1765500000,'111',1))
    conn.commit();conn.close()
    media=root/'Tencent/QQfile_recv';media.mkdir(parents=True);(media/'evidence.txt').write_text('hello')
    out=tmp_path/'out';scan_mobile_root(root,out)
    import json
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    assert any(row.get('record_type')=='qq_contact' and row.get('uin')=='111' for row in rows)
    assert any(row.get('record_type')=='qq_group' and row.get('group_name')=='Group Name' for row in rows)
    msg=next(row for row in rows if row.get('record_type')=='qq_message')
    assert msg['encrypted_or_serialized'] is True
    assert Path(msg['ciphertext_export_path']).read_bytes()==b'\x01\x02\x03'
    assert any(row.get('record_type')=='qq_media_file' and 'QQfile_recv' in row.get('source_file','') for row in rows)


def test_shared_prefs_account_identity_extraction(tmp_path):
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';prefs=root/'data/data/com.ss.android.ugc.aweme/shared_prefs';prefs.mkdir(parents=True)
    (prefs/'aweme_user.xml').write_text('<map><string name="uid">123456</string><string name="sec_uid">secabc</string><string name="access_token">tok</string><string name="noise">ignore</string></map>')
    out=tmp_path/'out';scan_mobile_root(root,out)
    import json
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    prefs_rows=[row for row in rows if row.get('record_type')=='mobile_shared_preference']
    assert {row['preference_name'] for row in prefs_rows}>={'uid','sec_uid','access_token'}
    assert all(row['package']=='com.ss.android.ugc.aweme' for row in prefs_rows)
    assert next(row for row in prefs_rows if row['preference_name']=='access_token')['sensitive_hint'] is True


def test_mmkv_physical_writes_and_delete_history(tmp_path):
    import struct
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    def var(n):
        out=b''
        while True:
            b=n&0x7f;n>>=7
            if n:out+=bytes([b|0x80])
            else:return out+bytes([b])
    def item(k,v):return var(len(k))+k+var(len(v))+v
    body=var(len(item(b'user_id',b'12345')+item(b'token',b'abc')+item(b'token',b'')))+item(b'user_id',b'12345')+item(b'token',b'abc')+item(b'token',b'')
    root=tmp_path/'phone';d=root/'data/data/com.tencent.mm/MMKV';d.mkdir(parents=True)
    (d/'account').write_bytes(struct.pack('<I',len(body))+body)
    out=tmp_path/'out';scan_mobile_root(root,out)
    import json
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    entries=[row for row in rows if row.get('record_type')=='mmkv_entry']
    assert len(entries)==3
    assert entries[0]['value_text']=='12345'
    assert entries[2]['operation']=='delete'
    assert entries[2]['previous_write_index']==1


def test_wechat_dat_xor_media_decode(tmp_path):
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';cache=root/'data/data/com.tencent.mm/MicroMsg/x/FileStorage/Image'
    cache.mkdir(parents=True)
    key=0x42
    png=b'\x89PNG\r\n\x1a\n'+b'0'*64
    (cache/'img.dat').write_bytes(bytes(v^key for v in png))
    out=tmp_path/'out'
    result=scan_mobile_root(root,out)
    rows=[__import__('json').loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    row=next(row for row in rows if row.get('record_type')=='wechat_dat_decoded')
    assert row['xor_key_hex']=='0x42'
    assert row['decoded_type']=='png'
    assert Path(row['decoded_path']).read_bytes()==png


def test_sqlite_unallocated_deleted_record_recovery(tmp_path):
    import sqlite3
    from macdfir_sidecar.mobile_apps import carve_sqlite_btree_records
    db=tmp_path/'deleted.db'
    conn=sqlite3.connect(db)
    conn.execute('pragma secure_delete=OFF')
    conn.execute('pragma auto_vacuum=0')
    conn.execute('create table msg(id integer primary key, body text, num int)')
    conn.execute('insert into msg(body,num) values(?,?)',('hello deleted candidate',42))
    conn.commit();conn.execute('delete from msg');conn.commit();conn.close()
    rows=carve_sqlite_btree_records(db,'deleted.db')
    deleted=[row for row in rows if row.get('recovery_method')=='unallocated-scan']
    assert any('hello deleted candidate' in row.get('text_preview','') for row in deleted)


def test_whatsapp_crypt14_authenticated_decrypt(tmp_path):
    import sqlite3,zlib,os
    import pytest
    pytest.importorskip('Crypto.Cipher')
    from Crypto.Cipher import AES
    from macdfir_sidecar.mobile_apps import decrypt_whatsapp_crypt_databases
    whatsapp=tmp_path/'com.whatsapp'/'files';whatsapp.mkdir(parents=True)
    src=tmp_path/'plain.db';conn=sqlite3.connect(src);conn.execute('create table messages(text text)');conn.execute('insert into messages values(?)',('secret hello whatsapp',));conn.commit();conn.close()
    keymat=os.urandom(158);nonce=os.urandom(16);header=b'crypt14-test-header'.ljust(51,b'\0')
    cipher=AES.new(keymat[126:158],AES.MODE_GCM,nonce=nonce);cipher.update(header)
    ct,tag=cipher.encrypt_and_digest(zlib.compress(src.read_bytes()))
    (whatsapp/'msgstore.db.crypt14').write_bytes(header+nonce+ct+tag);(whatsapp/'key').write_bytes(keymat)
    db=[];records=[];carved=[]
    rows=decrypt_whatsapp_crypt_databases(list(tmp_path.rglob('*')),tmp_path,tmp_path/'out',db,records,carved)
    assert rows[0]['status']=='authenticated_decrypted'
    assert any(row.get('row',{}).get('text')=='secret hello whatsapp' for row in records)
    assert any(row.get('record_type')=='whatsapp_message' and row.get('text')=='secret hello whatsapp' for row in rows)


def test_android_gms_download_schema_real_sample_when_available():
    from pathlib import Path
    path=Path('/tmp/public-forensic-corpus/ctf-archives-index/ctfs/UCTF/2023/forensic/Deleted_Message/data/com.google.android.gms/databases/downloads.db')
    if not path.exists():
        import pytest
        pytest.skip('public UCTF Android download sample unavailable')
    from macdfir_sidecar.android_telephony import parse_android_downloads_database
    rows=parse_android_downloads_database(path,'downloads.db')
    assert len(rows)==1
    assert rows[0]['url']=='https://dl.google.com/vision/1/creditcard/params_expdate_c45e5b7.dat'
    assert rows[0]['title']=='params_expdate_c45e5b7.dat'
    assert rows[0]['sha1']=='c45e5b78490cf2cdf106ae1412f2919541964402'


def test_android_packages_xml_inventory(tmp_path):
    import json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'system';root.mkdir()
    (root/'packages.xml').write_text('<packages version="13"><package name="com.tencent.mm" codePath="/data/app/com.tencent.mm-1" version="1700" ft="18ad7a89f00" ut="18ad7a89f00" userId="10123"><perms><item name="android.permission.CAMERA" granted="true"/></perms></package></packages>')
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    package=next(row for row in rows if row.get('record_type')=='android_package')
    assert package['package_name']=='com.tencent.mm'
    assert package['install_timestamp_utc']=='2023-09-27T17:21:06.816000+00:00'
    assert package['permissions'][0]['name']=='android.permission.CAMERA'


def test_android_accounts_redact_tokens_but_preserve_correlation(tmp_path):
    import sqlite3,json,hashlib
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'system';root.mkdir()
    conn=sqlite3.connect(root/'accounts.db')
    conn.execute('create table accounts(_id integer,name text,type text,password text,auth_token text)')
    conn.execute('insert into accounts values(1,?,?,?,?)',('user@example.com','com.google','pw','token123'))
    conn.execute('create table authtokens(_id integer,accounts_id integer,type text,authtoken text)')
    conn.execute('insert into authtokens values(1,1,?,?)',('oauth2','secret-token'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    account=next(row for row in rows if row.get('record_type')=='android_account')
    token=next(row for row in rows if row.get('record_type')=='android_auth_token')
    assert account['name']=='user@example.com' and account['has_auth_token'] is True
    assert 'token123' not in json.dumps(account)
    assert account['auth_token_sha256']==hashlib.sha256(b'token123').hexdigest()
    assert token['token_sha256']==hashlib.sha256(b'secret-token').hexdigest()


def test_android_legacy_email_provider_messages_bodies_attachments(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'mail';root.mkdir()
    conn=sqlite3.connect(root/'EmailProvider.db')
    conn.execute('create table Account(_id integer,emailAddress text,displayName text)')
    conn.execute('insert into Account values(1,?,?)',('user@example.com','User'))
    conn.execute('create table Message(_id integer,accountKey integer,mailboxKey integer,timeStamp integer,subject text,fromList text,toList text,snippet text,flagRead integer,flagAttachment integer,serverId text)')
    conn.execute('insert into Message values(1,1,1,1700000000000,?,?,?,?,1,1,?)',('flag email','attacker@example.com','user@example.com','preview','srv1'))
    conn.execute('create table Attachment(_id integer,messageKey integer,fileName text,mimeType text,size integer,contentUri text)')
    conn.execute('insert into Attachment values(1,1,?,?,?,?)',('evil.apk','application/vnd.android.package-archive',1234,'content://x'))
    conn.commit();conn.close()
    conn=sqlite3.connect(root/'EmailProviderBody.db')
    conn.execute('create table Body(_id integer,messageKey integer,textContent text,htmlContent text)')
    conn.execute('insert into Body values(1,1,?,?)',('flag{email-body}','<b>html</b>'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    message=next(row for row in rows if row.get('record_type')=='android_email_message')
    body=next(row for row in rows if row.get('record_type')=='android_email_body')
    attachment=next(row for row in rows if row.get('record_type')=='android_email_attachment')
    assert message['subject']=='flag email' and message['sender']=='attacker@example.com'
    assert body['message_key']==1 and body['text_content']=='flag{email-body}'
    assert attachment['file_name']=='evil.apk'


def test_android_calendar_events_attendees(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'calendar';root.mkdir()
    conn=sqlite3.connect(root/'calendar.db')
    conn.execute('create table Calendars(_id integer,account_name text,account_type text,calendar_displayName text,ownerAccount text,sync_events integer)')
    conn.execute('insert into Calendars values(1,?,?,?,?,1)',('user@example.com','com.google','Personal','user@example.com'))
    conn.execute('create table Events(_id integer,calendar_id integer,title text,eventLocation text,description text,dtstart integer,dtend integer,allDay integer,organizer text,eventTimezone text,deleted integer)')
    conn.execute('insert into Events values(1,1,?,?,?,1700000000000,1700003600000,0,?,?,0)',('Meet attacker','Cafe','flag{calendar-event}','attacker@example.com','Asia/Shanghai'))
    conn.execute('create table Attendees(_id integer,event_id integer,attendeeName text,attendeeEmail text,attendeeRelationship integer,attendeeStatus integer)')
    conn.execute('insert into Attendees values(1,1,?,?,2,1)',('Attacker','attacker@example.com'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    event=next(row for row in rows if row.get('record_type')=='android_calendar_event')
    attendee=next(row for row in rows if row.get('record_type')=='android_calendar_attendee')
    assert event['title']=='Meet attacker' and event['description']=='flag{calendar-event}'
    assert event['start_timestamp_utc']=='2023-11-14T22:13:20+00:00'
    assert attendee['email']=='attacker@example.com' and attendee['event_id']==1


def test_mobile_firefox_bookmarks_join_places(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'firefox';root.mkdir()
    conn=sqlite3.connect(root/'places.sqlite')
    conn.execute('create table moz_places(id integer,url text,title text,visit_count integer,last_visit_date integer)')
    conn.execute('insert into moz_places values(1,?,?,2,1700000000000000)',('https://example.com/bookmark','PlaceTitle'))
    conn.execute('create table moz_bookmarks(id integer,type integer,parent integer,position integer,title text,fk integer,dateAdded integer,lastModified integer)')
    conn.execute('insert into moz_bookmarks values(1,1,2,0,?,1,1700000000000000,1700000001000000)',('BookmarkTitle',))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    bookmark=next(row for row in rows if row.get('record_type')=='mobile_firefox_bookmark')
    assert bookmark['title']=='BookmarkTitle'
    assert bookmark['url']=='https://example.com/bookmark'
    assert bookmark['date_added_utc']=='2023-11-14T22:13:20+00:00'


def test_mobile_chromium_and_firefox_cookies(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'browser';root.mkdir()
    conn=sqlite3.connect(root/'Cookies')
    conn.execute('create table cookies(creation_utc integer,host_key text,name text,value text,encrypted_value blob,path text,expires_utc integer,is_secure integer,is_httponly integer,last_access_utc integer)')
    conn.execute('insert into cookies values(13350000000000000,?,?,?,?,?,13350000600000000,1,1,13350000300000000)',('.example.com','session','cookie-value',b'', '/',))
    conn.commit();conn.close()
    conn=sqlite3.connect(root/'places.sqlite')
    conn.execute('create table moz_cookies(id integer,host text,name text,value text,path text,expiry integer,lastAccessed integer,creationTime integer,isSecure integer,isHttpOnly integer,sameSite integer)')
    conn.execute('insert into moz_cookies values(1,?,?,?,?,1700003600,1700000000000000,1700000000000000,1,1,2)',('.example.org','ff','ff-value','/'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    chromium=next(row for row in rows if row.get('record_type')=='mobile_chromium_cookie')
    firefox=next(row for row in rows if row.get('record_type')=='mobile_firefox_cookie')
    assert chromium['value']=='cookie-value' and chromium['secure'] and chromium['httponly']
    assert chromium['expires_time_utc']=='2024-01-17T21:30:00+00:00'
    assert firefox['value']=='ff-value' and firefox['expiry_utc']=='2023-11-14T23:13:20+00:00'


def test_mobile_chromium_login_inventory_hashes_encrypted_password(tmp_path):
    import sqlite3,json,hashlib
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'browser';root.mkdir()
    conn=sqlite3.connect(root/'Login Data')
    conn.execute('create table logins(origin_url text,username_value text,password_value blob,times_used integer,date_created integer,date_last_used integer,signon_realm text)')
    conn.execute('insert into logins values(?,?,?,?,?,?,?)',('https://example.com/login','alice',b'encrypted-password',3,13350000000000000,13350000100000000,'https://example.com/'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    login=next(row for row in rows if row.get('record_type')=='mobile_chromium_login')
    assert login['username']=='alice' and login['times_used']==3
    assert login['encrypted_password_sha256']==hashlib.sha256(b'encrypted-password').hexdigest()
    assert 'encrypted-password' not in json.dumps(login)


def test_android_media_store_gps_dimensions_and_owner(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'media';root.mkdir()
    conn=sqlite3.connect(root/'external.db')
    conn.execute('create table files(_id integer,_data text,_display_name text,_size integer,mime_type text,date_added integer,date_modified integer,datetaken integer,latitude real,longitude real,bucket_display_name text,owner_package_name text,relative_path text,width integer,height integer,volume_name text)')
    conn.execute('insert into files values(1,?,?,?,?,1700000000,1700000000,1700000000000,31.1,121.2,?,?,?,1080,1920,?)',('/sdcard/DCIM/Camera/photo.jpg','photo.jpg',12345,'image/jpeg','Camera','com.android.camera','DCIM/Camera/','external_primary'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    item=next(row for row in rows if row.get('record_type')=='android_media_store_item')
    assert item['file_path']=='/sdcard/DCIM/Camera/photo.jpg'
    assert item['latitude']==31.1 and item['longitude']==121.2
    assert item['width']==1080 and item['volume_name']=='external_primary'
    assert item['date_taken_utc']=='2023-11-14T22:13:20+00:00'


def test_android_wifi_and_bluetooth_configs_redact_credentials(tmp_path):
    import json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'connectivity';root.mkdir()
    (root/'WifiConfigStore.xml').write_text('<?xml version="1.0"?><WifiConfigStoreData><NetworkList><Network><WifiConfiguration><string name="SSID">&quot;CoffeeShop&quot;</string><string name="PreSharedKey">&quot;secretpass&quot;</string><string name="BSSID">aa:bb:cc:dd:ee:ff</string></WifiConfiguration></Network></NetworkList></WifiConfigStoreData>',encoding='utf-8')
    (root/'bt_config.conf').write_text('[AA:BB:CC:DD:EE:01]\nName = Car Stereo\nLinkKey = abcdef1234567890abcdef1234567890\nDevType = 7936\n',encoding='utf-8')
    (root/'settings_secure.xml').write_text('<settings><setting name="default_input_method" value="com.example.keyboard/.IME"/></settings>',encoding='utf-8')
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    wifi=next(row for row in rows if row.get('record_type')=='android_wifi_network')
    bluetooth=next(row for row in rows if row.get('record_type')=='android_bluetooth_config')
    assert wifi['ssid_or_fqdn']=='CoffeeShop' and wifi['credential_length']==10
    assert 'secretpass' not in json.dumps(rows)
    assert bluetooth['device_address']=='AA:BB:CC:DD:EE:01' and bluetooth['name']=='Car Stereo'
    setting=next(row for row in rows if row.get('key')=='default_input_method')
    assert setting['value']=='com.example.keyboard/.IME'
    assert 'abcdef1234567890abcdef1234567890' not in json.dumps(rows)


def test_ios_keychain_backup_metadata_redacts_payload(tmp_path):
    import plistlib,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'ios';root.mkdir()
    (root/'keychain-backup.plist').write_bytes(plistlib.dumps({'BackupKeybag':b'abc','items':[{'acct':'alice','svce':'com.example','agrp':'TEAM.com.example','labl':'Example token','pdmn':'ak','v_Data':b'encrypted-token','kcls':1}]}))
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    item=next(row for row in rows if row.get('record_type')=='ios_keychain_item')
    assert item['account']=='alice' and item['service']=='com.example'
    assert item['payload_length']==15 and item['payload_present']
    assert 'encrypted-token' not in json.dumps(rows)


def test_ios_backup_manifest_file_map_and_handoff(tmp_path):
    import sqlite3,plistlib,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'backup';root.mkdir()
    conn=sqlite3.connect(root/'Manifest.db')
    conn.execute('create table Files(fileID text,domain text,relativePath text,flags integer,file blob)')
    conn.execute('insert into Files values(?,?,?,?,?)',('aabbcc','HomeDomain','Library/Preferences/test.plist',2,plistlib.dumps({'Size':123,'ProtectionClass':4})))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    item=next(row for row in rows if row.get('record_type')=='ios_backup_manifest_file')
    assert item['backup_storage_path']=='aa/aabbcc'
    assert item['relative_path']=='Library/Preferences/test.plist' and item['logical_size']==123
    assert (out/'ios_backup_file_map.csv').read_text().count('Library/Preferences/test.plist')==1
    assert 'first two hex chars' in (out/'ios_backup_analyst_handoff.md').read_text()


def test_ios_sms_calls_contacts_semantic_rows(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'ios';root.mkdir()
    conn=sqlite3.connect(root/'sms.db')
    conn.execute('create table message(ROWID integer,guid text,text text,handle_id integer,service text,date integer,is_from_me integer)')
    conn.execute('insert into message values(1,?,?,?,?,722294000,1)',('g1','flag{ios-sms}',2,'iMessage'))
    conn.execute('create table handle(ROWID integer,id text,country text,service text)')
    conn.execute('insert into handle values(?,?,?,?)',(2,'+1555','us','iMessage'))
    conn.commit();conn.close()
    conn=sqlite3.connect(root/'CallHistory.storedata')
    conn.execute('create table ZCALLRECORD(Z_PK integer,ZADDRESS text,ZDATE real,ZDURATION real,ZANSWERED integer,ZOUTGOING integer)')
    conn.execute('insert into ZCALLRECORD values(1,?,?,?,1,1)',('+1555',722294000,30))
    conn.commit();conn.close()
    conn=sqlite3.connect(root/'AddressBook.sqlitedb')
    conn.execute('create table ABPerson(ROWID integer,First text,Last text,Organization text,CreationDate real)')
    conn.execute('insert into ABPerson values(1,?,?,?,722294000)',('Alice','Smith','ACME'))
    conn.execute('create table ABMultiValue(ROWID integer,record_id integer,property integer,value text)')
    conn.execute('insert into ABMultiValue values(1,1,3,?)',('+1555',))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    sms=next(row for row in rows if row.get('record_type')=='ios_sms_message')
    call=next(row for row in rows if row.get('record_type')=='ios_call_record')
    person=next(row for row in rows if row.get('record_type')=='ios_contact_person')
    value=next(row for row in rows if row.get('record_type')=='ios_contact_value')
    assert sms['text']=='flag{ios-sms}' and sms['handle_id']==2
    assert call['number']=='+1555' and call['duration_seconds']==30
    assert person['first_name']=='Alice' and value['value']=='+1555'


def test_ios_notes_exports_note_data_and_text_candidates(tmp_path):
    import sqlite3,gzip,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'ios';root.mkdir()
    conn=sqlite3.connect(root/'Notes.sqlite')
    conn.execute('create table ZICCLOUDSYNCINGOBJECT(Z_PK integer,ZTITLE1 text,ZSNIPPET text,ZCREATIONDATE1 real,ZMODIFICATIONDATE1 real)')
    conn.execute('insert into ZICCLOUDSYNCINGOBJECT values(1,?,?,722294000,722294000)',('Secret Note','snippet'))
    conn.execute('create table ZICNOTEDATA(Z_PK integer,ZNOTE integer,ZDATA blob)')
    conn.execute('insert into ZICNOTEDATA values(1,1,?)',(b'xx'+gzip.compress(b'flag{ios-note-secret}'),))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    note=next(row for row in rows if row.get('record_type')=='ios_note')
    assert note['title']=='Secret Note'
    assert 'flag{ios-note-secret}' in note['text_candidates']
    assert (out/'ios_note_blobs'/'note_1.bin').read_bytes().startswith(b'xx')
    assert 'flag{ios-note-secret}' in (out/'ios_note_blobs'/'note_1_strings.txt').read_text()


def test_ios_photos_asset_metadata(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'ios';root.mkdir()
    conn=sqlite3.connect(root/'Photos.sqlite')
    conn.execute('create table ZASSET(Z_PK integer,ZFILENAME text,ZDIRECTORY text,ZDATECREATED real,ZLATITUDE real,ZLONGITUDE real,ZWIDTH integer,ZHEIGHT integer,ZTRASHEDSTATE integer)')
    conn.execute('insert into ZASSET values(1,?,?,722294000,31.1,121.2,1080,1920,0)',('IMG_0001.JPG','DCIM/100APPLE'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    asset=next(row for row in rows if row.get('record_type')=='ios_photo_asset')
    assert asset['device_path']=='DCIM/100APPLE/IMG_0001.JPG'
    assert asset['latitude']==31.1 and asset['width']==1080
    assert asset['created_utc']=='2023-11-21T21:13:20+00:00'


def test_mobile_chromium_autofill_entries_and_profiles(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'browser';root.mkdir()
    conn=sqlite3.connect(root/'Web Data')
    conn.execute('create table autofill(name text,value text,count integer,date_created integer,date_last_used integer)')
    conn.execute('insert into autofill values(?,?,?,?,?)',('email','alice@example.com',3,13350000000000000,13350000100000000))
    conn.execute('create table autofill_profiles(guid text,full_name text,street_address text,city text,zip_code text,email_address text,phone_number text,date_modified integer)')
    conn.execute('insert into autofill_profiles values(?,?,?,?,?,?,?,?)',('g1','Alice Smith','1 Main St','Shanghai','200000','alice@example.com','+1555',13350000000000000))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    entry=next(row for row in rows if row.get('record_type')=='mobile_chromium_autofill_entry')
    profile=next(row for row in rows if row.get('record_type')=='mobile_chromium_autofill_profile')
    assert entry['value']=='alice@example.com' and entry['count']==3
    assert profile['full_name']=='Alice Smith' and profile['zip_code']=='200000'


def test_android_appops_and_usagestats_xml_context(tmp_path):
    import json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'system';root.mkdir()
    (root/'appops.xml').write_text('<app-ops><pkg n="com.evil.app"><uid n="10123"><op n="android:fine_location" t="1700000000000" r="" d="5000" m="0"/></uid></pkg></app-ops>',encoding='utf-8')
    (root/'usage-stats.xml').write_text('<usage-stats><pkg name="com.evil.app"><comp cls=".MainActivity" time="1700000000000" type="1"/></pkg></usage-stats>',encoding='utf-8')
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    op=next(row for row in rows if row.get('record_type')=='android_appops_operation')
    usage=next(row for row in rows if row.get('record_type')=='android_usage_event_xml')
    assert op['package']=='com.evil.app' and op['uid']=='10123' and op['operation']=='android:fine_location'
    assert usage['package']=='com.evil.app' and usage['class_name']=='.MainActivity'
    assert op['timestamp_utc']=='2023-11-14T22:13:20+00:00'


def test_ios_safari_bookmarks_db_hierarchy(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'ios';root.mkdir()
    conn=sqlite3.connect(root/'Bookmarks.db')
    conn.execute('create table bookmarks(id integer,type integer,parent integer,pos integer,title text,url text,date_added real)')
    conn.execute('insert into bookmarks values(1,0,0,0,?,?,722294000)',('Example','https://example.com'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    bookmark=next(row for row in rows if row.get('record_type')=='ios_safari_bookmark')
    assert bookmark['title']=='Example' and bookmark['url']=='https://example.com'
    assert bookmark['parent_id']==0 and bookmark['date_added_utc']=='2023-11-21T21:13:20+00:00'


def test_ios_location_cache_wifi_fix(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'ios';root.mkdir()
    conn=sqlite3.connect(root/'cache_encryptedA.db')
    conn.execute('create table WifiLocation(MAC text,Timestamp real,Latitude real,Longitude real,HorizontalAccuracy real)')
    conn.execute('insert into WifiLocation values(?,?,?,?,?)',('aa:bb:cc:dd:ee:ff',722294000,31.1,121.2,5.0))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    fix=next(row for row in rows if row.get('record_type')=='ios_location_fix')
    assert fix['mac_or_bssid']=='aa:bb:cc:dd:ee:ff'
    assert fix['latitude']==31.1 and fix['horizontal_accuracy']==5.0
    assert fix['timestamp_utc']=='2023-11-21T21:13:20+00:00'


def test_google_messages_bugle_parts_participants(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'com.android.messaging';root.mkdir()
    conn=sqlite3.connect(root/'bugle_db')
    conn.execute('create table participants(_id integer,normalized_destination text,send_destination text,display_destination text,blocked integer)')
    conn.execute('insert into participants values(1,?,?,?,0)',('+1555','+1555','Friend'))
    conn.execute('create table conversation_participants(_id integer,conversation_id integer,participant_id integer)')
    conn.execute('insert into conversation_participants values(1,1,1)')
    conn.execute('create table messages(_id integer,conversation_id integer,sender_id integer,sent_timestamp integer,message_protocol integer)')
    conn.execute('insert into messages values(1,1,1,1691777451164,0)')
    conn.execute('create table parts(_id integer,message_id integer,text text,uri text,content_type text,width integer,height integer,timestamp integer,conversation_id integer)')
    conn.execute('insert into parts values(1,1,?,?,?,-1,-1,1691777451164,1)',('uctf{l057_1n_urm14}',None,'text/plain'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    part=next(row for row in rows if row.get('record_type')=='google_messages_part')
    participant=next(row for row in rows if row.get('record_type')=='google_messages_participant')
    assert part['text']=='uctf{l057_1n_urm14}' and part['timestamp_utc'].startswith('2023-08-11')
    assert participant['display_destination']=='Friend'


def test_android_deskclock_templates_instances_cities(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'clock';root.mkdir()
    conn=sqlite3.connect(root/'alarms.db')
    conn.execute('create table alarm_templates(_id integer,hour integer,minutes integer,daysofweek integer,enabled integer,vibrate integer,label text,ringtone text,delete_after_use integer)')
    conn.execute('insert into alarm_templates values(1,8,30,31,0,0,?,?,0)',('Wake',''))
    conn.execute('create table alarm_instances(_id integer,year integer,month integer,day integer,hour integer,minutes integer,label text,alarm_state integer,alarm_id integer)')
    conn.execute('insert into alarm_instances values(1,2023,8,12,8,30,?,1,1)',('Wake',))
    conn.execute('create table selected_cities(city_id text,city_name text,timezone_name text,timezone_offset integer)')
    conn.execute('insert into selected_cities values(?,?,?,?)',('id1','Shanghai','Asia/Shanghai',28800000))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    template=next(row for row in rows if row.get('record_type')=='android_alarm_template')
    instance=next(row for row in rows if row.get('record_type')=='android_alarm_instance')
    city=next(row for row in rows if row.get('record_type')=='android_clock_city')
    assert template['time_local']=='08:30' and template['days_of_week']==31
    assert instance['local_date']=='2023-08-12' and city['timezone_name']=='Asia/Shanghai'


def test_mobile_chromium_credit_cards_inventory_redacts_ciphertext(tmp_path):
    import sqlite3,json,hashlib
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'browser';root.mkdir()
    conn=sqlite3.connect(root/'Web Data')
    conn.execute('create table masked_credit_cards(id text,status text,name_on_card text,type text,last_four text,exp_month integer,exp_year integer)')
    conn.execute('insert into masked_credit_cards values(?,?,?,?,?,?,?)',('id1','active','Alice Smith','visa','4242',12,2030))
    conn.execute('create table credit_cards(guid text,name_on_card text,expiration_month integer,expiration_year integer,card_number_encrypted blob,use_count integer,use_date integer)')
    conn.execute('insert into credit_cards values(?,?,?,?,?,?,?)',('g1','Alice Smith',12,2030,b'encrypted-card',5,13350000100000000))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    masked=next(row for row in rows if row.get('record_type')=='mobile_chromium_masked_credit_card')
    inventory=next(row for row in rows if row.get('record_type')=='mobile_chromium_credit_card_inventory')
    assert masked['last_four']=='4242' and masked['card_type']=='visa'
    assert inventory['encrypted_card_sha256']==hashlib.sha256(b'encrypted-card').hexdigest()
    assert 'encrypted-card' not in json.dumps(rows)


def test_mobile_firefox_logins_inventory_redacts_encrypted_blobs(tmp_path):
    import json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'firefox';root.mkdir()
    (root/'logins.json').write_text(json.dumps({'logins':[{'guid':'g1','hostname':'https://example.com','formSubmitURL':'https://example.com/login','usernameField':'u','passwordField':'p','timesUsed':4,'timeCreated':1700000000000,'timeLastUsed':1700000060000,'encryptedUsername':'ENCUSER','encryptedPassword':'ENCPASS'}]}),encoding='utf-8')
    (root/'key4.db').write_bytes(b'x')
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    login=next(row for row in rows if row.get('record_type')=='firefox_saved_login_inventory')
    assert login['hostname']=='https://example.com' and login['times_used']==4
    assert login['time_created_utc']=='2023-11-14T22:13:20+00:00'
    assert login['key4_db_present'] is True
    assert 'ENCUSER' not in json.dumps(rows) and 'ENCPASS' not in json.dumps(rows)


def test_android_gmail_message_and_conversation(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'gmail';root.mkdir()
    conn=sqlite3.connect(root/'mailstore.user@example.com.db')
    conn.execute('create table messages(messageId integer,conversation integer,fromAddress text,toAddresses text,subject text,snippet text,body text,dateSentMs integer,dateReceivedMs integer,read integer,starred integer)')
    conn.execute('insert into messages values(1,2,?,?,?,?,?,1700000000000,1700000000000,0,1)',('attacker@example.com','user@example.com','Secret subject','snippet','flag{gmail-body}'))
    conn.execute('create table conversations(_id integer,subject text,snippet text,numMessages integer,lastMessageTimestamp integer)')
    conn.execute('insert into conversations values(2,?,?,?,1700000000000)',('Secret subject','snippet',1))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    message=next(row for row in rows if row.get('record_type')=='gmail_message')
    conversation=next(row for row in rows if row.get('record_type')=='gmail_conversation')
    assert message['subject']=='Secret subject' and message['body_preview']=='flag{gmail-body}'
    assert message['from_address']=='attacker@example.com' and message['starred'] is True
    assert conversation['conversation_id']==2 and conversation['num_messages']==1


def test_firefox_formhistory_values_and_microsecond_times(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'firefox';root.mkdir()
    conn=sqlite3.connect(root/'formhistory.sqlite')
    conn.execute('create table moz_formhistory(id integer,fieldname text,value text,timesUsed integer,firstUsed integer,lastUsed integer,guid text)')
    conn.execute('insert into moz_formhistory values(1,?,?,?,?,?,?)',('email','alice@example.com',5,1700000000000000,1700000060000000,'g1'))
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    form=next(row for row in rows if row.get('record_type')=='firefox_form_history')
    assert form['field_name']=='email' and form['value']=='alice@example.com'
    assert form['times_used']==5 and form['first_used_utc']=='2023-11-14T22:13:20+00:00'


def test_firefox_places_history_visits(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'firefox';root.mkdir()
    conn=sqlite3.connect(root/'places.sqlite')
    conn.execute('create table moz_places(id integer,url text,title text,visit_count integer,last_visit_date integer,hidden integer,typed integer)')
    conn.execute('insert into moz_places values(1,?,?,?,?,?,?)',('https://example.com','Example',3,1700000060000000,0,1))
    conn.execute('create table moz_historyvisits(id integer,from_visit integer,place_id integer,visit_date integer,visit_type integer,session integer)')
    conn.execute('insert into moz_historyvisits values(1,0,1,1700000060000000,2,9)')
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    place=next(row for row in rows if row.get('record_type')=='firefox_history_place')
    visit=next(row for row in rows if row.get('record_type')=='firefox_history_visit')
    assert place['url']=='https://example.com' and place['visit_count']==3 and place['typed'] is True
    assert visit['visit_type']==2 and visit['visit_utc']=='2023-11-14T22:14:20+00:00'


def test_mobile_chromium_exact_visits_join_urls(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'browser';root.mkdir()
    conn=sqlite3.connect(root/'History')
    conn.execute('create table urls(id integer,url text,title text,visit_count integer,typed_count integer,last_visit_time integer,hidden integer)')
    conn.execute('insert into urls values(1,?,?,2,1,13350000100000000,0)',('https://example.com','Example'))
    conn.execute('create table visits(id integer,url integer,visit_time integer,from_visit integer,transition integer,visit_duration integer)')
    conn.execute('insert into visits values(1,1,13350000100000000,0,805306368,60000000)')
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    visit=next(row for row in rows if row.get('record_type')=='mobile_browser_visit')
    assert visit['url']=='https://example.com' and visit['transition']==805306368
    assert visit['visit_duration_microseconds']==60000000
    assert visit['visit_time_utc']=='2024-01-17T21:21:40+00:00'


def test_mobile_chromium_download_enriched_metadata(tmp_path):
    import sqlite3,json
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'browser';root.mkdir()
    conn=sqlite3.connect(root/'History')
    conn.execute('create table downloads(id integer,guid text,target_path text,tab_url text,start_time integer,end_time integer,received_bytes integer,total_bytes integer,state integer,danger_type integer,interrupt_reason integer,hash blob,opened integer,transient integer)')
    conn.execute("insert into downloads values(1,'g1','/sdcard/Download/evil.apk','https://evil.example/apk',13350000000000000,13350000600000000,100,100,1,0,0,x'0102',1,0)")
    conn.commit();conn.close()
    out=tmp_path/'out';scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines() if line.strip()]
    download=next(row for row in rows if row.get('record_type')=='mobile_browser_download')
    assert download['target_path']=='/sdcard/Download/evil.apk'
    assert download['download_hash_hex']=='0102' and download['opened'] is True
    assert download['end_time_utc']=='2024-01-17T21:30:00+00:00'

def test_ios_safari_history_exact_visits(tmp_path: Path):
    db = tmp_path / "History.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE history_items(id integer primary key,url text,domain_expansion text,visit_count integer,status_code integer)")
    conn.execute("CREATE TABLE history_visits(id integer primary key,history_item integer,visit_time real,title text,load_successful integer,synthesized integer,origin integer,score real)")
    conn.execute("INSERT INTO history_items VALUES(1,?,?,2,200)",("https://evil.example/flag","evil.example"))
    conn.execute("INSERT INTO history_visits VALUES(10,1,724634232.0,?,1,0,0,5.5)",("flag page",))
    conn.commit(); conn.close()
    rows = parse_mobile_browser_database(db, "History.db")
    assert any(row.get("record_type") == "ios_safari_history_item" and row.get("domain") == "evil.example" for row in rows)
    visit = next(row for row in rows if row.get("record_type") == "ios_safari_visit")
    assert visit["url"] == "https://evil.example/flag" and visit["title"] == "flag page"
    assert visit["visit_time_utc"] == "2023-12-18T23:17:12+00:00"

def test_ios_knowledgec_usage_events(tmp_path: Path):
    db = tmp_path / "knowledgeC.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE ZOBJECT(Z_PK integer primary key,ZSTARTDATE real,ZENDDATE real,ZSTREAMNAME text,ZVALUESTRING text,ZSTRUCTUREDMETADATA integer,ZSOURCE integer)")
    conn.execute("CREATE TABLE ZSTRUCTUREDMETADATA(Z_PK integer primary key,Z_BUNDLEIDENTIFIER text)")
    conn.execute("CREATE TABLE ZSOURCE(Z_PK integer primary key,ZBUNDLEID text,ZDEVICEID text)")
    conn.execute("INSERT INTO ZSTRUCTUREDMETADATA VALUES(5,'com.evil.app')")
    conn.execute("INSERT INTO ZSOURCE VALUES(7,'com.evil.app','iphone-1')")
    conn.execute("INSERT INTO ZOBJECT VALUES(9,724634000.0,724634060.0,'/app/usage','foreground',5,7)")
    conn.commit(); conn.close()
    rows = parse_ios_knowledgec_database(db, "knowledgeC.db")
    row = next(row for row in rows if row.get("record_type") == "ios_knowledgec_event")
    assert row["bundle_identifier"] == "com.evil.app" and row["stream_name"] == "/app/usage"
    assert row["start_time_utc"] == "2023-12-18T23:13:20+00:00" and row["device_id"] == "iphone-1"

def test_android_notification_database_structural_rows(tmp_path: Path):
    db = tmp_path / "notification_logs.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE notification_log(package text,title text,text text,posttime integer,tag text)")
    conn.execute("INSERT INTO notification_log VALUES('com.evil.app','Secret','flag{notification}',1700000000000,'chat')")
    conn.commit(); conn.close()
    rows = parse_android_notification_database(db, "notification_logs.db")
    row = next(row for row in rows if row.get("record_type") == "android_notification_event")
    assert row["package"] == "com.evil.app" and row["answer_candidate"] == "flag{notification}"
    assert row["timestamp_utc"] == "2023-11-14T22:13:20+00:00"

def test_ios_datausage_process_network_counters(tmp_path: Path):
    db = tmp_path / "netusage.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE ZPROCESS(Z_PK integer primary key,ZBUNDLENAME text,ZPROCNAME text)")
    conn.execute("CREATE TABLE ZLIVEUSAGE(Z_PK integer primary key,ZHASPROCESS integer,ZTIMESTAMP real,ZWIFIIN integer,ZWIFIOUT integer,ZWWANIN integer,ZWWANOUT integer)")
    conn.execute("INSERT INTO ZPROCESS VALUES(2,'com.evil.app','evilproc')")
    conn.execute("INSERT INTO ZLIVEUSAGE VALUES(1,2,724634000.0,100,200,300,400)")
    conn.commit(); conn.close()
    rows = parse_ios_datausage_database(db, "netusage.sqlite")
    row = next(row for row in rows if row.get("record_type") == "ios_network_usage")
    assert row["bundle_name"] == "com.evil.app" and row["rx_bytes"] == 400 and row["tx_bytes"] == 600
    assert row["timestamp_utc"] == "2023-12-18T23:13:20+00:00"

def test_ios_interactionc_event_rows(tmp_path: Path):
    db = tmp_path / "interactionC.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE ZINTERACTIONS(Z_PK integer primary key,ZSTARTDATE real,ZDIRECTIONINCOMING integer,ZSERVICE text,ZMESSAGETYPE text,ZBUNDLEID text,ZSENDER text,ZRECIPIENTS text)")
    conn.execute("INSERT INTO ZINTERACTIONS VALUES(3,724634000.0,1,'iMessage','message','com.apple.MobileSMS','alice@example.com','bob@example.com')")
    conn.commit(); conn.close()
    rows = parse_ios_interactionc_database(db, "interactionC.db")
    row = next(row for row in rows if row.get("record_type") == "ios_interaction_event")
    assert row["bundle_identifier"] == "com.apple.MobileSMS" and row["incoming"] is True
    assert row["start_time_utc"] == "2023-12-18T23:13:20+00:00" and row["recipients"] == "bob@example.com"

def test_ios_calendar_event_rows(tmp_path: Path):
    db = tmp_path / "Calendar.sqlitedb"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE Calendar(rowid integer primary key,title text)")
    conn.execute("CREATE TABLE CalendarItem(rowid integer primary key,summary text,description text,location text,start_date real,end_date real,calendar_id integer,unique_id text)")
    conn.execute("INSERT INTO Calendar VALUES(4,'Work')")
    conn.execute("INSERT INTO CalendarItem VALUES(8,'Secret meeting','flag{calendar}','Office',724634000.0,724634600.0,4,'uid-1')")
    conn.commit(); conn.close()
    rows = parse_ios_calendar_database(db, "Calendar.sqlitedb")
    row = next(row for row in rows if row.get("record_type") == "ios_calendar_event")
    assert row["summary"] == "Secret meeting" and row["calendar_title"] == "Work"
    assert row["start_time_utc"] == "2023-12-18T23:13:20+00:00"

def test_ios_application_state_inventory(tmp_path: Path):
    db = tmp_path / "applicationState.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE application_identifier_tab(application_identifier text,value blob)")
    payload = plistlib.dumps({"bundleVersion":"1.2","path":"/Applications/evil.app","isHidden":False},fmt=plistlib.FMT_BINARY)
    conn.execute("INSERT INTO application_identifier_tab VALUES(?,?)",("com.evil.app",payload))
    conn.commit(); conn.close()
    rows = parse_ios_application_state_database(db, "applicationState.db")
    row = next(row for row in rows if row.get("record_type") == "ios_application_state")
    assert row["bundle_identifier"] == "com.evil.app" and row["plist_metadata"]["bundleVersion"] == "1.2"

def test_ios_reminders_rows(tmp_path: Path):
    db = tmp_path / "Reminders.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE ZREMCDLIST(Z_PK integer primary key,ZTITLE text)")
    conn.execute("CREATE TABLE ZREMCDREMINDER(Z_PK integer primary key,ZTITLE text,ZNOTES text,ZDUEDATE real,ZCOMPLETED integer,ZLIST integer)")
    conn.execute("INSERT INTO ZREMCDLIST VALUES(2,'Secret')")
    conn.execute("INSERT INTO ZREMCDREMINDER VALUES(5,'Collect flag','flag{reminder}',724634000.0,0,2)")
    conn.commit(); conn.close()
    rows = parse_ios_reminders_database(db, "Reminders.sqlite")
    row = next(row for row in rows if row.get("record_type") == "ios_reminder")
    assert row["title"] == "Collect flag" and row["list_title"] == "Secret"
    assert row["due_time_utc"] == "2023-12-18T23:13:20+00:00"

def test_samsung_secure_folder_historylog_pairing(tmp_path: Path):
    db = tmp_path / "HistoryLog.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE HistoryLog(id integer primary key,timestamp text,tag text,message text)")
    conn.execute("INSERT INTO HistoryLog VALUES(1,'2025-01-01 08:00:00','request','[0 -> 150] [Gallery] Count : 3')")
    conn.execute("INSERT INTO HistoryLog VALUES(2,'2025-01-01 08:00:03','result','[0 -> 150] [3] [Total : 3]\n/storage/emulated/150/DCIM/Screenshots')")
    conn.commit(); conn.close()
    rows = parse_samsung_secure_folder_historylog(db, "HistoryLog.db")
    row = next(row for row in rows if row.get("record_type") == "samsung_secure_folder_transfer")
    assert row["status"] == "paired" and row["source_app"] == "Gallery" and row["moved_count"] == 3
    assert row["transferred_paths"] == ["/storage/emulated/150/DCIM/Screenshots"]

def test_ios_accounts3_rows(tmp_path: Path):
    db = tmp_path / "Accounts3.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE ZACCOUNTS(Z_PK integer primary key,ZUSERNAME text,ZACCOUNTDESCRIPTION text,ZDATE real,ZOWNINGBUNDLEID text,ZACCOUNTTYPE integer)")
    conn.execute("INSERT INTO ZACCOUNTS VALUES(2,'user@example.com','iCloud',724634000.0,'com.apple.account',9)")
    conn.commit(); conn.close()
    rows = parse_ios_accounts_database(db, "Accounts3.sqlite")
    row = next(row for row in rows if row.get("record_type") == "ios_account")
    assert row["username"] == "user@example.com" and row["description"] == "iCloud"
    assert row["date_utc"] == "2023-12-18T23:13:20+00:00"

def test_ios_wifi_known_network_plist_redacts_password(tmp_path: Path):
    plist_path = tmp_path / "com.apple.wifi.plist"
    payload = {"List of known networks": [{"SSID_STR":"CoffeeShop","BSSID":"aa:bb:cc:dd:ee:ff","lastJoinedAuto":"2023-11-14T22:13:20Z","securityType":"WPA2","password":"secret123"}]}
    plist_path.write_bytes(plistlib.dumps(payload))
    rows = parse_ios_wifi_plist(plist_path, "com.apple.wifi.plist")
    row = next(row for row in rows if row.get("record_type") == "ios_wifi_known_network")
    assert row["ssid"] == "CoffeeShop" and row["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert row["password_metadata"][0]["length"] == 9 and "secret123" not in json.dumps(row)

def test_ios_bluetooth_plist_rows(tmp_path: Path):
    plist_path = tmp_path / "com.apple.Bluetooth.plist"
    payload = {"PairedDevices": {"AA:BB:CC:DD:EE:01": {"Name":"Car Stereo","LastSeen":"2023-11-14T22:13:20Z","ClassOfDevice":2360324}}}
    plist_path.write_bytes(plistlib.dumps(payload))
    rows = parse_ios_bluetooth_plist(plist_path, "com.apple.Bluetooth.plist")
    row = next(row for row in rows if row.get("record_type") == "ios_bluetooth_device")
    assert row["address"] == "AA:BB:CC:DD:EE:01" and row["name"] == "Car Stereo"

def test_ios_device_plist_scalars_and_redaction(tmp_path: Path):
    plist_path = tmp_path / "data_ark.plist"
    plist_path.write_bytes(plistlib.dumps({"DeviceName":"Berg iPhone","TimeZone":"America/New_York","PasswordToken":"secret123"}))
    rows = parse_ios_device_plist(plist_path, "data_ark.plist")
    assert any(row.get("plist_key")=="DeviceName" and row.get("value")=="Berg iPhone" for row in rows)
    token = next(row for row in rows if row.get("plist_key")=="PasswordToken")
    assert token["secret_redacted"] is True and "secret123" not in json.dumps(token)


def test_classic_wechat_media_exact_stem_correlation(tmp_path):
    import sqlite3
    from macdfir_sidecar.mobile_apps import scan_mobile_root
    root=tmp_path/'phone';base=root/'data/data/com.tencent.mm/MicroMsg/abc'
    (base/'image2/ab/cd').mkdir(parents=True)
    db=base/'EnMicroMsg-decrypted.sqlite'
    conn=sqlite3.connect(db)
    conn.execute('create table message(msgId int,msgSvrId int,type int,isSend int,createTime int,talker text,content text,imgPath text)')
    conn.execute('insert into message values(1,2,3,0,1700000000000,?,?,?)',('wxid_peer','image','abcdef1234567890'))
    conn.commit();conn.close()
    media=base/'image2/ab/cd/abcdef1234567890.jpg';media.write_bytes(b'\xff\xd8\xff\xe0testdata\xff\xd9')
    out=tmp_path/'out';result=scan_mobile_root(root,out)
    rows=[json.loads(line) for line in (out/'mobile_app_specialized.jsonl').read_text().splitlines()]
    message=next(row for row in rows if row.get('record_type')=='wechat_message')
    assert message['correlated_media'][0]['sha256']
    assert result['classic_wechat_media_correlation']['matched_messages']==1
    assert (out/'wechat_media_correlation/classic_correlation.md').exists()
