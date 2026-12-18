import hashlib
import sqlite3

from macdfir_sidecar.wechat_sqlite import parse_wechat_sqlite_database


def test_ios_wechat_chat_table_resolves_contact_by_md5(tmp_path):
    db = tmp_path / "MM.sqlite"
    conn = sqlite3.connect(db)
    conn.execute('create table Friend(userName text,nickname text,remark text)')
    username = "wxid_friend123"
    conn.execute('insert into Friend values(?,?,?)', (username, "Friend Nick", "Friend Remark"))
    table = "Chat_" + hashlib.md5(username.encode()).hexdigest()
    conn.execute(f'create table "{table}"(MesLocalID integer,CreateTime integer,Des integer,Type integer,Message text)')
    conn.execute(f'insert into "{table}" values(1,1700000000,1,1,?)', ("hello ios",))
    conn.commit();conn.close()
    rows = parse_wechat_sqlite_database(db, "MM.sqlite")
    message = next(row for row in rows if row.get("record_type") == "wechat_message")
    assert message["talker"] == username
    assert message["talker_nickname"] == "Friend Nick"
    assert message["talker_remark"] == "Friend Remark"
