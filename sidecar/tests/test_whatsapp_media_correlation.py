import json
import shutil

import pytest

from macdfir_sidecar.mobile_apps import scan_mobile_root


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg unavailable")
def test_whatsapp_opus_message_media_correlation(tmp_path):
    fixture = "/tmp/public-forensic-corpus/git/G33KF__LEXIS/tests/AleappReader.Core.Tests/Fixtures/tone_440hz_1s.opus"
    import pathlib, sqlite3
    if not pathlib.Path(fixture).exists(): pytest.skip("public opus fixture unavailable")
    root = tmp_path / "phone"
    media_dir = root / "media/com.whatsapp/WhatsApp/Media/WhatsApp Voice Notes"; media_dir.mkdir(parents=True)
    (media_dir / "voice.opus").write_bytes(pathlib.Path(fixture).read_bytes())
    dbdir = root / "data/user/0/com.whatsapp/databases"; dbdir.mkdir(parents=True)
    conn = sqlite3.connect(dbdir / "msgstore.db")
    conn.execute("create table message_media(_id integer,message_row_id integer,file_path text,media_name text,mime_type text,file_size integer)")
    conn.execute("insert into message_media values(1,7,'WhatsApp/Media/WhatsApp Voice Notes/voice.opus','voice.opus','audio/ogg',2279)")
    conn.execute("create table message(_id integer,text_data text,timestamp integer)")
    conn.execute("insert into message values(7,'voice note',1700000000000)")
    conn.commit(); conn.close()
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    media = next(item for item in rows if item.get("record_type") == "whatsapp_message_media")
    assert media["correlated_media"]
    assert media["correlated_media"][0]["wav_path"].endswith(".wav")
    assert (out / "whatsapp_media_correlation/correlation.jsonl").exists()
