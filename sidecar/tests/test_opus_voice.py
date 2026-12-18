import json
import shutil

import pytest

from macdfir_sidecar.mobile_apps import scan_mobile_root


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg unavailable")
def test_mobile_opus_voice_decode_intermediate(tmp_path):
    source = "/tmp/public-forensic-corpus/git/G33KF__LEXIS/tests/AleappReader.Core.Tests/Fixtures/tone_440hz_1s.opus"
    import pathlib
    if not pathlib.Path(source).exists(): pytest.skip("public opus fixture unavailable")
    root = tmp_path / "phone"; target = root / "data/user/0/com.whatsapp/files"; target.mkdir(parents=True)
    (target / "voice.opus").write_bytes(pathlib.Path(source).read_bytes())
    out = tmp_path / "out"; scan_mobile_root(root, out)
    rows = [json.loads(line) for line in (out / "mobile_app_specialized.jsonl").read_text().splitlines()]
    row = next(item for item in rows if item.get("record_type") == "mobile_opus_voice_file")
    assert row["ffmpeg_returncode"] == 0
    assert row["wav_size_bytes"] > row["size_bytes"]
    assert pathlib.Path(row["wav_path"]).read_bytes()[:4] == b"RIFF"
    assert pathlib.Path(row["spectrogram_path"]).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
