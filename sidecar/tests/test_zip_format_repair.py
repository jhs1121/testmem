import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.archive_extract import strip_zip_encryption_flags


def test_forged_zip_encryption_flags_are_repaired(tmp_path):
    archive = tmp_path / "flagged.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("note.txt", "flag{hello_forensics}")
    data = bytearray(archive.read_bytes())
    position = 0
    while True:
        position = data.find(b"PK\x03\x04", position)
        if position < 0:
            break
        data[position + 6] |= 1
        position += 4
    position = 0
    while True:
        position = data.find(b"PK\x01\x02", position)
        if position < 0:
            break
        data[position + 8] |= 1
        position += 4
    archive.write_bytes(data)

    output = tmp_path / "out"
    output.mkdir()
    result = strip_zip_encryption_flags(archive, output, 100, 1024 * 1024)

    assert result is not None
    assert result[0] == 1
    assert (output / "note.txt").read_text() == "flag{hello_forensics}"
