import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.evidence import detect_evidence_type


def test_fat12_boot_sector_is_disk_even_with_raw_extension():
    header = bytearray(4096)
    header[0:3] = b"\xeb\x3c\x90"
    header[54:62] = b"FAT12   "
    header[510:512] = b"\x55\xaa"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "decrypted-container.raw"
        path.write_bytes(bytes(header))
        evidence_type, metadata = detect_evidence_type(path)
    assert evidence_type == "disk_image"
    assert metadata["detection"] == "magic"
