import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('Crypto')
pytest.importorskip('evtx')

LOCKED = Path('/tmp/public-forensic-corpus/git/tinhatinh__CTFWU/H7CTF 2026 Quals/deep-freeze/files/Q3_patient_records.pdf.locked')
RECOVERED = LOCKED.parents[1] / 'recovered.pdf'
KEY_HEX = '21c0780db69f7eabeb3b8dafb1810b9611916c6becdaf0b2b318d40894295d6c'


@pytest.mark.skipif(not LOCKED.exists(), reason='public H7CTF deep-freeze locked fixture not downloaded')
def test_iv_colocated_memory_aes_key_recovers_public_locked_pdf(tmp_path):
    key = bytes.fromhex(KEY_HEX)
    ciphertext = LOCKED.read_bytes()
    iv = ciphertext[:16]
    memory = bytearray(b'\0' * 12000)
    key_offset = 5000
    memory[key_offset:key_offset + 32] = key
    iv_offset = key_offset + 2064
    memory[iv_offset:iv_offset + 16] = iv
    case = tmp_path / 'case'
    case.mkdir()
    (case / LOCKED.name).write_bytes(ciphertext)
    (case / 'memory.raw').write_bytes(memory)
    out = tmp_path / 'out'
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'ransomware_worker.py'
    completed = subprocess.run([sys.executable, str(script), str(case), str(out)], capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stderr[-1000:]
    result = json.loads(completed.stdout)
    rows = [row for row in result['rows'] if row.get('kind') == 'memory_locked_file_key_recovery']
    assert len(rows) == 1
    row = rows[0]
    assert row['decrypted'] is True
    assert row['key_length'] == 32
    assert row['key_file_offset'] == key_offset
    assert row['key_iv_distance_bytes'] == -2064
    assert row['plaintext_size'] == 647
    assert row['plaintext_type'] == 'pdf'
    assert row['pkcs7_valid'] is True
    assert KEY_HEX not in json.dumps(row)
    assert Path(row['plaintext_export']).read_bytes() == RECOVERED.read_bytes()
    assert b'H7CTF{bf3a8e98115450c654b4}' in Path(row['plaintext_export']).read_bytes()
