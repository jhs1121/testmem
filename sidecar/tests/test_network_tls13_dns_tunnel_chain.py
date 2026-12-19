import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip('scapy')
pytest.importorskip('cryptography')

FIXTURE = Path('/tmp/public-forensic-corpus/git/statick88__ctf-evilsec-2026/challenges/22-exfil-silenciosa/captura.pcapng')
EXPECTED_FLAG = 'EVIL{d0t_tunnel1ng_r3ass3mbl3d_by_txid}'
EXPECTED_ZIP_SHA256 = '36bf0ec7d8e42267e6bfeab782eceede07b882544f9b05c2eca8a45b29188be2'


@pytest.mark.skipif(not FIXTURE.exists(), reason='public EvilSec exfil capture not cloned')
def test_tls13_keylog_dns_over_tls_zip_chain(tmp_path):
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'network_worker.py'
    completed = subprocess.run([sys.executable, str(worker), str(FIXTURE), str(out)], capture_output=True, text=True, timeout=120)
    assert completed.returncode == 0, completed.stderr[-1000:]

    tls_rows = [json.loads(line) for line in (out / 'network_tls13_decrypted_records.jsonl').read_text().splitlines()]
    assert sum(row.get('kind') == 'tls13_decrypted_record' for row in tls_rows) == 199
    assert not [row for row in tls_rows if row.get('kind') == 'tls13_decryption_gap']
    assert any(row.get('cipher_suite') == 'aes-256-gcm-sha384' for row in tls_rows)
    assert not any('secret' in row and isinstance(row.get('secret'), str) for row in tls_rows)

    dns_rows = [json.loads(line) for line in (out / 'network_dns_http.jsonl').read_text().splitlines()]
    assert sum(row.get('transport') == 'dns-over-tls13' and row.get('type') == 'dns_query' for row in dns_rows) == 96

    decoded_rows = [json.loads(line) for line in (out / 'network_decoded_payloads.jsonl').read_text().splitlines()]
    archive = next(row for row in decoded_rows if row.get('kind') == 'dns_query_unsequenced_base32_dns-transaction-id_ordered')
    assert archive['decoded_bytes'] == 830
    assert archive['decoded_sha256'] == EXPECTED_ZIP_SHA256
    assert archive['object_type'] == 'zip'
    assert archive['order_hypothesis'] == 'dns-transaction-id'
    assert Path(archive['exported_path']).read_bytes().startswith(b'PK\x03\x04')

    flag_row = next(row for row in decoded_rows if row.get('kind') == 'encrypted_zip_member' and row.get('member_name') == 'flag.txt')
    assert flag_row['decoded_preview'] == EXPECTED_FLAG + '\n'
    assert flag_row['password_source'].startswith('http_object:')
    assert 'C2-Kr4k3n#2026!' not in json.dumps(tls_rows)

    summary = json.loads((out / 'summary.json').read_text())
    assert summary['tls13_decrypted_records'] == 199
    assert summary['tls13_decryption_gaps'] == 0
    assert summary['dns_over_tls13_queries'] == 96
