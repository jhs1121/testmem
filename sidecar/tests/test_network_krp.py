import sys
import tempfile
from pathlib import Path

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from scapy.all import TCP, Raw, rdpcap

from macdfir_sidecar.network_worker import analyze_krp_streams

PCAP = Path('/tmp/public-forensic-corpus/git/Vernit185__the-silent-conch/artifacts/seal11-relay-telemetry.pcap')
EXPECTED = '51f0f34cf2235b4d9292e6cfda0cb4d091ec494c329c34406fd6d073e394d76d'


@pytest.mark.skipif(not PCAP.exists(), reason='public Silent Conch fixture not downloaded')
def test_public_krp_pcap_recovers_public_key_validated_p256_key():
    stream = bytearray()
    for packet in rdpcap(str(PCAP)):
        if TCP in packet and packet[TCP].sport == 9111 and Raw in packet:
            stream.extend(packet[Raw].load)
    with tempfile.TemporaryDirectory() as tmp:
        rows = analyze_krp_streams({('10.0.0.3', 9111, '10.0.0.2', 4000): (bytes(stream), False, 't')}, Path(tmp))
        recovered = [row for row in rows if row.get('classification') == 'validated-ecdsa-private-key-recovered']
        assert recovered, [row.get('classification') for row in rows if row.get('kind') == 'krp_nonce_reuse_analysis']
        row = recovered[0]
        assert row['kid'] == 'relay-seal-eleven'
        assert row['answer_candidate'] == EXPECTED
        export = Path(row['controlled_private_key_export'])
        assert export.read_text().strip() == EXPECTED
        assert oct(export.stat().st_mode & 0o777) == '0o600'
        assert any(row.get('classification') == 'cross-key-r-collision-decoy' for row in rows)
        assert any(row.get('classification') == 'identical-message-retransmission' for row in rows)
