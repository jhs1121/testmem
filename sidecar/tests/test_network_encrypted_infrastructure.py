import json
from pathlib import Path

from macdfir_sidecar.network_worker import analyze_tls_infrastructure_sequences, correlate_encrypted_beacon_infrastructure


def test_encrypted_beacon_correlation_is_behavioral_and_preserves_handoff(tmp_path):
    beacon_rows = [
        {
            'kind': 'beacon_periodicity_candidate', 'protocol': 'tcp', 'src': '10.0.0.5', 'sport': 51000, 'dst': '198.51.100.20', 'dport': 443,
            'first_seen': '2026-01-01T00:00:00+00:00', 'last_seen': '2026-01-01T00:10:00+00:00', 'observed_span_seconds': 600,
            'median_interval_seconds': 30.0, 'dominant_payload_bytes': 91, 'confidence': 'high', 'timeseries_csv': str(tmp_path / 'client.csv'),
        },
        {
            'kind': 'beacon_periodicity_candidate', 'protocol': 'tcp', 'src': '198.51.100.20', 'sport': 443, 'dst': '10.0.0.5', 'dport': 51000,
            'first_seen': '2026-01-01T00:00:01+00:00', 'last_seen': '2026-01-01T00:10:01+00:00', 'observed_span_seconds': 600,
            'median_interval_seconds': 30.0, 'dominant_payload_bytes': 20, 'confidence': 'high', 'timeseries_csv': str(tmp_path / 'server.csv'),
        },
    ]
    dns_rows = [{'type': 'dns_answer', 'query': 'c2.example.test', 'answer_text': '198.51.100.20', 'ttl': 5, 'timestamp': '2026-01-01T00:00:00+00:00', 'packet_index': 1}]
    encrypted = [
        {'src': '10.0.0.5', 'sport': 51000, 'dst': '198.51.100.20', 'dport': 443, 'bytes': 2000, 'exported_file': str(tmp_path / 'client.bin'), 'packet_count': 20},
        {'src': '198.51.100.20', 'sport': 443, 'dst': '10.0.0.5', 'dport': 51000, 'bytes': 5000, 'exported_file': str(tmp_path / 'server.bin'), 'packet_count': 30},
    ]
    rows = correlate_encrypted_beacon_infrastructure(beacon_rows, dns_rows, [], encrypted, tmp_path)
    assert len(rows) == 1
    row = rows[0]
    assert row['answer_candidate'] == 'c2.example.test 198.51.100.20:443'
    assert row['severity'] == 'critical'
    assert row['score'] >= 8
    assert row['dns_names'] == ['c2.example.test']
    assert 'not a family attribution' in row['manual_next_step']
    evidence = json.loads((tmp_path / row['evidence_export']).read_text())
    assert evidence['attribution_limit'].startswith('Behavioral correlation only')
    assert len(evidence['encrypted_streams']) == 2
    assert 'Periodicity plus encryption is a lead' in (tmp_path / row['analyst_handoff']).read_text()


def test_tls_infrastructure_sequence_marks_large_download_as_hypothesis(tmp_path):
    tls_rows = [
        {'timestamp': '2026-01-01T00:00:00+00:00', 'client_src': '10.0.0.5', 'src': '10.0.0.5', 'dst': '192.0.2.10', 'dport': 443, 'client_sport': 50000, 'server_name': 'accounts.example.test', 'ja3_md5': 'a', 'certificate_subjects': [], 'certificate_issuers': []},
        {'timestamp': '2026-01-01T00:00:01+00:00', 'client_src': '10.0.0.5', 'src': '10.0.0.5', 'dst': '192.0.2.11', 'dport': 443, 'client_sport': 50001, 'server_name': 'redirect.example.test', 'ja3_md5': 'a', 'certificate_subjects': [], 'certificate_issuers': []},
        {'timestamp': '2026-01-01T00:00:02+00:00', 'client_src': '10.0.0.5', 'src': '10.0.0.5', 'dst': '192.0.2.12', 'dport': 443, 'client_sport': 50002, 'server_name': 'payload.example.test', 'ja3_md5': 'a', 'certificate_subjects': [], 'certificate_issuers': []},
    ]
    encrypted = [
        {'src': '192.0.2.10', 'sport': 443, 'dst': '10.0.0.5', 'dport': 50000, 'bytes': 1000, 'packet_count': 3, 'exported_file': str(tmp_path / 'a.bin')},
        {'src': '192.0.2.11', 'sport': 443, 'dst': '10.0.0.5', 'dport': 50001, 'bytes': 2000, 'packet_count': 3, 'exported_file': str(tmp_path / 'b.bin')},
        {'src': '192.0.2.12', 'sport': 443, 'dst': '10.0.0.5', 'dport': 50002, 'bytes': 120000, 'packet_count': 100, 'exported_file': str(tmp_path / 'c.bin')},
    ]
    rows = analyze_tls_infrastructure_sequences(tls_rows, encrypted, tmp_path)
    assert len(rows) == 1
    row = rows[0]
    assert row['ordered_hosts'] == ['accounts.example.test', 'redirect.example.test', 'payload.example.test']
    assert row['answer_candidate'] == 'payload.example.test'
    assert row['largest_inbound_bytes'] == 120000
    assert row['hops'][2]['sequence_role'] == 'large_download_or_payload_host_candidate'
    evidence = json.loads((tmp_path / row['evidence_export']).read_text())
    assert 'do not prove a user click' in evidence['interpretation_limit']
