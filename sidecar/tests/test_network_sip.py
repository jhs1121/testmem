import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_sip_streams, parse_sip_message


def test_sip_invite_extracts_identity_digest_and_sdp_media():
    body = "v=0\r\nc=IN IP4 192.0.2.50\r\nm=audio 4000 RTP/AVP 0 8\r\n"
    message = ("INVITE sip:bob@example.com SIP/2.0\r\n"
               "Via: SIP/2.0/UDP 192.0.2.10\r\n"
               "From: <sip:alice@example.com>;tag=1\r\n"
               "To: <sip:bob@example.com>\r\n"
               "Call-ID: call-123\r\n"
               "CSeq: 1 INVITE\r\n"
               "User-Agent: testphone\r\n"
               'Authorization: Digest username="alice", realm="example.com", response="abc123"\r\n'
               "Content-Type: application/sdp\r\n"
               "Content-Length: 70\r\n\r\n" + body).encode()
    row = parse_sip_message(message)
    assert row['method'] == 'INVITE'
    assert row['call_id'] == 'call-123'
    assert row['authorization_username'] == 'alice'
    assert row['authorization_realm'] == 'example.com'
    assert row['authorization_response_sha256']
    assert 'abc123' not in str(row)
    assert row['sdp_media'][0]['media_line'].startswith('audio 4000')
    assert 'Digest authentication values are fingerprinted' in row['manual_next_step']


def test_sip_response_and_tcp_port_filter():
    response = b"SIP/2.0 200 OK\r\nCall-ID: call-123\r\nCSeq: 1 INVITE\r\n\r\n"
    row = parse_sip_message(response)
    assert row['sip_type'] == 'response'
    assert row['status_code'] == 200
    invite = b"INVITE sip:x SIP/2.0\r\nCall-ID: c\r\n\r\n"
    assert analyze_sip_streams({('a', 4000, 'b', 5060): (invite, False, 't')})
    assert not analyze_sip_streams({('a', 4000, 'b', 9999): (invite, False, 't')})
