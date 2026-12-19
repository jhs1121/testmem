import sys

sys.path.insert(0, '/home/ubuntu/repos/macdfir/sidecar')

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_ldap_streams, parse_ldap_messages


def tlv(tag, content):
    return bytes([tag, len(content)]) + content


def ldap_message(message_id, operation_tag, operation_content):
    body = tlv(0x02, bytes([message_id])) + tlv(operation_tag, operation_content)
    return tlv(0x30, body)


def test_ldap_simple_bind_is_extracted_without_plaintext_password():
    bind = tlv(0x02, b"\x03") + tlv(0x04, b"cn=admin,dc=example,dc=com") + tlv(0x80, b"Secret123")
    stream = ldap_message(1, 0x60, bind)
    parsed = parse_ldap_messages(stream)
    assert parsed[0]["operation"] == "bind-request"
    assert parsed[0]["bind_dn"] == "cn=admin,dc=example,dc=com"
    assert parsed[0]["simple_password_present"] is True
    rows = analyze_ldap_streams({("10.0.0.2", 4000, "10.0.0.3", 389): (stream, False, "t")})
    assert rows[0]["kind"] == "ldap_bind_request"
    assert "Secret123" not in str(rows[0])


def test_ldap_search_base_filter_strings_and_attributes_are_extracted():
    equality = tlv(0x04, b"uid") + tlv(0x04, b"alice")
    filt = tlv(0xA3, equality)
    attrs = tlv(0x30, tlv(0x04, b"cn") + tlv(0x04, b"secretDescription"))
    search = b"".join([
        tlv(0x04, b"dc=example,dc=com"),
        tlv(0x0A, b"\x02"), tlv(0x0A, b"\x00"), tlv(0x02, b"\x00"), tlv(0x02, b"\x00"), tlv(0x01, b"\x00"),
        filt,
        attrs,
    ])
    stream = ldap_message(2, 0x63, search)
    row = parse_ldap_messages(stream)[0]
    assert row["operation"] == "search-request"
    assert row["base_dn"] == "dc=example,dc=com"
    assert "uid" in row["search_filter_strings"]
    assert "alice" in row["search_filter_strings"]
    assert row["requested_attributes"] == ["cn", "secretDescription"]
