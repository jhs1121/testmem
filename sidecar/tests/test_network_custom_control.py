import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from macdfir_sidecar.network_worker import analyze_custom_control_channel

REQ_KEY = b"92837182909483728190123456789012"
RESP_KEY = b"1234567890alsmdn1234567890abcdef"


def test_custom_go_control_channel_decrypts_commands(tmp_path):
    nonce = b"123456789012"
    ciphertext = AESGCM(REQ_KEY).encrypt(nonce, b"cat flag", None)
    encoded = base64.b64encode(nonce + ciphertext).decode()
    plain = b"flag{testflag}"
    pad_len = 16 - len(plain) % 16
    padded = plain + bytes([pad_len]) * pad_len
    response_cipher = Cipher(algorithms.AES(RESP_KEY), modes.ECB()).encryptor().update(padded)
    transactions = [{
        "timestamp": "t",
        "src": "c",
        "dst": "s",
        "sport": 1000,
        "dport": 34500,
        "path": "/exec?data=" + encoded,
        "response_body_preview": base64.b64encode(response_cipher).decode(),
    }]
    objects = tmp_path / "objects"
    objects.mkdir()
    (objects / "control.bin").write_bytes(b"go1.24.3\0main.aesECBEncrypt\0Listening on :34500\0" + REQ_KEY + b"1234567890" + RESP_KEY)
    rows = analyze_custom_control_channel(transactions, objects)
    summary = next(row for row in rows if row["kind"] == "custom_control_channel_summary")
    assert summary["canonical_port"] == 34500
    assert summary["encryption_function_candidate"] == "aesECBEncrypt"
    assert rows[0]["command"] == "cat flag"
    assert rows[0]["response"] == "flag{testflag}"


def test_godzilla_aes_ecb_gzip_response_decrypts():
    import gzip
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from macdfir_sidecar.network_worker import decrypt_godzilla_response_payload
    key = b"0ca63845f8997771"
    plain = gzip.compress(b"flag{fake_flag}")
    pad_len = 16 - len(plain) % 16
    padded = plain + bytes([pad_len]) * pad_len
    cipher = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(padded)
    body = b"5396300497f5540f" + base64.b64encode(cipher) + b"6fec9b8c211a7d2c"
    out, transforms = decrypt_godzilla_response_payload(body, key)
    assert out == b"flag{fake_flag}"
    assert "aes-ecb" in transforms
    assert "gzip" in transforms


def test_godzilla_inner_aes_ecb_request_decrypts():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from macdfir_sidecar.network_worker import decrypt_inner_aes_ecb_payload, xor_cycle
    key = b"0ca63845f8997771"
    plain = b"methodName\x02\x0b\x00\x00\x00execCommandcmdLine\x02\x06\x00\x00\x00whoami"
    pad_len = 16 - len(plain) % 16
    padded = plain + bytes([pad_len]) * pad_len
    encrypted = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(padded)
    out, transforms = decrypt_inner_aes_ecb_payload(encrypted, key)
    assert out == plain
    assert "aes-ecb" in transforms


def test_godzilla_gzip_request_decrypts_through_form_extraction():
    import gzip
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from macdfir_sidecar.network_worker import extract_webshell_cryptopayloads, xor_cycle
    secret = "1p79u0ztp"
    key = b"0ca63845f8997771"
    plain = b"methodName\x02\x0b\x00\x00\x00execCommandcmdLine\x02\x06\x00\x00\x00whoami"
    encoded = base64.b64encode(xor_cycle(gzip.compress(plain), key)).decode()
    rows = extract_webshell_cryptopayloads("POST", "/shell.php", {"pass": encoded}, b"pass=" + encoded.encode(), b"", {"passwords": {secret}, "keys": set()})
    assert any(row["kind"] == "godzilla_xor_base64_decoded" and row["payload"] == plain and "gzip" in row["transforms"] for row in rows)


def test_tls_client_hello_metadata_and_ja3_parse():
    from macdfir_sidecar.network_worker import parse_tls_stream
    server_name = b"example.com"
    sni_value = (1 + 2 + len(server_name)).to_bytes(2, "big") + b"\x00" + len(server_name).to_bytes(2, "big") + server_name
    sni_ext = b"\x00\x00" + len(sni_value).to_bytes(2, "big") + sni_value
    groups = b"\x00\x02\x00\x1d"
    groups_ext = b"\x00\x0a" + len(groups).to_bytes(2, "big") + groups
    ext_data = sni_ext + groups_ext
    body = b"\x03\x03" + b"\x01" * 32 + b"\x00" + b"\x00\x04\x13\x01\x13\x02" + b"\x01\x00" + len(ext_data).to_bytes(2, "big") + ext_data
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
    rows = parse_tls_stream(record)
    assert rows[0]["server_name"] == "example.com"
    assert rows[0]["ja3_md5"]
    assert rows[0]["cipher_count"] == 2
