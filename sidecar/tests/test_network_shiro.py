import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from macdfir_sidecar.network_worker import decrypt_shiro_blob, java_serialized_strings, load_shiro_keys


def test_shiro_public_key_cbc_decrypts_java_serialized_payload():
    key_label, key = load_shiro_keys()[0]
    assert key_label == "kPH+bIxk5D2deZiIxcaaaA=="
    payload = b"\xac\xed\x00\x05t\x00\x16CTF{shiro-test-secret}t\x00\x04test"
    padding = 16 - len(payload) % 16
    padded = payload + bytes([padding]) * padding
    iv = b"0123456789abcdef"
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    blob = iv + encryptor.update(padded) + encryptor.finalize()
    result = decrypt_shiro_blob(blob, max_keys=3)
    assert result is not None
    assert result["key_base64"] == key_label
    assert result["mode"] == "AES-CBC IV=first-16-bytes"
    assert result["java_serialized"]
    strings = java_serialized_strings(result["plaintext"])
    assert "CTF{shiro-test-secret}" in strings


def test_shiro_cookie_decoder_accepts_unpadded_base64():
    from macdfir_sidecar.network_worker import decode_shiro_cookie_value
    assert decode_shiro_cookie_value(base64.b64encode(b"x" * 32).decode().rstrip("=")) == b"x" * 32
