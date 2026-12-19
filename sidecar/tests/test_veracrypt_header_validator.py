import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import hashlib

from macdfir_sidecar.password_crack import crack_veracrypt_candidates, decrypt_veracrypt_header_candidate


def make_header(password="correct horse", iterations=16000):
    salt = b"S" * 64
    plain = b"VERA" + b"\x00\x05" + b"\x01\x0b" + bytes(448 - 8)
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, iterations, 64)
    encryptor = Cipher(algorithms.AES(key), modes.XTS(b"\x00" * 16)).encryptor()
    return salt + encryptor.update(plain) + encryptor.finalize()


def test_veracrypt_sha512_aes_header_candidate_is_validated():
    header = make_header()
    hit = decrypt_veracrypt_header_candidate(header, "correct horse", 16000)
    assert hit is not None
    assert hit["magic"] == "VERA"
    assert hit["header_version"] == 5
    assert decrypt_veracrypt_header_candidate(header, "wrong", 16000) is None


def test_dictionary_hit_reports_outer_mode_and_hash_redaction_contract():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "volume.hc"
        path.write_bytes(make_header() + bytes(512 * 10))
        hit = crack_veracrypt_candidates(path, ["wrong", "correct horse"], pim=1)
    assert hit is not None
    assert hit["password"] == "correct horse"
    assert hit["volume_mode"] == "outer"
    assert hit["pim"] == 1
    assert hit["pbkdf2_hash"] == "sha512"
