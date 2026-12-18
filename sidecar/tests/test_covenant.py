import base64
import json
import os
import unittest
from pathlib import Path
import tempfile

import pytest

scapy_all = pytest.importorskip("scapy.all")
pytest.importorskip("Crypto.Cipher")

from scapy.all import Ether, IP, TCP, Raw, wrpcap
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

from macdfir_sidecar.covenant_worker import scan_covenant_root


def covenant_envelope(guid, message_type, plaintext, key):
    iv = get_random_bytes(16)
    ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext, 16))
    obj = {
        "GUID": guid,
        "Type": message_type,
        "Meta": "",
        "IV": base64.b64encode(iv).decode(),
        "EncryptedMessage": base64.b64encode(ciphertext).decode(),
        "HMAC": "x",
    }
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()


class CovenantWorkerTest(unittest.TestCase):
    def test_covenant_memory_network_chain_recovers_session_and_task_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rsa = RSA.generate(1024)
            setup_key = get_random_bytes(32)
            session_key = get_random_bytes(32)
            guid = "ae67e78388"
            modulus_bytes = rsa.n.to_bytes(128, "big")
            exponent_bytes = rsa.e.to_bytes(3, "big")
            public_xml = (
                "<RSAKeyValue><Modulus>" + base64.b64encode(modulus_bytes).decode() + "</Modulus><Exponent>" + base64.b64encode(exponent_bytes).decode() + "</Exponent></RSAKeyValue>"
            ).encode()
            stage0_request = covenant_envelope(guid, 0, public_xml, setup_key)
            encrypted_session = PKCS1_OAEP.new(rsa.publickey()).encrypt(session_key)
            stage0_response = covenant_envelope(guid, 0, encrypted_session, setup_key)
            flag = b"FlagY{synthetic_covenant_chain_test}"
            task_plaintext = json.dumps({"status": "3", "output": base64.b64encode(flag).decode()}, separators=(",", ":")).encode()
            task_message = covenant_envelope(guid, 3, task_plaintext, session_key)
            post = ("POST /en-us/index.html HTTP/1.1\r\nHost: c2\r\n\r\ni=a19ea23062db990386a3a478cb89d52e&data=" + stage0_request).encode()
            response = ("<html>// Hello World!\n" + stage0_response + "\n</html>").encode()
            post2 = ("POST /en-us/test.html HTTP/1.1\r\nHost: c2\r\n\r\ni=a19ea23062db990386a3a478cb89d52e&data=" + task_message).encode()
            packets = [
                Ether() / IP(src="192.168.1.53", dst="192.168.1.54") / TCP(sport=50000, dport=9090, seq=1000, ack=1, flags="PA") / Raw(load=post),
                Ether() / IP(src="192.168.1.54", dst="192.168.1.53") / TCP(sport=9090, dport=50000, seq=2000, ack=1, flags="PA") / Raw(load=response),
                Ether() / IP(src="192.168.1.53", dst="192.168.1.54") / TCP(sport=50000, dport=9090, seq=1000 + len(post), ack=1, flags="PA") / Raw(load=post2),
            ]
            wrpcap(str(root / "output.pcap"), packets)
            memory = bytearray(os.urandom(8192))
            memory[4096:4128] = setup_key
            offset = 2048
            memory[offset:offset + 128] = modulus_bytes
            memory[offset + 128:offset + 192] = rsa.p.to_bytes(64, "big")
            memory[offset + 192:offset + 256] = rsa.q.to_bytes(64, "big")
            (root / "svchosts.DMP").write_bytes(bytes(memory))
            out = root / "out"
            summary = scan_covenant_root(root, out)
            self.assertTrue(summary["setup_key_recovered"])
            self.assertEqual(summary["rsa_keys"], 1)
            self.assertTrue(summary["session_key_recovered"])
            self.assertEqual(summary["decrypted_messages"], 3)
            rows = (out / "covenant_messages.jsonl").read_text(encoding="utf-8")
            self.assertIn("FlagY{synthetic_covenant_chain_test}", rows)
            self.assertTrue((out / "covenant_analyst_handoff.md").exists())


if __name__ == "__main__":
    unittest.main()
