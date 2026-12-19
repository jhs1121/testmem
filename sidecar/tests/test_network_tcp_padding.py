import unittest

from scapy.all import Ether, IP, TCP, Raw

from macdfir_sidecar.network_worker import exact_tcp_payload_bytes


class TcpPaddingTests(unittest.TestCase):
    def test_ethernet_padding_is_not_fake_tcp_payload(self):
        base = Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=12345, dport=80, flags="A", seq=1)
        packet = Ether(bytes(base) + b"\x00" * 4)
        self.assertEqual(bytes(packet[TCP].payload), b"\x00" * 4)
        self.assertEqual(exact_tcp_payload_bytes(packet), b"")

    def test_real_payload_is_trimmed_only_to_ip_length(self):
        body = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
        base = Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=12345, dport=80, flags="PA", seq=1) / Raw(load=body)
        packet = Ether(bytes(base) + b"\x00" * 4)
        self.assertEqual(len(bytes(packet[TCP].payload)), len(body) + 4)
        self.assertEqual(exact_tcp_payload_bytes(packet), body)


if __name__ == "__main__":
    unittest.main()
