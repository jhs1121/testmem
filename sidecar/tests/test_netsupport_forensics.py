import json
import tempfile
import unittest
from pathlib import Path

from macdfir_sidecar.network_worker import analyze_netsupport_http_streams, enrich_netsupport_victim_attribution, http_messages, parse_headers
from macdfir_sidecar.netsupport_worker import parse_netsupport_kv, write_netsupport_handoff


def lf_request(body, path="/fakeurl.htm"):
    return b"POST http://45.131.214.85" + path.encode() + b" HTTP/1.1\nUser-Agent: NetSupport Manager/1.3\nContent-Type: application/x-www-form-urlencoded\nContent-Length:    " + str(len(body)).encode().rjust(3, b" ") + b"\nHost: 45.131.214.85\nConnection: Keep-Alive\n\n" + body


def lf_response(body):
    return b"HTTP/1.1 200 OK\nServer: NetSupport Gateway/1.92 (Windows NT)\nContent-Type: application/x-www-form-urlencoded\nContent-Length:   " + str(len(body)).encode().rjust(3, b" ") + b"\nConnection: Keep-Alive\n\n" + body


class NetSupportTests(unittest.TestCase):
    def test_lf_only_http_and_key_value_parse(self):
        body = b"CMD=POLL\nINFO=1\nACK=1\n"
        blob = lf_request(body)
        messages = http_messages(blob)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["body"], body)
        self.assertEqual(messages[0]["headers"]["user-agent"], "NetSupport Manager/1.3")
        self.assertEqual(parse_netsupport_kv(body)["CMD"], b"POLL")
        first, headers = parse_headers(b"GET / HTTP/1.1\nHost: x")
        self.assertEqual(headers["host"], "x")

    def test_registration_poll_encrypted_export_and_summary(self):
        open_body = b"CMD=OPEN\nCLIENT_VERSION=1.0\nPROTOCOL_VER=1.1\nCLIENT_NAME=WIN11\nHOSTNAME=win11\nMACADDRESS=525400E117AE\nGSK=public-test-gsk\nAPPTYPE=0\n"
        poll_body = b"CMD=POLL\nINFO=1\nACK=1\n"
        encrypted = bytes(range(49))
        reply_body = b"CMD=ENCD\nES=1\nDATA=" + encrypted + b"\n"
        client_payloads = [lf_request(open_body), lf_request(poll_body)]
        server_payloads = [lf_response(reply_body)] * 3
        key = ("10.2.28.88", 51912, "45.131.214.85", 443, "TCP")
        streams = {key: {
            ("10.2.28.88", 51912, "45.131.214.85", 443): [
                {"seq": 1, "index": 1, "timestamp": "2026-02-28T19:55:00+00:00", "payload": client_payloads[0]},
                {"seq": 1 + len(client_payloads[0]), "index": 2, "timestamp": "2026-02-28T19:56:00+00:00", "payload": client_payloads[1]},
            ],
            ("45.131.214.85", 443, "10.2.28.88", 51912): [
                {"seq": 1 + index * len(server_payloads[0]), "index": 3 + index, "timestamp": f"2026-02-28T19:56:0{index + 1}+00:00", "payload": payload}
                for index, payload in enumerate(server_payloads)
            ],
        }}
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            rows = analyze_netsupport_http_streams(streams, out)
            kinds = [row["kind"] for row in rows]
            self.assertIn("netsupport_registration", kinds)
            self.assertIn("netsupport_poll", kinds)
            self.assertIn("netsupport_encrypted_envelope", kinds)
            self.assertIn("netsupport_gateway_session_summary", kinds)
            registration = next(row for row in rows if row["kind"] == "netsupport_registration")
            self.assertEqual(registration["hostname"], "win11")
            self.assertNotIn("public-test-gsk", json.dumps(registration))
            self.assertTrue((out / "netsupport_controlled_registration.json").exists())
            self.assertEqual(oct((out / "netsupport_controlled_registration.json").stat().st_mode & 0o777), "0o600")
            envelope = next(row for row in rows if row["kind"] == "netsupport_encrypted_envelope")
            self.assertEqual(envelope["encrypted_data_bytes"], len(encrypted))
            self.assertEqual(envelope["repeated_ciphertext_count"], 3)
            cluster = next(row for row in rows if row["kind"] == "netsupport_fixed_ciphertext_cluster")
            self.assertEqual(cluster["repeated_ciphertext_count"], 3)
            self.assertTrue(Path(envelope["exported_path"]).exists())
            summary = next(row for row in rows if row["kind"] == "netsupport_gateway_session_summary")
            self.assertEqual(summary["user_agent"], "NetSupport Manager/1.3")
            self.assertEqual(summary["client"], "10.2.28.88")
            self.assertEqual(summary["gateway"], "45.131.214.85")
            write_netsupport_handoff(rows, out)
            self.assertTrue((out / "netsupport_analyst_handoff.md").exists())

    def test_victim_attribution_correlates_dhcp_kerberos_smb_and_link_layer(self):
        rows = [{"kind": "netsupport_gateway_session_summary", "timestamp": "2026-02-28T19:55:51+00:00", "client": "10.2.28.88", "gateway": "45.131.214.85"}]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "network_dhcp.jsonl").write_text(json.dumps({"kind": "dhcp_message", "hostname": "DESKTOP-TEYQ2NR", "client_mac": "00:19:d1:b2:4d:ad", "requested_ip": "10.2.28.88", "timestamp": "t1"}) + "\n", encoding="utf-8")
            (out / "network_kerberos.jsonl").write_text(json.dumps({"kind": "kerberos_message", "src": "10.2.28.88", "dst": "10.2.28.2", "timestamp": "t2", "message_type": 10, "visible_strings": ["brolf", "EASYAS123", "krbtgt"]}) + "\n", encoding="utf-8")
            (out / "network_smb2_protocol.jsonl").write_text(json.dumps({"kind": "smb2_message", "src": "10.2.28.2", "dst": "10.2.28.88", "timestamp": "t3", "offset": 10, "body_strings_utf16le": ["brolf", "Becka Rolf"]}) + "\n", encoding="utf-8")
            (out / "network_capture_metadata.jsonl").write_text(json.dumps({"kind": "capture_metadata", "ip_mac_mappings": [{"ip": "10.2.28.88", "mac": "00:19:d1:b2:4d:ad", "packets": 5}]}) + "\n", encoding="utf-8")
            enriched = enrich_netsupport_victim_attribution(rows, out)
            attribution = next(row for row in enriched if row["kind"] == "netsupport_victim_attribution")
            self.assertEqual(attribution["victim_hostname"], "DESKTOP-TEYQ2NR")
            self.assertEqual(attribution["victim_mac"], "00:19:d1:b2:4d:ad")
            self.assertEqual(attribution["user_account"], "brolf")
            self.assertEqual(attribution["user_full_name"], "Becka Rolf")
            self.assertEqual(attribution["attribution_confidence"], "high")



if __name__ == "__main__":
    unittest.main()

def test_nbns_and_browser_host_identification():
    from macdfir_sidecar.network_worker import parse_nbns_datagram, parse_browser_datagram
    nbns = parse_nbns_datagram(bytes.fromhex("98112910000100000000000120454545464644454c464545504641434e46454546464a46424443454f464343410000200001c00c00200001000493e0000640000a021c58"))
    assert nbns["kind"] == "nbns_registration"
    assert nbns["name"] == "DESKTOP-TEYQ2NR"
    assert nbns["owner_ips"] == ["10.2.28.88"]
    browser = parse_browser_datagram(bytes.fromhex("110a98160a021c58008a00bb000020454545464644454c464545504641434e46454546464a46424443454f464343410020454645424644464a45424644444244434444434143414341434143414341424e00ff534d422500000000000000000000000000000000000000000000000000000011000021000000000000000000e803000000000000000021005600030001000000020032005c4d41494c534c4f545c42524f57534500010080fc0a004445534b544f502d54455951324e52000a00031001000f0155aa00"))
    assert browser["kind"] == "browser_host_announcement"
    assert browser["hostname_candidate"] == "DESKTOP-TEYQ2NR"

def test_infection_chain_and_cldap_identity_enrichment():
    rows = [{"kind": "netsupport_gateway_session_summary", "timestamp": "2024-11-26T04:50:45+00:00", "first_seen": "2024-11-26T04:50:45+00:00", "client": "10.11.26.183", "gateway": "194.180.191.64"}]
    with tempfile.TemporaryDirectory() as td:
        out = Path(td)
        for name in ("network_dhcp.jsonl", "network_kerberos.jsonl", "network_smb2_protocol.jsonl", "network_nbns.jsonl", "network_browser_protocol.jsonl", "network_capture_metadata.jsonl", "network_http_objects.jsonl"):
            (out / name).write_text("", encoding="utf-8")
        (out / "network_cldap_netlogon.jsonl").write_text(json.dumps({"src": "10.11.26.183", "timestamp": "2024-11-26T04:49:38+00:00", "packet_index": 24, "src_mac": "d0:57:7b:ce:fc:8b", "operation": "search-request", "search_filter_strings": ["DnsDomain", "nemotodes.health.", "Host", "DESKTOP-B8TQK49"]}) + "\n", encoding="utf-8")
        (out / "network_dns_http.jsonl").write_text(json.dumps({"timestamp": "2024-11-26T04:50:11+00:00", "type": "dns_query", "src": "10.11.26.183", "query": "classicgrand.com", "packet_index": 1172}) + "\n", encoding="utf-8")
        (out / "network_tls_sessions.jsonl").write_text(json.dumps({"timestamp": "2024-11-26T04:50:11+00:00", "client_src": "10.11.26.183", "server_name": "classicgrand.com", "dst": "213.246.109.5", "ja3_md5": "a"}) + "\n" + json.dumps({"timestamp": "2024-11-26T04:50:14+00:00", "client_src": "10.11.26.183", "server_name": "modandcrackedapk.com", "dst": "193.42.38.139", "ja3_md5": "x"}) + "\n", encoding="utf-8")
        enriched = enrich_netsupport_victim_attribution(rows, out)
        summary = next(row for row in enriched if row["kind"] == "netsupport_gateway_session_summary")
        lead = next(row for row in enriched if row["kind"] == "netsupport_infection_chain_leads")
        attribution = next(row for row in enriched if row["kind"] == "netsupport_victim_attribution")
        assert summary["victim_hostname"] == "DESKTOP-B8TQK49"
        assert attribution["victim_mac"] == "d0:57:7b:ce:fc:8b"
        assert lead["pre_c2_hosts"][:2] == ["classicgrand.com", "modandcrackedapk.com"]
        assert lead["pre_c2_dns_query_count"] == 1
        assert lead["pre_c2_tls_session_count"] == 2
