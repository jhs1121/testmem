import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from macdfir_sidecar.network_worker import analyze_webmail_investigations, describe_user_agent, supplement_single_packet_http_transactions, write_webmail_investigation_handoff


class WebmailInvestigationTests(unittest.TestCase):
    def test_anonymous_submission_account_correlation_and_handoff(self):
        with tempfile.TemporaryDirectory() as td:
            export = Path(td) / "post.bin"
            export.write_bytes(b"email=lilytuckrige%40yahoo.com&sender=the_whole_world_is_watching%40nitroba.org&subject=Your+class+stinks&message=Stop+teaching")
            ua = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)"
            transactions = [
                {
                    "timestamp": "2008-07-22T05:50:00+00:00", "src": "192.168.15.4", "dst": "208.185.127.33", "method": "GET",
                    "host": "email.about.com", "path": "/od/anonymousemailservices/gr/will_self_destr.htm", "url": "/od/anonymousemailservices/gr/will_self_destr.htm",
                    "request_headers": {"user-agent": ua}, "form_fields": {},
                },
                {
                    "timestamp": "2008-07-22T05:52:00+00:00", "src": "192.168.15.4", "dst": "69.80.225.91", "method": "POST",
                    "host": "www.sendanonymousemail.net", "path": "/send.php", "url": "/send.php", "status": "200",
                    "request_headers": {"user-agent": ua, "cookie": "PHPSESSID=redacted"},
                    "form_fields": {"email": "lilytuckrige@yahoo.com", "sender": "the_whole_world_is_watching@nitroba.org", "subject": "Your class stinks", "message": "Stop teaching. Start running."},
                    "exported_request_body": {"path": str(export), "size_bytes": export.stat().st_size, "url": "/send.php"},
                    "response_body_preview": "Your message has been sent",
                },
                {
                    "timestamp": "2008-07-22T06:01:00+00:00", "src": "192.168.15.4", "dst": "74.125.19.17", "method": "GET",
                    "host": "mail.google.com", "path": "/mail/?gausr=jcoachj%40gmail.com", "url": "/mail/?gausr=jcoachj%40gmail.com",
                    "request_headers": {"user-agent": ua, "cookie": "gmailchat=jcoachj@gmail.com/475090"}, "form_fields": {},
                },
            ]
            observations = {"192.168.15.4": Counter({"00:11:22:33:44:55": 10})}
            rows = analyze_webmail_investigations(transactions, observations)
            kinds = [row["kind"] for row in rows]
            self.assertIn("anonymous_email_research_activity", kinds)
            self.assertIn("anonymous_webmail_form_submission", kinds)
            self.assertIn("webmail_account_session_evidence", kinds)
            self.assertIn("anonymous_webmail_network_attribution_summary", kinds)
            submission = next(row for row in rows if row["kind"] == "anonymous_webmail_form_submission")
            self.assertEqual(submission["recipient"], "lilytuckrige@yahoo.com")
            self.assertEqual(submission["claimed_sender"], "the_whole_world_is_watching@nitroba.org")
            self.assertEqual(submission["browser"], "Internet Explorer 6")
            self.assertEqual(submission["operating_system"], "Windows XP")
            self.assertEqual(submission["source_mac"], "00:11:22:33:44:55")
            summary = next(row for row in rows if row["kind"] == "anonymous_webmail_network_attribution_summary")
            self.assertEqual(summary["account_candidates"], ["jcoachj@gmail.com"])
            self.assertEqual(summary["account_local_parts"], ["jcoachj"])
            self.assertTrue(summary["submission_success_indicated"])
            self.assertEqual(summary["attribution_confidence"], "high-network-correlation")
            self.assertIn("00:11:22:33:44:55", summary["answer_candidate"])
            write_webmail_investigation_handoff(rows, Path(td))
            handoff = (Path(td) / "webmail_investigation_analyst_handoff.md").read_text(encoding="utf-8")
            self.assertIn("do not by themselves prove a human identity", handoff.lower())
            self.assertIn(str(export), handoff)
            self.assertIn("claimed_sender", handoff)

    def test_user_agent_mapping(self):
        mapped = describe_user_agent("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)")
        self.assertEqual(mapped["browser"], "Internet Explorer 6")
        self.assertEqual(mapped["operating_system"], "Windows XP")

    def test_ordinary_post_without_recipient_is_ignored(self):
        rows = analyze_webmail_investigations([{"method": "POST", "host": "example.com", "path": "/send", "form_fields": {"comment": "hello"}, "request_headers": {}}], {})
        self.assertEqual(rows, [])


    def test_single_packet_fallback_preserves_webmail_submission(self):
        body = b"to=lilytuckrige%40yahoo.com&from=&subject=you+can%27t+find+us&message=stop+teaching&type=0"
        item = {
            "packet_index": 83601,
            "timestamp": "2008-07-22T08:19:53Z",
            "src": "192.168.15.4",
            "sport": 36044,
            "dst": "69.25.94.22",
            "dport": 80,
            "first_line": "POST /secure/submit HTTP/1.1",
            "headers": {"host": "www.willselfdestruct.com", "user-agent": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)", "content-type": "application/x-www-form-urlencoded", "content-length": str(len(body))},
            "body": body,
        }
        transactions = supplement_single_packet_http_transactions([], [item])
        self.assertEqual(len(transactions), 1)
        self.assertEqual(transactions[0]["extraction_method"], "single_packet_complete_http_request")
        rows = analyze_webmail_investigations(transactions)
        submissions = [row for row in rows if row["kind"] == "anonymous_webmail_form_submission"]
        self.assertEqual(len(submissions), 1)
        self.assertEqual(submissions[0]["recipient"], "lilytuckrige@yahoo.com")
        self.assertEqual(submissions[0]["browser"], "Internet Explorer 6")
        self.assertEqual(submissions[0]["operating_system"], "Windows XP")

    def test_repeated_account_cookie_requests_are_aggregated(self):
        ua = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"
        transactions = []
        for index in range(3):
            transactions.append({
                "timestamp": f"2008-07-22T06:01:0{index}+00:00",
                "src": "192.168.15.4", "dst": "74.125.19.17", "method": "GET",
                "host": "mail.google.com", "path": f"/mail/asset{index}.png", "url": f"/mail/asset{index}.png",
                "request_headers": {"user-agent": ua, "cookie": "gmailchat=jcoachj@gmail.com/475090"}, "form_fields": {},
            })
        rows = analyze_webmail_investigations(transactions)
        accounts = [row for row in rows if row["kind"] == "webmail_account_session_evidence"]
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["occurrence_count"], 3)
        self.assertEqual(accounts[0]["last_seen"], "2008-07-22T06:01:02+00:00")
        self.assertEqual(len(accounts[0]["sample_paths"]), 3)


if __name__ == "__main__":
    unittest.main()
