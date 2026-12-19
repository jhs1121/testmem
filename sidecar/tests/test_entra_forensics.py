import json
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.entra_forensics import analyze_entra_audit_file, analyze_entra_signin_file, looks_like_entra_audit_file, looks_like_entra_signin_file, parse_signin_records
from macdfir_sidecar.cloud_forensics import scan_cloud_dataset
from macdfir_sidecar.evidence import detect_evidence_type

PHOENIX = Path("/tmp/public-forensic-corpus/git/servais1983__phoenix-dfir/eval/suite/cloud_m365_bec_oauth/entra_signins.json")
IRMIND = Path("/tmp/public-forensic-corpus/git/ns2switch__irmind/fuzz/seeds/parser_entra/signin-resource.ndjson")


class EntraForensicsTests(unittest.TestCase):
    def test_phoenix_failure_burst_and_impossible_travel(self):
        if not PHOENIX.exists():
            self.skipTest("public Phoenix fixture unavailable")
        self.assertTrue(looks_like_entra_signin_file(PHOENIX))
        rows = analyze_entra_signin_file(PHOENIX, PHOENIX.parent)
        burst = next(row for row in rows if row["kind"] == "entra_success_after_failure_burst")
        self.assertEqual(burst["user_principal_name"], "a.martin@nordbridge.fr")
        self.assertEqual(burst["ip_address"], "102.89.47.13")
        self.assertEqual(burst["failure_count"], 7)
        spray = next(row for row in rows if row["kind"] == "entra_password_spray")
        self.assertEqual(spray["target_user_count"], 8)
        self.assertEqual(spray["ip_address"], "102.89.47.13")
        self.assertIn("a.martin@nordbridge.fr", spray["target_users"])
        summary = next(row for row in rows if row["kind"] == "entra_signin_attack_summary")
        self.assertEqual(summary["most_common_failure_error_code"], "50126")
        self.assertEqual(summary["top_failure_ip"], "102.89.47.13")
        self.assertEqual(summary["target_user_count"], 8)
        self.assertEqual(summary["first_spray_failure_time"], "2026-10-12T08:10:00Z")
        self.assertEqual(summary["suspected_compromised_users"], ["a.martin@nordbridge.fr"])
        self.assertEqual(summary["first_suspected_compromise"]["ip"], "102.89.47.13")
        impossible = [row for row in rows if row["kind"] == "entra_impossible_travel_lead" and row.get("user_principal_name") == "a.martin@nordbridge.fr"]
        self.assertTrue(any(row["first_signin"]["country"] == "FR" and row["second_signin"]["country"] == "NG" for row in impossible))
        self.assertTrue(any("heuristic" in row["manual_next_step"] for row in impossible))

    def test_diagnostic_ndjson_properties_are_unwrapped(self):
        if not IRMIND.exists():
            self.skipTest("public irmind fixture unavailable")
        records, detected_format = parse_signin_records(IRMIND)
        self.assertEqual(len(records), 1)
        record, _ = records[0]
        self.assertEqual(record["userPrincipalName"], "analyst@example.invalid")
        self.assertEqual(record["status"]["errorCode"], 50076)

    def test_phoenix_directory_cross_log_bec_chain(self):
        if not PHOENIX.exists():
            self.skipTest("public Phoenix fixture unavailable")
        root = PHOENIX.parent
        with tempfile.TemporaryDirectory() as td:
            summary = scan_cloud_dataset(root, Path(td))
            self.assertEqual(summary["cloud_bec_attack_chain_rows"], 1)
            text = (Path(td) / "cloud_forensics.jsonl").read_text(encoding="utf-8")
            self.assertIn("MailSync Pro", text)
            self.assertIn("compta.nordbridge@proton.me", text)
            self.assertIn("cross-log correlation", text)

    def test_directory_audit_high_value_detection(self):
        fixture = Path("/tmp/public-forensic-corpus/git/atlantsecurity__atlantiraptor/vql/server/cloud/fixtures/m365/v1.0__auditLogs__directoryAudits.json")
        if not fixture.exists():
            self.skipTest("public directory audit fixture unavailable")
        self.assertTrue(looks_like_entra_audit_file(fixture))
        rows = analyze_entra_audit_file(fixture, fixture.parent)
        role = next(row for row in rows if row["kind"] == "entra_privileged_role_assignment")
        self.assertIn("Global Administrator", json.dumps(role["modified_properties"]))
        credential = next(row for row in rows if row["kind"] == "entra_service_principal_credential_addition")
        self.assertEqual(credential["severity"], "critical")
        ca = next(row for row in rows if row["kind"] == "entra_conditional_access_weakening")
        self.assertIn("disabled", json.dumps(ca["modified_properties"]))
        federation = next(row for row in rows if row["kind"] == "entra_federation_change")
        self.assertEqual(federation["severity"], "critical")

    def test_directory_audit_detection_and_diagnostic_unwrap(self):
        fixture = Path("/tmp/public-forensic-corpus/git/ns2switch__irmind/fuzz/seeds/parser_entra/audit-resource.ndjson")
        if not fixture.exists():
            self.skipTest("public irmind directory audit fixture unavailable")
        evidence_type, metadata = detect_evidence_type(fixture)
        self.assertEqual(evidence_type, "cloud_object_dataset")
        self.assertEqual(metadata["layout"], "entra_directory_audit_logs")
        rows = analyze_entra_audit_file(fixture, fixture.parent)
        credential = next(row for row in rows if row["kind"] == "entra_service_principal_credential_addition")
        self.assertEqual(credential["actor_user_principal_name"], "analyst@example.invalid")
        self.assertEqual(credential["actor_ip_address"], "203.0.113.77")
        self.assertEqual(credential["modified_properties"]["KeyDescription"]["new"], "synthetic-key")

    def test_device_code_signin_is_explicitly_classified(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device.json"
            path.write_text(json.dumps([{"createdDateTime": "2025-07-11T16:50:00Z", "userPrincipalName": "victim@example.test", "ipAddress": "18.194.240.33", "status": {"errorCode": 0}, "clientAppUsed": "Mobile Apps and Desktop clients", "authenticationProtocol": "deviceCode", "appDisplayName": "Microsoft Office"}]), encoding="utf-8")
            rows = analyze_entra_signin_file(path, Path(td))
            row = next(row for row in rows if row["kind"] == "entra_device_code_signin")
            self.assertEqual(row["severity"], "critical")
            self.assertEqual(row["authentication_protocol"], "deviceCode")

    def test_session_token_reuse_expansion_detection(self):
        events = []
        for index, app in enumerate(["Office 365 Exchange Online", "Microsoft Teams", "Microsoft Flow Portal", "Microsoft Graph", "SharePoint Online"]):
            events.append({
                "createdDateTime": f"2026-06-12T0{index + 1}:00:00Z",
                "userPrincipalName": "m.smith@lognpacific.org",
                "ipAddress": "103.69.224.136",
                "sessionId": "005d431a-380b-1f5e-e554-16d5010dc28e",
                "status": {"errorCode": 0},
                "appDisplayName": app,
                "authenticationRequirement": "singleFactorAuthentication",
                "conditionalAccessStatus": "notApplied",
                "appId": f"client-app-{index}",
                "resourceId": f"resource-{index}",
                "incomingTokenType": "refreshToken",
            })
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "session.json"
            path.write_text(json.dumps(events), encoding="utf-8")
            rows = analyze_entra_signin_file(path, Path(td))
            row = next(row for row in rows if row["kind"] == "entra_session_token_reuse_expansion")
            self.assertEqual(row["application_count"], 5)
            self.assertEqual(row["session_id"], "005d431a-380b-1f5e-e554-16d5010dc28e")
            self.assertTrue(row["single_factor_authentication"])
            self.assertIn("notApplied", row["conditional_access_statuses"])
            self.assertIn("not proof", row["manual_next_step"])
            foci = next(row for row in rows if row["kind"] == "entra_foci_token_reuse_lead")
            self.assertEqual(len(foci["app_ids"]), 5)
            self.assertEqual(foci["session_id"], "005d431a-380b-1f5e-e554-16d5010dc28e")
            self.assertIn("not proof", foci["manual_next_step"])

    def test_file_detection_and_cloud_scan_integration(self):
        if not PHOENIX.exists():
            self.skipTest("public Phoenix fixture unavailable")
        evidence_type, metadata = detect_evidence_type(PHOENIX)
        self.assertEqual(evidence_type, "cloud_object_dataset")
        self.assertEqual(metadata["layout"], "entra_signin_logs")
        with tempfile.TemporaryDirectory() as td:
            summary = scan_cloud_dataset(PHOENIX, Path(td))
            self.assertGreaterEqual(summary["entra_high_risk_events"], 1)
            text = (Path(td) / "cloud_forensics.jsonl").read_text(encoding="utf-8")
            self.assertIn("entra_success_after_failure_burst", text)


if __name__ == "__main__":
    unittest.main()
