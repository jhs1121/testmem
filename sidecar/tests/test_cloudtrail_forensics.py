import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import scan_cloud_dataset
from macdfir_sidecar.cloudtrail_forensics import analyze_cloudtrail_behavior, analyze_cloudtrail_file, looks_like_cloudtrail_file


def event(name, user, time, ip, request=None, response=None, error=None):
    row = {
        "eventVersion": "1.09",
        "userIdentity": {"type": "IAMUser", "principalId": "AIDAEXAMPLE", "arn": f"arn:aws:iam::111122223333:user/{user}", "accountId": "111122223333", "accessKeyId": "AKIAEXAMPLE", "userName": user},
        "eventTime": time,
        "eventSource": "iam.amazonaws.com" if name.startswith(("Create", "Attach", "Put")) else "s3.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "test/1.0",
        "requestParameters": request,
        "responseElements": response,
        "eventID": f"id-{name}-{time}",
        "readOnly": False,
        "eventType": "AwsApiCall",
        "recipientAccountId": "111122223333",
    }
    if error:
        row["errorCode"] = error
    return row


def test_cloudtrail_normalization_redacts_secret_fields_and_detects_persistence(tmp_path):
    record = event("CreateUser", "ci-build", "2026-11-26T09:08:00Z", "203.0.113.42", {"userName": "lab-ops-sync", "password": "not-secret-in-output"}, {"user": {"userName": "lab-ops-sync", "secretAccessKey": "hidden"}})
    path = tmp_path / "111122223333_CloudTrail_us-east-1_test.json.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump({"Records": [record]}, handle)
    assert looks_like_cloudtrail_file(path)
    rows = analyze_cloudtrail_file(path, tmp_path)
    assert len(rows) == 1
    row = rows[0]
    assert row["event_name"] == "CreateUser"
    assert row["target_user_name"] == "lab-ops-sync"
    assert row["request_parameters"]["password"]["redacted_sha256"]
    assert row["response_elements"]["user"]["secretAccessKey"]["redacted_sha256"]
    findings = analyze_cloudtrail_behavior(rows)
    assert not any(item["kind"] == "cloudtrail_provisioned_identity_activity_chain" for item in findings)


def test_public_cloudtrail_case_exact_compromise_chain(tmp_path):
    root = Path("/tmp/public-forensic-corpus/git/ns2switch__irmind/examples/case-study-aws-credential-compromise/data")
    if not root.exists():
        return
    result = scan_cloud_dataset(root, tmp_path)
    assert result["cloudtrail_events"] == 264
    assert result["cloudtrail_finding_rows"] == 5
    rows = [json.loads(line) for line in (tmp_path / "cloudtrail_events.jsonl").read_text().splitlines()]
    assert sum(1 for row in rows if row.get("kind") == "cloudtrail_event") == 264
    bulk = next(row for row in rows if row.get("kind") == "cloudtrail_sensitive_s3_bulk_access")
    assert bulk["principal"] == "lab-ops-sync"
    assert bulk["sensitive_object_count"] == 64
    assert bulk["answer_candidate"] == "exports/customers"
    chain = next(row for row in rows if row.get("kind") == "cloudtrail_provisioned_identity_activity_chain")
    assert chain["severity"] == "critical"
    assert chain["target_user"] == "lab-ops-sync"
    assert chain["provisioned_by"] == "ci-build"
    assert any(item["event_name"] == "CreateUser" for item in chain["provisioning_events"])
    assert any(item["event_name"] == "AttachUserPolicy" for item in chain["provisioning_events"])
    evasion = next(row for row in rows if row.get("kind") == "cloudtrail_logging_evasion_attempt")
    assert evasion["event_name"] == "StopLogging"
    assert evasion["error_code"] == "AccessDenied"
    assert "attempted control-plane access" in evasion["manual_next_step"]
    assert (tmp_path / "cloudtrail_analyst_handoff.md").exists()


def test_operational_bulk_reads_do_not_create_false_sensitive_exfiltration_lead(tmp_path):
    root = Path("/tmp/public-forensic-corpus/git/ns2switch__irmind/examples/case-study-aws-credential-compromise/data")
    if not root.exists():
        return
    scan_cloud_dataset(root, tmp_path)
    rows = [json.loads(line) for line in (tmp_path / "cloudtrail_events.jsonl").read_text().splitlines()]
    bulk_principals = [row["principal"] for row in rows if row.get("kind") == "cloudtrail_sensitive_s3_bulk_access"]
    assert "export-verifier" not in bulk_principals
    assert "ci-build" not in bulk_principals
