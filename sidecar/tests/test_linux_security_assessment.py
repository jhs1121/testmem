import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.linux_artifacts import scan_linux_root


def test_linux_security_assessment_rows(tmp_path):
    root = tmp_path / "root"
    for directory in ["etc/ssh", "etc/ufw", "etc/xinetd.d"]:
        (root / directory).mkdir(parents=True, exist_ok=True)
    (root / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "specter:x:0:0:Specter:/root:/bin/bash\n"
        "..:x:1007:1007::/home/..:/bin/bash\n"
        "mysql:x:994:984:MySQL:/home/mysql:/bin/bash\n",
        encoding="utf-8",
    )
    (root / "etc/ssh/sshd_config").write_text("Port 22\nPort 2222\nPermitRootLogin yes\nPermitEmptyPasswords yes\n", encoding="utf-8")
    (root / "etc/sysctl.conf").write_text("net.ipv4.ip_forward = 1\nfs.suid_dumpable = 2\n", encoding="utf-8")
    (root / "etc/ufw/user.rules").write_text("-A ufw-user-input -s 203.0.113.0/24 -j ACCEPT\n", encoding="utf-8")
    (root / "etc/xinetd.d/telnet").write_text("service telnet\n{\n disable = no\n}\n", encoding="utf-8")

    output = tmp_path / "out"
    scan_linux_root(root, output)
    rows = [json.loads(line) for line in (output / "linux_security_assessment.jsonl").read_text().splitlines()]
    checks = {row["check"]: row for row in rows}
    assert checks["uid0-nonroot-account"]["severity"] == "critical"
    assert checks["hidden-backdoor-username"]["value"] == ".."
    assert checks["service-account-login-shell"]["value"] == "/bin/bash"
    assert checks["ssh-nonstandard-port"]["value"] == "2222"
    assert checks["ssh-root-login-enabled"]["severity"] == "high"
    assert checks["ssh-empty-passwords-enabled"]["severity"] == "critical"
    assert checks["ip-forwarding-enabled"]["value"] == "1"
    assert checks["suid-core-dumps-enabled"]["value"] == "2"
    assert "203.0.113.0/24" in checks["ufw-allow-rule"]["evidence"]
    assert checks["xinetd-insecure-service-enabled"]["severity"] == "high"
    assert all("not proof of compromise" in row["manual_next_step"] for row in rows)
