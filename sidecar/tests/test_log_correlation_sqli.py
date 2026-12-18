import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.log_correlation import scan_log_correlation


def test_sqli_not_equal_ascii_inference(tmp_path):
    values = [int(value) for value in b"clag{test_flag}".decode().encode()]
    assert values
    text = "\n".join(f"SELECT x))!={value}" for value in values)
    path = tmp_path / "access.log"
    path.write_text(text, encoding="utf-8")
    rows, summary = scan_log_correlation(path)
    row = next(item for item in rows if item.get("kind") == "sqli_ascii_inference")
    assert row["decoded_text"] == "clag{test_flag}"
    assert row["normalized_flag_candidates"] == ["flag{test_flag}"]
    assert summary["sqli_ascii_inference_files"] == 1


def test_web_attack_chain_derives_archive_key(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '1.2.3.4 - - [07/Mar/2024:07:43:49 +0000] "GET /news.php?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 200 1 "-" "x"\n'
        '1.2.3.4 - - [07/Mar/2024:07:44:49 +0000] "GET /news.php?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1" 200 1 "-" "x"\n'
        '1.2.3.4 - - [07/Mar/2024:07:45:01 +0000] "GET /news.php?id=1%20UNION%20SELECT%201,2,3,4,load_file(\'/etc/passwd\') HTTP/1.1" 200 1 "-" "x"\n'
        '1.2.3.4 - - [07/Mar/2024:07:46:22 +0000] "GET /admin/templates/template_83a.php?130Nydn4=id HTTP/1.1" 200 1 "-" "x"\n',
        encoding="utf-8",
    )
    rows, summary = scan_log_correlation(log)
    row = next(item for item in rows if item.get("kind") == "web_attack_chain_candidate")
    assert row["vulnerable_page"] == "news.php"
    assert row["backdoor_name"] == "template_83a.php"
    assert row["attacker_ip"] == "1.2.3.4"
    assert row["password_material"] == "news.php_template_83a.php_1.2.3.4"


def test_auth_and_syslog_intrusion_candidates(tmp_path):
    auth = tmp_path / "auth.log"
    auth.write_text(
        "Mar Mar 07 10:03:42 host sshd[3028]: Accepted password for deploy from 127.0.0.1 port 39704 ssh2\n",
        encoding="utf-8",
    )
    rows, _summary = scan_log_correlation(auth)
    row = next(item for item in rows if item.get("kind") == "ssh_local_pivot_login_candidate")
    assert row["ssh_username"] == "deploy"
    assert row["login_hhmm"] == "10:03"

    syslog = tmp_path / "syslog.log"
    syslog.write_text(
        "Mar 07 10:03:51 host sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=find / -exec /bin/sh -p \\; -quit\n"
        "Mar 07 10:04:01 host useradd[5555]: new user: name=hAnd3, UID=0, GID=0, home=/home/hAnd3, shell=/bin/bash\n"
        "Mar 07 10:04:21 host kernel: [UFW BLOCK] IN=eth0 OUT= MAC=x SRC=192.168.1.50 DST=198.51.100.23 LEN=52 PROTO=TCP SPT=55555 DPT=443\n",
        encoding="utf-8",
    )
    rows, _summary = scan_log_correlation(syslog)
    row = next(item for item in rows if item.get("kind") == "linux_privesc_chain_candidate")
    assert row["privesc_command"] == "find / -exec /bin/sh -p \\; -quit"
    assert row["backdoor_user"] == "hAnd3"
    assert row["outbound_ip"] == "198.51.100.23"
