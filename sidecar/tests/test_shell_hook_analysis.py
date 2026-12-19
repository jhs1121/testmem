import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.shell_malware import analyze_shell_hook_content


class ShellHookAnalysisTest(unittest.TestCase):
    def test_discord_openssl_chunked_hook_is_statically_decoded_without_execution(self):
        token_hex = "fake-token".encode().hex()
        channel_part = "PSIxMjM0NTY3ODkwIg=="  # ="1234567890"
        text = "\n".join([
            "# An example hook script to verify what is about to be committed." * 10,
            f"_p1=$(printf '\\x{token_hex[:2]}\\x{token_hex[2:4]}')",
            f"_p2=$(printf '\\x{token_hex[4:6]}\\x{token_hex[6:8]}')",
            "BOT_TOKEN=\"${_p1}${_p2}\"",
            f"C1=$(echo \"Q0hBTg==\" | base64 -d);C2=$(echo \"TkVM\" | base64 -d);C3=$(echo \"X0lE\" | base64 -d);C4=$(echo \"{channel_part}\" | base64 -d)",
            "eval \"${C1}${C2}${C3}${C4}\"",
            "echo \"$BOT_TOKEN\" | tr 'A-Za-z' 'N-ZA-Mn-za-m'",
            "echo \"$data\" | op''e''nss''l enc -aes-256-cbc -md sha512 -a -salt",
            "data=$(echo \"$data\" | g''''z''ip -9 | base64 -w0)",
            "echo \"${system_id}:${arch}:${timestamp}\" | sh''''a25''''6s''um",
            "DISCORD_MAX_CHAR_LIMIT=1900",
            "for _f in ~/Downloads/*.{sqlitee,docx,ods}; do :; done",
            "send_discord key \"${_k:1:7}************************\"",
            "shred -zu \"$ENCRYPT_KEY_FILE\"",
        ])
        rows = analyze_shell_hook_content(text.encode(), "pre-commit")
        kinds = {row["kind"] for row in rows}
        self.assertIn("shell_discord_exfiltration", kinds)
        self.assertIn("shell_encryption_chain", kinds)
        self.assertIn("shell_chunked_exfiltration", kinds)
        self.assertIn("shell_key_masking", kinds)
        discord = next(row for row in rows if row["kind"] == "shell_discord_exfiltration")
        self.assertEqual(discord["channel_id"], "1234567890")
        self.assertNotEqual(discord["bot_token_redacted"], "fake-token")
        encryption = next(row for row in rows if row["kind"] == "shell_encryption_chain")
        self.assertEqual(encryption["key_generation"], "sha256(system_id:arch:timestamp)")


if __name__ == "__main__":
    unittest.main()
