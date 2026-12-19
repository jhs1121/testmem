import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

FIXTURE = Path("/tmp/public-forensic-corpus/git/m4rhz__adikara-2024-ctf-writeups/Adikara-Web/Blaze/blaze-src/src/Microsoft.IdentityModel.Tokens.dll")
REVERSE_PYTHON = Path("/home/ubuntu/.macdfir/toolchain/venvs/reverse-tools/bin/python")
WORKER = Path(__file__).resolve().parents[1] / "macdfir_sidecar" / "reverse_worker.py"


@unittest.skipUnless(FIXTURE.exists() and REVERSE_PYTHON.exists(), "public .NET fixture or reverse-tools venv unavailable")
class ReverseDotnetTest(unittest.TestCase):
    def test_dotnet_metadata_types_methods_and_user_strings_are_exported(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "out"
            proc = subprocess.run([str(REVERSE_PYTHON), str(WORKER), str(FIXTURE), str(output)], capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = [json.loads(line) for line in (output / "reverse_dotnet.jsonl").read_text(encoding="utf-8").splitlines()]
            metadata = next(row for row in rows if row["record_type"] == "dotnet_assembly_metadata")
            self.assertEqual(metadata["assembly_name"], "Microsoft.IdentityModel.Tokens")
            self.assertGreater(metadata["type_count"], 100)
            self.assertGreater(metadata["method_count"], 1000)
            self.assertTrue(metadata["il_only"])
            self.assertIn("System.Runtime", metadata["assembly_refs"])
            self.assertTrue(any(row["record_type"] == "dotnet_user_string" and "sha256-rsa-MGF1" in row["value"] for row in rows))
            self.assertTrue(any(row["record_type"] == "dotnet_method" and row["rva"].startswith("0x") for row in rows))
            self.assertIn("manual_next_step", metadata)


if __name__ == "__main__":
    unittest.main()
