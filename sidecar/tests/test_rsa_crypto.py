import json
import subprocess
import sys
from pathlib import Path

N = 3389936797189322201903878757258837226429626162128744961963278054614516052793005913009540037696619512626908266757889686663517376329301652999855418992817351
P = 58223163751116464058539177762088095512336762893026613074702915905273967162939
Q = 58223163751116464058539177762088095512336762893026613074702915905273967163109


def test_fermat_textbook_rsa_decryption_intermediate(tmp_path):
    n = N
    e = 65537
    key_bytes = (n.bit_length() + 7) // 8
    width = key_bytes - 8
    plaintext = b"\x89PNG\r\n\x1a\n" + b"hidden-link" + b"IEND"
    padded = plaintext + b"\x00" * ((-len(plaintext)) % width)
    encrypted = bytearray()
    for offset in range(0, len(padded), width):
        encrypted += pow(int.from_bytes(padded[offset:offset + width], "big"), e, n).to_bytes(key_bytes, "big")
    (tmp_path / "public.txt").write_text(f"n={n}\ne={e}\n", encoding="utf-8")
    (tmp_path / "image.png.enc").write_bytes(bytes(encrypted))
    output = tmp_path / "out"
    completed = subprocess.run([sys.executable, str(Path(__file__).parents[1] / "macdfir_sidecar" / "reverse_worker.py"), str(tmp_path), str(output)], capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr
    rows = [json.loads(line) for line in (output / "reverse_rsa.jsonl").read_text().splitlines() if line.strip()]
    assert rows and rows[0]["status"] == "fermat-factored"
    decrypted = rows[0]["decrypted_files"][0]
    assert decrypted["best_variant"]["detected_type"] == "png"
    best = Path(decrypted["best_variant"]["path"]).read_bytes()
    assert best.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"hidden-link" in best
