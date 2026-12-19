import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def test_powershell_layered_hex_xor_loader_static_decode(tmp_path):
    stage2_key = 'test-key'
    assembly = b'MZ' + b'\x00' * 510
    encoded_assembly = base64.b64encode(assembly)
    encrypted_payload = base64.b64encode(xor(encoded_assembly, stage2_key.encode())).decode()
    embedded = b'MZ' + bytes(range(256)) + b'\x00' * 300
    embedded_numbers = ','.join(str(value) for value in embedded)
    stage2 = (
        'function Invoke-XORDecryption {}\nfunction Invoke-AssemblyMethod {}\nGet-Process\nStart-Sleep 1\n'
        '$keyPhrase = "' + stage2_key + '"\n'
        '$encodedPayload = \'' + encrypted_payload + '\'\n'
        '$exeLocation = \'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\aspnet_compiler.exe\'\n'
        '[Byte[]]$payloadBytes = (' + embedded_numbers + ')\n'
    ).encode()
    hex_key = bytes.fromhex('00112233445566778899aabbccddeeff')
    cipher = xor(stage2, hex_key).hex()
    lines = [cipher[index:index + 64] for index in range(0, len(cipher), 64)]
    key_hex = hex_key.hex()
    ps1 = (
        "$encryptedHexData = @'\n" + '\n'.join(lines) + "\n'@\n"
        "$decryptionHexKey = @'\n" + key_hex + "\n'@\n"
        "function Invoke-HexDecrypt {}\n# -bxor\nInvoke-DecryptedScript\n"
    )
    sample = tmp_path / 'sample.ps1'
    sample.write_text(ps1, encoding='utf-8')
    out = tmp_path / 'out'
    worker = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'reverse_worker.py'
    result = subprocess.run([sys.executable, str(worker), str(sample), str(out)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr + result.stdout
    rows = [json.loads(line) for line in (out / 'reverse_powershell_transforms.jsonl').read_text().splitlines()]
    assert [row['kind'] for row in rows] == ['powershell_hex_xor_stage', 'powershell_base64_xor_reflection_loader', 'powershell_embedded_byte_array_payload']
    assert rows[0]['decoded_sha256'] == hashlib.sha256(stage2).hexdigest()
    assert rows[1]['decoded_sha256'] == hashlib.sha256(assembly).hexdigest()
    assert rows[2]['decoded_sha256'] == hashlib.sha256(embedded).hexdigest()
    assert rows[1]['transform'] == 'base64-decode/repeating-xor-key/base64-decode'
    assert 'aspnet_compiler.exe' in rows[2]['target_process_candidates']
    assert 'dotnet_reflection_assembly_load' in rows[2]['behaviors']
    ordinary = json.dumps(rows)
    assert stage2_key not in ordinary
    assert key_hex not in ordinary
    key_path = Path(rows[0]['controlled_key_export'])
    assert key_path.stat().st_mode & 0o777 == 0o600
    assert stage2_key in key_path.read_text()
    assert key_hex in key_path.read_text()
    assert Path(rows[1]['export_path']).read_bytes() == assembly
    assert Path(rows[2]['export_path']).read_bytes() == embedded
    assert 'No PowerShell, .NET assembly, or embedded PE was executed' in Path(rows[0]['analyst_handoff']).read_text()
