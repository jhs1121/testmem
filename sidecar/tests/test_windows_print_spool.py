import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.windows_worker import candidate_kind, parse_print_spool_file


def test_shd_strings_and_spl_pdf_export_are_manual_intermediates(tmp_path):
    spool = tmp_path / 'Windows' / 'System32' / 'spool' / 'PRINTERS'
    spool.mkdir(parents=True)
    shd = spool / '00042.SHD'
    shd.write_bytes(b'\x00' * 32 + 'alice'.encode('utf-16le') + b'\x00\x00' + 'secret-report.pdf'.encode('utf-16le'))
    spl = spool / '00042.SPL'
    pdf = b'%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n'
    spl.write_bytes(pdf)
    assert candidate_kind(shd) == 'print_spool'
    rows, error = parse_print_spool_file(shd, tmp_path / 'out')
    assert not error
    assert rows[0]['record_type'] == 'windows_print_spool_shadow'
    assert 'alice' in rows[0]['utf16_string_candidates']
    assert 'layouts vary' in rows[0]['manual_next_step']
    rows, error = parse_print_spool_file(spl, tmp_path / 'out')
    assert rows[0]['spool_format_hint'] == 'pdf'
    assert Path(rows[0]['exported_file']).read_bytes() == pdf


def test_windows_worker_writes_print_spool_rows(tmp_path):
    spool = tmp_path / 'root' / 'Windows' / 'System32' / 'spool' / 'PRINTERS'
    spool.mkdir(parents=True)
    (spool / '00007.SPL').write_bytes(b'%PDF-1.4\n%%EOF\n')
    out = tmp_path / 'out'
    script = Path(__file__).resolve().parents[1] / 'macdfir_sidecar' / 'windows_worker.py'
    completed = subprocess.run([sys.executable, str(script), str(tmp_path / 'root'), str(out), '100'], capture_output=True, text=True, timeout=60)
    assert completed.returncode == 0, completed.stderr[-1000:]
    rows = [json.loads(line) for line in (out / 'windows_print_spool.jsonl').read_text().splitlines()]
    assert rows[0]['job_id_filename_hint'] == 7
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['print_spool_rows'] == 1
