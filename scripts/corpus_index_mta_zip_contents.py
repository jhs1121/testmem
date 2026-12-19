#!/usr/bin/env python3
"""Index downloaded Malware-Traffic-Analysis zip contents without extracting or executing them."""
import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path('/tmp/public-forensic-corpus/malware-traffic-analysis/zips')
REPO = Path('/home/ubuntu/repos/macdfir')
OUT = REPO / 'corpus' / 'manifests' / 'malware_traffic_analysis_zip_contents.json'


def classify(name: str) -> str:
    lower = name.lower()
    if lower.endswith(('.pcap', '.pcapng', '.cap')):
        return 'pcap'
    if lower.endswith(('.exe', '.dll', '.bin', '.dat', '.scr', '.msi', '.macho')):
        return 'executable_or_binary'
    if lower.endswith(('.eml', '.msg', '.txt', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.html', '.htm', '.js', '.vbs', '.ps1')):
        return 'document_or_script'
    if lower.endswith(('.zip', '.7z', '.rar', '.gz')):
        return 'nested_archive'
    return 'other'


def main() -> None:
    rows = []
    errors = []
    for path in sorted(ROOT.rglob('*.zip')):
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        try:
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    rows.append({
                        'zip_name': str(path.relative_to(ROOT)),
                        'zip_sha256': sha256,
                        'zip_size_bytes': path.stat().st_size,
                        'member_name': info.filename,
                        'member_size_bytes': info.file_size,
                        'member_compressed_bytes': info.compress_size,
                        'member_crc32': f'{info.CRC:08x}',
                        'encrypted': bool(info.flag_bits & 0x1),
                        'kind': classify(info.filename),
                    })
        except Exception as exc:
            errors.append({'zip_name': str(path.relative_to(ROOT)), 'error': str(exc)[:300]})
    counts = {}
    for row in rows:
        counts[row['kind']] = counts.get(row['kind'], 0) + 1
    payload = {
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'safety': 'Inventory only. Files are not extracted or executed; treat all contents as hostile malware evidence.',
        'zip_count': len(list(ROOT.rglob('*.zip'))),
        'member_count': len(rows),
        'kind_counts': counts,
        'errors': errors,
        'members': rows,
    }
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({k: payload[k] for k in ('zip_count', 'member_count', 'kind_counts')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
