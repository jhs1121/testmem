#!/usr/bin/env python3
"""Extract structured FlagYard question metadata and public answer validation keys."""
import json
from datetime import datetime, timezone
from pathlib import Path

SOURCE = Path('/tmp/public-forensic-corpus/git/rniedson__flagyard')
OUT = Path('/home/ubuntu/repos/macdfir/corpus/manifests/flagyard_questions.json')

rows = []
for meta_path in sorted((SOURCE / 'challenges').glob('*/*/metadata.json')):
    try:
        meta = json.loads(meta_path.read_text(encoding='utf-8', errors='replace'))
    except Exception:
        continue
    challenge_dir = meta_path.parent
    files = []
    files_dir = challenge_dir / 'files'
    if files_dir.exists():
        for path in sorted(files_dir.rglob('*')):
            if path.is_file():
                files.append({'path': str(path), 'relative_path': str(path.relative_to(challenge_dir)), 'size_bytes': path.stat().st_size})
    rows.append({
        'source': 'rniedson/flagyard',
        'competition_or_lab': str((challenge_dir.relative_to(SOURCE / 'challenges')).parts[0]),
        'challenge_slug': challenge_dir.name,
        'name': meta.get('name', ''),
        'category': (meta.get('category') or {}).get('name') or meta.get('lab') or '',
        'difficulty': meta.get('difficulty', ''),
        'points': meta.get('points', 0),
        'description': meta.get('description', ''),
        'has_files': bool(files),
        'files': files,
        'public_flag': meta.get('flag') or meta.get('flagCandidate') or '',
        'work_status': meta.get('workStatus', ''),
        'solved_in_source_repo': bool(meta.get('solved')),
        'solution_path': str(challenge_dir / 'solution.md') if (challenge_dir / 'solution.md').exists() else '',
    })

payload = {
    'created_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    'source_repository': 'https://github.com/rniedson/flagyard',
    'challenge_count': len(rows),
    'with_files': sum(1 for row in rows if row['has_files']),
    'with_public_flag': sum(1 for row in rows if row['public_flag']),
    'forensics_count': sum(1 for row in rows if row['category'].lower() == 'forensics'),
    'rows': rows,
}
OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps({key: payload[key] for key in ('challenge_count', 'with_files', 'with_public_flag', 'forensics_count')}, ensure_ascii=False))
