#!/usr/bin/env python3
"""Validate MacDFIR against local FlagYard forensic challenge files."""
import json
import re
import shutil
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / 'sidecar'))

from macdfir_sidecar.db import connect, create_case  # noqa: E402
from macdfir_sidecar.evidence import import_evidence  # noqa: E402
from macdfir_sidecar.triage import triage_evidence  # noqa: E402

MANIFEST = REPO_ROOT / 'corpus' / 'manifests' / 'flagyard_questions.json'
OUT = REPO_ROOT / 'corpus' / 'validation' / 'flagyard_forensics_validation.json'
WORK = Path('/tmp/flagyard-validation')
FLAG_RE = re.compile(rb'FlagY\{[^\r\n\t\x00}]{4,160}\}')


def scan_case_bytes(case_path: Path, max_file_bytes: int = 20 * 1024 * 1024) -> tuple[list[str], list[str]]:
    exact_files = []
    candidates = set()
    for path in case_path.rglob('*'):
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        rel = str(path.relative_to(case_path))
        for match in FLAG_RE.finditer(data):
            try:
                value = match.group(0).decode('utf-8')
            except UnicodeDecodeError:
                continue
            candidates.add(value)
            exact_files.append(rel)
    return sorted(set(exact_files)), sorted(candidates)


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
    rows = []
    for row in manifest['rows']:
        if row['category'].lower() != 'forensics' or not row.get('files'):
            continue
        rows.append(row)
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    results = []
    started_all = time.time()
    for row in rows:
        file_row = row['files'][0]
        evidence_path = Path(file_row['path'])
        slug = row['challenge_slug'].replace('/', '_')
        case_path = WORK / slug
        create_case(case_path, f"flagyard:{slug}")
        started = time.time()
        result = {
            'challenge_slug': row['challenge_slug'],
            'name': row['name'],
            'difficulty': row['difficulty'],
            'points': row['points'],
            'evidence_path': str(evidence_path),
            'evidence_bytes': file_row['size_bytes'],
            'public_flag': row.get('public_flag', ''),
            'case_path': str(case_path),
        }
        try:
            evidence = import_evidence(str(case_path), str(evidence_path), row['name'])
            triage = triage_evidence(str(case_path), evidence['id'], execute=True, memory_profile='auto')
            conn = connect(case_path)
            artifact_rows = conn.execute('SELECT parser, artifact_type, COUNT(*), SUM(row_count) FROM artifacts GROUP BY parser, artifact_type').fetchall()
            handoffs = sorted(str(path.relative_to(case_path)) for path in case_path.glob('artifacts/job_*/*_analyst_handoff.md'))
            exact_files, candidates = scan_case_bytes(case_path)
            public_flag = row.get('public_flag') or ''
            result.update({
                'status': 'ok' if not triage.get('errors') else 'errors',
                'evidence_type': evidence.get('evidence_type'),
                'triage_category': triage.get('category'),
                'artifact_count': triage.get('artifact_count'),
                'errors': triage.get('errors', [])[:8],
                'artifacts': [dict(zip(['parser', 'artifact_type', 'count', 'rows'], artifact)) for artifact in artifact_rows],
                'analyst_handoffs': handoffs,
                'flag_candidates': candidates[:40],
                'public_flag_exact_hit': bool(public_flag and public_flag in candidates),
                'any_flag_candidate': bool(candidates),
                'intermediate_file_count': sum(1 for path in (case_path / 'artifacts').rglob('*') if path.is_file()) if (case_path / 'artifacts').exists() else 0,
            })
        except Exception as exc:
            result.update({'status': 'fatal', 'fatal': str(exc)[-1200:]})
        result['seconds'] = round(time.time() - started, 2)
        results.append(result)
        print(json.dumps({'done': len(results), 'slug': row['challenge_slug'], 'status': result['status'], 'exact': result.get('public_flag_exact_hit'), 'candidates': len(result.get('flag_candidates', []))}, ensure_ascii=False), flush=True)
    payload = {
        'validated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'source': 'rniedson/flagyard Forensics challenges',
        'challenge_count': len(results),
        'status_counts': {},
        'exact_public_flag_hits': sum(1 for row in results if row.get('public_flag_exact_hit')),
        'with_any_flag_candidate': sum(1 for row in results if row.get('any_flag_candidate')),
        'with_analyst_handoff': sum(1 for row in results if row.get('analyst_handoffs')),
        'seconds': round(time.time() - started_all, 2),
        'results': results,
    }
    for row in results:
        payload['status_counts'][row['status']] = payload['status_counts'].get(row['status'], 0) + 1
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({key: payload[key] for key in ('challenge_count', 'status_counts', 'exact_public_flag_hits', 'with_any_flag_candidate', 'with_analyst_handoff', 'seconds')}, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
