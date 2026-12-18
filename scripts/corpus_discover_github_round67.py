#!/usr/bin/env python3
"""Round-67 public forensic corpus discovery.

Downloads only small/medium public git repositories into the local disposable
corpus. Evidence itself is not committed; the generated manifest is the git
artifact.
"""
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

ROUND = 67
ROOT = Path('/tmp/public-forensic-corpus/git')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / f'github_forensics_discovery_round{ROUND}.json'
QUERIES = [
    'Windows artifact forensic challenge writeup in:name,description,readme',
    'registry hive forensic challenge writeup in:name,description,readme',
    'prefetch forensic challenge writeup in:name,description,readme',
    'LNK forensic challenge writeup in:name,description,readme',
    'MFT forensic challenge writeup in:name,description,readme',
    'SRUM forensic challenge writeup in:name,description,readme',
    'browser cache forensic challenge writeup in:name,description,readme',
    'Outlook PST forensic challenge writeup in:name,description,readme',
    'Teams forensic challenge writeup in:name,description,readme',
    'Slack forensic challenge writeup in:name,description,readme',
    'Discord forensic challenge writeup in:name,description,readme',
    'OneDrive forensic challenge writeup in:name,description,readme',
    'CloudTrail forensic challenge writeup in:name,description,readme',
    'Kubernetes incident response forensic in:name,description,readme',
    'memory forensics linux android challenge in:name,description,readme',
    'EVTX forensic challenge writeup in:name,description,readme',
    'SQLite forensic challenge writeup in:name,description,readme',
    'protobuf forensic challenge writeup in:name,description,readme',
    'anti forensic challenge writeup in:name,description,readme',
    'timeliner forensic challenge writeup in:name,description,readme',
]
RELEVANT = re.compile(r'forensic|dfir|\bctf\b|incident.?response|memory|pcap|volatility|evtx|registry|malware traffic|取证|writeup|challenge', re.I)


def api_search(query, page=1):
    url = 'https://api.github.com/search/repositories?' + urlencode({'q': query, 'sort': 'updated', 'order': 'desc', 'per_page': 30, 'page': page})
    proc = subprocess.run(['curl', '-sS', '-L', '--max-time', '30', url], capture_output=True, text=True, timeout=45)
    if proc.returncode:
        return [], proc.stderr[-500:]
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], str(exc)
    return data.get('items', []) or [], ''


def clone_repo(item):
    full_name = item['full_name']
    dest = ROOT / full_name.replace('/', '__')
    row = {
        'full_name': full_name,
        'clone_url': item.get('clone_url'),
        'dest': str(dest),
        'size_kb': item.get('size'),
        'description': item.get('description'),
        'stars': item.get('stargazers_count'),
        'updated_at': item.get('updated_at'),
        'cloned': False,
        'error': '',
    }
    if dest.exists():
        row['cloned'] = True
        row['error'] = 'already-present'
        return row
    if int(item.get('size') or 0) > 300_000:
        row['error'] = 'skipped-large-repository'
        return row
    proc = subprocess.run(['git', 'clone', '--depth', '1', item['clone_url'], str(dest)], capture_output=True, text=True, timeout=300)
    row['cloned'] = proc.returncode == 0
    if proc.returncode:
        row['error'] = (proc.stderr or proc.stdout)[-800:]
    return row


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    found = {}
    query_rows = []
    errors = []
    for query in QUERIES:
        total_results = 0
        for page in (1, 2):
            items, error = api_search(query, page)
            total_results += len(items)
            if error:
                errors.append({'query': query, 'page': page, 'error': error})
            for item in items:
                haystack = ' '.join(str(item.get(key) or '') for key in ('full_name', 'description', 'language')) + ' ' + ' '.join(item.get('topics') or [])
                if RELEVANT.search(haystack):
                    found[item['full_name']] = item
            print('searched', query, 'page', page, len(items), flush=True)
            time.sleep(7)
            if len(items) < 30:
                break
        query_rows.append({'query': query, 'results': total_results})
    rows = []
    for item in sorted(found.values(), key=lambda row: (row.get('stargazers_count') or 0), reverse=True):
        row = clone_repo(item)
        rows.append(row)
        print('clone', row['full_name'], row['cloned'], row['error'][:80], flush=True)
    cloned = sum(1 for row in rows if row['cloned'])
    failed = len(rows) - cloned
    index_stats = {}
    if cloned:
        proc = subprocess.run(['python3', str(REPO / 'scripts' / 'corpus_index.py'), '/tmp/public-forensic-corpus', '--output-dir', str(REPO / 'corpus' / 'index')], capture_output=True, text=True, timeout=600)
        index_stats = {'returncode': proc.returncode, 'stdout': proc.stdout[-1000:], 'stderr': proc.stderr[-1000:]}
        for line in proc.stdout.splitlines():
            match = re.search(r'(\d+)\s+entries.*?(\d+)\s+question', line, re.I)
            if match:
                index_stats = {'entries': int(match.group(1)), 'question_units': int(match.group(2))}
    manifest = {
        'created_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'discovery_round': ROUND,
        'queries': query_rows,
        'unique_repositories': len(found),
        'selected_for_clone': len(rows),
        'cloned': cloned,
        'failed': failed,
        'repositories': rows,
        'corpus_index': index_stats,
        'errors': errors,
        'notes': 'Round 67 targets artifact-specific and anti-forensic scenarios: Windows registry/prefetch/LNK/MFT/SRUM/EVTX, browser cache, collaboration apps, cloud logs, Kubernetes IR, mobile memory, SQLite/protobuf and timeline challenges. Evidence remains outside git; only provenance and indexes are committed.',
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    print('saved', MANIFEST, 'cloned', cloned, 'failed', failed)


if __name__ == '__main__':
    main()
