#!/usr/bin/env python3
"""Round-10 public forensic corpus discovery.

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

ROUND = 28
ROOT = Path('/tmp/public-forensic-corpus/git')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / f'github_forensics_discovery_round{ROUND}.json'
QUERIES = [
    'digital forensics capture the flag',
    'forensics capture the flag writeup',
    'network forensics capture the flag',
    'memory forensics capture the flag',
    'mobile forensics capture the flag',
    'incident response capture the flag',
    'malware forensics capture the flag',
    'windows forensics capture the flag',
    'linux forensics capture the flag',
    'cloud forensics capture the flag',
]
RELEVANT = re.compile(r'forensic|dfir|\bctf\b|incident.?response|memory|pcap|volatility|evtx|registry|malware traffic|取证|writeup|challenge', re.I)


def api_search(query):
    url = 'https://api.github.com/search/repositories?' + urlencode({'q': query, 'sort': 'updated', 'order': 'desc', 'per_page': 30})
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
        items, error = api_search(query)
        query_rows.append({'query': query, 'results': len(items)})
        if error:
            errors.append({'query': query, 'error': error})
        for item in items:
            haystack = ' '.join(str(item.get(key) or '') for key in ('full_name', 'description', 'language')) + ' ' + ' '.join(item.get('topics') or [])
            if RELEVANT.search(haystack):
                found[item['full_name']] = item
        print('searched', query, len(items), flush=True)
        time.sleep(7)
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
        'notes': 'Round 28 expands digital, network, memory, mobile, incident-response, malware, Windows, Linux and cloud forensic capture-the-flag corpora. Evidence remains outside git; only provenance and indexes are committed.',
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    print('saved', MANIFEST, 'cloned', cloned, 'failed', failed)


if __name__ == '__main__':
    main()
