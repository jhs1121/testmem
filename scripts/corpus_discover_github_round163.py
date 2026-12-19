#!/usr/bin/env python3
"""Round-163 public forensic corpus discovery.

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

ROUND = 163
ROOT = Path('/tmp/public-forensic-corpus/git')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / f'github_forensics_discovery_round{ROUND}.json'
QUERIES = [
    'hackthebox sherlock forensic writeup pcap in:name,description,readme',
    'btlo forensic challenge writeup in:name,description,readme',
    'cyberdefenders forensic writeup memory in:name,description,readme',
    'cyberdefenders network forensic writeup in:name,description,readme',
    'blue team labs online forensic writeup in:name,description,readme',
    'dfir report forensic analysis writeup in:name,description,readme',
    'incident response memory image writeup in:name,description,readme',
    'windows memory forensic challenge writeup in:name,description,readme',
    'linux memory forensic challenge writeup in:name,description,readme',
    'macos applescript stealer forensic in:name,description,readme',
    'shub stealer macos forensic in:name,description,readme',
    'ams os stealer macos forensic in:name,description,readme',
    'uefi firmware forensic writeup in:name,description,readme',
    'router firmware forensic ctf writeup in:name,description,readme',
    'iot firmware extraction forensic writeup in:name,description,readme',
    'mqtt forensic ctf writeup in:name,description,readme',
    'windows edb forensic writeup in:name,description,readme',
    'srum forensic ctf writeup in:name,description,readme',
    'amcache shimcache forensic writeup in:name,description,readme',
    'shellbags forensic challenge writeup in:name,description,readme',
    'rdp bitmap cache forensic writeup in:name,description,readme',
    'thumbs.db forensic challenge writeup in:name,description,readme',
    'antiforensics timestomp log wiping ctf in:name,description,readme',
    'm365 forensic challenge writeup in:name,description,readme',
    'google workspace forensic writeup in:name,description,readme',
    'slack teams forensic artifact writeup in:name,description,readme',
    'pst ost email forensic ctf writeup in:name,description,readme',
    'deepfake forensic ctf writeup in:name,description,readme',
    'ai generated image forensic challenge in:name,description,readme',
    'audio steganography ctf writeup spectrum in:name,description,readme',
    'video forensic ctf writeup frame in:name,description,readme',
    'drone flight log forensic ctf writeup in:name,description,readme',
    'px4 ulog forensic challenge in:name,description,readme',
    'can bus forensic ctf writeup in:name,description,readme',
    'plc forensic challenge writeup in:name,description,readme',
    'profinet forensic ctf writeup in:name,description,readme',
    'browser extension forensic ctf writeup in:name,description,readme',
    'password manager forensic challenge writeup in:name,description,readme',
    'windows artifact forensic challenge writeup in:name,description,readme',
    'macos artifact forensic challenge writeup in:name,description,readme'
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
    elif (dest / '.git').exists():
        import shutil
        shutil.rmtree(dest / '.git', ignore_errors=True)
    return row


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    found = {}
    query_rows = []
    errors = []
    for query in QUERIES:
        total_results = 0
        for page in (1, 2, 3):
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
    already_present = 0
    for item in sorted(found.values(), key=lambda row: (row.get('stargazers_count') or 0), reverse=True):
        dest = ROOT / item['full_name'].replace('/', '__')
        if dest.exists():
            already_present += 1
            continue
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
        'already_present_excluded': already_present,
        'cloned': cloned,
        'failed': failed,
        'repositories': rows,
        'corpus_index': index_stats,
        'errors': errors,
        'notes': 'Round 163 targets public blue-team challenge writeups, artifact-specific Windows/macOS evidence, firmware/IoT/PLC, SaaS/email, anti-forensics, media/deepfake, drone and vehicle repositories, public blue-team challenge writeups, mobile messaging artifacts, browser/email/cloud/container evidence, deepfake/media attribution, vehicle/drone/smartwatch/smart-home and firmware extraction repositories.',
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    print('saved', MANIFEST, 'cloned', cloned, 'failed', failed)


if __name__ == '__main__':
    main()
