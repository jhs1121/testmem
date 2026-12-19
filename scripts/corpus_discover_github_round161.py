#!/usr/bin/env python3
"""Round-157 public forensic corpus discovery.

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

ROUND = 161
ROOT = Path('/tmp/public-forensic-corpus/git')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / f'github_forensics_discovery_round{ROUND}.json'
QUERIES = [
    'macos memory forensics challenge writeup in:name,description,readme',
    'macos acquisition forensic ctf writeup in:name,description,readme',
    'amos stealer forensic analysis writeup in:name,description,readme',
    'atomic macos stealer forensic writeup in:name,description,readme',
    'sliver c2 traffic analysis forensic writeup in:name,description,readme',
    'havoc c2 traffic forensic writeup in:name,description,readme',
    'netsupport rat traffic analysis writeup in:name,description,readme',
    'lumma stealer traffic analysis writeup in:name,description,readme',
    'encrypted smb3 forensic challenge writeup in:name,description,readme',
    'winrm forensic traffic challenge writeup in:name,description,readme',
    'quic forensic ctf writeup in:name,description,readme',
    'wireguard forensic ctf writeup in:name,description,readme',
    'linux rootkit memory forensic ctf writeup in:name,description,readme',
    'dkom memory forensics challenge writeup in:name,description,readme',
    'volatility3 symbols linux memory ctf writeup in:name,description,readme',
    'android 15 forensic acquisition writeup in:name,description,readme',
    'harmonyos forensic writeup in:name,description,readme',
    'harmony os mobile forensics challenge in:name,description,readme',
    'wear os smartwatch forensic writeup in:name,description,readme',
    'apple watch forensic challenge writeup in:name,description,readme',
    '无人机 取证 题解 ctf in:name,description,readme',
    '数证杯 取证 题解 in:name,description,readme',
    '陇剑杯 取证 题解 in:name,description,readme',
    '蓝帽杯 取证 题解 in:name,description,readme',
    '强网杯 取证 题解 in:name,description,readme',
    '祥云杯 取证 题解 in:name,description,readme',
    '长安杯 取证 题解 in:name,description,readme',
    '美亚杯 取证 题解 in:name,description,readme',
    'FIC 取证 题解 in:name,description,readme',
    '电子数据取证 比赛 题解 in:name,description,readme',
    '内存取证 比赛 writeup in:name,description,readme',
    '流量取证 比赛 writeup in:name,description,readme',
    '手机取证 比赛 writeup in:name,description,readme',
    '智能汽车 取证 ctf writeup in:name,description,readme',
    '工控 取证 ctf writeup in:name,description,readme',
    '勒索 取证 ctf writeup in:name,description,readme',
    '供应链 取证 ctf writeup in:name,description,readme',
    '云取证 ctf writeup in:name,description,readme',
    '区块链 取证 ctf writeup in:name,description,readme'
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
        'notes': 'Round 159 targets broad 2026 DFIR/CTF sources, public blue-team challenge writeups, mobile messaging artifacts, browser/email/cloud/container evidence, deepfake/media attribution, vehicle/drone/smartwatch/smart-home and firmware extraction repositories.',
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    print('saved', MANIFEST, 'cloned', cloned, 'failed', failed)


if __name__ == '__main__':
    main()
