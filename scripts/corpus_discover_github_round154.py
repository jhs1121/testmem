#!/usr/bin/env python3
"""Round-153 public forensic corpus discovery.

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

ROUND = 154
ROOT = Path('/tmp/public-forensic-corpus/git')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / f'github_forensics_discovery_round{ROUND}.json'
QUERIES = [
    'dns tunnel forensic ctf writeup in:name,description,readme',
    'icmp tunnel forensic ctf writeup in:name,description,readme',
    'covenant c2 traffic forensic writeup in:name,description,readme',
    'sliver c2 traffic forensic writeup in:name,description,readme',
    'havoc c2 forensic writeup in:name,description,readme',
    'mythic c2 traffic forensic writeup in:name,description,readme',
    'brute ratel traffic forensic writeup in:name,description,readme',
    'nighthawk c2 forensic writeup in:name,description,readme',
    'android spyware forensic dataset writeup in:name,description,readme',
    'ios spyware forensic dataset writeup in:name,description,readme',
    'pegasus mobile forensic writeup in:name,description,readme',
    'whatsapp forensic ctf writeup in:name,description,readme',
    'wechat forensic ctf writeup in:name,description,readme',
    'telegram forensic ctf writeup in:name,description,readme',
    'signal forensic ctf writeup in:name,description,readme',
    'drone flight log forensic challenge writeup in:name,description,readme',
    'vehicle can bus forensic ctf writeup in:name,description,readme',
    'automotive forensic challenge writeup in:name,description,readme',
    'ransomware forensic reconstruction ctf writeup in:name,description,readme',
    'deepfake forensic challenge writeup in:name,description,readme',
    'ai generated image forensic ctf writeup in:name,description,readme',
    'cloudtrail forensic ctf writeup in:name,description,readme',
    'kubernetes forensic challenge writeup in:name,description,readme',
    'docker escape forensic writeup in:name,description,readme',
    'etcd forensic writeup in:name,description,readme',
    'mysql binlog forensic ctf writeup in:name,description,readme',
    'innodb forensic recovery writeup in:name,description,readme',
    'exchange server forensic challenge writeup in:name,description,readme',
    'active directory forensic ctf writeup in:name,description,readme',
    'windows memory malware forensic ctf writeup in:name,description,readme',
    'linux memory malware forensic ctf writeup in:name,description,readme',
    'rootkit memory forensic challenge writeup in:name,description,readme',
    '文件闪传 取证 题解 in:name,description,readme',
    '微信 取证 题解 比赛 in:name,description,readme',
    '手机取证 题解 比赛 in:name,description,readme',
    '数证杯 手机 取证 in:name,description,readme',
    '美亚杯 取证 题解 in:name,description,readme',
    '平航杯 取证 题解 in:name,description,readme',
    '虎符杯 取证 题解 in:name,description,readme',
    '网鼎杯 取证 题解 in:name,description,readme',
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
        'notes': 'Round 153 targets Kerberos/RDP/QUIC encrypted traffic, encrypted containers, macOS memory/FileVault, Active Directory attacks, Cobalt Strike/Meterpreter/Godzilla traffic, IoT/router firmware, smartwatch artifacts, blockchain/supply-chain evidence, and domestic Chinese competition writeups.',
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    print('saved', MANIFEST, 'cloned', cloned, 'failed', failed)


if __name__ == '__main__':
    main()
