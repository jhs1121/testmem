#!/usr/bin/env python3
"""Round-103 public forensic corpus discovery.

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

ROUND = 103
ROOT = Path('/tmp/public-forensic-corpus/git')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / f'github_forensics_discovery_round{ROUND}.json'
QUERIES = [
    'CyberChef recipe browser formhistory forensic CTF in:name,description,readme',
    'Firefox formhistory forensic challenge writeup in:name,description,readme',
    'CyberChef XOR forensic writeup browser history in:name,description,readme',
    'Android native library reverse JNI forensic CTF in:name,description,readme',
    'APK fill-array-data XOR flag CTF writeup in:name,description,readme',
    'APK native .so reversing CTF forensic in:name,description,readme',
    'encrypted browser paste forensic challenge in:name,description,readme',
    'browser artifact encoded exfiltration forensic in:name,description,readme',
    'mobile reverse engineering forensic CTF APK in:name,description,readme',
    'Android SQLCipher CTF writeup mobile forensic in:name,description,readme',
    'DNS tunneling CTF packet capture writeup 2025 in:name,description,readme',
    'USB keyboard HID forensic writeup 2025 in:name,description,readme',
    'memory forensics challenge Volatility 2025 writeup in:name,description,readme',
    'EVTX registry browser forensic CTF writeup in:name,description,readme',
    'DFIR forensic challenge repository 2025 memory disk network in:name,description,readme',
    '2025 电子数据取证 比赛  writeup in:name,description,readme',
    '2025 取证大赛 流量分析 内存取证 in:name,description,readme',
    '2025 CTF 取证 题目 复盘 in:name,description,readme',
    '2025 手机取证 APK 逆向 题目 in:name,description,readme',
    '2025 数证杯 电子取证 in:name,description,readme',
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
        'notes': 'Round 103 broadens domestic/international forensic challenge/writeup and investigation corpora. Earlier notes: Round 80 targets investigation-labeled memory/mobile/iOS/browser/network/disk/Windows/email forensic writeups and Chinese image-analysis terms; round79 targeted international event/regional writeups plus additional Chinese provincial and training-platform forensic repositories; round78 targeted tool/workflow-specific mobile/iOS/EVTX/Volatility/Autopsy/Magnet/Sherlock/USB/browser repositories and additional Chinese artifact writeups; round77 targeted artifact-domain-specific Android/iOS/browser/email/database/drone/stego/Windows/memory/disk/ransomware repositories and Chinese artifact-type writeups; round76 targeted platform-specific blue-team/HackTheBox/CyberDefenders repositories, hyphenated artifact writeup terms and additional Chinese competition platforms; round75 targeted year-tagged Chinese repositories, artifact-format-specific writeups, DFIR practice image collections and additional domestic platforms; round74 targeted older international writeups, commercial forensic-tool workflows, IR/threat-hunting/email/crypto/database scenarios and additional Chinese competitions; prior rounds covered domestic Chinese competitions plus mobile, browser, Windows registry and USB HID forensic writeups: 数证杯/陇剑杯/蓝帽杯/强网杯/长城杯/祥云杯/巅峰极客/网鼎杯/护网杯/GeekPwn/CTFshow/NSSCTF/XYCTF/LitCTF/MoeCTF and related international challenge repositories. Evidence remains outside git; only provenance and indexes are committed.',
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    print('saved', MANIFEST, 'cloned', cloned, 'failed', failed)


if __name__ == '__main__':
    main()
