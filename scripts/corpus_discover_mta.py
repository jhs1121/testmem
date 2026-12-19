#!/usr/bin/env python3
"""Index Malware-Traffic-Analysis public entries and optionally fetch small zips.

Archives are password-protected malware research artifacts. This script only
stores them in the disposable corpus; it never executes extracted content.
Manifests are committed, evidence files are not.
"""
import argparse
import concurrent.futures
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

ROOT = Path('/tmp/public-forensic-corpus/malware-traffic-analysis')
REPO = Path('/home/ubuntu/repos/macdfir')
MANIFEST = REPO / 'corpus' / 'manifests' / 'malware_traffic_analysis_index.json'
BASE = 'https://malware-traffic-analysis.net/'
HIGH_VALUE = re.compile(r'netsupport|lumma|stealer|rat|qakbot|qbot|emotet|icedid|cobalt|meterpreter|remcos|asyncrat|njrat|agent.?tesla|redline|formbook|azorult|amadey|clickfix|infection|traffic-analysis-exercise|pcap', re.I)


def fetch(url: str, timeout: int = 25) -> str:
    response = requests.get(url, timeout=timeout, headers={'User-Agent': 'MacDFIR public corpus indexer'})
    response.raise_for_status()
    return response.text


def year_entries(year: int) -> list[dict[str, str]]:
    url = urljoin(BASE, f'{year}/')
    try:
        text = fetch(url)
    except Exception:
        return []
    rows = []
    for match in re.finditer(r'<LI><a href="([^"]+)" class="list_header">(\d{4}-\d{2}-\d{2})</a> -- <a href="[^"]+" class="main_menu">(.*?)</a></LI>', text, re.I | re.S):
        href, date, title = match.groups()
        rows.append({'year': year, 'date': date, 'title': unescape(re.sub(r'<[^>]+>', '', title)).strip(), 'entry_url': urljoin(url, href)})
    return rows


def parse_entry(entry: dict[str, str]) -> dict[str, object]:
    row = dict(entry)
    try:
        text = fetch(str(entry['entry_url']))
    except Exception as exc:
        row['error'] = str(exc)[:300]
        row['files'] = []
        return row
    files = []
    for match in re.finditer(r'<li><a class="menu_link" href="([^"]+\.zip)">([^<]+)</a>\s*&nbsp;\s*([^<]+?)</li>', text, re.I):
        href, label, size_text = match.groups()
        bytes_match = re.search(r'\(([\d,]+) bytes\)', size_text)
        size_bytes = int(bytes_match.group(1).replace(',', '')) if bytes_match else 0
        files.append({
            'name': unescape(label).strip(),
            'url': urljoin(str(entry['entry_url']), href),
            'size_bytes': size_bytes,
            'size_text': ' '.join(unescape(size_text).split()),
        })
    if not files:
        for href in sorted(set(re.findall(r'href="([^"]+\.zip)"', text, re.I))):
            files.append({'name': Path(urlparse(href).path).name, 'url': urljoin(str(entry['entry_url']), href), 'size_bytes': 0, 'size_text': ''})
    row['files'] = files
    return row


def download_file(session: requests.Session, file_row: dict[str, object], dest: Path) -> dict[str, object]:
    result = {'downloaded': False, 'path': '', 'sha256': '', 'error': ''}
    if dest.exists() and dest.stat().st_size == int(file_row.get('size_bytes') or 0):
        result.update({'downloaded': True, 'path': str(dest), 'sha256': hash_file(dest)})
        return result
    try:
        response = session.get(str(file_row['url']), timeout=90, stream=True, headers={'User-Agent': 'MacDFIR public corpus indexer'})
        response.raise_for_status()
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + '.part')
        with tmp.open('wb') as handle:
            for chunk in response.iter_content(1024 * 1024):
                if chunk:
                    handle.write(chunk)
        if int(file_row.get('size_bytes') or 0) and tmp.stat().st_size != int(file_row.get('size_bytes') or 0):
            raise OSError(f"size mismatch {tmp.stat().st_size} != {file_row.get('size_bytes')}")
        tmp.replace(dest)
        result.update({'downloaded': True, 'path': str(dest), 'sha256': hash_file(dest)})
    except Exception as exc:
        result['error'] = str(exc)[:300]
    return result


def hash_file(path: Path) -> str:
    import hashlib
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--download', action='store_true')
    parser.add_argument('--download-max-mb', type=int, default=80)
    parser.add_argument('--download-total-gb', type=float, default=2.0)
    parser.add_argument('--newest-first', action='store_true')
    args = parser.parse_args()
    started = time.time()
    entries = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for rows in pool.map(year_entries, range(2013, 2027)):
            entries.extend(rows)
    entries = sorted({row['entry_url']: row for row in entries}.values(), key=lambda row: (row['date'], row['entry_url']))
    detailed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        future_map = {pool.submit(parse_entry, entry): entry for entry in entries}
        for index, future in enumerate(concurrent.futures.as_completed(future_map), 1):
            detailed.append(future.result())
            if index % 50 == 0:
                print('parsed entries', index, flush=True)
    detailed.sort(key=lambda row: (str(row.get('date', '')), str(row.get('entry_url', ''))), reverse=bool(args.newest_first))
    selected = []
    total_bytes = 0
    download_budget = int(args.download_total_gb * 1024 ** 3)
    if args.download:
        session = requests.Session()
        for entry in detailed:
            haystack = str(entry.get('title', ''))
            for file_row in entry.get('files') or []:
                combined = haystack + ' ' + str(file_row.get('name', ''))
                size = int(file_row.get('size_bytes') or 0)
                if not HIGH_VALUE.search(combined) or size <= 0 or size > args.download_max_mb * 1024 * 1024 or total_bytes + size > download_budget:
                    continue
                safe_date = re.sub(r'[^0-9-]+', '', str(entry.get('date', 'unknown')))
                safe_name = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(file_row.get('name', 'file.zip')))[:160]
                dest = ROOT / 'zips' / safe_date / safe_name
                result = download_file(session, file_row, dest)
                file_row.update(result)
                if result['downloaded']:
                    total_bytes += size
                selected.append({'date': entry.get('date', ''), 'title': entry.get('title', ''), 'entry_url': entry.get('entry_url', ''), 'file': file_row})
                print('download', safe_date, safe_name, result['downloaded'], result['error'][:80], flush=True)
                time.sleep(0.2)
    file_count = sum(len(row.get('files') or []) for row in detailed)
    malware_file_count = sum(1 for row in detailed for file in row.get('files') or [] if 'malware' in str(file.get('name', '')).lower())
    pcap_file_count = sum(1 for row in detailed for file in row.get('files') or [] if 'pcap' in str(file.get('name', '')).lower())
    manifest = {
        'created_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'source': 'https://malware-traffic-analysis.net/',
        'entries': len(detailed),
        'years': sorted({int(row.get('year', 0)) for row in detailed if row.get('year')}),
        'zip_files_indexed': file_count,
        'pcap_named_zips': pcap_file_count,
        'malware_named_zips': malware_file_count,
        'downloaded_files': sum(1 for row in selected if row['file'].get('downloaded')),
        'downloaded_bytes': total_bytes,
        'download_errors': sum(1 for row in selected if row['file'].get('error')),
        'entries_detail': detailed,
        'downloaded': selected,
        'safety_note': 'Archives may contain live malware or malicious pcaps. They are stored only for defensive offline analysis and are never executed by this collector.',
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({key: manifest[key] for key in ('entries', 'zip_files_indexed', 'pcap_named_zips', 'malware_named_zips', 'downloaded_files', 'downloaded_bytes', 'download_errors')}, indent=2))
    print('saved', MANIFEST, 'elapsed', round(time.time() - started, 1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
