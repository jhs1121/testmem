#!/usr/bin/env python3
"""Clone additional CTF-Archives repositories discovered from public org HTML."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path('/tmp/public-forensic-corpus')
GIT = ROOT / 'git'
OUT = Path(os.environ.get('CTFA_OUT', '/home/ubuntu/repos/macdfir/corpus/manifests/ctf_archives_round15.json'))
MAX_CLONES = int(os.environ.get('CTFA_MAX_CLONES', '48'))
MIN_FREE_GB = float(os.environ.get('CTFA_MIN_FREE_GB', '7.0'))
PAGES = range(1, 6)
PRIORITY_WORDS = ('2026', '2025', '2024', 'final', 'semis', 'quals', 'iscc', 'ciscn', 'lanqiao', 'icsc', 'wdb', 'qwb', 'pengcheng', 'hgame')


def scrape_repositories() -> list[str]:
    names: list[str] = []
    for page in PAGES:
        url = f'https://github.com/orgs/CTF-Archives/repositories?page={page}'
        result = subprocess.run(['curl', '-sS', '-L', '--max-time', '30', url], capture_output=True, text=True, timeout=40)
        for name in sorted(set(re.findall(r'href="/CTF-Archives/([^"/?#]+)"', result.stdout))):
            if name in {'repositories'} or name.startswith(('topics', 'search')):
                continue
            if name not in names:
                names.append(name)
    def score(name: str) -> tuple[int, str]:
        lowered = name.lower()
        return (sum(word in lowered for word in PRIORITY_WORDS), name)
    return sorted(names, key=score, reverse=True)


def directory_size(path: Path) -> int:
    total = 0
    for item in path.rglob('*'):
        if item.is_file():
            try:
                total += item.stat().st_size
            except OSError:
                pass
    return total


def free_gb() -> float:
    return shutil.disk_usage(ROOT).free / (1024 ** 3)


def main() -> None:
    GIT.mkdir(parents=True, exist_ok=True)
    repos = scrape_repositories()
    cloned = []
    skipped = []
    failed = []
    for repo in repos:
        if len(cloned) >= MAX_CLONES:
            break
        target = GIT / ('CTF-Archives__' + repo)
        if target.exists():
            skipped.append({'repo': repo, 'reason': 'already-cloned'})
            continue
        if free_gb() < MIN_FREE_GB:
            skipped.append({'repo': repo, 'reason': f'low-disk:{free_gb():.1f}GiB'})
            break
        env = dict(os.environ, GIT_TERMINAL_PROMPT='0')
        started = time.time()
        result = subprocess.run(['git', 'clone', '--depth', '1', '--quiet', f'https://github.com/CTF-Archives/{repo}.git', str(target)], capture_output=True, text=True, timeout=240, env=env)
        elapsed = time.time() - started
        if result.returncode != 0:
            shutil.rmtree(target, ignore_errors=True)
            failed.append({'repo': repo, 'error': (result.stderr or result.stdout)[-500:], 'elapsed_seconds': round(elapsed, 2)})
            continue
        size = directory_size(target)
        cloned.append({'repo': repo, 'path': str(target), 'size_bytes': size, 'elapsed_seconds': round(elapsed, 2)})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({'source': 'github.com/orgs/CTF-Archives/repositories', 'discovered_repositories': len(repos), 'cloned': cloned, 'already_cloned': len(skipped), 'failed': failed, 'free_gib_after': round(free_gb(), 2)}, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({'discovered': len(repos), 'cloned': len(cloned), 'failed': len(failed), 'free_gib': round(free_gb(), 2)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
