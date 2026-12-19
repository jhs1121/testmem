#!/usr/bin/env python3
"""Deduplicate disposable corpus files with hardlinks.

The public corpus is read-only evidence/reference material. Exact duplicate
payloads are common across writeup mirrors; replacing them with hardlinks keeps
paths usable while reducing disk pressure. Files smaller than 1 MiB are left
alone because metadata/hashing costs outweigh savings.
"""
import hashlib
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

MIN_SIZE = 1024 * 1024


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else '/tmp/public-forensic-corpus')
    output = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    started = time.time()
    by_size = defaultdict(list)
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name != '.git']
        for filename in filenames:
            path = Path(dirpath) / filename
            try:
                stat = path.stat()
            except OSError:
                continue
            if stat.st_size >= MIN_SIZE and stat.st_nlink == 1:
                by_size[stat.st_size].append(path)
            scanned += 1
    groups = {size: paths for size, paths in by_size.items() if len(paths) > 1}
    digest_map = {}
    digest_collisions_checked = 0
    replaced = 0
    bytes_saved = 0
    errors = []
    for size, paths in sorted(groups.items(), reverse=True):
        local = defaultdict(list)
        for path in paths:
            try:
                digest = sha256_path(path)
                digest_collisions_checked += 1
            except OSError as exc:
                errors.append({'path': str(path), 'error': str(exc)})
                continue
            local[(size, digest)].append(path)
        for key, copies in local.items():
            if len(copies) < 2:
                continue
            canonical = copies[0]
            digest_map[key] = canonical
            for duplicate in copies[1:]:
                try:
                    temp = duplicate.with_name(duplicate.name + '.dedupe-tmp')
                    if temp.exists():
                        temp.unlink()
                    os.link(canonical, temp)
                    os.replace(temp, duplicate)
                    replaced += 1
                    bytes_saved += size
                except OSError as exc:
                    errors.append({'path': str(duplicate), 'error': str(exc)})
    result = {
        'root': str(root),
        'scanned_files': scanned,
        'candidate_size_groups': len(groups),
        'hashed_files': digest_collisions_checked,
        'duplicates_replaced': replaced,
        'bytes_saved_hardlinking': bytes_saved,
        'gb_saved_hardlinking': round(bytes_saved / (1024 ** 3), 3),
        'elapsed_seconds': round(time.time() - started, 3),
        'errors': errors[:100],
    }
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + '\n', encoding='utf-8')
    print(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
