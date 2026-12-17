#!/usr/bin/env python3
import json,struct,subprocess
from pathlib import Path

URLS = {
    "mvs26_android": "https://mvs26.hexordiactf.com/SamsungA53.zip",
    "mvs26_ios": "https://mvs26.hexordiactf.com/iPhone14Plus.zip",
    "mvs26_macos": "https://mvs26.hexordiactf.com/MacBookPro.zip",
    "msab26_android": "https://msab26.hexordiactf.com/SamsungS20.zip",
    "msab26_ios": "https://msab26.hexordiactf.com/iPhone12.zip",
}

def fetch_range(url, start, end):
    out = subprocess.run(["curl", "-sS", "-L", "--fail", "--max-time", "120", "-H", f"Range: bytes={start}-{end}", url], capture_output=True)
    if out.returncode:
        raise RuntimeError(out.stderr.decode("utf-8", "replace")[-500:])
    return out.stdout

def content_length(url):
    out = subprocess.run(["curl", "-sS", "-I", "-L", "--max-time", "30", url], capture_output=True, text=True)
    if out.returncode:
        raise RuntimeError(out.stderr[-500:])
    for line in out.stdout.splitlines():
        if line.lower().startswith("content-length:"):
            return int(line.split(":", 1)[1].strip())
    raise RuntimeError("missing content-length")

def parse_zip64(extra, uncomp, comp, offset):
    pos = 0
    values = []
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        data = extra[pos:pos + size]
        pos += size
        if tag == 1:
            vals = []
            p = 0
            while p + 8 <= len(data):
                vals.append(struct.unpack_from("<Q", data, p)[0]); p += 8
            values = vals
            break
    idx = 0
    if uncomp == 0xffffffff and idx < len(values): uncomp, values[0], values = values[0], values[1:], values[1:]
    # simpler explicit sequence per APPNOTE: uncompressed, compressed, offset, disk
    return uncomp, comp, offset

def parse_directory(data):
    rows = []
    pos = 0
    while pos + 46 <= len(data) and data[pos:pos+4] == b"PK\x01\x02":
        fields = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)
        (version, needed, flags, method, modtime, moddate, crc, comp, uncomp,
         name_len, extra_len, comment_len, disk, iattr, xattr, lho) = fields
        start = pos + 46
        name_raw = data[start:start+name_len]
        extra = data[start+name_len:start+name_len+extra_len]
        encoding = "utf-8" if flags & 0x800 else "cp437"
        name = name_raw.decode(encoding, "replace")
        # ZIP64 values occur in order for fields set to 0xffffffff.
        if uncomp == 0xffffffff or comp == 0xffffffff or lho == 0xffffffff:
            ep = 0
            while ep + 4 <= len(extra):
                tag, size = struct.unpack_from("<HH", extra, ep)
                ep += 4
                block = extra[ep:ep+size]
                ep += size
                if tag != 1:
                    continue
                bp = 0
                if uncomp == 0xffffffff and bp + 8 <= len(block): uncomp = struct.unpack_from("<Q", block, bp)[0]; bp += 8
                if comp == 0xffffffff and bp + 8 <= len(block): comp = struct.unpack_from("<Q", block, bp)[0]; bp += 8
                if lho == 0xffffffff and bp + 8 <= len(block): lho = struct.unpack_from("<Q", block, bp)[0]; bp += 8
                break
        rows.append({"path": name, "size_bytes": uncomp, "compressed_size_bytes": comp, "method": method, "utf8": bool(flags & 0x800)})
        pos = start + name_len + extra_len + comment_len
    return rows

def inspect(url):
    total = content_length(url)
    tail_size = min(total, 1024 * 1024)
    tail = fetch_range(url, total - tail_size, total - 1)
    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos < 0 or eocd_pos + 22 > len(tail):
        raise RuntimeError("EOCD not found in last megabyte")
    disk, cd_disk, count_disk, count, cd_size, cd_offset, comment_len = struct.unpack_from("<HHHHIIH", tail, eocd_pos + 4)
    if cd_offset == 0xffffffff or cd_size == 0xffffffff or count in {0xffff, 0}:
        locator_pos = tail.rfind(b"PK\x06\x07", 0, eocd_pos)
        if locator_pos < 0:
            raise RuntimeError("zip64 locator missing")
        z64_offset = struct.unpack_from("<Q", tail, locator_pos + 8)[0]
        z64 = fetch_range(url, z64_offset, z64_offset + 55)
        if z64[:4] != b"PK\x06\x06":
            raise RuntimeError("zip64 EOCD missing")
        count = struct.unpack_from("<Q", z64, 32)[0]
        cd_size = struct.unpack_from("<Q", z64, 40)[0]
        cd_offset = struct.unpack_from("<Q", z64, 48)[0]
    cd = fetch_range(url, cd_offset, cd_offset + cd_size - 1)
    rows = parse_directory(cd)
    lowered = [row["path"].lower() for row in rows]
    markers = {
        "ios_private_var_mobile": sum(1 for x in lowered if x.startswith("private/var/mobile/") or "/private/var/mobile/" in x),
        "ios_manifest_db": sum(1 for x in lowered if x.endswith("manifest.db")),
        "macos_dslocal": sum(1 for x in lowered if "private/var/db/dslocal/" in x),
        "macos_users": sum(1 for x in lowered if x.startswith("users/") or "/users/" in x),
        "android_data_data": sum(1 for x in lowered if "data/data/" in x or x.startswith("userdata/")),
        "system_library": sum(1 for x in lowered if x.startswith("system/library/") or "/system/library/" in x),
    }
    largest = sorted((row for row in rows if not row["path"].endswith("/")), key=lambda x: x["size_bytes"], reverse=True)[:20]
    suffix_counts = {}
    for row in rows:
        suffix = Path(row["path"].lower()).suffix or "(none)"
        suffix_counts[suffix] = suffix_counts.get(suffix, 0) + 1
    return {
        "url": url, "archive_size_bytes": total, "central_directory_entries": len(rows),
        "central_directory_bytes": cd_size, "central_directory_offset": cd_offset,
        "markers": markers, "largest_files": largest,
        "top_extensions": sorted(suffix_counts.items(), key=lambda x: x[1], reverse=True)[:30],
        "sample_paths": [row["path"] for row in rows[:100]],
    }

def main():
    out = {"source": "hexordia-remote-zip-central-directories", "archives": {}, "errors": []}
    for key, url in URLS.items():
        try:
            out["archives"][key] = inspect(url)
            print(key, out["archives"][key]["central_directory_entries"], flush=True)
        except Exception as exc:
            out["errors"].append({"key": key, "error": str(exc)})
            print(key, "error", exc, flush=True)
    path = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "hexordia_zip_central_directories.json"
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", path)

if __name__ == "__main__":
    main()
