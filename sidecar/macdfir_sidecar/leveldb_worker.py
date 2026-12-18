from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from macdfir_sidecar.leveldb_forensics import iter_leveldb_directories, parse_leveldb_directory


def main() -> int:
    if len(sys.argv) != 4:
        return 2
    root = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    result_path = Path(sys.argv[3])
    rows=[];errors=[];sources=0
    for directory in iter_leveldb_directories(root, max_directories=120):
        sources += 1
        parsed,error=parse_leveldb_directory(directory, output_dir)
        rows.extend(parsed)
        if error:errors.append({"path":str(directory),"error":error})
    result_path.write_text(json.dumps({"rows":rows,"errors":errors,"sources":sources},ensure_ascii=False,default=str),encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
