from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.pdf_forensics import scan_pdf


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("rows_output")
    parser.add_argument("--max-files", type=int, default=500)
    args = parser.parse_args()
    target = Path(args.target)
    files = [target] if target.is_file() else sorted(path for path in target.rglob("*") if path.suffix.lower() == ".pdf")[:args.max_files]
    rows = []
    flags = []
    incremental = 0
    for path in files:
        try:
            result = scan_pdf(path, Path(args.rows_output).resolve().parent / "pdf_revision_exports")
        except Exception as exc:
            rows.append({"kind": "pdf_error", "file": str(path), "error": str(exc)})
            continue
        rows.extend(result["rows"])
        flags.extend(result["summary"].get("flags", []))
        incremental += int(result["summary"].get("incremental_updates", 0))
    with open(args.rows_output, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    print(json.dumps({"ok": True, "files": len(files), "rows": len(rows), "incremental_updates": incremental, "flags": sorted(set(flags))}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
