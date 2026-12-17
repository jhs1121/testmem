#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

API_URL = "https://cfreds.nist.gov/api/datasets"


def main() -> int:
    output = Path(sys.argv[1] if len(sys.argv) > 1 else "corpus/cfreds_datasets_index.json").resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(API_URL, timeout=60) as response:
        payload = json.loads(response.read().decode("utf-8"))
    datasets = payload.get("response") or []
    output.write_text(json.dumps(datasets, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"datasets": len(datasets), "output": str(output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
