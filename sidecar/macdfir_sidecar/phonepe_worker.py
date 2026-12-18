from __future__ import annotations

import json
import sys
from pathlib import Path

VENDOR = Path(__file__).resolve().parents[1] / "vendor" / "phonepe"
sys.path.insert(0, str(VENDOR))

from phonepe_android.core_android import AndroidCasePaths
from phonepe_android import extractors_android


def json_default(value):
    try:
        return str(value)
    except Exception:
        return "<unserializable>"


EXTRACTORS = [
    "transactions", "contacts", "chat", "payment_infra", "notifications", "identity",
    "financial", "travel", "config_state", "recommendations", "search", "sms", "webkit",
    "media", "miniapps", "ledger", "deleted_records", "encrypted_dbs", "shared_prefs",
]


def main() -> int:
    root = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    result_path = Path(sys.argv[3])
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = AndroidCasePaths(str(root))
    result = {"valid": paths.is_valid(), "layout": paths.summary(), "extractors": {}, "errors": []}
    if not paths.is_valid():
        result_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
        return 0
    for name in EXTRACTORS:
        func = getattr(extractors_android, f"extract_{name}", None)
        if not func:
            continue
        try:
            data = func(paths)
        except Exception as exc:
            data = {"errors": [f"extractor wrapper failure: {str(exc)[:500]}"]}
        target = output_dir / f"phonepe_{name}.json"
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=json_default), encoding="utf-8")
        counts = {}
        errors = data.get("errors") if isinstance(data, dict) else []
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, list):
                    counts[key] = len(value)
        result["extractors"][name] = {"path": str(target), "counts": counts, "errors": len(errors or [])}
        if errors:
            result["errors"].extend({"extractor": name, "error": str(error)[:500]} for error in errors[:20])
    handoff = output_dir / "phonepe_analyst_handoff.md"
    lines = [
        "# PhonePe analyst handoff",
        "",
        "Normalized extractor JSON files in this directory preserve PhonePe transaction, chat, contact, ledger, identity, payment-infrastructure and deletion-analysis evidence.",
        "Each extractor output keeps source-oriented fields and extraction errors; validate directions, actor fields, timestamps, currency scaling and masked-identity recovery before presenting financial facts.",
        "Start with phonepe_transactions.json, phonepe_chat.json, phonepe_contacts.json, phonepe_ledger.json and phonepe_payment_infra.json; consult phonepe_deleted_records.json only as recovery evidence, not proof nothing else was deleted.",
    ]
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result["handoff"] = str(handoff)
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=json_default), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
