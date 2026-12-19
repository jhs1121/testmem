import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

pytest.importorskip("scapy")
from macdfir_sidecar.network_worker import analyze_sql_injection_patterns


def test_boolean_sqli_comparisons_are_extracted_as_manual_matrix():
    transactions = []
    for threshold, size in ((64, 300), (32, 900), (48, 900), (40, 900), (36, 300)):
        transactions.append({
            "timestamp": "2026-01-01T00:00:00Z",
            "host": "target.local",
            "url": f"http://target.local/item.php?id=1%20AND%20ascii(substr((select%20password),1,1))%3E{threshold}",
            "path": "/item.php",
            "status": "200",
            "response_body_length": size,
            "request_body_preview": "",
        })
    with tempfile.TemporaryDirectory() as tmp:
        rows = analyze_sql_injection_patterns(transactions, Path(tmp))
        comparisons = [row for row in rows if row["kind"] == "sqli_boolean_comparison"]
        matrices = [row for row in rows if row["kind"] == "sqli_character_comparison_matrix"]
        assert len(comparisons) == 5
        assert comparisons[0]["character_position"] == 1
        assert comparisons[0]["operator"] == ">"
        assert comparisons[0]["threshold"] == 64
        assert comparisons[0]["oracle_key"] == "200/300"
        assert matrices and matrices[0]["comparisons"] == 5
        assert len(matrices[0]["oracle_keys"]) == 2
        assert Path(matrices[0]["matrix_csv"]).exists()
        assert "truth label" in matrices[0]["manual_next_step"]
