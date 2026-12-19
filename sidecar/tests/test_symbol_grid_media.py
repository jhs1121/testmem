import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.media_analysis import run_media_analysis
from macdfir_sidecar.toolchain import tool_python


@pytest.mark.skipif(not tool_python("media-tools"), reason="media tools unavailable")
def test_vanpelt_symbol_grid_manual_intermediates(tmp_path):
    fixture = Path("/tmp/public-forensic-corpus/downloads/mvs26/ciphers/VanPelt.png")
    if not fixture.exists():
        pytest.skip("public MVS VanPelt fixture unavailable")
    case = tmp_path / "case"
    create_case(str(case), "symbol-grid")
    evidence = import_evidence(str(case), str(fixture), "image")
    result = run_media_analysis(str(case), evidence["id"], "steg", timeout=180)
    assert result["status"] == "completed"
    rows_path = case / "artifacts" / "job_1" / "rows.jsonl"
    row = json.loads(rows_path.read_text().splitlines()[0])
    grid = row["symbol_grid"]
    assert grid["glyph_count"] == 10
    assert Path(grid["indexed_contact_sheet"]).exists()
    handoff = Path(grid["manual_decode_handoff"])
    text = handoff.read_text(encoding="utf-8")
    assert "no alphabet mapping is asserted" in text
    assert "### glyph 10" in text
    media_handoff = (case / "artifacts" / "job_1" / "media_analyst_handoff.md").read_text(encoding="utf-8")
    assert "symbol_grid_manual_decode.md" in media_handoff
