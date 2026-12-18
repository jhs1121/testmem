from macdfir_sidecar.fragments import scan_fragments


def test_numeric_part_files_reassemble_flag(tmp_path):
    (tmp_path / "part1.txt").write_text("GDG{Und3ad_", encoding="utf-8")
    (tmp_path / "part2.txt").write_text("Part1t10n_Fr4gm3nt}", encoding="utf-8")
    rows, summary = scan_fragments(tmp_path)
    assert summary["fragment_sets"] == 1
    row = next(item for item in rows if item["kind"] == "fragment_reassembly")
    assert row["contiguous"] is True
    assert row["flag_candidates"] == ["GDG{Und3ad_Part1t10n_Fr4gm3nt}"]
