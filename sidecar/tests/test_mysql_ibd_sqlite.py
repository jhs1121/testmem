from pathlib import Path

from macdfir_sidecar.mysql_forensics import build_ibd_sqlite, parse_complete_insert


def test_complete_insert_reconstructs_queryable_sqlite(tmp_path):
    statement = "INSERT INTO `shop`.`packages`(`id`,`code`,`owner`) VALUES (7,'PNP-123','Nisse, Jr');"
    parsed = parse_complete_insert(statement)
    assert parsed is not None
    assert parsed[0:3] == ("shop", "packages", ["id", "code", "owner"])
    target = tmp_path / "recovered.sqlite"
    summary = build_ibd_sqlite([{"sql_statement": statement}], target)
    assert summary["tables"] == 1
    assert summary["inserted_rows"] == 1
    import sqlite3

    conn = sqlite3.connect(target)
    assert conn.execute("select code, owner from shop__packages").fetchall() == [("PNP-123", "Nisse, Jr")]
