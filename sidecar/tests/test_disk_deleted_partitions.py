import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.disk import parse_fls


def test_deleted_regular_file_fls_type_is_file():
    rows = parse_fls("-/r * 75-128-2:\t/Users/j.morris/Documents/recovery_code.gz", 2048, 10)
    assert rows[0]["entry_type"] == "file"
    assert rows[0]["deleted"] is True
    assert rows[0]["inode"] == "75"
