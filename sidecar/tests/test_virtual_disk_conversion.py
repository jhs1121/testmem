import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from macdfir_sidecar.disk import analysis_image_path, inspect_virtual_disk_metadata

ROOT = Path('/tmp/public-forensic-corpus/git/gagami__LovelyCarve/src-tauri/vendor')


def require_qemu():
    if not shutil.which('qemu-img'):
        pytest.skip('qemu-img unavailable')


def test_qemu_metadata_preserves_vmdk_container_facts():
    require_qemu()
    source = ROOT / 'vmdk/tests/data/plaso_image.vmdk'
    if not source.exists():
        return
    info = inspect_virtual_disk_metadata(source)
    assert info['qemu_format'] == 'vmdk'
    assert info['virtual_size'] == 102400
    assert info['cluster_size'] == 65536
    assert info['create_type'] == 'monolithicSparse'


def test_public_sparse_vmdk_converts_to_raw_cache_with_provenance(tmp_path):
    require_qemu()
    source = ROOT / 'vmdk/tests/data/plaso_image.vmdk'
    if not source.exists():
        return
    converted, meta = analysis_image_path(str(tmp_path), source, 1, timeout=60)
    assert converted.name == 'evidence-1.raw'
    assert converted.stat().st_size == 102400
    assert meta['virtual_disk'] is True
    assert meta['virtual_disk_info']['qemu_format'] == 'vmdk'
    assert 'not the original virtual-disk container' in meta['manual_next_step']


def test_public_dynamic_vhd_and_vhdx_convert_to_exact_virtual_sizes(tmp_path):
    require_qemu()
    fixtures = [
        (ROOT / 'vhd/tests/data/ntfs_dynamic.vhd', 4194304, 'vpc'),
        (ROOT / 'vhdx/tests/data/fat.vhdx', 8388608, 'vhdx'),
    ]
    for number, (source, expected_size, expected_format) in enumerate(fixtures, 2):
        if not source.exists():
            continue
        converted, meta = analysis_image_path(str(tmp_path), source, number, timeout=60)
        assert converted.stat().st_size == expected_size
        assert meta['size_bytes'] == expected_size
        assert meta['virtual_disk_info']['qemu_format'] == expected_format


def test_public_qcow2_sparse_conversion_is_exact_without_materializing_allocated_holes(tmp_path):
    require_qemu()
    source = ROOT / 'qcow2/tests/test.qcow2'
    if not source.exists():
        return
    converted, meta = analysis_image_path(str(tmp_path), source, 4, timeout=90)
    assert converted.stat().st_size == 1048576000
    assert meta['virtual_disk_info']['qemu_format'] == 'qcow2'
    assert meta['virtual_disk_info']['cluster_size'] == 65536
    # qemu-img convert preserves sparseness. This is important for forensic cases
    # where a tiny container maps a large virtual disk.
    stat = converted.stat()
    blocks = getattr(stat, 'st_blocks', 0) * 512
    assert blocks < 100 * 1024 * 1024
