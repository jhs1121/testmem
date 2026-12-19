import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.cloud_forensics import analyze_oci_image_tar


def tar_bytes(entries):
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode='w') as archive:
        for name, kind, data, link in entries:
            member = tarfile.TarInfo(name)
            if kind == 'file':
                raw = data.encode()
                member.size = len(raw)
                archive.addfile(member, io.BytesIO(raw))
            elif kind == 'hardlink':
                member.type = tarfile.LNKTYPE
                member.linkname = link
                archive.addfile(member)
            elif kind == 'dir':
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
    return blob.getvalue()


def build_oci_fixture(path: Path):
    old = json.dumps({'key_version': 'key-old', 'service_id': 'dispatch-ac1af5608a'})
    current = json.dumps({'key_version': 'key-e52be7cc57', 'service_id': 'dispatch-ac1af5608a'})
    backup = json.dumps({'key_version': 'key-backup', 'service_id': 'dispatch-ac1af5608a'})
    layers = [
        tar_bytes([('etc', 'dir', '', ''), ('etc/service', 'dir', '', ''), ('etc/service/key-version.json', 'file', old, '')]),
        tar_bytes([('opt', 'dir', '', ''), ('opt/dispatch', 'dir', '', ''), ('opt/dispatch/.state', 'dir', '', ''), ('opt/dispatch/.state/b97e8564', 'file', current, ''), ('etc/service/key-version.json', 'hardlink', '', 'opt/dispatch/.state/b97e8564')]),
        tar_bytes([('etc/service/.wh..wh..opq', 'file', '', '')]),
        tar_bytes([('etc/service.bak', 'dir', '', ''), ('etc/service.bak/key-version.json', 'file', backup, '')]),
    ]
    blobs = {}
    def add(data):
        digest = hashlib.sha256(data).hexdigest()
        blobs[digest] = data
        return 'sha256:' + digest
    layer_digests = [add(layer) for layer in layers]
    config_bytes = b'{"architecture":"amd64","os":"linux","config":{}}'
    config_digest = add(config_bytes)
    manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': config_digest, 'size': len(config_bytes)}, 'layers': [{'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'digest': digest, 'size': len(blobs[digest[7:]])} for digest in layer_digests]}).encode()
    manifest_digest = add(manifest)
    index = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': manifest_digest, 'size': len(manifest), 'platform': {'os': 'linux', 'architecture': 'amd64'}}]}).encode()
    with tarfile.open(path, 'w') as archive:
        member = tarfile.TarInfo('index.json')
        member.size = len(index)
        archive.addfile(member, io.BytesIO(index))
        for digest, data in blobs.items():
            member = tarfile.TarInfo('blobs/sha256/' + digest)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return manifest_digest


def test_oci_hardlink_whiteout_and_historical_layer_versions(tmp_path):
    image = tmp_path / 'images.tar'
    manifest_digest = build_oci_fixture(image)
    rows = analyze_oci_image_tar(image, tmp_path, tmp_path / 'out')
    manifest = next(row for row in rows if row['kind'] == 'oci_image_manifest')
    assert manifest['manifest_digest'] == manifest_digest
    assert manifest['platform'] == 'linux/amd64'
    versions = [row for row in rows if row['kind'] == 'oci_layer_file_version']
    backing = next(row for row in versions if row['path'] == 'opt/dispatch/.state/b97e8564')
    assert backing['layer_index'] == 1
    assert 'key-e52be7cc57' in backing['text_preview']
    assert backing['export_path'] and Path(backing['export_path']).is_file()
    hardlink = next(row for row in rows if row['kind'] == 'oci_layer_hardlink')
    assert hardlink['path'] == 'etc/service/key-version.json'
    assert hardlink['link_target'] == 'opt/dispatch/.state/b97e8564'
    whiteout = next(row for row in rows if row['kind'] == 'oci_opaque_whiteout')
    assert whiteout['directory'] == 'etc/service'
    assert whiteout['hidden_existing_paths'] == ['etc/service/key-version.json']
    summary = next(row for row in rows if row['kind'] == 'oci_final_interesting_file_summary')
    paths = {item['path'] for item in summary['files']}
    assert 'opt/dispatch/.state/b97e8564' in paths
    assert 'etc/service/key-version.json' not in paths
    assert 'etc/service.bak/key-version.json' in paths
