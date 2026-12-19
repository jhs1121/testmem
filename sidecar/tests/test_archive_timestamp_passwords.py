import zipfile

from macdfir_sidecar.archive_extract import zip_member_timestamp_password_candidates, zip_password_candidates


def test_zip_member_timestamp_yields_yymmdd_and_hhmmss_pin_candidates(tmp_path):
    archive = tmp_path / 'photooflock.zip'
    info = zipfile.ZipInfo('OIP-3595450325.jpg', date_time=(2022, 7, 15, 10, 4, 52))
    with zipfile.ZipFile(archive, 'w') as zf:
        zf.writestr(info, b'not the real photo')
    candidates = zip_member_timestamp_password_candidates(archive)
    assert candidates[:2] == ['220715', '100452']
    for expected in ('20220715', '150722', '071522', '1004', '20220715100452'):
        assert expected in candidates
    all_candidates = zip_password_candidates(archive)
    assert all_candidates.index('220715') < all_candidates.index('123456')
    assert '100452' in all_candidates
