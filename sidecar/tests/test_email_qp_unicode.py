from macdfir_sidecar.email_forensics import parse_email_message


def test_embedded_qp_unicode_flag_is_decoded_from_html_part():
    encoded = "".join(f"={byte:02X}" for byte in "NC3{Èñç}".encode("utf-8"))
    raw = (
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/alternative; boundary=x\n\n"
        "--x\nContent-Type: text/plain; charset=utf-8\n\nhello\n"
        "--x\nContent-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n"
        f"<b>{encoded}</b>\n"
        "--x--\n"
    ).encode()
    row, _attachments = parse_email_message(raw, "sample.eml")
    assert "NC3{Èñç}" in row["body_preview"]
