"""802.11 WPA/WPA2 handshake extraction and offline validation helpers."""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from typing import Any

EAPOL_TYPE_KEY = 3
KEY_INFO_INSTALL = 0x0040
KEY_INFO_ACK = 0x0080
KEY_INFO_MIC = 0x0100
KEY_INFO_SECURE = 0x0200


def normalize_mac(value: str) -> str:
    text = "".join(ch for ch in (value or "").lower() if ch in "0123456789abcdef")
    return text if len(text) == 12 else ""


def colon_mac(value: str) -> str:
    text = normalize_mac(value)
    return ":".join(text[i:i + 2] for i in range(0, 12, 2)) if text else ""


def ssid_hex(ssid: str) -> str:
    return (ssid or "").encode("utf-8", "replace").hex()


def eapol_message_number(key_info: int) -> int:
    ack = bool(key_info & KEY_INFO_ACK)
    mic = bool(key_info & KEY_INFO_MIC)
    secure = bool(key_info & KEY_INFO_SECURE)
    if ack and not mic:
        return 1
    if ack and mic:
        return 3
    if not ack and mic:
        return 2 if not secure else 4
    return 0


@dataclass
class WifiEapolMessage:
    packet_index: int
    timestamp: str
    bssid: str
    station: str
    ap: str
    ssid: str
    message: int
    key_info: int
    replay: int
    nonce: bytes
    mic: bytes
    key_data: bytes
    raw_eapol: bytes

    @property
    def descriptor_version(self) -> int:
        return self.key_info & 7

    def zeroed_mic_eapol(self) -> bytes:
        data = bytearray(self.raw_eapol)
        if len(data) >= 97:
            data[81:97] = b"\x00" * 16
        return bytes(data)

    def as_row(self) -> dict[str, Any]:
        return {
            "record_type": "wpa_eapol_message",
            "packet_index": self.packet_index,
            "timestamp": self.timestamp,
            "ssid": self.ssid,
            "bssid": colon_mac(self.bssid),
            "access_point": colon_mac(self.ap),
            "station": colon_mac(self.station),
            "handshake_message": f"M{self.message}",
            "replay_counter": self.replay,
            "nonce_sha256": hashlib.sha256(self.nonce).hexdigest() if self.nonce else "",
            "mic_sha256": hashlib.sha256(self.mic).hexdigest() if self.mic else "",
            "key_data_bytes": len(self.key_data),
            "manual_next_step": "Pair M1/M2 (or M2/M3) to validate the handshake; exported hashcat 22000 lines are the offline-cracking intermediate artifact.",
        }


def parse_eapol_key_frame(raw: bytes, packet_index: int, timestamp: str, bssid: str, station: str, ap: str, ssid: str) -> WifiEapolMessage | None:
    if len(raw) < 99 or len(raw) < 4 or raw[1] != EAPOL_TYPE_KEY:
        return None
    key_info = int.from_bytes(raw[5:7], "big")
    message = eapol_message_number(key_info)
    if not message:
        return None
    replay = int.from_bytes(raw[9:17], "big")
    nonce = raw[17:49]
    mic = raw[81:97]
    data_length = int.from_bytes(raw[97:99], "big") if len(raw) >= 99 else 0
    key_data = raw[99:99 + data_length] if len(raw) >= 99 else b""
    return WifiEapolMessage(packet_index, timestamp, normalize_mac(bssid), normalize_mac(station), normalize_mac(ap), ssid, message, key_info, replay, nonce, mic, key_data, raw)


def custom_prf512(pmk: bytes, ap_mac: bytes, sta_mac: bytes, anonce: bytes, snonce: bytes) -> bytes:
    data = min(ap_mac, sta_mac) + max(ap_mac, sta_mac) + min(anonce, snonce) + max(anonce, snonce)
    result = b""
    for counter in range(4):
        result += hmac.new(pmk, b"Pairwise key expansion\x00" + data + bytes([counter]), hashlib.sha1).digest()
    return result[:64]


def aes_cmac(key: bytes, message: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.cmac import CMAC, algorithms
        cmac = CMAC(algorithms.AES(key))
        cmac.update(message)
        return cmac.finalize()
    except Exception:
        return b""


def wpa_mic(kck: bytes, eapol_zeroed: bytes, descriptor_version: int) -> bytes:
    if descriptor_version == 3:
        return aes_cmac(kck, eapol_zeroed)[:16]
    digestmod = hashlib.md5 if descriptor_version == 1 else hashlib.sha1
    return hmac.new(kck, eapol_zeroed, digestmod).digest()[:16]


def verify_wpa_password(password: str, ssid: str, ap_hex: str, sta_hex: str, anonce: bytes, snonce: bytes, mic: bytes, eapol_zeroed: bytes, descriptor_version: int) -> bool:
    if not (ssid and ap_hex and sta_hex and len(anonce) == 32 and len(snonce) == 32 and len(mic) == 16):
        return False
    pmk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), ssid.encode("utf-8"), 4096, 32)
    ptk = custom_prf512(pmk, bytes.fromhex(ap_hex), bytes.fromhex(sta_hex), anonce, snonce)
    return wpa_mic(ptk[:16], eapol_zeroed, descriptor_version) == mic


def hashcat_22000_line(ssid: str, ap_hex: str, sta_hex: str, anonce: bytes, mic: bytes, eapol_zeroed: bytes, message_pair: int = 0) -> str:
    if not (ssid and ap_hex and sta_hex and len(anonce) == 32 and len(mic) == 16 and eapol_zeroed):
        return ""
    return "WPA*02*{}*{}*{}*{}*{}*{}*{:02x}".format(
        mic.hex(), ap_hex, sta_hex, ssid_hex(ssid), anonce.hex(), eapol_zeroed.hex(), message_pair & 0xFF,
    )


@dataclass
class WifiHandshakeGroup:
    ssid: str
    ap: str
    station: str
    messages: list[WifiEapolMessage] = field(default_factory=list)
    cracked_password_sha256: str = ""

    def crack_pair(self) -> tuple[WifiEapolMessage, WifiEapolMessage, int] | None:
        m1 = next((m for m in self.messages if m.message in {1, 3} and len(m.nonce) == 32), None)
        m2 = next((m for m in self.messages if m.message in {2, 4} and len(m.nonce) == 32 and len(m.mic) == 16), None)
        if not m1 or not m2:
            return None
        pair_type = 0 if m1.message == 1 and m2.message == 2 else 2
        return m1, m2, pair_type

    def summary(self) -> dict[str, Any]:
        pair = self.crack_pair()
        numbers = sorted({m.message for m in self.messages})
        row: dict[str, Any] = {
            "record_type": "wpa_handshake_summary",
            "ssid": self.ssid,
            "access_point": colon_mac(self.ap),
            "station": colon_mac(self.station),
            "messages_seen": [f"M{n}" for n in numbers],
            "message_count": len(self.messages),
            "crackable": bool(pair),
            "complete_m1_m4": numbers == [1, 2, 3, 4],
            "password_sha256": self.cracked_password_sha256,
            "manual_next_step": "Use the exported hashcat 22000 line for offline cracking; anonce/snonce/MIC and zeroed EAPOL bytes are embedded in that line.",
        }
        if pair:
            m1, m2, pair_type = pair
            row.update({
                "hashcat_22000": hashcat_22000_line(self.ssid, self.ap, self.station, m1.nonce, m2.mic, m2.zeroed_mic_eapol(), pair_type),
                "anonce_sha256": hashlib.sha256(m1.nonce).hexdigest(),
                "snonce_sha256": hashlib.sha256(m2.nonce).hexdigest(),
                "key_descriptor_version": m2.descriptor_version,
            })
        return row


class WifiCaptureTracker:
    """Stateful Scapy packet consumer for SSIDs and WPA EAPOL handshakes."""

    def __init__(self) -> None:
        self.ssids: dict[str, str] = {}
        self.eapol_rows: list[dict[str, Any]] = []
        self.messages: list[WifiEapolMessage] = []

    def consume(self, packet: Any, packet_index: int, timestamp: str) -> None:
        try:
            from scapy.layers.dot11 import Dot11, Dot11Elt
            from scapy.layers.eap import EAPOL
        except Exception:
            return
        dot11 = packet.getlayer(Dot11)
        if dot11 is None:
            return
        try:
            elt = packet.getlayer(Dot11Elt)
            while elt is not None:
                if int(getattr(elt, "ID", -1)) == 0 and getattr(elt, "info", b""):
                    ssid = bytes(elt.info).decode("utf-8", "replace")
                    bssid = normalize_mac(str(getattr(dot11, "addr3", "") or getattr(dot11, "addr2", "")))
                    if ssid and bssid:
                        self.ssids[bssid] = ssid
                    break
                elt = elt.payload.getlayer(Dot11Elt) if hasattr(elt.payload, "getlayer") else None
        except Exception:
            pass
        eapol = packet.getlayer(EAPOL)
        if eapol is None:
            return
        try:
            raw = bytes(eapol)
        except Exception:
            return
        addr1, addr2, addr3 = (str(getattr(dot11, name, "") or "") for name in ("addr1", "addr2", "addr3"))
        probe = parse_eapol_key_frame(raw[:4 + int.from_bytes(raw[2:4], 'big')] if len(raw) >= 4 else raw, packet_index, timestamp, addr3, "", "", "")
        if probe is None:
            return
        if probe.message in {1, 3}:
            ap, station = addr2, addr1
        else:
            ap, station = addr1, addr2
        bssid = addr3 if normalize_mac(addr3) else ap
        ssid = self.ssids.get(normalize_mac(bssid), self.ssids.get(normalize_mac(ap), ""))
        message = parse_eapol_key_frame(raw, packet_index, timestamp, bssid, station, ap, ssid)
        if message is None:
            return
        self.messages.append(message)
        self.eapol_rows.append(message.as_row())

    def summaries(self) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str], WifiHandshakeGroup] = {}
        ssid_by_pair: dict[tuple[str, str], str] = {}
        for message in self.messages:
            key = (message.ap or message.bssid, message.station)
            if not key[0] or not key[1]:
                continue
            if message.ssid:
                ssid_by_pair[key] = message.ssid
            group = groups.setdefault(key, WifiHandshakeGroup(ssid_by_pair.get(key, message.ssid), key[0], key[1]))
            if not group.ssid and message.ssid:
                group.ssid = message.ssid
            group.messages.append(message)
        rows = [group.summary() for group in groups.values()]
        for index, row in enumerate(rows):
            row["handshake_group"] = index + 1
        return rows


def wpa_candidate_passwords(ssids: list[str], supplied: list[str] | None = None, limit: int = 5000) -> list[str]:
    seen: set[str] = set()
    candidates: list[str] = []

    def add(value: str) -> None:
        value = (value or "").strip()
        if 8 <= len(value) <= 64 and value not in seen:
            seen.add(value)
            candidates.append(value)

    for value in supplied or []:
        add(value)
    common = ["password", "password1", "password123", "12345678", "123456789", "qwerty123", "letmein123", "admin1234", "wifi12345"]
    for value in common:
        add(value)
    for ssid in ssids:
        stem = "".join(ch for ch in ssid if ch.isalnum())
        if len(stem) >= 4:
            add(stem.lower())
            add(stem.lower() + "123")
            add(stem.lower() + "2025")
    for number in range(2000):
        add(f"password{number}")
        add(f"password{number:04d}")
    return candidates[:limit]


def crack_wpa_groups(groups: list[WifiHandshakeGroup], candidates: list[str], max_candidates: int = 5000) -> dict[tuple[str, str], str]:
    """Dictionary-validate WPA handshakes. Returns a sha256(password), not plaintext."""
    cracked: dict[tuple[str, str], str] = {}
    pmk_cache: dict[tuple[str, str], bytes] = {}
    usable = [group for group in groups if group.crack_pair() and group.ssid]
    if not usable:
        return cracked
    for password in candidates[:max_candidates]:
        for group in usable:
            pair = group.crack_pair()
            if pair is None:
                continue
            m1, m2, _pair_type = pair
            cache_key = (group.ssid, password)
            pmk = pmk_cache.get(cache_key)
            if pmk is None:
                try:
                    pmk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), group.ssid.encode("utf-8"), 4096, 32)
                except Exception:
                    continue
                pmk_cache[cache_key] = pmk
            try:
                ptk = custom_prf512(pmk, bytes.fromhex(group.ap), bytes.fromhex(group.station), m1.nonce, m2.nonce)
                if wpa_mic(ptk[:16], m2.zeroed_mic_eapol(), m2.descriptor_version) == m2.mic:
                    digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
                    cracked[(group.ap, group.station)] = digest
                    group.cracked_password_sha256 = digest
                    break
            except Exception:
                continue
        if all((group.ap, group.station) in cracked for group in usable):
            break
    return cracked
