import math
import shutil
import struct
import sys
import unittest
import wave
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from macdfir_sidecar.db import create_case, connect
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.triage import triage_evidence

RATE = 22050


def write_wav(path, frames):
    with wave.open(str(path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(RATE)
        handle.writeframes(b"".join(frames))


def make_dtmf(path, text):
    digits = "".join(f"{ord(char):03d}" for char in text)
    lows = [697, 770, 852, 941]
    highs = [1209, 1336, 1477, 1633]
    keys = [list("123A"), list("456B"), list("789C"), list("*0#D")]
    frames = []
    for digit in digits:
        low_index = next(index for index, row in enumerate(keys) for key in row if key == digit)
        high_index = keys[low_index].index(digit)
        count = int(RATE * 0.14)
        frames.extend(struct.pack("<h", int(9000 * (math.sin(2 * math.pi * lows[low_index] * index / RATE) + math.sin(2 * math.pi * highs[high_index] * index / RATE)) / 2)) for index in range(count))
        frames.extend(b"\0\0" for _ in range(int(RATE * 0.06)))
    write_wav(path, frames)


def make_pause_ascii_dtmf(path, text):
    groups = [str(ord(char)) for char in text]
    lows = [697, 770, 852, 941]
    highs = [1209, 1336, 1477, 1633]
    keys = [list("123A"), list("456B"), list("789C"), list("*0#D")]
    frames = []
    for group in groups:
        for digit in group:
            low_index = next(index for index, row in enumerate(keys) for key in row if key == digit)
            high_index = keys[low_index].index(digit)
            count = int(RATE * 0.12)
            frames.extend(struct.pack("<h", int(9000 * (math.sin(2 * math.pi * lows[low_index] * index / RATE) + math.sin(2 * math.pi * highs[high_index] * index / RATE)) / 2)) for index in range(count))
            frames.extend(b"\0\0" for _ in range(int(RATE * 0.08)))
        frames.extend(b"\0\0" for _ in range(int(RATE * 0.8)))
    write_wav(path, frames)


def make_morse(path, text):
    table = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..", "M": "--",
        "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--", "Z": "--..",
        "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    }
    unit = int(RATE * 0.055)
    frequency = 700
    def tone(count):
        return b"".join(struct.pack("<h", int(12000 * math.sin(2 * math.pi * frequency * index / RATE))) for index in range(count))
    def silence(count):
        return b"\0\0" * count
    frames = []
    for word_index, word in enumerate(text.split()):
        for letter_index, letter in enumerate(word):
            code = table[letter]
            for symbol_index, symbol in enumerate(code):
                frames.append(tone(unit if symbol == "." else unit * 3))
                if symbol_index < len(code) - 1:
                    frames.append(silence(unit))
            if letter_index < len(word) - 1:
                frames.append(silence(unit * 3))
        if word_index < len(text.split()) - 1:
            frames.append(silence(unit * 7))
    write_wav(path, frames)


class MediaAudioDecodeTest(unittest.TestCase):
    def analyze(self, path):
        root = Path("/tmp/macdfir-audio-unit")
        shutil.rmtree(root, ignore_errors=True)
        root.mkdir()
        create_case(str(root / "case"), "audio")
        evidence = import_evidence(str(root / "case"), str(path), "audio")
        result = triage_evidence(str(root / "case"), evidence["id"], execute=True)
        self.assertFalse(result["errors"])
        conn = connect(str(root / "case"))
        text = "\n".join(Path(row[0]).read_text(encoding="utf-8", errors="replace") for row in conn.execute("SELECT storage_path FROM artifacts") if Path(row[0]).exists())
        shutil.rmtree(root, ignore_errors=True)
        return text

    def test_dtmf_decimal_triplets_decode(self):
        if shutil.which("ffmpeg") is None:
            self.skipTest("ffmpeg unavailable")
        path = Path("/tmp/macdfir-dtmf-unit.wav")
        make_dtmf(path, "flag{dtmf}")
        text = self.analyze(path)
        self.assertIn("dtmf_digits", text)
        self.assertIn("flag{dtmf}", text)
        path.unlink(missing_ok=True)

    def test_pause_delimited_dtmf_decimal_ascii_decode(self):
        if shutil.which("ffmpeg") is None:
            self.skipTest("ffmpeg unavailable")
        path = Path("/tmp/macdfir-dtmf-pause-unit.wav")
        make_pause_ascii_dtmf(path, "flag{ascii}")
        text = self.analyze(path)
        self.assertIn("dtmf_ascii_text", text)
        self.assertIn("dtmf_segments", text)
        self.assertIn("flag{ascii}", text)
        path.unlink(missing_ok=True)

    def test_morse_audio_decodes_without_dtmf_false_positive(self):
        if shutil.which("ffmpeg") is None:
            self.skipTest("ffmpeg unavailable")
        path = Path("/tmp/macdfir-morse-unit.wav")
        make_morse(path, "FLAG MORSE TEST")
        text = self.analyze(path)
        self.assertIn("morse_text", text)
        self.assertIn("FLAG MORSE TEST", text)
        self.assertNotIn("dtmf_digits", text)
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
