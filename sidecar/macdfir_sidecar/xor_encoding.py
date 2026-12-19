from __future__ import annotations

import codecs
import re


def plaintext_quality(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(character.isprintable() or character in "\t\n\r" for character in text) / len(text)
    letters = sum(character.isalpha() for character in text) / len(text)
    spaces = text.count(" ") / len(text)
    alpha_count = max(1, sum(character.isalpha() for character in text))
    vowels = sum(character.lower() in "aeiou" for character in text) / alpha_count
    common = sum(text.lower().count(word) for word in (" the ", " flag", "ctf{", "this ", " is ", "http", "password", "stage", "secret", "evidence"))
    weird = sum((not character.isprintable()) and character not in "\t\n\r" for character in text) / len(text)
    return printable * 3 + letters * 1.5 + spaces * 2 + min(vowels, 0.45) * 2 + common * 8 - weird * 5


def xor_embedded_string_candidates(data: bytes, max_candidates: int = 3) -> list[tuple[int, bytes, bool, float, int]]:
    """Brute-force one-byte XOR and score printable strings embedded in noisy data."""
    candidates = []
    if not (4 <= len(data) <= 1024 * 1024):
        return candidates
    sample = data[:8192]
    for key in range(1, 256):
        transformed = bytes(byte ^ key for byte in sample)
        for match in re.finditer(rb"[\x20-\x7e\t\r\n]{12,512}", transformed):
            fragment = match.group(0)
            text = fragment.decode("latin-1", "replace")
            rotated = codecs.decode(text, "rot_13")
            plain_score = plaintext_quality(text)
            rot_score = plaintext_quality(rotated)
            use_rot = rot_score > plain_score + 4
            output_text = rotated if use_rot else text
            score = max(plain_score, rot_score)
            if score >= 10:
                candidates.append((key, output_text.encode("latin-1", "replace"), use_rot, score, match.start()))
    candidates.sort(key=lambda item: item[3], reverse=True)
    best = []
    seen = set()
    for candidate in candidates:
        signature = candidate[1][:120]
        if signature in seen:
            continue
        seen.add(signature)
        best.append(candidate)
        if len(best) >= max_candidates:
            break
    if len(best) > 1 and best[0][3] - best[-1][3] > 20:
        return best[:1]
    return best
