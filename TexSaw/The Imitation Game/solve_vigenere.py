import re
from collections import Counter

CIPH_PATH = r"ciphertext.txt"
KNOWN_PLAIN_PREFIX = "texsaw"  # only letters; '{' is literal and usually not encrypted

EN_FREQ = {
    "a": 0.08167, "b": 0.01492, "c": 0.02782, "d": 0.04253, "e": 0.12702,
    "f": 0.02228, "g": 0.02015, "h": 0.06094, "i": 0.06966, "j": 0.00153,
    "k": 0.00772, "l": 0.04025, "m": 0.02406, "n": 0.06749, "o": 0.07507,
    "p": 0.01929, "q": 0.00095, "r": 0.05987, "s": 0.06327, "t": 0.09056,
    "u": 0.02758, "v": 0.00978, "w": 0.02360, "x": 0.00150, "y": 0.01974,
    "z": 0.00074,
}

def try_import_wordfreq():
    try:
        from wordfreq import zipf_frequency
        return zipf_frequency
    except Exception:
        return None

ZIPF = try_import_wordfreq()

COMMON_WORDS = set("""
the be to of and a in that have i it for not on with he as you do at
this but his by from they we say her she or an will my one all would there
their what so up out if about who get which go me
""".split())

def score_plaintext(s: str) -> float:
    s = s.lower()
    if ZIPF is not None:
        words = re.findall(r"[a-z]{2,}", s)
        if not words:
            return -1e9
        sc = 0.0
        for w in words:
            sc += ZIPF(w, "en")
        return sc

    # fallback scoring
    words = re.findall(r"[a-z]{2,}", s)
    if not words:
        return -1e9
    sc = 0.0
    for w in words:
        if w in COMMON_WORDS:
            sc += 5.0
        sc += 0.2 * len(w)
    return sc

def read_blocks(path: str):
    lines = open(path, "r", encoding="utf-8").read().splitlines()
    flag_idxs = [i for i, ln in enumerate(lines) if re.fullmatch(r"[a-z]+\{[a-z]+\}", ln.strip())]
    if len(flag_idxs) < 2:
        raise ValueError("Không tìm thấy đủ 2 dòng flag dạng xxxx{...} trong file.")

    i1, i2 = flag_idxs[0], flag_idxs[1]
    flag1 = lines[i1].strip()
    flag2 = lines[i2].strip()

    msg1 = "\n".join(lines[i1 + 1 : i2]).rstrip("\n")
    msg2 = "\n".join(lines[i2 + 1 :]).rstrip("\n")
    return flag1, msg1, flag2, msg2

def is_lc(ch: str) -> bool:
    return "a" <= ch <= "z"

def letters_only(text: str):
    # returns (letters_as_ints, positions_in_text)
    letters = []
    pos = []
    for i, ch in enumerate(text):
        if is_lc(ch):
            letters.append(ord(ch) - 97)
            pos.append(i)
    return letters, pos

def vigenere_decrypt_full(text: str, key_shifts: list[int]) -> str:
    out = []
    j = 0  # letter index (key advances only on letters)
    L = len(key_shifts)
    for ch in text:
        if is_lc(ch):
            c = ord(ch) - 97
            k = key_shifts[j % L]
            p = (c - k) % 26
            out.append(chr(p + 97))