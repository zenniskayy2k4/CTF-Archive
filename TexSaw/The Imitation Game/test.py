import re
import math

CIPH_PATH = r"ciphertext.txt"
KNOWN_PLAIN_PREFIX = "texsaw"  # letters only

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
        return sum(ZIPF(w, "en") for w in words)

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

def iter_letter_positions(text: str, index_mode: str, reset_each_line: bool):
    """
    Yield (pos_in_text, key_index_for_this_letter) for each a-z in text.
    index_mode:
      - "letters": key index increases only when encountering a-z
      - "all":     key index increases on every character (including spaces/punct/newlines),
                   but we only yield when character is a-z
    reset_each_line: if True, key index resets to 0 after '\n'
    """
    key_i = 0
    letter_i = 0
    for pos, ch in enumerate(text):
        if ch == "\n" and reset_each_line:
            key_i = 0
            letter_i = 0
            continue

        if index_mode == "all":
            # key advances for every char
            if is_lc(ch):
                yield pos, key_i
            key_i += 1
        elif index_mode == "letters":
            if is_lc(ch):
                yield pos, letter_i
                letter_i += 1
        else:
            raise ValueError("index_mode must be 'letters' or 'all'")

def vigenere_decrypt_full(text: str, key_shifts: list[int], index_mode: str, reset_each_line: bool) -> str:
    out = list(text)
    L = len(key_shifts)
    for pos, ki in iter_letter_positions(text, index_mode=index_mode, reset_each_line=reset_each_line):
        c = ord(text[pos]) - 97
        k = key_shifts[ki % L]
        p = (c - k) % 26
        out[pos] = chr(p + 97)
    return "".join(out)

def chi2_for_shift(cipher_ints: list[int], shift: int) -> float:
    n = len(cipher_ints)
    if n == 0:
        return 1e9
    cnt = [0] * 26
    for c in cipher_ints:
        p = (c - shift) % 26
        cnt[p] += 1
    chi2 = 0.0
    for i in range(26):
        exp = n * EN_FREQ[chr(i + 97)]
        if exp > 0:
            chi2 += ((cnt[i] - exp) ** 2) / exp
    return chi2

def crack_vigenere(ciphertext: str, min_L=1, max_L=48, index_mode="letters", reset_each_line=False, length_penalty=0.35):
    # collect letter positions with their key indices
    pos_and_ki = list(iter_letter_positions(ciphertext, index_mode=index_mode, reset_each_line=reset_each_line))
    if len(pos_and_ki) < 80:
        raise ValueError("Text quá ngắn để crack ổn định (thử gộp thêm nội dung).")

    # known prefix constraints at very beginning of text (positions 0..)
    # We assume ciphertext starts with encrypted 'texsaw' (flag format).
    known = [ord(c) - 97 for c in KNOWN_PLAIN_PREFIX]

    # Build mapping from first N letters in the TEXT (not just first N letters in whole string).
    # We take the first N yielded letters (a-z) and force them to decode to KNOWN_PLAIN_PREFIX.
    firstN = pos_and_ki[: len(known)]
    if len(firstN) < len(known):
        raise ValueError("Không đủ chữ cái ở đầu để áp known prefix.")

    # derive fixed shifts per column mod L
    # For each of these N letters: k = c - p (mod 26)
    fixed_by_col = {}
    # We'll compute these constraints inside each L loop because column depends on L.

    best = None  # (total_score, L, key, plaintext)

    for L in range(min_L, max_L + 1):
        fixed = {}
        ok = True
        for i, (pos, ki) in enumerate(firstN):
            c = ord(ciphertext[pos]) - 97
            p = known[i]
            ks = (c - p) % 26
            col = ki % L
            if col in fixed and fixed[col] != ks:
                ok = False
                break
            fixed[col] = ks
        if not ok:
            continue

        # Build columns of cipher letters by (ki % L)
        cols = [[] for _ in range(L)]
        for pos, ki in pos_and_ki:
            col = ki % L
            cols[col].append(ord(ciphertext[pos]) - 97)

        key_shifts = [0] * L
        for col in range(L):
            if col in fixed:
                key_shifts[col] = fixed[col]
            else:
                key_shifts[col] = min(range(26), key=lambda s: chi2_for_shift(cols[col], s))

        pt = vigenere_decrypt_full(ciphertext, key_shifts, index_mode=index_mode, reset_each_line=reset_each_line)

        sc = score_plaintext(pt)
        sc -= length_penalty * L  # prefer shorter keys

        if best is None or sc > best[0]:
            key = "".join(chr(s + 97) for s in key_shifts)
            best = (sc, L, key, pt)

    if best is None:
        raise ValueError("Không crack được (thử tăng max_L hoặc đổi policy).")
    return best

def main():
    flag1, msg1, flag2, msg2 = read_blocks(CIPH_PATH)
    ct1 = flag1 + "\n" + msg1
    ct2 = flag2 + "\n" + msg2

    policies = [
        ("letters", False),
        ("letters", True),
        ("all", False),
        ("all", True),
    ]

    for idx, ct in [(1, ct1), (2, ct2)]:
        overall_best = None
        overall_meta = None
        for index_mode, reset_each_line in policies:
            try:
                sc, L, key, pt = crack_vigenere(
                    ct,
                    min_L=1,
                    max_L=60,
                    index_mode=index_mode,
                    reset_each_line=reset_each_line,
                    length_penalty=0.40,
                )
            except Exception:
                continue

            if overall_best is None or sc > overall_best[0]:
                overall_best = (sc, L, key, pt)
                overall_meta = (index_mode, reset_each_line)

        if overall_best is None:
            print(f"\n=== Cipher #{idx} ===")
            print("No result (all policies failed).")
            continue

        sc, L, key, pt = overall_best
        index_mode, reset_each_line = overall_meta

        print(f"\n=== Cipher #{idx} best ===")
        print(f"Policy: index_mode={index_mode}, reset_each_line={reset_each_line}")
        print(f"Key length: {L}")
        print(f"Key: {key}")
        print("---- Decrypt preview ----")
        print("\n".join(pt.splitlines()[:12]))

        m = re.search(r"texsaw\{[^}\n]+\}", pt)
        if m:
            print("FLAG:", m.group(0))
        else:
            print("FLAG: (not found yet)")

if __name__ == "__main__":
    main()