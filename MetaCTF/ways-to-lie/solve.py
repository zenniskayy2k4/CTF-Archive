#!/usr/bin/env python3
"""Solver for Ways To Lie.

This is a static challenge with no service behind it, so the house -u/--url,
-k, -x and -s solver flags do not apply. The handout is the only input, so the
CLI takes a path instead and defaults to dist/flag.txt relative to the
challenge root.

Run from the challenge root:

    ~/pyenv/bin/python writeup/solve.py

Nothing here imports chal/music_layer.py. Recovering the note alphabet from the
artifact is the challenge, so the solver rebuilds it from a known-plaintext
crib, the codepoint layout of the alphabet, and frequency analysis.
"""

import argparse
import itertools
import re
import sys

# base100 lays one emoji codepoint over every input byte, starting at U+1F3F7.
BASE100_OFFSET = 0x1F3F7

# Every byte of the plaintext is a flag character, which prunes the search hard.
FLAG_CHARSET = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}")

# Known plaintext. Every SkillBit flag opens with this, and nine ASCII bytes
# spell out eighteen nibbles of the stream.
CRIB = "SkillBit{"

FLAG_RE = re.compile(r"SkillBit\{.*?\}")

# Leetspeak substitutions, so the recovered body can be scored as English.
LEET = str.maketrans("4013579", "aoiesgt")

# The forty most common English bigrams, most frequent first. Used to pick the
# readable plaintext out of the handful the charset filter leaves behind.
COMMON_BIGRAMS = (
    "th he in er an re on at en nd ti es or te of ed is it al ar "
    "st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea"
)
# Most common bigram gets the highest weight, least common gets 1.
BIGRAM_WEIGHT = {b: i for i, b in enumerate(reversed(COMMON_BIGRAMS.split()), 1)}


def load_artifact(path):
    """Read the handout as text. base100 output is UTF-8 emoji, not raw bytes."""
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def base100_decode(text):
    """Undo the outer layer: every emoji is one byte at a fixed offset.

    The result is still text, because the inner layer is a string of musical
    symbols rather than binary.
    """
    data = bytes((ord(ch) - BASE100_OFFSET) & 0xFF for ch in text)
    return data.decode("utf-8")


def distinct_symbols(symbols):
    """Symbols in order of first appearance.

    A long ciphertext over an alphabet this small cannot be a character-level
    cipher. Two symbols per plaintext byte is the giveaway that each symbol
    carries one hex nibble.
    """
    seen = []
    for symbol in symbols:
        if symbol not in seen:
            seen.append(symbol)
    return seen


def crib_mapping(symbols):
    """Map symbols to nibbles using the known SkillBit{ prefix.

    The first len(CRIB) * 2 symbols are the hex of the crib, so reading them
    off in order hands over more than half the alphabet for free.
    """
    mapping = {}
    for symbol, nibble in zip(symbols, CRIB.encode().hex()):
        if mapping.setdefault(symbol, nibble) != nibble:
            raise ValueError(f"crib conflict on {symbol!r}")
    return mapping


def codepoint_runs(alphabet):
    """Split the alphabet into maximal runs of consecutive codepoints."""
    runs = []
    for symbol in sorted(alphabet, key=ord):
        if runs and ord(symbol) - ord(runs[-1][-1]) == 1:
            runs[-1].append(symbol)
        else:
            runs.append([symbol])
    return runs


def extend_along_codepoint_runs(alphabet, pinned):
    """Fill in symbols that share a run of consecutive codepoints with the crib.

    The author picked the alphabet by walking blocks of musical characters, so
    a run of consecutive codepoints usually carries consecutive nibbles.
    Usually is the catch, because one pair in this alphabet is out of order. A
    run holding two or more crib anchors proves its own step, since the anchors
    have to agree before anything is propagated. A run holding a single anchor
    is an extrapolation, and a wrong nibble there still decodes to legal flag
    characters, so nothing downstream would catch it. Those runs are left to
    the brute force instead.
    """
    mapping = dict(pinned)
    for run in codepoint_runs(alphabet):
        anchors = [symbol for symbol in run if symbol in pinned]
        if len(anchors) < 2:
            continue
        steps = itertools.pairwise(anchors)
        if any(
            ord(high) - ord(low) != int(pinned[high], 16) - int(pinned[low], 16)
            for low, high in steps
        ):
            continue
        base, base_nibble = anchors[0], int(pinned[anchors[0]], 16)
        for symbol in run:
            value = base_nibble + ord(symbol) - ord(base)
            if 0 <= value < 16:
                mapping[symbol] = f"{value:x}"
    return mapping


def candidate_flags(symbols, alphabet, mapping):
    """Brute force the leftover symbols and keep the flag-shaped results.

    Only a handful of symbols and nibbles survive the steps above, so the
    search is a few permutations rather than a real cryptanalysis. Several
    assignments decode to legal flag characters, which is why the English
    score below gets the last word.
    """
    unknown = [s for s in alphabet if s not in mapping]
    unused = [f"{n:x}" for n in range(16) if f"{n:x}" not in mapping.values()]

    found = []
    for guess in itertools.permutations(unused, len(unknown)):
        candidate = dict(mapping, **dict(zip(unknown, guess)))
        try:
            plaintext = bytes.fromhex("".join(candidate[s] for s in symbols)).decode(
                "ascii"
            )
        except (KeyError, ValueError, UnicodeDecodeError):
            continue
        if set(plaintext) <= FLAG_CHARSET and FLAG_RE.fullmatch(plaintext):
            found.append(plaintext)
    return found


def english_score(flag):
    """Rank a candidate by how much English its body contains once de-leeted.

    The remaining candidates differ in one or two letters, and the wrong ones
    break words like "the" and "truth". Weighting by bigram rank separates them.
    Dropping everything that is not a letter matters as much as the de-leeting,
    because the word separator is itself one of the unknown symbols: a candidate
    that turns it into a letter has to carry the bigrams that letter creates,
    while a real separator drops out and leaves the words touching.
    """
    body = flag[len(CRIB) : -1].lower().translate(LEET)
    letters = "".join(ch for ch in body if ch.isalpha())
    return sum(
        BIGRAM_WEIGHT.get(letters[i : i + 2], 0) for i in range(len(letters) - 1)
    )


def main():
    parser = argparse.ArgumentParser(description="Solve Ways To Lie from the handout.")
    parser.add_argument(
        "path",
        nargs="?",
        default="flag.txt",
        help="path to the handout (default: dist/flag.txt)",
    )
    args = parser.parse_args()

    artifact = load_artifact(args.path)
    print(f"[*] handout: {len(artifact)} codepoints")

    symbols = base100_decode(artifact)
    alphabet = distinct_symbols(symbols)
    print(f"[*] base100 decode: {len(symbols)} symbols, {len(alphabet)} distinct")
    print(f"[*] alphabet: {' '.join(sorted(alphabet, key=ord))}")

    mapping = crib_mapping(symbols)
    print(f"[*] crib '{CRIB}' pins {len(mapping)} symbols")

    mapping = extend_along_codepoint_runs(alphabet, mapping)
    print(f"[*] codepoint runs extend that to {len(mapping)} symbols")

    candidates = candidate_flags(symbols, alphabet, mapping)
    if not candidates:
        sys.exit("[!] no assignment produced flag-shaped plaintext")
    print(f"[*] {len(candidates)} candidates survive the flag charset")

    flag = max(candidates, key=english_score)
    print(f"[+] {flag}")


if __name__ == "__main__":
    main()