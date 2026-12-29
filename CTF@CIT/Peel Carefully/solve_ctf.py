import base64
import bz2
import gzip
import itertools
import lzma
import re
import string
import zlib
from pathlib import Path

MAPPING = {
    'AAA': 'a', 'AAC': 'b', 'AAG': 'c', 'AAT': 'd', 'ACA': 'e', 'ACC': 'f', 'ACG': 'g', 'ACT': 'h',
    'AGA': 'i', 'AGC': 'j', 'AGG': 'k', 'AGT': 'l', 'ATA': 'm', 'ATC': 'n', 'ATG': 'o', 'ATT': 'p',
    'CAA': 'q', 'CAC': 'r', 'CAG': 's', 'CAT': 't', 'CCA': 'u', 'CCC': 'v', 'CCG': 'w', 'CCT': 'x',
    'CGA': 'y', 'CGC': 'z', 'CGG': 'A', 'CGT': 'B', 'CTA': 'C', 'CTC': 'D', 'CTG': 'E', 'CTT': 'F',
    'GAA': 'G', 'GAC': 'H', 'GAG': 'I', 'GAT': 'J', 'GCA': 'K', 'GCC': 'L', 'GCG': 'M', 'GCT': 'N',
    'GGA': 'O', 'GGC': 'P', 'GGG': 'Q', 'GGT': 'R', 'GTA': 'S', 'GTC': 'T', 'GTG': 'U', 'GTT': 'V',
    'TAA': 'W', 'TAC': 'X', 'TAG': 'Y', 'TAT': 'Z', 'TCA': '1', 'TCC': '2', 'TCG': '3', 'TCT': '4',
    'TGA': '5', 'TGC': '6', 'TGG': '7', 'TGT': '8', 'TTA': '9', 'TTC': '0', 'TTG': ' ', 'TTT': '.'
}
REV_MAPPING = {v: k for k, v in MAPPING.items()}
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
FLAG_RE = re.compile(rb"CIT\{[^\}]{0,300}\}")


def decode_codons(dna: str) -> str:
    return "".join(MAPPING.get(dna[i:i + 3], "") for i in range(0, len(dna) - 2, 3))


def bytes_to_dna(raw: bytes, bits_to_dna: dict[str, str]) -> str:
    bits = "".join(f"{b:08b}" for b in raw)
    return "".join(bits_to_dna.get(bits[i:i + 2], "") for i in range(0, len(bits) - 1, 2))


def dna_char_to_b64_char(dna_to_bits: dict[str, str]) -> dict[str, str]:
    out = {}
    for ch, codon in REV_MAPPING.items():
        bit6 = "".join(dna_to_bits[b] for b in codon)
        out[ch] = STD_B64[int(bit6, 2)]
    return out


def text_to_raw_bytes(text: str, dchar_to_b64: dict[str, str]) -> bytes | None:
    try:
        b64 = "".join(dchar_to_b64[c] for c in text)
    except KeyError:
        return None
    b64 += "=" * ((4 - len(b64) % 4) % 4)
    try:
        return base64.b64decode(b64)
    except Exception:
        return None


def looks_printable(data: bytes) -> float:
    if not data:
        return 0.0
    return sum((32 <= b < 127) or b in (9, 10, 13) for b in data) / len(data)


def extra_peels(raw: bytes) -> list[tuple[str, bytes]]:
    cands = []
    for name, fn in [
        ("zlib", zlib.decompress),
        ("gzip", gzip.decompress),
        ("bz2", bz2.decompress),
        ("lzma", lzma.decompress),
    ]:
        try:
            cands.append((name, fn(raw)))
        except Exception:
            pass

    # Optional single-byte xor only if raw is short enough to keep runtime bounded.
    if len(raw) <= 1024:
        for k in range(256):
            xr = bytes(b ^ k for b in raw)
            if b"CIT{" in xr:
                cands.append((f"xor_{k}", xr))
    return cands


def brute_ot_hex_layer(tokens: list[str], symbols: list[str]) -> str | None:
    """Try treating layer-1 text as hex-like tokens with O..T substituted for A..F."""
    letters = "OPQRST"
    hex_letters = "ABCDEF"

    for mp in itertools.permutations(["A", "C", "G", "T"]):
        morse_to_dna = dict(zip(symbols, mp))
        dna0 = "".join(morse_to_dna[t] for t in tokens)
        text0 = decode_codons(dna0)

        for perm in itertools.permutations(hex_letters):
            tr = str.maketrans({letters[i]: perm[i] for i in range(6)})
            translated = text0.translate(tr)

            # Keep the stream structure by splitting on lowercase 'o' only.
            raw_parts = translated.split("o")
            parts = []
            for part in raw_parts:
                cleaned = part.replace(" ", "").replace(".", "")
                if cleaned:
                    parts.append(cleaned)

            if not parts:
                continue

            # Candidate hex byte stream from 2-digit chunks.
            pairs = []
            for part in parts:
                for i in range(0, len(part) - 1, 2):
                    pair = part[i : i + 2]
                    if all(c in string.hexdigits for c in pair):
                        pairs.append(pair)

            if len(pairs) < 32:
                continue

            try:
                raw = bytes.fromhex("".join(pairs))
            except Exception:
                continue

            m = FLAG_RE.search(raw)
            if m:
                return m.group(0).decode("ascii", errors="ignore")

            for _, peeled in extra_peels(raw):
                m2 = FLAG_RE.search(peeled)
                if m2:
                    return m2.group(0).decode("ascii", errors="ignore")

    return None


def main() -> None:
    tokens = Path("challenge.txt").read_text(encoding="utf-8").split()
    symbols = sorted(set(tokens))
    dna_bases = ["A", "C", "G", "T"]
    bit_pairs = ["00", "01", "10", "11"]

    print(f"[*] Tokens: {len(tokens)} | Unique symbols: {symbols}")

    print("[*] Phase 1: brute O..T-hex hypothesis...")
    ot_flag = brute_ot_hex_layer(tokens, symbols)
    if ot_flag:
        print("[+] FOUND via O..T hex path")
        print(ot_flag)
        return

    best = []
    for mp in itertools.permutations(dna_bases):
        morse_to_dna = dict(zip(symbols, mp))
        dna0 = "".join(morse_to_dna[t] for t in tokens)
        text0 = decode_codons(dna0)

        for bp in itertools.permutations(bit_pairs):
            dna_to_bits = dict(zip(dna_bases, bp))
            bits_to_dna = {v: k for k, v in dna_to_bits.items()}
            dchar_to_b64 = dna_char_to_b64_char(dna_to_bits)

            text = text0
            for layer in range(1, 161):
                raw = text_to_raw_bytes(text, dchar_to_b64)
                if raw is None:
                    break

                m = FLAG_RE.search(raw)
                if m:
                    print("[+] FOUND via direct layer")
                    print("morse_to_dna:", morse_to_dna)
                    print("dna_to_bits:", dna_to_bits)
                    print("layer:", layer)
                    print(m.group(0).decode("ascii", errors="ignore"))
                    return

                for name, peel in extra_peels(raw):
                    m2 = FLAG_RE.search(peel)
                    if m2:
                        print("[+] FOUND via extra peel", name)
                        print("morse_to_dna:", morse_to_dna)
                        print("dna_to_bits:", dna_to_bits)
                        print("layer:", layer)
                        print(m2.group(0).decode("ascii", errors="ignore"))
                        return

                score = looks_printable(raw)
                if layer <= 4:
                    best.append((score, layer, morse_to_dna.copy(), dna_to_bits.copy(), raw[:80]))

                dna_next = bytes_to_dna(raw, bits_to_dna)
                text = decode_codons(dna_next)
                if not text:
                    break

    best.sort(reverse=True, key=lambda x: x[0])
    print("[-] Flag not found. Top printable states:")
    for item in best[:12]:
        score, layer, morse_to_dna, dna_to_bits, sample = item
        print(
            f"score={score:.3f} layer={layer} morse_to_dna={morse_to_dna} dna_to_bits={dna_to_bits} sample={sample!r}"
        )


if __name__ == "__main__":
    main()
