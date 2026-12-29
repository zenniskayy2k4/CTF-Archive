import base64
import bz2
import gzip
import itertools
import lzma
import re
import zlib
from pathlib import Path

MORSE_TO_DNA = {"-": "T", "--.": "G", "-.-.": "C", ".-": "A"}
MAP = {
    'AAA':'a','AAC':'b','AAG':'c','AAT':'d','ACA':'e','ACC':'f','ACG':'g','ACT':'h',
    'AGA':'i','AGC':'j','AGG':'k','AGT':'l','ATA':'m','ATC':'n','ATG':'o','ATT':'p',
    'CAA':'q','CAC':'r','CAG':'s','CAT':'t','CCA':'u','CCC':'v','CCG':'w','CCT':'x',
    'CGA':'y','CGC':'z','CGG':'A','CGT':'B','CTA':'C','CTC':'D','CTG':'E','CTT':'F',
    'GAA':'G','GAC':'H','GAG':'I','GAT':'J','GCA':'K','GCC':'L','GCG':'M','GCT':'N',
    'GGA':'O','GGC':'P','GGG':'Q','GGT':'R','GTA':'S','GTC':'T','GTG':'U','GTT':'V',
    'TAA':'W','TAC':'X','TAG':'Y','TAT':'Z','TCA':'1','TCC':'2','TCG':'3','TCT':'4',
    'TGA':'5','TGC':'6','TGG':'7','TGT':'8','TTA':'9','TTC':'0','TTG':' ','TTT':'.'
}
FLAG_RE = re.compile(rb"CIT\{[^\}]{0,300}\}")


def decode_first_layer() -> str:
    tokens = Path("challenge.txt").read_text(encoding="utf-8").split()
    dna = "".join(MORSE_TO_DNA[t] for t in tokens)
    return "".join(MAP.get(dna[i:i + 3], "") for i in range(0, len(dna) - 2, 3))


def try_post(raw: bytes):
    m = FLAG_RE.search(raw)
    if m:
        return m.group(0)

    # common wrappers
    for fn in [zlib.decompress, gzip.decompress, bz2.decompress, lzma.decompress]:
        try:
            d = fn(raw)
        except Exception:
            continue
        m = FLAG_RE.search(d)
        if m:
            return m.group(0)

    # raw might itself be text-encoded
    try:
        s = raw.decode("ascii")
    except Exception:
        return None

    for decoder in [base64.b64decode, base64.b32decode, base64.b85decode, base64.a85decode]:
        try:
            d = decoder(s)
        except Exception:
            continue
        m = FLAG_RE.search(d)
        if m:
            return m.group(0)
    return None


def main() -> None:
    text = decode_first_layer()
    chunks = text.split("o")
    if not all(len(c) == 2 for c in chunks):
        print("unexpected chunk shape")
        return

    special = [" ", ".", "O", "P", "Q", "R", "S", "T"]
    target = list("12ABCDEF")

    best = []
    for idx, perm in enumerate(itertools.permutations(target), start=1):
        tr = str.maketrans({special[i]: perm[i] for i in range(8)})
        converted = [c.translate(tr) for c in chunks]

        try:
            raw = bytes.fromhex("".join(converted))
        except Exception:
            continue

        hit = try_post(raw)
        if hit:
            print("FOUND", dict(zip(special, perm)), hit.decode("ascii", errors="ignore"))
            return

        printable = sum((32 <= b < 127) or b in (9, 10, 13) for b in raw) / len(raw)
        if printable > 0.75:
            best.append((printable, dict(zip(special, perm)), raw[:80]))

        if idx % 5000 == 0:
            print(f"progress {idx}/40320")

    best.sort(reverse=True, key=lambda x: x[0])
    print("not found")
    for score, mapping, sample in best[:10]:
        print(f"score={score:.3f} mapping={mapping} sample={sample!r}")


if __name__ == "__main__":
    main()
