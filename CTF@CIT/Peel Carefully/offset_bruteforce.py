import base64
import itertools
import re
from pathlib import Path

MAPPING = {
    'AAA':'a','AAC':'b','AAG':'c','AAT':'d','ACA':'e','ACC':'f','ACG':'g','ACT':'h',
    'AGA':'i','AGC':'j','AGG':'k','AGT':'l','ATA':'m','ATC':'n','ATG':'o','ATT':'p',
    'CAA':'q','CAC':'r','CAG':'s','CAT':'t','CCA':'u','CCC':'v','CCG':'w','CCT':'x',
    'CGA':'y','CGC':'z','CGG':'A','CGT':'B','CTA':'C','CTC':'D','CTG':'E','CTT':'F',
    'GAA':'G','GAC':'H','GAG':'I','GAT':'J','GCA':'K','GCC':'L','GCG':'M','GCT':'N',
    'GGA':'O','GGC':'P','GGG':'Q','GGT':'R','GTA':'S','GTC':'T','GTG':'U','GTT':'V',
    'TAA':'W','TAC':'X','TAG':'Y','TAT':'Z','TCA':'1','TCC':'2','TCG':'3','TCT':'4',
    'TGA':'5','TGC':'6','TGG':'7','TGT':'8','TTA':'9','TTC':'0','TTG':' ','TTT':'.'
}
REV = {v: k for k, v in MAPPING.items()}
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
FLAG_RE = re.compile(rb"CIT\{.*?\}")


def decode_codons(dna: str, offset: int) -> str:
    return "".join(MAPPING.get(dna[i:i+3], "") for i in range(offset, len(dna) - 2, 3))


def build_char_to_std(dna_to_bits: dict[str, str]) -> dict[str, str]:
    out = {}
    for ch, codon in REV.items():
        bits6 = "".join(dna_to_bits[b] for b in codon)
        out[ch] = STD[int(bits6, 2)]
    return out


def text_to_raw(text: str, c2s: dict[str, str]) -> bytes | None:
    try:
        b64 = "".join(c2s[c] for c in text)
    except KeyError:
        return None
    b64 += "=" * ((4 - len(b64) % 4) % 4)
    try:
        return base64.b64decode(b64)
    except Exception:
        return None


def main() -> None:
    toks = Path("challenge.txt").read_text(encoding="utf-8").split()
    syms = sorted(set(toks))

    for mp in itertools.permutations("ACGT"):
        morse_to_dna = dict(zip(syms, mp))
        dna0 = "".join(morse_to_dna[t] for t in toks)

        for bp in itertools.permutations(["00", "01", "10", "11"]):
            dna_to_bits = dict(zip("ACGT", bp))
            bits_to_dna = {v: k for k, v in dna_to_bits.items()}
            c2s = build_char_to_std(dna_to_bits)

            for off0 in (0, 1, 2):
                text = decode_codons(dna0, off0)

                for off_loop in (0, 1, 2):
                    cur = text
                    for layer in range(1, 220):
                        raw = text_to_raw(cur, c2s)
                        if raw is None:
                            break

                        m = FLAG_RE.search(raw)
                        if m:
                            print("FOUND")
                            print("morse_to_dna", morse_to_dna)
                            print("dna_to_bits", dna_to_bits)
                            print("off0", off0, "off_loop", off_loop, "layer", layer)
                            print(m.group(0).decode("ascii", errors="ignore"))
                            return

                        bits = "".join(f"{b:08b}" for b in raw)
                        dna = "".join(bits_to_dna.get(bits[i:i+2], "") for i in range(0, len(bits) - 1, 2))
                        cur = decode_codons(dna, off_loop)
                        if not cur:
                            break

    print("not found")


if __name__ == "__main__":
    main()
