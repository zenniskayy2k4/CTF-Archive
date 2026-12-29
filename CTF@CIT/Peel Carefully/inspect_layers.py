import base64
from collections import Counter
from pathlib import Path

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
REV = {v: k for k, v in MAP.items()}
CUST = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890 ."
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# Canonical from Morse letters
morse_to_dna = {"-": "T", "--.": "G", "-.-.": "C", ".-": "A"}
dna_to_bits = {"A": "00", "C": "10", "G": "01", "T": "11"}
bits_to_dna = {v: k for k, v in dna_to_bits.items()}


def decode_codons(dna: str) -> str:
    return "".join(MAP.get(dna[i:i+3], "") for i in range(0, len(dna)-2, 3))


def b64_old(text: str) -> bytes:
    b64 = "".join(STD[CUST.index(c)] for c in text if c in CUST)
    b64 += "=" * ((4 - len(b64) % 4) % 4)
    return base64.b64decode(b64)


def b64_bit(text: str) -> bytes:
    b64_chars = []
    for c in text:
        codon = REV[c]
        bits = "".join(dna_to_bits[b] for b in codon)
        idx = int(bits, 2)
        b64_chars.append(STD[idx])
    b64 = "".join(b64_chars)
    b64 += "=" * ((4 - len(b64) % 4) % 4)
    return base64.b64decode(b64)


def layer_iter(start_text: str, mode: str, max_layers: int = 12) -> None:
    print(f"\n=== MODE: {mode} ===")
    text = start_text
    for layer in range(1, max_layers + 1):
        try:
            if mode == "old":
                raw = b64_old(text)
            else:
                raw = b64_bit(text)
        except Exception as exc:
            print(f"layer {layer}: decode error -> {exc}")
            break

        printable = sum((32 <= b < 127) or b in (9, 10, 13) for b in raw) / max(1, len(raw))
        print(f"layer {layer}: raw_len={len(raw)} printable={printable:.3f} sample={raw[:24]!r}")

        # Next text via bytes->bits->DNA->codons
        bits = "".join(f"{b:08b}" for b in raw)
        dna = "".join(bits_to_dna.get(bits[i:i+2], "") for i in range(0, len(bits)-1, 2))
        text = decode_codons(dna)

        sset = "".join(sorted(set(text)))
        print(f"          text_len={len(text)} uniq={len(set(text))} chars={sset}")
        print(f"          text_sample={text[:120]}")


def main() -> None:
    tokens = Path("challenge.txt").read_text(encoding="utf-8").split()
    dna0 = "".join(morse_to_dna[t] for t in tokens)
    text0 = decode_codons(dna0)
    print("text0_len", len(text0), "uniq", len(set(text0)), "chars", "".join(sorted(set(text0))))
    print("text0_sample", text0[:180])

    layer_iter(text0, "old")
    layer_iter(text0, "bit")


if __name__ == "__main__":
    main()
