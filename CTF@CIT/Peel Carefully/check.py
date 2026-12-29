import base64
import string
from itertools import permutations

with open('challenge.txt', 'r') as f:
    data = f.read().strip()

morse_table = {'.-': 'A', '-': 'T', '--.': 'G', '-.-.': 'C'}
dna = ''.join(morse_table[word] for word in data.split())
codons = [dna[i:i+3] for i in range(0, len(dna), 3) if len(dna[i:i+3]) == 3]

base64_chars = string.ascii_uppercase + string.ascii_lowercase + string.digits + '+/'
nucleotides = ['A', 'C', 'G', 'T']
values = [0, 1, 2, 3]
perms = list(permutations(values))

for perm in perms:
    mapping = dict(zip(nucleotides, perm))
    try:
        b64_str = ''.join(base64_chars[mapping[c[0]]*16 + mapping[c[1]]*4 + mapping[c[2]]] for c in codons)
        padding = 4 - (len(b64_str) % 4)
        if padding != 4:
            b64_str += '=' * padding
        decoded = base64.b64decode(b64_str)

        # Kiểm tra text
        try:
            text = decoded.decode('utf-8')
            if 'CIT' in text:
                print(f"\n[+] Found flag with mapping {mapping}:\n{text}\n")
                break
        except UnicodeDecodeError:
            if b'CIT' in decoded:
                print(f"\n[+] Found 'CIT' in bytes with mapping {mapping}: {decoded[:50]}\n")
                with open('flag.bin', 'wb') as f:
                    f.write(decoded)
                break
    except:
        continue