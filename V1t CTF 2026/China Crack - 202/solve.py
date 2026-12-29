import zlib

cipher_flag = bytes.fromhex("72901442adade9c53b7cb386eeb8b6765d42dbc58ec6d442e77057b7d5d2724afc2f4e232df02f9ff050")
leak1 = [123, 38, 92, 78, 207, 178, 116, 75, 141, 163]
leak2 = [4226, 36575, 42265, 42988, 32134, 53660, 36202, 48971, 61905, 20150, 45745]
leak3 = [10, 18, 13, 17, 17, 19, 14, 13, 18, 16, 15]
partial_crc = 0x32c29a97

def solve_word(target_leak2, target_leak3):
    solutions = []
    for l16 in range(0x10000):
        prod_low16 = (l16 * 0x45d9f3b) & 0xFFFF
        h16 = prod_low16 ^ target_leak2
        w = (h16 << 16) | l16
        if bin(w).count('1') == target_leak3:
            solutions.append(w)
    return solutions

all_candidates = [solve_word(leak2[i], leak3[i]) for i in range(11)]

flag_prefix = b"V1T{"
ks0 = int.from_bytes(bytes(a^b for a,b in zip(cipher_flag[0:4], flag_prefix)), 'big')

def words_to_keystream(words_list, n_bytes):
    return b"".join(w.to_bytes(4, 'big') for w in words_list)[:n_bytes]

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def is_printable(b):
    return all(32 <= x < 127 for x in b)

current_chains = [[ks0]]

for step in range(10):
    target_leak1 = leak1[step]
    next_candidates = all_candidates[step + 1]
    
    new_chains = []
    for chain in current_chains:
        w_prev = chain[-1]
        for w_next in next_candidates:
            if ((w_prev ^ w_next) * 0x9e3779b1 >> 24) & 0xFF == target_leak1:
                new_chain = chain + [w_next]
                
                if len(new_chain) == 4:
                    ks = words_to_keystream(new_chain, 16)
                    flag_part = xor(cipher_flag[:16], ks)
                    if zlib.crc32(flag_part) != partial_crc:
                        continue
                    if not is_printable(flag_part):
                        continue
                
                n_bytes_decrypted = len(new_chain) * 4
                if n_bytes_decrypted <= len(cipher_flag):
                    ks_partial = words_to_keystream(new_chain, min(n_bytes_decrypted, len(cipher_flag)))
                    flag_partial = xor(cipher_flag[:len(ks_partial)], ks_partial)
                    if not is_printable(flag_partial):
                        continue
                
                new_chains.append(new_chain)
    
    current_chains = new_chains

print(f"Total valid chains: {len(current_chains)}")
print("\nAll decoded flags:")

for chain in current_chains:
    ks = words_to_keystream(chain, len(cipher_flag))
    flag = xor(cipher_flag, ks)
    print(f"  {flag}")

# Filter: flag must end with '}'
valid = []
for chain in current_chains:
    ks = words_to_keystream(chain, len(cipher_flag))
    flag = xor(cipher_flag, ks)
    if flag.endswith(b'}'):
        valid.append(flag)

print(f"\nFlags ending with '}}': {len(valid)}")
for f in valid:
    print(f"  {f}")