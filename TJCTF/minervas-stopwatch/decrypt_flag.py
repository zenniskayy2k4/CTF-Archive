import hashlib
import random
from Crypto.Cipher import AES, ChaCha20, ARC4
from Crypto.Util import Counter

found_d = 0x58286af25b10220cf0f979081becc352de791dabdf90205b84a92537e18a78d1
d_bytes = found_d.to_bytes(32, 'big')
d_little = found_d.to_bytes(32, 'little')
enc = bytes.fromhex("dd2cd0de3cd889b3f09660cd3170ec4b05d6d3831f5edb423f4202b03a05482c73de60")

def is_printable(pt):
    pt_lower = pt.lower()
    # CTF format phổ biến
    if b'tjctf{' in pt_lower or b'ctf{' in pt_lower or b'flag{' in pt_lower:
        return True
    try:
        s = pt.decode('ascii')
        # Nếu ra toàn mã ASCII có thể đọc được thì in ra
        if all(32 <= ord(c) <= 126 for c in s) and len(s) >= 15:
            return True
    except: pass
    return False

def try_print(pt, desc):
    if is_printable(pt):
        print(f"\n[!!!] BINGO - TÌM THẤY FLAG ({desc}):")
        try: print(f"-> {pt.decode('ascii')}\n")
        except: print(f"-> {pt}\n")

print("[*] Đang Vét cạn (Brute-force) toàn diện các cơ chế...")

# Tạo vô số biến thể Key
bases = [
    d_bytes,
    d_little,
    str(found_d).encode(),
    hex(found_d)[2:].encode()
]
keys = []
for b in bases:
    keys.append(b)
    keys.append(hashlib.sha256(b).digest())
    keys.append(hashlib.sha256(b).hexdigest().encode())
    keys.append(hashlib.md5(b).digest())
    keys.append(hashlib.md5(b).hexdigest().encode())
    keys.append(hashlib.sha1(b).digest())
    keys.append(hashlib.sha1(b).hexdigest().encode())
    keys.append(hashlib.sha512(b).digest())

# Tạo các biến thể Nonce/IV
ivs = [
    b'\x00' * 8, b'\x00' * 12, b'\x00' * 16,
    b'00000000', b'0000000000000000',
    d_bytes[:8], d_bytes[:12], d_bytes[:16],
    d_bytes[-8:], d_bytes[-12:], d_bytes[-16:],
    hashlib.sha256(d_bytes).digest()[:8],
    hashlib.sha256(d_bytes).digest()[:12],
    hashlib.sha256(d_bytes).digest()[:16],
]

# 1. Random seeds (Trường hợp rất hay gặp trong Py Cryptography)
for b in [found_d, d_bytes, str(found_d).encode(), hex(found_d)[2:].encode()]:
    random.seed(b)
    try: pad1 = random.randbytes(35)
    except: pad1 = bytes([random.randint(0, 255) for _ in range(35)])
    try_print(bytes(a^b for a,b in zip(enc, pad1)), "random.randbytes XOR")
    
    random.seed(b)
    pad2 = bytes([random.randint(0, 255) for _ in range(35)])
    try_print(bytes(a^b for a,b in zip(enc, pad2)), "random.randint XOR")

# 2. Integer XOR
try_print((int.from_bytes(enc, 'big') ^ found_d).to_bytes(35, 'big'), "Int XOR big")
try_print((int.from_bytes(enc, 'little') ^ found_d).to_bytes(35, 'little'), "Int XOR little")

# 3. Quét Standard Ciphers
for k in keys:
    # A. Phép XOR lặp
    ext_k = (k * 10)[:len(enc)]
    try_print(bytes(a^b for a,b in zip(enc, ext_k)), "XOR with Key")
    
    # B. RC4
    try: try_print(ARC4.new(k).decrypt(enc), "RC4")
    except: pass

    # Chuẩn bị key cho AES / ChaCha
    k16 = k[:16].ljust(16, b'\0')
    k32 = k[:32].ljust(32, b'\0')
    
    for k_test in [k16, k32]:
        if len(k_test) not in [16, 32]: continue

        # C. IN-BAND Nonce/IV (IV đính trong Ciphertext)
        for iv_len in [8, 12, 16]:
            iv = enc[:iv_len]
            ct = enc[iv_len:]
            if not ct: continue
            
            try:
                if iv_len == 16:
                    ctr = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
                    try_print(AES.new(k_test, AES.MODE_CTR, counter=ctr).decrypt(ct), "AES-CTR In-band IV=16")
                    try_print(AES.new(k_test, AES.MODE_CFB, iv=iv).decrypt(ct), "AES-CFB In-band IV=16")
                    try_print(AES.new(k_test, AES.MODE_OFB, iv=iv).decrypt(ct), "AES-OFB In-band IV=16")
                elif iv_len > 0:
                    try_print(AES.new(k_test, AES.MODE_CTR, nonce=iv).decrypt(ct), f"AES-CTR In-band Nonce={iv_len}")
            except: pass
            
            if len(k_test) == 32 and iv_len in [8, 12]:
                try: try_print(ChaCha20.new(key=k_test, nonce=iv).decrypt(ct), f"ChaCha20 In-band Nonce={iv_len}")
                except: pass
                
        # D. OUT-OF-BAND Nonce/IV (Toàn bộ 35 bytes là Ciphertext, IV/Nonce nằm riêng)
        for iv in ivs:
            try:
                if len(iv) == 16:
                    ctr = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
                    try_print(AES.new(k_test, AES.MODE_CTR, counter=ctr).decrypt(enc), "AES-CTR OOB IV=16")
                    try_print(AES.new(k_test, AES.MODE_CFB, iv=iv).decrypt(enc), "AES-CFB OOB IV=16")
                    try_print(AES.new(k_test, AES.MODE_OFB, iv=iv).decrypt(enc), "AES-OFB OOB IV=16")
                elif len(iv) > 0 and len(iv) < 16:
                    try_print(AES.new(k_test, AES.MODE_CTR, nonce=iv).decrypt(enc), f"AES-CTR OOB Nonce={len(iv)}")
            except: pass
            
            if len(k_test) == 32 and len(iv) in [8, 12]:
                try: try_print(ChaCha20.new(key=k_test, nonce=iv).decrypt(enc), f"ChaCha20 OOB Nonce={len(iv)}")
                except: pass

            if len(iv) == 12: # Check AES-GCM
                try: try_print(AES.new(k_test, AES.MODE_GCM, nonce=iv).decrypt_and_verify(enc[:-16], enc[-16:]), "AES-GCM")
                except: pass

        # E. Cực đoan: Dùng d làm Counter
        try:
            ctr = Counter.new(128, initial_value=found_d % (2**128))
            try_print(AES.new(k_test, AES.MODE_CTR, counter=ctr).decrypt(enc), "AES-CTR InitialValue=d")
        except: pass

print("[*] Hoàn tất quá trình quét.")