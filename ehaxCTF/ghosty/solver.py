import struct, json, hashlib, sys
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.backends import default_backend

# ============================================================
# TABLES
# ============================================================
with open('tables.json') as f:
    tables = json.load(f)
MIX_TABLE    = tables['mix_table']
POLICY_TABLE = tables['policy_table']
SCRAMBLE_KEY = tables['scramble_key']

def ror32(x, n):
    x &= 0xFFFFFFFF
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def mix32(a, b):
    a &= 0xFFFFFFFF; b &= 0xFFFFFFFF
    m = MIX_TABLE[(a & 0xFF) ^ (b & 0xFF)]
    x = (a ^ m) & 0xFFFFFFFF
    x ^= ror32(b, 7)
    x ^= MIX_TABLE[(a >> 8) & 0xFF]
    return x & 0xFFFFFFFF

def policy(q):
    q &= 0xFFFFFFFF
    lo = q & 0xFF; hi = (q >> 8) & 0xFF
    p = POLICY_TABLE[lo ^ hi]
    return (q ^ (p << 8)) & 0xFFFFFFFF

def xorshift32(ks):
    ks = (ks ^ ((ks << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
    ks = (ks ^ (ks >> 17)) & 0xFFFFFFFF
    ks = (ks ^ ((ks << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return ks

def scramble_buf(buf, seed):
    ks = (seed ^ 0x5A3C9F11) & 0xFFFFFFFF
    result = bytearray(buf)
    for i in range(len(result)):
        ki = SCRAMBLE_KEY[ks & 0x1F]
        result[i] ^= ki
        ks = xorshift32(ks)
    return result

# ============================================================
# TÍNH uVar7, uVar8, IKM
# ============================================================
SALT = 0x13371337
GOLDEN = [0x9e3779b9, 0x3c6ef372, 0xdaa66d2b, 0x78dde6e4,
          0x1715609d, 0xb54cda56, 0x5384540f, 0xf1bbcdc8,
          0x8ff34781, 0x2e2ac13a, 0xcc623af3, 0x6a99b4ac,
          0x08d12e65, 0xa708a81e, 0x454021d7]

uVar7 = mix32(SALT ^ 0xcafebabe, SALT)
uVar7 = mix32(uVar7, 0)
for i, gc in enumerate(GOLDEN):
    uVar7 = mix32(uVar7, SALT ^ (i + 1))
    uVar7 = mix32(uVar7, gc)

uVar8 = policy(uVar7)
print(f"[+] uVar7 = 0x{uVar7:08X}")
print(f"[+] uVar8 = 0x{uVar8:08X}")

# 16-byte buffer: uVar7_bytes * 4 (verified từ CONCAT17 analysis)
uVar7_b = struct.pack('<I', uVar7)
buf16 = bytearray(uVar7_b * 4)
buf16s = scramble_buf(buf16, SALT ^ uVar8)
print(f"[+] buf16_scrambled = {buf16s.hex()}")

IKM = struct.pack('<I', SALT) + struct.pack('<I', uVar7) + struct.pack('<I', uVar8) + bytes(buf16s)
print(f"[+] IKM = {IKM.hex()}")

# ============================================================
# CONSTANTS EXTRACTED
# ============================================================
HKDF_SALT = bytes.fromhex('6366672d76312d73656564')  # cfg-v1-seed
HKDF_INFO = bytes.fromhex('6b64662d61')              # kdf-a
# 0x1050e0 → dùng cho first  16 bytes của OKM (local_148)
XOR_CONST_0x50e0 = bytes.fromhex('b37a4f289ce1560df42b8e731ac59047')
# 0x104fa0 → dùng cho second 16 bytes của OKM (local_138)
XOR_CONST_0x4fa0 = bytes.fromhex('d63f8215eb69a43807cc5b91e2741da0')

# ============================================================
# TÍNH K1 (FIX: đúng thứ tự XOR)
# ============================================================
def compute_k1():
    # HKDF Extract
    h = crypto_hmac.HMAC(HKDF_SALT, hashes.SHA256(), backend=default_backend())
    h.update(IKM)
    prk = h.finalize()
    print(f"[+] PRK = {prk.hex()}")
    
    # HKDF Expand
    exp = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=HKDF_INFO, backend=default_backend())
    okm = bytearray(exp.derive(prk))
    print(f"[+] OKM = {okm.hex()}")
    
    # XOR: first 16 bytes ^ xor_const @ 0x1050e0, second 16 bytes ^ xor_const @ 0x104fa0
    for i in range(16):
        okm[i]    ^= XOR_CONST_0x50e0[i]  # local_148 ^ DAT_001050e0
        okm[16+i] ^= XOR_CONST_0x4fa0[i]  # local_138 ^ DAT_00104fa0
    
    print(f"[+] K1  = {bytes(okm).hex()}")
    return bytes(okm)

K1 = compute_k1()

# ============================================================
# XCHACHA20-POLY1305 DECRYPT
# ============================================================
def hchacha20(key, nonce16):
    SIGMA = b'expand 32-byte k'
    state = list(struct.unpack('<16I', SIGMA + key + nonce16))
    def qr(s, a, b, c, d):
        s[a] = (s[a]+s[b])&0xFFFFFFFF; s[d]^=s[a]; s[d]=ror32(s[d],32-16)
        s[c] = (s[c]+s[d])&0xFFFFFFFF; s[b]^=s[c]; s[b]=ror32(s[b],32-12)
        s[a] = (s[a]+s[b])&0xFFFFFFFF; s[d]^=s[a]; s[d]=ror32(s[d],32-8)
        s[c] = (s[c]+s[d])&0xFFFFFFFF; s[b]^=s[c]; s[b]=ror32(s[b],32-7)
    s = state[:]
    for _ in range(10):
        qr(s,0,4,8,12); qr(s,1,5,9,13); qr(s,2,6,10,14); qr(s,3,7,11,15)
        qr(s,0,5,10,15); qr(s,1,6,11,12); qr(s,2,7,8,13); qr(s,3,4,9,14)
    return struct.pack('<8I', s[0],s[1],s[2],s[3],s[12],s[13],s[14],s[15])

def xchacha20poly1305_decrypt(key, blob):
    # blob layout: magic(4) + version(4) + nonce(24) + ct+tag
    magic   = blob[:4]
    version = struct.unpack('<I', blob[4:8])[0]
    nonce24 = blob[8:32]
    ct_tag  = blob[32:]
    print(f"    magic={magic}, version={version}, nonce={nonce24.hex()}, ct_tag_len={len(ct_tag)}")
    
    subkey   = hchacha20(key, nonce24[:16])
    new_nonce = b'\x00\x00\x00\x00' + nonce24[16:]
    
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    cipher = ChaCha20Poly1305(subkey)
    try:
        return cipher.decrypt(new_nonce, ct_tag, None)
    except Exception as e:
        # Thử với pycryptodome
        try:
            from Crypto.Cipher import ChaCha20_Poly1305
            c2 = ChaCha20_Poly1305.new(key=key, nonce=nonce24)
            tag = ct_tag[-16:]
            ct  = ct_tag[:-16]
            return c2.decrypt_and_verify(ct, tag)
        except Exception as e2:
            print(f"    decrypt fail: {e} / {e2}")
            return None

# ============================================================
# LOAD STAGE2
# ============================================================
def load_blob(path, size):
    with open(path, 'rb') as f:
        return f.read(size)

stage2_enc = load_blob('tables.json', 0)  # placeholder
# Đọc từ extract_binary output
import os
if os.path.exists('stage2_enc.bin'):
    with open('stage2_enc.bin','rb') as f: stage2_enc = f.read()
    print(f"\n[+] Decrypting stage2 ({len(stage2_enc)} bytes)...")
    stage2 = xchacha20poly1305_decrypt(K1, stage2_enc)
    if stage2:
        with open('stage2.so','wb') as f: f.write(stage2)
        print(f"[!!!] Stage2 DECRYPTED! {len(stage2)} bytes → stage2.so")
    else:
        print("[-] Stage2 decrypt FAILED. K1 sai?")
else:
    print("\n[!] stage2_enc.bin không tìm thấy. Chạy extract_binary.py trước!")

# ============================================================
# K2 VÀ DECRYPT FLAG
# ============================================================
print("\n[+] Tính K2 candidates và thử decrypt flag...")
flag_enc = None
if os.path.exists('flag_enc.bin'):
    with open('flag_enc.bin','rb') as f: flag_enc = f.read()

if flag_enc:
    # derive_k_final: SHA256 (hay SHA3?) của zeros32 + "ctx-final-a"
    # Nhưng thực ra cần biết hash nào Rust dùng trong derive_k_final
    # Thường trong Rust crypto ecosystem: SHA2-256
    zeros = b'\x00' * 32
    ctx   = b'ctx-final-a'
    
    for name, fn in [
        ('sha256',   lambda: hashlib.sha256(zeros + ctx).digest()),
        ('sha3_256', lambda: hashlib.sha3_256(zeros + ctx).digest()),
        ('sha256_double', lambda: hashlib.sha256(hashlib.sha256(zeros + ctx).digest()).digest()),
        # derive_k_final thực ra làm: hash.update(K_from_stage2).update("ctx-final-a") 
        # nếu stage2 set buffer = 0 thì K_from_stage2 = zeros
    ]:
        k2 = fn()
        print(f"\n  [K2={name}] {k2.hex()}")
        result = xchacha20poly1305_decrypt(k2, flag_enc)
        if result:
            print(f"  [!!!] FLAG: {result}")
            try: print(f"  [!!!] FLAG text: {result.decode()}")
            except: pass
else:
    print("[!] flag_enc.bin không tìm thấy.")