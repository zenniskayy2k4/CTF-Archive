import hashlib
from Crypto.Cipher import AES, ChaCha20_Poly1305, ChaCha20, Salsa20
from Crypto.Util.number import long_to_bytes

sealed_flag = bytes.fromhex("a199fb310f8573dc23a13063498e795d7c6fcb237239235d0cff500620cd3ebcd52b6eb917b12fbc645885c0952a8c")
q = 39624564908008070534493587674237819694855822882032959037438801231544616740249

R = 35846732374285756814145345733669969892882069397565595455519102146417303344106
P0 = 5124886319766929490823736822306813210212144440791132847435058066766338761487

# Xây dựng các nguyên liệu tạo khóa (Materials)
materials = [P0, R, (P0 * R) % q, (P0 + R) % q, (P0 ^ R)]

keys = []
for val in materials:
    for endian in ['big', 'little']:
        b32 = val.to_bytes(32, endian)
        b_raw = val.to_bytes((val.bit_length() + 7) // 8, endian)
        
        keys.extend([
            b32, b_raw,
            b32[:16], b32[:24],
            hashlib.sha256(b32).digest(),
            hashlib.sha256(b_raw).digest(),
            hashlib.sha256(str(val).encode()).digest(),
            hashlib.sha256(hex(val)[2:].encode()).digest()
        ])

valid_keys = list(set([k for k in keys if len(k) in [16, 24, 32]]))

# Xây dựng các Nonce/IV khả thi
nonces = [b'', sealed_flag[:8], sealed_flag[:12], sealed_flag[:16], sealed_flag[:24]]
for k in keys:
    nonces.extend([k[:8], k[:12], k[:16], k[:24]])
valid_nonces = list(set(nonces))

def verify(pt, info):
    if b'0xV' in pt or b'0xv' in pt.lower() or b'{' in pt:
        # Lọc rác: Phải có ít nhất 80% là ASCII đọc được
        printable = sum(1 for c in pt if 32 <= c <= 126)
        if printable >= len(pt) * 0.8:
            print(f"\n🎉 FLAG TÌM THẤY [{info}]:")
            print(f"👉 {pt.decode(errors='ignore')}\n")
            return True
    return False

print("[*] Đang khởi chạy Hệ thống Quét Tối Thượng (Ultimate Decryptor)...")

# 1. Test giải mã bằng XOR Stream
for k in set(keys):
    if len(k) == 0: continue
    pt = bytes(sealed_flag[i] ^ k[i % len(k)] for i in range(len(sealed_flag)))
    if verify(pt, "XOR Stream Cipher"): exit()

# 2. Test giải mã bằng các thuật toán hiện đại
for k in valid_keys:
    for n in valid_nonces:
        # Chuẩn bị Ciphertext và Tag cho dòng AEAD
        if sealed_flag.startswith(n) and len(n) > 0 and len(sealed_flag) > len(n) + 16:
            ct = sealed_flag[len(n):-16]
            tag = sealed_flag[-16:]
        elif len(sealed_flag) > 16:
            ct = sealed_flag[:-16]
            tag = sealed_flag[-16:]
        else:
            ct = b''
            tag = b''
            
        if len(ct) > 0:
            # Thử AES-GCM
            try:
                pt = AES.new(k, AES.MODE_GCM, nonce=n).decrypt_and_verify(ct, tag)
                if verify(pt, "AES-GCM"): exit()
            except: pass

            # Thử ChaCha20-Poly1305
            if len(k) == 32 and len(n) in [8, 12, 24]:
                try:
                    pt = ChaCha20_Poly1305.new(key=k, nonce=n).decrypt_and_verify(ct, tag)
                    if verify(pt, "ChaCha20-Poly1305"): exit()
                except: pass

        # Chuẩn bị cho các dòng Stream Ciphers không có MAC Tag
        rem_ct = sealed_flag[len(n):] if sealed_flag.startswith(n) else sealed_flag
        if len(rem_ct) > 0:
            if len(n) == 16:
                try:
                    pt = AES.new(k, AES.MODE_CFB, iv=n).decrypt(rem_ct)
                    if verify(pt, "AES-CFB"): exit()
                except: pass
                try:
                    pt = AES.new(k, AES.MODE_OFB, iv=n).decrypt(rem_ct)
                    if verify(pt, "AES-OFB"): exit()
                except: pass
                try:
                    pt = AES.new(k, AES.MODE_CTR, nonce=b'', initial_value=n).decrypt(rem_ct)
                    if verify(pt, "AES-CTR"): exit()
                except: pass
                
            if len(k) == 32 and len(n) in [8, 12, 24]:
                try:
                    pt = ChaCha20.new(key=k, nonce=n).decrypt(rem_ct)
                    if verify(pt, "ChaCha20"): exit()
                except: pass
                
                try:
                    pt = Salsa20.new(key=k, nonce=n[:8]).decrypt(rem_ct)
                    if verify(pt, "Salsa20"): exit()
                except: pass

print("[*] Quét hoàn tất. Nếu có cờ, nó đã hiện ở phía trên!")