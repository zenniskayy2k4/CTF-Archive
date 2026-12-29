import zlib
import base64

print("--- BƯỚC 1: TRÍCH XUẤT CÁC MẢNH GHÉP (FRAGMENTS) ---")

# 1. Base Fragment
base_b64 = "eJyzsirJS81NTyxK000tTkwCACthBZE="
base_frag = zlib.decompress(base64.b64decode(base_b64)).decode()
print("[+] Base Fragment   :", base_frag)

# 2. Native Fragment
chunk = [89,86,67,94,65,82,26,81,69,86,80,90,82,89,67,13,13]
native_frag = "".join(chr(c ^ 0x37) for c in chunk)
print("[+] Native Fragment :", native_frag)

# 3. xxhdpi Fragment (Trích xuất Zlib từ LSB ảnh)
xxhdpi_frag = ""
try:
    from PIL import Image
    img = Image.open("config.xxhdpi/res/drawable-nodpi/oracle_icon.png")
    pixels = list(img.getdata())
    bits = ""
    
    # Rút trích bit cuối (LSB) của R, G, B
    for p in pixels:
        for c in p[:3]:
            bits += str(c & 1)
            
    lsb_bytes = bytearray()
    for i in range(0, len(bits)-7, 8):
        lsb_bytes.append(int(bits[i:i+8], 2))
        
    # Tìm Header Zlib mặc định (0x78 0x9c)
    idx = lsb_bytes.find(b'\x78\x9c')
    if idx != -1:
        xxhdpi_frag = zlib.decompress(lsb_bytes[idx:]).decode('utf-8', errors='ignore')
        print("[+] xxhdpi Fragment (Zlib LSB) :", xxhdpi_frag)
    else:
        # Fallback rà quét chuỗi thông thường
        idx = lsb_bytes.find(b'xxhdpi-fragment')
        if idx != -1:
            xxhdpi_frag = lsb_bytes[idx:idx+17].decode('utf-8', errors='ignore')
            print("[+] xxhdpi Fragment (Raw LSB) :", xxhdpi_frag)
except Exception as e:
    print("[-] Lỗi đọc ảnh LSB:", e)

# Logic dự phòng cuối cùng
if not xxhdpi_frag:
    print("[*] Dùng mảnh dự phòng logic...")
    xxhdpi_frag = "xxhdpi-fragment::"

print("\n--- BƯỚC 2: QUÉT CÁC THUẬT TOÁN MÃ HÓA NATIVE ---")
keys_to_test = [
    (base_frag + native_frag + xxhdpi_frag).encode(),
    (base_frag + native_frag + xxhdpi_frag.replace("::", "")).encode()
]

cipher_hex = "24df6ee3cd8dafcc176f86d974f8b59419ad7eadd01212e84c7d428d5482f3e759590b89ce9b4847fe3ade"
cipher_bytes = bytes.fromhex(cipher_hex)

def oracle_gate(x):
    # Giả lập chính xác toán học số nguyên 32-bit của ngôn ngữ C
    return ((x * 31337) ^ 0x5a17) & 0xFFFFFFFF

def rc4_decrypt(key, cipher):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    res = bytearray()
    i = j = 0
    for byte in cipher:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        res.append(byte ^ S[(S[i] + S[j]) % 256])
    return res

candidates = []
for key in keys_to_test:
    candidates.append(("RC4 chuẩn", rc4_decrypt(key, cipher_bytes)))
    candidates.append(("XOR Trực tiếp", bytearray(c ^ key[i % len(key)] for i, c in enumerate(cipher_bytes))))
    candidates.append(("Oracle XOR Keystream", bytearray(c ^ (oracle_gate(key[i % len(key)]) & 0xFF) for i, c in enumerate(cipher_bytes))))
    
    # LCG 1 (Tiêu chuẩn Native Mobile)
    state = 0
    for b in key: state = oracle_gate(state ^ b)
    res1 = bytearray()
    s = state
    for c in cipher_bytes:
        s = oracle_gate(s)
        res1.append(c ^ (s & 0xFF))
    candidates.append(("Oracle LCG Stream (state^=b)", res1))
    
    # LCG 2 (Biến thể cộng)
    state = 0
    for b in key: state = oracle_gate(state + b)
    res2 = bytearray()
    s = state
    for c in cipher_bytes:
        s = oracle_gate(s)
        res2.append(c ^ (s & 0xFF))
    candidates.append(("Oracle LCG Stream (state+=b)", res2))

found = False
for name, candidate in candidates:
    text = candidate.decode('utf-8', errors='ignore')
    # Bắt buộc check format cờ cứng
    if "0xV01D{" in text or "FLAG{" in text or "void{" in text.lower():
        print(f"\n[+] THÀNH CÔNG! Kịch bản: {name}")
        print(f"🚀 FLAG LÀ: {text}")
        found = True
        break

if not found:
    print("\n[-] Chưa tìm thấy Flag. In thử các kết quả đầu tiên (Safe Print):")
    for name, candidate in candidates[:5]:
        safe_text = ''.join(chr(c) if 32 <= c <= 126 else '.' for c in candidate)
        print(f"[{name}] -> {safe_text}")