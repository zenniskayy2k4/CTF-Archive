import base64
import string
from Crypto.Cipher import AES, ChaCha20, ARC4
from itertools import cycle

# Các fragments từ memory
stage1_b64 = "T6ucYf2aZ4VlxcLDROZCxEa7QzrlwjhGYeVmHR/9eDF906DzUJAh0pLR81CT0SOTId6SYZM1Ujx8ZHxktuWOvv5yzh6+Er7Gcp5erk6ecneOxSuXcwFngllVab1ZeVVpPue3VZJtN3bRFM4="
stage2_hex = "74fe70772ea8ac1fe4150f1bbb65ec29c5da9438bd670c8bc351695209152d8fc77c415ffc1a3a5f605db8c4"
stage3_b64 = "ycPpCTiLimLndIK7wt3mhLFH0CSDx/Q="

ciphertext = base64.b64decode(stage1_b64)
handoff_key = bytes.fromhex(stage2_hex)
route_mask = base64.b64decode(stage3_b64) # 24 bytes

# Bao phủ mọi cách hiểu của gợi ý "mutex before wellness"
raw_strings = [
    "mutex before wellness",
    "mutexwellness",
    "mutex_wellness",
    "mutex",
    "wellness",
    "PowerShell fallback disabled;",
    "helper queue pinned to macrodata relay with stale clipboard residue nearby"
]

xor_candidates = [(b"", "Không XOR")]
for s in raw_strings:
    xor_candidates.append((s.encode('utf-8'), f"UTF-8: {s}"))
    xor_candidates.append((s.encode('utf-16le'), f"UTF-16LE: {s}"))

# Đưa JA3 và Route Mask vào làm khóa XOR tiềm năng
xor_candidates.append((bytes.fromhex("72a589da586844d7f0818ce684948eea"), "JA3 Fingerprint"))
xor_candidates.append((route_mask, "Route Mask Bytes"))

def xor_data(data, key):
    if not key: return data
    return bytes(a ^ b for a, b in zip(data, cycle(key)))

def is_valid_payload(text_bytes):
    cleaned = text_bytes.replace(b'\x00', b'')
    if not cleaned: return False
    
    # Ưu tiên cực cao nếu thấy dấu hiệu của Flag hoặc JSON
    lower_cleaned = cleaned.lower()
    if b"lumon{" in lower_cleaned or b"flag{" in lower_cleaned or b'{"' in cleaned:
        return True
        
    printable = set(string.printable.encode('ascii'))
    count = sum(1 for b in cleaned if b in printable)
    return count > len(cleaned) * 0.85 

def solve():
    print("[*] Đang khởi chạy Module giải mã toàn diện V4...")
    
    for xk, desc in xor_candidates:
        hk = xor_data(handoff_key, xk)
        
        # Các cấu trúc Khóa
        configs = [
            {"name": "Key[32] + Nonce[12]", "key": hk[:32], "nonce": hk[32:]},
            {"name": "Nonce[12] + Key[32]", "key": hk[12:], "nonce": hk[:12]},
            {"name": "Full 44-byte Key (RC4 Mode)", "key": hk, "nonce": b""}
        ]
        
        for config in configs:
            key = config["key"]
            nonce = config["nonce"]
            
            for cipher_name in ["AES-CTR", "ChaCha20", "RC4"]:
                # Bỏ qua nếu RC4 nhưng lại dùng cấu trúc chia key/nonce (RC4 nhận toàn bộ key)
                if cipher_name == "RC4" and nonce != b"":
                    continue
                # Bỏ qua nếu AES/ChaCha nhưng cấu hình là Full 44-byte
                if cipher_name != "RC4" and nonce == b"":
                    continue
                    
                try:
                    if cipher_name == "AES-CTR":
                        cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
                        cipher2 = AES.new(key, AES.MODE_CTR, nonce=nonce)
                    elif cipher_name == "ChaCha20":
                        cipher = ChaCha20.new(key=key, nonce=nonce)
                        cipher2 = ChaCha20.new(key=key, nonce=nonce)
                    elif cipher_name == "RC4":
                        cipher = ARC4.new(key)
                        cipher2 = ARC4.new(key)
                    
                    # 3 Kịch bản áp dụng Route Mask
                    pt1 = cipher.decrypt(ciphertext)
                    pt2 = cipher2.decrypt(xor_data(ciphertext, route_mask))
                    pt3 = xor_data(pt1, route_mask)

                    for i, pt in enumerate([pt1, pt2, pt3]):
                        if is_valid_payload(pt):
                            print(f"\n[+] BINGO! Đã tìm thấy luồng thực thi hợp lệ:")
                            print(f"  - Thuật toán    : {cipher_name}")
                            print(f"  - Cấu trúc khóa : {config['name']}")
                            print(f"  - Route Mask    : Kịch bản {i+1} (1: Không mask, 2: Mask Ciphertext, 3: Mask Plaintext)")
                            print(f"  - Khóa XOR      : {desc}")
                            print(f"\n[!] RECOVERED SESSION:\n{pt.decode('ascii', errors='ignore')}")
                            return
                except Exception:
                    pass
                    
    print("\n[-] Quét hoàn tất. Vẫn chưa tìm thấy payload hợp lệ.")

if __name__ == "__main__":
    solve()