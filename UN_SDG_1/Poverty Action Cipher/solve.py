import codecs
import re

# Bản mã gốc từ đề bài
raw_ct = "RAQVAT CBIREGL VA NYY VGF SBEZF RIRELJURER ERZNVAF GUR TERNGRFG TYBONY PUNYYRATR SNPVAT GUR JBEYQ GBQNL NAQ NA VAQVFCRAFNOYR ERDHVERZRAG SBE FHFGNVANOYR QRIRYBCZRAG. FGNTR2: TDZNDZJ EA TLG NFCVG BZOYWN BS AUFDYTTDUYQG. PE KRPTBX TCGE DJ HNZ CTBG UE GKQJ WXHDTO. IOTGZ3NPN: 1v295y35bxgqr4aw1a5w5h29l1rzu0e41v5h4p3uv3t9a7aj065m583uv7vcw4k5135m4u34wtbxh9ps7a3x4834a7w5g2p11q295w51u7b5y5lo08343u25wwa3v0ll1u355v51t1a4wiqr0w223051t5bzhlu619413z1397w8cy90664j7o42s18zv7cv684i7l40sy8wc49a6h4l2747938u939y6v1e2a"

def vigenere_decrypt(ciphertext, key):
    plaintext = []
    key_idx = 0
    for char in ciphertext:
        if char.isalpha():
            is_upper = char.isupper()
            c_val = ord(char.lower()) - ord('a')
            k_val = ord(key[key_idx % len(key)].lower()) - ord('a')
            p_val = (c_val - k_val) % 26
            p_char = chr(p_val + ord('a'))
            plaintext.append(p_char.upper() if is_upper else p_char)
            key_idx += 1
        else:
            plaintext.append(char)
    return "".join(plaintext)

print("[*] Đang lột Lớp 1 (ROT13)...")
step1 = codecs.decode(raw_ct, 'rot_13')

print("[*] Đang lột Lớp 2 (Vigenère)...")
parts = step1.split("STAGE2: ")
stage2_cipher = parts[1]
stage2_plain = vigenere_decrypt(stage2_cipher, "DIGNITY")

parts2 = stage2_plain.split("STAGE3HEX: ")
stage3_hex = parts2[1].strip()
stage3_bytes = bytes.fromhex(stage3_hex)

print("[*] Đang giải mã Lớp 3 bằng Khóa Toán Học Tuyệt Đối...")

# Khóa 8-byte chuẩn xác 100% (Tính toán thủ công từ Known-Plaintext)
key = bytes.fromhex("5f7b1e71f5ecf5a9")

# Giải mã toàn bộ bản rõ
full_dec = bytearray(len(stage3_bytes))
for i in range(len(stage3_bytes)):
    full_dec[i] = stage3_bytes[i] ^ key[i % 8]

full_text = full_dec.decode('utf-8')
print(f"\n[+] BẢN RÕ HOÀN CHỈNH:\n{'-'*60}\n{full_text.strip()}\n{'-'*60}")

match = re.search(r'PROOF:\s*([a-fA-F0-9]{32})', full_text)
if match:
    print(f"\n✅ MÃ PROOF CODE CỦA BẠN LÀ: {match.group(1)}")
else:
    print("\n[-] Có lỗi xảy ra, không tìm thấy Proof Code.")