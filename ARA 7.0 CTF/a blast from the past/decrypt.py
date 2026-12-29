import hashlib
from Crypto.Cipher import ChaCha20

# 1. Dữ liệu đã dump và giải mã từ trước
enc_buffer = b'/***G.G0()#"5G0/"5"G7&534GVG&)#GUG.4III'
buffer = bytes([c ^ 0x67 for c in enc_buffer]) # Giải mã ra "HMMM I WONDER WHERE..."
print(f"[*] Buffer đã giải mã: {buffer.decode()}")

# 71 bytes Ciphertext của payload
ciphertext = bytes([
    0x8C, 0x40, 0x8B, 0x75, 0x8A, 0xE9, 0x6F, 0xC4, 0x79, 0xF4, 0x10, 0xED, 0x11, 0xA8, 0xCB, 0xCD,
    0x4E, 0x43, 0x70, 0x39, 0xA1, 0xBE, 0x34, 0xA7, 0xC1, 0x03, 0xDC, 0x62, 0x9A, 0x35, 0x5F, 0x7C,
    0xC0, 0x85, 0xE8, 0x3C, 0x88, 0x34, 0x3C, 0x22, 0x45, 0xBC, 0x23, 0x7B, 0x2F, 0x50, 0x50, 0xE2,
    0xF8, 0xCA, 0x78, 0xFF, 0x3B, 0x36, 0xBF, 0x96, 0xD8, 0xDF, 0x58, 0x2E, 0xB1, 0x5F, 0xE9, 0xB1,
    0x95, 0x00, 0x1A, 0x0E, 0x96, 0x2E, 0x8C
])

# Tạo Nonce 
nonce = bytes([c ^ 0xCD for c in b"this-a-nonce"])

# 2. Chuỗi khả nghi nhất trong file strings.txt
suspicious_string = b"ARA7XTEAKEY12345F"

print("[*] Đang Brute-force tìm cách chia Part 1 và Part 2...")

# Input 1 có độ dài tối đa 9 ký tự. Ta sẽ thử cắt chuỗi từ index 1 đến 9.
for i in range(1, 10):
    part1 = suspicious_string[:i]
    part2 = suspicious_string[i:]
    
    # Sinh hash làm key
    to_hash = part1 + b"|" + part2 + b"|" + buffer
    key = hashlib.sha256(to_hash).digest()
    
    # Giải mã thử
    cipher = ChaCha20.new(key=key, nonce=nonce)
    plaintext = cipher.decrypt(ciphertext)
    
    # Kiểm tra xem kết quả có chứa định dạng flag quen thuộc không
    # (Thường là 'ARA7{' hoặc các ký tự ASCII đọc được)
    if b"ARA" in plaintext or b"{" in plaintext:
        print("\n[+] BINGO! TÌM THẤY KEY ĐÚNG!")
        print(f"[-] Vị trí cắt: {i}")
        print(f"[-] Part 1 (Input 1): {part1.decode()}")
        print(f"[-] Part 2 (Input 2): {part2.decode()}")
        print(f"[-] Flag thu được: {plaintext.decode(errors='ignore')}")
        break
else:
    print("[-] Không tìm thấy cách cắt phù hợp với chuỗi này. Cần tìm chuỗi khác!")