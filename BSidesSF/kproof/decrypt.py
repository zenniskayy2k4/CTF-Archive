from pwn import *
import base64
from Crypto.Cipher import AES
import hashlib
import sys

# 1. Đọc 128 dòng Ciphertext
try:
    with open("ciphertexts.txt", "r") as f:
        ciphertexts = [line.strip() for line in f.readlines() if line.startswith('0x')]
except FileNotFoundError:
    print("[-] Lỗi: Không tìm thấy file ciphertexts.txt")
    sys.exit()

assert len(ciphertexts) == 128, f"Bạn phải có đủ 128 dòng (hiện tại có {len(ciphertexts)} dòng). Hãy kiểm tra lại file!"

# 2. Chuẩn bị Payload 
dummy_iv = b'\x00' * 16
dummy_ct = b'\x00' * 16
dummy_b64 = base64.b64encode(dummy_ct).decode()

# Tính trước 2 mã Hash do Server trả về (AES Decrypt)
cipher0 = AES.new(b'\x00' * 16, AES.MODE_CBC, dummy_iv)
hash0 = hashlib.sha256(cipher0.decrypt(dummy_ct)).hexdigest()

cipher1 = AES.new(b'\xff' * 16, AES.MODE_CBC, dummy_iv)
hash1 = hashlib.sha256(cipher1.decrypt(dummy_ct)).hexdigest()

recovered_key_bits = ""

print(f"[*] Hash0 (Nếu Bit = 0): {hash0}")
print(f"[*] Hash1 (Nếu Bit = 1): {hash1}")
print("[*] Đang vét cạn 128 bits AES Key. Vui lòng đợi...\n")

# 3. Khai thác Oracle
for i, c in enumerate(ciphertexts):
    # level='error' để ẩn các log [DEBUG] rối mắt của pwntools
    r = remote('kproof-f5de3a0e.challenges.bsidessf.net', 3649, level='error')
    
    r.sendlineafter(b'kproof> ', b'submit-k')
    r.sendlineafter(b'description', b'test')
    
    r.recvuntil(b'key> ')
    for _ in range(128):
        r.sendline(c.encode())
        
    r.sendlineafter(b'IV', dummy_iv.hex().encode())
    r.sendlineafter(b'Length', b'16')
    r.sendlineafter(b'File', dummy_b64.encode())
    r.sendline(b'') # Dòng trống để kết thúc
    
    r.recvuntil(b'with hash')
    r.recvline() # Bỏ qua phần \r\n
    returned_hash = r.recv(64).decode()
    r.close()
    
    if returned_hash == hash0:
        recovered_key_bits += "0"
        print(f"[+] Bit {i:03d} là: 0")
    elif returned_hash == hash1:
        recovered_key_bits += "1"
        print(f"[+] Bit {i:03d} là: 1")
    else:
        print(f"[-] Bit {i:03d} LỖI! Server trả về mã Hash lạ: {returned_hash}")
        recovered_key_bits += "0" # Mặc định fallback

# 4. Khôi phục và giải mã ảnh
print(f"\n[*] 128 Bits tìm được: {recovered_key_bits}")
try:
    aes_key = int(recovered_key_bits, 2).to_bytes(16, 'big')
    print(f"[+] Khôi phục thành công AES Key: {aes_key.hex()}")

    # IV từ PCAP
    iv = bytes.fromhex("35411baed184ad9d9890a89077f732cc")
    with open("enc_base64.txt", "r") as f:
        ct_b64 = f.read().replace('\n', '').strip()
    ct = base64.b64decode(ct_b64)

    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    flag_jpg = cipher.decrypt(ct)

    with open("flag.jpg", "wb") as f:
        f.write(flag_jpg)
    print("[SUCCESS] Đã lưu thành công file ảnh 'flag.jpg'!")
except Exception as e:
    print(f"[-] Lỗi ở bước giải mã ảnh: {e}")