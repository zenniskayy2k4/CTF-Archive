from pwn import *
from Crypto.Util.number import *

HOST = 'ml4jpbgqpuwympig4eybjoybkz-5000-dino-vault.challenge.cscg.live'
PORT = 443

def get_clean_line(r):
    """Hàm phụ trợ để đọc dòng tiếp theo mà không phải là dòng trống"""
    while True:
        line = r.recvline().strip().decode()
        if line: # Nếu dòng có nội dung thì trả về
            return line

def get_dna_data(r, is_first=False):
    """Lấy Ciphertext (c) và Modulus (n) từ server"""
    if is_first:
        # Chờ menu ban đầu hiện ra hết
        r.sendlineafter(b"4. Exit", b"3")
    else:
        # Chờ câu hỏi tiếp theo
        r.sendlineafter(b"What do you want to do now?", b"3")
        
    r.sendlineafter(b"Which encrypted dinosaur-DNA do you want to download?", b"Vexillum Rex")
    
    # Tìm đoạn chứa encrypted DNA
    r.recvuntil(b"Here is the encrypted DNA you wanted:")
    enc_dna_hex = get_clean_line(r)
    c = int(enc_dna_hex, 16)
    
    # Tìm đoạn chứa modulation index
    r.recvuntil(b"Use your vault key alongside the modulation index to access the DNA:")
    mod_index_str = get_clean_line(r)
    n = int(mod_index_str)
    
    return c, n

def from_dna(dna_str):
    """Đảo ngược logic hàm to_dna: 4 ký tự DNA -> 1 byte ASCII"""
    lookup = ["A", "T", "G", "C"]
    res = bytearray()
    for i in range(0, len(dna_str), 4):
        chunk = dna_str[i:i+4]
        if len(chunk) < 4: break
        char_val = 0
        for j in range(4):
            # Lấy 2 bit từ index của A, T, G, C
            bit_pair = lookup.index(chunk[j])
            # Dịch bit về đúng vị trí (2 bit cho mỗi ký tự DNA)
            char_val |= (bit_pair << (j * 2))
        res.append(char_val)
    return res.decode(errors='ignore')

r = remote(HOST, PORT, ssl=True)

try:
    print("[*] Đang thu thập mẫu DNA lần 1...")
    c1, n1 = get_dna_data(r, is_first=True)
    print(f"[+] Nhận được N1 (2048-bit)")

    print("[*] Đang thu thập mẫu DNA lần 2...")
    c2, n2 = get_dna_data(r, is_first=False)
    print(f"[+] Nhận được N2 (2048-bit)")

    # Tấn công Common Factor dùng GCD (viết hoa)
    v = GCD(n1, n2)

    if v <= 1:
        print("[-] Lỗi: Không tìm thấy ước chung. Có thể server đã tạo lại key.")
    else:
        print(f"[+] Đã bẻ khóa thành công Vault Key (v)!")
        
        # RSA Recovery: N = t * v
        t1 = n1 // v
        e = 65537 # evergreen_number trong app.py
        phi = (v - 1) * (t1 - 1)
        
        # Tính toán Private Key (d)
        d = inverse(e, phi)
        # Giải mã m = c^d mod N
        m = pow(c1, d, n1)
        
        # Khôi phục chuỗi DNA và Flag
        dna_recovered = long_to_bytes(m).decode()
        flag_info = from_dna(dna_recovered)
        
        print("\n" + "="*50)
        print(f"THÔNG TIN GIẢI MÃ: {flag_info}")
        print("="*50)

except Exception as e:
    print(f"[-] Lỗi phát sinh: {e}")
finally:
    r.close()