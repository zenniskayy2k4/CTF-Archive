from pwn import *

# Cấu hình server
host = 'naitoxdxozwdolbe3qgxf5oais-1024-intro-crypto-1.challenge.cscg.live'
port = 443

def xor(a, b):
    # XOR hai chuỗi bytes, chỉ lấy độ dài ngắn nhất của cả hai
    return bytes([x ^ y for x, y in zip(a, b)])

def solve():
    # Thêm ssl=True vì server chạy qua cổng 443/TLS
    p = remote(host, port, ssl=True)

    p.recvuntil(b"plaintext (hex): ")
    
    # Tăng độ dài lên 128 byte (256 ký tự hex '0') để đảm bảo dài hơn Flag
    payload = "00" * 128 
    p.sendline(payload.encode())

    keystreams = []
    print("Đang thu thập keystreams...")
    for i in range(256):
        try:
            line = p.recvline().decode().strip()
            if "Ciphertext" in line:
                hex_data = line.split(": ")[1]
                keystreams.append(bytes.fromhex(hex_data))
        except:
            break

    # Đọc dòng chứa flag
    p.recvuntil(b"Flag: ")
    flag_hex = p.recvline().decode().strip()
    flag_encrypted = bytes.fromhex(flag_hex)

    print(f"Độ dài flag mã hóa: {len(flag_encrypted)} bytes")
    
    for ks in keystreams:
        # XOR flag với keystream thu được
        possible_flag = xor(flag_encrypted, ks)
        
        # Kiểm tra nếu thấy định dạng flag quen thuộc
        if b"CSCG{" in possible_flag or b"cscg{" in possible_flag:
            # Giải mã và in ra toàn bộ chuỗi
            print(f"Flag: {possible_flag.decode(errors='ignore')}")
            break

    p.close()

if __name__ == "__main__":
    solve()