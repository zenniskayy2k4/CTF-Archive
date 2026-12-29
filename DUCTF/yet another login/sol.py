from Crypto.Util.number import bytes_to_long, long_to_bytes
from hashlib import sha256
from pwn import *
import os

# Helper functions
def menu(r, choice):
    r.sendlineafter(b'> ', str(choice).encode())

def register(r, username):
    menu(r, 1)
    r.sendlineafter(b'Username: ', username.encode() if isinstance(username, str) else username)
    line = r.recvline_contains(b'Token: ').strip().split(b'Token: ')[1]
    return bytes.fromhex(line.decode())

def login(r, token):
    menu(r, 2)
    r.sendlineafter(b'Token: ', token.hex().encode())
    return r.recvall(timeout=1)

def try_delta(delta, target_msg, original_msg, original_mac):
    # Mở kết nối mới cho mỗi lần thử
    r = remote('chal.2025.ductf.net', 30010)
    
    # Đọc giá trị n
    n = int(r.recvline().strip())
    n2 = n * n
    g = n + 1
    
    # Tính toán token giả mạo
    c = bytes_to_long(original_mac)
    c_forged = (c * pow(g, delta, n2)) % n2
    forged_token = target_msg + b'|' + long_to_bytes(c_forged)
    
    # Đăng nhập với token giả mạo
    result = login(r, forged_token)
    r.close()
    
    return result

# Kết nối ban đầu
r = remote('chal.2025.ductf.net', 30010)

# Lấy giá trị n
n = int(r.recvline().strip())
n2 = n * n
g = n + 1
print(f"[+] Got n = {n}")

# Đăng ký user thông thường
token = register(r, 'attacker')
r.close()  # Đóng kết nối sau khi đăng ký

# Sử dụng partition thay vì split để tách chính xác
msg, _, mac = token.partition(b'|')
print(f"[+] Registered with token: {token[:50]}...")

target_msg = b'user=admin'

# Thay đổi chiến lược brute force
# Sử dụng range nhỏ hơn để test
for delta in range(-100, 100):
    print(f"[*] Trying delta = {delta}")
    result = try_delta(delta, target_msg, msg, mac)
    
    if b'Welcome admin!' in result:
        print('[+] SUCCESS!')
        print(result.decode())
        break
    
    # Nếu không thành công, thử delta khác
    print('[-] Failed with this delta')