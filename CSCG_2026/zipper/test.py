import os
import sys

# 1. Định nghĩa Terminal cơ bản để curses không bị lỗi
os.environ['TERM'] = 'xterm'

# 2. Trỏ đường dẫn terminfo về hệ thống (phổ biến trên Ubuntu/WSL)
# Nếu không chạy, hãy thử: os.environ['TERMINFO'] = '/lib/terminfo'
os.environ['TERMINFO'] = '/usr/share/terminfo'

# 3. Tắt tính năng tự động setup terminal của pwntools
os.environ['PWNLIB_NOTERM'] = '1'

# 4. Xóa LD_LIBRARY_PATH để tránh xung đột OpenSSL/Crypto giữa Sage và System
if 'LD_LIBRARY_PATH' in os.environ:
    del os.environ['LD_LIBRARY_PATH']

from pwn import *
from sage.all import *
from Crypto.Util.number import long_to_bytes
from Crypto.Util.Padding import pad
import gzip, base64, os

# Thiết lập thông số
p = 0x1337
Fp = GF(p)

def get_S_from_block(block):
    # Chuyển 25 bytes thành ma trận 4x4 theo logic của hash()
    b_int = int(block.hex(), 16)
    digits = []
    for _ in range(16):
        digits.append(Fp(b_int % p))
        b_int //= p
    return matrix(Fp, [digits[:4], digits[4:8], digits[8:12], digits[12:]])

def get_matrix_from_hash(h_hex):
    # Chuyển hex hash của server thành ma trận trạng thái A
    h_bytes = bytes.fromhex(h_hex)
    hashsum = int.from_bytes(h_bytes, 'big')
    digits = []
    temp = hashsum
    for _ in range(16):
        digits.append(temp % p)
        temp //= p
    return matrix(Fp, [digits[:4], digits[4:8], digits[8:12], digits[12:]])

def matrix_to_bytes(A):
    # Chuyển ma trận ngược lại thành 25 bytes
    elems = sum([list(r) for r in A.rows()], [])
    hashsum = 0
    for i, el in enumerate(elems):
        hashsum += int(el) * (p**i)
    return long_to_bytes(hashsum, 25)

def solve():
    # Kết nối tới server (thay đổi host/port cho đúng)
    r = remote('bmxea3tsglvaurbi5ahhwkqbh7-1337-zipper.challenge.cscg.live', 443, ssl=True)
    
    # --- Vòng 0: Leak Matrix I ---
    r.recvuntil(b"decompresses to '")
    msg0 = r.recvuntil(b"'", drop=True).decode()
    z0 = gzip.compress(msg0.encode(), mtime=0)
    r.sendlineafter(b"> ", base64.b64encode(z0))
    
    res = r.recvline().decode()
    actual_h = res.split("Wrong hash: ")[1].split(" != ")[0]
    A_actual = get_matrix_from_hash(actual_h)
    
    padded0 = pad(z0, 25)
    S_prod0 = identity_matrix(Fp, 4)
    for i in range(0, len(padded0), 25):
        S_prod0 *= get_S_from_block(padded0[i:i+25])
    
    # I = A_actual * S_prod^-1
    I = A_actual * S_prod0.inverse()
    I_inv = I.inverse()

    # --- Vòng 1-25: Giải đố ---
    for _ in range(25):
        r.recvuntil(b"decompresses to '")
        target_msg = r.recvuntil(b"'", drop=True).decode()
        r.recvuntil(b"hash of '")
        target_h = r.recvuntil(b"'", drop=True).decode()
        A_target = get_matrix_from_hash(target_h)
        
        z = gzip.compress(target_msg.encode(), mtime=0)
        header = bytearray(z[:10])
        header[3] = 0x10 # Bật flag FCOMMENT
        data_footer = z[10:]
        
        found = False
        while not found:
            # Prefix 15 bytes để Header (10) + Prefix (15) = 1 block (25 bytes)
            prefix = os.urandom(15).replace(b'\x00', b'\x01')
            S1 = get_S_from_block(bytes(header) + prefix)
            
            # Phần sau payload gồm byte null kết thúc comment và dữ liệu nén
            post = b"\x00" + data_footer
            padded_post = pad(post, 25)
            S_post_prod = identity_matrix(Fp, 4)
            for i in range(0, len(padded_post), 25):
                S_post_prod *= get_S_from_block(padded_post[i:i+25])
            
            # A_target = I * S1 * S_payload * S_post_prod
            S_payload = S1.inverse() * I_inv * A_target * S_post_prod.inverse()
            payload_bytes = matrix_to_bytes(S_payload)
            
            # Payload không được chứa \x00 vì nằm trong FCOMMENT
            if b"\x00" not in payload_bytes:
                found = True
        
        final_file = bytes(header) + prefix + payload_bytes + b"\x00" + data_footer
        r.sendlineafter(b"> ", base64.b64encode(final_file))
        print(r.recvline().decode().strip())

    r.interactive()

if __name__ == "__main__":
    solve()