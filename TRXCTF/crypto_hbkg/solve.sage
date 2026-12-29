from pwn import *
from sage.all import *
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def solve():
    # Kết nối đến server
    r = remote("hbkg.ctf.theromanxpl0.it", 9094)

    def get_rotated_point(x, y, z):
        r.recvuntil(b"> ")
        r.sendline(b"1")
        r.recvuntil(b"x: ")
        r.sendline(str(x).encode())
        r.recvuntil(b"y: ")
        r.sendline(str(y).encode())
        r.recvuntil(b"z: ")
        r.sendline(str(z).encode())
        return r.recvline().decode().strip()

    print("[*] Thu thập R1 và R2...")
    r1_str = get_rotated_point(1, 0, 0)
    r2_str = get_rotated_point(0, 1, 0)

    # Parse chuỗi kết quả từ server thành biểu thức SageMath
    r1_tuple = sage_eval(r1_str, locals={'sqrt': sqrt, 'sin': sin, 'cos': cos, 'pi': pi})
    r2_tuple = sage_eval(r2_str, locals={'sqrt': sqrt, 'sin': sin, 'cos': cos, 'pi': pi})
    
    r1 = vector(SR, r1_tuple)
    r2 = vector(SR, r2_tuple)

    print("[*] Phục hồi toàn bộ ma trận R và tìm trục quay v...")
    # Hàng thứ 3 của ma trận xoay là tích có hướng của hàng 1 và hàng 2
    r3 = r1.cross_product(r2)

    # Tính vector U song song với trục xoay v
    Ux = (r3[1] - r2[2]) / 2
    Uy = (r1[2] - r3[0]) / 2
    Uz = (r2[0] - r1[1]) / 2

    # Rút gọn biểu thức trước khi gửi để tránh bị quá tải payload
    Ux = Ux.simplify_full()
    Uy = Uy.simplify_full()
    Uz = Uz.simplify_full()

    Norm_sq = (Ux**2 + Uy**2 + Uz**2).simplify_full()

    # Xử lý edge-case nếu góc quay là 180 độ (sin(alpha) = 0)
    if Norm_sq == 0:
        print("[-] Góc quay 180 độ, chia cho 0. Thử lại...")
        r.close()
        return False

    # Điểm nằm trên mặt cầu
    px = Ux / sqrt(Norm_sq)
    py = Uy / sqrt(Norm_sq)
    pz = Uz / sqrt(Norm_sq)

    print("[*] Đã tìm được trục quay, đang thực thi mã hóa AES với key triệt tiêu...")
    r.recvuntil(b"> ")
    r.sendline(b"2")
    r.recvuntil(b"x: ")
    r.sendline(str(px).encode())
    r.recvuntil(b"y: ")
    r.sendline(str(py).encode())
    r.recvuntil(b"z: ")
    r.sendline(str(pz).encode())

    # Nhận ciphertext
    ct_hex = r.recvline().decode().strip()
    print(f"[*] Ciphertext nhận được: {ct_hex}")

    # Giải mã AES sử dụng key tĩnh "0,0,0"
    h = hashlib.sha256(b"0,0,0").digest()
    cipher = AES.new(h, AES.MODE_ECB)
    flag = unpad(cipher.decrypt(bytes.fromhex(ct_hex)), 16)
    
    print("\nFlag:", flag.decode())    
    r.close()
    return True

# Lặp lại nếu rơi vào edge-case 180 độ (rất hiếm)
while not solve():
    pass