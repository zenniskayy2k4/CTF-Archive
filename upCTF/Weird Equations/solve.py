import os
import subprocess
import hashlib
from collections import defaultdict
from pwn import *

# r = process(["python3", "chall.py"])
HOST = "46.225.117.62"
PORT = 30000

def hsh(m_int):
    # Chuyển int thành bytes gọn nhẹ (4 bytes)
    m = m_int.to_bytes(4, 'big')
    return int.from_bytes(hashlib.sha256(m).digest(), 'big')

def solve():
    r = remote(HOST, PORT)
    
    for round_idx in range(10):
        r.recvuntil(b"p=")
        p = int(r.recvline().strip())
        print(f"\n[+] =====================================")
        print(f"[*] Round {round_idx+1}/10: p = {p}")
        
        # TĂNG N LÊN 16 TRIỆU ĐỂ ĐẢM BẢO TÌM THẤY NGHIỆM
        # Mask 24 bits cần khoảng ~14tr hashes để xác suất > 90%
        # 16tr là con số an toàn.
        N = 16000000 
        print(f"[*] Generating {N} hashes... (Takes ~30-40s)")
        
        L = []
        groups = defaultdict(list)
        mask = (1 << 24) - 1  # Giữ nguyên mask 24 bit để tiết kiệm RAM
        
        # Offset để tránh trùng message giữa các round
        offset = round_idx * N
        
        for i in range(N):
            if i % 4000000 == 0 and i > 0:
                print(f"    ... {i//1000000}M / {N//1000000}M")
            
            msg_int = i + offset
            e = hsh(msg_int) % (p - 1)
            
            # Chỉ lưu cần thiết: e và msg_int
            L.append((e, msg_int))
            # Gom nhóm theo 24 bit cuối
            groups[e & mask].append((e, msg_int))
            
        print("[*] Searching for 4-SUM collision...")
        
        sums = {}
        m1 = m2 = m3 = m4 = None
        e1 = e2 = e3 = e4 = None
        found = False
        
        # Duyệt qua danh sách để ghép cặp
        for val1, i1 in L:
            # Tìm val2 sao cho (val1 + val2) có 24 bit cuối bằng 0
            # Tức là: val2_low = (-val1_low) & mask
            target = (-val1) & mask
            
            if target in groups:
                for val2, i2 in groups[target]:
                    if i1 == i2: continue # Không lấy chính nó
                    
                    # Tính tổng thật
                    s = (val1 + val2) % (p - 1)
                    
                    if s in sums:
                        # Đã tìm thấy một cặp khác có cùng tổng s
                        i3, i4 = sums[s]
                        
                        # Đảm bảo 4 message khác nhau
                        if len({i1, i2, i3, i4}) == 4:
                            m1, m2, m3, m4 = i1, i2, i3, i4
                            e1, e2 = val1, val2
                            # e3, e4 = ... (không cần dùng)
                            found = True
                            break
                    else:
                        sums[s] = (i1, i2)
            
            if found:
                break
        
        if not found:
            print("[-] Failed to find collision. Try increasing N slightly.")
            r.close()
            return

        print(f"[+] Found relation! Pairs: ({m1}, {m2}) and ({m3}, {m4})")
        
        # Convert sang bytes để gửi
        m1_b = m1.to_bytes(4, 'big')
        m2_b = m2.to_bytes(4, 'big')
        m3_b = m3.to_bytes(4, 'big')
        m4_b = m4.to_bytes(4, 'big')

        # Gửi query lấy c1, c2
        r.sendlineafter(b"m1=", m1_b.hex().encode())
        r.sendlineafter(b"m2=", m3_b.hex().encode())
        r.recvuntil(b"res=")
        c1 = int(r.recvline().strip())
        
        r.sendlineafter(b"m1=", m2_b.hex().encode())
        r.sendlineafter(b"m2=", m4_b.hex().encode())
        r.recvuntil(b"res=")
        c2 = int(r.recvline().strip())
        
        r.sendlineafter(b"m1=", b"Stop")

        # Giải phương trình bằng SageMath
        print("[*] Solving polynomial via SageMath...")
        
        sage_code = f"""
p = {p}
F = GF(p)
R.<x> = PolynomialRing(F)
# c2*x^e1 + c1*x^e2 - c1*c2 = 0
f = {c2} * x^{e1} + {c1} * x^{e2} - {c1 * c2}
# Hàm small_roots không cần thiết vì nghiệm chính xác trên GF(p)
# Hàm roots() chạy rất nhanh với sparse poly
r = f.roots()
if r:
    print(r[0][0])
else:
    print("No roots")
"""
        with open("solve.sage", "w") as f:
            f.write(sage_code)
            
        # Sửa đường dẫn tới sage của bạn
        sage_path = os.path.expanduser("~/sage/sage-10.5/sage")
        try:
            out = subprocess.check_output([sage_path, "solve.sage"]).decode().strip()
            if "No roots" in out:
                print("[-] Sage failed to find roots.")
                exit()
            x_val = int(out)
            print(f"[+] Recovered x = {x_val}")
            r.sendlineafter(b"x=", str(x_val).encode())
        except Exception as e:
            print(f"[-] Error calling Sage: {e}")
            exit()
            
    # Hết 10 round, nhận flag
    print(r.recvall().decode())

if __name__ == '__main__':
    solve()