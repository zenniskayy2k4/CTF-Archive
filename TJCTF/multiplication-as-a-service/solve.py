import socket
import random
import time

P = 10007
A = 2

# Hàm cộng điểm giống với server
def point_add(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    x1, y1 = P1; x2, y2 = P2
    
    if x1 == x2 and (y1 + y2) % P == 0: 
        return None
        
    if x1 == x2 and y1 == y2:
        s = (3 * x1 * x1 + A) * pow(2 * y1, -1, P)
    else:
        s = (y2 - y1) * pow(x2 - x1, -1, P)
    s %= P
    
    x3 = (s * s - x1 - x2) % P
    y3 = (s * (x1 - x3) - y1) % P
    return (x3, y3)

# Tính Order (bậc) của một điểm
def get_order(Pt):
    current = Pt
    n = 1
    while current is not None:
        current = point_add(current, Pt)
        n += 1
    return n

# Giải mã DLP (Logarit rời rạc) siêu nhanh vì P nhỏ
def solve_dlp(Pt, Q, n):
    if Q is None: return 0
    if Pt == Q: return 1
    current = Pt
    d = 1
    while current is not None:
        current = point_add(current, Pt)
        d += 1
        if current == Q:
            return d % n
    return -1

# Phân tích ra thừa số nguyên tố
def factorize(n):
    factors = {}
    d = 2
    while d * d <= n:
        while (n % d) == 0:
            factors[d] = factors.get(d, 0) + 1
            n //= d
        d += 1
    if n > 1:
        factors[n] = 1
    return factors

# Định lý số dư Trung Hoa (Chinese Remainder Theorem)
def crt(remainders, moduli):
    M = 1
    for m in moduli: M *= m
    res = 0
    for a, m in zip(remainders, moduli):
        M_i = M // m
        inv = pow(M_i, -1, m)
        res = (res + a * M_i * inv) % M
    return res

moduli_dict = {}

# Cập nhật các phần dư thu thập được
def add_congruence(ans, n):
    factors = factorize(n)
    for p, k in factors.items():
        pk = p**k
        rem = ans % pk
        if p in moduli_dict:
            old_k, old_rem = moduli_dict[p]
            if k > old_k: # Ưu tiên lũy thừa lớn hơn của số nguyên tố
                moduli_dict[p] = (k, rem)
        else:
            moduli_dict[p] = (k, rem)

def run_attack():
    global moduli_dict
    host = "tjc.tf"
    port = 31313
    
    while True:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((host, port))
            buf = b""
            
            def read_until_str(target):
                nonlocal buf
                target_b = target.encode()
                while target_b not in buf:
                    chunk = s.recv(4096)
                    if not chunk: raise Exception("EOF")
                    buf += chunk
                idx = buf.find(target_b) + len(target_b)
                res = buf[:idx]
                buf = buf[idx:]
                return res

            def read_line():
                nonlocal buf
                while b"\n" not in buf:
                    chunk = s.recv(4096)
                    if not chunk: raise Exception("EOF")
                    buf += chunk
                idx = buf.find(b"\n") + 1
                res = buf[:idx]
                buf = buf[idx:]
                return res.decode().strip()
                
            print(f"[*] Đã kết nối tới {host}:{port}")
            
            while True:
                # 1. Chọn điểm rác (ảo)
                x = random.randint(1, P-1)
                y = random.randint(1, P-1)
                Pt = (x, y)
                n = get_order(Pt)
                
                # 2. Gửi cho Server
                read_until_str("x = ")
                s.sendall(f"{x}\n".encode())
                read_until_str("y = ")
                s.sendall(f"{y}\n".encode())
                
                # 3. Lấy kết quả điểm Q
                resp = read_line()
                if "inf" in resp:
                    Q = None
                else:
                    parts = resp.split(" ")
                    Q = (int(parts[2]), int(parts[3]))
                    
                # 4. Tìm d theo modulo của đường cong này
                ans = solve_dlp(Pt, Q, n)
                if ans != -1:
                    add_congruence(ans, n)
                    
                    # Cập nhật và tính toán CRT
                    moduli = [p**k for p, (k, r) in moduli_dict.items()]
                    rems = [r for p, (k, r) in moduli_dict.items()]
                    
                    if moduli:
                        M = 1
                        for m in moduli: M *= m
                        d = crt(rems, moduli)
                        
                        bits = M.bit_length()
                        print(f"[+] Thu thập được {len(moduli)} module nguyên tố. Tổng bit: {bits}")
                        
                        # Thử giải mã nếu số bit đã tương đối lớn (VD trên 200 bits)
                        if bits > 200:
                            try:
                                flag = d.to_bytes((d.bit_length() + 7) // 8, 'big')
                                if b"tjctf{" in flag:
                                    print("\n" + "="*50)
                                    print(flag.decode(errors='ignore'))
                                    print("="*50 + "\n")
                                    return
                            except Exception:
                                pass

        except Exception as e:
            print(f"[-] Mất kết nối ({e}). Đang tự động thử lại...")
            time.sleep(1)

if __name__ == "__main__":
    run_attack()