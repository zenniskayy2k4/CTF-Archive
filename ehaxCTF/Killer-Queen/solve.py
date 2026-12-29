import socket
import re
import hashlib
import math
import sys
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def try_key(k_val, iv, ct):
    if k_val is None: return None
    try:
        kb = int(k_val).to_bytes((int(k_val).bit_length() + 7) // 8, 'big')
        ks = str(k_val).encode()
    except: return None
    
    for c in [kb, ks]:
        for l in [16, 24, 32]:
            pad = c.rjust(l, b'\x00')[-l:]
            try:
                pt = unpad(AES.new(pad, AES.MODE_CBC, iv).decrypt(ct), 16)
                if b"EH4X{" in pt: return pt.decode('utf-8', 'ignore')
            except: pass
            
            trunc = c[:l].ljust(l, b'\x00')
            try:
                pt = unpad(AES.new(trunc, AES.MODE_CBC, iv).decrypt(ct), 16)
                if b"EH4X{" in pt: return pt.decode('utf-8', 'ignore')
            except: pass
            
        for h in [hashlib.md5(c).digest(), hashlib.sha256(c).digest()[:16]]:
            try:
                pt = unpad(AES.new(h, AES.MODE_CBC, iv).decrypt(ct), 16)
                if b"EH4X{" in pt: return pt.decode('utf-8', 'ignore')
            except: pass
    return None

def ec_add(P, Q, A, N):
    if P == (0,0): return Q
    if Q == (0,0): return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % N == 0: return (0,0)
    
    if x1 == x2:
        num = (3 * x1**2 + A) % N
        den = (2 * y1) % N
    else:
        num = (y2 - y1) % N
        den = (x2 - x1) % N
        
    g = math.gcd(den, N)
    if 1 < g < N:
        raise Exception(f"FACTOR:{g}")
        
    inv = pow(den, -1, N)
    m = (num * inv) % N
    x3 = (m**2 - x1 - x2) % N
    y3 = (m * (x1 - x3) - y1) % N
    return (x3, y3)

def ec_mul(k, P, A, N):
    R = (0,0)
    T = P
    while k > 0:
        if k % 2 == 1: R = ec_add(R, T, A, N)
        T = ec_add(T, T, A, N)
        k //= 2
    return R

def read_until(s, marker):
    data = b""
    while marker not in data:
        chunk = s.recv(4096)
        if not chunk: break
        data += chunk
    return data

def main():
    print("[*] Connecting to Queen's Server...")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("20.244.7.184", 7331))
    
    data = read_until(s, b"q>")
    text = data.decode('utf-8', 'ignore')
    
    try:
        p = int(re.search(r"p\s+=\s+(\d+)", text).group(1))
        v = int(re.search(r"v\s+=\s+(\d+)", text).group(1))
        iv = bytes.fromhex(re.search(r"iv\s+=\s+([a-f0-9]+)", text).group(1))
        ct = bytes.fromhex(re.search(r"ciphertext\s+=\s+([a-f0-9]+)", text).group(1))
    except Exception as e:
        print("[-] Parse error:", e)
        return

    def query(q_val):
        print(f"[*] Sending q = {q_val}...")
        s.sendall(f"{q_val}\n".encode())
        resp = read_until(s, b"q>")
        r_text = resp.decode('utf-8', 'ignore')
        if "EH4X{" in r_text:
            print(f"\n[+] 👑 SERVER LEAKED FLAG DIRECTLY:\n{r_text}")
            sys.exit(0)
        cab = cha = None
        try: cab = int(re.search(r"pretty_cabinet.*=\s+(\d+)", r_text).group(1))
        except: pass
        try: cha = int(re.search(r"moet_chandon.*=\s+(\d+)", r_text).group(1))
        except: pass
        return cab, cha

    keys_to_test =[v, p]
    
    # Thứ tự query an toàn, nếu server crash ở 160 thì vẫn lấy đc 1, 2, 0
    c1, m1 = query(1)
    c2, m2 = query(2)
    c0, m0 = query(0)
    c160, m160 = query(160)
    
    s.close()
    
    if c160 is not None: keys_to_test.extend([c160, m160])
    if c0 is not None: keys_to_test.extend([c0, m0])
    
    if c1 is not None and c2 is not None:
        try:
            inv_x = pow(c2 - c1, -1, p)
            A = ((m2**2 - m1**2) - (c2**3 - c1**3)) * inv_x % p
            B = (m1**2 - c1**3 - A*c1) % p
            print("[+] Recovered Elliptic Curve (A, B)")
            
            p1 = None
            print("[*] Hunting the '160' Prime Split (Offline Math)...")
            for q_val in range(1, 201):
                try:
                    ec_mul(q_val, (c1, m1), A, p)
                except Exception as e:
                    if "FACTOR" in str(e):
                        factor = int(str(e).split(":")[1])
                        print(f"[+] DYNAMITE! Prime split via curve loop exactly at q={q_val}, factor={factor}")
                        p1 = factor
                        break
                        
            if not p1:
                k_smooth = 1
                for i in range(1, 161):
                    k_smooth *= (i ** 3)
                try:
                    ec_mul(k_smooth, (c1, m1), A, p)
                except Exception as e:
                    if "FACTOR" in str(e):
                        factor = int(str(e).split(":")[1])
                        print(f"[+] ECM split the prime! factor={factor}")
                        p1 = factor
                        
            if p1:
                p2 = p // p1
                keys_to_test.extend([p1, p2])
                print("[*] Generating Keys from broken prime...")
                try:
                    pt_p1 = ec_mul(p1, (c1, m1), A, p)
                    keys_to_test.extend([pt_p1[0], pt_p1[1]])
                except: pass
        except Exception as e:
            print("[-] Curve math skipped/failed:", e)

    print(f"\n[*] Trying {len(set(keys_to_test))} candidate crowns for AES decryption...")
    for k in set(keys_to_test):
        res = try_key(k, iv, ct)
        if res:
            print(f"\n[+] 👑 BOOM! FLAG FOUND: {res.strip()}")
            return

    print("[-] Hmm, check the outputs above to see if the flag was directly leaked by the Server!")

if __name__ == '__main__':
    main()