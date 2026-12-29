import os
os.environ['TERM'] = 'dumb'
os.environ['PWNLIB_NOTERM'] = '1'

from pwn import *
import ast
import traceback
import time
from sage.all import *

def solve():
    print("[*] Precomputing primes...")
    primes = list(prime_range(2**20, 2**21))
    small_primes = list(prime_range(2, 50000))

    while True:
        try:
            print("\n[*] Connecting to challenge.ara-its.id:9999...")
            r = remote('challenge.ara-its.id', 9999)
            
            r.recvuntil(b"pub: ")
            pub_y = int(r.recvline().strip())
            
            # Pipelining: Gửi cùng lúc 4 request: m = 2, 3, 4, 6 tiết kiệm thời gian mạng
            print("[*] Pipelining signature requests...")
            payload = b""
            for m in [2, 3, 4, 6]:
                m_hex = hex(m)[2:]
                if len(m_hex) % 2 != 0:
                    m_hex = '0' + m_hex
                payload += b"s\n" + m_hex.encode() + b"\n"
            r.send(payload)
            
            h_list, r_list, s_list = [], [],[]
            q = None
            for _ in range(4):
                r.recvuntil(b"sign what? (hex) : ")
                res_line = r.recvline().strip().decode()
                res = ast.literal_eval(res_line)
                r_val, s_val, h_val, q_val = res
                h_list.append(h_val)
                r_list.append(r_val)
                s_list.append(s_val)
                q = q_val
            
            print("[+] Signatures gathered")
            
            # Tìm số nguyên tố `e` 
            e = None
            q_int = int(q)
            target_h0 = int(h_list[0] % q)
            for p_guess in primes:
                if pow(2, p_guess, q_int) == target_h0:
                    e = p_guess
                    break
            
            if e is None:
                print("[-] Could not find e, retrying...")
                r.close()
                continue
            print(f"[+] Found e: {e}")
            
            # ĐỘT PHÁ TỐC ĐỘ: Khôi phục n cực nhanh bằng quan hệ đại số 
            h2 = Integer(h_list[0])
            h3 = Integer(h_list[1])
            h4 = Integer(h_list[2])
            h6 = Integer(h_list[3])
            
            V1 = abs(h2**2 - h4)         
            V2 = abs(h2 * h3 - h6)       
            
            n_cand = gcd(V1, V2)
            
            # Khôi phục p siêu tốc
            p_cand = n_cand // Integer(q_int)
            for sp in small_primes:
                while p_cand % sp == 0:
                    p_cand //= sp
                    
            p = p_cand
            # KHÔNG DÙNG is_prime(p) vì nó chạy thuật toán ECPP siêu chậm > 9 giây
            if p % (e * q_int) != 1:
                print("[-] Could not find a valid p (K_extra too large), retrying...")
                r.close()
                continue
                
            n = p * Integer(q_int)
            print(f"[+] Found n, p, q! (p bit-length: {p.nbits()})")
            
            # LLL Setup
            A, C_prime = [],[]
            for i in range(1, 4):
                r_val = int(r_list[i])
                s_val = int(s_list[i])
                h_val = int(h_list[i])
                
                s_inv = pow(s_val, -1, q_int)
                A_i = (r_val * s_inv) % q_int
                C_i = (h_val * s_inv) % q_int
                Cp_i = (C_i - (1 << 1024)) % q_int  
                
                A.append(A_i)
                C_prime.append(Cp_i)
            
            W_E = 2**50
            W_X = 1
            W_K = 2**800
            
            M = Matrix(ZZ, [[q_int * W_E, 0, 0, 0, 0],[0, q_int * W_E, 0, 0, 0],[0, 0, q_int * W_E, 0, 0],
                [A[0] * W_E, A[1] * W_E, A[2] * W_E, W_X, 0],[C_prime[0] * W_E, C_prime[1] * W_E, C_prime[2] * W_E, 0, W_K]
            ])
            
            M_red = M.LLL()
            
            x = None
            k1_cand = None
            for row in M_red:
                if row[4] in [W_K, -W_K]:
                    x_guess = int(row[3] // W_X)
                    if row[4] == -W_K:
                        x_guess = -x_guess
                    
                    x_guess = x_guess % q_int
                    
                    k1_guess = (int(h_list[1]) + x_guess * int(r_list[1])) * pow(int(s_list[1]), -1, q_int) % q_int
                    k_rand = (k1_guess - (1 << 1024)) % q_int
                    if k_rand < 2**1000:
                        x = x_guess
                        k1_cand = k1_guess
                        break
            
            if x is None:
                print("[-] LLL failed to find x. (B was probably too large). Retrying...")
                r.close()
                continue
                
            print(f"[+] Found Private Key x: {x}")
            
            # Xin xác thực (Access Request)
            r.sendline(b"g")
            
            r.recvuntil(b"code integrity: ")
            h_target = int(r.recvline().strip())
            
            print(f"[+] Calculating {e}-th root of h_target (Super Fast)...")
            
            d_q = inverse_mod(e, q_int - 1)
            m_q = pow(h_target, int(d_q), q_int)
            
            t = (int(p) - 1) // e
            a = inverse_mod(e, t)
            m_p = pow(h_target, int(a), int(p))
            
            inv_p = inverse_mod(int(p), q_int)
            inv_q = inverse_mod(q_int, int(p))
            m_base = (m_q * int(p) * int(inv_p) + m_p * q_int * int(inv_q)) % int(n)
            
            m_final = m_base + int(n)
            m_hex = hex(m_final)[2:]
            if len(m_hex) % 2 != 0:
                m_hex = '0' + m_hex
                
            r_forge = int(r_list[1])
            s_forge = (h_target + x * r_forge) * pow(k1_cand, -1, q_int) % q_int
            
            payload = f"('{m_hex}', {r_forge}, {s_forge})"
            r.recvuntil(b"access code and signature? ((m_hex, r, s)) : ")
            r.sendline(payload.encode())
            
            res = r.recvall(timeout=2)
            print(res.decode())
            if b"ACCESS GRANTED!" in res:
                print("[+++] SUCCESS! Lấy được FLAG")
                break
            else:
                print("[-] Failed access. Retrying...")
                r.close()
        except EOFError:
            # Máy chủ đóng kết nối (Hết thời gian / Rate limit), chờ 1 giây rồi xin lại
            print("[-] Connection closed by server (EOF). Rate-limit or Time-limit. Retrying in 1s...")
            try: r.close()
            except: pass
            time.sleep(1)
        except Exception as ex:
            print("\n[!] Exception Details:")
            traceback.print_exc()
            try: r.close()
            except: pass
            time.sleep(1)

if __name__ == '__main__':
    solve()