import hashlib
from handout import *

def solve():
    print("[*] Đang phân tích Effective Public Key (A)...")
    A_enc = effective_pub()
    A = decode_point(A_enc)
    
    # 1. Tìm bậc (order) của điểm A
    orbit = []
    curr = IDENTITY
    
    # Lặp để tìm tất cả các điểm trong nhóm con của A
    for i in range(1, 100):
        orbit.append(curr)
        curr = point_add(curr, A)
        if curr == IDENTITY:
            break
            
    print(f"[*] Bậc (Order) của điểm A là: {len(orbit)}")
    
    print("[*] Bắt đầu brute-force tìm chữ ký (R, S) phù hợp...")
    # 2. Forge chữ ký: S * BASE = R + k * A => R = S * BASE - k * A
    for S in range(10):
        S_BASE = scalar_mul(BASE, S)
        
        # Thử mọi điểm kA có thể sinh ra từ A
        for kA in orbit:
            R = point_add(S_BASE, point_neg(kA))
            R_enc = encode_point(R)
            
            # Tạo payload chữ ký: 57 bytes R_enc + 57 bytes S
            sig = R_enc + S.to_bytes(57, "little")
            
            # 3. Kiểm chứng và giải mã
            if verify(MSG, sig):
                print(f"[+] Tìm thấy chữ ký hợp lệ! (với S = {S})")
                print(f"[+] Signature (hex): {sig.hex()}")
                
                print("[*] Đang giải mã flag.enc...")
                try:
                    pt = decrypt_with_signature(sig)
                    print("\n[!] Flag thu được:", pt.decode('utf-8'))                    
                    return
                except Exception as e:
                    print(f"[-] Lỗi khi decrypt: {e}")
                    
    print("[-] Không tìm thấy chữ ký. Có thể bậc của A lớn hơn dự kiến.")

if __name__ == "__main__":
    solve()