import hashlib
import os

def sha256(data):
    return hashlib.sha256(data).digest()

def solve():
    # Danh sách Token mở rộng
    tokens = [b"BRO-1337", b"ASTRA-9", b"Orin Voss", b'9*3$"', b"SOP-7", b"NavOps"]
    
    # Lấy danh sách tất cả các file trong thư mục
    all_files = [f for f in os.listdir('.') if os.path.isfile(f)]
    
    # Phân loại theo logic Binary
    seeds = [f for f in all_files if os.path.getsize(f) == 32]
    navs = [f for f in all_files if os.path.getsize(f) > 15]
    payloads = [f for f in all_files if os.path.getsize(f) > 7]

    print(f"[*] Thử nghiệm: {len(seeds)} Seeds, {len(navs)} Navs, {len(tokens)} Tokens")

    for s_name in seeds:
        with open(s_name, "rb") as f: seed = f.read()
        for t in tokens:
            for n_name in navs:
                if n_name == s_name: continue
                with open(n_name, "rb") as f: nav_data = f.read()
                nav_hash = sha256(nav_data)
                
                # Buffer: Seed(32) + Token + NavHash(32)
                combined = seed + t + nav_hash
                final_key = sha256(combined)
                
                for p_name in payloads:
                    if p_name in [s_name, n_name]: continue
                    with open(p_name, "rb") as f: payload = f.read()
                    
                    dec = bytes(payload[j] ^ final_key[j % 32] for j in range(len(payload)))
                    
                    # Kiểm tra flag (0x7B545655 = UVT{)
                    if b"UVT{" in dec:
                        print(f"\n[!!!] FLAG FOUND [!!!]")
                        print(f"Seed: {s_name} | Token: {t} | Nav: {n_name} | Payload: {p_name}")
                        print(f"Flag: {dec.decode(errors='ignore')}")
                        return

if __name__ == "__main__":
    solve()