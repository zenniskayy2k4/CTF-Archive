import hashlib

def get_sha256(data):
    return hashlib.sha256(data).digest()

# Load dữ liệu
seed = open('orphans/orphan_17', 'rb').read()
xor_key = open('orphans/orphan_20', 'rb').read()
target_prefix = "e3c89938"

# Danh sách ID tiềm năng
ids = [b"BRO-1337", b"ASTRA-9-BRO-1337", b"ASTRA-9BRO-1337", b"ASTRA-9/BRO-1337"]

def solve():
    # Thử các mức padding từ 0 đến 32 byte
    for padding in range(33):
        fragments = []
        try:
            for i in range(21, 32): # 11 mảnh từ alpha đến kilo
                data = open(f'orphans/orphan_{i}', 'rb').read()
                seq = data[4]
                # Bỏ 7 byte header + padding
                enc_data = data[7 + padding:]
                dec = bytes([enc_data[j] ^ xor_key[j % len(xor_key)] for j in range(len(enc_data))])
                fragments.append((seq, dec))
            
            fragments.sort()
            nav_bc = b"".join([f[1] for f in fragments])
            hash_nav = get_sha256(nav_bc)
            
            for my_id in ids:
                # Cấu trúc buffer: Seed(32) + ID + HashNav(32)
                final_buffer = seed + my_id + hash_nav
                final_key = get_sha256(final_buffer)
                
                if final_key[:4].hex() == target_prefix:
                    print(f"!!! TÌM THẤY TỔ HỢP ĐÚNG !!!")
                    print(f"ID: {my_id.decode()}")
                    print(f"Padding: {padding}")
                    
                    # Giải mã orphan_32 để lấy flag
                    payload = open('orphans/orphan_32', 'rb').read()
                    flag = bytes([payload[i] ^ final_key[i % 32] for i in range(len(payload))])
                    print(f"FLAG CỦA BẠN: {flag.decode(errors='ignore')}")
                    return
        except:
            continue

solve()