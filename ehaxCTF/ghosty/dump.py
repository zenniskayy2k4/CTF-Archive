import struct
import json
import os

def xor_bytes(data, key):
    return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])

def main():
    # Nonce 32 byte được ghép từ n1, n2, n3, n4 trong main.lua
    nonce = b"applesauceandbananasaregoodbroth"
    
    if not os.path.exists("tables_blob.bin"):
        print("[-] Không tìm thấy file tables_blob.bin trong thư mục hiện tại!")
        return

    with open("tables_blob.bin", "rb") as f:
        enc_data = f.read()

    # Giải mã
    dec_data = xor_bytes(enc_data, nonce)

    # Bóc tách cấu trúc dữ liệu
    # MIX_TABLE: 256 uint32_t (1024 bytes), little-endian
    mix_table = struct.unpack('<256I', dec_data[:1024])
    
    # POLICY_TABLE: 256 uint8_t (256 bytes)
    policy_table = struct.unpack('<256B', dec_data[1024:1280])
    
    # SCRAMBLE_KEY: 32 uint8_t (32 bytes)
    scramble_key = struct.unpack('<32B', dec_data[1280:1312])

    print("[+] Dump thành công!")
    print(f"    - MIX_TABLE: {len(mix_table)} phần tử")
    print(f"    - POLICY_TABLE: {len(policy_table)} phần tử")
    print(f"    - SCRAMBLE_KEY: {len(scramble_key)} phần tử")

    # Lưu ra JSON để lát nữa viết solver cho dễ đọc
    with open('tables.json', 'w') as f:
        json.dump({
            'mix_table': mix_table, 
            'policy_table': policy_table, 
            'scramble_key': scramble_key
        }, f, indent=4)
    print("[+] Đã lưu toàn bộ mảng vào file: tables.json")

if __name__ == "__main__":
    main()