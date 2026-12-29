import os

def solve_from_file():
    file_path = "flash_dump_clean.bin"
    if not os.path.exists(file_path):
        print(f"[!] Khong tim thay file {file_path}")
        return

    with open(file_path, "rb") as f:
        data = f.read()

    # Tim vi tri cua hidden partition marker
    marker = b"WIRED_HIDDEN_PARTITION"
    pos = data.find(marker)
    
    if pos == -1:
        print("[!] Khong tim thay marker trong file dump.")
        return

    print(f"[*] Tim thay marker tai offset: {hex(pos)}")
    
    # Lay doan du lieu sau marker (khoang 64 bytes)
    # Trong NVS, du lieu thuc su thuong bat dau sau phan key name
    # Chung ta se quet mot vung nho de tim doan bat dau bang byte ma hoa cua 'E'
    start_search = pos + len(marker)
    potential_cipher = data[start_search:start_search + 128]
    
    # Key XOR chung ta da tinh toan: 'niw1og%['
    key = b"niw1og%["
    
    print("[*] Dang giai ma...")
    # Chung ta thu cac offset khac nhau vi NVS co padding
    for offset in range(32): # NVS entries la 32-byte aligned
        decrypted = ""
        current_chunk = potential_cipher[offset:]
        for i in range(len(current_chunk)):
            char = current_chunk[i] ^ key[i % len(key)]
            if 32 <= char <= 126:
                decrypted += chr(char)
            else:
                decrypted += "."
        
        if "ESPILON{" in decrypted:
            # Clean up flag
            flag = decrypted[decrypted.find("ESPILON{"):]
            flag = flag[:flag.find("}")+1]
            print("-" * 40)
            print(f"SUCCESS! FLAG: {flag}")
            print("-" * 40)
            return

    print("[?] Khong tim thay flag voi key niw1og%[. Co the key la Unique ID khac.")

if __name__ == "__main__":
    solve_from_file()