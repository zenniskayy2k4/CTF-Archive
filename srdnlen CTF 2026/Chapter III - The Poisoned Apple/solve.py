import os
import re

def find_special_key(dmg_path, start_offset):
    with open(dmg_path, "rb") as f:
        # 1. Xác định chính xác định dạng file (Stride)
        f.seek(start_offset)
        sample = f.read(200) # Đọc một đoạn nhỏ để xem cấu trúc
        
        # Tìm vị trí của key thứ 2 (bắt đầu bằng pattern hex 64 ký tự)
        # Key 0: b073112c...
        # Key 1: 2f0fbb69...
        matches = list(re.finditer(b'[0-9a-f]{64}', sample))
        
        if len(matches) < 2:
            print("[-] Không tìm thấy đủ keys để tính stride.")
            return
            
        stride = matches[1].start() - matches[0].start()
        print(f"[*] Stride phát hiện: {stride} bytes (Định dạng: {'Windows' if stride==66 else 'Linux/Unix'})")
        
        # 2. Trích xuất các index quan trọng
        # Index 5534 (OID/XID của Poisoned Apple)
        # Index 601615 (Block của Reaper) - Thử thêm nếu 5534 sai
        target_indices = [5534] 
        
        for idx in target_indices:
            target_pos = start_offset + (idx * stride)
            f.seek(target_pos)
            raw_key = f.read(64)
            try:
                key_hex = raw_key.decode().strip()
                print(f"\n[!] TÌM THẤY KEY TẠI INDEX {idx}:")
                print(f"    {key_hex}")
                print(f"    Lệnh giải mã:")
                print(f"    py -3.12 decrypt_flag.py encrypted_flag.bin {key_hex}")
            except:
                print(f"[-] Không thể decode key tại index {idx}")

if __name__ == "__main__":
    # Sử dụng offset bạn đã tìm thấy: 220200960
    find_special_key("poisoned_apple.dmg", 220200960)