#!/usr/bin/env python3
from pwn import *
import time
import concurrent.futures
import os

# Tắt log rác của pwntools
context.log_level = 'error'

def generate_key(time_block):
    target1 = "\x08?'!#!\x1b7"
    gibson = "GibsonIs"
    part1 = "".join([chr(ord(target1[i]) ^ ord(gibson[i])) for i in range(len(target1))])
    
    target2 = time_block.to_bytes(8, "little")
    part2 = "".join([chr((b % 26) + 0x61) for b in target2])
        
    part3 = "".join([chr(((ord(part1[i]) + ord(part2[i])) % 26) + 0x61) for i in range(len(part1))])
        
    key = ""
    for i in range(len(part1)):
        key += part1[i] + part3[i] + part2[i]
    return key

def attack(block):
    try:
        key = generate_key(block)
        # Mở kết nối, timeout ngắn để lướt qua nhanh nếu server đóng
        io = remote('10.42.77.10', 1337, timeout=2)
        io.recvuntil(b"Enter the key: ", timeout=1.5)
        io.sendline(key.encode())
        
        res = io.recvall(timeout=1.5).decode(errors='ignore')
        io.close()
        
        # Nếu server trả về dữ liệu (không bị đóng 0B), ta đã thắng!
        if res.strip():
            return key, res
    except:
        pass
    return None, None

def main():
    print("[*] Đang phân tích các kịch bản thời gian...")
    current_block = int(time.time()) >> 2
    
    # Các kịch bản độ lệch thời gian (quy ra giây)
    offsets_in_seconds = [
        0,          # Server chạy đúng giờ chuẩn
        3600,       # Lỗi server cấu hình nhầm thành múi giờ BST (+1 tiếng)
        -3600,      # Lệch âm 1 tiếng
        21600,      # Chênh lệch múi giờ VN và BST (6 tiếng)
        -21600,     # Chênh lệch âm 6 tiếng
        25200,      # Chênh lệch múi giờ VN và UTC (7 tiếng)
        -25200      # Chênh lệch âm 7 tiếng
    ]
    
    blocks_to_test = set()
    for sec in offsets_in_seconds:
        base_block = current_block + (sec >> 2)
        # Quét nát sai số đồng hồ: +/- 3 phút (+/- 45 blocks) cho mỗi kịch bản
        for drift in range(-45, 46):
            blocks_to_test.add(base_block + drift)
            
    blocks_list = list(blocks_to_test)
    print(f"[*] Đã lên đạn {len(blocks_list)} keys bao phủ toàn bộ sai số mạng và đồng hồ.")
    print(f"[*] Đang khai hỏa (Multi-threading)... Vui lòng đợi!\n")

    # Bắn 5 luồng cùng lúc để không làm sập server ban tổ chức
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = {executor.submit(attack, b): b for b in blocks_list}
        
        count = 0
        for future in concurrent.futures.as_completed(futures):
            count += 1
            if count % 50 == 0:
                print(f"[~] Đã bắn {count}/{len(blocks_list)} keys...")
            
            key, res = future.result()
            if key and res:
                print("\n" + "="*60)
                print(f"Key: {key}")
                print(f"Flag: \n{res.strip()}")
                print("="*60 + "\n")
                
                # Ép chương trình thoát ngay lập tức để dừng các luồng đang chạy dở
                os._exit(0) 
                
    print("[-] Càn quét hoàn tất nhưng chưa ra Flag. Khả năng server đang tạm sập hoặc ban IP.")

if __name__ == "__main__":
    main()