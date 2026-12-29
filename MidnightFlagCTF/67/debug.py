import struct
import os
import string
import time

CHARSET = string.printable.encode()

def solve():
    file_path = "67"
    offset = 0x3020 

    if not os.path.exists(file_path):
        print(f"[-] Không tìm thấy file '{file_path}'")
        return

    with open(file_path, "rb") as f:
        f.seek(offset)
        raw_data = f.read()

    print(f"[+] Đã nạp {len(raw_data)} byte bytecode.")
    print("[+] Đang phân tích và giải mã từng khối 3 ký tự...")
    
    seed = 0xdeadbeef
    flag = ""
    ip = 0

    # Hàm tạo hàm Python tối ưu cho từng block
    def compile_block_func(ops):
        func_name = f"transform_{int(time.time()*1000)}"
        code = f"def {func_name}(x):\n"
        for op in ops:
            if op == 0x11: code += "    x = (x ^ (x << 13)) & 0xFFFFFFFF\n"
            elif op == 0x12: code += "    x = (x ^ (x >> 17)) & 0xFFFFFFFF\n"
            elif op == 0x13: code += "    x = (x ^ (x << 5)) & 0xFFFFFFFF\n"
            elif op == 0x14: code += "    x = (x * 0x2545f491) & 0xFFFFFFFF\n"
        code += "    return x"
        
        local_vars = {}
        exec(code, globals(), local_vars)
        return local_vars[func_name]

    while ip < len(raw_data):
        # 1. Thu thập các opcode cho đến khi gặp lệnh Verify (0x20)
        ops = []
        target_val = None
        start_ip = ip
        
        while ip < len(raw_data):
            op = raw_data[ip] ^ 0x7a
            if op == 0x10:
                pass # Lệnh bắt đầu khối
            elif 0x11 <= op <= 0x14:
                ops.append(op)
            elif op == 0x15:
                pass # Lệnh cập nhật seed (logic sẽ xử lý ở brute-force)
            elif op == 0x20:
                # Lấy target seed (4 byte)
                v = bytes([raw_data[ip+i] ^ 0x7a for i in range(1, 5)])
                target_val = struct.unpack("<I", v)[0]
                ip += 5
                break
            elif op > 0x20 or op < 0x10:
                # Gặp opcode lạ hoặc kết thúc
                break
            ip += 1

        if target_val is None:
            break

        # 2. Compile chuỗi phép toán vừa tìm được thành hàm Python
        transform = compile_block_func(ops)
        
        # 3. Brute-force khối 3 ký tự
        print(f"[*] Đang giải khối tại IP {hex(start_ip)} (Ops: {len(ops)})...", end="\r")
        found = False
        
        # Thử mọi tổ hợp c1, c2, c3
        for c1 in CHARSET:
            for c2 in CHARSET:
                for c3 in CHARSET:
                    # Logic ghép byte của Case 0x10
                    chunk = (c1 << 16) | (c2 << 8) | c3
                    
                    x_initial = (chunk ^ seed) & 0xFFFFFFFF
                    x_final = transform(x_initial)
                    
                    # Logic Case 0x15 & 0x20: (Final XOR Initial) == Target
                    if (x_final ^ x_initial) & 0xFFFFFFFF == target_val:
                        res = chr(c1) + chr(c2) + chr(c3)
                        flag += res
                        seed = target_val
                        print(f"[+] Found: {res} | Seed: {hex(seed)} | IP: {hex(ip)}")
                        found = True
                        break
                if found: break
            if found: break
        
        if not found:
            print(f"\n[-] Thất bại tại IP {hex(start_ip)}. Có thể CHARSET thiếu hoặc logic sai.")
            break

    print("\n" + "="*30)
    print("FLAG CUỐI CÙNG:", flag)
    print("="*30)

if __name__ == "__main__":
    solve()