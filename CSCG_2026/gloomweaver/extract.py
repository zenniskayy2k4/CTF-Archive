import gdb

# --- CẤU HÌNH ĐỊA CHỈ (Dựa trên kết quả debug trước đó của bạn) ---
CHECK_RBX_OFFSET = 0x1155
# Địa chỉ lệnh so sánh thực tế - Bạn cần kiểm tra lại offset này 
# Nếu không chắc, hãy dùng offset của lệnh call 0x18d0 là 0x1189 rồi 'si' vào
BREAK_OFFSET = 0x1189 

def get_base():
    # Khởi động process để có memory map
    try:
        gdb.execute("starti", to_string=True)
    except:
        pass
    
    mappings = gdb.execute("info proc mappings", to_string=True)
    for line in mappings.splitlines():
        if "gloomweaver" in line:
            return int(line.split()[0], 16)
    return 0x555555554000

def run_with_input(payload_str):
    # Tạo flag hoàn chỉnh 64 ký tự
    full_flag = f"CTF{{th1s{payload_str}}}"
    
    gdb.execute("delete breakpoints")
    base = get_base()
    
    # Break để bypass check rbx
    gdb.execute(f"hbreak *({base} + {CHECK_RBX_OFFSET})")
    # Break tại lệnh call verify (Để ta có thể can thiệp vào bên trong)
    gdb.execute(f"hbreak *({base} + {BREAK_OFFSET})")
    
    gdb.execute(f'run "{full_flag}"')
    
    # 1. Tại check rbx: Set rbx = 0 để qua mặt prefix check
    gdb.execute("set $rbx = 0")
    gdb.execute("continue")
    
    # 2. Tại lệnh Call verify: Step into để vào trong hàm đã được giải mã
    gdb.execute("si")
    
    # 3. Ở trong hàm verify: Đặt Hardware Breakpoint tại điểm so sánh cuối cùng
    # Thường là ở cuối hàm 0x18d0. Bạn hãy thử tìm địa chỉ lệnh cmp/memcmp
    # Ở đây tôi giả định bạn sẽ 'ni' cho đến khi tính xong.
    # Để đơn giản cho script này, tôi sẽ dừng sau khi các threads đã giải mã xong code.
    
    # LƯU Ý: Vì SMC phức tạp, cách tốt nhất là dừng tại 0x19b0 (offset so sánh)
    # Tạm thời tôi sẽ lấy kết quả từ Stack $rsp ngay khi vào hàm (đây là ví dụ)
    # Bạn cần thay offset 0x19b0 bằng địa chỉ so sánh thật bạn tìm được bằng 'rwatch'
    gdb.execute(f"hbreak *({base} + 0x19b0)") 
    gdb.execute("continue")

    # Đọc 55 bytes kết quả từ buffer (Thanh ghi hoặc Stack tùy bài)
    # Giả sử kết quả nằm ở $rsp
    inferior = gdb.selected_inferior()
    res = inferior.read_memory(gdb.parse_and_eval("$rsp"), 55)
    return list(res)

def main():
    gdb.execute("set environment LD_PRELOAD ./bypass.so")
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    
    # Dùng 'A' (65) làm base thay vì 0 để tránh lỗi chuỗi C
    base_chars = "A" * 55
    print("[+] Đang lấy Y_base (với 55 chữ A)...")
    y_base = run_with_input(base_chars)
    
    y_delta = []
    for i in range(55):
        print(f"[*] Đang lấy cột {i}...")
        test_chars = base_chars[:i] + "B" + base_chars[i+1:]
        res = run_with_input(test_chars)
        y_delta.append(res)
        
    print("\n--- DỮ LIỆU ĐÃ TRÍCH XUẤT ---")
    print(f"Y_BASE = {y_base}")
    print(f"Y_DELTA = {y_delta}")

if __name__ == "__main__":
    main()