import subprocess
import string
import re

# Form flag của giải, nếu khác bạn tự sửa nhé
known_flag = "BKISC{"
charset = string.ascii_letters + string.digits + "_-@!?" + "}"

print("[*] Bắt đầu Brute-force Flag bằng Side-Channel (Instruction Counting)...")

while True:
    max_ins = 0
    best_char = ""
    
    for c in charset:
        test_flag = known_flag + c
        
        # Sử dụng 'perf stat' để chạy chương trình và đếm số lượng chỉ thị CPU (instructions)
        # Bỏ qua output lỗi/chuẩn của chương trình, chỉ lấy bảng thống kê của perf
        cmd = f"perf stat -e instructions ./split '{test_flag}'"
        
        try:
            result = subprocess.run(cmd, shell=True, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
            output = result.stderr
            
            # Regex để trích xuất số đếm instructions từ kết quả của perf
            # Dạng hiển thị thường là: 123,456      instructions
            match = re.search(r'(\d[\d,\.]+)\s+instructions', output)
            
            if match:
                # Xóa dấu phẩy hoặc chấm phân cách hàng nghìn
                ins_count = int(match.group(1).replace(',', '').replace('.', ''))
                
                # Cập nhật nếu số lượng lệnh chạy nhiều hơn
                if ins_count > max_ins:
                    max_ins = ins_count
                    best_char = c
        except Exception as e:
            print("[-] Lỗi chạy perf:", e)
            break
            
    known_flag += best_char
    print(f"[+] Ký tự tiếp theo: '{best_char}' (Số lệnh CPU: {max_ins}) -> Flag hiện tại: {known_flag}")
    
    # Dừng nếu tìm thấy ngoặc đóng
    if best_char == '}':
        print("\n[+] BINGO!!! Flag hoàn chỉnh là:", known_flag)
        break