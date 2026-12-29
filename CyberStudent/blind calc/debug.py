from pwn import *
import time

# Danh sách các payload kiểm tra
tests = [
    ("Check Number", "1"),              # Kiểm tra số
    ("Check Math",   "1+1"),            # Kiểm tra toán tử +
    ("Check Lower",  "vars()"),         # Kiểm tra chữ thường
    ("Check Upper",  "VARS()"),         # Kiểm tra chữ HOA (Braille ASCII chuẩn)
    ("Check Dot",    "1.1"),            # Kiểm tra dấu chấm .
    ("Check Dot 4",  "141"),            # Kiểm tra nếu 4 được map thành . (Braille ASCII)
    ("Check Quote",  "str('a')"),       # Kiểm tra dấu nháy '
    ("Check UQuote", "STR('A')"),       # Kiểm tra dấu nháy ' với chữ HOA
]

def debug_connection():
    print(f"\n{'='*10} BẮT ĐẦU DEBUG {'='*10}")
    
    for name, payload in tests:
        try:
            r = remote('ctf.csd.lol', 5000, level='error')
            
            # Gửi payload
            # Thử gửi kèm newline
            r.sendline(payload.encode())
            
            # Đọc phản hồi
            response = r.recvall(timeout=2).decode(errors='ignore').strip()
            
            if response:
                print(f"[OK] {name:<15}: Payload '{payload}' -> Server trả lời (Len: {len(response)})")
                # print(f"     Raw: {response}") # Bật dòng này nếu muốn xem braille
            else:
                print(f"[FAIL] {name:<13}: Payload '{payload}' -> EOF (Crash/No Output)")
            
            r.close()
        except Exception as e:
            print(f"[ERR] {name:<14}: Lỗi kết nối ({e})")
        
        time.sleep(0.5) # Nghỉ tí cho server đỡ sốc

    print(f"{'='*30}\n")

if __name__ == '__main__':
    debug_connection()