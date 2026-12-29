from pwn import *
import subprocess
import re

def get_pure_serial_key(username):
    # Chạy ltrace trên file đã patch để moi Serial Key
    p = subprocess.Popen(['ltrace', '-s', '150', './mov_patched'], 
                         stdin=subprocess.PIPE, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)
    
    # Gửi username và một key rác
    payload = f"{username}\n123456\n".encode()
    _, err = p.communicate(input=payload)
    out = err.decode(errors='ignore')
    
    # Trích xuất các cụm Hex và dấu gạch ngang
    matches = re.findall(r'sprintf\("([0-9A-F]{2}|-)"', out)
    
    # ĐÂY CHÍNH LÀ SERIAL KEY NGUYÊN BẢN (Ví dụ: C5A8-A43D-EBF8-...)
    serial_key = "".join(matches)
    
    return serial_key

def main():
    r = remote('challenge.ara-its.id', 6767)
    
    while True:
        try:
            # Nhận prompt từ server
            data = r.recvuntil(b'enter key: ').decode()
            print(f"\n{data}")
            
            # Lấy username
            username = data.strip().split('\n')[-2].strip()
            print(f"[+] Đang tạo Serial Key cho: {username}")
            
            # Lấy Serial Key Tinh Khiết
            serial_key = get_pure_serial_key(username)
            print(f"[+] Gửi Serial Key (Không chứa 7.0): {serial_key}")
            
            r.sendline(serial_key.encode())
            
            # Nhận kết quả
            response = r.recvline().decode()
            print(f"[>] Server phản hồi: {response}")
            
            if "Incorrect" not in response:
                print("\n" + "🏆"*25)
                print("[*] PHÁ ĐẢO THÀNH CÔNG!!!")
                print("[*] CỜ CỦA BẠN ĐÂY:")
                print(r.recvall(timeout=3).decode())
                print("🏆"*25)
                break
        except EOFError:
            print("[*] Kết nối bị đóng.")
            break

if __name__ == "__main__":
    main()