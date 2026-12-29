from pwn import *

# Định nghĩa các tập số (a, b, c) cần test, đảm bảo a > b > c
# Tập trung vào mốc 100 tỷ (100000000000) như gợi ý của đề bài
test_cases = [
    # Tập 1: Các số ngay sát và bằng mốc 100 tỷ
    (100000000002, 100000000001, 100000000000),
    
    # Tập 2: a bằng 100 tỷ, b và c là các số nhỏ nhất
    (100000000000, 2, 1),
    
    # Tập 3: a nhỉnh hơn 100 tỷ một chút, b và c nhỏ
    (100000000001, 2, 1),
    
    # Tập 4: Thử các số nhỏ giật mình (troll)
    (3, 2, 1),
    
    # Tập 5: Thử các số cực lớn vượt xa 100 tỷ
    (999999999999, 999999999998, 999999999997)
]

def main():
    HOST = 'challs.umdctf.io'
    PORT = 30301

    for a, b, c in test_cases:
        log.info(f"Đang thử nghiệm bộ số: a={a}, b={b}, c={c}")
        
        try:
            # Mở kết nối nc tới server
            r = remote(HOST, PORT, level='debug') 
            
            # Đợi server in ra dòng nhắc nhở
            r.recvuntil(b"enter positive integers a,b,c; one per line:\n", timeout=5)
            
            # Gửi 3 số lên server
            r.sendline(str(a).encode())
            r.sendline(str(b).encode())
            r.sendline(str(c).encode())
            
            # Đọc phản hồi từ server
            # Đợi một chút để server xử lý lệnh
            response = r.recvall(timeout=3).decode('utf-8', errors='ignore').strip()
            
            # Kiểm tra xem phản hồi có phải là incorrect không
            if "incorrect" not in response.lower() and response != "":
                log.success(f"THÀNH CÔNG! Tìm thấy kẽ hở với bộ số ({a}, {b}, {c})")
                print(f"\n[+] Phản hồi từ server (Có thể là Flag):\n{response}\n")
                r.close()
                break # Dừng lại nếu đã tìm thấy flag
            else:
                log.failure("Thất bại (Server trả về incorrect hoặc không phản hồi).")
                
            r.close()
            
        except EOFError:
            log.error("Server đã ngắt kết nối đột ngột.")
        except Exception as e:
            log.error(f"Có lỗi xảy ra: {e}")

if __name__ == "__main__":
    main()