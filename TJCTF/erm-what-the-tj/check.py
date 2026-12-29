from pwn import *
import time

context.log_level = 'info'

host = 'tjc.tf'
port = 31003

names_to_try = [
    "Mr. Gabriel Asel",
    "Chappy Gabriel",
    "Gabriel Chappy",
    "Assel Chappy",
    "Assel Gabriel",
]

# Các đáp án đã biết là chính xác
answers = [
    b"1964",
    b"I will uphold academic and personal integrity in the TJ community.",
    b"$200",
    b"Clash Royale",
    b"Marine Biology"
]

for name in names_to_try:
    print(f"[*] Đang thử tên: {name}")
    try:
        # Mở kết nối tới server
        r = remote(host, port)
        
        # Câu 1
        r.recvuntil(b"Your answer: ")
        r.sendline(answers[0])
        
        # Câu 2
        r.recvuntil(b"Your answer: ")
        r.sendline(answers[1])
        
        # Câu 3
        r.recvuntil(b"Your answer: ")
        r.sendline(answers[2])
        
        # Câu 4
        r.recvuntil(b"Your answer: ")
        r.sendline(answers[3])
        
        # Câu 5
        r.recvuntil(b"Your answer: ")
        r.sendline(answers[4])
        
        # Câu 6 (Câu đang kẹt)
        r.recvuntil(b"Your answer: ")
        r.sendline(name.encode())
        
        # Lấy toàn bộ phản hồi sau câu 6
        response = r.recvall(timeout=3).decode('utf-8', errors='ignore')
        
        if "Incorrect" not in response:
            print(f"\n[+] BINGO! Tên chính xác là: {name}")
            print(f"[+] Phản hồi từ server (Có thể chứa FLAG):\n{response}")
            break
        else:
            print("[-] Sai.")
            
        r.close()
        
        # Nghỉ 1 giây để tránh bị server ban IP vì spam request quá nhanh
        time.sleep(1)
        
    except Exception as e:
        print(f"[!] Lỗi kết nối: {e}")