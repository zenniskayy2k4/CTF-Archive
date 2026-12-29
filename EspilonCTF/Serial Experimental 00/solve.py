from pwn import *
import threading

# Kết nối
tx = remote('espilon.net', 33902) # Đầu đọc
rx = remote('espilon.net', 33903) # Đầu ghi

print("[+] Connected! Listening on TX, sending to RX...")

def listen_tx():
    try:
        while True:
            data = tx.recv(timeout=0.1)
            if data:
                # In dữ liệu nhận được từ TX ra màn hình
                print(data.decode(errors='ignore'), end='', flush=True)
    except EOFError:
        print("\n[!] TX Connection closed.")

# Chạy luồng đọc TX riêng biệt
t = threading.Thread(target=listen_tx, daemon=True)
t.start()

# Ở luồng chính, chúng ta gửi input từ bàn phím vào RX
try:
    while True:
        cmd = input("") # Nhập lệnh từ terminal
        rx.sendline(cmd.encode())
except KeyboardInterrupt:
    print("\n[+] Exiting...")
finally:
    tx.close()
    rx.close()