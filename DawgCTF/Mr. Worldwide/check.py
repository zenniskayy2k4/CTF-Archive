from pwn import *
import subprocess

def solve():
    # Kết nối đến server
    r = remote('nc.umbccd.net', 23456)
    
    # Đọc N
    line = r.recvline().decode().strip()
    if not line: line = r.recvline().decode().strip()
    n = int(line)
    print(f"Nodes: {n}")

    # Đọc ma trận và chuẩn bị dữ liệu gửi cho C++
    matrix_data = f"{n}\n"
    for _ in range(n):
        row_str = r.recvline().decode()
        matrix_data += row_str
        
    # Gọi file C++ đã biên dịch (./solver hoặc solver.exe)
    # shell=True nếu dùng Windows, False nếu dùng Linux
    process = subprocess.Popen(['./solver'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stdout, stderr = process.communicate(input=matrix_data)
    
    result = stdout.strip()
    print(f"Result: {result}")

    # Gửi kết quả cho server
    r.sendlineafter(b":", result.encode())
    
    # Nhận Flag
    print(r.recvall().decode())

if __name__ == "__main__":
    solve()