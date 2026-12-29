#!/usr/bin/env python3
from pwn import *

# --- Cấu hình ---
HOST = 'chall.blackpinker.com' 
PORT = 33153
# -----------------

def get_xor_sum(data: bytes) -> int:
    """Tính tổng XOR của tất cả các byte trong dữ liệu"""
    result = 0
    for b in data:
        result ^= b
    return result

def solve():
    """Hàm chính để kết nối, chơi game và lấy flag."""
    context.log_level = 'info'
    io = remote(HOST, PORT)
    
    num_rounds = 3 * 37
    
    for i in range(num_rounds):
        try:
            log.info(f"Vòng {i + 1}/{num_rounds}")
            io.recvuntil(b'Plaintext (hex) ')
            
            # Gửi plaintext: luôn là một byte 0x00
            # Sẽ được padding thành 0x00 + 0x0f*15
            plaintext = b'\x00'
            io.sendline(plaintext.hex().encode())
            
            # Nhận kết quả từ server
            server_output_hex = io.recvline().strip()
            server_output_bytes = bytes.fromhex(server_output_hex.decode())
            
            # Tính tổng XOR
            xor_sum = get_xor_sum(server_output_bytes)
            log.info(f"Tổng XOR là {xor_sum}")
            
            # Tổng XOR của real ciphertext sẽ là một giá trị cố định
            # Trong khi đó, tổng XOR của random bytes sẽ thay đổi ngẫu nhiên
            # Dựa vào các lần chạy trước, XOR_SUM của real ciphertext là 15
            EXPECTED_XOR_SUM = 15
            
            if xor_sum == EXPECTED_XOR_SUM:
                guess = 1  # Rất có thể là ciphertext thật
                log.info(f"Tổng XOR là {xor_sum} = {EXPECTED_XOR_SUM}. Đoán là ciphertext thật (1).")
            else:
                guess = 0  # Rất có thể là random bytes
                log.info(f"Tổng XOR là {xor_sum} ≠ {EXPECTED_XOR_SUM}. Đoán là random (0).")
            
            io.recvuntil(b'Guess what? ')
            io.sendline(str(guess).encode())
            
            # Đọc phản hồi
            feedback = io.recvline()
            if b'next time' in feedback:
                actual = 1 if '!= 1' in feedback.decode() else 0
                log.failure(f"Đoán sai! Thực tế là {actual}. (Tổng XOR: {xor_sum})")
                io.close()
                return
            else:
                log.success(f"Đoán đúng! (Tổng XOR: {xor_sum})")

        except EOFError:
            log.error("Lỗi EOF: Server đã đóng kết nối.")
            io.close()
            return
        except Exception as e:
            log.error(f"Lỗi không mong muốn: {e}")
            io.close()
            return
            
    log.success("Đã thắng tất cả các vòng!")
    flag = io.recvall(timeout=2).decode()
    log.success(f"Flag: {flag.strip()}")
    io.close()

if __name__ == "__main__":
    solve()