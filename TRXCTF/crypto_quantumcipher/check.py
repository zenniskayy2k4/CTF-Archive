from pwn import *
import re

context.log_level = 'debug'

def solve_quantum_cipher():
    flag_chars = {}
    flag_len = 0
    
    # Regex để trích xuất giá trị số bên trong np.complex128(...)
    complex_pattern = re.compile(r'np\.complex128\(([^)]+)\)')
    
    for char_code in range(32, 127):
        r = remote('quantumcipher.ctf.theromanxpl0.it', 9099)
        
        # Nhận Menu
        r.recvuntil(b'> ')
        
        # Option 2: Lấy ciphertext của cờ
        r.sendline(b'2')
        flag_ct_str = r.recvline().decode().strip()
        r.recvuntil(b'> ')
        
        # Trích xuất toàn bộ số phức thành list các chuỗi (strings)
        flag_ct_list = complex_pattern.findall(flag_ct_str)
        # Chia thành các block 256 phần tử
        flag_blocks = [flag_ct_list[i:i+256] for i in range(0, len(flag_ct_list), 256)]
        
        if flag_len == 0:
            flag_len = len(flag_blocks)
            print(f"[+] Độ dài của Flag: {flag_len} bytes")
            
        # Option 1: Yêu cầu server mã hóa 1 ký tự đang dò
        r.sendline(b'1')
        r.recvuntil(b'What do you wanna encrypt? (one hex byte) ')
        
        # Gửi dạng hex
        hex_char = hex(char_code)[2:].zfill(2)
        r.sendline(hex_char.encode())
        
        char_ct_str = r.recvline().decode().strip()
        char_ct_list = complex_pattern.findall(char_ct_str)
        
        # Lấy 256 chuỗi phần tử cuối cùng để so sánh
        char_block = char_ct_list[-256:]
        
        # So sánh block của ký tự với các block của cờ
        for i, block in enumerate(flag_blocks):
            if block == char_block:
                flag_chars[i] = chr(char_code)
                print(f"[+] Đã tìm thấy '{chr(char_code)}' tại vị trí thứ {i}")
                
        r.close()
        
        # In ra tiến trình
        current_flag = "".join([flag_chars.get(i, "_") for i in range(flag_len)])
        print(f"[*] Tiến trình: {current_flag}")
        
        if "_" not in current_flag:
            print(f"\n[!] Chúc mừng! Cờ hoàn chỉnh là: {current_flag}")
            break

if __name__ == '__main__':
    context.log_level = 'error'
    solve_quantum_cipher()