#!/usr/bin/env python3
import sys

def rol8(val, count):
    """
    Thực hiện phép dịch bit vòng trái (Rotate Left) trong phạm vi 8-bit chuẩn kiến trúc x86-64.
    """
    count = count & 7
    if count == 0:
        return val & 0xFF
    return ((val << count) | (val >> (8 - count))) & 0xFF

def solve_calibration_token():
    # 16 byte mục tiêu trích xuất chính xác từ địa chỉ 0x402150 trong phân vùng .rodata
    target_0 = [
        0x5A, 0x06, 0xB5, 0x86, 
        0x17, 0x08, 0x8E, 0xBA, 
        0xC6, 0xD4, 0xD7, 0x06, 
        0xB7, 0x96, 0x38, 0xAE
    ]
    
    local_19 = 0x42  # Trạng thái khởi tạo ban đầu (local_19 = 0x42)
    token_bytes = bytearray()
    
    print("[*] Đang tính toán đảo ngược chuỗi mã hóa...")
    
    for i in range(16):
        # 1. Mô phỏng hàm rol8 toán học từ biến trạng thái vòng trước
        cVar1 = rol8(local_19, i % 5)
        
        # 2. Lấy giá trị mục tiêu tại vị trí i
        bVar2 = target_0[i]
        
        # 3. Đảo ngược phép toán cộng trong phạm vi số nguyên không dấu 8-bit
        diff = (bVar2 - cVar1) & 0xFF
        
        # 4. Tính toán hằng số dựa trên chỉ số vị trí i: ((i << 3) - i) + 0x5a
        const_val = ((i << 3) - i + 0x5a) & 0xFF
        
        # 5. Đảo ngược phép toán XOR để tìm lại byte gốc ban đầu
        p_i = diff ^ const_val
        token_bytes.append(p_i)
        
        # 6. Cập nhật biến trạng thái local_19 cho vòng lặp kế tiếp (với '!' = 33)
        local_19 = (bVar2 ^ (local_19 * 33)) & 0xFF

    print("-" * 50)
    print(f"[+] Kết quả mảng số nguyên (Raw Bytes): {list(token_bytes)}")
    
    # Xuất định dạng chuẩn để copy trực tiếp vào mã nguồn pwn (tránh lỗi UTF-8)
    escaped_bytes = "".join(f"\\x{b:02x}" for b in token_bytes)
    print(f"[+] Định dạng chuỗi Byte Hex: b'{escaped_bytes}'")
    print("-" * 50)
    
    return token_bytes

if __name__ == "__main__":
    solve_calibration_token()