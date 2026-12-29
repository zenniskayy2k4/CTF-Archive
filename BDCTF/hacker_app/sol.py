import base64
import struct

# ================== Dữ liệu từ file Java ==================

# Chuỗi Base64 chứa flag đã mã hóa
zN2LpB = "ioFOE6/xXoxB5M02UsaVQAhuQVC5f8+PMMgwOwGbmE0R7n6qyRQ9qwCzCgDVYWc6"

# Các khóa có thể có (dưới dạng số nguyên)
mK4pJ1 = [0x4AC93E17, 0xDE9A3214, 0xD2C3E1F0, 0xBEEFCAFE, 0xC0FFEE01, 0xBAADF00D, 0xCAFEBABE, 0x8BADF00D]
rX3gT9_str = ["4AC93E17", "DE9A3214", "D2C3E1F0", "BEEFCAFE", "C0FFEE01", "BAADF00D", "CAFEBABE", "8BADF00D"]


# Khóa cho thuật toán XTEA-like (dưới dạng số nguyên 32-bit không dấu)
vY7kD3_signed = [253635900, 1264216440, -2053724232, -908399620]
vY7kD3 = [k & 0xFFFFFFFF for k in vY7kD3_signed]

# S-Box (Bảng thay thế)
jN5fC2 = [0] * 256
for i in range(256):
    jN5fC2[i] = ((i * 73) + 41) & 255

# S-Box đảo ngược (để giải mã)
inv_jN5fC2 = [0] * 256
for i in range(256):
    inv_jN5fC2[jN5fC2[i]] = i

# ================== Các hàm giải mã (Đã sửa lỗi) ==================

def reverse_yW0qH1(data):
    """Đảo ngược hàm yW0qH1 (Quay bit và S-Box)"""
    out = bytearray(len(data))
    for i, byte in enumerate(data):
        # Quay phải 5 bit để đảo ngược phép quay trái 5 bit
        rotated = ((byte & 0xFF) >> 5) | ((byte << 3) & 0xFF)
        # Tra S-Box đảo ngược
        out[i] = inv_jN5fC2[rotated]
    return bytes(out)

def reverse_uE9rC5(data):
    """Đảo ngược hàm uE9rC5 (Giải mã XTEA-like) - PHIÊN BẢN ĐÃ SỬA LỖI"""
    out = bytearray()
    delta = 0x9E3779B9  # Hằng số chuẩn của XTEA

    for i in range(0, len(data), 8):
        block = data[i:i+8]
        # Chuyển 8 byte thành 2 số nguyên 32-bit không dấu
        v0, v1 = struct.unpack('>II', block)
        
        # Sum ban đầu cho giải mã là sum sau 16 vòng mã hóa
        sum_val = (delta * 16) & 0xFFFFFFFF

        # Chạy 16 vòng giải mã
        for r in range(16):
            # Đảo ngược phép tính cho v1
            term2_key = (vY7kD3[(sum_val >> 11) & 3] + sum_val) & 0xFFFFFFFF
            term2_data = (((v0 << 4) & 0xFFFFFFFF) ^ (v0 >> 5)) + v0
            v1 = (v1 - (term2_data ^ term2_key)) & 0xFFFFFFFF
            
            # Đảo ngược phép tính cho v0
            term1_key = (vY7kD3[sum_val & 3] + sum_val) & 0xFFFFFFFF
            term1_data = (((v1 << 4) & 0xFFFFFFFF) ^ (v1 >> 5)) + v1
            v0 = (v0 - (term1_data ^ term1_key)) & 0xFFFFFFFF
            
            # Cập nhật sum ngược lại với quá trình mã hóa
            sum_val = (sum_val - delta) & 0xFFFFFFFF

        out.extend(struct.pack('>II', v0, v1))

    # Loại bỏ padding
    padding_val = out[-1]
    if padding_val > 0 and padding_val <= 8 and all(b == padding_val for b in out[-padding_val:]):
        return bytes(out[:-padding_val])
    return bytes(out)

def reverse_oX8jZ6(data, key):
    """Đảo ngược hàm oX8jZ6 (XOR và đảo ngược chuỗi)"""
    d = bytearray(data)
    # Bước 1: XOR với khóa (phép toán đảo ngược của chính nó)
    for i in range(len(d)):
        shift = (i % 4) * 8
        d[i] ^= (key >> shift) & 0xFF
    
    # Bước 2: Đảo ngược mảng byte (phép toán đảo ngược của chính nó)
    return bytes(d[::-1])

# ================== Chương trình chính ==================

def main():
    encrypted_data = base64.b64decode(zN2LpB)
    print(f"Dữ liệu đã mã hóa (raw): {encrypted_data.hex().upper()}")
    print("-" * 50)

    for i, key in enumerate(mK4pJ1):
        print(f"[*] Thử với khóa {i}: {hex(key).upper()} ({rX3gT9_str[i]})")
        
        try:
            # Áp dụng các bước giải mã theo thứ tự ngược lại
            step1 = reverse_yW0qH1(encrypted_data)
            step2 = reverse_uE9rC5(step1)
            decrypted = reverse_oX8jZ6(step2, key)
            
            result_str = decrypted.decode('utf-8', errors='ignore')
            print(f"    Kết quả: {result_str}")
            
            if result_str.startswith("BDSEC{"):
                print("\n[+] Flag đã được tìm thấy!")
                break
                
        except Exception as e:
            print(f"    Lỗi: {e}")
        print("-" * 50)

if __name__ == '__main__':
    main()