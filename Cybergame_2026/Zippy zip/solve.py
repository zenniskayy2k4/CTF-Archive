import binascii
import itertools
import string

# Thông số từ file của bạn
TARGET_CRC = 0x03ea002d
KNOWN_PREFIX = b"flag is: SK-CERT{"
# Thường flag kết thúc bằng '}'
SUFFIX = b"}" 

# Tập ký tự khả thi (Thay đổi tùy theo dự đoán của bạn)
# Nếu bạn nghĩ flag là mã Hex, hãy dùng string.hexdigits
CHARSET = string.ascii_letters + string.digits + "_-" 

def crack_crc32():
    print(f"[*] Đang tìm chuỗi có CRC32: {hex(TARGET_CRC)}...")
    
    # Ở đây chúng ta thử brute-force thêm n ký tự vào giữa prefix và suffix
    # Vì 34 bytes là quá dài, hãy thử bắt đầu với n nhỏ (ví dụ 4-6 ký tự) 
    # để xem có ra phần "đầu" của flag không.
    for length in range(1, 7): 
        print(f"[*] Thử độ dài phần ẩn: {length}")
        for guess in itertools.product(CHARSET, repeat=length):
            candidate = KNOWN_PREFIX + "".join(guess).encode() + SUFFIX
            
            # Tính CRC32 (mask 0xFFFFFFFF để khớp định dạng 32-bit)
            if (binascii.crc32(candidate) & 0xFFFFFFFF) == TARGET_CRC:
                print(f"\n[!] THÀNH CÔNG! Flag là: {candidate.decode()}")
                return
    print("\n[-] Không tìm thấy với độ dài đã thử.")

if __name__ == "__main__":
    crack_crc32()