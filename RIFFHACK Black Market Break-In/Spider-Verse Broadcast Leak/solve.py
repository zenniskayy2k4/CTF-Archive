import sys

# Tăng giới hạn xử lý số lớn trong Python (tránh lỗi ValueError)
sys.set_int_max_str_digits(10000)

def integer_cube_root(n):
    """Hàm tìm căn bậc 3 số nguyên bằng Binary Search"""
    low = 0
    high = n
    while low < high:
        mid = (low + high) // 2
        if mid**3 < n:
            low = mid + 1
        else:
            high = mid
    return low

# Thông số đề bài
c = 16061189851687597120996926301104657943371254567888802706085341545044609833111279875378049334585413773524402884958140237544824980651257894051011430259274146027654956734324320859907221246501733764510903950738295836450198242955006792630838088633440092969580163361765729135432881536101

print("[*] Đang tính căn bậc 3 của c...")
m = integer_cube_root(c)

# Kiểm tra xem có đúng là căn bậc 3 hoàn hảo không
if m**3 == c:
    print("[+] Lấy căn thành công! Đang chuyển đổi sang chuỗi văn bản...\n")
    # Chuyển đổi số nguyên m thành bytes, sau đó decode sang string
    flag_bytes = m.to_bytes((m.bit_length() + 7) // 8, byteorder='big')
    print("Flag của bạn là:")
    print(flag_bytes.decode('utf-8'))
else:
    print("[-] Không tìm được căn bậc 3 chính xác. Có vẻ phép modulo n đã xảy ra.")