import os

def solve():
    # Đường dẫn trỏ tới file .flagdata đã được binwalk trích xuất
    file_path = ".flagdata"
    
    if not os.path.exists(file_path):
        print(f"[-] Không tìm thấy file {file_path}. Bạn kiểm tra lại đường dẫn nhé!")
        return

    # Đọc dữ liệu byte thô (raw bytes) từ file để không bị mất các ký tự ẩn
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()

    # Dựa vào format giải đấu, ta biết chắc chắn file bắt đầu bằng "tjctf{"
    known_prefix = b"tjctf{"

    # Tìm khóa XOR bằng cách: Byte mã hóa đầu tiên ^ Byte gốc đầu tiên = Khóa (Key)
    # Phép toán XOR có tính chất đảo ngược: A ^ B = C => A ^ C = B
    xor_key = encrypted_data[0] ^ known_prefix[0]
    print(f"XOR Key: {hex(xor_key)} (Hệ thập phân: {xor_key})")

    # Tiến hành giải mã toàn bộ dữ liệu bằng key vừa tìm được
    decrypted_flag = bytearray()
    for byte in encrypted_data:
        decrypted_flag.append(byte ^ xor_key)

    # In kết quả ra màn hình
    print(f"Flag: {decrypted_flag.decode('utf-8', errors='ignore')}")

if __name__ == "__main__":
    solve()