from PIL import Image
from pwn import xor
import math

def solve():
    # 1. Đọc file ảnh đã bị mã hóa
    try:
        img = Image.open("encrypted_flag.png")
    except FileNotFoundError:
        print("Lỗi: Không tìm thấy file 'encrypted_flag.png'. Hãy lưu ảnh đề bài cho vào cùng thư mục.")
        return

    # Lấy kích thước và dữ liệu pixel thô
    width, height = img.size
    # img.tobytes() sẽ trả về dữ liệu dạng R G B R G B ... giống hàm serialize_pixels
    ct_data = img.tobytes() 

    # 2. Chuẩn bị IV
    # Đề bài cho IV trong file iv.txt
    iv = b"YELLOWSUBMARINES"

    # 3. Phân tách thành các block 16 bytes
    block_size = 16
    blocks = [ct_data[i:i+block_size] for i in range(0, len(ct_data), block_size)]

    recovered_blocks = []

    # 4. Thực hiện đảo ngược quá trình: Enc(Pi) = Ci ^ C(i-1)
    # Block đầu tiên: Enc(P0) = C0 ^ IV
    first_block = xor(blocks[0], iv)
    recovered_blocks.append(first_block)

    # Các block tiếp theo: Enc(Pi) = Ci ^ C(i-1)
    for i in range(1, len(blocks)):
        # blocks[i] là Ciphertext hiện tại
        # blocks[i-1] là Ciphertext trước đó
        # XOR chúng lại sẽ triệt tiêu phần chaining, lộ ra Enc(Plaintext)
        decrypted_proxy = xor(blocks[i], blocks[i-1])
        recovered_blocks.append(decrypted_proxy)

    # 5. Ghép lại thành dữ liệu ảnh
    recovered_data = b"".join(recovered_blocks)

    # Cắt bỏ phần padding thừa (do thuật toán mã hóa thêm padding vào cuối)
    # Dữ liệu ảnh gốc phải có độ dài = width * height * 3 (cho RGB)
    original_size = width * height * 3
    recovered_data = recovered_data[:original_size]

    # 6. Tạo ảnh mới từ dữ liệu đã khôi phục
    try:
        res_img = Image.frombytes("RGB", (width, height), recovered_data)
        res_img.save("flag.png")
        print("Đã giải xong! Hãy mở file 'flag.png' để xem flag.")
    except Exception as e:
        print(f"Có lỗi khi tạo ảnh: {e}")

if __name__ == "__main__":
    solve()