import base64

def solve():
    # Đọc dữ liệu từ file ban đầu
    try:
        with open('secret_message.txt', 'rb') as f:
            data = f.read()
        
        # Số lần cần giải mã: 3136 / 64 = 49
        iterations = 3136 // 64
        print(f"Đang bắt đầu giải mã {iterations} lần...")

        for i in range(iterations):
            # Giải mã base64
            data = base64.b64decode(data)
            
            # In tiến độ để theo dõi (tùy chọn)
            if (i + 1) % 10 == 0:
                print(f"Đã xong lần thứ {i + 1}...")

        # Sau 49 lần, dữ liệu cuối cùng sẽ là flag
        final_message = data.decode('utf-8')
        print("\nKết quả tìm thấy:")
        print(final_message)
        
    except Exception as e:
        print(f"Có lỗi xảy ra: {e}")

if __name__ == "__main__":
    solve()