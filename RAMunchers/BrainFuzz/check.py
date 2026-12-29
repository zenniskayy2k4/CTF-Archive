from PIL import Image
import os

def reconstruct_image(bin_file, output_file, width=28, height=28):
    # Đọc toàn bộ dữ liệu từ file bin
    with open(bin_file, 'rb') as f:
        raw_data = f.read()
    
    file_size = len(raw_data)
    print(f"Kích thước file {bin_file}: {file_size} bytes")

    # Suy đoán chế độ màu dựa trên kích thước file
    if file_size == width * height * 3:
        mode = 'RGB'
        print("Phát hiện định dạng: RGB (3 bytes/pixel)")
    elif file_size == width * height * 4:
        mode = 'RGBA'
        print("Phát hiện định dạng: RGBA (4 bytes/pixel)")
    elif file_size == width * height:
        mode = 'L'
        print("Phát hiện định dạng: Grayscale (1 byte/pixel)")
    else:
        print("Kích thước file không khớp chuẩn 28x28 thông thường.")
        print("Sẽ cố gắng ép kiểu về RGB và cắt/đệm dữ liệu...")
        mode = 'RGB'
        expected_size = width * height * 3
        if file_size < expected_size:
            # Đệm thêm byte 0 (đen) nếu thiếu dữ liệu
            raw_data += b'\x00' * (expected_size - file_size)
        else:
            # Cắt bớt nếu thừa
            raw_data = raw_data[:expected_size]

    try:
        # Dựng lại ảnh từ chuỗi byte
        img = Image.frombytes(mode, (width, height), raw_data)
        
        # Lưu ảnh gốc 28x28
        img.save(output_file)
        
        # Phóng to ảnh gấp 10 lần (280x280) để dễ nhìn bằng mắt thường
        # Dùng Image.NEAREST để giữ nguyên các viền pixel vuông vức (rất quan trọng nếu đây là mã esoteric)
        img_large = img.resize((width * 10, height * 10), Image.NEAREST)
        img_large.save(f"large_{output_file}")
        
        print(f"Đã lưu ảnh gốc thành: {output_file}")
        print(f"Đã lưu ảnh phóng to thành: large_{output_file}")
        
        # Mở ảnh lên xem thử
        img_large.show()
        
    except Exception as e:
        print(f"Có lỗi xảy ra trong quá trình tạo ảnh: {e}")

# Gọi hàm thực thi
reconstruct_image('output.bin', 'extracted_square.png')