import re
from PIL import Image

def extract_and_decode():
    try:
        content = open('full_dump.hex', 'r').read()
    except FileNotFoundError:
        print("Lỗi: Không tìm thấy file full_dump.hex")
        return

    # Lọc lấy chuỗi Hex sạch từ file dump
    hex_blocks = re.findall(r'[0-9a-f]{4}\s+((?:[0-9a-f]{2}\s+){1,16})', content)
    all_hex = "".join(hex_blocks).replace(" ", "")

    # Tìm các khung FCD (bắt đầu bằng ffc0 + 1 byte frame_num + 256 bytes data)
    # 15 khung x 256 bytes = 3840 bytes, dung lượng rất tốt để chứa Flag!
    frames = re.findall(r'ffc0[0-9a-f]{2}([0-9a-f]{512})', all_hex)
    
    if not frames:
        print("Không tìm thấy khung FCD nào! Kiểm tra lại file dump.")
        return

    print(f"Tìm thấy {len(frames)} khung dữ liệu Fax.")
    raw_data = bytes.fromhex("".join(frames))

    width = 1728
    # Chiều cao tính toán dựa trên lượng data (3840 bytes * 8 bit / 1728 px)
    # Hoặc cứ để rộng rãi 2000px, phần dư sẽ là màu đen/trắng
    height = 2000 

    # Cú pháp đúng cho Pillow Decoder:
    # 'group4' cho T.6 (MMR)
    # 'group3' cho T.4
    decoders = ['group4', 'group3']
    
    for dec in decoders:
        try:
            print(f"Đang thử giải mã với chuẩn: {dec}...")
            # Sửa lỗi ValueError bằng cách gọi đúng tham số decoder
            img = Image.frombytes('1', (width, height), raw_data, dec, 0, 1)
            
            # Đảo màu (Fax thường gửi bit 1 là đen, bit 0 là trắng)
            img_inv = img.point(lambda p: 1 - p)
            
            filename = f'RESULT_{dec}.png'
            img_inv.save(filename)
            print(f"==> Đã tạo file: {filename}")
        except Exception as e:
            print(f"Lỗi khi thử {dec}: {e}")

    print("\nLưu ý: Nếu ảnh ra bị sọc chéo, có thể dữ liệu cần 'Bit Reverse'.")
    # Thủ thuật đảo bit từng byte (Rất phổ biến trong Fax Forensic)
    reversed_data = bytes([int('{:08b}'.format(b)[::-1], 2) for b in raw_data])
    
    try:
        img_rev = Image.frombytes('1', (width, height), reversed_data, 'group4', 0, 1)
        img_rev = img_rev.point(lambda p: 1 - p)
        img_rev.save('RESULT_BIT_REVERSED.png')
        print("==> Đã tạo thêm file: RESULT_BIT_REVERSED.png (đã đảo ngược bit)")
    except:
        pass

if __name__ == "__main__":
    extract_and_decode()