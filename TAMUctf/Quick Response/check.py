from PIL import Image, ImageOps
from pyzbar.pyzbar import decode

def solve_qr():
    print("[*] Đang đọc ảnh gốc quick-response.png...")
    try:
        # Bắt buộc dùng lại file GỐC chưa qua chỉnh sửa
        img = Image.open("quick-response.png").convert("RGB")
    except Exception as e:
        print("Không tìm thấy ảnh gốc!")
        return

    # 1. Đảo màu ảnh về chuẩn (Đen/Trắng)
    img = ImageOps.invert(img)
    print("[*] 1. Đã đảo màu.")

    # 2. Xoay ngược chiều kim đồng hồ 90 độ để đưa về đúng chiều
    # (Hàm rotate(90) của PIL mặc định xoay ngược chiều kim đồng hồ)
    img = img.rotate(90)
    print("[*] 2. Đã xoay về đúng chiều.")

    # Lúc này: 
    # - Góc Trái-Trên (TL) & Phải-Trên (TR) đã là ô định vị chuẩn.
    # - Góc Phải-Dưới (BR) đã là ô căn chỉnh chuẩn.
    # - Góc Trái-Dưới (BL) đang là rác (do góc hỏng bị xoay xuống đây).
    
    # 3. Vá góc Trái-Dưới (BL) bằng cách copy từ Trái-Trên (TL)
    w, h = img.size
    module_size = w // 29  # Kích thước 1 ô pixel nhỏ
    finder_size = 7 * module_size # Kích thước 1 ô định vị (7x7)

    # Cắt ô xịn ở Trái-Trên
    good_finder = img.crop((0, 0, finder_size, finder_size))
    # Dán đè xuống Trái-Dưới
    img.paste(good_finder, (0, h - finder_size))
    print("[*] 3. Đã vá góc bị hỏng.")

    # 4. Thêm Quiet Zone (Viền trắng) để mắt đọc nhận diện
    quiet_zone = 4 * module_size
    final_img = ImageOps.expand(img, border=quiet_zone, fill='white')
    print("[*] 4. Đã thêm viền trắng.")

    output_file = "PERFECT_QR.png"
    final_img.save(output_file)
    print(f"[*] Đã lưu ảnh hoàn hảo tại: {output_file}")

    # Quét mã lấy Flag
    print("[*] Đang giải mã...")
    decoded_objects = decode(final_img)
    
    if decoded_objects:
        flag = decoded_objects[0].data.decode('utf-8')
        print("\n" + "🎉"*20)
        print("🚩 FLAG LÀ: ", flag)
        print("🎉"*20)
    else:
        print("[!] Có gì đó sai sai... Bạn mở file PERFECT_QR.png quét tay thử nhé.")

if __name__ == "__main__":
    solve_qr()