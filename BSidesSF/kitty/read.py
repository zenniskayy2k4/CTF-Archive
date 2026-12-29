from PIL import Image

try:
    # Mở file PPM bạn vừa tạo
    img = Image.open("final_flag.ppm")
    # Lưu lại dưới dạng PNG chuẩn
    img.save("flag_readable.png")
    print("Thành công! Đã tạo file flag_readable.png")
except Exception as e:
    print(f"Lỗi khi chuyển đổi: {e}")