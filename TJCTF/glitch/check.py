from PIL import Image

# Tên file ảnh gốc của bạn (bạn có thể đổi tên file cho dễ đánh máy)
filename = "g̵͕̗͑̅l̶̢̂̚ḭ̶̐͗t̴͔̞̒͐c̸̭͈̄h̷̨̞͊͠.png" 
img = Image.open(filename)

# Lấy mảng chứa các chỉ số (Index) của pixel
indices = list(img.getdata())
width, height = img.size

print("Đang phân tích và trích xuất các Bit Planes...")

# Duyệt qua 8 bit (từ 0 đến 7)
for bit in range(8):
    # Tạo một bức ảnh trắng đen mới (Mode '1' là ảnh nhị phân đen/trắng)
    out_img = Image.new('1', (width, height))
    
    # Dùng phép toán Bitwise để lấy ra bit thứ 'bit' của từng pixel
    # Nếu bit đó là 1 thì trả về 1 (trắng), nếu là 0 thì trả về 0 (đen)
    plane_data = [(val >> bit) & 1 for val in indices]
    
    # Ghi dữ liệu vào ảnh và lưu lại
    out_img.putdata(plane_data)
    out_filename = f"bitplane_{bit}.png"
    out_img.save(out_filename)
    print(f"Đã lưu: {out_filename}")

print("\nHoàn tất! Hãy mở lần lượt các file từ bitplane_0.png đến bitplane_7.png")
print("Cờ (Flag) thường sẽ hiện ra rất rõ ràng dưới dạng chữ đen trắng ở một trong các file này!")