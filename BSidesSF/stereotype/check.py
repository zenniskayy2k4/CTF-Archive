from PIL import Image, ImageChops

# Mở ảnh gốc
img = Image.open('stereotype.png').convert('RGB')
width, height = img.size

# Thử nghiệm với offset (độ lệch). Đối với bài này thường là 100.
offset = 100 

# Tạo hai bản sao của ảnh nhưng lệch nhau 100px
img1 = img.crop((offset, 0, width, height))
img2 = img.crop((0, 0, width - offset, height))

# Dùng phép toán Difference (hoặc XOR) để tìm sự khác biệt
# Những phần giống nhau hoàn toàn sẽ thành màu đen, phần chứa Flag sẽ hiện rõ
result = ImageChops.difference(img1, img2)

# Lưu kết quả
result.save('flag_revealed.png')
print("Đã xuất file flag_revealed.png. Hãy kiểm tra hình ảnh mới!")