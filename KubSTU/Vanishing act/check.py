from PIL import Image, ImageChops

# Load các ảnh LSB (Plane 0) và chuyển về hệ nhị phân (trắng/đen)
img_r = Image.open('wozduhan.bmp_Red_0.png').convert('1')
img_g = Image.open('wozduhan.bmp_Green_0.png').convert('1')
img_b = Image.open('wozduhan.bmp_Blue_0.png').convert('1')

# Thực hiện phép XOR: (Red_0 XOR Green_0) XOR Blue_0
rg_xor = ImageChops.logical_xor(img_r, img_g)
final_xor = ImageChops.logical_xor(rg_xor, img_b)

# Lưu kết quả
final_xor.save('flag_xor_result.png')
print("[+] Đã lưu ảnh XOR thành công!")