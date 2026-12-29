import os
import hashlib

base_dir = './64_what_could_this_mean'

# 1. Đọc file Ciphertext
try:
    with open(os.path.join(base_dir, 'what_could_this_mean.txt'), 'r') as f:
        ciphertext = f.read().strip()
except FileNotFoundError:
    print("Lỗi: Không tìm thấy file what_could_this_mean.txt")
    exit()

# 2. Cắt chuỗi thành từng khối 64 ký tự (Vì SHA-256 sinh ra chuỗi hex dài 64 ký tự)
blocks = [ciphertext[i:i+64] for i in range(0, len(ciphertext), 64)]

hash_to_char = {}

print("Đang tính toán mã băm SHA-256 của các bức ảnh...")

# 3. Xây dựng từ điển bằng SHA-256
for char_folder in os.listdir(base_dir):
    folder_path = os.path.join(base_dir, char_folder)
    
    # Chỉ xử lý thư mục chứa 1 ký tự
    if os.path.isdir(folder_path) and len(char_folder) == 1:
        for filename in os.listdir(folder_path):
            if filename.endswith('.jpg'):
                filepath = os.path.join(folder_path, filename)
                
                with open(filepath, 'rb') as img_file:
                    data = img_file.read()
                    
                    # Tính SHA-256 của ảnh
                    sha256_hex = hashlib.sha256(data).hexdigest()
                    hash_to_char[sha256_hex] = char_folder

# 4. Ráp cờ
flag = ""
for block in blocks:
    if block in hash_to_char:
        flag += hash_to_char[block]
    else:
        flag += "?" # Đề phòng có block nào không khớp

print("\nFlag:", flag)