import os

# Danh sách (offset, size, tên_file) trích xuất trực tiếp từ mã nguồn C
png_data = [
    # Từ các hàm in thông báo
    (0x180F0, 23405, "obfuscated.png"),
    (0x1DC60, 23405, "prompt.png"),
    
    # Từ validate_checksum_v2 (Chứa T2 -> T9 - Cốt lõi của Flag)
    (0x237D0, 33093, "val_T2.png"),
    (0x2B920, 30908, "val_T3.png"),
    (0x331E0, 31531, "val_T4.png"),
    (0x3AD10, 28920, "val_T5.png"),
    (0x41E10, 29141, "val_T6.png"),
    (0x48FF0, 29332, "val_T7.png"),
    (0x50290, 33585, "val_T8.png"),
    (0x585D0, 30602, "val_T9.png"),
    
    # Từ hàm main (Các check phụ)
    (0x5FD60, 26557, "main_len.png"),
    (0x66520, 28444, "main_X0.png"),
    (0x6D440, 26664, "main_v5.png"),
    (0x73C70, 24751, "main_checksum_bool.png"),
]

# Đọc file binary
with open("chall", "rb") as f:
    data = f.read()

# Tạo thư mục chứa ảnh
os.makedirs("extracted_pngs", exist_ok=True)

# Trích xuất
for offset, size, name in png_data:
    with open(f"extracted_pngs/{name}", "wb") as out:
        out.write(data[offset : offset + size])
        
print(f"Đã trích xuất thành công {len(png_data)} bức ảnh vào thư mục 'extracted_pngs'!")