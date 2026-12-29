# Dữ liệu từ dump DAT_00104020
raw_data = [0x71, 0x22, 0x90, 0x11, 0x63, 0x74, 0x81, 0x52]

# Bước 1: Mô phỏng FUN_00101bc0 (Giải mã dữ liệu gốc)
decoded_data = []
for i in range(len(raw_data)):
    decoded_data.append(raw_data[i] ^ (i * 5))

print(f"Decoded Data: {[hex(x) for x in decoded_data]}")

# Bước 2: Mô phỏng logic kiểm tra trong FUN_00101c40
order = []
b_var6 = 0x0b
b_var3 = decoded_data[0] ^ 0x55

for i in range(8):
    # Phím đúng phải bằng bVar3 & 3
    correct_plate = b_var3 & 3
    order.append(correct_plate)
    
    if i < 7: # Cập nhật bVar3 cho vòng lặp kế tiếp
        # temp = bVar6 ^ 0x55 ^ decoded_data[i+1]
        temp = ((i + 1) * 11) ^ 0x55 ^ decoded_data[i+1]
        
        # Nếu phím vừa dẫm là số lẻ (1 hoặc 3)
        if correct_plate % 2 != 0:
            b_var3 = (temp >> 4) & 0xFF
        else:
            b_var3 = temp & 0xFF

print(f"Plate Order: {''.join(map(str, order))}")