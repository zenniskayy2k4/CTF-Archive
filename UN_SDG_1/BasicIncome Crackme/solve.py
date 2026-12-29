# Các mảng dữ liệu trích xuất từ file nhị phân (Assembly)
# byte_47E0E0: 8 bytes dùng làm khóa XOR ban đầu
byte_47E0E0 = [
    0x11, 0x5F, 0x74, 0x28, 0xBC, 0x6F, 0x83, 0x81
]

# byte_47E0D0: 16 bytes dùng để tính toán Household ID
byte_47E0D0 = [
    0x24, 0x3C, 0x41, 0x4E, 0x8A, 0x0E, 0xE7, 0xB5, 
    0x20, 0x6B, 0x10, 0x18, 0xD8, 0x56, 0xE1, 0xE7
]

# byte_47E0A0: 40 bytes chứa dữ liệu bị mã hóa của Flag (Voucher)
byte_47E0A0 = [
    0x66, 0x27, 0x72, 0x1D, 0x0E, 0x52, 0x50, 0x51, 
    0x55, 0x51, 0x53, 0x52, 0x00, 0x5C, 0x01, 0x5E, 
    0x01, 0x06, 0x07, 0x53, 0x0E, 0x04, 0x5C, 0x01, 
    0x08, 0x57, 0x54, 0x53, 0x00, 0x5C, 0x56, 0x50, 
    0x50, 0x56, 0x50, 0x07, 0x4B, 0x61, 0x64, 0x34
]

def solve_crackme():
    # 1. Tính toán Household ID
    # Công thức: household_id[i] = byte_47E0D0[i] ^ byte_47E0E0[i % 8]
    household_id_bytes = []
    for i in range(16):
        char_val = byte_47E0D0[i] ^ byte_47E0E0[i % 8]
        household_id_bytes.append(char_val)
    
    household_id_str = "".join(chr(c) for c in household_id_bytes)
    print(f"[*] Đã tìm thấy Household ID: {household_id_str}")

    # 2. Tính toán Flag (Voucher)
    # Công thức: flag[j] = byte_47E0A0[j] ^ household_id[j % 16]
    voucher_bytes = []
    for j in range(40):
        char_val = byte_47E0A0[j] ^ household_id_bytes[j % 16]
        voucher_bytes.append(char_val)
        
    voucher_str = "".join(chr(c) for c in voucher_bytes)
    print(f"[*] Flag (Voucher) thu được: {voucher_str}")

if __name__ == "__main__":
    solve_crackme()