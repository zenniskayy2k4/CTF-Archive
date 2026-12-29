def get_bit(data_bytes, bit_idx):
    """Lấy bit tại vị trí bit_idx (Big-endian)"""
    byte_ptr = bit_idx // 8
    shift = 7 - (bit_idx % 8)
    return (data_bytes[byte_ptr] >> shift) & 1

def unjenga(bits, pos):
    """Đảo ngược thao tác Jenga: Lấy bit cuối đưa về vị trí pos"""
    last_bit = bits.pop()
    bits.insert(pos, last_bit)

def solve():
    # 1. Đọc file encrypted.bin 
    try:
        with open("encrypted.bin", "rb") as f:
            enc_data = f.read()
    except FileNotFoundError:
        print("Không tìm thấy file encrypted.bin!")
        return

    # Khóa được lấy từ đề bài [cite: 1, 2]
    key = b"take-a-block-from-the-bottom-and-put-it-on-top"
    total_bits = len(enc_data) * 8
    
    # Chuyển dữ liệu đã mã hóa thành mảng các bit (0 và 1)
    bits = []
    for b in enc_data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)

    # 2. Mô phỏng lại quá trình mã hóa để lấy danh sách các thao tác (Stack)
    ops_stack = []
    uVar6 = 0 # index bit dữ liệu
    lVar5 = 0 # index bit khóa
    lVar1 = total_bits - 1
    limit = lVar1 - (lVar1 % 3)
    
    key_len_bits = len(key) * 8

    while uVar6 < limit:
        # Lấy bit của khóa theo logic FUN_00401286 
        key_bit = get_bit(key, lVar5 % key_len_bits)
        
        if key_bit == 1:
            # Mã hóa thực hiện jenga(uVar6 + 1)
            ops_stack.append(uVar6 + 1)
            uVar6 += 2
        else:
            # Mã hóa thực hiện jenga(uVar6) rồi jenga(uVar6 + 1)
            ops_stack.append(uVar6)
            ops_stack.append(uVar6 + 1)
            uVar6 += 1
        lVar5 += 1

    # 3. Thực hiện giải mã ngược (từ cuối stack về đầu)
    for pos in reversed(ops_stack):
        unjenga(bits, pos)

    # 4. Chuyển đổi mảng bit ngược lại thành bytes
    dec_bytes = bytearray()
    for i in range(0, len(bits), 8):
        byte_val = 0
        for bit in bits[i:i+8]:
            byte_val = (byte_val << 1) | bit
        dec_bytes.append(byte_val)

    print(f"Flag: {dec_bytes.decode(errors='ignore')}")

if __name__ == "__main__":
    solve()