def solve():
    # Target bytes lấy từ .rodata (Set A - Real Flag)
    target_hex = [
        0xDC, 0x6B, 0xBB, 0x4D, 0xFD, 0x25, 0xE4, 0x7E, 0xC3, 0x26,
        0xF5, 0x72, 0xAB, 0x96, 0xFC, 0x8D, 0x55, 0x10, 0x93, 0xC1,
        0xFD, 0x81, 0x46, 0x5B, 0x7E, 0x33, 0x83, 0x8F, 0x2F
    ]

    # Hằng số lớn
    L1 = 0x2f910ed35ca71942
    L2 = 0x6a124de908b17733

    # Trạng thái khởi tạo
    bVar9 = 0
    cVar8 = 0
    iVar7 = -0x3d & 0xFFFFFFFF # Giả lập số nguyên 32-bit có dấu

    flag_chars = []

    # Hàm xoay bit trái 8-bit
    def ROL(val, n):
        n = n & 7
        return ((val << n) | (val >> (8 - n))) & 0xFF

    # Hàm xoay bit phải 8-bit
    def ROR(val, n):
        n = n & 7
        return ((val >> n) | (val << (8 - n))) & 0xFF

    print("Decrypting...")
    
    for i in range(29):
        final_byte = target_hex[i]

        # --- 1. TÍNH TOÁN CÁC THAM SỐ (Giống chiều xuôi) ---
        
        # sVar5 = (index & 7) * 8
        sVar5 = (i & 7) * 8
        
        # Tính phần K1
        k1_byte = (L1 >> sVar5) & 0xFF
        k1_sum = (k1_byte + cVar8) & 0xFF
        
        # Tính bVar4 (Rotation amount 1)
        # shift = (i * 8 + 16) & 56
        shift_amt_1 = (i * 8 + 0x10) & 0x38
        rot_1 = (L2 >> shift_amt_1) & 0x7
        
        # Tính bVar3 (Temp 2)
        # Temp2 = (L2 >> sVar5) ^ bVar9
        k2_byte = (L2 >> sVar5) & 0xFF
        temp_2 = k2_byte ^ bVar9
        
        # Tính Rotation amount 2 (Dùng iVar7 hiện tại)
        rot_2 = iVar7 & 7

        # --- 2. GIẢI MÃ NGƯỢC (REVERSE MATH) ---
        
        # Bước cuối của mã hóa là: Output = ROR(Result, rot_2)
        # -> Đảo: Result = ROL(Output, rot_2)
        result = ROL(final_byte, rot_2)
        
        # Bước trước đó: Result = (Rotated_Temp1 + iVar7) ^ Temp2
        # -> Đảo: Rotated_Temp1 + iVar7 = Result ^ Temp2
        # -> Đảo: Rotated_Temp1 = (Result ^ Temp2) - iVar7
        xor_res = result ^ temp_2
        rotated_temp_1 = (xor_res - (iVar7 & 0xFF)) & 0xFF
        
        # Bước trước đó: Rotated_Temp1 = ROL(Temp1, rot_1)
        # -> Đảo: Temp1 = ROR(Rotated_Temp1, rot_1)
        temp_1 = ROR(rotated_temp_1, rot_1)
        
        # Bước đầu: Temp1 = k1_sum ^ Input
        # -> Đảo: Input = Temp1 ^ k1_sum
        input_char = temp_1 ^ k1_sum
        
        flag_chars.append(chr(input_char))

        # --- 3. CẬP NHẬT TRẠNG THÁI (Giống chiều xuôi để chuẩn bị cho vòng sau) ---
        
        # Cập nhật cVar8
        cVar8 = (cVar8 + 0x1d) & 0xFF
        
        # Cập nhật bVar9
        bVar9 = (bVar9 + 0x11) & 0xFF
        
        # Cập nhật iVar7
        # iVar7 += final_byte + ((uint)(L1 >> shift) ^ 0xffffffa5)
        shift_l1_update = (i * 8 + 0x18) & 0x38
        term = (L1 >> shift_l1_update) & 0xFF
        magic_val = term ^ 0xffffffa5
        
        iVar7 = (iVar7 + final_byte + magic_val) & 0xFFFFFFFF

    print("Flag found: " + "".join(flag_chars))

if __name__ == "__main__":
    solve()