import struct

# --- Helper Functions ---
def rol8(n, c):
    return ((n << c) | (n >> (8 - c))) & 0xFF

def rol64(n, c):
    return ((n << c) | (n >> (64 - c))) & 0xFFFFFFFFFFFFFFFF

# --- Step 1: Generate SBOX1 (FUN_00401320) ---
def gen_sbox1():
    sbox = list(range(256))
    lcg = 0xf5a4ada5
    ptr = 255
    while ptr > 0: 
        lcg = (lcg ^ (lcg << 13)) & 0xFFFFFFFF
        lcg = (lcg ^ (lcg >> 17)) & 0xFFFFFFFF
        lcg = (lcg ^ (lcg << 5)) & 0xFFFFFFFF
        
        swap_idx = lcg % (ptr + 1)
        sbox[ptr], sbox[swap_idx] = sbox[swap_idx], sbox[ptr]
        ptr -= 1
    return sbox

# --- Step 2: Generate SBOX2 (FUN_00401480) ---
def gen_sbox2():
    sbox = [0] * 256
    state = 0x99ed0ebacd107339
    for i in range(256):
        state = (state ^ (state >> 12)) & 0xFFFFFFFFFFFFFFFF
        state = (state ^ (state << 25)) & 0xFFFFFFFFFFFFFFFF
        t = (state ^ (state >> 27)) & 0xFFFFFFFFFFFFFFFF
        state = (t * 0x2545f4914f6cdd1d) & 0xFFFFFFFFFFFFFFFF
        sbox[i] = (state >> 56)
    return sbox

# --- Step 3: Target Data ---
# Đủ 32 bytes từ các mảng DAT_
targets = [
    # 0-11
    0x45, 0xc0, 0x01, 0xfb, 0x1e, 0x3d, 0xfd, 0x2e, 0xe5, 0x7c, 0xcc, 0xb6,
    # 12-21
    0x38, 0xa6, 0x14, 0xf3, 0x60, 0x51, 0xfb, 0x1f, 0xd1, 0xe3,
    # 22-31
    0x03, 0xf1, 0x32, 0xfe, 0xd6, 0x3a, 0x22, 0xf3, 0xad, 0x65
]

# --- Step 4: Solve Logic ---
def solve():
    SBOX1 = gen_sbox1()
    SBOX2 = gen_sbox2()
    
    # Initial State
    uVar16 = 0x4d
    cVar13 = 0x42 
    uVar12 = 0x881db3e005d90dff
    uVar11 = 0xb1eb4606f35cf7f9
    bVar17_state = 0 # Lưu giá trị bVar17 được đọc từ buffer
    cVar15 = 0x2f 
    uVar8_state = 0xe 
    
    # Buffer init
    buffer = [
        0x42, 0x19, 0xa7, 0x5c, 0xd3, 0x0e, 0x91, 0x2f, 
        0x33, 0x77, 0xb1, 0x08, 0xe9, 0x4d, 0x12, 0x6a  
    ]
    
    flag = ""
    print("[-] Đang brute-force flag...")
    
    for lVar9 in range(32): 
        found = False
        target_byte = targets[lVar9]
        
        cVar4 = lVar9
        sVar6 = (lVar9 & 7) << 3
        const_val_1 = (0x6a124de908b17733 >> sVar6) & 0xFF
        const_val_2 = (0x2f910ed35ca71942 >> sVar6) & 0xFF
        
        for char_code in range(32, 127): 
            # 1. Logic tính toán
            bVar3_val = (cVar13 + (uVar12 & 0xFF) + (cVar4 * 0x1f)) & 0xFF
            
            idx_sbox2 = (lVar9 + (uVar12 & 0xFF)) & 0xFF
            val_sbox2 = SBOX2[idx_sbox2]
            
            term_input = (char_code + bVar3_val) & 0xFF
            
            bVar7_temp = ( (cVar4 * 0x13) ^ 
                           ((uVar12 >> 16) & 0xFF) ^ 
                           (uVar11 & 0xFF) ^ 
                           const_val_1 ^ 
                           val_sbox2 ^ 
                           term_input ) & 0xFF
            
            # Tính bit xoay (rotation amount)
            # Dùng bVar17_state (giá trị từ vòng lặp trước/buffer)
            rot_amount = (cVar15 + cVar4 + (bVar17_state ^ (uVar11 & 0xFF))) & 7
            
            # Tra SBOX1
            rol_val = rol8(bVar7_temp, rot_amount)
            idx_sbox1 = ( ((uVar11 >> 32) & 0xFF) ^ uVar8_state ^ rol_val ) & 0xFF
            val_sbox1 = SBOX1[idx_sbox1]
            
            # Kết quả tính toán uVar16
            uVar16_calc = (val_sbox1 ^ (uVar12 & 0xFF) ^ const_val_2 ^ uVar16) & 0xFFFFFFFF
            
            # 2. Kiểm tra
            if (uVar16_calc & 0xFF) == target_byte:
                found = True
                flag += chr(char_code)
                
                # --- FIX QUAN TRỌNG Ở ĐÂY ---
                # Code C: bVar17 = (byte)uVar16;
                # Buffer update dùng (byte)uVar16 chứ không phải rot_amount
                result_byte = uVar16_calc & 0xFF 
                
                # Update Buffer 1
                idx_buf1 = lVar9 & 0xF
                buffer[idx_buf1] = ((result_byte ^ 0xA5) + cVar13 + char_code) & 0xFF
                
                # Update Buffer 2
                bVar3_masked = bVar3_val & 7
                idx_buf2 = (lVar9 + 3) & 0xF
                val_pb = buffer[idx_buf2]
                
                # Code C: cVar15 + bVar17 (lúc này bVar17 là result_byte)
                term_rot = (char_code + result_byte) & 0xFF
                buffer[idx_buf2] = val_pb ^ rol8(term_rot, bVar3_masked)
                
                # Update uVar11, uVar12
                idx_u10 = (uVar16_calc + lVar9) & 0xFF
                uVar10 = SBOX2[idx_u10]
                
                term_u11 = ((char_code ^ uVar16_calc) & 0xFF)
                uVar11 = (term_u11 << sVar6) ^ uVar11
                uVar11 = ((uVar10 ^ 0x9e3779b97f4a7c15) + rol64(uVar11, 7)) & 0xFFFFFFFFFFFFFFFF
                
                term_u12 = (uVar16_calc + 0x3d) ^ (char_code + cVar4)
                uVar12 = ((term_u12 & 0xFF) * 0x100000001b3) + uVar12
                uVar12 &= 0xFFFFFFFFFFFFFFFF
                uVar12 = (uVar12 ^ (uVar12 >> 33)) 
                uVar12 = (uVar12 * 0xc2b2ae3d27d4eb4f) & 0xFFFFFFFFFFFFFFFF 
                uVar12 = (uVar12 ^ (uVar12 >> 29))
                
                # Đọc trạng thái cho vòng lặp kế từ Buffer
                next_idx = lVar9
                cVar13 = buffer[(next_idx + 1) & 0xF]
                cVar15 = buffer[(next_idx + 8) & 0xF]
                bVar17_state = buffer[(next_idx + 12) & 0xF] # Đây là biến state cho vòng sau
                uVar8_state = buffer[(next_idx + 6) & 0xF]
                uVar16 = buffer[(next_idx + 14) & 0xF]
                
                break 
        
        if not found:
            print(f"[-] Không tìm thấy char tại index {lVar9}")
            break
            
    print(f"\n[+] Flag: {flag}")

if __name__ == "__main__":
    solve()