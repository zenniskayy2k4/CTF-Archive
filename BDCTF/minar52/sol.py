def solve_final():
    # Dữ liệu chính xác 100% từ decompiler
    local_b8 = [
        0x4f, 0x6c, 0x73, 0x0e, 0x1f, 0x08, 0x69, 0x1b, 0x02, 0x05, 
        0xb2, 0x46, 0x56, 0x0b, 0x09, 0x7e, 0x70, 0x6f, 0x3e, 0xc2
    ]

    # Xây dựng lại local_75 một cách máy móc, theo đúng thứ tự
    local_75 = [0] * 101
    
    local_75[8] = 0x5f
    local_75[17] = 0x02
    local_75[18] = 0x05
    
    s = b"1952\x10#7K"
    for i in range(len(s)):
        local_75[i] = s[i]
        
    local_75[9] = ord('O')
    local_75[10] = ord('l')
    local_75[11] = ord('s')
    local_75[12] = 0x0e
    local_75[13] = 0x1f
    local_75[14] = 0x08
    local_75[15] = ord('i')
    local_75[16] = 0x1b
    local_75[19] = -0x4e & 0xff  # 0xb2
    local_75[20] = ord('F')
    local_75[21] = ord('V')
    local_75[22] = 0x0b
    local_75[23] = 0x09
    local_75[24] = ord('~')
    local_75[25] = ord('p')
    local_75[26] = ord('o')
    local_75[27] = ord('>')
    local_75[28] = -0x3e & 0xff # 0xc2
    
    # Mảng để chứa flag
    flag = [0] * 20
    flag[0] = ord('B')

    # Vòng lặp giải mã (thuật toán không thay đổi)
    for uVar6 in range(1, 20):
        # Trình biên dịch dùng trick này để chia số nguyên
        # (uVar6 // 3) & ~3 tương đương với làm tròn xuống bội số của 4
        complex_part = ((uVar6 // 3) & 0xfffffffffffffffc) + (uVar6 // 5)
        
        idx1 = uVar6 & 3
        idx2 = (uVar6 - complex_part) + 4
        
        val_from_b8 = local_b8[uVar6]
        val_from_75_1 = local_75[idx1]
        val_from_75_2 = local_75[idx2]

        decrypted_byte = (val_from_b8 ^ 0xcc) - val_from_75_1 - val_from_75_2
        
        flag[uVar6] = decrypted_byte & 0xFF

    final_flag = "".join([chr(c) for c in flag])
    return final_flag

# In ra flag
flag_content = solve_final()
print(f"Flag chính xác là: {flag_content}")
print(f"Flag cuối cùng: BDSEC{{{flag_content}}}")