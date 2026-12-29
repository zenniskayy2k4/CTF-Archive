def solve_orbital_docking():    
    # 1. Giải mã Docking Phrase
    obfuscated_phrase = [0x7f, 0x43, 0x5e, 0x25, 0x37, 0x11, 0xef, 0xf6, 0xd0, 0xcd, 0xab, 0xb5]
    phrase = ""
    
    for i in range(12):
        mask = (i * 0x11 + 0x1b) & 0xFF  # Ép kiểu về 1 byte
        char_val = obfuscated_phrase[i] ^ mask
        phrase += chr(char_val)
        
    print(f"[*] Docking phrase: {phrase}")

    # 2. Tính toán Alignment Window (Grid Offset)
    grid_offset = 0
    for i in range(len(phrase)):
        grid_offset += ord(phrase[i]) * (i + 3)
        
    alignment_window = (grid_offset % 1000) + 200
    print(f"[*] Alignment window: {alignment_window}")

    # 3. Giải mã Flag
    encoded_flag = [
        0xda, 0xa1, 0xb5, 0xad, 0xa4, 0xa8, 0x9b, 0xa0, 0xdf, 0x88, 0x96, 0xdf,
        0x80, 0x30, 0x91, 0x55, 0x68, 0x3a, 0x7f, 0x7c, 0x1a, 0x58, 0x57, 0x75,
        0x42, 0x70, 0x4c, 0x32, 0x79, 0x28, 0x6b, 0x2e, 0x1a
    ]
    
    # Do hàm _print_flag nhận iVar2 (alignment_window) dưới dạng kiểu "char"
    # Nên ta cần mask nó với 0xFF (tương đương % 256)
    param_2 = alignment_window & 0xFF 
    
    flag = ""
    for i in range(len(encoded_flag)):
        # Công thức giải mã: encoded_flag[i] ^ ( (i * 5) + phrase[i % 12] + param_2 )
        # Lưu ý: Các phép cộng bên trong ngoặc sinh ra char (1 byte) nên phải mask bằng 0xFF
        key_byte = ((i * 5) + ord(phrase[i % 12]) + param_2) & 0xFF
        decrypted_char = encoded_flag[i] ^ key_byte
        flag += chr(decrypted_char)
        
    print(f"[*] Flag: {flag}")
    print("----------------------------")

if __name__ == "__main__":
    solve_orbital_docking()