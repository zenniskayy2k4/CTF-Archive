import struct

def the_final_strike():
    with open("HINT.elf", "rb") as f:
        data = f.read()

    print("[*] THE FINAL STRIKE: Đột kích vùng 'Dead Code' từ 0x53c đến 0x800...\n")

    # 1. Tìm vị trí của .text section
    e_shoff = struct.unpack_from("<I", data, 0x20)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x2E)[0]
    e_shnum = struct.unpack_from("<H", data, 0x30)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x32)[0]
    
    shstr_offset = e_shoff + e_shstrndx * e_shentsize
    shstr_off = struct.unpack_from("<I", data, shstr_offset + 0x10)[0]
    shstr_size = struct.unpack_from("<I", data, shstr_offset + 0x14)[0]
    shstrtab = data[shstr_off : shstr_off + shstr_size]
    
    text_offset = 0
    for i in range(e_shnum):
        offset = e_shoff + i * e_shentsize
        sh_name_idx = struct.unpack_from("<I", data, offset)[0]
        name = shstrtab[sh_name_idx:].split(b'\0')[0].decode('ascii', errors='ignore')
        if name == ".text":
            text_offset = struct.unpack_from("<I", data, offset + 0x10)[0]
            break

    if text_offset == 0:
        print("[-] Không tìm thấy section .text!")
        return

    # Lấy chính xác vùng Dead Code
    start_offset = text_offset + 0x500
    end_offset = text_offset + 0x850
    dead_code = data[start_offset : end_offset]
    
    print(f"[+] Đã cô lập vùng Dead Code tại offset {hex(start_offset)} đến {hex(end_offset)}")
    print("[*] Đang dùng 'Nhíp' để gắp các ký tự từ lệnh Load Immediate (LI)...\n")

    extracted_bytes =[]

    # Quét lệnh 32-bit: ADDI rd, x0, imm (Giả lập cho lệnh LI)
    for i in range(0, len(dead_code) - 3, 2):
        word = struct.unpack("<I", dead_code[i:i+4])[0]
        # Kiểm tra: opcode = 0x13, rs1 = 0, funct3 = 0
        if (word & 0x000FF07F) == 0x00000013:
            rd = (word >> 7) & 0x1F
            imm = word >> 20
            if imm > 0x7FF: imm -= 0x1000 # Xử lý số âm
            if rd != 0: # Offensive! (rd khác zero)
                extracted_bytes.append(imm & 0xFF)

    # Quét lệnh 16-bit: C.LI rd, imm
    for i in range(0, len(dead_code) - 1, 2):
        word = struct.unpack("<H", dead_code[i:i+2])[0]
        # Kiểm tra: opcode = 01, funct3 = 010 (0x4001)
        if (word & 0xE003) == 0x4001:
            rd = (word >> 7) & 0x1F
            imm = (((word >> 12) & 0x1) << 5) | ((word >> 2) & 0x1F)
            if imm > 0x1F: imm -= 0x40
            if rd != 0:
                extracted_bytes.append(imm & 0xFF)

    # Chuyển mảng số thành chữ
    raw_str = "".join(chr(b) if 0x20 <= b <= 0x7E else '.' for b in extracted_bytes)
    
    print("[+] Các byte gắp được (Dạng Raw):")
    print("    " + raw_str)

    print("\n[*] Áp dụng chìa khóa giải mã 'ox123' (XOR với 0x23)...")
    xor_str = "".join(chr(b ^ 0x23) if 0x20 <= (b ^ 0x23) <= 0x7E else '.' for b in extracted_bytes)
    print("    " + xor_str)
    
    print("\n[*] Áp dụng Differential XOR (Thuật toán của Flag 1)...")
    for iv in[0x55, 0x00, 0x12, 0x23]:
        diff_str = ""
        prev = iv
        for b in extracted_bytes:
            d = b ^ prev
            diff_str += chr(d) if 0x20 <= d <= 0x7E else '.'
            prev = d
        if "THC" in diff_str or "THCON" in diff_str:
            print(f"\n[!!!] BINGO! Tìm thấy Flag 2 (Differential XOR IV={hex(iv)}):")
            idx = diff_str.find("THC")
            print("      FLAG 2:", diff_str[idx:idx+60].split('}')[0] + "}")
            return

    # Nếu không phải các mã hóa trên, in trực tiếp xem có chuỗi nào rõ ràng không
    if "THC" in raw_str:
        print("\n[!!!] BINGO! Tác giả không hề mã hóa, Flag nằm lộ thiên:")
        idx = raw_str.find("THC")
        print("      FLAG 2:", raw_str[idx:idx+60].split('}')[0] + "}")
    elif "THC" in xor_str:
        print("\n[!!!] BINGO! Giải mã XOR 0x23 thành công:")
        idx = xor_str.find("THC")
        print("      FLAG 2:", xor_str[idx:idx+60].split('}')[0] + "}")

if __name__ == "__main__":
    the_final_strike()