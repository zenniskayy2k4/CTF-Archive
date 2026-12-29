from sympy.ntheory.modular import crt

def ROL(val, r_bits, max_bits=32):
    val &= 0xFFFFFFFF
    r_bits &= 0x1F
    return ((val << r_bits) | (val >> (max_bits - r_bits))) & 0xFFFFFFFF

# Đã được parse từ hex dump của bạn (Little Endian, 32-bit uint)
DAT_00499ce0 = [
    0x134043c3, 0x51fee008, 0xe594fb78, 0xa1b27c1c, 0x503cf504, 0x54ce6868, 0xfd78b8eb, 0xd4334dc6,
    0x41f65480, 0x762f3c71, 0x405f7bd6, 0xe368efe4, 0x6eeab2b6, 0x4e218ade, 0xd7b97563, 0xc1dae0c2,
    0xb7367aee, 0x8b5fc113, 0x321ebb97, 0x9c6676e9, 0x2e78ecec, 0xbe00a5fa, 0x839a8dd5, 0x4e01533f,
    0x6023fb0c, 0xc669fec3, 0x15e17335
]

DAT_00499de0 = [
    0x00004637, 0x000112d9, 0x00000be3, 0x00000800, 0x0001ab2f, 0x0000653e, 0x00007a27, 0x00008025,
    0x0000fb9f, 0x0000ad47, 0x00006056, 0x0000a377, 0x00004fd6, 0x00002c84, 0x00007b82, 0x00007a44,
    0x0000a33c, 0x0000331e, 0x0000a9f8, 0x000095d6, 0x00008d7a, 0x00017b6c, 0x000025d2, 0x00015213,
    0x00000b35, 0x00003836, 0x00008c0e
]

DAT_00499ee0 = [
    0x000117d1, 0x000117d1, 0x000117df, 0x000117ef, 0x0001180d, 0x0001180d, 0x0001181f, 0x0001183d,
    0x00011851, 0x00011861, 0x0001186d, 0x0001187f, 0x0001188d, 0x0001189d, 0x000118b5, 0x000118c7,
    0x000118db, 0x000118e5, 0x000118fd, 0x0001190b, 0x0001191b, 0x0001192f, 0x0001193f, 0x00011953,
    0x0001196b, 0x00011975, 0x00011989
]

DAT_00499e60 = [
    0x00012f49, 0x00012f5b, 0x00012f71, 0x00012f83, 0x00012f97, 0x00012faf, 0x00012fc1, 0x00012fd7,
    0x00012ff5, 0x0001300f, 0x00013019, 0x00013045, 0x00013045, 0x00013069, 0x0001307f, 0x00013091,
    0x0001309f, 0x000130b7, 0x000130cf, 0x000130e1, 0x000130ff, 0x00013115, 0x00013129, 0x00013139,
    0x0001314d, 0x00013163, 0x0001317b
]

DAT_00499d60 = [
    0x00008cf0, 0x00000639, 0x00003d96, 0x000035d4, 0x00018e0c, 0x0000af4f, 0x000019f7, 0x0000133e,
    0x0000dfa1, 0x00018eae, 0x00000287, 0x00009db5, 0x000082ab, 0x0001048c, 0x00017885, 0x0000944b,
    0x0000fc30, 0x0000a523, 0x0001b535, 0x00004cba, 0x0001d80d, 0x00001421, 0x0000439b, 0x0000d9e8,
    0x0000cb46, 0x0001ce4e, 0x00013566
]

# Đây là tập hợp toán học dịch trực tiếp từ 28 opcode của Virtual Machine
def execute_vm_logic(uVar14, uVar7, uVar15):
    r0 = uVar7
    r1 = uVar14
    r2 = uVar15

    r3 = (r1 + 0x6c8e9cf5) & 0xFFFFFFFF
    r3 = r3 ^ r0
    r3 = ROL(r3, r2)
    r3 = (r3 * 0x7feb352d) & 0xFFFFFFFF
    r3 = (r3 + 0x846ca68b) & 0xFFFFFFFF

    r4 = ROL(r0, 7)
    r5 = r1 ^ r4
    r4 = (r2 * 0x9e3779b9) & 0xFFFFFFFF
    r5 = (r5 + r4) & 0xFFFFFFFF
    
    r4 = r5 >> 16
    r5 = r5 ^ r4
    r5 = (r5 * 0x85ebca6b) & 0xFFFFFFFF

    r6 = r5 ^ r3
    r6 = ROL(r6, 11)
    r6 = (r6 + 0xc2b2ae35) & 0xFFFFFFFF

    r7 = r6 >> 13
    r6 = r6 ^ r7
    r6 = (r6 * 0x27d4eb2f) & 0xFFFFFFFF

    r7 = ROL(r3, 3)
    r6 = r6 ^ r7
    r6 = r6 ^ 0xa5a5a5a5

    return r6

def solve():
    uVar18 = 0
    uVar14 = 0x8aa115a0
    flag_bytes = bytearray()

    for uVar15 in range(27):
        # Các phép tính Modulo do Ghidra decompile phức tạp `x / 11 + ...` thực chất là phép lấy dư % 11
        bVar2 = (uVar15 % 13 + 3) & 0x1f
        bVar4 = (uVar15 % 11 + 5) & 0x1f
        
        uVar7 = ((uVar15 * 0x45d9f3b) ^ 0x8aa115a0) & 0xFFFFFFFF
        
        # Thiết lập phương trình CRT
        mod1 = DAT_00499ee0[uVar15]
        rem1 = DAT_00499de0[uVar15] ^ (ROL(uVar7, bVar2) % mod1)
        
        mod2 = DAT_00499e60[uVar15]
        rem2 = (ROL(uVar18 ^ 0x28d88f59, bVar4) % mod2) ^ DAT_00499d60[uVar15]
        
        # Giải hàm FUN_00401cd0 (Chính là Chinese Remainder Theorem)
        res, _ = crt([mod1, mod2], [rem1, rem2])
        uVar7_real = int(res) & 0xFFFFFFFF
        
        # Chạy VM ảo để lấy kết quả (uVar8)
        uVar8 = execute_vm_logic(uVar14, uVar7_real, uVar15)
        
        # XOR với DAT_00499ce0 để truy xuất 4 bytes của chuỗi đầu vào
        uVar16 = uVar8 ^ DAT_00499ce0[uVar15]
        flag_bytes.extend(uVar16.to_bytes(4, 'little'))
        
        # Cập nhật State cho vòng lặp tiếp theo
        uVar16_mod = ((uVar7_real * 0x45d9f3b) ^ uVar14 ^ uVar16) & 0xFFFFFFFF
        bVar4_next = (uVar15 % 5 + 7) & 0x1f
        
        uVar14 = (ROL(uVar16_mod, bVar4_next) + 0x9e3779b9 + uVar18) & 0xFFFFFFFF
        uVar18 = (uVar18 + 0x7f4a7c15) & 0xFFFFFFFF

    # Chuỗi cuối cùng có thể lẫn Null byte padding, decode và lột bỏ chúng
    print("Flag:", flag_bytes.decode('ascii', errors='ignore').strip('\x00'))

if __name__ == "__main__":
    solve()