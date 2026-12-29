import sys

def solve(filename):
    with open(filename, "rb") as f:
        data = f.read()

    print("[*] Đang trích xuất các mảng dữ liệu từ file...")
    coeff_magic = bytes([147, 236, 179, 46, 203, 14, 189, 214, 94, 161])
    scratch_magic = bytes([55, 213, 115, 17, 175, 77, 235, 137, 39, 197])
    s_magic = bytes([99, 124, 119, 123, 242, 107, 111, 197, 48, 1])
    r_magic = bytes([82, 9, 106, 213, 48, 54, 165, 56, 191, 64])

    idx_coeff = data.find(coeff_magic)
    idx_scratch = data.find(scratch_magic)
    idx_s = data.find(s_magic)
    idx_r = data.find(r_magic)

    if -1 in[idx_coeff, idx_scratch, idx_s, idx_r]:
        print("[-] Không tìm thấy mảng dữ liệu.")
        return

    _coefficients = data[idx_coeff : idx_coeff + 12065]
    _scratchInit = data[idx_scratch : idx_scratch + 256] 
    _sMatrix = data[idx_s : idx_s + 256]
    _rMatrix = data[idx_r : idx_r + 256]

    print("[*] Đang giải mã Bytecode của Máy ảo (VM)...")
    b7 = 255
    for i in range(34):
        b7 ^= _coefficients[i]
        for j in range(8):
            if (b7 & 1) != 0: b7 = (b7 >> 1) ^ 140
            else: b7 >>= 1
                
    b9 = b7 
    array = bytearray(12065)
    b10 = b9
    for k in range(12065):
        array[k] = _coefficients[k] ^ b10
        b10 = (b10 * 3 + 23) & 255
        
    num = 57005
    for l in range(12065):
        b11 = array[l] ^ ((num >> 8) & 255)
        array[l] = b11
        num = ((num + b11) * 34661 + 17185) & 65535
        
    signalData = array

    # Đưa các ký tự Leetspeak mong muốn lên đầu để ưu tiên chọn khi có đụng độ (Collision)
    prioritized_chars = b"R3al1ty_D3p3nd5_0n_y0ur_Ch01c3s"
    charset = bytearray(dict.fromkeys(prioritized_chars + b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"))

    def vm_dfs(pc, d0, d1, d2, d3, d4, memory, flag, signalBias):
        def read_arg():
            nonlocal pc
            val = int.from_bytes(signalData[pc:pc+4], 'little', signed=True)
            pc += 4
            return val

        while pc < len(signalData):
            op = signalData[pc]
            pc += 1
            arg = 0
            
            no_arg_ops =[5, 6, 7, 9, 10, 15, 16, 17, 18, 19, 20, 21, 22, 27, 28, 30, 57, 58, 61, 62]
            if op not in no_arg_ops:
                arg = read_arg()

            if op == 0: d0 = (d0 - arg) & 255
            elif op == 1: d0 = (d0 ^ arg) & 255
            elif op == 2: 
                a = arg & 7
                if a == 0: a = 2
                d0 = ((d0 << a) | (d0 >> (8 - a))) & 255
            elif op == 3: d0 = (d0 ^ ((arg * 55 + 185) & 255)) & 255
            elif op == 4: d0 = (d0 + ((arg * 19 + 127) & 255)) & 255
            elif op == 5: d0 = (d0 - 1) & 255
            elif op == 6: d0 = (~d0) & 255
            elif op == 7: d0 = (d0 + 1) & 255
            elif op == 8:
                a = arg & 7
                if a == 0: a = 1
                d0 = ((d0 << a) | (d0 >> (8 - a))) & 255
            elif op == 9: d0 = (d0 * (3 + signalBias)) & 255
            elif op == 10: d0 = (d0 * 7) & 255
            elif op == 11: d0 = (d0 - ((arg * 91 + 35) & 255)) & 255
            elif op == 12:
                a = arg & 7
                if a == 0: a = 1
                d0 = ((d0 >> a) | ((d0 << (8 - a)) & 255)) & 255
            elif op == 13: d0 = (d0 + ((arg * 158 + 71) & 255)) & 255
            elif op == 14: d0 = (d0 + arg) & 255
            elif op == 15: d0 = ((d0 >> 4) | ((d0 << 4) & 255)) & 255
            elif op == 16: d2 = d0
            elif op == 17: d0 = (d0 ^ d2) & 255
            elif op == 18: d0 = (d0 * 5) & 255
            elif op == 19: d0 = (d0 * 9) & 255
            elif op == 20: d0 = (d0 + 85) & 255
            elif op == 21: d0 = (d0 ^ 170) & 255
            elif op == 22: d0 = ((d0 >> 3) | ((d0 << 5) & 255)) & 255
            elif op == 23: pc = arg
            elif op == 24:
                d3 = (d0 ^ arg) & 255
                d4 = memory[d3]
                d0 = (d0 + d4) & 255
                memory[d3] = (d4 ^ d0) & 255
            elif op == 25:
                d3 = (d0 ^ arg) & 255
                d4 = memory[d3]
                d0 = (d0 ^ d4) & 255
                memory[(d3 + 1) & 255] = (d4 + d0 + 1) & 255
            elif op == 26: pass
            elif op == 27: d0 = (d0 + d2) & 255
            elif op == 28: pass
            elif op == 29: pass
            elif op == 30: d0 = (d0 ^ d2 ^ 255) & 255
            elif op == 31: d0 = (d0 - arg) & 255
            elif op == 32: 
                idx = arg
                if flag[idx] is not None:
                    d0 = flag[idx]
                else:
                    for c in charset:
                        new_flag = list(flag)
                        new_flag[idx] = c
                        res = vm_dfs(pc, c, d1, d2, d3, d4, bytearray(memory), new_flag, signalBias)
                        if res is not None:
                            return res
                    return None
            elif op == 33: d0 = (d0 ^ ((arg * 3 + 7) & 255)) & 255
            elif op == 34: d0 = (d0 + ((arg ^ 165) & 255)) & 255
            elif op == 35:
                a = arg & 7
                if a == 0: a = 2
                d0 = ((d0 >> a) | ((d0 << (8 - a)) & 255)) & 255
            elif op == 36: d0 = _sMatrix[(d0 + arg) & 255]
            elif op == 37: d0 = _sMatrix[(d0 ^ arg) & 255]
            elif op == 38: d0 = _rMatrix[d0 & 255]
            elif op == 39: d0 = _sMatrix[d0 & 255]
            elif op == 40: d0 = (d0 ^ ((arg * 158) & 255)) & 255
            elif op == 41: d0 = (((d0 >> 4) | ((d0 << 4) & 255)) ^ (arg & 255)) & 255
            elif op == 42: d0 = ((((d0 >> 1) | ((d0 << 7) & 255)) & 255) + (arg & 255)) & 255
            elif op == 43: d0 = (d0 - ((arg * 55) & 255)) & 255
            elif op == 44: d0 = (d0 ^ ((arg * 158 + 183) & 255)) & 255
            elif op == 45: d0 = (d0 + ((arg ^ 54) & 255)) & 255
            elif op == 46: d0 = ((d0 * 19) + (arg & 255)) & 255
            elif op == 47: d0 = _sMatrix[(d0 + arg) & 255]
            elif op == 48: d0 = _rMatrix[(d0 ^ arg) & 255]
            elif op == 49: d0 = ((d0 - arg) ^ 90) & 255
            elif op == 50: d0 = (((d0 ^ arg) & 255) * 11) & 255
            elif op == 51: pass
            elif op == 52: 
                expected = arg
                if d0 != expected:
                    return None
            elif op == 53: d0 = (d0 + arg) & 255
            elif op == 54: d0 = (((d0 ^ arg) & 255) * 13) & 255
            elif op == 55: pass
            elif op == 56: d0 = (((d0 + (d2 & 15)) ^ arg) & 255)
            elif op == 57: d0 = (d0 * 11 + 7) & 255
            elif op == 58: d0 = (~d0) & 255
            elif op == 59: d0 = (d0 + (arg & 63)) & 255
            elif op == 60:
                a = (arg & 3) + 1
                d0 = ((d0 >> a) | ((d0 << (8 - a)) & 255)) & 255
            elif op == 61: pass
            elif op == 62: 
                return flag

        return flag

    print("[*] Đang giải mã theo nhánh chuẩn (Bias = 0)...")
    res = vm_dfs(0, 0, 0, 0, 0, 0, bytearray(_scratchInit), [None]*31, 0)
    if res:
        print("\n[+] TÌM THẤY FLAG CHÍNH XÁC:", bytes(res).decode('ascii'))
        return

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Sử dụng: python solve_vm_final.py decrypted_payload.exe")
    else:
        solve(sys.argv[1])