import sys
import re
import struct

def ROL(x, n):
    n &= 0x1f
    return ((x << n) | (x >> (32 - n))) & 0xffffffff

def ROR(x, n):
    return ROL(x, 32 - n)

def modinv(a, m):
    return pow(a, -1, m)

# Hàm tự động đọc dump.txt để trích xuất byte
def parse_dump(filename):
    try:
        with open(filename, 'r') as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: {filename} không tìm thấy.")
        sys.exit(1)
        
    memory = {}
    current_addr = None
    for line in lines:
        if "XREF" in line and not re.match(r'^\s*[0-9a-f]{8}', line, re.IGNORECASE):
            continue
            
        addr_match = re.match(r'^\s*([0-9a-f]{8})\s+(.*)', line, re.IGNORECASE)
        if addr_match:
            current_addr = int(addr_match.group(1), 16)
            rest = addr_match.group(2)
        else:
            if current_addr is None:
                continue
            rest = line.strip()
            
        bytes_match = re.match(r'^([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)(?:\s|$)', rest)
        if bytes_match:
            hex_str = bytes_match.group(1)
            b_list =[int(x, 16) for x in hex_str.split()]
            for b in b_list:
                memory[current_addr] = b
                current_addr += 1
    return memory

def get_bytes(memory, addr, size):
    return bytes([memory[addr + i] for i in range(size)])

def FUN_00400f40(x, sbox):
    return (sbox[(x >> 16) & 0xff] << 16) | \
           (sbox[(x >> 8) & 0xff] << 8) | \
           (sbox[x & 0xff]) | \
           (sbox[(x >> 24) & 0xff] << 24)

def FUN_00400f80(p1, p2, p3, p4, sbox1, sbox2):
    v2 = FUN_00400f40(ROL(p1 ^ p2, p4[0]), sbox1)
    v1 = (v2 + p3) & 0xffffffff
    v2 = FUN_00400f40(ROL(p2, p4[2]) ^ v1 ^ ROL(v1, p4[1]), sbox2)
    v1 = (ROL(p3, p4[3]) + v2) & 0xffffffff
    return ROL(v1, p4[4]) ^ v1

def solve():
    print("[*] Đang parse file dump.txt để trích xuất dữ liệu...")
    mem = parse_dump('dump.txt')
    
    sbox1 = get_bytes(mem, 0x004010e0, 256)
    sbox2 = get_bytes(mem, 0x004011e0, 256)
    sbox3 = get_bytes(mem, 0x004014d0, 256)
    sbox4 = get_bytes(mem, 0x004015d0, 256)
    
    # Tạo Inverse S-boxes
    inv_sbox3 =[0]*256
    inv_sbox4 = [0]*256
    for i in range(256):
        inv_sbox3[sbox3[i]] = i
        inv_sbox4[sbox4[i]] = i

    def inv_FUN_00400f40(x, inv_sbox):
        return (inv_sbox[(x >> 16) & 0xff] << 16) | \
               (inv_sbox[(x >> 8) & 0xff] << 8) | \
               (inv_sbox[x & 0xff]) | \
               (inv_sbox[(x >> 24) & 0xff] << 24)
               
    print("[*] Reversing Feistel Network (16 bytes đầu)...")
    # Trạng thái kỳ vọng cho 16 bytes đầu
    X0_new = 0x260b2a76
    X1_new = 0xded34c59
    X2 = 0x82b84163
    X3 = 0x481676f6
    
    K = struct.unpack('<40I', get_bytes(mem, 0x004013c0, 160))
    K_bytes = get_bytes(mem, 0x00401460, 100)
    
    for rnd in range(9, -1, -1):
        k_idx = rnd * 4
        kb_idx = rnd * 10
        
        F1 = FUN_00400f80(X2, K[k_idx], K[k_idx+2], K_bytes[kb_idx:kb_idx+10], sbox1, sbox2)
        F2 = FUN_00400f80(X3, K[k_idx+1], K[k_idx+3], K_bytes[kb_idx+5:kb_idx+10], sbox1, sbox2)
        
        X0 = X0_new ^ F1
        X1 = X1_new ^ F2
        
        if rnd > 0:
            X0_new = X2
            X1_new = X3
            X2 = X0
            X3 = X1
            
    part1_bytes = struct.pack('<IIII', X0, X1, X2, X3)
    
    print("[*] Reversing Custom Virtual Machine (16 bytes cuối)...")
    vm_insns_raw = get_bytes(mem, 0x004016d0, 0xfc8)
    
    instructions =[]
    uVar40 = 0x25390348 # PRNG Seed
    ip = 0
    while ip < 0xfc8:
        raw_insn = struct.unpack('<Q', vm_insns_raw[ip:ip+8])[0]
        
        # Stream Cipher cho VM Instructions
        dec_insn = raw_insn ^ 0xdb3ce5dfc0641ecd ^ ((uVar40 << 32) | uVar40)
        
        opcode = dec_insn & 0xff
        reg1 = (dec_insn >> 8) & 7
        reg2 = (dec_insn >> 16) & 7
        shift = (dec_insn >> 24) & 0x1f
        imm32 = (dec_insn >> 32) & 0xffffffff
        
        instructions.append({
            'opcode': opcode, 'reg1': reg1, 'reg2': reg2,
            'shift': shift, 'imm32': imm32, 'ip': ip
        })
        
        if opcode == 0xff:
            break
            
        uVar40 = (imm32 ^ (opcode << 24) ^ uVar40 ^ ip) & 0xffffffff
        uVar40 = ROL(uVar40, 7)
        uVar40 = (uVar40 + 0x6d2b79f5) & 0xffffffff
        ip += 8
        
    # Trạng thái kỳ vọng cho các Registers của VM sau khi chạy xong
    regs = [0] * 8
    regs[0] = 0x61f9b231
    regs[1] = 0x1fae945f
    regs[2] = 0x649a1e3c
    regs[3] = 0xff3c2116
    regs[4] = 0xd448b430
    regs[5] = 0x704b0d9f
    regs[6] = 0x720e45e0
    regs[7] = 0xc65630cb
    
    for insn in reversed(instructions):
        op = insn['opcode']
        r1 = insn['reg1']
        r2 = insn['reg2']
        shift = insn['shift']
        imm32 = insn['imm32']
        
        if op == 0xff:
            continue
            
        if op == 0:
            regs[r1] = 0
        elif op == 1:
            regs[r1] ^= regs[r2]
        elif op == 2:
            regs[r1] = (regs[r1] - regs[r2]) & 0xffffffff
        elif op == 3:
            regs[r1] = ROR(regs[r1], shift)
        elif op == 4:
            regs[r1] = inv_FUN_00400f40(regs[r1], inv_sbox3) ^ imm32
        elif op == 5:
            regs[r1] = ((regs[r1] - imm32) & 0xffffffff) ^ ROL(regs[r2], shift)
        elif op == 6:
            regs[r1], regs[r2] = regs[r2], regs[r1]
        elif op == 7:
            regs[r1] ^= imm32
        elif op == 8:
            regs[r1] = (regs[r1] - imm32) & 0xffffffff
        elif op == 9:
            mult = imm32 | 1
            inv_mult = modinv(mult, 1 << 32)
            regs[r1] = (regs[r1] * inv_mult) & 0xffffffff
        elif op == 10:
            regs[r1] = (ROR(regs[r1] ^ imm32, shift) - regs[r2]) & 0xffffffff
        elif op == 11:
            val = ((regs[r1] ^ imm32) - ROL(regs[r2], shift)) & 0xffffffff
            regs[r1] = inv_FUN_00400f40(val, inv_sbox4)
        else:
            # Junk / Trap instructions
            regs[0] ^= 0x13579bdf
            regs[1] = (regs[1] - 0x2468ace0) & 0xffffffff

    part2_bytes = struct.pack('<IIII', regs[0], regs[1], regs[2], regs[3])
    
    flag = part1_bytes + part2_bytes
    print("\n[+] Cờ là (Flag):", flag.decode('ascii', errors='ignore'))

if __name__ == '__main__':
    solve()