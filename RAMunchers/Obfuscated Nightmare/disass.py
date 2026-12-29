import sys

offset = 0xB077
size = 408

try:
    with open("nightmare", "rb") as f:
        f.seek(offset)
        bytecode = f.read(size)
except FileNotFoundError:
    sys.exit(1)

print(f"[*] Extracted {len(bytecode)} bytes from offset {hex(offset)}\n")

for ip in range(0, len(bytecode), 3):
    b0, b1, b2 = bytecode[ip], bytecode[ip+1], bytecode[ip+2]
    
    group = b1 & 0xF0
    op = b1 & 0x0F
    
    ins_str = "UNKNOWN"
    
    if group == 0x10:
        if op == 1: ins_str = f"SUB r{b0}, r{b2}"
        elif op == 2: ins_str = f"ADD r{b0}, r{b2}"
        elif op == 3: ins_str = f"XOR r{b0}, r{b2}"
    elif group == 0x20:
        # Nếu toán hạng là mã ASCII in ra được, ta in thêm vào để dễ đọc
        char_val = f" '{chr(b2)}'" if 32 <= b2 <= 126 else ""
        if op == 1: ins_str = f"MOV r{b0}, {hex(b2)}{char_val}"
        elif op == 2: ins_str = f"MOV r{b0}, r{b2}"
        elif op == 3: ins_str = f"LDR r{b0}, [r{b2}]"
        elif op == 4: ins_str = f"STR [r{b2}], r{b0}"
        elif op == 5: ins_str = f"POP r{b0}"
        elif op == 6: ins_str = f"JMP {hex(b0)}"
    elif group == 0x30:
        if op == 1: ins_str = f"CALL {hex(b0)}"
        elif op == 2: ins_str = f"PUSH r{b0}"
        elif op == 3: ins_str = f"JZ {hex(b0)}"
        elif op == 4: ins_str = f"JNZ {hex(b0)}"
        elif op == 5: ins_str = "HLT"
    elif group == 0x40:
        ins_str = f"SYSCALL {hex(b0)}"
        
    print(f"IP: {ip//3:02x} | {b0:02x} {b1:02x} {b2:02x} | {ins_str}")