from pwn import *
import struct

opcode_map = {
    0x01: "Bitwise NOT",
    0x02: "String/Buffer append",
    0x06: "Get data offset",
    0x08: "Jump if >= 0",
    0x0C: "Memory Load",
    0x0D: "sub_406550",
    0x10: "sub_404AB0",
    0x15: "sub_405F40",
    0x16: "sub_404B50",
    0x17: "Memcmp / Compare",
    0x18: "Assign / Move",
    0x19: "sub_404460",
    0x1C: "Jump if == 0",
    0x1D: "sub_406540",
    0x1E: "sub_406370",
    0x21: "sub_4046B0",
    0x26: "NOP",
    0x27: "sub_406620",
    0x28: "sub_404010",
    0x2C: "sub_4069C0",
    0x2D: "Jump if NOT flag",
    0x2F: "Jump if > 0",
    0x30: "Jump if flag",
    0x35: "sub_4045F0",
    0x39: "Buffer append",
    0x3B: "sub_4046B0",
    0x3D: "sub_4065E0",
    0x3F: "Buffer manipulation",
    0x40: "JMP Unconditional",
    0x42: "sub_4067E0",
    0x45: "NOP",
    0x4A: "sub_4065C0",
    0x4B: "sub_406660",
    0x4E: "NOP",
    0x4F: "sub_406020",
    0x50: "sub_404BF0",
    0x51: "Shift Right",
    0x53: "Set Flag = 1",
    0x54: "sub_4068D0",
    0x57: "sub_406710",
    0x58: "Free / Clear",
    0x59: "sub_406AC0",
    0x5A: "sub_405FA0",
    0x5B: "sub_4063F0",
    0x5E: "sub_406C50"
}

def disasm_tfl(filename):
    with open(filename, "rb") as f:
        bytecode = f.read()

    # Offset = 0, đọc thẳng từ byte đầu tiên
    for i in range(0, len(bytecode), 16):
        chunk = bytecode[i:i+16]
        if len(chunk) < 16:
            break
        
        opcode = u16(chunk[:2])
        operand = chunk[2:]
        
        func_name = opcode_map.get(opcode, "UNKNOWN_OPCODE")
        
        try:
            # Tách chuỗi tại byte null đầu tiên để bỏ phần đệm
            op_str = operand.split(b'\x00')[0].decode('ascii')
            if not op_str.isprintable() or len(op_str) == 0: 
                raise ValueError
            op_display = f'"{op_str}"'
        except:
            # Nếu không phải string thì in ra dạng hex gốc
            op_display = operand.hex()
            
        print(f"[{i//16:04d}] Opcode: 0x{opcode:02X} -> {func_name}")
        print(f"       Operand: {op_display}")

disasm_tfl("flag_checker.tfl")