from z3 import *

data_str = r"""\00\01\04\0d\03\04\05\0a\0b\ae\0c\0b\0b#\0c\06\06\08\09\c4\01\09\07\0e\0c\01\1c\05\04\0a%\05\03S\0b\06\06\01\1b\01\05\02\06\0b\0c\00\00\09\15\07\03\04\07\03\d6\08\0b\0b$\00\0c\0c\0a\09\03\04\00\04\8f\0a\04\07\05\0a\02\08\17\04\0b\0a3\04\0b\01\0a\05\06\02\07\0a|\0c\03\0b\19\04\09\11\01\08\03k\00\09\08\1f\06\00\06\09\0a\dc\0a\0b\01\09\02\02\10\06\0a\0b;\01\08\01%\09\0c\19\04\05\02\17\01\01\b6\09\08\02\04\05\02\00\03\03\0a\00\07\0b\06\f4\06\00\0a\02\04\02\02\18\01\0b\0a\1d\03\0c\9d\07\02\06\0c\07\0a\0b\12\0c\0c\08\1b\02\01\90\0c\08\0c\0c \0b\02\0b\0b\00\04f\07\01\09\09\0a\0b\02\02\0a\19\0c\0c\06\14\07\04\01\04\01f\0a\04\06\13\05\08\0f\07\08\09\03\00\04\c3\03\0b\08\07\1c\0a\08!\06\09\07\07\03\0b#\08\0c\01\06\22\00\03\05\07\0bL\01\02\05\0f\08\0b\1e\02\06\0b\1a\01\05\a2\08\09\07\07\16\0c\06\1b\0b\09\01\1a\0a\0c\0f\09\03\09\05\0f\07\04\05\09\02\8c\0b\07\04\08\01\08\1b\0c\07\01\0b\03\06\cf\02\07\08\01 \01\07!\09\09\06\0a\01\049\07\02\0b\04\06\03\0a\08\09\09\08\10\05\0a\81\05\0c\09\00\0c\00\02\04\0b\0a\17\01\06\03\18\02\0b\02\09\05\cc\0b\00\02\16\0a\00\17\00\01\01\f6\05\05\03\1a\05\0b\07\0b\09\09\08\03\03$\03\04\0a\00\01\00\00\00\02\00\00\00\03\00\00\00\04\00\00\00\05\00\00\00\06\00\00\00\07\00\00\00\08\00\00\00\09\00\00\00\0a\00\00\00\0b\00\00\00\0c\00\00\00\0d\00\00\00\ef\be7\13\00\00\00\00\00\00\00\00\00\00\00\00"""

def parse_wat_string(s):
    res = bytearray()
    i = 0
    while i < len(s):
        if s[i] == '\\':
            res.append(int(s[i+1:i+3], 16))
            i += 3
        else:
            res.append(ord(s[i]))
            i += 1
    return bytes(res)

bytecode = parse_wat_string(data_str)
vm_code = bytecode[:387]

# Bảng Opcode ban đầu (từ index 0 -> 12)
opcode_map = list(range(1, 14))
# Seed được copy từ offset 66052, giá trị là 0x1337beef
seed = 0x1337beef

def shuffle_opcodes():
    global seed
    for i in range(12, 0, -1):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        j = seed % (i + 1)
        opcode_map[i], opcode_map[j] = opcode_map[j], opcode_map[i]

OP_PUSH = 1; OP_LOAD = 2; OP_ADD = 3; OP_SUB = 4; OP_XOR = 5
OP_OR = 6; OP_AND = 7; OP_SHL = 8; OP_SHR = 9; OP_ROL = 10
OP_ROR = 11; OP_MOD = 12; OP_CMP = 13

ip = 0
instructions = []

# Mô phỏng quá trình Decode (Disassembler)
while ip < 387:
    raw_op = vm_code[ip]
    op_idx = raw_op % 13
    op = opcode_map[op_idx]
    ip += 1
    
    if op == OP_PUSH:
        instructions.append(('PUSH', vm_code[ip]))
        ip += 1
    elif op == OP_LOAD: instructions.append(('LOAD',))
    elif op == OP_ADD:  instructions.append(('ADD',))
    elif op == OP_SUB:  instructions.append(('SUB',))
    elif op == OP_XOR:  instructions.append(('XOR',))
    elif op == OP_OR:   instructions.append(('OR',))
    elif op == OP_AND:  instructions.append(('AND',))
    elif op == OP_SHL:  instructions.append(('SHL',))
    elif op == OP_SHR:  instructions.append(('SHR',))
    elif op == OP_ROL:  instructions.append(('ROL',))
    elif op == OP_ROR:  instructions.append(('ROR',))
    elif op == OP_MOD:  instructions.append(('MOD',))
    elif op == OP_CMP:  instructions.append(('CMP',))
    
    shuffle_opcodes()

# Symbol Execution với Z3
solver = Solver()
flag = [BitVec(f'f_{i}', 8) for i in range(38)]

for i in range(38):
    solver.add(flag[i] >= 32, flag[i] <= 126)

# Gợi ý format: upCTF{...} để giải nhanh hơn
solver.add(flag[0] == ord('u'), flag[1] == ord('p'), flag[2] == ord('C'), flag[3] == ord('T'), flag[4] == ord('F'), flag[5] == ord('{'), flag[37] == ord('}'))

stack = []

for ins in instructions:
    op = ins[0]
    if op == 'PUSH':
        stack.append(BitVecVal(ins[1], 8))
    elif op == 'LOAD':
        idx = stack.pop()
        idx = simplify(idx)
        if is_bv_value(idx):
            stack.append(flag[idx.as_long()])
        else:
            # Fallback nếu index được sinh ra từ các phép tính động
            val = flag[0]
            for i in range(1, 38):
                val = If(idx == i, flag[i], val)
            stack.append(val)
    elif op == 'ADD':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(v1 + v2)
    elif op == 'SUB':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(v1 - v2)
    elif op == 'XOR':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(v1 ^ v2)
    elif op == 'OR':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(v1 | v2)
    elif op == 'AND':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(v1 & v2)
    elif op == 'SHL':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(v1 << (v2 & 7))
    elif op == 'SHR':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(LShR(v1, v2 & 7))
    elif op == 'ROL':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(RotateLeft(v1, v2 & 7))
    elif op == 'ROR':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(RotateRight(v1, v2 & 7))
    elif op == 'MOD':
        v2, v1 = stack.pop(), stack.pop()
        stack.append(URem(v1, v2 | 1)) # unsigned rem
    elif op == 'CMP':
        v2, v1 = stack.pop(), stack.pop()
        # Vô cùng quan trọng: Phải push kết quả so sánh ngược lại stack
        stack.append(If(v1 == v2, BitVecVal(1, 8), BitVecVal(0, 8)))

# Cuối cùng, đỉnh stack phải là 1 (True)
if stack:
    solver.add(stack.pop() == 1)

if solver.check() == sat:
    m = solver.model()
    res = "".join(chr(m[flag[i]].as_long()) for i in range(38))
    print(f"Flag: {res}")
else:
    print("Vẫn chưa tìm ra, bạn kiểm tra lại xem nhé!")