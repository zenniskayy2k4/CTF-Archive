import base64
from z3 import *

# 1. Decode dữ liệu từ server
b64_data = """AAMABAMAAAAAAQIAAAIAAgIAAAIAAQcBAAIAAAEBAAAAAQEAAAEAAQAAAAEAAgIBAAEAAgUA
AAEABAMBAAgAgwIAAAkAhQYAAAYAfQAAAAYAgwYAAAYAgwYAAAYAhAIAAAkAgAIAAAkAfQMB
AAUAgAEBAAUAgAIAAAoAiQcBAA4AjgYBAA4AhwEBAA4AiwMBAA0AiwMBAAwAiAAAAAsAkAcA
AAoAigMBAA0AjQYBAA0AiwMBABIAkwcAAA8AkgMBABIAkwABAA8AkgUAAA8AkQQAABIAmgYB
AA8AmQIBABMAmQAAAA8AmQMBABMAlAYBABQAnQAAABUApAYBABUAoQUAABYAnQEBABQAogYB
ABUAnAIBABQAnAIBABgAmwIAABUAogAAABQAngcAABkArgEBABkArgIBABsApwUAABoAqgUB
ABwArgEBABwArgUAAB0ApgYBABsAqgcAABwAqAIAAB0ArgIBAB4AsgIAACEAsgUBACEAuAUB
ACAAsAABAB8AtgEAACEArwABACEAsQIBACAAuAUBAB8AtgQBACAAuAUBACUAuQMBACUAvgcA
ACYAvwYBACMAwQIBACQAuQYAACYAvQUBACMAwQYBACMAvgUAACMAvwUAACcAuQcAACgAzAAA
ACgAywYBACwAxwEAACgAxgEBACwAyQcAACgAygIAACkAxQAAACkAxwcAACwAwwIBACoAxQcA
AC8A1gUAAC8A1gEBADEA0gIBADEA0QYAAC4A0AcAADAA1gUAAC4AzQEBAC4A0gcBAC0AzQIB
ADAAzQEBADMA3gUBADMA3AMBADQA3QUAADQA1wIAADYA1wUBADIA3QIBADIA1wUBADYA2QIB
ADQA2AMBADQA3AEAADgA6AEBADgA4QQAADkA6AYBADcA6gQAADcA5QMAADkA5wcAADsA6QAB
ADoA4QcAADsA6gYAADoA4wIAAD0A8QABAEAA7AAAAD0A7wEBADwA8gEBAEAA8QABADwA7QQA
ADwA7gAAAD4A7gEBAEAA9AEBAD4A8QIAAEMA/QYBAEUA9QIBAEUA+wMBAEUA/QcAAEEA+QEB
AEMA+AIAAEEA+gcAAEIA9gMBAEEA+wQBAEEA9wQAAEYBBgYBAEgBCAUAAEoBAgcAAEcBBAMB
AEoBCAAAAEgBAwIAAEcBAwEBAEgBAwUBAEkBAwMAAEgBAAEBAE0BDwcAAE8BDQAAAEwBDQAA
AE0BDwUAAE0BCwIAAEwBCwQBAE8BDAMAAE8BCwQAAE4BCwUBAEwBEQEAAFABGQYAAFABFAEB
AFIBGAcAAFABFwAAAFQBGAUBAFIBGgAAAFEBGQAAAFABGAABAFIBGgQAAFMBFgUBAFcBHQcA
AFYBIgQAAFUBIwAAAFgBJQEAAFYBHwAAAFkBHQUBAFUBJQAAAFUBIQUAAFYBIAQAAFUBIwEA
AF0BMAMBAF0BMAMBAFsBKgYAAFoBKAcAAFwBLgUBAF4BKwMBAFoBKwUBAFwBKgIAAF0BKgYB
AF0BLgcAAF8BMwAAAGEBMwMBAGEBNAIAAGEBMwYBAGABOQYBAGIBNAUBAF8BOQYBAF8BMgUB
AGEBNgAAAGIBMwIAAGYBPwAAAGQBQQYBAGUBQwcAAGYBOwcAAGUBPgQAAGcBQQcAAGUBPgQA
AGcBOwUBAGgBPAYBAGYBOwEAAGsBSgEBAGwBSgAAAGwBTQMBAGsBRwAAAGsBRgQAAGsBSQEB
AGoBRQAAAGkBSAAAAGkBSAYBAGkBSgQBAG8BVAABAG4BUgAAAG4BTwQAAHEBTwcAAHABUwcB
AHABVQUAAHEBUQcAAHEBVQEAAG4BUAUBAHIBVAABAHQBXgIBAHYBWQYBAHcBXAEBAHMBYAMB
AHcBWgYAAHUBXgcBAHQBXAUAAHUBYgQAAHUBXwAAAHUBXgMBAHsBZQIAAHoBZQcAAHsBZgcA
AHkBaAIAAHkBawcBAHkBawYAAHgBaQEAAHgBbAIBAHsBaQMBAHsBaQUA"""

raw_data = base64.b64decode(b64_data)

# Mỗi cổng logic chiếm 6 bytes
gates = [raw_data[i:i+6] for i in range(0, len(raw_data), 6)]

# 2. Khởi tạo solver và 125 biến bit đầu vào
s = Solver()
inputs = [Bool(f"b{i}") for i in range(125)]
all_bits = list(inputs)

# 3. Định nghĩa các cổng logic
def apply_gate(a, b, g_type):
    if g_type == 0: return And(a, b)
    if g_type == 1: return Or(a, b)
    if g_type == 2: return Xor(a, b)
    if g_type == 3: return Not(And(a, b))
    if g_type == 4: return Not(Or(a, b))
    if g_type == 5: return a == b
    if g_type == 6: return Or(Not(a), b)
    if g_type == 7: return And(a, Not(b))
    return None

# 4. Thêm các ràng buộc vào Z3
for g in gates:
    idx1 = int.from_bytes(g[0:2], 'big')
    idx2 = int.from_bytes(g[2:4], 'big')
    g_type = g[4]
    expected = bool(g[5])
    
    res = apply_gate(all_bits[idx1], all_bits[idx2], g_type)
    s.add(res == expected)
    all_bits.append(res)

# 5. Giải tìm inputs
if s.check() == sat:
    model = s.model()
    key_bits = [1 if is_true(model[inputs[i]]) else 0 for i in range(125)]
    
    # 6. Chuyển bit thành Product Key (Base32 kiểu custom)
    # Theo hàm parse_product_key: A-Z là 0-25, 0-5 là 26-31
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
    key_str = ""
    for i in range(0, 125, 5):
        chunk = key_bits[i:i+5]
        val = 0
        for bit in chunk:
            val = (val << 1) | bit
        key_str += alphabet[val]
    
    # Thêm dấu gạch ngang mỗi 5 ký tự
    final_key = "-".join([key_str[i:i+5] for i in range(0, 25, 5)])
    print(f"Registration Key: {final_key}")
else:
    print("Không tìm được nghiệm!")