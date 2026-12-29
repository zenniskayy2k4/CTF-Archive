target_data = [
    0x011d, 0x00f6, 0x0105, 0x009c, 0x008d, 0x00ed, 0x00b4, 0x004b, 
    0x005d, 0x0054, 0x0111, 0x00f6, 0x011d, 0x0033, 0x00ed, 0x0003, 
    0x009c, 0x007b, 0x0111, 0x0003, 0x00b4, 0x007b, 0x0054, 0x0111, 
    0x00f6, 0x011d, 0x0033, 0x00ed, 0x0003, 0x009c, 0x00ae
]

def solve():
    flag = ""
    for target in target_data:
        found = False
        # Thử các ký tự ASCII có thể in được
        for c in range(32, 127):
            # Công thức từ FUN_004011e6: (param_1 * 0xba + 0xcc) % 0x123
            res = (c * 0xba + 0xcc) % 0x123
            if res == target:
                flag += chr(c)
                found = True
                break
        if not found:
            flag += "?"
    return flag

print(f"Flag: {solve()}")