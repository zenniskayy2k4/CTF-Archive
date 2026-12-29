# Danh sách các dòng gán trong file ghidra_dump.c
assignments = [
    (0x00104fb4, 0xc), (0x00105a14, 3), (0x00104850, 0x2d), (0x00109c04, 0x1d),
    (0x00107b8c, 0x12), (0x001065d0, 0x37), (0x0010af98, 0x3e), (0x0010be6c, 8),
    (0x0010524c, 0x22), (0x00108650, 0x11), (0x00106350, 0x29), (0x00109450, 2),
    (0x0010454c, 0x3c), (0x0010ba4c, 0x19), (0x001073fc, 0xb), (0x00105750, 0x2f),
    (0x0010a048, 5), (0x00104b4c, 0x26), (0x00108dfc, 0x14), (0x00106a28, 0x38),
    (0x0010b254, 9), (0x0010544c, 0x21), (0x0010835c, 0x10), (0x001061fc, 0x2c),
    (0x00109a1c, 0x1b), (0x00107848, 0x3f), (0x0010bf50, 0xd), (0x00105c40, 0x30),
    (0x0010a220, 6), (0x00104e4c, 0x27), (0x00109074, 0x33)
]

base_addr = 0x00104080
transitions = {}

for addr, next_state in assignments:
    idx = (addr - base_addr) // 4
    curr_state = idx // 128
    char_code = idx % 128
    transitions[curr_state] = (chr(char_code), next_state)

# Trạng thái bắt đầu là 7, trạng thái kết thúc thành công là 0x33 (51)
curr = 7
flag = ""
while curr in transitions and curr != 0x33:
    char, next_state = transitions[curr]
    flag += char
    curr = next_state

print("Token tìm được:", flag)