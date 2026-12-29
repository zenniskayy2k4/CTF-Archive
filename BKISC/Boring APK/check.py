import os

def rotl32(val, shift):
    return ((val << shift) | (val >> (32 - shift))) & 0xffffffff

def init_state(key: bytes, length: int):
    state =[0x243f6a88, 0x85a308d3, 0x13198a2e, (length ^ 0x3707344) & 0xffffffff]
    for i, b in enumerate(key):
        uVar3 = b
        iVar2 = rotl32(state[0] ^ ((uVar3 + state[3]) & 0xffffffff), 5)
        state[0] = (iVar2 + 0x9e3779b9) & 0xffffffff
        state[1] = rotl32((state[1] + (state[0] ^ (uVar3 * 0x45))) & 0xffffffff, 7) ^ 0xa5a5a5a5
        state[2] = ((state[2] ^ ((state[1] + uVar3 + i) & 0xffffffff)) * 0x27d4eb2d) & 0xffffffff
        state[3] = rotl32((state[3] + state[2] + uVar3 * 2) & 0xffffffff, 0xd) ^ state[0]

    state[0] = state[0] ^ ((length * 0x9e3779b1) & 0xffffffff)
    iVar2 = rotl32(length ^ 0xa55aa55a, 0xb)
    state[1] = (state[1] + iVar2) & 0xffffffff
    uVar3 = rotl32((state[0] + state[3]) & 0xffffffff, 0x11)
    state[2] = state[2] ^ uVar3
    iVar2 = rotl32(state[1] ^ state[2], 3)
    state[3] = (state[3] + iVar2) & 0xffffffff
    
    for i in range(6):
        uVar4 = rotl32(state[1], 9)
        uVar5 = rotl32(state[2], 0x11)
        uVar3 = rotl32(state[3], 0x17)
        uVar3 = state[0] ^ uVar4 ^ uVar5 ^ uVar3
        
        state[0] = (state[1] + 0x9e3779b9 + i) & 0xffffffff
        state[1] = state[2] ^ rotl32(uVar3, 3)
        iVar2 = rotl32(state[0], 7)
        state[2] = (state[3] + iVar2) & 0xffffffff
        state[3] = uVar3 ^ rotl32(state[2], 0xb)
        
    return state

def get_byte(state, idx: int):
    uVar1 = state[0]
    iVar2 = rotl32(state[1], 3)
    uVar4 = state[2]
    iVar3 = rotl32(state[3], 0xb)
    part1 = (uVar1 + iVar2) & 0xffffffff
    part2 = (uVar4 + iVar3) & 0xffffffff
    part3 = (idx * 0x9e3779b9) & 0xffffffff
    uVar1 = part1 ^ part2 ^ part3
    state[0] = rotl32((state[0] + state[2] + 0x7f4a7c15) & 0xffffffff, 5) ^ state[3]
    state[1] = rotl32(state[1] ^ state[0] ^ 0x6a09e667, 9)
    state[2] = rotl32((state[2] + state[1] + idx) & 0xffffffff, 0xd) ^ 0xbb67ae85
    state[3] = rotl32(state[3] ^ state[2] ^ ((uVar1 + 0x3c6ef372) & 0xffffffff), 0x11)
    return (uVar1 ^ (uVar1 >> 8) ^ (uVar1 >> 16) ^ (uVar1 >> 24)) & 0xff

def decrypt(data: bytes, key: bytes):
    length = len(data)
    state = init_state(key, length)
    out = bytearray(length)
    for i in range(length):
        out[i] = data[i] ^ get_byte(state, i)
    return bytes(out)

def main():
    if not os.path.exists("libchecker.so"):
        print("[-] LỖI: Không tìm thấy file libchecker.so!")
        return

    with open("libchecker.so", "rb") as f:
        data = bytearray(f.read())
        
    blocks =[
        (0x2c904, 0x2c9b8, b"baofqa3UKmksmOV", "maze_compute_move"),
        (0x2c254, 0x2c2c8, b"lOXGaU2RJkbvZTi", "maze_required_moves"),
        (0x2c164, 0x2c1d8, b"y1P14MMkT4atbTA", "maze_path_nodes")
    ]
    
    print("[*] Bắt đầu giải mã...")
    for start_off, end_off, key, name in blocks:
        encrypted_block = data[start_off:end_off]
        decrypted = decrypt(encrypted_block, key)
        data[start_off:end_off] = decrypted
        print(f"[+] Đã giải mã {name}")
        
        # In ra nội dung để lấy mảng data
        if "moves" in name or "nodes" in name:
            print(f"   -> Mảng dữ liệu: {[int(b) for b in decrypted]}")

    with open("libchecker_solved.so", "wb") as f:
        f.write(data)
        
    print("\n[+] XONG! File 'libchecker_solved.so' đã được tạo ra.")

if __name__ == "__main__":
    main()