from z3 import *

def solve():
    s = Solver()
    pw = [BitVec(f'p{i}', 8) for i in range(27)]

    # 1. Ràng buộc định dạng flag chuẩn: texsaw{...}
    s.add(pw[0] == ord('t'))
    s.add(pw[1] == ord('e'))
    s.add(pw[2] == ord('x'))
    s.add(pw[3] == ord('s'))
    s.add(pw[4] == ord('a'))
    s.add(pw[5] == ord('w')) 
    s.add(pw[6] == ord('{'))
    s.add(pw[26] == ord('}'))

    for i in range(7, 26):
        s.add(pw[i] >= 33, pw[i] <= 126)

    def rotate_right(arr, n):
        n = n % 27
        return arr[-n:] + arr[:-n]

    def transform(arr, n):
        new_arr = [x for x in arr]
        if n % 2 == 0:
            for i in range(n):
                idx = (i * n) % 27
                new_arr[idx] = new_arr[idx] + n
            new_arr = rotate_right(new_arr, n)
        else:
            new_arr = rotate_right(new_arr, n)
            for i in range(n):
                idx = (i + n) % 27
                new_arr[idx] = new_arr[idx] - n
        return new_arr

    # --- FUN_00401729 ---
    p = transform(pw, 5)
    p = transform(p, 6)
    s.add(p[11] == ord('o'))
    p = transform(p, 13)
    s.add(p[14] == ord('R'))
    p = transform(p, 3)
    p = transform(p, 24)
    s.add(p[0] == 0x9B)
    s.add(ULE(p[26] + 0x8D, 4))
    p = transform(p, 10)
    s.add(p[8] == ord('Y'))
    s.add(p[11] == ord('Y'))
    s.add(ULE(p[12] + 0x8C, 3))
    p = transform(p, 7)
    s.add(p[20] == 0xB5)
    s.add(p[13] == ord('s'))

    # --- FUN_004013fd (README.txt) ---
    s.add(p[0] - 0x21 == ord('R'))
    s.add(p[1] - 0x20 == ord('E'))
    s.add(p[2] - 0x28 == ord('A'))
    s.add((p[3] + 4) * 2 == ord('D'))
    s.add(p[12] + 0x1C == ord('M'))
    s.add(p[11] - 0x66 == ord('E'))
    s.add(p[10] + 8 == ord('.'))
    s.add(p[9] + 0x14 == ord('t'))
    s.add(p[8] - 7 == ord('x'))
    s.add((p[26] + 6) * -2 == ord('t'))

    # Dùng toán tử / trực tiếp với BitVec (Z3 sẽ tự hiểu là Signed Division)
    s.add(-2 - (p[5] / 2) == ord('5'))
    s.add(p[6] + 4 == ord('7'))
    s.add(p[7] - 0x2B == ord('3'))
    s.add(p[25] - 0x31 == ord('4'))
    s.add(p[24] + 5 == ord('6'))
    s.add(8 - (p[23] / 2) == ord('1'))
    s.add(p[22] - 0xF == ord('2'))
    s.add(p[21] - 0x3D == ord('9'))

    print("[*] Đang giải mã hệ phương trình...")
    if s.check() == sat:
        m = s.model()
        res = "".join([chr(m[pw[i]].as_long()) for i in range(27)])
        print(f"[+] Password tìm được: {res}")
    else:
        print("[-] Không tìm thấy kết quả.")

if __name__ == "__main__":
    solve()