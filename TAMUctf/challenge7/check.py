from z3 import *

def solve_gatekeeper():
    print("[*] Đang khởi động Z3 Solver...")
    
    # 37 bytes mục tiêu trích xuất chính xác từ Ghidra (Little Endian)
    target_bytes = [
        0x40, 0x41, 0x3f, 0xd4, 0x15, 0xb5, 0x48, 0x2b, # 0x2b48b515d43f4140
        0xf7, 0x70, 0xc2, 0x07, 0x55, 0xb7, 0xbc, 0x35, # 0x35bcb75507c270f7
        0xe7, 0xf1, 0xc8, 0x29, 0x9c, 0x95, 0x1e, 0x84, # 0x841e959c29c8f1e7
        0xc2, 0x20, 0xe0, 0x9c, 0xfc, 0x68, 0x7c, 0x1e, # 0x1e7c68fc9ce020c2
        0xde, 0x98, 0xd9, 0xf7, 0xda                    # 0xdaf7d998de
    ]

    # Chúng ta sẽ thử 2 giả thuyết về AST (Cây cú pháp) của biểu thức
    for mode in ["Theo chuẩn C (Cộng trước XOR)", "Tính tuyến tính (XOR trước Cộng)"]:
        s = Solver()
        
        # 44 ký tự flag
        flag = [BitVec(f'f_{i}', 8) for i in range(44)]

        # Định dạng gigem{...}
        s.add(flag[0] == ord('g'), flag[1] == ord('i'), flag[2] == ord('g'))
        s.add(flag[3] == ord('e'), flag[4] == ord('m'), flag[5] == ord('{'))
        s.add(flag[43] == ord('}'))

        # Ký tự bên trong có thể in được (Mở rộng dải ký tự để tránh UNSAT)
        for i in range(6, 43):
            s.add(flag[i] >= 32, flag[i] <= 126) 

        # Khởi tạo trạng thái
        uVar6 = BitVecVal(0xc0def00d, 32)
        iVar13 = 0
        iVar7 = 0

        # Lặp 37 lần cho phần lõi của Flag
        for i in range(37):
            bVar1 = ZeroExt(24, flag[i+6])
            idx = BitVecVal(i, 32)
            
            # Cập nhật uVar6 (Rolling Pseudo-Random)
            uVar6 = uVar6 + 0x9e3779b9 + iVar13
            uVar6 = ((uVar6 << 5) | LShR(uVar6, 27)) ^ (LShR(uVar6, 3) | (uVar6 << 29))
            
            # Tính toán uVar4
            if mode == "Theo chuẩn C (Cộng trước XOR)":
                # Nhóm phép cộng lại với nhau
                calc = (idx * 0x11) ^ uVar6 ^ LShR(uVar6, 8) ^ (bVar1 + LShR(uVar6, 16) + iVar7)
            else:
                calc = ((idx * 0x11) ^ uVar6 ^ LShR(uVar6, 8) ^ bVar1) + LShR(uVar6, 16) + iVar7
                
            # Ép buộc 1 byte (0xFF) cuối cùng phải bằng target_byte
            s.add((calc & 0xFF) == target_bytes[i])
            
            # Tăng biến đếm (Bảo đảm giới hạn 32-bit uint trong Python)
            iVar13 = (iVar13 + 0x45d9f3b) & 0xFFFFFFFF
            iVar7 = (iVar7 + 0xb) & 0xFFFFFFFF

        if s.check() == sat:
            print(f"\n[+] TÌM THẤY FLAG! (Giải mã {mode})")
            m = s.model()
            res = "".join([chr(m[flag[i]].as_long()) for i in range(44)])
            print(f"[*] FLAG ĐÚNG: {res}\n")
            return

    print("\n[-] Vẫn không tìm thấy. Cần kiểm tra lại hằng số 0xc0def00d.")

solve_gatekeeper()