# Dữ liệu trích xuất từ lệnh: x/36gx 0x200168 + 38*8
gdb_dump = [
    0x00000450, 0x00000895, 0x000012e5, 0x000009e9, 
    0x00001b55, 0x00001003, 0x00002b2f, 0x000026c5,
    0x0000302b, 0x0000306d, 0x000040fc, 0x00003f91, 
    0x0000208b, 0x00004e67, 0x000051b5, 0x00004d65,
    0x0000645a, 0x00005f47, 0x00003264, 0x00003815, 
    0x00007add, 0x00006a5d, 0x00003bcd, 0x0000864d,
    0x00003d2e, 0x00009ab9, 0x00008d79, 0x00009421, 
    0x00008c29, 0x0000a4cb, 0x00005220, 0x0000c4e5,
    0x000055bd, 0x0000c51b, 0x0000ccad, 0x0000e4cd
]

def solve_buried_treasure():
    # Khởi tạo các giá trị thanh ghi như trong file assembly tại địa chỉ 0x204021 và 0x204025
    r12 = 38  # Thanh ghi %r12 (push $0x26; pop %r12)
    r13 = 13  # Thanh ghi %r13 (push $0x0d; pop %r13)
    
    flag = ""
        
    for i, value in enumerate(gdb_dump):
        # Tính toán ngược từ công thức: 
        # value = (char * r13) + r12
        try:
            char_code = (value - r12) // r13
            flag += chr(char_code)
            
            # Cập nhật các biến cho vòng lặp tiếp theo như trong assembly:
            # 0x204052: inc %r12
            # 0x204055: add $0x0d, %r13
            r12 += 1
            r13 += 13
        except Exception as e:
            print(f"Lỗi tại vị trí {i}: {e}")
            break

    print(f"Flag: {flag}")

if __name__ == "__main__":
    solve_buried_treasure()