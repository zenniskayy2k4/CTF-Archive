import re

def extract_ast():
    try:
        with open("main_final_76.c", "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        print("Lỗi đọc file:", e)
        return

    try:
        # Cắt chính xác khối code chứa phương trình
        block = content.split("sub_116D0(v38, v45, 10LL, 0LL);")[1].split("sub_FE70(v37, v36)")[0]
    except Exception as e:
        print("Không tìm thấy marker.")
        return

    # Khởi tạo các giá trị đầu vào (v41=1, v40=A, v39=B, v38=C)
    vars_dict = {'v41': '1', 'v40': 'A', 'v39': 'B', 'v38': 'C'}
    
    # Xử lý các con trỏ alias (những biến trỏ cùng về một ô nhớ)
    aliases = {
        'v17': 'v37', 'v18': 'v30', 'v19': 'v30', 'v20': 'v35',
        'v21': 'v30', 'v22': 'v35', 'v23': 'v30', 'v24': 'v35',
        'v25': 'v30', 'v26': 'v35', 'v27': 'v30', 'v28': 'v35',
        'v29': 'v30'
    }

    # Bắt các hàm Toán học (3 tham số: dest, src1, src2)
    pattern3 = re.compile(r'(sub_[A-Fa-f0-9]+)\s*\(\s*([^,]+)\s*,\s*([^,]+)\s*,\s*([^,]+)\s*\);')
    # Bắt các hàm Toán học (2 tham số: dest, src1) - ví dụ: gán, bình phương
    pattern2 = re.compile(r'(sub_[A-Fa-f0-9]+)\s*\(\s*([^,]+)\s*,\s*([^,]+)\s*\);')
    
    ops = set()
    for line in block.split('\n'):
        line = line.strip()
        
        m3 = pattern3.search(line)
        if m3:
            func = m3.group(1)
            dest = m3.group(2).replace('&', '').strip()
            src1 = m3.group(3).replace('&', '').strip()
            src2 = m3.group(4).replace('&', '').strip()
            
            dest = aliases.get(dest, dest)
            src1 = aliases.get(src1, src1)
            src2 = aliases.get(src2, src2)
            
            v1 = vars_dict.get(src1, src1)
            v2 = vars_dict.get(src2, src2)
            
            vars_dict[dest] = f"{func}({v1}, {v2})"
            ops.add(func)
            continue
            
        m2 = pattern2.search(line)
        if m2:
            func = m2.group(1)
            dest = m2.group(2).replace('&', '').strip()
            src1 = m2.group(3).replace('&', '').strip()
            
            dest = aliases.get(dest, dest)
            src1 = aliases.get(src1, src1)
            
            v1 = vars_dict.get(src1, src1)
            
            vars_dict[dest] = f"{func}({v1})"
            ops.add(func)

    print("--- KẾT QUẢ TRÍCH XUẤT CÂY CÚ PHÁP (AST) ---")
    print(f"Các hàm toán học đã phát hiện: {ops}")
    print(f"\nv37 = {vars_dict.get('v37', 'Không tìm thấy')}")
    print(f"\nv36 = {vars_dict.get('v36', 'Không tìm thấy')}")

if __name__ == "__main__":
    extract_ast()