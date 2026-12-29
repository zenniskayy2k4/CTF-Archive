import re

def solve():
    with open("Dockerfile", "r") as f:
        lines = f.readlines()

    # file_states[layer_name][file_index] = Tập hợp (set) các giá trị nguyên 32-bit có thể
    file_states = {}
    current_layer = None

    for line in lines:
        line = line.strip()
        if not line:
            continue

        m_from = re.search(r'FROM alpine-bash AS (l\d+)', line)
        if m_from:
            current_layer = m_from.group(1)
            file_states[current_layer] = {i: set() for i in range(50)}
            continue

        # Gộp TẤT CẢ các giá trị từ mọi nhánh COPY vào chung 1 set
        m_copy = re.search(r'COPY --from=(l\d+)\s+/(\d+)\s+/(\d+)', line)
        if m_copy:
            src_layer = m_copy.group(1)
            src_file = int(m_copy.group(2))
            dst_file = int(m_copy.group(3))
            file_states[current_layer][dst_file].update(file_states[src_layer][src_file])
            continue

        m_run = re.search(r'RUN echo "\$\(\((.*?)\s*&\s*0xFFFFFFFF\)\)"\s*>\s*/(\d+)', line)
        if m_run:
            expr_raw = m_run.group(1)
            target = int(m_run.group(2))
            
            # Nếu là layer khởi tạo (chỉ có số)
            if re.match(r'^\d+$', expr_raw.strip()):
                file_states[current_layer][target] = {int(expr_raw.strip()) & 0xFFFFFFFF}
                continue
            
            new_values = set()
            refs = set(re.findall(r'\$\(</(\d+)\)', expr_raw))
            if not refs:
                continue
                
            ref_idx = int(list(refs)[0])
            
            # Tính toán dựa trên mọi giá trị hiện có của file
            for val in file_states[current_layer][ref_idx]:
                expr = expr_raw.replace(f"$(</{ref_idx})", str(val))
                # Xử lý dịch bit theo kiến trúc (modulo 32)
                expr = re.sub(r'(>>|<<)\s*(\d+)', lambda m: f"{m.group(1)} {int(m.group(2)) % 32}", expr)
                
                try:
                    res = eval(expr)
                    new_values.add(res & 0xFFFFFFFF)
                except Exception:
                    pass
            
            file_states[current_layer][target] = new_values

    print("\n[+] Đã duyệt xong toàn bộ đa đồ thị các nhánh...")
    print("[+] Lọc nhánh True Path từ mớ hỗn độn...\n")
    
    flag = ""
    for i in range(50):
        chars = []
        # Lọc ra nhánh tính toán cho kết quả là mã ASCII in được
        for val in file_states[current_layer][i]:
            if 32 <= val <= 126:
                chars.append(chr(val))
        
        if len(chars) == 1:
            flag += chars[0]
        elif len(chars) > 1:
            flag += "[" + "".join(chars) + "]"
            
    print("Flag:", flag)

if __name__ == "__main__":
    solve()