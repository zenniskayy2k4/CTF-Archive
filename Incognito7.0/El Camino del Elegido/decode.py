import json

def find_the_path():
    print("--- Đang tải dữ liệu nodes.json ---")
    try:
        with open('nodes.json', 'r') as f:
            nodes = json.load(f)
    except MemoryError:
        print("Lỗi: File quá lớn, hãy chuyển sang dùng thư viện ijson.")
        return

    # Tạo một từ điển để truy cập node theo ID cho nhanh
    # neighbors['to'] trỏ đến id của node. 
    # Nếu nodes[0] có id là 1, thì index = id - 1
    node_lookup = {node['id']: node for node in nodes}

    print("--- Đang truy tìm sợi chỉ mảnh (The Slender Thread) ---")
    
    flag_prefix = "iiitl{"
    start_nodes = []

    # Bước 1: Tìm tất cả các node có hàng xóm với trọng số là 'i' (105)
    for node in nodes:
        for neighbor in node['neighbors']:
            if int(neighbor['weight']) == ord('i'):
                start_nodes.append(node)

    print(f"Tìm thấy {len(start_nodes)} điểm xuất phát tiềm năng. Đang kiểm tra...")

    # Bước 2: Từ các node tiềm năng, thử đi tiếp xem có ra "iiitl{" không
    for start_node in start_nodes:
        current_node = start_node
        path_found = ""
        temp_flag = ""
        
        # Thử đi theo chuỗi prefix
        is_correct_path = True
        for char in flag_prefix:
            found_next = False
            # Trong các hàng xóm, tìm node có trọng số khớp với ký tự tiếp theo
            for neighbor in current_node['neighbors']:
                if int(neighbor['weight']) == ord(char):
                    temp_flag += char
                    current_node = node_lookup[neighbor['to']]
                    found_next = True
                    break
            if not found_next:
                is_correct_path = False
                break
        
        if is_correct_path:
            print(f"Tìm thấy đường đi đúng tại Node ID: {start_node['id']}!")
            # Bước 3: Đã tìm đúng đường, cứ thế đi tiếp đến khi gặp '}'
            # Lưu ý: "It follows a rhythm" có thể nghĩa là tại mỗi bước 
            # chỉ có DUY NHẤT một hàng xóm có trọng số là ký tự ASCII hợp lệ.
            
            final_flag = temp_flag
            while not final_flag.endswith('}'):
                found_char = False
                for neighbor in current_node['neighbors']:
                    w = int(neighbor['weight'])
                    # Kiểm tra nếu là ký tự ASCII in được (khoảng trắng đến '~')
                    if 32 <= w <= 126:
                        final_flag += chr(w)
                        current_node = node_lookup[neighbor['to']]
                        found_char = True
                        break
                if not found_char:
                    print("Đường đi bị đứt đoạn giữa chừng.")
                    break
            
            print(f"FLAG: {final_flag}")
            return

if __name__ == "__main__":
    find_the_path()