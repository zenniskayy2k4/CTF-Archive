import sqlite3
import json
import struct
import matplotlib.pyplot as plt

def solve_ocean_wildlife_revenge(db_path):
    print("[*] Đang kết nối tới database ROS2 bag...")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # --- BƯỚC 1: LẤY VỊ TRÍ KHỞI ĐẦU THẬT SỰ ---
    # Đọc tin nhắn đầu tiên từ topic Pose để biết rùa đang đứng ở đâu
    cursor.execute("""
        SELECT m.data FROM messages m
        JOIN topics t ON m.topic_id = t.id
        WHERE t.name = '/turtle1/pose'
        ORDER BY m.timestamp ASC LIMIT 1
    """)
    first_pose = cursor.fetchone()
    
    # Mặc định nếu không tìm thấy Pose
    curr_pos = (0.0, 0.0) 
    if first_pose:
        # Giải mã CDR (4 bytes header + x, y là float32)
        x, y = struct.unpack_from('<ff', first_pose[0], 4)
        curr_pos = (x, y)
        print(f"[+] Tìm thấy vị trí khởi đầu: x={x:.2f}, y={y:.2f}")

    # --- BƯỚC 2: TRÍCH XUẤT LỆNH VẼ ---
    cursor.execute("""
        SELECT m.data FROM messages m
        JOIN topics t ON m.topic_id = t.id
        WHERE t.name = '/draw_commands'
        ORDER BY m.timestamp ASC
    """)
    rows = cursor.fetchall()

    segments = []
    current_segment = []
    pen_down = False

    for row in rows:
        data = row[0]
        start_idx = data.find(b'{')
        if start_idx == -1: continue
            
        try:
            raw_json = data[start_idx:].decode('utf-8', errors='ignore')
            end_idx = raw_json.rfind('}') + 1
            cmd = json.loads(raw_json[:end_idx])

            if cmd['cmd'] == 'teleport':
                new_pos = (cmd['x'], cmd['y'])
                if pen_down:
                    if not current_segment:
                        current_segment.append(curr_pos)
                    current_segment.append(new_pos)
                curr_pos = new_pos

            elif cmd['cmd'] == 'pen':
                is_now_down = (cmd['off'] == 0)
                if not is_now_down and pen_down:
                    if len(current_segment) > 1:
                        segments.append(current_segment)
                    current_segment = []
                pen_down = is_now_down
        except: continue

    if len(current_segment) > 1:
        segments.append(current_segment)

    # --- BƯỚC 3: VẼ FLAG "SẠCH" ---
    plt.figure(figsize=(15, 6))
    # Nền trắng, chữ đen, không có markers
    for seg in segments:
        xs, ys = zip(*seg)
        plt.plot(xs, ys, color='black', linewidth=2.5)

    plt.title("Ocean Wildlife Revenge - Flag Recovery", fontsize=14)
    plt.gca().set_aspect('equal', adjustable='box')
    plt.axis('off') 
    
    plt.savefig('flag_final_clean.png', bbox_inches='tight', dpi=150)
    print("[+] Đã lưu ảnh flag_final_clean.png")
    plt.show()
    conn.close()

solve_ocean_wildlife_revenge('mystery_message_0.db3')