from regipy import RegistryHive

hive = RegistryHive('challenge.dat')

print("--- Đang quét toàn bộ Registry ---")

# Dùng as_json=True để biến toàn bộ thành Dictionary, không bao giờ bị lỗi thuộc tính
for entry in hive.recurse_subkeys(as_json=True):
    # Lấy danh sách các value trong key này (nếu có)
    values = entry.get('values') or[]
    
    for val in values:
        v_name = str(val.get('name', ''))
        v_data = str(val.get('value', ''))
        
        # 1. Tìm chuỗi bí ẩn 'kvossb2'
        if 'kvossb2' in v_name or 'kvossb2' in v_data:
            print(f"\n[!] TÌM THẤY kvossb2!")
            print(f"Đường dẫn: {entry.get('path')}")
            print(f"Name: {v_name}")
            print(f"Data: {v_data}")
            
        # 2. Tìm các cơ chế Run khác có chứa file thực thi
        if 'fj3493.exe' in v_data and v_name != 'AzureTenant':
            print(f"\n[!] Persistence khác chứa exe:")
            print(f"Đường dẫn: {entry.get('path')}")
            print(f"Name: {v_name} | Data: {v_data}")

        # 3. Tìm các script gây ra "Black box flash" (.bat, cmd, powershell)
        v_data_lower = v_data.lower()
        if 'cmd.exe' in v_data_lower or '.bat' in v_data_lower or 'powershell' in v_data_lower:
            # Lọc bớt các key mặc định của Windows cho đỡ rối
            if 'Run' in entry.get('path') or 'Environment' in entry.get('path') or 'Winlogon' in entry.get('path'):
                print(f"\n[?] Khả nghi Black Box Flash:")
                print(f"Đường dẫn: {entry.get('path')}")
                print(f"Name: {v_name}")
                print(f"Data: {v_data}")