import csv

# Các thông số cần thử nghiệm
BAUD_RATES = [115200, 100000, 9600] # Thử các tốc độ phổ biến
BIT_TIME = 1 / 115200  # Bạn có thể thay đổi số này dựa trên kết quả đo
FILE_PATH = 'data.csv'

def get_val_at_time(data, target_time):
    for t, v in data:
        if t >= target_time:
            return v
    return 0

def solve():
    with open(FILE_PATH, 'r') as f:
        reader = csv.reader(f)
        data = []
        for row in reader:
            try: data.append((float(row[0]), int(row[1])))
            except: continue

    decoded_data = bytearray()
    i = 0
    while i < len(data):
        time, val = data[i]
        # Start bit: Cạnh lên (1) vì tín hiệu Inverted
        if val == 1:
            current_time = time + (BIT_TIME * 1.5)
            byte_val = 0
            for bit in range(8):
                sample = get_val_at_time(data, current_time)
                # Inverted logic: 0 là bit 1, 1 là bit 0
                if sample == 0:
                    byte_val |= (1 << bit)
                current_time += BIT_TIME
            
            decoded_data.append(byte_val)
            # Nhảy qua vùng bit hiện tại để tìm Start bit tiếp theo
            while i < len(data) and data[i][0] < current_time:
                i += 1
        else:
            i += 1

    # Ghi file nhị phân
    with open("flag_output.bin", "wb") as f:
        f.write(decoded_data)
    
    # Kiểm tra header phổ biến
    if decoded_data.startswith(b'\x89PNG'):
        print("[!] Tìm thấy header PNG! Hãy đổi tên thành .png")
    elif decoded_data.startswith(b'PK'):
        print("[!] Tìm thấy header ZIP! Hãy đổi tên thành .zip")
    
    # Tìm chuỗi flag
    try:
        text_result = decoded_data.decode('latin-1')
        if "ehax" in text_result.lower():
            print("[+] Tìm thấy Flag:")
            start = text_result.lower().find("ehax")
            print(text_result[start:start+50])
    except:
        print("[-] Không tìm thấy chuỗi text 'ehax' trực tiếp.")

solve()