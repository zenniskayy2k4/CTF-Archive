import hashlib
import itertools

TARGET = "1791169e0c31824bfbe719a60bc779e0"

def md5(s):
    return hashlib.md5(s.encode()).hexdigest()

# ============================================================
# CẬP NHẬT CODENAME BẠN TÌM ĐƯỢC TẠI ĐÂY
# ============================================================
CODENAMES = [
    # Hãy thêm codename bạn lấy được vào đầu danh sách:
    "Olympus", "ProjectX", "Vortex", "VulnCorp", "VulnC0rp", "Vuln", 
    "platform", "internal", "Nexus", "Cipher", "Phantom", "Sentinel",
    "Alpha", "Beta", "Sigma", "Titan", "AI_LOG", "deploy"
]

# Các hiện tượng thời tiết phổ biến (chưa có leet)
BASE_WEATHER = [
    "Storm", "Thunder", "Typhoon", "Tornado", "Hurricane", 
    "Blizzard", "Lightning", "Cyclone", "Monsoon", "Tempest", 
    "Surge", "Frost", "Flood", "Rain", "Snow", "Wind"
]

YEARS = ["2022", "2023", "2024", "2025", "2026", "22", "23", "24", "25", "26"]
SPECIALS = ["!", "@", "#", "$", "%", "!!", "!@", "@!", "1!", "!1", "@#", ""]
SEPARATORS = ["", "_", "-"]

# Hàm tạo Leetspeak cơ bản
def generate_leetspeak(word):
    leets = {
        'o': ['o', '0'], 'O': ['O', '0'],
        'e': ['e', '3'], 'E': ['E', '3'],
        'i': ['i', '1'], 'I': ['I', '1'],
        's': ['s', '$', '5'], 'S': ['S', '$', '5'],
        'a': ['a', '@', '4'], 'A': ['A', '@', '4'],
        't': ['t', '7'], 'T': ['T', '7']
    }
    
    # Biến đổi thành danh sách các ký tự thay thế
    char_lists = [leets.get(c, [c]) for c in word]
    # Tạo tất cả các tổ hợp
    return [''.join(combo) for combo in itertools.product(*char_lists)]

# Tạo các biến thể hoa thường
def generate_cases(word):
    return list(set([word, word.lower(), word.upper(), word.capitalize()]))

def crack():
    print(f"[*] Bắt đầu giải mã hash: {TARGET}...")
    
    # Sinh ra kho từ vựng thời tiết phong phú (bao gồm case và leet)
    extended_weather = set()
    for w in BASE_WEATHER:
        for case_w in generate_cases(w):
            for leet_w in generate_leetspeak(case_w):
                extended_weather.add(leet_w)
                
    # Tương tự với Codename
    extended_codenames = set()
    for c in CODENAMES:
        for case_c in generate_cases(c):
            # Tuỳ chọn: Bật leetspeak cho codename nếu cần thiết
            extended_codenames.add(case_c) 
            # extended_codenames.update(generate_leetspeak(case_c))

    attempts = 0
    found = False

    for codename in extended_codenames:
        for weather in extended_weather:
            for year in YEARS:
                for sep in SEPARATORS:
                    for sp in SPECIALS:
                        # Các định dạng kết hợp
                        candidates = [
                            f"{codename}{sep}{weather}{sep}{year}{sp}",
                            f"{codename}{sep}{weather}{year}{sp}",
                            f"{weather}{sep}{codename}{sep}{year}{sp}", # Đảo ngược thứ tự
                        ]
                        
                        for pwd in candidates:
                            attempts += 1
                            if md5(pwd) == TARGET:
                                print(f"\n[+] ĐÃ TÌM THẤY MẬT KHẨU: {pwd}")
                                print(f"    Thử nghiệm thành công sau {attempts} lần đoán.")
                                found = True
                                return
                            
                            # Log tiến độ (ẩn đi nếu chạy chậm)
                            if attempts % 1000000 == 0:
                                print(f"[*] Đã thử {attempts} trường hợp...")

    if not found:
        print(f"\n[-] Không thể bẻ khóa sau {attempts} lần thử.")
        print("[-] Vui lòng tìm chính xác Codename trong Git/SQLi và thêm vào mảng CODENAMES!")

if __name__ == "__main__":
    crack()