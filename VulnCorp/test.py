import hashlib
import itertools
import sys

# Mã hash cần phá
target_hash = "1791169e0c31824bfbe719a60bc779e0"

# Các thành phần tiềm năng
codenames = ["phoenix", "vulncorp", "vuln"]
weathers = ["Storm", "storm", "$torm", "$t0rm", "St0rm",
    "Thunder", "thunder", "Thund3r", "thund3r",
    "Typhoon", "Typh00n", "typhoon",
    "Tornado", "T0rnad0",
    "Hurricane", "Hurr1can3",
    "Blizzard", "Bl1zzard",
    "Lightning", "L1ghtn1ng",
    "Cyclone", "Cycl0n3",
    "Monsoon", "M0ns00n",
    "Tempest", "T3mp3st",
    "Surge", "Frost", "Flood", "Fl00d",]
years = ["2024", "2025", "2026", "24", "25", "26"]
chars = ["!", "@", "$", "#", "!!", "!@", "@!", "1!", "!1", "@#", ""]

# Quy tắc Leet Speak gắt gao
leet_rules = {
    'a': ['a', '4', '@'],
    'e': ['e', '3'],
    'i': ['i', '1', '!'],
    'o': ['o', '0'],
    's': ['s', '5', '$'],
    't': ['t', '7']
}

def generate_leet(word):
    # Tạo ra các tổ hợp leet speak cho từng từ
    options = [(leet_rules.get(c.lower(), [c.lower(), c.upper()])) for c in word]
    return ["".join(item) for item in itertools.product(*options)]

def get_variations(word):
    """Tạo ra tất cả các biến thể hoa/thường/leet của một từ"""
    opts = [leet_rules.get(c, [c, c.upper()]) for c in word.lower()]
    return [''.join(x) for x in itertools.product(*opts)]

print("[*] Khởi động động cơ Brute-force Leet Speak...")

for c_base in codenames:
    c_vars = get_variations(c_base)
    for w_base in weathers:
        w_vars = get_variations(w_base)
        print(f"[*] Đang cày nát tổ hợp: {c_base} + {w_base} ({len(c_vars) * len(w_vars) * len(years) * len(chars)} trường hợp)...")
        for c in c_vars:
            for w in w_vars:
                for y in years:
                    for ch in chars:
                        pwd = f"{c}{w}{y}{ch}"
                        if hashlib.md5(pwd.encode()).hexdigest() == target_hash:
                            print("\n==================================================")
                            print(f"[+] TÌM THẤY RỒI!!! MẬT KHẨU ADMIN LÀ: {pwd}")
                            print("==================================================\n")
                            sys.exit(0)

print("[-] Vẫn không tìm thấy. Chúng ta cần bổ sung thêm base words!")