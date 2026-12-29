import re
from collections import defaultdict

def solve_registry_flag(file_path):
    try:
        with open(file_path, 'r', encoding='utf-16le') as f:
            lines = f.readlines()
    except UnicodeError:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()

    current_key = ""
    extracted = defaultdict(list)

    for line in lines:
        line = line.strip()
        if line.startswith("["):
            current_key = line
        else:
            m = re.match(r'^"(\d+)"="(.*?)"$', line)
            if m:
                index = int(m.group(1))
                char = m.group(2)
                if len(char) == 1:
                    extracted[index].append((char, current_key))

    valid_chars = {}
    noise_keywords = ["\\Parameters", "\\Security", "\\Enum", "\\TriggerInfo", "\\Instances", "\\StartOverride", "\\Cache", "\\Options"]
    
    for idx in extracted:
        for char, path in extracted[idx]:
            if not any(noise in path for noise in noise_keywords):
                valid_chars[idx] = char

    max_index = max(valid_chars.keys())
    flag_content = ""
    
    # Flag bắt đầu từ index 1
    for i in range(1, max_index + 1):
        if i in valid_chars:
            c = valid_chars[i]
            if i % 2 == 0:
                # Vị trí chẵn: Cộng 7
                flag_content += chr(ord(c) + 7)
            else:
                # Vị trí lẻ: Trừ 6
                flag_content += chr(ord(c) - 6)
        else:
            flag_content += "_" 

    print(f"Flag: {flag_content}")

if __name__ == "__main__":
    solve_registry_flag("chal.reg")