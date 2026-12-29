with open('passwords.txt', 'r', encoding='utf-8', errors='ignore') as f:
    # Giả sử mỗi mật khẩu nằm trên 1 dòng
    lines = f.read().splitlines()
    
    # Tìm dòng có độ dài bất thường
    lengths = [len(l) for l in lines]
    from collections import Counter
    len_counts = Counter(lengths)
    
    print("Các độ dài dòng hiếm gặp:")
    for length, count in len_counts.items():
        if count < 10: # Chỉ lấy những dòng có độ dài xuất hiện ít hơn 10 lần
            for l in lines:
                if len(l) == length:
                    with open('unusual_lines.txt', 'a', encoding='utf-8', errors='ignore') as out:
                        out.write(f"Dòng độ dài {length}: {l}\n")