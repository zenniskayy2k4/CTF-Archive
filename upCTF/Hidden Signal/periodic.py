with open('passwords.txt', 'r', encoding='utf-8', errors='ignore') as f:
    data = f.read()
    
    # Thử các khoảng cách (step) từ 100 đến 100000
    # Nếu bạn thấy chữ 'u', 'p', 'C', 'T', 'F' xuất hiện thì đó là step đúng
    for step in range(1000, 20000): 
        sample = data[::step]
        if "u" in sample.lower(): # Kiểm tra nhanh
            with open('periodic_sample.txt', 'a') as f:
                f.write(f"Step {step}: {sample}\n")