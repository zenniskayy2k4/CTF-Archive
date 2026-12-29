import subprocess

# Thử các giá trị ebp khả dĩ từ 600 đến 625
for ebp in range(600, 626):
    # Tính toán chuỗi input cho tổng bằng ebp
    target = ebp
    payload = ""
    while target > 100:
        payload += 'd'
        target -= 100
    payload += chr(target)
    
    # Chạy thử file tini_rev với payload này
    try:
        p = subprocess.Popen(['./tini_rev'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, _ = p.communicate(input=payload)
        
        # Kiểm tra xem kết quả in ra có gì khác biệt không (ví dụ: xuất hiện ký tự khoảng trắng hoặc hình dạng lạ)
        # Hoặc in ra vài dòng đầu của mỗi ebp để bạn nhìn bằng mắt
        if "10" in stdout or "01" in stdout: # nếu các khối 0 và 1 đan xen tạo hình
            print(f"--- THỬ VỚI EBP = {ebp} ---")
            # Thay thế 0 thành khoảng trắng, 1 thành '#' để dễ nhìn ASCII Art
            rendered = stdout.replace('0', ' ').replace('1', '█')
            print("\n".join(rendered.split("\n")[:5])) # In thử 5 dòng đầu
    except Exception as e:
        continue