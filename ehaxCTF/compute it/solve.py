def solve():
    try:
        with open('signal_data.txt', 'r') as f:
            lines = f.readlines()
    except FileNotFoundError:
        print("Please ensure 'signal_data.txt' is in the same directory.")
        return

    EPSILON = 1e-6 
    bits =[]

    for line in lines:
        line = line.strip()
        if not line: continue
            
        x, y = map(float, line.split(','))
        
        iterations = 0
        for _ in range(50):
            # Hàm f(z) = z^3 - 1
            re_f = (x**3 - 3.0 * x * y**2) - 1.0
            im_f = 3.0 * x**2 * y - y**3
            
            # Đạo hàm f'(z) = 3z^2
            re_df = 3.0 * (x**2 - y**2)
            im_df = 6.0 * x * y
            
            mag_sq_df = re_df**2 + im_df**2
            if mag_sq_df < 1e-20:  
                break
                
            x_new = x - (im_f * im_df + re_f * re_df) / mag_sq_df
            y_new = y - (im_f * re_df - re_f * im_df) / mag_sq_df
            
            x, y = x_new, y_new
            iterations += 1
            
            if abs(x - 1.0) < EPSILON and abs(y) < EPSILON:
                break
                
        # Nếu hội tụ thành công đúng 12 lần lặp -> Node Valid -> Pixel SÁNG
        if iterations == 12:
            bits.append(True)
        else:
            bits.append(False)

    total = len(bits)
    print(f"Tổng số tín hiệu đã xử lý: {total}")
    
    # Ghi ra file text để tránh bị Word Wrap (xuống dòng tự động) trong Terminal
    filename = "flag_output.txt"
    with open(filename, "w", encoding="utf-8") as out:
        # Thử nghiệm mọi tỷ lệ khung hình có thể có của 2600 (từ 20 cột đến 200 cột)
        for cols in range(20, 300):
            if total % cols == 0:
                rows = total // cols
                out.write(f"\n\n=== Grid: {cols} cột x {rows} hàng ===\n")
                out.write("-" * (cols * 2) + "\n")
                for i in range(rows):
                    # Dùng 2 block '██' cho 1 pixel để chữ hiển thị tỷ lệ vuông vắn
                    row_str = "".join("██" if bits[i*cols + j] else "  " for j in range(cols))
                    out.write(row_str + "\n")
                out.write("-" * (cols * 2) + "\n")
                
    print(f"[+] Đã dò xong! Hãy mở file '{filename}' bằng Notepad.")
    print("[!] Lưu ý quan trọng: Nhớ TẮT chế độ Word Wrap trong Notepad (Vào Format -> bỏ tích Word Wrap) để hình không bị gãy nhé!")

if __name__ == '__main__':
    solve()