def solve_banana_day(x, y, z):
    # Tổng số chuối của cả làng
    total_bananas = x + y + z
    
    # Tìm người có nhiều chuối nhất
    max_bananas = max(x, y, z)
    
    # Tổng số chuối của hai người còn lại
    others_bananas = total_bananas - max_bananas
    
    # TRƯỜNG HỢP 1: Một người quá "giàu", vượt quá tổng hai người kia
    # Họ chỉ có thể trade hết số chuối của hai người còn lại rồi phải dừng
    if max_bananas > others_bananas:
        max_trades = others_bananas
    
    # TRƯỜNG HỢP 2: Số chuối khá cân bằng
    # Chúng ta có thể phối hợp để trade gần như cạn kiệt kho chuối
    else:
        max_trades = total_bananas // 2
        
    return max_trades

# Input từ đề bài
steve = 188
abhi = 150
travis = 48

result = solve_banana_day(steve, abhi, travis)

print(f"Số lượng giao dịch (Trade) tối đa là: {result}")