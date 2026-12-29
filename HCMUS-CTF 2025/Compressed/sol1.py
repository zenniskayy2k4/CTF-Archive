def decompress_2(c):
    # Nếu c là một số rất lớn, chúng ta cần tìm kiếm trong phạm vi lớn hơn
    for x in range(2**37):  # Tăng phạm vi tìm kiếm
        # Trường hợp 1: x > y và c = x^2 + y
        if x**2 <= c and x > c - x**2:
            return [x, c - x**2]
        
        # Trường hợp 2: x <= y và c = y^2 + y + x
        y_squared_plus_y = c - x
        # Giải phương trình y^2 + y = c - x để tìm y
        # Sử dụng công thức nghiệm phương trình bậc 2: y = (-1 + sqrt(1 + 4*(c-x)))/2
        discriminant = 1 + 4 * (c - x)
        if discriminant >= 0:
            y = (-1 + int(discriminant**0.5)) // 2
            if y >= 0 and x <= y and y**2 + y + x == c:
                return [x, y]
    
    raise ValueError(f"No solution found for c={c}")

def decompress(c, length):
    if length == 1:
        return [c]
    half = length // 2
    ab = decompress_2(c)
    a, b = ab[0], ab[1]
    return decompress(a, half) + decompress(b, half)

compressed_r = 84077755203692134399464789175892066511565940653195267224311741153937420137712
r_bytes = decompress(compressed_r, 32)
print(r_bytes)