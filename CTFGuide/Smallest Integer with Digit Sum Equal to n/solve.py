def solve(n):
    if n == 0:
        return 0

    digits = []
    while n > 0:
        digit = min(n, 9)
        digits.append(digit)
        n -= digit

    digits.reverse()
    result = ''.join(str(digit) for digit in digits)
    return int(result)

n = 28
print(solve(n))