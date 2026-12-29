#!/usr/bin/env python3

N = 35
target = 0x128e740722b291ad

# dp[o][c] = số cách hoàn thành chuỗi ngoặc hợp lệ
# khi đã dùng o dấu '(' và c dấu ')'
dp = [[0] * (N + 1) for _ in range(N + 1)]

for o in range(N, -1, -1):
    for c in range(N, -1, -1):
        if c > o:
            dp[o][c] = 0
        elif o == N and c == N:
            dp[o][c] = 1
        else:
            val = 0
            if o < N:
                val += dp[o + 1][c]
            if c < o:
                val += dp[o][c + 1]
            dp[o][c] = val

rank = target
o = c = 0
body = []

while o < N or c < N:
    # Nếu chọn '(' ở vị trí này thì có bao nhiêu chuỗi phía sau?
    cnt_open = dp[o + 1][c] if o < N else 0

    if o < N and rank < cnt_open:
        body.append("(")
        o += 1
    else:
        rank -= cnt_open
        body.append(")")
        c += 1

flag = "LITCTF{" + "".join(body) + "}"
print(flag)