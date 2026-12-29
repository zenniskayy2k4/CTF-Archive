import random

seed = 121728
target_val = 0.9992610559813815
random.seed(seed)

# Sinh chuỗi số ngẫu nhiên để tìm mục tiêu
nums = [random.random() for _ in range(15000)]
target_idx = nums.index(target_val)

# DP tìm chuỗi bit
dp = [{} for _ in range(257)]
dp[0][0] = None

for b in range(256):
    for curr_idx in dp[b]:
        # Thử bit '0' (threshold 5)
        s, count = 0, 0
        while s < 5:
            s += nums[curr_idx + count]
            count += 1
        if curr_idx + count <= target_idx:
            dp[b+1][curr_idx + count] = (curr_idx, '0')
            
        # Thử bit '1' (threshold 17)
        s, count = 0, 0
        while s < 17:
            s += nums[curr_idx + count]
            count += 1
        if curr_idx + count <= target_idx:
            dp[b+1][curr_idx + count] = (curr_idx, '1')

# Truy vết và in kết quả
path = ""
curr = target_idx
for b in range(256, 0, -1):
    prev_idx, bit = dp[b][curr]
    path = bit + path
    curr = prev_idx

print(hex(int(path, 2))[2:].zfill(64))