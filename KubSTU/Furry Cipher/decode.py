import string

alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits
char_map = {ch: i for i, ch in enumerate(alphabet)}
num_map = {i: ch for i, ch in enumerate(alphabet)}

ciphertext = "XiEDJ5(9tV_qY3_v43_t9B3_o9vo_ESM_YR_YA_t_S5t8v_XYL4jt)"

# Hệ số khóa CHUẨN sau khi fix lỗi XOR:
A = 29
B = 57
C = 48
X_c = C ^ 42  # Bằng 26

flag = ""
for i, char in enumerate(ciphertext):
    if char in '()_':
        flag += char
    else:
        e_val = char_map[char]
        rem = i % 3
        
        if rem == 0:
            p_val = ((e_val - A * 7) * 43) % 62
        elif rem == 1:
            p_val = ((e_val - B * 3 - 11) * 11) % 62
        else:
            p_val = ((e_val - X_c - 23) * 49) % 62
            
        flag += num_map[p_val]

print("[+] Flag của bạn là:")
print(flag)