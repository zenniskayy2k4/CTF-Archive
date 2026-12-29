import requests

# Mảng kết quả mục tiêu (_0xff trong mã JS)
target = [
    0x22, 0xb1, 0x49, 0xde, 0x80, 0xcb, 0x29, 0x5a, 
    0x26, 0xb6, 0x4b, 0x8b, 0xd7, 0x9c, 0x28, 0x59, 
    0x2a, 0xb4, 0x4a, 0xdd, 0xd6, 0x9b, 0x7e, 0x09
]

# Mảng khóa lặp (_0x77 trong mã JS)
key = [0x13, 0x87, 0x7b, 0xee, 0xe3, 0xaa, 0x4b, 0x38]

stipend_code = ""

# Duyệt qua từng byte của mảng target
for i in range(len(target)):
    # Phép toán ngược: Code = Target XOR Key
    # Dùng i % len(key) để lặp lại khóa 8 byte
    char_code = target[i] ^ key[i % len(key)]
    stipend_code += chr(char_code)

print(f"\nSTIPEND CODE: {stipend_code}")

# Nếu bạn muốn dùng Python tự động POST lên server để lấy Proof code luôn:
seed = "e27afe388b9d3455083e65e995f1d805d81070e308228f6e3ada7221a2b72891"
url = f"https://hackforachangeruntime.vercel.app/api/stipend-validator?seed={seed}&action=submit"

res = requests.post(url, json={"code": stipend_code})

if 'redemption_token' in res.json():
    print(f"\nPROOF CODE: {res.json()['redemption_token']}")
else:
    print(f"\n[-] Phản hồi từ server: {res.text}")