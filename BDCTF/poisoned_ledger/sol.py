import json

# Đọc file JSON
with open('poisoned_ledger.json', 'r') as f:
    data = json.load(f)

# Trích xuất và ghép các mảnh payload theo thứ tự
payload = []
for block in data['chain']:
    for tx in block['transactions']:
        if 'op_return' in tx:
            payload.extend(tx['op_return'])

# Gợi ý từ đề bài: khóa là 'B'
key = ord('B')  # Giá trị ASCII của 'B' là 66

# Giải mã payload bằng phép toán XOR với khóa
decoded_chars = []
for byte in payload:
    decoded_chars.append(chr(byte ^ key))

# Ghép các ký tự lại để có flag
flag = "".join(decoded_chars)

print(f"Payload đã trích xuất: {payload}")
print(f"Khóa giải mã (ASCII của 'B'): {key}")
print("---")
print(f"Flag đã được khôi phục: {flag}")