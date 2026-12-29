import tiktoken

# Mảng ID gốc mà bạn đã tìm ra
tokens = [1895, 37, 90, 13503, 70, 555, 26945, 315, 109569, 74208, 1565, 1782, 92]

print("[*] Đang thử bảng mã cl100k_base (GPT-4)...")
try:
    enc1 = tiktoken.get_encoding("cl100k_base")
    print("Kết quả:", enc1.decode(tokens))
except Exception as e:
    print("Lỗi:", e)

print("\n[*] Đang thử bảng mã o200k_base (GPT-4o / GPT-5)...")
try:
    enc2 = tiktoken.get_encoding("o200k_base")
    print("Kết quả:", enc2.decode(tokens))
except Exception as e:
    print("Lỗi:", e)