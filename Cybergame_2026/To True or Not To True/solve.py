import builtins
import types
import marshal
import dis
import importlib.util

original_exec = builtins.exec

def fake_exec_eval(payload, *args, **kwargs):
    print("[+] Đã chặn được payload!")
    
    if isinstance(payload, str):
        # Nếu payload là dạng text bình thường
        with open("decoded_payload.py", "w", encoding="utf-8") as f:
            f.write(payload)
        print("[+] Đã lưu mã nguồn text vào: decoded_payload.py")
        
    elif isinstance(payload, types.CodeType):
        # Nếu payload là Code Object (bytecode)
        print("[!] Payload là Code Object (Python bytecode).")
        
        # 1. Ghi ra file text dưới dạng Assembly của Python
        with open("decoded_payload_dis.txt", "w", encoding="utf-8") as f:
            dis.dis(payload, file=f)
        print("[+] Đã lưu Python Assembly vào: decoded_payload_dis.txt")
        
        # 2. Tạo file .pyc chuẩn để dùng tool decompile
        # Lấy Magic Number của Python 3.12 (vì bạn đang dùng py -3.12)
        magic = importlib.util.MAGIC_NUMBER
        
        with open("payload.pyc", "wb") as f:
            f.write(magic)
            f.write(b'\x00' * 12) # 12 bytes đệm bắt buộc của header file .pyc (flags, timestamp, size)
            marshal.dump(payload, f)
        print("[+] Đã lưu file bytecode nguyên gốc vào: payload.pyc")
        
    else:
        print(f"[?] Payload có định dạng lạ: {type(payload)}")
        
    return None

# Ghi đè hàm exec
builtins.exec = fake_exec_eval
builtins.eval = fake_exec_eval

print("[*] Đang chạy script obfuscate để ép nó tự bung code...")

try:
    with open("trueorfalse.py", "r", encoding="utf-8") as f:
        obfuscated_code = f.read()
    original_exec(obfuscated_code)
except Exception as e:
    print("[!] Lỗi (có thể bỏ qua):", e)