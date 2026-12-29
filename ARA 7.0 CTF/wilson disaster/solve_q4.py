import os

# Đường dẫn đến file lịch sử dòng lệnh của user wilson
base_path = r"E:\Cyber Security\CTF\ARA 7.0 CTF\wilson disaster\192_20260226_060806\192-Triage\Users\wilson"
history_path = os.path.join(base_path, ".zsh_history")

print("=== NỘI DUNG .zsh_history ===")
try:
    with open(history_path, 'r', encoding='utf-8', errors='ignore') as f:
        print(f.read())
except Exception as e:
    print("[-] Lỗi đọc file:", e)

# Quét thêm các file history backup trong thư mục .zsh_sessions
session_dir = os.path.join(base_path, ".zsh_sessions")
if os.path.exists(session_dir):
    print("\n=== NỘI DUNG TRONG .zsh_sessions ===")
    for file in os.listdir(session_dir):
        if file.endswith(".history") or file.endswith(".historynew"):
            file_path = os.path.join(session_dir, file)
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read().strip()
                    if content:
                        print(f"\n--- {file} ---")
                        print(content)
            except:
                pass