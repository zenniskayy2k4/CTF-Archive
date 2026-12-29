import os

# Đường dẫn đến file gpuRestart log
log_path = r"E:\Cyber Security\CTF\ARA 7.0 CTF\wilson disaster\192_20260226_060806\192-Triage\Library\Logs\DiagnosticReports\Kernel_2026-02-25-203603-1_wilsons-Virtual-Machine.gpuRestart"

print("=== 100 DÒNG ĐẦU CỦA CRASH LOG ===")
try:
    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
        for i in range(100):
            print(f.readline().strip())
except Exception as e:
    print("[-] Lỗi đọc file:", e)