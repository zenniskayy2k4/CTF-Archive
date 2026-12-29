import tarfile
import os
import re

tar_path = r"E:\Cyber Security\CTF\ARA 7.0 CTF\wilson disaster\192_20260226_060806\192-Triage\Users\wilson\Downloads.tar"

print("=== BẮT ĐẦU ĐỌC XUYÊN THẤU Downloads.tar ===")
try:
    with tarfile.open(tar_path, "r") as tar:
        for member in tar.getmembers():
            if member.isfile():
                f = tar.extractfile(member)
                if f:
                    # Đọc và bỏ qua lỗi các ký tự nhị phân
                    content = f.read().decode('utf-8', errors='ignore')
                    
                    # Tìm từ khóa stealed hoặc rev.py
                    if 'stealed' in content.lower() or 'rev.py' in content.lower():
                        lines = content.splitlines()
                        for line in lines:
                            if 'stealed' in line.lower() or 'rev.py' in line.lower():
                                # Dùng Regex để tóm gọn bất kỳ chuỗi 64 ký tự hex (SHA256) nào nằm cùng dòng
                                hashes = re.findall(r'\b[a-fA-F0-9]{64}\b', line)
                                if hashes:
                                    print(f"\n[+] BINGO! Tìm thấy Hash trong file log: {member.name}")
                                    print(f"    -> Dòng chứa log: {line.strip()[:150]}...")
                                    print(f"    -> SHA256 CẦN TÌM: {hashes[0]}")
    print("\n=== HOÀN TẤT ===")
except Exception as e:
    print("[-] Lỗi đọc file:", e)