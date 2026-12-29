import email
from email import policy
import os

# Đường dẫn file EML
eml_path = r"E:\Cyber Security\CTF\ARA 7.0 CTF\wilson disaster\192_20260226_060806\192-Triage\Users\wilson\Desktop\Re_ Salary Update 2026 2026-02-25T20_07_17-08_00.eml"

try:
    with open(eml_path, 'r', encoding='utf-8') as f:
        msg = email.message_from_file(f, policy=policy.default)

    print("=== HEADER EMAIL ===")
    print(f"Subject: {msg['subject']}")
    print(f"From:    {msg['from']}")
    print(f"To:      {msg['to']}")
    print(f"Date:    {msg['date']}")

    print("\n=== NỘI DUNG / FILE ĐÍNH KÈM ===")
    for part in msg.walk():
        content_type = part.get_content_type()
        
        # In nội dung text của email
        if content_type == "text/plain":
            print(part.get_content())
            
        # Tìm xem có file đính kèm không
        filename = part.get_filename()
        if filename:
            print(f"\n[!!!] PHÁT HIỆN FILE ĐÍNH KÈM: {filename}")
            with open(filename, 'wb') as attach_file:
                attach_file.write(part.get_payload(decode=True))
            print(f"[+] Đã lưu thành công: {filename} vào thư mục hiện tại!")
            
except Exception as e:
    print("[-] Lỗi đọc file EML:", e)