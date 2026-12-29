import sqlite3
import zstandard as zstd
import re

conn = sqlite3.connect('map.sqlite')
cursor = conn.cursor()
cursor.execute("SELECT data FROM blocks")

# Sử dụng ZSTD thay vì Zlib cho Luanti 5.15.1
dctx = zstd.ZstdDecompressor()

print("Đang phá mã ZSTD và tìm Flag...")
with open("all_text.txt", "w", encoding="utf-8") as f:
    for row in cursor.fetchall():
        try:
            uncompressed = dctx.decompress(row[0])
            # Trích xuất các chuỗi có ý nghĩa
            strings = re.findall(b'[a-zA-Z0-9_{}-]{5,}', uncompressed)
            for s in strings:
                text = s.decode('ascii', errors='ignore')
                f.write(text + "\n")
                
                # Bắt tín hiệu Flag
                if 'dawg' in text.lower() or 'ctf' in text.lower() or '{' in text:
                    print("🔥 BẮT ĐƯỢC FLAG:", text)
        except Exception:
            pass

print("Quét xong! Hãy kiểm tra màn hình hoặc file all_text.txt")