import tarfile
import os

current_file = "File2.tar"

while True:
    try:
        with tarfile.open(current_file) as tar:
            # Lấy tên file bên trong (giả sử mỗi archive chỉ chứa 1 file tiếp theo)
            next_file = tar.getnames()[0]
            tar.extractall()
            print(f"Extracted: {current_file} -> {next_file}")
            
            # Xóa file cũ để tránh đầy bộ nhớ (tùy chọn)
            # os.remove(current_file) 
            
            current_file = next_file
    except Exception as e:
        print(f"Finished or Error: {e}")
        break