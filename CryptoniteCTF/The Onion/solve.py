import os
import tarfile
import zipfile
import gzip
import shutil
import base64

def solve_onion(filename):
    current_file = filename
    
    print(f"[*] Bắt đầu bóc vỏ hành từ file: {current_file}")
    
    while True:
        # Biến để kiểm tra xem ở vòng lặp này có giải nén được gì không
        extracted = False
        
        # 1. Thử giải nén TAR (Vì file không đuôi của bạn thường là TAR)
        try:
            if tarfile.is_tarfile(current_file):
                with tarfile.open(current_file) as t:
                    # Lấy tên file bên trong
                    member = t.getmembers()[0]
                    t.extractall()
                    next_file = member.name
                    print(f"[+] TAR: {current_file} -> {next_file}")
                    # Đổi file hiện tại sang file vừa xả
                    current_file = next_file
                    extracted = True
                    continue # Tiếp tục vòng lặp luôn
        except:
            pass

        # 2. Thử giải nén ZIP
        try:
            if zipfile.is_zipfile(current_file):
                with zipfile.ZipFile(current_file, 'r') as z:
                    member = z.namelist()[0]
                    z.extractall()
                    print(f"[+] ZIP: {current_file} -> {member}")
                    current_file = member
                    extracted = True
                    continue
        except:
            pass

        # 3. Thử giải nén GZIP (Header magic bytes: 1f 8b)
        try:
            with open(current_file, 'rb') as f:
                magic = f.read(2)
            if magic == b'\x1f\x8b':
                # Gzip xả ra file thường trùng tên nhưng bỏ đuôi .gz
                # Nếu file không có đuôi .gz, ta đặt tên là 'layer_unpacked'
                out_name = current_file.replace('.gz', '')
                if out_name == current_file:
                    out_name = "layer_unpacked"
                
                with gzip.open(current_file, 'rb') as f_in:
                    with open(out_name, 'wb') as f_out:
                        shutil.copyfileobj(f_in, f_out)
                
                print(f"[+] GZIP: {current_file} -> {out_name}")
                current_file = out_name
                extracted = True
                continue
        except:
            pass

        # 4. Nếu không giải nén được nữa, kiểm tra xem có phải Base64 không
        if not extracted:
            print(f"[*] Đã tới lớp cuối cùng: {current_file}")
            try:
                with open(current_file, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read().strip()
                
                # Thử giải mã Base64
                print("[*] Đang thử giải mã Base64...")
                decoded = base64.b64decode(content).decode('utf-8')
                print("\n" + "="*30)
                print(decoded)
                print("="*30)
            except Exception as e:
                print(f"[!] Không thể decode Base64. Nội dung file có thể là:")
                print(content[:100] + "...")
            break

if __name__ == "__main__":
    # Đảm bảo file layer_100.zip nằm cùng thư mục với script
    start_file = "layer_100.zip" 
    if os.path.exists(start_file):
        solve_onion(start_file)
    else:
        print(f"File {start_file} không tồn tại!")