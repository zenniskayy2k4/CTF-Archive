from PIL import Image
from pyzbar.pyzbar import decode

print("[*] Đang giải mã QR và sửa lỗi bảng mã UTF-8...")
try:
    img = Image.open('bucket.png')
    result = decode(img)

    if result:
        data = result[0].data
        
        # ĐÂY LÀ DÒNG QUAN TRỌNG NHẤT: 
        # Đảo ngược quá trình tự động hóa UTF-8 của thư viện để lấy lại pixel gốc
        raw_binary = data.decode('utf-8').encode('latin-1')

        # Ghi thẳng ra ảnh, KHÔNG CẦN phải cắt ghép Header gì nữa vì ảnh đã hoàn hảo!
        with open('TRUE_FLAG.png', 'wb') as f:
            f.write(raw_binary)
            
        print("[+] ĐÃ SỬA LỖI THÀNH CÔNG!")
        print("[+] Hãy mở file TRUE_FLAG.png bằng trình xem ảnh bình thường của Windows!")
    else:
        print("[-] Không đọc được mã QR.")
except Exception as e:
    print(f"[-] Lỗi: {e}")