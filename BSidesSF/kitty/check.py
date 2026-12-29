import base64
import zlib

def solve():
    try:
        # 1. Đọc file dữ liệu thô
        with open("raw_output.bin", "rb") as f:
            content = f.read()

        print(f"Kích thước file thô: {len(content)} bytes")

        # 2. Tách các phần dữ liệu Kitty
        # Mỗi phần bắt đầu bằng \x1b_G và kết thúc bằng \x1b\
        parts = content.split(b"\x1b_G")
        
        all_base64_data = b""
        
        for p in parts:
            if b";" in p:
                # Lấy phần sau dấu ; cho đến khi gặp ESC \ (\x1b\\)
                # hoặc cho đến hết nếu chunk bị ngắt
                data_segment = p.split(b";", 1)[1]
                if b"\x1b\\" in data_segment:
                    data_segment = data_segment.split(b"\x1b\\", 1)[0]
                
                # Lọc sạch hoàn toàn, CHỈ giữ lại ký tự Base64 chuẩn
                # Loại bỏ \r, \n, khoảng trắng và dấu nhắc lệnh ctf@kitty...
                clean_segment = b"".join([bytes([b]) for b in data_segment if b in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="])
                all_base64_data += clean_segment

        print(f"Tổng độ dài Base64 sau khi lọc: {len(all_base64_data)}")

        # 3. Sửa lỗi Padding
        missing_padding = len(all_base64_data) % 4
        if missing_padding:
            all_base64_data += b"=" * (4 - missing_padding)
            print(f"Đã thêm {4 - missing_padding} dấu '=' để sửa padding")

        # 4. Decode Base64
        decoded_data = base64.b64decode(all_base64_data)

        # 5. Giải nén zlib
        # Chế độ giải nén tự động phát hiện header
        raw_rgb = zlib.decompress(decoded_data)

        # 6. Lưu file ảnh PPM (Rộng 800, Cao 427)
        # Nếu ảnh ra bị sọc hoặc méo, bạn hãy thử đổi 800 và 427 
        # (dựa theo thông số s=... và v=... trong file gốc)
        header = b"P6\n800 427\n255\n"
        with open("final_flag.ppm", "wb") as out:
            out.write(header + raw_rgb)
        
        print("--- THÀNH CÔNG ---")
        print("Đã tạo file: final_flag.ppm")
        print("Hãy mở file này bằng trình duyệt hoặc phần mềm xem ảnh.")

    except Exception as e:
        print(f"Lỗi: {e}")
        # In thêm một ít dữ liệu để debug nếu lỗi
        if 'decoded_data' in locals():
            print("Dữ liệu đã decode (10 bytes đầu):", decoded_data[:10].hex())

if __name__ == "__main__":
    solve()