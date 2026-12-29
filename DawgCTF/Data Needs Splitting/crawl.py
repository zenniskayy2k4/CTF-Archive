import dns.resolver
import base64

def solve():
    domain = "data-needs-splitting.umbccd.net"
    print(f"[*] Đang kết nối tới DNS để lấy dữ liệu từ {domain}...")

    try:
        # Thiết lập resolver
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['8.8.8.8'] # Dùng DNS của Google cho ổn định
        
        # Truy vấn TXT records (sử dụng TCP vì dữ liệu lớn)
        answers = resolver.resolve(domain, 'TXT', tcp=True)

        all_parts = []
        for rdata in answers:
            # Ghép các chuỗi trong một record (nếu có nhiều chuỗi)
            # Dữ liệu DNS TXT có thể chứa nhiều phần nhỏ bên trong một bản ghi
            full_content = "".join([s.decode('utf-8') for s in rdata.strings])
            all_parts.append(full_content)

        print(f"[*] Đã nhận được {len(all_parts)} bản ghi TXT.")

        # Bước quan trọng: Sắp xếp dựa vào 2 chữ số đầu tiên (00, 01, 02...)
        all_parts.sort(key=lambda x: x[:2])
        print("[*] Đang ghép nối các mảnh dữ liệu theo thứ tự...")

        # Loại bỏ 2 chữ số đầu của mỗi mảnh và ghép lại thành chuỗi Base64 hoàn chỉnh
        final_base64 = "".join([part[2:] for part in all_parts])

        # Giải mã Base64 thành binary
        binary_data = base64.b64decode(final_base64)

        # Lưu thành file .jar
        output_name = "challenge.jar"
        with open(output_name, "wb") as f:
            f.write(binary_data)

        print(f"[+] Thành công! File đã được lưu tại: {output_name}")
        
        # Kiểm tra thử nội dung file
        if binary_data.startswith(b"PK"):
            print("[i] Xác nhận: Đây là một file định dạng ZIP/JAR (bắt đầu bằng 'PK').")
        else:
            print("[!] Cảnh báo: Header file không giống file ZIP/JAR thông thường.")

    except Exception as e:
        print(f"[!] Đã xảy ra lỗi: {e}")

if __name__ == "__main__":
    solve()