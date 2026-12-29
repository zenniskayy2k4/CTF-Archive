import pikepdf
import re

def hunt_hallucinations(file_path):
    print(f"[*] Đang quét file: {file_path}...")
    try:
        pdf = pikepdf.Pdf.open(file_path)
        
        # 1. Tìm các liên kết "ảo giác" (Unexpected URIs)
        # Đây là manh mối "unexpected destinations" trong đề bài
        print("\n[+] Kiểm tra các Annotation Links:")
        for i, page in enumerate(pdf.pages):
            if '/Annots' in page:
                for annot in page.Annots:
                    if '/A' in annot and '/URI' in annot.A:
                        uri = str(annot.A.URI)
                        # Trong CTF, link này thường trông giống Wikipedia nhưng trỏ về IP
                        print(f"    - Trang {i+1}: {uri}")

        # 2. Tìm kiếm IP và chuỗi lạ (IP!35., Sslj...) trong các Stream
        print("\n[+] Quét nội dung các Stream (Đã giải nén):")
        ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
        
        for i in range(len(pdf.objects)):
            try:
                obj = pdf.get_object(i, 0)
                if hasattr(obj, 'read_bytes'):
                    # read_bytes() của pikepdf tự động xử lý FlateDecode (Zlib)
                    content = obj.read_bytes().decode('latin-1', errors='ignore')
                    
                    # Tìm IP address
                    ips = ip_pattern.findall(content)
                    if ips:
                        print(f"    - Object {i}: Tìm thấy IP -> {ips}")
                    
                    # Tìm marker "IP!" và "Ss" bạn đã thấy trong strings
                    if "IP!" in content or "Sslj" in content:
                        print(f"    - Object {i}: Phát hiện chuỗi nghi vấn!")
                        idx = content.find("IP!") if "IP!" in content else content.find("Sslj")
                        print(f"      Dữ liệu trích xuất: {content[idx:idx+60]}")
                        
            except Exception:
                continue

    except Exception as e:
        print(f"[-] Lỗi: {e}")

if __name__ == "__main__":
    hunt_hallucinations("Capture_the_flag.pdf")