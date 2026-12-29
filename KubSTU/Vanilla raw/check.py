import mmap

def extract_flag(file_path, start_offset):
    with open(file_path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        
        flag = ""
        offset = start_offset
        
        while True:
            char_byte = mm[offset]
            flag += chr(char_byte)
            
            # Dừng lại khi gặp dấu đóng ngoặc nhọn của Flag
            if char_byte == ord('}'):
                break
                
            # Nhảy 4 byte (bỏ qua 3 byte rác) để lấy ký tự tiếp theo
            offset += 4 
            
            # Bảo vệ vòng lặp (đề phòng lỗi chạy vô tận)
            if len(flag) > 100:
                break
                
        print("FLAG:", flag)

# Lấy từ đúng offset mà script trước vừa phát hiện
extract_flag("memory.raw", 0x3df02bed)