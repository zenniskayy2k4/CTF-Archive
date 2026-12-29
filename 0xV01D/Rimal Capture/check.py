import re

# Bảng map mã Hex (Keycode) sang ký tự bàn phím chuẩn
HID_KEYBOARD_MAP = {
    0x04: 'a', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e', 0x09: 'f', 0x0a: 'g', 0x0b: 'h', 
    0x0c: 'i', 0x0d: 'j', 0x0e: 'k', 0x0f: 'l', 0x10: 'm', 0x11: 'n', 0x12: 'o', 0x13: 'p', 
    0x14: 'q', 0x15: 'r', 0x16: 's', 0x17: 't', 0x18: 'u', 0x19: 'v', 0x1a: 'w', 0x1b: 'x', 
    0x1c: 'y', 0x1d: 'z',
    0x1e: '1', 0x1f: '2', 0x20: '3', 0x21: '4', 0x22: '5', 0x23: '6', 0x24: '7', 0x25: '8', 
    0x26: '9', 0x27: '0', 
    0x28: '\n', 0x2a: '[BACKSPACE]', 0x2c: ' ', 0x2d: '-', 
    0x2e: '=', 0x2f: '[', 0x30: ']', 0x31: '\\', 0x33: ';', 0x34: '\'', 0x35: '`', 
    0x36: ',', 0x37: '.', 0x38: '/', 0x39: '[CAPSLOCK]'
}

# Bảng map ký tự khi giữ phím Shift
SHIFT_MAP = {
    'a': 'A', 'b': 'B', 'c': 'C', 'd': 'D', 'e': 'E', 'f': 'F', 'g': 'G', 'h': 'H', 
    'i': 'I', 'j': 'J', 'k': 'K', 'l': 'L', 'm': 'M', 'n': 'N', 'o': 'O', 'p': 'P', 
    'q': 'Q', 'r': 'R', 's': 'S', 't': 'T', 'u': 'U', 'v': 'V', 'w': 'W', 'x': 'X', 
    'y': 'Y', 'z': 'Z',
    '1': '!', '2': '@', '3': '#', '4': '$', '5': '%', '6': '^', '7': '&', '8': '*', 
    '9': '(', '0': ')', 
    '-': '_', '=': '+', '[': '{', ']': '}', '\\': '|', ';': ':', '\'': '"', '`': '~', 
    ',': '<', '.': '>', '/': '?'
}

def decode_pcapng(filename):
    with open(filename, 'rb') as f:
        data = f.read()

    # Dùng regex trích xuất chuỗi "HID" đi kèm 8 bytes dữ liệu chuẩn của USB Keyboard
    # Cấu trúc: [Modifier] [0x00] [Keycode] [5 bytes 0x00]
    # Dùng re.DOTALL để dấu '.' có thể khớp với cả byte \n (0x0a)
    pattern = re.compile(b'HID(.\x00.\x00\x00\x00\x00\x00)', re.DOTALL)
    
    text = ""
    last_report = b'\x00' * 8
    
    for match in pattern.finditer(data):
        report = match.group(1)
        
        # Bỏ qua các packet trùng lặp liên tiếp do thao tác giữ phím (Key Hold)
        if report != last_report:
            mod = report[0]
            keycode = report[2]
            
            # Chỉ xử lý khi keycode != 0 (keycode = 0 nghĩa là người dùng vừa thả phím)
            if keycode != 0:
                char = HID_KEYBOARD_MAP.get(keycode, '')
                if char:
                    # Nếu có đè phím Shift (Left Shift = 0x02, Right Shift = 0x20)
                    if mod == 0x02 or mod == 0x20:
                        char = SHIFT_MAP.get(char, char)
                    
                    # Logic xử lý phím xóa lùi
                    if char == '[BACKSPACE]':
                        text = text[:-1]  # Xóa ký tự cuối cùng trong chuỗi
                    else:
                        text += char
        
        last_report = report
        
    return text

if __name__ == "__main__":
    file_name = "39pa2x.pcapng"
    try:
        result = decode_pcapng(file_name)
        print(result)        
    except FileNotFoundError:
        print(f"[!] Không tìm thấy file {file_name}. Hãy chắc chắn file nằm cùng thư mục với script này.")