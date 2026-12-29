import os

def decode_masterpiece_fixed(file_path):
    if not os.path.exists(file_path):
        print(f"[-] Không tìm thấy file: {file_path}")
        return

    # THÊM newline='' để ngăn Python trên Win 10 tự convert \r thành \n
    with open(file_path, 'r', encoding='utf-8', newline='') as f:
        content = f.read()

    # Bảng Map Thần Thánh (Trọn bộ 16 ký tự Hex)
    ws_map = {
        # 0-9: Khoảng trắng Unicode
        '\x85': '0', '\xa0': '1', '\u2000': '2', '\u2001': '3', 
        '\u2002': '4', '\u2003': '5', '\u2004': '6', '\u2005': '7', 
        '\u2006': '8', '\u2007': '9',
        
        # a-f: Khoảng trắng tiêu chuẩn ASCII
        '\t': 'a', '\n': 'b', '\x0b': 'c', '\x0c': 'd', '\r': 'e', ' ': 'f'
    }

    # Gom toàn bộ mã Hex lại
    hex_string = ""
    for char in content:
        if char in ws_map:
            hex_string += ws_map[char]

    # Giải mã trực tiếp từ Hex sang ASCII
    final_text = ""
    for i in range(0, len(hex_string), 2):
        pair = hex_string[i:i+2]
        if len(pair) == 2:
            try:
                final_text += chr(int(pair, 16))
            except ValueError:
                pass

    print("\nPassword for step_3.rar:")
    print("=" * 70)
    print(final_text)

if __name__ == "__main__":
    target_file = "zip_password" 
    decode_masterpiece_fixed(target_file)
    
# white_space_encoding_is_not_that_guessy_right_or_is_it?_09178093762985078932p587892305873298057129851987513987