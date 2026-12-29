from PIL import Image

def decode_esoteric_image(image_path):
    try:
        img = Image.open(image_path).convert('RGB')
    except Exception as e:
        print(f"Lỗi mở ảnh: {e}")
        return

    width, height = img.size
    
    # 1. Bảng màu Brainloller chuẩn
    brainloller_map = {
        (255, 0, 0): '>', (128, 0, 0): '<',
        (0, 255, 0): '+', (0, 128, 0): '-',
        (0, 0, 255): '.', (0, 0, 128): ',',
        (255, 255, 0): '[', (128, 128, 0): ']'
    }
    
    # 2. Bảng màu ImageFuck
    imagefuck_map = {
        (255, 0, 0): '>', (0, 255, 0): '.',
        (0, 0, 255): '<', (255, 255, 0): '+',
        (0, 255, 255): '-', (255, 0, 188): '[',
        (255, 128, 0): ']', (102, 0, 204): ','
    }

    # 3. Braincopter mapping
    braincopter_map = {
        0: '>', 1: '<', 2: '+', 3: '-', 
        4: '.', 5: ',', 6: '[', 7: ']'
    }

    bl_code = ""
    imf_code = ""
    bc_code = ""
    
    for y in range(height):
        for x in range(width):
            r, g, b = img.getpixel((x, y))
            color = (r, g, b)
            
            # Quét theo chuẩn Brainloller
            if color in brainloller_map:
                bl_code += brainloller_map[color]
                
            # Quét theo chuẩn ImageFuck
            if color in imagefuck_map:
                imf_code += imagefuck_map[color]
                
            # Quét theo công thức Braincopter
            val = (65536 * r + 256 * g + b) % 11
            if val in braincopter_map:
                bc_code += braincopter_map[val]

    print("--- KẾT QUẢ BRAINLOLLER ---")
    print(bl_code if bl_code else "Không tìm thấy lệnh nào.")
    
    print("\n--- KẾT QUẢ IMAGEFUCK ---")
    print(imf_code if imf_code else "Không tìm thấy lệnh nào.")

    print("\n--- KẾT QUẢ BRAINCOPTER ---")
    # Chỉ in 300 ký tự đầu để tránh trôi màn hình nếu nó nhận diện sai nền trắng thành lệnh
    print(bc_code if bc_code else "Không tìm thấy lệnh nào.")

# Gọi hàm thực thi
decode_esoteric_image('extracted_square.png')