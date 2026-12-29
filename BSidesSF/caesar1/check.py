import numpy as np
from PIL import Image
import os

def solve_caesar1(input_path):
    # Mở ảnh gốc (6000x4000)
    img = Image.open(input_path)
    img_array = np.array(img)
    h, w, c = img_array.shape
    
    block_h = 10  # Theo hint: "every 10 pixels"
    
    if not os.path.exists('output'):
        os.makedirs('output')

    # Chúng ta sẽ thử các giá trị 'step' (độ lệch mỗi block)
    # Dựa vào độ nghiêng, khả năng cao step là 10 hoặc 11
    for step in range(8, 13): 
        new_array = np.zeros_like(img_array)
        for i in range(h // block_h):
            start = i * block_h
            end = start + block_h
            # Dịch chuyển block thứ i đi (i * step) pixel
            shift = (i * step) % w
            new_array[start:end, :] = np.roll(img_array[start:end, :], -shift, axis=1)
            
        result = Image.fromarray(new_array)
        result.save(f"output/fixed_step_{step}.png")
        print(f"Đã tạo ảnh với step = {step}")

solve_caesar1("caesar1.jpg")