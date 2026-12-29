import h5py
import numpy as np

file_path = 'model.h5'

with h5py.File(file_path, 'r') as f:
    # Lấy dữ liệu thô
    bias = f['model_weights/secret_layer/sequential/secret_layer/bias'][:]
    kernel = f['model_weights/secret_layer/sequential/secret_layer/kernel'][:]

    print("--- Raw Bias Values (First 15) ---")
    print(bias[:15])

    print("\n--- Strategy 1: Multiply by 1000? ---")
    # Thử nhân với 1000 nếu nó dạng 0.116
    flag_1000 = "".join([chr(int(round(x * 1000))) for x in bias if 32 <= x * 1000 <= 126])
    print(f"Result (x1000): {flag_1000}")

    print("\n--- Strategy 2: Multiply by 100? ---")
    # Thử nhân với 100 nếu nó dạng 1.16
    flag_100 = "".join([chr(int(round(x * 100))) for x in bias if 32 <= x * 100 <= 126])
    print(f"Result (x100): {flag_100}")

    print("\n--- Strategy 3: Check Secret Layer Kernel (First Row) ---")
    # Đôi khi flag nằm ở hàng đầu tiên của Kernel thay vì Bias
    first_row = kernel[0] 
    flag_k = "".join([chr(int(round(x * 1000))) for x in first_row if 32 <= x * 1000 <= 126])
    print(f"Result Kernel Row 0 (x1000): {flag_k}")