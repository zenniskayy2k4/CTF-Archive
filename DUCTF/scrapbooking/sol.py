import zlib
import numpy as np
from PIL import Image
import sys

# === Các thông số không đổi ===
IMAGE_WIDTH = 631
IMAGE_HEIGHT = 682
BYTES_PER_PIXEL = 4
MODE = 'RGBA'
# ==============================

INPUT_IMAGE_NAME = 'warped.png'
OUTPUT_IMAGE_NAME = 'FLAG_RECOVERED.png'

# --- BƯỚC 1: ĐỌC DỮ LIỆU IDAT ---
print("Bắt đầu phẫu thuật tệp PNG...")
compressed_data = b''
try:
    with open(INPUT_IMAGE_NAME, 'rb') as f:
        f.read(8)
        while True:
            chunk_len_bytes = f.read(4)
            if not chunk_len_bytes: break
            chunk_len = int.from_bytes(chunk_len_bytes, 'big')
            chunk_type = f.read(4)
            chunk_data = f.read(chunk_len)
            f.read(4)
            if chunk_type == b'IDAT': compressed_data += chunk_data
            elif chunk_type == b'IEND': break
    print(f"Đã trích xuất {len(compressed_data)} bytes dữ liệu IDAT nén.")
except Exception as e:
    print(f"Lỗi khi đọc file nhị phân: {e}"); sys.exit()

# --- BƯỚC 2: GIẢI NÉN BẠO LỰC (thử nhiều cách) ---
print("Đang giải nén dữ liệu IDAT...")
filtered_pixel_data = None

# Thử một số cách tiếp cận khác nhau để giải nén
decompression_methods = [
    lambda data: zlib.decompress(data),
    lambda data: zlib.decompress(data, wbits=15),
    lambda data: zlib.decompress(data, wbits=-15),
    lambda data: zlib.decompress(data, wbits=31),  # Auto-detect zlib or gzip
]

# Thử sửa chữa dữ liệu nén nếu bị hỏng
def try_fix_zlib_header(data):
    # PNG's IDAT sử dụng nén zlib với header 78 01, 78 9C, hoặc 78 DA
    if len(data) > 2:
        fixed_data = b'\x78\x9C' + data[2:]
        return fixed_data
    return data

for i, method in enumerate(decompression_methods):
    try:
        print(f"Thử phương pháp giải nén #{i+1}...")
        filtered_pixel_data = method(compressed_data)
        print(f"Giải nén thành công {len(filtered_pixel_data)} bytes dữ liệu.")
        break
    except zlib.error as e:
        print(f"Phương pháp #{i+1} thất bại: {e}")
        
        # Thử sửa header nếu phương pháp thông thường thất bại
        if i == len(decompression_methods) - 1:
            try:
                print("Thử sửa header zlib...")
                fixed_data = try_fix_zlib_header(compressed_data)
                filtered_pixel_data = zlib.decompress(fixed_data)
                print(f"Giải nén thành công sau khi sửa header: {len(filtered_pixel_data)} bytes.")
                break
            except zlib.error as e:
                print(f"Sửa header thất bại: {e}")

if filtered_pixel_data is None:
    # Thử cách cuối cùng: bỏ qua vài byte đầu tiên
    for skip in range(1, 10):
        try:
            print(f"Thử bỏ qua {skip} byte đầu tiên...")
            filtered_pixel_data = zlib.decompress(compressed_data[skip:], wbits=15)
            print(f"Giải nén thành công sau khi bỏ qua {skip} byte: {len(filtered_pixel_data)} bytes.")
            break
        except zlib.error as e:
            pass

if filtered_pixel_data is None:
    print("Tất cả các phương pháp giải nén đều thất bại.")
    sys.exit()


# --- BƯỚC 3: UNFILTER ---
print("Đang unfilter dữ liệu pixel thủ công...")
bytes_per_row = IMAGE_WIDTH * BYTES_PER_PIXEL + 1
unfiltered_pixel_data = bytearray()
previous_row = bytearray(bytes_per_row - 1)
for y in range(IMAGE_HEIGHT):
    start = y * bytes_per_row
    if start + bytes_per_row > len(filtered_pixel_data): break # Tránh lỗi nếu dữ liệu thiếu
    row_data = bytearray(filtered_pixel_data[start : start + bytes_per_row])
    filter_type = row_data[0]
    current_row = bytearray(bytes_per_row - 1)
    for x in range(bytes_per_row - 1):
        left = current_row[x - BYTES_PER_PIXEL] if x >= BYTES_PER_PIXEL else 0
        above = previous_row[x]
        above_left = previous_row[x - BYTES_PER_PIXEL] if x >= BYTES_PER_PIXEL else 0
        filtered_byte = row_data[x + 1]
        if filter_type == 0: current_row[x] = filtered_byte
        elif filter_type == 1: current_row[x] = (filtered_byte + left) & 0xFF
        elif filter_type == 2: current_row[x] = (filtered_byte + above) & 0xFF
        elif filter_type == 3: current_row[x] = (filtered_byte + (left + above) // 2) & 0xFF
        elif filter_type == 4:
            p = left + above - above_left
            pa, pb, pc = abs(p - left), abs(p - above), abs(p - above_left)
            pr = (left if pa <= pb and pa <= pc else (above if pb <= pc else above_left))
            current_row[x] = (filtered_byte + pr) & 0xFF
    unfiltered_pixel_data.extend(current_row)
    previous_row = current_row
print("Unfilter hoàn tất.")

# --- BƯỚC 4: SẮP XẾP ---
actual_height = len(unfiltered_pixel_data) // (IMAGE_WIDTH * BYTES_PER_PIXEL)
image_array = np.frombuffer(bytes(unfiltered_pixel_data), dtype=np.uint8).reshape((actual_height, IMAGE_WIDTH, BYTES_PER_PIXEL))
print("Đang tìm hàng ancre trên dữ liệu đã unfilter...")
all_rows_map = {i: image_array[i] for i in range(actual_height)}
best_anchor_index, max_std_dev = -1, -1
for index, row_data in all_rows_map.items():
    std_dev = np.std(row_data)
    if std_dev > max_std_dev: max_std_dev, best_anchor_index = std_dev, index
print(f"Hàng ancre được tìm thấy tại chỉ số {best_anchor_index}")

anchor_row_data = all_rows_map.pop(best_anchor_index)
sorted_chain = [anchor_row_data]
remaining_rows = all_rows_map
def get_diff(r1, r2): return np.sum((r1.astype("float") - r2.astype("float")) ** 2)

print("Bắt đầu sắp xếp chuỗi từ ancre...")
while len(remaining_rows) > 0:
    b_edge, b_idx, b_diff = sorted_chain[-1], -1, float('inf')
    for i, r_d in remaining_rows.items():
        d = get_diff(b_edge, r_d)
        if d < b_diff: b_diff, b_idx = d, i
    t_edge, t_idx, t_diff = sorted_chain[0], -1, float('inf')
    for i, r_d in remaining_rows.items():
        d = get_diff(r_d, t_edge)
        if d < t_diff: t_diff, t_idx = d, i
    if b_idx != -1 and (b_idx == t_idx or b_diff <= t_diff): sorted_chain.append(remaining_rows.pop(b_idx))
    elif t_idx != -1: sorted_chain.insert(0, remaining_rows.pop(t_idx))
    else: print("\nBị kẹt!"); break
    print(f"Đã sắp xếp {len(sorted_chain)}/{actual_height} hàng...", end='\r')

# --- BƯỚC 5: LƯU KẾT QUẢ ---
print("\nSắp xếp hoàn tất! Đang tạo lại ảnh...")
final_image_array = np.array(sorted_chain)
new_img = Image.fromarray(final_image_array, MODE)
new_img.save(OUTPUT_IMAGE_NAME)
print(f"Hoàn thành! Ảnh kết quả đã được lưu với tên '{OUTPUT_IMAGE_NAME}'.")