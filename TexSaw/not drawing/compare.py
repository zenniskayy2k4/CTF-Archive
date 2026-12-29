def compare_binaries(file1_path, file2_path):
    with open(file1_path, 'rb') as f1, open(file2_path, 'rb') as f2:
        data1 = f1.read()
        data2 = f2.read()

    if len(data1) != len(data2):
        print(f"CẢNH BÁO: Kích thước 2 file khác nhau!")
        print(f"- File 1: {len(data1):,} bytes")
        print(f"- File 2: {len(data2):,} bytes\n")

    min_len = min(len(data1), len(data2))
    diff_count = 0

    print("DANH SÁCH CÁC BYTE BỊ THAY ĐỔI (Offset: File gốc -> File bị phá):")
    print("-" * 60)
    for i in range(min_len):
        if data1[i] != data2[i]:
            print(f"Offset 0x{i:06X} : {data1[i]:02X} -> {data2[i]:02X}")
            diff_count += 1
                
    if diff_count == 0 and len(data1) == len(data2):
        print("Bất ngờ chưa: 2 file giống hệt nhau 100%!")
    else:
        print("-" * 60)
        print(f"Tổng số byte khác biệt tìm thấy: {diff_count}")

# Chạy thử
compare_binaries('drawing_1.nro', 'drawing_2.nro')