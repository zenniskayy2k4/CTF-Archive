import openpyxl

def solve_excellent_neurons(file_path):
    # data_only=True giúp lấy giá trị tính toán cuối cùng thay vì lấy công thức
    wb = openpyxl.load_workbook(file_path, data_only=True)
    sheet = wb['Network']

    flag = ""

    # Có 30 ký tự đầu vào, phân bổ từ cột C (index 3) đến cột AF (index 32)
    for col_idx in range(3, 33):
        char_val = 0
        
        # Duyệt qua 60 nơ-ron lớp ẩn 1 (từ hàng 11 đến hàng 70)
        for row_idx in range(11, 71):
            weight = sheet.cell(row=row_idx, column=col_idx).value
            
            # Tìm nơ-ron có trọng số là 1 tác động lên ký tự này
            if weight == 1:
                # Tìm cột chứa Bias tương ứng với nơ-ron này ở hàng 75
                # Nơ-ron ở hàng 11 -> Bias ở cột C (3)
                # Nơ-ron ở hàng 12 -> Bias ở cột D (4)...
                neuron_index = row_idx - 11
                bias_col = neuron_index + 3
                bias = sheet.cell(row=75, column=bias_col).value
                
                # Trọng số = 1, để hàm ReLU = 0 thì: 1 * x + bias <= 0  =>  x <= -bias
                # Do các nơ-ron kẹp giá trị x rất sát nhau, ta lấy mốc này làm giá trị gốc
                char_val = -bias
                break 

        # Nếu giá trị > 0, ta nhân ngược với 127 và chuyển về dạng ký tự ASCII
        if char_val > 0:
            ascii_val = round(char_val * 127)
            flag += chr(ascii_val)

    print(f"Flag: {flag}")

if __name__ == '__main__':
    solve_excellent_neurons('challenge.xlsx')