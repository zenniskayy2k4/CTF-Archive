def decode_uart(filename, channel_idx, baudrate=9600):
    data = []
    bit_period = 1000000 / baudrate # Chuyển sang microseconds
    
    with open(filename, 'r') as f:
        for line in f:
            if ',' in line and 'time' not in line:
                parts = line.strip().split(',')
                data.append((float(parts[0]), int(parts[channel_idx])))

    # Lấy mẫu (Sampling) tại giữa mỗi bit để tránh nhiễu ở biên
    start_time = data[0][0]
    end_time = data[-1][0]
    bits = []
    curr = 0
    # Sample tại điểm t + bit_period/2
    t = start_time + (bit_period / 2)
    while t < end_time:
        while curr + 1 < len(data) and data[curr+1][0] <= t:
            curr += 1
        bits.append(data[curr][1])
        t += bit_period

    # Giải mã UART 8N1 (8 bit data, No parity, 1 stop bit)
    msg = ""
    i = 0
    while i < len(bits) - 10:
        if bits[i] == 0: # Start bit tìm thấy
            byte_bits = bits[i+1 : i+9]
            # UART truyền LSB (bit thấp) trước
            byte_val = sum(bit << j for j, bit in enumerate(byte_bits))
            msg += chr(byte_val)
            i += 10 # Nhảy qua frame này
        else:
            i += 1
    return msg

# Chạy với Kênh 1 và Baudrate 9600
flag_data = decode_uart('capture.txt', 2, 9600)
print(flag_data)