import numpy as np
import folium
import math

# Thông tin các trạm
stations =[
    {"name": "Trạm A", "file": "station_a.sigmf-data", "coords":[-8.688654341122007, 41.16791628282458]}, # [lon, lat]
    {"name": "Trạm B", "file": "station_b.sigmf-data", "coords":[-8.675380772847733, 41.14456438258019]},
    {"name": "Trạm C", "file": "station_c.sigmf-data", "coords":[-8.609071069291119, 41.1413904156136]}
]

sample_rate = 500000
rotation_period = 5000000 # 10 giây quay 1 vòng (5000000 samples)
window = 5000

def get_exact_angle(filename):
    # Đọc dữ liệu
    data = np.fromfile(filename, dtype=np.complex64)
    power = np.abs(data)
    
    # Smooth tín hiệu
    power_smooth = np.convolve(power, np.ones(window)/window, mode='valid')
    
    # Tìm ngưỡng 50% cường độ max để lấy toàn bộ phần thân của sóng
    threshold = np.max(power_smooth) * 0.5
    above_threshold = np.where(power_smooth > threshold)[0]
    
    # Tách các búp sóng (khoảng cách > 1 triệu sample là vòng quay mới)
    splits = np.where(np.diff(above_threshold) > 1000000)[0] + 1
    pulses = np.split(above_threshold, splits)
    
    # Lấy búp sóng đầu tiên
    first_pulse = pulses[0]
    
    # Lấy trung bình cộng các index để ra TÂM CHÍNH XÁC
    center_smooth = np.mean(first_pulse)
    
    # Bù lại độ trễ do hàm convolve: (window - 1) / 2
    true_center = center_smooth + (window - 1) / 2
    
    # Tính góc hướng (Bearing)
    angle = (true_center % rotation_period) / rotation_period * 360
    return angle

print("Đang phân tích tín hiệu...")
for st in stations:
    st["angle"] = get_exact_angle(st["file"])
    print(f"[*] {st['name']} - Góc chuẩn xác: {st['angle']:.4f}°")

# ==========================================
# THUẬT TOÁN TÌM GIAO ĐIỂM BẰNG TOÁN HỌC
# ==========================================
def find_intersection(p1, a1, p2, a2):
    th1 = math.radians(90 - a1)
    th2 = math.radians(90 - a2)
    lon1, lat1 = p1
    lon2, lat2 = p2
    
    # Hiệu chỉnh scale kinh độ theo vĩ độ (độ cong Trái Đất)
    cos_lat = math.cos(math.radians((lat1 + lat2) / 2))
    x1, y1 = lon1 * cos_lat, lat1
    x2, y2 = lon2 * cos_lat, lat2
    
    A = np.array([[math.sin(th1), -math.cos(th1)],
        [math.sin(th2), -math.cos(th2)]
    ])
    b = np.array([
        math.sin(th1)*x1 - math.cos(th1)*y1,
        math.sin(th2)*x2 - math.cos(th2)*y2
    ])
    
    try:
        res = np.linalg.solve(A, b)
        return [res[0] / cos_lat, res[1]] # trả về [lon, lat]
    except:
        return None

# Tìm giao điểm chéo của 3 tia
pAB = find_intersection(stations[0]["coords"], stations[0]["angle"], stations[1]["coords"], stations[1]["angle"])
pBC = find_intersection(stations[1]["coords"], stations[1]["angle"], stations[2]["coords"], stations[2]["angle"])
pAC = find_intersection(stations[0]["coords"], stations[0]["angle"], stations[2]["coords"], stations[2]["angle"])

# Tâm giao hội tuyệt đối
final_lon = (pAB[0] + pBC[0] + pAC[0]) / 3
final_lat = (pAB[1] + pBC[1] + pAC[1]) / 3

print(f"\n[+] Tọa độ Jammer lý tưởng: Latitude {final_lat:.6f}, Longitude {final_lon:.6f}")

# Vẽ map
m = folium.Map(location=[final_lat, final_lon], zoom_start=19, max_zoom=21)

# Marker màu đỏ chỉ thẳng vào tòa nhà Jammer
folium.Marker([final_lat, final_lon], 
    popup="JAMMER IS HERE", 
    tooltip="Click to see",
    icon=folium.Icon(color='red', icon='crosshairs', prefix='fa')
).add_to(m)

m.save("jammer_location.html")
print("[+] Đã xuất ra file jammer_location.html!")