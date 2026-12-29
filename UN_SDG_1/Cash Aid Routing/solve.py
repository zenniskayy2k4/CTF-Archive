import requests
import math


seed = "your_seed_here"
url = "https://hackforachangeruntime.vercel.app/api/cash-aid-routing"

print("[*] Đang tải dữ liệu tọa độ...")
response = requests.get(f"{url}?seed={seed}&action=instance")
data = response.json()

villages = data['villages']
max_distance = data['max_total_distance']

# Lấy tọa độ của từng điểm
coords = {}
for v in villages:
    coords[v['id']] = (v['x'], v['y'])

# Hàm tính khoảng cách Euclidean
def calc_dist(p1, p2):
    return math.hypot(p1[0] - p2[0], p1[1] - p2[1])

# THUẬT TOÁN NEAREST NEIGHBOR (HÀNG XÓM GẦN NHẤT)
print("[*] Đang tính toán lộ trình...")
unvisited = set(range(1, 26)) # Làng từ 1 đến 25
tour = []
current_node = 0 # Xuất phát từ Depot (0)

while unvisited:
    next_node = None
    min_dist = float('inf')
    
    # Tìm node gần với node hiện tại nhất
    for v in unvisited:
        d = calc_dist(coords[current_node], coords[v])
        if d < min_dist:
            min_dist = d
            next_node = v
            
    # Di chuyển đến node đó
    tour.append(next_node)
    unvisited.remove(next_node)
    current_node = next_node

# Tính thử tổng quãng đường xem đã đạt yêu cầu chưa
total_dist = 0
curr = 0
for node in tour:
    total_dist += calc_dist(coords[curr], coords[node])
    curr = node
total_dist += calc_dist(coords[curr], coords[0]) # Cộng thêm đường quay về 0

print(f"[+] Lộ trình tìm được: {tour}")
print(f"[+] Tổng quãng đường: {total_dist:.2f} (Ngưỡng cho phép: {max_distance})")

# GỬI LỘ TRÌNH LÊN SERVER LẤY FLAG
print("[*] Đang gửi kết quả lên server...")
submit_data = {"tour": tour}
res = requests.post(f"{url}?seed={seed}&action=verify", json=submit_data)

result_json = res.json()
print("\n[+] KẾT QUẢ TỪ SERVER:")
print(result_json)

if 'dispatch_token' in result_json:
    print(f"\n🎉 THÀNH CÔNG! PROOF CODE CỦA BẠN LÀ: {result_json['dispatch_token']}")
else:
    print("[-] Thất bại, hãy kiểm tra lại.")