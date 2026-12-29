# [Write-up] Forensic - You gotta run, run, run, run, run

### 1. Phân tích đề bài
*   **File cung cấp**: `challenge.dat`.
*   **Gợi ý**:
    *   "Run, run, run...": Ám chỉ các Registry Key liên quan đến cơ chế tự động thực thi (Persistence) như `Run` hoặc `RunOnce`.
    *   "Black box flash": Hiện tượng cửa sổ Command Prompt (CMD) bật lên rồi tắt nhanh khi người dùng đăng nhập.
    *   "There must be a name associated with what this is": Flag chính là **tên** của giá trị (Value Name) trong Registry gây ra hành động đó.

### 2. Các bước giải chi tiết

#### Bước 1: Xác định loại file
Sử dụng lệnh `file` để kiểm tra:
```bash
file challenge.dat
# Kết quả: MS Windows registry file, NT/2000 or above
```
Đây là một file Registry Hive (thường là `NTUSER.DAT` vì nó chứa thiết lập riêng của người dùng).

#### Bước 2: Trích xuất chuỗi (Strings Analysis)
Windows Registry lưu trữ chuỗi ở định dạng **UTF-16LE**. Lệnh `strings` thông thường sẽ không đọc được. Chúng ta cần dùng tham số `-e l` (16-bit little-endian):

```bash
strings -e l challenge.dat | grep -i "AppData" -B 3 -A 3
```
**Kết quả tìm thấy một đoạn khả nghi:**
```text
AzureTenant
C:\Users\kurt\AppData\Roaming\fj3493.exe
```
Ở đây, một file thực thi lạ (`fj3493.exe`) nằm trong thư mục `Roaming` (thư mục thường bị malware lợi dụng) và đi kèm với cái tên **`AzureTenant`**.

#### Bước 3: Phân tích Registry bằng công cụ (Regipy)
Để khẳng định vị trí của chuỗi này trong cấu trúc Registry, chúng ta sử dụng thư viện `regipy` để tìm kiếm các "Run keys" (cơ chế persistence):

```bash
python3 -m regipy.cli challenge.dat -p run_keys
```
Hoặc sử dụng một script Python nhỏ để duyệt qua toàn bộ hive:
```python
from regipy import RegistryHive
hive = RegistryHive('challenge.dat')

for entry in hive.recurse_subkeys(as_json=True):
    for val in entry.get('values') or []:
        if "fj3493.exe" in str(val.get('value')):
            print(f"Path: {entry.get('path')}")
            print(f"Name: {val.get('name')}")
            print(f"Data: {val.get('value')}")
```

**Kết quả trích xuất:**
*   **Key Path**: `\Software\Microsoft\Windows\CurrentVersion\Run`
*   **Value Name**: `AzureTenant`
*   **Value Data**: `"C:\Users\kurt\AppData\Roaming\fj3493.exe"`

#### Bước 4: Xác định Flag
Dựa vào yêu cầu đề bài: "Cái tên gắn liền với thứ này là gì", và chúng ta đã tìm thấy Value Name là `AzureTenant` nằm trong Key `Run`. Đây chính là cơ chế khiến file exe thực thi ngay khi logon, tạo ra "hộp đen" (black box) loé lên trên màn hình.

*   **FLAG**: `CIT{AzureTenant}`

---

### 3. Kiến thức rút ra
1.  **Registry Persistence**: Các mã độc thường ghi danh vào `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` để tự khởi động cùng Windows.
2.  **Encoding**: Luôn luôn nhớ kiểm tra UTF-16LE khi làm việc với file nhị phân của Windows (Registry, Event Logs, LNK files).
3.  **Công cụ**: `regipy` là công cụ mạnh mẽ để parse Registry trên Linux mà không cần nạp file vào máy Windows.