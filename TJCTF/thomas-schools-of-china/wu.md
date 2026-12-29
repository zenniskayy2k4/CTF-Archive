### Phân Tích Định Dạng File

* Tên bài là "thomas-schools-of-china" và file có đuôi `.tsc`.
* Ngay đầu file xuất hiện magic bytes là `TSCF`.
* Thực tế, đây hoàn toàn là một định dạng custom (hư cấu) được tác giả tạo ra riêng cho bài thi này. Việc tra cứu định dạng đuôi `.tsc` chuyên sâu trên mạng sẽ không mang lại bất kỳ tool giải mã cụ thể nào.

### Hướng Giải Quyết (Methodology)

Trong Forensics, khi gặp một định dạng file lạ chưa từng biết đến, nguyên tắc đầu tiên luôn là: **Đừng vội dịch ngược (reverse engineer) cấu trúc file mà hãy kiểm tra các chuỗi văn bản (strings) có thể đọc được.**

Bạn có thể mở file này bằng Hex Editor hoặc đơn giản nhất là chạy lệnh `strings chall.tsc` ngay trên terminal. Khi xem xét phần sau của file, bạn sẽ thấy rất nhiều cụm từ in được (độ dài khoảng 3 ký tự) nằm chèn giữa các byte rác và ký tự mã hóa.

### Trích Xuất Dữ Liệu

Cụ thể, nếu đọc tuần tự nội dung từ dòng 144 đến 156, bạn sẽ nhặt ra được các mảnh Flag bị chẻ nhỏ như sau:

* Ở dòng 144 chứa các mảnh: `tjc`, `tf{`, `c0n`, `gr4`, `ts_`.
* Ở dòng 146 chứa mảnh: `u_s`.
* Ở dòng 147 chứa mảnh: `0lv`.
* Ở dòng 148 chứa mảnh: `3d_`.
* Ở dòng 150 chứa các mảnh: `my_`, `f1s`, `t_C`.
* Ở dòng 151 chứa các mảnh: `TF_`, `cha`.
* Ở dòng 153 chứa mảnh: `ll!`.
* Ở dòng 154 chứa mảnh: `_bt`.
* Ở dòng 155 chứa các mảnh: `w_1`, `_l1`.
* Ở dòng 156 chứa các mảnh: `ke_`, `b1r`, `ds}`.

**Ghép nối lại (Concatenation):**
`tjc` + `tf{` + `c0n` + `gr4` + `ts_` + `u_s` + `0lv` + `3d_` + `my_` + `f1s` + `t_C` + `TF_` + `cha` + `ll!` + `_bt` + `w_1` + `_l1` + `ke_` + `b1r` + `ds}`

**Kết quả Flag hoàn chỉnh:**

```text
tjctf{c0ngr4ts_u_s0lv3d_my_f1st_CTF_chall!_btw_1_l1ke_b1rds}

```