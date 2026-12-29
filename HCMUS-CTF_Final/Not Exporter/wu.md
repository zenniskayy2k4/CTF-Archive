## Kết quả chính

Ứng dụng bị compromise là:

```text
not_exporter
```

Dấu hiệu trong PCAP:

```http
GET /not_exporter HTTP/1.1
Host: server:8080
```

Server trả về một ELF:

```text
not_exporter: ELF 64-bit LSB pie executable, x86-64, not stripped
```

Sau đó có rất nhiều request:

```http
GET /metrics HTTP/1.1
Host: not_exporter:9100
User-Agent: Prometheus/3.12.0
```

Tức là app này giả dạng một kiểu **Prometheus / Node Exporter** trên port `9100`.

## Cách lấy flag

Trong các response `/metrics`, phần body bị `chunked + gzip`. Sau khi reassemble TCP stream, dechunk và gunzip, metric đáng chú ý là:

```text
go_memstats_other_sys_bytes <number>
```

Các số của metric này qua từng lần scrape đều nhỏ hơn `128`, convert sang ASCII sẽ ra flag nhưng bị lặp ký tự. Collapse các ký tự lặp liên tiếp sẽ thấy candidate sạch.

Flag đúng:

```text
HCMUS-CTF{such_a_vulnerabl3_m3tr1cs}
```

## Script solve

Tôi đã viết script parse PCAP thủ công, không cần scapy/tshark, chịu được file pcap bị cắt cuối packet:

[Download solve_not_exporter.py](sandbox:/mnt/data/solve_not_exporter.py)

Chạy:

```bash
python3 solve_not_exporter.py capture.pcap
```

Output chính:

```text
[+] candidates:
    HCMUS-CTF{such_a_vulnerabl3_m3tr1cs}  (seen 2x)
```

## Ý tưởng write-up ngắn

1. PCAP bị truncated nhưng header vẫn là pcap thường, nên tự parse packet record và bỏ qua record cuối nếu `incl_len` vượt quá số byte còn lại.
2. Thống kê flow thấy:

   * `172.19.0.3:46840 -> 172.19.0.2:8080`: download `/not_exporter`.
   * `172.19.0.4:* -> 172.19.0.3:9100`: Prometheus scrape `/metrics`.
3. Extract HTTP response `/not_exporter` được binary Rust `not_exporter`.
4. Reverse nhanh bằng `nm -C` thấy symbol kiểu:

   ```text
   not_exporter::metrics::GeneratedMetrics::randomize_all
   ```

   App tạo metric giả giống node_exporter.
5. Decode các response `/metrics`: HTTP chunked + gzip.
6. So sánh các metric theo thời gian, thấy `go_memstats_other_sys_bytes` luôn là giá trị ASCII.
7. Convert số sang ký tự, rồi collapse run-length:

   ```text
   HCMMUSS-CTTF{{suuuu...
   ```

   thành:

   ```text
   HCMUS-CTF{such_a_vulnerabl3_m3tr1cs}
   ```
