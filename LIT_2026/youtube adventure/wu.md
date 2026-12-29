# Write-up – LITCTF 2026: `misc/youtube adventure`

## Thông tin challenge

```text
Tên: misc/youtube adventure
Tác giả: Ninjaprime
```

Mô tả:

```text
My flag seems to have been scattered across Youtube!
Can you find it and piece it together for me?

Starting link:
https://youtu.be/wKz32opINzo
```

Challenge gồm một chuỗi sáu video YouTube. Mỗi video sử dụng một kỹ thuật khác nhau để giấu:

* Đường dẫn đến video kế tiếp.
* Một phần của chuỗi Base64.
* Hoặc một nửa trực tiếp của flag.

Mục tiêu là đi qua toàn bộ chuỗi video, thu thập các fragment theo đúng thứ tự rồi ghép và giải mã.

---

# 1. Thu thập video và metadata

Để không bỏ sót description, subtitle hoặc comment, tải mỗi video bằng `yt-dlp`:

```bash
yt-dlp \
  --js-runtimes deno \
  --remote-components ejs:github \
  -f "bv*+ba/b" \
  --merge-output-format mp4 \
  --write-description \
  --write-info-json \
  --write-comments \
  --write-subs \
  --sub-langs "en,en-US" \
  --sub-format vtt \
  -o "%(title)s [%(id)s].%(ext)s" \
  "VIDEO_URL"
```

Các nguồn cần kiểm tra ở từng video gồm:

```text
Video frames
Description
Subtitle tracks
Comments
YouTube end screen
Audio
info.json
```

Chuỗi video cuối cùng tìm được:

```text
quest1: https://www.youtube.com/watch?v=wKz32opINzo
quest2: https://www.youtube.com/watch?v=p1OGNSLqnZI
quest3: https://www.youtube.com/watch?v=Vjf_5VHYy3w
quest4: https://www.youtube.com/watch?v=znqPQdxS_8U
quest5: https://www.youtube.com/watch?v=bZjgdbGZIEM
quest6: https://www.youtube.com/watch?v=R3x8SMCUQzk
```

---

# 2. Quest 1 – Pipe maze

Video đầu tiên hiển thị một mê cung đường ống. Điểm bắt đầu là chấm màu vàng ở phía trên.

Điều quan trọng là các đường ống giao nhau không nhất thiết là junction. Ta phải tiếp tục đi theo đúng đường ống liên tục, giống như các đoạn cầu vượt và hầm chui.

Sau khi lần theo đường từ điểm bắt đầu, đường ống đi tới cửa ra màu:

```text
Orange
```

Trong description của video có bảng ánh xạ màu:

```text
Red: qxU
Orange: bUB
Yellow: sGd
Green: bPA
Blue: mrT
Purple: MTa
Pink: Q==
```

Metadata của `quest1` cũng chứa đúng bảng ánh xạ này. 

Vì đáp án của mê cung là `Orange`, fragment đầu tiên là:

```text
bUB
```

Nhánh màu cam dẫn tới video `quest2`.

Kết quả:

```text
quest1 → Orange → bUB
```

---

# 3. Quest 2 – Hidden subtitle track

Video `quest2` hiển thị hai URL khác nhau:

```text
https://www.youtube.com/watch?v=Vjf_5VHYy3w

https://www.youtube.com/watch?v=vFTeN17Z4rc
```

Video hỏi:

```text
which one is it?
```

Ban đầu không có fragment nào xuất hiện rõ ràng trên hình ảnh. Tuy nhiên, metadata cho biết video có hai subtitle track:

```text
en
en-US
```



Tải subtitle riêng:

```bash
yt-dlp \
  --js-runtimes deno \
  --remote-components ejs:github \
  --skip-download \
  --write-subs \
  --sub-langs "en,en-US" \
  --sub-format vtt \
  -o "quest2 [%(id)s].%(ext)s" \
  "https://www.youtube.com/watch?v=p1OGNSLqnZI"
```

Kiểm tra:

```bash
cat *p1OGNSLqnZI*.vtt
```

Subtitle tiếng Anh thông thường:

```text
WEBVTT
Kind: captions
Language: en

00:00:01.793 --> 00:00:03.793
which one is it?
```

Nhưng subtitle `en-US` chứa dữ liệu ẩn:

```text
WEBVTT
Kind: captions
Language: en-US

00:00:01.792 --> 00:00:02.000
TdD
```

Vì vậy fragment thứ hai là:

```text
TdD
```

Đây là fragment **phân biệt chữ hoa và chữ thường**. Ký tự đầu tiên là chữ `T` viết hoa, không phải `z`.

Đường dẫn đúng dẫn đến `quest3`:

```text
https://www.youtube.com/watch?v=Vjf_5VHYy3w
```

Kết quả:

```text
quest2 → hidden en-US subtitle → TdD
```

---

# 4. Quest 3 – Low-contrast text

Video `quest3` hiển thị một bảng màu dạng television test pattern.

Trong description có rất nhiều dòng trống, sau đó mới xuất hiện URL đến video kế tiếp:

```text
https://youtu.be/znqPQdxS_8U
```

Metadata xác nhận URL này nằm ở cuối description. 

Fragment được giấu bằng chữ có độ tương phản cực thấp trên vùng sáng của bảng màu. Khi xem bình thường, chữ gần như hòa hoàn toàn vào background.

Có thể trích frame khoảng giây thứ 7:

```bash
ffmpeg \
  -ss 7 \
  -i "quest3 [Vjf_5VHYy3w].mp4" \
  -frames:v 1 \
  quest3_frame.png
```

Sau đó tăng tương phản:

```bash
magick quest3_frame.png \
  -colorspace Gray \
  -contrast-stretch 1%x1% \
  quest3_enhanced.png
```

Hoặc so sánh hai frame ở các thời điểm khác nhau:

```python
import cv2
import numpy as np

before = cv2.imread("frame_before.png").astype(np.int16)
hidden = cv2.imread("frame_hidden.png").astype(np.int16)

diff = np.abs(hidden - before).mean(axis=2)

result = cv2.normalize(
    diff,
    None,
    0,
    255,
    cv2.NORM_MINMAX,
).astype(np.uint8)

cv2.imwrite("quest3_diff.png", result)
```

Sau khi tăng tương phản hoặc lấy frame difference, ta đọc được:

```text
NyM
```

Fragment thứ ba:

```text
NyM
```

Kết quả:

```text
quest3 → low-contrast frame → NyM
```

---

# 5. Quest 4 – YouTube comment

Video `quest4` gần như không cung cấp fragment trực tiếp trong phần hình ảnh hoặc description.

Tuy nhiên, video có đúng một comment. Metadata cho thấy comment được đăng bởi tài khoản của tác giả:

```text
@ninjaprimelit: TAx
```



Có thể đọc comment từ `info.json`:

```bash
jq -r '.comments[]? | "\(.author): \(.text)"' \
  "quest4 [znqPQdxS_8U].info.json"
```

Output:

```text
@ninjaprimelit: TAx
```

Vì vậy fragment thứ tư là:

```text
TAx
```

Trong video cũng xuất hiện link tới `quest5`:

```text
https://youtu.be/bZjgdbGZIEM
```

Kết quả:

```text
quest4 → uploader comment → TAx
```

---

# 6. Quest 5 – Hidden in the changing frames

Description của `quest5` là một chuỗi mũi tên:

```text
↑
↓
↑
↑
↑
↑
↑
↓
↓
```

Metadata của video xác nhận description chỉ bao gồm chuỗi mũi tên này. 

Video hiển thị dòng:

```text
Something is going on...
```

Phía sau là một background mờ liên tục thay đổi. Dữ liệu không nằm rõ trong một frame đơn lẻ mà được giấu bằng các thay đổi độ sáng rất nhỏ giữa nhiều frame.

Ta có thể trích một số frame:

```bash
mkdir -p quest5_frames

ffmpeg \
  -i "quest5 [bZjgdbGZIEM].mp4" \
  -vf "fps=10" \
  "quest5_frames/frame_%04d.png"
```

Sau đó lấy trung bình hoặc hiệu giữa các frame:

```python
from pathlib import Path

import cv2
import numpy as np

paths = sorted(Path("quest5_frames").glob("*.png"))

frames = [
    cv2.imread(str(path), cv2.IMREAD_GRAYSCALE).astype(np.float32)
    for path in paths
]

mean_frame = np.mean(frames, axis=0)

difference_frames = [
    np.abs(frame - mean_frame)
    for frame in frames
]

combined = np.max(difference_frames, axis=0)

combined = cv2.normalize(
    combined,
    None,
    0,
    255,
    cv2.NORM_MINMAX,
).astype(np.uint8)

cv2.imwrite("quest5_hidden.png", combined)
```

Sau khi tăng tương phản vùng thay đổi giữa các frame, fragment hiện ra là:

```text
fQ
```

Fragment này chỉ có hai ký tự. Điều đó hợp lý vì video cuối sẽ cung cấp hai dấu padding Base64:

```text
==
```

Kết quả:

```text
quest5 → temporal/frame contrast → fQ
```

Video tiếp theo là `quest6`:

```text
https://www.youtube.com/watch?v=R3x8SMCUQzk
```

---

# 7. Quest 6 – Nửa đầu flag và Base64 padding

Video cuối hiển thị các thông báo:

```text
Congrats on reaching the final video!

Unfortunately, the flag got split in half
and scattered throughout the videos
```

Sau đó video cho trực tiếp nửa đầu của flag:

```text
LITCTF{y0uTuB3
```

Cần chú ý:

```text
y0u
```

sử dụng **số `0`**, không phải chữ `O`.

Cuối video còn xuất hiện:

```text
==
```

Đây là hai ký tự padding của Base64.

Description của video chỉ là:

```text
ggs
```

và metadata xác nhận đây là video có tiêu đề `quest6`. 

Kết quả:

```text
Flag prefix: LITCTF{y0uTuB3
Base64 padding: ==
```

---

# 8. Ghép các fragment

Các fragment theo đúng thứ tự:

```text
quest1: bUB
quest2: TdD
quest3: NyM
quest4: TAx
quest5: fQ
quest6: ==
```

Ghép lại:

```text
bUB + TdD + NyM + TAx + fQ + ==
```

Chuỗi hoàn chỉnh:

```text
bUBTdDNyMTAxfQ==
```

Giải mã Base64:

```bash
echo 'bUBTdDNyMTAxfQ==' | base64 -d
```

Kết quả:

```text
m@St3r101}
```

Điểm dễ nhầm nằm ở chữ `S` viết hoa:

```text
m@St3r101}
  ^
```

Nếu dùng fragment sai là `zdD`, kết quả sẽ trở thành:

```text
m@st3r101}
```

với chữ `s` thường, khiến flag không hợp lệ.

Base64 phân biệt chữ hoa và chữ thường, vì thế:

```text
TdD != zdD
```

---

# 9. Ghép flag cuối cùng

Nửa đầu từ `quest6`:

```text
LITCTF{y0uTuB3
```

Nửa sau sau khi Base64 decode:

```text
m@St3r101}
```

Ghép lại:

```text
LITCTF{y0uTuB3m@St3r101}
```

## Flag

```text
LITCTF{y0uTuB3m@St3r101}
```

---

# 10. Script giải cuối cùng

```python
#!/usr/bin/env python3

import base64


def main() -> None:
    fragments = [
        "bUB",  # quest1: orange exit
        "TdD",  # quest2: hidden en-US subtitle
        "NyM",  # quest3: low-contrast text
        "TAx",  # quest4: uploader comment
        "fQ",   # quest5: temporal frame difference
        "==",   # quest6: Base64 padding
    ]

    encoded_suffix = "".join(fragments)

    try:
        decoded_suffix = base64.b64decode(
            encoded_suffix,
            validate=True,
        ).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as error:
        raise SystemExit(f"Decode failed: {error}") from error

    prefix = "LITCTF{y0uTuB3"
    flag = prefix + decoded_suffix

    print(f"[+] Encoded suffix : {encoded_suffix}")
    print(f"[+] Decoded suffix : {decoded_suffix}")
    print(f"[+] Flag           : {flag}")


if __name__ == "__main__":
    main()
```

Output:

```text
[+] Encoded suffix : bUBTdDNyMTAxfQ==
[+] Decoded suffix : m@St3r101}
[+] Flag           : LITCTF{y0uTuB3m@St3r101}
```

## Tóm tắt kỹ thuật

```text
quest1 → pipe maze + description mapping
quest2 → hidden subtitle language track
quest3 → low-contrast image steganography
quest4 → YouTube comment
quest5 → temporal/frame-difference steganography
quest6 → direct flag prefix + Base64 padding
```

Challenge tận dụng gần như toàn bộ bề mặt dữ liệu của YouTube: video frame, subtitle, description, comment và liên kết giữa các video.
