Đây là một bài CTF dạng mã hóa/ẩn giấu thông điệp trong văn bản (Text Steganography). 

Nếu bạn để ý kỹ cấu trúc của các câu trong tài liệu vật lý này, bạn sẽ thấy tác giả đã cố tình viết một số câu khá mất tự nhiên (ví dụ như tự nhiên kết thúc bằng `alpha`, `lag`, `OUTPUT`, `i`, `f`...). 

**Quy luật của bài này là:** Lấy **ký tự đầu tiên** và **ký tự cuối cùng** của từng dòng ghép lại với nhau.

Chúng ta cùng thử giải mã trên 15 dòng đầu tiên nhé:

*   Dòng 1: **D**=1/2mv^2 ... + alph**a** ➔ `D` `a`
*   Dòng 2: **w**=fd ... displacement la**g** ➔ `w` `g`
*   Dòng 3: **C**p=20.79 ... ONLY FOR OUTPU**T** ➔ `C` `T`
*   Dòng 4: **F**INAL ... DELTA IS INSIDE **{** ➔ `F` `{`
*   Dòng 5: **t**emperature ... like wit**h** ➔ `t` `h`
*   Dòng 6: **e**=u+pV**r** ➔ `e` `r`
*   Dòng 7: **m**=**0** ➔ `m` `0`
*   Dòng 8: **d**U=mcdT ... can be a d**y** ➔ `d` `y`
*   Dòng 9: **n**A is ... gas A/B^**4** ➔ `n` `4`
*   Dòng 10: **m**A*cA*∆T ... carnot cycl**i** ➔ `m` `i`
*   Dòng 11: **c**, such as ... =cB*cB*∆T***5** ➔ `c` `5`
*   Dòng 12: **s**=ksubb ... omega * ta**u** ➔ `s` `u`
*   Dòng 13: **c**v=12.47 ... Klevin is **k** ➔ `c` `k`
*   Dòng 14: **s**=integral ... general delta**!** ➔ `s` `!`
*   Dòng 15: **}**]\d\wa\d**T** ➔ `}` (Ký tự T ở cuối được tính cho phần sau)

Bây giờ, ghép lần lượt các cặp chữ cái (Đầu - Cuối) từ trên xuống dưới, ta sẽ thu được chuỗi:
`D a w g C T F { t h e r m 0 d y n 4 m i c 5 s u c k s ! }`

🚩 **Flag của bài là:** **`DawgCTF{therm0dyn4mic5sucks!}`**

---
**Easter Egg (Phần ẩn giấu thêm):**
Để chứng minh quy luật này hoàn toàn chính xác, nếu bạn lấy ký tự `T` ở cuối dòng 15 và tiếp tục áp dụng quy luật "Đầu - Cuối" cho các dòng từ 16 đến 26, bạn sẽ có:
*   Dòng 15 (cuối): `T`
*   Dòng 16: **h**...**i** ➔ `hi`
*   Dòng 17: **s**...**i** ➔ `si`
*   Dòng 18: **s**...**n** ➔ `sn`
*   Dòng 19: **0**...**t** ➔ `0t`
*   Dòng 20: **p**...**a** ➔ `pa`
*   Dòng 21: **r**...**t** ➔ `rt`
*   Dòng 22: **o**...**f** ➔ `of`
*   Dòng 23: **t**...**h** ➔ `th`
*   Dòng 24: **e**...**f** ➔ `ef`
*   Dòng 25: **l**...**a** ➔ `la`
*   Dòng 26: **g**...**!** ➔ `g!`

Ghép chúng lại ta được chuỗi: `T hi si sn 0t pa rt of th ef la g!` 
Viết lại cho đúng khoảng trắng: **"This isn0t part of the flag!"** *(Đây không phải là một phần của flag đâu!)* – Một lời trêu đùa rất hay từ tác giả đề bài.