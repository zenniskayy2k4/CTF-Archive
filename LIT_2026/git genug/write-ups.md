Bài này là **Git history / reflog recovery**. Người ta “clean” bằng `git reset`, nhưng object commit cũ vẫn còn trong `.git`.

Làm như sau:

```bash
unzip gitgenug.zip -d gitgenug
cd gitgenug/repo

git log --oneline --all --graph
```

Bạn sẽ thấy có branch phụ chứa flag giả:

```text
2cad4d5 WIP flag stuff (probably not needed)
```

Flag trong branch này là decoy:

```bash
git show 2cad4d5
```

Nó ra:

```text
LITCTF{n0t_th3_r34l_fl4g_k33p_l00k1ng}
```

Tiếp theo check **reflog**:

```bash
git reflog --all
```

Sẽ thấy commit bị reset mất:

```text
e5ed944 commit: Add local dev notes (oops, forgot to gitignore)
f1c1c0c reset: moving to HEAD~1
```

Xem commit đó:

```bash
git show e5ed944
```

Hoặc đọc thẳng file secret:

```bash
git show e5ed944:secret.txt
```

Output:

```text
TODO: remove before pushing
LITCTF{r3fl0g_1s_y0ur_g1t_t1m3_m4ch1n3}
```

Flag đúng:

```text
LITCTF{r3fl0g_1s_y0ur_g1t_t1m3_m4ch1n3}
```
