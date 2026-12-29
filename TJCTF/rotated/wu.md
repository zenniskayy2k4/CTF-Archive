# TJCTF Write-up: rotated

**Category:** Reverse Engineering
**Difficulty:** Easy / Medium
**Tags:** `rot`, `upx`, `bash-obfuscation`, `ghidra`

## 📝 Challenge Overview
We are given a file named `rotated` that our OS doesn't recognize. The hints suggest that the file has been "rotated" and that we need to "consider each byte separately." 
The challenge consists of multiple layers of obfuscation:
1. A byte-level ROT cipher applied to the raw executable.
2. UPX executable packing.
3. A heavily obfuscated bash script dropped at runtime.
4. Base64-encoded and Gzip-compressed payloads.

---

## 🔍 Step 1: Initial Analysis & Breaking the ROT Cipher

Running the standard `file` and `strings` commands on the provided file yields confusing results:
```bash
$ file rotated
rotated: data

$ strings rotated
rmu>
]4uT?0U
...
```

The file is just recognized as `data`, meaning its magic header is corrupted. The challenge hints: *"look at the title"* (rotated) and *"consider each byte separately"*. This tells us that a Caesar (ROT) cipher has been applied not just to the text, but mathematically to the hex values of *every single byte* in the file.

If we look at the gibberish strings, one stands out: `rmu>`. If we assume this is a packed Linux binary, a very common magic header is `UPX!`. 
Let's check the ASCII values:
* `U` = 85, `r` = 114 (Difference: +29)
* `P` = 80, `m` = 109 (Difference: +29)
* `X` = 88, `u` = 117 (Difference: +29)
* `!` = 33, `>` = 62 (Difference: +29)

Every byte has been shifted by **+29**. To restore the original executable, we need to write a simple Python script to subtract 29 from every byte (modulo 256):

```python
# solve.py
with open('rotated', 'rb') as f:
    data = f.read()

# Subtract 29 from each byte and wrap around 256
decoded = bytearray([(b - 29) % 256 for b in data])

with open('decoded.elf', 'wb') as f:
    f.write(decoded)
```
Running this recovers our executable!

---

## 📦 Step 2: Unpacking the Binary

If we check our newly created `decoded.elf`, the system now correctly identifies it:
```bash
$ file decoded.elf
decoded.elf: ELF 64-bit LSB pie executable ...
```

Since we noticed the `UPX!` magic bytes earlier, we know the executable is packed. UPX is a standard executable packer that compresses the binary to save space (and slightly obscure the code). We can easily unpack it using the standard `upx` utility:
```bash
$ upx -d decoded.elf
                       Ultimate Packer for eXecutables
Unpacked 1 file.
```

---

## ⚙️ Step 3: Reverse Engineering the ELF

Now that we have the pristine, unpacked ELF binary, we can load it into a decompiler like Ghidra. Navigating to the `main` function reveals a very straightforward logic flow:

```c
undefined8 main(void)
{
  int __fd;
  size_t __n;
  ssize_t sVar2;
  
  __fd = open("script.sh",0x241,0x1ed);
  if (__fd < 0) { ... }
  else {
    __n = strlen("#!/bin/bash\n   ${*,} ${@//nj2p#@$\\!/^Bis\\X}  e\\val   \"$(      ${*#+*=\\`gr4#}  ${*~~}   \'p\'r\\i\"n\"tf \'H4sIAEDAzmkC/0tNzshXUPLJz8/OzEtXSMsvUkhUSMtJTLdXUlBWSHEvyEpxjzKPzAo0THSzzPY18jL0y7Es8XMJNfY19rJ0Tre1BQCGqZA9QQAAAA==\'  ${!*} | ${*%b:d\\)} b\"\"\'a\'\'\'s\"e\"6\"${@^^}\"4  -d   ${*}  |  ${*//\\`FsXY^F} ${*#0ms7JMci}  \\gu${*//.Km\\`1B/vmdvatBX}n$\'\\172\'\'i\'p  -c  ${*,,}      )\"  ${*%TB.h}\n");
    
    sVar2 = write(__fd, /* ... payload ... */ ,__n);
    // ...
  }
  return 0;
}
```
The compiled C program does absolutely nothing except drop an obfuscated Bash script called `script.sh` into the current directory.

---

## 🧩 Step 4: Bash Deobfuscation

Let's look at the bash payload:
```bash
#!/bin/bash
   ${*,} ${@//nj2p#@$\!/^Bis\X}  e\val   "$(      ${*#+*=\`gr4#}  ${*~~}   'p'r\i"n"tf 'H4sIAEDAzmkC/0tNzshXUPLJz8/OzEtXSMsvUkhUSMtJTLdXUlBWSHEvyEpxjzKPzAo0THSzzPY18jL0y7Es8XMJNfY19rJ0Tre1BQCGqZA9QQAAAA=='  ${!*} | ${*%b:d\)} b""'a'''s"e"6"${@^^}"4  -d   ${*}  |  ${*//\`FsXY^F} ${*#0ms7JMci}  \gu${*//.Km\`1B/vmdvatBX}n$'\172''i'p  -c  ${*,,}      )"  ${*%TB.h}
```

This looks intimidating, but it relies on two basic Bash tricks:
1. **Empty Parameter Expansions:** Bash variables like `${*,}` and `${@^^}` are modifiers for command-line arguments. Since the script receives no arguments, these evaluate to *nothing* (empty strings) and can be completely ignored.
2. **Quote/Escape obfuscation:** Adding random quotes (`""`, `''`) and backslashes (`\`) doesn't change how bash interprets command names.
   - `e\val` ➔ `eval`
   - `'p'r\i"n"tf` ➔ `printf`
   - `b""'a'''s"e"6""4` ➔ `base64`
   - `\gun$'\172''i'p` ➔ `gunzip` *(Note: `\172` is the octal representation of the letter `z`)*.

Stripping away the junk leaves us with a very clean, readable command:
```bash
eval "$(printf 'H4sIAEDAzmkC/0tNzshXUPLJz8/OzEtXSMsvUkhUSMtJTLdXUlBWSHEvyEpxjzKPzAo0THSzzPY18jL0y7Es8XMJNfY19rJ0Tre1BQCGqZA9QQAAAA==' | base64 -d | gunzip -c)"
```

---

## 🏁 Step 5: Extracting the Flag

The deobfuscated payload takes a Base64 string, decodes it, decompresses it via gzip, and evaluates it. Instead of executing it with `eval`, we can just run the decoding chain in our terminal to see what it contains:

```bash
$ echo 'H4sIAEDAzmkC/0tNzshXUPLJz8/OzEtXSMsvUkhUSMtJTLdXUlBWSHEvyEpxjzKPzAo0THSzzPY18jL0y7Es8XMJNfY19rJ0Tre1BQCGqZA9QQAAAA==' | base64 -d | gunzip -c

echo "Looking for a flag?" # dGpjdGZ7YjQ1aF9kM2J1Nl9tNDU3M3J9Cg==
```

The script prints a decoy message, but conveniently hides another Base64 string inside an inline comment! Let's decode that final Base64 string:

```bash
$ echo "dGpjdGZ7YjQ1aF9kM2J1Nl9tNDU3M3J9Cg==" | base64 -d
tjctf{b45h_d3bu6_m4573r}
```

### 🎉 Final Flag
`tjctf{b45h_d3bu6_m4573r}`