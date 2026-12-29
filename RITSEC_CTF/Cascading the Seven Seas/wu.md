This is an absolutely brilliant and insane CTF challenge. What you are looking at isn't just a web page with some tricky JavaScript; the author has implemented **a fully functional 16-bit x86 Virtual Machine entirely in CSS variables and `calc()` functions!**

The JavaScript at the bottom merely acts as a "clock," ticking the CSS animations forward so that the CSS can execute the next assembly instruction.

Here is how to reverse-engineer the CSS to find the final flag.

### 1. Understanding the Virtual Machine
If you look closely at the CSS, you can see definitions for registers (`--AX`, `--CX`, `--IP`, etc.) and memory addresses (`--m0` through `--m1567`). 

The initial values of these memory addresses contain the compiled machine code for the program. The custom CSS functions (`--getInstId`, `--getInstArg`, `--V-ADD`, `--V-XOR`, etc.) decode and execute this machine code on every clock tick.

By reverse-engineering the assembly logic (specifically around function offset `446`), we can see how the game validates your answers. It takes your input string, a length, and a pointer to an array of 4-word "structs" in memory.

### 2. The Verification Logic
For the third question, the VM checks if your input is exactly **32 characters long**. If it is, it points the validation function to the array starting at memory address **`800`**.

The validation function loops over your input. For each 4-number struct `(a, b, c, d)` in the array, it performs the following mathematical check using the ASCII values of your input characters:
`(input[b] + input[c]) XOR input[a] == d`

### 3. Extracting the Equations
If we look at the CSS memory array starting at `--m800`, we can pull out the 32 structs used to verify the flag. They map to the following 32 equations (where `i0` is the 1st character, `i31` is the 32nd):

```text
 0: (i12 + i25) ^ i18 = 247      16: (i28 + i17) ^ i13 = 239
 1: (i11 + i0)  ^ i5  = 177      17: (i15 + i12) ^ i2  = 202
 2: (i20 + i28) ^ i14 = 223      18: (i19 + i18) ^ i12 = 218
 3: (i23 + i12) ^ i6  = 214      19: (i27 + i30) ^ i4  = 37
 4: (i3  + i15) ^ i28 = 209      20: (i17 + i26) ^ i6  = 212
 5: (i1  + i4)  ^ i2  = 222      21: (i14 + i16) ^ i17 = 210
 6: (i27 + i3)  ^ i14 = 220      22: (i27 + i17) ^ i31 = 220
 7: (i24 + i19) ^ i1  = 193      23: (i18 + i29) ^ i31 = 229
 8: (i7  + i22) ^ i29 = 57       24: (i25 + i7)  ^ i13 = 59
 9: (i9  + i6)  ^ i8  = 247      25: (i18 + i10) ^ i28 = 226
10: (i27 + i30) ^ i6  = 51       26: (i30 + i8)  ^ i31 = 244
11: (i10 + i6)  ^ i18 = 202      27: (i5  + i9)  ^ i7  = 163
12: (i28 + i3)  ^ i10 = 211      28: (i28 + i30) ^ i16 = 77
13: (i21 + i26) ^ i16 = 81       29: (i12 + i6)  ^ i27 = 225
14: (i20 + i24) ^ i12 = 254      30: (i27 + i28) ^ i5  = 181
15: (i10 + i4)  ^ i11 = 150      31: (i18 + i10) ^ i31 = 219
```

### 4. Solving the System
We don't need to guess blindly. We know standard CTF flags start with `RS{` and end with `}`. Let's plug in those known ASCII values:
*   `i0 = 'R' = 82`
*   `i1 = 'S' = 83`
*   `i2 = '{' = 123`
*   `i31 = '}' = 125`

Now we can cascade through the equations like a chain reaction:
*   **Eq 5:** `(83 + i4) ^ 123 = 222` ➜ `i4 = (222 ^ 123) - 83 = 82` ➜ **`i4 = 'R'`**
*   **Eq 31:** `(i18 + i10) ^ 125 = 219` ➜ `i18 + i10 = 166`
*   **Eq 25:** Using the sum above: `166 ^ i28 = 226` ➜ `i28 = 166 ^ 226 = 68` ➜ **`i28 = 'D'`**
*   **Eq 4:** `(i3 + i15) ^ 68 = 209` ➜ `i3 + i15 = 149`
*   **Eq 12:** `(68 + i3) ^ i10 = 211` 

By testing the allowed characters on the virtual keyboard for `i10`, we find that setting **`i10 = 84 ('T')`** makes everything lock perfectly into place. 
*   If `i10 = 84`, then `i3 = 67 ('C')`
*   If `i10 = 84`, then `i18 = 166 - 84 = 82 ('R')`

From here, basic math unravels the rest of the string index by index:
*   `i15 = 'R'`
*   `i12 = '_'`
*   `i25 = 'F'`
*   `i23 = '3'`
*   `i11 = '0'`
*   `i5 = '3'`
*   `i27 = 'B'`
*   `i30 = '5'`
*   `i17 = '_'`
*   `i26 = '1'`
*   `i21 = '4'`
*   `i13 = 'L'`
*   `i14 = 'Y'`
*   `i20 = 'B'`
*   `i24 = '_'`
*   `i19 = '3'`
*   `i16 = '4'`
*   `i8 = 'T'`
*   `i9 = '_'`
*   `i7 = '1'`
*   `i29 = 'F'`
*   `i22 = 'N'`

### The Flag
When you put all the solved characters together in order from `i0` to `i31`, you get the final flag. It gives a shoutout to the author and a hex color code.

**`RS{CR3D1T_T0_LYR4_R3B4N3_F1BDF5}`**