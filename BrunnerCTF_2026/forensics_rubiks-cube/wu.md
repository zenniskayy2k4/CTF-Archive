The key clue is the BLE device name:

```text
QY-QYSC-S-0D1E
```

That identifies it as a **QiYi Smart Cube**. Its BLE traffic uses characteristic `0xfff6`, and the cube packets are encrypted with AES-128-ECB using a fixed key. The public QiYi implementation confirms both the fixed AES key and that a cube-state packet stores the latest move at byte `34`. ([GitHub][1])

After decrypting the notifications from the PCAP, I get these 30 raw quarter-turn events:

```text
F F
U U
B'
R R
B'
L
D' D'
R
F F
U
B' B'
D
R R
B' B'
D'
B' B'
U
F F
U
B
```

The QiYi move-byte mapping is:

```text
01 = L'
02 = L
03 = R'
04 = R
05 = D'
06 = D
07 = U'
08 = U
09 = F'
0a = F
0b = B'
0c = B
```

which matches the reference implementation. ([GitHub][2])

Since the challenge explicitly wants consecutive identical quarter turns collapsed into `2` notation:

```text
F F    -> F2
U U    -> U2
R R    -> R2
D' D'  -> D2
B' B'  -> B2
```

the final sequence is:

```text
F2 U2 B' R2 B' L D2 R F2 U B2 D R2 B2 D' B2 U F2 U B
```

## Flag

```text
brunner{F2_U2_B'_R2_B'_L_D2_R_F2_U_B2_D_R2_B2_D'_B2_U_F2_U_B}
```

[1]: https://github.com/simonkellly/qysc-web/blob/main/src/protocol.ts "qysc-web/src/protocol.ts at main · simonkellly/qysc-web · GitHub"
[2]: https://github.com/simonkellly/qysc-web/blob/main/src/state.ts "qysc-web/src/state.ts at main · simonkellly/qysc-web · GitHub"
