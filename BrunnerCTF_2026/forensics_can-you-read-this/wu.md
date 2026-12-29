Message không nằm dạng ASCII trực tiếp trong payload, mà được encode bằng **Morse qua đèn pha/high beam stalk**.

Mình dùng DBC Tesla Model 3/Y để map CAN ID **0x249** thành message **`ID249SCCMLeftStalk`**, trong đó signal đáng chú ý là **`SCCM_highBeamStalkStatus`**. DBC này là database CAN message cho Tesla Model 3/Y. ([GitHub][1])

Khi collapse trạng thái high beam:

```text
short ON  ≈ dot  .
long ON   ≈ dash -
long OFF  ≈ letter/word gap
```

Decode Morse ra:

```text
HIDDEN IN PLAIN LIGHT
```

Flag:

```text
brunner{hidden_in_plain_light}
```

[1]: https://github.com/joshwardell/model3dbc "GitHub - joshwardell/model3dbc: DBC file for Tesla Model 3 CAN messages · GitHub"
