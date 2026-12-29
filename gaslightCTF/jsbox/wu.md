Exploit nằm ở chỗ `blackbox.toString()` bị override, nhưng có thể bypass bằng native method:

```js
Function.prototype.toString.call(blackbox)
```

Nó leak source:

```js
const FLAG = "gaslightCTF{n4t1v3_c0d3_0r_n4t1v3_fl4g?_8f7d8986b2cb}";
```

Verify:

```js
blackbox("gaslightCTF{n4t1v3_c0d3_0r_n4t1v3_fl4g?_8f7d8986b2cb}")
// true
```

Flag:

```text
gaslightCTF{n4t1v3_c0d3_0r_n4t1v3_fl4g?_8f7d8986b2cb}
```