# Diddy License Checker

## Summary

The binary is a small ELF64 license checker. The first two prompts are solved
statically:

```text
1. first pet: duck
2. lucky number: 01123584371808876415628101123584
```

The third prompt is intentionally tied to the website hidden in the binary:

```text
aHR0cDovL3YxdC5zaXRlLw== -> http://v1t.site/
```

The important catch is that the value printed by the local solver as
`first-candidate` is not the final license. It is just the first valid character
choice for every constrained position. Opening it in a browser can return 404,
and that does not disprove the reverse.

The public site advertises a `/flag` route in `js/commands.js`; fetching it
renders a figlet banner. Reading the banner gives:

```text
v1t{ducky_quacky}
```

## Reverse Notes

`strings diddy` exposes the prompt strings, OpenSSL, libcurl, and this base64
URL:

```text
aHR0cDovL3YxdC5zaXRlLw==
```

The first prompt compares the input with `duck`.

The second prompt checks 32 decimal characters. The first character must be
`0`; each later character is `fib(i) % 9`, giving:

```text
01123584371808876415628101123584
```

For the license prompt, the binary does:

1. Build `http://v1t.site/<license>`.
2. Fetch that URL with libcurl.
3. XOR the license against the global `arr` table.
4. Parse the XOR result as a hex ciphertext.
5. Parse the HTTP response as the AES-128-CBC key.
6. Use the lucky number as the IV.
7. Decrypt, parse the plaintext as hex, and accept only if it starts with `v1t`.

The extracted `arr_len` is `0x60`, so the XOR output is a 96-character hex
string. With a normal URL-safe license charset, the only useful length under
the `%32s` input limit is 31. It strongly suggests the shape:

```text
license-for-???????????????????
```

But the suffix is not unique from offline constraints alone.

## Why The Browser Shows 404

Running:

```text
https://v1t.site/license-for-ppbpxaaadbabaxahdbx
```

uses the first candidate emitted by the solver, not a proven license. That path
currently returns GitHub Pages 404, which is expected for a wrong candidate.

Also, the binary hard-codes HTTP. The live domain now redirects through
Cloudflare, so running the original binary against the current site is brittle.
For the CTF solve, the stable route visible from the site is `/flag`.

## Solve

Run:

```bash
python solve.py diddy
python solve.py --site-flag
```

Output:

```text
v1t{ducky_quacky}
```

