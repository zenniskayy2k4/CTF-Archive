# MeowvelousShop Write-up

## Challenge

Category: Reverse Engineering
Challenge name: MeowvelousShop

Description:

"to distrcat your enemy, you must first distrcat yourself" -- ^. .^

The challenge gives us a Linux binary called `chall`. When we run it, it shows a small shop menu:

```text
==================================
        MEOWVELOUS SHOP
==================================
  [1] Browse the Cat-alog
  [2] Set your membership ID
  [3] View your membership ID
  [4] Redeem membership rewards
  [5] View credits
  [6] Earn credits
  [7] Buy a cat
  [8] View current cat
  [9] Exit
> 
```

At first, the obvious goal looks like buying the expensive cat plushie and then viewing the current cat to get the flag. However, the challenge description is already warning us about distraction, and the shop logic is mostly there to waste our time.

The real goal is to reverse the membership ID check.

## Initial analysis

Opening the binary in IDA/Ghidra shows that the program is a C++ binary with many standard library calls. The menu options are easy to identify from the printed strings.

The important options are:

```text
[2] Set your membership ID
[4] Redeem membership rewards
[6] Earn credits
[7] Buy a cat
[8] View current cat
```

Option 8 contains a real flag-reading path. If the current cat is the correct plushie, the program opens `flag.txt` and prints it.

That makes option 6 and option 7 look interesting at first. Option 6 lets us earn credits, and option 7 lets us buy cats. The expensive plushie costs a huge amount of credits, so a natural first idea is to farm credits.

However, this path is a trap.

## The credit farming trap

The `Earn credits` option gives small rewards most of the time. Occasionally, it can hit a big reward message:

```text
MONNNNNNEEEEEYYYYYYY
```

The big reward adds a large amount of credits. In theory, if we get enough jackpot hits, we can buy the cute cat plushie and then view it.

The problem is that this is not practical on the remote server.

While testing, the script kept earning tiny amounts of credits:

```text
credits = 203
credits = 306
credits = 409
credits = 512
...
```

Eventually, the remote closed the connection before we reached the target amount.

Looking deeper into the binary explains why. The credit function uses random behavior and sleeps between attempts. This makes the farming route too slow for remote. It is intentionally designed to look like the solution while wasting our time.

So the quote in the description is very literal: the shop distracts us from the real check.

## Finding the real check

The more interesting option is:

```text
[4] Redeem membership rewards
```

This option checks the membership ID set by option 2.

At first glance, the check is not a normal string comparison. The binary uses C++ exception handling and unwinding to obfuscate control flow. There are functions that repeatedly throw exceptions and redirect execution through landing pads.

The relevant pattern looks like this:

```c
sub_402318(); // throws an int exception
```

Then the exception handler reads language-specific data and changes the instruction pointer to one of several small handler functions.

Those handler functions call a state update function, then throw again. This creates a small virtual machine driven by exception handling.

The important functions are:

```text
sub_403830  exception personality / dispatcher
sub_403A20  state update function
sub_403CB1  VM block 0
sub_403CE3  VM block 1
sub_403D15  VM block 2
sub_403D47  VM block 3
sub_403D79  VM block 4
sub_403DAB  VM block 5
sub_403DDD  VM block 6
sub_403E0F  VM block 7
```

Each block updates global state, then throws again. The exception dispatcher decides which block runs next.

This is not a normal control flow graph. It is intentionally ugly so that static decompilation looks confusing.

## Understanding the membership VM

The membership ID is consumed byte by byte. The VM updates internal state using operations such as:

```text
xor
addition
subtraction
rotate left
multiplication
modulo
```

The state update function also checks a final condition. When the correct state is reached, the program prints this message:

```text
gud try, but no flag for u
maybe buy some plushies?
```

This message is another trick. It sounds like failure, but it proves that the membership ID is correct. The "maybe buy some plushies" line is just another distraction.

After simplifying the VM logic and solving the constraints, the valid membership ID is:

```text
N0Fl4gY37
```

The name itself is also a hint. It says "No flag yet", which matches the fake-looking success message.

## Verifying locally

We can verify the membership ID locally by setting it and redeeming rewards.

Manual input:

```text
2
N0Fl4gY37
4
```

Or with a quick command:

```bash
printf '2\nN0Fl4gY37\n4\n' | ./chall
```

The expected output contains:

```text
gud try, but no flag for u
maybe buy some plushies?
```

This means the membership ID passed the hidden VM check.

## Remote solve

On the remote server, we do not need to farm credits. We only need to submit the valid membership ID through the menu and redeem it.

Here is the final solve script:

```python
#!/usr/bin/env python3
from pwn import *
import sys

HOST = "challs.scriptsorcerers.xyz"
PORT = 10276

if len(sys.argv) == 3:
    HOST = sys.argv[1]
    PORT = int(sys.argv[2])

io = remote(HOST, PORT)

io.sendlineafter(b"> ", b"2")
io.sendlineafter(b"enter new membership ID: ", b"N0Fl4gY37")

io.sendlineafter(b"> ", b"4")

io.interactive()
```

Run it like this:

```bash
python3 solve.py challs.scriptsorcerers.xyz 10276
```

The server accepts the redeemed membership ID and gives the final result.

## Flag

The accepted flag is based on the recovered membership ID:

```text
scriptCTF{bu5y_c47_unw1nd1ng_fr0m_h15_5h1f7_@_7h3_5h0p_c08cb9db3c8b}
```

## Why this works

The challenge tries to push us toward the shop economy:

1. Earn credits.
2. Hit the jackpot many times.
3. Buy the expensive plushie.
4. View the current cat.
5. Read the flag.

But this route is too slow and unreliable on remote. The real intended path is the membership reward check.

The binary hides that check behind C++ exception abuse. Instead of a clean function that compares the input to a string, it uses exception unwinding as a control-flow mechanism. Each exception jumps into another small block, and each block mutates a global state. Once the state matches the target condition, the program prints the misleading success message.

The key insight is that "gud try, but no flag for u" is not a failure. It confirms that the ID is correct. The challenge name and description both hint at this: the shop, credits, plushies, and random rewards are distractions.

Final membership ID:

```text
N0Fl4gY37
```

Final flag:

```text
scriptCTF{bu5y_c47_unw1nd1ng_fr0m_h15_5h1f7_@_7h3_5h0p_c08cb9db3c8b}
```
