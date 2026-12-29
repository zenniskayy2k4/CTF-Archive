```bash
zenniskayy@ZennisKayy:.../CTF/KCTF/rem3_again$ gdb -q ./rem3_again.ks
pwndbg: loaded 212 pwndbg commands. Type pwndbg [filter] for a list.
pwndbg: created 9 GDB functions (can be used with print/break). Type help function to see them.
pwndbg loaded!
Reading symbols from ./rem3_again.ks...

This GDB supports auto-downloading debuginfo from the following URLs:
  <https://debuginfod.ubuntu.com>
Debuginfod has been disabled.
To make this setting permanent, add 'set debuginfod enabled off' to .gdbinit.
(No debugging symbols found in ./rem3_again.ks)
------- tip of the day (disable with set show-tips off) -------
Pwndbg resolves kernel memory maps by parsing page tables (default) or via monitor info mem QEMU gdbstub command (use set kernel-vmmap-via-page-tables off for that)
pwndbg> b* main
Breakpoint 1 at 0x1080
pwndbg> run
Starting program: /mnt/e/Cyber Security/CTF/KCTF/rem3_again/rem3_again.ks
[Thread debugging using libthread_db enabled]
Using host libthread_db library "/lib/x86_64-linux-gnu/libthread_db.so.1".

Breakpoint 1, 0x0000555555555080 in main ()
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
─────────────────────────────────[ REGISTERS / show-flags off / show-compact-regs off ]─────────────────────────────────
 RAX  0x555555555080 (main) ◂— push rbp
 RBX  0x7fffffffd8e8 —▸ 0x7fffffffdb7c ◂— '/mnt/e/Cyber Security/CTF/KCTF/rem3_again/rem3_again.ks'
 RCX  0x555555557dd8 —▸ 0x555555555310 ◂— endbr64
 RDX  0x7fffffffd8f8 —▸ 0x7fffffffdbb4 ◂— 'SHELL=/bin/bash'
 RDI  1
 RSI  0x7fffffffd8e8 —▸ 0x7fffffffdb7c ◂— '/mnt/e/Cyber Security/CTF/KCTF/rem3_again/rem3_again.ks'
 R8   0
 R9   0x7ffff7fca380 (_dl_fini) ◂— endbr64
 R10  0x7fffffffd4e0 ◂— 0x800000
 R11  0x203
 R12  1
 R13  0
 R14  0x555555557dd8 —▸ 0x555555555310 ◂— endbr64
 R15  0x7ffff7ffd000 (_rtld_global) —▸ 0x7ffff7ffe2e0 —▸ 0x555555554000 ◂— 0x10102464c457f
 RBP  0x7fffffffd860 —▸ 0x7fffffffd8c0 ◂— 0
 RSP  0x7fffffffd7c8 —▸ 0x7ffff7c2a1ca (__libc_start_call_main+122) ◂— mov edi, eax
 RIP  0x555555555080 (main) ◂— push rbp
──────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────────────────────────
 ► 0x555555555080 <main>       push   rbp
   0x555555555081 <main+1>     push   rbx
   0x555555555082 <main+2>     sub    rsp, 0x3a8                       RSP => 0x7fffffffd410 (0x7fffffffd7b8 - 0x3a8)
   0x555555555089 <main+9>     mov    rdi, qword ptr fs:[0x28]         RDI, [0x7ffff7fab768] => 0x83f0e9eec194e300
   0x555555555092 <main+18>    mov    qword ptr [rsp + 0x398], rdi     [0x7fffffffd7a8] <= 0x83f0e9eec194e300
   0x55555555509a <main+26>    lea    rdi, [rip + 0xf63]               RDI => 0x555555556004 ◂— '=== KCTF Challenge ==='
   0x5555555550a1 <main+33>    call   puts@plt                    <puts@plt>

   0x5555555550a6 <main+38>    lea    rdi, [rip + 0xf6e]               RDI => 0x55555555601b ◂— 'Enter flag: '
   0x5555555550ad <main+45>    xor    eax, eax                         EAX => 0
   0x5555555550af <main+47>    call   printf@plt                  <printf@plt>

   0x5555555550b4 <main+52>    mov    rdx, qword ptr [rip + 0x2f85]     RDX, [stdin@GLIBC_2.2.5]
───────────────────────────────────────────────────────[ STACK ]────────────────────────────────────────────────────────
00:0000│ rsp 0x7fffffffd7c8 —▸ 0x7ffff7c2a1ca (__libc_start_call_main+122) ◂— mov edi, eax
01:0008│-090 0x7fffffffd7d0 —▸ 0x7fffffffd810 —▸ 0x555555557dd8 —▸ 0x555555555310 ◂— endbr64
02:0010│-088 0x7fffffffd7d8 —▸ 0x7fffffffd8e8 —▸ 0x7fffffffdb7c ◂— '/mnt/e/Cyber Security/CTF/KCTF/rem3_again/rem3_again.ks'
03:0018│-080 0x7fffffffd7e0 ◂— 0x155554040
04:0020│-078 0x7fffffffd7e8 —▸ 0x555555555080 (main) ◂— push rbp
05:0028│-070 0x7fffffffd7f0 —▸ 0x7fffffffd8e8 —▸ 0x7fffffffdb7c ◂— '/mnt/e/Cyber Security/CTF/KCTF/rem3_again/rem3_again.ks'
06:0030│-068 0x7fffffffd7f8 ◂— 0x8bfe1363a7e3593e
07:0038│-060 0x7fffffffd800 ◂— 1
─────────────────────────────────────────────────────[ BACKTRACE ]──────────────────────────────────────────────────────
 ► 0   0x555555555080 main
   1   0x7ffff7c2a1ca __libc_start_call_main+122
   2   0x7ffff7c2a28b __libc_start_main+139
   3   0x555555555295 _start+37
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
pwndbg> disas
Dump of assembler code for function main:
=> 0x0000555555555080 <+0>:     push   rbp
   0x0000555555555081 <+1>:     push   rbx
   0x0000555555555082 <+2>:     sub    rsp,0x3a8
   0x0000555555555089 <+9>:     mov    rdi,QWORD PTR fs:0x28
   0x0000555555555092 <+18>:    mov    QWORD PTR [rsp+0x398],rdi
   0x000055555555509a <+26>:    lea    rdi,[rip+0xf63]        # 0x555555556004
   0x00005555555550a1 <+33>:    call   0x555555555030 <puts@plt>
   0x00005555555550a6 <+38>:    lea    rdi,[rip+0xf6e]        # 0x55555555601b
   0x00005555555550ad <+45>:    xor    eax,eax
   0x00005555555550af <+47>:    call   0x555555555050 <printf@plt>
   0x00005555555550b4 <+52>:    mov    rdx,QWORD PTR [rip+0x2f85]        # 0x555555558040 <stdin@GLIBC_2.2.5>
   0x00005555555550bb <+59>:    mov    esi,0x100
   0x00005555555550c0 <+64>:    lea    rdi,[rsp+0x90]
   0x00005555555550c8 <+72>:    call   0x555555555070 <fgets@plt>
   0x00005555555550cd <+77>:    test   rax,rax
   0x00005555555550d0 <+80>:    je     0x555555555244 <main+452>
   0x00005555555550d6 <+86>:    lea    rsi,[rip+0xf4b]        # 0x555555556028
   0x00005555555550dd <+93>:    lea    rdi,[rsp+0x90]
   0x00005555555550e5 <+101>:   call   0x555555555060 <strcspn@plt>
   0x00005555555550ea <+106>:   mov    rsi,rax
   0x00005555555550ed <+109>:   mov    BYTE PTR [rsp+rax*1+0x90],0x0
   0x00005555555550f5 <+117>:   shr    rax,1
   0x00005555555550f8 <+120>:   xor    rax,rsi
   0x00005555555550fb <+123>:   test   al,0x1
   0x00005555555550fd <+125>:   jne    0x55555555523a <main+442>
   0x0000555555555103 <+131>:   cmp    rsi,0x26
   0x0000555555555107 <+135>:   jne    0x555555555229 <main+425>
   0x000055555555510d <+141>:   lea    rbp,[rsp+0x290]
   0x0000555555555115 <+149>:   lea    rdi,[rsp+0x190]
   0x000055555555511d <+157>:   mov    rsi,rbp
   0x0000555555555120 <+160>:   call   0x5555555553e0 <p>
   0x0000555555555125 <+165>:   mov    r8,rbp
   0x0000555555555128 <+168>:   lea    rcx,[rip+0xfd9]        # 0x555555556108 <x_g2>
   0x000055555555512f <+175>:   lea    rdx,[rip+0xfe2]        # 0x555555556118 <x_g1>
   0x0000555555555136 <+182>:   lea    rsi,[rip+0xfeb]        # 0x555555556128 <x_g0>
   0x000055555555513d <+189>:   lea    rdi,[rsp+0x90]
   0x0000555555555145 <+197>:   call   0x555555555740 <chk_first.constprop.0>
   0x000055555555514a <+202>:   test   eax,eax
   0x000055555555514c <+204>:   jne    0x555555555177 <main+247>
   0x000055555555514e <+206>:   mov    r8,rbp
   0x0000555555555151 <+209>:   lea    rcx,[rip+0xf80]        # 0x5555555560d8 <x_f2>
   0x0000555555555158 <+216>:   lea    rdx,[rip+0xf89]        # 0x5555555560e8 <x_f1>
   0x000055555555515f <+223>:   lea    rsi,[rip+0xf92]        # 0x5555555560f8 <x_f0>
   0x0000555555555166 <+230>:   lea    rdi,[rsp+0x90]
   0x000055555555516e <+238>:   call   0x555555555740 <chk_first.constprop.0>
   0x0000555555555173 <+243>:   test   eax,eax
   0x0000555555555175 <+245>:   je     0x5555555551b3 <main+307>
   0x0000555555555177 <+247>:   lea    rdi,[rip+0xef2]        # 0x555555556070
   0x000055555555517e <+254>:   call   0x555555555030 <puts@plt>
   0x0000555555555183 <+259>:   lea    rdi,[rsp+0x90]
   0x000055555555518b <+267>:   call   0x555555555030 <puts@plt>
   0x0000555555555190 <+272>:   xor    eax,eax
   0x0000555555555192 <+274>:   mov    rdx,QWORD PTR [rsp+0x398]
   0x000055555555519a <+282>:   sub    rdx,QWORD PTR fs:0x28
   0x00005555555551a3 <+291>:   jne    0x55555555526b <main+491>
   0x00005555555551a9 <+297>:   add    rsp,0x3a8
   0x00005555555551b0 <+304>:   pop    rbx
   0x00005555555551b1 <+305>:   pop    rbp
   0x00005555555551b2 <+306>:   ret
   0x00005555555551b3 <+307>:   mov    r8,rbp
   0x00005555555551b6 <+310>:   lea    rcx,[rip+0xeeb]        # 0x5555555560a8 <x_d2>
   0x00005555555551bd <+317>:   lea    rdx,[rip+0xef4]        # 0x5555555560b8 <x_d1>
   0x00005555555551c4 <+324>:   lea    rsi,[rip+0xefd]        # 0x5555555560c8 <x_d0>
   0x00005555555551cb <+331>:   lea    rdi,[rsp+0x90]
   0x00005555555551d3 <+339>:   call   0x555555555740 <chk_first.constprop.0>
   0x00005555555551d8 <+344>:   test   eax,eax
   0x00005555555551da <+346>:   jne    0x555555555177 <main+247>
   0x00005555555551dc <+348>:   lea    rdi,[rsp+0x10]
   0x00005555555551e1 <+353>:   lea    rcx,[rip+0xf50]        # 0x555555556138 <x_r2>
   0x00005555555551e8 <+360>:   lea    rdx,[rip+0xf59]        # 0x555555556148 <x_r1>
   0x00005555555551ef <+367>:   lea    rsi,[rip+0xf62]        # 0x555555556158 <x_r0>
   0x00005555555551f6 <+374>:   call   0x555555555540 <cat3.constprop.0>
   0x00005555555551fb <+379>:   lea    rax,[rsp+0x50]
   0x0000555555555200 <+384>:   mov    rsi,rdi
   0x0000555555555203 <+387>:   mov    rdx,rbp
   0x0000555555555206 <+390>:   mov    rdi,rax
   0x0000555555555209 <+393>:   mov    QWORD PTR [rsp+0x8],rax
   0x000055555555520e <+398>:   call   0x555555555570 <t.constprop.0>
   0x0000555555555213 <+403>:   mov    rsi,QWORD PTR [rsp+0x8]
   0x0000555555555218 <+408>:   lea    rdi,[rsp+0x90]
   0x0000555555555220 <+416>:   call   0x5555555556b0 <eq.constprop.0>
   0x0000555555555225 <+421>:   test   eax,eax
   0x0000555555555227 <+423>:   jne    0x55555555524e <main+462>
   0x0000555555555229 <+425>:   lea    rdi,[rip+0xdfb]        # 0x55555555602b
   0x0000555555555230 <+432>:   call   0x555555555030 <puts@plt>
   0x0000555555555235 <+437>:   jmp    0x555555555190 <main+272>
   0x000055555555523a <+442>:   call   0x555555555380 <z>
   0x000055555555523f <+447>:   jmp    0x555555555103 <main+131>
   0x0000555555555244 <+452>:   mov    eax,0x1
   0x0000555555555249 <+457>:   jmp    0x555555555192 <main+274>
   0x000055555555524e <+462>:   lea    rdi,[rip+0xdde]        # 0x555555556033
   0x0000555555555255 <+469>:   call   0x555555555030 <puts@plt>
   0x000055555555525a <+474>:   lea    rdi,[rip+0xdef]        # 0x555555556050
   0x0000555555555261 <+481>:   call   0x555555555030 <puts@plt>
   0x0000555555555266 <+486>:   jmp    0x555555555190 <main+272>
   0x000055555555526b <+491>:   call   0x555555555040 <__stack_chk_fail@plt>
End of assembler dump.
pwndbg> b *main+416
Breakpoint 2 at 0x555555555220
pwndbg> c
Continuing.
=== KCTF Challenge ===
Enter flag: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

Breakpoint 2, 0x0000555555555220 in main ()
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
─────────────────────────────────[ REGISTERS / show-flags off / show-compact-regs off ]─────────────────────────────────
*RAX  0
 RBX  0x7fffffffd8e8 —▸ 0x7fffffffdb7c ◂— '/mnt/e/Cyber Security/CTF/KCTF/rem3_again/rem3_again.ks'
*RCX  0x25fb
*RDX  0x26
*RDI  0x7fffffffd4a0 ◂— 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
*RSI  0x7fffffffd460 ◂— 'KCTF{aN0Th3r_r3_I_h0PE_y0U_eNj0YED_IT}'
*R8   0x47b
*R9   0x2bf
*R10  0x6a124de908b17733
*R11  0x7fffffffd460 ◂— 'KCTF{aN0Th3r_r3_I_h0PE_y0U_eNj0YED_IT}'
 R12  1
 R13  0
 R14  0x555555557dd8 —▸ 0x555555555310 ◂— endbr64
 R15  0x7ffff7ffd000 (_rtld_global) —▸ 0x7ffff7ffe2e0 —▸ 0x555555554000 ◂— 0x10102464c457f
*RBP  0x7fffffffd6a0 ◂— 0x8c82ccd8bdefe21d
*RSP  0x7fffffffd410 ◂— 0
*RIP  0x555555555220 (main+416) ◂— call eq.constprop
──────────────────────────────────────────[ DISASM / x86-64 / set emulate on ]──────────────────────────────────────────
 ► 0x555555555220 <main+416>    call   eq.constprop                <eq.constprop>
        rdi: 0x7fffffffd4a0 ◂— 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        rsi: 0x7fffffffd460 ◂— 'KCTF{aN0Th3r_r3_I_h0PE_y0U_eNj0YED_IT}'
        rdx: 0x26
        rcx: 0x25fb

   0x555555555225 <main+421>    test   eax, eax
   0x555555555227 <main+423>    jne    main+462                    <main+462>

   0x555555555229 <main+425>    lea    rdi, [rip + 0xdfb]     RDI => 0x55555555602b ◂— 0x2164656c696146 /* 'Failed!' */
   0x555555555230 <main+432>    call   puts@plt                    <puts@plt>

   0x555555555235 <main+437>    jmp    main+272                    <main+272>
    ↓
   0x555555555190 <main+272>    xor    eax, eax                         EAX => 0
   0x555555555192 <main+274>    mov    rdx, qword ptr [rsp + 0x398]
   0x55555555519a <main+282>    sub    rdx, qword ptr fs:[0x28]
   0x5555555551a3 <main+291>    jne    main+491                    <main+491>

   0x5555555551a9 <main+297>    add    rsp, 0x3a8
───────────────────────────────────────────────────────[ STACK ]────────────────────────────────────────────────────────
00:0000│ rsp 0x7fffffffd410 ◂— 0
01:0008│-288 0x7fffffffd418 —▸ 0x7fffffffd460 ◂— 'KCTF{aN0Th3r_r3_I_h0PE_y0U_eNj0YED_IT}'
02:0010│-280 0x7fffffffd420 ◂— 0x18b20f01f76f5f0f
03:0018│-278 0x7fffffffd428 ◂— 0x79a44cd28437d3ee
04:0020│-270 0x7fffffffd430 ◂— 0xfc267868cf18f74a
05:0028│-268 0x7fffffffd438 ◂— 0x46f5e75a998bd037
06:0030│-260 0x7fffffffd440 ◂— 0xbfefb488237
07:0038│-258 0x7fffffffd448 —▸ 0x7fffffffd498 —▸ 0x7ffff7ff2b35 ◂— 'GLIBC_PRIVATE'
─────────────────────────────────────────────────────[ BACKTRACE ]──────────────────────────────────────────────────────
 ► 0   0x555555555220 main+416
   1   0x7ffff7c2a1ca __libc_start_call_main+122
   2   0x7ffff7c2a28b __libc_start_main+139
   3   0x555555555295 _start+37
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
pwndbg> x/s $rsi
0x7fffffffd460: "KCTF{aN0Th3r_r3_I_h0PE_y0U_eNj0YED_IT}"
pwndbg>
```