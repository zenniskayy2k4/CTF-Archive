00000000  C1                db 0xc1
00000001  75B4              jnz 0xffb7
00000003  73FD              jnc 0x2
00000005  E8F549            call 0x49fd
00000008  5F                pop di
00000009  53                push bx
0000000A  BAB8CD            mov dx,0xcdb8
0000000D  70B8              jo 0xffc7
0000000F  95                xchg ax,bp
00000010  AE                scasb
00000011  FD                std
00000012  40                inc ax
00000013  AD                lodsw
00000014  27                daa
00000015  191D              sbb [di],bx
00000017  90                nop
00000018  8C23              mov [bp+di],fs
0000001A  65ED              gs in ax,dx
0000001C  E426              in al,0x26
0000001E  59                pop cx
0000001F  DC0EA5B1          fmul qword [0xb1a5]
00000023  12617E            adc ah,[bx+di+0x7e]
00000026  2406              and al,0x6
00000028  E767              out 0x67,ax
0000002A  DEB78A78          fidiv word [bx+0x788a]
0000002E  F769A9            imul word [bx+di-0x57]
00000031  58                pop ax
00000032  9A5E29A4AB        call 0xaba4:0x295e
00000037  CB                retf
00000038  2284CF14          and al,[si+0x14cf]
0000003C  251631            and ax,0x3116
0000003F  C47FBB            les di,[bx-0x45]
00000042  95                xchg ax,bp
00000043  0A02              or al,[bp+si]
00000045  5A                pop dx
00000046  F2                repne
