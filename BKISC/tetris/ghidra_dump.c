
// Function: _module_entry

void _module_entry(void)

{
  _command_register(0xaa3,0xaaa,&LAB_0000401c);
  return;
}

                             //
                             // __text
                             // __TEXT_EXEC
                             // ram:00004000-ram:0000a147
                             //
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined _module_entry()
             undefined         <UNASSIGNED>   <RETURN>
                             _module_entry                                   XREF[1]:     Entry Point(*)  
        00004000 e0 ff ff 90     adrp       x0,0x0
        00004004 00 8c 2a 91     add        x0,x0,#s_tetris_00000aa3                         = "tetris"
        00004008 e1 ff ff 90     adrp       x1,0x0
        0000400c 21 a8 2a 91     add        x1,x1,#s_starts_tetris_00000aaa                  = "starts tetris"
        00004010 02 00 00 90     adrp       x2,0x4000
        00004014 42 70 00 91     add        x2=>LAB_0000401c,x2,#0x1c
        00004018 4f 18 00 14     b          _command_register                                undefined _command_register()
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0000401c                                    XREF[1]:     _module_entry:00004014(*)  
        0000401c eb 2b b8 6d     stp        d11,d10,[sp, #-0x80]!
        00004020 e9 23 01 6d     stp        d9,d8,[sp, #0x10]
        00004024 fc 6f 02 a9     stp        x28,x27,[sp, #0x20]
        00004028 fa 67 03 a9     stp        x26,x25,[sp, #0x30]
        0000402c f8 5f 04 a9     stp        x24,x23,[sp, #0x40]
        00004030 f6 57 05 a9     stp        x22,x21,[sp, #0x50]
        00004034 f4 4f 06 a9     stp        x20,x19,[sp, #0x60]
        00004038 fd 7b 07 a9     stp        x29,x30,[sp, #0x70]
        0000403c fd c3 01 91     add        x29,sp,#0x70
        00004040 ff c3 0f d1     sub        sp,sp,#0x3f0
        00004044 68 00 00 90     adrp       x8,0x10000
        00004048 08 11 40 f9     ldr        x8,[x8, #offset ->_gDeviceTree]                  = 00018008
        0000404c 00 01 40 f9     ldr        x0,[x8]=>_gDeviceTree                            = ??
        00004050 e1 ff ff 90     adrp       x1,0x0
        00004054 21 e0 2a 91     add        x1,x1,#s_model_00000ab8                          = "model"
        00004058 e2 c3 06 91     add        x2,sp,#0x1b0
        0000405c 41 18 00 94     bl         _dt_prop                                         undefined _dt_prop()
        00004060 f3 03 00 aa     mov        x19,x0
        00004064 e0 ff ff 90     adrp       x0,0x0
        00004068 00 f8 2a 91     add        x0,x0,#s_iPhone6,2_00000abe                      = "iPhone6,2"
        0000406c e1 03 13 aa     mov        x1,x19
        00004070 48 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        00004074 60 07 00 34     cbz        w0,LAB_00004160
        00004078 e0 ff ff 90     adrp       x0,0x0
        0000407c 00 20 2b 91     add        x0,x0,#s_iPhone7,2_00000ac8                      = "iPhone7,2"
        00004080 e1 03 13 aa     mov        x1,x19
        00004084 43 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        00004088 20 07 00 34     cbz        w0,LAB_0000416c
        0000408c e0 ff ff 90     adrp       x0,0x0
        00004090 00 48 2b 91     add        x0,x0,#s_iPhone8,1_00000ad2                      = "iPhone8,1"
        00004094 e1 03 13 aa     mov        x1,x19
        00004098 3e 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        0000409c e0 06 00 34     cbz        w0,LAB_00004178
        000040a0 e0 ff ff 90     adrp       x0,0x0
        000040a4 00 70 2b 91     add        x0,x0,#s_iPhone8,4_00000adc                      = "iPhone8,4"
        000040a8 e1 03 13 aa     mov        x1,x19
        000040ac 39 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        000040b0 a0 06 00 34     cbz        w0,LAB_00004184
        000040b4 e0 ff ff 90     adrp       x0,0x0
        000040b8 00 98 2b 91     add        x0,x0,#s_iPhone9,1_00000ae6                      = "iPhone9,1"
        000040bc e1 03 13 aa     mov        x1,x19
        000040c0 34 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        000040c4 60 06 00 34     cbz        w0,LAB_00004190
        000040c8 e0 ff ff 90     adrp       x0,0x0
        000040cc 00 c0 2b 91     add        x0,x0,#s_iPhone9,2_00000af0                      = "iPhone9,2"
        000040d0 e1 03 13 aa     mov        x1,x19
        000040d4 2f 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        000040d8 20 06 00 34     cbz        w0,LAB_0000419c
        000040dc e0 ff ff 90     adrp       x0,0x0
        000040e0 00 e8 2b 91     add        x0,x0,#s_iPhone9,3_00000afa                      = "iPhone9,3"
        000040e4 e1 03 13 aa     mov        x1,x19
        000040e8 2a 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        000040ec e0 05 00 34     cbz        w0,LAB_000041a8
        000040f0 e0 ff ff 90     adrp       x0,0x0
        000040f4 00 10 2c 91     add        x0,x0,#s_iPhone9,4_00000b04                      = "iPhone9,4"
        000040f8 e1 03 13 aa     mov        x1,x19
        000040fc 25 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        00004100 a0 05 00 34     cbz        w0,LAB_000041b4
        00004104 e0 ff ff 90     adrp       x0,0x0
        00004108 00 38 2c 91     add        x0,x0,#s_iPad7,4_00000b0e                        = "iPad7,4"
        0000410c e1 03 13 aa     mov        x1,x19
        00004110 20 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        00004114 60 05 00 34     cbz        w0,LAB_000041c0
        00004118 e0 ff ff 90     adrp       x0,0x0
        0000411c 00 58 2c 91     add        x0,x0,#s_iPad7,12_00000b16                       = "iPad7,12"
        00004120 e1 03 13 aa     mov        x1,x19
        00004124 1b 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        00004128 20 05 00 34     cbz        w0,LAB_000041cc
        0000412c e0 ff ff 90     adrp       x0,0x0
        00004130 00 7c 2c 91     add        x0,x0,#s_iPod7,1_00000b1f                        = "iPod7,1"
        00004134 e1 03 13 aa     mov        x1,x19
        00004138 16 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        0000413c e0 04 00 34     cbz        w0,LAB_000041d8
        00004140 e0 ff ff 90     adrp       x0,0x0
        00004144 00 9c 2c 91     add        x0,x0,#s_iPod9,1_00000b27                        = "iPod9,1"
        00004148 e1 03 13 aa     mov        x1,x19
        0000414c 11 18 00 94     bl         _strcmp                                          int _strcmp(char * param_1, char
        00004150 a0 06 00 35     cbnz       w0,LAB_00004224
        00004154 68 00 00 90     adrp       x8,0x10000
        00004158 08 21 0a 91     add        x8,x8,#0x288
        0000415c 21 00 00 14     b          LAB_000041e0
                             LAB_00004160                                    XREF[1]:     00004074(j)  
        00004160 68 00 00 90     adrp       x8,0x10000
        00004164 08 e1 01 91     add        x8,x8,#0x78
        00004168 1e 00 00 14     b          LAB_000041e0
                             LAB_0000416c                                    XREF[1]:     00004088(j)  
        0000416c 68 00 00 90     adrp       x8,0x10000
        00004170 08 a1 02 91     add        x8,x8,#0xa8
        00004174 1b 00 00 14     b          LAB_000041e0
                             LAB_00004178                                    XREF[1]:     0000409c(j)  
        00004178 68 00 00 90     adrp       x8,0x10000
        0000417c 08 61 03 91     add        x8,x8,#0xd8
        00004180 18 00 00 14     b          LAB_000041e0
                             LAB_00004184                                    XREF[1]:     000040b0(j)  
        00004184 68 00 00 90     adrp       x8,0x10000
        00004188 08 21 04 91     add        x8,x8,#0x108
        0000418c 15 00 00 14     b          LAB_000041e0
                             LAB_00004190                                    XREF[1]:     000040c4(j)  
        00004190 68 00 00 90     adrp       x8,0x10000
        00004194 08 e1 04 91     add        x8,x8,#0x138
        00004198 12 00 00 14     b          LAB_000041e0
                             LAB_0000419c                                    XREF[1]:     000040d8(j)  
        0000419c 68 00 00 90     adrp       x8,0x10000
        000041a0 08 a1 05 91     add        x8,x8,#0x168
        000041a4 0f 00 00 14     b          LAB_000041e0
                             LAB_000041a8                                    XREF[1]:     000040ec(j)  
        000041a8 68 00 00 90     adrp       x8,0x10000
        000041ac 08 61 06 91     add        x8,x8,#0x198
        000041b0 0c 00 00 14     b          LAB_000041e0
                             LAB_000041b4                                    XREF[1]:     00004100(j)  
        000041b4 68 00 00 90     adrp       x8,0x10000
        000041b8 08 21 07 91     add        x8,x8,#0x1c8
        000041bc 09 00 00 14     b          LAB_000041e0
                             LAB_000041c0                                    XREF[1]:     00004114(j)  
        000041c0 68 00 00 90     adrp       x8,0x10000
        000041c4 08 e1 07 91     add        x8,x8,#0x1f8
        000041c8 06 00 00 14     b          LAB_000041e0
                             LAB_000041cc                                    XREF[1]:     00004128(j)  
        000041cc 68 00 00 90     adrp       x8,0x10000
        000041d0 08 a1 08 91     add        x8,x8,#0x228
        000041d4 03 00 00 14     b          LAB_000041e0
                             LAB_000041d8                                    XREF[1]:     0000413c(j)  
        000041d8 68 00 00 90     adrp       x8,0x10000
        000041dc 08 61 09 91     add        x8,x8,#0x258
                             LAB_000041e0                                    XREF[11]:    0000415c(j), 00004168(j), 
                                                                                          00004174(j), 00004180(j), 
                                                                                          0000418c(j), 00004198(j), 
                                                                                          000041a4(j), 000041b0(j), 
                                                                                          000041bc(j), 000041c8(j), 
                                                                                          000041d4(j)  
        000041e0 69 00 00 90     adrp       x9,0x10000
        000041e4 29 15 40 f9     ldr        x9,[x9, #offset ->_gFramebuffer]                 = 00018010
        000041e8 73 00 00 90     adrp       x19,0x10000
        000041ec 73 22 40 f9     ldr        x19,[x19, #offset ->_gWidth]                     = 00018028
        000041f0 29 01 40 f9     ldr        x9,[x9]=>_gFramebuffer                           = ??
        000041f4 6a 02 40 b9     ldr        w10,[x19]=>_gWidth                               = ??
        000041f8 6b 00 00 90     adrp       x11,0x10000
        000041fc 6b 19 40 f9     ldr        x11,[x11, #offset ->_gHeight]                    = 00018018
        00004200 7a 00 00 90     adrp       x26,0x10000
        00004204 5a 1f 40 f9     ldr        x26,[x26, #offset ->_gRowPixels]                 = 00018020
        00004208 6b 01 40 b9     ldr        w11,[x11]=>_gHeight                              = ??
        0000420c 4c 03 40 b9     ldr        w12,[x26]=>_gRowPixels                           = ??
        00004210 3f 01 00 f1     cmp        x9,#0x0
        00004214 44 19 40 7a     ccmp       w10,#0x0,#0x4,ne
        00004218 64 19 40 7a     ccmp       w11,#0x0,#0x4,ne
        0000421c 84 19 40 7a     ccmp       w12,#0x0,#0x4,ne
        00004220 61 01 00 54     b.ne       LAB_0000424c
                             LAB_00004224                                    XREF[7]:     00004150(j), 0000426c(j), 
                                                                                          00004274(j), 0000427c(j), 
                                                                                          00004284(j), 000042fc(j), 
                                                                                          000043d4(j)  
        00004224 ff c3 0f 91     add        sp,sp,#0x3f0
        00004228 fd 7b 47 a9     ldp        x29,x30,[sp, #0x70]
        0000422c f4 4f 46 a9     ldp        x20,x19,[sp, #0x60]
        00004230 f6 57 45 a9     ldp        x22,x21,[sp, #0x50]
        00004234 f8 5f 44 a9     ldp        x24,x23,[sp, #0x40]
        00004238 fa 67 43 a9     ldp        x26,x25,[sp, #0x30]
        0000423c fc 6f 42 a9     ldp        x28,x27,[sp, #0x20]
        00004240 e9 23 41 6d     ldp        d9,d8,[sp, #0x10]
        00004244 eb 2b c8 6c     ldp        d11,d10,[sp], #0x80
        00004248 c0 03 5f d6     ret
                             LAB_0000424c                                    XREF[1]:     00004220(j)  
        0000424c 0b a5 40 a9     ldp        x11,x9,[x8, #0x8]=>DAT_00010290                  = 000000020F10005Ch
                                                                                             = 000000020F1002D0h
        00004250 0a 11 40 f9     ldr        x10,[x8, #0x20]=>DAT_000102a8                    = 000000020F1002CCh
        00004254 eb ab 07 a9     stp        x11,x10,[sp, #0x78]
        00004258 0a 0d 40 f9     ldr        x10,[x8, #0x18]=>DAT_000102a0
        0000425c ea 4f 00 f9     str        x10,[sp, #0x98]
        00004260 6a 00 00 b5     cbnz       x10,LAB_0000426c
        00004264 08 15 40 f9     ldr        x8,[x8, #0x28]=>DAT_000102b0                     = 000000020F100158h
        00004268 e8 4f 00 f9     str        x8,[sp, #0x98]
                             LAB_0000426c                                    XREF[1]:     00004260(j)  
        0000426c c9 fd ff b4     cbz        x9,LAB_00004224
        00004270 e8 3f 40 f9     ldr        x8,[sp, #0x78]
        00004274 88 fd ff b4     cbz        x8,LAB_00004224
        00004278 e8 43 40 f9     ldr        x8,[sp, #0x80]
        0000427c 48 fd ff b4     cbz        x8,LAB_00004224
        00004280 e8 4f 40 f9     ldr        x8,[sp, #0x98]
        00004284 08 fd ff b4     cbz        x8,LAB_00004224
        00004288 e9 33 00 f9     str        x9=>DAT_20f1002d0,[sp, #0x60]
        0000428c ea c3 06 91     add        x10,sp,#0x1b0
        00004290 ff f3 02 b9     str        wzr,[sp, #0x2f0]
        00004294 00 e4 00 4f     movi       v0.16B,#0x0
        00004298 40 01 09 ad     stp        q0,q0,[x10, #0x120]
        0000429c 40 01 08 ad     stp        q0,q0,[x10, #0x100]
        000042a0 40 01 07 ad     stp        q0,q0,[x10, #0xe0]
        000042a4 40 01 06 ad     stp        q0,q0,[x10, #0xc0]
        000042a8 40 01 05 ad     stp        q0,q0,[x10, #0xa0]
        000042ac 40 01 04 ad     stp        q0,q0,[x10, #0x80]
        000042b0 e0 83 10 ad     stp        q0,q0,[sp, #0x210]
        000042b4 e0 83 0f ad     stp        q0,q0,[sp, #0x1f0]
        000042b8 e0 83 0e ad     stp        q0,q0,[sp, #0x1d0]
        000042bc e0 83 0d ad     stp        q0,q0,[sp, #0x1b0]
        000042c0 08 02 80 52     mov        w8,#0x10
        000042c4 e9 ff ff 90     adrp       x9,0x0
        000042c8 20 35 c1 3d     ldr        q0,[x9, #DAT_000004d0]                           = C5h
        000042cc 40 41 80 3d     str        q0,[x10, #0x100]
        000042d0 49 00 80 52     mov        w9,#0x2
        000042d4 e8 97 02 b9     str        w8,[sp, #0x294]
        000042d8 e9 ab 02 b9     str        w9,[sp, #0x2a8]
        000042dc 68 00 80 52     mov        w8,#0x3
        000042e0 e9 8b 02 b9     str        w9,[sp, #0x288]
        000042e4 e8 83 02 b9     str        w8,[sp, #0x280]
        000042e8 20 e4 00 4f     movi       v0.16B,#0x1
        000042ec 40 31 0f bc     stur       s0,[x10, #0xf3]
        000042f0 9f 17 00 94     bl         _get_ticks                                       undefined _get_ticks()
        000042f4 e8 4f 40 f9     ldr        x8,[sp, #0x98]
        000042f8 08 01 40 b9     ldr        w8,[x8]=>DAT_20f100158
        000042fc 48 f9 07 36     tbz        w8,#0x0,LAB_00004224
        00004300 a8 c6 95 52     mov        w8,#0xae35
        00004304 48 56 b8 72     movk       w8,#0xc2b2, LSL #16
        00004308 f4 c3 00 32     orr        w20,wzr,#0x1010101
        0000430c 69 00 00 90     adrp       x9,0x10000
        00004310 29 01 40 f9     ldr        x9,[x9]=>->_aes                                  = 00018000
        00004314 29 fd 60 d3     lsr        x9,x9,#0x20
        00004318 e9 27 00 f9     str        x9,[sp, #0x48]
        0000431c 29 7d 08 1b     mul        w9,w9,w8
        00004320 e9 47 00 b9     str        w9,[sp, #0x44]
        00004324 69 00 00 90     adrp       x9,0x10000
        00004328 29 09 40 f9     ldr        x9,[x9, #offset ->_command_register]             = 0000a154
        0000432c 29 fd 60 d3     lsr        x9,x9,#0x20
        00004330 e9 1f 00 f9     str        x9,[sp, #0x38]
        00004334 29 7d 08 1b     mul        w9,w9,w8
        00004338 e9 37 00 b9     str        w9,[sp, #0x34]
        0000433c 69 00 00 90     adrp       x9,0x10000
        00004340 29 0d 40 f9     ldr        x9,[x9, #offset ->_dt_prop]                      = 0000a160
        00004344 29 fd 60 d3     lsr        x9,x9,#0x20
        00004348 e9 17 00 f9     str        x9,[sp, #0x28]
        0000434c 29 7d 08 1b     mul        w9,w9,w8
        00004350 e9 27 00 b9     str        w9,[sp, #0x24]
        00004354 69 00 00 90     adrp       x9,0x10000
        00004358 29 05 40 f9     ldr        x9,[x9, #offset ->_cache_clean_and_invalidate]   = 0000a148
        0000435c 29 fd 60 d3     lsr        x9,x9,#0x20
        00004360 e9 0f 00 f9     str        x9,[sp, #0x18]
        00004364 29 7d 08 1b     mul        w9,w9,w8
        00004368 e9 17 00 b9     str        w9,[sp, #0x14]
        0000436c 69 00 00 90     adrp       x9,0x10000
        00004370 29 2d 40 f9     ldr        x9,[x9, #offset ->_spin]                         = 0000a184
        00004374 29 fd 60 d3     lsr        x9,x9,#0x20
        00004378 e9 07 00 f9     str        x9,[sp, #0x8]
        0000437c 28 7d 08 1b     mul        w8,w9,w8
        00004380 e8 07 00 b9     str        w8,[sp, #0x4]
        00004384 f5 c3 06 91     add        x21,sp,#0x1b0
        00004388 aa 42 04 91     add        x10,x21,#0x110
        0000438c a8 46 04 91     add        x8,x21,#0x111
        00004390 e8 ab 06 a9     stp        x8,x10,[sp, #0x68]
        00004394 e8 ff ff 90     adrp       x8,0x0
        00004398 08 79 42 fd     ldr        d8,[x8, #DAT_000004f0]                           = 00E500A400C70084h
        0000439c e8 ff ff 90     adrp       x8,0x0
        000043a0 09 7d 42 fd     ldr        d9,[x8, #DAT_000004f8]                           = 6FAD72E8E6ABB363h
        000043a4 e8 ff ff 90     adrp       x8,0x0
        000043a8 00 39 c1 3d     ldr        q0,[x8, #DAT_000004e0]
        000043ac e0 17 80 3d     str        q0,[sp, #0x50]
        000043b0 6a 87 00 0f     movi       v10.4H,#0x1b
        000043b4 09 00 00 14     b          LAB_000043d8
                             LAB_000043b8                                    XREF[2]:     0000a108(j), 0000a130(j)  
        000043b8 6d 17 00 94     bl         _get_ticks                                       undefined _get_ticks()
        000043bc e8 4f 40 f9     ldr        x8,[sp, #0x98]
        000043c0 08 01 40 b9     ldr        w8,[x8]=>DAT_20f100158
        000043c4 73 00 00 90     adrp       x19,0x10000
        000043c8 73 22 40 f9     ldr        x19,[x19, #offset ->_gWidth]                     = 00018028
        000043cc f4 c3 00 32     orr        w20,wzr,#0x1010101
        000043d0 f5 c3 06 91     add        x21,sp,#0x1b0
        000043d4 88 f2 07 36     tbz        w8,#0x0,LAB_00004224
                             LAB_000043d8                                    XREF[1]:     000043b4(j)  
        000043d8 e0 53 00 f9     str        x0,[sp, #0xa0]
        000043dc e8 83 4a 39     ldrb       w8,[sp, #0x2a0]
        000043e0 e8 38 01 37     tbnz       w8,#0x0,LAB_00006afc
        000043e4 e8 9b 42 b9     ldr        w8,[sp, #0x298]
        000043e8 0a 05 00 71     subs       w10,w8,#0x1
        000043ec 0a 4a 00 54     b.ge       LAB_00004d2c
        000043f0 e8 33 40 f9     ldr        x8,[sp, #0x60]
        000043f4 08 01 40 b9     ldr        w8,[x8]=>DAT_20f1002d0
        000043f8 08 0c 00 37     tbnz       w8,#0x0,LAB_00004578
        000043fc e8 83 42 b9     ldr        w8,[sp, #0x280]
        00004400 ec 87 42 b9     ldr        w12,[sp, #0x284]
        00004404 e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        00004408 ea 7b 82 b9     ldrsw      x10,[sp, #0x278]
        0000440c 29 05 40 92     and        x9,x9,#0x3
        00004410 eb ff ff 90     adrp       x11,0x0
        00004414 6b b1 1b 91     add        x11,x11,#0x6ec
        00004418 6a 0d 0a 8b     add        x10,x11,x10, LSL #0x3
        0000441c 49 79 69 78     ldrh       w9,[x10, x9, LSL #0x1]
        00004420 08 05 00 51     sub        w8,w8,#0x1
        00004424 2a 7d 0f 53     lsr        w10,w9,#0xf
        00004428 4a 01 00 52     eor        w10,w10,#0x1
        0000442c 4b 75 1e 53     lsl        w11,w10,#0x2
        00004430 3f 01 12 72     tst        w9,#0x4000
        00004434 6a 01 8a 1a     csel       w10,w11,w10,eq
        00004438 5f 09 00 71     cmp        w10,#0x2
        0000443c 4d 00 80 52     mov        w13,#0x2
        00004440 4b 31 8d 1a     csel       w11,w10,w13,cc
        00004444 3f 01 13 72     tst        w9,#0x2000
        00004448 4a 01 8b 1a     csel       w10,w10,w11,eq
        0000444c 5f 0d 00 71     cmp        w10,#0x3
        00004450 6e 00 80 52     mov        w14,#0x3
        00004454 4b 31 8e 1a     csel       w11,w10,w14,cc
        00004458 3f 01 14 72     tst        w9,#0x1000
        0000445c 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004460 3f 01 15 72     tst        w9,#0x800
        00004464 4a 01 9f 1a     csel       w10,w10,wzr,eq
        00004468 5f 01 00 71     cmp        w10,#0x0
        0000446c eb 07 9f 1a     cset       w11,ne
        00004470 3f 01 16 72     tst        w9,#0x400
        00004474 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004478 5f 09 00 71     cmp        w10,#0x2
        0000447c 4b 31 8d 1a     csel       w11,w10,w13,cc
        00004480 3f 01 17 72     tst        w9,#0x200
        00004484 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004488 5f 0d 00 71     cmp        w10,#0x3
        0000448c 4b 31 8e 1a     csel       w11,w10,w14,cc
        00004490 3f 01 18 72     tst        w9,#0x100
        00004494 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004498 3f 01 19 72     tst        w9,#0x80
        0000449c 4a 01 9f 1a     csel       w10,w10,wzr,eq
        000044a0 5f 01 00 71     cmp        w10,#0x0
        000044a4 eb 07 9f 1a     cset       w11,ne
        000044a8 3f 01 1a 72     tst        w9,#0x40
        000044ac 4a 01 8b 1a     csel       w10,w10,w11,eq
        000044b0 5f 09 00 71     cmp        w10,#0x2
        000044b4 4b 31 8d 1a     csel       w11,w10,w13,cc
        000044b8 3f 01 1b 72     tst        w9,#0x20
        000044bc 4a 01 8b 1a     csel       w10,w10,w11,eq
        000044c0 5f 0d 00 71     cmp        w10,#0x3
        000044c4 4b 31 8e 1a     csel       w11,w10,w14,cc
        000044c8 3f 01 1c 72     tst        w9,#0x10
        000044cc 4a 01 8b 1a     csel       w10,w10,w11,eq
        000044d0 3f 01 1d 72     tst        w9,#0x8
        000044d4 4a 01 9f 1a     csel       w10,w10,wzr,eq
        000044d8 5f 01 00 71     cmp        w10,#0x0
        000044dc eb 07 9f 1a     cset       w11,ne
        000044e0 3f 01 1e 72     tst        w9,#0x4
        000044e4 4a 01 8b 1a     csel       w10,w10,w11,eq
        000044e8 5f 09 00 71     cmp        w10,#0x2
        000044ec 4b 31 8d 1a     csel       w11,w10,w13,cc
        000044f0 3f 01 1f 72     tst        w9,#0x2
        000044f4 4a 01 8b 1a     csel       w10,w10,w11,eq
        000044f8 5f 0d 00 71     cmp        w10,#0x3
        000044fc 4b 31 8e 1a     csel       w11,w10,w14,cc
        00004500 3f 01 00 72     tst        w9,#0x1
        00004504 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004508 5f 11 00 71     cmp        w10,#0x4
        0000450c ea 03 8a 1a     csel       w10,wzr,w10,eq
        00004510 0b 01 0a 4b     sub        w11,w8,w10
        00004514 9f 51 00 71     cmp        w12,#0x14
        00004518 4b 0f 00 54     b.lt       LAB_00004700
        0000451c 2a 00 80 52     mov        w10,#0x1
        00004520 69 40 78 37     tbnz       w9,#0xf,LAB_00004d2c
        00004524 2d 09 14 12     and        w13,w9,#0x7000
        00004528 2d 40 00 35     cbnz       w13,LAB_00004d2c
                             LAB_0000452c                                    XREF[2]:     00004710(j), 00004730(j)  
        0000452c 8a 05 00 11     add        w10,w12,#0x1
        00004530 5f 4d 00 71     cmp        w10,#0x13
        00004534 ad 13 00 54     b.le       LAB_000047a8
        00004538 3f 0d 18 72     tst        w9,#0xf00
        0000453c 61 3f 00 54     b.ne       LAB_00004d28
                             LAB_00004540                                    XREF[4]:     000047bc(j), 000047dc(j), 
                                                                                          000048e0(j), 000048f0(j)  
        00004540 8a 09 00 11     add        w10,w12,#0x2
        00004544 5f 4d 00 71     cmp        w10,#0x13
        00004548 2d 20 00 54     b.le       LAB_0000494c
        0000454c 3f 0d 1c 72     tst        w9,#0xf0
        00004550 c1 3e 00 54     b.ne       LAB_00004d28
                             LAB_00004554                                    XREF[2]:     0000495c(j), 0000497c(j)  
        00004554 8a 0d 00 11     add        w10,w12,#0x3
        00004558 5f 4d 00 71     cmp        w10,#0x13
        0000455c 6c 0c 00 54     b.gt       LAB_000046e8
        00004560 aa 2b f8 37     tbnz       w10,#0x1f,LAB_00004ad4
                             LAB_00004564                                    XREF[1]:     00004ad0(j)  
        00004564 ea 03 0a 2a     mov        w10,w10
        00004568 69 37 18 37     tbnz       w9,#0x3,LAB_00004c54
                             LAB_0000456c                                    XREF[1]:     00004c6c(j)  
        0000456c 29 3b 10 37     tbnz       w9,#0x2,LAB_00004cd0
                             LAB_00004570                                    XREF[1]:     00004cec(j)  
        00004570 49 31 08 37     tbnz       w9,#0x1,LAB_00004b98
        00004574 90 01 00 14     b          LAB_00004bb4
                             LAB_00004578                                    XREF[1]:     000043f8(j)  
        00004578 e8 3f 40 f9     ldr        x8,[sp, #0x78]
        0000457c 08 01 40 b9     ldr        w8,[x8]=>DAT_20f10005c
        00004580 88 3d 00 37     tbnz       w8,#0x0,LAB_00004d30
        00004584 e8 83 42 b9     ldr        w8,[sp, #0x280]
        00004588 ec 87 42 b9     ldr        w12,[sp, #0x284]
        0000458c e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        00004590 ea 7b 82 b9     ldrsw      x10,[sp, #0x278]
        00004594 29 05 40 92     and        x9,x9,#0x3
        00004598 eb ff ff 90     adrp       x11,0x0
        0000459c 6b b1 1b 91     add        x11,x11,#0x6ec
        000045a0 6a 0d 0a 8b     add        x10,x11,x10, LSL #0x3
        000045a4 49 79 69 78     ldrh       w9,[x10, x9, LSL #0x1]
        000045a8 08 05 00 11     add        w8,w8,#0x1
        000045ac 2a 7d 0f 53     lsr        w10,w9,#0xf
        000045b0 4a 01 00 52     eor        w10,w10,#0x1
        000045b4 4b 75 1e 53     lsl        w11,w10,#0x2
        000045b8 3f 01 12 72     tst        w9,#0x4000
        000045bc 6a 01 8a 1a     csel       w10,w11,w10,eq
        000045c0 5f 09 00 71     cmp        w10,#0x2
        000045c4 4d 00 80 52     mov        w13,#0x2
        000045c8 4b 31 8d 1a     csel       w11,w10,w13,cc
        000045cc 3f 01 13 72     tst        w9,#0x2000
        000045d0 4a 01 8b 1a     csel       w10,w10,w11,eq
        000045d4 5f 0d 00 71     cmp        w10,#0x3
        000045d8 6e 00 80 52     mov        w14,#0x3
        000045dc 4b 31 8e 1a     csel       w11,w10,w14,cc
        000045e0 3f 01 14 72     tst        w9,#0x1000
        000045e4 4a 01 8b 1a     csel       w10,w10,w11,eq
        000045e8 3f 01 15 72     tst        w9,#0x800
        000045ec 4a 01 9f 1a     csel       w10,w10,wzr,eq
        000045f0 5f 01 00 71     cmp        w10,#0x0
        000045f4 eb 07 9f 1a     cset       w11,ne
        000045f8 3f 01 16 72     tst        w9,#0x400
        000045fc 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004600 5f 09 00 71     cmp        w10,#0x2
        00004604 4b 31 8d 1a     csel       w11,w10,w13,cc
        00004608 3f 01 17 72     tst        w9,#0x200
        0000460c 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004610 5f 0d 00 71     cmp        w10,#0x3
        00004614 4b 31 8e 1a     csel       w11,w10,w14,cc
        00004618 3f 01 18 72     tst        w9,#0x100
        0000461c 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004620 3f 01 19 72     tst        w9,#0x80
        00004624 4a 01 9f 1a     csel       w10,w10,wzr,eq
        00004628 5f 01 00 71     cmp        w10,#0x0
        0000462c eb 07 9f 1a     cset       w11,ne
        00004630 3f 01 1a 72     tst        w9,#0x40
        00004634 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004638 5f 09 00 71     cmp        w10,#0x2
        0000463c 4b 31 8d 1a     csel       w11,w10,w13,cc
        00004640 3f 01 1b 72     tst        w9,#0x20
        00004644 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004648 5f 0d 00 71     cmp        w10,#0x3
        0000464c 4b 31 8e 1a     csel       w11,w10,w14,cc
        00004650 3f 01 1c 72     tst        w9,#0x10
        00004654 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004658 3f 01 1d 72     tst        w9,#0x8
        0000465c 4a 01 9f 1a     csel       w10,w10,wzr,eq
        00004660 5f 01 00 71     cmp        w10,#0x0
        00004664 eb 07 9f 1a     cset       w11,ne
        00004668 3f 01 1e 72     tst        w9,#0x4
        0000466c 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004670 5f 09 00 71     cmp        w10,#0x2
        00004674 4b 31 8d 1a     csel       w11,w10,w13,cc
        00004678 3f 01 1f 72     tst        w9,#0x2
        0000467c 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004680 5f 0d 00 71     cmp        w10,#0x3
        00004684 4b 31 8e 1a     csel       w11,w10,w14,cc
        00004688 3f 01 00 72     tst        w9,#0x1
        0000468c 4a 01 8b 1a     csel       w10,w10,w11,eq
        00004690 5f 11 00 71     cmp        w10,#0x4
        00004694 ea 03 8a 1a     csel       w10,wzr,w10,eq
        00004698 0b 01 0a 4b     sub        w11,w8,w10
        0000469c 9f 51 00 71     cmp        w12,#0x14
        000046a0 ab 04 00 54     b.lt       LAB_00004734
        000046a4 2a 00 80 52     mov        w10,#0x1
        000046a8 29 34 78 37     tbnz       w9,#0xf,LAB_00004d2c
        000046ac 2d 09 14 12     and        w13,w9,#0x7000
        000046b0 ed 33 00 35     cbnz       w13,LAB_00004d2c
                             LAB_000046b4                                    XREF[2]:     00004744(j), 00004764(j)  
        000046b4 8a 05 00 11     add        w10,w12,#0x1
        000046b8 5f 4d 00 71     cmp        w10,#0x13
        000046bc 0d 0d 00 54     b.le       LAB_0000485c
        000046c0 3f 0d 18 72     tst        w9,#0xf00
        000046c4 21 33 00 54     b.ne       LAB_00004d28
                             LAB_000046c8                                    XREF[4]:     00004870(j), 00004890(j), 
                                                                                          000049cc(j), 000049dc(j)  
        000046c8 8a 09 00 11     add        w10,w12,#0x2
        000046cc 5f 4d 00 71     cmp        w10,#0x13
        000046d0 6d 1a 00 54     b.le       LAB_00004a1c
        000046d4 3f 0d 1c 72     tst        w9,#0xf0
        000046d8 81 32 00 54     b.ne       LAB_00004d28
                             LAB_000046dc                                    XREF[2]:     00004a2c(j), 00004a4c(j)  
        000046dc 8a 0d 00 11     add        w10,w12,#0x3
        000046e0 5f 4d 00 71     cmp        w10,#0x13
        000046e4 0d 25 00 54     b.le       LAB_00004b84
                             LAB_000046e8                                    XREF[1]:     0000455c(j)  
        000046e8 3f 0d 00 72     tst        w9,#0xf
        000046ec e1 31 00 54     b.ne       LAB_00004d28
                             LAB_000046f0                                    XREF[5]:     00004b04(j), 00004bb4(j), 
                                                                                          00004bd4(j), 00004cbc(j), 
                                                                                          00004ccc(j)  
        000046f0 e8 83 02 b9     str        w8,[sp, #0x280]
        000046f4 2a 00 80 52     mov        w10,#0x1
        000046f8 ea 8f 0a 39     strb       w10,[sp, #0x2a3]
        000046fc 8c 01 00 14     b          LAB_00004d2c
                             LAB_00004700                                    XREF[1]:     00004518(j)  
        00004700 4c 03 f8 37     tbnz       w12,#0x1f,LAB_00004768
        00004704 e9 06 78 37     tbnz       w9,#0xf,LAB_000047e0
                             LAB_00004708                                    XREF[1]:     000047f8(j)  
        00004708 a9 07 70 37     tbnz       w9,#0xe,LAB_000047fc
                             LAB_0000470c                                    XREF[1]:     00004818(j)  
        0000470c 49 0c 68 37     tbnz       w9,#0xd,LAB_00004894
                             LAB_00004710                                    XREF[1]:     000048b0(j)  
        00004710 e9 f0 67 36     tbz        w9,#0xc,LAB_0000452c
        00004714 6a 0d 00 11     add        w10,w11,#0x3
        00004718 5f 25 00 71     cmp        w10,#0x9
        0000471c 68 30 00 54     b.hi       LAB_00004d28
        00004720 4d 01 80 52     mov        w13,#0xa
        00004724 8d 55 ad 9b     umaddl     x13,w12,w13,x21
        00004728 aa 49 6a 38     ldrb       w10,[x13, w10, UXTW ]
        0000472c ea 2f 00 35     cbnz       w10,LAB_00004d28
        00004730 7f ff ff 17     b          LAB_0000452c
                             LAB_00004734                                    XREF[1]:     000046a0(j)  
        00004734 4c 07 f8 37     tbnz       w12,#0x1f,LAB_0000481c
        00004738 e9 0d 78 37     tbnz       w9,#0xf,LAB_000048f4
                             LAB_0000473c                                    XREF[1]:     0000490c(j)  
        0000473c a9 0e 70 37     tbnz       w9,#0xe,LAB_00004910
                             LAB_00004740                                    XREF[1]:     0000492c(j)  
        00004740 09 12 68 37     tbnz       w9,#0xd,LAB_00004980
                             LAB_00004744                                    XREF[1]:     0000499c(j)  
        00004744 89 fb 67 36     tbz        w9,#0xc,LAB_000046b4
        00004748 6a 0d 00 11     add        w10,w11,#0x3
        0000474c 5f 25 00 71     cmp        w10,#0x9
        00004750 c8 2e 00 54     b.hi       LAB_00004d28
        00004754 4d 01 80 52     mov        w13,#0xa
        00004758 8d 55 ad 9b     umaddl     x13,w12,w13,x21
        0000475c aa 49 6a 38     ldrb       w10,[x13, w10, UXTW ]
        00004760 4a 2e 00 35     cbnz       w10,LAB_00004d28
        00004764 d4 ff ff 17     b          LAB_000046b4
                             LAB_00004768                                    XREF[1]:     00004700(j)  
        00004768 69 00 78 36     tbz        w9,#0xf,LAB_00004774
        0000476c 7f 25 00 71     cmp        w11,#0x9
        00004770 c8 2d 00 54     b.hi       LAB_00004d28
                             LAB_00004774                                    XREF[1]:     00004768(j)  
        00004774 89 00 70 36     tbz        w9,#0xe,LAB_00004784
        00004778 6a 25 00 51     sub        w10,w11,#0x9
        0000477c 5f 29 00 31     cmn        w10,#0xa
        00004780 43 2d 00 54     b.cc       LAB_00004d28
                             LAB_00004784                                    XREF[1]:     00004774(j)  
        00004784 89 00 68 36     tbz        w9,#0xd,LAB_00004794
        00004788 6a 21 00 51     sub        w10,w11,#0x8
        0000478c 5f 29 00 31     cmn        w10,#0xa
        00004790 c3 2c 00 54     b.cc       LAB_00004d28
                             LAB_00004794                                    XREF[1]:     00004784(j)  
        00004794 89 00 60 36     tbz        w9,#0xc,LAB_000047a4
        00004798 6a 1d 00 51     sub        w10,w11,#0x7
        0000479c 5f 29 00 31     cmn        w10,#0xa
        000047a0 43 2c 00 54     b.cc       LAB_00004d28
                             LAB_000047a4                                    XREF[1]:     00004794(j)  
        000047a4 8a 05 00 11     add        w10,w12,#0x1
                             LAB_000047a8                                    XREF[1]:     00004534(j)  
        000047a8 6a 08 f8 37     tbnz       w10,#0x1f,LAB_000048b4
        000047ac ea 03 0a 2a     mov        w10,w10
        000047b0 09 0c 58 37     tbnz       w9,#0xb,LAB_00004930
                             LAB_000047b4                                    XREF[1]:     00004948(j)  
        000047b4 69 11 50 37     tbnz       w9,#0xa,LAB_000049e0
                             LAB_000047b8                                    XREF[1]:     000049fc(j)  
        000047b8 c9 14 48 37     tbnz       w9,#0x9,LAB_00004a50
                             LAB_000047bc                                    XREF[1]:     00004a6c(j)  
        000047bc 29 ec 47 36     tbz        w9,#0x8,LAB_00004540
        000047c0 6d 0d 00 11     add        w13,w11,#0x3
        000047c4 bf 25 00 71     cmp        w13,#0x9
        000047c8 08 2b 00 54     b.hi       LAB_00004d28
        000047cc 4e 01 80 52     mov        w14,#0xa
        000047d0 4a 55 ae 9b     umaddl     x10,w10,w14,x21
        000047d4 4a 49 6d 38     ldrb       w10,[x10, w13, UXTW ]
        000047d8 8a 2a 00 35     cbnz       w10,LAB_00004d28
        000047dc 59 ff ff 17     b          LAB_00004540
                             LAB_000047e0                                    XREF[1]:     00004704(j)  
        000047e0 7f 25 00 71     cmp        w11,#0x9
        000047e4 28 2a 00 54     b.hi       LAB_00004d28
        000047e8 4a 01 80 52     mov        w10,#0xa
        000047ec 8a 55 aa 9b     umaddl     x10,w12,w10,x21
        000047f0 4a 49 6b 38     ldrb       w10,[x10, w11, UXTW ]
        000047f4 aa 29 00 35     cbnz       w10,LAB_00004d28
        000047f8 c4 ff ff 17     b          LAB_00004708
                             LAB_000047fc                                    XREF[1]:     00004708(j)  
        000047fc 6a 05 00 11     add        w10,w11,#0x1
        00004800 5f 25 00 71     cmp        w10,#0x9
        00004804 28 29 00 54     b.hi       LAB_00004d28
        00004808 4d 01 80 52     mov        w13,#0xa
        0000480c 8d 55 ad 9b     umaddl     x13,w12,w13,x21
        00004810 aa 49 6a 38     ldrb       w10,[x13, w10, UXTW ]
        00004814 aa 28 00 35     cbnz       w10,LAB_00004d28
        00004818 bd ff ff 17     b          LAB_0000470c
                             LAB_0000481c                                    XREF[1]:     00004734(j)  
        0000481c 69 00 78 36     tbz        w9,#0xf,LAB_00004828
        00004820 7f 25 00 71     cmp        w11,#0x9
        00004824 28 28 00 54     b.hi       LAB_00004d28
                             LAB_00004828                                    XREF[1]:     0000481c(j)  
        00004828 89 00 70 36     tbz        w9,#0xe,LAB_00004838
        0000482c 6a 25 00 51     sub        w10,w11,#0x9
        00004830 5f 29 00 31     cmn        w10,#0xa
        00004834 a3 27 00 54     b.cc       LAB_00004d28
                             LAB_00004838                                    XREF[1]:     00004828(j)  
        00004838 89 00 68 36     tbz        w9,#0xd,LAB_00004848
        0000483c 6a 21 00 51     sub        w10,w11,#0x8
        00004840 5f 29 00 31     cmn        w10,#0xa
        00004844 23 27 00 54     b.cc       LAB_00004d28
                             LAB_00004848                                    XREF[1]:     00004838(j)  
        00004848 89 00 60 36     tbz        w9,#0xc,LAB_00004858
        0000484c 6a 1d 00 51     sub        w10,w11,#0x7
        00004850 5f 29 00 31     cmn        w10,#0xa
        00004854 a3 26 00 54     b.cc       LAB_00004d28
                             LAB_00004858                                    XREF[1]:     00004848(j)  
        00004858 8a 05 00 11     add        w10,w12,#0x1
                             LAB_0000485c                                    XREF[1]:     000046bc(j)  
        0000485c 2a 0a f8 37     tbnz       w10,#0x1f,LAB_000049a0
        00004860 ea 03 0a 2a     mov        w10,w10
        00004864 e9 0c 58 37     tbnz       w9,#0xb,LAB_00004a00
                             LAB_00004868                                    XREF[1]:     00004a18(j)  
        00004868 49 10 50 37     tbnz       w9,#0xa,LAB_00004a70
                             LAB_0000486c                                    XREF[1]:     00004a8c(j)  
        0000486c c9 15 48 37     tbnz       w9,#0x9,LAB_00004b24
                             LAB_00004870                                    XREF[1]:     00004b40(j)  
        00004870 c9 f2 47 36     tbz        w9,#0x8,LAB_000046c8
        00004874 6d 0d 00 11     add        w13,w11,#0x3
        00004878 bf 25 00 71     cmp        w13,#0x9
        0000487c 68 25 00 54     b.hi       LAB_00004d28
        00004880 4e 01 80 52     mov        w14,#0xa
        00004884 4a 55 ae 9b     umaddl     x10,w10,w14,x21
        00004888 4a 49 6d 38     ldrb       w10,[x10, w13, UXTW ]
        0000488c ea 24 00 35     cbnz       w10,LAB_00004d28
        00004890 8e ff ff 17     b          LAB_000046c8
                             LAB_00004894                                    XREF[1]:     0000470c(j)  
        00004894 6a 09 00 11     add        w10,w11,#0x2
        00004898 5f 25 00 71     cmp        w10,#0x9
        0000489c 68 24 00 54     b.hi       LAB_00004d28
        000048a0 4d 01 80 52     mov        w13,#0xa
        000048a4 8d 55 ad 9b     umaddl     x13,w12,w13,x21
        000048a8 aa 49 6a 38     ldrb       w10,[x13, w10, UXTW ]
        000048ac ea 23 00 35     cbnz       w10,LAB_00004d28
        000048b0 98 ff ff 17     b          LAB_00004710
                             LAB_000048b4                                    XREF[1]:     000047a8(j)  
        000048b4 69 00 58 36     tbz        w9,#0xb,LAB_000048c0
        000048b8 7f 25 00 71     cmp        w11,#0x9
        000048bc 68 23 00 54     b.hi       LAB_00004d28
                             LAB_000048c0                                    XREF[1]:     000048b4(j)  
        000048c0 89 00 50 36     tbz        w9,#0xa,LAB_000048d0
        000048c4 6a 25 00 51     sub        w10,w11,#0x9
        000048c8 5f 29 00 31     cmn        w10,#0xa
        000048cc e3 22 00 54     b.cc       LAB_00004d28
                             LAB_000048d0                                    XREF[1]:     000048c0(j)  
        000048d0 89 00 48 36     tbz        w9,#0x9,LAB_000048e0
        000048d4 6a 21 00 51     sub        w10,w11,#0x8
        000048d8 5f 29 00 31     cmn        w10,#0xa
        000048dc 63 22 00 54     b.cc       LAB_00004d28
                             LAB_000048e0                                    XREF[1]:     000048d0(j)  
        000048e0 09 e3 47 36     tbz        w9,#0x8,LAB_00004540
        000048e4 6a 1d 00 51     sub        w10,w11,#0x7
        000048e8 5f 29 00 31     cmn        w10,#0xa
        000048ec e3 21 00 54     b.cc       LAB_00004d28
        000048f0 14 ff ff 17     b          LAB_00004540
                             LAB_000048f4                                    XREF[1]:     00004738(j)  
        000048f4 7f 25 00 71     cmp        w11,#0x9
        000048f8 88 21 00 54     b.hi       LAB_00004d28
        000048fc 4a 01 80 52     mov        w10,#0xa
        00004900 8a 55 aa 9b     umaddl     x10,w12,w10,x21
        00004904 4a 49 6b 38     ldrb       w10,[x10, w11, UXTW ]
        00004908 0a 21 00 35     cbnz       w10,LAB_00004d28
        0000490c 8c ff ff 17     b          LAB_0000473c
                             LAB_00004910                                    XREF[1]:     0000473c(j)  
        00004910 6a 05 00 11     add        w10,w11,#0x1
        00004914 5f 25 00 71     cmp        w10,#0x9
        00004918 88 20 00 54     b.hi       LAB_00004d28
        0000491c 4d 01 80 52     mov        w13,#0xa
        00004920 8d 55 ad 9b     umaddl     x13,w12,w13,x21
        00004924 aa 49 6a 38     ldrb       w10,[x13, w10, UXTW ]
        00004928 0a 20 00 35     cbnz       w10,LAB_00004d28
        0000492c 85 ff ff 17     b          LAB_00004740
                             LAB_00004930                                    XREF[1]:     000047b0(j)  
        00004930 7f 25 00 71     cmp        w11,#0x9
        00004934 a8 1f 00 54     b.hi       LAB_00004d28
        00004938 4d 01 80 52     mov        w13,#0xa
        0000493c 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004940 ad 49 6b 38     ldrb       w13,[x13, w11, UXTW ]
        00004944 2d 1f 00 35     cbnz       w13,LAB_00004d28
        00004948 9b ff ff 17     b          LAB_000047b4
                             LAB_0000494c                                    XREF[1]:     00004548(j)  
        0000494c 2a 0a f8 37     tbnz       w10,#0x1f,LAB_00004a90
        00004950 c9 0d 38 37     tbnz       w9,#0x7,LAB_00004b08
                             LAB_00004954                                    XREF[1]:     00004b20(j)  
        00004954 29 14 30 37     tbnz       w9,#0x6,LAB_00004bd8
                             LAB_00004958                                    XREF[1]:     00004bf4(j)  
        00004958 e9 15 28 37     tbnz       w9,#0x5,LAB_00004c14
                             LAB_0000495c                                    XREF[1]:     00004c30(j)  
        0000495c c9 df 27 36     tbz        w9,#0x4,LAB_00004554
        00004960 6d 0d 00 11     add        w13,w11,#0x3
        00004964 bf 25 00 71     cmp        w13,#0x9
        00004968 08 1e 00 54     b.hi       LAB_00004d28
        0000496c 4e 01 80 52     mov        w14,#0xa
        00004970 4a 55 ae 9b     umaddl     x10,w10,w14,x21
        00004974 4a 49 6d 38     ldrb       w10,[x10, w13, UXTW ]
        00004978 8a 1d 00 35     cbnz       w10,LAB_00004d28
        0000497c f6 fe ff 17     b          LAB_00004554
                             LAB_00004980                                    XREF[1]:     00004740(j)  
        00004980 6a 09 00 11     add        w10,w11,#0x2
        00004984 5f 25 00 71     cmp        w10,#0x9
        00004988 08 1d 00 54     b.hi       LAB_00004d28
        0000498c 4d 01 80 52     mov        w13,#0xa
        00004990 8d 55 ad 9b     umaddl     x13,w12,w13,x21
        00004994 aa 49 6a 38     ldrb       w10,[x13, w10, UXTW ]
        00004998 8a 1c 00 35     cbnz       w10,LAB_00004d28
        0000499c 6a ff ff 17     b          LAB_00004744
                             LAB_000049a0                                    XREF[1]:     0000485c(j)  
        000049a0 69 00 58 36     tbz        w9,#0xb,LAB_000049ac
        000049a4 7f 25 00 71     cmp        w11,#0x9
        000049a8 08 1c 00 54     b.hi       LAB_00004d28
                             LAB_000049ac                                    XREF[1]:     000049a0(j)  
        000049ac 89 00 50 36     tbz        w9,#0xa,LAB_000049bc
        000049b0 6a 25 00 51     sub        w10,w11,#0x9
        000049b4 5f 29 00 31     cmn        w10,#0xa
        000049b8 83 1b 00 54     b.cc       LAB_00004d28
                             LAB_000049bc                                    XREF[1]:     000049ac(j)  
        000049bc 89 00 48 36     tbz        w9,#0x9,LAB_000049cc
        000049c0 6a 21 00 51     sub        w10,w11,#0x8
        000049c4 5f 29 00 31     cmn        w10,#0xa
        000049c8 03 1b 00 54     b.cc       LAB_00004d28
                             LAB_000049cc                                    XREF[1]:     000049bc(j)  
        000049cc e9 e7 47 36     tbz        w9,#0x8,LAB_000046c8
        000049d0 6a 1d 00 51     sub        w10,w11,#0x7
        000049d4 5f 29 00 31     cmn        w10,#0xa
        000049d8 83 1a 00 54     b.cc       LAB_00004d28
        000049dc 3b ff ff 17     b          LAB_000046c8
                             LAB_000049e0                                    XREF[1]:     000047b4(j)  
        000049e0 6d 05 00 11     add        w13,w11,#0x1
        000049e4 bf 25 00 71     cmp        w13,#0x9
        000049e8 08 1a 00 54     b.hi       LAB_00004d28
        000049ec 4e 01 80 52     mov        w14,#0xa
        000049f0 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        000049f4 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        000049f8 8d 19 00 35     cbnz       w13,LAB_00004d28
        000049fc 6f ff ff 17     b          LAB_000047b8
                             LAB_00004a00                                    XREF[1]:     00004864(j)  
        00004a00 7f 25 00 71     cmp        w11,#0x9
        00004a04 28 19 00 54     b.hi       LAB_00004d28
        00004a08 4d 01 80 52     mov        w13,#0xa
        00004a0c 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004a10 ad 49 6b 38     ldrb       w13,[x13, w11, UXTW ]
        00004a14 ad 18 00 35     cbnz       w13,LAB_00004d28
        00004a18 94 ff ff 17     b          LAB_00004868
                             LAB_00004a1c                                    XREF[1]:     000046d0(j)  
        00004a1c 4a 09 f8 37     tbnz       w10,#0x1f,LAB_00004b44
        00004a20 c9 0e 38 37     tbnz       w9,#0x7,LAB_00004bf8
                             LAB_00004a24                                    XREF[1]:     00004c10(j)  
        00004a24 89 10 30 37     tbnz       w9,#0x6,LAB_00004c34
                             LAB_00004a28                                    XREF[1]:     00004c50(j)  
        00004a28 49 12 28 37     tbnz       w9,#0x5,LAB_00004c70
                             LAB_00004a2c                                    XREF[1]:     00004c8c(j)  
        00004a2c 89 e5 27 36     tbz        w9,#0x4,LAB_000046dc
        00004a30 6d 0d 00 11     add        w13,w11,#0x3
        00004a34 bf 25 00 71     cmp        w13,#0x9
        00004a38 88 17 00 54     b.hi       LAB_00004d28
        00004a3c 4e 01 80 52     mov        w14,#0xa
        00004a40 4a 55 ae 9b     umaddl     x10,w10,w14,x21
        00004a44 4a 49 6d 38     ldrb       w10,[x10, w13, UXTW ]
        00004a48 0a 17 00 35     cbnz       w10,LAB_00004d28
        00004a4c 24 ff ff 17     b          LAB_000046dc
                             LAB_00004a50                                    XREF[1]:     000047b8(j)  
        00004a50 6d 09 00 11     add        w13,w11,#0x2
        00004a54 bf 25 00 71     cmp        w13,#0x9
        00004a58 88 16 00 54     b.hi       LAB_00004d28
        00004a5c 4e 01 80 52     mov        w14,#0xa
        00004a60 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004a64 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004a68 0d 16 00 35     cbnz       w13,LAB_00004d28
        00004a6c 54 ff ff 17     b          LAB_000047bc
                             LAB_00004a70                                    XREF[1]:     00004868(j)  
        00004a70 6d 05 00 11     add        w13,w11,#0x1
        00004a74 bf 25 00 71     cmp        w13,#0x9
        00004a78 88 15 00 54     b.hi       LAB_00004d28
        00004a7c 4e 01 80 52     mov        w14,#0xa
        00004a80 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004a84 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004a88 0d 15 00 35     cbnz       w13,LAB_00004d28
        00004a8c 78 ff ff 17     b          LAB_0000486c
                             LAB_00004a90                                    XREF[1]:     0000494c(j)  
        00004a90 69 00 38 36     tbz        w9,#0x7,LAB_00004a9c
        00004a94 7f 25 00 71     cmp        w11,#0x9
        00004a98 88 14 00 54     b.hi       LAB_00004d28
                             LAB_00004a9c                                    XREF[1]:     00004a90(j)  
        00004a9c 89 00 30 36     tbz        w9,#0x6,LAB_00004aac
        00004aa0 6a 25 00 51     sub        w10,w11,#0x9
        00004aa4 5f 29 00 31     cmn        w10,#0xa
        00004aa8 03 14 00 54     b.cc       LAB_00004d28
                             LAB_00004aac                                    XREF[1]:     00004a9c(j)  
        00004aac 89 00 28 36     tbz        w9,#0x5,LAB_00004abc
        00004ab0 6a 21 00 51     sub        w10,w11,#0x8
        00004ab4 5f 29 00 31     cmn        w10,#0xa
        00004ab8 83 13 00 54     b.cc       LAB_00004d28
                             LAB_00004abc                                    XREF[1]:     00004aac(j)  
        00004abc 89 00 20 36     tbz        w9,#0x4,LAB_00004acc
        00004ac0 6a 1d 00 51     sub        w10,w11,#0x7
        00004ac4 5f 29 00 31     cmn        w10,#0xa
        00004ac8 03 13 00 54     b.cc       LAB_00004d28
                             LAB_00004acc                                    XREF[1]:     00004abc(j)  
        00004acc 8a 0d 00 11     add        w10,w12,#0x3
        00004ad0 aa d4 ff 36     tbz        w10,#0x1f,LAB_00004564
                             LAB_00004ad4                                    XREF[1]:     00004560(j)  
        00004ad4 69 00 18 36     tbz        w9,#0x3,LAB_00004ae0
        00004ad8 7f 25 00 71     cmp        w11,#0x9
        00004adc 68 12 00 54     b.hi       LAB_00004d28
                             LAB_00004ae0                                    XREF[1]:     00004ad4(j)  
        00004ae0 89 00 10 36     tbz        w9,#0x2,LAB_00004af0
        00004ae4 6a 25 00 51     sub        w10,w11,#0x9
        00004ae8 5f 29 00 31     cmn        w10,#0xa
        00004aec e3 11 00 54     b.cc       LAB_00004d28
                             LAB_00004af0                                    XREF[1]:     00004ae0(j)  
        00004af0 89 00 08 36     tbz        w9,#0x1,LAB_00004b00
        00004af4 6a 21 00 51     sub        w10,w11,#0x8
        00004af8 5f 29 00 31     cmn        w10,#0xa
        00004afc 63 11 00 54     b.cc       LAB_00004d28
                             LAB_00004b00                                    XREF[1]:     00004af0(j)  
        00004b00 09 0e 00 37     tbnz       w9,#0x0,LAB_00004cc0
        00004b04 fb fe ff 17     b          LAB_000046f0
                             LAB_00004b08                                    XREF[1]:     00004950(j)  
        00004b08 7f 25 00 71     cmp        w11,#0x9
        00004b0c e8 10 00 54     b.hi       LAB_00004d28
        00004b10 4d 01 80 52     mov        w13,#0xa
        00004b14 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004b18 ad 49 6b 38     ldrb       w13,[x13, w11, UXTW ]
        00004b1c 6d 10 00 35     cbnz       w13,LAB_00004d28
        00004b20 8d ff ff 17     b          LAB_00004954
                             LAB_00004b24                                    XREF[1]:     0000486c(j)  
        00004b24 6d 09 00 11     add        w13,w11,#0x2
        00004b28 bf 25 00 71     cmp        w13,#0x9
        00004b2c e8 0f 00 54     b.hi       LAB_00004d28
        00004b30 4e 01 80 52     mov        w14,#0xa
        00004b34 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004b38 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004b3c 6d 0f 00 35     cbnz       w13,LAB_00004d28
        00004b40 4c ff ff 17     b          LAB_00004870
                             LAB_00004b44                                    XREF[1]:     00004a1c(j)  
        00004b44 69 00 38 36     tbz        w9,#0x7,LAB_00004b50
        00004b48 7f 25 00 71     cmp        w11,#0x9
        00004b4c e8 0e 00 54     b.hi       LAB_00004d28
                             LAB_00004b50                                    XREF[1]:     00004b44(j)  
        00004b50 89 00 30 36     tbz        w9,#0x6,LAB_00004b60
        00004b54 6a 25 00 51     sub        w10,w11,#0x9
        00004b58 5f 29 00 31     cmn        w10,#0xa
        00004b5c 63 0e 00 54     b.cc       LAB_00004d28
                             LAB_00004b60                                    XREF[1]:     00004b50(j)  
        00004b60 89 00 28 36     tbz        w9,#0x5,LAB_00004b70
        00004b64 6a 21 00 51     sub        w10,w11,#0x8
        00004b68 5f 29 00 31     cmn        w10,#0xa
        00004b6c e3 0d 00 54     b.cc       LAB_00004d28
                             LAB_00004b70                                    XREF[1]:     00004b60(j)  
        00004b70 89 00 20 36     tbz        w9,#0x4,LAB_00004b80
        00004b74 6a 1d 00 51     sub        w10,w11,#0x7
        00004b78 5f 29 00 31     cmn        w10,#0xa
        00004b7c 63 0d 00 54     b.cc       LAB_00004d28
                             LAB_00004b80                                    XREF[1]:     00004b70(j)  
        00004b80 8a 0d 00 11     add        w10,w12,#0x3
                             LAB_00004b84                                    XREF[1]:     000046e4(j)  
        00004b84 6a 08 f8 37     tbnz       w10,#0x1f,LAB_00004c90
        00004b88 ea 03 0a 2a     mov        w10,w10
        00004b8c 29 0b 18 37     tbnz       w9,#0x3,LAB_00004cf0
                             LAB_00004b90                                    XREF[1]:     00004d08(j)  
        00004b90 e9 0b 10 37     tbnz       w9,#0x2,LAB_00004d0c
                             LAB_00004b94                                    XREF[1]:     00004d24(j)  
        00004b94 09 01 08 36     tbz        w9,#0x1,LAB_00004bb4
                             LAB_00004b98                                    XREF[1]:     00004570(j)  
        00004b98 6c 09 00 11     add        w12,w11,#0x2
        00004b9c 9f 25 00 71     cmp        w12,#0x9
        00004ba0 48 0c 00 54     b.hi       LAB_00004d28
        00004ba4 4d 01 80 52     mov        w13,#0xa
        00004ba8 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004bac ac 49 6c 38     ldrb       w12,[x13, w12, UXTW ]
        00004bb0 cc 0b 00 35     cbnz       w12,LAB_00004d28
                             LAB_00004bb4                                    XREF[2]:     00004574(j), 00004b94(j)  
        00004bb4 e9 d9 07 36     tbz        w9,#0x0,LAB_000046f0
        00004bb8 69 0d 00 11     add        w9,w11,#0x3
        00004bbc 3f 25 00 71     cmp        w9,#0x9
        00004bc0 48 0b 00 54     b.hi       LAB_00004d28
        00004bc4 4b 01 80 52     mov        w11,#0xa
        00004bc8 4a 55 ab 9b     umaddl     x10,w10,w11,x21
        00004bcc 49 49 69 38     ldrb       w9,[x10, w9, UXTW ]
        00004bd0 c9 0a 00 35     cbnz       w9,LAB_00004d28
        00004bd4 c7 fe ff 17     b          LAB_000046f0
                             LAB_00004bd8                                    XREF[1]:     00004954(j)  
        00004bd8 6d 05 00 11     add        w13,w11,#0x1
        00004bdc bf 25 00 71     cmp        w13,#0x9
        00004be0 48 0a 00 54     b.hi       LAB_00004d28
        00004be4 4e 01 80 52     mov        w14,#0xa
        00004be8 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004bec cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004bf0 cd 09 00 35     cbnz       w13,LAB_00004d28
        00004bf4 59 ff ff 17     b          LAB_00004958
                             LAB_00004bf8                                    XREF[1]:     00004a20(j)  
        00004bf8 7f 25 00 71     cmp        w11,#0x9
        00004bfc 68 09 00 54     b.hi       LAB_00004d28
        00004c00 4d 01 80 52     mov        w13,#0xa
        00004c04 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004c08 ad 49 6b 38     ldrb       w13,[x13, w11, UXTW ]
        00004c0c ed 08 00 35     cbnz       w13,LAB_00004d28
        00004c10 85 ff ff 17     b          LAB_00004a24
                             LAB_00004c14                                    XREF[1]:     00004958(j)  
        00004c14 6d 09 00 11     add        w13,w11,#0x2
        00004c18 bf 25 00 71     cmp        w13,#0x9
        00004c1c 68 08 00 54     b.hi       LAB_00004d28
        00004c20 4e 01 80 52     mov        w14,#0xa
        00004c24 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004c28 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004c2c ed 07 00 35     cbnz       w13,LAB_00004d28
        00004c30 4b ff ff 17     b          LAB_0000495c
                             LAB_00004c34                                    XREF[1]:     00004a24(j)  
        00004c34 6d 05 00 11     add        w13,w11,#0x1
        00004c38 bf 25 00 71     cmp        w13,#0x9
        00004c3c 68 07 00 54     b.hi       LAB_00004d28
        00004c40 4e 01 80 52     mov        w14,#0xa
        00004c44 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004c48 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004c4c ed 06 00 35     cbnz       w13,LAB_00004d28
        00004c50 76 ff ff 17     b          LAB_00004a28
                             LAB_00004c54                                    XREF[1]:     00004568(j)  
        00004c54 7f 25 00 71     cmp        w11,#0x9
        00004c58 88 06 00 54     b.hi       LAB_00004d28
        00004c5c 4c 01 80 52     mov        w12,#0xa
        00004c60 4c 55 ac 9b     umaddl     x12,w10,w12,x21
        00004c64 8c 49 6b 38     ldrb       w12,[x12, w11, UXTW ]
        00004c68 0c 06 00 35     cbnz       w12,LAB_00004d28
        00004c6c 40 fe ff 17     b          LAB_0000456c
                             LAB_00004c70                                    XREF[1]:     00004a28(j)  
        00004c70 6d 09 00 11     add        w13,w11,#0x2
        00004c74 bf 25 00 71     cmp        w13,#0x9
        00004c78 88 05 00 54     b.hi       LAB_00004d28
        00004c7c 4e 01 80 52     mov        w14,#0xa
        00004c80 4e 55 ae 9b     umaddl     x14,w10,w14,x21
        00004c84 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00004c88 0d 05 00 35     cbnz       w13,LAB_00004d28
        00004c8c 68 ff ff 17     b          LAB_00004a2c
                             LAB_00004c90                                    XREF[1]:     00004b84(j)  
        00004c90 69 00 18 36     tbz        w9,#0x3,LAB_00004c9c
        00004c94 7f 25 00 71     cmp        w11,#0x9
        00004c98 88 04 00 54     b.hi       LAB_00004d28
                             LAB_00004c9c                                    XREF[1]:     00004c90(j)  
        00004c9c 89 00 10 36     tbz        w9,#0x2,LAB_00004cac
        00004ca0 6a 25 00 51     sub        w10,w11,#0x9
        00004ca4 5f 29 00 31     cmn        w10,#0xa
        00004ca8 03 04 00 54     b.cc       LAB_00004d28
                             LAB_00004cac                                    XREF[1]:     00004c9c(j)  
        00004cac 89 00 08 36     tbz        w9,#0x1,LAB_00004cbc
        00004cb0 6a 21 00 51     sub        w10,w11,#0x8
        00004cb4 5f 29 00 31     cmn        w10,#0xa
        00004cb8 83 03 00 54     b.cc       LAB_00004d28
                             LAB_00004cbc                                    XREF[1]:     00004cac(j)  
        00004cbc a9 d1 07 36     tbz        w9,#0x0,LAB_000046f0
                             LAB_00004cc0                                    XREF[1]:     00004b00(j)  
        00004cc0 69 1d 00 51     sub        w9,w11,#0x7
        00004cc4 3f 29 00 31     cmn        w9,#0xa
        00004cc8 03 03 00 54     b.cc       LAB_00004d28
        00004ccc 89 fe ff 17     b          LAB_000046f0
                             LAB_00004cd0                                    XREF[1]:     0000456c(j)  
        00004cd0 6c 05 00 11     add        w12,w11,#0x1
        00004cd4 9f 25 00 71     cmp        w12,#0x9
        00004cd8 88 02 00 54     b.hi       LAB_00004d28
        00004cdc 4d 01 80 52     mov        w13,#0xa
        00004ce0 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004ce4 ac 49 6c 38     ldrb       w12,[x13, w12, UXTW ]
        00004ce8 0c 02 00 35     cbnz       w12,LAB_00004d28
        00004cec 21 fe ff 17     b          LAB_00004570
                             LAB_00004cf0                                    XREF[1]:     00004b8c(j)  
        00004cf0 7f 25 00 71     cmp        w11,#0x9
        00004cf4 a8 01 00 54     b.hi       LAB_00004d28
        00004cf8 4c 01 80 52     mov        w12,#0xa
        00004cfc 4c 55 ac 9b     umaddl     x12,w10,w12,x21
        00004d00 8c 49 6b 38     ldrb       w12,[x12, w11, UXTW ]
        00004d04 2c 01 00 35     cbnz       w12,LAB_00004d28
        00004d08 a2 ff ff 17     b          LAB_00004b90
                             LAB_00004d0c                                    XREF[1]:     00004b90(j)  
        00004d0c 6c 05 00 11     add        w12,w11,#0x1
        00004d10 9f 25 00 71     cmp        w12,#0x9
        00004d14 a8 00 00 54     b.hi       LAB_00004d28
        00004d18 4d 01 80 52     mov        w13,#0xa
        00004d1c 4d 55 ad 9b     umaddl     x13,w10,w13,x21
        00004d20 ac 49 6c 38     ldrb       w12,[x13, w12, UXTW ]
        00004d24 8c f3 ff 34     cbz        w12,LAB_00004b94
                             LAB_00004d28                                    XREF[20]:    0000453c(j), 00004550(j), 
                                                                                          000046c4(j), 000046d8(j), 
                                                                                          000046ec(j), 0000471c(j), 
                                                                                          0000472c(j), 00004750(j), 
                                                                                          00004760(j), 00004770(j), 
                                                                                          00004780(j), 00004790(j), 
                                                                                          000047a0(j), 000047c8(j), 
                                                                                          000047d8(j), 000047e4(j), 
                                                                                          000047f4(j), 00004804(j), 
                                                                                          00004814(j), 00004824(j), [more]
        00004d28 2a 00 80 52     mov        w10,#0x1
                             LAB_00004d2c                                    XREF[6]:     000043ec(j), 00004520(j), 
                                                                                          00004528(j), 000046a8(j), 
                                                                                          000046b0(j), 000046fc(j)  
        00004d2c ea 9b 02 b9     str        w10,[sp, #0x298]
                             LAB_00004d30                                    XREF[1]:     00004580(j)  
        00004d30 e8 9f 42 b9     ldr        w8,[sp, #0x29c]
        00004d34 08 05 00 71     subs       w8,w8,#0x1
        00004d38 6a 27 00 54     b.ge       LAB_00005224
        00004d3c e8 43 40 f9     ldr        x8,[sp, #0x80]
        00004d40 08 01 40 b9     ldr        w8,[x8]=>DAT_20f1002cc
        00004d44 28 27 00 37     tbnz       w8,#0x0,LAB_00005228
        00004d48 08 00 80 d2     mov        x8,#0x0
        00004d4c e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        00004d50 ec 7b 82 b9     ldrsw      x12,[sp, #0x278]
        00004d54 29 05 00 11     add        w9,w9,#0x1
        00004d58 29 05 00 12     and        w9,w9,#0x3
        00004d5c ea 83 42 b9     ldr        w10,[sp, #0x280]
        00004d60 eb 87 42 b9     ldr        w11,[sp, #0x284]
        00004d64 ed ff ff 90     adrp       x13,0x0
        00004d68 ad b1 1b 91     add        x13,x13,#0x6ec
        00004d6c ac 0d 0c 8b     add        x12,x13,x12, LSL #0x3
        00004d70 82 59 69 78     ldrh       w2,[x12, w9, UXTW #0x1]
        00004d74 51 3c 00 13     sxth       w17,w2
        00004d78 4c 3c 00 12     and        w12,w2,#0xffff
        00004d7c 4d 3c 0f 53     ubfx       w13,w2,#0xf,#0x1
        00004d80 ad 01 00 52     eor        w13,w13,#0x1
        00004d84 ae 75 1e 53     lsl        w14,w13,#0x2
        00004d88 5f 00 12 72     tst        w2,#0x4000
        00004d8c cd 01 8d 1a     csel       w13,w14,w13,eq
        00004d90 bf 09 00 71     cmp        w13,#0x2
        00004d94 4f 00 80 52     mov        w15,#0x2
        00004d98 ae 31 8f 1a     csel       w14,w13,w15,cc
        00004d9c 5f 00 13 72     tst        w2,#0x2000
        00004da0 ad 01 8e 1a     csel       w13,w13,w14,eq
        00004da4 bf 0d 00 71     cmp        w13,#0x3
        00004da8 70 00 80 52     mov        w16,#0x3
        00004dac ae 31 90 1a     csel       w14,w13,w16,cc
        00004db0 5f 00 14 72     tst        w2,#0x1000
        00004db4 ad 01 8e 1a     csel       w13,w13,w14,eq
        00004db8 5f 00 15 72     tst        w2,#0x800
        00004dbc ad 01 9f 1a     csel       w13,w13,wzr,eq
        00004dc0 bf 01 00 71     cmp        w13,#0x0
        00004dc4 ee 07 9f 1a     cset       w14,ne
        00004dc8 5f 00 16 72     tst        w2,#0x400
        00004dcc ad 01 8e 1a     csel       w13,w13,w14,eq
        00004dd0 bf 09 00 71     cmp        w13,#0x2
        00004dd4 ae 31 8f 1a     csel       w14,w13,w15,cc
        00004dd8 5f 00 17 72     tst        w2,#0x200
        00004ddc ad 01 8e 1a     csel       w13,w13,w14,eq
        00004de0 bf 0d 00 71     cmp        w13,#0x3
        00004de4 ae 31 90 1a     csel       w14,w13,w16,cc
        00004de8 5f 00 18 72     tst        w2,#0x100
        00004dec ad 01 8e 1a     csel       w13,w13,w14,eq
        00004df0 5f 00 19 72     tst        w2,#0x80
        00004df4 ad 01 9f 1a     csel       w13,w13,wzr,eq
        00004df8 bf 01 00 71     cmp        w13,#0x0
        00004dfc ee 07 9f 1a     cset       w14,ne
        00004e00 5f 00 1a 72     tst        w2,#0x40
        00004e04 ad 01 8e 1a     csel       w13,w13,w14,eq
        00004e08 bf 09 00 71     cmp        w13,#0x2
        00004e0c ae 31 8f 1a     csel       w14,w13,w15,cc
        00004e10 5f 00 1b 72     tst        w2,#0x20
        00004e14 ad 01 8e 1a     csel       w13,w13,w14,eq
        00004e18 bf 0d 00 71     cmp        w13,#0x3
        00004e1c ae 31 90 1a     csel       w14,w13,w16,cc
        00004e20 5f 00 1c 72     tst        w2,#0x10
        00004e24 ad 01 8e 1a     csel       w13,w13,w14,eq
        00004e28 5f 00 1d 72     tst        w2,#0x8
        00004e2c ad 01 9f 1a     csel       w13,w13,wzr,eq
        00004e30 bf 01 00 71     cmp        w13,#0x0
        00004e34 ee 07 9f 1a     cset       w14,ne
        00004e38 5f 00 1e 72     tst        w2,#0x4
        00004e3c ad 01 8e 1a     csel       w13,w13,w14,eq
        00004e40 bf 09 00 71     cmp        w13,#0x2
        00004e44 ae 31 8f 1a     csel       w14,w13,w15,cc
        00004e48 5f 00 1f 72     tst        w2,#0x2
        00004e4c ad 01 8e 1a     csel       w13,w13,w14,eq
        00004e50 bf 0d 00 71     cmp        w13,#0x3
        00004e54 ae 31 90 1a     csel       w14,w13,w16,cc
        00004e58 5f 00 00 72     tst        w2,#0x1
        00004e5c ad 01 8e 1a     csel       w13,w13,w14,eq
        00004e60 bf 11 00 71     cmp        w13,#0x4
        00004e64 ed 03 8d 1a     csel       w13,wzr,w13,eq
        00004e68 6e 05 00 11     add        w14,w11,#0x1
        00004e6c 6f 09 00 11     add        w15,w11,#0x2
        00004e70 70 0d 00 11     add        w16,w11,#0x3
        00004e74 5f 08 14 72     tst        w2,#0x7000
        00004e78 28 0a 40 7a     ccmp       w17,#0x0,#0x8,eq
        00004e7c f1 a7 9f 1a     cset       w17,lt
        00004e80 40 0c 18 12     and        w0,w2,#0xf00
        00004e84 41 0c 1c 12     and        w1,w2,#0xf0
        00004e88 42 0c 00 12     and        w2,w2,#0xf
        00004e8c 05 00 00 14     b          LAB_00004ea0
                             LAB_00004e90                                    XREF[1]:     00004ec4(j)  
        00004e90 60 02 00 34     cbz        w0,LAB_00004edc
                             LAB_00004e94                                    XREF[20]:    00004ebc(j), 00004ee4(j), 
                                                                                          00004ef0(j), 00004f14(j), 
                                                                                          00004f24(j), 00004f34(j), 
                                                                                          00004f44(j), 00004f54(j), 
                                                                                          00004f64(j), 00004f70(j), 
                                                                                          00004f80(j), 00004f90(j), 
                                                                                          00004fa0(j), 00004fb0(j), 
                                                                                          00004fc0(j), 00004fd0(j), 
                                                                                          00004fe0(j), 00004ff0(j), 
                                                                                          00005000(j), 0000500c(j), [more]
        00004e94 08 11 00 91     add        x8,x8,#0x4
        00004e98 1f 51 00 f1     cmp        x8,#0x14
        00004e9c 20 1c 00 54     b.eq       LAB_00005220
                             LAB_00004ea0                                    XREF[1]:     00004e8c(j)  
        00004ea0 e3 ff ff 90     adrp       x3,0x0
        00004ea4 63 90 1c 91     add        x3,x3,#0x724
        00004ea8 63 68 68 b8     ldr        w3,[x3, x8, LSL #0x0]=>DAT_00000724              = FFFFFFFFh
                                                                                             = 00000001h
                                                                                             = FFFFFFFEh
                                                                                             = 00000002h
                                                                                             = 02000000h
                                                                                             = 00060600h
        00004eac 63 00 0a 0b     add        w3,w3,w10
        00004eb0 64 00 0d 4b     sub        w4,w3,w13
        00004eb4 7f 51 00 71     cmp        w11,#0x14
        00004eb8 0b 02 00 54     b.lt       LAB_00004ef8
        00004ebc d1 fe 07 37     tbnz       w17,#0x0,LAB_00004e94
                             LAB_00004ec0                                    XREF[2]:     00004f08(j), 00004f28(j)  
        00004ec0 df 4d 00 71     cmp        w14,#0x13
        00004ec4 6c fe ff 54     b.gt       LAB_00004e90
                             LAB_00004ec8                                    XREF[2]:     00004f58(j), 00004f68(j)  
        00004ec8 0e 08 f8 37     tbnz       w14,#0x1f,LAB_00004fc8
        00004ecc ec 09 58 37     tbnz       w12,#0xb,LAB_00005008
                             LAB_00004ed0                                    XREF[1]:     00005020(j)  
        00004ed0 4c 0c 50 37     tbnz       w12,#0xa,LAB_00005058
                             LAB_00004ed4                                    XREF[1]:     00005074(j)  
        00004ed4 2c 0d 48 37     tbnz       w12,#0x9,LAB_00005078
                             LAB_00004ed8                                    XREF[1]:     00005094(j)  
        00004ed8 6c 12 40 37     tbnz       w12,#0x8,LAB_00005124
                             LAB_00004edc                                    XREF[4]:     00004e90(j), 00004ff4(j), 
                                                                                          00005004(j), 00005140(j)  
        00004edc ff 4d 00 71     cmp        w15,#0x13
        00004ee0 2d 0a 00 54     b.le       LAB_00005024
        00004ee4 81 fd ff 35     cbnz       w1,LAB_00004e94
                             LAB_00004ee8                                    XREF[2]:     00005034(j), 00005054(j)  
        00004ee8 1f 4e 00 71     cmp        w16,#0x13
        00004eec 4d 0f 00 54     b.le       LAB_000050d4
        00004ef0 22 fd ff 35     cbnz       w2,LAB_00004e94
        00004ef4 dd 01 00 14     b          LAB_00005668
                             LAB_00004ef8                                    XREF[1]:     00004eb8(j)  
        00004ef8 ab 01 f8 37     tbnz       w11,#0x1f,LAB_00004f2c
        00004efc 8c 03 78 37     tbnz       w12,#0xf,LAB_00004f6c
                             LAB_00004f00                                    XREF[1]:     00004f84(j)  
        00004f00 4c 04 70 37     tbnz       w12,#0xe,LAB_00004f88
                             LAB_00004f04                                    XREF[1]:     00004fa4(j)  
        00004f04 2c 05 68 37     tbnz       w12,#0xd,LAB_00004fa8
                             LAB_00004f08                                    XREF[1]:     00004fc4(j)  
        00004f08 cc fd 67 36     tbz        w12,#0xc,LAB_00004ec0
        00004f0c 85 0c 00 11     add        w5,w4,#0x3
        00004f10 bf 24 00 71     cmp        w5,#0x9
        00004f14 08 fc ff 54     b.hi       LAB_00004e94
        00004f18 46 01 80 52     mov        w6,#0xa
        00004f1c 66 55 a6 9b     umaddl     x6,w11,w6,x21
        00004f20 c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00004f24 85 fb ff 35     cbnz       w5,LAB_00004e94
        00004f28 e6 ff ff 17     b          LAB_00004ec0
                             LAB_00004f2c                                    XREF[1]:     00004ef8(j)  
        00004f2c 6c 00 78 36     tbz        w12,#0xf,LAB_00004f38
        00004f30 9f 24 00 71     cmp        w4,#0x9
        00004f34 08 fb ff 54     b.hi       LAB_00004e94
                             LAB_00004f38                                    XREF[1]:     00004f2c(j)  
        00004f38 8c 00 70 36     tbz        w12,#0xe,LAB_00004f48
        00004f3c 85 24 00 51     sub        w5,w4,#0x9
        00004f40 bf 28 00 31     cmn        w5,#0xa
        00004f44 83 fa ff 54     b.cc       LAB_00004e94
                             LAB_00004f48                                    XREF[1]:     00004f38(j)  
        00004f48 8c 00 68 36     tbz        w12,#0xd,LAB_00004f58
        00004f4c 85 20 00 51     sub        w5,w4,#0x8
        00004f50 bf 28 00 31     cmn        w5,#0xa
        00004f54 03 fa ff 54     b.cc       LAB_00004e94
                             LAB_00004f58                                    XREF[1]:     00004f48(j)  
        00004f58 8c fb 67 36     tbz        w12,#0xc,LAB_00004ec8
        00004f5c 85 1c 00 51     sub        w5,w4,#0x7
        00004f60 bf 28 00 31     cmn        w5,#0xa
        00004f64 83 f9 ff 54     b.cc       LAB_00004e94
        00004f68 d8 ff ff 17     b          LAB_00004ec8
                             LAB_00004f6c                                    XREF[1]:     00004efc(j)  
        00004f6c 9f 24 00 71     cmp        w4,#0x9
        00004f70 28 f9 ff 54     b.hi       LAB_00004e94
        00004f74 45 01 80 52     mov        w5,#0xa
        00004f78 65 55 a5 9b     umaddl     x5,w11,w5,x21
        00004f7c a5 48 64 38     ldrb       w5,[x5, w4, UXTW ]
        00004f80 a5 f8 ff 35     cbnz       w5,LAB_00004e94
        00004f84 df ff ff 17     b          LAB_00004f00
                             LAB_00004f88                                    XREF[1]:     00004f00(j)  
        00004f88 85 04 00 11     add        w5,w4,#0x1
        00004f8c bf 24 00 71     cmp        w5,#0x9
        00004f90 28 f8 ff 54     b.hi       LAB_00004e94
        00004f94 46 01 80 52     mov        w6,#0xa
        00004f98 66 55 a6 9b     umaddl     x6,w11,w6,x21
        00004f9c c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00004fa0 a5 f7 ff 35     cbnz       w5,LAB_00004e94
        00004fa4 d8 ff ff 17     b          LAB_00004f04
                             LAB_00004fa8                                    XREF[1]:     00004f04(j)  
        00004fa8 85 08 00 11     add        w5,w4,#0x2
        00004fac bf 24 00 71     cmp        w5,#0x9
        00004fb0 28 f7 ff 54     b.hi       LAB_00004e94
        00004fb4 46 01 80 52     mov        w6,#0xa
        00004fb8 66 55 a6 9b     umaddl     x6,w11,w6,x21
        00004fbc c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00004fc0 a5 f6 ff 35     cbnz       w5,LAB_00004e94
        00004fc4 d1 ff ff 17     b          LAB_00004f08
                             LAB_00004fc8                                    XREF[1]:     00004ec8(j)  
        00004fc8 6c 00 58 36     tbz        w12,#0xb,LAB_00004fd4
        00004fcc 9f 24 00 71     cmp        w4,#0x9
        00004fd0 28 f6 ff 54     b.hi       LAB_00004e94
                             LAB_00004fd4                                    XREF[1]:     00004fc8(j)  
        00004fd4 8c 00 50 36     tbz        w12,#0xa,LAB_00004fe4
        00004fd8 85 24 00 51     sub        w5,w4,#0x9
        00004fdc bf 28 00 31     cmn        w5,#0xa
        00004fe0 a3 f5 ff 54     b.cc       LAB_00004e94
                             LAB_00004fe4                                    XREF[1]:     00004fd4(j)  
        00004fe4 8c 00 48 36     tbz        w12,#0x9,LAB_00004ff4
        00004fe8 85 20 00 51     sub        w5,w4,#0x8
        00004fec bf 28 00 31     cmn        w5,#0xa
        00004ff0 23 f5 ff 54     b.cc       LAB_00004e94
                             LAB_00004ff4                                    XREF[1]:     00004fe4(j)  
        00004ff4 4c f7 47 36     tbz        w12,#0x8,LAB_00004edc
        00004ff8 85 1c 00 51     sub        w5,w4,#0x7
        00004ffc bf 28 00 31     cmn        w5,#0xa
        00005000 a3 f4 ff 54     b.cc       LAB_00004e94
        00005004 b6 ff ff 17     b          LAB_00004edc
                             LAB_00005008                                    XREF[1]:     00004ecc(j)  
        00005008 9f 24 00 71     cmp        w4,#0x9
        0000500c 48 f4 ff 54     b.hi       LAB_00004e94
        00005010 45 01 80 52     mov        w5,#0xa
        00005014 c5 55 a5 9b     umaddl     x5,w14,w5,x21
        00005018 a5 48 64 38     ldrb       w5,[x5, w4, UXTW ]
        0000501c c5 f3 ff 35     cbnz       w5,LAB_00004e94
        00005020 ac ff ff 17     b          LAB_00004ed0
                             LAB_00005024                                    XREF[1]:     00004ee0(j)  
        00005024 af 03 f8 37     tbnz       w15,#0x1f,LAB_00005098
        00005028 0c 07 38 37     tbnz       w12,#0x7,LAB_00005108
                             LAB_0000502c                                    XREF[1]:     00005120(j)  
        0000502c cc 08 30 37     tbnz       w12,#0x6,LAB_00005144
                             LAB_00005030                                    XREF[1]:     00005160(j)  
        00005030 ac 09 28 37     tbnz       w12,#0x5,LAB_00005164
                             LAB_00005034                                    XREF[1]:     00005180(j)  
        00005034 ac f5 27 36     tbz        w12,#0x4,LAB_00004ee8
        00005038 85 0c 00 11     add        w5,w4,#0x3
        0000503c bf 24 00 71     cmp        w5,#0x9
        00005040 a8 f2 ff 54     b.hi       LAB_00004e94
        00005044 46 01 80 52     mov        w6,#0xa
        00005048 e6 55 a6 9b     umaddl     x6,w15,w6,x21
        0000504c c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00005050 25 f2 ff 35     cbnz       w5,LAB_00004e94
        00005054 a5 ff ff 17     b          LAB_00004ee8
                             LAB_00005058                                    XREF[1]:     00004ed0(j)  
        00005058 85 04 00 11     add        w5,w4,#0x1
        0000505c bf 24 00 71     cmp        w5,#0x9
        00005060 a8 f1 ff 54     b.hi       LAB_00004e94
        00005064 46 01 80 52     mov        w6,#0xa
        00005068 c6 55 a6 9b     umaddl     x6,w14,w6,x21
        0000506c c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00005070 25 f1 ff 35     cbnz       w5,LAB_00004e94
        00005074 98 ff ff 17     b          LAB_00004ed4
                             LAB_00005078                                    XREF[1]:     00004ed4(j)  
        00005078 85 08 00 11     add        w5,w4,#0x2
        0000507c bf 24 00 71     cmp        w5,#0x9
        00005080 a8 f0 ff 54     b.hi       LAB_00004e94
        00005084 46 01 80 52     mov        w6,#0xa
        00005088 c6 55 a6 9b     umaddl     x6,w14,w6,x21
        0000508c c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00005090 25 f0 ff 35     cbnz       w5,LAB_00004e94
        00005094 91 ff ff 17     b          LAB_00004ed8
                             LAB_00005098                                    XREF[1]:     00005024(j)  
        00005098 6c 00 38 36     tbz        w12,#0x7,LAB_000050a4
        0000509c 9f 24 00 71     cmp        w4,#0x9
        000050a0 a8 ef ff 54     b.hi       LAB_00004e94
                             LAB_000050a4                                    XREF[1]:     00005098(j)  
        000050a4 8c 00 30 36     tbz        w12,#0x6,LAB_000050b4
        000050a8 85 24 00 51     sub        w5,w4,#0x9
        000050ac bf 28 00 31     cmn        w5,#0xa
        000050b0 23 ef ff 54     b.cc       LAB_00004e94
                             LAB_000050b4                                    XREF[1]:     000050a4(j)  
        000050b4 8c 00 28 36     tbz        w12,#0x5,LAB_000050c4
        000050b8 85 20 00 51     sub        w5,w4,#0x8
        000050bc bf 28 00 31     cmn        w5,#0xa
        000050c0 a3 ee ff 54     b.cc       LAB_00004e94
                             LAB_000050c4                                    XREF[1]:     000050b4(j)  
        000050c4 8c 00 20 36     tbz        w12,#0x4,LAB_000050d4
        000050c8 85 1c 00 51     sub        w5,w4,#0x7
        000050cc bf 28 00 31     cmn        w5,#0xa
        000050d0 23 ee ff 54     b.cc       LAB_00004e94
                             LAB_000050d4                                    XREF[2]:     00004eec(j), 000050c4(j)  
        000050d4 90 05 f8 37     tbnz       w16,#0x1f,LAB_00005184
        000050d8 6c 07 18 37     tbnz       w12,#0x3,LAB_000051c4
                             LAB_000050dc                                    XREF[1]:     000051dc(j)  
        000050dc 2c 08 10 37     tbnz       w12,#0x2,LAB_000051e0
                             LAB_000050e0                                    XREF[1]:     000051fc(j)  
        000050e0 0c 09 08 37     tbnz       w12,#0x1,LAB_00005200
                             LAB_000050e4                                    XREF[1]:     0000521c(j)  
        000050e4 2c 2c 00 36     tbz        w12,#0x0,LAB_00005668
        000050e8 84 0c 00 11     add        w4,w4,#0x3
        000050ec 9f 24 00 71     cmp        w4,#0x9
        000050f0 28 ed ff 54     b.hi       LAB_00004e94
        000050f4 45 01 80 52     mov        w5,#0xa
        000050f8 05 56 a5 9b     umaddl     x5,w16,w5,x21
        000050fc a4 48 64 38     ldrb       w4,[x5, w4, UXTW ]
        00005100 a4 ec ff 35     cbnz       w4,LAB_00004e94
        00005104 59 01 00 14     b          LAB_00005668
                             LAB_00005108                                    XREF[1]:     00005028(j)  
        00005108 9f 24 00 71     cmp        w4,#0x9
        0000510c 48 ec ff 54     b.hi       LAB_00004e94
        00005110 45 01 80 52     mov        w5,#0xa
        00005114 e5 55 a5 9b     umaddl     x5,w15,w5,x21
        00005118 a5 48 64 38     ldrb       w5,[x5, w4, UXTW ]
        0000511c c5 eb ff 35     cbnz       w5,LAB_00004e94
        00005120 c3 ff ff 17     b          LAB_0000502c
                             LAB_00005124                                    XREF[1]:     00004ed8(j)  
        00005124 85 0c 00 11     add        w5,w4,#0x3
        00005128 bf 24 00 71     cmp        w5,#0x9
        0000512c 48 eb ff 54     b.hi       LAB_00004e94
        00005130 46 01 80 52     mov        w6,#0xa
        00005134 c6 55 a6 9b     umaddl     x6,w14,w6,x21
        00005138 c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        0000513c c5 ea ff 35     cbnz       w5,LAB_00004e94
        00005140 67 ff ff 17     b          LAB_00004edc
                             LAB_00005144                                    XREF[1]:     0000502c(j)  
        00005144 85 04 00 11     add        w5,w4,#0x1
        00005148 bf 24 00 71     cmp        w5,#0x9
        0000514c 48 ea ff 54     b.hi       LAB_00004e94
        00005150 46 01 80 52     mov        w6,#0xa
        00005154 e6 55 a6 9b     umaddl     x6,w15,w6,x21
        00005158 c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        0000515c c5 e9 ff 35     cbnz       w5,LAB_00004e94
        00005160 b4 ff ff 17     b          LAB_00005030
                             LAB_00005164                                    XREF[1]:     00005030(j)  
        00005164 85 08 00 11     add        w5,w4,#0x2
        00005168 bf 24 00 71     cmp        w5,#0x9
        0000516c 48 e9 ff 54     b.hi       LAB_00004e94
        00005170 46 01 80 52     mov        w6,#0xa
        00005174 e6 55 a6 9b     umaddl     x6,w15,w6,x21
        00005178 c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        0000517c c5 e8 ff 35     cbnz       w5,LAB_00004e94
        00005180 ad ff ff 17     b          LAB_00005034
                             LAB_00005184                                    XREF[1]:     000050d4(j)  
        00005184 6c 00 18 36     tbz        w12,#0x3,LAB_00005190
        00005188 9f 24 00 71     cmp        w4,#0x9
        0000518c 48 e8 ff 54     b.hi       LAB_00004e94
                             LAB_00005190                                    XREF[1]:     00005184(j)  
        00005190 8c 00 10 36     tbz        w12,#0x2,LAB_000051a0
        00005194 85 24 00 51     sub        w5,w4,#0x9
        00005198 bf 28 00 31     cmn        w5,#0xa
        0000519c c3 e7 ff 54     b.cc       LAB_00004e94
                             LAB_000051a0                                    XREF[1]:     00005190(j)  
        000051a0 8c 00 08 36     tbz        w12,#0x1,LAB_000051b0
        000051a4 85 20 00 51     sub        w5,w4,#0x8
        000051a8 bf 28 00 31     cmn        w5,#0xa
        000051ac 43 e7 ff 54     b.cc       LAB_00004e94
                             LAB_000051b0                                    XREF[1]:     000051a0(j)  
        000051b0 cc 25 00 36     tbz        w12,#0x0,LAB_00005668
        000051b4 84 1c 00 51     sub        w4,w4,#0x7
        000051b8 9f 28 00 31     cmn        w4,#0xa
        000051bc c3 e6 ff 54     b.cc       LAB_00004e94
        000051c0 2a 01 00 14     b          LAB_00005668
                             LAB_000051c4                                    XREF[1]:     000050d8(j)  
        000051c4 9f 24 00 71     cmp        w4,#0x9
        000051c8 68 e6 ff 54     b.hi       LAB_00004e94
        000051cc 45 01 80 52     mov        w5,#0xa
        000051d0 05 56 a5 9b     umaddl     x5,w16,w5,x21
        000051d4 a5 48 64 38     ldrb       w5,[x5, w4, UXTW ]
        000051d8 e5 e5 ff 35     cbnz       w5,LAB_00004e94
        000051dc c0 ff ff 17     b          LAB_000050dc
                             LAB_000051e0                                    XREF[1]:     000050dc(j)  
        000051e0 85 04 00 11     add        w5,w4,#0x1
        000051e4 bf 24 00 71     cmp        w5,#0x9
        000051e8 68 e5 ff 54     b.hi       LAB_00004e94
        000051ec 46 01 80 52     mov        w6,#0xa
        000051f0 06 56 a6 9b     umaddl     x6,w16,w6,x21
        000051f4 c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        000051f8 e5 e4 ff 35     cbnz       w5,LAB_00004e94
        000051fc b9 ff ff 17     b          LAB_000050e0
                             LAB_00005200                                    XREF[1]:     000050e0(j)  
        00005200 85 08 00 11     add        w5,w4,#0x2
        00005204 bf 24 00 71     cmp        w5,#0x9
        00005208 68 e4 ff 54     b.hi       LAB_00004e94
        0000520c 46 01 80 52     mov        w6,#0xa
        00005210 06 56 a6 9b     umaddl     x6,w16,w6,x21
        00005214 c5 48 65 38     ldrb       w5,[x6, w5, UXTW ]
        00005218 e5 e3 ff 35     cbnz       w5,LAB_00004e94
        0000521c b2 ff ff 17     b          LAB_000050e4
                             LAB_00005220                                    XREF[1]:     00004e9c(j)  
        00005220 88 00 80 52     mov        w8,#0x4
                             LAB_00005224                                    XREF[2]:     00004d38(j), 0000567c(j)  
        00005224 e8 9f 02 b9     str        w8,[sp, #0x29c]
                             LAB_00005228                                    XREF[1]:     00004d44(j)  
        00005228 e8 93 42 b9     ldr        w8,[sp, #0x290]
        0000522c e9 97 42 b9     ldr        w9,[sp, #0x294]
        00005230 08 05 00 11     add        w8,w8,#0x1
        00005234 e8 93 02 b9     str        w8,[sp, #0x290]
        00005238 1f 01 09 6b     cmp        w8,w9
        0000523c 0b c6 00 54     b.lt       LAB_00006afc
        00005240 ff 93 02 b9     str        wzr,[sp, #0x290]
        00005244 e9 83 42 b9     ldr        w9,[sp, #0x280]
        00005248 ef 87 42 b9     ldr        w15,[sp, #0x284]
        0000524c ea 7f 42 b9     ldr        w10,[sp, #0x27c]
        00005250 eb 7b 82 b9     ldrsw      x11,[sp, #0x278]
        00005254 48 05 40 92     and        x8,x10,#0x3
        00005258 cc ff ff f0     adrp       x12,0x0
        0000525c 8c b1 1b 91     add        x12,x12,#0x6ec
        00005260 8c 0d 0b 8b     add        x12,x12,x11, LSL #0x3
        00005264 8d 79 68 78     ldrh       w13,[x12, x8, LSL #0x1]
        00005268 ec 05 00 11     add        w12,w15,#0x1
        0000526c a8 7d 0f 53     lsr        w8,w13,#0xf
        00005270 08 01 00 52     eor        w8,w8,#0x1
        00005274 0e 75 1e 53     lsl        w14,w8,#0x2
        00005278 bf 01 12 72     tst        w13,#0x4000
        0000527c c8 01 88 1a     csel       w8,w14,w8,eq
        00005280 1f 09 00 71     cmp        w8,#0x2
        00005284 50 00 80 52     mov        w16,#0x2
        00005288 0e 31 90 1a     csel       w14,w8,w16,cc
        0000528c bf 01 13 72     tst        w13,#0x2000
        00005290 08 01 8e 1a     csel       w8,w8,w14,eq
        00005294 1f 0d 00 71     cmp        w8,#0x3
        00005298 71 00 80 52     mov        w17,#0x3
        0000529c 0e 31 91 1a     csel       w14,w8,w17,cc
        000052a0 bf 01 14 72     tst        w13,#0x1000
        000052a4 08 01 8e 1a     csel       w8,w8,w14,eq
        000052a8 bf 01 15 72     tst        w13,#0x800
        000052ac 08 01 9f 1a     csel       w8,w8,wzr,eq
        000052b0 1f 01 00 71     cmp        w8,#0x0
        000052b4 ee 07 9f 1a     cset       w14,ne
        000052b8 bf 01 16 72     tst        w13,#0x400
        000052bc 08 01 8e 1a     csel       w8,w8,w14,eq
        000052c0 1f 09 00 71     cmp        w8,#0x2
        000052c4 0e 31 90 1a     csel       w14,w8,w16,cc
        000052c8 bf 01 17 72     tst        w13,#0x200
        000052cc 08 01 8e 1a     csel       w8,w8,w14,eq
        000052d0 1f 0d 00 71     cmp        w8,#0x3
        000052d4 0e 31 91 1a     csel       w14,w8,w17,cc
        000052d8 bf 01 18 72     tst        w13,#0x100
        000052dc 08 01 8e 1a     csel       w8,w8,w14,eq
        000052e0 bf 01 19 72     tst        w13,#0x80
        000052e4 08 01 9f 1a     csel       w8,w8,wzr,eq
        000052e8 1f 01 00 71     cmp        w8,#0x0
        000052ec ee 07 9f 1a     cset       w14,ne
        000052f0 bf 01 1a 72     tst        w13,#0x40
        000052f4 08 01 8e 1a     csel       w8,w8,w14,eq
        000052f8 1f 09 00 71     cmp        w8,#0x2
        000052fc 0e 31 90 1a     csel       w14,w8,w16,cc
        00005300 bf 01 1b 72     tst        w13,#0x20
        00005304 08 01 8e 1a     csel       w8,w8,w14,eq
        00005308 1f 0d 00 71     cmp        w8,#0x3
        0000530c 0e 31 91 1a     csel       w14,w8,w17,cc
        00005310 bf 01 1c 72     tst        w13,#0x10
        00005314 08 01 8e 1a     csel       w8,w8,w14,eq
        00005318 bf 01 1d 72     tst        w13,#0x8
        0000531c 08 01 9f 1a     csel       w8,w8,wzr,eq
        00005320 1f 01 00 71     cmp        w8,#0x0
        00005324 ee 07 9f 1a     cset       w14,ne
        00005328 bf 01 1e 72     tst        w13,#0x4
        0000532c 08 01 8e 1a     csel       w8,w8,w14,eq
        00005330 1f 09 00 71     cmp        w8,#0x2
        00005334 0e 31 90 1a     csel       w14,w8,w16,cc
        00005338 bf 01 1f 72     tst        w13,#0x2
        0000533c 08 01 8e 1a     csel       w8,w8,w14,eq
        00005340 1f 0d 00 71     cmp        w8,#0x3
        00005344 0e 31 91 1a     csel       w14,w8,w17,cc
        00005348 bf 01 00 72     tst        w13,#0x1
        0000534c 08 01 8e 1a     csel       w8,w8,w14,eq
        00005350 1f 11 00 71     cmp        w8,#0x4
        00005354 e8 03 88 1a     csel       w8,wzr,w8,eq
        00005358 2e 01 08 4b     sub        w14,w9,w8
        0000535c 9f 51 00 71     cmp        w12,#0x14
        00005360 eb 02 00 54     b.lt       LAB_000053bc
        00005364 ad 1d 78 37     tbnz       w13,#0xf,LAB_00005718
        00005368 b0 09 14 12     and        w16,w13,#0x7000
        0000536c 70 1d 00 35     cbnz       w16,LAB_00005718
                             LAB_00005370                                    XREF[2]:     000053cc(j), 000053ec(j)  
        00005370 f0 09 00 11     add        w16,w15,#0x2
        00005374 1f 4e 00 71     cmp        w16,#0x13
        00005378 cd 05 00 54     b.le       LAB_00005430
        0000537c bf 0d 18 72     tst        w13,#0xf00
        00005380 c1 1c 00 54     b.ne       LAB_00005718
                             LAB_00005384                                    XREF[4]:     00005444(j), 00005464(j), 
                                                                                          000054f0(j), 00005500(j)  
        00005384 f0 0d 00 11     add        w16,w15,#0x3
        00005388 1f 4e 00 71     cmp        w16,#0x13
        0000538c ad 0c 00 54     b.le       LAB_00005520
        00005390 bf 0d 1c 72     tst        w13,#0xf0
        00005394 21 1c 00 54     b.ne       LAB_00005718
                             LAB_00005398                                    XREF[2]:     00005530(j), 00005550(j)  
        00005398 ef 11 00 11     add        w15,w15,#0x4
        0000539c ff 4d 00 71     cmp        w15,#0x13
        000053a0 ad 11 00 54     b.le       LAB_000055d4
        000053a4 bf 0d 00 72     tst        w13,#0xf
        000053a8 81 1b 00 54     b.ne       LAB_00005718
                             LAB_000053ac                                    XREF[4]:     000055e8(j), 00005608(j), 
                                                                                          000056ac(j), 000056bc(j)  
        000053ac ec 87 02 b9     str        w12,[sp, #0x284]
        000053b0 28 00 80 52     mov        w8,#0x1
        000053b4 e8 8f 0a 39     strb       w8,[sp, #0x2a3]
        000053b8 d1 05 00 14     b          LAB_00006afc
                             LAB_000053bc                                    XREF[1]:     00005360(j)  
        000053bc ac 01 f8 37     tbnz       w12,#0x1f,LAB_000053f0
        000053c0 4d 05 78 37     tbnz       w13,#0xf,LAB_00005468
                             LAB_000053c4                                    XREF[1]:     00005480(j)  
        000053c4 0d 06 70 37     tbnz       w13,#0xe,LAB_00005484
                             LAB_000053c8                                    XREF[1]:     000054a0(j)  
        000053c8 ed 06 68 37     tbnz       w13,#0xd,LAB_000054a4
                             LAB_000053cc                                    XREF[1]:     000054c0(j)  
        000053cc 2d fd 67 36     tbz        w13,#0xc,LAB_00005370
        000053d0 d0 0d 00 11     add        w16,w14,#0x3
        000053d4 1f 26 00 71     cmp        w16,#0x9
        000053d8 08 1a 00 54     b.hi       LAB_00005718
        000053dc 51 01 80 52     mov        w17,#0xa
        000053e0 91 55 b1 9b     umaddl     x17,w12,w17,x21
        000053e4 30 4a 70 38     ldrb       w16,[x17, w16, UXTW ]
        000053e8 90 19 00 35     cbnz       w16,LAB_00005718
        000053ec e1 ff ff 17     b          LAB_00005370
                             LAB_000053f0                                    XREF[1]:     000053bc(j)  
        000053f0 6d 00 78 36     tbz        w13,#0xf,LAB_000053fc
        000053f4 df 25 00 71     cmp        w14,#0x9
        000053f8 08 19 00 54     b.hi       LAB_00005718
                             LAB_000053fc                                    XREF[1]:     000053f0(j)  
        000053fc 8d 00 70 36     tbz        w13,#0xe,LAB_0000540c
        00005400 d0 25 00 51     sub        w16,w14,#0x9
        00005404 1f 2a 00 31     cmn        w16,#0xa
        00005408 83 18 00 54     b.cc       LAB_00005718
                             LAB_0000540c                                    XREF[1]:     000053fc(j)  
        0000540c 8d 00 68 36     tbz        w13,#0xd,LAB_0000541c
        00005410 d0 21 00 51     sub        w16,w14,#0x8
        00005414 1f 2a 00 31     cmn        w16,#0xa
        00005418 03 18 00 54     b.cc       LAB_00005718
                             LAB_0000541c                                    XREF[1]:     0000540c(j)  
        0000541c 8d 00 60 36     tbz        w13,#0xc,LAB_0000542c
        00005420 d0 1d 00 51     sub        w16,w14,#0x7
        00005424 1f 2a 00 31     cmn        w16,#0xa
        00005428 83 17 00 54     b.cc       LAB_00005718
                             LAB_0000542c                                    XREF[1]:     0000541c(j)  
        0000542c f0 09 00 11     add        w16,w15,#0x2
                             LAB_00005430                                    XREF[1]:     00005378(j)  
        00005430 b0 04 f8 37     tbnz       w16,#0x1f,LAB_000054c4
        00005434 f0 03 10 2a     mov        w16,w16
        00005438 6d 06 58 37     tbnz       w13,#0xb,LAB_00005504
                             LAB_0000543c                                    XREF[1]:     0000551c(j)  
        0000543c cd 08 50 37     tbnz       w13,#0xa,LAB_00005554
                             LAB_00005440                                    XREF[1]:     00005570(j)  
        00005440 ad 09 48 37     tbnz       w13,#0x9,LAB_00005574
                             LAB_00005444                                    XREF[1]:     00005590(j)  
        00005444 0d fa 47 36     tbz        w13,#0x8,LAB_00005384
        00005448 d1 0d 00 11     add        w17,w14,#0x3
        0000544c 3f 26 00 71     cmp        w17,#0x9
        00005450 48 16 00 54     b.hi       LAB_00005718
        00005454 40 01 80 52     mov        w0,#0xa
        00005458 10 56 a0 9b     umaddl     x16,w16,w0,x21
        0000545c 10 4a 71 38     ldrb       w16,[x16, w17, UXTW ]
        00005460 d0 15 00 35     cbnz       w16,LAB_00005718
        00005464 c8 ff ff 17     b          LAB_00005384
                             LAB_00005468                                    XREF[1]:     000053c0(j)  
        00005468 df 25 00 71     cmp        w14,#0x9
        0000546c 68 15 00 54     b.hi       LAB_00005718
        00005470 50 01 80 52     mov        w16,#0xa
        00005474 90 55 b0 9b     umaddl     x16,w12,w16,x21
        00005478 10 4a 6e 38     ldrb       w16,[x16, w14, UXTW ]
        0000547c f0 14 00 35     cbnz       w16,LAB_00005718
        00005480 d1 ff ff 17     b          LAB_000053c4
                             LAB_00005484                                    XREF[1]:     000053c4(j)  
        00005484 d0 05 00 11     add        w16,w14,#0x1
        00005488 1f 26 00 71     cmp        w16,#0x9
        0000548c 68 14 00 54     b.hi       LAB_00005718
        00005490 51 01 80 52     mov        w17,#0xa
        00005494 91 55 b1 9b     umaddl     x17,w12,w17,x21
        00005498 30 4a 70 38     ldrb       w16,[x17, w16, UXTW ]
        0000549c f0 13 00 35     cbnz       w16,LAB_00005718
        000054a0 ca ff ff 17     b          LAB_000053c8
                             LAB_000054a4                                    XREF[1]:     000053c8(j)  
        000054a4 d0 09 00 11     add        w16,w14,#0x2
        000054a8 1f 26 00 71     cmp        w16,#0x9
        000054ac 68 13 00 54     b.hi       LAB_00005718
        000054b0 51 01 80 52     mov        w17,#0xa
        000054b4 91 55 b1 9b     umaddl     x17,w12,w17,x21
        000054b8 30 4a 70 38     ldrb       w16,[x17, w16, UXTW ]
        000054bc f0 12 00 35     cbnz       w16,LAB_00005718
        000054c0 c3 ff ff 17     b          LAB_000053cc
                             LAB_000054c4                                    XREF[1]:     00005430(j)  
        000054c4 6d 00 58 36     tbz        w13,#0xb,LAB_000054d0
        000054c8 df 25 00 71     cmp        w14,#0x9
        000054cc 68 12 00 54     b.hi       LAB_00005718
                             LAB_000054d0                                    XREF[1]:     000054c4(j)  
        000054d0 8d 00 50 36     tbz        w13,#0xa,LAB_000054e0
        000054d4 d0 25 00 51     sub        w16,w14,#0x9
        000054d8 1f 2a 00 31     cmn        w16,#0xa
        000054dc e3 11 00 54     b.cc       LAB_00005718
                             LAB_000054e0                                    XREF[1]:     000054d0(j)  
        000054e0 8d 00 48 36     tbz        w13,#0x9,LAB_000054f0
        000054e4 d0 21 00 51     sub        w16,w14,#0x8
        000054e8 1f 2a 00 31     cmn        w16,#0xa
        000054ec 63 11 00 54     b.cc       LAB_00005718
                             LAB_000054f0                                    XREF[1]:     000054e0(j)  
        000054f0 ad f4 47 36     tbz        w13,#0x8,LAB_00005384
        000054f4 d0 1d 00 51     sub        w16,w14,#0x7
        000054f8 1f 2a 00 31     cmn        w16,#0xa
        000054fc e3 10 00 54     b.cc       LAB_00005718
        00005500 a1 ff ff 17     b          LAB_00005384
                             LAB_00005504                                    XREF[1]:     00005438(j)  
        00005504 df 25 00 71     cmp        w14,#0x9
        00005508 88 10 00 54     b.hi       LAB_00005718
        0000550c 51 01 80 52     mov        w17,#0xa
        00005510 11 56 b1 9b     umaddl     x17,w16,w17,x21
        00005514 31 4a 6e 38     ldrb       w17,[x17, w14, UXTW ]
        00005518 11 10 00 35     cbnz       w17,LAB_00005718
        0000551c c8 ff ff 17     b          LAB_0000543c
                             LAB_00005520                                    XREF[1]:     0000538c(j)  
        00005520 b0 03 f8 37     tbnz       w16,#0x1f,LAB_00005594
        00005524 4d 07 38 37     tbnz       w13,#0x7,LAB_0000560c
                             LAB_00005528                                    XREF[1]:     00005624(j)  
        00005528 0d 08 30 37     tbnz       w13,#0x6,LAB_00005628
                             LAB_0000552c                                    XREF[1]:     00005644(j)  
        0000552c ed 08 28 37     tbnz       w13,#0x5,LAB_00005648
                             LAB_00005530                                    XREF[1]:     00005664(j)  
        00005530 4d f3 27 36     tbz        w13,#0x4,LAB_00005398
        00005534 d1 0d 00 11     add        w17,w14,#0x3
        00005538 3f 26 00 71     cmp        w17,#0x9
        0000553c e8 0e 00 54     b.hi       LAB_00005718
        00005540 40 01 80 52     mov        w0,#0xa
        00005544 10 56 a0 9b     umaddl     x16,w16,w0,x21
        00005548 10 4a 71 38     ldrb       w16,[x16, w17, UXTW ]
        0000554c 70 0e 00 35     cbnz       w16,LAB_00005718
        00005550 92 ff ff 17     b          LAB_00005398
                             LAB_00005554                                    XREF[1]:     0000543c(j)  
        00005554 d1 05 00 11     add        w17,w14,#0x1
        00005558 3f 26 00 71     cmp        w17,#0x9
        0000555c e8 0d 00 54     b.hi       LAB_00005718
        00005560 40 01 80 52     mov        w0,#0xa
        00005564 00 56 a0 9b     umaddl     x0,w16,w0,x21
        00005568 11 48 71 38     ldrb       w17,[x0, w17, UXTW ]
        0000556c 71 0d 00 35     cbnz       w17,LAB_00005718
        00005570 b4 ff ff 17     b          LAB_00005440
                             LAB_00005574                                    XREF[1]:     00005440(j)  
        00005574 d1 09 00 11     add        w17,w14,#0x2
        00005578 3f 26 00 71     cmp        w17,#0x9
        0000557c e8 0c 00 54     b.hi       LAB_00005718
        00005580 40 01 80 52     mov        w0,#0xa
        00005584 00 56 a0 9b     umaddl     x0,w16,w0,x21
        00005588 11 48 71 38     ldrb       w17,[x0, w17, UXTW ]
        0000558c 71 0c 00 35     cbnz       w17,LAB_00005718
        00005590 ad ff ff 17     b          LAB_00005444
                             LAB_00005594                                    XREF[1]:     00005520(j)  
        00005594 6d 00 38 36     tbz        w13,#0x7,LAB_000055a0
        00005598 df 25 00 71     cmp        w14,#0x9
        0000559c e8 0b 00 54     b.hi       LAB_00005718
                             LAB_000055a0                                    XREF[1]:     00005594(j)  
        000055a0 8d 00 30 36     tbz        w13,#0x6,LAB_000055b0
        000055a4 d0 25 00 51     sub        w16,w14,#0x9
        000055a8 1f 2a 00 31     cmn        w16,#0xa
        000055ac 63 0b 00 54     b.cc       LAB_00005718
                             LAB_000055b0                                    XREF[1]:     000055a0(j)  
        000055b0 8d 00 28 36     tbz        w13,#0x5,LAB_000055c0
        000055b4 d0 21 00 51     sub        w16,w14,#0x8
        000055b8 1f 2a 00 31     cmn        w16,#0xa
        000055bc e3 0a 00 54     b.cc       LAB_00005718
                             LAB_000055c0                                    XREF[1]:     000055b0(j)  
        000055c0 8d 00 20 36     tbz        w13,#0x4,LAB_000055d0
        000055c4 d0 1d 00 51     sub        w16,w14,#0x7
        000055c8 1f 2a 00 31     cmn        w16,#0xa
        000055cc 63 0a 00 54     b.cc       LAB_00005718
                             LAB_000055d0                                    XREF[1]:     000055c0(j)  
        000055d0 ef 11 00 11     add        w15,w15,#0x4
                             LAB_000055d4                                    XREF[1]:     000053a0(j)  
        000055d4 6f 05 f8 37     tbnz       w15,#0x1f,LAB_00005680
        000055d8 ef 03 0f 2a     mov        w15,w15
        000055dc 2d 07 18 37     tbnz       w13,#0x3,LAB_000056c0
                             LAB_000055e0                                    XREF[1]:     000056d8(j)  
        000055e0 ed 07 10 37     tbnz       w13,#0x2,LAB_000056dc
                             LAB_000055e4                                    XREF[1]:     000056f8(j)  
        000055e4 cd 08 08 37     tbnz       w13,#0x1,LAB_000056fc
                             LAB_000055e8                                    XREF[1]:     00005714(j)  
        000055e8 2d ee 07 36     tbz        w13,#0x0,LAB_000053ac
        000055ec cd 0d 00 11     add        w13,w14,#0x3
        000055f0 bf 25 00 71     cmp        w13,#0x9
        000055f4 28 09 00 54     b.hi       LAB_00005718
        000055f8 4e 01 80 52     mov        w14,#0xa
        000055fc ee 55 ae 9b     umaddl     x14,w15,w14,x21
        00005600 cd 49 6d 38     ldrb       w13,[x14, w13, UXTW ]
        00005604 ad 08 00 35     cbnz       w13,LAB_00005718
        00005608 69 ff ff 17     b          LAB_000053ac
                             LAB_0000560c                                    XREF[1]:     00005524(j)  
        0000560c df 25 00 71     cmp        w14,#0x9
        00005610 48 08 00 54     b.hi       LAB_00005718
        00005614 51 01 80 52     mov        w17,#0xa
        00005618 11 56 b1 9b     umaddl     x17,w16,w17,x21
        0000561c 31 4a 6e 38     ldrb       w17,[x17, w14, UXTW ]
        00005620 d1 07 00 35     cbnz       w17,LAB_00005718
        00005624 c1 ff ff 17     b          LAB_00005528
                             LAB_00005628                                    XREF[1]:     00005528(j)  
        00005628 d1 05 00 11     add        w17,w14,#0x1
        0000562c 3f 26 00 71     cmp        w17,#0x9
        00005630 48 07 00 54     b.hi       LAB_00005718
        00005634 40 01 80 52     mov        w0,#0xa
        00005638 00 56 a0 9b     umaddl     x0,w16,w0,x21
        0000563c 11 48 71 38     ldrb       w17,[x0, w17, UXTW ]
        00005640 d1 06 00 35     cbnz       w17,LAB_00005718
        00005644 ba ff ff 17     b          LAB_0000552c
                             LAB_00005648                                    XREF[1]:     0000552c(j)  
        00005648 d1 09 00 11     add        w17,w14,#0x2
        0000564c 3f 26 00 71     cmp        w17,#0x9
        00005650 48 06 00 54     b.hi       LAB_00005718
        00005654 40 01 80 52     mov        w0,#0xa
        00005658 00 56 a0 9b     umaddl     x0,w16,w0,x21
        0000565c 11 48 71 38     ldrb       w17,[x0, w17, UXTW ]
        00005660 d1 05 00 35     cbnz       w17,LAB_00005718
        00005664 b3 ff ff 17     b          LAB_00005530
                             LAB_00005668                                    XREF[5]:     00004ef4(j), 000050e4(j), 
                                                                                          00005104(j), 000051b0(j), 
                                                                                          000051c0(j)  
        00005668 e3 83 02 b9     str        w3,[sp, #0x280]
        0000566c e9 7f 02 b9     str        w9,[sp, #0x27c]
        00005670 88 00 80 52     mov        w8,#0x4
        00005674 29 00 80 52     mov        w9,#0x1
        00005678 e9 8f 0a 39     strb       w9,[sp, #0x2a3]
        0000567c ea fe ff 17     b          LAB_00005224
                             LAB_00005680                                    XREF[1]:     000055d4(j)  
        00005680 6d 00 18 36     tbz        w13,#0x3,LAB_0000568c
        00005684 df 25 00 71     cmp        w14,#0x9
        00005688 88 04 00 54     b.hi       LAB_00005718
                             LAB_0000568c                                    XREF[1]:     00005680(j)  
        0000568c 8d 00 10 36     tbz        w13,#0x2,LAB_0000569c
        00005690 cf 25 00 51     sub        w15,w14,#0x9
        00005694 ff 29 00 31     cmn        w15,#0xa
        00005698 03 04 00 54     b.cc       LAB_00005718
                             LAB_0000569c                                    XREF[1]:     0000568c(j)  
        0000569c 8d 00 08 36     tbz        w13,#0x1,LAB_000056ac
        000056a0 cf 21 00 51     sub        w15,w14,#0x8
        000056a4 ff 29 00 31     cmn        w15,#0xa
        000056a8 83 03 00 54     b.cc       LAB_00005718
                             LAB_000056ac                                    XREF[1]:     0000569c(j)  
        000056ac 0d e8 07 36     tbz        w13,#0x0,LAB_000053ac
        000056b0 cd 1d 00 51     sub        w13,w14,#0x7
        000056b4 bf 29 00 31     cmn        w13,#0xa
        000056b8 03 03 00 54     b.cc       LAB_00005718
        000056bc 3c ff ff 17     b          LAB_000053ac
                             LAB_000056c0                                    XREF[1]:     000055dc(j)  
        000056c0 df 25 00 71     cmp        w14,#0x9
        000056c4 a8 02 00 54     b.hi       LAB_00005718
        000056c8 50 01 80 52     mov        w16,#0xa
        000056cc f0 55 b0 9b     umaddl     x16,w15,w16,x21
        000056d0 10 4a 6e 38     ldrb       w16,[x16, w14, UXTW ]
        000056d4 30 02 00 35     cbnz       w16,LAB_00005718
        000056d8 c2 ff ff 17     b          LAB_000055e0
                             LAB_000056dc                                    XREF[1]:     000055e0(j)  
        000056dc d0 05 00 11     add        w16,w14,#0x1
        000056e0 1f 26 00 71     cmp        w16,#0x9
        000056e4 a8 01 00 54     b.hi       LAB_00005718
        000056e8 51 01 80 52     mov        w17,#0xa
        000056ec f1 55 b1 9b     umaddl     x17,w15,w17,x21
        000056f0 30 4a 70 38     ldrb       w16,[x17, w16, UXTW ]
        000056f4 30 01 00 35     cbnz       w16,LAB_00005718
        000056f8 bb ff ff 17     b          LAB_000055e4
                             LAB_000056fc                                    XREF[1]:     000055e4(j)  
        000056fc d0 09 00 11     add        w16,w14,#0x2
        00005700 1f 26 00 71     cmp        w16,#0x9
        00005704 a8 00 00 54     b.hi       LAB_00005718
        00005708 51 01 80 52     mov        w17,#0xa
        0000570c f1 55 b1 9b     umaddl     x17,w15,w17,x21
        00005710 30 4a 70 38     ldrb       w16,[x17, w16, UXTW ]
        00005714 b0 f6 ff 34     cbz        w16,LAB_000055e8
                             LAB_00005718                                    XREF[20]:    00005364(j), 0000536c(j), 
                                                                                          00005380(j), 00005394(j), 
                                                                                          000053a8(j), 000053d8(j), 
                                                                                          000053e8(j), 000053f8(j), 
                                                                                          00005408(j), 00005418(j), 
                                                                                          00005428(j), 00005450(j), 
                                                                                          00005460(j), 0000546c(j), 
                                                                                          0000547c(j), 0000548c(j), 
                                                                                          0000549c(j), 000054ac(j), 
                                                                                          000054bc(j), 000054cc(j), [more]
        00005718 ec af 82 b9     ldrsw      x12,[sp, #0x2ac]
        0000571c 9f 3d 00 71     cmp        w12,#0xf
        00005720 ec 01 00 54     b.gt       LAB_0000575c
        00005724 8c 05 0c 8b     add        x12,x12,x12, LSL #0x1
        00005728 cd ff ff f0     adrp       x13,0x0
        0000572c ad e1 1c 91     add        x13,x13,#0x738
        00005730 ac 01 0c 8b     add        x12,x13,x12
        00005734 8d 01 40 39     ldrb       w13=>DAT_00000738,[x12]                          = 02000000h
        00005738 7f 01 0d 6b     cmp        w11,w13
        0000573c e1 00 00 54     b.ne       LAB_00005758
        00005740 8b 05 40 39     ldrb       w11,[x12, #0x1]=>DAT_00000738+1
        00005744 5f 01 0b 6b     cmp        w10,w11
        00005748 81 00 00 54     b.ne       LAB_00005758
        0000574c 8a 09 c0 39     ldrsb      w10,[x12, #0x2]=>DAT_00000738+2
        00005750 3f 01 0a 6b     cmp        w9,w10
        00005754 40 00 00 54     b.eq       LAB_0000575c
                             LAB_00005758                                    XREF[2]:     0000573c(j), 00005748(j)  
        00005758 ff 9b 0a 39     strb       wzr,[sp, #0x2a6]
                             LAB_0000575c                                    XREF[2]:     00005720(j), 00005754(j)  
        0000575c 09 00 80 52     mov        w9,#0x0
        00005760 0a 00 80 52     mov        w10,#0x0
        00005764 eb 23 08 4b     neg        w11,w8, LSL #0x8
        00005768 05 00 00 14     b          LAB_0000577c
                             LAB_0000576c                                    XREF[3]:     00005a60(j), 00005a80(j), 
                                                                                          00005b30(j)  
        0000576c 4a 05 00 11     add        w10,w10,#0x1
        00005770 29 11 00 11     add        w9,w9,#0x4
        00005774 5f 11 00 71     cmp        w10,#0x4
        00005778 e0 1d 00 54     b.eq       LAB_00005b34
                             LAB_0000577c                                    XREF[1]:     00005768(j)  
        0000577c ed 7b 82 b9     ldrsw      x13,[sp, #0x278]
        00005780 ec 7f 42 b9     ldr        w12,[sp, #0x27c]
        00005784 8e 05 40 92     and        x14,x12,#0x3
        00005788 cf ff ff f0     adrp       x15,0x0
        0000578c ef b1 1b 91     add        x15,x15,#0x6ec
        00005790 ef 0d 0d 8b     add        x15,x15,x13, LSL #0x3
        00005794 ee 79 6e 78     ldrh       w14,[x15, x14, LSL #0x1]
        00005798 cf 21 c9 1a     lsl        w15,w14,w9
        0000579c 0f 07 78 36     tbz        w15,#0xf,LAB_0000587c
        000057a0 f1 83 42 b9     ldr        w17,[sp, #0x280]
        000057a4 f0 87 42 b9     ldr        w16,[sp, #0x284]
        000057a8 2f 02 08 4b     sub        w15,w17,w8
        000057ac 50 01 10 0b     add        w16,w10,w16
        000057b0 ff 25 00 71     cmp        w15,#0x9
        000057b4 02 9a 53 7a     ccmp       w16,#0x13,#0x2,ls
        000057b8 28 06 00 54     b.hi       LAB_0000587c
        000057bc 8c 3d 10 53     lsl        w12,w12,#0x10
        000057c0 8c 51 0d 4a     eor        w12,w12,w13, LSL #0x14
        000057c4 ed af 42 b9     ldr        w13,[sp, #0x2ac]
        000057c8 ee b3 42 b9     ldr        w14,[sp, #0x2b0]
        000057cc 8c 61 0d 4a     eor        w12,w12,w13, LSL #0x18
        000057d0 2d 5e 18 53     lsl        w13,w17,#0x8
        000057d4 91 01 0d 0b     add        w17,w12,w13
        000057d8 60 01 0a 0b     add        w0,w11,w10
        000057dc 11 00 11 0b     add        w17,w0,w17
        000057e0 2e 02 0e 4a     eor        w14,w17,w14
        000057e4 61 32 80 52     mov        w1,#0x193
        000057e8 01 20 a0 72     movk       w1,#0x100, LSL #16
        000057ec ce 7d 01 1b     mul        w14,w14,w1
        000057f0 ee b3 02 b9     str        w14,[sp, #0x2b0]
        000057f4 e1 b7 42 b9     ldr        w1,[sp, #0x2b4]
        000057f8 2c 00 0c 0b     add        w12,w1,w12
        000057fc 8c 1d 4e 0b     add        w12,w12,w14, LSR #0x7
        00005800 8c 01 0d 0b     add        w12,w12,w13
        00005804 0c 00 0c 0b     add        w12,w0,w12
        00005808 6d 4d 99 52     mov        w13,#0xca6b
        0000580c 6d bd b0 72     movk       w13,#0x85eb, LSL #16
        00005810 8c 7d 0d 1b     mul        w12,w12,w13
        00005814 ec b7 02 b9     str        w12,[sp, #0x2b4]
        00005818 ed bb 42 b9     ldr        w13,[sp, #0x2b8]
        0000581c 2e 37 8f 52     mov        w14,#0x79b9
        00005820 ee c6 b3 72     movk       w14,#0x9e37, LSL #16
        00005824 ce 19 0d 0b     add        w14,w14,w13, LSL #0x6
        00005828 ce 09 4d 0b     add        w14,w14,w13, LSR #0x2
        0000582c cc 01 0c 0b     add        w12,w14,w12
        00005830 8c 01 0d 4a     eor        w12,w12,w13
        00005834 ec bb 02 b9     str        w12,[sp, #0x2b8]
        00005838 ed bf 42 b9     ldr        w13,[sp, #0x2bc]
        0000583c ae c6 95 52     mov        w14,#0xae35
        00005840 4e 56 b8 72     movk       w14,#0xc2b2, LSL #16
        00005844 2c 32 0e 1b     madd       w12,w17,w14,w12
        00005848 8c 6d cd 4a     eor        w12,w12,w13, ROR #0x1b
        0000584c ec bf 02 b9     str        w12,[sp, #0x2bc]
        00005850 4c 01 80 52     mov        w12,#0xa
        00005854 0c 56 ac 9b     umaddl     x12,w16,w12,x21
        00005858 2d 00 80 52     mov        w13,#0x1
        0000585c 8d 49 2f 38     strb       w13,[x12, w15, UXTW ]
        00005860 ed 7b 82 b9     ldrsw      x13,[sp, #0x278]
        00005864 ec 7f 42 b9     ldr        w12,[sp, #0x27c]
        00005868 8e 05 40 92     and        x14,x12,#0x3
        0000586c cf ff ff f0     adrp       x15,0x0
        00005870 ef b1 1b 91     add        x15,x15,#0x6ec
        00005874 ef 0d 0d 8b     add        x15,x15,x13, LSL #0x3
        00005878 ee 79 6e 78     ldrh       w14,[x15, x14, LSL #0x1]
                             LAB_0000587c                                    XREF[2]:     0000579c(j), 000057b8(j)  
        0000587c cf 21 c9 1a     lsl        w15,w14,w9
        00005880 6f 07 70 36     tbz        w15,#0xe,LAB_0000596c
        00005884 f1 83 42 b9     ldr        w17,[sp, #0x280]
        00005888 f0 87 42 b9     ldr        w16,[sp, #0x284]
        0000588c 2f 02 08 4b     sub        w15,w17,w8
        00005890 ef 05 00 11     add        w15,w15,#0x1
        00005894 50 01 10 0b     add        w16,w10,w16
        00005898 ff 25 00 71     cmp        w15,#0x9
        0000589c 02 9a 53 7a     ccmp       w16,#0x13,#0x2,ls
        000058a0 68 06 00 54     b.hi       LAB_0000596c
        000058a4 ad 2d 0c 53     lsl        w13,w13,#0x14
        000058a8 ac 41 0c 4a     eor        w12,w13,w12, LSL #0x10
        000058ac ed af 42 b9     ldr        w13,[sp, #0x2ac]
        000058b0 ee b3 42 b9     ldr        w14,[sp, #0x2b0]
        000058b4 8c 61 0d 4a     eor        w12,w12,w13, LSL #0x18
        000058b8 2d 5e 18 53     lsl        w13,w17,#0x8
        000058bc 91 01 0d 0b     add        w17,w12,w13
        000058c0 60 01 0a 0b     add        w0,w11,w10
        000058c4 11 00 11 0b     add        w17,w0,w17
        000058c8 31 02 04 11     add        w17,w17,#0x100
        000058cc 2e 02 0e 4a     eor        w14,w17,w14
        000058d0 61 32 80 52     mov        w1,#0x193
        000058d4 01 20 a0 72     movk       w1,#0x100, LSL #16
        000058d8 ce 7d 01 1b     mul        w14,w14,w1
        000058dc ee b3 02 b9     str        w14,[sp, #0x2b0]
        000058e0 e1 b7 42 b9     ldr        w1,[sp, #0x2b4]
        000058e4 2c 00 0c 0b     add        w12,w1,w12
        000058e8 8c 1d 4e 0b     add        w12,w12,w14, LSR #0x7
        000058ec 8c 01 0d 0b     add        w12,w12,w13
        000058f0 0c 00 0c 0b     add        w12,w0,w12
        000058f4 8c 01 04 11     add        w12,w12,#0x100
        000058f8 6d 4d 99 52     mov        w13,#0xca6b
        000058fc 6d bd b0 72     movk       w13,#0x85eb, LSL #16
        00005900 8c 7d 0d 1b     mul        w12,w12,w13
        00005904 ec b7 02 b9     str        w12,[sp, #0x2b4]
        00005908 ed bb 42 b9     ldr        w13,[sp, #0x2b8]
        0000590c 2e 37 8f 52     mov        w14,#0x79b9
        00005910 ee c6 b3 72     movk       w14,#0x9e37, LSL #16
        00005914 ce 19 0d 0b     add        w14,w14,w13, LSL #0x6
        00005918 ce 09 4d 0b     add        w14,w14,w13, LSR #0x2
        0000591c cc 01 0c 0b     add        w12,w14,w12
        00005920 8c 01 0d 4a     eor        w12,w12,w13
        00005924 ec bb 02 b9     str        w12,[sp, #0x2b8]
        00005928 ed bf 42 b9     ldr        w13,[sp, #0x2bc]
        0000592c ae c6 95 52     mov        w14,#0xae35
        00005930 4e 56 b8 72     movk       w14,#0xc2b2, LSL #16
        00005934 2c 32 0e 1b     madd       w12,w17,w14,w12
        00005938 8c 6d cd 4a     eor        w12,w12,w13, ROR #0x1b
        0000593c ec bf 02 b9     str        w12,[sp, #0x2bc]
        00005940 4c 01 80 52     mov        w12,#0xa
        00005944 0c 56 ac 9b     umaddl     x12,w16,w12,x21
        00005948 2d 00 80 52     mov        w13,#0x1
        0000594c 8d 49 2f 38     strb       w13,[x12, w15, UXTW ]
        00005950 ed 7b 82 b9     ldrsw      x13,[sp, #0x278]
        00005954 ec 7f 42 b9     ldr        w12,[sp, #0x27c]
        00005958 8e 05 40 92     and        x14,x12,#0x3
        0000595c cf ff ff f0     adrp       x15,0x0
        00005960 ef b1 1b 91     add        x15,x15,#0x6ec
        00005964 ef 0d 0d 8b     add        x15,x15,x13, LSL #0x3
        00005968 ee 79 6e 78     ldrh       w14,[x15, x14, LSL #0x1]
                             LAB_0000596c                                    XREF[2]:     00005880(j), 000058a0(j)  
        0000596c cf 21 c9 1a     lsl        w15,w14,w9
        00005970 6f 07 68 36     tbz        w15,#0xd,LAB_00005a5c
        00005974 f1 83 42 b9     ldr        w17,[sp, #0x280]
        00005978 f0 87 42 b9     ldr        w16,[sp, #0x284]
        0000597c 2f 02 08 4b     sub        w15,w17,w8
        00005980 ef 09 00 11     add        w15,w15,#0x2
        00005984 50 01 10 0b     add        w16,w10,w16
        00005988 ff 25 00 71     cmp        w15,#0x9
        0000598c 02 9a 53 7a     ccmp       w16,#0x13,#0x2,ls
        00005990 68 06 00 54     b.hi       LAB_00005a5c
        00005994 ad 2d 0c 53     lsl        w13,w13,#0x14
        00005998 ac 41 0c 4a     eor        w12,w13,w12, LSL #0x10
        0000599c ed af 42 b9     ldr        w13,[sp, #0x2ac]
        000059a0 ee b3 42 b9     ldr        w14,[sp, #0x2b0]
        000059a4 8c 61 0d 4a     eor        w12,w12,w13, LSL #0x18
        000059a8 2d 5e 18 53     lsl        w13,w17,#0x8
        000059ac 91 01 0d 0b     add        w17,w12,w13
        000059b0 60 01 0a 0b     add        w0,w11,w10
        000059b4 11 00 11 0b     add        w17,w0,w17
        000059b8 31 02 08 11     add        w17,w17,#0x200
        000059bc 2e 02 0e 4a     eor        w14,w17,w14
        000059c0 61 32 80 52     mov        w1,#0x193
        000059c4 01 20 a0 72     movk       w1,#0x100, LSL #16
        000059c8 ce 7d 01 1b     mul        w14,w14,w1
        000059cc ee b3 02 b9     str        w14,[sp, #0x2b0]
        000059d0 e1 b7 42 b9     ldr        w1,[sp, #0x2b4]
        000059d4 2c 00 0c 0b     add        w12,w1,w12
        000059d8 8c 1d 4e 0b     add        w12,w12,w14, LSR #0x7
        000059dc 8c 01 0d 0b     add        w12,w12,w13
        000059e0 0c 00 0c 0b     add        w12,w0,w12
        000059e4 8c 01 08 11     add        w12,w12,#0x200
        000059e8 6d 4d 99 52     mov        w13,#0xca6b
        000059ec 6d bd b0 72     movk       w13,#0x85eb, LSL #16
        000059f0 8c 7d 0d 1b     mul        w12,w12,w13
        000059f4 ec b7 02 b9     str        w12,[sp, #0x2b4]
        000059f8 ed bb 42 b9     ldr        w13,[sp, #0x2b8]
        000059fc 2e 37 8f 52     mov        w14,#0x79b9
        00005a00 ee c6 b3 72     movk       w14,#0x9e37, LSL #16
        00005a04 ce 19 0d 0b     add        w14,w14,w13, LSL #0x6
        00005a08 ce 09 4d 0b     add        w14,w14,w13, LSR #0x2
        00005a0c cc 01 0c 0b     add        w12,w14,w12
        00005a10 8c 01 0d 4a     eor        w12,w12,w13
        00005a14 ec bb 02 b9     str        w12,[sp, #0x2b8]
        00005a18 ed bf 42 b9     ldr        w13,[sp, #0x2bc]
        00005a1c ae c6 95 52     mov        w14,#0xae35
        00005a20 4e 56 b8 72     movk       w14,#0xc2b2, LSL #16
        00005a24 2c 32 0e 1b     madd       w12,w17,w14,w12
        00005a28 8c 6d cd 4a     eor        w12,w12,w13, ROR #0x1b
        00005a2c ec bf 02 b9     str        w12,[sp, #0x2bc]
        00005a30 4c 01 80 52     mov        w12,#0xa
        00005a34 0c 56 ac 9b     umaddl     x12,w16,w12,x21
        00005a38 2d 00 80 52     mov        w13,#0x1
        00005a3c 8d 49 2f 38     strb       w13,[x12, w15, UXTW ]
        00005a40 ed 7b 82 b9     ldrsw      x13,[sp, #0x278]
        00005a44 ec 7f 42 b9     ldr        w12,[sp, #0x27c]
        00005a48 8e 05 40 92     and        x14,x12,#0x3
        00005a4c cf ff ff f0     adrp       x15,0x0
        00005a50 ef b1 1b 91     add        x15,x15,#0x6ec
        00005a54 ef 0d 0d 8b     add        x15,x15,x13, LSL #0x3
        00005a58 ee 79 6e 78     ldrh       w14,[x15, x14, LSL #0x1]
                             LAB_00005a5c                                    XREF[2]:     00005970(j), 00005990(j)  
        00005a5c ce 21 c9 1a     lsl        w14,w14,w9
        00005a60 6e e8 67 36     tbz        w14,#0xc,LAB_0000576c
        00005a64 f0 83 42 b9     ldr        w16,[sp, #0x280]
        00005a68 ef 87 42 b9     ldr        w15,[sp, #0x284]
        00005a6c 0e 02 08 4b     sub        w14,w16,w8
        00005a70 ce 0d 00 11     add        w14,w14,#0x3
        00005a74 4f 01 0f 0b     add        w15,w10,w15
        00005a78 df 25 00 71     cmp        w14,#0x9
        00005a7c e2 99 53 7a     ccmp       w15,#0x13,#0x2,ls
        00005a80 68 e7 ff 54     b.hi       LAB_0000576c
        00005a84 ad 2d 0c 53     lsl        w13,w13,#0x14
        00005a88 ac 41 0c 4a     eor        w12,w13,w12, LSL #0x10
        00005a8c ed af 42 b9     ldr        w13,[sp, #0x2ac]
        00005a90 f1 b3 42 b9     ldr        w17,[sp, #0x2b0]
        00005a94 8c 61 0d 4a     eor        w12,w12,w13, LSL #0x18
        00005a98 0d 5e 18 53     lsl        w13,w16,#0x8
        00005a9c 90 01 0d 0b     add        w16,w12,w13
        00005aa0 60 01 0a 0b     add        w0,w11,w10
        00005aa4 10 00 10 0b     add        w16,w0,w16
        00005aa8 10 02 0c 11     add        w16,w16,#0x300
        00005aac 11 02 11 4a     eor        w17,w16,w17
        00005ab0 61 32 80 52     mov        w1,#0x193
        00005ab4 01 20 a0 72     movk       w1,#0x100, LSL #16
        00005ab8 31 7e 01 1b     mul        w17,w17,w1
        00005abc f1 b3 02 b9     str        w17,[sp, #0x2b0]
        00005ac0 e1 b7 42 b9     ldr        w1,[sp, #0x2b4]
        00005ac4 2c 00 0c 0b     add        w12,w1,w12
        00005ac8 8c 1d 51 0b     add        w12,w12,w17, LSR #0x7
        00005acc 8c 01 0d 0b     add        w12,w12,w13
        00005ad0 0c 00 0c 0b     add        w12,w0,w12
        00005ad4 8c 01 0c 11     add        w12,w12,#0x300
        00005ad8 6d 4d 99 52     mov        w13,#0xca6b
        00005adc 6d bd b0 72     movk       w13,#0x85eb, LSL #16
        00005ae0 8c 7d 0d 1b     mul        w12,w12,w13
        00005ae4 ec b7 02 b9     str        w12,[sp, #0x2b4]
        00005ae8 ed bb 42 b9     ldr        w13,[sp, #0x2b8]
        00005aec 31 37 8f 52     mov        w17,#0x79b9
        00005af0 f1 c6 b3 72     movk       w17,#0x9e37, LSL #16
        00005af4 31 1a 0d 0b     add        w17,w17,w13, LSL #0x6
        00005af8 31 0a 4d 0b     add        w17,w17,w13, LSR #0x2
        00005afc 2c 02 0c 0b     add        w12,w17,w12
        00005b00 8c 01 0d 4a     eor        w12,w12,w13
        00005b04 ec bb 02 b9     str        w12,[sp, #0x2b8]
        00005b08 ed bf 42 b9     ldr        w13,[sp, #0x2bc]
        00005b0c b1 c6 95 52     mov        w17,#0xae35
        00005b10 51 56 b8 72     movk       w17,#0xc2b2, LSL #16
        00005b14 0c 32 11 1b     madd       w12,w16,w17,w12
        00005b18 8c 6d cd 4a     eor        w12,w12,w13, ROR #0x1b
        00005b1c ec bf 02 b9     str        w12,[sp, #0x2bc]
        00005b20 4c 01 80 52     mov        w12,#0xa
        00005b24 ec 55 ac 9b     umaddl     x12,w15,w12,x21
        00005b28 2d 00 80 52     mov        w13,#0x1
        00005b2c 8d 49 2e 38     strb       w13,[x12, w14, UXTW ]
        00005b30 0f ff ff 17     b          LAB_0000576c
                             LAB_00005b34                                    XREF[1]:     00005778(j)  
        00005b34 e8 af 42 b9     ldr        w8,[sp, #0x2ac]
        00005b38 08 05 00 11     add        w8,w8,#0x1
        00005b3c e8 af 02 b9     str        w8,[sp, #0x2ac]
        00005b40 1f 41 00 71     cmp        w8,#0x10
        00005b44 61 06 00 54     b.ne       LAB_00005c10
        00005b48 e8 9b 4a 39     ldrb       w8,[sp, #0x2a6]
        00005b4c 1f 05 00 71     cmp        w8,#0x1
        00005b50 01 06 00 54     b.ne       LAB_00005c10
        00005b54 e8 b3 42 b9     ldr        w8,[sp, #0x2b0]
        00005b58 aa 46 95 52     mov        w10,#0xaa35
        00005b5c ea b1 ad 72     movk       w10,#0x6d8f, LSL #16
        00005b60 08 01 0a 4a     eor        w8,w8,w10
        00005b64 69 32 80 52     mov        w9,#0x193
        00005b68 09 20 a0 72     movk       w9,#0x100, LSL #16
        00005b6c 08 7d 09 1b     mul        w8,w8,w9
        00005b70 e8 b3 02 b9     str        w8,[sp, #0x2b0]
        00005b74 e9 b7 42 b9     ldr        w9,[sp, #0x2b4]
        00005b78 29 01 0a 0b     add        w9,w9,w10
        00005b7c 28 1d 48 0b     add        w8,w9,w8, LSR #0x7
        00005b80 69 4d 99 52     mov        w9,#0xca6b
        00005b84 69 bd b0 72     movk       w9,#0x85eb, LSL #16
        00005b88 08 7d 09 1b     mul        w8,w8,w9
        00005b8c e8 b7 02 b9     str        w8,[sp, #0x2b4]
        00005b90 29 37 8f 52     mov        w9,#0x79b9
        00005b94 e9 c6 b3 72     movk       w9,#0x9e37, LSL #16
        00005b98 08 01 09 0b     add        w8,w8,w9
        00005b9c e9 bb 42 b9     ldr        w9,[sp, #0x2b8]
        00005ba0 08 19 09 0b     add        w8,w8,w9, LSL #0x6
        00005ba4 08 09 49 0b     add        w8,w8,w9, LSR #0x2
        00005ba8 08 01 09 4a     eor        w8,w8,w9
        00005bac e8 bb 02 b9     str        w8,[sp, #0x2b8]
        00005bb0 e9 bf 42 b9     ldr        w9,[sp, #0x2bc]
        00005bb4 2a 5f 88 52     mov        w10,#0x42f9
        00005bb8 0a e9 ba 72     movk       w10,#0xd748, LSL #16
        00005bbc 08 01 0a 0b     add        w8,w8,w10
        00005bc0 08 6d c9 4a     eor        w8,w8,w9, ROR #0x1b
        00005bc4 e8 bf 02 b9     str        w8,[sp, #0x2bc]
        00005bc8 75 11 00 94     bl         _xnu_header                                      undefined _xnu_header()
        00005bcc 20 02 00 b4     cbz        x0,LAB_00005c10
        00005bd0 08 00 40 b9     ldr        w8,[x0]
        00005bd4 e9 59 9f 52     mov        w9,#0xfacf
        00005bd8 a9 dd bf 72     movk       w9,#0xfeed, LSL #16
        00005bdc 1f 01 09 6b     cmp        w8,w9
        00005be0 81 01 00 54     b.ne       LAB_00005c10
        00005be4 c1 ff ff f0     adrp       x1,0x0
        00005be8 21 bc 2c 91     add        x1,x1,#s___TEXT_00000b2f                         = "__TEXT"
        00005bec c2 ff ff f0     adrp       x2,0x0
        00005bf0 42 d8 2c 91     add        x2,x2,#s___const_00000b36                        = "__const"
        00005bf4 6d 11 00 94     bl         _xnu_pf_section                                  undefined _xnu_pf_section()
        00005bf8 c0 00 00 b4     cbz        x0,LAB_00005c10
        00005bfc 08 08 40 f9     ldr        x8,[x0, #0x10]
        00005c00 88 00 00 b4     cbz        x8,LAB_00005c10
        00005c04 0b 04 40 f9     ldr        x11,[x0, #0x8]
        00005c08 7f 55 00 71     cmp        w11,#0x15
        00005c0c e2 1c 00 54     b.cs       LAB_00005fa8
                             LAB_00005c10                                    XREF[12]:    00005b44(j), 00005b50(j), 
                                                                                          00005bcc(j), 00005be0(j), 
                                                                                          00005bf8(j), 00005c00(j), 
                                                                                          00005fc4(j), 000060f4(j), 
                                                                                          00006a94(j), 00006aa4(j), 
                                                                                          00006ab0(j), 00006ad0(j)  
        00005c10 08 00 80 52     mov        w8,#0x0
        00005c14 69 02 80 52     mov        w9,#0x13
        00005c18 03 00 00 14     b          LAB_00005c24
                             LAB_00005c1c                                    XREF[10]:    00005c30(j), 00005c40(j), 
                                                                                          00005c4c(j), 00005c58(j), 
                                                                                          00005c64(j), 00005c70(j), 
                                                                                          00005c7c(j), 00005c88(j), 
                                                                                          00005c94(j), 00005ca0(j)  
        00005c1c 29 05 00 51     sub        w9,w9,#0x1
        00005c20 49 06 f8 37     tbnz       w9,#0x1f,LAB_00005ce8
                             LAB_00005c24                                    XREF[2]:     00005c18(j), 00005ce4(j)  
        00005c24 4c 01 80 52     mov        w12,#0xa
        00005c28 2a 7d ac 9b     umull      x10,w9,w12
        00005c2c aa 6a 6a 38     ldrb       w10,[x21, x10, LSL ]
        00005c30 6a ff ff 34     cbz        w10,LAB_00005c1c
        00005c34 ea 03 09 2a     mov        w10,w9
        00005c38 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c3c 6b 05 40 39     ldrb       w11,[x11, #0x1]
        00005c40 eb fe ff 34     cbz        w11,LAB_00005c1c
        00005c44 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c48 6b 09 40 39     ldrb       w11,[x11, #0x2]
        00005c4c 8b fe ff 34     cbz        w11,LAB_00005c1c
        00005c50 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c54 6b 0d 40 39     ldrb       w11,[x11, #0x3]
        00005c58 2b fe ff 34     cbz        w11,LAB_00005c1c
        00005c5c 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c60 6b 11 40 39     ldrb       w11,[x11, #0x4]
        00005c64 cb fd ff 34     cbz        w11,LAB_00005c1c
        00005c68 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c6c 6b 15 40 39     ldrb       w11,[x11, #0x5]
        00005c70 6b fd ff 34     cbz        w11,LAB_00005c1c
        00005c74 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c78 6b 19 40 39     ldrb       w11,[x11, #0x6]
        00005c7c 0b fd ff 34     cbz        w11,LAB_00005c1c
        00005c80 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c84 6b 1d 40 39     ldrb       w11,[x11, #0x7]
        00005c88 ab fc ff 34     cbz        w11,LAB_00005c1c
        00005c8c 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c90 6b 21 40 39     ldrb       w11,[x11, #0x8]
        00005c94 4b fc ff 34     cbz        w11,LAB_00005c1c
        00005c98 4b 55 ac 9b     umaddl     x11,w10,w12,x21
        00005c9c 6b 25 40 39     ldrb       w11,[x11, #0x9]
        00005ca0 eb fb ff 34     cbz        w11,LAB_00005c1c
        00005ca4 a9 01 00 34     cbz        w9,LAB_00005cd8
        00005ca8 4b 05 00 91     add        x11,x10,#0x1
        00005cac 4c 01 80 52     mov        w12,#0xa
        00005cb0 4c 55 ac 9b     umaddl     x12,w10,w12,x21
        00005cb4 ea 03 0c aa     mov        x10,x12
                             LAB_00005cb8                                    XREF[1]:     00005cd4(j)  
        00005cb8 40 6d 5f fc     ldr        d0,[x10, #-0xa]!
        00005cbc 80 01 00 fd     str        d0,[x12]
        00005cc0 8d e1 5f 78     ldurh      w13,[x12, #-0x2]
        00005cc4 8d 11 00 79     strh       w13,[x12, #0x8]
        00005cc8 6b 05 00 d1     sub        x11,x11,#0x1
        00005ccc ec 03 0a aa     mov        x12,x10
        00005cd0 7f 05 00 f1     cmp        x11,#0x1
        00005cd4 28 ff ff 54     b.hi       LAB_00005cb8
                             LAB_00005cd8                                    XREF[1]:     00005ca4(j)  
        00005cd8 08 05 00 11     add        w8,w8,#0x1
        00005cdc ff 73 03 79     strh       wzr,[sp, #0x1b8]
        00005ce0 ff db 00 f9     str        xzr,[sp, #0x1b0]
        00005ce4 09 fa ff 36     tbz        w9,#0x1f,LAB_00005c24
                             LAB_00005ce8                                    XREF[1]:     00005c20(j)  
        00005ce8 68 01 00 34     cbz        w8,LAB_00005d14
        00005cec 0a 7d 08 1b     mul        w10,w8,w8
        00005cf0 eb 8f 42 b9     ldr        w11,[sp, #0x28c]
        00005cf4 e9 97 42 b9     ldr        w9,[sp, #0x294]
        00005cf8 8c 0c 80 52     mov        w12,#0x64
        00005cfc 4a 2d 0c 1b     madd       w10,w10,w12,w11
        00005d00 ea 8f 02 b9     str        w10,[sp, #0x28c]
        00005d04 3f 25 00 71     cmp        w9,#0x9
        00005d08 6b 00 00 54     b.lt       LAB_00005d14
        00005d0c 28 01 08 4b     sub        w8,w9,w8
        00005d10 e8 97 02 b9     str        w8,[sp, #0x294]
                             LAB_00005d14                                    XREF[2]:     00005ce8(j), 00005d08(j)  
        00005d14 ea 8b 82 b9     ldrsw      x10,[sp, #0x288]
        00005d18 e8 ab 42 b9     ldr        w8,[sp, #0x2a8]
        00005d1c 5f 05 00 f1     cmp        x10,#0x1
        00005d20 e9 07 9f 1a     cset       w9,ne
        00005d24 0b 05 00 11     add        w11,w8,#0x1
        00005d28 eb ab 02 b9     str        w11,[sp, #0x2a8]
        00005d2c eb 03 08 6b     negs       w11,w8
        00005d30 6b 0d 00 12     and        w11,w11,#0xf
        00005d34 08 0d 00 12     and        w8,w8,#0xf
        00005d38 08 45 8b 5a     csneg      w8,w8,w11,mi
        00005d3c cb ff ff f0     adrp       x11,0x0
        00005d40 6b 71 1b 91     add        x11,x11,#0x6dc
        00005d44 68 c9 68 38     ldrb       w8,[x11, w8, SXTW ]=>DAT_000006de                = 06h
        00005d48 e8 8b 02 b9     str        w8,[sp, #0x288]
        00005d4c c8 ff ff f0     adrp       x8,0x0
        00005d50 00 81 42 fd     ldr        d0,[x8, #DAT_00000500]                           = 0000000300000000h
        00005d54 e8 c3 06 91     add        x8,sp,#0x1b0
        00005d58 00 c1 0c fc     stur       d0,[x8, #0xcc]
        00005d5c ea 7b 02 b9     str        w10,[sp, #0x278]
        00005d60 ff 87 02 b9     str        wzr,[sp, #0x284]
        00005d64 2b 20 80 52     mov        w11,#0x101
        00005d68 0b 31 0f 78     sturh      w11,[x8, #0xf3]
        00005d6c 28 00 80 52     mov        w8,#0x1
        00005d70 e8 97 0a 39     strb       w8,[sp, #0x2a5]
        00005d74 48 f1 7d d3     lsl        x8,x10,#0x3
        00005d78 cb ff ff f0     adrp       x11,0x0
        00005d7c 6b b1 1b 91     add        x11,x11,#0x6ec
        00005d80 68 69 68 78     ldrh       w8,[x11, x8, LSL #0x0]=>DAT_000006fc             = 0E40h
        00005d84 2b 75 1e 53     lsl        w11,w9,#0x2
        00005d88 1f 01 12 72     tst        w8,#0x4000
        00005d8c 69 01 89 1a     csel       w9,w11,w9,eq
        00005d90 3f 09 00 71     cmp        w9,#0x2
        00005d94 4c 00 80 52     mov        w12,#0x2
        00005d98 2b 31 8c 1a     csel       w11,w9,w12,cc
        00005d9c 1f 01 13 72     tst        w8,#0x2000
        00005da0 29 01 8b 1a     csel       w9,w9,w11,eq
        00005da4 3f 0d 00 71     cmp        w9,#0x3
        00005da8 6d 00 80 52     mov        w13,#0x3
        00005dac 2b 31 8d 1a     csel       w11,w9,w13,cc
        00005db0 1f 01 14 72     tst        w8,#0x1000
        00005db4 29 01 8b 1a     csel       w9,w9,w11,eq
        00005db8 1f 01 15 72     tst        w8,#0x800
        00005dbc 29 01 9f 1a     csel       w9,w9,wzr,eq
        00005dc0 3f 01 00 71     cmp        w9,#0x0
        00005dc4 eb 07 9f 1a     cset       w11,ne
        00005dc8 1f 01 16 72     tst        w8,#0x400
        00005dcc 29 01 8b 1a     csel       w9,w9,w11,eq
        00005dd0 3f 09 00 71     cmp        w9,#0x2
        00005dd4 2b 31 8c 1a     csel       w11,w9,w12,cc
        00005dd8 1f 01 17 72     tst        w8,#0x200
        00005ddc 29 01 8b 1a     csel       w9,w9,w11,eq
        00005de0 3f 0d 00 71     cmp        w9,#0x3
        00005de4 2b 31 8d 1a     csel       w11,w9,w13,cc
        00005de8 1f 01 18 72     tst        w8,#0x100
        00005dec 29 01 8b 1a     csel       w9,w9,w11,eq
        00005df0 1f 01 19 72     tst        w8,#0x80
        00005df4 29 01 9f 1a     csel       w9,w9,wzr,eq
        00005df8 3f 01 00 71     cmp        w9,#0x0
        00005dfc eb 07 9f 1a     cset       w11,ne
        00005e00 1f 01 1a 72     tst        w8,#0x40
        00005e04 29 01 8b 1a     csel       w9,w9,w11,eq
        00005e08 3f 09 00 71     cmp        w9,#0x2
        00005e0c 2b 31 8c 1a     csel       w11,w9,w12,cc
        00005e10 1f 01 1b 72     tst        w8,#0x20
        00005e14 29 01 8b 1a     csel       w9,w9,w11,eq
        00005e18 3f 0d 00 71     cmp        w9,#0x3
        00005e1c 2b 31 8d 1a     csel       w11,w9,w13,cc
        00005e20 1f 01 1c 72     tst        w8,#0x10
        00005e24 29 01 8b 1a     csel       w9,w9,w11,eq
        00005e28 1f 01 1d 72     tst        w8,#0x8
        00005e2c 29 01 9f 1a     csel       w9,w9,wzr,eq
        00005e30 3f 01 00 71     cmp        w9,#0x0
        00005e34 eb 07 9f 1a     cset       w11,ne
        00005e38 1f 01 1e 72     tst        w8,#0x4
        00005e3c 29 01 8b 1a     csel       w9,w9,w11,eq
        00005e40 3f 09 00 71     cmp        w9,#0x2
        00005e44 2b 31 8c 1a     csel       w11,w9,w12,cc
        00005e48 1f 01 1f 72     tst        w8,#0x2
        00005e4c 29 01 8b 1a     csel       w9,w9,w11,eq
        00005e50 3f 0d 00 71     cmp        w9,#0x3
        00005e54 2b 31 8d 1a     csel       w11,w9,w13,cc
        00005e58 1f 01 00 72     tst        w8,#0x1
        00005e5c 29 01 8b 1a     csel       w9,w9,w11,eq
        00005e60 ab 01 09 4b     sub        w11,w13,w9
        00005e64 3f 11 00 71     cmp        w9,#0x4
        00005e68 a9 01 8b 1a     csel       w9,w13,w11,eq
        00005e6c 5f 05 00 71     cmp        w10,#0x1
        00005e70 a1 00 00 54     b.ne       LAB_00005e84
        00005e74 3f 25 00 71     cmp        w9,#0x9
        00005e78 88 63 00 54     b.hi       LAB_00006ae8
        00005e7c aa 4a 69 38     ldrb       w10,[x21, w9, UXTW ]
        00005e80 4a 63 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005e84                                    XREF[1]:     00005e70(j)  
        00005e84 88 00 70 36     tbz        w8,#0xe,LAB_00005e94
        00005e88 2a 05 00 11     add        w10,w9,#0x1
        00005e8c aa 4a 6a 38     ldrb       w10,[x21, w10, UXTW ]
        00005e90 ca 62 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005e94                                    XREF[1]:     00005e84(j)  
        00005e94 88 00 68 36     tbz        w8,#0xd,LAB_00005ea4
        00005e98 2a 09 00 11     add        w10,w9,#0x2
        00005e9c aa 4a 6a 38     ldrb       w10,[x21, w10, UXTW ]
        00005ea0 4a 62 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005ea4                                    XREF[1]:     00005e94(j)  
        00005ea4 88 00 60 36     tbz        w8,#0xc,LAB_00005eb4
        00005ea8 2a 0d 00 11     add        w10,w9,#0x3
        00005eac aa 4a 6a 38     ldrb       w10,[x21, w10, UXTW ]
        00005eb0 ca 61 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005eb4                                    XREF[1]:     00005ea4(j)  
        00005eb4 28 06 58 37     tbnz       w8,#0xb,LAB_00005f78
                             LAB_00005eb8                                    XREF[1]:     00005f8c(j)  
        00005eb8 a8 00 50 36     tbz        w8,#0xa,LAB_00005ecc
        00005ebc 2a 05 00 11     add        w10,w9,#0x1
        00005ec0 aa 02 0a 8b     add        x10,x21,x10
        00005ec4 4a 29 40 39     ldrb       w10,[x10, #0xa]
        00005ec8 0a 61 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005ecc                                    XREF[1]:     00005eb8(j)  
        00005ecc a8 00 48 36     tbz        w8,#0x9,LAB_00005ee0
        00005ed0 2a 09 00 11     add        w10,w9,#0x2
        00005ed4 aa 02 0a 8b     add        x10,x21,x10
        00005ed8 4a 29 40 39     ldrb       w10,[x10, #0xa]
        00005edc 6a 60 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005ee0                                    XREF[1]:     00005ecc(j)  
        00005ee0 a8 00 40 36     tbz        w8,#0x8,LAB_00005ef4
        00005ee4 2a 0d 00 11     add        w10,w9,#0x3
        00005ee8 aa 02 0a 8b     add        x10,x21,x10
        00005eec 4a 29 40 39     ldrb       w10,[x10, #0xa]
        00005ef0 ca 5f 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005ef4                                    XREF[1]:     00005ee0(j)  
        00005ef4 e8 04 38 37     tbnz       w8,#0x7,LAB_00005f90
                             LAB_00005ef8                                    XREF[1]:     00005fa4(j)  
        00005ef8 a8 00 30 36     tbz        w8,#0x6,LAB_00005f0c
        00005efc 2a 05 00 11     add        w10,w9,#0x1
        00005f00 aa 02 0a 8b     add        x10,x21,x10
        00005f04 4a 51 40 39     ldrb       w10,[x10, #0x14]
        00005f08 0a 5f 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005f0c                                    XREF[1]:     00005ef8(j)  
        00005f0c a8 00 28 36     tbz        w8,#0x5,LAB_00005f20
        00005f10 2a 09 00 11     add        w10,w9,#0x2
        00005f14 aa 02 0a 8b     add        x10,x21,x10
        00005f18 4a 51 40 39     ldrb       w10,[x10, #0x14]
        00005f1c 6a 5e 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005f20                                    XREF[1]:     00005f0c(j)  
        00005f20 a8 00 20 36     tbz        w8,#0x4,LAB_00005f34
        00005f24 2a 0d 00 11     add        w10,w9,#0x3
        00005f28 aa 02 0a 8b     add        x10,x21,x10
        00005f2c 4a 51 40 39     ldrb       w10,[x10, #0x14]
        00005f30 ca 5d 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005f34                                    XREF[1]:     00005f20(j)  
        00005f34 08 5d 18 37     tbnz       w8,#0x3,LAB_00006ad4
                             LAB_00005f38                                    XREF[1]:     00006ae4(j)  
        00005f38 a8 00 10 36     tbz        w8,#0x2,LAB_00005f4c
        00005f3c 2a 05 00 11     add        w10,w9,#0x1
        00005f40 aa 02 0a 8b     add        x10,x21,x10
        00005f44 4a 79 40 39     ldrb       w10,[x10, #0x1e]
        00005f48 0a 5d 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005f4c                                    XREF[1]:     00005f38(j)  
        00005f4c a8 00 08 36     tbz        w8,#0x1,LAB_00005f60
        00005f50 2a 09 00 11     add        w10,w9,#0x2
        00005f54 aa 02 0a 8b     add        x10,x21,x10
        00005f58 4a 79 40 39     ldrb       w10,[x10, #0x1e]
        00005f5c 6a 5c 00 35     cbnz       w10,LAB_00006ae8
                             LAB_00005f60                                    XREF[1]:     00005f4c(j)  
        00005f60 88 5c 00 36     tbz        w8,#0x0,LAB_00006af0
        00005f64 28 0d 00 11     add        w8,w9,#0x3
        00005f68 a8 02 08 8b     add        x8,x21,x8
        00005f6c 08 79 40 39     ldrb       w8,[x8, #0x1e]
        00005f70 c8 5b 00 35     cbnz       w8,LAB_00006ae8
        00005f74 df 02 00 14     b          LAB_00006af0
                             LAB_00005f78                                    XREF[1]:     00005eb4(j)  
        00005f78 3f 25 00 71     cmp        w9,#0x9
        00005f7c 68 5b 00 54     b.hi       LAB_00006ae8
        00005f80 aa 42 29 8b     add        x10,x21,w9, UXTW 
        00005f84 4a 29 40 39     ldrb       w10,[x10, #0xa]
        00005f88 0a 5b 00 35     cbnz       w10,LAB_00006ae8
        00005f8c cb ff ff 17     b          LAB_00005eb8
                             LAB_00005f90                                    XREF[1]:     00005ef4(j)  
        00005f90 3f 25 00 71     cmp        w9,#0x9
        00005f94 a8 5a 00 54     b.hi       LAB_00006ae8
        00005f98 aa 42 29 8b     add        x10,x21,w9, UXTW 
        00005f9c 4a 51 40 39     ldrb       w10,[x10, #0x14]
        00005fa0 4a 5a 00 35     cbnz       w10,LAB_00006ae8
        00005fa4 d5 ff ff 17     b          LAB_00005ef8
                             LAB_00005fa8                                    XREF[1]:     00005c0c(j)  
        00005fa8 09 00 80 52     mov        w9,#0x0
        00005fac 0a 00 80 d2     mov        x10,#0x0
        00005fb0 6b 51 00 51     sub        w11,w11,#0x14
        00005fb4 05 00 00 14     b          LAB_00005fc8
                             LAB_00005fb8                                    XREF[20]:    00005fd0(j), 00005fe0(j), 
                                                                                          00005fec(j), 00005ffc(j), 
                                                                                          00006008(j), 00006018(j), 
                                                                                          00006024(j), 00006034(j), 
                                                                                          00006040(j), 00006050(j), 
                                                                                          0000605c(j), 0000606c(j), 
                                                                                          00006078(j), 00006088(j), 
                                                                                          00006094(j), 000060a4(j), 
                                                                                          000060b0(j), 000060c0(j), 
                                                                                          000060cc(j), 000060dc(j), [more]
        00005fb8 4a 05 00 91     add        x10,x10,#0x1
        00005fbc 29 05 00 11     add        w9,w9,#0x1
        00005fc0 7f 01 0a eb     cmp        x11,x10
        00005fc4 60 e2 ff 54     b.eq       LAB_00005c10
                             LAB_00005fc8                                    XREF[1]:     00005fb4(j)  
        00005fc8 0c 69 6a 38     ldrb       w12,[x8, x10, LSL ]
        00005fcc 9f 11 01 71     cmp        w12,#0x44
        00005fd0 41 ff ff 54     b.ne       LAB_00005fb8
        00005fd4 0c 01 0a 8b     add        x12,x8,x10
        00005fd8 8d 05 40 39     ldrb       w13,[x12, #0x1]
        00005fdc bf 85 01 71     cmp        w13,#0x61
        00005fe0 c1 fe ff 54     b.ne       LAB_00005fb8
        00005fe4 8c 09 40 39     ldrb       w12,[x12, #0x2]
        00005fe8 9f c9 01 71     cmp        w12,#0x72
        00005fec 61 fe ff 54     b.ne       LAB_00005fb8
        00005ff0 0c 01 0a 8b     add        x12,x8,x10
        00005ff4 8d 0d 40 39     ldrb       w13,[x12, #0x3]
        00005ff8 bf dd 01 71     cmp        w13,#0x77
        00005ffc e1 fd ff 54     b.ne       LAB_00005fb8
        00006000 8c 11 40 39     ldrb       w12,[x12, #0x4]
        00006004 9f a5 01 71     cmp        w12,#0x69
        00006008 81 fd ff 54     b.ne       LAB_00005fb8
        0000600c 0c 01 0a 8b     add        x12,x8,x10
        00006010 8d 15 40 39     ldrb       w13,[x12, #0x5]
        00006014 bf b9 01 71     cmp        w13,#0x6e
        00006018 01 fd ff 54     b.ne       LAB_00005fb8
        0000601c 8c 19 40 39     ldrb       w12,[x12, #0x6]
        00006020 9f 81 00 71     cmp        w12,#0x20
        00006024 a1 fc ff 54     b.ne       LAB_00005fb8
        00006028 0c 01 0a 8b     add        x12,x8,x10
        0000602c 8d 1d 40 39     ldrb       w13,[x12, #0x7]
        00006030 bf 2d 01 71     cmp        w13,#0x4b
        00006034 21 fc ff 54     b.ne       LAB_00005fb8
        00006038 8c 21 40 39     ldrb       w12,[x12, #0x8]
        0000603c 9f 95 01 71     cmp        w12,#0x65
        00006040 c1 fb ff 54     b.ne       LAB_00005fb8
        00006044 0c 01 0a 8b     add        x12,x8,x10
        00006048 8d 25 40 39     ldrb       w13,[x12, #0x9]
        0000604c bf c9 01 71     cmp        w13,#0x72
        00006050 41 fb ff 54     b.ne       LAB_00005fb8
        00006054 8c 29 40 39     ldrb       w12,[x12, #0xa]
        00006058 9f b9 01 71     cmp        w12,#0x6e
        0000605c e1 fa ff 54     b.ne       LAB_00005fb8
        00006060 0c 01 0a 8b     add        x12,x8,x10
        00006064 8d 2d 40 39     ldrb       w13,[x12, #0xb]
        00006068 bf 95 01 71     cmp        w13,#0x65
        0000606c 61 fa ff 54     b.ne       LAB_00005fb8
        00006070 8c 31 40 39     ldrb       w12,[x12, #0xc]
        00006074 9f b1 01 71     cmp        w12,#0x6c
        00006078 01 fa ff 54     b.ne       LAB_00005fb8
        0000607c 0c 01 0a 8b     add        x12,x8,x10
        00006080 8d 35 40 39     ldrb       w13,[x12, #0xd]
        00006084 bf 81 00 71     cmp        w13,#0x20
        00006088 81 f9 ff 54     b.ne       LAB_00005fb8
        0000608c 8c 39 40 39     ldrb       w12,[x12, #0xe]
        00006090 9f 59 01 71     cmp        w12,#0x56
        00006094 21 f9 ff 54     b.ne       LAB_00005fb8
        00006098 0c 01 0a 8b     add        x12,x8,x10
        0000609c 8d 3d 40 39     ldrb       w13,[x12, #0xf]
        000060a0 bf 95 01 71     cmp        w13,#0x65
        000060a4 a1 f8 ff 54     b.ne       LAB_00005fb8
        000060a8 8c 41 40 39     ldrb       w12,[x12, #0x10]
        000060ac 9f c9 01 71     cmp        w12,#0x72
        000060b0 41 f8 ff 54     b.ne       LAB_00005fb8
        000060b4 0c 01 0a 8b     add        x12,x8,x10
        000060b8 8d 45 40 39     ldrb       w13,[x12, #0x11]
        000060bc bf cd 01 71     cmp        w13,#0x73
        000060c0 c1 f7 ff 54     b.ne       LAB_00005fb8
        000060c4 8c 49 40 39     ldrb       w12,[x12, #0x12]
        000060c8 9f a5 01 71     cmp        w12,#0x69
        000060cc 61 f7 ff 54     b.ne       LAB_00005fb8
        000060d0 0c 01 0a 8b     add        x12,x8,x10
        000060d4 8d 4d 40 39     ldrb       w13,[x12, #0x13]
        000060d8 bf bd 01 71     cmp        w13,#0x6f
        000060dc e1 f6 ff 54     b.ne       LAB_00005fb8
        000060e0 8c 51 40 39     ldrb       w12,[x12, #0x14]
        000060e4 9f b9 01 71     cmp        w12,#0x6e
        000060e8 81 f6 ff 54     b.ne       LAB_00005fb8
        000060ec ea 03 0a 2a     mov        w10,w10
        000060f0 5f 3d 00 f1     cmp        x10,#0xf
        000060f4 e3 d8 ff 54     b.cc       LAB_00005c10
        000060f8 0a 00 80 d2     mov        x10,#0x0
        000060fc 08 41 29 8b     add        x8,x8,w9, UXTW 
        00006100 0b 3d 00 d1     sub        x11,x8,#0xf
        00006104 88 7a 95 52     mov        w8,#0xabd4
        00006108 08 c4 b6 72     movk       w8,#0xb620, LSL #16
        0000610c 89 a3 8d 52     mov        w9,#0x6d1c
        00006110 09 8a bd 72     movk       w9,#0xec50, LSL #16
        00006114 cd ab 84 52     mov        w13,#0x255e
        00006118 4d 11 ba 72     movk       w13,#0xd08a, LSL #16
        0000611c 2e dd 94 52     mov        w14,#0xa6e9
        00006120 0e 99 a5 72     movk       w14,#0x2cc8, LSL #16
                             LAB_00006124                                    XREF[1]:     00006180(j)  
        00006124 6c 15 40 38     ldrb       w12,[x11], #0x1
        00006128 4c 01 0c 0b     add        w12,w10,w12
        0000612c 8e 01 0e 4a     eor        w14,w12,w14
        00006130 6f 32 80 52     mov        w15,#0x193
        00006134 0f 20 a0 72     movk       w15,#0x100, LSL #16
        00006138 ce 7d 0f 1b     mul        w14,w14,w15
        0000613c ad 1d 4e 0b     add        w13,w13,w14, LSR #0x7
        00006140 8d 01 0d 0b     add        w13,w12,w13
        00006144 6f 4d 99 52     mov        w15,#0xca6b
        00006148 6f bd b0 72     movk       w15,#0x85eb, LSL #16
        0000614c ad 7d 0f 1b     mul        w13,w13,w15
        00006150 2f 37 8f 52     mov        w15,#0x79b9
        00006154 ef c6 b3 72     movk       w15,#0x9e37, LSL #16
        00006158 ef 19 09 0b     add        w15,w15,w9, LSL #0x6
        0000615c ef 09 49 0b     add        w15,w15,w9, LSR #0x2
        00006160 ef 01 0d 0b     add        w15,w15,w13
        00006164 e9 01 09 4a     eor        w9,w15,w9
        00006168 af c6 95 52     mov        w15,#0xae35
        0000616c 4f 56 b8 72     movk       w15,#0xc2b2, LSL #16
        00006170 8c 25 0f 1b     madd       w12,w12,w15,w9
        00006174 88 6d c8 4a     eor        w8,w12,w8, ROR #0x1b
        00006178 4a 01 04 91     add        x10,x10,#0x100
        0000617c 5f 01 3c f1     cmp        x10,#0xf00
        00006180 21 fd ff 54     b.ne       LAB_00006124
        00006184 0c 00 80 d2     mov        x12,#0x0
        00006188 40 00 00 d0     adrp       x0,0x10000
        0000618c 00 00 40 f9     ldr        x0,[x0]=>->_aes                                  = 00018000
        00006190 ca 01 00 4a     eor        w10,w14,w0
        00006194 71 32 80 52     mov        w17,#0x193
        00006198 11 20 a0 72     movk       w17,#0x100, LSL #16
        0000619c 4a 7d 11 1b     mul        w10,w10,w17
        000061a0 ab 01 00 0b     add        w11,w13,w0
        000061a4 6b 1d 4a 0b     add        w11,w11,w10, LSR #0x7
        000061a8 70 4d 99 52     mov        w16,#0xca6b
        000061ac 70 bd b0 72     movk       w16,#0x85eb, LSL #16
        000061b0 6b 7d 10 1b     mul        w11,w11,w16
        000061b4 2f 37 8f 52     mov        w15,#0x79b9
        000061b8 ef c6 b3 72     movk       w15,#0x9e37, LSL #16
        000061bc 6d 01 0f 0b     add        w13,w11,w15
        000061c0 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        000061c4 ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        000061c8 a9 01 09 4a     eor        w9,w13,w9
        000061cc ae c6 95 52     mov        w14,#0xae35
        000061d0 4e 56 b8 72     movk       w14,#0xc2b2, LSL #16
        000061d4 0d 24 0e 1b     madd       w13,w0,w14,w9
        000061d8 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        000061dc ed 27 40 f9     ldr        x13,[sp, #0x48]
        000061e0 4a 01 0d 4a     eor        w10,w10,w13
        000061e4 4a 7d 11 1b     mul        w10,w10,w17
        000061e8 ad 1d 4a 0b     add        w13,w13,w10, LSR #0x7
        000061ec ab 01 0b 0b     add        w11,w13,w11
        000061f0 6b 7d 10 1b     mul        w11,w11,w16
        000061f4 6d 01 0f 0b     add        w13,w11,w15
        000061f8 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        000061fc ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        00006200 a9 01 09 4a     eor        w9,w13,w9
        00006204 ed 47 40 b9     ldr        w13,[sp, #0x44]
        00006208 2d 01 0d 0b     add        w13,w9,w13
        0000620c a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        00006210 40 00 00 d0     adrp       x0,0x10000
        00006214 00 08 40 f9     ldr        x0,[x0, #offset ->_command_register]             = 0000a154
        00006218 4a 01 00 4a     eor        w10,w10,w0
        0000621c 4a 7d 11 1b     mul        w10,w10,w17
        00006220 0d 1c 4a 0b     add        w13,w0,w10, LSR #0x7
        00006224 ab 01 0b 0b     add        w11,w13,w11
        00006228 6b 7d 10 1b     mul        w11,w11,w16
        0000622c 6d 01 0f 0b     add        w13,w11,w15
        00006230 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        00006234 ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        00006238 a9 01 09 4a     eor        w9,w13,w9
        0000623c 0d 24 0e 1b     madd       w13,w0,w14,w9
        00006240 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        00006244 ed 1f 40 f9     ldr        x13,[sp, #0x38]
        00006248 4a 01 0d 4a     eor        w10,w10,w13
        0000624c 4a 7d 11 1b     mul        w10,w10,w17
        00006250 ad 1d 4a 0b     add        w13,w13,w10, LSR #0x7
        00006254 ab 01 0b 0b     add        w11,w13,w11
        00006258 6b 7d 10 1b     mul        w11,w11,w16
        0000625c 6d 01 0f 0b     add        w13,w11,w15
        00006260 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        00006264 ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        00006268 a9 01 09 4a     eor        w9,w13,w9
        0000626c ed 37 40 b9     ldr        w13,[sp, #0x34]
        00006270 2d 01 0d 0b     add        w13,w9,w13
        00006274 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        00006278 40 00 00 d0     adrp       x0,0x10000
        0000627c 00 0c 40 f9     ldr        x0,[x0, #offset ->_dt_prop]                      = 0000a160
        00006280 4a 01 00 4a     eor        w10,w10,w0
        00006284 4a 7d 11 1b     mul        w10,w10,w17
        00006288 0d 1c 4a 0b     add        w13,w0,w10, LSR #0x7
        0000628c ab 01 0b 0b     add        w11,w13,w11
        00006290 6b 7d 10 1b     mul        w11,w11,w16
        00006294 6d 01 0f 0b     add        w13,w11,w15
        00006298 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        0000629c ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        000062a0 a9 01 09 4a     eor        w9,w13,w9
        000062a4 0d 24 0e 1b     madd       w13,w0,w14,w9
        000062a8 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        000062ac ed 17 40 f9     ldr        x13,[sp, #0x28]
        000062b0 4a 01 0d 4a     eor        w10,w10,w13
        000062b4 4a 7d 11 1b     mul        w10,w10,w17
        000062b8 ad 1d 4a 0b     add        w13,w13,w10, LSR #0x7
        000062bc ab 01 0b 0b     add        w11,w13,w11
        000062c0 6b 7d 10 1b     mul        w11,w11,w16
        000062c4 6d 01 0f 0b     add        w13,w11,w15
        000062c8 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        000062cc ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        000062d0 a9 01 09 4a     eor        w9,w13,w9
        000062d4 ed 27 40 b9     ldr        w13,[sp, #0x24]
        000062d8 2d 01 0d 0b     add        w13,w9,w13
        000062dc a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        000062e0 40 00 00 d0     adrp       x0,0x10000
        000062e4 00 04 40 f9     ldr        x0,[x0, #offset ->_cache_clean_and_invalidate]   = 0000a148
        000062e8 4a 01 00 4a     eor        w10,w10,w0
        000062ec 4a 7d 11 1b     mul        w10,w10,w17
        000062f0 0d 1c 4a 0b     add        w13,w0,w10, LSR #0x7
        000062f4 ab 01 0b 0b     add        w11,w13,w11
        000062f8 6b 7d 10 1b     mul        w11,w11,w16
        000062fc 6d 01 0f 0b     add        w13,w11,w15
        00006300 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        00006304 ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        00006308 a9 01 09 4a     eor        w9,w13,w9
        0000630c 0d 24 0e 1b     madd       w13,w0,w14,w9
        00006310 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        00006314 ed 0f 40 f9     ldr        x13,[sp, #0x18]
        00006318 4a 01 0d 4a     eor        w10,w10,w13
        0000631c 4a 7d 11 1b     mul        w10,w10,w17
        00006320 ad 1d 4a 0b     add        w13,w13,w10, LSR #0x7
        00006324 ab 01 0b 0b     add        w11,w13,w11
        00006328 6b 7d 10 1b     mul        w11,w11,w16
        0000632c 6d 01 0f 0b     add        w13,w11,w15
        00006330 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        00006334 ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        00006338 a9 01 09 4a     eor        w9,w13,w9
        0000633c ed 17 40 b9     ldr        w13,[sp, #0x14]
        00006340 2d 01 0d 0b     add        w13,w9,w13
        00006344 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        00006348 40 00 00 d0     adrp       x0,0x10000
        0000634c 00 2c 40 f9     ldr        x0,[x0, #offset ->_spin]                         = 0000a184
        00006350 4a 01 00 4a     eor        w10,w10,w0
        00006354 4a 7d 11 1b     mul        w10,w10,w17
        00006358 0d 1c 4a 0b     add        w13,w0,w10, LSR #0x7
        0000635c ab 01 0b 0b     add        w11,w13,w11
        00006360 6b 7d 10 1b     mul        w11,w11,w16
        00006364 6d 01 0f 0b     add        w13,w11,w15
        00006368 ad 19 09 0b     add        w13,w13,w9, LSL #0x6
        0000636c ad 09 49 0b     add        w13,w13,w9, LSR #0x2
        00006370 a9 01 09 4a     eor        w9,w13,w9
        00006374 ed 07 40 f9     ldr        x13,[sp, #0x8]
        00006378 4a 01 0d 4a     eor        w10,w10,w13
        0000637c 4a 7d 11 1b     mul        w10,w10,w17
        00006380 ad 1d 4a 0b     add        w13,w13,w10, LSR #0x7
        00006384 ab 01 0b 0b     add        w11,w13,w11
        00006388 4d 7d 08 53     lsr        w13,w10,#0x8
        0000638c ed 87 0c 39     strb       w13,[sp, #0x321]
        00006390 4d 7d 10 53     lsr        w13,w10,#0x10
        00006394 ed 8b 0c 39     strb       w13,[sp, #0x322]
        00006398 0d 24 0e 1b     madd       w13,w0,w14,w9
        0000639c 6b 7d 10 1b     mul        w11,w11,w16
        000063a0 ea 83 0c 39     strb       w10,[sp, #0x320]
        000063a4 4a 7d 18 53     lsr        w10,w10,#0x18
        000063a8 ea 8f 0c 39     strb       w10,[sp, #0x323]
        000063ac 6a 7d 08 53     lsr        w10,w11,#0x8
        000063b0 ea 97 0c 39     strb       w10,[sp, #0x325]
        000063b4 6a 7d 10 53     lsr        w10,w11,#0x10
        000063b8 ea 9b 0c 39     strb       w10,[sp, #0x326]
        000063bc 6a 01 0f 0b     add        w10,w11,w15
        000063c0 4a 19 09 0b     add        w10,w10,w9, LSL #0x6
        000063c4 eb 93 0c 39     strb       w11,[sp, #0x324]
        000063c8 6b 7d 18 53     lsr        w11,w11,#0x18
        000063cc eb 9f 0c 39     strb       w11,[sp, #0x327]
        000063d0 4a 09 49 0b     add        w10,w10,w9, LSR #0x2
        000063d4 49 01 09 4a     eor        w9,w10,w9
        000063d8 e9 a3 0c 39     strb       w9,[sp, #0x328]
        000063dc 2a 7d 08 53     lsr        w10,w9,#0x8
        000063e0 ea a7 0c 39     strb       w10,[sp, #0x329]
        000063e4 a8 6d c8 4a     eor        w8,w13,w8, ROR #0x1b
        000063e8 2a 7d 10 53     lsr        w10,w9,#0x10
        000063ec ea ab 0c 39     strb       w10,[sp, #0x32a]
        000063f0 2a 7d 18 53     lsr        w10,w9,#0x18
        000063f4 ea af 0c 39     strb       w10,[sp, #0x32b]
        000063f8 ea 07 40 b9     ldr        w10,[sp, #0x4]
        000063fc 29 01 0a 0b     add        w9,w9,w10
        00006400 28 6d c8 4a     eor        w8,w9,w8, ROR #0x1b
        00006404 e8 b3 0c 39     strb       w8,[sp, #0x32c]
        00006408 09 7d 08 53     lsr        w9,w8,#0x8
        0000640c e9 b7 0c 39     strb       w9,[sp, #0x32d]
        00006410 09 7d 10 53     lsr        w9,w8,#0x10
        00006414 e9 bb 0c 39     strb       w9,[sp, #0x32e]
        00006418 08 7d 18 53     lsr        w8,w8,#0x18
        0000641c e8 bf 0c 39     strb       w8,[sp, #0x32f]
        00006420 e8 b3 42 b9     ldr        w8,[sp, #0x2b0]
        00006424 e9 b7 42 b9     ldr        w9,[sp, #0x2b4]
        00006428 ea bb 42 b9     ldr        w10,[sp, #0x2b8]
        0000642c ed 83 0c 91     add        x13,sp,#0x320
        00006430 eb bf 42 b9     ldr        w11,[sp, #0x2bc]
                             LAB_00006434                                    XREF[1]:     00006490(j)  
        00006434 ae 15 40 38     ldrb       w14,[x13], #0x1
        00006438 8e 01 0e 0b     add        w14,w12,w14
        0000643c c8 01 08 4a     eor        w8,w14,w8
        00006440 6f 32 80 52     mov        w15,#0x193
        00006444 0f 20 a0 72     movk       w15,#0x100, LSL #16
        00006448 08 7d 0f 1b     mul        w8,w8,w15
        0000644c 29 1d 48 0b     add        w9,w9,w8, LSR #0x7
        00006450 c9 01 09 0b     add        w9,w14,w9
        00006454 6f 4d 99 52     mov        w15,#0xca6b
        00006458 6f bd b0 72     movk       w15,#0x85eb, LSL #16
        0000645c 29 7d 0f 1b     mul        w9,w9,w15
        00006460 2f 37 8f 52     mov        w15,#0x79b9
        00006464 ef c6 b3 72     movk       w15,#0x9e37, LSL #16
        00006468 ef 19 0a 0b     add        w15,w15,w10, LSL #0x6
        0000646c ef 09 4a 0b     add        w15,w15,w10, LSR #0x2
        00006470 ef 01 09 0b     add        w15,w15,w9
        00006474 ea 01 0a 4a     eor        w10,w15,w10
        00006478 af c6 95 52     mov        w15,#0xae35
        0000647c 4f 56 b8 72     movk       w15,#0xc2b2, LSL #16
        00006480 ce 29 0f 1b     madd       w14,w14,w15,w10
        00006484 cb 6d cb 4a     eor        w11,w14,w11, ROR #0x1b
        00006488 8c 01 04 91     add        x12,x12,#0x100
        0000648c 9f 05 40 f1     cmp        x12,#0x1, LSL #12
        00006490 21 fd ff 54     b.ne       LAB_00006434
        00006494 ff d3 00 f9     str        xzr,[sp, #0x1a0]
        00006498 0c 00 80 d2     mov        x12,#0x0
        0000649c e8 b3 02 b9     str        w8,[sp, #0x2b0]
        000064a0 e9 b7 02 b9     str        w9,[sp, #0x2b4]
        000064a4 cd 04 80 52     mov        w13,#0x26
        000064a8 ed 9b 01 b9     str        w13,[sp, #0x198]
        000064ac 0d 17 80 52     mov        w13,#0xb8
        000064b0 ed 93 01 b9     str        w13,[sp, #0x190]
        000064b4 4f 11 80 52     mov        w15,#0x8a
        000064b8 ea bb 02 b9     str        w10,[sp, #0x2b8]
        000064bc 71 02 80 52     mov        w17,#0x13
        000064c0 21 41 60 1e     fmov       d1,d9
        000064c4 eb bf 02 b9     str        w11,[sp, #0x2bc]
        000064c8 00 41 60 1e     fmov       d0,d8
                             LAB_000064cc                                    XREF[1]:     00006a5c(j)  
        000064cc 00 00 80 52     mov        w0,#0x0
        000064d0 e8 c3 0c 39     strb       w8,[sp, #0x330]
        000064d4 01 7d 08 53     lsr        w1,w8,#0x8
        000064d8 e1 c7 0c 39     strb       w1,[sp, #0x331]
        000064dc 01 7d 10 53     lsr        w1,w8,#0x10
        000064e0 e1 cb 0c 39     strb       w1,[sp, #0x332]
        000064e4 01 7d 18 53     lsr        w1,w8,#0x18
        000064e8 e1 cf 0c 39     strb       w1,[sp, #0x333]
        000064ec 62 7d 18 53     lsr        w2,w11,#0x18
        000064f0 e9 d3 0c 39     strb       w9,[sp, #0x334]
        000064f4 21 7d 08 53     lsr        w1,w9,#0x8
        000064f8 e1 d7 0c 39     strb       w1,[sp, #0x335]
        000064fc 21 7d 10 53     lsr        w1,w9,#0x10
        00006500 e1 db 0c 39     strb       w1,[sp, #0x336]
        00006504 21 7d 18 53     lsr        w1,w9,#0x18
        00006508 e1 df 0c 39     strb       w1,[sp, #0x337]
        0000650c 61 7d 10 53     lsr        w1,w11,#0x10
        00006510 ea e3 0c 39     strb       w10,[sp, #0x338]
        00006514 43 7d 08 53     lsr        w3,w10,#0x8
        00006518 e3 e7 0c 39     strb       w3,[sp, #0x339]
        0000651c 43 7d 10 53     lsr        w3,w10,#0x10
        00006520 e3 eb 0c 39     strb       w3,[sp, #0x33a]
        00006524 43 7d 18 53     lsr        w3,w10,#0x18
        00006528 e3 ef 0c 39     strb       w3,[sp, #0x33b]
        0000652c 63 7d 08 53     lsr        w3,w11,#0x8
        00006530 eb f3 0c 39     strb       w11,[sp, #0x33c]
        00006534 e3 f7 0c 39     strb       w3,[sp, #0x33d]
        00006538 e1 fb 0c 39     strb       w1,[sp, #0x33e]
        0000653c 81 01 80 52     mov        w1,#0xc
        00006540 e2 ff 0c 39     strb       w2,[sp, #0x33f]
        00006544 10 00 00 14     b          LAB_00006584
                             LAB_00006548                                    XREF[2]:     000065a4(j), 000065d4(j)  
        00006548 47 40 5f 38     ldurb      w7,[x2, #-0xc]
        0000654c e6 00 06 4a     eor        w6,w7,w6
        00006550 46 10 00 39     strb       w6,[x2, #0x4]
        00006554 46 50 5f 38     ldurb      w6,[x2, #-0xb]
        00006558 c5 00 05 4a     eor        w5,w6,w5
        0000655c 45 14 00 39     strb       w5,[x2, #0x5]
        00006560 45 60 5f 38     ldurb      w5,[x2, #-0xa]
        00006564 a3 00 03 4a     eor        w3,w5,w3
        00006568 43 18 00 39     strb       w3,[x2, #0x6]
        0000656c 43 70 5f 38     ldurb      w3,[x2, #-0x9]
        00006570 63 00 04 4a     eor        w3,w3,w4
        00006574 43 1c 00 39     strb       w3,[x2, #0x7]
        00006578 21 10 00 91     add        x1,x1,#0x4
        0000657c 3f b0 02 f1     cmp        x1,#0xac
        00006580 c2 02 00 54     b.cs       LAB_000065d8
                             LAB_00006584                                    XREF[1]:     00006544(j)  
        00006584 27 10 00 11     add        w7,w1,#0x4
        00006588 ee c3 0c 91     add        x14,sp,#0x330
        0000658c c2 01 01 8b     add        x2,x14,x1
        00006590 46 00 40 39     ldrb       w6,[x2]
        00006594 45 04 40 39     ldrb       w5,[x2, #0x1]
        00006598 43 08 40 39     ldrb       w3,[x2, #0x2]
        0000659c 44 0c 40 39     ldrb       w4,[x2, #0x3]
        000065a0 ff 04 7e f2     tst        x7,#0xc
        000065a4 21 fd ff 54     b.ne       LAB_00006548
        000065a8 ce ff ff d0     adrp       x14,0x0
        000065ac ce 49 1e 91     add        x14,x14,#0x792
        000065b0 c7 69 65 38     ldrb       w7,[x14, x5, LSL ]=>CRYPT_AES_Encryption_SBox
        000065b4 d0 ff ff d0     adrp       x16,0x0
        000065b8 10 22 1e 91     add        x16,x16,#0x788
        000065bc 13 ca 60 38     ldrb       w19,[x16, w0, SXTW ]=>DAT_00000788               = 01h
        000065c0 c5 69 63 38     ldrb       w5,[x14, x3, LSL ]=>CRYPT_AES_Encryption_SBox
        000065c4 c3 69 64 38     ldrb       w3,[x14, x4, LSL ]=>CRYPT_AES_Encryption_SBox
        000065c8 00 04 00 11     add        w0,w0,#0x1
        000065cc c4 69 66 38     ldrb       w4,[x14, x6, LSL ]=>CRYPT_AES_Encryption_SBox
        000065d0 66 02 07 4a     eor        w6,w19,w7
        000065d4 dd ff ff 17     b          LAB_00006548
                             LAB_000065d8                                    XREF[1]:     00006580(j)  
        000065d8 ce ff ff d0     adrp       x14,0x0
        000065dc ce a1 1d 91     add        x14,x14,#0x768
        000065e0 ed d3 40 f9     ldr        x13,[sp, #0x1a0]
        000065e4 c2 69 ed 3c     ldr        q2,[x14=>DAT_00000768,x13]                       = 55h
        000065e8 ee c3 06 91     add        x14,sp,#0x1b0
        000065ec c3 89 c0 3d     ldr        q3,[x14, #0x220]
        000065f0 42 1c 23 6e     eor        v2.16B,v2.16B,v3.16B
        000065f4 20 01 80 52     mov        w0,#0x9
                             LAB_000065f8                                    XREF[1]:     000068d4(j)  
        000065f8 41 3c 01 0e     umov       w1,v2.B[0x0]
        000065fc d0 ff ff d0     adrp       x16,0x0
        00006600 10 4a 22 91     add        x16,x16,#0x892
        00006604 13 02 21 8b     add        x19,x16,w1, UXTB 
        00006608 41 3c 1b 0e     umov       w1,v2.B[0xd]
        0000660c 07 02 21 8b     add        x7,x16,w1, UXTB 
        00006610 41 3c 15 0e     umov       w1,v2.B[0xa]
        00006614 04 02 21 8b     add        x4,x16,w1, UXTB 
        00006618 41 3c 0f 0e     umov       w1,v2.B[0x7]
        0000661c 01 02 21 8b     add        x1,x16,w1, UXTB 
        00006620 42 3c 09 0e     umov       w2,v2.B[0x4]
        00006624 18 02 22 8b     add        x24,x16,w2, UXTB 
        00006628 42 3c 03 0e     umov       w2,v2.B[0x1]
        0000662c 15 02 22 8b     add        x21,x16,w2, UXTB 
        00006630 42 3c 1d 0e     umov       w2,v2.B[0xe]
        00006634 05 02 22 8b     add        x5,x16,w2, UXTB 
        00006638 42 3c 17 0e     umov       w2,v2.B[0xb]
        0000663c 02 02 22 8b     add        x2,x16,w2, UXTB 
        00006640 43 3c 11 0e     umov       w3,v2.B[0x8]
        00006644 19 02 23 8b     add        x25,x16,w3, UXTB 
        00006648 43 3c 0b 0e     umov       w3,v2.B[0x5]
        0000664c 16 02 23 8b     add        x22,x16,w3, UXTB 
        00006650 43 3c 05 0e     umov       w3,v2.B[0x2]
        00006654 06 02 23 8b     add        x6,x16,w3, UXTB 
        00006658 43 3c 1f 0e     umov       w3,v2.B[0xf]
        0000665c 03 02 23 8b     add        x3,x16,w3, UXTB 
        00006660 54 3c 19 0e     umov       w20,v2.B[0xc]
        00006664 1a 02 34 8b     add        x26,x16,w20, UXTB 
        00006668 54 3c 13 0e     umov       w20,v2.B[0x9]
        0000666c 17 02 34 8b     add        x23,x16,w20, UXTB 
        00006670 54 3c 0d 0e     umov       w20,v2.B[0x6]
        00006674 5b 3c 07 0e     umov       w27,v2.B[0x3]
        00006678 ee c3 0c 91     add        x14,sp,#0x330
        0000667c c4 79 e0 3c     ldr        q4,[x14,x0, lsl #4]
        00006680 14 02 34 8b     add        x20,x16,w20, UXTB 
        00006684 9c 3c 01 0e     umov       w28,v4.B[0x0]
        00006688 82 03 27 1e     fmov       s2,w28
        0000668c 9c 3c 09 0e     umov       w28,v4.B[0x4]
        00006690 82 1f 06 4e     mov        v2.H[0x1],w28
        00006694 9c 3c 11 0e     umov       w28,v4.B[0x8]
        00006698 82 1f 0a 4e     mov        v2.H[0x2],w28
        0000669c 9c 3c 19 0e     umov       w28,v4.B[0xc]
        000066a0 82 1f 0e 4e     mov        v2.H[0x3],w28
        000066a4 63 02 40 0d     ld1        {v3.B}[0],[x19]
        000066a8 03 0b 40 0d     ld1        {v3.B}[2],[x24]
        000066ac 23 13 40 0d     ld1        {v3.B}[4],[x25]
        000066b0 43 1b 40 0d     ld1        {v3.B}[6],[x26]
        000066b4 13 02 3b 8b     add        x19,x16,w27, UXTB 
        000066b8 42 1c 23 2e     eor        v2.8B,v2.8B,v3.8B
        000066bc 46 54 18 0f     shl        v6.4H,v2.4H,0x8
        000066c0 98 3c 03 0e     umov       w24,v4.B[0x1]
        000066c4 03 03 27 1e     fmov       s3,w24
        000066c8 98 3c 0b 0e     umov       w24,v4.B[0x5]
        000066cc 03 1f 06 4e     mov        v3.H[0x1],w24
        000066d0 98 3c 13 0e     umov       w24,v4.B[0x9]
        000066d4 03 1f 0a 4e     mov        v3.H[0x2],w24
        000066d8 98 3c 1b 0e     umov       w24,v4.B[0xd]
        000066dc 03 1f 0e 4e     mov        v3.H[0x3],w24
        000066e0 e5 00 40 0d     ld1        {v5.B}[0],[x7]
        000066e4 a5 0a 40 0d     ld1        {v5.B}[2],[x21]
        000066e8 c5 12 40 0d     ld1        {v5.B}[4],[x22]
        000066ec e5 1a 40 0d     ld1        {v5.B}[6],[x23]
        000066f0 63 1c 25 2e     eor        v3.8B,v3.8B,v5.8B
        000066f4 87 3c 05 0e     umov       w7,v4.B[0x2]
        000066f8 e5 00 27 1e     fmov       s5,w7
        000066fc 87 3c 0d 0e     umov       w7,v4.B[0x6]
        00006700 e5 1c 06 4e     mov        v5.H[0x1],w7
        00006704 87 3c 15 0e     umov       w7,v4.B[0xa]
        00006708 e5 1c 0a 4e     mov        v5.H[0x2],w7
        0000670c 87 3c 1d 0e     umov       w7,v4.B[0xe]
        00006710 e5 1c 0e 4e     mov        v5.H[0x3],w7
        00006714 87 00 40 0d     ld1        {v7.B}[0],[x4]
        00006718 a7 08 40 0d     ld1        {v7.B}[2],[x5]
        0000671c c7 10 40 0d     ld1        {v7.B}[4],[x6]
        00006720 70 54 18 0f     shl        v16.4H,v3.4H,0x8
        00006724 87 1a 40 0d     ld1        {v7.B}[6],[x20]
        00006728 a5 1c 27 2e     eor        v5.8B,v5.8B,v7.8B
        0000672c 84 3c 07 0e     umov       w4,v4.B[0x3]
        00006730 b1 54 18 0f     shl        v17.4H,v5.4H,0x8
        00006734 87 00 27 1e     fmov       s7,w4
        00006738 84 3c 0f 0e     umov       w4,v4.B[0x7]
        0000673c 87 1c 06 4e     mov        v7.H[0x1],w4
        00006740 84 3c 17 0e     umov       w4,v4.B[0xb]
        00006744 87 1c 0a 4e     mov        v7.H[0x2],w4
        00006748 84 3c 1f 0e     umov       w4,v4.B[0xf]
        0000674c 87 1c 0e 4e     mov        v7.H[0x3],w4
        00006750 24 00 40 0d     ld1        {v4.B}[0],[x1]
        00006754 44 08 40 0d     ld1        {v4.B}[2],[x2]
        00006758 64 10 40 0d     ld1        {v4.B}[4],[x3]
        0000675c 64 1a 40 0d     ld1        {v4.B}[6],[x19]
        00006760 e4 1c 24 2e     eor        v4.8B,v7.8B,v4.8B
        00006764 92 54 18 0f     shl        v18.4H,v4.4H,0x8
        00006768 47 84 62 0e     add        v7.4H,v2.4H,v2.4H
        0000676c f3 54 18 0f     shl        v19.4H,v7.4H,0x8
        00006770 c6 a8 60 0e     cmlt       v6.4H,v6.4H,#0
        00006774 c6 1c 2a 0e     and        v6.8B,v6.8B,v10.8B
        00006778 c6 1c 27 2e     eor        v6.8B,v6.8B,v7.8B
        0000677c c7 84 66 0e     add        v7.4H,v6.4H,v6.4H
        00006780 f4 54 18 0f     shl        v20.4H,v7.4H,0x8
        00006784 73 aa 60 0e     cmlt       v19.4H,v19.4H,#0
        00006788 73 1e 2a 0e     and        v19.8B,v19.8B,v10.8B
        0000678c e7 1c 33 2e     eor        v7.8B,v7.8B,v19.8B
        00006790 f3 84 67 0e     add        v19.4H,v7.4H,v7.4H
        00006794 94 aa 60 0e     cmlt       v20.4H,v20.4H,#0
        00006798 94 1e 2a 0e     and        v20.8B,v20.8B,v10.8B
        0000679c 94 1e 33 2e     eor        v20.8B,v20.8B,v19.8B
        000067a0 73 84 63 0e     add        v19.4H,v3.4H,v3.4H
        000067a4 75 56 18 0f     shl        v21.4H,v19.4H,0x8
        000067a8 10 aa 60 0e     cmlt       v16.4H,v16.4H,#0
        000067ac 10 1e 2a 0e     and        v16.8B,v16.8B,v10.8B
        000067b0 16 1e 33 2e     eor        v22.8B,v16.8B,v19.8B
        000067b4 d0 86 76 0e     add        v16.4H,v22.4H,v22.4H
        000067b8 13 56 18 0f     shl        v19.4H,v16.4H,0x8
        000067bc b5 aa 60 0e     cmlt       v21.4H,v21.4H,#0
        000067c0 b5 1e 2a 0e     and        v21.8B,v21.8B,v10.8B
        000067c4 15 1e 35 2e     eor        v21.8B,v16.8B,v21.8B
        000067c8 b0 86 75 0e     add        v16.4H,v21.4H,v21.4H
        000067cc 73 aa 60 0e     cmlt       v19.4H,v19.4H,#0
        000067d0 73 1e 2a 0e     and        v19.8B,v19.8B,v10.8B
        000067d4 70 1e 30 2e     eor        v16.8B,v19.8B,v16.8B
        000067d8 b3 84 65 0e     add        v19.4H,v5.4H,v5.4H
        000067dc 77 56 18 0f     shl        v23.4H,v19.4H,0x8
        000067e0 31 aa 60 0e     cmlt       v17.4H,v17.4H,#0
        000067e4 31 1e 2a 0e     and        v17.8B,v17.8B,v10.8B
        000067e8 38 1e 33 2e     eor        v24.8B,v17.8B,v19.8B
        000067ec 11 87 78 0e     add        v17.4H,v24.4H,v24.4H
        000067f0 33 56 18 0f     shl        v19.4H,v17.4H,0x8
        000067f4 f7 aa 60 0e     cmlt       v23.4H,v23.4H,#0
        000067f8 f7 1e 2a 0e     and        v23.8B,v23.8B,v10.8B
        000067fc 37 1e 37 2e     eor        v23.8B,v17.8B,v23.8B
        00006800 f1 86 77 0e     add        v17.4H,v23.4H,v23.4H
        00006804 73 aa 60 0e     cmlt       v19.4H,v19.4H,#0
        00006808 73 1e 2a 0e     and        v19.8B,v19.8B,v10.8B
        0000680c 71 1e 31 2e     eor        v17.8B,v19.8B,v17.8B
        00006810 93 84 64 0e     add        v19.4H,v4.4H,v4.4H
        00006814 79 56 18 0f     shl        v25.4H,v19.4H,0x8
        00006818 52 aa 60 0e     cmlt       v18.4H,v18.4H,#0
        0000681c 52 1e 2a 0e     and        v18.8B,v18.8B,v10.8B
        00006820 5a 1e 33 2e     eor        v26.8B,v18.8B,v19.8B
        00006824 52 87 7a 0e     add        v18.4H,v26.4H,v26.4H
        00006828 53 56 18 0f     shl        v19.4H,v18.4H,0x8
        0000682c 39 ab 60 0e     cmlt       v25.4H,v25.4H,#0
        00006830 39 1f 2a 0e     and        v25.8B,v25.8B,v10.8B
        00006834 59 1e 39 2e     eor        v25.8B,v18.8B,v25.8B
        00006838 32 87 79 0e     add        v18.4H,v25.4H,v25.4H
        0000683c 73 aa 60 0e     cmlt       v19.4H,v19.4H,#0
        00006840 73 1e 2a 0e     and        v19.8B,v19.8B,v10.8B
        00006844 7b 1e 32 2e     eor        v27.8B,v19.8B,v18.8B
        00006848 b2 1c 23 2e     eor        v18.8B,v5.8B,v3.8B
        0000684c 52 1e 24 2e     eor        v18.8B,v18.8B,v4.8B
        00006850 52 1e 26 2e     eor        v18.8B,v18.8B,v6.8B
        00006854 52 1e 36 2e     eor        v18.8B,v18.8B,v22.8B
        00006858 52 1e 27 2e     eor        v18.8B,v18.8B,v7.8B
        0000685c 52 1e 37 2e     eor        v18.8B,v18.8B,v23.8B
        00006860 52 1e 34 2e     eor        v18.8B,v18.8B,v20.8B
        00006864 1c 1e 31 2e     eor        v28.8B,v16.8B,v17.8B
        00006868 50 1e 3c 2e     eor        v16.8B,v18.8B,v28.8B
        0000686c 10 1e 3b 2e     eor        v16.8B,v16.8B,v27.8B
        00006870 bd 1c 22 2e     eor        v29.8B,v5.8B,v2.8B
        00006874 bd 1f 24 2e     eor        v29.8B,v29.8B,v4.8B
        00006878 b6 1f 36 2e     eor        v22.8B,v29.8B,v22.8B
        0000687c d6 1e 38 2e     eor        v22.8B,v22.8B,v24.8B
        00006880 d6 1e 35 2e     eor        v22.8B,v22.8B,v21.8B
        00006884 d6 1e 39 2e     eor        v22.8B,v22.8B,v25.8B
        00006888 d6 1e 34 2e     eor        v22.8B,v22.8B,v20.8B
        0000688c d6 1e 3c 2e     eor        v22.8B,v22.8B,v28.8B
        00006890 d1 1e 3b 2e     eor        v17.8B,v22.8B,v27.8B
        00006894 62 1c 22 2e     eor        v2.8B,v3.8B,v2.8B
        00006898 42 1c 3a 2e     eor        v2.8B,v2.8B,v26.8B
        0000689c 42 1c 34 2e     eor        v2.8B,v2.8B,v20.8B
        000068a0 42 1c 3c 2e     eor        v2.8B,v2.8B,v28.8B
        000068a4 42 1c 3b 2e     eor        v2.8B,v2.8B,v27.8B
        000068a8 03 1f 24 2e     eor        v3.8B,v24.8B,v4.8B
        000068ac 63 1c 27 2e     eor        v3.8B,v3.8B,v7.8B
        000068b0 63 1c 37 2e     eor        v3.8B,v3.8B,v23.8B
        000068b4 72 1c 22 2e     eor        v18.8B,v3.8B,v2.8B
        000068b8 c3 1c 25 2e     eor        v3.8B,v6.8B,v5.8B
        000068bc 63 1c 35 2e     eor        v3.8B,v3.8B,v21.8B
        000068c0 63 1c 39 2e     eor        v3.8B,v3.8B,v25.8B
        000068c4 73 1c 22 2e     eor        v19.8B,v3.8B,v2.8B
        000068c8 e2 17 c0 3d     ldr        q2,[sp, #0x50]
        000068cc 02 62 02 4e     tbl        v2.16B,{v16.16B,v17.16B,v18.16B,v19.16B},v2.16B
        000068d0 00 04 00 f1     subs       x0,x0,#0x1
        000068d4 28 e9 ff 54     b.hi       LAB_000065f8
        000068d8 ce ff ff d0     adrp       x14,0x0
        000068dc ce a1 1d 91     add        x14,x14,#0x768
        000068e0 c0 11 0c 8b     add        x0,x14,x12, LSL #0x4
        000068e4 01 3e 02 0e     umov       w1,v16.H[0x0]
        000068e8 21 1c 40 92     and        x1,x1,#0xff
        000068ec cd ff ff d0     adrp       x13,0x0
        000068f0 ad 49 22 91     add        x13,x13,#0x892
        000068f4 b5 69 61 38     ldrb       w21,[x13, x1, LSL ]=>CRYPT_AES_Decryption_SBox
        000068f8 21 3e 0e 0e     umov       w1,v17.H[0x3]
        000068fc 22 1c 40 92     and        x2,x1,#0xff
        00006900 41 3e 0a 0e     umov       w1,v18.H[0x2]
        00006904 a3 01 21 8b     add        x3,x13,w1, UXTB 
        00006908 61 3e 06 0e     umov       w1,v19.H[0x1]
        0000690c a4 01 21 8b     add        x4,x13,w1, UXTB 
        00006910 01 3e 06 0e     umov       w1,v16.H[0x1]
        00006914 a5 01 21 8b     add        x5,x13,w1, UXTB 
        00006918 21 3e 02 0e     umov       w1,v17.H[0x0]
        0000691c a6 01 21 8b     add        x6,x13,w1, UXTB 
        00006920 41 3e 0e 0e     umov       w1,v18.H[0x3]
        00006924 a7 01 21 8b     add        x7,x13,w1, UXTB 
        00006928 61 3e 0a 0e     umov       w1,v19.H[0x2]
        0000692c b3 01 21 8b     add        x19,x13,w1, UXTB 
        00006930 01 3e 0a 0e     umov       w1,v16.H[0x2]
        00006934 b4 01 21 8b     add        x20,x13,w1, UXTB 
        00006938 21 3e 06 0e     umov       w1,v17.H[0x1]
        0000693c a1 01 21 8b     add        x1,x13,w1, UXTB 
        00006940 56 3e 02 0e     umov       w22,v18.H[0x0]
        00006944 77 3e 0e 0e     umov       w23,v19.H[0x3]
        00006948 18 3e 0e 0e     umov       w24,v16.H[0x3]
        0000694c b6 01 36 8b     add        x22,x13,w22, UXTB 
        00006950 39 3e 0a 0e     umov       w25,v17.H[0x2]
        00006954 39 1f 40 92     and        x25,x25,#0xff
        00006958 b9 69 79 38     ldrb       w25,[x13, x25, LSL ]=>CRYPT_AES_Decryption_SBo
        0000695c b7 01 37 8b     add        x23,x13,w23, UXTB 
        00006960 5a 3e 06 0e     umov       w26,v18.H[0x1]
        00006964 5a 1f 40 92     and        x26,x26,#0xff
        00006968 ba 69 7a 38     ldrb       w26,[x13, x26, LSL ]=>CRYPT_AES_Decryption_SBo
        0000696c b8 01 38 8b     add        x24,x13,w24, UXTB 
        00006970 7b 3e 02 0e     umov       w27,v19.H[0x0]
        00006974 7b 1f 40 92     and        x27,x27,#0xff
        00006978 bb 69 7b 38     ldrb       w27,[x13, x27, LSL ]=>CRYPT_AES_Decryption_SBo
        0000697c fc f7 4c 39     ldrb       w28,[sp, #0x33d]
        00006980 fe fb 4c 39     ldrb       w30,[sp, #0x33e]
        00006984 f0 ff 4c 39     ldrb       w16,[sp, #0x33f]
        00006988 ee 9b 41 b9     ldr        w14,[sp, #0x198]
        0000698c ce 01 08 4a     eor        w14,w14,w8
        00006990 d5 01 15 4a     eor        w21,w14,w21
        00006994 ee 93 41 b9     ldr        w14,[sp, #0x190]
        00006998 ce 01 1c 4a     eor        w14,w14,w28
        0000699c 2e 03 0e 4a     eor        w14,w25,w14
        000069a0 ef 01 1e 4a     eor        w15,w15,w30
        000069a4 4f 03 0f 4a     eor        w15,w26,w15
        000069a8 30 02 10 4a     eor        w16,w17,w16
        000069ac 70 03 10 4a     eor        w16,w27,w16
        000069b0 f1 c3 0c 91     add        x17,sp,#0x330
        000069b4 22 12 40 fc     ldur       d2,[x17, #0x1]
        000069b8 a3 69 62 3c     ldr        b3,[x13=>CRYPT_AES_Decryption_SBox_Inverse,x2]
        000069bc 63 04 40 0d     ld1        {v3.B}[1],[x3]
        000069c0 83 08 40 0d     ld1        {v3.B}[2],[x4]
        000069c4 a3 0c 40 0d     ld1        {v3.B}[3],[x5]
        000069c8 c3 10 40 0d     ld1        {v3.B}[4],[x6]
        000069cc e3 14 40 0d     ld1        {v3.B}[5],[x7]
        000069d0 63 1a 40 0d     ld1        {v3.B}[6],[x19]
        000069d4 83 1e 40 0d     ld1        {v3.B}[7],[x20]
        000069d8 21 1c 22 2e     eor        v1.8B,v1.8B,v2.8B
        000069dc 61 1c 21 2e     eor        v1.8B,v3.8B,v1.8B
        000069e0 22 92 40 bc     ldur       s2,[x17, #0x9]
        000069e4 42 a4 08 2f     uxtl       v2.8H,v2.8B
        000069e8 23 00 40 0d     ld1        {v3.B}[0],[x1]
        000069ec c3 0a 40 0d     ld1        {v3.B}[2],[x22]
        000069f0 e3 12 40 0d     ld1        {v3.B}[4],[x23]
        000069f4 03 1b 40 0d     ld1        {v3.B}[6],[x24]
        000069f8 00 1c 22 2e     eor        v0.8B,v0.8B,v2.8B
        000069fc 60 1c 20 2e     eor        v0.8B,v3.8B,v0.8B
        00006a00 ed 03 0c 91     add        x13,sp,#0x300
        00006a04 f1 d3 40 f9     ldr        x17,[sp, #0x1a0]
        00006a08 ad 01 11 8b     add        x13,x13,x17
        00006a0c b5 01 00 39     strb       w21,[x13]
        00006a10 a1 11 00 fc     stur       d1,[x13, #0x1]
        00006a14 00 18 00 0e     uzp1       v0.8B,v0.8B,v0.8B
        00006a18 a0 91 00 bc     stur       s0,[x13, #0x9]
        00006a1c ae 35 00 39     strb       w14,[x13, #0xd]
        00006a20 af 39 00 39     strb       w15,[x13, #0xe]
        00006a24 b0 3d 00 39     strb       w16,[x13, #0xf]
        00006a28 0d 00 40 39     ldrb       w13,[x0]=>DAT_00000768                           = 55h
        00006a2c ed 9b 01 b9     str        w13,[sp, #0x198]
        00006a30 01 10 40 fc     ldur       d1,[x0, #0x1]=>DAT_00000769                      = 9EDDBB24E8EE1000h
        00006a34 00 90 40 bc     ldur       s0,[x0, #0x9]=>DAT_00000771                      = 15A77BA4h
        00006a38 00 a4 08 2f     uxtl       v0.8H,v0.8B
        00006a3c 0d 34 40 39     ldrb       w13,[x0, #0xd]=>DAT_00000775                     = A7h
        00006a40 ed 93 01 b9     str        w13,[sp, #0x190]
        00006a44 0f 38 40 39     ldrb       w15,[x0, #0xe]=>DAT_00000776                     = 4Ch
        00006a48 11 3c 40 39     ldrb       w17,[x0, #0xf]=>DAT_00000777                     = D4h
        00006a4c 8c 05 00 91     add        x12,x12,#0x1
        00006a50 0d 02 80 52     mov        w13,#0x10
        00006a54 ed d3 00 f9     str        x13,[sp, #0x1a0]
        00006a58 9f 09 00 f1     cmp        x12,#0x2
        00006a5c 81 d3 ff 54     b.ne       LAB_000064cc
        00006a60 e0 03 43 bd     ldr        s0,[sp, #0x300]
        00006a64 00 a4 08 2f     uxtl       v0.8H,v0.8B
        00006a68 00 18 00 0e     uzp1       v0.8B,v0.8B,v0.8B
        00006a6c 08 00 26 1e     fmov       w8,s0
        00006a70 49 68 89 52     mov        w9,#0x4b42
        00006a74 29 69 aa 72     movk       w9,#0x5349, LSL #16
        00006a78 1f 01 09 6b     cmp        w8,w9
        00006a7c 53 00 00 d0     adrp       x19,0x10000
        00006a80 73 22 40 f9     ldr        x19,[x19, #offset ->_gWidth]                     = 00018028
        00006a84 5a 00 00 d0     adrp       x26,0x10000
        00006a88 5a 1f 40 f9     ldr        x26,[x26, #offset ->_gRowPixels]                 = 00018020
        00006a8c f4 c3 00 32     orr        w20,wzr,#0x1010101
        00006a90 f5 c3 06 91     add        x21,sp,#0x1b0
        00006a94 e1 8b ff 54     b.ne       LAB_00005c10
        00006a98 e8 13 4c 39     ldrb       w8,[sp, #0x304]
        00006a9c 08 1d 00 12     and        w8,w8,#0xff
        00006aa0 1f 0d 01 71     cmp        w8,#0x43
        00006aa4 61 8b ff 54     b.ne       LAB_00005c10
        00006aa8 e8 17 4c 39     ldrb       w8,[sp, #0x305]
        00006aac 1f ed 01 71     cmp        w8,#0x7b
        00006ab0 01 8b ff 54     b.ne       LAB_00005c10
        00006ab4 e8 c3 06 91     add        x8,sp,#0x1b0
        00006ab8 00 85 4a ad     ldp        q0,q1,[x8, #0x150]
        00006abc e8 3b 40 f9     ldr        x8,[sp, #0x70]
        00006ac0 00 05 00 ad     stp        q0,q1,[x8]
        00006ac4 ff 83 0b 39     strb       wzr,[sp, #0x2e0]
        00006ac8 28 00 80 52     mov        w8,#0x1
        00006acc e8 87 0a 39     strb       w8,[sp, #0x2a1]
        00006ad0 50 fc ff 17     b          LAB_00005c10
                             LAB_00006ad4                                    XREF[1]:     00005f34(j)  
        00006ad4 3f 25 00 71     cmp        w9,#0x9
        00006ad8 88 00 00 54     b.hi       LAB_00006ae8
        00006adc aa 42 29 8b     add        x10,x21,w9, UXTW 
        00006ae0 4a 79 40 39     ldrb       w10,[x10, #0x1e]
        00006ae4 aa a2 ff 34     cbz        w10,LAB_00005f38
                             LAB_00006ae8                                    XREF[19]:    00005e78(j), 00005e80(j), 
                                                                                          00005e90(j), 00005ea0(j), 
                                                                                          00005eb0(j), 00005ec8(j), 
                                                                                          00005edc(j), 00005ef0(j), 
                                                                                          00005f08(j), 00005f1c(j), 
                                                                                          00005f30(j), 00005f48(j), 
                                                                                          00005f5c(j), 00005f70(j), 
                                                                                          00005f7c(j), 00005f88(j), 
                                                                                          00005f94(j), 00005fa0(j), 
                                                                                          00006ad8(j)  
        00006ae8 28 00 80 52     mov        w8,#0x1
        00006aec e8 83 0a 39     strb       w8,[sp, #0x2a0]
                             LAB_00006af0                                    XREF[2]:     00005f60(j), 00005f74(j)  
        00006af0 e8 c3 06 91     add        x8,sp,#0x1b0
        00006af4 29 20 80 52     mov        w9,#0x101
        00006af8 09 31 0f 78     sturh      w9,[x8, #0xf3]
                             LAB_00006afc                                    XREF[3]:     000043e0(j), 0000523c(j), 
                                                                                          000053b8(j)  
        00006afc 48 00 00 d0     adrp       x8,0x10000
        00006b00 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00006b04 09 01 80 b9     ldrsw      x9,[x8]=>_gHeight                                = ??
        00006b08 e8 89 9d 52     mov        w8,#0xec4f
        00006b0c 88 d8 a9 72     movk       w8,#0x4ec4, LSL #16
        00006b10 28 7d 28 9b     smull      x8,w9,w8
        00006b14 0a fd 7f d3     lsr        x10,x8,#0x3f
        00006b18 08 fd 63 93     asr        x8,x8,#0x23
        00006b1c 0a 01 0a 0b     add        w10,w8,w10
        00006b20 68 02 80 b9     ldrsw      x8,[x19]=>_gWidth                                = ??
        00006b24 2b c7 91 52     mov        w11,#0x8e39
        00006b28 6b 1c a7 72     movk       w11,#0x38e3, LSL #16
        00006b2c 0b 7d 2b 9b     smull      x11,w8,w11
        00006b30 6c fd 7f d3     lsr        x12,x11,#0x3f
        00006b34 6b fd 62 93     asr        x11,x11,#0x22
        00006b38 6b 01 0c 0b     add        w11,w11,w12
        00006b3c 5f 01 0b 6b     cmp        w10,w11
        00006b40 4d b1 8b 1a     csel       w13,w10,w11,lt
        00006b44 bf 21 00 71     cmp        w13,#0x8
        00006b48 0a 01 80 52     mov        w10,#0x8
        00006b4c ae c1 8a 1a     csel       w14,w13,w10,gt
        00006b50 ca 09 0e 0b     add        w10,w14,w14, LSL #0x2
        00006b54 4b 79 1f 53     lsl        w11,w10,#0x1
        00006b58 4f 75 1e 53     lsl        w15,w10,#0x2
        00006b5c eb af 00 b9     str        w11,[sp, #0xac]
        00006b60 0a 01 0b 4b     sub        w10,w8,w11
        00006b64 4a 7d 4a 0b     add        w10,w10,w10, LSR #0x1f
        00006b68 4a 7d 01 13     asr        w10,w10,#0x1
        00006b6c ea 8b 01 b9     str        w10,[sp, #0x188]
        00006b70 2a 01 0f 4b     sub        w10,w9,w15
        00006b74 4a 7d 4a 0b     add        w10,w10,w10, LSR #0x1f
        00006b78 4c 7d 01 13     asr        w12,w10,#0x1
        00006b7c 2a 5d 94 52     mov        w10,#0xa2e9
        00006b80 6a d1 a5 72     movk       w10,#0x2e8b, LSL #16
        00006b84 ca 7d aa 9b     umull      x10,w14,w10
        00006b88 4a fd 61 d3     lsr        x10,x10,#0x21
        00006b8c bf 81 00 71     cmp        w13,#0x20
        00006b90 4b 00 80 52     mov        w11,#0x2
        00006b94 4a c1 8b 1a     csel       w10,w10,w11,gt
        00006b98 eb 03 0e aa     mov        x11,x14
        00006b9c ea cb 00 f9     str        x10,[sp, #0x190]
        00006ba0 ca 79 1f 53     lsl        w10,w14,#0x1
        00006ba4 ec e7 00 b9     str        w12,[sp, #0xe4]
        00006ba8 ea 37 16 29     stp        w10,w13,[sp, #0xb0]
        00006bac 8a 01 0a 0b     add        w10,w12,w10
        00006bb0 ea bb 00 f9     str        x10,[sp, #0x170]
        00006bb4 ea 8b 4a 39     ldrb       w10,[sp, #0x2a2]
        00006bb8 ee a3 01 b9     str        w14,[sp, #0x1a0]
        00006bbc 6a 3f 00 36     tbz        w10,#0x0,LAB_000073a8
        00006bc0 e8 8f 4a 39     ldrb       w8,[sp, #0x2a3]
        00006bc4 a8 ff 00 37     tbnz       w8,#0x0,LAB_00008bb8
        00006bc8 08 00 80 52     mov        w8,#0x0
        00006bcc e9 97 4a 39     ldrb       w9,[sp, #0x2a5]
        00006bd0 3f 05 00 71     cmp        w9,#0x1
        00006bd4 4b 00 00 d0     adrp       x11,0x10000
        00006bd8 6b 21 40 f9     ldr        x11,[x11, #offset ->_gWidth]                     = 00018028
        00006bdc ec cb 40 f9     ldr        x12,[sp, #0x190]
        00006be0 a0 11 01 54     b.eq       LAB_00008e14
                             LAB_00006be4                                    XREF[1]:     00008e10(j)  
        00006be4 e9 93 4a 39     ldrb       w9,[sp, #0x2a4]
        00006be8 3f 05 00 71     cmp        w9,#0x1
        00006bec ea b7 40 b9     ldr        w10,[sp, #0xb4]
        00006bf0 e1 6f 01 54     b.ne       LAB_000099ec
                             LAB_00006bf4                                    XREF[1]:     000099e8(j)  
        00006bf4 c8 02 80 52     mov        w8,#0x16
        00006bf8 99 7d 08 1b     mul        w25,w12,w8
        00006bfc e8 bb 40 f9     ldr        x8,[sp, #0x170]
        00006c00 0e 01 19 0b     add        w14,w8,w25
        00006c04 68 55 95 52     mov        w8,#0xaaab
        00006c08 48 55 b5 72     movk       w8,#0xaaaa, LSL #16
        00006c0c e9 a3 41 b9     ldr        w9,[sp, #0x1a0]
        00006c10 28 7d a8 9b     umull      x8,w9,w8
        00006c14 08 fd 61 d3     lsr        x8,x8,#0x21
        00006c18 5f 45 00 71     cmp        w10,#0x11
        00006c1c a9 00 80 52     mov        w9,#0x5
        00006c20 18 c1 89 1a     csel       w24,w8,w9,gt
        00006c24 e8 8b 82 b9     ldrsw      x8,[sp, #0x288]
        00006c28 1f 05 00 f1     cmp        x8,#0x1
        00006c2c e9 07 9f 1a     cset       w9,ne
        00006c30 08 f1 7d d3     lsl        x8,x8,#0x3
        00006c34 ca ff ff d0     adrp       x10,0x0
        00006c38 4a b1 1b 91     add        x10,x10,#0x6ec
        00006c3c 48 69 68 78     ldrh       w8,[x10, x8, LSL #0x0]=>DAT_000006fc             = 0E40h
        00006c40 2a 75 1e 53     lsl        w10,w9,#0x2
        00006c44 1f 01 12 72     tst        w8,#0x4000
        00006c48 49 01 89 1a     csel       w9,w10,w9,eq
        00006c4c 3f 09 00 71     cmp        w9,#0x2
        00006c50 4c 00 80 52     mov        w12,#0x2
        00006c54 2a 31 8c 1a     csel       w10,w9,w12,cc
        00006c58 1f 01 13 72     tst        w8,#0x2000
        00006c5c 29 01 8a 1a     csel       w9,w9,w10,eq
        00006c60 3f 0d 00 71     cmp        w9,#0x3
        00006c64 6d 00 80 52     mov        w13,#0x3
        00006c68 2a 31 8d 1a     csel       w10,w9,w13,cc
        00006c6c 1f 01 14 72     tst        w8,#0x1000
        00006c70 29 01 8a 1a     csel       w9,w9,w10,eq
        00006c74 1f 01 15 72     tst        w8,#0x800
        00006c78 29 01 9f 1a     csel       w9,w9,wzr,eq
        00006c7c 3f 01 00 71     cmp        w9,#0x0
        00006c80 ea 07 9f 1a     cset       w10,ne
        00006c84 1f 01 16 72     tst        w8,#0x400
        00006c88 29 01 8a 1a     csel       w9,w9,w10,eq
        00006c8c 3f 09 00 71     cmp        w9,#0x2
        00006c90 2a 31 8c 1a     csel       w10,w9,w12,cc
        00006c94 1f 01 17 72     tst        w8,#0x200
        00006c98 29 01 8a 1a     csel       w9,w9,w10,eq
        00006c9c 3f 0d 00 71     cmp        w9,#0x3
        00006ca0 2a 31 8d 1a     csel       w10,w9,w13,cc
        00006ca4 1f 01 18 72     tst        w8,#0x100
        00006ca8 29 01 8a 1a     csel       w9,w9,w10,eq
        00006cac 1f 01 19 72     tst        w8,#0x80
        00006cb0 29 01 9f 1a     csel       w9,w9,wzr,eq
        00006cb4 3f 01 00 71     cmp        w9,#0x0
        00006cb8 ea 07 9f 1a     cset       w10,ne
        00006cbc 1f 01 1a 72     tst        w8,#0x40
        00006cc0 29 01 8a 1a     csel       w9,w9,w10,eq
        00006cc4 3f 09 00 71     cmp        w9,#0x2
        00006cc8 2a 31 8c 1a     csel       w10,w9,w12,cc
        00006ccc 1f 01 1b 72     tst        w8,#0x20
        00006cd0 29 01 8a 1a     csel       w9,w9,w10,eq
        00006cd4 3f 0d 00 71     cmp        w9,#0x3
        00006cd8 2a 31 8d 1a     csel       w10,w9,w13,cc
        00006cdc 1f 01 1c 72     tst        w8,#0x10
        00006ce0 29 01 8a 1a     csel       w9,w9,w10,eq
        00006ce4 1f 01 1d 72     tst        w8,#0x8
        00006ce8 29 01 9f 1a     csel       w9,w9,wzr,eq
        00006cec 3f 01 00 71     cmp        w9,#0x0
        00006cf0 ea 07 9f 1a     cset       w10,ne
        00006cf4 1f 01 1e 72     tst        w8,#0x4
        00006cf8 29 01 8a 1a     csel       w9,w9,w10,eq
        00006cfc 3f 09 00 71     cmp        w9,#0x2
        00006d00 57 00 80 52     mov        w23,#0x2
        00006d04 2a 31 8c 1a     csel       w10,w9,w12,cc
        00006d08 1f 01 1f 72     tst        w8,#0x2
        00006d0c 29 01 8a 1a     csel       w9,w9,w10,eq
        00006d10 3f 0d 00 71     cmp        w9,#0x3
        00006d14 2a 31 8d 1a     csel       w10,w9,w13,cc
        00006d18 1f 01 00 72     tst        w8,#0x1
        00006d1c 28 01 8a 1a     csel       w8,w9,w10,eq
        00006d20 1f 11 00 71     cmp        w8,#0x4
        00006d24 e8 03 88 1a     csel       w8,wzr,w8,eq
        00006d28 e8 93 00 b9     str        w8,[sp, #0x90]
        00006d2c 09 0b 18 0b     add        w9,w24,w24, LSL #0x2
        00006d30 d3 7d ae 0a     bic        w19,w14,w14, ASR #0x1f
        00006d34 28 49 00 11     add        w8,w9,#0x12
        00006d38 6a 01 40 b9     ldr        w10,[x11]=>_gWidth                               = ??
        00006d3c 1f 01 0a 6b     cmp        w8,w10
        00006d40 08 b1 8a 1a     csel       w8,w8,w10,lt
        00006d44 ee 73 01 b9     str        w14,[sp, #0x170]
        00006d48 ca 89 00 11     add        w10,w14,#0x22
        00006d4c ea 8f 00 b9     str        w10,[sp, #0x8c]
        00006d50 49 01 09 0b     add        w9,w10,w9
        00006d54 4a 00 00 d0     adrp       x10,0x10000
        00006d58 4a 19 40 f9     ldr        x10,[x10, #offset ->_gHeight]                    = 00018018
        00006d5c 4a 01 40 b9     ldr        w10,[x10]=>_gHeight                              = ??
        00006d60 3f 01 0a 6b     cmp        w9,w10
        00006d64 34 b1 8a 1a     csel       w20,w9,w10,lt
        00006d68 7f 02 14 6b     cmp        w19,w20
        00006d6c 4a 02 00 54     b.ge       LAB_00006db4
        00006d70 1f 4d 00 71     cmp        w8,#0x13
        00006d74 0b 02 00 54     b.lt       LAB_00006db4
        00006d78 49 00 00 d0     adrp       x9,0x10000
        00006d7c 29 15 40 f9     ldr        x9,[x9, #offset ->_gFramebuffer]                 = 00018010
        00006d80 29 01 40 f9     ldr        x9,[x9]=>_gFramebuffer                           = ??
        00006d84 35 21 01 91     add        x21,x9,#0x48
        00006d88 08 7d 7e d3     ubfiz      x8,x8,#0x2,#0x20
        00006d8c 16 21 01 d1     sub        x22,x8,#0x48
                             LAB_00006d90                                    XREF[1]:     00006db0(j)  
        00006d90 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00006d94 08 7d 13 1b     mul        w8,w8,w19
        00006d98 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00006d9c 21 00 80 52     mov        w1,#0x1
        00006da0 e2 03 16 aa     mov        x2,x22
        00006da4 f5 0c 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00006da8 73 06 00 11     add        w19,w19,#0x1
        00006dac 9f 02 13 6b     cmp        w20,w19
        00006db0 01 ff ff 54     b.ne       LAB_00006d90
                             LAB_00006db4                                    XREF[2]:     00006d6c(j), 00006d74(j)  
        00006db4 0a 00 80 d2     mov        x10,#0x0
        00006db8 08 7f 03 53     lsr        w8,w24,#0x3
        00006dbc 1f 5f 00 71     cmp        w24,#0x17
        00006dc0 15 81 97 1a     csel       w21,w8,w23,hi
        00006dc4 a8 7e 7f d3     ubfiz      x8,x21,#0x1,#0x20
        00006dc8 e8 6f 00 f9     str        x8,[sp, #0xd8]
        00006dcc 08 01 15 8b     add        x8,x8,x21
        00006dd0 e8 6b 00 f9     str        x8,[sp, #0xd0]
        00006dd4 09 f9 7f d3     lsl        x9,x8,#0x1
        00006dd8 a8 7e 7e d3     ubfiz      x8,x21,#0x2,#0x20
        00006ddc e8 27 0c a9     stp        x8,x9,[sp, #0xc0]
        00006de0 e8 e7 40 b9     ldr        w8,[sp, #0xe4]
        00006de4 a8 02 08 0b     add        w8,w21,w8
        00006de8 f9 97 00 b9     str        w25,[sp, #0x94]
        00006dec 08 01 19 0b     add        w8,w8,w25
        00006df0 e9 b3 40 b9     ldr        w9,[sp, #0xb0]
        00006df4 08 01 09 0b     add        w8,w8,w9
        00006df8 f8 23 17 29     stp        w24,w8,[sp, #0xb8]
        00006dfc c8 09 80 52     mov        w8,#0x4e
        00006e00 4b 02 80 52     mov        w11,#0x12
        00006e04 f5 b7 00 f9     str        x21,[sp, #0x168]
        00006e08 0b 00 00 14     b          LAB_00006e34
                             LAB_00006e0c                                    XREF[1]:     00006ed8(j)  
        00006e0c ea 77 40 f9     ldr        x10,[sp, #0xe8]
        00006e10 4a 05 00 91     add        x10,x10,#0x1
        00006e14 c8 ff ff d0     adrp       x8,0x0
        00006e18 08 61 2d 91     add        x8,x8,#0xb58
        00006e1c 08 69 6a 38     ldrb       w8=>s_NEXT_00000b58,[x8, x10, LSL ]              = "NEXT"
        00006e20 e9 67 40 f9     ldr        x9,[sp, #0xc8]
        00006e24 eb b3 40 f9     ldr        x11,[sp, #0x160]
        00006e28 6b 01 09 8b     add        x11,x11,x9
        00006e2c 5f 11 00 f1     cmp        x10,#0x4
        00006e30 e0 2f 00 54     b.eq       LAB_0000742c
                             LAB_00006e34                                    XREF[1]:     00006e08(j)  
        00006e34 ea 77 00 f9     str        x10,[sp, #0xe8]
        00006e38 1b 00 80 d2     mov        x27,#0x0
        00006e3c 69 f5 7e d3     lsl        x9,x11,#0x2
        00006e40 e9 93 00 f9     str        x9,[sp, #0x120]
        00006e44 aa 02 0b 0b     add        w10,w21,w11
        00006e48 49 01 15 0b     add        w9,w10,w21
        00006e4c e9 53 01 b9     str        w9,[sp, #0x150]
        00006e50 e9 6f 40 f9     ldr        x9,[sp, #0xd8]
        00006e54 6c 01 09 8b     add        x12,x11,x9
        00006e58 a9 02 0c 0b     add        w9,w21,w12
        00006e5c e9 47 01 b9     str        w9,[sp, #0x144]
        00006e60 e9 6b 40 f9     ldr        x9,[sp, #0xd0]
        00006e64 6d 01 09 8b     add        x13,x11,x9
        00006e68 a9 02 0d 0b     add        w9,w21,w13
        00006e6c e9 3b 01 b9     str        w9,[sp, #0x138]
        00006e70 e9 63 40 f9     ldr        x9,[sp, #0xc0]
        00006e74 ed af 15 a9     stp        x13,x11,[sp, #0x158]
        00006e78 69 01 09 8b     add        x9,x11,x9
        00006e7c ab 02 09 0b     add        w11,w21,w9
        00006e80 eb 2b 01 b9     str        w11,[sp, #0x128]
        00006e84 ea c3 00 f9     str        x10,[sp, #0x180]
        00006e88 4b 7d 7e d3     ubfiz      x11,x10,#0x2,#0x20
        00006e8c ec a7 00 f9     str        x12,[sp, #0x148]
        00006e90 8a 79 7f 92     and        x10,x12,#0xfffffffe
        00006e94 ea 2f 11 a9     stp        x10,x11,[sp, #0x110]
        00006e98 4b f5 7e d3     lsl        x11,x10,#0x2
        00006e9c aa f5 7e d3     lsl        x10,x13,#0x2
        00006ea0 ea 2f 10 a9     stp        x10,x11,[sp, #0x100]
        00006ea4 e9 9b 00 f9     str        x9,[sp, #0x130]
        00006ea8 29 79 7f 92     and        x9,x9,#0xfffffffe
        00006eac e9 7f 00 f9     str        x9,[sp, #0xf8]
        00006eb0 29 f5 7e d3     lsl        x9,x9,#0x2
        00006eb4 e9 7b 00 f9     str        x9,[sp, #0xf0]
        00006eb8 08 1d 00 12     and        w8,w8,#0xff
        00006ebc 18 c1 00 51     sub        w24,w8,#0x30
        00006ec0 fc bf 40 b9     ldr        w28,[sp, #0xbc]
        00006ec4 f8 bf 00 f9     str        x24,[sp, #0x178]
        00006ec8 05 00 00 14     b          LAB_00006edc
                             switchD_00006f00::caseD_3b                      XREF[5]:     00006ee0(j), 00006f00(j), 
                             switchD_00006f00::caseD_3c                                   00007320(j), 0000735c(j), 
                             switchD_00006f00::caseD_3d                                   000073a4(j)  
                             switchD_00006f00::caseD_3e
                             switchD_00006f00::caseD_3f
                             switchD_00006f00::caseD_40
                             switchD_00006f00::caseD_5b
                             switchD_00006f00::caseD_5c
                             switchD_00006f00::caseD_5d
                             switchD_00006f00::caseD_5e
                             switchD_00006f00::caseD_60
                             switchD_00006f00::caseD_61
                             switchD_00006f00::caseD_62
                             switchD_00006f00::caseD_63
                             switchD_00006f00::caseD_64
                             switchD_00006f00::caseD_65
                             switchD_00006f00::caseD_66
                             switchD_00006f00::caseD_67
                             switchD_00006f00::caseD_68
                             switchD_00006f00::caseD_69
                             switchD_00006f00::caseD_6a
                             switchD_00006f00::caseD_6b
                             switchD_00006f00::caseD_6c
                             switchD_00006f00::caseD_6d
                             switchD_00006f00::caseD_6e
                             switchD_00006f00::caseD_6f
                             switchD_00006f00::caseD_70
                             switchD_00006f00::caseD_71
                             switchD_00006f00::caseD_72
                             switchD_00006f00::caseD_73
                             switchD_00006f00::caseD_74
                             switchD_00006f00::caseD_75
                             switchD_00006f00::caseD_76
                             switchD_00006f00::caseD_77
                             switchD_00006f00::caseD_78
                             switchD_00006f00::caseD_79
                             switchD_00006f00::caseD_7a
                             switchD_00006f00::caseD_7c
                             switchD_00006f00::caseD_3a
        00006ecc 7b 07 00 91     add        x27,x27,#0x1
        00006ed0 9c 03 15 0b     add        w28,w28,w21
        00006ed4 7f 1f 00 f1     cmp        x27,#0x7
        00006ed8 a0 f9 ff 54     b.eq       LAB_00006e0c
                             LAB_00006edc                                    XREF[1]:     00006ec8(j)  
        00006edc 1f 37 01 71     cmp        w24,#0x4d
        00006ee0 68 ff ff 54     b.hi       switchD_00006f00::caseD_3a
        00006ee4 ca ff ff d0     adrp       x10,0x0
        00006ee8 4a c9 17 91     add        x10,x10,#0x5f2
        00006eec 09 ff ff 10     adr        x9,0x6ecc
        00006ef0 48 69 78 38     ldrb       w8,[x10, x24, LSL ]=>BYTE_00000610               = 2Ch
        00006ef4 29 09 08 8b     add        x9,x9,x8, LSL #0x2
        00006ef8 c8 ff ff d0     adrp       x8,0x0
        00006efc 08 49 26 91     add        x8,x8,#0x992
                             switchD_00006f00::switchD
        00006f00 20 01 1f d6     br         x9
                             switchD_00006f00::caseD_31                      XREF[1]:     00006f00(j)  
        00006f04 c8 ff ff d0     adrp       x8,0x0
        00006f08 08 65 26 91     add        x8,x8,#0x999
        00006f0c 6f 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_57                      XREF[1]:     00006f00(j)  
        00006f10 c8 ff ff d0     adrp       x8,0x0
        00006f14 08 c9 29 91     add        x8,x8,#0xa72
        00006f18 6c 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_7d                      XREF[1]:     00006f00(j)  
        00006f1c c8 ff ff d0     adrp       x8,0x0
        00006f20 08 71 2a 91     add        x8,x8,#0xa9c
        00006f24 69 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_5f                      XREF[1]:     00006f00(j)  
        00006f28 c8 ff ff d0     adrp       x8,0x0
        00006f2c 08 39 2a 91     add        x8,x8,#0xa8e
        00006f30 66 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_49                      XREF[1]:     00006f00(j)  
        00006f34 c8 ff ff d0     adrp       x8,0x0
        00006f38 08 41 28 91     add        x8,x8,#0xa10
        00006f3c 63 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_4c                      XREF[1]:     00006f00(j)  
        00006f40 c8 ff ff d0     adrp       x8,0x0
        00006f44 08 95 28 91     add        x8,x8,#0xa25
        00006f48 60 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_44                      XREF[1]:     00006f00(j)  
        00006f4c c8 ff ff d0     adrp       x8,0x0
        00006f50 08 b5 27 91     add        x8,x8,#0x9ed
        00006f54 5d 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_50                      XREF[1]:     00006f00(j)  
        00006f58 c8 ff ff d0     adrp       x8,0x0
        00006f5c 08 05 29 91     add        x8,x8,#0xa41
        00006f60 5a 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_58                      XREF[1]:     00006f00(j)  
        00006f64 c8 ff ff d0     adrp       x8,0x0
        00006f68 08 e5 29 91     add        x8,x8,#0xa79
        00006f6c 57 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_38                      XREF[1]:     00006f00(j)  
        00006f70 c8 ff ff d0     adrp       x8,0x0
        00006f74 08 29 27 91     add        x8,x8,#0x9ca
        00006f78 54 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_4e                      XREF[1]:     00006f00(j)  
        00006f7c c8 ff ff d0     adrp       x8,0x0
        00006f80 08 cd 28 91     add        x8,x8,#0xa33
        00006f84 51 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_41                      XREF[1]:     00006f00(j)  
        00006f88 c8 ff ff d0     adrp       x8,0x0
        00006f8c 08 61 27 91     add        x8,x8,#0x9d8
        00006f90 4e 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_53                      XREF[1]:     00006f00(j)  
        00006f94 c8 ff ff d0     adrp       x8,0x0
        00006f98 08 59 29 91     add        x8,x8,#0xa56
        00006f9c 4b 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_4d                      XREF[1]:     00006f00(j)  
        00006fa0 c8 ff ff d0     adrp       x8,0x0
        00006fa4 08 b1 28 91     add        x8,x8,#0xa2c
        00006fa8 48 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_43                      XREF[1]:     00006f00(j)  
        00006fac c8 ff ff d0     adrp       x8,0x0
        00006fb0 08 99 27 91     add        x8,x8,#0x9e6
        00006fb4 45 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_4a                      XREF[1]:     00006f00(j)  
        00006fb8 c8 ff ff d0     adrp       x8,0x0
        00006fbc 08 5d 28 91     add        x8,x8,#0xa17
        00006fc0 42 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_54                      XREF[1]:     00006f00(j)  
        00006fc4 c8 ff ff d0     adrp       x8,0x0
        00006fc8 08 75 29 91     add        x8,x8,#0xa5d
        00006fcc 3f 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_56                      XREF[1]:     00006f00(j)  
        00006fd0 c8 ff ff d0     adrp       x8,0x0
        00006fd4 08 ad 29 91     add        x8,x8,#0xa6b
        00006fd8 3c 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_32                      XREF[1]:     00006f00(j)  
        00006fdc c8 ff ff d0     adrp       x8,0x0
        00006fe0 08 81 26 91     add        x8,x8,#0x9a0
        00006fe4 39 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_34                      XREF[1]:     00006f00(j)  
        00006fe8 c8 ff ff d0     adrp       x8,0x0
        00006fec 08 b9 26 91     add        x8,x8,#0x9ae
        00006ff0 36 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_42                      XREF[1]:     00006f00(j)  
        00006ff4 c8 ff ff d0     adrp       x8,0x0
        00006ff8 08 7d 27 91     add        x8,x8,#0x9df
        00006ffc 33 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_35                      XREF[1]:     00006f00(j)  
        00007000 c8 ff ff b0     adrp       x8,0x0
        00007004 08 d5 26 91     add        x8,x8,#0x9b5
        00007008 30 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_33                      XREF[1]:     00006f00(j)  
        0000700c c8 ff ff b0     adrp       x8,0x0
        00007010 08 9d 26 91     add        x8,x8,#0x9a7
        00007014 2d 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_4f                      XREF[1]:     00006f00(j)  
        00007018 c8 ff ff b0     adrp       x8,0x0
        0000701c 08 e9 28 91     add        x8,x8,#0xa3a
        00007020 2a 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_7b                      XREF[1]:     00006f00(j)  
        00007024 c8 ff ff b0     adrp       x8,0x0
        00007028 08 55 2a 91     add        x8,x8,#0xa95
        0000702c 27 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_45                      XREF[1]:     00006f00(j)  
        00007030 c8 ff ff b0     adrp       x8,0x0
        00007034 08 d1 27 91     add        x8,x8,#0x9f4
        00007038 24 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_46                      XREF[1]:     00006f00(j)  
        0000703c c8 ff ff b0     adrp       x8,0x0
        00007040 08 ed 27 91     add        x8,x8,#0x9fb
        00007044 21 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_36                      XREF[1]:     00006f00(j)  
        00007048 c8 ff ff b0     adrp       x8,0x0
        0000704c 08 f1 26 91     add        x8,x8,#0x9bc
        00007050 1e 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_37                      XREF[1]:     00006f00(j)  
        00007054 c8 ff ff b0     adrp       x8,0x0
        00007058 08 0d 27 91     add        x8,x8,#0x9c3
        0000705c 1b 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_55                      XREF[1]:     00006f00(j)  
        00007060 c8 ff ff b0     adrp       x8,0x0
        00007064 08 91 29 91     add        x8,x8,#0xa64
        00007068 18 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_39                      XREF[1]:     00006f00(j)  
        0000706c c8 ff ff b0     adrp       x8,0x0
        00007070 08 45 27 91     add        x8,x8,#0x9d1
        00007074 15 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_48                      XREF[1]:     00006f00(j)  
        00007078 c8 ff ff b0     adrp       x8,0x0
        0000707c 08 25 28 91     add        x8,x8,#0xa09
        00007080 12 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_59                      XREF[1]:     00006f00(j)  
        00007084 c8 ff ff b0     adrp       x8,0x0
        00007088 08 01 2a 91     add        x8,x8,#0xa80
        0000708c 0f 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_47                      XREF[1]:     00006f00(j)  
        00007090 c8 ff ff b0     adrp       x8,0x0
        00007094 08 09 28 91     add        x8,x8,#0xa02
        00007098 0c 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_4b                      XREF[1]:     00006f00(j)  
        0000709c c8 ff ff b0     adrp       x8,0x0
        000070a0 08 79 28 91     add        x8,x8,#0xa1e
        000070a4 09 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_52                      XREF[1]:     00006f00(j)  
        000070a8 c8 ff ff b0     adrp       x8,0x0
        000070ac 08 3d 29 91     add        x8,x8,#0xa4f
        000070b0 06 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_51                      XREF[1]:     00006f00(j)  
        000070b4 c8 ff ff b0     adrp       x8,0x0
        000070b8 08 21 29 91     add        x8,x8,#0xa48
        000070bc 03 00 00 14     b          switchD_00006f00::caseD_30
                             switchD_00006f00::caseD_5a                      XREF[1]:     00006f00(j)  
        000070c0 c8 ff ff b0     adrp       x8,0x0
        000070c4 08 1d 2a 91     add        x8,x8,#0xa87
                             switchD_00006f00::caseD_30                      XREF[20]:    00006f00(j), 00006f0c(j), 
                                                                                          00006f18(j), 00006f24(j), 
                                                                                          00006f30(j), 00006f3c(j), 
                                                                                          00006f48(j), 00006f54(j), 
                                                                                          00006f60(j), 00006f6c(j), 
                                                                                          00006f78(j), 00006f84(j), 
                                                                                          00006f90(j), 00006f9c(j), 
                                                                                          00006fa8(j), 00006fb4(j), 
                                                                                          00006fc0(j), 00006fcc(j), 
                                                                                          00006fd8(j), 00006fe4(j), [more]
        000070c8 a9 7e 1b 1b     mul        w9,w21,w27
        000070cc ea 73 41 b9     ldr        w10,[sp, #0x170]
        000070d0 29 01 0a 0b     add        w9,w9,w10
        000070d4 37 7d a9 0a     bic        w23,w9,w9, ASR #0x1f
        000070d8 19 69 7b 38     ldrb       w25,[x8, x27, LSL ]=>DAT_00000a9c                = 13h
                                                                                             = 04h
                                                                                             = 01h
                                                                                             = 0Ah
                                                                                             = 10h
                                                                                             = 02h
        000070dc 34 01 15 0b     add        w20,w9,w21
        000070e0 48 00 00 b0     adrp       x8,0x10000
        000070e4 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        000070e8 08 01 40 f9     ldr        x8,[x8]=>_gFramebuffer                           = ??
        000070ec e8 cf 00 f9     str        x8,[sp, #0x198]
        000070f0 f8 03 1a aa     mov        x24,x26
        000070f4 59 04 20 36     tbz        w25,#0x4,LAB_0000717c
        000070f8 48 00 00 b0     adrp       x8,0x10000
        000070fc 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007100 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007104 e9 c3 40 f9     ldr        x9,[sp, #0x180]
        00007108 3f 01 08 6b     cmp        w9,w8
        0000710c 29 b1 88 1a     csel       w9,w9,w8,lt
        00007110 48 00 00 b0     adrp       x8,0x10000
        00007114 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007118 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000711c 9f 02 08 6b     cmp        w20,w8
        00007120 8a b2 88 1a     csel       w10,w20,w8,lt
        00007124 ff 02 0a 6b     cmp        w23,w10
        00007128 ea b3 40 f9     ldr        x10,[sp, #0x160]
        0000712c 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        00007130 6d 02 00 54     b.le       LAB_0000717c
        00007134 ea 93 40 f9     ldr        x10,[sp, #0x120]
        00007138 eb cf 40 f9     ldr        x11,[sp, #0x198]
        0000713c 73 01 0a 8b     add        x19,x11,x10
        00007140 ea b3 40 f9     ldr        x10,[sp, #0x160]
        00007144 29 01 0a cb     sub        x9,x9,x10
        00007148 36 f5 7e d3     lsl        x22,x9,#0x2
        0000714c 1f 01 1c 6b     cmp        w8,w28
        00007150 15 b1 9c 1a     csel       w21,w8,w28,lt
        00007154 fa 03 17 aa     mov        x26,x23
                             LAB_00007158                                    XREF[1]:     00007178(j)  
        00007158 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        0000715c 08 7d 1a 1b     mul        w8,w8,w26
        00007160 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        00007164 e1 1f 80 52     mov        w1,#0xff
        00007168 e2 03 16 aa     mov        x2,x22
        0000716c 03 0c 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007170 5a 07 00 11     add        w26,w26,#0x1
        00007174 bf 02 1a 6b     cmp        w21,w26
        00007178 01 ff ff 54     b.ne       LAB_00007158
                             LAB_0000717c                                    XREF[2]:     000070f4(j), 00007130(j)  
        0000717c 59 04 18 36     tbz        w25,#0x3,LAB_00007204
        00007180 48 00 00 b0     adrp       x8,0x10000
        00007184 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007188 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        0000718c e9 53 41 b9     ldr        w9,[sp, #0x150]
        00007190 3f 01 08 6b     cmp        w9,w8
        00007194 29 b1 88 1a     csel       w9,w9,w8,lt
        00007198 48 00 00 b0     adrp       x8,0x10000
        0000719c 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        000071a0 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        000071a4 9f 02 08 6b     cmp        w20,w8
        000071a8 8a b2 88 1a     csel       w10,w20,w8,lt
        000071ac ff 02 0a 6b     cmp        w23,w10
        000071b0 ea c3 40 f9     ldr        x10,[sp, #0x180]
        000071b4 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        000071b8 6d 02 00 54     b.le       LAB_00007204
        000071bc ea 8f 40 f9     ldr        x10,[sp, #0x118]
        000071c0 eb cf 40 f9     ldr        x11,[sp, #0x198]
        000071c4 73 01 0a 8b     add        x19,x11,x10
        000071c8 ea c3 40 f9     ldr        x10,[sp, #0x180]
        000071cc 29 01 0a cb     sub        x9,x9,x10
        000071d0 36 f5 7e d3     lsl        x22,x9,#0x2
        000071d4 1f 01 1c 6b     cmp        w8,w28
        000071d8 15 b1 9c 1a     csel       w21,w8,w28,lt
        000071dc fa 03 17 aa     mov        x26,x23
                             LAB_000071e0                                    XREF[1]:     00007200(j)  
        000071e0 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        000071e4 08 7d 1a 1b     mul        w8,w8,w26
        000071e8 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        000071ec e1 1f 80 52     mov        w1,#0xff
        000071f0 e2 03 16 aa     mov        x2,x22
        000071f4 e1 0b 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000071f8 5a 07 00 11     add        w26,w26,#0x1
        000071fc bf 02 1a 6b     cmp        w21,w26
        00007200 01 ff ff 54     b.ne       LAB_000071e0
                             LAB_00007204                                    XREF[2]:     0000717c(j), 000071b8(j)  
        00007204 59 04 10 36     tbz        w25,#0x2,LAB_0000728c
        00007208 48 00 00 b0     adrp       x8,0x10000
        0000720c 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007210 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007214 e9 47 41 b9     ldr        w9,[sp, #0x144]
        00007218 3f 01 08 6b     cmp        w9,w8
        0000721c 29 b1 88 1a     csel       w9,w9,w8,lt
        00007220 48 00 00 b0     adrp       x8,0x10000
        00007224 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007228 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000722c 9f 02 08 6b     cmp        w20,w8
        00007230 8a b2 88 1a     csel       w10,w20,w8,lt
        00007234 ff 02 0a 6b     cmp        w23,w10
        00007238 ea a7 40 f9     ldr        x10,[sp, #0x148]
        0000723c 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        00007240 6d 02 00 54     b.le       LAB_0000728c
        00007244 ea 87 40 f9     ldr        x10,[sp, #0x108]
        00007248 eb cf 40 f9     ldr        x11,[sp, #0x198]
        0000724c 73 01 0a 8b     add        x19,x11,x10
        00007250 ea 8b 40 f9     ldr        x10,[sp, #0x110]
        00007254 29 01 0a cb     sub        x9,x9,x10
        00007258 36 f5 7e d3     lsl        x22,x9,#0x2
        0000725c 1f 01 1c 6b     cmp        w8,w28
        00007260 15 b1 9c 1a     csel       w21,w8,w28,lt
        00007264 fa 03 17 aa     mov        x26,x23
                             LAB_00007268                                    XREF[1]:     00007288(j)  
        00007268 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        0000726c 08 7d 1a 1b     mul        w8,w8,w26
        00007270 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        00007274 e1 1f 80 52     mov        w1,#0xff
        00007278 e2 03 16 aa     mov        x2,x22
        0000727c bf 0b 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007280 5a 07 00 11     add        w26,w26,#0x1
        00007284 bf 02 1a 6b     cmp        w21,w26
        00007288 01 ff ff 54     b.ne       LAB_00007268
                             LAB_0000728c                                    XREF[2]:     00007204(j), 00007240(j)  
        0000728c 59 04 08 36     tbz        w25,#0x1,LAB_00007314
        00007290 48 00 00 b0     adrp       x8,0x10000
        00007294 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007298 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        0000729c e9 3b 41 b9     ldr        w9,[sp, #0x138]
        000072a0 3f 01 08 6b     cmp        w9,w8
        000072a4 29 b1 88 1a     csel       w9,w9,w8,lt
        000072a8 48 00 00 b0     adrp       x8,0x10000
        000072ac 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        000072b0 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        000072b4 9f 02 08 6b     cmp        w20,w8
        000072b8 8a b2 88 1a     csel       w10,w20,w8,lt
        000072bc ff 02 0a 6b     cmp        w23,w10
        000072c0 ea af 40 f9     ldr        x10,[sp, #0x158]
        000072c4 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        000072c8 6d 02 00 54     b.le       LAB_00007314
        000072cc ea 83 40 f9     ldr        x10,[sp, #0x100]
        000072d0 eb cf 40 f9     ldr        x11,[sp, #0x198]
        000072d4 73 01 0a 8b     add        x19,x11,x10
        000072d8 ea af 40 f9     ldr        x10,[sp, #0x158]
        000072dc 29 01 0a cb     sub        x9,x9,x10
        000072e0 36 f5 7e d3     lsl        x22,x9,#0x2
        000072e4 1f 01 1c 6b     cmp        w8,w28
        000072e8 15 b1 9c 1a     csel       w21,w8,w28,lt
        000072ec fa 03 17 aa     mov        x26,x23
                             LAB_000072f0                                    XREF[1]:     00007310(j)  
        000072f0 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        000072f4 08 7d 1a 1b     mul        w8,w8,w26
        000072f8 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        000072fc e1 1f 80 52     mov        w1,#0xff
        00007300 e2 03 16 aa     mov        x2,x22
        00007304 9d 0b 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007308 5a 07 00 11     add        w26,w26,#0x1
        0000730c bf 02 1a 6b     cmp        w21,w26
        00007310 01 ff ff 54     b.ne       LAB_000072f0
                             LAB_00007314                                    XREF[2]:     0000728c(j), 000072c8(j)  
        00007314 fa 03 18 aa     mov        x26,x24
        00007318 f5 b7 40 f9     ldr        x21,[sp, #0x168]
        0000731c f8 bf 40 f9     ldr        x24,[sp, #0x178]
        00007320 79 dd 07 36     tbz        w25,#0x0,switchD_00006f00::caseD_3a
        00007324 48 00 00 b0     adrp       x8,0x10000
        00007328 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        0000732c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007330 e9 2b 41 b9     ldr        w9,[sp, #0x128]
        00007334 3f 01 08 6b     cmp        w9,w8
        00007338 29 b1 88 1a     csel       w9,w9,w8,lt
        0000733c 48 00 00 b0     adrp       x8,0x10000
        00007340 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007344 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007348 9f 02 08 6b     cmp        w20,w8
        0000734c 8a b2 88 1a     csel       w10,w20,w8,lt
        00007350 ff 02 0a 6b     cmp        w23,w10
        00007354 ea 9b 40 f9     ldr        x10,[sp, #0x130]
        00007358 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        0000735c 8d db ff 54     b.le       switchD_00006f00::caseD_3a
        00007360 ea 7b 40 f9     ldr        x10,[sp, #0xf0]
        00007364 eb cf 40 f9     ldr        x11,[sp, #0x198]
        00007368 73 01 0a 8b     add        x19,x11,x10
        0000736c ea 7f 40 f9     ldr        x10,[sp, #0xf8]
        00007370 29 01 0a cb     sub        x9,x9,x10
        00007374 36 f5 7e d3     lsl        x22,x9,#0x2
        00007378 1f 01 1c 6b     cmp        w8,w28
        0000737c 14 b1 9c 1a     csel       w20,w8,w28,lt
                             LAB_00007380                                    XREF[1]:     000073a0(j)  
        00007380 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00007384 08 7d 17 1b     mul        w8,w8,w23
        00007388 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        0000738c e1 1f 80 52     mov        w1,#0xff
        00007390 e2 03 16 aa     mov        x2,x22
        00007394 79 0b 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007398 f7 06 00 11     add        w23,w23,#0x1
        0000739c 9f 02 17 6b     cmp        w20,w23
        000073a0 01 ff ff 54     b.ne       LAB_00007380
        000073a4 ca fe ff 17     b          switchD_00006f00::caseD_3a
                             LAB_000073a8                                    XREF[1]:     00006bbc(j)  
        000073a8 6a 55 95 52     mov        w10,#0xaaab
        000073ac 4a 55 b5 72     movk       w10,#0xaaaa, LSL #16
        000073b0 6a 7d aa 9b     umull      x10,w11,w10
        000073b4 4a fd 63 d3     lsr        x10,x10,#0x23
        000073b8 bf bd 00 71     cmp        w13,#0x2f
        000073bc 6b 00 80 52     mov        w11,#0x3
        000073c0 4d c1 8b 1a     csel       w13,w10,w11,gt
        000073c4 09 21 00 34     cbz        w9,LAB_000077e4
        000073c8 e8 20 00 34     cbz        w8,LAB_000077e4
        000073cc 0a 00 80 52     mov        w10,#0x0
        000073d0 4b 00 00 b0     adrp       x11,0x10000
        000073d4 6b 15 40 f9     ldr        x11,[x11, #offset ->_gFramebuffer]               = 00018010
        000073d8 6b 01 40 f9     ldr        x11,[x11]=>_gFramebuffer                         = ??
        000073dc 2c 00 80 52     mov        w12,#0x1
        000073e0 04 00 00 14     b          LAB_000073f0
                             LAB_000073e4                                    XREF[2]:     000073f0(j), 00007428(j)  
        000073e4 4a 05 00 11     add        w10,w10,#0x1
        000073e8 5f 01 09 6b     cmp        w10,w9
        000073ec c2 1f 00 54     b.cs       LAB_000077e4
                             LAB_000073f0                                    XREF[1]:     000073e0(j)  
        000073f0 ac ff ff 34     cbz        w12,LAB_000073e4
        000073f4 09 00 80 d2     mov        x9,#0x0
        000073f8 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000073fc 08 7d 0a 1b     mul        w8,w8,w10
        00007400 6c 49 28 8b     add        x12,x11,w8, UXTW  #0x2
                             LAB_00007404                                    XREF[1]:     00007414(j)  
        00007404 94 79 29 b8     str        w20,[x12, x9, LSL #0x2]
        00007408 29 05 00 91     add        x9,x9,#0x1
        0000740c 68 02 40 b9     ldr        w8,[x19]=>_gWidth                                = ??
        00007410 3f 01 08 eb     cmp        x9,x8
        00007414 83 ff ff 54     b.cc       LAB_00007404
        00007418 49 00 00 b0     adrp       x9,0x10000
        0000741c 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00007420 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        00007424 ec 03 08 aa     mov        x12,x8
        00007428 ef ff ff 17     b          LAB_000073e4
                             LAB_0000742c                                    XREF[1]:     00006e30(j)  
        0000742c 13 00 80 52     mov        w19,#0x0
        00007430 e8 cc 8c 52     mov        w8,#0x6667
        00007434 c8 cc ac 72     movk       w8,#0x6666, LSL #16
        00007438 fb bb 40 b9     ldr        w27,[sp, #0xb8]
        0000743c 68 7f a8 9b     umull      x8,w27,w8
        00007440 08 fd 62 d3     lsr        x8,x8,#0x22
        00007444 7f 77 00 71     cmp        w27,#0x1d
        00007448 4c 00 80 52     mov        w12,#0x2
        0000744c 08 81 8c 1a     csel       w8,w8,w12,hi
        00007450 09 49 00 11     add        w9,w8,#0x12
        00007454 ea b7 51 29     ldp        w10,w13,[sp, #0x8c]
        00007458 4a 01 08 0b     add        w10,w10,w8
        0000745c ea 83 01 b9     str        w10,[sp, #0x180]
        00007460 6e 07 08 4b     sub        w14,w27,w8, LSL #0x1
        00007464 aa 7d 1b 1b     mul        w10,w13,w27
        00007468 2b 01 0a 4b     sub        w11,w9,w10
        0000746c 6f 7d ab 0a     bic        w15,w11,w11, ASR #0x1f
        00007470 6b 01 0e 0b     add        w11,w11,w14
        00007474 eb 53 01 b9     str        w11,[sp, #0x150]
        00007478 eb 7d 7e d3     ubfiz      x11,x15,#0x2,#0x20
        0000747c eb 9b 00 f9     str        x11,[sp, #0x130]
        00007480 6a 03 0a 4b     sub        w10,w27,w10
        00007484 4a 01 09 0b     add        w10,w10,w9
        00007488 4b 7d aa 0a     bic        w11,w10,w10, ASR #0x1f
        0000748c 4a 01 0e 0b     add        w10,w10,w14
        00007490 ea 4b 01 b9     str        w10,[sp, #0x148]
        00007494 eb bf 16 a9     stp        x11,x15,[sp, #0x168]
        00007498 6a 7d 7e d3     ubfiz      x10,x11,#0x2,#0x20
        0000749c ea 97 00 f9     str        x10,[sp, #0x128]
        000074a0 8a 01 0d 4b     sub        w10,w12,w13
        000074a4 4a 25 1b 1b     madd       w10,w10,w27,w9
        000074a8 4b 7d aa 0a     bic        w11,w10,w10, ASR #0x1f
        000074ac 4a 01 0e 0b     add        w10,w10,w14
        000074b0 ea 47 01 b9     str        w10,[sp, #0x144]
        000074b4 eb b3 00 f9     str        x11,[sp, #0x160]
        000074b8 6a 7d 7e d3     ubfiz      x10,x11,#0x2,#0x20
        000074bc ea 93 00 f9     str        x10,[sp, #0x120]
        000074c0 6a 00 80 52     mov        w10,#0x3
        000074c4 4a 01 0d 4b     sub        w10,w10,w13
        000074c8 49 25 1b 1b     madd       w9,w10,w27,w9
        000074cc 2b 7d a9 0a     bic        w11,w9,w9, ASR #0x1f
        000074d0 ee 7b 01 b9     str        w14,[sp, #0x178]
        000074d4 29 01 0e 0b     add        w9,w9,w14
        000074d8 e9 3b 01 b9     str        w9,[sp, #0x138]
        000074dc e9 e7 40 b9     ldr        w9,[sp, #0xe4]
        000074e0 69 03 09 0b     add        w9,w27,w9
        000074e4 ea 97 40 b9     ldr        w10,[sp, #0x94]
        000074e8 29 01 0a 0b     add        w9,w9,w10
        000074ec eb af 00 f9     str        x11,[sp, #0x158]
        000074f0 6a 7d 7e d3     ubfiz      x10,x11,#0x2,#0x20
        000074f4 ea 8f 00 f9     str        x10,[sp, #0x118]
        000074f8 ea b3 40 b9     ldr        w10,[sp, #0xb0]
        000074fc 29 01 0a 0b     add        w9,w9,w10
        00007500 28 01 08 4b     sub        w8,w9,w8
        00007504 19 89 00 11     add        w25,w8,#0x22
        00007508 05 00 00 14     b          LAB_0000751c
                             LAB_0000750c                                    XREF[3]:     00007760(j), 0000779c(j), 
                                                                                          000077e0(j)  
        0000750c 73 06 00 11     add        w19,w19,#0x1
        00007510 39 03 1b 0b     add        w25,w25,w27
        00007514 7f 12 00 71     cmp        w19,#0x4
        00007518 60 46 00 54     b.eq       LAB_00007de4
                             LAB_0000751c                                    XREF[1]:     00007508(j)  
        0000751c 7c 76 1e 53     lsl        w28,w19,#0x2
        00007520 e8 83 41 b9     ldr        w8,[sp, #0x180]
        00007524 68 22 1b 1b     madd       w8,w19,w27,w8
        00007528 14 7d a8 0a     bic        w20,w8,w8, ASR #0x1f
        0000752c e9 7b 41 b9     ldr        w9,[sp, #0x178]
        00007530 18 01 09 0b     add        w24,w8,w9
        00007534 48 00 00 b0     adrp       x8,0x10000
        00007538 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        0000753c 0d 01 40 f9     ldr        x13,[x8]=>_gFramebuffer                          = ??
        00007540 e8 8b 82 b9     ldrsw      x8,[sp, #0x288]
        00007544 08 f1 7d d3     lsl        x8,x8,#0x3
        00007548 c9 ff ff b0     adrp       x9,0x0
        0000754c 29 b1 1b 91     add        x9,x9,#0x6ec
        00007550 28 69 68 78     ldrh       w8,[x9, x8, LSL #0x0]=>DAT_000006fc              = 0E40h
        00007554 09 21 dc 1a     lsl        w9,w8,w28
        00007558 4c 00 00 b0     adrp       x12,0x10000
        0000755c 8c 21 40 f9     ldr        x12,[x12, #offset ->_gWidth]                     = 00018028
        00007560 ed cf 00 f9     str        x13,[sp, #0x198]
        00007564 49 05 78 36     tbz        w9,#0xf,LAB_0000760c
        00007568 89 01 40 b9     ldr        w9,[x12]=>_gWidth                                = ??
        0000756c ea 53 41 b9     ldr        w10,[sp, #0x150]
        00007570 5f 01 09 6b     cmp        w10,w9
        00007574 4a b1 89 1a     csel       w10,w10,w9,lt
        00007578 49 00 00 b0     adrp       x9,0x10000
        0000757c 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00007580 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        00007584 1f 03 09 6b     cmp        w24,w9
        00007588 0b b3 89 1a     csel       w11,w24,w9,lt
        0000758c 9f 02 0b 6b     cmp        w20,w11
        00007590 eb bb 40 f9     ldr        x11,[sp, #0x170]
        00007594 60 b1 4a 7a     ccmp       w11,w10,#0x0,lt
        00007598 aa 03 00 54     b.ge       LAB_0000760c
        0000759c e8 9b 40 f9     ldr        x8,[sp, #0x130]
        000075a0 b7 01 08 8b     add        x23,x13,x8
        000075a4 e8 bb 40 f9     ldr        x8,[sp, #0x170]
        000075a8 48 01 08 cb     sub        x8,x10,x8
        000075ac 16 f5 7e d3     lsl        x22,x8,#0x2
        000075b0 3f 01 19 6b     cmp        w9,w25
        000075b4 3b b1 99 1a     csel       w27,w9,w25,lt
        000075b8 f5 03 1a aa     mov        x21,x26
        000075bc fa 03 14 aa     mov        x26,x20
                             LAB_000075c0                                    XREF[1]:     000075e0(j)  
        000075c0 a8 02 40 b9     ldr        w8,[x21]=>_gRowPixels                            = ??
        000075c4 08 7d 1a 1b     mul        w8,w8,w26
        000075c8 e0 4a 28 8b     add        x0,x23,w8, UXTW  #0x2
        000075cc e1 1f 80 52     mov        w1,#0xff
        000075d0 e2 03 16 aa     mov        x2,x22
        000075d4 e9 0a 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000075d8 5a 07 00 11     add        w26,w26,#0x1
        000075dc 7f 03 1a 6b     cmp        w27,w26
        000075e0 01 ff ff 54     b.ne       LAB_000075c0
        000075e4 e8 8b 82 b9     ldrsw      x8,[sp, #0x288]
        000075e8 08 f1 7d d3     lsl        x8,x8,#0x3
        000075ec c9 ff ff b0     adrp       x9,0x0
        000075f0 29 b1 1b 91     add        x9,x9,#0x6ec
        000075f4 28 69 68 78     ldrh       w8,[x9, x8, LSL #0x0]=>DAT_000006fc              = 0E40h
        000075f8 4c 00 00 b0     adrp       x12,0x10000
        000075fc 8c 21 40 f9     ldr        x12,[x12, #offset ->_gWidth]                     = 00018028
        00007600 fa 03 15 aa     mov        x26,x21
        00007604 fb bb 40 b9     ldr        w27,[sp, #0xb8]
        00007608 ed cf 40 f9     ldr        x13,[sp, #0x198]
                             LAB_0000760c                                    XREF[2]:     00007564(j), 00007598(j)  
        0000760c 09 21 dc 1a     lsl        w9,w8,w28
        00007610 49 05 70 36     tbz        w9,#0xe,LAB_000076b8
        00007614 89 01 40 b9     ldr        w9,[x12]=>_gWidth                                = ??
        00007618 ea 4b 41 b9     ldr        w10,[sp, #0x148]
        0000761c 5f 01 09 6b     cmp        w10,w9
        00007620 4a b1 89 1a     csel       w10,w10,w9,lt
        00007624 49 00 00 b0     adrp       x9,0x10000
        00007628 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        0000762c 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        00007630 1f 03 09 6b     cmp        w24,w9
        00007634 0b b3 89 1a     csel       w11,w24,w9,lt
        00007638 9f 02 0b 6b     cmp        w20,w11
        0000763c eb b7 40 f9     ldr        x11,[sp, #0x168]
        00007640 60 b1 4a 7a     ccmp       w11,w10,#0x0,lt
        00007644 aa 03 00 54     b.ge       LAB_000076b8
        00007648 e8 97 40 f9     ldr        x8,[sp, #0x128]
        0000764c b7 01 08 8b     add        x23,x13,x8
        00007650 e8 b7 40 f9     ldr        x8,[sp, #0x168]
        00007654 48 01 08 cb     sub        x8,x10,x8
        00007658 16 f5 7e d3     lsl        x22,x8,#0x2
        0000765c 3f 01 19 6b     cmp        w9,w25
        00007660 3b b1 99 1a     csel       w27,w9,w25,lt
        00007664 f5 03 1a aa     mov        x21,x26
        00007668 fa 03 14 aa     mov        x26,x20
                             LAB_0000766c                                    XREF[1]:     0000768c(j)  
        0000766c a8 02 40 b9     ldr        w8,[x21]=>_gRowPixels                            = ??
        00007670 08 7d 1a 1b     mul        w8,w8,w26
        00007674 e0 4a 28 8b     add        x0,x23,w8, UXTW  #0x2
        00007678 e1 1f 80 52     mov        w1,#0xff
        0000767c e2 03 16 aa     mov        x2,x22
        00007680 be 0a 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007684 5a 07 00 11     add        w26,w26,#0x1
        00007688 7f 03 1a 6b     cmp        w27,w26
        0000768c 01 ff ff 54     b.ne       LAB_0000766c
        00007690 e8 8b 82 b9     ldrsw      x8,[sp, #0x288]
        00007694 08 f1 7d d3     lsl        x8,x8,#0x3
        00007698 c9 ff ff b0     adrp       x9,0x0
        0000769c 29 b1 1b 91     add        x9,x9,#0x6ec
        000076a0 28 69 68 78     ldrh       w8,[x9, x8, LSL #0x0]=>DAT_000006fc              = 0E40h
        000076a4 4c 00 00 b0     adrp       x12,0x10000
        000076a8 8c 21 40 f9     ldr        x12,[x12, #offset ->_gWidth]                     = 00018028
        000076ac fa 03 15 aa     mov        x26,x21
        000076b0 fb bb 40 b9     ldr        w27,[sp, #0xb8]
        000076b4 ed cf 40 f9     ldr        x13,[sp, #0x198]
                             LAB_000076b8                                    XREF[2]:     00007610(j), 00007644(j)  
        000076b8 09 21 dc 1a     lsl        w9,w8,w28
        000076bc 09 05 68 36     tbz        w9,#0xd,LAB_0000775c
        000076c0 89 01 40 b9     ldr        w9,[x12]=>_gWidth                                = ??
        000076c4 ea 47 41 b9     ldr        w10,[sp, #0x144]
        000076c8 5f 01 09 6b     cmp        w10,w9
        000076cc 4a b1 89 1a     csel       w10,w10,w9,lt
        000076d0 49 00 00 b0     adrp       x9,0x10000
        000076d4 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        000076d8 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        000076dc 1f 03 09 6b     cmp        w24,w9
        000076e0 0b b3 89 1a     csel       w11,w24,w9,lt
        000076e4 9f 02 0b 6b     cmp        w20,w11
        000076e8 eb b3 40 f9     ldr        x11,[sp, #0x160]
        000076ec 60 b1 4a 7a     ccmp       w11,w10,#0x0,lt
        000076f0 6a 03 00 54     b.ge       LAB_0000775c
        000076f4 e8 93 40 f9     ldr        x8,[sp, #0x120]
        000076f8 b7 01 08 8b     add        x23,x13,x8
        000076fc e8 b3 40 f9     ldr        x8,[sp, #0x160]
        00007700 48 01 08 cb     sub        x8,x10,x8
        00007704 16 f5 7e d3     lsl        x22,x8,#0x2
        00007708 3f 01 19 6b     cmp        w9,w25
        0000770c 3b b1 99 1a     csel       w27,w9,w25,lt
        00007710 f5 03 1a aa     mov        x21,x26
        00007714 fa 03 14 aa     mov        x26,x20
                             LAB_00007718                                    XREF[1]:     00007738(j)  
        00007718 a8 02 40 b9     ldr        w8,[x21]=>_gRowPixels                            = ??
        0000771c 08 7d 1a 1b     mul        w8,w8,w26
        00007720 e0 4a 28 8b     add        x0,x23,w8, UXTW  #0x2
        00007724 e1 1f 80 52     mov        w1,#0xff
        00007728 e2 03 16 aa     mov        x2,x22
        0000772c 93 0a 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007730 5a 07 00 11     add        w26,w26,#0x1
        00007734 7f 03 1a 6b     cmp        w27,w26
        00007738 01 ff ff 54     b.ne       LAB_00007718
        0000773c e8 8b 82 b9     ldrsw      x8,[sp, #0x288]
        00007740 08 f1 7d d3     lsl        x8,x8,#0x3
        00007744 c9 ff ff b0     adrp       x9,0x0
        00007748 29 b1 1b 91     add        x9,x9,#0x6ec
        0000774c 28 69 68 78     ldrh       w8,[x9, x8, LSL #0x0]=>DAT_000006fc              = 0E40h
        00007750 fa 03 15 aa     mov        x26,x21
        00007754 fb bb 40 b9     ldr        w27,[sp, #0xb8]
        00007758 ed cf 40 f9     ldr        x13,[sp, #0x198]
                             LAB_0000775c                                    XREF[2]:     000076bc(j), 000076f0(j)  
        0000775c 08 21 dc 1a     lsl        w8,w8,w28
        00007760 68 ed 67 36     tbz        w8,#0xc,LAB_0000750c
        00007764 48 00 00 b0     adrp       x8,0x10000
        00007768 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        0000776c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007770 e9 3b 41 b9     ldr        w9,[sp, #0x138]
        00007774 3f 01 08 6b     cmp        w9,w8
        00007778 29 b1 88 1a     csel       w9,w9,w8,lt
        0000777c 48 00 00 b0     adrp       x8,0x10000
        00007780 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007784 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007788 1f 03 08 6b     cmp        w24,w8
        0000778c 0a b3 88 1a     csel       w10,w24,w8,lt
        00007790 9f 02 0a 6b     cmp        w20,w10
        00007794 ea af 40 f9     ldr        x10,[sp, #0x158]
        00007798 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        0000779c 8a eb ff 54     b.ge       LAB_0000750c
        000077a0 ea 8f 40 f9     ldr        x10,[sp, #0x118]
        000077a4 b5 01 0a 8b     add        x21,x13,x10
        000077a8 ea af 40 f9     ldr        x10,[sp, #0x158]
        000077ac 29 01 0a cb     sub        x9,x9,x10
        000077b0 36 f5 7e d3     lsl        x22,x9,#0x2
        000077b4 1f 01 19 6b     cmp        w8,w25
        000077b8 17 b1 99 1a     csel       w23,w8,w25,lt
                             LAB_000077bc                                    XREF[1]:     000077dc(j)  
        000077bc 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000077c0 08 7d 14 1b     mul        w8,w8,w20
        000077c4 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        000077c8 e1 1f 80 52     mov        w1,#0xff
        000077cc e2 03 16 aa     mov        x2,x22
        000077d0 6a 0a 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000077d4 94 06 00 11     add        w20,w20,#0x1
        000077d8 ff 02 14 6b     cmp        w23,w20
        000077dc 01 ff ff 54     b.ne       LAB_000077bc
        000077e0 4b ff ff 17     b          LAB_0000750c
                             LAB_000077e4                                    XREF[3]:     000073c4(j), 000073c8(j), 
                                                                                          000073ec(j)  
        000077e4 0a 00 80 d2     mov        x10,#0x0
        000077e8 89 06 80 12     mov        w9,#0xffffffcb
        000077ec a8 21 09 1b     madd       w8,w13,w9,w8
        000077f0 08 7d 48 0b     add        w8,w8,w8, LSR #0x1f
        000077f4 0b 7d 01 13     asr        w11,w8,#0x1
        000077f8 a8 79 1f 53     lsl        w8,w13,#0x1
        000077fc e8 db 00 b9     str        w8,[sp, #0xd8]
        00007800 08 01 0d 0b     add        w8,w8,w13
        00007804 e8 d3 00 b9     str        w8,[sp, #0xd0]
        00007808 08 79 1f 53     lsl        w8,w8,#0x1
        0000780c e8 cb 00 b9     str        w8,[sp, #0xc8]
        00007810 a8 75 1e 53     lsl        w8,w13,#0x2
        00007814 e8 c3 00 b9     str        w8,[sp, #0xc0]
        00007818 a8 49 00 11     add        w8,w13,#0x12
        0000781c ef 23 17 29     stp        w15,w8,[sp, #0xb8]
        00007820 48 08 80 52     mov        w8,#0x42
        00007824 ed bf 00 f9     str        x13,[sp, #0x178]
        00007828 0b 00 00 14     b          LAB_00007854
                             LAB_0000782c                                    XREF[2]:     0000790c(j), 00007a78(j)  
        0000782c eb eb 40 b9     ldr        w11,[sp, #0xe8]
        00007830 e8 cb 40 b9     ldr        w8,[sp, #0xc8]
        00007834 6b 01 08 0b     add        w11,w11,w8
        00007838 ea 7b 40 f9     ldr        x10,[sp, #0xf0]
        0000783c 4a 05 00 91     add        x10,x10,#0x1
        00007840 c8 ff ff b0     adrp       x8,0x0
        00007844 08 f9 2c 91     add        x8,x8,#0xb3e
        00007848 08 69 6a 38     ldrb       w8=>s_BKISC_CTF_00000b3e,[x8, x10, LSL ]         = "BKISC CTF"
        0000784c 5f 25 00 f1     cmp        x10,#0x9
        00007850 80 5c 00 54     b.eq       LAB_000083e0
                             LAB_00007854                                    XREF[1]:     00007828(j)  
        00007854 ea 7b 00 f9     str        x10,[sp, #0xf0]
        00007858 13 00 80 d2     mov        x19,#0x0
        0000785c 69 7d ab 0a     bic        w9,w11,w11, ASR #0x1f
        00007860 e9 b7 00 f9     str        x9,[sp, #0x168]
        00007864 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00007868 e9 8f 00 f9     str        x9,[sp, #0x118]
        0000786c 6a 01 0d 0b     add        w10,w11,w13
        00007870 e9 db 40 b9     ldr        w9,[sp, #0xd8]
        00007874 69 01 09 0b     add        w9,w11,w9
        00007878 2c 7d a9 0a     bic        w12,w9,w9, ASR #0x1f
        0000787c ec b3 00 f9     str        x12,[sp, #0x160]
        00007880 8e 7d 7e d3     ubfiz      x14,x12,#0x2,#0x20
        00007884 29 01 0d 0b     add        w9,w9,w13
        00007888 e9 47 01 b9     str        w9,[sp, #0x144]
        0000788c e9 d3 40 b9     ldr        w9,[sp, #0xd0]
        00007890 69 01 09 0b     add        w9,w11,w9
        00007894 2c 7d a9 0a     bic        w12,w9,w9, ASR #0x1f
        00007898 ec af 00 f9     str        x12,[sp, #0x158]
        0000789c 8c 7d 7e d3     ubfiz      x12,x12,#0x2,#0x20
        000078a0 ec bb 10 a9     stp        x12,x14,[sp, #0x108]
        000078a4 29 01 0d 0b     add        w9,w9,w13
        000078a8 e9 3b 01 b9     str        w9,[sp, #0x138]
        000078ac eb eb 00 b9     str        w11,[sp, #0xe8]
        000078b0 f8 a7 57 29     ldp        w24,w9,[sp, #0xbc]
        000078b4 69 01 09 0b     add        w9,w11,w9
        000078b8 2b 01 0d 0b     add        w11,w9,w13
        000078bc eb 33 01 b9     str        w11,[sp, #0x130]
        000078c0 29 7d a9 0a     bic        w9,w9,w9, ASR #0x1f
        000078c4 e9 97 00 f9     str        x9,[sp, #0x128]
        000078c8 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        000078cc e9 83 00 f9     str        x9,[sp, #0x100]
        000078d0 49 01 0d 0b     add        w9,w10,w13
        000078d4 e9 23 01 b9     str        w9,[sp, #0x120]
        000078d8 08 1d 00 12     and        w8,w8,#0xff
        000078dc ea 4b 01 b9     str        w10,[sp, #0x148]
        000078e0 49 7d aa 0a     bic        w9,w10,w10, ASR #0x1f
        000078e4 0b c1 00 51     sub        w11,w8,#0x30
        000078e8 e9 ab 00 f9     str        x9,[sp, #0x150]
        000078ec 28 7d 7e d3     ubfiz      x8,x9,#0x2,#0x20
        000078f0 e8 7f 00 f9     str        x8,[sp, #0xf8]
        000078f4 eb c3 00 f9     str        x11,[sp, #0x180]
        000078f8 06 00 00 14     b          LAB_00007910
                             LAB_000078fc                                    XREF[3]:     00007d60(j), 00007d9c(j), 
                                                                                          00007de0(j)  
        000078fc ed af 57 a9     ldp        x13,x11,[sp, #0x178]
        00007900 73 06 00 91     add        x19,x19,#0x1
        00007904 18 03 0d 0b     add        w24,w24,w13
        00007908 7f 1e 00 f1     cmp        x19,#0x7
        0000790c 00 f9 ff 54     b.eq       LAB_0000782c
                             LAB_00007910                                    XREF[2]:     000078f8(j), 00007a74(j)  
        00007910 7f 35 01 71     cmp        w11,#0x4d
        00007914 28 0a 00 54     b.hi       switchD_00007934::caseD_3a
        00007918 ca ff ff b0     adrp       x10,0x0
        0000791c 4a 21 14 91     add        x10,x10,#0x508
        00007920 c9 00 00 10     adr        x9,0x7938
        00007924 48 69 6b 38     ldrb       w8,[x10, x11, LSL ]=>BYTE_0000051a               = 3Ch
        00007928 29 09 08 8b     add        x9,x9,x8, LSL #0x2
        0000792c c8 ff ff b0     adrp       x8,0x0
        00007930 08 49 26 91     add        x8,x8,#0x992
                             switchD_00007934::switchD
        00007934 20 01 1f d6     br         x9
                             switchD_00007934::caseD_31                      XREF[1]:     00007934(j)  
        00007938 c8 ff ff b0     adrp       x8,0x0
        0000793c 08 65 26 91     add        x8,x8,#0x999
        00007940 78 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_57                      XREF[1]:     00007934(j)  
        00007944 c8 ff ff b0     adrp       x8,0x0
        00007948 08 c9 29 91     add        x8,x8,#0xa72
        0000794c 75 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_7d                      XREF[1]:     00007934(j)  
        00007950 c8 ff ff b0     adrp       x8,0x0
        00007954 08 71 2a 91     add        x8,x8,#0xa9c
        00007958 72 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_5f                      XREF[1]:     00007934(j)  
        0000795c c8 ff ff b0     adrp       x8,0x0
        00007960 08 39 2a 91     add        x8,x8,#0xa8e
        00007964 6f 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_49                      XREF[1]:     00007934(j)  
        00007968 c8 ff ff b0     adrp       x8,0x0
        0000796c 08 41 28 91     add        x8,x8,#0xa10
        00007970 6c 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_4c                      XREF[1]:     00007934(j)  
        00007974 c8 ff ff b0     adrp       x8,0x0
        00007978 08 95 28 91     add        x8,x8,#0xa25
        0000797c 69 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_44                      XREF[1]:     00007934(j)  
        00007980 c8 ff ff b0     adrp       x8,0x0
        00007984 08 b5 27 91     add        x8,x8,#0x9ed
        00007988 66 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_50                      XREF[1]:     00007934(j)  
        0000798c c8 ff ff b0     adrp       x8,0x0
        00007990 08 05 29 91     add        x8,x8,#0xa41
        00007994 63 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_58                      XREF[1]:     00007934(j)  
        00007998 c8 ff ff b0     adrp       x8,0x0
        0000799c 08 e5 29 91     add        x8,x8,#0xa79
        000079a0 60 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_38                      XREF[1]:     00007934(j)  
        000079a4 c8 ff ff b0     adrp       x8,0x0
        000079a8 08 29 27 91     add        x8,x8,#0x9ca
        000079ac 5d 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_4e                      XREF[1]:     00007934(j)  
        000079b0 c8 ff ff b0     adrp       x8,0x0
        000079b4 08 cd 28 91     add        x8,x8,#0xa33
        000079b8 5a 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_41                      XREF[1]:     00007934(j)  
        000079bc c8 ff ff b0     adrp       x8,0x0
        000079c0 08 61 27 91     add        x8,x8,#0x9d8
        000079c4 57 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_53                      XREF[1]:     00007934(j)  
        000079c8 c8 ff ff b0     adrp       x8,0x0
        000079cc 08 59 29 91     add        x8,x8,#0xa56
        000079d0 54 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_4d                      XREF[1]:     00007934(j)  
        000079d4 c8 ff ff b0     adrp       x8,0x0
        000079d8 08 b1 28 91     add        x8,x8,#0xa2c
        000079dc 51 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_43                      XREF[1]:     00007934(j)  
        000079e0 c8 ff ff b0     adrp       x8,0x0
        000079e4 08 99 27 91     add        x8,x8,#0x9e6
        000079e8 4e 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_4a                      XREF[1]:     00007934(j)  
        000079ec c8 ff ff b0     adrp       x8,0x0
        000079f0 08 5d 28 91     add        x8,x8,#0xa17
        000079f4 4b 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_54                      XREF[1]:     00007934(j)  
        000079f8 c8 ff ff b0     adrp       x8,0x0
        000079fc 08 75 29 91     add        x8,x8,#0xa5d
        00007a00 48 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_56                      XREF[1]:     00007934(j)  
        00007a04 c8 ff ff b0     adrp       x8,0x0
        00007a08 08 ad 29 91     add        x8,x8,#0xa6b
        00007a0c 45 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_32                      XREF[1]:     00007934(j)  
        00007a10 c8 ff ff b0     adrp       x8,0x0
        00007a14 08 81 26 91     add        x8,x8,#0x9a0
        00007a18 42 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_34                      XREF[1]:     00007934(j)  
        00007a1c c8 ff ff b0     adrp       x8,0x0
        00007a20 08 b9 26 91     add        x8,x8,#0x9ae
        00007a24 3f 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_42                      XREF[1]:     00007934(j)  
        00007a28 c8 ff ff b0     adrp       x8,0x0
        00007a2c 08 7d 27 91     add        x8,x8,#0x9df
        00007a30 3c 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_35                      XREF[1]:     00007934(j)  
        00007a34 c8 ff ff b0     adrp       x8,0x0
        00007a38 08 d5 26 91     add        x8,x8,#0x9b5
        00007a3c 39 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_33                      XREF[1]:     00007934(j)  
        00007a40 c8 ff ff b0     adrp       x8,0x0
        00007a44 08 9d 26 91     add        x8,x8,#0x9a7
        00007a48 36 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_4f                      XREF[1]:     00007934(j)  
        00007a4c c8 ff ff b0     adrp       x8,0x0
        00007a50 08 e9 28 91     add        x8,x8,#0xa3a
        00007a54 33 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_3b                      XREF[2]:     00007914(j), 00007934(j)  
                             switchD_00007934::caseD_3c
                             switchD_00007934::caseD_3d
                             switchD_00007934::caseD_3e
                             switchD_00007934::caseD_3f
                             switchD_00007934::caseD_40
                             switchD_00007934::caseD_5b
                             switchD_00007934::caseD_5c
                             switchD_00007934::caseD_5d
                             switchD_00007934::caseD_5e
                             switchD_00007934::caseD_60
                             switchD_00007934::caseD_61
                             switchD_00007934::caseD_62
                             switchD_00007934::caseD_63
                             switchD_00007934::caseD_64
                             switchD_00007934::caseD_65
                             switchD_00007934::caseD_66
                             switchD_00007934::caseD_67
                             switchD_00007934::caseD_68
                             switchD_00007934::caseD_69
                             switchD_00007934::caseD_6a
                             switchD_00007934::caseD_6b
                             switchD_00007934::caseD_6c
                             switchD_00007934::caseD_6d
                             switchD_00007934::caseD_6e
                             switchD_00007934::caseD_6f
                             switchD_00007934::caseD_70
                             switchD_00007934::caseD_71
                             switchD_00007934::caseD_72
                             switchD_00007934::caseD_73
                             switchD_00007934::caseD_74
                             switchD_00007934::caseD_75
                             switchD_00007934::caseD_76
                             switchD_00007934::caseD_77
                             switchD_00007934::caseD_78
                             switchD_00007934::caseD_79
                             switchD_00007934::caseD_7a
                             switchD_00007934::caseD_7c
                             switchD_00007934::caseD_3a
        00007a58 48 00 00 b0     adrp       x8,0x10000
        00007a5c 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00007a60 08 01 40 f9     ldr        x8,[x8]=>_gFramebuffer                           = ??
        00007a64 e8 cf 00 f9     str        x8,[sp, #0x198]
        00007a68 73 06 00 91     add        x19,x19,#0x1
        00007a6c 18 03 0d 0b     add        w24,w24,w13
        00007a70 7f 1e 00 f1     cmp        x19,#0x7
        00007a74 e1 f4 ff 54     b.ne       LAB_00007910
        00007a78 6d ff ff 17     b          LAB_0000782c
                             switchD_00007934::caseD_7b                      XREF[1]:     00007934(j)  
        00007a7c c8 ff ff b0     adrp       x8,0x0
        00007a80 08 55 2a 91     add        x8,x8,#0xa95
        00007a84 27 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_45                      XREF[1]:     00007934(j)  
        00007a88 c8 ff ff b0     adrp       x8,0x0
        00007a8c 08 d1 27 91     add        x8,x8,#0x9f4
        00007a90 24 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_46                      XREF[1]:     00007934(j)  
        00007a94 c8 ff ff b0     adrp       x8,0x0
        00007a98 08 ed 27 91     add        x8,x8,#0x9fb
        00007a9c 21 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_36                      XREF[1]:     00007934(j)  
        00007aa0 c8 ff ff b0     adrp       x8,0x0
        00007aa4 08 f1 26 91     add        x8,x8,#0x9bc
        00007aa8 1e 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_37                      XREF[1]:     00007934(j)  
        00007aac c8 ff ff b0     adrp       x8,0x0
        00007ab0 08 0d 27 91     add        x8,x8,#0x9c3
        00007ab4 1b 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_55                      XREF[1]:     00007934(j)  
        00007ab8 c8 ff ff b0     adrp       x8,0x0
        00007abc 08 91 29 91     add        x8,x8,#0xa64
        00007ac0 18 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_39                      XREF[1]:     00007934(j)  
        00007ac4 c8 ff ff b0     adrp       x8,0x0
        00007ac8 08 45 27 91     add        x8,x8,#0x9d1
        00007acc 15 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_48                      XREF[1]:     00007934(j)  
        00007ad0 c8 ff ff b0     adrp       x8,0x0
        00007ad4 08 25 28 91     add        x8,x8,#0xa09
        00007ad8 12 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_59                      XREF[1]:     00007934(j)  
        00007adc c8 ff ff b0     adrp       x8,0x0
        00007ae0 08 01 2a 91     add        x8,x8,#0xa80
        00007ae4 0f 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_47                      XREF[1]:     00007934(j)  
        00007ae8 c8 ff ff b0     adrp       x8,0x0
        00007aec 08 09 28 91     add        x8,x8,#0xa02
        00007af0 0c 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_4b                      XREF[1]:     00007934(j)  
        00007af4 c8 ff ff b0     adrp       x8,0x0
        00007af8 08 79 28 91     add        x8,x8,#0xa1e
        00007afc 09 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_52                      XREF[1]:     00007934(j)  
        00007b00 c8 ff ff b0     adrp       x8,0x0
        00007b04 08 3d 29 91     add        x8,x8,#0xa4f
        00007b08 06 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_51                      XREF[1]:     00007934(j)  
        00007b0c c8 ff ff b0     adrp       x8,0x0
        00007b10 08 21 29 91     add        x8,x8,#0xa48
        00007b14 03 00 00 14     b          switchD_00007934::caseD_30
                             switchD_00007934::caseD_5a                      XREF[1]:     00007934(j)  
        00007b18 c8 ff ff b0     adrp       x8,0x0
        00007b1c 08 1d 2a 91     add        x8,x8,#0xa87
                             switchD_00007934::caseD_30                      XREF[20]:    00007934(j), 00007940(j), 
                                                                                          0000794c(j), 00007958(j), 
                                                                                          00007964(j), 00007970(j), 
                                                                                          0000797c(j), 00007988(j), 
                                                                                          00007994(j), 000079a0(j), 
                                                                                          000079ac(j), 000079b8(j), 
                                                                                          000079c4(j), 000079d0(j), 
                                                                                          000079dc(j), 000079e8(j), 
                                                                                          000079f4(j), 00007a00(j), 
                                                                                          00007a0c(j), 00007a18(j), [more]
        00007b20 49 02 80 d2     mov        x9,#0x12
        00007b24 74 26 0d 9b     madd       x20,x19,x13,x9
        00007b28 15 69 73 38     ldrb       w21,[x8, x19, LSL ]=>DAT_00000a9c                = 15h
                                                                                             = 04h
                                                                                             = 02h
                                                                                             = 0Eh
                                                                                             = 12h
                                                                                             = 1Eh
        00007b2c 9c 02 0d 8b     add        x28,x20,x13
        00007b30 48 00 00 b0     adrp       x8,0x10000
        00007b34 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00007b38 08 01 40 f9     ldr        x8,[x8]=>_gFramebuffer                           = ??
        00007b3c e8 cf 00 f9     str        x8,[sp, #0x198]
        00007b40 55 04 20 36     tbz        w21,#0x4,LAB_00007bc8
        00007b44 48 00 00 b0     adrp       x8,0x10000
        00007b48 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007b4c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007b50 e9 4b 41 b9     ldr        w9,[sp, #0x148]
        00007b54 3f 01 08 6b     cmp        w9,w8
        00007b58 29 b1 88 1a     csel       w9,w9,w8,lt
        00007b5c 48 00 00 b0     adrp       x8,0x10000
        00007b60 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007b64 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007b68 9f 03 08 6b     cmp        w28,w8
        00007b6c 8a b3 88 1a     csel       w10,w28,w8,lt
        00007b70 9f c2 2a eb     cmp        x20,w10, SXTW 
        00007b74 ea b7 40 f9     ldr        x10,[sp, #0x168]
        00007b78 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00007b7c 6a 02 00 54     b.ge       LAB_00007bc8
        00007b80 ea 8f 40 f9     ldr        x10,[sp, #0x118]
        00007b84 eb cf 40 f9     ldr        x11,[sp, #0x198]
        00007b88 79 01 0a 8b     add        x25,x11,x10
        00007b8c ea b7 40 f9     ldr        x10,[sp, #0x168]
        00007b90 29 01 0a cb     sub        x9,x9,x10
        00007b94 36 f5 7e d3     lsl        x22,x9,#0x2
        00007b98 1f 01 18 6b     cmp        w8,w24
        00007b9c 17 b1 98 1a     csel       w23,w8,w24,lt
        00007ba0 fb 03 14 aa     mov        x27,x20
                             LAB_00007ba4                                    XREF[1]:     00007bc4(j)  
        00007ba4 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00007ba8 08 7d 1b 1b     mul        w8,w8,w27
        00007bac 20 4b 28 8b     add        x0,x25,w8, UXTW  #0x2
        00007bb0 e1 1f 80 52     mov        w1,#0xff
        00007bb4 e2 03 16 aa     mov        x2,x22
        00007bb8 70 09 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007bbc 7b 07 00 11     add        w27,w27,#0x1
        00007bc0 ff 02 1b 6b     cmp        w23,w27
        00007bc4 01 ff ff 54     b.ne       LAB_00007ba4
                             LAB_00007bc8                                    XREF[2]:     00007b40(j), 00007b7c(j)  
        00007bc8 55 04 18 36     tbz        w21,#0x3,LAB_00007c50
        00007bcc 48 00 00 b0     adrp       x8,0x10000
        00007bd0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007bd4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007bd8 e9 23 41 b9     ldr        w9,[sp, #0x120]
        00007bdc 3f 01 08 6b     cmp        w9,w8
        00007be0 29 b1 88 1a     csel       w9,w9,w8,lt
        00007be4 48 00 00 b0     adrp       x8,0x10000
        00007be8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007bec 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007bf0 9f 03 08 6b     cmp        w28,w8
        00007bf4 8a b3 88 1a     csel       w10,w28,w8,lt
        00007bf8 9f c2 2a eb     cmp        x20,w10, SXTW 
        00007bfc ea ab 40 f9     ldr        x10,[sp, #0x150]
        00007c00 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00007c04 6a 02 00 54     b.ge       LAB_00007c50
        00007c08 ea 7f 40 f9     ldr        x10,[sp, #0xf8]
        00007c0c eb cf 40 f9     ldr        x11,[sp, #0x198]
        00007c10 79 01 0a 8b     add        x25,x11,x10
        00007c14 ea ab 40 f9     ldr        x10,[sp, #0x150]
        00007c18 29 01 0a cb     sub        x9,x9,x10
        00007c1c 36 f5 7e d3     lsl        x22,x9,#0x2
        00007c20 1f 01 18 6b     cmp        w8,w24
        00007c24 17 b1 98 1a     csel       w23,w8,w24,lt
        00007c28 fb 03 14 aa     mov        x27,x20
                             LAB_00007c2c                                    XREF[1]:     00007c4c(j)  
        00007c2c 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00007c30 08 7d 1b 1b     mul        w8,w8,w27
        00007c34 20 4b 28 8b     add        x0,x25,w8, UXTW  #0x2
        00007c38 e1 1f 80 52     mov        w1,#0xff
        00007c3c e2 03 16 aa     mov        x2,x22
        00007c40 4e 09 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007c44 7b 07 00 11     add        w27,w27,#0x1
        00007c48 ff 02 1b 6b     cmp        w23,w27
        00007c4c 01 ff ff 54     b.ne       LAB_00007c2c
                             LAB_00007c50                                    XREF[2]:     00007bc8(j), 00007c04(j)  
        00007c50 55 04 10 36     tbz        w21,#0x2,LAB_00007cd8
        00007c54 48 00 00 b0     adrp       x8,0x10000
        00007c58 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007c5c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007c60 e9 47 41 b9     ldr        w9,[sp, #0x144]
        00007c64 3f 01 08 6b     cmp        w9,w8
        00007c68 29 b1 88 1a     csel       w9,w9,w8,lt
        00007c6c 48 00 00 b0     adrp       x8,0x10000
        00007c70 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007c74 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007c78 9f 03 08 6b     cmp        w28,w8
        00007c7c 8a b3 88 1a     csel       w10,w28,w8,lt
        00007c80 9f c2 2a eb     cmp        x20,w10, SXTW 
        00007c84 ea b3 40 f9     ldr        x10,[sp, #0x160]
        00007c88 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00007c8c 6a 02 00 54     b.ge       LAB_00007cd8
        00007c90 ea 8b 40 f9     ldr        x10,[sp, #0x110]
        00007c94 eb cf 40 f9     ldr        x11,[sp, #0x198]
        00007c98 79 01 0a 8b     add        x25,x11,x10
        00007c9c ea b3 40 f9     ldr        x10,[sp, #0x160]
        00007ca0 29 01 0a cb     sub        x9,x9,x10
        00007ca4 36 f5 7e d3     lsl        x22,x9,#0x2
        00007ca8 1f 01 18 6b     cmp        w8,w24
        00007cac 17 b1 98 1a     csel       w23,w8,w24,lt
        00007cb0 fb 03 14 aa     mov        x27,x20
                             LAB_00007cb4                                    XREF[1]:     00007cd4(j)  
        00007cb4 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00007cb8 08 7d 1b 1b     mul        w8,w8,w27
        00007cbc 20 4b 28 8b     add        x0,x25,w8, UXTW  #0x2
        00007cc0 e1 1f 80 52     mov        w1,#0xff
        00007cc4 e2 03 16 aa     mov        x2,x22
        00007cc8 2c 09 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007ccc 7b 07 00 11     add        w27,w27,#0x1
        00007cd0 ff 02 1b 6b     cmp        w23,w27
        00007cd4 01 ff ff 54     b.ne       LAB_00007cb4
                             LAB_00007cd8                                    XREF[2]:     00007c50(j), 00007c8c(j)  
        00007cd8 55 04 08 36     tbz        w21,#0x1,LAB_00007d60
        00007cdc 48 00 00 b0     adrp       x8,0x10000
        00007ce0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007ce4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007ce8 e9 3b 41 b9     ldr        w9,[sp, #0x138]
        00007cec 3f 01 08 6b     cmp        w9,w8
        00007cf0 29 b1 88 1a     csel       w9,w9,w8,lt
        00007cf4 48 00 00 b0     adrp       x8,0x10000
        00007cf8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007cfc 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007d00 9f 03 08 6b     cmp        w28,w8
        00007d04 8a b3 88 1a     csel       w10,w28,w8,lt
        00007d08 9f c2 2a eb     cmp        x20,w10, SXTW 
        00007d0c ea af 40 f9     ldr        x10,[sp, #0x158]
        00007d10 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00007d14 6a 02 00 54     b.ge       LAB_00007d60
        00007d18 ea 87 40 f9     ldr        x10,[sp, #0x108]
        00007d1c eb cf 40 f9     ldr        x11,[sp, #0x198]
        00007d20 79 01 0a 8b     add        x25,x11,x10
        00007d24 ea af 40 f9     ldr        x10,[sp, #0x158]
        00007d28 29 01 0a cb     sub        x9,x9,x10
        00007d2c 36 f5 7e d3     lsl        x22,x9,#0x2
        00007d30 1f 01 18 6b     cmp        w8,w24
        00007d34 17 b1 98 1a     csel       w23,w8,w24,lt
        00007d38 fb 03 14 aa     mov        x27,x20
                             LAB_00007d3c                                    XREF[1]:     00007d5c(j)  
        00007d3c 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00007d40 08 7d 1b 1b     mul        w8,w8,w27
        00007d44 20 4b 28 8b     add        x0,x25,w8, UXTW  #0x2
        00007d48 e1 1f 80 52     mov        w1,#0xff
        00007d4c e2 03 16 aa     mov        x2,x22
        00007d50 0a 09 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007d54 7b 07 00 11     add        w27,w27,#0x1
        00007d58 ff 02 1b 6b     cmp        w23,w27
        00007d5c 01 ff ff 54     b.ne       LAB_00007d3c
                             LAB_00007d60                                    XREF[2]:     00007cd8(j), 00007d14(j)  
        00007d60 f5 dc 07 36     tbz        w21,#0x0,LAB_000078fc
        00007d64 48 00 00 b0     adrp       x8,0x10000
        00007d68 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00007d6c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00007d70 e9 33 41 b9     ldr        w9,[sp, #0x130]
        00007d74 3f 01 08 6b     cmp        w9,w8
        00007d78 29 b1 88 1a     csel       w9,w9,w8,lt
        00007d7c 48 00 00 b0     adrp       x8,0x10000
        00007d80 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00007d84 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00007d88 9f 03 08 6b     cmp        w28,w8
        00007d8c 8a b3 88 1a     csel       w10,w28,w8,lt
        00007d90 9f c2 2a eb     cmp        x20,w10, SXTW 
        00007d94 ea 97 40 f9     ldr        x10,[sp, #0x128]
        00007d98 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00007d9c 0a db ff 54     b.ge       LAB_000078fc
        00007da0 eb 83 40 f9     ldr        x11,[sp, #0x100]
        00007da4 ec cf 40 f9     ldr        x12,[sp, #0x198]
        00007da8 95 01 0b 8b     add        x21,x12,x11
        00007dac 29 01 0a cb     sub        x9,x9,x10
        00007db0 36 f5 7e d3     lsl        x22,x9,#0x2
        00007db4 1f 01 18 6b     cmp        w8,w24
        00007db8 17 b1 98 1a     csel       w23,w8,w24,lt
                             LAB_00007dbc                                    XREF[1]:     00007ddc(j)  
        00007dbc 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00007dc0 08 7d 14 1b     mul        w8,w8,w20
        00007dc4 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00007dc8 e1 1f 80 52     mov        w1,#0xff
        00007dcc e2 03 16 aa     mov        x2,x22
        00007dd0 ea 08 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00007dd4 94 06 00 11     add        w20,w20,#0x1
        00007dd8 ff 02 14 6b     cmp        w23,w20
        00007ddc 01 ff ff 54     b.ne       LAB_00007dbc
        00007de0 c7 fe ff 17     b          LAB_000078fc
                             LAB_00007de4                                    XREF[1]:     00007518(j)  
        00007de4 ff 93 0a 39     strb       wzr,[sp, #0x2a4]
        00007de8 28 00 80 52     mov        w8,#0x1
        00007dec 4b 00 00 b0     adrp       x11,0x10000
        00007df0 6b 21 40 f9     ldr        x11,[x11, #offset ->_gWidth]                     = 00018028
        00007df4 ec cb 40 f9     ldr        x12,[sp, #0x190]
        00007df8 ea b7 40 b9     ldr        w10,[sp, #0xb4]
        00007dfc e9 87 4a 39     ldrb       w9,[sp, #0x2a1]
        00007e00 3f 05 00 71     cmp        w9,#0x1
        00007e04 a0 df 00 54     b.eq       LAB_000099f8
                             LAB_00007e08                                    XREF[1]:     000099f4(j)  
        00007e08 e9 83 4a 39     ldrb       w9,[sp, #0x2a0]
        00007e0c 3f 05 00 71     cmp        w9,#0x1
        00007e10 a1 15 01 54     b.ne       LAB_0000a0c4
                             LAB_00007e14                                    XREF[2]:     0000a0c0(j), 0000a140(j)  
        00007e14 0a 00 80 d2     mov        x10,#0x0
        00007e18 88 79 1f 53     lsl        w8,w12,#0x1
        00007e1c 1f 11 00 71     cmp        w8,#0x4
        00007e20 89 00 80 52     mov        w9,#0x4
        00007e24 17 81 89 1a     csel       w23,w8,w9,hi
        00007e28 88 06 80 12     mov        w8,#0xffffffcb
        00007e2c e9 af 40 b9     ldr        w9,[sp, #0xac]
        00007e30 e8 26 08 1b     madd       w8,w23,w8,w9
        00007e34 e9 8b 41 b9     ldr        w9,[sp, #0x188]
        00007e38 2b 05 88 0b     add        w11,w9,w8, ASR #0x1
        00007e3c 28 01 80 12     mov        w8,#0xfffffff6
        00007e40 e9 e7 40 b9     ldr        w9,[sp, #0xe4]
        00007e44 e8 26 08 1b     madd       w8,w23,w8,w9
        00007e48 1f 49 00 71     cmp        w8,#0x12
        00007e4c 49 02 80 52     mov        w9,#0x12
        00007e50 08 c1 89 1a     csel       w8,w8,w9,gt
        00007e54 e9 7a 1f 53     lsl        w9,w23,#0x1
        00007e58 e9 03 01 b9     str        w9,[sp, #0x100]
        00007e5c 29 01 17 0b     add        w9,w9,w23
        00007e60 e9 fb 00 b9     str        w9,[sp, #0xf8]
        00007e64 29 79 1f 53     lsl        w9,w9,#0x1
        00007e68 e9 f3 00 b9     str        w9,[sp, #0xf0]
        00007e6c e9 76 1e 53     lsl        w9,w23,#0x2
        00007e70 e8 5f 19 a9     stp        x8,x23,[sp, #0x190]
        00007e74 08 01 17 0b     add        w8,w8,w23
        00007e78 e8 a7 1c 29     stp        w8,w9,[sp, #0xe4]
        00007e7c e8 08 80 52     mov        w8,#0x47
        00007e80 0b 00 00 14     b          LAB_00007eac
                             LAB_00007e84                                    XREF[1]:     00007f5c(j)  
        00007e84 eb 0b 41 b9     ldr        w11,[sp, #0x108]
        00007e88 e8 f3 40 b9     ldr        w8,[sp, #0xf0]
        00007e8c 6b 01 08 0b     add        w11,w11,w8
        00007e90 ea 8b 40 f9     ldr        x10,[sp, #0x110]
        00007e94 4a 05 00 91     add        x10,x10,#0x1
        00007e98 c8 ff ff b0     adrp       x8,0x0
        00007e9c 08 39 2d 91     add        x8,x8,#0xb4e
        00007ea0 08 69 6a 38     ldrb       w8=>s_GAME_OVER_00000b4e,[x8, x10, LSL ]         = "GAME OVER"
        00007ea4 5f 25 00 f1     cmp        x10,#0x9
        00007ea8 00 11 01 54     b.eq       LAB_0000a0c8
                             LAB_00007eac                                    XREF[1]:     00007e80(j)  
        00007eac ea 8b 00 f9     str        x10,[sp, #0x110]
        00007eb0 18 00 80 d2     mov        x24,#0x0
        00007eb4 69 7d ab 0a     bic        w9,w11,w11, ASR #0x1f
        00007eb8 e9 c7 00 f9     str        x9,[sp, #0x188]
        00007ebc 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00007ec0 e9 9f 00 f9     str        x9,[sp, #0x138]
        00007ec4 6a 01 17 0b     add        w10,w11,w23
        00007ec8 e9 03 41 b9     ldr        w9,[sp, #0x100]
        00007ecc 69 01 09 0b     add        w9,w11,w9
        00007ed0 2c 7d a9 0a     bic        w12,w9,w9, ASR #0x1f
        00007ed4 ec c3 00 f9     str        x12,[sp, #0x180]
        00007ed8 8d 7d 7e d3     ubfiz      x13,x12,#0x2,#0x20
        00007edc 29 01 17 0b     add        w9,w9,w23
        00007ee0 e9 5b 01 b9     str        w9,[sp, #0x158]
        00007ee4 e9 fb 40 b9     ldr        w9,[sp, #0xf8]
        00007ee8 69 01 09 0b     add        w9,w11,w9
        00007eec 2c 7d a9 0a     bic        w12,w9,w9, ASR #0x1f
        00007ef0 ec bf 00 f9     str        x12,[sp, #0x178]
        00007ef4 8c 7d 7e d3     ubfiz      x12,x12,#0x2,#0x20
        00007ef8 ec b7 12 a9     stp        x12,x13,[sp, #0x128]
        00007efc 29 01 17 0b     add        w9,w9,w23
        00007f00 e9 53 01 b9     str        w9,[sp, #0x150]
        00007f04 eb 0b 01 b9     str        w11,[sp, #0x108]
        00007f08 fb a7 5c 29     ldp        w27,w9,[sp, #0xe4]
        00007f0c 69 01 09 0b     add        w9,w11,w9
        00007f10 2b 01 17 0b     add        w11,w9,w23
        00007f14 eb 4b 01 b9     str        w11,[sp, #0x148]
        00007f18 29 7d a9 0a     bic        w9,w9,w9, ASR #0x1f
        00007f1c e9 bb 00 f9     str        x9,[sp, #0x170]
        00007f20 2b 7d 7e d3     ubfiz      x11,x9,#0x2,#0x20
        00007f24 49 01 17 0b     add        w9,w10,w23
        00007f28 e9 47 01 b9     str        w9,[sp, #0x144]
        00007f2c 08 1d 00 12     and        w8,w8,#0xff
        00007f30 ea 63 01 b9     str        w10,[sp, #0x160]
        00007f34 49 7d aa 0a     bic        w9,w10,w10, ASR #0x1f
        00007f38 1c c1 00 51     sub        w28,w8,#0x30
        00007f3c e9 b7 00 f9     str        x9,[sp, #0x168]
        00007f40 28 7d 7e d3     ubfiz      x8,x9,#0x2,#0x20
        00007f44 e8 af 11 a9     stp        x8,x11,[sp, #0x118]
        00007f48 fc d3 00 f9     str        x28,[sp, #0x1a0]
        00007f4c 05 00 00 14     b          LAB_00007f60
                             switchD_00007f84::caseD_3b                      XREF[5]:     00007f64(j), 00007f84(j), 
                             switchD_00007f84::caseD_3c                                   00008364(j), 00008398(j), 
                             switchD_00007f84::caseD_3d                                   000083dc(j)  
                             switchD_00007f84::caseD_3e
                             switchD_00007f84::caseD_3f
                             switchD_00007f84::caseD_40
                             switchD_00007f84::caseD_5b
                             switchD_00007f84::caseD_5c
                             switchD_00007f84::caseD_5d
                             switchD_00007f84::caseD_5e
                             switchD_00007f84::caseD_60
                             switchD_00007f84::caseD_61
                             switchD_00007f84::caseD_62
                             switchD_00007f84::caseD_63
                             switchD_00007f84::caseD_64
                             switchD_00007f84::caseD_65
                             switchD_00007f84::caseD_66
                             switchD_00007f84::caseD_67
                             switchD_00007f84::caseD_68
                             switchD_00007f84::caseD_69
                             switchD_00007f84::caseD_6a
                             switchD_00007f84::caseD_6b
                             switchD_00007f84::caseD_6c
                             switchD_00007f84::caseD_6d
                             switchD_00007f84::caseD_6e
                             switchD_00007f84::caseD_6f
                             switchD_00007f84::caseD_70
                             switchD_00007f84::caseD_71
                             switchD_00007f84::caseD_72
                             switchD_00007f84::caseD_73
                             switchD_00007f84::caseD_74
                             switchD_00007f84::caseD_75
                             switchD_00007f84::caseD_76
                             switchD_00007f84::caseD_77
                             switchD_00007f84::caseD_78
                             switchD_00007f84::caseD_79
                             switchD_00007f84::caseD_7a
                             switchD_00007f84::caseD_7c
                             switchD_00007f84::caseD_3a
        00007f50 18 07 00 91     add        x24,x24,#0x1
        00007f54 7b 03 17 0b     add        w27,w27,w23
        00007f58 1f 1f 00 f1     cmp        x24,#0x7
        00007f5c 40 f9 ff 54     b.eq       LAB_00007e84
                             LAB_00007f60                                    XREF[1]:     00007f4c(j)  
        00007f60 9f 37 01 71     cmp        w28,#0x4d
        00007f64 68 ff ff 54     b.hi       switchD_00007f84::caseD_3a
        00007f68 ca ff ff b0     adrp       x10,0x0
        00007f6c 4a 39 1a 91     add        x10,x10,#0x68e
        00007f70 09 ff ff 10     adr        x9,0x7f50
        00007f74 48 69 7c 38     ldrb       w8,[x10, x28, LSL ]=>BYTE_000006a5               = 71h
        00007f78 29 09 08 8b     add        x9,x9,x8, LSL #0x2
        00007f7c c8 ff ff b0     adrp       x8,0x0
        00007f80 08 49 26 91     add        x8,x8,#0x992
                             switchD_00007f84::switchD
        00007f84 20 01 1f d6     br         x9
                             switchD_00007f84::caseD_31                      XREF[1]:     00007f84(j)  
        00007f88 c8 ff ff b0     adrp       x8,0x0
        00007f8c 08 65 26 91     add        x8,x8,#0x999
        00007f90 6f 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_57                      XREF[1]:     00007f84(j)  
        00007f94 c8 ff ff b0     adrp       x8,0x0
        00007f98 08 c9 29 91     add        x8,x8,#0xa72
        00007f9c 6c 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_7d                      XREF[1]:     00007f84(j)  
        00007fa0 c8 ff ff b0     adrp       x8,0x0
        00007fa4 08 71 2a 91     add        x8,x8,#0xa9c
        00007fa8 69 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_5f                      XREF[1]:     00007f84(j)  
        00007fac c8 ff ff b0     adrp       x8,0x0
        00007fb0 08 39 2a 91     add        x8,x8,#0xa8e
        00007fb4 66 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_49                      XREF[1]:     00007f84(j)  
        00007fb8 c8 ff ff b0     adrp       x8,0x0
        00007fbc 08 41 28 91     add        x8,x8,#0xa10
        00007fc0 63 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_4c                      XREF[1]:     00007f84(j)  
        00007fc4 c8 ff ff b0     adrp       x8,0x0
        00007fc8 08 95 28 91     add        x8,x8,#0xa25
        00007fcc 60 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_44                      XREF[1]:     00007f84(j)  
        00007fd0 c8 ff ff b0     adrp       x8,0x0
        00007fd4 08 b5 27 91     add        x8,x8,#0x9ed
        00007fd8 5d 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_50                      XREF[1]:     00007f84(j)  
        00007fdc c8 ff ff b0     adrp       x8,0x0
        00007fe0 08 05 29 91     add        x8,x8,#0xa41
        00007fe4 5a 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_58                      XREF[1]:     00007f84(j)  
        00007fe8 c8 ff ff b0     adrp       x8,0x0
        00007fec 08 e5 29 91     add        x8,x8,#0xa79
        00007ff0 57 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_38                      XREF[1]:     00007f84(j)  
        00007ff4 c8 ff ff b0     adrp       x8,0x0
        00007ff8 08 29 27 91     add        x8,x8,#0x9ca
        00007ffc 54 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_4e                      XREF[1]:     00007f84(j)  
        00008000 c8 ff ff 90     adrp       x8,0x0
        00008004 08 cd 28 91     add        x8,x8,#0xa33
        00008008 51 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_41                      XREF[1]:     00007f84(j)  
        0000800c c8 ff ff 90     adrp       x8,0x0
        00008010 08 61 27 91     add        x8,x8,#0x9d8
        00008014 4e 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_53                      XREF[1]:     00007f84(j)  
        00008018 c8 ff ff 90     adrp       x8,0x0
        0000801c 08 59 29 91     add        x8,x8,#0xa56
        00008020 4b 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_4d                      XREF[1]:     00007f84(j)  
        00008024 c8 ff ff 90     adrp       x8,0x0
        00008028 08 b1 28 91     add        x8,x8,#0xa2c
        0000802c 48 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_43                      XREF[1]:     00007f84(j)  
        00008030 c8 ff ff 90     adrp       x8,0x0
        00008034 08 99 27 91     add        x8,x8,#0x9e6
        00008038 45 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_4a                      XREF[1]:     00007f84(j)  
        0000803c c8 ff ff 90     adrp       x8,0x0
        00008040 08 5d 28 91     add        x8,x8,#0xa17
        00008044 42 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_54                      XREF[1]:     00007f84(j)  
        00008048 c8 ff ff 90     adrp       x8,0x0
        0000804c 08 75 29 91     add        x8,x8,#0xa5d
        00008050 3f 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_56                      XREF[1]:     00007f84(j)  
        00008054 c8 ff ff 90     adrp       x8,0x0
        00008058 08 ad 29 91     add        x8,x8,#0xa6b
        0000805c 3c 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_32                      XREF[1]:     00007f84(j)  
        00008060 c8 ff ff 90     adrp       x8,0x0
        00008064 08 81 26 91     add        x8,x8,#0x9a0
        00008068 39 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_34                      XREF[1]:     00007f84(j)  
        0000806c c8 ff ff 90     adrp       x8,0x0
        00008070 08 b9 26 91     add        x8,x8,#0x9ae
        00008074 36 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_42                      XREF[1]:     00007f84(j)  
        00008078 c8 ff ff 90     adrp       x8,0x0
        0000807c 08 7d 27 91     add        x8,x8,#0x9df
        00008080 33 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_35                      XREF[1]:     00007f84(j)  
        00008084 c8 ff ff 90     adrp       x8,0x0
        00008088 08 d5 26 91     add        x8,x8,#0x9b5
        0000808c 30 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_33                      XREF[1]:     00007f84(j)  
        00008090 c8 ff ff 90     adrp       x8,0x0
        00008094 08 9d 26 91     add        x8,x8,#0x9a7
        00008098 2d 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_4f                      XREF[1]:     00007f84(j)  
        0000809c c8 ff ff 90     adrp       x8,0x0
        000080a0 08 e9 28 91     add        x8,x8,#0xa3a
        000080a4 2a 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_7b                      XREF[1]:     00007f84(j)  
        000080a8 c8 ff ff 90     adrp       x8,0x0
        000080ac 08 55 2a 91     add        x8,x8,#0xa95
        000080b0 27 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_45                      XREF[1]:     00007f84(j)  
        000080b4 c8 ff ff 90     adrp       x8,0x0
        000080b8 08 d1 27 91     add        x8,x8,#0x9f4
        000080bc 24 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_46                      XREF[1]:     00007f84(j)  
        000080c0 c8 ff ff 90     adrp       x8,0x0
        000080c4 08 ed 27 91     add        x8,x8,#0x9fb
        000080c8 21 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_36                      XREF[1]:     00007f84(j)  
        000080cc c8 ff ff 90     adrp       x8,0x0
        000080d0 08 f1 26 91     add        x8,x8,#0x9bc
        000080d4 1e 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_37                      XREF[1]:     00007f84(j)  
        000080d8 c8 ff ff 90     adrp       x8,0x0
        000080dc 08 0d 27 91     add        x8,x8,#0x9c3
        000080e0 1b 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_55                      XREF[1]:     00007f84(j)  
        000080e4 c8 ff ff 90     adrp       x8,0x0
        000080e8 08 91 29 91     add        x8,x8,#0xa64
        000080ec 18 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_39                      XREF[1]:     00007f84(j)  
        000080f0 c8 ff ff 90     adrp       x8,0x0
        000080f4 08 45 27 91     add        x8,x8,#0x9d1
        000080f8 15 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_48                      XREF[1]:     00007f84(j)  
        000080fc c8 ff ff 90     adrp       x8,0x0
        00008100 08 25 28 91     add        x8,x8,#0xa09
        00008104 12 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_59                      XREF[1]:     00007f84(j)  
        00008108 c8 ff ff 90     adrp       x8,0x0
        0000810c 08 01 2a 91     add        x8,x8,#0xa80
        00008110 0f 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_47                      XREF[1]:     00007f84(j)  
        00008114 c8 ff ff 90     adrp       x8,0x0
        00008118 08 09 28 91     add        x8,x8,#0xa02
        0000811c 0c 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_4b                      XREF[1]:     00007f84(j)  
        00008120 c8 ff ff 90     adrp       x8,0x0
        00008124 08 79 28 91     add        x8,x8,#0xa1e
        00008128 09 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_52                      XREF[1]:     00007f84(j)  
        0000812c c8 ff ff 90     adrp       x8,0x0
        00008130 08 3d 29 91     add        x8,x8,#0xa4f
        00008134 06 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_51                      XREF[1]:     00007f84(j)  
        00008138 c8 ff ff 90     adrp       x8,0x0
        0000813c 08 21 29 91     add        x8,x8,#0xa48
        00008140 03 00 00 14     b          switchD_00007f84::caseD_30
                             switchD_00007f84::caseD_5a                      XREF[1]:     00007f84(j)  
        00008144 c8 ff ff 90     adrp       x8,0x0
        00008148 08 1d 2a 91     add        x8,x8,#0xa87
                             switchD_00007f84::caseD_30                      XREF[20]:    00007f84(j), 00007f90(j), 
                                                                                          00007f9c(j), 00007fa8(j), 
                                                                                          00007fb4(j), 00007fc0(j), 
                                                                                          00007fcc(j), 00007fd8(j), 
                                                                                          00007fe4(j), 00007ff0(j), 
                                                                                          00007ffc(j), 00008008(j), 
                                                                                          00008014(j), 00008020(j), 
                                                                                          0000802c(j), 00008038(j), 
                                                                                          00008044(j), 00008050(j), 
                                                                                          0000805c(j), 00008068(j), [more]
        0000814c 09 7f 17 9b     mul        x9,x24,x23
        00008150 15 69 78 38     ldrb       w21,[x8, x24, LSL ]=>DAT_00000a9c                = 13h
                                                                                             = 04h
                                                                                             = 01h
                                                                                             = 0Ah
                                                                                             = 10h
                                                                                             = 02h
        00008154 e8 cb 40 f9     ldr        x8,[sp, #0x190]
        00008158 39 01 08 8b     add        x25,x9,x8
        0000815c 48 00 00 90     adrp       x8,0x10000
        00008160 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00008164 13 01 40 f9     ldr        x19,[x8]=>_gFramebuffer                          = ??
        00008168 f7 03 1a aa     mov        x23,x26
        0000816c f5 03 20 36     tbz        w21,#0x4,LAB_000081e8
        00008170 48 00 00 90     adrp       x8,0x10000
        00008174 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008178 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        0000817c e9 63 41 b9     ldr        w9,[sp, #0x160]
        00008180 3f 01 08 6b     cmp        w9,w8
        00008184 29 b1 88 1a     csel       w9,w9,w8,lt
        00008188 48 00 00 90     adrp       x8,0x10000
        0000818c 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008190 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008194 1f 01 19 6b     cmp        w8,w25
        00008198 ea c7 40 f9     ldr        x10,[sp, #0x188]
        0000819c 40 c1 49 7a     ccmp       w10,w9,#0x0,gt
        000081a0 4a 02 00 54     b.ge       LAB_000081e8
        000081a4 ea 9f 40 f9     ldr        x10,[sp, #0x138]
        000081a8 7c 02 0a 8b     add        x28,x19,x10
        000081ac ea c7 40 f9     ldr        x10,[sp, #0x188]
        000081b0 29 01 0a cb     sub        x9,x9,x10
        000081b4 36 f5 7e d3     lsl        x22,x9,#0x2
        000081b8 1f 01 1b 6b     cmp        w8,w27
        000081bc 14 b1 9b 1a     csel       w20,w8,w27,lt
        000081c0 fa 03 19 aa     mov        x26,x25
                             LAB_000081c4                                    XREF[1]:     000081e4(j)  
        000081c4 e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        000081c8 08 7d 1a 1b     mul        w8,w8,w26
        000081cc 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        000081d0 e1 1f 80 52     mov        w1,#0xff
        000081d4 e2 03 16 aa     mov        x2,x22
        000081d8 e8 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000081dc 5a 07 00 11     add        w26,w26,#0x1
        000081e0 9f 02 1a 6b     cmp        w20,w26
        000081e4 01 ff ff 54     b.ne       LAB_000081c4
                             LAB_000081e8                                    XREF[2]:     0000816c(j), 000081a0(j)  
        000081e8 f5 03 18 36     tbz        w21,#0x3,LAB_00008264
        000081ec 48 00 00 90     adrp       x8,0x10000
        000081f0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        000081f4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        000081f8 e9 47 41 b9     ldr        w9,[sp, #0x144]
        000081fc 3f 01 08 6b     cmp        w9,w8
        00008200 29 b1 88 1a     csel       w9,w9,w8,lt
        00008204 48 00 00 90     adrp       x8,0x10000
        00008208 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        0000820c 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008210 1f 01 19 6b     cmp        w8,w25
        00008214 ea b7 40 f9     ldr        x10,[sp, #0x168]
        00008218 40 c1 49 7a     ccmp       w10,w9,#0x0,gt
        0000821c 4a 02 00 54     b.ge       LAB_00008264
        00008220 ea 8f 40 f9     ldr        x10,[sp, #0x118]
        00008224 7c 02 0a 8b     add        x28,x19,x10
        00008228 ea b7 40 f9     ldr        x10,[sp, #0x168]
        0000822c 29 01 0a cb     sub        x9,x9,x10
        00008230 36 f5 7e d3     lsl        x22,x9,#0x2
        00008234 1f 01 1b 6b     cmp        w8,w27
        00008238 14 b1 9b 1a     csel       w20,w8,w27,lt
        0000823c fa 03 19 aa     mov        x26,x25
                             LAB_00008240                                    XREF[1]:     00008260(j)  
        00008240 e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        00008244 08 7d 1a 1b     mul        w8,w8,w26
        00008248 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        0000824c e1 1f 80 52     mov        w1,#0xff
        00008250 e2 03 16 aa     mov        x2,x22
        00008254 c9 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008258 5a 07 00 11     add        w26,w26,#0x1
        0000825c 9f 02 1a 6b     cmp        w20,w26
        00008260 01 ff ff 54     b.ne       LAB_00008240
                             LAB_00008264                                    XREF[2]:     000081e8(j), 0000821c(j)  
        00008264 f5 03 10 36     tbz        w21,#0x2,LAB_000082e0
        00008268 48 00 00 90     adrp       x8,0x10000
        0000826c 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008270 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008274 e9 5b 41 b9     ldr        w9,[sp, #0x158]
        00008278 3f 01 08 6b     cmp        w9,w8
        0000827c 29 b1 88 1a     csel       w9,w9,w8,lt
        00008280 48 00 00 90     adrp       x8,0x10000
        00008284 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008288 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000828c 1f 01 19 6b     cmp        w8,w25
        00008290 ea c3 40 f9     ldr        x10,[sp, #0x180]
        00008294 40 c1 49 7a     ccmp       w10,w9,#0x0,gt
        00008298 4a 02 00 54     b.ge       LAB_000082e0
        0000829c ea 9b 40 f9     ldr        x10,[sp, #0x130]
        000082a0 7c 02 0a 8b     add        x28,x19,x10
        000082a4 ea c3 40 f9     ldr        x10,[sp, #0x180]
        000082a8 29 01 0a cb     sub        x9,x9,x10
        000082ac 36 f5 7e d3     lsl        x22,x9,#0x2
        000082b0 1f 01 1b 6b     cmp        w8,w27
        000082b4 14 b1 9b 1a     csel       w20,w8,w27,lt
        000082b8 fa 03 19 aa     mov        x26,x25
                             LAB_000082bc                                    XREF[1]:     000082dc(j)  
        000082bc e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        000082c0 08 7d 1a 1b     mul        w8,w8,w26
        000082c4 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        000082c8 e1 1f 80 52     mov        w1,#0xff
        000082cc e2 03 16 aa     mov        x2,x22
        000082d0 aa 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000082d4 5a 07 00 11     add        w26,w26,#0x1
        000082d8 9f 02 1a 6b     cmp        w20,w26
        000082dc 01 ff ff 54     b.ne       LAB_000082bc
                             LAB_000082e0                                    XREF[2]:     00008264(j), 00008298(j)  
        000082e0 f5 03 08 36     tbz        w21,#0x1,LAB_0000835c
        000082e4 48 00 00 90     adrp       x8,0x10000
        000082e8 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        000082ec 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        000082f0 e9 53 41 b9     ldr        w9,[sp, #0x150]
        000082f4 3f 01 08 6b     cmp        w9,w8
        000082f8 29 b1 88 1a     csel       w9,w9,w8,lt
        000082fc 48 00 00 90     adrp       x8,0x10000
        00008300 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008304 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008308 1f 01 19 6b     cmp        w8,w25
        0000830c ea bf 40 f9     ldr        x10,[sp, #0x178]
        00008310 40 c1 49 7a     ccmp       w10,w9,#0x0,gt
        00008314 4a 02 00 54     b.ge       LAB_0000835c
        00008318 ea 97 40 f9     ldr        x10,[sp, #0x128]
        0000831c 7c 02 0a 8b     add        x28,x19,x10
        00008320 ea bf 40 f9     ldr        x10,[sp, #0x178]
        00008324 29 01 0a cb     sub        x9,x9,x10
        00008328 36 f5 7e d3     lsl        x22,x9,#0x2
        0000832c 1f 01 1b 6b     cmp        w8,w27
        00008330 14 b1 9b 1a     csel       w20,w8,w27,lt
        00008334 fa 03 19 aa     mov        x26,x25
                             LAB_00008338                                    XREF[1]:     00008358(j)  
        00008338 e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        0000833c 08 7d 1a 1b     mul        w8,w8,w26
        00008340 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        00008344 e1 1f 80 52     mov        w1,#0xff
        00008348 e2 03 16 aa     mov        x2,x22
        0000834c 8b 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008350 5a 07 00 11     add        w26,w26,#0x1
        00008354 9f 02 1a 6b     cmp        w20,w26
        00008358 01 ff ff 54     b.ne       LAB_00008338
                             LAB_0000835c                                    XREF[2]:     000082e0(j), 00008314(j)  
        0000835c fa 03 17 aa     mov        x26,x23
        00008360 f7 f3 59 a9     ldp        x23,x28,[sp, #0x198]
        00008364 75 df 07 36     tbz        w21,#0x0,switchD_00007f84::caseD_3a
        00008368 48 00 00 90     adrp       x8,0x10000
        0000836c 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008370 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008374 e9 4b 41 b9     ldr        w9,[sp, #0x148]
        00008378 3f 01 08 6b     cmp        w9,w8
        0000837c 29 b1 88 1a     csel       w9,w9,w8,lt
        00008380 48 00 00 90     adrp       x8,0x10000
        00008384 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008388 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000838c 1f 01 19 6b     cmp        w8,w25
        00008390 ea bb 40 f9     ldr        x10,[sp, #0x170]
        00008394 40 c1 49 7a     ccmp       w10,w9,#0x0,gt
        00008398 ca dd ff 54     b.ge       switchD_00007f84::caseD_3a
        0000839c ea 93 40 f9     ldr        x10,[sp, #0x120]
        000083a0 73 02 0a 8b     add        x19,x19,x10
        000083a4 ea bb 40 f9     ldr        x10,[sp, #0x170]
        000083a8 29 01 0a cb     sub        x9,x9,x10
        000083ac 36 f5 7e d3     lsl        x22,x9,#0x2
        000083b0 1f 01 1b 6b     cmp        w8,w27
        000083b4 14 b1 9b 1a     csel       w20,w8,w27,lt
                             LAB_000083b8                                    XREF[1]:     000083d8(j)  
        000083b8 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000083bc 08 7d 19 1b     mul        w8,w8,w25
        000083c0 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        000083c4 e1 1f 80 52     mov        w1,#0xff
        000083c8 e2 03 16 aa     mov        x2,x22
        000083cc 6b 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000083d0 39 07 00 11     add        w25,w25,#0x1
        000083d4 9f 02 19 6b     cmp        w20,w25
        000083d8 01 ff ff 54     b.ne       LAB_000083b8
        000083dc dd fe ff 17     b          switchD_00007f84::caseD_3a
                             LAB_000083e0                                    XREF[1]:     00007850(j)  
        000083e0 e8 8b 41 b9     ldr        w8,[sp, #0x188]
        000083e4 08 0d 00 51     sub        w8,w8,#0x3
        000083e8 e9 af 40 b9     ldr        w9,[sp, #0xac]
        000083ec 29 01 08 0b     add        w9,w9,w8
        000083f0 14 7d a8 0a     bic        w20,w8,w8, ASR #0x1f
        000083f4 eb e7 40 b9     ldr        w11,[sp, #0xe4]
        000083f8 7f 0d 00 71     cmp        w11,#0x3
        000083fc 68 00 80 52     mov        w8,#0x3
        00008400 68 c1 88 1a     csel       w8,w11,w8,gt
        00008404 17 0d 00 51     sub        w23,w8,#0x3
        00008408 35 19 00 11     add        w21,w9,#0x6
        0000840c 48 00 00 90     adrp       x8,0x10000
        00008410 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008414 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008418 bf 02 08 6b     cmp        w21,w8
        0000841c aa b2 88 1a     csel       w10,w21,w8,lt
        00008420 49 00 00 90     adrp       x9,0x10000
        00008424 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00008428 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        0000842c 7f 01 09 6b     cmp        w11,w9
        00008430 78 b1 89 1a     csel       w24,w11,w9,lt
        00008434 ff 02 18 6b     cmp        w23,w24
        00008438 80 b2 4a 7a     ccmp       w20,w10,#0x0,lt
        0000843c eb cf 40 f9     ldr        x11,[sp, #0x198]
        00008440 73 49 34 8b     add        x19,x11,w20, UXTW  #0x2
        00008444 8a 02 00 54     b.ge       LAB_00008494
        00008448 48 41 34 cb     sub        x8,x10,w20, UXTW 
        0000844c 16 f5 7e d3     lsl        x22,x8,#0x2
                             LAB_00008450                                    XREF[1]:     00008470(j)  
        00008450 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00008454 08 7d 17 1b     mul        w8,w8,w23
        00008458 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        0000845c e1 1f 80 52     mov        w1,#0xff
        00008460 e2 03 16 aa     mov        x2,x22
        00008464 45 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008468 f7 06 00 11     add        w23,w23,#0x1
        0000846c 1f 03 17 6b     cmp        w24,w23
        00008470 01 ff ff 54     b.ne       LAB_00008450
        00008474 48 00 00 90     adrp       x8,0x10000
        00008478 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        0000847c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008480 49 00 00 90     adrp       x9,0x10000
        00008484 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00008488 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        0000848c bf 02 08 6b     cmp        w21,w8
        00008490 aa b2 88 1a     csel       w10,w21,w8,lt
                             LAB_00008494                                    XREF[1]:     00008444(j)  
        00008494 eb e7 40 b9     ldr        w11,[sp, #0xe4]
        00008498 ec bb 40 b9     ldr        w12,[sp, #0xb8]
        0000849c 75 01 0c 0b     add        w21,w11,w12
        000084a0 b7 7e b5 0a     bic        w23,w21,w21, ASR #0x1f
        000084a4 ab 0e 00 11     add        w11,w21,#0x3
        000084a8 7f 01 09 6b     cmp        w11,w9
        000084ac 78 b1 89 1a     csel       w24,w11,w9,lt
        000084b0 ff 02 18 6b     cmp        w23,w24
        000084b4 80 b2 4a 7a     ccmp       w20,w10,#0x0,lt
        000084b8 6a 02 00 54     b.ge       LAB_00008504
        000084bc e8 03 0a 2a     mov        w8,w10
        000084c0 08 41 34 cb     sub        x8,x8,w20, UXTW 
        000084c4 16 f5 7e d3     lsl        x22,x8,#0x2
                             LAB_000084c8                                    XREF[1]:     000084e8(j)  
        000084c8 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000084cc 08 7d 17 1b     mul        w8,w8,w23
        000084d0 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        000084d4 e1 1f 80 52     mov        w1,#0xff
        000084d8 e2 03 16 aa     mov        x2,x22
        000084dc 27 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000084e0 f7 06 00 11     add        w23,w23,#0x1
        000084e4 1f 03 17 6b     cmp        w24,w23
        000084e8 01 ff ff 54     b.ne       LAB_000084c8
        000084ec 48 00 00 90     adrp       x8,0x10000
        000084f0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        000084f4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        000084f8 49 00 00 90     adrp       x9,0x10000
        000084fc 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00008500 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
                             LAB_00008504                                    XREF[1]:     000084b8(j)  
        00008504 ea e7 40 b9     ldr        w10,[sp, #0xe4]
        00008508 57 7d aa 0a     bic        w23,w10,w10, ASR #0x1f
        0000850c ea 8b 41 b9     ldr        w10,[sp, #0x188]
        00008510 5f 01 08 6b     cmp        w10,w8
        00008514 4a b1 88 1a     csel       w10,w10,w8,lt
        00008518 bf 02 09 6b     cmp        w21,w9
        0000851c b8 b2 89 1a     csel       w24,w21,w9,lt
        00008520 ff 02 18 6b     cmp        w23,w24
        00008524 80 b2 4a 7a     ccmp       w20,w10,#0x0,lt
        00008528 aa 02 00 54     b.ge       LAB_0000857c
        0000852c 48 41 34 cb     sub        x8,x10,w20, UXTW 
        00008530 16 f5 7e d3     lsl        x22,x8,#0x2
        00008534 f4 03 17 aa     mov        x20,x23
                             LAB_00008538                                    XREF[1]:     00008558(j)  
        00008538 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        0000853c 08 7d 14 1b     mul        w8,w8,w20
        00008540 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        00008544 e1 1f 80 52     mov        w1,#0xff
        00008548 e2 03 16 aa     mov        x2,x22
        0000854c 0b 07 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008550 94 06 00 11     add        w20,w20,#0x1
        00008554 1f 03 14 6b     cmp        w24,w20
        00008558 01 ff ff 54     b.ne       LAB_00008538
        0000855c 48 00 00 90     adrp       x8,0x10000
        00008560 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008564 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008568 49 00 00 90     adrp       x9,0x10000
        0000856c 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00008570 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        00008574 bf 02 09 6b     cmp        w21,w9
        00008578 b8 b2 89 1a     csel       w24,w21,w9,lt
                             LAB_0000857c                                    XREF[1]:     00008528(j)  
        0000857c e9 af 40 b9     ldr        w9,[sp, #0xac]
        00008580 ea 8b 41 b9     ldr        w10,[sp, #0x188]
        00008584 4a 01 09 0b     add        w10,w10,w9
        00008588 49 7d aa 0a     bic        w9,w10,w10, ASR #0x1f
        0000858c 4a 0d 00 11     add        w10,w10,#0x3
        00008590 5f 01 08 6b     cmp        w10,w8
        00008594 48 b1 88 1a     csel       w8,w10,w8,lt
        00008598 ff 02 18 6b     cmp        w23,w24
        0000859c 20 b1 48 7a     ccmp       w9,w8,#0x0,lt
        000085a0 ca 01 00 54     b.ge       LAB_000085d8
        000085a4 ea cf 40 f9     ldr        x10,[sp, #0x198]
        000085a8 53 49 29 8b     add        x19,x10,w9, UXTW  #0x2
        000085ac 08 41 29 cb     sub        x8,x8,w9, UXTW 
        000085b0 16 f5 7e d3     lsl        x22,x8,#0x2
                             LAB_000085b4                                    XREF[1]:     000085d4(j)  
        000085b4 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000085b8 08 7d 17 1b     mul        w8,w8,w23
        000085bc 60 4a 28 8b     add        x0,x19,w8, UXTW  #0x2
        000085c0 e1 1f 80 52     mov        w1,#0xff
        000085c4 e2 03 16 aa     mov        x2,x22
        000085c8 ec 06 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000085cc f7 06 00 11     add        w23,w23,#0x1
        000085d0 1f 03 17 6b     cmp        w24,w23
        000085d4 01 ff ff 54     b.ne       LAB_000085b4
                             LAB_000085d8                                    XREF[1]:     000085a0(j)  
        000085d8 0a 00 80 d2     mov        x10,#0x0
        000085dc eb cb 40 f9     ldr        x11,[sp, #0x190]
        000085e0 68 7d 7f d3     ubfiz      x8,x11,#0x1,#0x20
        000085e4 e8 7f 00 f9     str        x8,[sp, #0xf8]
        000085e8 08 01 0b 8b     add        x8,x8,x11
        000085ec e8 7b 00 f9     str        x8,[sp, #0xf0]
        000085f0 08 f9 7f d3     lsl        x8,x8,#0x1
        000085f4 e8 77 00 f9     str        x8,[sp, #0xe8]
        000085f8 68 7d 7e d3     ubfiz      x8,x11,#0x2,#0x20
        000085fc e8 6f 00 f9     str        x8,[sp, #0xd8]
        00008600 e8 e7 40 b9     ldr        w8,[sp, #0xe4]
        00008604 68 01 08 0b     add        w8,w11,w8
        00008608 e9 b3 40 b9     ldr        w9,[sp, #0xb0]
        0000860c 08 01 09 0b     add        w8,w8,w9
        00008610 e8 d3 00 b9     str        w8,[sp, #0xd0]
        00008614 68 0a 80 52     mov        w8,#0x53
        00008618 4c 02 80 52     mov        w12,#0x12
        0000861c 0b 00 00 14     b          LAB_00008648
                             LAB_00008620                                    XREF[1]:     000086f8(j)  
        00008620 ea 83 40 f9     ldr        x10,[sp, #0x100]
        00008624 4a 05 00 91     add        x10,x10,#0x1
        00008628 c8 ff ff 90     adrp       x8,0x0
        0000862c 08 21 2d 91     add        x8,x8,#0xb48
        00008630 08 69 6a 38     ldrb       w8=>s_SCORE_00000b48,[x8, x10, LSL ]             = "SCORE"
        00008634 e9 77 40 f9     ldr        x9,[sp, #0xe8]
        00008638 ec b7 40 f9     ldr        x12,[sp, #0x168]
        0000863c 8c 01 09 8b     add        x12,x12,x9
        00008640 5f 15 00 f1     cmp        x10,#0x5
        00008644 20 2b 00 54     b.eq       LAB_00008ba8
                             LAB_00008648                                    XREF[1]:     0000861c(j)  
        00008648 ea 83 00 f9     str        x10,[sp, #0x100]
        0000864c 0d 00 80 d2     mov        x13,#0x0
        00008650 89 f5 7e d3     lsl        x9,x12,#0x2
        00008654 e9 97 00 f9     str        x9,[sp, #0x128]
        00008658 69 01 0c 0b     add        w9,w11,w12
        0000865c 2a 7d 7e d3     ubfiz      x10,x9,#0x2,#0x20
        00008660 ea 93 00 f9     str        x10,[sp, #0x120]
        00008664 e9 c3 00 f9     str        x9,[sp, #0x180]
        00008668 29 01 0b 0b     add        w9,w9,w11
        0000866c e9 63 01 b9     str        w9,[sp, #0x160]
        00008670 e9 7f 40 f9     ldr        x9,[sp, #0xf8]
        00008674 8a 01 09 8b     add        x10,x12,x9
        00008678 49 f5 7e d3     lsl        x9,x10,#0x2
        0000867c 29 79 7d 92     and        x9,x9,#0x3fffffff8
        00008680 e9 8f 00 f9     str        x9,[sp, #0x118]
        00008684 ea af 00 f9     str        x10,[sp, #0x158]
        00008688 69 01 0a 0b     add        w9,w11,w10
        0000868c e9 53 01 b9     str        w9,[sp, #0x150]
        00008690 e9 7b 40 f9     ldr        x9,[sp, #0xf0]
        00008694 89 01 09 8b     add        x9,x12,x9
        00008698 2a 7d 7e d3     ubfiz      x10,x9,#0x2,#0x20
        0000869c ea 8b 00 f9     str        x10,[sp, #0x110]
        000086a0 e9 a7 00 f9     str        x9,[sp, #0x148]
        000086a4 69 01 09 0b     add        w9,w11,w9
        000086a8 e9 47 01 b9     str        w9,[sp, #0x144]
        000086ac e9 6f 40 f9     ldr        x9,[sp, #0xd8]
        000086b0 ec b7 00 f9     str        x12,[sp, #0x168]
        000086b4 8a 01 09 8b     add        x10,x12,x9
        000086b8 49 f5 7e d3     lsl        x9,x10,#0x2
        000086bc 29 79 7d 92     and        x9,x9,#0x3fffffff8
        000086c0 e9 87 00 f9     str        x9,[sp, #0x108]
        000086c4 ea 9f 00 f9     str        x10,[sp, #0x138]
        000086c8 69 01 0a 0b     add        w9,w11,w10
        000086cc e9 33 01 b9     str        w9,[sp, #0x130]
        000086d0 08 1d 00 12     and        w8,w8,#0xff
        000086d4 0c c1 00 51     sub        w12,w8,#0x30
        000086d8 f5 d3 40 b9     ldr        w21,[sp, #0xd0]
        000086dc ec bf 00 f9     str        x12,[sp, #0x178]
        000086e0 07 00 00 14     b          LAB_000086fc
                             LAB_000086e4                                    XREF[3]:     00008b28(j), 00008b64(j), 
                                                                                          00008ba4(j)  
        000086e4 eb 37 59 a9     ldp        x11,x13,[sp, #0x190]
        000086e8 ad 05 00 91     add        x13,x13,#0x1
        000086ec b5 02 0b 0b     add        w21,w21,w11
        000086f0 bf 1d 00 f1     cmp        x13,#0x7
        000086f4 ec bf 40 f9     ldr        x12,[sp, #0x178]
        000086f8 40 f9 ff 54     b.eq       LAB_00008620
                             LAB_000086fc                                    XREF[1]:     000086e0(j)  
        000086fc 19 00 80 52     mov        w25,#0x0
        00008700 9f 35 01 71     cmp        w12,#0x4d
        00008704 68 0f 00 54     b.hi       switchD_00008724::caseD_3a
        00008708 ca ff ff 90     adrp       x10,0x0
        0000870c 4a 59 15 91     add        x10,x10,#0x556
        00008710 c9 00 00 10     adr        x9,0x8728
        00008714 48 69 6c 38     ldrb       w8,[x10, x12, LSL ]=>BYTE_00000579               = 24h
        00008718 29 09 08 8b     add        x9,x9,x8, LSL #0x2
        0000871c c8 ff ff 90     adrp       x8,0x0
        00008720 08 49 26 91     add        x8,x8,#0x992
                             switchD_00008724::switchD
        00008724 20 01 1f d6     br         x9
                             switchD_00008724::caseD_31                      XREF[1]:     00008724(j)  
        00008728 c8 ff ff 90     adrp       x8,0x0
        0000872c 08 65 26 91     add        x8,x8,#0x999
        00008730 6f 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_57                      XREF[1]:     00008724(j)  
        00008734 c8 ff ff 90     adrp       x8,0x0
        00008738 08 c9 29 91     add        x8,x8,#0xa72
        0000873c 6c 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_7d                      XREF[1]:     00008724(j)  
        00008740 c8 ff ff 90     adrp       x8,0x0
        00008744 08 71 2a 91     add        x8,x8,#0xa9c
        00008748 69 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_5f                      XREF[1]:     00008724(j)  
        0000874c c8 ff ff 90     adrp       x8,0x0
        00008750 08 39 2a 91     add        x8,x8,#0xa8e
        00008754 66 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_49                      XREF[1]:     00008724(j)  
        00008758 c8 ff ff 90     adrp       x8,0x0
        0000875c 08 41 28 91     add        x8,x8,#0xa10
        00008760 63 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_4c                      XREF[1]:     00008724(j)  
        00008764 c8 ff ff 90     adrp       x8,0x0
        00008768 08 95 28 91     add        x8,x8,#0xa25
        0000876c 60 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_44                      XREF[1]:     00008724(j)  
        00008770 c8 ff ff 90     adrp       x8,0x0
        00008774 08 b5 27 91     add        x8,x8,#0x9ed
        00008778 5d 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_50                      XREF[1]:     00008724(j)  
        0000877c c8 ff ff 90     adrp       x8,0x0
        00008780 08 05 29 91     add        x8,x8,#0xa41
        00008784 5a 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_58                      XREF[1]:     00008724(j)  
        00008788 c8 ff ff 90     adrp       x8,0x0
        0000878c 08 e5 29 91     add        x8,x8,#0xa79
        00008790 57 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_38                      XREF[1]:     00008724(j)  
        00008794 c8 ff ff 90     adrp       x8,0x0
        00008798 08 29 27 91     add        x8,x8,#0x9ca
        0000879c 54 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_4e                      XREF[1]:     00008724(j)  
        000087a0 c8 ff ff 90     adrp       x8,0x0
        000087a4 08 cd 28 91     add        x8,x8,#0xa33
        000087a8 51 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_41                      XREF[1]:     00008724(j)  
        000087ac c8 ff ff 90     adrp       x8,0x0
        000087b0 08 61 27 91     add        x8,x8,#0x9d8
        000087b4 4e 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_53                      XREF[1]:     00008724(j)  
        000087b8 c8 ff ff 90     adrp       x8,0x0
        000087bc 08 59 29 91     add        x8,x8,#0xa56
        000087c0 4b 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_4d                      XREF[1]:     00008724(j)  
        000087c4 c8 ff ff 90     adrp       x8,0x0
        000087c8 08 b1 28 91     add        x8,x8,#0xa2c
        000087cc 48 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_43                      XREF[1]:     00008724(j)  
        000087d0 c8 ff ff 90     adrp       x8,0x0
        000087d4 08 99 27 91     add        x8,x8,#0x9e6
        000087d8 45 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_4a                      XREF[1]:     00008724(j)  
        000087dc c8 ff ff 90     adrp       x8,0x0
        000087e0 08 5d 28 91     add        x8,x8,#0xa17
        000087e4 42 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_54                      XREF[1]:     00008724(j)  
        000087e8 c8 ff ff 90     adrp       x8,0x0
        000087ec 08 75 29 91     add        x8,x8,#0xa5d
        000087f0 3f 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_56                      XREF[1]:     00008724(j)  
        000087f4 c8 ff ff 90     adrp       x8,0x0
        000087f8 08 ad 29 91     add        x8,x8,#0xa6b
        000087fc 3c 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_32                      XREF[1]:     00008724(j)  
        00008800 c8 ff ff 90     adrp       x8,0x0
        00008804 08 81 26 91     add        x8,x8,#0x9a0
        00008808 39 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_34                      XREF[1]:     00008724(j)  
        0000880c c8 ff ff 90     adrp       x8,0x0
        00008810 08 b9 26 91     add        x8,x8,#0x9ae
        00008814 36 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_42                      XREF[1]:     00008724(j)  
        00008818 c8 ff ff 90     adrp       x8,0x0
        0000881c 08 7d 27 91     add        x8,x8,#0x9df
        00008820 33 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_35                      XREF[1]:     00008724(j)  
        00008824 c8 ff ff 90     adrp       x8,0x0
        00008828 08 d5 26 91     add        x8,x8,#0x9b5
        0000882c 30 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_33                      XREF[1]:     00008724(j)  
        00008830 c8 ff ff 90     adrp       x8,0x0
        00008834 08 9d 26 91     add        x8,x8,#0x9a7
        00008838 2d 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_4f                      XREF[1]:     00008724(j)  
        0000883c c8 ff ff 90     adrp       x8,0x0
        00008840 08 e9 28 91     add        x8,x8,#0xa3a
        00008844 2a 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_7b                      XREF[1]:     00008724(j)  
        00008848 c8 ff ff 90     adrp       x8,0x0
        0000884c 08 55 2a 91     add        x8,x8,#0xa95
        00008850 27 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_45                      XREF[1]:     00008724(j)  
        00008854 c8 ff ff 90     adrp       x8,0x0
        00008858 08 d1 27 91     add        x8,x8,#0x9f4
        0000885c 24 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_46                      XREF[1]:     00008724(j)  
        00008860 c8 ff ff 90     adrp       x8,0x0
        00008864 08 ed 27 91     add        x8,x8,#0x9fb
        00008868 21 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_36                      XREF[1]:     00008724(j)  
        0000886c c8 ff ff 90     adrp       x8,0x0
        00008870 08 f1 26 91     add        x8,x8,#0x9bc
        00008874 1e 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_37                      XREF[1]:     00008724(j)  
        00008878 c8 ff ff 90     adrp       x8,0x0
        0000887c 08 0d 27 91     add        x8,x8,#0x9c3
        00008880 1b 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_55                      XREF[1]:     00008724(j)  
        00008884 c8 ff ff 90     adrp       x8,0x0
        00008888 08 91 29 91     add        x8,x8,#0xa64
        0000888c 18 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_39                      XREF[1]:     00008724(j)  
        00008890 c8 ff ff 90     adrp       x8,0x0
        00008894 08 45 27 91     add        x8,x8,#0x9d1
        00008898 15 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_48                      XREF[1]:     00008724(j)  
        0000889c c8 ff ff 90     adrp       x8,0x0
        000088a0 08 25 28 91     add        x8,x8,#0xa09
        000088a4 12 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_59                      XREF[1]:     00008724(j)  
        000088a8 c8 ff ff 90     adrp       x8,0x0
        000088ac 08 01 2a 91     add        x8,x8,#0xa80
        000088b0 0f 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_47                      XREF[1]:     00008724(j)  
        000088b4 c8 ff ff 90     adrp       x8,0x0
        000088b8 08 09 28 91     add        x8,x8,#0xa02
        000088bc 0c 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_4b                      XREF[1]:     00008724(j)  
        000088c0 c8 ff ff 90     adrp       x8,0x0
        000088c4 08 79 28 91     add        x8,x8,#0xa1e
        000088c8 09 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_52                      XREF[1]:     00008724(j)  
        000088cc c8 ff ff 90     adrp       x8,0x0
        000088d0 08 3d 29 91     add        x8,x8,#0xa4f
        000088d4 06 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_51                      XREF[1]:     00008724(j)  
        000088d8 c8 ff ff 90     adrp       x8,0x0
        000088dc 08 21 29 91     add        x8,x8,#0xa48
        000088e0 03 00 00 14     b          switchD_00008724::caseD_30
                             switchD_00008724::caseD_5a                      XREF[1]:     00008724(j)  
        000088e4 c8 ff ff 90     adrp       x8,0x0
        000088e8 08 1d 2a 91     add        x8,x8,#0xa87
                             switchD_00008724::caseD_30                      XREF[20]:    00008724(j), 00008730(j), 
                                                                                          0000873c(j), 00008748(j), 
                                                                                          00008754(j), 00008760(j), 
                                                                                          0000876c(j), 00008778(j), 
                                                                                          00008784(j), 00008790(j), 
                                                                                          0000879c(j), 000087a8(j), 
                                                                                          000087b4(j), 000087c0(j), 
                                                                                          000087cc(j), 000087d8(j), 
                                                                                          000087e4(j), 000087f0(j), 
                                                                                          000087fc(j), 00008808(j), [more]
        000088ec 19 69 6d 38     ldrb       w25,[x8, x13, LSL ]=>DAT_00000a9c                = 0Eh
                                                                                             = 04h
                                                                                             = 1Eh
                                                                                             = 02h
                                                                                             = 1Fh
                                                                                             = 11h
                             switchD_00008724::caseD_3b                      XREF[2]:     00008704(j), 00008724(j)  
                             switchD_00008724::caseD_3c
                             switchD_00008724::caseD_3d
                             switchD_00008724::caseD_3e
                             switchD_00008724::caseD_3f
                             switchD_00008724::caseD_40
                             switchD_00008724::caseD_5b
                             switchD_00008724::caseD_5c
                             switchD_00008724::caseD_5d
                             switchD_00008724::caseD_5e
                             switchD_00008724::caseD_60
                             switchD_00008724::caseD_61
                             switchD_00008724::caseD_62
                             switchD_00008724::caseD_63
                             switchD_00008724::caseD_64
                             switchD_00008724::caseD_65
                             switchD_00008724::caseD_66
                             switchD_00008724::caseD_67
                             switchD_00008724::caseD_68
                             switchD_00008724::caseD_69
                             switchD_00008724::caseD_6a
                             switchD_00008724::caseD_6b
                             switchD_00008724::caseD_6c
                             switchD_00008724::caseD_6d
                             switchD_00008724::caseD_6e
                             switchD_00008724::caseD_6f
                             switchD_00008724::caseD_70
                             switchD_00008724::caseD_71
                             switchD_00008724::caseD_72
                             switchD_00008724::caseD_73
                             switchD_00008724::caseD_74
                             switchD_00008724::caseD_75
                             switchD_00008724::caseD_76
                             switchD_00008724::caseD_77
                             switchD_00008724::caseD_78
                             switchD_00008724::caseD_79
                             switchD_00008724::caseD_7a
                             switchD_00008724::caseD_7c
                             switchD_00008724::caseD_3a
        000088f0 ed cf 00 f9     str        x13,[sp, #0x198]
        000088f4 a8 7d 0b 9b     mul        x8,x13,x11
        000088f8 e9 bb 40 f9     ldr        x9,[sp, #0x170]
        000088fc 08 01 09 8b     add        x8,x8,x9
        00008900 1a 7d a8 0a     bic        w26,w8,w8, ASR #0x1f
        00008904 1c 01 0b 8b     add        x28,x8,x11
        00008908 48 00 00 90     adrp       x8,0x10000
        0000890c 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00008910 14 01 40 f9     ldr        x20,[x8]=>_gFramebuffer                          = ??
        00008914 58 00 00 90     adrp       x24,0x10000
        00008918 18 1f 40 f9     ldr        x24,[x24, #offset ->_gRowPixels]                 = 00018020
        0000891c 59 04 20 36     tbz        w25,#0x4,LAB_000089a4
        00008920 48 00 00 90     adrp       x8,0x10000
        00008924 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008928 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        0000892c e9 c3 40 f9     ldr        x9,[sp, #0x180]
        00008930 3f 01 08 6b     cmp        w9,w8
        00008934 29 b1 88 1a     csel       w9,w9,w8,lt
        00008938 48 00 00 90     adrp       x8,0x10000
        0000893c 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008940 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008944 9f 03 08 6b     cmp        w28,w8
        00008948 8a b3 88 1a     csel       w10,w28,w8,lt
        0000894c 2b 7d 40 93     sxtw       x11,w9
        00008950 5f 03 0a 6b     cmp        w26,w10
        00008954 ea b7 40 f9     ldr        x10,[sp, #0x168]
        00008958 40 b1 4b fa     ccmp       x10,x11,#0x0,lt
        0000895c 4a 02 00 54     b.ge       LAB_000089a4
        00008960 ea 97 40 f9     ldr        x10,[sp, #0x128]
        00008964 9b 02 0a 8b     add        x27,x20,x10
        00008968 ea b7 40 f9     ldr        x10,[sp, #0x168]
        0000896c 29 01 0a cb     sub        x9,x9,x10
        00008970 36 f5 7e d3     lsl        x22,x9,#0x2
        00008974 1f 01 15 6b     cmp        w8,w21
        00008978 17 b1 95 1a     csel       w23,w8,w21,lt
        0000897c f3 03 1a aa     mov        x19,x26
                             LAB_00008980                                    XREF[1]:     000089a0(j)  
        00008980 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00008984 08 7d 13 1b     mul        w8,w8,w19
        00008988 60 4b 28 8b     add        x0,x27,w8, UXTW  #0x2
        0000898c e1 1f 80 52     mov        w1,#0xff
        00008990 e2 03 16 aa     mov        x2,x22
        00008994 f9 05 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008998 73 06 00 11     add        w19,w19,#0x1
        0000899c ff 02 13 6b     cmp        w23,w19
        000089a0 01 ff ff 54     b.ne       LAB_00008980
                             LAB_000089a4                                    XREF[2]:     0000891c(j), 0000895c(j)  
        000089a4 39 04 18 36     tbz        w25,#0x3,LAB_00008a28
        000089a8 48 00 00 90     adrp       x8,0x10000
        000089ac 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        000089b0 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        000089b4 e9 63 41 b9     ldr        w9,[sp, #0x160]
        000089b8 3f 01 08 6b     cmp        w9,w8
        000089bc 29 b1 88 1a     csel       w9,w9,w8,lt
        000089c0 48 00 00 90     adrp       x8,0x10000
        000089c4 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        000089c8 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        000089cc 9f 03 08 6b     cmp        w28,w8
        000089d0 8a b3 88 1a     csel       w10,w28,w8,lt
        000089d4 5f 03 0a 6b     cmp        w26,w10
        000089d8 ea c3 40 f9     ldr        x10,[sp, #0x180]
        000089dc 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        000089e0 4d 02 00 54     b.le       LAB_00008a28
        000089e4 ea 93 40 f9     ldr        x10,[sp, #0x120]
        000089e8 9b 02 0a 8b     add        x27,x20,x10
        000089ec ea c3 40 f9     ldr        x10,[sp, #0x180]
        000089f0 29 01 0a cb     sub        x9,x9,x10
        000089f4 36 f5 7e d3     lsl        x22,x9,#0x2
        000089f8 1f 01 15 6b     cmp        w8,w21
        000089fc 17 b1 95 1a     csel       w23,w8,w21,lt
        00008a00 f3 03 1a aa     mov        x19,x26
                             LAB_00008a04                                    XREF[1]:     00008a24(j)  
        00008a04 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00008a08 08 7d 13 1b     mul        w8,w8,w19
        00008a0c 60 4b 28 8b     add        x0,x27,w8, UXTW  #0x2
        00008a10 e1 1f 80 52     mov        w1,#0xff
        00008a14 e2 03 16 aa     mov        x2,x22
        00008a18 d8 05 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008a1c 73 06 00 11     add        w19,w19,#0x1
        00008a20 ff 02 13 6b     cmp        w23,w19
        00008a24 01 ff ff 54     b.ne       LAB_00008a04
                             LAB_00008a28                                    XREF[2]:     000089a4(j), 000089e0(j)  
        00008a28 19 04 10 36     tbz        w25,#0x2,LAB_00008aa8
        00008a2c 48 00 00 90     adrp       x8,0x10000
        00008a30 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008a34 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008a38 e9 53 41 b9     ldr        w9,[sp, #0x150]
        00008a3c 3f 01 08 6b     cmp        w9,w8
        00008a40 29 b1 88 1a     csel       w9,w9,w8,lt
        00008a44 48 00 00 90     adrp       x8,0x10000
        00008a48 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008a4c 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008a50 9f 03 08 6b     cmp        w28,w8
        00008a54 8a b3 88 1a     csel       w10,w28,w8,lt
        00008a58 5f 03 0a 6b     cmp        w26,w10
        00008a5c ea af 40 f9     ldr        x10,[sp, #0x158]
        00008a60 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        00008a64 2d 02 00 54     b.le       LAB_00008aa8
        00008a68 ea 8f 40 f9     ldr        x10,[sp, #0x118]
        00008a6c 9b 02 0a 8b     add        x27,x20,x10
        00008a70 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00008a74 36 01 0a cb     sub        x22,x9,x10
        00008a78 1f 01 15 6b     cmp        w8,w21
        00008a7c 17 b1 95 1a     csel       w23,w8,w21,lt
        00008a80 f3 03 1a aa     mov        x19,x26
                             LAB_00008a84                                    XREF[1]:     00008aa4(j)  
        00008a84 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00008a88 08 7d 13 1b     mul        w8,w8,w19
        00008a8c 60 4b 28 8b     add        x0,x27,w8, UXTW  #0x2
        00008a90 e1 1f 80 52     mov        w1,#0xff
        00008a94 e2 03 16 aa     mov        x2,x22
        00008a98 b8 05 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008a9c 73 06 00 11     add        w19,w19,#0x1
        00008aa0 ff 02 13 6b     cmp        w23,w19
        00008aa4 01 ff ff 54     b.ne       LAB_00008a84
                             LAB_00008aa8                                    XREF[2]:     00008a28(j), 00008a64(j)  
        00008aa8 19 04 08 36     tbz        w25,#0x1,LAB_00008b28
        00008aac 48 00 00 90     adrp       x8,0x10000
        00008ab0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008ab4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008ab8 e9 47 41 b9     ldr        w9,[sp, #0x144]
        00008abc 3f 01 08 6b     cmp        w9,w8
        00008ac0 29 b1 88 1a     csel       w9,w9,w8,lt
        00008ac4 48 00 00 90     adrp       x8,0x10000
        00008ac8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008acc 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008ad0 9f 03 08 6b     cmp        w28,w8
        00008ad4 8a b3 88 1a     csel       w10,w28,w8,lt
        00008ad8 5f 03 0a 6b     cmp        w26,w10
        00008adc ea a7 40 f9     ldr        x10,[sp, #0x148]
        00008ae0 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        00008ae4 2d 02 00 54     b.le       LAB_00008b28
        00008ae8 ea 8b 40 f9     ldr        x10,[sp, #0x110]
        00008aec 9b 02 0a 8b     add        x27,x20,x10
        00008af0 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00008af4 36 01 0a cb     sub        x22,x9,x10
        00008af8 1f 01 15 6b     cmp        w8,w21
        00008afc 17 b1 95 1a     csel       w23,w8,w21,lt
        00008b00 f3 03 1a aa     mov        x19,x26
                             LAB_00008b04                                    XREF[1]:     00008b24(j)  
        00008b04 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00008b08 08 7d 13 1b     mul        w8,w8,w19
        00008b0c 60 4b 28 8b     add        x0,x27,w8, UXTW  #0x2
        00008b10 e1 1f 80 52     mov        w1,#0xff
        00008b14 e2 03 16 aa     mov        x2,x22
        00008b18 98 05 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008b1c 73 06 00 11     add        w19,w19,#0x1
        00008b20 ff 02 13 6b     cmp        w23,w19
        00008b24 01 ff ff 54     b.ne       LAB_00008b04
                             LAB_00008b28                                    XREF[2]:     00008aa8(j), 00008ae4(j)  
        00008b28 f9 dd 07 36     tbz        w25,#0x0,LAB_000086e4
        00008b2c 48 00 00 90     adrp       x8,0x10000
        00008b30 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00008b34 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00008b38 e9 33 41 b9     ldr        w9,[sp, #0x130]
        00008b3c 3f 01 08 6b     cmp        w9,w8
        00008b40 29 b1 88 1a     csel       w9,w9,w8,lt
        00008b44 48 00 00 90     adrp       x8,0x10000
        00008b48 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00008b4c 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00008b50 9f 03 08 6b     cmp        w28,w8
        00008b54 8a b3 88 1a     csel       w10,w28,w8,lt
        00008b58 5f 03 0a 6b     cmp        w26,w10
        00008b5c ea 9f 40 f9     ldr        x10,[sp, #0x138]
        00008b60 24 b1 4a 7a     ccmp       w9,w10,#0x4,lt
        00008b64 0d dc ff 54     b.le       LAB_000086e4
        00008b68 ea 87 40 f9     ldr        x10,[sp, #0x108]
        00008b6c 94 02 0a 8b     add        x20,x20,x10
        00008b70 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00008b74 36 01 0a cb     sub        x22,x9,x10
        00008b78 1f 01 15 6b     cmp        w8,w21
        00008b7c 17 b1 95 1a     csel       w23,w8,w21,lt
                             LAB_00008b80                                    XREF[1]:     00008ba0(j)  
        00008b80 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00008b84 08 7d 1a 1b     mul        w8,w8,w26
        00008b88 80 4a 28 8b     add        x0,x20,w8, UXTW  #0x2
        00008b8c e1 1f 80 52     mov        w1,#0xff
        00008b90 e2 03 16 aa     mov        x2,x22
        00008b94 79 05 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008b98 5a 07 00 11     add        w26,w26,#0x1
        00008b9c ff 02 1a 6b     cmp        w23,w26
        00008ba0 01 ff ff 54     b.ne       LAB_00008b80
        00008ba4 d0 fe ff 17     b          LAB_000086e4
                             LAB_00008ba8                                    XREF[1]:     00008644(j)  
        00008ba8 e8 c3 06 91     add        x8,sp,#0x1b0
        00008bac e9 c3 00 32     orr        w9,wzr,#0x1010101
        00008bb0 09 21 0f b8     stur       w9,[x8, #0xf2]
        00008bb4 eb a3 41 b9     ldr        w11,[sp, #0x1a0]
                             LAB_00008bb8                                    XREF[1]:     00006bc4(j)  
        00008bb8 13 00 80 52     mov        w19,#0x0
        00008bbc e8 e7 40 b9     ldr        w8,[sp, #0xe4]
        00008bc0 14 01 0b 0b     add        w20,w8,w11
        00008bc4 05 00 00 14     b          LAB_00008bd8
                             LAB_00008bc8                                    XREF[1]:     00008c0c(j)  
        00008bc8 73 06 00 11     add        w19,w19,#0x1
        00008bcc 94 02 0b 0b     add        w20,w20,w11
        00008bd0 7f 52 00 71     cmp        w19,#0x14
        00008bd4 60 06 00 54     b.eq       LAB_00008ca0
                             LAB_00008bd8                                    XREF[1]:     00008bc4(j)  
        00008bd8 15 00 80 52     mov        w21,#0x0
        00008bdc e8 e7 40 b9     ldr        w8,[sp, #0xe4]
        00008be0 68 22 0b 1b     madd       w8,w19,w11,w8
        00008be4 18 7d a8 0a     bic        w24,w8,w8, ASR #0x1f
        00008be8 19 01 0b 0b     add        w25,w8,w11
        00008bec 48 00 00 90     adrp       x8,0x10000
        00008bf0 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00008bf4 08 01 40 f9     ldr        x8,[x8]=>_gFramebuffer                           = ??
        00008bf8 e8 cf 00 f9     str        x8,[sp, #0x198]
        00008bfc 05 00 00 14     b          LAB_00008c10
                             LAB_00008c00                                    XREF[2]:     00008c58(j), 00008c9c(j)  
        00008c00 b5 06 00 11     add        w21,w21,#0x1
        00008c04 bf 2a 00 71     cmp        w21,#0xa
        00008c08 eb a3 41 b9     ldr        w11,[sp, #0x1a0]
        00008c0c e0 fd ff 54     b.eq       LAB_00008bc8
                             LAB_00008c10                                    XREF[1]:     00008bfc(j)  
        00008c10 e8 8b 41 b9     ldr        w8,[sp, #0x188]
        00008c14 a9 22 0b 1b     madd       w9,w21,w11,w8
        00008c18 28 7d a9 0a     bic        w8,w9,w9, ASR #0x1f
        00008c1c 29 01 0b 0b     add        w9,w9,w11
        00008c20 4a 00 00 90     adrp       x10,0x10000
        00008c24 4a 21 40 f9     ldr        x10,[x10, #offset ->_gWidth]                     = 00018028
        00008c28 4a 01 40 b9     ldr        w10,[x10]=>_gWidth                               = ??
        00008c2c 3f 01 0a 6b     cmp        w9,w10
        00008c30 2a b1 8a 1a     csel       w10,w9,w10,lt
        00008c34 49 00 00 90     adrp       x9,0x10000
        00008c38 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00008c3c 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        00008c40 3f 03 09 6b     cmp        w25,w9
        00008c44 2b b3 89 1a     csel       w11,w25,w9,lt
        00008c48 1f 03 0b 6b     cmp        w24,w11
        00008c4c 00 b1 4a 7a     ccmp       w8,w10,#0x0,lt
        00008c50 57 00 00 90     adrp       x23,0x10000
        00008c54 f7 1e 40 f9     ldr        x23,[x23, #offset ->_gRowPixels]                 = 00018020
        00008c58 4a fd ff 54     b.ge       LAB_00008c00
        00008c5c eb cf 40 f9     ldr        x11,[sp, #0x198]
        00008c60 7b 49 28 8b     add        x27,x11,w8, UXTW  #0x2
        00008c64 48 41 28 cb     sub        x8,x10,w8, UXTW 
        00008c68 16 f5 7e d3     lsl        x22,x8,#0x2
        00008c6c 3f 01 14 6b     cmp        w9,w20
        00008c70 3c b1 94 1a     csel       w28,w9,w20,lt
        00008c74 fa 03 18 aa     mov        x26,x24
                             LAB_00008c78                                    XREF[1]:     00008c98(j)  
        00008c78 e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        00008c7c 08 7d 1a 1b     mul        w8,w8,w26
        00008c80 60 4b 28 8b     add        x0,x27,w8, UXTW  #0x2
        00008c84 21 00 80 52     mov        w1,#0x1
        00008c88 e2 03 16 aa     mov        x2,x22
        00008c8c 3b 05 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008c90 5a 07 00 11     add        w26,w26,#0x1
        00008c94 9f 03 1a 6b     cmp        w28,w26
        00008c98 01 ff ff 54     b.ne       LAB_00008c78
        00008c9c d9 ff ff 17     b          LAB_00008c00
                             LAB_00008ca0                                    XREF[1]:     00008bd4(j)  
        00008ca0 0c 00 80 d2     mov        x12,#0x0
        00008ca4 a8 99 99 52     mov        w8,#0xcccd
        00008ca8 88 99 b9 72     movk       w8,#0xcccc, LSL #16
        00008cac 68 7d a8 9b     umull      x8,w11,w8
        00008cb0 08 fd 63 d3     lsr        x8,x8,#0x23
        00008cb4 e9 b7 40 b9     ldr        w9,[sp, #0xb4]
        00008cb8 3f 75 00 71     cmp        w9,#0x1d
        00008cbc 49 00 80 52     mov        w9,#0x2
        00008cc0 0a c1 89 1a     csel       w10,w8,w9,gt
        00008cc4 e8 8b 41 b9     ldr        w8,[sp, #0x188]
        00008cc8 08 01 0a 0b     add        w8,w8,w10
        00008ccc e8 7b 01 b9     str        w8,[sp, #0x178]
        00008cd0 e8 e7 40 b9     ldr        w8,[sp, #0xe4]
        00008cd4 09 01 0a 0b     add        w9,w8,w10
        00008cd8 e9 63 01 b9     str        w9,[sp, #0x160]
        00008cdc 69 05 0a 4b     sub        w9,w11,w10, LSL #0x1
        00008ce0 e9 83 01 b9     str        w9,[sp, #0x180]
        00008ce4 08 01 0b 0b     add        w8,w8,w11
        00008ce8 ea 5b 01 b9     str        w10,[sp, #0x158]
        00008cec 1b 01 0a 4b     sub        w27,w8,w10
        00008cf0 07 00 00 14     b          LAB_00008d0c
                             LAB_00008cf4                                    XREF[1]:     00008d40(j)  
        00008cf4 ec b7 40 f9     ldr        x12,[sp, #0x168]
        00008cf8 8c 05 00 91     add        x12,x12,#0x1
        00008cfc eb a3 41 b9     ldr        w11,[sp, #0x1a0]
        00008d00 7b 03 0b 0b     add        w27,w27,w11
        00008d04 9f 51 00 f1     cmp        x12,#0x14
        00008d08 e0 06 00 54     b.eq       LAB_00008de4
                             LAB_00008d0c                                    XREF[1]:     00008cf0(j)  
        00008d0c 1c 00 80 d2     mov        x28,#0x0
        00008d10 e8 63 41 b9     ldr        w8,[sp, #0x160]
        00008d14 68 21 0c 1b     madd       w8,w11,w12,w8
        00008d18 19 7d a8 0a     bic        w25,w8,w8, ASR #0x1f
        00008d1c e9 83 41 b9     ldr        w9,[sp, #0x180]
        00008d20 14 01 09 0b     add        w20,w8,w9
        00008d24 e8 c3 06 91     add        x8,sp,#0x1b0
        00008d28 49 01 80 52     mov        w9,#0xa
        00008d2c ec b7 00 f9     str        x12,[sp, #0x168]
        00008d30 93 21 09 9b     madd       x19,x12,x9,x8
        00008d34 04 00 00 14     b          LAB_00008d44
                             LAB_00008d38                                    XREF[3]:     00008d50(j), 00008d9c(j), 
                                                                                          00008de0(j)  
        00008d38 9c 07 00 91     add        x28,x28,#0x1
        00008d3c 9f 2b 00 f1     cmp        x28,#0xa
        00008d40 a0 fd ff 54     b.eq       LAB_00008cf4
                             LAB_00008d44                                    XREF[1]:     00008d34(j)  
        00008d44 68 6a 7c 38     ldrb       w8,[x19, x28, LSL ]
        00008d48 57 00 00 90     adrp       x23,0x10000
        00008d4c f7 1e 40 f9     ldr        x23,[x23, #offset ->_gRowPixels]                 = 00018020
        00008d50 48 ff ff 34     cbz        w8,LAB_00008d38
        00008d54 e8 a3 41 b9     ldr        w8,[sp, #0x1a0]
        00008d58 e9 7b 41 b9     ldr        w9,[sp, #0x178]
        00008d5c 09 25 1c 1b     madd       w9,w8,w28,w9
        00008d60 28 7d a9 0a     bic        w8,w9,w9, ASR #0x1f
        00008d64 ea 83 41 b9     ldr        w10,[sp, #0x180]
        00008d68 29 01 0a 0b     add        w9,w9,w10
        00008d6c 4a 00 00 90     adrp       x10,0x10000
        00008d70 4a 21 40 f9     ldr        x10,[x10, #offset ->_gWidth]                     = 00018028
        00008d74 4a 01 40 b9     ldr        w10,[x10]=>_gWidth                               = ??
        00008d78 3f 01 0a 6b     cmp        w9,w10
        00008d7c 2a b1 8a 1a     csel       w10,w9,w10,lt
        00008d80 49 00 00 90     adrp       x9,0x10000
        00008d84 29 19 40 f9     ldr        x9,[x9, #offset ->_gHeight]                      = 00018018
        00008d88 29 01 40 b9     ldr        w9,[x9]=>_gHeight                                = ??
        00008d8c 9f 02 09 6b     cmp        w20,w9
        00008d90 8b b2 89 1a     csel       w11,w20,w9,lt
        00008d94 3f 03 0b 6b     cmp        w25,w11
        00008d98 00 b1 4a 7a     ccmp       w8,w10,#0x0,lt
        00008d9c ea fc ff 54     b.ge       LAB_00008d38
        00008da0 eb cf 40 f9     ldr        x11,[sp, #0x198]
        00008da4 75 49 28 8b     add        x21,x11,w8, UXTW  #0x2
        00008da8 48 41 28 cb     sub        x8,x10,w8, UXTW 
        00008dac 16 f5 7e d3     lsl        x22,x8,#0x2
        00008db0 3f 01 1b 6b     cmp        w9,w27
        00008db4 38 b1 9b 1a     csel       w24,w9,w27,lt
        00008db8 fa 03 19 aa     mov        x26,x25
                             LAB_00008dbc                                    XREF[1]:     00008ddc(j)  
        00008dbc e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        00008dc0 08 7d 1a 1b     mul        w8,w8,w26
        00008dc4 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00008dc8 e1 1f 80 52     mov        w1,#0xff
        00008dcc e2 03 16 aa     mov        x2,x22
        00008dd0 ea 04 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008dd4 5a 07 00 11     add        w26,w26,#0x1
        00008dd8 1f 03 1a 6b     cmp        w24,w26
        00008ddc 01 ff ff 54     b.ne       LAB_00008dbc
        00008de0 d6 ff ff 17     b          LAB_00008d38
                             LAB_00008de4                                    XREF[1]:     00008d08(j)  
        00008de4 e8 83 4a 39     ldrb       w8,[sp, #0x2a0]
        00008de8 5a 00 00 90     adrp       x26,0x10000
        00008dec 5a 1f 40 f9     ldr        x26,[x26, #offset ->_gRowPixels]                 = 00018020
        00008df0 28 09 00 36     tbz        w8,#0x0,LAB_00008f14
                             LAB_00008df4                                    XREF[1]:     00009044(j)  
        00008df4 ff 8f 0a 39     strb       wzr,[sp, #0x2a3]
        00008df8 28 00 80 52     mov        w8,#0x1
        00008dfc e9 97 4a 39     ldrb       w9,[sp, #0x2a5]
        00008e00 3f 05 00 71     cmp        w9,#0x1
        00008e04 4b 00 00 90     adrp       x11,0x10000
        00008e08 6b 21 40 f9     ldr        x11,[x11, #offset ->_gWidth]                     = 00018028
        00008e0c ec cb 40 f9     ldr        x12,[sp, #0x190]
        00008e10 a1 ee fe 54     b.ne       LAB_00006be4
                             LAB_00008e14                                    XREF[1]:     00006be0(j)  
        00008e14 89 71 1d 53     lsl        w9,w12,#0x3
        00008e18 e8 bb 40 f9     ldr        x8,[sp, #0x170]
        00008e1c 08 01 0c 0b     add        w8,w8,w12
        00008e20 0c 01 09 0b     add        w12,w8,w9
        00008e24 93 7d ac 0a     bic        w19,w12,w12, ASR #0x1f
        00008e28 e8 8b 41 b9     ldr        w8,[sp, #0x188]
        00008e2c ea a3 41 b9     ldr        w10,[sp, #0x1a0]
        00008e30 08 05 4a 4b     sub        w8,w8,w10, LSR #0x1
        00008e34 6a 01 40 b9     ldr        w10,[x11]=>_gWidth                               = ??
        00008e38 1f 01 0a 6b     cmp        w8,w10
        00008e3c 08 b1 8a 1a     csel       w8,w8,w10,lt
        00008e40 ec bf 00 f9     str        x12,[sp, #0x178]
        00008e44 89 01 09 0b     add        w9,w12,w9
        00008e48 4a 00 00 90     adrp       x10,0x10000
        00008e4c 4a 19 40 f9     ldr        x10,[x10, #offset ->_gHeight]                    = 00018018
        00008e50 4a 01 40 b9     ldr        w10,[x10]=>_gHeight                              = ??
        00008e54 3f 01 0a 6b     cmp        w9,w10
        00008e58 34 b1 8a 1a     csel       w20,w9,w10,lt
        00008e5c 7f 02 14 6b     cmp        w19,w20
        00008e60 08 b9 53 7a     ccmp       w8,#0x13,#0x8,lt
        00008e64 0b 02 00 54     b.lt       LAB_00008ea4
        00008e68 49 00 00 90     adrp       x9,0x10000
        00008e6c 29 15 40 f9     ldr        x9,[x9, #offset ->_gFramebuffer]                 = 00018010
        00008e70 29 01 40 f9     ldr        x9,[x9]=>_gFramebuffer                           = ??
        00008e74 35 21 01 91     add        x21,x9,#0x48
        00008e78 08 7d 7e d3     ubfiz      x8,x8,#0x2,#0x20
        00008e7c 16 21 01 d1     sub        x22,x8,#0x48
                             LAB_00008e80                                    XREF[1]:     00008ea0(j)  
        00008e80 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00008e84 08 7d 13 1b     mul        w8,w8,w19
        00008e88 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00008e8c 21 00 80 52     mov        w1,#0x1
        00008e90 e2 03 16 aa     mov        x2,x22
        00008e94 b9 04 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00008e98 73 06 00 11     add        w19,w19,#0x1
        00008e9c 9f 02 13 6b     cmp        w20,w19
        00008ea0 01 ff ff 54     b.ne       LAB_00008e80
                             LAB_00008ea4                                    XREF[1]:     00008e64(j)  
        00008ea4 e8 8f 42 b9     ldr        w8,[sp, #0x28c]
        00008ea8 ff ff 0c 39     strb       wzr,[sp, #0x33f]
        00008eac ee c3 0c 91     add        x14,sp,#0x330
        00008eb0 48 29 00 34     cbz        w8,LAB_000093d8
        00008eb4 c9 01 80 52     mov        w9,#0xe
        00008eb8 4d 01 80 52     mov        w13,#0xa
        00008ebc ef cc 8c 52     mov        w15,#0x6667
        00008ec0 cf cc ac 72     movk       w15,#0x6666, LSL #16
                             LAB_00008ec4                                    XREF[1]:     00008ef8(j)  
        00008ec4 0a 7d 2f 9b     smull      x10,w8,w15
        00008ec8 4b fd 7f d3     lsr        x11,x10,#0x3f
        00008ecc 4a fd 62 93     asr        x10,x10,#0x22
        00008ed0 4a 01 0b 0b     add        w10,w10,w11
        00008ed4 4b a1 0d 1b     msub       w11,w10,w13,w8
        00008ed8 6b c1 00 11     add        w11,w11,#0x30
        00008edc cb 69 29 38     strb       w11,[x14, x9, LSL ]
        00008ee0 2b 05 00 f1     subs       x11,x9,#0x1
        00008ee4 c3 00 00 54     b.cc       LAB_00008efc
        00008ee8 0c 29 00 51     sub        w12,w8,#0xa
        00008eec e9 03 0b aa     mov        x9,x11
        00008ef0 e8 03 0a aa     mov        x8,x10
        00008ef4 9f 4d 00 31     cmn        w12,#0x13
        00008ef8 63 fe ff 54     b.cc       LAB_00008ec4
                             LAB_00008efc                                    XREF[1]:     00008ee4(j)  
        00008efc 68 05 00 91     add        x8,x11,#0x1
        00008f00 ec cb 40 f9     ldr        x12,[sp, #0x190]
        00008f04 cb 01 08 8b     add        x11,x14,x8
        00008f08 68 01 40 39     ldrb       w8,[x11]
        00008f0c 48 27 00 35     cbnz       w8,LAB_000093f4
        00008f10 af 02 00 14     b          LAB_000099cc
                             LAB_00008f14                                    XREF[1]:     00008df0(j)  
        00008f14 17 00 80 52     mov        w23,#0x0
        00008f18 e8 7b 82 b9     ldrsw      x8,[sp, #0x278]
        00008f1c e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        00008f20 29 05 40 92     and        x9,x9,#0x3
        00008f24 ca ff ff 90     adrp       x10,0x0
        00008f28 4a b1 1b 91     add        x10,x10,#0x6ec
        00008f2c 48 0d 08 8b     add        x8,x10,x8, LSL #0x3
        00008f30 08 79 69 78     ldrh       w8,[x8, x9, LSL #0x1]
        00008f34 09 7d 0f 53     lsr        w9,w8,#0xf
        00008f38 29 01 00 52     eor        w9,w9,#0x1
        00008f3c 2a 75 1e 53     lsl        w10,w9,#0x2
        00008f40 1f 01 12 72     tst        w8,#0x4000
        00008f44 49 01 89 1a     csel       w9,w10,w9,eq
        00008f48 3f 09 00 71     cmp        w9,#0x2
        00008f4c 4b 00 80 52     mov        w11,#0x2
        00008f50 2a 31 8b 1a     csel       w10,w9,w11,cc
        00008f54 1f 01 13 72     tst        w8,#0x2000
        00008f58 29 01 8a 1a     csel       w9,w9,w10,eq
        00008f5c 3f 0d 00 71     cmp        w9,#0x3
        00008f60 6c 00 80 52     mov        w12,#0x3
        00008f64 2a 31 8c 1a     csel       w10,w9,w12,cc
        00008f68 1f 01 14 72     tst        w8,#0x1000
        00008f6c 29 01 8a 1a     csel       w9,w9,w10,eq
        00008f70 1f 01 15 72     tst        w8,#0x800
        00008f74 29 01 9f 1a     csel       w9,w9,wzr,eq
        00008f78 3f 01 00 71     cmp        w9,#0x0
        00008f7c ea 07 9f 1a     cset       w10,ne
        00008f80 1f 01 16 72     tst        w8,#0x400
        00008f84 29 01 8a 1a     csel       w9,w9,w10,eq
        00008f88 3f 09 00 71     cmp        w9,#0x2
        00008f8c 2a 31 8b 1a     csel       w10,w9,w11,cc
        00008f90 1f 01 17 72     tst        w8,#0x200
        00008f94 29 01 8a 1a     csel       w9,w9,w10,eq
        00008f98 3f 0d 00 71     cmp        w9,#0x3
        00008f9c 2a 31 8c 1a     csel       w10,w9,w12,cc
        00008fa0 1f 01 18 72     tst        w8,#0x100
        00008fa4 29 01 8a 1a     csel       w9,w9,w10,eq
        00008fa8 1f 01 19 72     tst        w8,#0x80
        00008fac 29 01 9f 1a     csel       w9,w9,wzr,eq
        00008fb0 3f 01 00 71     cmp        w9,#0x0
        00008fb4 ea 07 9f 1a     cset       w10,ne
        00008fb8 1f 01 1a 72     tst        w8,#0x40
        00008fbc 29 01 8a 1a     csel       w9,w9,w10,eq
        00008fc0 3f 09 00 71     cmp        w9,#0x2
        00008fc4 2a 31 8b 1a     csel       w10,w9,w11,cc
        00008fc8 1f 01 1b 72     tst        w8,#0x20
        00008fcc 29 01 8a 1a     csel       w9,w9,w10,eq
        00008fd0 3f 0d 00 71     cmp        w9,#0x3
        00008fd4 2a 31 8c 1a     csel       w10,w9,w12,cc
        00008fd8 1f 01 1c 72     tst        w8,#0x10
        00008fdc 29 01 8a 1a     csel       w9,w9,w10,eq
        00008fe0 1f 01 1d 72     tst        w8,#0x8
        00008fe4 29 01 9f 1a     csel       w9,w9,wzr,eq
        00008fe8 3f 01 00 71     cmp        w9,#0x0
        00008fec ea 07 9f 1a     cset       w10,ne
        00008ff0 1f 01 1e 72     tst        w8,#0x4
        00008ff4 29 01 8a 1a     csel       w9,w9,w10,eq
        00008ff8 3f 09 00 71     cmp        w9,#0x2
        00008ffc 2a 31 8b 1a     csel       w10,w9,w11,cc
        00009000 1f 01 1f 72     tst        w8,#0x2
        00009004 29 01 8a 1a     csel       w9,w9,w10,eq
        00009008 3f 0d 00 71     cmp        w9,#0x3
        0000900c 2a 31 8c 1a     csel       w10,w9,w12,cc
        00009010 1f 01 00 72     tst        w8,#0x1
        00009014 28 01 8a 1a     csel       w8,w9,w10,eq
        00009018 1f 11 00 71     cmp        w8,#0x4
        0000901c f8 03 88 1a     csel       w24,wzr,w8,eq
        00009020 e8 e7 40 b9     ldr        w8,[sp, #0xe4]
        00009024 e9 5b 41 b9     ldr        w9,[sp, #0x158]
        00009028 08 01 09 4b     sub        w8,w8,w9
        0000902c e8 9b 01 b9     str        w8,[sp, #0x198]
        00009030 3b 00 80 52     mov        w27,#0x1
        00009034 05 00 00 14     b          LAB_00009048
                             LAB_00009038                                    XREF[4]:     00009314(j), 00009320(j), 
                                                                                          00009388(j), 000093d4(j)  
        00009038 f7 06 00 11     add        w23,w23,#0x1
        0000903c 7b 07 00 11     add        w27,w27,#0x1
        00009040 ff 12 00 71     cmp        w23,#0x4
        00009044 80 ed ff 54     b.eq       LAB_00008df4
                             LAB_00009048                                    XREF[1]:     00009034(j)  
        00009048 f9 76 1e 53     lsl        w25,w23,#0x2
        0000904c 28 00 00 f0     adrp       x8,0x10000
        00009050 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00009054 1c 01 40 f9     ldr        x28,[x8]=>_gFramebuffer                          = ??
        00009058 e8 7b 82 b9     ldrsw      x8,[sp, #0x278]
        0000905c e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        00009060 29 05 40 92     and        x9,x9,#0x3
        00009064 aa ff ff f0     adrp       x10,0x0
        00009068 4a b1 1b 91     add        x10,x10,#0x6ec
        0000906c 48 0d 08 8b     add        x8,x10,x8, LSL #0x3
        00009070 08 79 69 78     ldrh       w8,[x8, x9, LSL #0x1]
        00009074 09 21 d9 1a     lsl        w9,w8,w25
        00009078 c9 06 78 36     tbz        w9,#0xf,LAB_00009150
        0000907c e9 87 42 b9     ldr        w9,[sp, #0x284]
        00009080 2a 01 17 2b     adds       w10,w9,w23
        00009084 64 06 00 54     b.mi       LAB_00009150
        00009088 eb 83 42 b9     ldr        w11,[sp, #0x280]
        0000908c 6b 01 18 4b     sub        w11,w11,w24
        00009090 ec a3 41 b9     ldr        w12,[sp, #0x1a0]
        00009094 ed 7b 41 b9     ldr        w13,[sp, #0x178]
        00009098 6b 35 0c 1b     madd       w11,w11,w12,w13
        0000909c ed 63 41 b9     ldr        w13,[sp, #0x160]
        000090a0 4d 35 0c 1b     madd       w13,w10,w12,w13
        000090a4 6a 7d ab 0a     bic        w10,w11,w11, ASR #0x1f
        000090a8 b3 7d ad 0a     bic        w19,w13,w13, ASR #0x1f
        000090ac ee 83 41 b9     ldr        w14,[sp, #0x180]
        000090b0 6b 01 0e 0b     add        w11,w11,w14
        000090b4 2c 00 00 f0     adrp       x12,0x10000
        000090b8 8c 21 40 f9     ldr        x12,[x12, #offset ->_gWidth]                     = 00018028
        000090bc 8c 01 40 b9     ldr        w12,[x12]=>_gWidth                               = ??
        000090c0 7f 01 0c 6b     cmp        w11,w12
        000090c4 6c b1 8c 1a     csel       w12,w11,w12,lt
        000090c8 ad 01 0e 0b     add        w13,w13,w14
        000090cc 2b 00 00 f0     adrp       x11,0x10000
        000090d0 6b 19 40 f9     ldr        x11,[x11, #offset ->_gHeight]                    = 00018018
        000090d4 6b 01 40 b9     ldr        w11,[x11]=>_gHeight                              = ??
        000090d8 bf 01 0b 6b     cmp        w13,w11
        000090dc ad b1 8b 1a     csel       w13,w13,w11,lt
        000090e0 7f 02 0d 6b     cmp        w19,w13
        000090e4 40 b1 4c 7a     ccmp       w10,w12,#0x0,lt
        000090e8 4a 03 00 54     b.ge       LAB_00009150
        000090ec 94 4b 2a 8b     add        x20,x28,w10, UXTW  #0x2
        000090f0 88 41 2a cb     sub        x8,x12,w10, UXTW 
        000090f4 16 f5 7e d3     lsl        x22,x8,#0x2
        000090f8 28 01 1b 0b     add        w8,w9,w27
        000090fc e9 a3 41 b9     ldr        w9,[sp, #0x1a0]
        00009100 ea 9b 41 b9     ldr        w10,[sp, #0x198]
        00009104 28 29 08 1b     madd       w8,w9,w8,w10
        00009108 7f 01 08 6b     cmp        w11,w8
        0000910c 75 b1 88 1a     csel       w21,w11,w8,lt
                             LAB_00009110                                    XREF[1]:     00009130(j)  
        00009110 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00009114 08 7d 13 1b     mul        w8,w8,w19
        00009118 80 4a 28 8b     add        x0,x20,w8, UXTW  #0x2
        0000911c e1 1f 80 52     mov        w1,#0xff
        00009120 e2 03 16 aa     mov        x2,x22
        00009124 15 04 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009128 73 06 00 11     add        w19,w19,#0x1
        0000912c bf 02 13 6b     cmp        w21,w19
        00009130 01 ff ff 54     b.ne       LAB_00009110
        00009134 e8 7b 82 b9     ldrsw      x8,[sp, #0x278]
        00009138 e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        0000913c 29 05 40 92     and        x9,x9,#0x3
        00009140 aa ff ff f0     adrp       x10,0x0
        00009144 4a b1 1b 91     add        x10,x10,#0x6ec
        00009148 48 0d 08 8b     add        x8,x10,x8, LSL #0x3
        0000914c 08 79 69 78     ldrh       w8,[x8, x9, LSL #0x1]
                             LAB_00009150                                    XREF[3]:     00009078(j), 00009084(j), 
                                                                                          000090e8(j)  
        00009150 09 21 d9 1a     lsl        w9,w8,w25
        00009154 e9 06 70 36     tbz        w9,#0xe,LAB_00009230
        00009158 e9 87 42 b9     ldr        w9,[sp, #0x284]
        0000915c 2a 01 17 2b     adds       w10,w9,w23
        00009160 84 06 00 54     b.mi       LAB_00009230
        00009164 eb 83 42 b9     ldr        w11,[sp, #0x280]
        00009168 6b 01 18 4b     sub        w11,w11,w24
        0000916c ec a3 41 b9     ldr        w12,[sp, #0x1a0]
        00009170 8b 31 0b 1b     madd       w11,w12,w11,w12
        00009174 ed 7b 41 b9     ldr        w13,[sp, #0x178]
        00009178 6b 01 0d 0b     add        w11,w11,w13
        0000917c ed 63 41 b9     ldr        w13,[sp, #0x160]
        00009180 4d 35 0c 1b     madd       w13,w10,w12,w13
        00009184 6a 7d ab 0a     bic        w10,w11,w11, ASR #0x1f
        00009188 b3 7d ad 0a     bic        w19,w13,w13, ASR #0x1f
        0000918c ee 83 41 b9     ldr        w14,[sp, #0x180]
        00009190 6b 01 0e 0b     add        w11,w11,w14
        00009194 2c 00 00 f0     adrp       x12,0x10000
        00009198 8c 21 40 f9     ldr        x12,[x12, #offset ->_gWidth]                     = 00018028
        0000919c 8c 01 40 b9     ldr        w12,[x12]=>_gWidth                               = ??
        000091a0 7f 01 0c 6b     cmp        w11,w12
        000091a4 6c b1 8c 1a     csel       w12,w11,w12,lt
        000091a8 ad 01 0e 0b     add        w13,w13,w14
        000091ac 2b 00 00 f0     adrp       x11,0x10000
        000091b0 6b 19 40 f9     ldr        x11,[x11, #offset ->_gHeight]                    = 00018018
        000091b4 6b 01 40 b9     ldr        w11,[x11]=>_gHeight                              = ??
        000091b8 bf 01 0b 6b     cmp        w13,w11
        000091bc ad b1 8b 1a     csel       w13,w13,w11,lt
        000091c0 7f 02 0d 6b     cmp        w19,w13
        000091c4 40 b1 4c 7a     ccmp       w10,w12,#0x0,lt
        000091c8 4a 03 00 54     b.ge       LAB_00009230
        000091cc 94 4b 2a 8b     add        x20,x28,w10, UXTW  #0x2
        000091d0 88 41 2a cb     sub        x8,x12,w10, UXTW 
        000091d4 16 f5 7e d3     lsl        x22,x8,#0x2
        000091d8 28 01 1b 0b     add        w8,w9,w27
        000091dc e9 a3 41 b9     ldr        w9,[sp, #0x1a0]
        000091e0 ea 9b 41 b9     ldr        w10,[sp, #0x198]
        000091e4 28 29 08 1b     madd       w8,w9,w8,w10
        000091e8 7f 01 08 6b     cmp        w11,w8
        000091ec 75 b1 88 1a     csel       w21,w11,w8,lt
                             LAB_000091f0                                    XREF[1]:     00009210(j)  
        000091f0 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000091f4 08 7d 13 1b     mul        w8,w8,w19
        000091f8 80 4a 28 8b     add        x0,x20,w8, UXTW  #0x2
        000091fc e1 1f 80 52     mov        w1,#0xff
        00009200 e2 03 16 aa     mov        x2,x22
        00009204 dd 03 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009208 73 06 00 11     add        w19,w19,#0x1
        0000920c bf 02 13 6b     cmp        w21,w19
        00009210 01 ff ff 54     b.ne       LAB_000091f0
        00009214 e8 7b 82 b9     ldrsw      x8,[sp, #0x278]
        00009218 e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        0000921c 29 05 40 92     and        x9,x9,#0x3
        00009220 aa ff ff f0     adrp       x10,0x0
        00009224 4a b1 1b 91     add        x10,x10,#0x6ec
        00009228 48 0d 08 8b     add        x8,x10,x8, LSL #0x3
        0000922c 08 79 69 78     ldrh       w8,[x8, x9, LSL #0x1]
                             LAB_00009230                                    XREF[3]:     00009154(j), 00009160(j), 
                                                                                          000091c8(j)  
        00009230 09 21 d9 1a     lsl        w9,w8,w25
        00009234 e9 06 68 36     tbz        w9,#0xd,LAB_00009310
        00009238 e9 87 42 b9     ldr        w9,[sp, #0x284]
        0000923c 2a 01 17 2b     adds       w10,w9,w23
        00009240 84 06 00 54     b.mi       LAB_00009310
        00009244 eb 83 42 b9     ldr        w11,[sp, #0x280]
        00009248 6b 01 18 4b     sub        w11,w11,w24
        0000924c 6b 09 00 11     add        w11,w11,#0x2
        00009250 ec a3 41 b9     ldr        w12,[sp, #0x1a0]
        00009254 ed 7b 41 b9     ldr        w13,[sp, #0x178]
        00009258 6b 35 0c 1b     madd       w11,w11,w12,w13
        0000925c ed 63 41 b9     ldr        w13,[sp, #0x160]
        00009260 4d 35 0c 1b     madd       w13,w10,w12,w13
        00009264 6a 7d ab 0a     bic        w10,w11,w11, ASR #0x1f
        00009268 b3 7d ad 0a     bic        w19,w13,w13, ASR #0x1f
        0000926c ee 83 41 b9     ldr        w14,[sp, #0x180]
        00009270 6b 01 0e 0b     add        w11,w11,w14
        00009274 2c 00 00 f0     adrp       x12,0x10000
        00009278 8c 21 40 f9     ldr        x12,[x12, #offset ->_gWidth]                     = 00018028
        0000927c 8c 01 40 b9     ldr        w12,[x12]=>_gWidth                               = ??
        00009280 7f 01 0c 6b     cmp        w11,w12
        00009284 6c b1 8c 1a     csel       w12,w11,w12,lt
        00009288 ad 01 0e 0b     add        w13,w13,w14
        0000928c 2b 00 00 f0     adrp       x11,0x10000
        00009290 6b 19 40 f9     ldr        x11,[x11, #offset ->_gHeight]                    = 00018018
        00009294 6b 01 40 b9     ldr        w11,[x11]=>_gHeight                              = ??
        00009298 bf 01 0b 6b     cmp        w13,w11
        0000929c ad b1 8b 1a     csel       w13,w13,w11,lt
        000092a0 7f 02 0d 6b     cmp        w19,w13
        000092a4 40 b1 4c 7a     ccmp       w10,w12,#0x0,lt
        000092a8 4a 03 00 54     b.ge       LAB_00009310
        000092ac 94 4b 2a 8b     add        x20,x28,w10, UXTW  #0x2
        000092b0 88 41 2a cb     sub        x8,x12,w10, UXTW 
        000092b4 16 f5 7e d3     lsl        x22,x8,#0x2
        000092b8 28 01 1b 0b     add        w8,w9,w27
        000092bc e9 a3 41 b9     ldr        w9,[sp, #0x1a0]
        000092c0 ea 9b 41 b9     ldr        w10,[sp, #0x198]
        000092c4 28 29 08 1b     madd       w8,w9,w8,w10
        000092c8 7f 01 08 6b     cmp        w11,w8
        000092cc 75 b1 88 1a     csel       w21,w11,w8,lt
                             LAB_000092d0                                    XREF[1]:     000092f0(j)  
        000092d0 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000092d4 08 7d 13 1b     mul        w8,w8,w19
        000092d8 80 4a 28 8b     add        x0,x20,w8, UXTW  #0x2
        000092dc e1 1f 80 52     mov        w1,#0xff
        000092e0 e2 03 16 aa     mov        x2,x22
        000092e4 a5 03 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000092e8 73 06 00 11     add        w19,w19,#0x1
        000092ec bf 02 13 6b     cmp        w21,w19
        000092f0 01 ff ff 54     b.ne       LAB_000092d0
        000092f4 e8 7b 82 b9     ldrsw      x8,[sp, #0x278]
        000092f8 e9 7f 42 b9     ldr        w9,[sp, #0x27c]
        000092fc 29 05 40 92     and        x9,x9,#0x3
        00009300 aa ff ff f0     adrp       x10,0x0
        00009304 4a b1 1b 91     add        x10,x10,#0x6ec
        00009308 48 0d 08 8b     add        x8,x10,x8, LSL #0x3
        0000930c 08 79 69 78     ldrh       w8,[x8, x9, LSL #0x1]
                             LAB_00009310                                    XREF[3]:     00009234(j), 00009240(j), 
                                                                                          000092a8(j)  
        00009310 08 21 d9 1a     lsl        w8,w8,w25
        00009314 28 e9 67 36     tbz        w8,#0xc,LAB_00009038
        00009318 e8 87 42 b9     ldr        w8,[sp, #0x284]
        0000931c 09 01 17 2b     adds       w9,w8,w23
        00009320 c4 e8 ff 54     b.mi       LAB_00009038
        00009324 ea 83 42 b9     ldr        w10,[sp, #0x280]
        00009328 4a 01 18 4b     sub        w10,w10,w24
        0000932c 4a 0d 00 11     add        w10,w10,#0x3
        00009330 eb a3 41 b9     ldr        w11,[sp, #0x1a0]
        00009334 ec 7b 41 b9     ldr        w12,[sp, #0x178]
        00009338 4a 31 0b 1b     madd       w10,w10,w11,w12
        0000933c ec 63 41 b9     ldr        w12,[sp, #0x160]
        00009340 2c 31 0b 1b     madd       w12,w9,w11,w12
        00009344 49 7d aa 0a     bic        w9,w10,w10, ASR #0x1f
        00009348 93 7d ac 0a     bic        w19,w12,w12, ASR #0x1f
        0000934c ed 83 41 b9     ldr        w13,[sp, #0x180]
        00009350 4a 01 0d 0b     add        w10,w10,w13
        00009354 2b 00 00 f0     adrp       x11,0x10000
        00009358 6b 21 40 f9     ldr        x11,[x11, #offset ->_gWidth]                     = 00018028
        0000935c 6b 01 40 b9     ldr        w11,[x11]=>_gWidth                               = ??
        00009360 5f 01 0b 6b     cmp        w10,w11
        00009364 4b b1 8b 1a     csel       w11,w10,w11,lt
        00009368 8c 01 0d 0b     add        w12,w12,w13
        0000936c 2a 00 00 f0     adrp       x10,0x10000
        00009370 4a 19 40 f9     ldr        x10,[x10, #offset ->_gHeight]                    = 00018018
        00009374 4a 01 40 b9     ldr        w10,[x10]=>_gHeight                              = ??
        00009378 9f 01 0a 6b     cmp        w12,w10
        0000937c 8c b1 8a 1a     csel       w12,w12,w10,lt
        00009380 7f 02 0c 6b     cmp        w19,w12
        00009384 20 b1 4b 7a     ccmp       w9,w11,#0x0,lt
        00009388 8a e5 ff 54     b.ge       LAB_00009038
        0000938c 94 4b 29 8b     add        x20,x28,w9, UXTW  #0x2
        00009390 69 41 29 cb     sub        x9,x11,w9, UXTW 
        00009394 36 f5 7e d3     lsl        x22,x9,#0x2
        00009398 08 01 1b 0b     add        w8,w8,w27
        0000939c e9 a3 41 b9     ldr        w9,[sp, #0x1a0]
        000093a0 eb 9b 41 b9     ldr        w11,[sp, #0x198]
        000093a4 28 2d 08 1b     madd       w8,w9,w8,w11
        000093a8 5f 01 08 6b     cmp        w10,w8
        000093ac 55 b1 88 1a     csel       w21,w10,w8,lt
                             LAB_000093b0                                    XREF[1]:     000093d0(j)  
        000093b0 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000093b4 08 7d 13 1b     mul        w8,w8,w19
        000093b8 80 4a 28 8b     add        x0,x20,w8, UXTW  #0x2
        000093bc e1 1f 80 52     mov        w1,#0xff
        000093c0 e2 03 16 aa     mov        x2,x22
        000093c4 6d 03 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000093c8 73 06 00 11     add        w19,w19,#0x1
        000093cc bf 02 13 6b     cmp        w21,w19
        000093d0 01 ff ff 54     b.ne       LAB_000093b0
        000093d4 19 ff ff 17     b          LAB_00009038
                             LAB_000093d8                                    XREF[1]:     00008eb0(j)  
        000093d8 08 06 80 52     mov        w8,#0x30
        000093dc e8 fb 0c 39     strb       w8,[sp, #0x33e]
        000093e0 c8 01 80 52     mov        w8,#0xe
        000093e4 ec cb 40 f9     ldr        x12,[sp, #0x190]
        000093e8 cb 01 08 8b     add        x11,x14,x8
        000093ec 68 01 40 39     ldrb       w8,[x11]
        000093f0 e8 2e 00 34     cbz        w8,LAB_000099cc
                             LAB_000093f4                                    XREF[1]:     00008f0c(j)  
        000093f4 89 79 1f 53     lsl        w9,w12,#0x1
        000093f8 e9 db 00 b9     str        w9,[sp, #0xd8]
        000093fc 29 01 0c 0b     add        w9,w9,w12
        00009400 e9 d3 00 b9     str        w9,[sp, #0xd0]
        00009404 29 79 1f 53     lsl        w9,w9,#0x1
        00009408 e9 cb 00 b9     str        w9,[sp, #0xc8]
        0000940c 89 75 1e 53     lsl        w9,w12,#0x2
        00009410 e9 c3 00 b9     str        w9,[sp, #0xc0]
        00009414 49 01 80 52     mov        w9,#0xa
        00009418 ea e7 40 b9     ldr        w10,[sp, #0xe4]
        0000941c 89 29 09 1b     madd       w9,w12,w9,w10
        00009420 ea b3 40 b9     ldr        w10,[sp, #0xb0]
        00009424 29 01 0a 0b     add        w9,w9,w10
        00009428 e9 bf 00 b9     str        w9,[sp, #0xbc]
        0000942c 4a 02 80 52     mov        w10,#0x12
        00009430 07 00 00 14     b          LAB_0000944c
                             LAB_00009434                                    XREF[1]:     00009500(j)  
        00009434 e8 cb 40 b9     ldr        w8,[sp, #0xc8]
        00009438 ea eb 40 b9     ldr        w10,[sp, #0xe8]
        0000943c 4a 01 08 0b     add        w10,w10,w8
        00009440 eb 7b 40 f9     ldr        x11,[sp, #0xf0]
        00009444 68 1d 40 38     ldrb       w8,[x11, #0x1]!
        00009448 28 2c 00 34     cbz        w8,LAB_000099cc
                             LAB_0000944c                                    XREF[1]:     00009430(j)  
        0000944c eb 7b 00 f9     str        x11,[sp, #0xf0]
        00009450 13 00 80 d2     mov        x19,#0x0
        00009454 49 7d aa 0a     bic        w9,w10,w10, ASR #0x1f
        00009458 e9 b7 00 f9     str        x9,[sp, #0x168]
        0000945c 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00009460 e9 8f 00 f9     str        x9,[sp, #0x118]
        00009464 4b 01 0c 0b     add        w11,w10,w12
        00009468 e9 db 40 b9     ldr        w9,[sp, #0xd8]
        0000946c 49 01 09 0b     add        w9,w10,w9
        00009470 2d 7d a9 0a     bic        w13,w9,w9, ASR #0x1f
        00009474 ed b3 00 f9     str        x13,[sp, #0x160]
        00009478 ae 7d 7e d3     ubfiz      x14,x13,#0x2,#0x20
        0000947c 29 01 0c 0b     add        w9,w9,w12
        00009480 e9 3b 01 b9     str        w9,[sp, #0x138]
        00009484 e9 d3 40 b9     ldr        w9,[sp, #0xd0]
        00009488 49 01 09 0b     add        w9,w10,w9
        0000948c 2d 7d a9 0a     bic        w13,w9,w9, ASR #0x1f
        00009490 ed af 00 f9     str        x13,[sp, #0x158]
        00009494 ad 7d 7e d3     ubfiz      x13,x13,#0x2,#0x20
        00009498 ed bb 10 a9     stp        x13,x14,[sp, #0x108]
        0000949c 29 01 0c 0b     add        w9,w9,w12
        000094a0 e9 33 01 b9     str        w9,[sp, #0x130]
        000094a4 f4 a7 57 29     ldp        w20,w9,[sp, #0xbc]
        000094a8 ea eb 00 b9     str        w10,[sp, #0xe8]
        000094ac 49 01 09 0b     add        w9,w10,w9
        000094b0 2a 7d a9 0a     bic        w10,w9,w9, ASR #0x1f
        000094b4 ea ab 00 f9     str        x10,[sp, #0x150]
        000094b8 4a 7d 7e d3     ubfiz      x10,x10,#0x2,#0x20
        000094bc 29 01 0c 0b     add        w9,w9,w12
        000094c0 e9 2b 01 b9     str        w9,[sp, #0x128]
        000094c4 69 01 0c 0b     add        w9,w11,w12
        000094c8 e9 23 01 b9     str        w9,[sp, #0x120]
        000094cc eb 47 01 b9     str        w11,[sp, #0x144]
        000094d0 69 7d ab 0a     bic        w9,w11,w11, ASR #0x1f
        000094d4 0b c1 00 51     sub        w11,w8,#0x30
        000094d8 e9 a7 00 f9     str        x9,[sp, #0x148]
        000094dc 28 7d 7e d3     ubfiz      x8,x9,#0x2,#0x20
        000094e0 e8 ab 0f a9     stp        x8,x10,[sp, #0xf8]
        000094e4 eb c3 00 f9     str        x11,[sp, #0x180]
        000094e8 07 00 00 14     b          LAB_00009504
                             LAB_000094ec                                    XREF[3]:     00009944(j), 00009980(j), 
                                                                                          000099c8(j)  
        000094ec 73 06 00 91     add        x19,x19,#0x1
        000094f0 ec cb 40 f9     ldr        x12,[sp, #0x190]
        000094f4 94 02 0c 0b     add        w20,w20,w12
        000094f8 7f 1e 00 f1     cmp        x19,#0x7
        000094fc eb c3 40 f9     ldr        x11,[sp, #0x180]
        00009500 a0 f9 ff 54     b.eq       LAB_00009434
                             LAB_00009504                                    XREF[1]:     000094e8(j)  
        00009504 15 00 80 52     mov        w21,#0x0
        00009508 7f 35 01 71     cmp        w11,#0x4d
        0000950c 68 0f 00 54     b.hi       switchD_0000952c::caseD_3a
        00009510 aa ff ff f0     adrp       x10,0x0
        00009514 4a 91 16 91     add        x10,x10,#0x5a4
        00009518 c9 00 00 10     adr        x9,0x9530
        0000951c 48 69 6b 38     ldrb       w8,[x10, x11, LSL ]=>switchD_0000952c::switchd   = 71h
        00009520 29 09 08 8b     add        x9,x9,x8, LSL #0x2
        00009524 a8 ff ff f0     adrp       x8,0x0
        00009528 08 49 26 91     add        x8,x8,#0x992
                             switchD_0000952c::switchD
        0000952c 20 01 1f d6     br         x9
                             switchD_0000952c::caseD_31                      XREF[1]:     0000952c(j)  
        00009530 a8 ff ff f0     adrp       x8,0x0
        00009534 08 65 26 91     add        x8,x8,#0x999
        00009538 6f 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_57                      XREF[1]:     0000952c(j)  
        0000953c a8 ff ff f0     adrp       x8,0x0
        00009540 08 c9 29 91     add        x8,x8,#0xa72
        00009544 6c 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_7d                      XREF[1]:     0000952c(j)  
        00009548 a8 ff ff f0     adrp       x8,0x0
        0000954c 08 71 2a 91     add        x8,x8,#0xa9c
        00009550 69 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_5f                      XREF[1]:     0000952c(j)  
        00009554 a8 ff ff f0     adrp       x8,0x0
        00009558 08 39 2a 91     add        x8,x8,#0xa8e
        0000955c 66 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_49                      XREF[1]:     0000952c(j)  
        00009560 a8 ff ff f0     adrp       x8,0x0
        00009564 08 41 28 91     add        x8,x8,#0xa10
        00009568 63 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_4c                      XREF[1]:     0000952c(j)  
        0000956c a8 ff ff f0     adrp       x8,0x0
        00009570 08 95 28 91     add        x8,x8,#0xa25
        00009574 60 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_44                      XREF[1]:     0000952c(j)  
        00009578 a8 ff ff f0     adrp       x8,0x0
        0000957c 08 b5 27 91     add        x8,x8,#0x9ed
        00009580 5d 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_50                      XREF[1]:     0000952c(j)  
        00009584 a8 ff ff f0     adrp       x8,0x0
        00009588 08 05 29 91     add        x8,x8,#0xa41
        0000958c 5a 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_58                      XREF[1]:     0000952c(j)  
        00009590 a8 ff ff f0     adrp       x8,0x0
        00009594 08 e5 29 91     add        x8,x8,#0xa79
        00009598 57 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_38                      XREF[1]:     0000952c(j)  
        0000959c a8 ff ff f0     adrp       x8,0x0
        000095a0 08 29 27 91     add        x8,x8,#0x9ca
        000095a4 54 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_4e                      XREF[1]:     0000952c(j)  
        000095a8 a8 ff ff f0     adrp       x8,0x0
        000095ac 08 cd 28 91     add        x8,x8,#0xa33
        000095b0 51 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_41                      XREF[1]:     0000952c(j)  
        000095b4 a8 ff ff f0     adrp       x8,0x0
        000095b8 08 61 27 91     add        x8,x8,#0x9d8
        000095bc 4e 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_53                      XREF[1]:     0000952c(j)  
        000095c0 a8 ff ff f0     adrp       x8,0x0
        000095c4 08 59 29 91     add        x8,x8,#0xa56
        000095c8 4b 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_4d                      XREF[1]:     0000952c(j)  
        000095cc a8 ff ff f0     adrp       x8,0x0
        000095d0 08 b1 28 91     add        x8,x8,#0xa2c
        000095d4 48 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_43                      XREF[1]:     0000952c(j)  
        000095d8 a8 ff ff f0     adrp       x8,0x0
        000095dc 08 99 27 91     add        x8,x8,#0x9e6
        000095e0 45 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_4a                      XREF[1]:     0000952c(j)  
        000095e4 a8 ff ff f0     adrp       x8,0x0
        000095e8 08 5d 28 91     add        x8,x8,#0xa17
        000095ec 42 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_54                      XREF[1]:     0000952c(j)  
        000095f0 a8 ff ff f0     adrp       x8,0x0
        000095f4 08 75 29 91     add        x8,x8,#0xa5d
        000095f8 3f 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_56                      XREF[1]:     0000952c(j)  
        000095fc a8 ff ff f0     adrp       x8,0x0
        00009600 08 ad 29 91     add        x8,x8,#0xa6b
        00009604 3c 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_32                      XREF[1]:     0000952c(j)  
        00009608 a8 ff ff f0     adrp       x8,0x0
        0000960c 08 81 26 91     add        x8,x8,#0x9a0
        00009610 39 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_34                      XREF[1]:     0000952c(j)  
        00009614 a8 ff ff f0     adrp       x8,0x0
        00009618 08 b9 26 91     add        x8,x8,#0x9ae
        0000961c 36 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_42                      XREF[1]:     0000952c(j)  
        00009620 a8 ff ff f0     adrp       x8,0x0
        00009624 08 7d 27 91     add        x8,x8,#0x9df
        00009628 33 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_35                      XREF[1]:     0000952c(j)  
        0000962c a8 ff ff f0     adrp       x8,0x0
        00009630 08 d5 26 91     add        x8,x8,#0x9b5
        00009634 30 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_33                      XREF[1]:     0000952c(j)  
        00009638 a8 ff ff f0     adrp       x8,0x0
        0000963c 08 9d 26 91     add        x8,x8,#0x9a7
        00009640 2d 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_4f                      XREF[1]:     0000952c(j)  
        00009644 a8 ff ff f0     adrp       x8,0x0
        00009648 08 e9 28 91     add        x8,x8,#0xa3a
        0000964c 2a 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_7b                      XREF[1]:     0000952c(j)  
        00009650 a8 ff ff f0     adrp       x8,0x0
        00009654 08 55 2a 91     add        x8,x8,#0xa95
        00009658 27 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_45                      XREF[1]:     0000952c(j)  
        0000965c a8 ff ff f0     adrp       x8,0x0
        00009660 08 d1 27 91     add        x8,x8,#0x9f4
        00009664 24 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_46                      XREF[1]:     0000952c(j)  
        00009668 a8 ff ff f0     adrp       x8,0x0
        0000966c 08 ed 27 91     add        x8,x8,#0x9fb
        00009670 21 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_36                      XREF[1]:     0000952c(j)  
        00009674 a8 ff ff f0     adrp       x8,0x0
        00009678 08 f1 26 91     add        x8,x8,#0x9bc
        0000967c 1e 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_37                      XREF[1]:     0000952c(j)  
        00009680 a8 ff ff f0     adrp       x8,0x0
        00009684 08 0d 27 91     add        x8,x8,#0x9c3
        00009688 1b 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_55                      XREF[1]:     0000952c(j)  
        0000968c a8 ff ff f0     adrp       x8,0x0
        00009690 08 91 29 91     add        x8,x8,#0xa64
        00009694 18 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_39                      XREF[1]:     0000952c(j)  
        00009698 a8 ff ff f0     adrp       x8,0x0
        0000969c 08 45 27 91     add        x8,x8,#0x9d1
        000096a0 15 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_48                      XREF[1]:     0000952c(j)  
        000096a4 a8 ff ff f0     adrp       x8,0x0
        000096a8 08 25 28 91     add        x8,x8,#0xa09
        000096ac 12 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_59                      XREF[1]:     0000952c(j)  
        000096b0 a8 ff ff f0     adrp       x8,0x0
        000096b4 08 01 2a 91     add        x8,x8,#0xa80
        000096b8 0f 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_47                      XREF[1]:     0000952c(j)  
        000096bc a8 ff ff f0     adrp       x8,0x0
        000096c0 08 09 28 91     add        x8,x8,#0xa02
        000096c4 0c 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_4b                      XREF[1]:     0000952c(j)  
        000096c8 a8 ff ff f0     adrp       x8,0x0
        000096cc 08 79 28 91     add        x8,x8,#0xa1e
        000096d0 09 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_52                      XREF[1]:     0000952c(j)  
        000096d4 a8 ff ff f0     adrp       x8,0x0
        000096d8 08 3d 29 91     add        x8,x8,#0xa4f
        000096dc 06 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_51                      XREF[1]:     0000952c(j)  
        000096e0 a8 ff ff f0     adrp       x8,0x0
        000096e4 08 21 29 91     add        x8,x8,#0xa48
        000096e8 03 00 00 14     b          switchD_0000952c::caseD_30
                             switchD_0000952c::caseD_5a                      XREF[1]:     0000952c(j)  
        000096ec a8 ff ff f0     adrp       x8,0x0
        000096f0 08 1d 2a 91     add        x8,x8,#0xa87
                             switchD_0000952c::caseD_30                      XREF[20]:    0000952c(j), 00009538(j), 
                                                                                          00009544(j), 00009550(j), 
                                                                                          0000955c(j), 00009568(j), 
                                                                                          00009574(j), 00009580(j), 
                                                                                          0000958c(j), 00009598(j), 
                                                                                          000095a4(j), 000095b0(j), 
                                                                                          000095bc(j), 000095c8(j), 
                                                                                          000095d4(j), 000095e0(j), 
                                                                                          000095ec(j), 000095f8(j), 
                                                                                          00009604(j), 00009610(j), [more]
        000096f4 15 69 73 38     ldrb       w21,[x8, x19, LSL ]=>DAT_00000a9c                = 13h
                                                                                             = 04h
                                                                                             = 01h
                                                                                             = 0Ah
                                                                                             = 10h
                                                                                             = 02h
                             switchD_0000952c::caseD_3b                      XREF[2]:     0000950c(j), 0000952c(j)  
                             switchD_0000952c::caseD_3c
                             switchD_0000952c::caseD_3d
                             switchD_0000952c::caseD_3e
                             switchD_0000952c::caseD_3f
                             switchD_0000952c::caseD_40
                             switchD_0000952c::caseD_5b
                             switchD_0000952c::caseD_5c
                             switchD_0000952c::caseD_5d
                             switchD_0000952c::caseD_5e
                             switchD_0000952c::caseD_60
                             switchD_0000952c::caseD_61
                             switchD_0000952c::caseD_62
                             switchD_0000952c::caseD_63
                             switchD_0000952c::caseD_64
                             switchD_0000952c::caseD_65
                             switchD_0000952c::caseD_66
                             switchD_0000952c::caseD_67
                             switchD_0000952c::caseD_68
                             switchD_0000952c::caseD_69
                             switchD_0000952c::caseD_6a
                             switchD_0000952c::caseD_6b
                             switchD_0000952c::caseD_6c
                             switchD_0000952c::caseD_6d
                             switchD_0000952c::caseD_6e
                             switchD_0000952c::caseD_6f
                             switchD_0000952c::caseD_70
                             switchD_0000952c::caseD_71
                             switchD_0000952c::caseD_72
                             switchD_0000952c::caseD_73
                             switchD_0000952c::caseD_74
                             switchD_0000952c::caseD_75
                             switchD_0000952c::caseD_76
                             switchD_0000952c::caseD_77
                             switchD_0000952c::caseD_78
                             switchD_0000952c::caseD_79
                             switchD_0000952c::caseD_7a
                             switchD_0000952c::caseD_7c
                             switchD_0000952c::caseD_3a
        000096f8 e8 bf 40 f9     ldr        x8,[sp, #0x178]
        000096fc 68 22 0c 9b     madd       x8,x19,x12,x8
        00009700 19 7d a8 0a     bic        w25,w8,w8, ASR #0x1f
        00009704 1b 01 0c 8b     add        x27,x8,x12
        00009708 28 00 00 f0     adrp       x8,0x10000
        0000970c 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00009710 08 01 40 f9     ldr        x8,[x8]=>_gFramebuffer                           = ??
        00009714 e8 cf 00 f9     str        x8,[sp, #0x198]
        00009718 38 00 00 f0     adrp       x24,0x10000
        0000971c 18 1f 40 f9     ldr        x24,[x24, #offset ->_gRowPixels]                 = 00018020
        00009720 55 04 20 36     tbz        w21,#0x4,LAB_000097a8
        00009724 28 00 00 f0     adrp       x8,0x10000
        00009728 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        0000972c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009730 e9 47 41 b9     ldr        w9,[sp, #0x144]
        00009734 3f 01 08 6b     cmp        w9,w8
        00009738 29 b1 88 1a     csel       w9,w9,w8,lt
        0000973c 28 00 00 f0     adrp       x8,0x10000
        00009740 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009744 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00009748 7f 03 08 6b     cmp        w27,w8
        0000974c 6a b3 88 1a     csel       w10,w27,w8,lt
        00009750 3f 03 0a 6b     cmp        w25,w10
        00009754 ea b7 40 f9     ldr        x10,[sp, #0x168]
        00009758 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        0000975c 6a 02 00 54     b.ge       LAB_000097a8
        00009760 ea 8f 40 f9     ldr        x10,[sp, #0x118]
        00009764 eb cf 40 f9     ldr        x11,[sp, #0x198]
        00009768 7c 01 0a 8b     add        x28,x11,x10
        0000976c ea b7 40 f9     ldr        x10,[sp, #0x168]
        00009770 29 01 0a cb     sub        x9,x9,x10
        00009774 36 f5 7e d3     lsl        x22,x9,#0x2
        00009778 1f 01 14 6b     cmp        w8,w20
        0000977c 17 b1 94 1a     csel       w23,w8,w20,lt
        00009780 fa 03 19 aa     mov        x26,x25
                             LAB_00009784                                    XREF[1]:     000097a4(j)  
        00009784 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00009788 08 7d 1a 1b     mul        w8,w8,w26
        0000978c 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        00009790 e1 1f 80 52     mov        w1,#0xff
        00009794 e2 03 16 aa     mov        x2,x22
        00009798 78 02 00 94     bl         _memset                                          void * _memset(void * param_1, i
        0000979c 5a 07 00 11     add        w26,w26,#0x1
        000097a0 ff 02 1a 6b     cmp        w23,w26
        000097a4 01 ff ff 54     b.ne       LAB_00009784
                             LAB_000097a8                                    XREF[2]:     00009720(j), 0000975c(j)  
        000097a8 55 04 18 36     tbz        w21,#0x3,LAB_00009830
        000097ac 28 00 00 f0     adrp       x8,0x10000
        000097b0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        000097b4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        000097b8 e9 23 41 b9     ldr        w9,[sp, #0x120]
        000097bc 3f 01 08 6b     cmp        w9,w8
        000097c0 29 b1 88 1a     csel       w9,w9,w8,lt
        000097c4 28 00 00 f0     adrp       x8,0x10000
        000097c8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        000097cc 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        000097d0 7f 03 08 6b     cmp        w27,w8
        000097d4 6a b3 88 1a     csel       w10,w27,w8,lt
        000097d8 3f 03 0a 6b     cmp        w25,w10
        000097dc ea a7 40 f9     ldr        x10,[sp, #0x148]
        000097e0 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        000097e4 6a 02 00 54     b.ge       LAB_00009830
        000097e8 ea 7f 40 f9     ldr        x10,[sp, #0xf8]
        000097ec eb cf 40 f9     ldr        x11,[sp, #0x198]
        000097f0 7c 01 0a 8b     add        x28,x11,x10
        000097f4 ea a7 40 f9     ldr        x10,[sp, #0x148]
        000097f8 29 01 0a cb     sub        x9,x9,x10
        000097fc 36 f5 7e d3     lsl        x22,x9,#0x2
        00009800 1f 01 14 6b     cmp        w8,w20
        00009804 17 b1 94 1a     csel       w23,w8,w20,lt
        00009808 fa 03 19 aa     mov        x26,x25
                             LAB_0000980c                                    XREF[1]:     0000982c(j)  
        0000980c 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00009810 08 7d 1a 1b     mul        w8,w8,w26
        00009814 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        00009818 e1 1f 80 52     mov        w1,#0xff
        0000981c e2 03 16 aa     mov        x2,x22
        00009820 56 02 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009824 5a 07 00 11     add        w26,w26,#0x1
        00009828 ff 02 1a 6b     cmp        w23,w26
        0000982c 01 ff ff 54     b.ne       LAB_0000980c
                             LAB_00009830                                    XREF[2]:     000097a8(j), 000097e4(j)  
        00009830 55 04 10 36     tbz        w21,#0x2,LAB_000098b8
        00009834 28 00 00 f0     adrp       x8,0x10000
        00009838 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        0000983c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009840 e9 3b 41 b9     ldr        w9,[sp, #0x138]
        00009844 3f 01 08 6b     cmp        w9,w8
        00009848 29 b1 88 1a     csel       w9,w9,w8,lt
        0000984c 28 00 00 f0     adrp       x8,0x10000
        00009850 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009854 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00009858 7f 03 08 6b     cmp        w27,w8
        0000985c 6a b3 88 1a     csel       w10,w27,w8,lt
        00009860 3f 03 0a 6b     cmp        w25,w10
        00009864 ea b3 40 f9     ldr        x10,[sp, #0x160]
        00009868 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        0000986c 6a 02 00 54     b.ge       LAB_000098b8
        00009870 ea 8b 40 f9     ldr        x10,[sp, #0x110]
        00009874 eb cf 40 f9     ldr        x11,[sp, #0x198]
        00009878 7c 01 0a 8b     add        x28,x11,x10
        0000987c ea b3 40 f9     ldr        x10,[sp, #0x160]
        00009880 29 01 0a cb     sub        x9,x9,x10
        00009884 36 f5 7e d3     lsl        x22,x9,#0x2
        00009888 1f 01 14 6b     cmp        w8,w20
        0000988c 17 b1 94 1a     csel       w23,w8,w20,lt
        00009890 fa 03 19 aa     mov        x26,x25
                             LAB_00009894                                    XREF[1]:     000098b4(j)  
        00009894 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00009898 08 7d 1a 1b     mul        w8,w8,w26
        0000989c 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        000098a0 e1 1f 80 52     mov        w1,#0xff
        000098a4 e2 03 16 aa     mov        x2,x22
        000098a8 34 02 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000098ac 5a 07 00 11     add        w26,w26,#0x1
        000098b0 ff 02 1a 6b     cmp        w23,w26
        000098b4 01 ff ff 54     b.ne       LAB_00009894
                             LAB_000098b8                                    XREF[2]:     00009830(j), 0000986c(j)  
        000098b8 55 04 08 36     tbz        w21,#0x1,LAB_00009940
        000098bc 28 00 00 f0     adrp       x8,0x10000
        000098c0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        000098c4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        000098c8 e9 33 41 b9     ldr        w9,[sp, #0x130]
        000098cc 3f 01 08 6b     cmp        w9,w8
        000098d0 29 b1 88 1a     csel       w9,w9,w8,lt
        000098d4 28 00 00 f0     adrp       x8,0x10000
        000098d8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        000098dc 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        000098e0 7f 03 08 6b     cmp        w27,w8
        000098e4 6a b3 88 1a     csel       w10,w27,w8,lt
        000098e8 3f 03 0a 6b     cmp        w25,w10
        000098ec ea af 40 f9     ldr        x10,[sp, #0x158]
        000098f0 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        000098f4 6a 02 00 54     b.ge       LAB_00009940
        000098f8 ea 87 40 f9     ldr        x10,[sp, #0x108]
        000098fc eb cf 40 f9     ldr        x11,[sp, #0x198]
        00009900 7c 01 0a 8b     add        x28,x11,x10
        00009904 ea af 40 f9     ldr        x10,[sp, #0x158]
        00009908 29 01 0a cb     sub        x9,x9,x10
        0000990c 36 f5 7e d3     lsl        x22,x9,#0x2
        00009910 1f 01 14 6b     cmp        w8,w20
        00009914 17 b1 94 1a     csel       w23,w8,w20,lt
        00009918 fa 03 19 aa     mov        x26,x25
                             LAB_0000991c                                    XREF[1]:     0000993c(j)  
        0000991c 08 03 40 b9     ldr        w8,[x24]=>_gRowPixels                            = ??
        00009920 08 7d 1a 1b     mul        w8,w8,w26
        00009924 80 4b 28 8b     add        x0,x28,w8, UXTW  #0x2
        00009928 e1 1f 80 52     mov        w1,#0xff
        0000992c e2 03 16 aa     mov        x2,x22
        00009930 12 02 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009934 5a 07 00 11     add        w26,w26,#0x1
        00009938 ff 02 1a 6b     cmp        w23,w26
        0000993c 01 ff ff 54     b.ne       LAB_0000991c
                             LAB_00009940                                    XREF[2]:     000098b8(j), 000098f4(j)  
        00009940 fa 03 18 aa     mov        x26,x24
        00009944 55 dd 07 36     tbz        w21,#0x0,LAB_000094ec
        00009948 28 00 00 f0     adrp       x8,0x10000
        0000994c 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00009950 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009954 e9 2b 41 b9     ldr        w9,[sp, #0x128]
        00009958 3f 01 08 6b     cmp        w9,w8
        0000995c 29 b1 88 1a     csel       w9,w9,w8,lt
        00009960 28 00 00 f0     adrp       x8,0x10000
        00009964 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009968 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000996c 7f 03 08 6b     cmp        w27,w8
        00009970 6a b3 88 1a     csel       w10,w27,w8,lt
        00009974 3f 03 0a 6b     cmp        w25,w10
        00009978 ea ab 40 f9     ldr        x10,[sp, #0x150]
        0000997c 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00009980 6a db ff 54     b.ge       LAB_000094ec
        00009984 ea 83 40 f9     ldr        x10,[sp, #0x100]
        00009988 eb cf 40 f9     ldr        x11,[sp, #0x198]
        0000998c 75 01 0a 8b     add        x21,x11,x10
        00009990 ea ab 40 f9     ldr        x10,[sp, #0x150]
        00009994 29 01 0a cb     sub        x9,x9,x10
        00009998 36 f5 7e d3     lsl        x22,x9,#0x2
        0000999c 1f 01 14 6b     cmp        w8,w20
        000099a0 17 b1 94 1a     csel       w23,w8,w20,lt
                             LAB_000099a4                                    XREF[1]:     000099c4(j)  
        000099a4 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        000099a8 08 7d 19 1b     mul        w8,w8,w25
        000099ac a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        000099b0 e1 1f 80 52     mov        w1,#0xff
        000099b4 e2 03 16 aa     mov        x2,x22
        000099b8 f0 01 00 94     bl         _memset                                          void * _memset(void * param_1, i
        000099bc 39 07 00 11     add        w25,w25,#0x1
        000099c0 ff 02 19 6b     cmp        w23,w25
        000099c4 01 ff ff 54     b.ne       LAB_000099a4
        000099c8 c9 fe ff 17     b          LAB_000094ec
                             LAB_000099cc                                    XREF[3]:     00008f10(j), 000093f0(j), 
                                                                                          00009448(j)  
        000099cc ff 97 0a 39     strb       wzr,[sp, #0x2a5]
        000099d0 28 00 80 52     mov        w8,#0x1
        000099d4 2b 00 00 f0     adrp       x11,0x10000
        000099d8 6b 21 40 f9     ldr        x11,[x11, #offset ->_gWidth]                     = 00018028
        000099dc e9 93 4a 39     ldrb       w9,[sp, #0x2a4]
        000099e0 3f 05 00 71     cmp        w9,#0x1
        000099e4 ea b7 40 b9     ldr        w10,[sp, #0xb4]
        000099e8 60 90 fe 54     b.eq       LAB_00006bf4
                             LAB_000099ec                                    XREF[1]:     00006bf0(j)  
        000099ec e9 87 4a 39     ldrb       w9,[sp, #0x2a1]
        000099f0 3f 05 00 71     cmp        w9,#0x1
        000099f4 a1 20 ff 54     b.ne       LAB_00007e08
                             LAB_000099f8                                    XREF[1]:     00007e04(j)  
        000099f8 e8 03 4b 39     ldrb       w8,[sp, #0x2c0]
        000099fc c8 39 00 34     cbz        w8,LAB_0000a134
        00009a00 9f 09 00 71     cmp        w12,#0x2
        00009a04 48 00 80 52     mov        w8,#0x2
        00009a08 97 81 88 1a     csel       w23,w12,w8,hi
        00009a0c 5f c1 00 71     cmp        w10,#0x30
        00009a10 68 55 95 52     mov        w8,#0xaaab
        00009a14 48 55 b5 72     movk       w8,#0xaaaa, LSL #16
        00009a18 e9 a3 41 b9     ldr        w9,[sp, #0x1a0]
        00009a1c 28 7d a8 9b     umull      x8,w9,w8
        00009a20 08 fd 63 d3     lsr        x8,x8,#0x23
        00009a24 08 0d 08 0b     add        w8,w8,w8, LSL #0x3
        00009a28 08 49 00 11     add        w8,w8,#0x12
        00009a2c a9 05 80 52     mov        w9,#0x2d
        00009a30 28 b1 88 1a     csel       w8,w9,w8,lt
        00009a34 e8 c3 00 f9     str        x8,[sp, #0x180]
        00009a38 14 11 00 51     sub        w20,w8,#0x4
        00009a3c 68 01 40 b9     ldr        w8,[x11]=>_gWidth                                = ??
        00009a40 89 0e 17 0b     add        w9,w20,w23, LSL #0x3
        00009a44 29 21 00 11     add        w9,w9,#0x8
        00009a48 2a 00 00 f0     adrp       x10,0x10000
        00009a4c 4a 19 40 f9     ldr        x10,[x10, #offset ->_gHeight]                    = 00018018
        00009a50 4a 01 40 b9     ldr        w10,[x10]=>_gHeight                              = ??
        00009a54 3f 01 0a 6b     cmp        w9,w10
        00009a58 35 b1 8a 1a     csel       w21,w9,w10,lt
        00009a5c 5f 01 14 6b     cmp        w10,w20
        00009a60 ed 02 00 54     b.le       LAB_00009abc
        00009a64 1f 05 00 71     cmp        w8,#0x1
        00009a68 ab 02 00 54     b.lt       LAB_00009abc
        00009a6c f3 03 17 aa     mov        x19,x23
        00009a70 29 00 00 f0     adrp       x9,0x10000
        00009a74 29 15 40 f9     ldr        x9,[x9, #offset ->_gFramebuffer]                 = 00018010
        00009a78 37 01 40 f9     ldr        x23,[x9]=>_gFramebuffer                          = ??
        00009a7c 16 f5 7e d3     lsl        x22,x8,#0x2
                             LAB_00009a80                                    XREF[1]:     00009aa0(j)  
        00009a80 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        00009a84 08 7d 14 1b     mul        w8,w8,w20
        00009a88 e0 4a 28 8b     add        x0,x23,w8, UXTW  #0x2
        00009a8c 21 00 80 52     mov        w1,#0x1
        00009a90 e2 03 16 aa     mov        x2,x22
        00009a94 b9 01 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009a98 94 06 00 11     add        w20,w20,#0x1
        00009a9c bf 02 14 6b     cmp        w21,w20
        00009aa0 01 ff ff 54     b.ne       LAB_00009a80
        00009aa4 e8 03 4b 39     ldrb       w8,[sp, #0x2c0]
        00009aa8 48 30 00 34     cbz        w8,LAB_0000a0b0
        00009aac 28 00 00 f0     adrp       x8,0x10000
        00009ab0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00009ab4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009ab8 f7 03 13 aa     mov        x23,x19
                             LAB_00009abc                                    XREF[2]:     00009a60(j), 00009a68(j)  
        00009abc 08 01 17 0b     add        w8,w8,w23
        00009ac0 e9 06 17 0b     add        w9,w23,w23, LSL #0x1
        00009ac4 29 79 1f 53     lsl        w9,w9,#0x1
        00009ac8 ea 37 40 f9     ldr        x10,[sp, #0x68]
                             LAB_00009acc                                    XREF[1]:     00009ad4(j)  
        00009acc 4b 15 40 38     ldrb       w11,[x10], #0x1
        00009ad0 08 01 09 4b     sub        w8,w8,w9
        00009ad4 cb ff ff 35     cbnz       w11,LAB_00009acc
        00009ad8 08 7d 48 0b     add        w8,w8,w8, LSR #0x1f
        00009adc 09 7d 01 13     asr        w9,w8,#0x1
        00009ae0 e8 7a 1f 53     lsl        w8,w23,#0x1
        00009ae4 e8 f3 00 b9     str        w8,[sp, #0xf0]
        00009ae8 08 01 17 0b     add        w8,w8,w23
        00009aec e8 eb 00 b9     str        w8,[sp, #0xe8]
        00009af0 08 79 1f 53     lsl        w8,w8,#0x1
        00009af4 e8 db 00 b9     str        w8,[sp, #0xd8]
        00009af8 e8 76 1e 53     lsl        w8,w23,#0x2
        00009afc e8 d3 00 b9     str        w8,[sp, #0xd0]
        00009b00 e8 c3 40 f9     ldr        x8,[sp, #0x180]
        00009b04 08 01 17 0b     add        w8,w8,w23
        00009b08 e8 cb 00 b9     str        w8,[sp, #0xc8]
        00009b0c e8 3b 40 f9     ldr        x8,[sp, #0x70]
        00009b10 e8 cf 00 f9     str        x8,[sp, #0x198]
        00009b14 f7 bf 00 f9     str        x23,[sp, #0x178]
        00009b18 08 00 00 14     b          LAB_00009b38
                             LAB_00009b1c                                    XREF[1]:     00009be0(j)  
        00009b1c e9 fb 40 b9     ldr        w9,[sp, #0xf8]
        00009b20 e8 db 40 b9     ldr        w8,[sp, #0xd8]
        00009b24 29 01 08 0b     add        w9,w9,w8
        00009b28 ea cf 40 f9     ldr        x10,[sp, #0x198]
        00009b2c 48 1d 40 38     ldrb       w8,[x10, #0x1]!
        00009b30 ea cf 00 f9     str        x10,[sp, #0x198]
        00009b34 e8 2b 00 34     cbz        w8,LAB_0000a0b0
                             LAB_00009b38                                    XREF[1]:     00009b18(j)  
        00009b38 18 00 80 d2     mov        x24,#0x0
        00009b3c 28 7d a9 0a     bic        w8,w9,w9, ASR #0x1f
        00009b40 e8 bb 00 f9     str        x8,[sp, #0x170]
        00009b44 08 7d 7e d3     ubfiz      x8,x8,#0x2,#0x20
        00009b48 e8 93 00 f9     str        x8,[sp, #0x120]
        00009b4c 2a 01 17 0b     add        w10,w9,w23
        00009b50 e8 f3 40 b9     ldr        w8,[sp, #0xf0]
        00009b54 28 01 08 0b     add        w8,w9,w8
        00009b58 0b 7d a8 0a     bic        w11,w8,w8, ASR #0x1f
        00009b5c eb b7 00 f9     str        x11,[sp, #0x168]
        00009b60 6b 7d 7e d3     ubfiz      x11,x11,#0x2,#0x20
        00009b64 eb 8f 00 f9     str        x11,[sp, #0x118]
        00009b68 08 01 17 0b     add        w8,w8,w23
        00009b6c e8 47 01 b9     str        w8,[sp, #0x144]
        00009b70 e8 eb 40 b9     ldr        w8,[sp, #0xe8]
        00009b74 28 01 08 0b     add        w8,w9,w8
        00009b78 0b 7d a8 0a     bic        w11,w8,w8, ASR #0x1f
        00009b7c eb b3 00 f9     str        x11,[sp, #0x160]
        00009b80 6b 7d 7e d3     ubfiz      x11,x11,#0x2,#0x20
        00009b84 08 01 17 0b     add        w8,w8,w23
        00009b88 e8 3b 01 b9     str        w8,[sp, #0x138]
        00009b8c e9 fb 00 b9     str        w9,[sp, #0xf8]
        00009b90 e8 d3 40 b9     ldr        w8,[sp, #0xd0]
        00009b94 28 01 08 0b     add        w8,w9,w8
        00009b98 09 7d a8 0a     bic        w9,w8,w8, ASR #0x1f
        00009b9c e9 af 00 f9     str        x9,[sp, #0x158]
        00009ba0 29 7d 7e d3     ubfiz      x9,x9,#0x2,#0x20
        00009ba4 e9 af 10 a9     stp        x9,x11,[sp, #0x108]
        00009ba8 08 01 17 0b     add        w8,w8,w23
        00009bac e8 33 01 b9     str        w8,[sp, #0x130]
        00009bb0 48 7d aa 0a     bic        w8,w10,w10, ASR #0x1f
        00009bb4 ea 4b 01 b9     str        w10,[sp, #0x148]
        00009bb8 49 01 17 0b     add        w9,w10,w23
        00009bbc e9 2b 01 b9     str        w9,[sp, #0x128]
        00009bc0 f4 cb 40 b9     ldr        w20,[sp, #0xc8]
        00009bc4 e8 ab 00 f9     str        x8,[sp, #0x150]
        00009bc8 08 7d 7e d3     ubfiz      x8,x8,#0x2,#0x20
        00009bcc e8 83 00 f9     str        x8,[sp, #0x100]
        00009bd0 05 00 00 14     b          LAB_00009be4
                             switchD_00009c14::caseD_3b                      XREF[5]:     00009bf4(j), 00009c14(j), 
                             switchD_00009c14::caseD_3c                                   0000a028(j), 0000a064(j), 
                             switchD_00009c14::caseD_3d                                   0000a0ac(j)  
                             switchD_00009c14::caseD_3e
                             switchD_00009c14::caseD_3f
                             switchD_00009c14::caseD_40
                             switchD_00009c14::caseD_5b
                             switchD_00009c14::caseD_5c
                             switchD_00009c14::caseD_5d
                             switchD_00009c14::caseD_5e
                             switchD_00009c14::caseD_60
                             switchD_00009c14::caseD_61
                             switchD_00009c14::caseD_62
                             switchD_00009c14::caseD_63
                             switchD_00009c14::caseD_64
                             switchD_00009c14::caseD_65
                             switchD_00009c14::caseD_66
                             switchD_00009c14::caseD_67
                             switchD_00009c14::caseD_68
                             switchD_00009c14::caseD_69
                             switchD_00009c14::caseD_6a
                             switchD_00009c14::caseD_6b
                             switchD_00009c14::caseD_6c
                             switchD_00009c14::caseD_6d
                             switchD_00009c14::caseD_6e
                             switchD_00009c14::caseD_6f
                             switchD_00009c14::caseD_70
                             switchD_00009c14::caseD_71
                             switchD_00009c14::caseD_72
                             switchD_00009c14::caseD_73
                             switchD_00009c14::caseD_74
                             switchD_00009c14::caseD_75
                             switchD_00009c14::caseD_76
                             switchD_00009c14::caseD_77
                             switchD_00009c14::caseD_78
                             switchD_00009c14::caseD_79
                             switchD_00009c14::caseD_7a
                             switchD_00009c14::caseD_7c
                             switchD_00009c14::caseD_3a
        00009bd4 18 07 00 91     add        x24,x24,#0x1
        00009bd8 94 02 17 0b     add        w20,w20,w23
        00009bdc 1f 1f 00 f1     cmp        x24,#0x7
        00009be0 e0 f9 ff 54     b.eq       LAB_00009b1c
                             LAB_00009be4                                    XREF[1]:     00009bd0(j)  
        00009be4 e8 cf 40 f9     ldr        x8,[sp, #0x198]
        00009be8 08 01 40 39     ldrb       w8,[x8]
        00009bec 08 c1 00 51     sub        w8,w8,#0x30
        00009bf0 1f 35 01 71     cmp        w8,#0x4d
        00009bf4 08 ff ff 54     b.hi       switchD_00009c14::caseD_3a
        00009bf8 ab ff ff f0     adrp       x11,0x0
        00009bfc 6b 01 19 91     add        x11,x11,#0x640
        00009c00 a9 fe ff 10     adr        x9,0x9bd4
        00009c04 6a 69 68 38     ldrb       w10,[x11, x8, LSL ]=>switchD_00009c14::switchd   = 82h
        00009c08 29 09 0a 8b     add        x9,x9,x10, LSL #0x2
        00009c0c a8 ff ff f0     adrp       x8,0x0
        00009c10 08 49 26 91     add        x8,x8,#0x992
                             switchD_00009c14::switchD
        00009c14 20 01 1f d6     br         x9
                             switchD_00009c14::caseD_31                      XREF[1]:     00009c14(j)  
        00009c18 a8 ff ff f0     adrp       x8,0x0
        00009c1c 08 65 26 91     add        x8,x8,#0x999
        00009c20 6f 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_57                      XREF[1]:     00009c14(j)  
        00009c24 a8 ff ff f0     adrp       x8,0x0
        00009c28 08 c9 29 91     add        x8,x8,#0xa72
        00009c2c 6c 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_7d                      XREF[1]:     00009c14(j)  
        00009c30 a8 ff ff f0     adrp       x8,0x0
        00009c34 08 71 2a 91     add        x8,x8,#0xa9c
        00009c38 69 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_5f                      XREF[1]:     00009c14(j)  
        00009c3c a8 ff ff f0     adrp       x8,0x0
        00009c40 08 39 2a 91     add        x8,x8,#0xa8e
        00009c44 66 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_49                      XREF[1]:     00009c14(j)  
        00009c48 a8 ff ff f0     adrp       x8,0x0
        00009c4c 08 41 28 91     add        x8,x8,#0xa10
        00009c50 63 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_4c                      XREF[1]:     00009c14(j)  
        00009c54 a8 ff ff f0     adrp       x8,0x0
        00009c58 08 95 28 91     add        x8,x8,#0xa25
        00009c5c 60 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_44                      XREF[1]:     00009c14(j)  
        00009c60 a8 ff ff f0     adrp       x8,0x0
        00009c64 08 b5 27 91     add        x8,x8,#0x9ed
        00009c68 5d 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_50                      XREF[1]:     00009c14(j)  
        00009c6c a8 ff ff f0     adrp       x8,0x0
        00009c70 08 05 29 91     add        x8,x8,#0xa41
        00009c74 5a 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_58                      XREF[1]:     00009c14(j)  
        00009c78 a8 ff ff f0     adrp       x8,0x0
        00009c7c 08 e5 29 91     add        x8,x8,#0xa79
        00009c80 57 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_38                      XREF[1]:     00009c14(j)  
        00009c84 a8 ff ff f0     adrp       x8,0x0
        00009c88 08 29 27 91     add        x8,x8,#0x9ca
        00009c8c 54 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_4e                      XREF[1]:     00009c14(j)  
        00009c90 a8 ff ff f0     adrp       x8,0x0
        00009c94 08 cd 28 91     add        x8,x8,#0xa33
        00009c98 51 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_41                      XREF[1]:     00009c14(j)  
        00009c9c a8 ff ff f0     adrp       x8,0x0
        00009ca0 08 61 27 91     add        x8,x8,#0x9d8
        00009ca4 4e 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_53                      XREF[1]:     00009c14(j)  
        00009ca8 a8 ff ff f0     adrp       x8,0x0
        00009cac 08 59 29 91     add        x8,x8,#0xa56
        00009cb0 4b 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_4d                      XREF[1]:     00009c14(j)  
        00009cb4 a8 ff ff f0     adrp       x8,0x0
        00009cb8 08 b1 28 91     add        x8,x8,#0xa2c
        00009cbc 48 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_43                      XREF[1]:     00009c14(j)  
        00009cc0 a8 ff ff f0     adrp       x8,0x0
        00009cc4 08 99 27 91     add        x8,x8,#0x9e6
        00009cc8 45 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_4a                      XREF[1]:     00009c14(j)  
        00009ccc a8 ff ff f0     adrp       x8,0x0
        00009cd0 08 5d 28 91     add        x8,x8,#0xa17
        00009cd4 42 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_54                      XREF[1]:     00009c14(j)  
        00009cd8 a8 ff ff f0     adrp       x8,0x0
        00009cdc 08 75 29 91     add        x8,x8,#0xa5d
        00009ce0 3f 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_56                      XREF[1]:     00009c14(j)  
        00009ce4 a8 ff ff f0     adrp       x8,0x0
        00009ce8 08 ad 29 91     add        x8,x8,#0xa6b
        00009cec 3c 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_32                      XREF[1]:     00009c14(j)  
        00009cf0 a8 ff ff f0     adrp       x8,0x0
        00009cf4 08 81 26 91     add        x8,x8,#0x9a0
        00009cf8 39 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_34                      XREF[1]:     00009c14(j)  
        00009cfc a8 ff ff f0     adrp       x8,0x0
        00009d00 08 b9 26 91     add        x8,x8,#0x9ae
        00009d04 36 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_42                      XREF[1]:     00009c14(j)  
        00009d08 a8 ff ff f0     adrp       x8,0x0
        00009d0c 08 7d 27 91     add        x8,x8,#0x9df
        00009d10 33 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_35                      XREF[1]:     00009c14(j)  
        00009d14 a8 ff ff f0     adrp       x8,0x0
        00009d18 08 d5 26 91     add        x8,x8,#0x9b5
        00009d1c 30 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_33                      XREF[1]:     00009c14(j)  
        00009d20 a8 ff ff f0     adrp       x8,0x0
        00009d24 08 9d 26 91     add        x8,x8,#0x9a7
        00009d28 2d 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_4f                      XREF[1]:     00009c14(j)  
        00009d2c a8 ff ff f0     adrp       x8,0x0
        00009d30 08 e9 28 91     add        x8,x8,#0xa3a
        00009d34 2a 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_7b                      XREF[1]:     00009c14(j)  
        00009d38 a8 ff ff f0     adrp       x8,0x0
        00009d3c 08 55 2a 91     add        x8,x8,#0xa95
        00009d40 27 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_45                      XREF[1]:     00009c14(j)  
        00009d44 a8 ff ff f0     adrp       x8,0x0
        00009d48 08 d1 27 91     add        x8,x8,#0x9f4
        00009d4c 24 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_46                      XREF[1]:     00009c14(j)  
        00009d50 a8 ff ff f0     adrp       x8,0x0
        00009d54 08 ed 27 91     add        x8,x8,#0x9fb
        00009d58 21 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_36                      XREF[1]:     00009c14(j)  
        00009d5c a8 ff ff f0     adrp       x8,0x0
        00009d60 08 f1 26 91     add        x8,x8,#0x9bc
        00009d64 1e 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_37                      XREF[1]:     00009c14(j)  
        00009d68 a8 ff ff f0     adrp       x8,0x0
        00009d6c 08 0d 27 91     add        x8,x8,#0x9c3
        00009d70 1b 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_55                      XREF[1]:     00009c14(j)  
        00009d74 a8 ff ff f0     adrp       x8,0x0
        00009d78 08 91 29 91     add        x8,x8,#0xa64
        00009d7c 18 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_39                      XREF[1]:     00009c14(j)  
        00009d80 a8 ff ff f0     adrp       x8,0x0
        00009d84 08 45 27 91     add        x8,x8,#0x9d1
        00009d88 15 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_48                      XREF[1]:     00009c14(j)  
        00009d8c a8 ff ff f0     adrp       x8,0x0
        00009d90 08 25 28 91     add        x8,x8,#0xa09
        00009d94 12 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_59                      XREF[1]:     00009c14(j)  
        00009d98 a8 ff ff f0     adrp       x8,0x0
        00009d9c 08 01 2a 91     add        x8,x8,#0xa80
        00009da0 0f 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_47                      XREF[1]:     00009c14(j)  
        00009da4 a8 ff ff f0     adrp       x8,0x0
        00009da8 08 09 28 91     add        x8,x8,#0xa02
        00009dac 0c 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_4b                      XREF[1]:     00009c14(j)  
        00009db0 a8 ff ff f0     adrp       x8,0x0
        00009db4 08 79 28 91     add        x8,x8,#0xa1e
        00009db8 09 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_52                      XREF[1]:     00009c14(j)  
        00009dbc a8 ff ff f0     adrp       x8,0x0
        00009dc0 08 3d 29 91     add        x8,x8,#0xa4f
        00009dc4 06 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_51                      XREF[1]:     00009c14(j)  
        00009dc8 a8 ff ff f0     adrp       x8,0x0
        00009dcc 08 21 29 91     add        x8,x8,#0xa48
        00009dd0 03 00 00 14     b          switchD_00009c14::caseD_30
                             switchD_00009c14::caseD_5a                      XREF[1]:     00009c14(j)  
        00009dd4 a8 ff ff f0     adrp       x8,0x0
        00009dd8 08 1d 2a 91     add        x8,x8,#0xa87
                             switchD_00009c14::caseD_30                      XREF[20]:    00009c14(j), 00009c20(j), 
                                                                                          00009c2c(j), 00009c38(j), 
                                                                                          00009c44(j), 00009c50(j), 
                                                                                          00009c5c(j), 00009c68(j), 
                                                                                          00009c74(j), 00009c80(j), 
                                                                                          00009c8c(j), 00009c98(j), 
                                                                                          00009ca4(j), 00009cb0(j), 
                                                                                          00009cbc(j), 00009cc8(j), 
                                                                                          00009cd4(j), 00009ce0(j), 
                                                                                          00009cec(j), 00009cf8(j), [more]
        00009ddc e9 c3 40 f9     ldr        x9,[sp, #0x180]
        00009de0 1b 27 17 9b     madd       x27,x24,x23,x9
        00009de4 1c 69 78 38     ldrb       w28,[x8, x24, LSL ]=>DAT_00000a9c                = 04h
                                                                                             = 01h
                                                                                             = 0Ah
                                                                                             = 10h
                                                                                             = 02h
                                                                                             = 11h
        00009de8 79 03 17 8b     add        x25,x27,x23
        00009dec 28 00 00 f0     adrp       x8,0x10000
        00009df0 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        00009df4 08 01 40 f9     ldr        x8,[x8]=>_gFramebuffer                           = ??
        00009df8 e8 d3 00 f9     str        x8,[sp, #0x1a0]
        00009dfc f7 03 1a aa     mov        x23,x26
        00009e00 5c 04 20 36     tbz        w28,#0x4,LAB_00009e88
        00009e04 28 00 00 f0     adrp       x8,0x10000
        00009e08 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00009e0c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009e10 e9 4b 41 b9     ldr        w9,[sp, #0x148]
        00009e14 3f 01 08 6b     cmp        w9,w8
        00009e18 29 b1 88 1a     csel       w9,w9,w8,lt
        00009e1c 28 00 00 f0     adrp       x8,0x10000
        00009e20 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009e24 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00009e28 3f 03 08 6b     cmp        w25,w8
        00009e2c 2a b3 88 1a     csel       w10,w25,w8,lt
        00009e30 7f c3 2a eb     cmp        x27,w10, SXTW 
        00009e34 ea bb 40 f9     ldr        x10,[sp, #0x170]
        00009e38 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00009e3c 6a 02 00 54     b.ge       LAB_00009e88
        00009e40 ea 93 40 f9     ldr        x10,[sp, #0x120]
        00009e44 eb d3 40 f9     ldr        x11,[sp, #0x1a0]
        00009e48 75 01 0a 8b     add        x21,x11,x10
        00009e4c ea bb 40 f9     ldr        x10,[sp, #0x170]
        00009e50 29 01 0a cb     sub        x9,x9,x10
        00009e54 36 f5 7e d3     lsl        x22,x9,#0x2
        00009e58 1f 01 14 6b     cmp        w8,w20
        00009e5c 13 b1 94 1a     csel       w19,w8,w20,lt
        00009e60 fa 03 1b aa     mov        x26,x27
                             LAB_00009e64                                    XREF[1]:     00009e84(j)  
        00009e64 e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        00009e68 08 7d 1a 1b     mul        w8,w8,w26
        00009e6c a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00009e70 e1 1f 80 52     mov        w1,#0xff
        00009e74 e2 03 16 aa     mov        x2,x22
        00009e78 c0 00 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009e7c 5a 07 00 11     add        w26,w26,#0x1
        00009e80 7f 02 1a 6b     cmp        w19,w26
        00009e84 01 ff ff 54     b.ne       LAB_00009e64
                             LAB_00009e88                                    XREF[2]:     00009e00(j), 00009e3c(j)  
        00009e88 5c 04 18 36     tbz        w28,#0x3,LAB_00009f10
        00009e8c 28 00 00 f0     adrp       x8,0x10000
        00009e90 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00009e94 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009e98 e9 2b 41 b9     ldr        w9,[sp, #0x128]
        00009e9c 3f 01 08 6b     cmp        w9,w8
        00009ea0 29 b1 88 1a     csel       w9,w9,w8,lt
        00009ea4 28 00 00 f0     adrp       x8,0x10000
        00009ea8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009eac 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00009eb0 3f 03 08 6b     cmp        w25,w8
        00009eb4 2a b3 88 1a     csel       w10,w25,w8,lt
        00009eb8 7f c3 2a eb     cmp        x27,w10, SXTW 
        00009ebc ea ab 40 f9     ldr        x10,[sp, #0x150]
        00009ec0 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00009ec4 6a 02 00 54     b.ge       LAB_00009f10
        00009ec8 ea 83 40 f9     ldr        x10,[sp, #0x100]
        00009ecc eb d3 40 f9     ldr        x11,[sp, #0x1a0]
        00009ed0 75 01 0a 8b     add        x21,x11,x10
        00009ed4 ea ab 40 f9     ldr        x10,[sp, #0x150]
        00009ed8 29 01 0a cb     sub        x9,x9,x10
        00009edc 36 f5 7e d3     lsl        x22,x9,#0x2
        00009ee0 1f 01 14 6b     cmp        w8,w20
        00009ee4 13 b1 94 1a     csel       w19,w8,w20,lt
        00009ee8 fa 03 1b aa     mov        x26,x27
                             LAB_00009eec                                    XREF[1]:     00009f0c(j)  
        00009eec e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        00009ef0 08 7d 1a 1b     mul        w8,w8,w26
        00009ef4 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00009ef8 e1 1f 80 52     mov        w1,#0xff
        00009efc e2 03 16 aa     mov        x2,x22
        00009f00 9e 00 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009f04 5a 07 00 11     add        w26,w26,#0x1
        00009f08 7f 02 1a 6b     cmp        w19,w26
        00009f0c 01 ff ff 54     b.ne       LAB_00009eec
                             LAB_00009f10                                    XREF[2]:     00009e88(j), 00009ec4(j)  
        00009f10 5c 04 10 36     tbz        w28,#0x2,LAB_00009f98
        00009f14 28 00 00 f0     adrp       x8,0x10000
        00009f18 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00009f1c 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009f20 e9 47 41 b9     ldr        w9,[sp, #0x144]
        00009f24 3f 01 08 6b     cmp        w9,w8
        00009f28 29 b1 88 1a     csel       w9,w9,w8,lt
        00009f2c 28 00 00 f0     adrp       x8,0x10000
        00009f30 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009f34 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00009f38 3f 03 08 6b     cmp        w25,w8
        00009f3c 2a b3 88 1a     csel       w10,w25,w8,lt
        00009f40 7f c3 2a eb     cmp        x27,w10, SXTW 
        00009f44 ea b7 40 f9     ldr        x10,[sp, #0x168]
        00009f48 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00009f4c 6a 02 00 54     b.ge       LAB_00009f98
        00009f50 ea 8f 40 f9     ldr        x10,[sp, #0x118]
        00009f54 eb d3 40 f9     ldr        x11,[sp, #0x1a0]
        00009f58 75 01 0a 8b     add        x21,x11,x10
        00009f5c ea b7 40 f9     ldr        x10,[sp, #0x168]
        00009f60 29 01 0a cb     sub        x9,x9,x10
        00009f64 36 f5 7e d3     lsl        x22,x9,#0x2
        00009f68 1f 01 14 6b     cmp        w8,w20
        00009f6c 13 b1 94 1a     csel       w19,w8,w20,lt
        00009f70 fa 03 1b aa     mov        x26,x27
                             LAB_00009f74                                    XREF[1]:     00009f94(j)  
        00009f74 e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        00009f78 08 7d 1a 1b     mul        w8,w8,w26
        00009f7c a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        00009f80 e1 1f 80 52     mov        w1,#0xff
        00009f84 e2 03 16 aa     mov        x2,x22
        00009f88 7c 00 00 94     bl         _memset                                          void * _memset(void * param_1, i
        00009f8c 5a 07 00 11     add        w26,w26,#0x1
        00009f90 7f 02 1a 6b     cmp        w19,w26
        00009f94 01 ff ff 54     b.ne       LAB_00009f74
                             LAB_00009f98                                    XREF[2]:     00009f10(j), 00009f4c(j)  
        00009f98 5c 04 08 36     tbz        w28,#0x1,LAB_0000a020
        00009f9c 28 00 00 f0     adrp       x8,0x10000
        00009fa0 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        00009fa4 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        00009fa8 e9 3b 41 b9     ldr        w9,[sp, #0x138]
        00009fac 3f 01 08 6b     cmp        w9,w8
        00009fb0 29 b1 88 1a     csel       w9,w9,w8,lt
        00009fb4 28 00 00 f0     adrp       x8,0x10000
        00009fb8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        00009fbc 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        00009fc0 3f 03 08 6b     cmp        w25,w8
        00009fc4 2a b3 88 1a     csel       w10,w25,w8,lt
        00009fc8 7f c3 2a eb     cmp        x27,w10, SXTW 
        00009fcc ea b3 40 f9     ldr        x10,[sp, #0x160]
        00009fd0 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        00009fd4 6a 02 00 54     b.ge       LAB_0000a020
        00009fd8 ea 8b 40 f9     ldr        x10,[sp, #0x110]
        00009fdc eb d3 40 f9     ldr        x11,[sp, #0x1a0]
        00009fe0 75 01 0a 8b     add        x21,x11,x10
        00009fe4 ea b3 40 f9     ldr        x10,[sp, #0x160]
        00009fe8 29 01 0a cb     sub        x9,x9,x10
        00009fec 36 f5 7e d3     lsl        x22,x9,#0x2
        00009ff0 1f 01 14 6b     cmp        w8,w20
        00009ff4 13 b1 94 1a     csel       w19,w8,w20,lt
        00009ff8 fa 03 1b aa     mov        x26,x27
                             LAB_00009ffc                                    XREF[1]:     0000a01c(j)  
        00009ffc e8 02 40 b9     ldr        w8,[x23]=>_gRowPixels                            = ??
        0000a000 08 7d 1a 1b     mul        w8,w8,w26
        0000a004 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        0000a008 e1 1f 80 52     mov        w1,#0xff
        0000a00c e2 03 16 aa     mov        x2,x22
        0000a010 5a 00 00 94     bl         _memset                                          void * _memset(void * param_1, i
        0000a014 5a 07 00 11     add        w26,w26,#0x1
        0000a018 7f 02 1a 6b     cmp        w19,w26
        0000a01c 01 ff ff 54     b.ne       LAB_00009ffc
                             LAB_0000a020                                    XREF[2]:     00009f98(j), 00009fd4(j)  
        0000a020 fa 03 17 aa     mov        x26,x23
        0000a024 f7 bf 40 f9     ldr        x23,[sp, #0x178]
        0000a028 7c dd 07 36     tbz        w28,#0x0,switchD_00009c14::caseD_3a
        0000a02c 28 00 00 d0     adrp       x8,0x10000
        0000a030 08 21 40 f9     ldr        x8,[x8, #offset ->_gWidth]                       = 00018028
        0000a034 08 01 40 b9     ldr        w8,[x8]=>_gWidth                                 = ??
        0000a038 e9 33 41 b9     ldr        w9,[sp, #0x130]
        0000a03c 3f 01 08 6b     cmp        w9,w8
        0000a040 29 b1 88 1a     csel       w9,w9,w8,lt
        0000a044 28 00 00 d0     adrp       x8,0x10000
        0000a048 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        0000a04c 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000a050 3f 03 08 6b     cmp        w25,w8
        0000a054 2a b3 88 1a     csel       w10,w25,w8,lt
        0000a058 7f c3 2a eb     cmp        x27,w10, SXTW 
        0000a05c ea af 40 f9     ldr        x10,[sp, #0x158]
        0000a060 40 b1 49 7a     ccmp       w10,w9,#0x0,lt
        0000a064 8a db ff 54     b.ge       switchD_00009c14::caseD_3a
        0000a068 ea 87 40 f9     ldr        x10,[sp, #0x108]
        0000a06c eb d3 40 f9     ldr        x11,[sp, #0x1a0]
        0000a070 75 01 0a 8b     add        x21,x11,x10
        0000a074 ea af 40 f9     ldr        x10,[sp, #0x158]
        0000a078 29 01 0a cb     sub        x9,x9,x10
        0000a07c 36 f5 7e d3     lsl        x22,x9,#0x2
        0000a080 1f 01 14 6b     cmp        w8,w20
        0000a084 13 b1 94 1a     csel       w19,w8,w20,lt
                             LAB_0000a088                                    XREF[1]:     0000a0a8(j)  
        0000a088 48 03 40 b9     ldr        w8,[x26]=>_gRowPixels                            = ??
        0000a08c 08 7d 1b 1b     mul        w8,w8,w27
        0000a090 a0 4a 28 8b     add        x0,x21,w8, UXTW  #0x2
        0000a094 e1 1f 80 52     mov        w1,#0xff
        0000a098 e2 03 16 aa     mov        x2,x22
        0000a09c 37 00 00 94     bl         _memset                                          void * _memset(void * param_1, i
        0000a0a0 7b 07 00 11     add        w27,w27,#0x1
        0000a0a4 7f 02 1b 6b     cmp        w19,w27
        0000a0a8 01 ff ff 54     b.ne       LAB_0000a088
        0000a0ac ca fe ff 17     b          switchD_00009c14::caseD_3a
                             LAB_0000a0b0                                    XREF[2]:     00009aa8(j), 00009b34(j)  
        0000a0b0 28 00 80 52     mov        w8,#0x1
        0000a0b4 ec cb 40 f9     ldr        x12,[sp, #0x190]
        0000a0b8 e9 83 4a 39     ldrb       w9,[sp, #0x2a0]
        0000a0bc 3f 05 00 71     cmp        w9,#0x1
        0000a0c0 a0 ea fe 54     b.eq       LAB_00007e14
                             LAB_0000a0c4                                    XREF[2]:     00007e10(j), 0000a144(j)  
        0000a0c4 68 01 00 34     cbz        w8,LAB_0000a0f0
                             LAB_0000a0c8                                    XREF[1]:     00007ea8(j)  
        0000a0c8 28 00 00 d0     adrp       x8,0x10000
        0000a0cc 08 15 40 f9     ldr        x8,[x8, #offset ->_gFramebuffer]                 = 00018010
        0000a0d0 00 01 40 f9     ldr        x0,[x8]=>_gFramebuffer                           = ??
        0000a0d4 28 00 00 d0     adrp       x8,0x10000
        0000a0d8 08 19 40 f9     ldr        x8,[x8, #offset ->_gHeight]                      = 00018018
        0000a0dc 08 01 40 b9     ldr        w8,[x8]=>_gHeight                                = ??
        0000a0e0 49 03 40 b9     ldr        w9,[x26]=>_gRowPixels                            = ??
        0000a0e4 28 7d 08 1b     mul        w8,w9,w8
        0000a0e8 01 7d 7e d3     ubfiz      x1,x8,#0x2,#0x20
        0000a0ec 17 00 00 94     bl         _cache_clean_and_invalidate                      undefined _cache_clean_and_inval
                             LAB_0000a0f0                                    XREF[1]:     0000a0c4(j)  
        0000a0f0 1f 00 00 94     bl         _get_ticks                                       undefined _get_ticks()
        0000a0f4 e8 53 40 f9     ldr        x8,[sp, #0xa0]
        0000a0f8 08 00 08 cb     sub        x8,x0,x8
        0000a0fc e9 6b 9c 52     mov        w9,#0xe35f
        0000a100 c9 02 a0 72     movk       w9,#0x16, LSL #16
        0000a104 1f 01 09 eb     cmp        x8,x9
        0000a108 8c 15 fd 54     b.gt       LAB_000043b8
        0000a10c e9 f3 00 b2     orr        x9,xzr,#0x5555555555555555
        0000a110 a9 aa fa f2     movk       x9,#0xd555, LSL #48
        0000a114 08 7d 49 9b     smulh      x8,x8,x9
        0000a118 09 fd 7f d3     lsr        x9,x8,#0x3f
        0000a11c 08 fd 42 d3     lsr        x8,x8,#0x2
        0000a120 08 01 09 0b     add        w8,w8,w9
        0000a124 89 84 9e 52     mov        w9,#0xf424
        0000a128 00 01 09 0b     add        w0,w8,w9
        0000a12c 16 00 00 94     bl         _spin                                            undefined _spin()
        0000a130 a2 e8 ff 17     b          LAB_000043b8
                             LAB_0000a134                                    XREF[1]:     000099fc(j)  
        0000a134 28 00 80 52     mov        w8,#0x1
        0000a138 e9 83 4a 39     ldrb       w9,[sp, #0x2a0]
        0000a13c 3f 05 00 71     cmp        w9,#0x1
        0000a140 a0 e6 fe 54     b.eq       LAB_00007e14
        0000a144 e0 ff ff 17     b          LAB_0000a0c4
                             //
                             // __stubs
                             // __TEXT_EXEC
                             // ram:0000a148-ram:0000a1b3
                             //
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _cache_clean_and_invalidate()
                               Thunked-Function: <EXTERNAL>::_cache_clea
             undefined         <UNASSIGNED>   <RETURN>
                             _cache_clean_and_invalidate                     XREF[3]:     0000a0ec(c), 0000a150(j), 
                                                                                          00010008(*)  
        0000a148 30 00 00 d0     adrp       x16,0x10000
        0000a14c 10 06 40 f9     ldr        x16,[x16, #offset ->_cache_clean_and_invalidate] = 0000a148
        0000a150 00 02 1f d6     br         x16=>_cache_clean_and_invalidate
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _command_register()
                               Thunked-Function: <EXTERNAL>::_command_re
             undefined         <UNASSIGNED>   <RETURN>
                             _command_register                               XREF[3]:     _module_entry:00004018(c), 
                                                                                          0000a15c(j), 00010010(*)  
        0000a154 30 00 00 d0     adrp       x16,0x10000
        0000a158 10 0a 40 f9     ldr        x16,[x16, #offset ->_command_register]           = 0000a154
        0000a15c 00 02 1f d6     br         x16=>_command_register
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _dt_prop()
                               Thunked-Function: <EXTERNAL>::_dt_prop
             undefined         <UNASSIGNED>   <RETURN>
                             _dt_prop                                        XREF[3]:     0000405c(c), 0000a168(j), 
                                                                                          00010018(*)  
        0000a160 30 00 00 d0     adrp       x16,0x10000
        0000a164 10 0e 40 f9     ldr        x16,[x16, #offset ->_dt_prop]                    = 0000a160
        0000a168 00 02 1f d6     br         x16=>_dt_prop
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _get_ticks()
                               Thunked-Function: <EXTERNAL>::_get_ticks
             undefined         <UNASSIGNED>   <RETURN>
                             _get_ticks                                      XREF[5]:     000042f0(c), 000043b8(c), 
                                                                                          0000a0f0(c), 0000a174(j), 
                                                                                          00010048(*)  
        0000a16c 30 00 00 d0     adrp       x16,0x10000
        0000a170 10 26 40 f9     ldr        x16,[x16, #offset ->_get_ticks]                  = 0000a16c
        0000a174 00 02 1f d6     br         x16=>_get_ticks
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk void * _memset(void * param_1, int param_2, size_t
                               Thunked-Function: <EXTERNAL>::_memset
             void *            x0:8           <RETURN>
             void *            x0:8           param_1
             int               w1:4           param_2
             size_t            x2:8           param_3
                             _memset                                         XREF[20]:    00006da4(c), 000075d4(c), 
                                                                                          00007680(c), 0000772c(c), 
                                                                                          000077d0(c), 00008464(c), 
                                                                                          000084dc(c), 0000854c(c), 
                                                                                          000085c8(c), 00008994(c), 
                                                                                          00008a18(c), 00008a98(c), 
                                                                                          00008b18(c), 00008b94(c), 
                                                                                          00008c8c(c), 00008dd0(c), 
                                                                                          00008e94(c), 00009124(c), 
                                                                                          00009204(c), 0000a180(j), [more]
        0000a178 30 00 00 d0     adrp       x16,0x10000
        0000a17c 10 2a 40 f9     ldr        x16,[x16, #offset ->_memset]                     = 0000a178
        0000a180 00 02 1f d6     br         x16=>_memset
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _spin()
                               Thunked-Function: <EXTERNAL>::_spin
             undefined         <UNASSIGNED>   <RETURN>
                             _spin                                           XREF[3]:     0000a12c(c), 0000a18c(j), 
                                                                                          00010058(*)  
        0000a184 30 00 00 d0     adrp       x16,0x10000
        0000a188 10 2e 40 f9     ldr        x16,[x16, #offset ->_spin]                       = 0000a184
        0000a18c 00 02 1f d6     br         x16=>_spin
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk int _strcmp(char * param_1, char * param_2)
                               Thunked-Function: <EXTERNAL>::_strcmp
             int               w0:4           <RETURN>
             char *            x0:8           param_1
             char *            x1:8           param_2
                             _strcmp                                         XREF[14]:    00004070(c), 00004084(c), 
                                                                                          00004098(c), 000040ac(c), 
                                                                                          000040c0(c), 000040d4(c), 
                                                                                          000040e8(c), 000040fc(c), 
                                                                                          00004110(c), 00004124(c), 
                                                                                          00004138(c), 0000414c(c), 
                                                                                          0000a198(j), 00010060(*)  
        0000a190 30 00 00 d0     adrp       x16,0x10000
        0000a194 10 32 40 f9     ldr        x16,[x16, #offset ->_strcmp]                     = 0000a190
        0000a198 00 02 1f d6     br         x16=>_strcmp
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _xnu_header()
                               Thunked-Function: <EXTERNAL>::_xnu_header
             undefined         <UNASSIGNED>   <RETURN>
                             _xnu_header                                     XREF[3]:     00005bc8(c), 0000a1a4(j), 
                                                                                          00010068(*)  
        0000a19c 30 00 00 d0     adrp       x16,0x10000
        0000a1a0 10 36 40 f9     ldr        x16,[x16, #offset ->_xnu_header]                 = 0000a19c
        0000a1a4 00 02 1f d6     br         x16=>_xnu_header
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _xnu_pf_section()
                               Thunked-Function: <EXTERNAL>::_xnu_pf_sec
             undefined         <UNASSIGNED>   <RETURN>
                             _xnu_pf_section                                 XREF[3]:     00005bf4(c), 0000a1b0(j), 
                                                                                          00010070(*)  
        0000a1a8 30 00 00 d0     adrp       x16,0x10000
        0000a1ac 10 3a 40 f9     ldr        x16,[x16, #offset ->_xnu_pf_section]             = 0000a1a8
        0000a1b0 00 02 1f d6     br         x16=>_xnu_pf_section