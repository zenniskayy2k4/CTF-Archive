
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403ff8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403ff8)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403f88)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403ff0)
            (FUN_004017ca,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00401120

void FUN_00401120(void)

{
  return;
}


// Function: FUN_00401130

/* WARNING: Removing unreachable block (ram,0x0040113d) */
/* WARNING: Removing unreachable block (ram,0x00401147) */

void FUN_00401130(void)

{
  return;
}


// Function: FUN_00401160

/* WARNING: Removing unreachable block (ram,0x0040117f) */
/* WARNING: Removing unreachable block (ram,0x00401189) */

void FUN_00401160(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00404168 == '\0') {
    FUN_00401130();
    DAT_00404168 = 1;
    return;
  }
  return;
}


// Function: FUN_004011d6

void FUN_004011d6(void)

{
  long lVar1;
  int iVar2;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  iVar2 = prctl(0x26,1,0,0,0);
  if (iVar2 != 0) {
                    /* WARNING: Subroutine does not return */
    _exit(1);
  }
  iVar2 = prctl(0x16,2,&DAT_00404130);
  if (iVar2 != 0) {
                    /* WARNING: Subroutine does not return */
    _exit(1);
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00401262

void FUN_00401262(void)

{
  long lVar1;
  void *__ptr;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  __ptr = malloc(0x20);
  if (__ptr != (void *)0x0) {
    free(__ptr);
  }
  FUN_004011d6();
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00401310

void FUN_00401310(long param_1)

{
  byte bVar1;
  ushort uVar2;
  long lVar3;
  void *pvVar4;
  long in_FS_OFFSET;
  
  lVar3 = *(long *)(in_FS_OFFSET + 0x28);
  bVar1 = *(byte *)(param_1 + 1);
  uVar2 = *(ushort *)(param_1 + 2);
  if (((uVar2 < 0x410) || (0x500 < uVar2)) || (0x10 < bVar1)) {
    puts("ERROR");
                    /* WARNING: Subroutine does not return */
    _exit(0);
  }
  pvVar4 = calloc(1,(ulong)uVar2);
  *(void **)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8) = pvVar4;
  if (*(long *)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8) == 0) {
    puts("ERROR");
                    /* WARNING: Subroutine does not return */
    _exit(0);
  }
  *(ulong *)(&DAT_00404220 + (long)(int)(uint)bVar1 * 8) = (ulong)uVar2;
  if (lVar3 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00401410

void FUN_00401410(long param_1)

{
  byte bVar1;
  long lVar2;
  long in_FS_OFFSET;
  
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  bVar1 = *(byte *)(param_1 + 1);
  if ((bVar1 < 0x11) && (*(long *)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8) != 0)) {
    free(*(void **)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8));
    if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return;
  }
  puts("Invalid idx");
                    /* WARNING: Subroutine does not return */
  _exit(0);
}


// Function: FUN_004014ab

void FUN_004014ab(long param_1)

{
  byte bVar1;
  long lVar2;
  long in_FS_OFFSET;
  
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  bVar1 = *(byte *)(param_1 + 1);
  if ((bVar1 < 0x11) && (*(long *)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8) != 0)) {
    puts(*(char **)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8));
    if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return;
  }
  puts("Invalid idx");
                    /* WARNING: Subroutine does not return */
  _exit(0);
}


// Function: FUN_00401546

void FUN_00401546(long param_1)

{
  byte bVar1;
  long lVar2;
  long in_FS_OFFSET;
  ushort local_12;
  
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  bVar1 = *(byte *)(param_1 + 1);
  local_12 = *(ushort *)(param_1 + 2);
  if ((0x10 < bVar1) || (*(long *)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8) == 0)) {
    puts("Invalid idx");
                    /* WARNING: Subroutine does not return */
    _exit(0);
  }
  if (*(ulong *)(&DAT_00404220 + (long)(int)(uint)bVar1 * 8) < (ulong)local_12) {
    local_12 = (ushort)*(undefined8 *)(&DAT_00404220 + (long)(int)(uint)bVar1 * 8);
  }
  memcpy(*(void **)(&DAT_00404180 + (long)(int)(uint)bVar1 * 8),(void *)(param_1 + 4),
         (ulong)local_12);
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_0040163b

void FUN_0040163b(void)

{
  long lVar1;
  long *in_FS_OFFSET;
  
  lVar1 = in_FS_OFFSET[5];
  printf("diag:%#lx\n",*in_FS_OFFSET + 0x30);
  if (lVar1 != in_FS_OFFSET[5]) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00401695

void FUN_00401695(byte *param_1)

{
  long lVar1;
  long in_FS_OFFSET;
  byte *local_18;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  local_18 = param_1;
  do {
    switch(*local_18 & 0xf) {
    default:
      puts("Invalid opcode");
      local_18 = local_18 + 1;
      break;
    case 1:
      FUN_00401310(local_18);
      local_18 = local_18 + 4;
      puts("Malloc Done");
      break;
    case 2:
      FUN_00401410(local_18);
      local_18 = local_18 + 2;
      puts("Del Done");
      break;
    case 3:
      FUN_004014ab(local_18);
      local_18 = local_18 + 2;
      puts("Show Done");
      break;
    case 4:
      FUN_00401546(local_18);
      local_18 = local_18 + (int)(*(ushort *)(local_18 + 2) + 4);
      puts("Edit Done");
      break;
    case 5:
      if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return;
    case 6:
      FUN_0040163b();
      local_18 = local_18 + 1;
    }
  } while( true );
}


// Function: FUN_004017ca

void FUN_004017ca(void)

{
  void *__s;
  ssize_t sVar1;
  
  FUN_00401262();
  while( true ) {
    puts("Pls input the opcode");
    __s = malloc(0x2000);
    if (__s == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      _exit(0);
    }
    memset(__s,0,0x2000);
    sVar1 = read(0,__s,0x500);
    if (sVar1 < 1) break;
    FUN_00401695(__s);
    free(__s);
  }
  free(__s);
                    /* WARNING: Subroutine does not return */
  _exit(0);
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}



                             //
                             // .text
                             // SHT_PROGBITS  [0x4010f0 - 0x40187d]
                             // ram:004010f0-ram:0040187d
                             //
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined processEntry entry()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     00401102(*)  
                             entry                                           XREF[5]:     Entry Point(*), 003ff018(*), 
                                                                                          004020a4, 00402120(*), 
                                                                                          _elfSectionHeaders::000003d0(*)  
        004010f0 f3 0f 1e fa     ENDBR64
        004010f4 31 ed           XOR        EBP,EBP
        004010f6 49 89 d1        MOV        R9,RDX
        004010f9 5e              POP        RSI
        004010fa 48 89 e2        MOV        RDX,RSP
        004010fd 48 83 e4 f0     AND        RSP,-0x10
        00401101 50              PUSH       RAX
        00401102 54              PUSH       RSP=>local_10
        00401103 45 31 c0        XOR        R8D,R8D
        00401106 31 c9           XOR        ECX,ECX
        00401108 48 c7 c7        MOV        RDI,FUN_004017ca
                 ca 17 40 00
        0040110f ff 15 db        CALL       qword ptr [-><EXTERNAL>::__libc_start_main]      undefined __libc_start_main()
                 2e 00 00                                                                    = 00405008
        00401115 f4              HLT
        00401116 66              ??         66h    f
        00401117 2e              ??         2Eh    .
        00401118 0f              ??         0Fh
        00401119 1f              ??         1Fh
        0040111a 84              ??         84h
        0040111b 00              ??         00h
        0040111c 00              ??         00h
        0040111d 00              ??         00h
        0040111e 00              ??         00h
        0040111f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401120()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401120                                    XREF[2]:     004020ac, 00402134(*)  
        00401120 f3 0f 1e fa     ENDBR64
        00401124 c3              RET
        00401125 66              ??         66h    f
        00401126 2e              ??         2Eh    .
        00401127 0f              ??         0Fh
        00401128 1f              ??         1Fh
        00401129 84              ??         84h
        0040112a 00              ??         00h
        0040112b 00              ??         00h
        0040112c 00              ??         00h
        0040112d 00              ??         00h
        0040112e 00              ??         00h
        0040112f 90              ??         90h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401130()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401130                                    XREF[1]:     _FINI_0:004011b1(c)  
        00401130 b8 40 41        MOV        EAX,stdout
                 40 00
        00401135 48 3d 40        CMP        RAX,stdout
                 41 40 00
        0040113b 74 13           JZ         LAB_00401150
        0040113d b8 00 00        MOV        EAX,0x0
                 00 00
        00401142 48 85 c0        TEST       RAX,RAX
        00401145 74 09           JZ         LAB_00401150
        00401147 bf 40 41        MOV        EDI,stdout
                 40 00
        0040114c ff e0           JMP        RAX
        0040114e 66              ??         66h    f
        0040114f 90              ??         90h
                             LAB_00401150                                    XREF[2]:     0040113b(j), 00401145(j)  
        00401150 c3              RET
        00401151 66              ??         66h    f
        00401152 66              ??         66h    f
        00401153 2e              ??         2Eh    .
        00401154 0f              ??         0Fh
        00401155 1f              ??         1Fh
        00401156 84              ??         84h
        00401157 00              ??         00h
        00401158 00              ??         00h
        00401159 00              ??         00h
        0040115a 00              ??         00h
        0040115b 00              ??         00h
        0040115c 0f              ??         0Fh
        0040115d 1f              ??         1Fh
        0040115e 40              ??         40h    @
        0040115f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401160()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401160                                    XREF[2]:     _INIT_0:004011d0(T), 
                                                                                          _INIT_0:004011d4(c)  
        00401160 be 40 41        MOV        ESI,stdout
                 40 00
        00401165 48 81 ee        SUB        RSI,stdout
                 40 41 40 00
        0040116c 48 89 f0        MOV        RAX,RSI
        0040116f 48 c1 ee 3f     SHR        RSI,0x3f
        00401173 48 c1 f8 03     SAR        RAX,0x3
        00401177 48 01 c6        ADD        RSI,RAX
        0040117a 48 d1 fe        SAR        RSI,0x1
        0040117d 74 11           JZ         LAB_00401190
        0040117f b8 00 00        MOV        EAX,0x0
                 00 00
        00401184 48 85 c0        TEST       RAX,RAX
        00401187 74 07           JZ         LAB_00401190
        00401189 bf 40 41        MOV        EDI,stdout
                 40 00
        0040118e ff e0           JMP        RAX
                             LAB_00401190                                    XREF[2]:     0040117d(j), 00401187(j)  
        00401190 c3              RET
        00401191 66              ??         66h    f
        00401192 66              ??         66h    f
        00401193 2e              ??         2Eh    .
        00401194 0f              ??         0Fh
        00401195 1f              ??         1Fh
        00401196 84              ??         84h
        00401197 00              ??         00h
        00401198 00              ??         00h
        00401199 00              ??         00h
        0040119a 00              ??         00h
        0040119b 00              ??         00h
        0040119c 0f              ??         0Fh
        0040119d 1f              ??         1Fh
        0040119e 40              ??         40h    @
        0040119f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined _FINI_0()
             undefined         <UNASSIGNED>   <RETURN>
                             _FINI_0                                         XREF[2]:     Entry Point(*), 00403d80(*)  
        004011a0 f3 0f 1e fa     ENDBR64
        004011a4 80 3d bd        CMP        byte ptr [DAT_00404168],0x0
                 2f 00 00 00
        004011ab 75 13           JNZ        LAB_004011c0
        004011ad 55              PUSH       RBP
        004011ae 48 89 e5        MOV        RBP,RSP
        004011b1 e8 7a ff        CALL       FUN_00401130                                     undefined FUN_00401130()
                 ff ff
        004011b6 c6 05 ab        MOV        byte ptr [DAT_00404168],0x1
                 2f 00 00 01
        004011bd 5d              POP        RBP
        004011be c3              RET
        004011bf 90              ??         90h
                             LAB_004011c0                                    XREF[1]:     004011ab(j)  
        004011c0 c3              RET
        004011c1 66              ??         66h    f
        004011c2 66              ??         66h    f
        004011c3 2e              ??         2Eh    .
        004011c4 0f              ??         0Fh
        004011c5 1f              ??         1Fh
        004011c6 84              ??         84h
        004011c7 00              ??         00h
        004011c8 00              ??         00h
        004011c9 00              ??         00h
        004011ca 00              ??         00h
        004011cb 00              ??         00h
        004011cc 0f              ??         0Fh
        004011cd 1f              ??         1Fh
        004011ce 40              ??         40h    @
        004011cf 00              ??         00h
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _INIT_0()
                               Thunked-Function: FUN_00401160
             undefined         <UNASSIGNED>   <RETURN>
                             _INIT_0                                         XREF[2]:     Entry Point(*), 00403d78(*)  
        004011d0 f3 0f 1e fa     ENDBR64
        004011d4 eb 8a           JMP        FUN_00401160                                     undefined FUN_00401160()
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004011d6()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     004011e7(W), 
                                                                                                   0040124c(R)  
                             FUN_004011d6                                    XREF[3]:     FUN_00401262:004012f4(c), 
                                                                                          004020b4, 00402170(*)  
        004011d6 55              PUSH       RBP
        004011d7 48 89 e5        MOV        RBP,RSP
        004011da 48 83 ec 10     SUB        RSP,0x10
        004011de 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        004011e7 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        004011eb 31 c0           XOR        EAX,EAX
        004011ed 41 b8 00        MOV        R8D,0x0
                 00 00 00
        004011f3 b9 00 00        MOV        ECX,0x0
                 00 00
        004011f8 ba 00 00        MOV        EDX,0x0
                 00 00
        004011fd be 01 00        MOV        ESI,0x1
                 00 00
        00401202 bf 26 00        MOV        EDI,0x26
                 00 00
        00401207 b8 00 00        MOV        EAX,0x0
                 00 00
        0040120c e8 af fe        CALL       <EXTERNAL>::prctl                                int prctl(int __option, ...)
                 ff ff
        00401211 85 c0           TEST       EAX,EAX
        00401213 74 0a           JZ         LAB_0040121f
        00401215 bf 01 00        MOV        EDI,0x1
                 00 00
        0040121a e8 21 fe        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0040121f                                    XREF[1]:     00401213(j)  
        0040121f 48 8d 05        LEA        RAX,[DAT_00404130]                               = 22h    "
                 0a 2f 00 00
        00401226 48 89 c2        MOV        RDX=>DAT_00404130,RAX                            = 22h    "
        00401229 be 02 00        MOV        ESI,0x2
                 00 00
        0040122e bf 16 00        MOV        EDI,0x16
                 00 00
        00401233 b8 00 00        MOV        EAX,0x0
                 00 00
        00401238 e8 83 fe        CALL       <EXTERNAL>::prctl                                int prctl(int __option, ...)
                 ff ff
        0040123d 85 c0           TEST       EAX,EAX
        0040123f 74 0a           JZ         LAB_0040124b
        00401241 bf 01 00        MOV        EDI,0x1
                 00 00
        00401246 e8 f5 fd        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0040124b                                    XREF[1]:     0040123f(j)  
        0040124b 90              NOP
        0040124c 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401250 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401259 74 05           JZ         LAB_00401260
        0040125b e8 00 fe        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401260                                    XREF[1]:     00401259(j)  
        00401260 c9              LEAVE
        00401261 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401262()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00401273(W), 
                                                                                                   004012fa(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[3]:     004012dd(W), 
                                                                                                   004012e1(R), 
                                                                                                   004012e8(R)  
                             FUN_00401262                                    XREF[3]:     FUN_004017ca:004017e1(c), 
                                                                                          004020bc, 00402190(*)  
        00401262 55              PUSH       RBP
        00401263 48 89 e5        MOV        RBP,RSP
        00401266 48 83 ec 10     SUB        RSP,0x10
        0040126a 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401273 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00401277 31 c0           XOR        EAX,EAX
        00401279 48 8b 05        MOV        RAX,qword ptr [stdin]
                 d0 2e 00 00
        00401280 b9 00 00        MOV        ECX,0x0
                 00 00
        00401285 ba 02 00        MOV        EDX,0x2
                 00 00
        0040128a be 00 00        MOV        ESI,0x0
                 00 00
        0040128f 48 89 c7        MOV        RDI,RAX
        00401292 e8 49 fe        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00401297 48 8b 05        MOV        RAX,qword ptr [stdout]
                 a2 2e 00 00
        0040129e b9 00 00        MOV        ECX,0x0
                 00 00
        004012a3 ba 02 00        MOV        EDX,0x2
                 00 00
        004012a8 be 00 00        MOV        ESI,0x0
                 00 00
        004012ad 48 89 c7        MOV        RDI,RAX
        004012b0 e8 2b fe        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        004012b5 48 8b 05        MOV        RAX,qword ptr [stderr]
                 a4 2e 00 00
        004012bc b9 00 00        MOV        ECX,0x0
                 00 00
        004012c1 ba 02 00        MOV        EDX,0x2
                 00 00
        004012c6 be 00 00        MOV        ESI,0x0
                 00 00
        004012cb 48 89 c7        MOV        RDI,RAX
        004012ce e8 0d fe        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        004012d3 bf 20 00        MOV        EDI,0x20
                 00 00
        004012d8 e8 f3 fd        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        004012dd 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        004012e1 48 83 7d        CMP        qword ptr [RBP + local_18],0x0
                 f0 00
        004012e6 74 0c           JZ         LAB_004012f4
        004012e8 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004012ec 48 89 c7        MOV        RDI,RAX
        004012ef e8 3c fd        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_004012f4                                    XREF[1]:     004012e6(j)  
        004012f4 e8 dd fe        CALL       FUN_004011d6                                     undefined FUN_004011d6()
                 ff ff
        004012f9 90              NOP
        004012fa 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004012fe 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401307 74 05           JZ         LAB_0040130e
        00401309 e8 52 fd        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0040130e                                    XREF[1]:     00401307(j)  
        0040130e c9              LEAVE
        0040130f c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401310()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     0040140a(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00401326(W), 
                                                                                                   004013f6(R)  
             undefined2        Stack[-0x22]:2 local_22                                XREF[5]:     0040133f(W), 
                                                                                                   00401343(R), 
                                                                                                   0040134b(R), 
                                                                                                   00401372(R), 
                                                                                                   004013db(R)  
             undefined1        Stack[-0x23]:1 local_23                                XREF[5]:     00401334(W), 
                                                                                                   00401353(R), 
                                                                                                   00401376(R), 
                                                                                                   004013a0(R), 
                                                                                                   004013d7(R)  
             undefined8        Stack[-0x30]:8 local_30                                XREF[3]:     00401319(W), 
                                                                                                   0040132c(R), 
                                                                                                   00401337(R)  
                             FUN_00401310                                    XREF[3]:     FUN_00401695:004016f7(c), 
                                                                                          004020c4, 004021b0(*)  
        00401310 55              PUSH       RBP
        00401311 48 89 e5        MOV        RBP,RSP
        00401314 53              PUSH       RBX
        00401315 48 83 ec 28     SUB        RSP,0x28
        00401319 48 89 7d d8     MOV        qword ptr [RBP + local_30],RDI
        0040131d 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401326 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        0040132a 31 c0           XOR        EAX,EAX
        0040132c 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        00401330 0f b6 40 01     MOVZX      EAX,byte ptr [RAX + 0x1]
        00401334 88 45 e5        MOV        byte ptr [RBP + local_23],AL
        00401337 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        0040133b 0f b7 40 02     MOVZX      EAX,word ptr [RAX + 0x2]
        0040133f 66 89 45 e6     MOV        word ptr [RBP + local_22],AX
        00401343 66 81 7d        CMP        word ptr [RBP + local_22],0x40f
                 e6 0f 04
        00401349 76 0e           JBE        LAB_00401359
        0040134b 66 81 7d        CMP        word ptr [RBP + local_22],0x500
                 e6 00 05
        00401351 77 06           JA         LAB_00401359
        00401353 80 7d e5 10     CMP        byte ptr [RBP + local_23],0x10
        00401357 76 19           JBE        LAB_00401372
                             LAB_00401359                                    XREF[2]:     00401349(j), 00401351(j)  
        00401359 48 8d 05        LEA        RAX,[s_ERROR_00402004]                           = "ERROR"
                 a4 0c 00 00
        00401360 48 89 c7        MOV        RDI=>s_ERROR_00402004,RAX                        = "ERROR"
        00401363 e8 e8 fc        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401368 bf 00 00        MOV        EDI,0x0
                 00 00
        0040136d e8 ce fc        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401372                                    XREF[1]:     00401357(j)  
        00401372 0f b7 45 e6     MOVZX      EAX,word ptr [RBP + local_22]
        00401376 0f b6 5d e5     MOVZX      EBX,byte ptr [RBP + local_23]
        0040137a 48 89 c6        MOV        RSI,RAX
        0040137d bf 01 00        MOV        EDI,0x1
                 00 00
        00401382 e8 19 fd        CALL       <EXTERNAL>::calloc                               void * calloc(size_t __nmemb, si
                 ff ff
        00401387 48 89 c1        MOV        RCX,RAX
        0040138a 48 63 c3        MOVSXD     RAX,EBX
        0040138d 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401395 48 8d 05        LEA        RAX,[DAT_00404180]
                 e4 2d 00 00
        0040139c 48 89 0c 02     MOV        qword ptr [RDX + RAX*0x1]=>DAT_00404180,RCX
        004013a0 0f b6 45 e5     MOVZX      EAX,byte ptr [RBP + local_23]
        004013a4 48 98           CDQE
        004013a6 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        004013ae 48 8d 05        LEA        RAX,[DAT_00404180]
                 cb 2d 00 00
        004013b5 48 8b 04 02     MOV        RAX=>DAT_00404180,qword ptr [RDX + RAX*0x1]
        004013b9 48 85 c0        TEST       RAX,RAX
        004013bc 75 19           JNZ        LAB_004013d7
        004013be 48 8d 05        LEA        RAX,[s_ERROR_00402004]                           = "ERROR"
                 3f 0c 00 00
        004013c5 48 89 c7        MOV        RDI=>s_ERROR_00402004,RAX                        = "ERROR"
        004013c8 e8 83 fc        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004013cd bf 00 00        MOV        EDI,0x0
                 00 00
        004013d2 e8 69 fc        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_004013d7                                    XREF[1]:     004013bc(j)  
        004013d7 0f b6 55 e5     MOVZX      EDX,byte ptr [RBP + local_23]
        004013db 0f b7 45 e6     MOVZX      EAX,word ptr [RBP + local_22]
        004013df 48 63 d2        MOVSXD     RDX,EDX
        004013e2 48 8d 0c        LEA        RCX,[RDX*0x8]
                 d5 00 00 
                 00 00
        004013ea 48 8d 15        LEA        RDX,[DAT_00404220]
                 2f 2e 00 00
        004013f1 48 89 04 11     MOV        qword ptr [RCX + RDX*0x1]=>DAT_00404220,RAX
        004013f5 90              NOP
        004013f6 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        004013fa 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401403 74 05           JZ         LAB_0040140a
        00401405 e8 56 fc        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0040140a                                    XREF[1]:     00401403(j)  
        0040140a 48 8b 5d f8     MOV        RBX,qword ptr [RBP + local_10]
        0040140e c9              LEAVE
        0040140f c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401410()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00401425(W), 
                                                                                                   00401495(R)  
             undefined1        Stack[-0x11]:1 local_11                                XREF[4]:     00401433(W), 
                                                                                                   00401436(R), 
                                                                                                   0040143c(R), 
                                                                                                   00401473(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00401418(W), 
                                                                                                   0040142b(R)  
                             FUN_00401410                                    XREF[3]:     FUN_00401695:0040171c(c), 
                                                                                          004020cc, 004021d4(*)  
        00401410 55              PUSH       RBP
        00401411 48 89 e5        MOV        RBP,RSP
        00401414 48 83 ec 20     SUB        RSP,0x20
        00401418 48 89 7d e8     MOV        qword ptr [RBP + local_20],RDI
        0040141c 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401425 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00401429 31 c0           XOR        EAX,EAX
        0040142b 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040142f 0f b6 40 01     MOVZX      EAX,byte ptr [RAX + 0x1]
        00401433 88 45 f7        MOV        byte ptr [RBP + local_11],AL
        00401436 80 7d f7 10     CMP        byte ptr [RBP + local_11],0x10
        0040143a 77 1e           JA         LAB_0040145a
        0040143c 0f b6 45 f7     MOVZX      EAX,byte ptr [RBP + local_11]
        00401440 48 98           CDQE
        00401442 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        0040144a 48 8d 05        LEA        RAX,[DAT_00404180]
                 2f 2d 00 00
        00401451 48 8b 04 02     MOV        RAX=>DAT_00404180,qword ptr [RDX + RAX*0x1]
        00401455 48 85 c0        TEST       RAX,RAX
        00401458 75 19           JNZ        LAB_00401473
                             LAB_0040145a                                    XREF[1]:     0040143a(j)  
        0040145a 48 8d 05        LEA        RAX,[s_Invalid_idx_0040200a]                     = "Invalid idx"
                 a9 0b 00 00
        00401461 48 89 c7        MOV        RDI=>s_Invalid_idx_0040200a,RAX                  = "Invalid idx"
        00401464 e8 e7 fb        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401469 bf 00 00        MOV        EDI,0x0
                 00 00
        0040146e e8 cd fb        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401473                                    XREF[1]:     00401458(j)  
        00401473 0f b6 45 f7     MOVZX      EAX,byte ptr [RBP + local_11]
        00401477 48 98           CDQE
        00401479 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401481 48 8d 05        LEA        RAX,[DAT_00404180]
                 f8 2c 00 00
        00401488 48 8b 04 02     MOV        RAX=>DAT_00404180,qword ptr [RDX + RAX*0x1]
        0040148c 48 89 c7        MOV        RDI,RAX
        0040148f e8 9c fb        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00401494 90              NOP
        00401495 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401499 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        004014a2 74 05           JZ         LAB_004014a9
        004014a4 e8 b7 fb        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_004014a9                                    XREF[1]:     004014a2(j)  
        004014a9 c9              LEAVE
        004014aa c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004014ab()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     004014c0(W), 
                                                                                                   00401530(R)  
             undefined1        Stack[-0x11]:1 local_11                                XREF[4]:     004014ce(W), 
                                                                                                   004014d1(R), 
                                                                                                   004014d7(R), 
                                                                                                   0040150e(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     004014b3(W), 
                                                                                                   004014c6(R)  
                             FUN_004014ab                                    XREF[3]:     FUN_00401695:0040173e(c), 
                                                                                          004020d4, 004021f4(*)  
        004014ab 55              PUSH       RBP
        004014ac 48 89 e5        MOV        RBP,RSP
        004014af 48 83 ec 20     SUB        RSP,0x20
        004014b3 48 89 7d e8     MOV        qword ptr [RBP + local_20],RDI
        004014b7 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        004014c0 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        004014c4 31 c0           XOR        EAX,EAX
        004014c6 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        004014ca 0f b6 40 01     MOVZX      EAX,byte ptr [RAX + 0x1]
        004014ce 88 45 f7        MOV        byte ptr [RBP + local_11],AL
        004014d1 80 7d f7 10     CMP        byte ptr [RBP + local_11],0x10
        004014d5 77 1e           JA         LAB_004014f5
        004014d7 0f b6 45 f7     MOVZX      EAX,byte ptr [RBP + local_11]
        004014db 48 98           CDQE
        004014dd 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        004014e5 48 8d 05        LEA        RAX,[DAT_00404180]
                 94 2c 00 00
        004014ec 48 8b 04 02     MOV        RAX=>DAT_00404180,qword ptr [RDX + RAX*0x1]
        004014f0 48 85 c0        TEST       RAX,RAX
        004014f3 75 19           JNZ        LAB_0040150e
                             LAB_004014f5                                    XREF[1]:     004014d5(j)  
        004014f5 48 8d 05        LEA        RAX,[s_Invalid_idx_0040200a]                     = "Invalid idx"
                 0e 0b 00 00
        004014fc 48 89 c7        MOV        RDI=>s_Invalid_idx_0040200a,RAX                  = "Invalid idx"
        004014ff e8 4c fb        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401504 bf 00 00        MOV        EDI,0x0
                 00 00
        00401509 e8 32 fb        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0040150e                                    XREF[1]:     004014f3(j)  
        0040150e 0f b6 45 f7     MOVZX      EAX,byte ptr [RBP + local_11]
        00401512 48 98           CDQE
        00401514 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        0040151c 48 8d 05        LEA        RAX,[DAT_00404180]
                 5d 2c 00 00
        00401523 48 8b 04 02     MOV        RAX=>DAT_00404180,qword ptr [RDX + RAX*0x1]
        00401527 48 89 c7        MOV        RDI,RAX
        0040152a e8 21 fb        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        0040152f 90              NOP
        00401530 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401534 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0040153d 74 05           JZ         LAB_00401544
        0040153f e8 1c fb        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401544                                    XREF[1]:     0040153d(j)  
        00401544 c9              LEAVE
        00401545 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401546()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     0040155b(W), 
                                                                                                   00401625(R)  
             undefined2        Stack[-0x12]:2 local_12                                XREF[4]:     00401574(W), 
                                                                                                   004015b5(R), 
                                                                                                   004015f0(W), 
                                                                                                   004015f4(R)  
             undefined1        Stack[-0x13]:1 local_13                                XREF[6]:     00401569(W), 
                                                                                                   00401578(R), 
                                                                                                   0040157e(R), 
                                                                                                   004015b9(R), 
                                                                                                   004015d7(R), 
                                                                                                   00401600(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[4]:     0040154e(W), 
                                                                                                   00401561(R), 
                                                                                                   0040156c(R), 
                                                                                                   004015f8(R)  
                             FUN_00401546                                    XREF[3]:     FUN_00401695:00401760(c), 
                                                                                          004020dc, 00402214(*)  
        00401546 55              PUSH       RBP
        00401547 48 89 e5        MOV        RBP,RSP
        0040154a 48 83 ec 20     SUB        RSP,0x20
        0040154e 48 89 7d e8     MOV        qword ptr [RBP + local_20],RDI
        00401552 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0040155b 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        0040155f 31 c0           XOR        EAX,EAX
        00401561 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401565 0f b6 40 01     MOVZX      EAX,byte ptr [RAX + 0x1]
        00401569 88 45 f5        MOV        byte ptr [RBP + local_13],AL
        0040156c 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401570 0f b7 40 02     MOVZX      EAX,word ptr [RAX + 0x2]
        00401574 66 89 45 f6     MOV        word ptr [RBP + local_12],AX
        00401578 80 7d f5 10     CMP        byte ptr [RBP + local_13],0x10
        0040157c 77 1e           JA         LAB_0040159c
        0040157e 0f b6 45 f5     MOVZX      EAX,byte ptr [RBP + local_13]
        00401582 48 98           CDQE
        00401584 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        0040158c 48 8d 05        LEA        RAX,[DAT_00404180]
                 ed 2b 00 00
        00401593 48 8b 04 02     MOV        RAX=>DAT_00404180,qword ptr [RDX + RAX*0x1]
        00401597 48 85 c0        TEST       RAX,RAX
        0040159a 75 19           JNZ        LAB_004015b5
                             LAB_0040159c                                    XREF[1]:     0040157c(j)  
        0040159c 48 8d 05        LEA        RAX,[s_Invalid_idx_0040200a]                     = "Invalid idx"
                 67 0a 00 00
        004015a3 48 89 c7        MOV        RDI=>s_Invalid_idx_0040200a,RAX                  = "Invalid idx"
        004015a6 e8 a5 fa        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004015ab bf 00 00        MOV        EDI,0x0
                 00 00
        004015b0 e8 8b fa        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_004015b5                                    XREF[1]:     0040159a(j)  
        004015b5 0f b7 55 f6     MOVZX      EDX,word ptr [RBP + local_12]
        004015b9 0f b6 45 f5     MOVZX      EAX,byte ptr [RBP + local_13]
        004015bd 48 98           CDQE
        004015bf 48 8d 0c        LEA        RCX,[RAX*0x8]
                 c5 00 00 
                 00 00
        004015c7 48 8d 05        LEA        RAX,[DAT_00404220]
                 52 2c 00 00
        004015ce 48 8b 04 01     MOV        RAX=>DAT_00404220,qword ptr [RCX + RAX*0x1]
        004015d2 48 39 c2        CMP        RDX,RAX
        004015d5 76 1d           JBE        LAB_004015f4
        004015d7 0f b6 45 f5     MOVZX      EAX,byte ptr [RBP + local_13]
        004015db 48 98           CDQE
        004015dd 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        004015e5 48 8d 05        LEA        RAX,[DAT_00404220]
                 34 2c 00 00
        004015ec 48 8b 04 02     MOV        RAX=>DAT_00404220,qword ptr [RDX + RAX*0x1]
        004015f0 66 89 45 f6     MOV        word ptr [RBP + local_12],AX
                             LAB_004015f4                                    XREF[1]:     004015d5(j)  
        004015f4 0f b7 55 f6     MOVZX      EDX,word ptr [RBP + local_12]
        004015f8 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        004015fc 48 8d 48 04     LEA        RCX,[RAX + 0x4]
        00401600 0f b6 45 f5     MOVZX      EAX,byte ptr [RBP + local_13]
        00401604 48 98           CDQE
        00401606 48 8d 34        LEA        RSI,[RAX*0x8]
                 c5 00 00 
                 00 00
        0040160e 48 8d 05        LEA        RAX,[DAT_00404180]
                 6b 2b 00 00
        00401615 48 8b 04 06     MOV        RAX=>DAT_00404180,qword ptr [RSI + RAX*0x1]
        00401619 48 89 ce        MOV        RSI,RCX
        0040161c 48 89 c7        MOV        RDI,RAX
        0040161f e8 8c fa        CALL       <EXTERNAL>::memcpy                               void * memcpy(void * __dest, voi
                 ff ff
        00401624 90              NOP
        00401625 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401629 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00401632 74 05           JZ         LAB_00401639
        00401634 e8 27 fa        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401639                                    XREF[1]:     00401632(j)  
        00401639 c9              LEAVE
        0040163a c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_0040163b()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     0040164c(W), 
                                                                                                   0040167f(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[2]:     0040165b(W), 
                                                                                                   0040165f(R)  
                             FUN_0040163b                                    XREF[3]:     FUN_00401695:0040178d(c), 
                                                                                          004020e4, 00402234(*)  
        0040163b 55              PUSH       RBP
        0040163c 48 89 e5        MOV        RBP,RSP
        0040163f 48 83 ec 10     SUB        RSP,0x10
        00401643 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0040164c 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00401650 31 c0           XOR        EAX,EAX
        00401652 64 48 8b        MOV        RAX,qword ptr FS:[0x0]
                 04 25 00 
                 00 00 00
        0040165b 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        0040165f 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401663 48 83 c0 30     ADD        RAX,0x30
        00401667 48 89 c6        MOV        RSI,RAX
        0040166a 48 8d 05        LEA        RAX,[s_diag:%#lx_00402016]                       = "diag:%#lx\n"
                 a5 09 00 00
        00401671 48 89 c7        MOV        RDI=>s_diag:%#lx_00402016,RAX                    = "diag:%#lx\n"
        00401674 b8 00 00        MOV        EAX,0x0
                 00 00
        00401679 e8 f2 f9        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        0040167e 90              NOP
        0040167f 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401683 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0040168c 74 05           JZ         LAB_00401693
        0040168e e8 cd f9        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401693                                    XREF[1]:     0040168c(j)  
        00401693 c9              LEAVE
        00401694 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401695()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     004016aa(W), 
                                                                                                   004017b4(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[13]:    004016b4(W), 
                                                                                                   004016b8(R), 
                                                                                                   004016f0(R), 
                                                                                                   004016fc(RW), 
                                                                                                   00401715(R), 
                                                                                                   00401721(RW), 
                                                                                                   00401737(R), 
                                                                                                   00401743(RW), 
                                                                                                   00401759(R), 
                                                                                                   00401765(R), 
                                                                                                   00401778(RW), 
                                                                                                   00401792(RW), 
                                                                                                   004017a8(RW)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     0040169d(W), 
                                                                                                   004016b0(R)  
                             FUN_00401695                                    XREF[3]:     FUN_004017ca:00401868(c), 
                                                                                          004020ec, 00402254(*)  
        00401695 55              PUSH       RBP
        00401696 48 89 e5        MOV        RBP,RSP
        00401699 48 83 ec 20     SUB        RSP,0x20
        0040169d 48 89 7d e8     MOV        qword ptr [RBP + local_20],RDI
        004016a1 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        004016aa 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        004016ae 31 c0           XOR        EAX,EAX
        004016b0 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        004016b4 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
                             LAB_004016b8                                    XREF[1]:     004017ae(j)  
        004016b8 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004016bc 0f b6 00        MOVZX      EAX,byte ptr [RAX]
        004016bf 0f b6 c0        MOVZX      EAX,AL
        004016c2 83 e0 0f        AND        EAX,0xf
        004016c5 83 f8 06        CMP        EAX,0x6
        004016c8 0f 87 cb        JA         switchD_004016ee::caseD_0
                 00 00 00
        004016ce 89 c0           MOV        EAX,EAX
        004016d0 48 8d 14        LEA        RDX,[RAX*0x4]
                 85 00 00 
                 00 00
        004016d8 48 8d 05        LEA        RAX,[switchD_004016ee::switchdataD_0040205c]     = FFFFF73Dh
                 7d 09 00 00
        004016df 8b 04 02        MOV        EAX=>switchD_004016ee::switchdataD_0040205c,dw   = FFFFF73Dh
        004016e2 48 98           CDQE
        004016e4 48 8d 15        LEA        RDX,[switchD_004016ee::switchdataD_0040205c]     = FFFFF73Dh
                 71 09 00 00
        004016eb 48 01 d0        ADD        RAX,RDX
                             switchD_004016ee::switchD
        004016ee ff e0           JMP        RAX
                             switchD_004016ee::caseD_1                       XREF[1]:     004016ee(j)  
        004016f0 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004016f4 48 89 c7        MOV        RDI,RAX
        004016f7 e8 14 fc        CALL       FUN_00401310                                     undefined FUN_00401310()
                 ff ff
        004016fc 48 83 45        ADD        qword ptr [RBP + local_18],0x4
                 f0 04
        00401701 48 8d 05        LEA        RAX,[s_Malloc_Done_00402021]                     = "Malloc Done"
                 19 09 00 00
        00401708 48 89 c7        MOV        RDI=>s_Malloc_Done_00402021,RAX                  = "Malloc Done"
        0040170b e8 40 f9        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401710 e9 99 00        JMP        LAB_004017ae
                 00 00
                             switchD_004016ee::caseD_2                       XREF[1]:     004016ee(j)  
        00401715 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401719 48 89 c7        MOV        RDI,RAX
        0040171c e8 ef fc        CALL       FUN_00401410                                     undefined FUN_00401410()
                 ff ff
        00401721 48 83 45        ADD        qword ptr [RBP + local_18],0x2
                 f0 02
        00401726 48 8d 05        LEA        RAX,[s_Del_Done_0040202d]                        = "Del Done"
                 00 09 00 00
        0040172d 48 89 c7        MOV        RDI=>s_Del_Done_0040202d,RAX                     = "Del Done"
        00401730 e8 1b f9        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401735 eb 77           JMP        LAB_004017ae
                             switchD_004016ee::caseD_3                       XREF[1]:     004016ee(j)  
        00401737 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        0040173b 48 89 c7        MOV        RDI,RAX
        0040173e e8 68 fd        CALL       FUN_004014ab                                     undefined FUN_004014ab()
                 ff ff
        00401743 48 83 45        ADD        qword ptr [RBP + local_18],0x2
                 f0 02
        00401748 48 8d 05        LEA        RAX,[s_Show_Done_00402036]                       = "Show Done"
                 e7 08 00 00
        0040174f 48 89 c7        MOV        RDI=>s_Show_Done_00402036,RAX                    = "Show Done"
        00401752 e8 f9 f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401757 eb 55           JMP        LAB_004017ae
                             switchD_004016ee::caseD_4                       XREF[1]:     004016ee(j)  
        00401759 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        0040175d 48 89 c7        MOV        RDI,RAX
        00401760 e8 e1 fd        CALL       FUN_00401546                                     undefined FUN_00401546()
                 ff ff
        00401765 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401769 48 83 c0 02     ADD        RAX,0x2
        0040176d 0f b7 00        MOVZX      EAX,word ptr [RAX]
        00401770 0f b7 c0        MOVZX      EAX,AX
        00401773 83 c0 04        ADD        EAX,0x4
        00401776 48 98           CDQE
        00401778 48 01 45 f0     ADD        qword ptr [RBP + local_18],RAX
        0040177c 48 8d 05        LEA        RAX,[s_Edit_Done_00402040]                       = "Edit Done"
                 bd 08 00 00
        00401783 48 89 c7        MOV        RDI=>s_Edit_Done_00402040,RAX                    = "Edit Done"
        00401786 e8 c5 f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        0040178b eb 21           JMP        LAB_004017ae
                             switchD_004016ee::caseD_6                       XREF[1]:     004016ee(j)  
        0040178d e8 a9 fe        CALL       FUN_0040163b                                     undefined FUN_0040163b()
                 ff ff
        00401792 48 83 45        ADD        qword ptr [RBP + local_18],0x1
                 f0 01
        00401797 eb 15           JMP        LAB_004017ae
                             switchD_004016ee::caseD_0                       XREF[2]:     004016c8(j), 004016ee(j)  
        00401799 48 8d 05        LEA        RAX,[s_Invalid_opcode_0040204a]                  = "Invalid opcode"
                 aa 08 00 00
        004017a0 48 89 c7        MOV        RDI=>s_Invalid_opcode_0040204a,RAX               = "Invalid opcode"
        004017a3 e8 a8 f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004017a8 48 83 45        ADD        qword ptr [RBP + local_18],0x1
                 f0 01
        004017ad 90              NOP
                             LAB_004017ae                                    XREF[5]:     00401710(j), 00401735(j), 
                                                                                          00401757(j), 0040178b(j), 
                                                                                          00401797(j)  
        004017ae e9 05 ff        JMP        LAB_004016b8
                 ff ff
                             switchD_004016ee::caseD_5                       XREF[1]:     004016ee(j)  
        004017b3 90              NOP
        004017b4 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004017b8 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        004017c1 74 05           JZ         LAB_004017c8
        004017c3 e8 98 f8        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_004017c8                                    XREF[1]:     004017c1(j)  
        004017c8 c9              LEAVE
        004017c9 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004017ca()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     004017db(W)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[2]:     00401840(W), 
                                                                                                   00401844(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[7]:     004017ff(W), 
                                                                                                   00401803(R), 
                                                                                                   00401814(R), 
                                                                                                   0040182a(R), 
                                                                                                   0040184b(R), 
                                                                                                   00401861(R), 
                                                                                                   0040186d(R)  
                             FUN_004017ca                                    XREF[3]:     entry:00401108(*), 004020f4, 
                                                                                          00402274(*)  
        004017ca 55              PUSH       RBP
        004017cb 48 89 e5        MOV        RBP,RSP
        004017ce 48 83 ec 20     SUB        RSP,0x20
        004017d2 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        004017db 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        004017df 31 c0           XOR        EAX,EAX
        004017e1 e8 7c fa        CALL       FUN_00401262                                     undefined FUN_00401262()
                 ff ff
                             LAB_004017e6                                    XREF[1]:     00401879(j)  
        004017e6 48 8d 05        LEA        RAX,[s_Pls_input_the_opcode_00402078]            = "Pls input the opcode"
                 8b 08 00 00
        004017ed 48 89 c7        MOV        RDI=>s_Pls_input_the_opcode_00402078,RAX         = "Pls input the opcode"
        004017f0 e8 5b f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004017f5 bf 00 20        MOV        EDI,0x2000
                 00 00
        004017fa e8 d1 f8        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        004017ff 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        00401803 48 83 7d        CMP        qword ptr [RBP + local_20],0x0
                 e8 00
        00401808 75 0a           JNZ        LAB_00401814
        0040180a bf 00 00        MOV        EDI,0x0
                 00 00
        0040180f e8 2c f8        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401814                                    XREF[1]:     00401808(j)  
        00401814 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401818 ba 00 20        MOV        EDX,0x2000
                 00 00
        0040181d be 00 00        MOV        ESI,0x0
                 00 00
        00401822 48 89 c7        MOV        RDI,RAX
        00401825 e8 56 f8        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
        0040182a 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040182e ba 00 05        MOV        EDX,0x500
                 00 00
        00401833 48 89 c6        MOV        RSI,RAX
        00401836 bf 00 00        MOV        EDI,0x0
                 00 00
        0040183b e8 50 f8        CALL       <EXTERNAL>::read                                 ssize_t read(int __fd, void * __
                 ff ff
        00401840 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        00401844 48 83 7d        CMP        qword ptr [RBP + local_18],0x0
                 f0 00
        00401849 7f 16           JG         LAB_00401861
        0040184b 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040184f 48 89 c7        MOV        RDI,RAX
        00401852 e8 d9 f7        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00401857 bf 00 00        MOV        EDI,0x0
                 00 00
        0040185c e8 df f7        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00401861                                    XREF[1]:     00401849(j)  
        00401861 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401865 48 89 c7        MOV        RDI,RAX
        00401868 e8 28 fe        CALL       FUN_00401695                                     undefined FUN_00401695()
                 ff ff
        0040186d 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401871 48 89 c7        MOV        RDI,RAX
        00401874 e8 b7 f7        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00401879 e9 68 ff        JMP        LAB_004017e6
                 ff ff
