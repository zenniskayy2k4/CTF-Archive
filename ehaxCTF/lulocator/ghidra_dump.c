
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___004047b8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___004047b8)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_004047d0)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_004047b0)
            (FUN_00401f4b,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_004011e0

void FUN_004011e0(void)

{
  return;
}


// Function: FUN_004011f0

/* WARNING: Removing unreachable block (ram,0x004011fd) */
/* WARNING: Removing unreachable block (ram,0x00401207) */

void FUN_004011f0(void)

{
  return;
}


// Function: FUN_00401220

/* WARNING: Removing unreachable block (ram,0x0040123f) */
/* WARNING: Removing unreachable block (ram,0x00401249) */

void FUN_00401220(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00404888 == '\0') {
    FUN_004011f0();
    DAT_00404888 = 1;
    return;
  }
  return;
}


// Function: FUN_00401296

ulong FUN_00401296(long param_1)

{
  return param_1 + 0xfU & 0xfffffffffffffff0;
}


// Function: FUN_004012ac

void FUN_004012ac(undefined8 *param_1)

{
  *param_1 = PTR_LOOP_00404850;
  param_1[1] = &PTR_LOOP_00404850;
  *(undefined8 **)(PTR_LOOP_00404850 + 8) = param_1;
  PTR_LOOP_00404850 = (undefined *)param_1;
  return;
}


// Function: FUN_004012f2

void FUN_004012f2(long *param_1)

{
  if ((param_1 == *(long **)(*param_1 + 8)) && (param_1 == *(long **)param_1[1])) {
    *(long *)param_1[1] = *param_1;
    *(long *)(*param_1 + 8) = param_1[1];
    return;
  }
  fwrite("allocator: corrupted free list detected\n",1,0x28,stderr);
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_00401374

undefined ** FUN_00401374(size_t param_1)

{
  undefined **ppuVar1;
  ulong uVar2;
  ulong *puVar3;
  ulong local_20;
  undefined **local_18;
  ulong local_10;
  
  if (param_1 == 0) {
    ppuVar1 = (undefined **)0x0;
  }
  else {
    local_10 = FUN_00401296(param_1 + 8);
    if (local_10 < 0x28) {
      local_10 = 0x28;
    }
    for (local_18 = (undefined **)PTR_LOOP_00404850; local_18 != &PTR_LOOP_00404850;
        local_18 = (undefined **)*local_18) {
      ppuVar1 = local_18 + -1;
      uVar2 = (ulong)*ppuVar1 & 0xfffffffffffffff0;
      if (local_10 <= uVar2) {
        if (uVar2 - local_10 < 0x28) {
          *ppuVar1 = (undefined *)(uVar2 | 1);
          FUN_004012f2(local_18);
        }
        else {
          *ppuVar1 = (undefined *)(local_10 | 1);
          *(ulong *)(local_10 + (long)ppuVar1) = uVar2 - local_10;
          FUN_004012f2(local_18);
          FUN_004012ac((ulong *)(local_10 + (long)ppuVar1) + 1);
        }
        memset(local_18,0,param_1);
        return local_18;
      }
    }
    local_20 = FUN_00401296(param_1 + 8);
    if (local_20 < 0x28) {
      local_20 = 0x28;
    }
    if (local_20 + DAT_004048a8 < 0x40001) {
      puVar3 = (ulong *)(DAT_004048a8 + DAT_004048a0);
      DAT_004048a8 = local_20 + DAT_004048a8;
      *puVar3 = local_20 | 1;
      ppuVar1 = (undefined **)(puVar3 + 1);
      memset(ppuVar1,0,param_1);
    }
    else {
      fwrite("allocator: out of memory\n",1,0x19,stderr);
      ppuVar1 = (undefined **)0x0;
    }
  }
  return ppuVar1;
}


// Function: FUN_00401580

void FUN_00401580(long param_1)

{
  ulong *puVar1;
  
  if (param_1 != 0) {
    puVar1 = (ulong *)(param_1 + -8);
    if ((*puVar1 & 1) == 0) {
      fwrite("allocator: double free detected\n",1,0x20,stderr);
                    /* WARNING: Subroutine does not return */
      abort();
    }
    *puVar1 = *puVar1 & 0xfffffffffffffffe;
    FUN_004012ac(param_1);
  }
  return;
}


// Function: FUN_00401608

void FUN_00401608(undefined8 param_1)

{
  printf("[mail] %s\n",param_1);
  return;
}


// Function: FUN_00401636

ulong FUN_00401636(int param_1,long param_2,ulong param_3)

{
  ssize_t sVar1;
  int *piVar2;
  ulong local_10;
  
  local_10 = 0;
  while( true ) {
    while( true ) {
      if (param_3 <= local_10) {
        return local_10;
      }
      sVar1 = read(param_1,(void *)(param_2 + local_10),param_3 - local_10);
      if (-1 < sVar1) break;
      piVar2 = __errno_location();
      if (*piVar2 != 4) {
        return local_10;
      }
    }
    if (sVar1 == 0) break;
    local_10 = local_10 + sVar1;
  }
  return local_10;
}


// Function: FUN_004016b8

undefined8 FUN_004016b8(char *param_1,int param_2)

{
  char *pcVar1;
  undefined8 uVar2;
  
  pcVar1 = fgets(param_1,param_2,stdin);
  if (pcVar1 == (char *)0x0) {
    uVar2 = 0xffffffff;
  }
  else {
    uVar2 = 0;
  }
  return uVar2;
}


// Function: FUN_004016fa

undefined8 FUN_004016fa(undefined8 param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 local_10;
  
  local_10 = 0;
  iVar1 = __isoc99_sscanf(param_1,&DAT_0040307c,&local_10);
  if (iVar1 == 1) {
    *param_2 = local_10;
    uVar2 = 0;
  }
  else {
    uVar2 = 0xffffffff;
  }
  return uVar2;
}


// Function: FUN_00401753

undefined8 FUN_00401753(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = __isoc99_sscanf(param_1,&DAT_00403081,param_2);
  if (iVar1 == 1) {
    uVar2 = 0;
  }
  else {
    uVar2 = 0xffffffff;
  }
  return uVar2;
}


// Function: FUN_00401799

int FUN_00401799(void)

{
  int local_c;
  
  local_c = 0;
  while( true ) {
    if (0xf < local_c) {
      return -1;
    }
    if (*(long *)(&DAT_004048c0 + (long)local_c * 8) == 0) break;
    local_c = local_c + 1;
  }
  return local_c;
}


// Function: FUN_004017dd

undefined8 FUN_004017dd(int param_1)

{
  undefined8 uVar1;
  
  if ((param_1 < 0) || (0xf < param_1)) {
    uVar1 = 0;
  }
  else {
    uVar1 = 1;
  }
  return uVar1;
}


// Function: FUN_00401802

void FUN_00401802(void)

{
  int iVar1;
  ulong local_60;
  undefined1 local_58 [64];
  undefined8 *local_18;
  uint local_c;
  
  local_60 = 0;
  printf("size: ");
  iVar1 = FUN_004016b8(local_58,0x40);
  if ((iVar1 < 0) || (iVar1 = FUN_004016fa(local_58,&local_60), iVar1 < 0)) {
    puts("bad size");
    return;
  }
  if ((local_60 != 0) && (local_60 < 0x1001)) {
    local_c = FUN_00401799();
    if ((int)local_c < 0) {
      puts("no slot");
      return;
    }
    local_18 = (undefined8 *)FUN_00401374(local_60 + 0x28);
    if (local_18 == (undefined8 *)0x0) {
      puts("alloc failed");
      return;
    }
    *local_18 = 0;
    local_18[1] = 0;
    local_18[2] = FUN_00401608;
    local_18[3] = stdout;
    local_18[4] = local_60;
    memset(local_18 + 5,0,local_60);
    *(undefined8 **)(&DAT_004048c0 + (long)(int)local_c * 8) = local_18;
    printf("[new] index=%d\n",(ulong)local_c);
    return;
  }
  puts("bad size");
  return;
}


// Function: FUN_00401978

void FUN_00401978(void)

{
  int iVar1;
  ulong local_78;
  int local_6c;
  undefined1 local_68 [72];
  long local_20;
  ulong local_18;
  ulong local_10;
  
  local_6c = -1;
  local_78 = 0;
  printf("idx: ");
  iVar1 = FUN_004016b8(local_68,0x40);
  if ((iVar1 < 0) || (iVar1 = FUN_00401753(local_68,&local_6c), iVar1 < 0)) {
    puts("bad idx");
    return;
  }
  iVar1 = FUN_004017dd(local_6c);
  if ((iVar1 != 0) && (*(long *)(&DAT_004048c0 + (long)local_6c * 8) != 0)) {
    local_20 = *(long *)(&DAT_004048c0 + (long)local_6c * 8);
    printf("len: ");
    iVar1 = FUN_004016b8(local_68,0x40);
    if ((-1 < iVar1) && (iVar1 = FUN_004016fa(local_68,&local_78), -1 < iVar1)) {
      if (*(long *)(local_20 + 0x20) + 0x18U < local_78) {
        puts("too long");
        return;
      }
      printf("data: ");
      local_10 = FUN_00401636(0,local_20 + 0x28,local_78);
      if ((long)local_10 < 0) {
        local_10 = 0;
      }
      if (*(long *)(local_20 + 0x20) != 0) {
        local_18 = local_10;
        if (*(ulong *)(local_20 + 0x20) <= local_10) {
          local_18 = *(long *)(local_20 + 0x20) - 1;
        }
        *(undefined1 *)(local_18 + local_20 + 0x28) = 0;
      }
      puts("[wrote]");
      return;
    }
    puts("bad len");
    return;
  }
  puts("bad idx");
  return;
}


// Function: FUN_00401b58

void FUN_00401b58(void)

{
  int iVar1;
  int local_4c;
  undefined1 local_48 [64];
  
  local_4c = -1;
  printf("idx: ");
  iVar1 = FUN_004016b8(local_48,0x40);
  if ((iVar1 < 0) || (iVar1 = FUN_00401753(local_48,&local_4c), iVar1 < 0)) {
    puts("bad idx");
    return;
  }
  iVar1 = FUN_004017dd(local_4c);
  if ((iVar1 != 0) && (*(long *)(&DAT_004048c0 + (long)local_4c * 8) != 0)) {
    FUN_00401580(*(undefined8 *)(&DAT_004048c0 + (long)local_4c * 8));
    *(undefined8 *)(&DAT_004048c0 + (long)local_4c * 8) = 0;
    puts("[deleted]");
    return;
  }
  puts("bad idx");
  return;
}


// Function: FUN_00401c48

void FUN_00401c48(void)

{
  int iVar1;
  int local_5c;
  undefined1 local_58 [72];
  long local_10;
  
  local_5c = -1;
  printf("idx: ");
  iVar1 = FUN_004016b8(local_58,0x40);
  if ((iVar1 < 0) || (iVar1 = FUN_00401753(local_58,&local_5c), iVar1 < 0)) {
    puts("bad idx");
    return;
  }
  iVar1 = FUN_004017dd(local_5c);
  if ((iVar1 != 0) && (*(long *)(&DAT_004048c0 + (long)local_5c * 8) != 0)) {
    local_10 = *(long *)(&DAT_004048c0 + (long)local_5c * 8);
    printf("[info] addr=0x%lx out=0x%lx len=%lu\n",local_10,*(undefined8 *)(local_10 + 0x18),
           *(undefined8 *)(local_10 + 0x20));
    return;
  }
  puts("bad idx");
  return;
}


// Function: FUN_00401d3d

void FUN_00401d3d(void)

{
  int iVar1;
  int local_4c;
  undefined1 local_48 [64];
  
  local_4c = -1;
  printf("idx: ");
  iVar1 = FUN_004016b8(local_48,0x40);
  if ((iVar1 < 0) || (iVar1 = FUN_00401753(local_48,&local_4c), iVar1 < 0)) {
    puts("bad idx");
    return;
  }
  iVar1 = FUN_004017dd(local_4c);
  if ((iVar1 != 0) && (*(long *)(&DAT_004048c0 + (long)local_4c * 8) != 0)) {
    DAT_00404940 = *(undefined8 *)(&DAT_004048c0 + (long)local_4c * 8);
    puts("[runner set]");
    return;
  }
  puts("bad idx");
  return;
}


// Function: FUN_00401e0d

void FUN_00401e0d(void)

{
  if (DAT_00404940 == 0) {
    puts("[no runner]");
  }
  else {
    (**(code **)(DAT_00404940 + 0x10))(DAT_00404940 + 0x28);
  }
  return;
}


// Function: FUN_00401e4f

void FUN_00401e4f(void)

{
  puts("=== lulocator ===");
  puts("1) new");
  puts("2) write");
  puts("3) delete");
  puts("4) info");
  puts("5) set_runner");
  puts("6) run");
  puts("7) quit");
  printf("> ");
  return;
}


// Function: FUN_00401ee6

undefined8 FUN_00401ee6(void)

{
  undefined8 uVar1;
  
  DAT_004048a0 = mmap((void *)0x0,0x40000,3,0x22,-1,0);
  if (DAT_004048a0 == (void *)0xffffffffffffffff) {
    DAT_004048a0 = (void *)0x0;
    uVar1 = 0xffffffff;
  }
  else {
    DAT_004048a8 = 0;
    uVar1 = 0;
  }
  return uVar1;
}


// Function: FUN_00401f4b

undefined8 FUN_00401f4b(void)

{
  int iVar1;
  undefined4 local_4c;
  undefined1 local_48 [64];
  
  local_4c = 0;
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  iVar1 = FUN_00401ee6();
  if (-1 < iVar1) {
    memset(&DAT_004048c0,0,0x80);
    do {
      while( true ) {
        FUN_00401e4f();
        iVar1 = FUN_004016b8(local_48,0x40);
        if ((iVar1 < 0) || (iVar1 = FUN_00401753(local_48,&local_4c), iVar1 < 0)) break;
        switch(local_4c) {
        default:
          puts("unknown command");
          break;
        case 1:
          FUN_00401802();
          break;
        case 2:
          FUN_00401978();
          break;
        case 3:
          FUN_00401b58();
          break;
        case 4:
          FUN_00401c48();
          break;
        case 5:
          FUN_00401d3d();
          break;
        case 6:
          FUN_00401e0d();
          break;
        case 7:
          puts("bye");
                    /* WARNING: Subroutine does not return */
          exit(0);
        }
      }
      puts("unknown command");
    } while( true );
  }
  puts("arena init failed");
  return 1;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401220()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401220                                    XREF[2]:     _INIT_0:00401290(T), 
                                                                                          _INIT_0:00401294(c)  
        00401220 be 60 48        MOV        ESI,stdout
                 40 00
        00401225 48 81 ee        SUB        RSI,stdout
                 60 48 40 00
        0040122c 48 89 f0        MOV        RAX,RSI
        0040122f 48 c1 ee 3f     SHR        RSI,0x3f
        00401233 48 c1 f8 03     SAR        RAX,0x3
        00401237 48 01 c6        ADD        RSI,RAX
        0040123a 48 d1 fe        SAR        RSI,0x1
        0040123d 74 11           JZ         LAB_00401250
        0040123f b8 00 00        MOV        EAX,0x0
                 00 00
        00401244 48 85 c0        TEST       RAX,RAX
        00401247 74 07           JZ         LAB_00401250
        00401249 bf 60 48        MOV        EDI,stdout
                 40 00
        0040124e ff e0           JMP        RAX
                             LAB_00401250                                    XREF[2]:     0040123d(j), 00401247(j)  
        00401250 c3              RET
        00401251 66              ??         66h    f
        00401252 66              ??         66h    f
        00401253 2e              ??         2Eh    .
        00401254 0f              ??         0Fh
        00401255 1f              ??         1Fh
        00401256 84              ??         84h
        00401257 00              ??         00h
        00401258 00              ??         00h
        00401259 00              ??         00h
        0040125a 00              ??         00h
        0040125b 00              ??         00h
        0040125c 0f              ??         0Fh
        0040125d 1f              ??         1Fh
        0040125e 40              ??         40h    @
        0040125f 00              ??         00h

                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401296()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     0040129a(W), 
                                                                                                   0040129e(R)  
                             FUN_00401296                                    XREF[4]:     FUN_00401374:004013a0(c), 
                                                                                          FUN_00401374:004014c5(c), 
                                                                                          004031fc, 00403330(*)  
        00401296 55              PUSH       RBP
        00401297 48 89 e5        MOV        RBP,RSP
        0040129a 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        0040129e 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004012a2 48 83 c0 0f     ADD        RAX,0xf
        004012a6 48 83 e0 f0     AND        RAX,-0x10
        004012aa 5d              POP        RBP
        004012ab c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004012ac()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[5]:     004012b4(W), 
                                                                                                   004012bf(R), 
                                                                                                   004012c6(R), 
                                                                                                   004012dc(R), 
                                                                                                   004012e4(R)  
                             FUN_004012ac                                    XREF[4]:     FUN_00401374:0040144f(c), 
                                                                                          FUN_00401580:004015fe(c), 
                                                                                          00403204, 00403350(*)  
        004012ac f3 0f 1e fa     ENDBR64
        004012b0 55              PUSH       RBP
        004012b1 48 89 e5        MOV        RBP,RSP
        004012b4 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        004012b8 48 8b 15        MOV        RDX,qword ptr [PTR_LOOP_00404850]                = 00404850
                 91 35 00 00
        004012bf 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004012c3 48 89 10        MOV        qword ptr [RAX],RDX=>PTR_LOOP_00404850           = 00404850
        004012c6 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004012ca 48 8d 15        LEA        RDX,[PTR_LOOP_00404850]                          = 00404850
                 7f 35 00 00
        004012d1 48 89 50 08     MOV        qword ptr [RAX + 0x8],RDX=>PTR_LOOP_00404850     = 00404850
        004012d5 48 8b 05        MOV        RAX,qword ptr [PTR_LOOP_00404850]                = 00404850
                 74 35 00 00
        004012dc 48 8b 55 f8     MOV        RDX,qword ptr [RBP + local_10]
        004012e0 48 89 50 08     MOV        qword ptr [RAX + 0x8]=>PTR_LOOP_00404858,RDX     = 00404850
        004012e4 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004012e8 48 89 05        MOV        qword ptr [PTR_LOOP_00404850],RAX                = 00404850
                 61 35 00 00
        004012ef 90              NOP
        004012f0 5d              POP        RBP
        004012f1 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004012f2()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[9]:     004012fe(W), 
                                                                                                   00401302(R), 
                                                                                                   0040130d(R), 
                                                                                                   00401313(R), 
                                                                                                   0040131e(R), 
                                                                                                   0040134c(R), 
                                                                                                   00401354(R), 
                                                                                                   0040135e(R), 
                                                                                                   00401365(R)  
                             FUN_004012f2                                    XREF[4]:     FUN_00401374:00401443(c), 
                                                                                          FUN_00401374:0040146f(c), 
                                                                                          0040320c, 00403370(*)  
        004012f2 f3 0f 1e fa     ENDBR64
        004012f6 55              PUSH       RBP
        004012f7 48 89 e5        MOV        RBP,RSP
        004012fa 48 83 ec 10     SUB        RSP,0x10
        004012fe 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        00401302 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401306 48 8b 00        MOV        RAX,qword ptr [RAX]
        00401309 48 8b 40 08     MOV        RAX,qword ptr [RAX + 0x8]
        0040130d 48 39 45 f8     CMP        qword ptr [RBP + local_10],RAX
        00401311 75 11           JNZ        LAB_00401324
        00401313 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401317 48 8b 40 08     MOV        RAX,qword ptr [RAX + 0x8]
        0040131b 48 8b 00        MOV        RAX,qword ptr [RAX]
        0040131e 48 39 45 f8     CMP        qword ptr [RBP + local_10],RAX
        00401322 74 28           JZ         LAB_0040134c
                             LAB_00401324                                    XREF[1]:     00401311(j)  
        00401324 48 8b 05        MOV        RAX,qword ptr [stderr]
                 55 35 00 00
        0040132b 48 89 c1        MOV        RCX,RAX
        0040132e ba 28 00        MOV        EDX,0x28
                 00 00
        00401333 be 01 00        MOV        ESI,0x1
                 00 00
        00401338 48 8d 05        LEA        RAX,[s_allocator:_corrupted_free_list_d_004030   = "allocator: corrupted free lis
                 c9 1c 00 00
        0040133f 48 89 c7        MOV        RDI=>s_allocator:_corrupted_free_list_d_004030   = "allocator: corrupted free lis
        00401342 e8 59 fe        CALL       <EXTERNAL>::fwrite                               size_t fwrite(void * __ptr, size
                 ff ff
        00401347 e8 a4 fd        CALL       <EXTERNAL>::abort                                void abort(void)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0040134c                                    XREF[1]:     00401322(j)  
        0040134c 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401350 48 8b 40 08     MOV        RAX,qword ptr [RAX + 0x8]
        00401354 48 8b 55 f8     MOV        RDX,qword ptr [RBP + local_10]
        00401358 48 8b 12        MOV        RDX,qword ptr [RDX]
        0040135b 48 89 10        MOV        qword ptr [RAX],RDX
        0040135e 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401362 48 8b 00        MOV        RAX,qword ptr [RAX]
        00401365 48 8b 55 f8     MOV        RDX,qword ptr [RBP + local_10]
        00401369 48 8b 52 08     MOV        RDX,qword ptr [RDX + 0x8]
        0040136d 48 89 50 08     MOV        qword ptr [RAX + 0x8],RDX
        00401371 90              NOP
        00401372 c9              LEAVE
        00401373 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401374()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[7]:     004013a5(W), 
                                                                                                   004013a9(R), 
                                                                                                   004013b0(W), 
                                                                                                   004013e7(R), 
                                                                                                   004013f5(R), 
                                                                                                   00401404(R), 
                                                                                                   0040141a(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[7]:     004013bf(W), 
                                                                                                   004013c8(R), 
                                                                                                   0040143c(R), 
                                                                                                   00401468(R), 
                                                                                                   0040149e(R), 
                                                                                                   004014a5(W), 
                                                                                                   004014b0(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[6]:     004014ca(W), 
                                                                                                   004014ce(R), 
                                                                                                   004014d5(W), 
                                                                                                   004014e4(R), 
                                                                                                   00401539(R), 
                                                                                                   00401547(R)  
             undefined8        Stack[-0x28]:8 local_28                                XREF[3]:     0040152e(W), 
                                                                                                   00401552(R), 
                                                                                                   00401559(R)  
             undefined8        Stack[-0x30]:8 local_30                                XREF[3]:     00401561(W), 
                                                                                                   00401569(R), 
                                                                                                   0040157a(R)  
             undefined8        Stack[-0x38]:8 local_38                                XREF[6]:     004013d0(W), 
                                                                                                   004013d4(R), 
                                                                                                   0040140f(R), 
                                                                                                   00401416(R), 
                                                                                                   00401461(R), 
                                                                                                   00401474(R)  
             undefined8        Stack[-0x40]:8 local_40                                XREF[4]:     004013df(W), 
                                                                                                   004013e3(R), 
                                                                                                   004013f1(R), 
                                                                                                   00401456(R)  
             undefined8        Stack[-0x48]:8 local_48                                XREF[3]:     004013f9(W), 
                                                                                                   004013fd(R), 
                                                                                                   00401429(R)  
             undefined8        Stack[-0x50]:8 local_50                                XREF[3]:     00401421(W), 
                                                                                                   00401425(R), 
                                                                                                   00401430(R)  
             undefined8        Stack[-0x58]:8 local_58                                XREF[2]:     00401438(W), 
                                                                                                   00401448(R)  
             undefined8        Stack[-0x60]:8 local_60                                XREF[3]:     0040147c(W), 
                                                                                                   00401484(R), 
                                                                                                   00401495(R)  
             undefined8        Stack[-0x70]:8 local_70                                XREF[6]:     00401380(W), 
                                                                                                   00401384(R), 
                                                                                                   00401395(R), 
                                                                                                   00401480(R), 
                                                                                                   004014ba(R), 
                                                                                                   00401565(R)  
                             FUN_00401374                                    XREF[3]:     FUN_00401802:004018c0(c), 
                                                                                          00403214, 00403390(*)  
        00401374 f3 0f 1e fa     ENDBR64
        00401378 55              PUSH       RBP
        00401379 48 89 e5        MOV        RBP,RSP
        0040137c 48 83 ec 70     SUB        RSP,0x70
        00401380 48 89 7d 98     MOV        qword ptr [RBP + local_70],RDI
        00401384 48 83 7d        CMP        qword ptr [RBP + local_70],0x0
                 98 00
        00401389 75 0a           JNZ        LAB_00401395
        0040138b b8 00 00        MOV        EAX,0x0
                 00 00
        00401390 e9 e9 01        JMP        LAB_0040157e
                 00 00
                             LAB_00401395                                    XREF[1]:     00401389(j)  
        00401395 48 8b 45 98     MOV        RAX,qword ptr [RBP + local_70]
        00401399 48 83 c0 08     ADD        RAX,0x8
        0040139d 48 89 c7        MOV        RDI,RAX
        004013a0 e8 f1 fe        CALL       FUN_00401296                                     undefined FUN_00401296()
                 ff ff
        004013a5 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        004013a9 48 83 7d        CMP        qword ptr [RBP + local_10],0x27
                 f8 27
        004013ae 77 08           JA         LAB_004013b8
        004013b0 48 c7 45        MOV        qword ptr [RBP + local_10],0x28
                 f8 28 00 
                 00 00
                             LAB_004013b8                                    XREF[1]:     004013ae(j)  
        004013b8 48 8b 05        MOV        RAX,qword ptr [PTR_LOOP_00404850]                = 00404850
                 91 34 00 00
        004013bf 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX=>PTR_LOOP_00404   = 00404850
        004013c3 e9 e1 00        JMP        LAB_004014a9
                 00 00
                             LAB_004013c8                                    XREF[1]:     004014b4(j)  
        004013c8 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004013cc 48 83 e8 08     SUB        RAX,0x8
        004013d0 48 89 45 d0     MOV        qword ptr [RBP + local_38],RAX=>DAT_00404848
        004013d4 48 8b 45 d0     MOV        RAX,qword ptr [RBP + local_38]
        004013d8 48 8b 00        MOV        RAX=>DAT_00404848,qword ptr [RAX]
        004013db 48 83 e0 f0     AND        RAX,-0x10
        004013df 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        004013e3 48 8b 45 c8     MOV        RAX,qword ptr [RBP + local_40]
        004013e7 48 3b 45 f8     CMP        RAX,qword ptr [RBP + local_10]
        004013eb 0f 82 ad        JC         LAB_0040149e
                 00 00 00
        004013f1 48 8b 45 c8     MOV        RAX,qword ptr [RBP + local_40]
        004013f5 48 2b 45 f8     SUB        RAX,qword ptr [RBP + local_10]
        004013f9 48 89 45 c0     MOV        qword ptr [RBP + local_48],RAX
        004013fd 48 83 7d        CMP        qword ptr [RBP + local_48],0x27
                 c0 27
        00401402 76 52           JBE        LAB_00401456
        00401404 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401408 48 83 c8 01     OR         RAX,0x1
        0040140c 48 89 c2        MOV        RDX,RAX
        0040140f 48 8b 45 d0     MOV        RAX,qword ptr [RBP + local_38]
        00401413 48 89 10        MOV        qword ptr [RAX]=>DAT_00404848,RDX
        00401416 48 8b 55 d0     MOV        RDX,qword ptr [RBP + local_38]
        0040141a 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        0040141e 48 01 d0        ADD        RAX,RDX
        00401421 48 89 45 b8     MOV        qword ptr [RBP + local_50],RAX=>stdin
        00401425 48 8b 45 b8     MOV        RAX,qword ptr [RBP + local_50]
        00401429 48 8b 55 c0     MOV        RDX,qword ptr [RBP + local_48]
        0040142d 48 89 10        MOV        qword ptr [RAX]=>stdin,RDX
        00401430 48 8b 45 b8     MOV        RAX,qword ptr [RBP + local_50]
        00401434 48 83 c0 08     ADD        RAX,0x8
        00401438 48 89 45 b0     MOV        qword ptr [RBP + local_58],RAX=>DAT_00404878
        0040143c 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401440 48 89 c7        MOV        RDI=>PTR_LOOP_00404850,RAX                       = 00404850
        00401443 e8 aa fe        CALL       FUN_004012f2                                     undefined FUN_004012f2()
                 ff ff
        00401448 48 8b 45 b0     MOV        RAX,qword ptr [RBP + local_58]
        0040144c 48 89 c7        MOV        RDI=>DAT_00404878,RAX
        0040144f e8 58 fe        CALL       FUN_004012ac                                     undefined FUN_004012ac()
                 ff ff
        00401454 eb 1e           JMP        LAB_00401474
                             LAB_00401456                                    XREF[1]:     00401402(j)  
        00401456 48 8b 45 c8     MOV        RAX,qword ptr [RBP + local_40]
        0040145a 48 83 c8 01     OR         RAX,0x1
        0040145e 48 89 c2        MOV        RDX,RAX
        00401461 48 8b 45 d0     MOV        RAX,qword ptr [RBP + local_38]
        00401465 48 89 10        MOV        qword ptr [RAX]=>DAT_00404848,RDX
        00401468 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        0040146c 48 89 c7        MOV        RDI=>PTR_LOOP_00404850,RAX                       = 00404850
        0040146f e8 7e fe        CALL       FUN_004012f2                                     undefined FUN_004012f2()
                 ff ff
                             LAB_00401474                                    XREF[1]:     00401454(j)  
        00401474 48 8b 45 d0     MOV        RAX,qword ptr [RBP + local_38]
        00401478 48 83 c0 08     ADD        RAX,0x8
        0040147c 48 89 45 a8     MOV        qword ptr [RBP + local_60],RAX=>PTR_LOOP_00404   = 00404850
        00401480 48 8b 55 98     MOV        RDX,qword ptr [RBP + local_70]
        00401484 48 8b 45 a8     MOV        RAX,qword ptr [RBP + local_60]
        00401488 be 00 00        MOV        ESI,0x0
                 00 00
        0040148d 48 89 c7        MOV        RDI=>PTR_LOOP_00404850,RAX                       = 00404850
        00401490 e8 ab fc        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
        00401495 48 8b 45 a8     MOV        RAX=>PTR_LOOP_00404850,qword ptr [RBP + local_   = 00404850
        00401499 e9 e0 00        JMP        LAB_0040157e
                 00 00
                             LAB_0040149e                                    XREF[1]:     004013eb(j)  
        0040149e 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004014a2 48 8b 00        MOV        RAX=>PTR_LOOP_00404850,qword ptr [RAX]           = 00404850
        004014a5 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX=>PTR_LOOP_00404   = 00404850
                             LAB_004014a9                                    XREF[1]:     004013c3(j)  
        004014a9 48 8d 05        LEA        RAX,[PTR_LOOP_00404850]                          = 00404850
                 a0 33 00 00
        004014b0 48 39 45 f0     CMP        qword ptr [RBP + local_18],RAX
        004014b4 0f 85 0e        JNZ        LAB_004013c8
                 ff ff ff
        004014ba 48 8b 45 98     MOV        RAX,qword ptr [RBP + local_70]
        004014be 48 83 c0 08     ADD        RAX,0x8
        004014c2 48 89 c7        MOV        RDI,RAX
        004014c5 e8 cc fd        CALL       FUN_00401296                                     undefined FUN_00401296()
                 ff ff
        004014ca 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        004014ce 48 83 7d        CMP        qword ptr [RBP + local_20],0x27
                 e8 27
        004014d3 77 08           JA         LAB_004014dd
        004014d5 48 c7 45        MOV        qword ptr [RBP + local_20],0x28
                 e8 28 00 
                 00 00
                             LAB_004014dd                                    XREF[1]:     004014d3(j)  
        004014dd 48 8b 15        MOV        RDX,qword ptr [DAT_004048a8]
                 c4 33 00 00
        004014e4 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        004014e8 48 01 d0        ADD        RAX,RDX
        004014eb 48 3d 00        CMP        RAX,0x40000
                 00 04 00
        004014f1 76 2a           JBE        LAB_0040151d
        004014f3 48 8b 05        MOV        RAX,qword ptr [stderr]
                 86 33 00 00
        004014fa 48 89 c1        MOV        RCX,RAX
        004014fd ba 19 00        MOV        EDX,0x19
                 00 00
        00401502 be 01 00        MOV        ESI,0x1
                 00 00
        00401507 48 8d 05        LEA        RAX,[s_allocator:_out_of_memory_00403031]        = "allocator: out of memory\n"
                 23 1b 00 00
        0040150e 48 89 c7        MOV        RDI=>s_allocator:_out_of_memory_00403031,RAX     = "allocator: out of memory\n"
        00401511 e8 8a fc        CALL       <EXTERNAL>::fwrite                               size_t fwrite(void * __ptr, size
                 ff ff
        00401516 b8 00 00        MOV        EAX,0x0
                 00 00
        0040151b eb 61           JMP        LAB_0040157e
                             LAB_0040151d                                    XREF[1]:     004014f1(j)  
        0040151d 48 8b 15        MOV        RDX,qword ptr [DAT_004048a0]
                 7c 33 00 00
        00401524 48 8b 05        MOV        RAX,qword ptr [DAT_004048a8]
                 7d 33 00 00
        0040152b 48 01 d0        ADD        RAX,RDX
        0040152e 48 89 45 e0     MOV        qword ptr [RBP + local_28],RAX
        00401532 48 8b 15        MOV        RDX,qword ptr [DAT_004048a8]
                 6f 33 00 00
        00401539 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040153d 48 01 d0        ADD        RAX,RDX
        00401540 48 89 05        MOV        qword ptr [DAT_004048a8],RAX
                 61 33 00 00
        00401547 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040154b 48 83 c8 01     OR         RAX,0x1
        0040154f 48 89 c2        MOV        RDX,RAX
        00401552 48 8b 45 e0     MOV        RAX,qword ptr [RBP + local_28]
        00401556 48 89 10        MOV        qword ptr [RAX],RDX
        00401559 48 8b 45 e0     MOV        RAX,qword ptr [RBP + local_28]
        0040155d 48 83 c0 08     ADD        RAX,0x8
        00401561 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        00401565 48 8b 55 98     MOV        RDX,qword ptr [RBP + local_70]
        00401569 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        0040156d be 00 00        MOV        ESI,0x0
                 00 00
        00401572 48 89 c7        MOV        RDI,RAX
        00401575 e8 c6 fb        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
        0040157a 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
                             LAB_0040157e                                    XREF[3]:     00401390(j), 00401499(j), 
                                                                                          0040151b(j)  
        0040157e c9              LEAVE
        0040157f c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401580()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[4]:     0040159f(W), 
                                                                                                   004015a3(R), 
                                                                                                   004015da(R), 
                                                                                                   004015e8(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[2]:     004015f3(W), 
                                                                                                   004015f7(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[4]:     0040158c(W), 
                                                                                                   00401590(R), 
                                                                                                   00401597(R), 
                                                                                                   004015ef(R)  
                             FUN_00401580                                    XREF[3]:     FUN_00401b58:00401c16(c), 
                                                                                          0040321c, 004033b0(*)  
        00401580 f3 0f 1e fa     ENDBR64
        00401584 55              PUSH       RBP
        00401585 48 89 e5        MOV        RBP,RSP
        00401588 48 83 ec 20     SUB        RSP,0x20
        0040158c 48 89 7d e8     MOV        qword ptr [RBP + local_20],RDI
        00401590 48 83 7d        CMP        qword ptr [RBP + local_20],0x0
                 e8 00
        00401595 74 6e           JZ         LAB_00401605
        00401597 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040159b 48 83 e8 08     SUB        RAX,0x8
        0040159f 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        004015a3 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004015a7 48 8b 00        MOV        RAX,qword ptr [RAX]
        004015aa 83 e0 01        AND        EAX,0x1
        004015ad 48 85 c0        TEST       RAX,RAX
        004015b0 75 28           JNZ        LAB_004015da
        004015b2 48 8b 05        MOV        RAX,qword ptr [stderr]
                 c7 32 00 00
        004015b9 48 89 c1        MOV        RCX,RAX
        004015bc ba 20 00        MOV        EDX,0x20
                 00 00
        004015c1 be 01 00        MOV        ESI,0x1
                 00 00
        004015c6 48 8d 05        LEA        RAX,[s_allocator:_double_free_detected_00403050] = "allocator: double free detect
                 83 1a 00 00
        004015cd 48 89 c7        MOV        RDI=>s_allocator:_double_free_detected_0040305   = "allocator: double free detect
        004015d0 e8 cb fb        CALL       <EXTERNAL>::fwrite                               size_t fwrite(void * __ptr, size
                 ff ff
        004015d5 e8 16 fb        CALL       <EXTERNAL>::abort                                void abort(void)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_004015da                                    XREF[1]:     004015b0(j)  
        004015da 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004015de 48 8b 00        MOV        RAX,qword ptr [RAX]
        004015e1 48 83 e0 fe     AND        RAX,-0x2
        004015e5 48 89 c2        MOV        RDX,RAX
        004015e8 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004015ec 48 89 10        MOV        qword ptr [RAX],RDX
        004015ef 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        004015f3 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        004015f7 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004015fb 48 89 c7        MOV        RDI,RAX
        004015fe e8 a9 fc        CALL       FUN_004012ac                                     undefined FUN_004012ac()
                 ff ff
        00401603 eb 01           JMP        LAB_00401606
                             LAB_00401605                                    XREF[1]:     00401595(j)  
        00401605 90              NOP
                             LAB_00401606                                    XREF[1]:     00401603(j)  
        00401606 c9              LEAVE
        00401607 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401608()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00401614(W), 
                                                                                                   00401618(R)  
                             FUN_00401608                                    XREF[4]:     FUN_00401802:004018ff(*), 
                                                                                          FUN_00401802:00401906(*), 
                                                                                          00403224, 004033d0(*)  
        00401608 f3 0f 1e fa     ENDBR64
        0040160c 55              PUSH       RBP
        0040160d 48 89 e5        MOV        RBP,RSP
        00401610 48 83 ec 10     SUB        RSP,0x10
        00401614 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        00401618 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        0040161c 48 89 c6        MOV        RSI,RAX
        0040161f 48 8d 05        LEA        RAX,[s_[mail]_%s_00403071]                       = "[mail] %s\n"
                 4b 1a 00 00
        00401626 48 89 c7        MOV        RDI=>s_[mail]_%s_00403071,RAX                    = "[mail] %s\n"
        00401629 b8 00 00        MOV        EAX,0x0
                 00 00
        0040162e e8 fd fa        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401633 90              NOP
        00401634 c9              LEAVE
        00401635 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401636()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[6]:     0040164d(W), 
                                                                                                   0040165b(R), 
                                                                                                   00401666(R), 
                                                                                                   0040169e(RW), 
                                                                                                   004016a2(R), 
                                                                                                   004016b2(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[4]:     0040167a(W), 
                                                                                                   0040167e(R), 
                                                                                                   00401693(R), 
                                                                                                   0040169a(R)  
             undefined4        Stack[-0x1c]:4 local_1c                                XREF[2]:     00401642(W), 
                                                                                                   0040166d(R)  
             undefined8        Stack[-0x28]:8 local_28                                XREF[2]:     00401645(W), 
                                                                                                   00401662(R)  
             undefined8        Stack[-0x30]:8 local_30                                XREF[3]:     00401649(W), 
                                                                                                   00401657(R), 
                                                                                                   004016a6(R)  
                             FUN_00401636                                    XREF[3]:     FUN_00401978:00401aea(c), 
                                                                                          0040322c, 004033f0(*)  
        00401636 f3 0f 1e fa     ENDBR64
        0040163a 55              PUSH       RBP
        0040163b 48 89 e5        MOV        RBP,RSP
        0040163e 48 83 ec 30     SUB        RSP,0x30
        00401642 89 7d ec        MOV        dword ptr [RBP + local_1c],EDI
        00401645 48 89 75 e0     MOV        qword ptr [RBP + local_28],RSI
        00401649 48 89 55 d8     MOV        qword ptr [RBP + local_30],RDX
        0040164d 48 c7 45        MOV        qword ptr [RBP + local_10],0x0
                 f8 00 00 
                 00 00
        00401655 eb 4b           JMP        LAB_004016a2
                             LAB_00401657                                    XREF[1]:     004016aa(j)  
        00401657 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        0040165b 48 2b 45 f8     SUB        RAX,qword ptr [RBP + local_10]
        0040165f 48 89 c2        MOV        RDX,RAX
        00401662 48 8b 4d e0     MOV        RCX,qword ptr [RBP + local_28]
        00401666 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        0040166a 48 01 c1        ADD        RCX,RAX
        0040166d 8b 45 ec        MOV        EAX,dword ptr [RBP + local_1c]
        00401670 48 89 ce        MOV        RSI,RCX
        00401673 89 c7           MOV        EDI,EAX
        00401675 e8 d6 fa        CALL       <EXTERNAL>::read                                 ssize_t read(int __fd, void * __
                 ff ff
        0040167a 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        0040167e 48 83 7d        CMP        qword ptr [RBP + local_18],0x0
                 f0 00
        00401683 79 0e           JNS        LAB_00401693
        00401685 e8 76 fa        CALL       <EXTERNAL>::__errno_location                     int * __errno_location(void)
                 ff ff
        0040168a 8b 00           MOV        EAX,dword ptr [RAX]
        0040168c 83 f8 04        CMP        EAX,0x4
        0040168f 75 1d           JNZ        LAB_004016ae
        00401691 eb 0f           JMP        LAB_004016a2
                             LAB_00401693                                    XREF[1]:     00401683(j)  
        00401693 48 83 7d        CMP        qword ptr [RBP + local_18],0x0
                 f0 00
        00401698 74 17           JZ         LAB_004016b1
        0040169a 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        0040169e 48 01 45 f8     ADD        qword ptr [RBP + local_10],RAX
                             LAB_004016a2                                    XREF[2]:     00401655(j), 00401691(j)  
        004016a2 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004016a6 48 3b 45 d8     CMP        RAX,qword ptr [RBP + local_30]
        004016aa 72 ab           JC         LAB_00401657
        004016ac eb 04           JMP        LAB_004016b2
                             LAB_004016ae                                    XREF[1]:     0040168f(j)  
        004016ae 90              NOP
        004016af eb 01           JMP        LAB_004016b2
                             LAB_004016b1                                    XREF[1]:     00401698(j)  
        004016b1 90              NOP
                             LAB_004016b2                                    XREF[2]:     004016ac(j), 004016af(j)  
        004016b2 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004016b6 c9              LEAVE
        004016b7 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004016b8()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     004016c4(W), 
                                                                                                   004016d9(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[2]:     004016c8(W), 
                                                                                                   004016d3(R)  
                             FUN_004016b8                                    XREF[9]:     FUN_00401802:00401836(c), 
                                                                                          FUN_00401978:004019b3(c), 
                                                                                          FUN_00401978:00401a62(c), 
                                                                                          FUN_00401b58:00401b8b(c), 
                                                                                          FUN_00401c48:00401c7b(c), 
                                                                                          FUN_00401d3d:00401d70(c), 
                                                                                          FUN_00401f4b:00402004(c), 
                                                                                          00403234, 00403410(*)  
        004016b8 f3 0f 1e fa     ENDBR64
        004016bc 55              PUSH       RBP
        004016bd 48 89 e5        MOV        RBP,RSP
        004016c0 48 83 ec 10     SUB        RSP,0x10
        004016c4 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        004016c8 48 89 75 f0     MOV        qword ptr [RBP + local_18],RSI
        004016cc 48 8b 15        MOV        RDX,qword ptr [stdin]
                 9d 31 00 00
        004016d3 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004016d7 89 c1           MOV        ECX,EAX
        004016d9 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        004016dd 89 ce           MOV        ESI,ECX
        004016df 48 89 c7        MOV        RDI,RAX
        004016e2 e8 79 fa        CALL       <EXTERNAL>::fgets                                char * fgets(char * __s, int __n
                 ff ff
        004016e7 48 85 c0        TEST       RAX,RAX
        004016ea 75 07           JNZ        LAB_004016f3
        004016ec b8 ff ff        MOV        EAX,0xffffffff
                 ff ff
        004016f1 eb 05           JMP        LAB_004016f8
                             LAB_004016f3                                    XREF[1]:     004016ea(j)  
        004016f3 b8 00 00        MOV        EAX,0x0
                 00 00
                             LAB_004016f8                                    XREF[1]:     004016f1(j)  
        004016f8 c9              LEAVE
        004016f9 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004016fa()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[3]:     0040170e(W), 
                                                                                                   00401716(*), 
                                                                                                   00401741(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00401706(W), 
                                                                                                   0040171a(R)  
             undefined8        Stack[-0x28]:8 local_28                                XREF[2]:     0040170a(W), 
                                                                                                   00401745(R)  
                             FUN_004016fa                                    XREF[4]:     FUN_00401802:0040184d(c), 
                                                                                          FUN_00401978:00401a79(c), 
                                                                                          0040323c, 00403430(*)  
        004016fa f3 0f 1e fa     ENDBR64
        004016fe 55              PUSH       RBP
        004016ff 48 89 e5        MOV        RBP,RSP
        00401702 48 83 ec 20     SUB        RSP,0x20
        00401706 48 89 7d e8     MOV        qword ptr [RBP + local_20],RDI
        0040170a 48 89 75 e0     MOV        qword ptr [RBP + local_28],RSI
        0040170e 48 c7 45        MOV        qword ptr [RBP + local_10],0x0
                 f8 00 00 
                 00 00
        00401716 48 8d 55 f8     LEA        RDX=>local_10,[RBP + -0x8]
        0040171a 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0040171e 48 8d 0d        LEA        RCX,[DAT_0040307c]                               = 25h    %
                 57 19 00 00
        00401725 48 89 ce        MOV        RSI=>DAT_0040307c,RCX                            = 25h    %
        00401728 48 89 c7        MOV        RDI,RAX
        0040172b b8 00 00        MOV        EAX,0x0
                 00 00
        00401730 e8 3b fa        CALL       <EXTERNAL>::__isoc99_sscanf                      undefined __isoc99_sscanf()
                 ff ff
        00401735 83 f8 01        CMP        EAX,0x1
        00401738 74 07           JZ         LAB_00401741
        0040173a b8 ff ff        MOV        EAX,0xffffffff
                 ff ff
        0040173f eb 10           JMP        LAB_00401751
                             LAB_00401741                                    XREF[1]:     00401738(j)  
        00401741 48 8b 55 f8     MOV        RDX,qword ptr [RBP + local_10]
        00401745 48 8b 45 e0     MOV        RAX,qword ptr [RBP + local_28]
        00401749 48 89 10        MOV        qword ptr [RAX],RDX
        0040174c b8 00 00        MOV        EAX,0x0
                 00 00
                             LAB_00401751                                    XREF[1]:     0040173f(j)  
        00401751 c9              LEAVE
        00401752 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401753()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     0040175f(W), 
                                                                                                   0040176b(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[2]:     00401763(W), 
                                                                                                   00401767(R)  
                             FUN_00401753                                    XREF[7]:     FUN_00401978:004019ca(c), 
                                                                                          FUN_00401b58:00401ba2(c), 
                                                                                          FUN_00401c48:00401c92(c), 
                                                                                          FUN_00401d3d:00401d87(c), 
                                                                                          FUN_00401f4b:0040201b(c), 
                                                                                          00403244, 00403450(*)  
        00401753 f3 0f 1e fa     ENDBR64
        00401757 55              PUSH       RBP
        00401758 48 89 e5        MOV        RBP,RSP
        0040175b 48 83 ec 10     SUB        RSP,0x10
        0040175f 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        00401763 48 89 75 f0     MOV        qword ptr [RBP + local_18],RSI
        00401767 48 8b 55 f0     MOV        RDX,qword ptr [RBP + local_18]
        0040176b 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        0040176f 48 8d 0d        LEA        RCX,[DAT_00403081]                               = 25h    %
                 0b 19 00 00
        00401776 48 89 ce        MOV        RSI=>DAT_00403081,RCX                            = 25h    %
        00401779 48 89 c7        MOV        RDI,RAX
        0040177c b8 00 00        MOV        EAX,0x0
                 00 00
        00401781 e8 ea f9        CALL       <EXTERNAL>::__isoc99_sscanf                      undefined __isoc99_sscanf()
                 ff ff
        00401786 83 f8 01        CMP        EAX,0x1
        00401789 74 07           JZ         LAB_00401792
        0040178b b8 ff ff        MOV        EAX,0xffffffff
                 ff ff
        00401790 eb 05           JMP        LAB_00401797
                             LAB_00401792                                    XREF[1]:     00401789(j)  
        00401792 b8 00 00        MOV        EAX,0x0
                 00 00
                             LAB_00401797                                    XREF[1]:     00401790(j)  
        00401797 c9              LEAVE
        00401798 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401799()
             undefined         <UNASSIGNED>   <RETURN>
             undefined4        Stack[-0xc]:4  local_c                                 XREF[5]:     004017a1(W), 
                                                                                                   004017aa(R), 
                                                                                                   004017c7(R), 
                                                                                                   004017cc(RW), 
                                                                                                   004017d0(R)  
                             FUN_00401799                                    XREF[3]:     FUN_00401802:00401893(c), 
                                                                                          0040324c, 00403470(*)  
        00401799 f3 0f 1e fa     ENDBR64
        0040179d 55              PUSH       RBP
        0040179e 48 89 e5        MOV        RBP,RSP
        004017a1 c7 45 fc        MOV        dword ptr [RBP + local_c],0x0
                 00 00 00 00
        004017a8 eb 26           JMP        LAB_004017d0
                             LAB_004017aa                                    XREF[1]:     004017d4(j)  
        004017aa 8b 45 fc        MOV        EAX,dword ptr [RBP + local_c]
        004017ad 48 98           CDQE
        004017af 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        004017b7 48 8d 05        LEA        RAX,[DAT_004048c0]
                 02 31 00 00
        004017be 48 8b 04 02     MOV        RAX=>DAT_004048c0,qword ptr [RDX + RAX*0x1]
        004017c2 48 85 c0        TEST       RAX,RAX
        004017c5 75 05           JNZ        LAB_004017cc
        004017c7 8b 45 fc        MOV        EAX,dword ptr [RBP + local_c]
        004017ca eb 0f           JMP        LAB_004017db
                             LAB_004017cc                                    XREF[1]:     004017c5(j)  
        004017cc 83 45 fc 01     ADD        dword ptr [RBP + local_c],0x1
                             LAB_004017d0                                    XREF[1]:     004017a8(j)  
        004017d0 83 7d fc 0f     CMP        dword ptr [RBP + local_c],0xf
        004017d4 7e d4           JLE        LAB_004017aa
        004017d6 b8 ff ff        MOV        EAX,0xffffffff
                 ff ff
                             LAB_004017db                                    XREF[1]:     004017ca(j)  
        004017db 5d              POP        RBP
        004017dc c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_004017dd()
             undefined         <UNASSIGNED>   <RETURN>
             undefined4        Stack[-0xc]:4  local_c                                 XREF[3]:     004017e5(W), 
                                                                                                   004017e8(R), 
                                                                                                   004017ee(R)  
                             FUN_004017dd                                    XREF[6]:     FUN_00401978:004019ec(c), 
                                                                                          FUN_00401b58:00401bc4(c), 
                                                                                          FUN_00401c48:00401cb4(c), 
                                                                                          FUN_00401d3d:00401da6(c), 
                                                                                          00403254, 00403490(*)  
        004017dd f3 0f 1e fa     ENDBR64
        004017e1 55              PUSH       RBP
        004017e2 48 89 e5        MOV        RBP,RSP
        004017e5 89 7d fc        MOV        dword ptr [RBP + local_c],EDI
        004017e8 83 7d fc 00     CMP        dword ptr [RBP + local_c],0x0
        004017ec 78 0d           JS         LAB_004017fb
        004017ee 83 7d fc 0f     CMP        dword ptr [RBP + local_c],0xf
        004017f2 7f 07           JG         LAB_004017fb
        004017f4 b8 01 00        MOV        EAX,0x1
                 00 00
        004017f9 eb 05           JMP        LAB_00401800
                             LAB_004017fb                                    XREF[2]:     004017ec(j), 004017f2(j)  
        004017fb b8 00 00        MOV        EAX,0x0
                 00 00
                             LAB_00401800                                    XREF[1]:     004017f9(j)  
        00401800 5d              POP        RBP
        00401801 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401802()
             undefined         <UNASSIGNED>   <RETURN>
             undefined4        Stack[-0xc]:4  local_c                                 XREF[4]:     00401898(W), 
                                                                                                   0040189b(R), 
                                                                                                   00401941(R), 
                                                                                                   0040195d(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[9]:     004018c5(W), 
                                                                                                   004018c9(R), 
                                                                                                   004018e4(R), 
                                                                                                   004018ef(R), 
                                                                                                   004018fb(R), 
                                                                                                   00401911(R), 
                                                                                                   0040191d(R), 
                                                                                                   00401929(R), 
                                                                                                   00401955(R)  
             undefined         Stack[-0x58]:1 local_58                                XREF[2]:     0040182a(*), 
                                                                                                   00401843(*)  
             undefined8        Stack[-0x60]:8 local_60                                XREF[7]:     0040180e(W), 
                                                                                                   0040183f(*), 
                                                                                                   0040186a(R), 
                                                                                                   00401873(R), 
                                                                                                   004018b5(R), 
                                                                                                   00401919(R), 
                                                                                                   00401925(R)  
                             FUN_00401802                                    XREF[3]:     FUN_00401f4b:00402060(c), 
                                                                                          0040325c, 004034b0(*)  
        00401802 f3 0f 1e fa     ENDBR64
        00401806 55              PUSH       RBP
        00401807 48 89 e5        MOV        RBP,RSP
        0040180a 48 83 ec 60     SUB        RSP,0x60
        0040180e 48 c7 45        MOV        qword ptr [RBP + local_60],0x0
                 a8 00 00 
                 00 00
        00401816 48 8d 05        LEA        RAX,[s_size:_00403084]                           = "size: "
                 67 18 00 00
        0040181d 48 89 c7        MOV        RDI=>s_size:_00403084,RAX                        = "size: "
        00401820 b8 00 00        MOV        EAX,0x0
                 00 00
        00401825 e8 06 f9        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        0040182a 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        0040182e be 40 00        MOV        ESI,0x40
                 00 00
        00401833 48 89 c7        MOV        RDI,RAX
        00401836 e8 7d fe        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        0040183b 85 c0           TEST       EAX,EAX
        0040183d 78 17           JS         LAB_00401856
        0040183f 48 8d 55 a8     LEA        RDX=>local_60,[RBP + -0x58]
        00401843 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        00401847 48 89 d6        MOV        RSI,RDX
        0040184a 48 89 c7        MOV        RDI,RAX
        0040184d e8 a8 fe        CALL       FUN_004016fa                                     undefined FUN_004016fa()
                 ff ff
        00401852 85 c0           TEST       EAX,EAX
        00401854 79 14           JNS        LAB_0040186a
                             LAB_00401856                                    XREF[1]:     0040183d(j)  
        00401856 48 8d 05        LEA        RAX,[s_bad_size_0040308b]                        = "bad size"
                 2e 18 00 00
        0040185d 48 89 c7        MOV        RDI=>s_bad_size_0040308b,RAX                     = "bad size"
        00401860 e8 ab f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401865 e9 0c 01        JMP        LAB_00401976
                 00 00
                             LAB_0040186a                                    XREF[1]:     00401854(j)  
        0040186a 48 8b 45 a8     MOV        RAX,qword ptr [RBP + local_60]
        0040186e 48 85 c0        TEST       RAX,RAX
        00401871 74 0c           JZ         LAB_0040187f
        00401873 48 8b 45 a8     MOV        RAX,qword ptr [RBP + local_60]
        00401877 48 3d 00        CMP        RAX,0x1000
                 10 00 00
        0040187d 76 14           JBE        LAB_00401893
                             LAB_0040187f                                    XREF[1]:     00401871(j)  
        0040187f 48 8d 05        LEA        RAX,[s_bad_size_0040308b]                        = "bad size"
                 05 18 00 00
        00401886 48 89 c7        MOV        RDI=>s_bad_size_0040308b,RAX                     = "bad size"
        00401889 e8 82 f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        0040188e e9 e3 00        JMP        LAB_00401976
                 00 00
                             LAB_00401893                                    XREF[1]:     0040187d(j)  
        00401893 e8 01 ff        CALL       FUN_00401799                                     undefined FUN_00401799()
                 ff ff
        00401898 89 45 fc        MOV        dword ptr [RBP + local_c],EAX
        0040189b 83 7d fc 00     CMP        dword ptr [RBP + local_c],0x0
        0040189f 79 14           JNS        LAB_004018b5
        004018a1 48 8d 05        LEA        RAX,[s_no_slot_00403094]                         = "no slot"
                 ec 17 00 00
        004018a8 48 89 c7        MOV        RDI=>s_no_slot_00403094,RAX                      = "no slot"
        004018ab e8 60 f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004018b0 e9 c1 00        JMP        LAB_00401976
                 00 00
                             LAB_004018b5                                    XREF[1]:     0040189f(j)  
        004018b5 48 8b 45 a8     MOV        RAX,qword ptr [RBP + local_60]
        004018b9 48 83 c0 28     ADD        RAX,0x28
        004018bd 48 89 c7        MOV        RDI,RAX
        004018c0 e8 af fa        CALL       FUN_00401374                                     undefined FUN_00401374()
                 ff ff
        004018c5 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        004018c9 48 83 7d        CMP        qword ptr [RBP + local_18],0x0
                 f0 00
        004018ce 75 14           JNZ        LAB_004018e4
        004018d0 48 8d 05        LEA        RAX,[s_alloc_failed_0040309c]                    = "alloc failed"
                 c5 17 00 00
        004018d7 48 89 c7        MOV        RDI=>s_alloc_failed_0040309c,RAX                 = "alloc failed"
        004018da e8 31 f8        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004018df e9 92 00        JMP        LAB_00401976
                 00 00
                             LAB_004018e4                                    XREF[1]:     004018ce(j)  
        004018e4 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004018e8 48 c7 00        MOV        qword ptr [RAX],0x0
                 00 00 00 00
        004018ef 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004018f3 48 c7 40        MOV        qword ptr [RAX + 0x8],0x0
                 08 00 00 
                 00 00
        004018fb 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        004018ff 48 8d 15        LEA        RDX,[FUN_00401608]
                 02 fd ff ff
        00401906 48 89 50 10     MOV        qword ptr [RAX + 0x10],RDX=>FUN_00401608
        0040190a 48 8b 15        MOV        RDX,qword ptr [stdout]
                 4f 2f 00 00
        00401911 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401915 48 89 50 18     MOV        qword ptr [RAX + 0x18],RDX
        00401919 48 8b 55 a8     MOV        RDX,qword ptr [RBP + local_60]
        0040191d 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401921 48 89 50 20     MOV        qword ptr [RAX + 0x20],RDX
        00401925 48 8b 45 a8     MOV        RAX,qword ptr [RBP + local_60]
        00401929 48 8b 55 f0     MOV        RDX,qword ptr [RBP + local_18]
        0040192d 48 8d 4a 28     LEA        RCX,[RDX + 0x28]
        00401931 48 89 c2        MOV        RDX,RAX
        00401934 be 00 00        MOV        ESI,0x0
                 00 00
        00401939 48 89 cf        MOV        RDI,RCX
        0040193c e8 ff f7        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
        00401941 8b 45 fc        MOV        EAX,dword ptr [RBP + local_c]
        00401944 48 98           CDQE
        00401946 48 8d 0c        LEA        RCX,[RAX*0x8]
                 c5 00 00 
                 00 00
        0040194e 48 8d 15        LEA        RDX,[DAT_004048c0]
                 6b 2f 00 00
        00401955 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401959 48 89 04 11     MOV        qword ptr [RCX + RDX*0x1]=>DAT_004048c0,RAX
        0040195d 8b 45 fc        MOV        EAX,dword ptr [RBP + local_c]
        00401960 89 c6           MOV        ESI,EAX
        00401962 48 8d 05        LEA        RAX,[s_[new]_index=%d_004030a9]                  = "[new] index=%d\n"
                 40 17 00 00
        00401969 48 89 c7        MOV        RDI=>s_[new]_index=%d_004030a9,RAX               = "[new] index=%d\n"
        0040196c b8 00 00        MOV        EAX,0x0
                 00 00
        00401971 e8 ba f7        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
                             LAB_00401976                                    XREF[4]:     00401865(j), 0040188e(j), 
                                                                                          004018b0(j), 004018df(j)  
        00401976 c9              LEAVE
        00401977 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401978()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[4]:     00401aef(W), 
                                                                                                   00401af3(R), 
                                                                                                   00401afa(W), 
                                                                                                   00401b0f(R)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[4]:     00401b13(W), 
                                                                                                   00401b1f(R), 
                                                                                                   00401b31(W), 
                                                                                                   00401b39(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[7]:     00401a3e(W), 
                                                                                                   00401a96(R), 
                                                                                                   00401ad7(R), 
                                                                                                   00401b02(R), 
                                                                                                   00401b17(R), 
                                                                                                   00401b25(R), 
                                                                                                   00401b35(R)  
             undefined         Stack[-0x68]:1 local_68                                XREF[4]:     004019a7(*), 
                                                                                                   004019c0(*), 
                                                                                                   00401a56(*), 
                                                                                                   00401a6f(*)  
             undefined4        Stack[-0x6c]:4 local_6c                                XREF[5]:     00401984(W), 
                                                                                                   004019bc(*), 
                                                                                                   004019e7(R), 
                                                                                                   004019f5(R), 
                                                                                                   00401a26(R)  
             undefined8        Stack[-0x78]:8 local_78                                XREF[4]:     0040198b(W), 
                                                                                                   00401a6b(*), 
                                                                                                   00401aa2(R), 
                                                                                                   00401ad3(R)  
                             FUN_00401978                                    XREF[3]:     FUN_00401f4b:00402067(c), 
                                                                                          00403264, 004034d0(*)  
        00401978 f3 0f 1e fa     ENDBR64
        0040197c 55              PUSH       RBP
        0040197d 48 89 e5        MOV        RBP,RSP
        00401980 48 83 ec 70     SUB        RSP,0x70
        00401984 c7 45 9c        MOV        dword ptr [RBP + local_6c],0xffffffff
                 ff ff ff ff
        0040198b 48 c7 45        MOV        qword ptr [RBP + local_78],0x0
                 90 00 00 
                 00 00
        00401993 48 8d 05        LEA        RAX,[s_idx:_004030b9]                            = "idx: "
                 1f 17 00 00
        0040199a 48 89 c7        MOV        RDI=>s_idx:_004030b9,RAX                         = "idx: "
        0040199d b8 00 00        MOV        EAX,0x0
                 00 00
        004019a2 e8 89 f7        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        004019a7 48 8d 45 a0     LEA        RAX=>local_68,[RBP + -0x60]
        004019ab be 40 00        MOV        ESI,0x40
                 00 00
        004019b0 48 89 c7        MOV        RDI,RAX
        004019b3 e8 00 fd        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        004019b8 85 c0           TEST       EAX,EAX
        004019ba 78 17           JS         LAB_004019d3
        004019bc 48 8d 55 9c     LEA        RDX=>local_6c,[RBP + -0x64]
        004019c0 48 8d 45 a0     LEA        RAX=>local_68,[RBP + -0x60]
        004019c4 48 89 d6        MOV        RSI,RDX
        004019c7 48 89 c7        MOV        RDI,RAX
        004019ca e8 84 fd        CALL       FUN_00401753                                     undefined FUN_00401753()
                 ff ff
        004019cf 85 c0           TEST       EAX,EAX
        004019d1 79 14           JNS        LAB_004019e7
                             LAB_004019d3                                    XREF[1]:     004019ba(j)  
        004019d3 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 e5 16 00 00
        004019da 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        004019dd e8 2e f7        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004019e2 e9 6f 01        JMP        LAB_00401b56
                 00 00
                             LAB_004019e7                                    XREF[1]:     004019d1(j)  
        004019e7 8b 45 9c        MOV        EAX,dword ptr [RBP + local_6c]
        004019ea 89 c7           MOV        EDI,EAX
        004019ec e8 ec fd        CALL       FUN_004017dd                                     undefined FUN_004017dd()
                 ff ff
        004019f1 85 c0           TEST       EAX,EAX
        004019f3 74 1d           JZ         LAB_00401a12
        004019f5 8b 45 9c        MOV        EAX,dword ptr [RBP + local_6c]
        004019f8 48 98           CDQE
        004019fa 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401a02 48 8d 05        LEA        RAX,[DAT_004048c0]
                 b7 2e 00 00
        00401a09 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401a0d 48 85 c0        TEST       RAX,RAX
        00401a10 75 14           JNZ        LAB_00401a26
                             LAB_00401a12                                    XREF[1]:     004019f3(j)  
        00401a12 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 a6 16 00 00
        00401a19 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401a1c e8 ef f6        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401a21 e9 30 01        JMP        LAB_00401b56
                 00 00
                             LAB_00401a26                                    XREF[1]:     00401a10(j)  
        00401a26 8b 45 9c        MOV        EAX,dword ptr [RBP + local_6c]
        00401a29 48 98           CDQE
        00401a2b 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401a33 48 8d 05        LEA        RAX,[DAT_004048c0]
                 86 2e 00 00
        00401a3a 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401a3e 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        00401a42 48 8d 05        LEA        RAX,[s_len:_004030c7]                            = "len: "
                 7e 16 00 00
        00401a49 48 89 c7        MOV        RDI=>s_len:_004030c7,RAX                         = "len: "
        00401a4c b8 00 00        MOV        EAX,0x0
                 00 00
        00401a51 e8 da f6        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401a56 48 8d 45 a0     LEA        RAX=>local_68,[RBP + -0x60]
        00401a5a be 40 00        MOV        ESI,0x40
                 00 00
        00401a5f 48 89 c7        MOV        RDI,RAX
        00401a62 e8 51 fc        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        00401a67 85 c0           TEST       EAX,EAX
        00401a69 78 17           JS         LAB_00401a82
        00401a6b 48 8d 55 90     LEA        RDX=>local_78,[RBP + -0x70]
        00401a6f 48 8d 45 a0     LEA        RAX=>local_68,[RBP + -0x60]
        00401a73 48 89 d6        MOV        RSI,RDX
        00401a76 48 89 c7        MOV        RDI,RAX
        00401a79 e8 7c fc        CALL       FUN_004016fa                                     undefined FUN_004016fa()
                 ff ff
        00401a7e 85 c0           TEST       EAX,EAX
        00401a80 79 14           JNS        LAB_00401a96
                             LAB_00401a82                                    XREF[1]:     00401a69(j)  
        00401a82 48 8d 05        LEA        RAX,[s_bad_len_004030cd]                         = "bad len"
                 44 16 00 00
        00401a89 48 89 c7        MOV        RDI=>s_bad_len_004030cd,RAX                      = "bad len"
        00401a8c e8 7f f6        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401a91 e9 c0 00        JMP        LAB_00401b56
                 00 00
                             LAB_00401a96                                    XREF[1]:     00401a80(j)  
        00401a96 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401a9a 48 8b 40 20     MOV        RAX,qword ptr [RAX + 0x20]
        00401a9e 48 8d 50 18     LEA        RDX,[RAX + 0x18]
        00401aa2 48 8b 45 90     MOV        RAX,qword ptr [RBP + local_78]
        00401aa6 48 39 c2        CMP        RDX,RAX
        00401aa9 73 14           JNC        LAB_00401abf
        00401aab 48 8d 05        LEA        RAX,[s_too_long_004030d5]                        = "too long"
                 23 16 00 00
        00401ab2 48 89 c7        MOV        RDI=>s_too_long_004030d5,RAX                     = "too long"
        00401ab5 e8 56 f6        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401aba e9 97 00        JMP        LAB_00401b56
                 00 00
                             LAB_00401abf                                    XREF[1]:     00401aa9(j)  
        00401abf 48 8d 05        LEA        RAX,[s_data:_004030de]                           = "data: "
                 18 16 00 00
        00401ac6 48 89 c7        MOV        RDI=>s_data:_004030de,RAX                        = "data: "
        00401ac9 b8 00 00        MOV        EAX,0x0
                 00 00
        00401ace e8 5d f6        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401ad3 48 8b 45 90     MOV        RAX,qword ptr [RBP + local_78]
        00401ad7 48 8b 55 e8     MOV        RDX,qword ptr [RBP + local_20]
        00401adb 48 8d 4a 28     LEA        RCX,[RDX + 0x28]
        00401adf 48 89 c2        MOV        RDX,RAX
        00401ae2 48 89 ce        MOV        RSI,RCX
        00401ae5 bf 00 00        MOV        EDI,0x0
                 00 00
        00401aea e8 47 fb        CALL       FUN_00401636                                     undefined FUN_00401636()
                 ff ff
        00401aef 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00401af3 48 83 7d        CMP        qword ptr [RBP + local_10],0x0
                 f8 00
        00401af8 79 08           JNS        LAB_00401b02
        00401afa 48 c7 45        MOV        qword ptr [RBP + local_10],0x0
                 f8 00 00 
                 00 00
                             LAB_00401b02                                    XREF[1]:     00401af8(j)  
        00401b02 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401b06 48 8b 40 20     MOV        RAX,qword ptr [RAX + 0x20]
        00401b0a 48 85 c0        TEST       RAX,RAX
        00401b0d 74 38           JZ         LAB_00401b47
        00401b0f 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401b13 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        00401b17 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401b1b 48 8b 40 20     MOV        RAX,qword ptr [RAX + 0x20]
        00401b1f 48 39 45 f0     CMP        qword ptr [RBP + local_18],RAX
        00401b23 72 10           JC         LAB_00401b35
        00401b25 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00401b29 48 8b 40 20     MOV        RAX,qword ptr [RAX + 0x20]
        00401b2d 48 83 e8 01     SUB        RAX,0x1
        00401b31 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
                             LAB_00401b35                                    XREF[1]:     00401b23(j)  
        00401b35 48 8b 55 e8     MOV        RDX,qword ptr [RBP + local_20]
        00401b39 48 8b 45 f0     MOV        RAX,qword ptr [RBP + local_18]
        00401b3d 48 01 d0        ADD        RAX,RDX
        00401b40 48 83 c0 28     ADD        RAX,0x28
        00401b44 c6 00 00        MOV        byte ptr [RAX],0x0
                             LAB_00401b47                                    XREF[1]:     00401b0d(j)  
        00401b47 48 8d 05        LEA        RAX,[s_[wrote]_004030e5]                         = "[wrote]"
                 97 15 00 00
        00401b4e 48 89 c7        MOV        RDI=>s_[wrote]_004030e5,RAX                      = "[wrote]"
        00401b51 e8 ba f5        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
                             LAB_00401b56                                    XREF[4]:     004019e2(j), 00401a21(j), 
                                                                                          00401a91(j), 00401aba(j)  
        00401b56 c9              LEAVE
        00401b57 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401b58()
             undefined         <UNASSIGNED>   <RETURN>
             undefined         Stack[-0x48]:1 local_48                                XREF[2]:     00401b7f(*), 
                                                                                                   00401b98(*)  
             undefined4        Stack[-0x4c]:4 local_4c                                XREF[6]:     00401b64(W), 
                                                                                                   00401b94(*), 
                                                                                                   00401bbf(R), 
                                                                                                   00401bcd(R), 
                                                                                                   00401bfb(R), 
                                                                                                   00401c1b(R)  
                             FUN_00401b58                                    XREF[3]:     FUN_00401f4b:0040206e(c), 
                                                                                          0040326c, 004034f0(*)  
        00401b58 f3 0f 1e fa     ENDBR64
        00401b5c 55              PUSH       RBP
        00401b5d 48 89 e5        MOV        RBP,RSP
        00401b60 48 83 ec 50     SUB        RSP,0x50
        00401b64 c7 45 bc        MOV        dword ptr [RBP + local_4c],0xffffffff
                 ff ff ff ff
        00401b6b 48 8d 05        LEA        RAX,[s_idx:_004030b9]                            = "idx: "
                 47 15 00 00
        00401b72 48 89 c7        MOV        RDI=>s_idx:_004030b9,RAX                         = "idx: "
        00401b75 b8 00 00        MOV        EAX,0x0
                 00 00
        00401b7a e8 b1 f5        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401b7f 48 8d 45 c0     LEA        RAX=>local_48,[RBP + -0x40]
        00401b83 be 40 00        MOV        ESI,0x40
                 00 00
        00401b88 48 89 c7        MOV        RDI,RAX
        00401b8b e8 28 fb        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        00401b90 85 c0           TEST       EAX,EAX
        00401b92 78 17           JS         LAB_00401bab
        00401b94 48 8d 55 bc     LEA        RDX=>local_4c,[RBP + -0x44]
        00401b98 48 8d 45 c0     LEA        RAX=>local_48,[RBP + -0x40]
        00401b9c 48 89 d6        MOV        RSI,RDX
        00401b9f 48 89 c7        MOV        RDI,RAX
        00401ba2 e8 ac fb        CALL       FUN_00401753                                     undefined FUN_00401753()
                 ff ff
        00401ba7 85 c0           TEST       EAX,EAX
        00401ba9 79 14           JNS        LAB_00401bbf
                             LAB_00401bab                                    XREF[1]:     00401b92(j)  
        00401bab 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 0d 15 00 00
        00401bb2 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401bb5 e8 56 f5        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401bba e9 87 00        JMP        LAB_00401c46
                 00 00
                             LAB_00401bbf                                    XREF[1]:     00401ba9(j)  
        00401bbf 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401bc2 89 c7           MOV        EDI,EAX
        00401bc4 e8 14 fc        CALL       FUN_004017dd                                     undefined FUN_004017dd()
                 ff ff
        00401bc9 85 c0           TEST       EAX,EAX
        00401bcb 74 1d           JZ         LAB_00401bea
        00401bcd 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401bd0 48 98           CDQE
        00401bd2 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401bda 48 8d 05        LEA        RAX,[DAT_004048c0]
                 df 2c 00 00
        00401be1 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401be5 48 85 c0        TEST       RAX,RAX
        00401be8 75 11           JNZ        LAB_00401bfb
                             LAB_00401bea                                    XREF[1]:     00401bcb(j)  
        00401bea 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 ce 14 00 00
        00401bf1 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401bf4 e8 17 f5        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401bf9 eb 4b           JMP        LAB_00401c46
                             LAB_00401bfb                                    XREF[1]:     00401be8(j)  
        00401bfb 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401bfe 48 98           CDQE
        00401c00 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401c08 48 8d 05        LEA        RAX,[DAT_004048c0]
                 b1 2c 00 00
        00401c0f 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401c13 48 89 c7        MOV        RDI,RAX
        00401c16 e8 65 f9        CALL       FUN_00401580                                     undefined FUN_00401580()
                 ff ff
        00401c1b 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401c1e 48 98           CDQE
        00401c20 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401c28 48 8d 05        LEA        RAX,[DAT_004048c0]
                 91 2c 00 00
        00401c2f 48 c7 04        MOV        qword ptr [RDX + RAX*0x1]=>DAT_004048b8,0x0
                 02 00 00 
                 00 00
        00401c37 48 8d 05        LEA        RAX,[s_[deleted]_004030ed]                       = "[deleted]"
                 af 14 00 00
        00401c3e 48 89 c7        MOV        RDI=>s_[deleted]_004030ed,RAX                    = "[deleted]"
        00401c41 e8 ca f4        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
                             LAB_00401c46                                    XREF[2]:     00401bba(j), 00401bf9(j)  
        00401c46 c9              LEAVE
        00401c47 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401c48()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[4]:     00401d03(W), 
                                                                                                   00401d07(R), 
                                                                                                   00401d0f(R), 
                                                                                                   00401d1a(R)  
             undefined         Stack[-0x58]:1 local_58                                XREF[2]:     00401c6f(*), 
                                                                                                   00401c88(*)  
             undefined4        Stack[-0x5c]:4 local_5c                                XREF[5]:     00401c54(W), 
                                                                                                   00401c84(*), 
                                                                                                   00401caf(R), 
                                                                                                   00401cbd(R), 
                                                                                                   00401ceb(R)  
                             FUN_00401c48                                    XREF[3]:     FUN_00401f4b:00402075(c), 
                                                                                          00403274, 00403510(*)  
        00401c48 f3 0f 1e fa     ENDBR64
        00401c4c 55              PUSH       RBP
        00401c4d 48 89 e5        MOV        RBP,RSP
        00401c50 48 83 ec 60     SUB        RSP,0x60
        00401c54 c7 45 ac        MOV        dword ptr [RBP + local_5c],0xffffffff
                 ff ff ff ff
        00401c5b 48 8d 05        LEA        RAX,[s_idx:_004030b9]                            = "idx: "
                 57 14 00 00
        00401c62 48 89 c7        MOV        RDI=>s_idx:_004030b9,RAX                         = "idx: "
        00401c65 b8 00 00        MOV        EAX,0x0
                 00 00
        00401c6a e8 c1 f4        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401c6f 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        00401c73 be 40 00        MOV        ESI,0x40
                 00 00
        00401c78 48 89 c7        MOV        RDI,RAX
        00401c7b e8 38 fa        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        00401c80 85 c0           TEST       EAX,EAX
        00401c82 78 17           JS         LAB_00401c9b
        00401c84 48 8d 55 ac     LEA        RDX=>local_5c,[RBP + -0x54]
        00401c88 48 8d 45 b0     LEA        RAX=>local_58,[RBP + -0x50]
        00401c8c 48 89 d6        MOV        RSI,RDX
        00401c8f 48 89 c7        MOV        RDI,RAX
        00401c92 e8 bc fa        CALL       FUN_00401753                                     undefined FUN_00401753()
                 ff ff
        00401c97 85 c0           TEST       EAX,EAX
        00401c99 79 14           JNS        LAB_00401caf
                             LAB_00401c9b                                    XREF[1]:     00401c82(j)  
        00401c9b 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 1d 14 00 00
        00401ca2 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401ca5 e8 66 f4        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401caa e9 8c 00        JMP        LAB_00401d3b
                 00 00
                             LAB_00401caf                                    XREF[1]:     00401c99(j)  
        00401caf 8b 45 ac        MOV        EAX,dword ptr [RBP + local_5c]
        00401cb2 89 c7           MOV        EDI,EAX
        00401cb4 e8 24 fb        CALL       FUN_004017dd                                     undefined FUN_004017dd()
                 ff ff
        00401cb9 85 c0           TEST       EAX,EAX
        00401cbb 74 1d           JZ         LAB_00401cda
        00401cbd 8b 45 ac        MOV        EAX,dword ptr [RBP + local_5c]
        00401cc0 48 98           CDQE
        00401cc2 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401cca 48 8d 05        LEA        RAX,[DAT_004048c0]
                 ef 2b 00 00
        00401cd1 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401cd5 48 85 c0        TEST       RAX,RAX
        00401cd8 75 11           JNZ        LAB_00401ceb
                             LAB_00401cda                                    XREF[1]:     00401cbb(j)  
        00401cda 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 de 13 00 00
        00401ce1 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401ce4 e8 27 f4        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401ce9 eb 50           JMP        LAB_00401d3b
                             LAB_00401ceb                                    XREF[1]:     00401cd8(j)  
        00401ceb 8b 45 ac        MOV        EAX,dword ptr [RBP + local_5c]
        00401cee 48 98           CDQE
        00401cf0 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401cf8 48 8d 05        LEA        RAX,[DAT_004048c0]
                 c1 2b 00 00
        00401cff 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401d03 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00401d07 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401d0b 48 8b 50 20     MOV        RDX,qword ptr [RAX + 0x20]
        00401d0f 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401d13 48 8b 40 18     MOV        RAX,qword ptr [RAX + 0x18]
        00401d17 48 89 c6        MOV        RSI,RAX
        00401d1a 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00401d1e 48 89 d1        MOV        RCX,RDX
        00401d21 48 89 f2        MOV        RDX,RSI
        00401d24 48 89 c6        MOV        RSI,RAX
        00401d27 48 8d 05        LEA        RAX,[s_[info]_addr=0x%lx_out=0x%lx_len=_004030   = "[info] addr=0x%lx out=0x%lx l
                 ca 13 00 00
        00401d2e 48 89 c7        MOV        RDI=>s_[info]_addr=0x%lx_out=0x%lx_len=_004030   = "[info] addr=0x%lx out=0x%lx l
        00401d31 b8 00 00        MOV        EAX,0x0
                 00 00
        00401d36 e8 f5 f3        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
                             LAB_00401d3b                                    XREF[2]:     00401caa(j), 00401ce9(j)  
        00401d3b c9              LEAVE
        00401d3c c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401d3d()
             undefined         <UNASSIGNED>   <RETURN>
             undefined         Stack[-0x48]:1 local_48                                XREF[2]:     00401d64(*), 
                                                                                                   00401d7d(*)  
             undefined4        Stack[-0x4c]:4 local_4c                                XREF[5]:     00401d49(W), 
                                                                                                   00401d79(*), 
                                                                                                   00401da1(R), 
                                                                                                   00401daf(R), 
                                                                                                   00401ddd(R)  
                             FUN_00401d3d                                    XREF[3]:     FUN_00401f4b:0040207c(c), 
                                                                                          0040327c, 00403530(*)  
        00401d3d f3 0f 1e fa     ENDBR64
        00401d41 55              PUSH       RBP
        00401d42 48 89 e5        MOV        RBP,RSP
        00401d45 48 83 ec 50     SUB        RSP,0x50
        00401d49 c7 45 bc        MOV        dword ptr [RBP + local_4c],0xffffffff
                 ff ff ff ff
        00401d50 48 8d 05        LEA        RAX,[s_idx:_004030b9]                            = "idx: "
                 62 13 00 00
        00401d57 48 89 c7        MOV        RDI=>s_idx:_004030b9,RAX                         = "idx: "
        00401d5a b8 00 00        MOV        EAX,0x0
                 00 00
        00401d5f e8 cc f3        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401d64 48 8d 45 c0     LEA        RAX=>local_48,[RBP + -0x40]
        00401d68 be 40 00        MOV        ESI,0x40
                 00 00
        00401d6d 48 89 c7        MOV        RDI,RAX
        00401d70 e8 43 f9        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        00401d75 85 c0           TEST       EAX,EAX
        00401d77 78 17           JS         LAB_00401d90
        00401d79 48 8d 55 bc     LEA        RDX=>local_4c,[RBP + -0x44]
        00401d7d 48 8d 45 c0     LEA        RAX=>local_48,[RBP + -0x40]
        00401d81 48 89 d6        MOV        RSI,RDX
        00401d84 48 89 c7        MOV        RDI,RAX
        00401d87 e8 c7 f9        CALL       FUN_00401753                                     undefined FUN_00401753()
                 ff ff
        00401d8c 85 c0           TEST       EAX,EAX
        00401d8e 79 11           JNS        LAB_00401da1
                             LAB_00401d90                                    XREF[1]:     00401d77(j)  
        00401d90 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 28 13 00 00
        00401d97 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401d9a e8 71 f3        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401d9f eb 6a           JMP        LAB_00401e0b
                             LAB_00401da1                                    XREF[1]:     00401d8e(j)  
        00401da1 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401da4 89 c7           MOV        EDI,EAX
        00401da6 e8 32 fa        CALL       FUN_004017dd                                     undefined FUN_004017dd()
                 ff ff
        00401dab 85 c0           TEST       EAX,EAX
        00401dad 74 1d           JZ         LAB_00401dcc
        00401daf 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401db2 48 98           CDQE
        00401db4 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401dbc 48 8d 05        LEA        RAX,[DAT_004048c0]
                 fd 2a 00 00
        00401dc3 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401dc7 48 85 c0        TEST       RAX,RAX
        00401dca 75 11           JNZ        LAB_00401ddd
                             LAB_00401dcc                                    XREF[1]:     00401dad(j)  
        00401dcc 48 8d 05        LEA        RAX,[s_bad_idx_004030bf]                         = "bad idx"
                 ec 12 00 00
        00401dd3 48 89 c7        MOV        RDI=>s_bad_idx_004030bf,RAX                      = "bad idx"
        00401dd6 e8 35 f3        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401ddb eb 2e           JMP        LAB_00401e0b
                             LAB_00401ddd                                    XREF[1]:     00401dca(j)  
        00401ddd 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00401de0 48 98           CDQE
        00401de2 48 8d 14        LEA        RDX,[RAX*0x8]
                 c5 00 00 
                 00 00
        00401dea 48 8d 05        LEA        RAX,[DAT_004048c0]
                 cf 2a 00 00
        00401df1 48 8b 04 02     MOV        RAX,qword ptr [RDX + RAX*0x1]=>DAT_004048b8
        00401df5 48 89 05        MOV        qword ptr [DAT_00404940],RAX
                 44 2b 00 00
        00401dfc 48 8d 05        LEA        RAX,[s_[runner_set]_0040311d]                    = "[runner set]"
                 1a 13 00 00
        00401e03 48 89 c7        MOV        RDI=>s_[runner_set]_0040311d,RAX                 = "[runner set]"
        00401e06 e8 05 f3        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
                             LAB_00401e0b                                    XREF[2]:     00401d9f(j), 00401ddb(j)  
        00401e0b c9              LEAVE
        00401e0c c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401e0d()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401e0d                                    XREF[3]:     FUN_00401f4b:00402083(c), 
                                                                                          00403284, 00403550(*)  
        00401e0d f3 0f 1e fa     ENDBR64
        00401e11 55              PUSH       RBP
        00401e12 48 89 e5        MOV        RBP,RSP
        00401e15 48 8b 05        MOV        RAX,qword ptr [DAT_00404940]
                 24 2b 00 00
        00401e1c 48 85 c0        TEST       RAX,RAX
        00401e1f 75 11           JNZ        LAB_00401e32
        00401e21 48 8d 05        LEA        RAX,[s_[no_runner]_0040312a]                     = "[no runner]"
                 02 13 00 00
        00401e28 48 89 c7        MOV        RDI=>s_[no_runner]_0040312a,RAX                  = "[no runner]"
        00401e2b e8 e0 f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401e30 eb 1b           JMP        LAB_00401e4d
                             LAB_00401e32                                    XREF[1]:     00401e1f(j)  
        00401e32 48 8b 05        MOV        RAX,qword ptr [DAT_00404940]
                 07 2b 00 00
        00401e39 48 8b 40 10     MOV        RAX,qword ptr [RAX + 0x10]
        00401e3d 48 8b 15        MOV        RDX,qword ptr [DAT_00404940]
                 fc 2a 00 00
        00401e44 48 83 c2 28     ADD        RDX,0x28
        00401e48 48 89 d7        MOV        RDI,RDX
        00401e4b ff d0           CALL       RAX
                             LAB_00401e4d                                    XREF[1]:     00401e30(j)  
        00401e4d 5d              POP        RBP
        00401e4e c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401e4f()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401e4f                                    XREF[3]:     FUN_00401f4b:00401ff3(c), 
                                                                                          0040328c, 00403570(*)  
        00401e4f f3 0f 1e fa     ENDBR64
        00401e53 55              PUSH       RBP
        00401e54 48 89 e5        MOV        RBP,RSP
        00401e57 48 8d 05        LEA        RAX,[s_===_lulocator_===_00403136]               = "=== lulocator ==="
                 d8 12 00 00
        00401e5e 48 89 c7        MOV        RDI=>s_===_lulocator_===_00403136,RAX            = "=== lulocator ==="
        00401e61 e8 aa f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401e66 48 8d 05        LEA        RAX,[s_1)_new_00403148]                          = "1) new"
                 db 12 00 00
        00401e6d 48 89 c7        MOV        RDI=>s_1)_new_00403148,RAX                       = "1) new"
        00401e70 e8 9b f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401e75 48 8d 05        LEA        RAX,[s_2)_write_0040314f]                        = "2) write"
                 d3 12 00 00
        00401e7c 48 89 c7        MOV        RDI=>s_2)_write_0040314f,RAX                     = "2) write"
        00401e7f e8 8c f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401e84 48 8d 05        LEA        RAX,[s_3)_delete_00403158]                       = "3) delete"
                 cd 12 00 00
        00401e8b 48 89 c7        MOV        RDI=>s_3)_delete_00403158,RAX                    = "3) delete"
        00401e8e e8 7d f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401e93 48 8d 05        LEA        RAX,[s_4)_info_00403162]                         = "4) info"
                 c8 12 00 00
        00401e9a 48 89 c7        MOV        RDI=>s_4)_info_00403162,RAX                      = "4) info"
        00401e9d e8 6e f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401ea2 48 8d 05        LEA        RAX,[s_5)_set_runner_0040316a]                   = "5) set_runner"
                 c1 12 00 00
        00401ea9 48 89 c7        MOV        RDI=>s_5)_set_runner_0040316a,RAX                = "5) set_runner"
        00401eac e8 5f f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401eb1 48 8d 05        LEA        RAX,[s_6)_run_00403178]                          = "6) run"
                 c0 12 00 00
        00401eb8 48 89 c7        MOV        RDI=>s_6)_run_00403178,RAX                       = "6) run"
        00401ebb e8 50 f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401ec0 48 8d 05        LEA        RAX,[s_7)_quit_0040317f]                         = "7) quit"
                 b8 12 00 00
        00401ec7 48 89 c7        MOV        RDI=>s_7)_quit_0040317f,RAX                      = "7) quit"
        00401eca e8 41 f2        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401ecf 48 8d 05        LEA        RAX,[DAT_00403187]                               = 3Eh    >
                 b1 12 00 00
        00401ed6 48 89 c7        MOV        RDI=>DAT_00403187,RAX                            = 3Eh    >
        00401ed9 b8 00 00        MOV        EAX,0x0
                 00 00
        00401ede e8 4d f2        CALL       <EXTERNAL>::printf                               int printf(char * __format, ...)
                 ff ff
        00401ee3 90              NOP
        00401ee4 5d              POP        RBP
        00401ee5 c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401ee6()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00401ee6                                    XREF[3]:     FUN_00401f4b:00401fb8(c), 
                                                                                          00403294, 00403590(*)  
        00401ee6 f3 0f 1e fa     ENDBR64
        00401eea 55              PUSH       RBP
        00401eeb 48 89 e5        MOV        RBP,RSP
        00401eee 41 b9 00        MOV        R9D,0x0
                 00 00 00
        00401ef4 41 b8 ff        MOV        R8D,0xffffffff
                 ff ff ff
        00401efa b9 22 00        MOV        ECX,0x22
                 00 00
        00401eff ba 03 00        MOV        EDX,0x3
                 00 00
        00401f04 be 00 00        MOV        ESI,0x40000
                 04 00
        00401f09 bf 00 00        MOV        EDI,0x0
                 00 00
        00401f0e e8 0d f2        CALL       <EXTERNAL>::mmap                                 void * mmap(void * __addr, size_
                 ff ff
        00401f13 48 89 05        MOV        qword ptr [DAT_004048a0],RAX
                 86 29 00 00
        00401f1a 48 8b 05        MOV        RAX,qword ptr [DAT_004048a0]
                 7f 29 00 00
        00401f21 48 83 f8 ff     CMP        RAX,-0x1
        00401f25 75 12           JNZ        LAB_00401f39
        00401f27 48 c7 05        MOV        qword ptr [DAT_004048a0],0x0
                 6e 29 00 
                 00 00 00 
        00401f32 b8 ff ff        MOV        EAX,0xffffffff
                 ff ff
        00401f37 eb 10           JMP        LAB_00401f49
                             LAB_00401f39                                    XREF[1]:     00401f25(j)  
        00401f39 48 c7 05        MOV        qword ptr [DAT_004048a8],0x0
                 64 29 00 
                 00 00 00 
        00401f44 b8 00 00        MOV        EAX,0x0
                 00 00
                             LAB_00401f49                                    XREF[1]:     00401f37(j)  
        00401f49 5d              POP        RBP
        00401f4a c3              RET
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00401f4b()
             undefined         <UNASSIGNED>   <RETURN>
             undefined         Stack[-0x48]:1 local_48                                XREF[2]:     00401ff8(*), 
                                                                                                   00402011(*)  
             undefined4        Stack[-0x4c]:4 local_4c                                XREF[3]:     00401f57(W), 
                                                                                                   0040200d(*), 
                                                                                                   00402035(R)  
                             FUN_00401f4b                                    XREF[3]:     entry:004011c8(*), 0040329c, 
                                                                                          004035b0(*)  
        00401f4b f3 0f 1e fa     ENDBR64
        00401f4f 55              PUSH       RBP
        00401f50 48 89 e5        MOV        RBP,RSP
        00401f53 48 83 ec 50     SUB        RSP,0x50
        00401f57 c7 45 bc        MOV        dword ptr [RBP + local_4c],0x0
                 00 00 00 00
        00401f5e 48 8b 05        MOV        RAX,qword ptr [stdout]
                 fb 28 00 00
        00401f65 b9 00 00        MOV        ECX,0x0
                 00 00
        00401f6a ba 02 00        MOV        EDX,0x2
                 00 00
        00401f6f be 00 00        MOV        ESI,0x0
                 00 00
        00401f74 48 89 c7        MOV        RDI,RAX
        00401f77 e8 04 f2        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00401f7c 48 8b 05        MOV        RAX,qword ptr [stdin]
                 ed 28 00 00
        00401f83 b9 00 00        MOV        ECX,0x0
                 00 00
        00401f88 ba 02 00        MOV        EDX,0x2
                 00 00
        00401f8d be 00 00        MOV        ESI,0x0
                 00 00
        00401f92 48 89 c7        MOV        RDI,RAX
        00401f95 e8 e6 f1        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00401f9a 48 8b 05        MOV        RAX,qword ptr [stderr]
                 df 28 00 00
        00401fa1 b9 00 00        MOV        ECX,0x0
                 00 00
        00401fa6 ba 02 00        MOV        EDX,0x2
                 00 00
        00401fab be 00 00        MOV        ESI,0x0
                 00 00
        00401fb0 48 89 c7        MOV        RDI,RAX
        00401fb3 e8 c8 f1        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00401fb8 e8 29 ff        CALL       FUN_00401ee6                                     undefined FUN_00401ee6()
                 ff ff
        00401fbd 85 c0           TEST       EAX,EAX
        00401fbf 79 19           JNS        LAB_00401fda
        00401fc1 48 8d 05        LEA        RAX,[s_arena_init_failed_0040318a]               = "arena init failed"
                 c2 11 00 00
        00401fc8 48 89 c7        MOV        RDI=>s_arena_init_failed_0040318a,RAX            = "arena init failed"
        00401fcb e8 40 f1        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00401fd0 b8 01 00        MOV        EAX,0x1
                 00 00
        00401fd5 e9 de 00        JMP        LAB_004020b8
                 00 00
                             LAB_00401fda                                    XREF[1]:     00401fbf(j)  
        00401fda ba 80 00        MOV        EDX,0x80
                 00 00
        00401fdf be 00 00        MOV        ESI,0x0
                 00 00
        00401fe4 48 8d 05        LEA        RAX,[DAT_004048c0]
                 d5 28 00 00
        00401feb 48 89 c7        MOV        RDI=>DAT_004048c0,RAX
        00401fee e8 4d f1        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
                             LAB_00401ff3                                    XREF[1]:     004020b3(j)  
        00401ff3 e8 57 fe        CALL       FUN_00401e4f                                     undefined FUN_00401e4f()
                 ff ff
        00401ff8 48 8d 45 c0     LEA        RAX=>local_48,[RBP + -0x40]
        00401ffc be 40 00        MOV        ESI,0x40
                 00 00
        00402001 48 89 c7        MOV        RDI,RAX
        00402004 e8 af f6        CALL       FUN_004016b8                                     undefined FUN_004016b8()
                 ff ff
        00402009 85 c0           TEST       EAX,EAX
        0040200b 78 17           JS         LAB_00402024
        0040200d 48 8d 55 bc     LEA        RDX=>local_4c,[RBP + -0x44]
        00402011 48 8d 45 c0     LEA        RAX=>local_48,[RBP + -0x40]
        00402015 48 89 d6        MOV        RSI,RDX
        00402018 48 89 c7        MOV        RDI,RAX
        0040201b e8 33 f7        CALL       FUN_00401753                                     undefined FUN_00401753()
                 ff ff
        00402020 85 c0           TEST       EAX,EAX
        00402022 79 11           JNS        LAB_00402035
                             LAB_00402024                                    XREF[1]:     0040200b(j)  
        00402024 48 8d 05        LEA        RAX,[s_unknown_command_0040319c]                 = "unknown command"
                 71 11 00 00
        0040202b 48 89 c7        MOV        RDI=>s_unknown_command_0040319c,RAX              = "unknown command"
        0040202e e8 dd f0        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00402033 eb 7e           JMP        LAB_004020b3
                             LAB_00402035                                    XREF[1]:     00402022(j)  
        00402035 8b 45 bc        MOV        EAX,dword ptr [RBP + local_4c]
        00402038 83 f8 07        CMP        EAX,0x7
        0040203b 77 66           JA         switchD_0040205d::caseD_0
        0040203d 89 c0           MOV        EAX,EAX
        0040203f 48 8d 14        LEA        RDX,[RAX*0x4]
                 85 00 00 
                 00 00
        00402047 48 8d 05        LEA        RAX,[switchD_0040205d::switchdataD_004031b0]     = FFFFEEF3h
                 62 11 00 00
        0040204e 8b 04 02        MOV        EAX=>switchD_0040205d::switchdataD_004031b0,dw   = FFFFEEF3h
        00402051 48 98           CDQE
        00402053 48 8d 15        LEA        RDX,[switchD_0040205d::switchdataD_004031b0]     = FFFFEEF3h
                 56 11 00 00
        0040205a 48 01 d0        ADD        RAX,RDX
                             switchD_0040205d::switchD
        0040205d 3e ff e0        JMP        RAX
                             switchD_0040205d::caseD_1                       XREF[1]:     0040205d(j)  
        00402060 e8 9d f7        CALL       FUN_00401802                                     undefined FUN_00401802()
                 ff ff
        00402065 eb 4c           JMP        LAB_004020b3
                             switchD_0040205d::caseD_2                       XREF[1]:     0040205d(j)  
        00402067 e8 0c f9        CALL       FUN_00401978                                     undefined FUN_00401978()
                 ff ff
        0040206c eb 45           JMP        LAB_004020b3
                             switchD_0040205d::caseD_3                       XREF[1]:     0040205d(j)  
        0040206e e8 e5 fa        CALL       FUN_00401b58                                     undefined FUN_00401b58()
                 ff ff
        00402073 eb 3e           JMP        LAB_004020b3
                             switchD_0040205d::caseD_4                       XREF[1]:     0040205d(j)  
        00402075 e8 ce fb        CALL       FUN_00401c48                                     undefined FUN_00401c48()
                 ff ff
        0040207a eb 37           JMP        LAB_004020b3
                             switchD_0040205d::caseD_5                       XREF[1]:     0040205d(j)  
        0040207c e8 bc fc        CALL       FUN_00401d3d                                     undefined FUN_00401d3d()
                 ff ff
        00402081 eb 30           JMP        LAB_004020b3
                             switchD_0040205d::caseD_6                       XREF[1]:     0040205d(j)  
        00402083 e8 85 fd        CALL       FUN_00401e0d                                     undefined FUN_00401e0d()
                 ff ff
        00402088 eb 29           JMP        LAB_004020b3
                             switchD_0040205d::caseD_7                       XREF[1]:     0040205d(j)  
        0040208a 48 8d 05        LEA        RAX,[DAT_004031ac]                               = 62h    b
                 1b 11 00 00
        00402091 48 89 c7        MOV        RDI=>DAT_004031ac,RAX                            = 62h    b
        00402094 e8 77 f0        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        00402099 bf 00 00        MOV        EDI,0x0
                 00 00
        0040209e e8 ed f0        CALL       <EXTERNAL>::exit                                 void exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             switchD_0040205d::caseD_0                       XREF[2]:     0040203b(j), 0040205d(j)  
        004020a3 48 8d 05        LEA        RAX,[s_unknown_command_0040319c]                 = "unknown command"
                 f2 10 00 00
        004020aa 48 89 c7        MOV        RDI=>s_unknown_command_0040319c,RAX              = "unknown command"
        004020ad e8 5e f0        CALL       <EXTERNAL>::puts                                 int puts(char * __s)
                 ff ff
        004020b2 90              NOP
                             LAB_004020b3                                    XREF[7]:     00402033(j), 00402065(j), 
                                                                                          0040206c(j), 00402073(j), 
                                                                                          0040207a(j), 00402081(j), 
                                                                                          00402088(j)  
        004020b3 e9 3b ff        JMP        LAB_00401ff3
                 ff ff
                             LAB_004020b8                                    XREF[1]:     00401fd5(j)  
        004020b8 c9              LEAVE
        004020b9 c3              RET
                             //
                             // .fini
                             // SHT_PROGBITS  [0x4020bc - 0x4020c8]
                             // ram:004020bc-ram:004020c8
                             //
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined _DT_FINI()
             undefined         <UNASSIGNED>   <RETURN>
                             __DT_FINI                                       XREF[3]:     Entry Point(*), 00404608(*), 
                             _DT_FINI                                                     _elfSectionHeaders::00000410(*)  
        004020bc f3 0f 1e fa     ENDBR64
