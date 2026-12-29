
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00404fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00404fe0)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00404ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00404fd8)
            (FUN_00402994,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00401240

void FUN_00401240(void)

{
  return;
}


// Function: FUN_00401250

/* WARNING: Removing unreachable block (ram,0x0040125d) */
/* WARNING: Removing unreachable block (ram,0x00401267) */

void FUN_00401250(void)

{
  return;
}


// Function: FUN_00401280

/* WARNING: Removing unreachable block (ram,0x0040129f) */
/* WARNING: Removing unreachable block (ram,0x004012a9) */

void FUN_00401280(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00405088 == '\0') {
    FUN_00401250();
    DAT_00405088 = 1;
    return;
  }
  return;
}


// Function: FUN_004012f6

/* WARNING: Removing unreachable block (ram,0x00401e25) */
/* WARNING: Removing unreachable block (ram,0x00401ed5) */
/* WARNING: Removing unreachable block (ram,0x00401e6d) */
/* WARNING: Removing unreachable block (ram,0x00402881) */
/* WARNING: Removing unreachable block (ram,0x004028d3) */
/* WARNING: Removing unreachable block (ram,0x0040288d) */
/* WARNING: Removing unreachable block (ram,0x0040274a) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xfffffffffffffc68 : 0x00401f18 */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

void FUN_004012f6(void)

{
  byte bVar1;
  uint uVar2;
  int __fd;
  ulong uVar3;
  void *__dest;
  char *pcVar4;
  uint uVar5;
  long in_FS_OFFSET;
  uint local_610;
  uint local_60c;
  uint local_608;
  uint local_604;
  uint local_600;
  uint local_5fc;
  int local_5f8;
  uint local_5f4;
  int local_5f0;
  uint local_5ec;
  uint local_5e4;
  uint local_5e0;
  int local_5d8;
  uint uStack_5b8;
  uint uStack_5b0;
  void *local_580;
  undefined1 *local_578;
  ulong uStack_4d0;
  long alStack_488 [14];
  SHA256_CTX SStack_418;
  undefined1 local_3a8 [8];
  code *local_3a0 [15];
  byte local_328 [16];
  byte local_318 [32];
  undefined8 local_2f8;
  undefined8 local_2f0;
  undefined8 local_2e8;
  undefined8 local_2e0;
  byte local_2d8 [32];
  uchar auStack_2b8 [32];
  undefined1 auStack_298 [32];
  undefined8 local_278;
  undefined8 local_270;
  undefined8 local_268;
  undefined8 local_260;
  undefined1 local_258;
  undefined1 local_257;
  undefined1 local_256;
  undefined1 local_255;
  undefined8 local_248;
  undefined8 local_240;
  undefined8 local_238;
  undefined8 local_230;
  undefined1 local_228;
  undefined1 local_227;
  undefined1 uStack_226;
  undefined1 uStack_225;
  undefined1 uStack_224;
  undefined1 uStack_223;
  byte abStack_218 [256];
  undefined1 auStack_118 [264];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_580 = mmap((void *)0x133700,0x1000,3,0x32,-1,0);
  if (((local_580 != (void *)0xffffffffffffffff) ||
      (local_580 = mmap((void *)0x0,0x1000,3,0x22,-1,0), local_580 != (void *)0xffffffffffffffff))
     && (uVar3 = read(0,local_580,0x100), 0 < (long)uVar3)) {
    for (local_610 = 0; local_610 < 0x1e; local_610 = local_610 + 1) {
      local_318[local_610] = (&DAT_00403060)[local_610] ^ 0xa5;
    }
    for (local_60c = 0; local_60c < 0x10; local_60c = local_60c + 1) {
      local_328[local_60c] = (&DAT_00403080)[local_60c] ^ (&DAT_00403090)[local_60c];
    }
    local_608 = 0x20 - (uint)uVar3 % 0x20;
    if (local_608 == 0) {
      local_608 = 0x20;
    }
    uVar2 = local_608 + (uint)uVar3;
    __dest = (void *)((long)local_580 + 0x400);
    memcpy(__dest,local_580,uVar3 & 0xffffffff);
    memset((void *)((long)__dest + (uVar3 & 0xffffffff)),local_608 & 0xff,(ulong)local_608);
    SHA256_Init((SHA256_CTX *)local_3a8);
    SHA256_Update((SHA256_CTX *)local_3a8,local_318,0x1e);
    SHA256_Update((SHA256_CTX *)local_3a8,local_328,0x10);
    SHA256_Final((uchar *)&local_2f8,(SHA256_CTX *)local_3a8);
    for (local_604 = 0; local_604 < 0x1e; local_604 = local_604 + 1) {
      local_318[local_604] = 0;
    }
    for (local_600 = 0; local_600 < 0x10; local_600 = local_600 + 1) {
      local_328[local_600] = 0;
    }
    for (local_5fc = 0; local_5fc < 0x100; local_5fc = local_5fc + 1) {
      abStack_218[local_5fc] = (byte)local_5fc;
    }
    local_5f8 = 0;
    local_5f4 = 0x20;
    local_278 = local_2f8;
    local_270 = local_2f0;
    local_268 = local_2e8;
    local_260 = local_2e0;
    for (local_5f0 = 0xff; 0 < local_5f0; local_5f0 = local_5f0 + -1) {
      if (0x1f < local_5f4) {
        local_258 = (undefined1)local_5f8;
        local_257 = (undefined1)((uint)local_5f8 >> 8);
        local_256 = (undefined1)((uint)local_5f8 >> 0x10);
        local_255 = (undefined1)((uint)local_5f8 >> 0x18);
        SHA256_Init((SHA256_CTX *)local_3a8);
        SHA256_Update((SHA256_CTX *)local_3a8,&local_278,0x24);
        SHA256_Final(local_2d8,(SHA256_CTX *)local_3a8);
        local_5f8 = local_5f8 + 1;
        local_5f4 = 0;
      }
      uVar5 = (uint)local_2d8[local_5f4] % (local_5f0 + 1U);
      bVar1 = abStack_218[local_5f0];
      abStack_218[local_5f0] = abStack_218[uVar5];
      abStack_218[uVar5] = bVar1;
      local_5f4 = local_5f4 + 1;
    }
    for (local_5ec = 0; local_5ec < 0x100; local_5ec = local_5ec + 1) {
      auStack_118[(int)(uint)abStack_218[local_5ec]] = (char)local_5ec;
    }
    local_248 = local_2f8;
    local_240 = local_2f0;
    local_238 = local_2e8;
    local_230 = local_2e0;
    local_228 = 0x4b;
    local_227 = 0x53;
    for (local_5e4 = 0; local_5e4 < 0x1e; local_5e4 = local_5e4 + 1) {
    }
    for (local_5e0 = 0; local_5e0 < 0x10; local_5e0 = local_5e0 + 1) {
    }
    for (local_578 = &DAT_004020de; local_578 < &LAB_0040274b; local_578 = local_578 + 1) {
    }
    local_3a8 = (undefined1  [8])&LAB_00401fd3;
    local_3a0[0] = (code *)&DAT_00402089;
    local_3a0[1] = (code *)&DAT_004020de;
    local_3a0[2] = (code *)&DAT_00402123;
    local_3a0[3] = (code *)&DAT_0040218a;
    local_3a0[4] = (code *)&LAB_004021f7;
    local_3a0[5] = (code *)&LAB_00402215;
    local_3a0[6] = (code *)&DAT_0040228e;
    local_3a0[7] = (code *)&DAT_004022e1;
    local_3a0[8] = (code *)&DAT_004023f0;
    local_3a0[9] = (code *)&DAT_00402493;
    local_3a0[10] = (code *)&DAT_0040254d;
    local_3a0[0xb] = (code *)&DAT_00402648;
    local_3a0[0xc] = (code *)&DAT_004026b3;
    local_3a0[0xd] = (code *)&LAB_0040274b;
    for (local_5d8 = 0; local_5d8 < 0xe; local_5d8 = local_5d8 + 1) {
      alStack_488[local_5d8] =
           *(long *)(local_3a8 + (long)(local_5d8 + 1) * 8) -
           *(long *)(local_3a8 + (long)local_5d8 * 8);
    }
    mprotect(_DT_INIT,0x2000,7);
    if (uVar2 / 0x20 != 0) {
      memcpy(auStack_298,__dest,0x20);
      uStack_226 = 0;
      uStack_225 = 0;
      uStack_224 = 0;
      uStack_223 = 0;
      SHA256_Init(&SStack_418);
      SHA256_Update(&SStack_418,&local_248,0x26);
      SHA256_Final(auStack_2b8,&SStack_418);
      for (uStack_4d0 = 0; uStack_4d0 < (ulong)alStack_488[2]; uStack_4d0 = uStack_4d0 + 1) {
        local_3a0[1][uStack_4d0] =
             (code)((byte)local_3a0[1][uStack_4d0] ^ (char)uStack_4d0 * '\r' + 0x4aU ^ 0xcb);
      }
                    /* WARNING: Could not recover jumptable at 0x00401fd1. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*local_3a0[1])();
      return;
    }
    pcVar4 = getenv("X");
    if (pcVar4 != (char *)0x0) {
      dprintf(1,"# block_id  vaddr  size\n");
      for (uStack_5b8 = 0; (int)uStack_5b8 < 0xe; uStack_5b8 = uStack_5b8 + 1) {
        dprintf(1,"%d  0x%lx  %zu\n",(ulong)uStack_5b8,
                *(undefined8 *)(local_3a8 + (long)(int)uStack_5b8 * 8),alStack_488[(int)uStack_5b8])
        ;
      }
      dprintf(1,"NOP  0x%lx  %zu\n",0x401bda,0xe8);
                    /* WARNING: Subroutine does not return */
      _exit(0);
    }
    for (uStack_5b0 = 0; uStack_5b0 < 0x20; uStack_5b0 = uStack_5b0 + 1) {
      *(undefined1 *)((long)&local_2f8 + (ulong)uStack_5b0) = 0;
    }
    __fd = open("enc.sky",0x241,0x1a4);
    if (-1 < __fd) {
      write(__fd,__dest,(ulong)uVar2);
      close(__fd);
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00402994

undefined8 FUN_00402994(void)

{
  FUN_004012f6();
  return 0;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

