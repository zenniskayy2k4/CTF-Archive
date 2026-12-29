
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403fe0)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}


// Function: FUN_004010d0

undefined8 FUN_004010d0(int param_1,undefined8 *param_2)

{
  char *__s1;
  char *__s;
  int iVar1;
  void *__buf;
  size_t sVar2;
  size_t local_30 [2];
  
  if (param_1 == 3) {
    __s1 = (char *)param_2[2];
    __s = (char *)param_2[1];
    __buf = (void *)FUN_00401404(local_30);
    iVar1 = strcmp(__s1,"encrypt");
    if (iVar1 == 0) {
      sVar2 = strlen(__s);
      FUN_00401369(__buf,local_30[0] * 8,__s,sVar2);
      iVar1 = fileno(stdout);
      write(iVar1,__buf,local_30[0]);
    }
    else {
      iVar1 = strcmp(__s1,"decrypt");
      if (iVar1 != 0) goto LAB_00401174;
      fputs("Sorry! Decrypt access has been lost! You\'re gonna have to figure it out yourself!\n",
            stderr);
    }
    return 0;
  }
LAB_00401174:
  printf("Usage: %s <key> <encrypt/decrypt>\n",*param_2);
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)
            (FUN_004010d0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_004011d0

void FUN_004011d0(void)

{
  return;
}


// Function: FUN_004011e0

/* WARNING: Removing unreachable block (ram,0x004011ed) */
/* WARNING: Removing unreachable block (ram,0x004011f7) */

void FUN_004011e0(void)

{
  return;
}


// Function: FUN_00401210

/* WARNING: Removing unreachable block (ram,0x0040122f) */
/* WARNING: Removing unreachable block (ram,0x00401239) */

void FUN_00401210(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00404088 == '\0') {
    FUN_004011e0();
    DAT_00404088 = 1;
    return;
  }
  return;
}


// Function: FUN_00401286

uint FUN_00401286(long param_1,long param_2,ulong param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  uint uVar3;
  
  uVar3 = 0;
  if (param_2 != 0) {
    auVar1._8_8_ = 0;
    auVar1._0_8_ = param_2 << 3;
    auVar2._8_8_ = 0;
    auVar2._0_8_ = param_3;
    uVar3 = (int)(uint)*(byte *)(param_1 + (SUB168(auVar2 % auVar1,0) >> 3)) >>
            (~SUB161(auVar2 % auVar1,0) & 7) & 1;
  }
  return uVar3;
}


// Function: FUN_004012b7

void FUN_004012b7(long param_1,ulong param_2,ulong param_3)

{
  ulong uVar1;
  ulong uVar2;
  byte bVar3;
  ulong uVar4;
  byte bVar5;
  byte *pbVar6;
  
  if (param_3 != 0) {
    uVar1 = param_3 - 1;
    if (param_3 <= param_2) {
      param_2 = uVar1;
    }
    bVar3 = *(byte *)(param_1 + (param_2 >> 3));
    uVar4 = param_2;
    while (uVar4 < uVar1) {
      uVar2 = uVar4 + 1;
      bVar5 = ~(byte)uVar4 & 7;
      pbVar6 = (byte *)((uVar4 >> 3) + param_1);
      *pbVar6 = ~(byte)(1 << bVar5) & *pbVar6 |
                (byte)(((int)(uint)*(byte *)(param_1 + (uVar2 >> 3)) >> (~(byte)uVar2 & 7) & 1U) <<
                      bVar5);
      uVar4 = uVar2;
    }
    pbVar6 = (byte *)(param_1 + (uVar1 >> 3));
    bVar5 = -(char)param_3 & 7;
    *pbVar6 = (byte)(((int)(uint)bVar3 >> (~(byte)param_2 & 7) & 1U) << bVar5) |
              ~(byte)(1 << bVar5) & *pbVar6;
    return;
  }
  return;
}


// Function: FUN_00401369

long FUN_00401369(undefined8 param_1,long param_2,undefined8 param_3,undefined8 param_4)

{
  long lVar1;
  char cVar2;
  long lVar3;
  ulong uVar4;
  long lVar5;
  ulong uVar6;
  
  lVar5 = 0;
  lVar1 = param_2 + -1;
  lVar3 = lVar1 / 3;
  uVar6 = 0;
  while (uVar6 < (ulong)(lVar1 - lVar1 % 3)) {
    uVar4 = uVar6 + 1;
    cVar2 = FUN_00401286(param_3,param_4,lVar5);
    if (cVar2 == '\x01') {
      lVar3 = FUN_004012b7(param_1,uVar4,param_2);
      uVar4 = uVar6 + 2;
    }
    else {
      FUN_004012b7(param_1,uVar6,param_2);
      lVar3 = FUN_004012b7(param_1,uVar4,param_2);
    }
    lVar5 = lVar5 + 1;
    uVar6 = uVar4;
  }
  return lVar3;
}


// Function: FUN_00401404

void * FUN_00401404(size_t *param_1)

{
  size_t __size;
  void *__ptr;
  size_t sVar1;
  void *pvVar2;
  size_t __size_00;
  bool bVar3;
  
  if (param_1 != (size_t *)0x0) {
    __size_00 = 0;
    __size = 0;
    *param_1 = 0;
    pvVar2 = (void *)0x0;
    while( true ) {
      __ptr = pvVar2;
      if (__size == __size_00) {
        bVar3 = __size == 0;
        __size = __size * 2;
        if (bVar3) {
          __size = 0x1000;
        }
        __ptr = realloc(pvVar2,__size);
        if (__ptr == (void *)0x0) goto LAB_00401449;
      }
      sVar1 = fread((void *)((long)__ptr + __size_00),1,__size - __size_00,stdin);
      pvVar2 = __ptr;
      if (sVar1 == 0) break;
      __size_00 = __size_00 + sVar1;
    }
    if (__size_00 != 0) {
      pvVar2 = realloc(__ptr,__size_00);
      *param_1 = __size_00;
      if (pvVar2 == (void *)0x0) {
        return __ptr;
      }
      return pvVar2;
    }
LAB_00401449:
    free(pvVar2);
  }
  return (void *)0x0;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

