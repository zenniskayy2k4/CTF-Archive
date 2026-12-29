
// Function: entry

void processEntry entry(void)

{
  FUN_0024f226();
  return;
}


// Function: FUN_0024f226

void FUN_0024f226(undefined4 *param_1)

{
  FUN_0024f3df(FUN_00250d51,*param_1,param_1 + 2,FUN_0024f249,FUN_0024f6a7,0);
  return;
}


// Function: FUN_0024f249

void FUN_0024f249(void)

{
  return;
}


// Function: FUN_0024f24a

void FUN_0024f24a(void)

{
  return;
}


// Function: FUN_0024f24b

/* WARNING: Removing unreachable block (ram,0x0024f39c) */
/* WARNING: Removing unreachable block (ram,0x0024f371) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_0024f24b(long *param_1,char *param_2)

{
  char cVar1;
  ulong uVar2;
  char *pcVar3;
  long lVar5;
  long *plVar6;
  long *plVar7;
  byte local_158 [6];
  byte abStack_152 [2];
  undefined8 uStack_150;
  undefined8 local_148;
  long local_138 [6];
  undefined8 local_108;
  long local_e0;
  long local_d8;
  long local_d0;
  long local_c8;
  undefined8 local_b8;
  long local_80;
  undefined8 local_70;
  char *local_40;
  long local_38;
  char *pcVar4;
  
  plVar7 = local_138;
  for (lVar5 = 0x130; DAT_002540f0 = param_1, lVar5 != 0; lVar5 = lVar5 + -1) {
    *(undefined1 *)plVar7 = 0;
    plVar7 = (long *)((long)plVar7 + 1);
  }
  do {
    plVar7 = DAT_002540f0;
    DAT_002540f0 = plVar7 + 1;
  } while (*plVar7 != 0);
  while( true ) {
    plVar6 = plVar7 + 2;
    uVar2 = plVar7[1];
    if (uVar2 == 0) break;
    plVar7 = plVar6;
    if (uVar2 < 0x26) {
      local_138[uVar2] = *plVar6;
    }
  }
  _DAT_00254150 = local_b8;
  if (local_38 != 0) {
    DAT_002540d0 = local_38;
  }
  _DAT_00254118 = local_108;
  if (param_2 == (char *)0x0) {
    param_2 = local_40;
  }
  DAT_002540e0 = "";
  pcVar4 = DAT_002540e0;
  pcVar3 = DAT_002540e0;
  if (param_2 != (char *)0x0) {
    pcVar4 = param_2;
    DAT_002540e0 = param_2;
    pcVar3 = param_2;
  }
  do {
    do {
      DAT_002540d8 = pcVar3;
      pcVar3 = pcVar4 + 1;
      cVar1 = *pcVar4;
      pcVar4 = pcVar3;
    } while (cVar1 == '/');
    pcVar3 = DAT_002540d8;
  } while (cVar1 != '\0');
  DAT_00253f40 = param_1;
  FUN_0024f52f(local_138);
  FUN_0024f24a(local_70);
  if (((local_e0 != local_d8) || (local_d0 != local_c8)) || (local_80 != 0)) {
    uStack_150 = _UNK_00200228;
    local_148 = 2;
    syscall();
    for (lVar5 = 6; lVar5 != 0x1e; lVar5 = lVar5 + 8) {
      if ((local_158[lVar5] & 0x20) != 0) {
        syscall();
      }
    }
    DAT_002540ea = 1;
  }
  return;
}


// Function: FUN_0024f3b3

void FUN_0024f3b3(void)

{
  Elf64_Ehdr *pEVar1;
  
  FUN_0024f249();
  for (pEVar1 = &Elf64_Ehdr_00200000; pEVar1 < &Elf64_Ehdr_00200000;
      pEVar1 = (Elf64_Ehdr *)&pEVar1->e_ident_abiversion) {
    (**(code **)pEVar1)();
  }
  return;
}


// Function: FUN_0024f3df

undefined8 FUN_0024f3df(code *param_1,int param_2,undefined8 *param_3)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  ulong uVar4;
  
  FUN_0024f24b(param_3 + (long)param_2 + 1,*param_3);
  FUN_0024f3b3();
  uVar1 = (*param_1)(param_2,param_3,param_3 + (long)param_2 + 1);
  uVar4 = (ulong)uVar1;
  FUN_0024f6db();
  *(ulong *)uVar4 = uVar4;
  iVar2 = FUN_0024fc94();
  if (iVar2 < 0) {
    uVar3 = 0xffffffffffffffff;
  }
  else {
    if (iVar2 == 0) {
      DAT_002540e8 = 1;
    }
    *(undefined4 *)(uVar4 + 0x38) = 2;
    syscall();
    *(undefined4 *)(uVar4 + 0x30) = 0xda;
    *(undefined **)(uVar4 + 0xa8) = &DAT_00254120;
    *(ulong *)(uVar4 + 0x88) = uVar4 + 0x88;
    *(undefined8 *)(uVar4 + 0x20) = DAT_002540d0;
    *(ulong *)(uVar4 + 0x10) = uVar4;
    *(ulong *)(uVar4 + 0x18) = uVar4;
    uVar3 = 0;
  }
  return uVar3;
}


// Function: FUN_0024f414

undefined8 FUN_0024f414(code *param_1,int param_2,long param_3)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  ulong uVar4;
  
  FUN_0024f3b3();
  uVar1 = (*param_1)(param_2,param_3,param_3 + (long)param_2 * 8 + 8);
  uVar4 = (ulong)uVar1;
  FUN_0024f6db();
  *(ulong *)uVar4 = uVar4;
  iVar2 = FUN_0024fc94();
  if (iVar2 < 0) {
    uVar3 = 0xffffffffffffffff;
  }
  else {
    if (iVar2 == 0) {
      DAT_002540e8 = 1;
    }
    *(undefined4 *)(uVar4 + 0x38) = 2;
    syscall();
    *(undefined4 *)(uVar4 + 0x30) = 0xda;
    *(undefined **)(uVar4 + 0xa8) = &DAT_00254120;
    *(ulong *)(uVar4 + 0x88) = uVar4 + 0x88;
    *(undefined8 *)(uVar4 + 0x20) = DAT_002540d0;
    *(ulong *)(uVar4 + 0x10) = uVar4;
    *(ulong *)(uVar4 + 0x18) = uVar4;
    uVar3 = 0;
  }
  return uVar3;
}


// Function: FUN_0024f445

undefined8 FUN_0024f445(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  *(long *)param_1 = param_1;
  iVar1 = FUN_0024fc94();
  if (iVar1 < 0) {
    uVar2 = 0xffffffffffffffff;
  }
  else {
    if (iVar1 == 0) {
      DAT_002540e8 = 1;
    }
    *(undefined4 *)(param_1 + 0x38) = 2;
    syscall();
    *(undefined4 *)(param_1 + 0x30) = 0xda;
    *(undefined **)(param_1 + 0xa8) = &DAT_00254120;
    *(long *)(param_1 + 0x88) = param_1 + 0x88;
    *(undefined8 *)(param_1 + 0x20) = DAT_002540d0;
    *(long *)(param_1 + 0x10) = param_1;
    *(long *)(param_1 + 0x18) = param_1;
    uVar2 = 0;
  }
  return uVar2;
}


// Function: FUN_0024f4ae

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong FUN_0024f4ae(long *param_1)

{
  undefined8 *puVar1;
  ulong uVar2;
  long *plVar3;
  
  uVar2 = -_DAT_00254108 & (long)param_1 + DAT_00254100 + -200;
  puVar1 = &DAT_002540f8;
  plVar3 = param_1;
  while( true ) {
    plVar3 = plVar3 + 1;
    puVar1 = (undefined8 *)*puVar1;
    if (puVar1 == (undefined8 *)0x0) break;
    *plVar3 = uVar2 - puVar1[5];
    FUN_0024f9c6(uVar2 - puVar1[5],puVar1[1],puVar1[2]);
  }
  *param_1 = DAT_00254110;
  *(long **)(uVar2 + 8) = param_1;
  return uVar2;
}


// Function: FUN_0024f52f

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_0024f52f(long param_1)

{
  int iVar1;
  long lVar2;
  int *piVar4;
  uint uVar5;
  ulong uVar6;
  long lVar7;
  undefined *puVar8;
  undefined *puVar9;
  undefined8 uVar10;
  int *piVar11;
  bool bVar12;
  int *piVar3;
  
  lVar7 = *(long *)(param_1 + 0x28);
  piVar4 = (int *)0x0;
  uVar10 = 0x800000;
  lVar2 = 0;
  piVar11 = *(int **)(param_1 + 0x18);
  uVar5 = DAT_00253eb8;
  while (bVar12 = lVar7 != 0, lVar7 = lVar7 + -1, bVar12) {
    iVar1 = *piVar11;
    piVar3 = *(int **)(param_1 + 0x18);
    if ((iVar1 == 6) ||
       ((PTR_00252eb0 != (undefined *)0x0 && (piVar3 = (int *)PTR_00252eb0, iVar1 == 2)))) {
      lVar2 = (long)piVar3 - *(long *)(piVar11 + 4);
    }
    else {
      if (iVar1 == 7) {
        piVar4 = piVar11;
      }
      if ((iVar1 == 0x6474e551) && (uVar6 = *(ulong *)(piVar11 + 10), uVar5 < uVar6)) {
        if (0x7fffff < uVar6) {
          uVar6 = 0x800000;
        }
        uVar5 = (uint)uVar6;
        DAT_00253eb8 = uVar5;
      }
    }
    piVar11 = (int *)((long)piVar11 + *(long *)(param_1 + 0x20));
  }
  if (piVar4 != (int *)0x0) {
    DAT_00253f58 = lVar2 + *(long *)(piVar4 + 4);
    _DAT_00253f60 = *(undefined8 *)(piVar4 + 8);
    DAT_00253f68 = *(long *)(piVar4 + 10);
    DAT_00253f70 = *(ulong *)(piVar4 + 0xc);
    DAT_00254110 = 1;
    DAT_002540f8 = &DAT_00253f50;
  }
  _DAT_00253f78 = (DAT_00253f70 - 1 & -(DAT_00253f58 + DAT_00253f68)) + DAT_00253f68;
  if (DAT_00253f70 < 8) {
    DAT_00253f70 = 8;
  }
  DAT_00254100 = _DAT_00253f78 + DAT_00253f70 + 0xdf & 0xfffffffffffffff8;
  if (DAT_00254100 < 0x151) {
    puVar8 = &DAT_00253f80;
    puVar9 = PTR_00252eb0;
  }
  else {
    puVar8 = (undefined *)0x9;
    DAT_00253f68 = 3;
    uVar10 = 0;
    syscall();
    puVar9 = (undefined *)0xffffffffffffffff;
  }
  lVar7 = DAT_00253f68;
  DAT_00253f68 = _DAT_00253f78;
  _DAT_00254108 = DAT_00253f70;
  uVar10 = FUN_0024f4ae(puVar8,DAT_00254100,lVar7,DAT_00253f70,puVar9,uVar10);
  iVar1 = FUN_0024f445(uVar10);
  if (-1 < iVar1) {
    return;
  }
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_0024f699

long FUN_0024f699(void)

{
  long *in_FS_OFFSET;
  
  return *in_FS_OFFSET + 0x34;
}


// Function: FUN_0024f6a7

void FUN_0024f6a7(void)

{
  return;
}


// Function: FUN_0024f6a8

void FUN_0024f6a8(void)

{
  ulong uVar1;
  
  for (uVar1 = 0x200000; 0x200000 < uVar1; uVar1 = uVar1 - 8) {
    (**(code **)(uVar1 - 8))();
  }
  FUN_0024f6a7();
  return;
}


// Function: FUN_0024f6db

void FUN_0024f6db(undefined4 param_1)

{
  FUN_0024f6a7();
  FUN_0024f6a8();
  FUN_0024f6a7();
  FUN_0024f6f6(param_1);
  return;
}


// Function: FUN_0024f6f6

void FUN_0024f6f6(void)

{
  syscall();
  do {
    syscall();
  } while( true );
}


// Function: FUN_0024f70a

void FUN_0024f70a(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  undefined8 uVar1;
  
  uVar1 = thunk_FUN_0024fd7b(0x13e,param_1,param_2,param_3,0,0,0);
  FUN_0024f734(uVar1);
  return;
}


// Function: FUN_0024f734

ulong FUN_0024f734(ulong param_1)

{
  int *piVar1;
  
  if (0xfffffffffffff000 < param_1) {
    piVar1 = (int *)FUN_0024f699();
    *piVar1 = -(int)param_1;
    param_1 = 0xffffffffffffffff;
  }
  return param_1;
}


// Function: FUN_0024f752

undefined8
FUN_0024f752(ulong param_1,ulong param_2,int param_3,ulong param_4,int param_5,ulong param_6)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  ulong uVar3;
  ulong uStack_40;
  
  if ((param_6 & 0xfff) == 0) {
    if (param_2 < 0x7fffffffffffffff) {
      if ((param_4 & 0x10) == 0) {
        uStack_40 = 0xfffffffffffffff4;
      }
      else {
        FUN_0024fee8();
        uStack_40 = 0xffffffffffffffff;
      }
      syscall();
      uVar3 = -(ulong)((param_4 & 0x20) == 0) | uStack_40;
      if ((param_1 | 0xfffffffffffffff6) != 0) {
        uVar3 = 9;
      }
      uVar2 = FUN_0024f734(uVar3,param_2,(long)param_3,param_1 | 0xfffffffffffffff6,(long)param_5,
                           param_6);
      return uVar2;
    }
    puVar1 = (undefined4 *)FUN_0024f699();
    *puVar1 = 0xc;
  }
  else {
    puVar1 = (undefined4 *)FUN_0024f699();
    *puVar1 = 0x16;
  }
  return 0xffffffffffffffff;
}


// Function: FUN_0024f800

/* WARNING: Removing unreachable block (ram,0x0024f8e5) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_0024f800(int param_1,ulong *param_2,long param_3)

{
  uint uVar1;
  undefined1 *puVar2;
  ulong *puVar3;
  undefined1 local_50 [32];
  ulong local_30;
  long local_28;
  undefined *local_20;
  ulong local_18;
  
  if (param_2 == (ulong *)0x0) {
    puVar3 = (ulong *)0x0;
  }
  else {
    local_30 = *param_2;
    if (local_30 < 2) {
      uVar1 = (uint)param_2[0x11];
    }
    else {
      LOCK();
      *(ulong *)(&DAT_00254158 + ((ulong)(long)(param_1 + -1) >> 6) * 8) =
           *(ulong *)(&DAT_00254158 + ((ulong)(long)(param_1 + -1) >> 6) * 8) |
           1L << ((byte)(param_1 + -1) & 0x3f);
      UNLOCK();
      if ((DAT_002540e9 == '\0') && ((DAT_00254160 & 1) == 0)) {
        syscall();
        DAT_00254160 = 1;
      }
      uVar1 = (uint)param_2[0x11];
      if ((uVar1 >> 0x1c & 1) == 0) {
        _DAT_00254164 = 1;
        LOCK();
        UNLOCK();
      }
    }
    puVar3 = &local_30;
    local_28 = (long)(int)(uVar1 | 0x4000000);
    local_20 = &DAT_0024f995;
    local_18 = param_2[1];
  }
  puVar2 = local_50;
  if (param_3 == 0) {
    puVar2 = (undefined1 *)0x0;
  }
  syscall();
  FUN_0024f734(0xd,puVar3,puVar2);
  return;
}


// Function: FUN_0024f911

undefined4 FUN_0024f911(int param_1,undefined8 param_2,undefined8 param_3)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  undefined1 auStack_28 [8];
  
  if (param_1 - 0x20U < 3 || param_1 - 0x41U < 0xffffffc0) {
    puVar2 = (undefined4 *)FUN_0024f699();
    *puVar2 = 0x16;
    uVar1 = 0xffffffff;
  }
  else {
    if (param_1 == 6) {
      FUN_0024f99e(auStack_28);
      FUN_0024fca4(&DAT_00254168);
    }
    uVar1 = FUN_0024f800(param_1,param_2,param_3);
    if (param_1 == 6) {
      FUN_0024fd45(&DAT_00254168);
      FUN_0024f9b4(auStack_28);
    }
  }
  return uVar1;
}


// Function: FUN_0024f99e

undefined1  [16] FUN_0024f99e(undefined8 param_1)

{
  undefined1 auVar1 [16];
  
  syscall();
  auVar1._8_8_ = param_1;
  auVar1._0_8_ = 0xe;
  return auVar1;
}


// Function: FUN_0024f9b4

undefined1  [16] FUN_0024f9b4(void)

{
  syscall();
  return ZEXT816(0xe);
}


// Function: FUN_0024f9c6

void FUN_0024f9c6(long param_1,long param_2,ulong param_3)

{
  undefined1 *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  ulong uVar7;
  uint uVar8;
  ulong uVar9;
  uint *puVar10;
  uint *puVar11;
  int iVar12;
  
  for (uVar9 = 0; (((int)param_2 + (int)uVar9 & 3U) != 0 && (param_3 != uVar9)); uVar9 = uVar9 + 1)
  {
    *(undefined1 *)(param_1 + uVar9) = *(undefined1 *)(param_2 + uVar9);
  }
  puVar10 = (uint *)(param_1 + uVar9);
  uVar7 = param_3 - uVar9;
  if (((ulong)puVar10 & 3) == 0) {
    for (; 0xf < uVar7; uVar7 = uVar7 - 0x10) {
      uVar5 = ((undefined8 *)(param_2 + uVar9))[1];
      *(undefined8 *)(param_1 + uVar9) = *(undefined8 *)(param_2 + uVar9);
      ((undefined8 *)(param_1 + uVar9))[1] = uVar5;
      uVar9 = uVar9 + 0x10;
    }
    if (uVar7 < 8) {
      puVar10 = (uint *)(param_1 + uVar9);
      puVar11 = (uint *)(param_2 + uVar9);
    }
    else {
      puVar11 = (uint *)((undefined8 *)(param_2 + uVar9) + 1);
      puVar10 = (uint *)((undefined8 *)(param_1 + uVar9) + 1);
      *(undefined8 *)(param_1 + uVar9) = *(undefined8 *)(param_2 + uVar9);
    }
    if ((uVar7 & 4) != 0) {
      *puVar10 = *puVar11;
      puVar10 = puVar10 + 1;
      puVar11 = puVar11 + 1;
    }
  }
  else {
    puVar11 = (uint *)(param_2 + uVar9);
    if (0x1f < uVar7) {
      uVar8 = *puVar11;
      iVar12 = (int)((ulong)puVar10 & 3);
      if (iVar12 == 3) {
        *(char *)(param_1 + uVar9) = (char)uVar8;
        for (uVar7 = ~uVar9 + param_3; 0x12 < uVar7; uVar7 = uVar7 - 0x10) {
          uVar2 = *(uint *)(param_2 + 4 + uVar9);
          uVar3 = *(uint *)(param_2 + 8 + uVar9);
          *(uint *)(param_1 + 1 + uVar9) = uVar8 >> 8 | uVar2 << 0x18;
          uVar4 = *(uint *)(param_2 + 0xc + uVar9);
          *(uint *)(param_1 + 5 + uVar9) = uVar2 >> 8 | uVar3 << 0x18;
          uVar8 = *(uint *)(param_2 + 0x10 + uVar9);
          *(uint *)(param_1 + 9 + uVar9) = uVar3 >> 8 | uVar4 << 0x18;
          *(uint *)(param_1 + 0xd + uVar9) = uVar4 >> 8 | uVar8 << 0x18;
          uVar9 = uVar9 + 0x10;
        }
        puVar10 = (uint *)(param_1 + uVar9 + 1);
        puVar11 = (uint *)(param_2 + uVar9 + 1);
      }
      else if (iVar12 == 2) {
        *(short *)(param_1 + uVar9) = (short)uVar8;
        for (uVar7 = (param_3 - uVar9) - 2; 0x11 < uVar7; uVar7 = uVar7 - 0x10) {
          uVar2 = *(uint *)(param_2 + 4 + uVar9);
          uVar3 = *(uint *)(param_2 + 8 + uVar9);
          *(uint *)(param_1 + 2 + uVar9) = uVar8 >> 0x10 | uVar2 << 0x10;
          uVar4 = *(uint *)(param_2 + 0xc + uVar9);
          *(uint *)(param_1 + 6 + uVar9) = uVar2 >> 0x10 | uVar3 << 0x10;
          uVar8 = *(uint *)(param_2 + 0x10 + uVar9);
          *(uint *)(param_1 + 10 + uVar9) = uVar3 >> 0x10 | uVar4 << 0x10;
          *(uint *)(param_1 + 0xe + uVar9) = uVar4 >> 0x10 | uVar8 << 0x10;
          uVar9 = uVar9 + 0x10;
        }
        puVar10 = (uint *)(param_1 + uVar9 + 2);
        puVar11 = (uint *)(param_2 + uVar9 + 2);
      }
      else {
        *(char *)(param_1 + uVar9) = (char)uVar8;
        *(char *)(param_1 + 1 + uVar9) = (char)(uVar8 >> 8);
        *(char *)(param_1 + 2 + uVar9) = (char)(uVar8 >> 0x10);
        for (uVar7 = (param_3 - uVar9) - 3; 0x10 < uVar7; uVar7 = uVar7 - 0x10) {
          uVar2 = *(uint *)(param_2 + 4 + uVar9);
          uVar3 = *(uint *)(param_2 + 8 + uVar9);
          *(uint *)(param_1 + 3 + uVar9) = uVar8 >> 0x18 | uVar2 << 8;
          uVar4 = *(uint *)(param_2 + 0xc + uVar9);
          *(uint *)(param_1 + 7 + uVar9) = uVar2 >> 0x18 | uVar3 << 8;
          uVar8 = *(uint *)(param_2 + 0x10 + uVar9);
          *(uint *)(param_1 + 0xb + uVar9) = uVar3 >> 0x18 | uVar4 << 8;
          *(uint *)(param_1 + 0xf + uVar9) = uVar4 >> 0x18 | uVar8 << 8;
          uVar9 = uVar9 + 0x10;
        }
        puVar10 = (uint *)(param_1 + uVar9 + 3);
        puVar11 = (uint *)(param_2 + uVar9 + 3);
      }
    }
    if (0xf < uVar7) {
      uVar5 = *(undefined8 *)puVar11;
      uVar6 = *(undefined8 *)(puVar11 + 2);
      puVar11 = puVar11 + 4;
      *(undefined8 *)puVar10 = uVar5;
      *(undefined8 *)(puVar10 + 2) = uVar6;
      puVar10 = puVar10 + 4;
    }
    if ((uVar7 & 8) != 0) {
      uVar5 = *(undefined8 *)puVar11;
      puVar11 = puVar11 + 2;
      *(undefined8 *)puVar10 = uVar5;
      puVar10 = puVar10 + 2;
    }
    if ((uVar7 & 4) != 0) {
      uVar8 = *puVar11;
      puVar11 = puVar11 + 1;
      *puVar10 = uVar8;
      puVar10 = puVar10 + 1;
    }
  }
  if ((uVar7 & 2) != 0) {
    *(char *)puVar10 = (char)*puVar11;
    puVar1 = (undefined1 *)((long)puVar11 + 1);
    puVar11 = (uint *)((long)puVar11 + 2);
    *(undefined1 *)((long)puVar10 + 1) = *puVar1;
    puVar10 = (uint *)((long)puVar10 + 2);
  }
  if ((uVar7 & 1) != 0) {
    *(char *)puVar10 = (char)*puVar11;
  }
  return;
}


// Function: FUN_0024fc22

long FUN_0024fc22(char *param_1)

{
  ulong *puVar1;
  char cVar2;
  char *pcVar3;
  char *pcVar4;
  ulong uVar5;
  char *pcVar6;
  
  uVar5 = (ulong)(-(int)param_1 & 7);
  pcVar3 = param_1;
  pcVar6 = param_1;
  while (pcVar4 = pcVar3, ((ulong)pcVar4 & 7) != 0) {
    cVar2 = *pcVar6;
    pcVar6 = pcVar6 + 1;
    pcVar3 = pcVar4 + 1;
    if (cVar2 == '\0') goto LAB_0024fc90;
  }
  pcVar4 = param_1 + (uVar5 - 9);
  pcVar6 = param_1 + (uVar5 - 8);
  do {
    puVar1 = (ulong *)(pcVar6 + 8);
    pcVar6 = pcVar6 + 8;
    pcVar4 = pcVar4 + 8;
  } while ((~(0x101010101010100 - *puVar1 | *puVar1) & 0x8080808080808080) == 0);
  do {
    pcVar4 = pcVar4 + 1;
    cVar2 = *pcVar6;
    pcVar6 = pcVar6 + 1;
  } while (cVar2 != '\0');
LAB_0024fc90:
  return (long)pcVar4 - (long)param_1;
}


// Function: FUN_0024fc94

undefined8 FUN_0024fc94(void)

{
  syscall();
  return 0x9e;
}


// Function: FUN_0024fca4

/* WARNING: Removing unreachable block (ram,0x0024fd19) */

void FUN_0024fca4(uint *param_1)

{
  char cVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
  cVar1 = DAT_002540eb;
  if (DAT_002540eb != '\0') {
    LOCK();
    uVar3 = *param_1;
    if (uVar3 == 0) {
      *param_1 = 0x80000001;
      uVar3 = 0;
    }
    UNLOCK();
    if (cVar1 < '\0') {
      DAT_002540eb = '\0';
    }
    if (uVar3 != 0) {
      iVar2 = 0xb;
      do {
        iVar2 = iVar2 + -1;
        if (iVar2 == 0) {
          LOCK();
          uVar3 = *param_1;
          *param_1 = *param_1 + 1;
          UNLOCK();
          uVar3 = uVar3 + 1;
          do {
            uVar4 = uVar3;
            if ((int)uVar3 < 0) {
              syscall();
              uVar4 = uVar3 + 0x7fffffff;
            }
            LOCK();
            uVar3 = *param_1;
            if (uVar4 == uVar3) {
              *param_1 = uVar4 | 0x80000000;
              uVar3 = uVar4;
            }
            UNLOCK();
          } while (uVar3 != uVar4);
          return;
        }
        uVar4 = uVar3 + 0x7fffffff;
        if (-1 < (int)uVar3) {
          uVar4 = uVar3;
        }
        LOCK();
        uVar3 = *param_1;
        if (uVar4 == uVar3) {
          *param_1 = uVar4 + 0x80000001;
          uVar3 = uVar4;
        }
        UNLOCK();
      } while (uVar3 != uVar4);
    }
  }
  return;
}


// Function: FUN_0024fd45

/* WARNING: Removing unreachable block (ram,0x0024fd70) */

undefined1  [16] FUN_0024fd45(uint *param_1,undefined8 param_2,undefined8 param_3)

{
  uint uVar1;
  ulong in_RAX;
  undefined1 auVar2 [16];
  undefined8 uStack_8;
  
  if ((int)*param_1 < 0) {
    LOCK();
    uVar1 = *param_1;
    in_RAX = (ulong)uVar1;
    *param_1 = *param_1 + 0x7fffffff;
    UNLOCK();
    if (uVar1 != 0x80000001) {
      uStack_8 = 1;
      in_RAX = 0xca;
      syscall();
      param_3 = uStack_8;
    }
  }
  auVar2._8_8_ = param_3;
  auVar2._0_8_ = in_RAX;
  return auVar2;
}


// Function: FUN_0024fd7b

undefined1  [16]
FUN_0024fd7b(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 auVar1 [16];
  
  syscall();
  auVar1._8_8_ = param_4;
  auVar1._0_8_ = param_1;
  return auVar1;
}


// Function: FUN_0024fd9d

/* WARNING: Removing unreachable block (ram,0x0024fdfd) */

void FUN_0024fd9d(int *param_1,int *param_2,int param_3)

{
  bool bVar1;
  int iVar2;
  
  for (iVar2 = -100; iVar2 != 0; iVar2 = iVar2 + 1) {
    if ((param_2 != (int *)0x0) && (*param_2 != 0)) goto LAB_0024fdd5;
    if (*param_1 != param_3) {
      return;
    }
  }
  if (param_2 == (int *)0x0) {
    bVar1 = true;
  }
  else {
LAB_0024fdd5:
    LOCK();
    *param_2 = *param_2 + 1;
    UNLOCK();
    bVar1 = false;
  }
  while (*param_1 == param_3) {
    syscall();
  }
  if (!bVar1) {
    LOCK();
    *param_2 = *param_2 + -1;
    UNLOCK();
  }
  return;
}


// Function: FUN_0024fe17

void FUN_0024fe17(byte *param_1,byte param_2,ulong param_3)

{
  uint *puVar1;
  byte *pbVar2;
  ulong uVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  
  if (param_3 != 0) {
    *param_1 = param_2;
    param_1[param_3 - 1] = param_2;
    if (2 < param_3) {
      param_1[1] = param_2;
      param_1[2] = param_2;
      param_1[param_3 - 2] = param_2;
      param_1[param_3 - 3] = param_2;
      if (6 < param_3) {
        param_1[3] = param_2;
        param_1[param_3 - 4] = param_2;
        if (8 < param_3) {
          uVar6 = (ulong)(-(int)param_1 & 3);
          pbVar2 = param_1 + uVar6;
          uVar3 = param_3 - uVar6 & 0xfffffffffffffffc;
          uVar4 = (uint)param_2 * 0x1010101;
          *(uint *)(param_1 + uVar6) = uVar4;
          *(uint *)(pbVar2 + (uVar3 - 4)) = uVar4;
          if (8 < uVar3) {
            *(uint *)(pbVar2 + 4) = uVar4;
            *(uint *)(pbVar2 + 8) = uVar4;
            *(uint *)(pbVar2 + (uVar3 - 0xc)) = uVar4;
            *(uint *)(pbVar2 + (uVar3 - 8)) = uVar4;
            if (0x18 < uVar3) {
              *(uint *)(pbVar2 + 0xc) = uVar4;
              *(uint *)(pbVar2 + 0x10) = uVar4;
              *(uint *)(pbVar2 + 0x14) = uVar4;
              *(uint *)(pbVar2 + 0x18) = uVar4;
              puVar1 = (uint *)(pbVar2 + (uVar3 - 0x1c));
              *puVar1 = uVar4;
              puVar1[1] = uVar4;
              puVar1[2] = uVar4;
              puVar1[3] = uVar4;
              uVar6 = (ulong)((uint)pbVar2 & 4);
              pbVar2 = pbVar2 + uVar6 + 0x18;
              lVar5 = (ulong)uVar4 * 0x100000001;
              for (uVar3 = uVar3 - (uVar6 | 0x18); 0x1f < uVar3; uVar3 = uVar3 - 0x20) {
                *(long *)pbVar2 = lVar5;
                *(long *)(pbVar2 + 8) = lVar5;
                *(long *)(pbVar2 + 0x10) = lVar5;
                *(long *)(pbVar2 + 0x18) = lVar5;
                pbVar2 = pbVar2 + 0x20;
              }
            }
          }
        }
      }
    }
  }
  return;
}


// Function: FUN_0024fee8

void FUN_0024fee8(void)

{
  while (DAT_0025416c != 0) {
    FUN_0024fd9d(&DAT_0025416c,&DAT_00254170,DAT_0025416c,1);
  }
  return;
}


// Function: FUN_0024ff1b

/* WARNING: Removing unreachable block (ram,0x0024ff58) */
/* WARNING: Removing unreachable block (ram,0x0024ff73) */
/* WARNING: Removing unreachable block (ram,0x0024ff5c) */

undefined4 FUN_0024ff1b(undefined4 param_1,undefined8 param_2)

{
  int iVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  
  if (PTR_FUN_00253ec0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR_FUN_00253ec0)(param_1,param_2);
    if (iVar1 == 0) {
      return 0;
    }
    if (iVar1 == -0x16) {
      uVar3 = 0xffffffffffffffea;
      goto LAB_0024ff62;
    }
  }
  syscall();
  uVar3 = 0xe4;
LAB_0024ff62:
  uVar2 = FUN_0024f734(uVar3);
  return uVar2;
}


// Function: FUN_0024ff98

undefined8 FUN_0024ff98(undefined4 param_1,undefined8 param_2)

{
  code *pcVar1;
  code *UNRECOVERED_JUMPTABLE;
  undefined8 uVar2;
  
  UNRECOVERED_JUMPTABLE = (code *)FUN_0024ffe2("LINUX_2.6","__vdso_clock_gettime");
  LOCK();
  pcVar1 = UNRECOVERED_JUMPTABLE;
  if ((code *)PTR_FUN_00253ec0 != FUN_0024ff98) {
    pcVar1 = (code *)PTR_FUN_00253ec0;
  }
  PTR_FUN_00253ec0 = pcVar1;
  UNLOCK();
  if (UNRECOVERED_JUMPTABLE == (code *)0x0) {
    return 0xffffffffffffffda;
  }
                    /* WARNING: Could not recover jumptable at 0x0024ffd6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar2 = (*UNRECOVERED_JUMPTABLE)(param_1,param_2);
  return uVar2;
}


// Function: FUN_0024ffe2

long FUN_0024ffe2(undefined8 param_1,undefined8 param_2)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  long *plVar5;
  long lVar6;
  int *piVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  ulong uVar12;
  long lVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  long lVar17;
  long lVar18;
  uint *puVar19;
  bool bVar20;
  
  plVar5 = (long *)(DAT_002540f0 + 8);
  while( true ) {
    if (plVar5[-1] == 0) {
      return 0;
    }
    if (plVar5[-1] == 0x21) break;
    plVar5 = plVar5 + 2;
  }
  lVar15 = *plVar5;
  if (lVar15 == 0) {
    return 0;
  }
  piVar7 = (int *)(*(long *)(lVar15 + 0x20) + lVar15);
  uVar12 = (ulong)*(ushort *)(lVar15 + 0x38);
  lVar18 = -1;
  lVar9 = 0;
  while (bVar20 = uVar12 != 0, uVar12 = uVar12 - 1, bVar20) {
    if (*piVar7 == 2) {
      lVar9 = *(long *)(piVar7 + 2) + lVar15;
    }
    else if (*piVar7 == 1) {
      lVar18 = (*(long *)(piVar7 + 2) + lVar15) - *(long *)(piVar7 + 4);
    }
    piVar7 = (int *)((long)piVar7 + (ulong)*(ushort *)(lVar15 + 0x36));
  }
  if (lVar9 == 0) {
    return 0;
  }
  if (lVar18 == -1) {
    return 0;
  }
  lVar13 = 0;
  plVar5 = (long *)(lVar9 + 8);
  lVar9 = 0;
  lVar10 = 0;
  lVar15 = 0;
  lVar16 = 0;
  for (; lVar3 = plVar5[-1], lVar3 != 0; plVar5 = plVar5 + 2) {
    lVar8 = *plVar5 + lVar18;
    lVar6 = lVar8;
    lVar11 = lVar10;
    lVar14 = lVar15;
    lVar17 = lVar16;
    if ((((lVar3 != 4) && (lVar6 = lVar9, lVar17 = lVar8, lVar3 != 0x6ffffffc)) &&
        (lVar11 = lVar8, lVar17 = lVar16, lVar3 != 6)) &&
       ((lVar11 = lVar10, lVar14 = lVar8, lVar3 != 0x6ffffff0 && (lVar14 = lVar15, lVar3 == 5)))) {
      lVar13 = lVar8;
    }
    lVar9 = lVar6;
    lVar10 = lVar11;
    lVar15 = lVar14;
    lVar16 = lVar17;
  }
  if (lVar9 == 0 || (lVar10 == 0 || lVar13 == 0)) {
    return 0;
  }
  if (lVar16 == 0) {
    lVar15 = 0;
  }
  uVar2 = *(uint *)(lVar9 + 4);
  uVar12 = 0;
  do {
    if (uVar12 == uVar2) {
      return 0;
    }
    bVar1 = *(byte *)(lVar10 + 4 + uVar12 * 0x18);
    if ((((0x27U >> (bVar1 & 0xf) & 1) != 0) && ((0x406U >> (bVar1 >> 4) & 1) != 0)) &&
       ((puVar19 = (uint *)(uVar12 * 0x18 + lVar10), *(short *)((long)puVar19 + 6) != 0 &&
        (iVar4 = FUN_002501ed(param_2,(ulong)*puVar19 + lVar13), iVar4 == 0)))) {
      if (lVar15 == 0) {
LAB_002501d3:
        return lVar18 + *(long *)(puVar19 + 2);
      }
      lVar9 = lVar16;
      while (((*(byte *)(lVar9 + 2) & 1) != 0 ||
             (((*(ushort *)(lVar9 + 4) ^ *(ushort *)(lVar15 + uVar12 * 2)) & 0x7fff) != 0))) {
        if ((ulong)*(uint *)(lVar9 + 0x10) == 0) goto LAB_00250174;
        lVar9 = lVar9 + (ulong)*(uint *)(lVar9 + 0x10);
      }
      iVar4 = FUN_002501ed(param_1,(ulong)*(uint *)(lVar9 + (ulong)*(uint *)(lVar9 + 0xc)) + lVar13)
      ;
      if (iVar4 == 0) goto LAB_002501d3;
    }
LAB_00250174:
    uVar12 = uVar12 + 1;
  } while( true );
}


// Function: FUN_002501ed

int FUN_002501ed(long param_1,long param_2)

{
  byte bVar1;
  long lVar2;
  
  lVar2 = 0;
  while( true ) {
    bVar1 = *(byte *)(param_1 + lVar2);
    if ((bVar1 == 0) || (bVar1 != *(byte *)(param_2 + lVar2))) break;
    lVar2 = lVar2 + 1;
  }
  return (uint)bVar1 - (uint)*(byte *)(param_2 + lVar2);
}


// Function: FUN_00250209

undefined8 * FUN_00250209(undefined8 *param_1,undefined8 *param_2,ulong param_3)

{
  undefined1 *puVar1;
  undefined1 uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  ulong uVar9;
  undefined8 *puVar10;
  ulong uVar11;
  uint uVar12;
  uint *puVar13;
  uint *puVar14;
  int iVar15;
  bool bVar16;
  
  if (param_1 != param_2) {
    if ((undefined1 *)((long)param_2 + (-(long)param_1 - param_3)) <= (undefined1 *)(param_3 * -2))
    {
      for (uVar11 = 0; (((int)param_2 + (int)uVar11 & 3U) != 0 && (param_3 != uVar11));
          uVar11 = uVar11 + 1) {
        *(undefined1 *)((long)param_1 + uVar11) = *(undefined1 *)((long)param_2 + uVar11);
      }
      puVar13 = (uint *)((long)param_1 + uVar11);
      uVar9 = param_3 - uVar11;
      if (((ulong)puVar13 & 3) == 0) {
        for (; 0xf < uVar9; uVar9 = uVar9 - 0x10) {
          uVar6 = ((undefined8 *)((long)param_2 + uVar11))[1];
          *(undefined8 *)((long)param_1 + uVar11) = *(undefined8 *)((long)param_2 + uVar11);
          ((undefined8 *)((long)param_1 + uVar11))[1] = uVar6;
          uVar11 = uVar11 + 0x10;
        }
        if (uVar9 < 8) {
          puVar13 = (uint *)((long)param_1 + uVar11);
          puVar14 = (uint *)((long)param_2 + uVar11);
        }
        else {
          puVar14 = (uint *)((undefined8 *)((long)param_2 + uVar11) + 1);
          puVar13 = (uint *)((undefined8 *)((long)param_1 + uVar11) + 1);
          *(undefined8 *)((long)param_1 + uVar11) = *(undefined8 *)((long)param_2 + uVar11);
        }
        if ((uVar9 & 4) != 0) {
          *puVar13 = *puVar14;
          puVar13 = puVar13 + 1;
          puVar14 = puVar14 + 1;
        }
      }
      else {
        puVar14 = (uint *)((long)param_2 + uVar11);
        if (0x1f < uVar9) {
          uVar12 = *puVar14;
          iVar15 = (int)((ulong)puVar13 & 3);
          if (iVar15 == 3) {
            *(char *)((long)param_1 + uVar11) = (char)uVar12;
            for (uVar9 = ~uVar11 + param_3; 0x12 < uVar9; uVar9 = uVar9 - 0x10) {
              uVar3 = *(uint *)((long)param_2 + uVar11 + 4);
              uVar4 = *(uint *)((long)param_2 + uVar11 + 8);
              *(uint *)((long)param_1 + uVar11 + 1) = uVar12 >> 8 | uVar3 << 0x18;
              uVar5 = *(uint *)((long)param_2 + uVar11 + 0xc);
              *(uint *)((long)param_1 + uVar11 + 5) = uVar3 >> 8 | uVar4 << 0x18;
              uVar12 = *(uint *)((long)param_2 + uVar11 + 0x10);
              *(uint *)((long)param_1 + uVar11 + 9) = uVar4 >> 8 | uVar5 << 0x18;
              *(uint *)((long)param_1 + uVar11 + 0xd) = uVar5 >> 8 | uVar12 << 0x18;
              uVar11 = uVar11 + 0x10;
            }
            puVar13 = (uint *)((long)param_1 + uVar11 + 1);
            puVar14 = (uint *)((long)param_2 + uVar11 + 1);
          }
          else if (iVar15 == 2) {
            *(short *)((long)param_1 + uVar11) = (short)uVar12;
            for (uVar9 = (param_3 - uVar11) - 2; 0x11 < uVar9; uVar9 = uVar9 - 0x10) {
              uVar3 = *(uint *)((long)param_2 + uVar11 + 4);
              uVar4 = *(uint *)((long)param_2 + uVar11 + 8);
              *(uint *)((long)param_1 + uVar11 + 2) = uVar12 >> 0x10 | uVar3 << 0x10;
              uVar5 = *(uint *)((long)param_2 + uVar11 + 0xc);
              *(uint *)((long)param_1 + uVar11 + 6) = uVar3 >> 0x10 | uVar4 << 0x10;
              uVar12 = *(uint *)((long)param_2 + uVar11 + 0x10);
              *(uint *)((long)param_1 + uVar11 + 10) = uVar4 >> 0x10 | uVar5 << 0x10;
              *(uint *)((long)param_1 + uVar11 + 0xe) = uVar5 >> 0x10 | uVar12 << 0x10;
              uVar11 = uVar11 + 0x10;
            }
            puVar13 = (uint *)((long)param_1 + uVar11 + 2);
            puVar14 = (uint *)((long)param_2 + uVar11 + 2);
          }
          else {
            *(char *)((long)param_1 + uVar11) = (char)uVar12;
            *(char *)((long)param_1 + uVar11 + 1) = (char)(uVar12 >> 8);
            *(char *)((long)param_1 + uVar11 + 2) = (char)(uVar12 >> 0x10);
            for (uVar9 = (param_3 - uVar11) - 3; 0x10 < uVar9; uVar9 = uVar9 - 0x10) {
              uVar3 = *(uint *)((long)param_2 + uVar11 + 4);
              uVar4 = *(uint *)((long)param_2 + uVar11 + 8);
              *(uint *)((long)param_1 + uVar11 + 3) = uVar12 >> 0x18 | uVar3 << 8;
              uVar5 = *(uint *)((long)param_2 + uVar11 + 0xc);
              *(uint *)((long)param_1 + uVar11 + 7) = uVar3 >> 0x18 | uVar4 << 8;
              uVar12 = *(uint *)((long)param_2 + uVar11 + 0x10);
              *(uint *)((long)param_1 + uVar11 + 0xb) = uVar4 >> 0x18 | uVar5 << 8;
              *(uint *)((long)param_1 + uVar11 + 0xf) = uVar5 >> 0x18 | uVar12 << 8;
              uVar11 = uVar11 + 0x10;
            }
            puVar13 = (uint *)((long)param_1 + uVar11 + 3);
            puVar14 = (uint *)((long)param_2 + uVar11 + 3);
          }
        }
        if (0xf < uVar9) {
          uVar6 = *(undefined8 *)puVar14;
          uVar7 = *(undefined8 *)(puVar14 + 2);
          puVar14 = puVar14 + 4;
          *(undefined8 *)puVar13 = uVar6;
          *(undefined8 *)(puVar13 + 2) = uVar7;
          puVar13 = puVar13 + 4;
        }
        if ((uVar9 & 8) != 0) {
          uVar6 = *(undefined8 *)puVar14;
          puVar14 = puVar14 + 2;
          *(undefined8 *)puVar13 = uVar6;
          puVar13 = puVar13 + 2;
        }
        if ((uVar9 & 4) != 0) {
          uVar12 = *puVar14;
          puVar14 = puVar14 + 1;
          *puVar13 = uVar12;
          puVar13 = puVar13 + 1;
        }
      }
      if ((uVar9 & 2) != 0) {
        *(char *)puVar13 = (char)*puVar14;
        puVar1 = (undefined1 *)((long)puVar14 + 1);
        puVar14 = (uint *)((long)puVar14 + 2);
        *(undefined1 *)((long)puVar13 + 1) = *puVar1;
        puVar13 = (uint *)((long)puVar13 + 2);
      }
      if ((uVar9 & 1) != 0) {
        *(char *)puVar13 = (char)*puVar14;
      }
      return param_1;
    }
    if (param_1 < param_2) {
      puVar8 = param_1;
      puVar10 = param_1;
      if ((((ulong)param_2 ^ (ulong)param_1) & 7) == 0) {
        for (; ((ulong)puVar10 & 7) != 0; puVar10 = (undefined8 *)((long)puVar10 + 1)) {
          bVar16 = param_3 == 0;
          param_3 = param_3 - 1;
          if (bVar16) {
            return param_1;
          }
          uVar2 = *(undefined1 *)param_2;
          param_2 = (undefined8 *)((long)param_2 + 1);
          *(undefined1 *)puVar8 = uVar2;
          puVar8 = (undefined8 *)((long)puVar8 + 1);
        }
        for (; 7 < param_3; param_3 = param_3 - 8) {
          *puVar8 = *param_2;
          puVar8 = puVar8 + 1;
          param_2 = param_2 + 1;
        }
      }
      for (uVar11 = 0; param_3 != uVar11; uVar11 = uVar11 + 1) {
        *(undefined1 *)((long)puVar8 + uVar11) = *(undefined1 *)((long)param_2 + uVar11);
      }
    }
    else {
      if ((((ulong)param_2 ^ (ulong)param_1) & 7) == 0) {
        while (((int)param_1 + (int)param_3 & 7U) != 0) {
          if (param_3 == 0) {
            return param_1;
          }
          *(undefined1 *)((long)param_1 + (param_3 - 1)) =
               *(undefined1 *)((long)param_2 + (param_3 - 1));
          param_3 = param_3 - 1;
        }
        for (; 7 < param_3; param_3 = param_3 - 8) {
          *(undefined8 *)((long)param_1 + (param_3 - 8)) =
               *(undefined8 *)((long)param_2 + (param_3 - 8));
        }
      }
      while (param_3 != 0) {
        *(undefined1 *)((long)param_1 + (param_3 - 1)) =
             *(undefined1 *)((long)param_2 + (param_3 - 1));
        param_3 = param_3 - 1;
      }
    }
  }
  return param_1;
}


// Function: FUN_002502e5

long FUN_002502e5(long param_1,long param_2)

{
  code *pcVar1;
  long lVar2;
  long lVar3;
  
  lVar2 = 0;
  lVar3 = 0;
  if (0 < param_2) {
    lVar3 = param_2;
  }
  while( true ) {
    if (lVar3 == lVar2) {
      return -1;
    }
    if (param_2 == lVar2) break;
    if (*(char *)(param_1 + lVar2) == '\0') {
      return lVar2;
    }
    lVar2 = lVar2 + 1;
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_00250311

void FUN_00250311(char *param_1)

{
  undefined8 *puVar1;
  code *pcVar2;
  
  if ((param_1 != (char *)0x0) && (*param_1 == '\x01')) {
    puVar1 = *(undefined8 **)(param_1 + 8);
    if (puVar1 != (undefined8 *)0x0) {
      *(undefined8 *)(param_1 + 8) = *puVar1;
      *puVar1 = 0;
      return;
    }
    *param_1 = '\0';
    return;
  }
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}


// Function: FUN_00250336

void FUN_00250336(int *param_1)

{
  int iVar1;
  undefined8 *puVar2;
  code *pcVar3;
  
  if (param_1 != (int *)0x0) {
    iVar1 = *param_1;
    *param_1 = iVar1 + -1;
    if (iVar1 == -0x3fffffff) {
      if (param_1[4] == 1) {
        param_1[4] = 2;
        puVar2 = *(undefined8 **)(param_1 + 6);
        if (puVar2 != (undefined8 *)0x0) {
          *(undefined8 *)(param_1 + 6) = *puVar2;
          *puVar2 = 0;
          return;
        }
      }
    }
    else if ((iVar1 == 0) || (iVar1 == -0x40000000)) goto LAB_00250377;
    return;
  }
LAB_00250377:
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}


// Function: FUN_00250379

/* WARNING: Removing unreachable block (ram,0x00250523) */
/* WARNING: Removing unreachable block (ram,0x002504aa) */
/* WARNING: Removing unreachable block (ram,0x002504a0) */
/* WARNING: Removing unreachable block (ram,0x002503bb) */
/* WARNING: Removing unreachable block (ram,0x002503bd) */
/* WARNING: Removing unreachable block (ram,0x002503c0) */
/* WARNING: Removing unreachable block (ram,0x002503c9) */
/* WARNING: Removing unreachable block (ram,0x002503fb) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00250379(void)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 *local_a8;
  undefined8 *local_a0;
  undefined8 local_90;
  undefined8 local_88;
  undefined1 *local_78;
  undefined8 local_70;
  undefined8 local_68;
  char local_60;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined1 *local_38;
  
  uVar2 = DAT_002542a8;
  local_78 = (undefined1 *)&local_a8;
  local_68 = DAT_00254198;
  local_60 = '\0';
  local_70 = 0x2503b6;
  DAT_00254198 = &local_78;
  if (DAT_002542a0 == '\x01') {
    DAT_002542a8 = &DAT_00254178;
    _DAT_00254178 = uVar2;
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  DAT_002542a0 = 1;
  local_48 = 0;
  uStack_40 = 0;
  local_38 = &DAT_002542a0;
  if (DAT_00254298 == '\x01') {
    puVar3 = &local_48;
    local_78 = (undefined1 *)&local_a8;
    while (puVar3 != (undefined8 *)0x0) {
      local_a0 = (undefined8 *)puVar3[1];
      local_88 = puVar3[2];
      local_70 = 0x25046b;
      FUN_00250311(local_88);
      puVar3 = local_a0;
    }
  }
  else {
    DAT_00254298 = '\x01';
    local_70 = 0x25049b;
    local_78 = (undefined1 *)&local_a8;
    FUN_00250549(&PTR_DAT_00253f28);
    puVar3 = &local_48;
    while (puVar3 != (undefined8 *)0x0) {
      local_a8 = (undefined8 *)puVar3[1];
      local_90 = puVar3[2];
      local_70 = 0x2504ec;
      FUN_00250311(local_90);
      puVar3 = local_a8;
    }
  }
  DAT_00254198 = (undefined1 **)local_68;
  if (local_60 != '\0') {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}


// Function: FUN_00250549

/* WARNING: Removing unreachable block (ram,0x002505df) */
/* WARNING: Removing unreachable block (ram,0x002505e4) */
/* WARNING: Removing unreachable block (ram,0x002505e9) */

void FUN_00250549(undefined4 *param_1)

{
  undefined8 *puVar1;
  code *pcVar2;
  undefined8 *puVar3;
  undefined1 auStack_b8 [8];
  undefined8 local_b0;
  code *local_a8;
  undefined1 *local_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 *local_88;
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 uStack_70;
  undefined4 uStack_6c;
  undefined1 *local_60;
  undefined8 local_58;
  undefined1 **local_50;
  char local_48;
  
  local_60 = auStack_b8;
  puVar3 = *(undefined8 **)(param_1 + 4);
  local_a0 = *(undefined1 **)(param_1 + 2);
  local_78 = *param_1;
  uStack_74 = param_1[1];
  uStack_70 = param_1[2];
  uStack_6c = param_1[3];
  local_50 = DAT_00254198;
  local_48 = '\0';
  DAT_00254198 = &local_60;
  local_88 = (undefined8 *)FUN_00250695(0x10);
  *local_88 = CONCAT44(uStack_74,local_78);
  local_88[1] = CONCAT44(uStack_6c,uStack_70);
  local_98 = 0;
  uStack_90 = 0;
  local_a8 = (code *)puVar3[1];
  if (local_a8 != (code *)0x0) {
    local_b0 = *puVar3;
    local_58 = 0x2505da;
    (*local_a8)(local_b0);
    *local_a0 = 1;
    puVar3 = &local_98;
    while (puVar3 != (undefined8 *)0x0) {
      puVar1 = (undefined8 *)puVar3[1];
      FUN_0025064f(puVar3[2]);
      puVar3 = puVar1;
    }
    DAT_00254198 = local_50;
    if (local_48 == '\0') {
      return;
    }
  }
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}


// Function: FUN_0025064f

void FUN_0025064f(long *param_1)

{
  undefined8 *puVar1;
  char *pcVar2;
  code *pcVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  
  lVar4 = DAT_00254198;
  puVar1 = (undefined8 *)*param_1;
  pcVar2 = (char *)param_1[1];
  if (DAT_00254198 == 0) {
    uVar5 = 0;
    uVar6 = 0;
  }
  else {
    uVar5 = 0;
    uVar6 = 0;
    if ((*(byte *)(DAT_00254198 + 0x18) & 0xfd) != 0) {
      *(undefined1 *)(DAT_00254198 + 0x18) = 0;
      uVar5 = *(undefined8 *)(lVar4 + 0x20);
      uVar6 = *(undefined8 *)(lVar4 + 0x28);
    }
  }
  *puVar1 = uVar5;
  puVar1[1] = uVar6;
  if (*pcVar2 == '\x01') {
    return;
  }
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}


// Function: FUN_00250695

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long FUN_00250695(long param_1)

{
  code *pcVar1;
  long lVar2;
  ulong uVar3;
  
  lVar2 = DAT_002541a0;
  uVar3 = param_1 + 0xfU & 0xfffffffffffffff0;
  _DAT_002541a8 = _DAT_002541a8 + uVar3;
  _DAT_002541b0 = _DAT_002541b0 + 1;
  DAT_002541a0 = uVar3 + DAT_002541a0;
  while( true ) {
    if (DAT_002541a0 < DAT_002541b8) {
      return lVar2;
    }
    if (DAT_00253ed0 == DAT_002541f0) break;
    DAT_00253ed0 = (DAT_00253ed0 << 2) / 3 & 0x7ffffffffffff000;
    if (DAT_002541f0 <= DAT_00253ed0) {
      DAT_00253ed0 = DAT_002541f0;
    }
    DAT_002541b8 = DAT_00253ed0 + DAT_002541c0;
  }
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_0025071d

void FUN_0025071d(void)

{
  uint uVar1;
  
  uVar1 = DAT_00253ec8 << 7 ^ DAT_00253ec8;
  uVar1 = uVar1 >> 1 ^ uVar1;
  DAT_00253ec8 = uVar1 << 9 ^ uVar1;
  return;
}


// Function: FUN_0025073e

uint FUN_0025073e(long param_1,long param_2,int param_3)

{
  uint uVar1;
  long lVar2;
  
  uVar1 = param_3 * -0x7ee3623b;
  for (lVar2 = 0; param_2 != lVar2; lVar2 = lVar2 + 1) {
    uVar1 = (uVar1 ^ *(byte *)(param_1 + lVar2)) * 0x1000193;
  }
  return uVar1;
}


// Function: FUN_0025075d

bool FUN_0025075d(long *param_1,long *param_2)

{
  char *pcVar1;
  char *pcVar2;
  bool bVar3;
  long lVar4;
  long lVar5;
  
  lVar4 = param_1[1];
  if (lVar4 != param_2[1]) {
    return false;
  }
  lVar5 = 0;
  if (lVar4 < 1) {
    lVar4 = lVar5;
  }
  do {
    bVar3 = lVar4 == lVar5;
    if (lVar4 == lVar5) {
      return bVar3;
    }
    pcVar1 = (char *)(*param_1 + lVar5);
    pcVar2 = (char *)(*param_2 + lVar5);
    lVar5 = lVar5 + 1;
  } while (*pcVar1 == *pcVar2);
  return bVar3;
}


// Function: FUN_00250793

void FUN_00250793(undefined8 *param_1)

{
  FUN_0025073e(*param_1,param_1[1]);
  return;
}


// Function: FUN_002507a2

long FUN_002507a2(long *param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = 0xffffffff;
  if (*(byte *)(param_1 + 5) < 0x40) {
    uVar1 = ~(uint)(-1L << (*(byte *)(param_1 + 5) & 0x3f));
  }
  return ((param_1[4] + param_1[3]) * 8 + 0x10) * (ulong)(uVar1 & param_2) + *param_1;
}


// Function: FUN_002507d0

void FUN_002507d0(long *param_1,undefined8 param_2,undefined8 param_3,uint param_4)

{
  byte bVar1;
  char cVar2;
  code *pcVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  uint uVar7;
  undefined4 uVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  ulong uVar12;
  long lVar13;
  char *pcVar14;
  long lVar15;
  char cVar16;
  byte bVar17;
  long lVar18;
  long *plVar19;
  long lVar20;
  undefined8 *puVar21;
  long lVar22;
  long lVar23;
  long lVar24;
  bool bVar25;
  byte bVar26;
  ulong local_78;
  ulong local_48;
  ulong local_38;
  
  bVar26 = 0;
  if (param_1 != (long *)0x0) {
    bVar1 = *(byte *)(param_1 + 5);
    if ((bVar1 < 0x3e) && ((ulong)(6L << (bVar1 & 0x3f)) < (ulong)param_1[2])) {
      puVar9 = (undefined8 *)FUN_00250695(0x50);
      plVar19 = param_1;
      puVar21 = puVar9;
      for (lVar15 = 0x50; lVar15 != 0; lVar15 = lVar15 + -1) {
        *(char *)puVar21 = (char)*plVar19;
        plVar19 = (long *)((long)plVar19 + (ulong)bVar26 * -2 + 1);
        puVar21 = (undefined8 *)((long)puVar21 + (ulong)bVar26 * -2 + 1);
      }
      puVar9[2] = 0;
      uVar7 = FUN_0025071d();
      puVar9[1] = (ulong)uVar7;
      *(byte *)(puVar9 + 5) = bVar1 + 1;
      uVar10 = FUN_00250695((param_1[4] + param_1[3]) * 8 + 0x10 << (bVar1 + 1 & 0x3f));
      *puVar9 = uVar10;
      uVar10 = FUN_00250695(param_1[3]);
      uVar11 = FUN_00250695(param_1[4]);
      bVar5 = 0;
      bVar6 = 0;
      lVar18 = 0;
      local_38 = 0;
      local_78 = 0;
      local_48 = 0;
      lVar15 = 0;
      bVar1 = 0;
LAB_002508bc:
      bVar4 = bVar1;
      if (lVar15 == 0) {
        lVar15 = *param_1;
        local_48 = 0;
        if (*(byte *)(param_1 + 5) < 0x40) {
          local_48 = 1L << (*(byte *)(param_1 + 5) & 0x3f);
        }
        uVar7 = FUN_0025071d();
        local_78 = (ulong)((int)local_48 - 1U & uVar7);
        bVar6 = FUN_0025071d();
        bVar6 = bVar6 & 7;
        lVar18 = ((param_1[4] + param_1[3]) * 8 + 0x10) * local_78 + lVar15;
        local_38 = local_78;
        bVar5 = bVar6;
      }
LAB_00250926:
      while( true ) {
        while( true ) {
          if ((bool)(bVar1 & (bVar6 == bVar5 && local_78 == local_38))) {
            plVar19 = param_1;
            for (lVar15 = 0x50; lVar15 != 0; lVar15 = lVar15 + -1) {
              *(undefined1 *)plVar19 = *(undefined1 *)puVar9;
              puVar9 = (undefined8 *)((long)puVar9 + (ulong)bVar26 * -2 + 1);
              plVar19 = (long *)((long)plVar19 + (ulong)bVar26 * -2 + 1);
            }
            if ((code *)param_1[9] == (code *)0x0) goto LAB_00250c7b;
            param_4 = (*(code *)param_1[9])(param_2,param_1[3],param_1[1],param_1[8]);
            goto LAB_00250ad3;
          }
          bVar17 = bVar6;
          if (7 < bVar6) {
            if (lVar18 == 0) goto LAB_00250c7b;
            lVar18 = *(long *)(lVar18 + 8);
            bVar17 = 0;
          }
          if (lVar18 != 0) break;
          local_78 = local_78 + 1;
          bVar25 = local_48 <= local_78;
          if (bVar25) {
            local_78 = 0;
          }
          bVar1 = bVar1 | bVar25;
          lVar18 = ((param_1[4] + param_1[3]) * 8 + 0x10) * local_78 + lVar15;
          bVar4 = bVar4 | bVar25;
          bVar6 = bVar17;
        }
        uVar12 = (ulong)bVar17;
        if (*(char *)(lVar18 + uVar12) != '\0') break;
        bVar6 = bVar17 + 1;
      }
      lVar22 = param_1[3];
      FUN_0024f9c6(uVar10,lVar22 * uVar12 + lVar18 + 0x10,lVar22);
      if (lVar15 != *param_1) {
        if ((code *)param_1[9] != (code *)0x0) goto code_r0x002509af;
        goto LAB_00250c7b;
      }
      FUN_0024f9c6(uVar11,uVar12 * param_1[4] + lVar22 * 8 + lVar18 + 0x10);
      goto LAB_00250a5d;
    }
LAB_00250ad3:
    cVar16 = '\x01';
    if (0xffffff < param_4) {
      cVar16 = (char)(param_4 >> 0x18);
    }
    lVar18 = FUN_002507a2(param_1,param_4);
    lVar15 = 0;
    lVar22 = 0;
    pcVar14 = (char *)0x0;
    lVar24 = 0;
    while (lVar13 = lVar18, lVar13 != 0) {
      for (lVar18 = 0; lVar18 != 8; lVar18 = lVar18 + 1) {
        lVar24 = param_1[3];
        lVar20 = lVar24 * lVar18 + lVar13 + 0x10;
        lVar23 = lVar13 + 0x10 + lVar24 * 8 + param_1[4] * lVar18;
        cVar2 = *(char *)(lVar13 + lVar18);
        bVar25 = lVar15 == 0;
        if (cVar2 == '\0' && bVar25) {
          lVar22 = lVar23;
          lVar15 = lVar20;
        }
        if (cVar2 == '\0' && bVar25) {
          pcVar14 = (char *)(lVar13 + lVar18);
        }
        if (cVar2 == cVar16) {
          if ((code *)param_1[7] == (code *)0x0) goto LAB_00250c7b;
          uVar12 = (*(code *)param_1[7])(param_2,lVar20,lVar24,param_1[6]);
          if ((uVar12 & 1) != 0) {
            FUN_0024f9c6(lVar23,param_3,param_1[4]);
            return;
          }
        }
      }
      lVar24 = lVar13;
      lVar18 = *(long *)(lVar13 + 8);
    }
    if (lVar15 == 0) {
      pcVar14 = (char *)FUN_00250695((param_1[4] + param_1[3]) * 8 + 0x10);
      lVar15 = param_1[3];
      param_1[2] = param_1[2] + 1;
      FUN_0024f9c6(pcVar14 + 0x10,param_2);
      FUN_0024f9c6(pcVar14 + lVar15 * 8 + 0x10,param_3,param_1[4]);
      *pcVar14 = cVar16;
      if (lVar24 != 0) {
        *(char **)(lVar24 + 8) = pcVar14;
        return;
      }
    }
    else {
      param_1[2] = param_1[2] + 1;
      FUN_0024f9c6(lVar15,param_2,param_1[3]);
      FUN_0024f9c6(lVar22,param_3,param_1[4]);
      if (pcVar14 != (char *)0x0) {
        *pcVar14 = cVar16;
        return;
      }
    }
  }
LAB_00250c7b:
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
code_r0x002509af:
  uVar8 = (*(code *)param_1[9])(uVar10,lVar22,param_1[1],param_1[8]);
  uVar12 = FUN_00250c7d(param_1,uVar10,uVar11,uVar8);
  bVar6 = bVar17 + 1;
  if ((uVar12 & 1) != 0) goto LAB_00250a5d;
  goto LAB_00250926;
LAB_00250a5d:
  bVar6 = bVar17 + 1;
  if ((code *)puVar9[9] == (code *)0x0) goto LAB_00250c7b;
  uVar8 = (*(code *)puVar9[9])(uVar10,puVar9[3],puVar9[1],puVar9[8]);
  FUN_002507d0(puVar9,uVar10,uVar11,uVar8);
  bVar1 = bVar4;
  goto LAB_002508bc;
}


// Function: FUN_00250c7d

bool FUN_00250c7d(long param_1,undefined8 param_2,undefined8 param_3,ulong param_4)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  char cVar7;
  
  cVar7 = '\x01';
  if (0xffffff < (uint)param_4) {
    cVar7 = (char)(param_4 >> 0x18);
  }
  lVar4 = FUN_002507a2(param_1,param_4 & 0xffffffff);
  do {
    if (lVar4 == 0) {
      FUN_0024fe17(param_3,0,*(undefined8 *)(param_1 + 0x20));
LAB_00250d29:
      return lVar4 != 0;
    }
    for (lVar6 = 0; lVar6 != 8; lVar6 = lVar6 + 1) {
      if (*(char *)(lVar4 + lVar6) == cVar7) {
        if (*(code **)(param_1 + 0x38) == (code *)0x0) {
                    /* WARNING: Does not return */
          pcVar3 = (code *)invalidInstructionException();
          (*pcVar3)();
        }
        lVar1 = *(long *)(param_1 + 0x18);
        lVar2 = *(long *)(param_1 + 0x20);
        uVar5 = (**(code **)(param_1 + 0x38))
                          (param_2,lVar1 * lVar6 + lVar4 + 0x10,lVar1,
                           *(undefined8 *)(param_1 + 0x30));
        if ((uVar5 & 1) != 0) {
          FUN_0024f9c6(param_3,lVar2 * lVar6 + lVar4 + lVar1 * 8 + 0x10,
                       *(undefined8 *)(param_1 + 0x20));
          goto LAB_00250d29;
        }
      }
    }
    lVar4 = *(long *)(lVar4 + 8);
  } while( true );
}


// Function: FUN_00250d51

undefined8 FUN_00250d51(undefined4 param_1,undefined8 param_2)

{
  bool bVar1;
  code *pcVar2;
  long lVar3;
  ulong uVar4;
  
  DAT_002541f0 = 0x40000000;
  do {
    lVar3 = FUN_0024f752(0,DAT_002541f0,3,0x22,0xffffffffffffffff,0);
    if (lVar3 != -1) {
      DAT_002541b8 = lVar3 + DAT_00253ed0;
      DAT_002541c0 = lVar3;
      DAT_002541c8 = param_1;
      DAT_002541d0 = param_2;
      FUN_00251e4e();
      FUN_00250de8();
      return 0;
    }
    uVar4 = DAT_002541f0 >> 1;
    bVar1 = 0x1fff < DAT_002541f0;
    DAT_002541f0 = uVar4;
  } while (bVar1);
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}


// Function: FUN_00250de8

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00250de8(void)

{
  code *pcVar1;
  undefined1 auVar2 [16];
  long lVar3;
  int iVar4;
  long *plVar5;
  ulong uVar6;
  ulong *puVar7;
  long *plVar8;
  long lVar9;
  undefined8 uVar10;
  long lVar11;
  ulong uVar12;
  long lVar13;
  long lVar14;
  undefined8 *puVar15;
  undefined1 auVar16 [16];
  long local_68;
  undefined8 uStack_60;
  long local_50;
  undefined8 local_48;
  undefined8 uStack_40;
  
  local_68 = 0;
  lVar14 = 0;
  iVar4 = FUN_0024f70a(&local_68,8,0);
  plVar8 = DAT_00253f40;
  auVar2._8_8_ = _DAT_00254270;
  auVar2._0_8_ = _DAT_00254268;
  DAT_00253ec8 = 1;
  if (iVar4 == 8) {
    DAT_00253ec8 = (uint)local_68 | 1;
  }
  DAT_002541a0 = DAT_002541c0;
  uVar12 = 0;
  for (plVar5 = DAT_00253f40; plVar5 != (long *)0x0; plVar5 = plVar5 + 1) {
    if (*plVar5 == 0) {
      _DAT_00254268 = auVar2;
      if (uVar12 >> 0x3c == 0) {
        uVar6 = FUN_00250695(lVar14);
        auVar16._8_8_ = 0;
        auVar16._0_8_ = uVar6;
        goto LAB_00250e79;
      }
      break;
    }
    uVar12 = uVar12 + 1;
    lVar14 = lVar14 + 0x10;
  }
LAB_002510bd:
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
LAB_00250e79:
  if (plVar8 == (long *)0x0) goto LAB_002510bd;
  lVar14 = *plVar8;
  if (lVar14 == 0) {
    DAT_002541f8 = auVar16._0_8_;
    DAT_00254200 = auVar16._8_8_;
    puVar7 = (ulong *)FUN_00250695(0x10);
    lVar14 = FUN_002511cf(0,puVar7);
    if (((lVar14 == 0) && (puVar7[1] != 0)) && (*puVar7 < puVar7[1] - 1)) {
      LOCK();
      UNLOCK();
      DAT_00254240 = puVar7;
      plVar8 = (long *)FUN_00250695(0x10);
      uVar12 = puVar7[1];
      plVar8[1] = uVar12;
      *plVar8 = uVar12 - 1;
      FUN_002511c8(plVar8);
    }
    DAT_00254248 = &DAT_0024d518;
    DAT_00254250 = &PTR_DAT_00253ef8;
    DAT_00254258 = &DAT_0024d518;
    DAT_00254260 = &PTR_DAT_00253f08;
    uVar10 = 0;
    _DAT_00254268 = FUN_002510bf(0,&PTR_DAT_00253ed8,0,0,0x20);
    lVar14 = DAT_002541e0;
    lVar11 = DAT_002541e8;
    lVar9 = DAT_002541d8;
    _DAT_00254278 = uVar10;
    if (DAT_002541d8 != 0) goto LAB_00251036;
    lVar13 = (long)(int)DAT_002541c8;
    if (-1 < lVar13) {
      lVar9 = FUN_00250695(lVar13 << 4);
      lVar3 = DAT_002541d0;
      uVar6 = 0;
      uVar12 = (ulong)DAT_002541c8;
      if ((int)DAT_002541c8 < 1) {
        uVar12 = uVar6;
      }
      DAT_002541d8 = lVar9;
      DAT_002541e0 = lVar13;
      DAT_002541e8 = lVar13;
      local_50 = lVar13;
      goto LAB_00250ffa;
    }
    goto LAB_002510bd;
  }
  uStack_60 = FUN_0024fc22(lVar14);
  local_68 = lVar14;
  auVar16 = FUN_002510bf(auVar16._0_8_,&local_68,auVar16._8_8_,uVar12,0x10);
  plVar8 = plVar8 + 1;
  goto LAB_00250e79;
LAB_00250ffa:
  lVar14 = local_50;
  lVar11 = local_50;
  if (uVar12 * 8 == uVar6) {
LAB_00251036:
    local_48 = 0;
    uStack_40 = 0;
    lVar13 = 0;
    _DAT_00254280 = lVar9;
    _DAT_00254288 = lVar14;
    _DAT_00254290 = lVar11;
    FUN_0024ff1b(0);
    local_68 = 0;
    uStack_60 = 0;
    FUN_0024ff1b(4);
    syscall();
    lVar14 = FUN_00250695(0x4d010,0,0);
    for (; lVar13 != 0x4d010; lVar13 = lVar13 + 1) {
      *(undefined *)(lVar14 + lVar13) =
           (&DAT_00200240)[(uint)lVar13 & 0xf] ^ (&DAT_00200465)[lVar13];
    }
    FUN_00251939(lVar14);
    return;
  }
  puVar15 = (undefined8 *)(lVar3 + uVar6);
  if ((puVar15 == (undefined8 *)0x0) || (lVar13 * 8 - uVar6 == 0)) goto LAB_002510bd;
  uVar10 = FUN_0024fc22(*puVar15);
  *(undefined8 *)(lVar9 + 8 + uVar6 * 2) = uVar10;
  *(undefined8 *)(lVar9 + uVar6 * 2) = *puVar15;
  uVar6 = uVar6 + 8;
  goto LAB_00250ffa;
}


// Function: FUN_002510bf

undefined1  [16]
FUN_002510bf(long param_1,undefined8 param_2,long param_3,ulong param_4,long param_5)

{
  ulong uVar1;
  ulong uVar2;
  long lVar3;
  undefined1 auVar4 [16];
  
  uVar1 = param_3 + 1;
  lVar3 = param_1;
  if (param_4 < uVar1) {
    uVar2 = 0x3f;
    if (uVar1 != 0) {
      for (; uVar1 >> uVar2 == 0; uVar2 = uVar2 - 1) {
      }
    }
    lVar3 = 1L << (-(char)(uVar2 ^ 0x3f) & 0x3fU);
    if ((uVar2 ^ 0x3f) == 0) {
      lVar3 = 0;
    }
    lVar3 = FUN_00250695(lVar3 * param_5);
    if (param_3 != 0) {
      FUN_0024f9c6(lVar3,param_1,param_5 * param_3);
    }
  }
  FUN_00250209(param_3 * param_5 + lVar3,param_2,param_5);
  auVar4._8_8_ = uVar1;
  auVar4._0_8_ = lVar3;
  return auVar4;
}


// Function: FUN_00251156

undefined1  [16] FUN_00251156(long param_1,long param_2,long param_3,long param_4)

{
  long lVar1;
  long lVar2;
  undefined1 auVar3 [16];
  
  lVar2 = param_4;
  lVar1 = param_3;
  if ((param_2 != 0) && (lVar2 = param_2, lVar1 = param_1, param_4 != 0)) {
    lVar1 = FUN_00250695(param_4 + param_2);
    FUN_0024f9c6(lVar1,param_1,param_2);
    FUN_0024f9c6(lVar1 + param_2,param_3,param_4);
    lVar2 = param_4 + param_2;
  }
  auVar3._8_8_ = lVar2;
  auVar3._0_8_ = lVar1;
  return auVar3;
}


// Function: FUN_002511c8

void FUN_002511c8(undefined8 param_1)

{
  FUN_002511cf(param_1,0);
  return;
}


// Function: FUN_002511cf

/* WARNING: Removing unreachable block (ram,0x002511f9) */
/* WARNING: Removing unreachable block (ram,0x00251204) */
/* WARNING: Removing unreachable block (ram,0x0025120a) */

undefined1  [16] FUN_002511cf(ulong param_1)

{
  undefined1 auVar1 [16];
  
  syscall();
  auVar1._8_8_ = 0;
  auVar1._0_8_ = param_1;
  return auVar1 << 0x40;
}


// Function: FUN_00251213

/* WARNING: Removing unreachable block (ram,0x002513de) */
/* WARNING: Removing unreachable block (ram,0x002513ec) */
/* WARNING: Removing unreachable block (ram,0x002513f9) */
/* WARNING: Removing unreachable block (ram,0x002513fe) */
/* WARNING: Removing unreachable block (ram,0x00251430) */
/* WARNING: Removing unreachable block (ram,0x0025143f) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16] FUN_00251213(void)

{
  long *plVar1;
  code *pcVar2;
  undefined1 auVar3 [16];
  long lVar4;
  ulong uVar5;
  undefined8 uVar6;
  ulong uVar7;
  uint uVar8;
  undefined8 *puVar9;
  ulong uVar10;
  undefined1 auVar11 [16];
  undefined1 local_c8 [16];
  undefined8 *local_b8;
  undefined8 local_a8;
  undefined8 local_88;
  long local_80;
  undefined1 *local_78;
  undefined8 local_70;
  undefined1 **local_68;
  char local_60;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined4 *local_38;
  
  local_78 = local_c8;
  local_68 = DAT_00254198;
  local_60 = '\0';
  local_70 = 0x251253;
  DAT_00254198 = &local_78;
  FUN_00250379();
  uVar6 = DAT_00254218;
  auVar3._8_8_ = local_c8._8_8_;
  auVar3._0_8_ = local_c8._0_8_;
  if (DAT_002542c0 != '\0') {
    local_70 = 0x25128b;
    uVar8 = DAT_00254210 + 1;
    if (0x7ffffffe < DAT_00254210) {
      DAT_00254218 = &DAT_00254178;
      _DAT_00254178 = uVar6;
                    /* WARNING: Does not return */
      pcVar2 = (code *)invalidInstructionException();
      DAT_00254210 = uVar8;
      (*pcVar2)();
    }
    local_48 = 0;
    uStack_40 = 0;
    local_38 = &DAT_00254210;
    DAT_00254210 = uVar8;
    local_c8 = auVar3;
    if (DAT_00254200 >> 0x3c == 0) {
      uVar7 = FUN_00250695(DAT_00254200 << 4);
      uVar5 = DAT_00254200;
      lVar4 = DAT_002541f8;
      uVar10 = 0xffffffffffffffff;
      auVar11._8_8_ = 0;
      auVar11._0_8_ = uVar7;
      do {
        puVar9 = (undefined8 *)(uVar10 * 0x10 + lVar4);
        do {
          uVar10 = uVar10 + 1;
          local_c8 = auVar11;
          if ((long)uVar5 <= (long)uVar10) {
            puVar9 = &local_48;
            while (puVar9 != (undefined8 *)0x0) {
              local_b8 = (undefined8 *)puVar9[1];
              local_a8 = puVar9[2];
              local_70 = 0x2513a6;
              FUN_00250336(local_a8);
              puVar9 = local_b8;
            }
            DAT_00254198 = local_68;
            if (local_60 == '\0') {
              return local_c8;
            }
            goto LAB_002513dc;
          }
          if (uVar5 <= uVar10) goto LAB_002513dc;
          plVar1 = puVar9 + 3;
          puVar9 = puVar9 + 2;
        } while (*plVar1 == 0);
        local_88 = *puVar9;
        local_80 = *plVar1;
        auVar11 = FUN_002510bf(auVar11._0_8_,&local_88,auVar11._8_8_);
      } while( true );
    }
  }
LAB_002513dc:
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}


// Function: FUN_00251489

void FUN_00251489(long *param_1,long param_2,ulong param_3)

{
  ulong uVar1;
  ulong uVar2;
  code *pcVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  undefined *puVar7;
  ulong uVar8;
  ulong *puVar9;
  ulong uVar10;
  ulong uVar11;
  long *plVar12;
  ulong uVar13;
  ulong uVar14;
  long local_58;
  
  local_58 = 0;
  uVar8 = 0;
  if (0 < (long)param_3) {
    uVar8 = param_3;
  }
  plVar12 = (long *)(param_2 + 8);
  uVar11 = 0;
  for (uVar14 = 0; uVar8 != uVar14; uVar14 = uVar14 + 1) {
    if (param_3 == uVar14) goto LAB_002515ee;
    lVar5 = *plVar12;
    lVar4 = FUN_002502e5(plVar12[-1],lVar5);
    if (lVar4 != -1) {
      puVar7 = &DAT_0024d4e8;
      uVar14 = 0;
      lVar5 = 0x16;
      goto LAB_002515c3;
    }
    uVar11 = uVar11 + lVar5 + 1;
    plVar12 = plVar12 + 2;
  }
  uVar14 = param_3 + 1;
  if (uVar14 >> 0x3d == 0) {
    local_58 = FUN_00250695(uVar14 * 8);
    if (-1 < (long)uVar11) {
      lVar5 = FUN_00250695();
      puVar9 = (ulong *)(param_2 + 8);
      uVar13 = 0;
      uVar10 = 0;
      do {
        if (uVar8 == uVar13) {
          puVar7 = (undefined *)0x0;
          lVar5 = 0;
LAB_002515c3:
          *param_1 = local_58;
          param_1[1] = uVar14;
          param_1[2] = uVar14;
          param_1[3] = (long)puVar7;
          param_1[4] = lVar5;
          return;
        }
        if (((param_3 == uVar13) || (uVar6 = uVar11 - uVar10, uVar11 < uVar10 || uVar6 == 0)) ||
           (uVar14 == uVar13)) break;
        uVar1 = puVar9[-1];
        uVar2 = *puVar9;
        *(ulong *)(local_58 + uVar13 * 8) = lVar5 + uVar10;
        if (uVar2 < uVar6) {
          uVar6 = uVar2;
        }
        FUN_00250209(lVar5 + uVar10,uVar1,uVar6);
        uVar10 = uVar10 + uVar2 + 1;
        uVar13 = uVar13 + 1;
        puVar9 = puVar9 + 2;
      } while( true );
    }
  }
LAB_002515ee:
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}


// Function: FUN_002515f0

void FUN_002515f0(void)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  long lVar4;
  uint uVar5;
  undefined4 uVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  long *plVar9;
  ulong uVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  ulong uVar14;
  long lVar15;
  ulong uVar16;
  ulong local_38;
  
  uVar7 = FUN_00250695(0x1a0);
  puVar8 = (undefined8 *)FUN_00250695();
  uVar5 = FUN_0025071d();
  *puVar8 = uVar7;
  puVar8[1] = (ulong)uVar5;
  puVar8[3] = 0x10;
  puVar8[4] = 8;
  *(undefined1 *)(puVar8 + 5) = 1;
  puVar8[7] = FUN_0025075d;
  puVar8[9] = FUN_00250793;
  lVar4 = DAT_002541f8;
  uVar14 = 0;
  if (0 < (long)DAT_00254200) {
    uVar14 = DAT_00254200;
  }
  uVar13 = DAT_00254200 - 1;
  uVar16 = 0xffffffffffffffff;
  DAT_00254208 = puVar8;
  do {
    puVar8 = DAT_00254208;
    if (uVar16 == uVar14 - 1) {
      return;
    }
    if (uVar16 == uVar13) {
LAB_00251791:
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      (*pcVar3)();
    }
    uVar16 = uVar16 + 1;
    lVar12 = uVar16 * 0x10;
    lVar1 = *(long *)(lVar4 + lVar12);
    lVar2 = *(long *)(lVar4 + 8 + lVar12);
    lVar11 = 0;
    if (0 < lVar2) {
      lVar11 = lVar2;
    }
    for (lVar15 = 0; lVar11 != lVar15; lVar15 = lVar15 + 1) {
      if (lVar2 == lVar15) goto LAB_00251791;
      if (*(char *)(lVar1 + lVar15) == '=') {
        plVar9 = (long *)FUN_00250695(0x10);
        *plVar9 = lVar1;
        plVar9[1] = lVar15;
        if (puVar8 != (undefined8 *)0x0) {
          uVar6 = FUN_0025073e(lVar1,lVar15,puVar8[1]);
          uVar10 = FUN_00250c7d(puVar8,plVar9,&local_38,uVar6);
          if ((uVar10 & 1) != 0) {
            if (DAT_00254200 <= uVar16) goto LAB_00251791;
            puVar8 = (undefined8 *)(DAT_002541f8 + lVar12);
            *puVar8 = 0;
            puVar8[1] = 0;
            break;
          }
        }
        puVar8 = DAT_00254208;
        local_38 = uVar16;
        plVar9 = (long *)FUN_00250695(0x10);
        *plVar9 = lVar1;
        plVar9[1] = lVar15;
        if (puVar8 == (undefined8 *)0x0) goto LAB_00251791;
        uVar6 = FUN_0025073e(lVar1,lVar15,puVar8[1]);
        FUN_002507d0(puVar8,plVar9,&local_38,uVar6);
        break;
      }
    }
  } while( true );
}


// Function: FUN_00251793

undefined1  [16] FUN_00251793(undefined *param_1,long param_2)

{
  code *pcVar1;
  undefined *puVar2;
  long lVar3;
  undefined1 auVar4 [16];
  
  if (param_1 == (undefined *)0x0) {
    lVar3 = 0;
    puVar2 = (undefined *)0x0;
  }
  else {
    if (param_1 != &DAT_0024d4e8) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)invalidInstructionException();
      (*pcVar1)();
    }
    puVar2 = DAT_00254258;
    lVar3 = DAT_00254260;
    if ((param_2 != 2) && (puVar2 = DAT_00254248, lVar3 = DAT_00254250, param_2 != 0x11)) {
      puVar2 = &DAT_0024d4e8;
      lVar3 = param_2;
    }
  }
  auVar4._8_8_ = lVar3;
  auVar4._0_8_ = puVar2;
  return auVar4;
}


// Function: FUN_002517de

/* WARNING: Removing unreachable block (ram,0x00251863) */
/* WARNING: Removing unreachable block (ram,0x0025184b) */
/* WARNING: Removing unreachable block (ram,0x00251857) */
/* WARNING: Removing unreachable block (ram,0x0025185d) */
/* WARNING: Removing unreachable block (ram,0x00251870) */
/* WARNING: Removing unreachable block (ram,0x00251867) */
/* WARNING: Removing unreachable block (ram,0x0025186b) */
/* WARNING: Removing unreachable block (ram,0x0025186d) */

void FUN_002517de(long *param_1)

{
  undefined8 *puVar1;
  code *pcVar2;
  undefined *puVar3;
  
  if ((param_1 == (long *)0x0) || (puVar1 = (undefined8 *)*param_1, puVar1 == (undefined8 *)0x0))
  goto LAB_0025189e;
  puVar3 = (undefined *)*puVar1;
  if (puVar3 == (undefined *)0x0) {
    puVar3 = &DAT_0024d518;
  }
  else {
    if (puVar1[4] != 0) {
      puVar1[4] = 0;
    }
    if (puVar3 == &DAT_0024d538) {
      if (puVar1[1] == 0) goto LAB_0025189e;
    }
    else if (puVar3 != &DAT_0024d478) goto LAB_0025189e;
    syscall();
    puVar3 = (undefined *)FUN_00251793(0,0,0);
    if (puVar3 == (undefined *)0x0) {
      puVar1 = (undefined8 *)*param_1;
      if (puVar1 == (undefined8 *)0x0) goto LAB_0025189e;
      *puVar1 = 0;
      puVar1[1] = 0;
    }
  }
  if ((puVar3 == (undefined *)0x0) || (*param_1 != 0)) {
    return;
  }
LAB_0025189e:
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}


// Function: FUN_002518a0

undefined1  [16] FUN_002518a0(ulong param_1)

{
  code *pcVar1;
  ulong uVar2;
  undefined *puVar3;
  ulong uVar4;
  long lVar5;
  undefined1 auVar6 [16];
  byte abStack_39 [33];
  
  if (param_1 == 0) {
    lVar5 = 1;
    puVar3 = &DAT_0020045e;
  }
  else {
    uVar2 = -param_1;
    if ((long)-param_1 < 0) {
      uVar2 = param_1;
    }
    abStack_39[0x11] = 0;
    abStack_39[0x12] = 0;
    abStack_39[0x13] = 0;
    abStack_39[0x14] = 0;
    abStack_39[1] = 0;
    abStack_39[2] = 0;
    abStack_39[3] = 0;
    abStack_39[4] = 0;
    abStack_39[5] = 0;
    abStack_39[6] = 0;
    abStack_39[7] = 0;
    abStack_39[8] = 0;
    abStack_39[9] = 0;
    abStack_39[10] = 0;
    abStack_39[0xb] = 0;
    abStack_39[0xc] = 0;
    abStack_39[0xd] = 0;
    abStack_39[0xe] = 0;
    abStack_39[0xf] = 0;
    abStack_39[0x10] = 0;
    uVar4 = 0x13;
    for (; 0 < (long)uVar2; uVar2 = uVar2 / 10) {
      if (0x13 < uVar4) goto LAB_00251937;
      abStack_39[uVar4 + 1] = (byte)(uVar2 % 10) | 0x30;
      uVar4 = uVar4 - 1;
    }
    if ((long)param_1 < 0) {
      if (0x13 < uVar4) {
LAB_00251937:
                    /* WARNING: Does not return */
        pcVar1 = (code *)invalidInstructionException();
        (*pcVar1)();
      }
      abStack_39[uVar4 + 1] = 0x2d;
    }
    else {
      uVar4 = uVar4 + 1;
    }
    lVar5 = 0x14 - uVar4;
    puVar3 = (undefined *)FUN_00250695(lVar5);
    FUN_0024f9c6(puVar3,abStack_39 + uVar4 + 1,lVar5);
  }
  auVar6._8_8_ = lVar5;
  auVar6._0_8_ = puVar3;
  return auVar6;
}


// Function: FUN_00251939

/* WARNING: Removing unreachable block (ram,0x00251a04) */
/* WARNING: Removing unreachable block (ram,0x00251a0f) */
/* WARNING: Removing unreachable block (ram,0x00251a15) */
/* WARNING: Removing unreachable block (ram,0x00251a19) */
/* WARNING: Removing unreachable block (ram,0x00251dd6) */
/* WARNING: Removing unreachable block (ram,0x00251c33) */
/* WARNING: Removing unreachable block (ram,0x00251983) */
/* WARNING: Removing unreachable block (ram,0x00251e1c) */
/* WARNING: Removing unreachable block (ram,0x00251ddd) */
/* WARNING: Removing unreachable block (ram,0x00251e0f) */
/* WARNING: Removing unreachable block (ram,0x00251af5) */
/* WARNING: Removing unreachable block (ram,0x00251add) */
/* WARNING: Removing unreachable block (ram,0x00251ae9) */
/* WARNING: Removing unreachable block (ram,0x00251aef) */
/* WARNING: Removing unreachable block (ram,0x00251b02) */
/* WARNING: Removing unreachable block (ram,0x00251af9) */
/* WARNING: Removing unreachable block (ram,0x00251afd) */
/* WARNING: Removing unreachable block (ram,0x00251aff) */

void FUN_00251939(undefined8 param_1)

{
  code *pcVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  long lVar6;
  long *plVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  undefined *puVar11;
  ulong uVar12;
  ulong uVar13;
  undefined8 uVar14;
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auStack_128 [8];
  undefined8 *local_120;
  long *local_118;
  undefined8 local_110;
  undefined8 local_108;
  undefined8 uStack_100;
  long *local_f8;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined8 local_d8;
  ulong local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined1 *local_b0;
  undefined8 local_a8;
  undefined1 **local_a0;
  char local_98;
  undefined1 local_80 [8];
  long local_78;
  long local_68;
  undefined1 local_58 [8];
  long local_50;
  long local_40;
  
  local_b0 = auStack_128;
  local_a0 = DAT_00254198;
  local_98 = '\0';
  local_a8 = 0x25197e;
  DAT_00254198 = &local_b0;
  local_b8 = param_1;
  lVar6 = FUN_002502e5(0,0);
  if (lVar6 == -1) {
    FUN_00250695(1);
    puVar11 = (undefined *)0x0;
  }
  else {
    puVar11 = &DAT_0024d4e8;
  }
  if (puVar11 == (undefined *)0x0) {
    if (lVar6 != -1) goto LAB_00251e4c;
    puVar11 = (undefined *)0x0;
  }
  uVar14 = 0;
  if (puVar11 == (undefined *)0x0) {
    syscall();
    uVar14 = 0x13f;
  }
  plVar7 = (long *)0x0;
  if (puVar11 == (undefined *)0x0) {
    syscall();
    auVar16 = FUN_002518a0(0x27,0,0);
    auVar16 = FUN_00251156(&DAT_0020045f,6,auVar16._0_8_,auVar16._8_8_);
    auVar16 = FUN_00251156(auVar16._0_8_,auVar16._8_8_,&DAT_002002c8,4);
    auVar15 = FUN_002518a0(uVar14);
    auVar16 = FUN_00251156(auVar16._0_8_,auVar16._8_8_,auVar15._0_8_,auVar15._8_8_);
    plVar7 = (long *)FUN_00250695(8);
    puVar8 = (undefined8 *)FUN_00250695(0x30);
    *puVar8 = &DAT_0024d478;
    puVar8[1] = uVar14;
    *(undefined1 (*) [16])(puVar8 + 2) = auVar16;
    *plVar7 = (long)puVar8;
    syscall();
    auVar16 = FUN_00251793(0,0,0x4d010);
    if (auVar16._0_8_ == 0) {
      puVar11 = (undefined *)0x0;
    }
    else {
      puVar9 = (undefined8 *)FUN_00250695(0x30);
      uVar2 = *(undefined4 *)(puVar8 + 2);
      uVar3 = *(undefined4 *)((long)puVar8 + 0x14);
      uVar4 = *(undefined4 *)(puVar8 + 3);
      uVar5 = *(undefined4 *)((long)puVar8 + 0x1c);
      *puVar9 = &DAT_00200459;
      puVar9[1] = 5;
      *(undefined4 *)(puVar9 + 2) = uVar2;
      *(undefined4 *)((long)puVar9 + 0x14) = uVar3;
      *(undefined4 *)(puVar9 + 3) = uVar4;
      *(undefined4 *)((long)puVar9 + 0x1c) = uVar5;
      *(undefined1 (*) [16])(puVar9 + 4) = auVar16;
      FUN_002517de(plVar7);
      plVar7 = (long *)0x0;
      puVar11 = &DAT_0024d528;
    }
  }
  local_118 = plVar7;
  if (puVar11 != (undefined *)0x0) {
    local_a8 = 0x251b7d;
    FUN_0024f6db(1);
  }
  local_108 = 0;
  uStack_100 = 0;
  local_a8 = 0x251bb5;
  local_f8 = local_118;
  if ((local_118 != (long *)0x0) && (lVar6 = *local_118, lVar6 != 0)) {
    local_c0 = *(undefined8 *)(lVar6 + 0x10);
    local_c8 = *(ulong *)(lVar6 + 0x18);
    local_110 = FUN_00250695(0);
    local_a8 = 0x251c07;
    auVar16 = FUN_00251213();
    uVar14 = local_c0;
    uVar13 = local_c8;
    local_a8 = 0x251c2e;
    local_e8 = auVar16._8_8_;
    local_d8 = auVar16._0_8_;
    lVar6 = FUN_002502e5(local_c0,local_c8);
    if (lVar6 == -1) {
      uVar12 = uVar13 + 1;
      if ((long)uVar12 < 0) goto LAB_00251e4c;
      uVar10 = FUN_00250695(uVar12);
      if (uVar12 <= uVar13) {
        uVar13 = uVar12;
      }
      FUN_0024f9c6(uVar10,uVar14,uVar13);
      puVar11 = (undefined *)0x0;
    }
    else {
      puVar11 = &DAT_0024d4e8;
      uVar12 = 0;
    }
    if (puVar11 == (undefined *)0x0) {
      if (uVar12 == 0) goto LAB_00251e4c;
      puVar11 = (undefined *)0x0;
    }
    if (((puVar11 == (undefined *)0x0) && (FUN_00251489(local_58,local_110,0), local_40 == 0)) &&
       (FUN_00251489(local_80,auVar16._0_8_,auVar16._8_8_), local_68 == 0)) {
      if (DAT_00254240 != 0) {
        LOCK();
        DAT_00254240 = 0;
        UNLOCK();
        FUN_002511c8();
      }
      if ((local_50 == 0) || (local_78 == 0)) goto LAB_00251e4c;
      syscall();
    }
    local_a8 = 0x251d77;
    FUN_0024f6db(1);
    puVar8 = &local_108;
    while (puVar8 != (undefined8 *)0x0) {
      local_120 = (undefined8 *)puVar8[1];
      local_e0 = puVar8[2];
      local_a8 = 0x251dc0;
      FUN_002517de(local_e0);
      puVar8 = local_120;
    }
    DAT_00254198 = local_a0;
    if (local_98 == '\0') {
      return;
    }
  }
LAB_00251e4c:
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_00251e4e

void FUN_00251e4e(void)

{
  long lVar1;
  undefined1 *puVar2;
  code *local_a0;
  undefined1 local_98 [128];
  undefined4 local_18;
  
  puVar2 = local_98;
  for (lVar1 = 0x90; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar2 = 0;
    puVar2 = puVar2 + 1;
  }
  local_18 = 0x80000004;
  local_a0 = FUN_00251eae;
  FUN_0024f911(7,&local_a0,0);
  FUN_0024f911(4,&local_a0,0);
  FUN_0024f911(0xb,&local_a0,0);
  return;
}


// Function: FUN_00251eae

void FUN_00251eae(void)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

