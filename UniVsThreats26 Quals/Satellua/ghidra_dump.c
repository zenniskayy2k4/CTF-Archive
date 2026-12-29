
// ==================================================
// Function: _DT_INIT
// ==================================================

void _DT_INIT(void)

{
  if (PTR___gmon_start___0062fff0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___0062fff0)();
  }
  return;
}



// ==================================================
// Function: FUN_00401820
// ==================================================

void FUN_00401820(void)

{
  (*(code *)PTR_00630010)();
  return;
}



// ==================================================
// Function: caseD_9
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void switchD_00407bd6::caseD_9(void)

{
  code *pcVar1;
  undefined8 in_RAX;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  _DAT_00000000 = in_RAX;
  (*pcVar1)();
}



// ==================================================
// Function: caseD_9
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void switchD_00408341::caseD_9(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  _DAT_00000000 = param_3;
  (*pcVar1)();
}



// ==================================================
// Function: caseD_9
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void switchD_004098cb::caseD_9(void)

{
  code *pcVar1;
  undefined8 in_RCX;
  
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  _DAT_00000000 = in_RCX;
  (*pcVar1)();
}



// ==================================================
// Function: FUN_00401d90
// ==================================================

undefined4 FUN_00401d90(void)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  undefined4 uVar4;
  
  uVar4 = 1;
  lVar2 = FUN_00416af0();
  if (lVar2 != 0) {
    FUN_00416bb0(lVar2,0xffffffff,0);
    iVar1 = FUN_00416190(lVar2,&DAT_006302e0,PTR_DAT_006302c0._0_4_,"savefile",0);
    if (iVar1 == 0) {
      iVar1 = FUN_004036b0(lVar2,0,0,0,0,0);
      if (iVar1 == 0) {
        FUN_0040bc90(lVar2);
        uVar4 = 0;
      }
      else {
        uVar4 = 1;
        uVar3 = FUN_004028b0(lVar2,0xffffffff,0);
        fprintf(stderr,"Error: %s\n",uVar3);
        FUN_0040bc90(lVar2);
      }
    }
    else {
      uVar3 = FUN_004028b0(lVar2,0xffffffff,0);
      fprintf(stderr,"Error loading bytecode: %s\n",uVar3);
      FUN_0040bc90(lVar2);
    }
  }
  return uVar4;
}



// ==================================================
// Function: entry
// ==================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_0062ffe8)
            (FUN_00401d90,param_2,&stack0x00000008,FUN_00421ee0,FUN_00421f50,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}



// ==================================================
// Function: FUN_00401e90
// ==================================================

/* WARNING: Removing unreachable block (ram,0x00401ea3) */
/* WARNING: Removing unreachable block (ram,0x00401eaf) */

void FUN_00401e90(void)

{
  return;
}



// ==================================================
// Function: FUN_00401ec0
// ==================================================

/* WARNING: Removing unreachable block (ram,0x00401ee4) */
/* WARNING: Removing unreachable block (ram,0x00401ef0) */

void FUN_00401ec0(void)

{
  return;
}



// ==================================================
// Function: _FINI_0
// ==================================================

void _FINI_0(void)

{
  if (DAT_00f7ab48 == '\0') {
    FUN_00401e90();
    DAT_00f7ab48 = 1;
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00401f40
// ==================================================

void FUN_00401f40(undefined8 param_1)

{
  FUN_0040b050(param_1,"satellua cannot run text files :(");
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,3);
}



// ==================================================
// Function: FUN_00401f60
// ==================================================

ulong FUN_00401f60(long param_1,int param_2)

{
  long *plVar1;
  long lVar2;
  ulong uVar3;
  
  if (param_2 < 1) {
    if (-0x400003e7 < param_2) {
      return (long)param_2 * 0x10 + *(long *)(param_1 + 0x10);
    }
    if (param_2 == -0x400003e7) {
      return *(long *)(param_1 + 0x18) + 0x40;
    }
    plVar1 = (long *)**(long **)(param_1 + 0x20);
    if (((char)plVar1[1] == 'f') &&
       (lVar2 = *plVar1, -0x400003e7 - param_2 <= (int)(uint)*(byte *)(lVar2 + 10))) {
      return ((long)(-0x400003e8 - param_2) + 2) * 0x10 + lVar2;
    }
  }
  else {
    uVar3 = (long)param_2 * 0x10 + **(long **)(param_1 + 0x20);
    if (uVar3 < *(ulong *)(param_1 + 0x10)) {
      return uVar3;
    }
  }
  return *(long *)(param_1 + 0x18) + 0x50;
}



// ==================================================
// Function: FUN_00401ff0
// ==================================================

byte FUN_00401ff0(long param_1,undefined8 *param_2,undefined8 param_3)

{
  long *plVar1;
  byte bVar2;
  long lVar3;
  
  lVar3 = FUN_0040c420(param_1,param_3);
  bVar2 = 0x30;
  if (*(char *)(param_2 + 1) == 'E') {
    bVar2 = FUN_0040d680(*param_2,lVar3,*(undefined8 *)(param_1 + 0x10));
    if ((bVar2 & 0xf) != 0) {
      *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 0x10;
      return bVar2 & 0xf;
    }
  }
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = lVar3;
  *(byte *)(plVar1 + 1) = *(byte *)(lVar3 + 8) | 0x40;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
  bVar2 = FUN_0040fed0(param_1,param_2,plVar1,plVar1,bVar2);
  return bVar2 & 0xf;
}



// ==================================================
// Function: FUN_00402080
// ==================================================

void FUN_00402080(long param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  
  plVar2 = (long *)FUN_00401f60();
  lVar1 = *plVar2;
  FUN_0040dd50();
  *(byte *)(lVar1 + 10) = *(byte *)(lVar1 + 10) & 0xc0;
  lVar3 = *(long *)(param_1 + 0x10);
  if ((((*(byte *)(lVar3 + -8) & 0x40) != 0) && ((*(byte *)(lVar1 + 9) & 0x20) != 0)) &&
     ((*(byte *)(*(long *)(lVar3 + -0x10) + 9) & 0x18) != 0)) {
    FUN_004098a0(param_1,lVar1);
    lVar3 = *(long *)(param_1 + 0x10);
  }
  *(long *)(param_1 + 0x10) = lVar3 + (long)param_4 * -0x10;
  return;
}



// ==================================================
// Function: FUN_00402100
// ==================================================

void FUN_00402100(undefined8 param_1,undefined8 *param_2)

{
  FUN_00406d50(param_1,*param_2,*(undefined4 *)(param_2 + 1));
  return;
}



// ==================================================
// Function: FUN_00402110
// ==================================================

void FUN_00402110(long param_1,long *param_2,undefined8 param_3)

{
  long *plVar1;
  int iVar2;
  long lVar3;
  
  lVar3 = FUN_0040c420(param_1,param_3);
  if ((char)param_2[1] == 'E') {
    iVar2 = FUN_0040da30(*param_2,lVar3,*(long *)(param_1 + 0x10) + -0x10);
    if (iVar2 == 0) {
      lVar3 = *(long *)(param_1 + 0x10);
      if ((((*(byte *)(lVar3 + -8) & 0x40) != 0) && ((*(byte *)(*param_2 + 9) & 0x20) != 0)) &&
         ((*(byte *)(*(long *)(lVar3 + -0x10) + 9) & 0x18) != 0)) {
        FUN_004098a0(param_1);
        lVar3 = *(long *)(param_1 + 0x10);
      }
      *(long *)(param_1 + 0x10) = lVar3 + -0x10;
      return;
    }
  }
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = lVar3;
  *(byte *)(plVar1 + 1) = *(byte *)(lVar3 + 8) | 0x40;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
  FUN_00410010(param_1,param_2,plVar1,plVar1 + -2);
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x20;
  return;
}



// ==================================================
// Function: FUN_004021c0
// ==================================================

undefined8 FUN_004021c0(long param_1,int param_2)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  ulong uVar4;
  
  lVar3 = *(long *)(param_1 + 0x10);
  uVar2 = 1;
  lVar1 = *(long *)(param_1 + 0x20);
  if (*(long *)(param_1 + 0x28) - lVar3 >> 4 <= (long)param_2) {
    uVar2 = FUN_00405ce0(param_1,param_2,0);
    if ((int)uVar2 == 0) {
      return uVar2;
    }
    lVar3 = *(long *)(param_1 + 0x10);
  }
  uVar4 = lVar3 + (long)param_2 * 0x10;
  if (*(ulong *)(lVar1 + 8) < uVar4) {
    *(ulong *)(lVar1 + 8) = uVar4;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_00402220
// ==================================================

void FUN_00402220(long param_1,long param_2,int param_3)

{
  long lVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  
  if (param_1 != param_2) {
    lVar3 = *(long *)(param_1 + 0x10) + (long)param_3 * -0x10;
    *(long *)(param_1 + 0x10) = lVar3;
    if (0 < param_3) {
      lVar1 = *(long *)(param_2 + 0x10);
      lVar2 = lVar1 + 0x10;
      while( true ) {
        puVar4 = (undefined8 *)((-0x10 - lVar1) + lVar2 + lVar3);
        *(undefined8 *)(lVar2 + -0x10) = *puVar4;
        *(undefined1 *)(lVar2 + -8) = *(undefined1 *)(puVar4 + 1);
        *(long *)(param_2 + 0x10) = lVar2;
        lVar2 = lVar2 + 0x10;
        if (lVar2 == lVar1 + 0x20 + (ulong)(param_3 - 1) * 0x10) break;
        lVar3 = *(long *)(param_1 + 0x10);
      }
    }
  }
  return;
}



// ==================================================
// Function: FUN_00402290
// ==================================================

undefined8 FUN_00402290(long param_1,undefined8 param_2)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(*(long *)(param_1 + 0x18) + 0x100);
  *(undefined8 *)(*(long *)(param_1 + 0x18) + 0x100) = param_2;
  return uVar1;
}



// ==================================================
// Function: FUN_004022b0
// ==================================================

undefined8 FUN_004022b0(void)

{
  return DAT_00422040;
}



// ==================================================
// Function: FUN_004022c0
// ==================================================

int FUN_004022c0(long param_1,int param_2)

{
  if (param_2 + 0x400003e6U < 0x400003e7) {
    param_2 = param_2 + (int)(*(long *)(param_1 + 0x10) - **(long **)(param_1 + 0x20) >> 4);
  }
  return param_2;
}



// ==================================================
// Function: FUN_004022f0
// ==================================================

long FUN_004022f0(long param_1)

{
  return *(long *)(param_1 + 0x10) - (**(long **)(param_1 + 0x20) + 0x10) >> 4;
}



// ==================================================
// Function: FUN_00402310
// ==================================================

void FUN_00402310(long param_1,int param_2)

{
  ulong uVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  
  lVar3 = *(long *)(param_1 + 0x10);
  if (param_2 < 0) {
    lVar7 = (long)(param_2 + 1);
    uVar1 = lVar3 + lVar7 * 0x10;
  }
  else {
    lVar4 = (((long)param_2 + 1) * 0x10 + **(long **)(param_1 + 0x20)) - lVar3;
    lVar7 = lVar4 >> 4;
    lVar5 = lVar7;
    lVar6 = lVar3;
    if (0 < lVar4) {
      do {
        lVar3 = lVar6 + 0x10;
        *(undefined1 *)(lVar6 + 8) = 0;
        lVar5 = lVar5 + -1;
        lVar6 = lVar3;
      } while (lVar5 != 0);
      *(long *)(param_1 + 0x10) = lVar3;
      lVar6 = 1;
      if (0 < lVar7) {
        lVar6 = lVar7;
      }
      lVar7 = lVar7 - lVar6;
    }
    uVar1 = lVar3 + lVar7 * 0x10;
  }
  if ((lVar7 != 0) && (uVar1 <= *(ulong *)(param_1 + 0x40))) {
    uVar2 = FUN_00407560(param_1,uVar1,6,0);
    *(undefined8 *)(param_1 + 0x10) = uVar2;
    return;
  }
  *(ulong *)(param_1 + 0x10) = uVar1;
  return;
}



// ==================================================
// Function: FUN_004023d0
// ==================================================

void FUN_004023d0(long param_1,int param_2)

{
  long lVar1;
  
  if (param_2 < 1) {
    lVar1 = *(long *)(param_1 + 0x10);
  }
  else {
    lVar1 = **(long **)(param_1 + 0x20);
  }
  lVar1 = FUN_00407560(param_1,(long)param_2 * 0x10 + lVar1,6,0);
  *(undefined1 *)(lVar1 + 8) = 0;
  return;
}



// ==================================================
// Function: FUN_00402410
// ==================================================

void FUN_00402410(long param_1,int param_2,int param_3)

{
  undefined1 uVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  
  lVar2 = *(long *)(param_1 + 0x10);
  puVar5 = (undefined8 *)(lVar2 - 0x10);
  if (0 < param_2) {
    lVar2 = **(long **)(param_1 + 0x20);
  }
  puVar4 = (undefined8 *)(lVar2 + (long)param_2 * 0x10);
  if (param_3 < 0) {
    puVar6 = puVar4 + (long)param_3 * -2 + -2;
  }
  else {
    puVar6 = puVar5 + (long)param_3 * -2;
  }
  puVar7 = puVar4;
  puVar9 = puVar6;
  if (puVar4 < puVar6) {
    do {
      uVar3 = *puVar7;
      puVar10 = puVar9 + -2;
      puVar8 = puVar7 + 2;
      uVar1 = *(undefined1 *)(puVar7 + 1);
      *puVar7 = *puVar9;
      *(undefined1 *)(puVar7 + 1) = *(undefined1 *)(puVar9 + 1);
      *puVar9 = uVar3;
      *(undefined1 *)(puVar9 + 1) = uVar1;
      puVar7 = puVar8;
      puVar9 = puVar10;
    } while (puVar8 < puVar10);
  }
  puVar7 = puVar6 + 2;
  puVar9 = puVar5;
  if (puVar6 + 2 < puVar5) {
    do {
      uVar3 = *puVar7;
      puVar8 = puVar9 + -2;
      puVar6 = puVar7 + 2;
      uVar1 = *(undefined1 *)(puVar7 + 1);
      *puVar7 = *puVar9;
      *(undefined1 *)(puVar7 + 1) = *(undefined1 *)(puVar9 + 1);
      *puVar9 = uVar3;
      *(undefined1 *)(puVar9 + 1) = uVar1;
      puVar7 = puVar6;
      puVar9 = puVar8;
    } while (puVar6 < puVar8);
  }
  if (puVar4 < puVar5) {
    do {
      uVar3 = *puVar4;
      puVar7 = puVar5 + -2;
      puVar6 = puVar4 + 2;
      uVar1 = *(undefined1 *)(puVar4 + 1);
      *puVar4 = *puVar5;
      *(undefined1 *)(puVar4 + 1) = *(undefined1 *)(puVar5 + 1);
      *puVar5 = uVar3;
      *(undefined1 *)(puVar5 + 1) = uVar1;
      puVar4 = puVar6;
      puVar5 = puVar7;
    } while (puVar6 < puVar7);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00402520
// ==================================================

void FUN_00402520(long param_1,undefined8 param_2,int param_3)

{
  long *plVar1;
  long *plVar2;
  
  plVar1 = (long *)FUN_00401f60();
  plVar2 = (long *)FUN_00401f60();
  *plVar2 = *plVar1;
  *(char *)(plVar2 + 1) = (char)plVar1[1];
  if ((((param_3 < -0x400003e7) && ((*(byte *)(plVar1 + 1) & 0x40) != 0)) &&
      ((*(byte *)(*(long *)**(undefined8 **)(param_1 + 0x20) + 9) & 0x20) != 0)) &&
     ((*(byte *)(*plVar1 + 9) & 0x18) != 0)) {
    FUN_00409840();
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00402590
// ==================================================

void FUN_00402590(long param_1)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  puVar2 = *(undefined8 **)(param_1 + 0x10);
  puVar1 = (undefined8 *)FUN_00401f60();
  *puVar2 = *puVar1;
  *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(puVar1 + 1);
  *(undefined8 **)(param_1 + 0x10) = puVar2 + 2;
  return;
}



// ==================================================
// Function: FUN_004025c0
// ==================================================

uint FUN_004025c0(long param_1)

{
  long lVar1;
  
  lVar1 = FUN_00401f60();
  if (lVar1 != *(long *)(param_1 + 0x18) + 0x50) {
    return *(byte *)(lVar1 + 8) & 0xf;
  }
  return 0xffffffff;
}



// ==================================================
// Function: FUN_004025e0
// ==================================================

undefined * FUN_004025e0(undefined8 param_1,int param_2)

{
  return (&PTR_s_no_value_004239e0)[param_2 + 1];
}



// ==================================================
// Function: FUN_004025f0
// ==================================================

bool FUN_004025f0(void)

{
  long lVar1;
  
  lVar1 = FUN_00401f60();
  return *(char *)(lVar1 + 8) == '\x16' || *(char *)(lVar1 + 8) == 'f';
}



// ==================================================
// Function: FUN_00402610
// ==================================================

bool FUN_00402610(void)

{
  long lVar1;
  
  lVar1 = FUN_00401f60();
  return *(char *)(lVar1 + 8) == '\x03';
}



// ==================================================
// Function: FUN_00402620
// ==================================================

undefined8 FUN_00402620(void)

{
  long lVar1;
  undefined8 uVar2;
  undefined1 local_10 [16];
  
  lVar1 = FUN_00401f60();
  uVar2 = 1;
  if (*(char *)(lVar1 + 8) != '\x13') {
    uVar2 = FUN_0040fc60(lVar1,local_10);
  }
  return uVar2;
}



// ==================================================
// Function: FUN_00402650
// ==================================================

bool FUN_00402650(void)

{
  long lVar1;
  
  lVar1 = FUN_00401f60();
  return (*(byte *)(lVar1 + 8) & 0xf) - 3 < 2;
}



// ==================================================
// Function: FUN_00402670
// ==================================================

undefined8 FUN_00402670(long param_1)

{
  long lVar1;
  long lVar2;
  undefined8 uVar3;
  long lVar4;
  
  lVar1 = FUN_00401f60();
  lVar2 = FUN_00401f60();
  lVar4 = *(long *)(param_1 + 0x18) + 0x50;
  if ((lVar4 != lVar1) && (lVar4 != lVar2)) {
    uVar3 = FUN_004106b0(0,lVar1,lVar2);
    return uVar3;
  }
  return 0;
}



// ==================================================
// Function: FUN_004026c0
// ==================================================

void FUN_004026c0(long param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  puVar1 = *(undefined8 **)(param_1 + 0x10);
  puVar2 = puVar1;
  if ((int)param_2 - 0xcU < 2) {
    puVar2 = puVar1 + 2;
    *puVar1 = puVar1[-2];
    *(undefined1 *)(puVar1 + 1) = *(undefined1 *)(puVar1 + -1);
    *(undefined8 **)(param_1 + 0x10) = puVar2;
  }
  FUN_0040a7c0(param_1,param_2,puVar2 + -4,puVar2 + -2,puVar2 + -4);
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x10;
  return;
}



// ==================================================
// Function: FUN_00402710
// ==================================================

undefined8 FUN_00402710(long param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  long lVar1;
  long lVar2;
  long lVar3;
  undefined8 uVar4;
  
  lVar2 = FUN_00401f60();
  lVar3 = FUN_00401f60();
  lVar1 = *(long *)(param_1 + 0x18) + 0x50;
  if ((lVar1 != lVar2) && (lVar1 != lVar3)) {
    if (param_4 == 1) {
      uVar4 = FUN_004101f0();
      return uVar4;
    }
    if (param_4 == 2) {
      uVar4 = FUN_00410440();
      return uVar4;
    }
    if (param_4 == 0) {
      uVar4 = FUN_004106b0();
      return uVar4;
    }
  }
  return 0;
}



// ==================================================
// Function: FUN_00402790
// ==================================================

int FUN_00402790(undefined8 param_1,undefined8 param_2,long param_3)

{
  uint uVar1;
  long lVar2;
  
  lVar2 = FUN_00401f60();
  if ((*(byte *)(lVar2 + 8) & 0xf) != 3) {
    return 0;
  }
  uVar1 = FUN_0040ab10(lVar2,param_3);
  *(undefined1 *)(param_3 + (ulong)uVar1) = 0;
  return uVar1 + 1;
}



// ==================================================
// Function: FUN_004027d0
// ==================================================

void FUN_004027d0(long param_1,undefined8 param_2)

{
  long lVar1;
  
  lVar1 = FUN_0040a810(param_2,*(undefined8 *)(param_1 + 0x10));
  if (lVar1 != 0) {
    *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 0x10;
  }
  return;
}



// ==================================================
// Function: FUN_004027f0
// ==================================================

undefined8 FUN_004027f0(undefined8 param_1,undefined8 param_2,undefined4 *param_3)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  undefined8 local_10;
  
  local_10 = 0;
  puVar2 = (undefined8 *)FUN_00401f60();
  if (*(char *)(puVar2 + 1) == '\x13') {
    local_10 = *puVar2;
    uVar1 = 1;
  }
  else {
    uVar1 = FUN_0040fc60(puVar2,&local_10);
  }
  if (param_3 != (undefined4 *)0x0) {
    *param_3 = uVar1;
  }
  return local_10;
}



// ==================================================
// Function: FUN_00402840
// ==================================================

undefined8 FUN_00402840(undefined8 param_1,undefined8 param_2,undefined4 *param_3)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  undefined8 local_10;
  
  local_10 = 0;
  puVar2 = (undefined8 *)FUN_00401f60();
  if (*(char *)(puVar2 + 1) == '\x03') {
    local_10 = *puVar2;
    uVar1 = 1;
  }
  else {
    uVar1 = FUN_0040fe20(puVar2,&local_10,0);
  }
  if (param_3 != (undefined4 *)0x0) {
    *param_3 = uVar1;
  }
  return local_10;
}



// ==================================================
// Function: FUN_00402890
// ==================================================

bool FUN_00402890(void)

{
  long lVar1;
  
  lVar1 = FUN_00401f60();
  return *(byte *)(lVar1 + 8) != 1 && (*(byte *)(lVar1 + 8) & 0xf) != 0;
}



// ==================================================
// Function: FUN_004028b0
// ==================================================

long FUN_004028b0(long param_1,ulong param_2,long *param_3)

{
  char cVar1;
  long *plVar2;
  long lVar3;
  
  plVar2 = (long *)FUN_00401f60();
  if ((*(byte *)(plVar2 + 1) & 0xf) != 4) {
    if ((*(byte *)(plVar2 + 1) & 0xf) != 3) {
      if (param_3 == (long *)0x0) {
        return 0;
      }
      *param_3 = 0;
      return 0;
    }
    FUN_0040ac20();
    if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
      FUN_00409c10(param_1);
    }
    plVar2 = (long *)FUN_00401f60(param_1,param_2 & 0xffffffff);
  }
  lVar3 = *plVar2;
  cVar1 = *(char *)(lVar3 + 0xb);
  if (param_3 == (long *)0x0) {
    if (-1 < cVar1) {
      return lVar3 + 0x18;
    }
    lVar3 = *(long *)(lVar3 + 0x18);
  }
  else {
    if (cVar1 < '\0') {
      *param_3 = *(long *)(lVar3 + 0x10);
      return *(long *)(lVar3 + 0x18);
    }
    *param_3 = (long)cVar1;
    lVar3 = lVar3 + 0x18;
  }
  return lVar3;
}



// ==================================================
// Function: FUN_00402970
// ==================================================

long FUN_00402970(undefined8 param_1)

{
  long *plVar1;
  long lVar2;
  byte bVar3;
  
  plVar1 = (long *)FUN_00401f60();
  bVar3 = *(byte *)(plVar1 + 1) & 0x3f;
  if (bVar3 == 5) {
    lVar2 = FUN_0040de60(param_1,*plVar1);
    return lVar2;
  }
  if (bVar3 < 6) {
    if (bVar3 == 4) {
      return (long)*(char *)(*plVar1 + 0xb);
    }
  }
  else if ((bVar3 == 7) || (bVar3 == 0x14)) {
    return *(long *)(*plVar1 + 0x10);
  }
  return 0;
}



// ==================================================
// Function: FUN_004029d0
// ==================================================

long FUN_004029d0(void)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  
  plVar1 = (long *)FUN_00401f60();
  lVar2 = *plVar1;
  if ((*(byte *)(plVar1 + 1) & 0xf) != 2) {
    if ((*(byte *)(plVar1 + 1) & 0xf) != 7) {
      return 0;
    }
    lVar3 = 0x20;
    if (*(ushort *)(lVar2 + 10) != 0) {
      lVar3 = (ulong)*(ushort *)(lVar2 + 10) * 0x10 + 0x28;
    }
    lVar2 = lVar2 + lVar3;
  }
  return lVar2;
}



// ==================================================
// Function: FUN_00402a20
// ==================================================

undefined8 FUN_00402a20(void)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  
  puVar1 = (undefined8 *)FUN_00401f60();
  uVar2 = 0;
  if (*(char *)(puVar1 + 1) == 'H') {
    uVar2 = *puVar1;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_00402a40
// ==================================================

long FUN_00402a40(void)

{
  byte bVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  byte bVar5;
  
  plVar2 = (long *)FUN_00401f60();
  bVar1 = *(byte *)(plVar2 + 1);
  bVar5 = bVar1 & 0x3f;
  if (bVar5 == 7) {
LAB_00402a70:
    lVar3 = *plVar2;
    if ((bVar1 & 0xf) != 2) {
      if ((bVar1 & 0xf) == 7) {
        lVar4 = 0x20;
        if (*(ushort *)(lVar3 + 10) != 0) {
          lVar4 = (ulong)*(ushort *)(lVar3 + 10) * 0x10 + 0x28;
        }
        return lVar3 + lVar4;
      }
      lVar3 = 0;
    }
    return lVar3;
  }
  if (bVar5 != 0x16) {
    if (bVar5 == 2) goto LAB_00402a70;
    if ((bVar1 & 0x40) == 0) {
      return 0;
    }
  }
  return *plVar2;
}



// ==================================================
// Function: FUN_00402ab0
// ==================================================

void FUN_00402ab0(long param_1)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x10);
  *(undefined1 *)(lVar1 + 8) = 0;
  *(long *)(param_1 + 0x10) = lVar1 + 0x10;
  return;
}



// ==================================================
// Function: FUN_00402ad0
// ==================================================

void FUN_00402ad0(undefined8 param_1,long param_2)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_2 + 0x10);
  *puVar1 = param_1;
  *(undefined1 *)(puVar1 + 1) = 0x13;
  *(undefined8 **)(param_2 + 0x10) = puVar1 + 2;
  return;
}



// ==================================================
// Function: FUN_00402af0
// ==================================================

void FUN_00402af0(long param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_1 + 0x10);
  *puVar1 = param_2;
  *(undefined1 *)(puVar1 + 1) = 3;
  *(undefined8 **)(param_1 + 0x10) = puVar1 + 2;
  return;
}



// ==================================================
// Function: FUN_00402b10
// ==================================================

long FUN_00402b10(long param_1,undefined8 param_2,long param_3)

{
  long *plVar1;
  long lVar2;
  
  if (param_3 == 0) {
    lVar2 = FUN_0040c420(param_1,&DAT_004258ec);
  }
  else {
    lVar2 = FUN_0040c3c0();
  }
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = lVar2;
  *(byte *)(plVar1 + 1) = *(byte *)(lVar2 + 8) | 0x40;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
  if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
    FUN_00409c10(param_1);
  }
  if (-1 < *(char *)(lVar2 + 0xb)) {
    return lVar2 + 0x18;
  }
  return *(long *)(lVar2 + 0x18);
}



// ==================================================
// Function: FUN_00402ba0
// ==================================================

long FUN_00402ba0(long param_1)

{
  long *plVar1;
  long lVar2;
  
  lVar2 = FUN_0040c590();
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = lVar2;
  *(byte *)(plVar1 + 1) = *(byte *)(lVar2 + 8) | 0x40;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
  if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
    FUN_00409c10(param_1);
  }
  if (-1 < *(char *)(lVar2 + 0xb)) {
    return lVar2 + 0x18;
  }
  return *(long *)(lVar2 + 0x18);
}



// ==================================================
// Function: FUN_00402c10
// ==================================================

long FUN_00402c10(long param_1,long param_2)

{
  long lVar1;
  long *plVar2;
  
  if (param_2 == 0) {
    plVar2 = *(long **)(param_1 + 0x10);
    lVar1 = 0;
    *(undefined1 *)(plVar2 + 1) = 0;
  }
  else {
    lVar1 = FUN_0040c420();
    plVar2 = *(long **)(param_1 + 0x10);
    *plVar2 = lVar1;
    *(byte *)(plVar2 + 1) = *(byte *)(lVar1 + 8) | 0x40;
    if (*(char *)(lVar1 + 0xb) < '\0') {
      lVar1 = *(long *)(lVar1 + 0x18);
    }
    else {
      lVar1 = lVar1 + 0x18;
    }
  }
  *(long **)(param_1 + 0x10) = plVar2 + 2;
  if (0 < *(long *)(*(long *)(param_1 + 0x18) + 0x18)) {
    return lVar1;
  }
  FUN_00409c10(param_1);
  return lVar1;
}



// ==================================================
// Function: FUN_00402ca0
// ==================================================

undefined8 FUN_00402ca0(long param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_0040ac60();
  if (0 < *(long *)(*(long *)(param_1 + 0x18) + 0x18)) {
    return uVar1;
  }
  FUN_00409c10(param_1);
  return uVar1;
}



// ==================================================
// Function: FUN_00402ce0
// ==================================================

long FUN_00402ce0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 long param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  long lVar1;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined1 *local_c8;
  undefined1 *local_c0;
  undefined1 local_b8 [16];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c8 = &stack0x00000008;
  local_d0 = 0x10;
  local_c0 = local_b8;
  local_cc = 0x30;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  lVar1 = FUN_0040ac60(param_9,param_10,&local_d0);
  if (lVar1 != 0) {
    if (0 < *(long *)(*(long *)(param_9 + 0x18) + 0x18)) {
      return lVar1;
    }
    FUN_00409c10(param_9);
    return lVar1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_9,4);
}



// ==================================================
// Function: FUN_00402dc0
// ==================================================

void FUN_00402dc0(long param_1,undefined8 param_2,int param_3)

{
  undefined8 *puVar1;
  long lVar2;
  long lVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  long *plVar6;
  undefined1 *puVar7;
  
  if (param_3 == 0) {
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    *puVar1 = param_2;
    *(undefined1 *)(puVar1 + 1) = 0x16;
    *(undefined8 **)(param_1 + 0x10) = puVar1 + 2;
    return;
  }
  lVar3 = FUN_00407280(param_1,param_3);
  lVar2 = *(long *)(param_1 + 0x10);
  *(undefined8 *)(lVar3 + 0x18) = param_2;
  if (0 < param_3) {
    puVar4 = (undefined1 *)(lVar3 + 0x28);
    puVar7 = (undefined1 *)(lVar2 + 8 + (long)param_3 * -0x10);
    do {
      puVar5 = puVar4 + 0x10;
      *(undefined8 *)(puVar4 + -8) = *(undefined8 *)(puVar7 + -8);
      *puVar4 = *puVar7;
      puVar4 = puVar5;
      puVar7 = puVar7 + 0x10;
    } while (puVar5 != (undefined1 *)(lVar3 + 0x38 + (ulong)(param_3 - 1) * 0x10));
  }
  plVar6 = (long *)(lVar2 + (long)param_3 * -0x10);
  *plVar6 = lVar3;
  *(undefined1 *)(plVar6 + 1) = 0x66;
  *(long **)(param_1 + 0x10) = plVar6 + 2;
  if (0 < *(long *)(*(long *)(param_1 + 0x18) + 0x18)) {
    return;
  }
  FUN_00409c10(param_1);
  return;
}



// ==================================================
// Function: FUN_00402e80
// ==================================================

void FUN_00402e80(long param_1,int param_2)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x10);
  *(byte *)(lVar1 + 8) = (-(param_2 == 0) & 0xf0U) + 0x11;
  *(long *)(param_1 + 0x10) = lVar1 + 0x10;
  return;
}



// ==================================================
// Function: FUN_00402ea0
// ==================================================

void FUN_00402ea0(long param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_1 + 0x10);
  *puVar1 = param_2;
  *(undefined1 *)(puVar1 + 1) = 2;
  *(undefined8 **)(param_1 + 0x10) = puVar1 + 2;
  return;
}



// ==================================================
// Function: FUN_00402ec0
// ==================================================

bool FUN_00402ec0(long param_1)

{
  long *plVar1;
  
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = param_1;
  *(undefined1 *)(plVar1 + 1) = 0x48;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
  return param_1 == *(long *)(param_1 + 0x18) + 0x588;
}



// ==================================================
// Function: FUN_00402ef0
// ==================================================

byte FUN_00402ef0(long param_1)

{
  byte bVar1;
  undefined8 *puVar2;
  long lVar3;
  
  lVar3 = param_1;
  puVar2 = (undefined8 *)FUN_00401f60();
  bVar1 = 0x30;
  lVar3 = *(long *)(lVar3 + 0x10) + -0x10;
  if (*(char *)(puVar2 + 1) == 'E') {
    bVar1 = FUN_0040d730(*puVar2,lVar3,lVar3);
    if ((bVar1 & 0xf) != 0) {
      return bVar1 & 0xf;
    }
    lVar3 = *(long *)(param_1 + 0x10) + -0x10;
  }
  bVar1 = FUN_0040fed0(param_1,puVar2,lVar3,lVar3,bVar1);
  return bVar1 & 0xf;
}



// ==================================================
// Function: FUN_00402f60
// ==================================================

void FUN_00402f60(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = FUN_00401f60();
  FUN_00401ff0(param_1,uVar1,param_3);
  return;
}



// ==================================================
// Function: FUN_00402f80
// ==================================================

byte FUN_00402f80(long param_1,undefined8 param_2,long param_3)

{
  ulong uVar1;
  byte bVar2;
  byte bVar3;
  long *plVar4;
  undefined8 *puVar5;
  long lVar6;
  long local_28;
  undefined1 local_20;
  
  lVar6 = param_1;
  plVar4 = (long *)FUN_00401f60();
  bVar3 = 0x30;
  puVar5 = *(undefined8 **)(lVar6 + 0x10);
  if ((char)plVar4[1] == 'E') {
    lVar6 = *plVar4;
    uVar1 = param_3 - 1;
    if (uVar1 < *(uint *)(lVar6 + 0xc)) {
      lVar6 = *(long *)(lVar6 + 0x10);
      bVar3 = *(byte *)(lVar6 + 3 + param_3);
      bVar2 = bVar3 & 0xf;
      if ((bVar3 & 0xf) != 0) {
        *(byte *)(puVar5 + 1) = bVar3;
        *puVar5 = *(undefined8 *)(lVar6 + uVar1 * -8 + -8);
        goto LAB_00402fc9;
      }
    }
    else {
      bVar3 = FUN_0040d570(lVar6,param_3,puVar5,uVar1,0x30);
      bVar2 = bVar3 & 0xf;
      if (bVar2 != 0) {
        puVar5 = *(undefined8 **)(param_1 + 0x10);
        goto LAB_00402fc9;
      }
      puVar5 = *(undefined8 **)(param_1 + 0x10);
    }
  }
  local_20 = 3;
  local_28 = param_3;
  bVar2 = FUN_0040fed0(param_1,plVar4,&local_28,puVar5,bVar3);
  puVar5 = *(undefined8 **)(param_1 + 0x10);
  bVar2 = bVar2 & 0xf;
LAB_00402fc9:
  *(undefined8 **)(param_1 + 0x10) = puVar5 + 2;
  return bVar2;
}



// ==================================================
// Function: FUN_00403050
// ==================================================

byte FUN_00403050(long param_1)

{
  byte bVar1;
  undefined8 *puVar2;
  long lVar3;
  
  lVar3 = param_1;
  puVar2 = (undefined8 *)FUN_00401f60();
  lVar3 = *(long *)(lVar3 + 0x10) + -0x10;
  bVar1 = FUN_0040d730(*puVar2,lVar3,lVar3);
  lVar3 = *(long *)(param_1 + 0x10);
  *(long *)(param_1 + 0x10) = lVar3 + -0x10;
  if ((bVar1 & 0xf) == 0) {
    *(undefined1 *)(lVar3 + -8) = 0;
  }
  *(long *)(param_1 + 0x10) = lVar3;
  return bVar1 & 0xf;
}



// ==================================================
// Function: FUN_00403090
// ==================================================

byte FUN_00403090(long param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  byte bVar2;
  long *plVar3;
  undefined8 *puVar4;
  byte bVar5;
  
  plVar3 = (long *)FUN_00401f60();
  puVar4 = *(undefined8 **)(param_1 + 0x10);
  lVar1 = *plVar3;
  if (param_3 - 1U < (ulong)*(uint *)(lVar1 + 0xc)) {
    lVar1 = *(long *)(lVar1 + 0x10);
    bVar2 = *(byte *)(lVar1 + 3 + param_3);
    bVar5 = bVar2 & 0xf;
    if (bVar5 != 0) {
      *(byte *)(puVar4 + 1) = bVar2;
      *puVar4 = *(undefined8 *)(lVar1 + (param_3 - 1U) * -8 + -8);
      *(undefined8 **)(param_1 + 0x10) = puVar4 + 2;
      return bVar5;
    }
  }
  else {
    bVar2 = FUN_0040d570(lVar1,param_3);
    puVar4 = *(undefined8 **)(param_1 + 0x10);
    if ((bVar2 & 0xf) != 0) {
      *(undefined8 **)(param_1 + 0x10) = puVar4 + 2;
      return bVar2 & 0xf;
    }
  }
  *(undefined1 *)(puVar4 + 1) = 0;
  *(undefined8 **)(param_1 + 0x10) = puVar4 + 2;
  return 0;
}



// ==================================================
// Function: FUN_00403130
// ==================================================

void FUN_00403130(long param_1,int param_2,int param_3)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 uVar3;
  
  uVar3 = FUN_0040d4a0();
  puVar1 = *(undefined8 **)(param_1 + 0x10);
  *puVar1 = uVar3;
  *(undefined1 *)(puVar1 + 1) = 0x45;
  *(undefined8 **)(param_1 + 0x10) = puVar1 + 2;
  if ((param_2 < 1) && (param_3 < 1)) {
    lVar2 = *(long *)(*(long *)(param_1 + 0x18) + 0x18);
  }
  else {
    FUN_0040cd20(param_1,uVar3,param_2,param_3);
    lVar2 = *(long *)(*(long *)(param_1 + 0x18) + 0x18);
  }
  if (0 < lVar2) {
    return;
  }
  FUN_00409c10(param_1);
  return;
}



// ==================================================
// Function: FUN_004031a0
// ==================================================

bool FUN_004031a0(long param_1)

{
  long *plVar1;
  char cVar2;
  long lVar3;
  long lVar4;
  
  lVar4 = param_1;
  plVar1 = (long *)FUN_00401f60();
  cVar2 = (char)(*(byte *)(plVar1 + 1) & 0xf);
  if (cVar2 == '\x05') {
    lVar3 = *(long *)(*plVar1 + 0x20);
  }
  else if (cVar2 == '\a') {
    lVar3 = *(long *)(*plVar1 + 0x18);
  }
  else {
    lVar3 = *(long *)(*(long *)(param_1 + 0x18) + 0x1d8 + (ulong)(*(byte *)(plVar1 + 1) & 0xf) * 8);
  }
  if (lVar3 != 0) {
    plVar1 = *(long **)(lVar4 + 0x10);
    *plVar1 = lVar3;
    *(undefined1 *)(plVar1 + 1) = 0x45;
    *(long **)(lVar4 + 0x10) = plVar1 + 2;
  }
  return lVar3 != 0;
}



// ==================================================
// Function: FUN_00403210
// ==================================================

uint FUN_00403210(long param_1,undefined8 param_2,int param_3)

{
  byte bVar1;
  undefined8 *puVar2;
  uint uVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  
  lVar6 = param_1;
  plVar4 = (long *)FUN_00401f60();
  puVar2 = *(undefined8 **)(param_1 + 0x10);
  if ((param_3 < 1) || ((int)(uint)*(ushort *)(*plVar4 + 10) < param_3)) {
    *(undefined1 *)(puVar2 + 1) = 0;
    uVar3 = 0xffffffff;
  }
  else {
    lVar5 = ((long)(param_3 + -1) + 2) * 0x10 + *plVar4;
    *puVar2 = *(undefined8 *)(lVar5 + 8);
    bVar1 = *(byte *)(lVar5 + 0x10);
    *(byte *)(puVar2 + 1) = bVar1;
    uVar3 = bVar1 & 0xf;
  }
  *(undefined8 **)(lVar6 + 0x10) = puVar2 + 2;
  return uVar3;
}



// ==================================================
// Function: FUN_00403270
// ==================================================

void FUN_00403270(long param_1,undefined8 param_2)

{
  undefined1 auStack_28 [24];
  
  FUN_0040d570(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x40),2,auStack_28);
  FUN_00402110(param_1,auStack_28,param_2);
  return;
}



// ==================================================
// Function: FUN_004032b0
// ==================================================

void FUN_004032b0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = FUN_00401f60();
  FUN_00402110(param_1,uVar1,param_3);
  return;
}



// ==================================================
// Function: FUN_004032d0
// ==================================================

void FUN_004032d0(long param_1,undefined8 param_2,long param_3)

{
  byte *pbVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  int iVar5;
  long local_28;
  undefined1 local_20;
  
  lVar4 = param_1;
  plVar3 = (long *)FUN_00401f60();
  lVar4 = *(long *)(lVar4 + 0x10);
  if ((char)plVar3[1] == 'E') {
    lVar2 = *plVar3;
    if (param_3 - 1U < (ulong)*(uint *)(lVar2 + 0xc)) {
      pbVar1 = (byte *)(*(long *)(lVar2 + 0x10) + 3 + param_3);
      if (((*(long *)(lVar2 + 0x20) != 0) && ((*(byte *)(*(long *)(lVar2 + 0x20) + 10) & 2) == 0))
         && ((*pbVar1 & 0xf) == 0)) {
        iVar5 = -(int)param_3;
        goto LAB_004033c3;
      }
      *pbVar1 = *(byte *)(lVar4 + -8);
      lVar4 = *(long *)(param_1 + 0x10);
      *(undefined8 *)(*(long *)(lVar2 + 0x10) + (param_3 - 1U) * -8 + -8) =
           *(undefined8 *)(lVar4 + -0x10);
    }
    else {
      iVar5 = FUN_0040d860(lVar2,param_3,lVar4 + -0x10);
      lVar4 = *(long *)(param_1 + 0x10);
LAB_004033c3:
      if (iVar5 != 0) goto LAB_00403386;
    }
    if ((((*(byte *)(lVar4 + -8) & 0x40) != 0) && ((*(byte *)(*plVar3 + 9) & 0x20) != 0)) &&
       ((*(byte *)(*(long *)(lVar4 + -0x10) + 9) & 0x18) != 0)) {
      FUN_004098a0(param_1);
      lVar4 = *(long *)(param_1 + 0x10);
    }
  }
  else {
    iVar5 = 2;
LAB_00403386:
    local_20 = 3;
    local_28 = param_3;
    FUN_00410010(param_1,plVar3,&local_28,lVar4 + -0x10,iVar5);
    lVar4 = *(long *)(param_1 + 0x10);
  }
  *(long *)(param_1 + 0x10) = lVar4 + -0x10;
  return;
}



// ==================================================
// Function: FUN_00403400
// ==================================================

void FUN_00403400(long param_1,undefined8 param_2)

{
  FUN_00402080(param_1,param_2,*(long *)(param_1 + 0x10) + -0x20,2);
  return;
}



// ==================================================
// Function: FUN_00403420
// ==================================================

void FUN_00403420(long param_1)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  
  plVar2 = (long *)FUN_00401f60();
  lVar1 = *plVar2;
  FUN_0040ddb0();
  lVar3 = *(long *)(param_1 + 0x10);
  if ((((*(byte *)(lVar3 + -8) & 0x40) != 0) && ((*(byte *)(lVar1 + 9) & 0x20) != 0)) &&
     ((*(byte *)(*(long *)(lVar3 + -0x10) + 9) & 0x18) != 0)) {
    FUN_004098a0(param_1,lVar1);
    lVar3 = *(long *)(param_1 + 0x10);
  }
  *(long *)(param_1 + 0x10) = lVar3 + -0x10;
  return;
}



// ==================================================
// Function: FUN_00403490
// ==================================================

undefined8 FUN_00403490(long param_1)

{
  byte bVar1;
  long *plVar2;
  char cVar3;
  long lVar4;
  long lVar5;
  
  lVar4 = param_1;
  plVar2 = (long *)FUN_00401f60();
  lVar4 = *(long *)(lVar4 + 0x10);
  cVar3 = (char)(*(byte *)(plVar2 + 1) & 0xf);
  if ((*(byte *)(lVar4 + -8) & 0xf) == 0) {
    if (cVar3 != '\x05') {
      lVar5 = 0;
      if (cVar3 == '\a') {
        *(undefined8 *)(*plVar2 + 0x18) = 0;
        lVar4 = *(long *)(param_1 + 0x10);
        goto LAB_00403517;
      }
LAB_00403508:
      *(long *)(*(long *)(param_1 + 0x18) + 0x1d8 + (ulong)(*(byte *)(plVar2 + 1) & 0xf) * 8) =
           lVar5;
      goto LAB_00403517;
    }
    *(undefined8 *)(*plVar2 + 0x20) = 0;
LAB_00403593:
    lVar4 = *(long *)(param_1 + 0x10);
  }
  else {
    lVar5 = *(long *)(lVar4 + -0x10);
    if (cVar3 == '\x05') {
      *(long *)(*plVar2 + 0x20) = lVar5;
      if (lVar5 == 0) goto LAB_00403593;
      lVar4 = *plVar2;
      bVar1 = *(byte *)(lVar4 + 9);
    }
    else {
      if (cVar3 != '\a') goto LAB_00403508;
      *(long *)(*plVar2 + 0x18) = lVar5;
      if (lVar5 == 0) goto LAB_00403593;
      lVar4 = *plVar2;
      bVar1 = *(byte *)(lVar4 + 9);
    }
    if (((bVar1 & 0x20) != 0) && ((*(byte *)(lVar5 + 9) & 0x18) != 0)) {
      FUN_00409840(param_1,lVar4,lVar5);
      lVar4 = *plVar2;
    }
    FUN_004099c0(param_1,lVar4,lVar5);
    lVar4 = *(long *)(param_1 + 0x10);
  }
LAB_00403517:
  *(long *)(param_1 + 0x10) = lVar4 + -0x10;
  return 1;
}



// ==================================================
// Function: FUN_004035a0
// ==================================================

undefined8 FUN_004035a0(long param_1,undefined8 param_2,int param_3)

{
  byte bVar1;
  long *plVar2;
  long lVar3;
  undefined8 uVar4;
  long lVar5;
  
  lVar5 = (long)param_3;
  uVar4 = 0;
  lVar3 = param_1;
  plVar2 = (long *)FUN_00401f60();
  lVar3 = *(long *)(lVar3 + 0x10);
  if ((int)lVar5 - 1U < (uint)*(ushort *)(*plVar2 + 10)) {
    uVar4 = 1;
    lVar5 = lVar5 * 0x10 + *plVar2;
    *(undefined8 *)(lVar5 + 0x18) = *(undefined8 *)(lVar3 + -0x10);
    bVar1 = *(byte *)(lVar3 + -8);
    *(byte *)(lVar5 + 0x20) = bVar1;
    if ((((bVar1 & 0x40) != 0) && ((*(byte *)(*plVar2 + 9) & 0x20) != 0)) &&
       ((*(byte *)(*(long *)(lVar3 + -0x10) + 9) & 0x18) != 0)) {
      FUN_004098a0(param_1);
      lVar3 = *(long *)(param_1 + 0x10);
    }
  }
  *(long *)(param_1 + 0x10) = lVar3 + -0x10;
  return uVar4;
}



// ==================================================
// Function: FUN_00403620
// ==================================================

void FUN_00403620(long param_1,int param_2,int param_3,undefined8 param_4,long param_5)

{
  long lVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_1 + 0x10) + (long)param_2 * -0x10 + -0x10;
  if ((param_5 == 0) || ((*(uint *)(param_1 + 0xb0) & 0xffff0000) != 0)) {
    FUN_00406d50(param_1,lVar2,param_3);
  }
  else {
    lVar1 = *(long *)(param_1 + 0x20);
    *(long *)(lVar1 + 0x20) = param_5;
    *(undefined8 *)(lVar1 + 0x30) = param_4;
    FUN_00406cb0(param_1,lVar2);
  }
  if (param_3 < 0) {
    if (*(ulong *)(*(long *)(param_1 + 0x20) + 8) < *(ulong *)(param_1 + 0x10)) {
      *(ulong *)(*(long *)(param_1 + 0x20) + 8) = *(ulong *)(param_1 + 0x10);
      return;
    }
  }
  return;
}



// ==================================================
// Function: FUN_004036b0
// ==================================================

undefined1
FUN_004036b0(long param_1,int param_2,int param_3,int param_4,undefined8 param_5,long param_6)

{
  long lVar1;
  undefined8 uVar2;
  undefined1 uVar3;
  uint uVar4;
  long lVar5;
  long lVar6;
  long local_28;
  int local_20;
  
  lVar6 = 0;
  if (param_4 != 0) {
    lVar6 = *(long *)(param_1 + 0x10);
    if (0 < param_4) {
      lVar6 = **(long **)(param_1 + 0x20);
    }
    lVar6 = (lVar6 + (long)param_4 * 0x10) - *(long *)(param_1 + 0x30);
  }
  local_28 = *(long *)(param_1 + 0x10) + (long)param_2 * -0x10 + -0x10;
  lVar5 = local_28 - *(long *)(param_1 + 0x30);
  if ((param_6 == 0) || ((*(uint *)(param_1 + 0xb0) & 0xffff0000) != 0)) {
    local_20 = param_3;
    uVar3 = FUN_004070b0(param_1,FUN_00402100,&local_28,lVar5,lVar6);
  }
  else {
    lVar1 = *(long *)(param_1 + 0x20);
    uVar2 = *(undefined8 *)(param_1 + 0xa8);
    *(long *)(lVar1 + 0x20) = param_6;
    *(undefined8 *)(lVar1 + 0x28) = uVar2;
    *(undefined8 *)(lVar1 + 0x30) = param_5;
    *(int *)(lVar1 + 0x38) = (int)lVar5;
    *(long *)(param_1 + 0xa8) = lVar6;
    uVar4 = *(uint *)(lVar1 + 0x3c) & 0xfff7ffff;
    if (*(char *)(param_1 + 10) != '\0') {
      uVar4 = *(uint *)(lVar1 + 0x3c) | 0x80000;
    }
    *(uint *)(lVar1 + 0x3c) = uVar4 | 0x200000;
    FUN_00406cb0(param_1,local_28,param_3);
    *(uint *)(lVar1 + 0x3c) = *(uint *)(lVar1 + 0x3c) & 0xffdfffff;
    *(undefined8 *)(param_1 + 0xa8) = *(undefined8 *)(lVar1 + 0x28);
    uVar3 = 0;
  }
  if (param_3 < 0) {
    if (*(ulong *)(*(long *)(param_1 + 0x20) + 8) < *(ulong *)(param_1 + 0x10)) {
      *(ulong *)(*(long *)(param_1 + 0x20) + 8) = *(ulong *)(param_1 + 0x10);
      return uVar3;
    }
  }
  return uVar3;
}



// ==================================================
// Function: FUN_004037d0
// ==================================================

char FUN_004037d0(long param_1,undefined8 param_2,undefined8 param_3,undefined1 *param_4,
                 undefined8 param_5)

{
  long lVar1;
  long *plVar2;
  char cVar3;
  long local_58;
  byte local_50;
  undefined1 local_48 [48];
  
  if (param_4 == (undefined1 *)0x0) {
    param_4 = &DAT_00422417;
  }
  FUN_00414820(param_1,local_48,param_2,param_3);
  cVar3 = FUN_00407170(param_1,local_48,param_4,param_5);
  if ((cVar3 == '\0') &&
     (lVar1 = *(long *)(*(long *)(param_1 + 0x10) + -0x10), *(char *)(lVar1 + 10) != '\0')) {
    FUN_0040d570(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x40),2,&local_58);
    lVar1 = *(long *)(lVar1 + 0x20);
    plVar2 = *(long **)(lVar1 + 0x10);
    *plVar2 = local_58;
    *(byte *)(plVar2 + 1) = local_50;
    if (((local_50 & 0x40) != 0) &&
       (((*(byte *)(lVar1 + 9) & 0x20) != 0 && ((*(byte *)(local_58 + 9) & 0x18) != 0)))) {
      FUN_00409840(param_1);
    }
  }
  return cVar3;
}



// ==================================================
// Function: FUN_00403890
// ==================================================

undefined1 FUN_00403890(long param_1)

{
  return *(undefined1 *)(param_1 + 0xb);
}



// ==================================================
// Function: FUN_004038a0
// ==================================================

/* WARNING: Removing unreachable block (ram,0x00403aea) */
/* WARNING: Removing unreachable block (ram,0x00403a80) */
/* WARNING: Removing unreachable block (ram,0x00403915) */
/* WARNING: Removing unreachable block (ram,0x00403921) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffffb8 : 0x00403a0b */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

ulong FUN_004038a0(long param_1,uint param_2,int param_3)

{
  byte bVar1;
  long lVar2;
  undefined1 uVar3;
  uint uVar4;
  ulong uVar5;
  long lVar6;
  long local_48;
  int local_40;
  
  lVar2 = *(long *)(param_1 + 0x18);
  bVar1 = *(byte *)(lVar2 + 0x6e);
  if ((bVar1 & 6) == 0) {
    uVar5 = 0xffffffff;
    switch(param_2) {
    case 0:
      *(undefined1 *)(lVar2 + 0x6e) = 1;
      uVar5 = (ulong)param_2;
      break;
    case 1:
      uVar5 = 0;
      FUN_0040b5d0(lVar2,0);
      *(undefined1 *)(lVar2 + 0x6e) = 0;
      break;
    case 2:
      uVar5 = 0;
      FUN_00409ef0(param_1,0);
      break;
    case 3:
      uVar5 = *(long *)(lVar2 + 0x10) - *(long *)(lVar2 + 0x18) >> 10 & 0xffffffff;
      break;
    case 4:
      uVar5 = (ulong)((int)*(undefined8 *)(lVar2 + 0x10) - *(int *)(lVar2 + 0x18) & 0x3ff);
      break;
    case 5:
      *(undefined1 *)(lVar2 + 0x6e) = 0;
      lVar6 = *(long *)(lVar2 + 0x18) - local_48;
      if (local_48 < 1) {
        lVar6 = 0;
      }
      uVar5 = 0;
      FUN_0040b5d0(lVar2,lVar6);
      if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
        FUN_00409c10(param_1);
        uVar5 = (ulong)(*(char *)(lVar2 + 0x6b) == '\b');
      }
      *(byte *)(lVar2 + 0x6e) = bVar1;
      break;
    case 6:
      uVar5 = (ulong)(*(char *)(lVar2 + 0x6e) == '\0');
      break;
    case 7:
      uVar5 = 8;
      if (*(char *)(lVar2 + 0x6c) != '\0') {
        uVar5 = (ulong)param_2;
      }
      FUN_00409b20(param_1,1);
      break;
    case 8:
      uVar5 = 7;
      if (*(char *)(lVar2 + 0x6c) == '\0') {
        uVar5 = (ulong)param_2;
      }
      FUN_00409b20(param_1,0);
      break;
    case 9:
      uVar4 = FUN_0040a580(*(undefined1 *)(lVar2 + 100 + (long)param_3),100);
      uVar5 = (ulong)uVar4;
      if (-1 < local_40) {
        uVar3 = FUN_0040a520(local_40);
        *(undefined1 *)(lVar2 + 100 + (long)param_3) = uVar3;
      }
    }
  }
  else {
    uVar5 = 0xffffffff;
  }
  return uVar5;
}



// ==================================================
// Function: FUN_00403b00
// ==================================================

void FUN_00403b00(long param_1)

{
  if (*(char *)(*(long *)(param_1 + 0x10) + -8) == 'D') {
    if (*(long *)(*(long *)(param_1 + 0x10) + -0x10) == *(long *)(*(long *)(param_1 + 0x18) + 0x108)
       ) goto LAB_00403b24;
  }
  FUN_00404ff0();
LAB_00403b24:
                    /* WARNING: Subroutine does not return */
  FUN_00405800();
}



// ==================================================
// Function: FUN_00403b30
// ==================================================

void FUN_00403b30(long param_1)

{
  int iVar1;
  long lVar2;
  
  FUN_00401f60();
  iVar1 = FUN_0040cb60();
  lVar2 = *(long *)(param_1 + 0x10) + 0x10;
  if (iVar1 == 0) {
    lVar2 = *(long *)(param_1 + 0x10) + -0x10;
  }
  *(long *)(param_1 + 0x10) = lVar2;
  return;
}



// ==================================================
// Function: FUN_00403b60
// ==================================================

void FUN_00403b60(long param_1,int param_2)

{
  uint *puVar1;
  long lVar2;
  
  if (param_2 < 1) {
    lVar2 = *(long *)(param_1 + 0x10);
  }
  else {
    lVar2 = **(long **)(param_1 + 0x20);
  }
  FUN_00407420(param_1,(long)param_2 * 0x10 + lVar2);
  puVar1 = (uint *)(*(long *)(param_1 + 0x20) + 0x3c);
  *puVar1 = *puVar1 | 0x40000;
  return;
}



// ==================================================
// Function: FUN_00403ba0
// ==================================================

void FUN_00403ba0(long param_1,int param_2)

{
  long *plVar1;
  long lVar2;
  
  if (param_2 < 1) {
    plVar1 = *(long **)(param_1 + 0x10);
    lVar2 = FUN_0040c3c0(param_1,&DAT_004258ec,0);
    *plVar1 = lVar2;
    *(byte *)(plVar1 + 1) = *(byte *)(lVar2 + 8) | 0x40;
    *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 0x10;
    return;
  }
  FUN_00410a00();
  if (0 < *(long *)(*(long *)(param_1 + 0x18) + 0x18)) {
    return;
  }
  FUN_00409c10(param_1);
  return;
}



// ==================================================
// Function: FUN_00403c10
// ==================================================

void FUN_00403c10(long param_1)

{
  FUN_00401f60();
  FUN_00410a10();
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 0x10;
  return;
}



// ==================================================
// Function: FUN_00403c30
// ==================================================

undefined8 FUN_00403c30(long param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = puVar1[1];
    puVar1 = *(undefined8 **)(param_1 + 0x18);
  }
  return *puVar1;
}



// ==================================================
// Function: FUN_00403c50
// ==================================================

void FUN_00403c50(long param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x18);
  *(undefined8 *)(lVar1 + 0x578) = param_3;
  *(undefined8 *)(lVar1 + 0x570) = param_2;
  return;
}



// ==================================================
// Function: FUN_00403c80
// ==================================================

long FUN_00403c80(long param_1,undefined8 param_2,undefined2 param_3)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  
  lVar2 = FUN_0040c4d0(param_1,param_2,param_3);
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = lVar2;
  *(undefined1 *)(plVar1 + 1) = 0x47;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
  if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
    FUN_00409c10(param_1);
  }
  lVar3 = 0x20;
  if (*(ushort *)(lVar2 + 10) != 0) {
    lVar3 = (ulong)*(ushort *)(lVar2 + 10) * 0x10 + 0x28;
  }
  return lVar3 + lVar2;
}



// ==================================================
// Function: FUN_00403cf0
// ==================================================

char * FUN_00403cf0(long param_1,undefined8 param_2,int param_3)

{
  long lVar1;
  undefined8 *puVar2;
  long *plVar3;
  char *pcVar4;
  undefined8 *puVar5;
  uint uVar6;
  long lVar7;
  
  lVar7 = (long)param_3;
  plVar3 = (long *)FUN_00401f60();
  lVar1 = *plVar3;
  if ((*(byte *)(plVar3 + 1) & 0x3f) == 6) {
    uVar6 = (int)lVar7 - 1;
    if (*(uint *)(*(long *)(lVar1 + 0x18) + 0x10) <= uVar6) {
      return (char *)0x0;
    }
    puVar5 = *(undefined8 **)(*(long *)(lVar1 + 0x20 + (long)(int)uVar6 * 8) + 0x10);
    lVar1 = *(long *)(lVar7 * 0x10 + *(long *)(*(long *)(lVar1 + 0x18) + 0x50) + -0x10);
    if (lVar1 == 0) {
      pcVar4 = "(no name)";
    }
    else if (*(char *)(lVar1 + 0xb) < '\0') {
      pcVar4 = *(char **)(lVar1 + 0x18);
      if (pcVar4 == (char *)0x0) {
        return (char *)0x0;
      }
    }
    else {
      pcVar4 = (char *)(lVar1 + 0x18);
    }
  }
  else {
    if (((*(byte *)(plVar3 + 1) & 0x3f) != 0x26) ||
       (uVar6 = (int)lVar7 - 1, *(byte *)(lVar1 + 10) <= uVar6)) {
      return (char *)0x0;
    }
    pcVar4 = "";
    puVar5 = (undefined8 *)(lVar1 + ((long)(int)uVar6 + 2) * 0x10);
  }
  puVar2 = *(undefined8 **)(param_1 + 0x10);
  *puVar2 = *puVar5;
  *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(puVar5 + 1);
  *(undefined8 **)(param_1 + 0x10) = puVar2 + 2;
  return pcVar4;
}



// ==================================================
// Function: FUN_00403db0
// ==================================================

char * FUN_00403db0(long param_1,undefined8 param_2,int param_3)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  char *pcVar5;
  long lVar6;
  
  plVar4 = (long *)FUN_00401f60();
  lVar6 = *plVar4;
  if ((*(byte *)(plVar4 + 1) & 0x3f) == 6) {
    plVar4 = (long *)(lVar6 + 0x18);
    if (*(uint *)(*plVar4 + 0x10) <= param_3 - 1U) {
      return (char *)0x0;
    }
    lVar6 = *(long *)(lVar6 + 0x20 + (long)(int)(param_3 - 1U) * 8);
    lVar2 = *(long *)((long)param_3 * 0x10 + *(long *)(*plVar4 + 0x50) + -0x10);
    plVar4 = *(long **)(lVar6 + 0x10);
    if (lVar2 == 0) {
      pcVar5 = "(no name)";
    }
    else if (*(char *)(lVar2 + 0xb) < '\0') {
      pcVar5 = *(char **)(lVar2 + 0x18);
      if (pcVar5 == (char *)0x0) {
        return (char *)0x0;
      }
    }
    else {
      pcVar5 = (char *)(lVar2 + 0x18);
    }
  }
  else {
    if ((*(byte *)(plVar4 + 1) & 0x3f) != 0x26) {
      return (char *)0x0;
    }
    if ((uint)*(byte *)(lVar6 + 10) <= param_3 - 1U) {
      return (char *)0x0;
    }
    pcVar5 = "";
    plVar4 = (long *)(((long)(int)(param_3 - 1U) + 2) * 0x10 + lVar6);
  }
  lVar2 = *(long *)(param_1 + 0x10);
  *(long *)(param_1 + 0x10) = lVar2 + -0x10;
  lVar3 = *(long *)(lVar2 + -0x10);
  *plVar4 = lVar3;
  bVar1 = *(byte *)(lVar2 + -8);
  *(byte *)(plVar4 + 1) = bVar1;
  if ((((bVar1 & 0x40) != 0) && ((*(byte *)(lVar6 + 9) & 0x20) != 0)) &&
     ((*(byte *)(lVar3 + 9) & 0x18) != 0)) {
    FUN_00409840(param_1);
  }
  return pcVar5;
}



// ==================================================
// Function: FUN_00403eb0
// ==================================================

long FUN_00403eb0(undefined8 param_1,undefined8 param_2,int param_3)

{
  long *plVar1;
  long lVar2;
  
  plVar1 = (long *)FUN_00401f60();
  lVar2 = 0;
  if ((*(byte *)(plVar1 + 1) & 0x3f) == 6) {
    if ((0 < param_3) && (lVar2 = 0, param_3 <= *(int *)(*(long *)(*plVar1 + 0x18) + 0x10))) {
      return *(long *)(*plVar1 + 0x20 + (long)(param_3 + -1) * 8);
    }
  }
  else {
    if ((*(byte *)(plVar1 + 1) & 0x3f) != 0x26) {
      return 0;
    }
    if ((0 < param_3) && (param_3 <= (int)(uint)*(byte *)(*plVar1 + 10))) {
      lVar2 = ((long)(param_3 + -1) + 2) * 0x10 + *plVar1;
    }
  }
  return lVar2;
}



// ==================================================
// Function: FUN_00403f20
// ==================================================

void FUN_00403f20(undefined8 param_1,undefined8 param_2,int param_3,undefined4 param_4,int param_5)

{
  long *plVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  
  plVar2 = &DAT_00422038;
  plVar1 = (long *)FUN_00401f60();
  lVar4 = *plVar1;
  if ((0 < param_3) && (param_3 <= *(int *)(*(long *)(lVar4 + 0x18) + 0x10))) {
    plVar2 = (long *)(lVar4 + 0x20 + (long)(param_3 + -1) * 8);
  }
  lVar3 = 0;
  if (0 < param_5) {
    plVar1 = (long *)FUN_00401f60(param_1,param_4);
    if (param_5 <= *(int *)(*(long *)(*plVar1 + 0x18) + 0x10)) {
      lVar3 = *(long *)(*plVar1 + 0x20 + (long)(param_5 + -1) * 8);
    }
  }
  *plVar2 = lVar3;
  if (((*(byte *)(lVar4 + 9) & 0x20) != 0) && ((*(byte *)(lVar3 + 9) & 0x18) != 0)) {
    FUN_00409840(param_1,lVar4,lVar3);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00403fc0
// ==================================================

char * FUN_00403fc0(long param_1,int *param_2,uint param_3,long *param_4)

{
  bool bVar1;
  long lVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  undefined1 *puVar7;
  long *plVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  long lVar12;
  int iVar13;
  
  iVar9 = *param_2;
LAB_00403fde:
  lVar2 = FUN_00407880(param_1,param_3 + 1,iVar9);
  *param_4 = lVar2;
  if (lVar2 != 0) {
    return "local";
  }
  lVar2 = *(long *)(param_1 + 0x40);
  iVar10 = iVar9 + -1 +
           (uint)((byte)(&DAT_00423600)[*(uint *)(lVar2 + (long)iVar9 * 4) & 0x7f] < 0x80);
  if (iVar10 < 1) {
LAB_00404210:
    *param_2 = -1;
    return (char *)0x0;
  }
  lVar12 = 0;
  iVar9 = -1;
  iVar11 = 0;
  iVar5 = 0;
LAB_00404030:
  uVar6 = *(uint *)(lVar2 + lVar12 * 4);
  iVar13 = iVar5 + 1;
  uVar4 = uVar6 >> 7 & 0xff;
  switch(uVar6 & 0x7f) {
  case 0x15:
    if ((int)param_3 < (int)uVar4) goto LAB_0040407a;
    if ((int)param_3 <= (int)((uVar6 >> 0x10 & 0xff) + uVar4)) goto LAB_0040406f;
    if (iVar13 < iVar10) goto LAB_0040407f;
LAB_004040b8:
    *param_2 = iVar9;
    if (iVar9 == -1) {
      return (char *)0x0;
    }
    uVar6 = *(uint *)(lVar2 + (long)iVar9 * 4);
    uVar4 = uVar6 & 0x7f;
    if (uVar4 == 0x10) {
      uVar6 = uVar6 >> 0xf;
LAB_004041a0:
      plVar8 = (long *)((ulong)uVar6 * 0x10 + *(long *)(param_1 + 0x38));
      if ((*(byte *)(plVar8 + 1) & 0xf) != 4) {
        *param_4 = (long)&DAT_00422417;
        return (char *)0x0;
      }
      lVar2 = *plVar8;
      if (*(char *)(lVar2 + 0xb) < '\0') {
        lVar2 = *(long *)(lVar2 + 0x18);
      }
      else {
        lVar2 = lVar2 + 0x18;
      }
      *param_4 = lVar2;
      return "constant";
    }
    if (0x10 < uVar4) {
      if (uVar4 != 0x11) {
        if (uVar4 != 0x16) {
          return (char *)0x0;
        }
        puVar7 = &DAT_00422417;
        lVar2 = *(long *)((ulong)(uVar6 >> 0x10 & 0xff) * 0x10 + *(long *)(param_1 + 0x50));
        if ((lVar2 != 0) && (puVar7 = (undefined1 *)(lVar2 + 0x18), *(char *)(lVar2 + 0xb) < '\0'))
        {
          puVar7 = *(undefined1 **)(lVar2 + 0x18);
        }
        *param_4 = (long)puVar7;
        return "upvalue";
      }
      uVar6 = *(uint *)(lVar2 + 4 + (long)iVar9 * 4) >> 7;
      goto LAB_004041a0;
    }
    if (uVar4 != 0xd) {
      return (char *)0x0;
    }
    bVar3 = (byte)(uVar6 >> 0x10);
    param_3 = (uint)bVar3;
    if ((byte)(uVar6 >> 7) <= bVar3) {
      return (char *)0x0;
    }
    goto LAB_00403fde;
  default:
    if ((((&DAT_00423600)[uVar6 & 0x7f] & 8) == 0) || (param_3 != uVar4)) goto LAB_0040407a;
    goto LAB_0040406f;
  case 0x38:
    iVar5 = iVar5 + -0xfffffe + (uVar6 >> 7);
    if ((iVar5 <= iVar10) && (iVar11 < iVar5)) {
      iVar11 = iVar5;
    }
    goto LAB_0040407a;
  case 0x3e:
  case 0x3f:
    bVar1 = (int)uVar4 <= (int)param_3;
    break;
  case 0x46:
    bVar1 = (int)(uVar4 + 1) < (int)param_3;
  }
  if (bVar1) {
LAB_0040406f:
    iVar9 = iVar5;
    if (iVar11 <= (int)lVar12) goto LAB_0040407a;
    if (iVar10 <= iVar13) goto LAB_00404210;
    iVar9 = -1;
  }
  else {
LAB_0040407a:
    if (iVar10 <= iVar13) goto LAB_004040b8;
  }
LAB_0040407f:
  lVar12 = lVar12 + 1;
  iVar5 = iVar13;
  goto LAB_00404030;
}



// ==================================================
// Function: FUN_00404250
// ==================================================

char * FUN_00404250(long param_1,undefined4 param_2,uint param_3,int param_4)

{
  char *pcVar1;
  long lVar2;
  ulong uVar3;
  byte *pbVar4;
  bool bVar5;
  bool bVar6;
  byte bVar7;
  undefined4 local_1c [3];
  byte *local_10 [2];
  
  bVar7 = 0;
  uVar3 = (ulong)(param_3 >> 0x10 & 0xff);
  if (param_4 == 0) {
    local_1c[0] = param_2;
    pcVar1 = (char *)FUN_00403fc0(param_1,local_1c,uVar3,local_10);
    if ((pcVar1 != "upvalue") && (pcVar1 != "local")) goto LAB_004042cf;
  }
  else {
    local_10[0] = &DAT_00422417;
    lVar2 = *(long *)(uVar3 * 0x10 + *(long *)(param_1 + 0x50));
    if ((lVar2 != 0) && (local_10[0] = (byte *)(lVar2 + 0x18), *(char *)(lVar2 + 0xb) < '\0')) {
      local_10[0] = *(byte **)(lVar2 + 0x18);
    }
  }
  bVar5 = false;
  bVar6 = local_10[0] == (byte *)0x0;
  if (!bVar6) {
    lVar2 = 5;
    pbVar4 = &DAT_004221e5;
    do {
      if (lVar2 == 0) break;
      lVar2 = lVar2 + -1;
      bVar5 = *local_10[0] < *pbVar4;
      bVar6 = *local_10[0] == *pbVar4;
      local_10[0] = local_10[0] + (ulong)bVar7 * -2 + 1;
      pbVar4 = pbVar4 + (ulong)bVar7 * -2 + 1;
    } while (bVar6);
    if ((!bVar5 && !bVar6) == bVar5) {
      return "global";
    }
  }
LAB_004042cf:
  return "field";
}



// ==================================================
// Function: FUN_00404300
// ==================================================

char * FUN_00404300(long param_1,int param_2,undefined8 param_3,long *param_4)

{
  uint uVar1;
  char *pcVar2;
  long *plVar3;
  long lVar4;
  int local_2c [4];
  int local_1c;
  
  local_2c[0] = param_2;
  pcVar2 = (char *)FUN_00403fc0(param_1,local_2c);
  if ((pcVar2 == (char *)0x0) && (local_2c[0] != -1)) {
    uVar1 = *(uint *)(*(long *)(param_1 + 0x40) + (long)local_2c[0] * 4);
    switch(uVar1 & 0x7f) {
    case 0x1d:
      plVar3 = (long *)((ulong)(uVar1 >> 0x18) * 0x10 + *(long *)(param_1 + 0x38));
      if ((*(byte *)(plVar3 + 1) & 0xf) == 4) {
        lVar4 = *plVar3;
        if (*(char *)(lVar4 + 0xb) < '\0') {
          lVar4 = *(long *)(lVar4 + 0x18);
        }
        else {
          lVar4 = lVar4 + 0x18;
        }
        *param_4 = lVar4;
      }
      else {
        *param_4 = (long)&DAT_00422417;
      }
      pcVar2 = (char *)FUN_00404250(param_1,local_2c[0],uVar1,1);
      break;
    case 0x1e:
      local_1c = local_2c[0];
      pcVar2 = (char *)FUN_00403fc0(param_1,&local_1c,uVar1 >> 0x18,param_4);
      if ((pcVar2 == (char *)0x0) || (*pcVar2 != 'c')) {
        *param_4 = (long)&DAT_00422417;
      }
      pcVar2 = (char *)FUN_00404250(param_1,local_2c[0],uVar1,0);
      break;
    case 0x1f:
      *param_4 = (long)"integer index";
      pcVar2 = "field";
      break;
    case 0x20:
      plVar3 = (long *)((ulong)(uVar1 >> 0x18) * 0x10 + *(long *)(param_1 + 0x38));
      if ((*(byte *)(plVar3 + 1) & 0xf) == 4) {
        lVar4 = *plVar3;
        if (*(char *)(lVar4 + 0xb) < '\0') {
          lVar4 = *(long *)(lVar4 + 0x18);
        }
        else {
          lVar4 = lVar4 + 0x18;
        }
        *param_4 = lVar4;
      }
      else {
        *param_4 = (long)&DAT_00422417;
      }
      pcVar2 = (char *)FUN_00404250(param_1,local_2c[0],uVar1,0);
      break;
    case 0x21:
      plVar3 = (long *)((ulong)(uVar1 >> 0x18) * 0x10 + *(long *)(param_1 + 0x38));
      if ((*(byte *)(plVar3 + 1) & 0xf) == 4) {
        lVar4 = *plVar3;
        if (*(char *)(lVar4 + 0xb) < '\0') {
          lVar4 = *(long *)(lVar4 + 0x18);
        }
        else {
          lVar4 = lVar4 + 0x18;
        }
        *param_4 = lVar4;
        pcVar2 = "method";
      }
      else {
        *param_4 = (long)&DAT_00422417;
        pcVar2 = "method";
      }
    }
  }
  return pcVar2;
}



// ==================================================
// Function: FUN_004044f0
// ==================================================

char * FUN_004044f0(long param_1,undefined8 *param_2,long *param_3)

{
  uint uVar1;
  long lVar2;
  uint uVar3;
  char *pcVar4;
  int iVar5;
  
  uVar1 = *(uint *)((long)param_2 + 0x3c);
  if ((uVar1 & 0x100000) != 0) {
    *param_3 = (long)&DAT_00422417;
    return "hook";
  }
  if ((uVar1 & 0x1000000) != 0) {
    *param_3 = (long)&DAT_00422238;
    return "metamethod";
  }
  if ((uVar1 & 0x8000) != 0) {
switchD_0040453c_caseD_22:
    return (char *)0x0;
  }
  lVar2 = *(long *)(*(long *)(*(long *)*param_2 + 0x18) + 0x40);
  iVar5 = (int)(param_2[4] - lVar2 >> 2) + -1;
  uVar1 = *(uint *)(lVar2 + (long)iVar5 * 4);
  uVar3 = 0;
  switch(uVar1 & 0x7f) {
  case 0x19:
  case 0x1a:
  case 0x1b:
  case 0x1c:
    uVar3 = 1;
    break;
  case 0x1d:
  case 0x1e:
  case 0x1f:
  case 0x20:
  case 0x21:
    break;
  default:
    goto switchD_0040453c_caseD_22;
  case 0x2e:
  case 0x2f:
  case 0x30:
    uVar3 = uVar1 >> 0x18;
    break;
  case 0x31:
    uVar3 = 0x12;
    break;
  case 0x32:
    uVar3 = 0x13;
    break;
  case 0x34:
    uVar3 = 4;
    break;
  case 0x35:
    uVar3 = 0x16;
    break;
  case 0x36:
  case 0x40:
    uVar3 = 0x18;
    break;
  case 0x39:
    uVar3 = 5;
    break;
  case 0x3a:
  case 0x4a:
  case 0x4c:
    uVar3 = 0x14;
    break;
  case 0x3b:
  case 0x4b:
  case 0x4d:
    uVar3 = 0x15;
    break;
  case 0x3e:
  case 0x3f:
    pcVar4 = (char *)FUN_00404300(*(long *)(*(long *)*param_2 + 0x18),iVar5,uVar1 >> 7 & 0xff,
                                  param_3);
    return pcVar4;
  case 0x46:
    *param_3 = (long)"for iterator";
    return "for iterator";
  }
  *param_3 = *(long *)(*(long *)(param_1 + 0x18) + 0x110 + (ulong)uVar3 * 8) + 0x1a;
  return "metamethod";
}



// ==================================================
// Function: FUN_00404650
// ==================================================

undefined * FUN_00404650(long param_1,long *param_2)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  long *plVar5;
  char *pcVar6;
  undefined *puVar7;
  int iVar8;
  long lVar9;
  bool bVar10;
  undefined1 *local_10;
  
  plVar2 = *(long **)(param_1 + 0x20);
  local_10 = (undefined1 *)0x0;
  if ((*(byte *)((long)plVar2 + 0x3d) & 0x80) == 0) {
    plVar5 = (long *)*plVar2;
    lVar3 = *plVar5;
    if (*(byte *)(lVar3 + 10) != 0) {
      if (param_2 == *(long **)(*(long *)(lVar3 + 0x20) + 0x10)) {
        lVar9 = 0;
      }
      else {
        lVar4 = 1;
        do {
          lVar9 = (long)(int)lVar4;
          if ((int)(uint)*(byte *)(lVar3 + 10) <= (int)lVar4) goto LAB_004046b7;
          lVar1 = lVar4 * 8;
          lVar4 = lVar4 + 1;
        } while (param_2 != *(long **)(*(long *)(lVar3 + 0x20 + lVar1) + 0x10));
      }
      lVar3 = *(long *)(lVar9 * 0x10 + *(long *)(*(long *)(lVar3 + 0x18) + 0x50));
      if (lVar3 == 0) {
        local_10 = &DAT_00422417;
      }
      else if (*(char *)(lVar3 + 0xb) < '\0') {
        local_10 = *(undefined1 **)(lVar3 + 0x18);
      }
      else {
        local_10 = (undefined1 *)(lVar3 + 0x18);
      }
      pcVar6 = "upvalue";
LAB_00404746:
      puVar7 = (undefined *)FUN_0040b050(param_1," (%s \'%s\')",pcVar6,local_10);
      return puVar7;
    }
LAB_004046b7:
    if (plVar5 + 2 < (long *)plVar2[1]) {
      if (param_2 == plVar5 + 2) {
        iVar8 = 0;
      }
      else {
        iVar8 = 0;
        plVar5 = plVar5 + 4;
        do {
          iVar8 = iVar8 + 1;
          if ((long *)plVar2[1] <= plVar5) goto LAB_00404669;
          bVar10 = param_2 != plVar5;
          plVar5 = plVar5 + 2;
        } while (bVar10);
      }
      pcVar6 = (char *)FUN_00404300(*(long *)(lVar3 + 0x18),
                                    (int)(plVar2[4] - *(long *)(*(long *)(lVar3 + 0x18) + 0x40) >> 2
                                         ) + -1,iVar8,&local_10);
      if (pcVar6 != (char *)0x0) goto LAB_00404746;
    }
  }
LAB_00404669:
  return &DAT_004258ec;
}



// ==================================================
// Function: FUN_00404770
// ==================================================

int FUN_00404770(long param_1,int param_2)

{
  long lVar1;
  char cVar2;
  int *piVar3;
  int iVar4;
  long lVar5;
  int iVar6;
  int iVar7;
  char *pcVar8;
  
  if (*(long *)(param_1 + 0x58) == 0) {
    iVar4 = -1;
  }
  else {
    if ((*(int *)(param_1 + 0x28) == 0) || (piVar3 = *(int **)(param_1 + 0x60), param_2 < *piVar3))
    {
      iVar4 = *(int *)(param_1 + 0x2c);
      iVar6 = 0;
      iVar7 = -1;
    }
    else {
      iVar4 = param_2 + 0x7f;
      if (-1 < param_2) {
        iVar4 = param_2;
      }
      lVar5 = (long)(iVar4 >> 7);
      do {
        lVar1 = lVar5 + -1;
        if (*(int *)(param_1 + 0x28) <= (int)lVar5) break;
        lVar5 = lVar5 + 1;
      } while (piVar3[lVar5 * 2 + -2] <= param_2);
      iVar7 = piVar3[lVar1 * 2];
      iVar4 = (piVar3 + lVar1 * 2)[1];
      iVar6 = iVar7 + 1;
    }
    if (iVar7 < param_2) {
      pcVar8 = (char *)(*(long *)(param_1 + 0x58) + (long)iVar6);
      iVar7 = (int)pcVar8;
      do {
        cVar2 = *pcVar8;
        pcVar8 = pcVar8 + 1;
        iVar4 = iVar4 + cVar2;
      } while (((iVar6 + -1) - iVar7) + (int)pcVar8 < param_2);
      return iVar4;
    }
  }
  return iVar4;
}



// ==================================================
// Function: FUN_00404800
// ==================================================

void FUN_00404800(undefined8 *param_1)

{
  FUN_00404770(*(long *)(*(long *)*param_1 + 0x18),
               (int)(param_1[4] - *(long *)(*(long *)(*(long *)*param_1 + 0x18) + 0x40) >> 2) + -1);
  return;
}



// ==================================================
// Function: FUN_00404830
// ==================================================

void FUN_00404830(long param_1,long param_2,uint param_3,undefined4 param_4)

{
  long lVar1;
  
  if ((param_2 != 0) && (param_3 != 0)) {
    lVar1 = *(long *)(param_1 + 0x20);
    *(long *)(param_1 + 0xa0) = param_2;
    *(undefined4 *)(param_1 + 0xbc) = param_4;
    *(undefined4 *)(param_1 + 0xc0) = param_4;
    *(uint *)(param_1 + 0xc4) = param_3 & 0xff;
    for (; lVar1 != 0; lVar1 = *(long *)(lVar1 + 0x10)) {
      if ((*(byte *)(lVar1 + 0x3d) & 0x80) == 0) {
        *(undefined4 *)(lVar1 + 0x28) = 1;
      }
    }
    return;
  }
  *(undefined8 *)(param_1 + 0xa0) = 0;
  *(undefined4 *)(param_1 + 0xbc) = param_4;
  *(undefined4 *)(param_1 + 0xc0) = param_4;
  *(undefined4 *)(param_1 + 0xc4) = 0;
  return;
}



// ==================================================
// Function: FUN_004048b0
// ==================================================

undefined8 FUN_004048b0(long param_1)

{
  return *(undefined8 *)(param_1 + 0xa0);
}



// ==================================================
// Function: FUN_004048c0
// ==================================================

undefined4 FUN_004048c0(long param_1)

{
  return *(undefined4 *)(param_1 + 0xc4);
}



// ==================================================
// Function: FUN_004048d0
// ==================================================

undefined4 FUN_004048d0(long param_1)

{
  return *(undefined4 *)(param_1 + 0xbc);
}



// ==================================================
// Function: FUN_004048e0
// ==================================================

undefined8 FUN_004048e0(long param_1,int param_2,long param_3)

{
  long lVar1;
  
  if (-1 < param_2) {
    lVar1 = *(long *)(param_1 + 0x20);
    for (; param_2 != 0; param_2 = param_2 + -1) {
      if (param_1 + 0x60 == lVar1) {
        return 0;
      }
      lVar1 = *(long *)(lVar1 + 0x10);
    }
    if (param_1 + 0x60 != lVar1) {
      *(long *)(param_3 + 0x88) = lVar1;
      return 1;
    }
  }
  return 0;
}



// ==================================================
// Function: FUN_00404930
// ==================================================

char * FUN_00404930(long param_1,long *param_2,int param_3,long *param_4)

{
  long *plVar1;
  char *pcVar2;
  long lVar3;
  
  plVar1 = (long *)*param_2;
  if ((*(byte *)((long)param_2 + 0x3d) & 0x80) == 0) {
    lVar3 = *(long *)(*plVar1 + 0x18);
    if (param_3 < 0) {
      if ((*(byte *)(lVar3 + 0xb) & 1) == 0) {
        return (char *)0x0;
      }
      if (-*(int *)((long)param_2 + 0x2c) <= param_3) {
        *param_4 = (long)(plVar1 + ((long)*(int *)((long)param_2 + 0x2c) + (long)param_3) * -2 + -2)
        ;
        return "(vararg)";
      }
      return (char *)0x0;
    }
    pcVar2 = (char *)FUN_00407880(lVar3,param_3,
                                  (int)(param_2[4] - *(long *)(lVar3 + 0x40) >> 2) + -1);
    if (pcVar2 != (char *)0x0) goto LAB_004049b3;
  }
  if (*(long **)(param_1 + 0x20) == param_2) {
    lVar3 = *(long *)(param_1 + 0x10);
  }
  else {
    lVar3 = *(long *)param_2[3];
  }
  if ((lVar3 - (long)(plVar1 + 2) >> 4 < (long)param_3) || (param_3 < 1)) {
    return (char *)0x0;
  }
  pcVar2 = "(temporary)";
  if ((*(byte *)((long)param_2 + 0x3d) & 0x80) != 0) {
    pcVar2 = "(C temporary)";
  }
LAB_004049b3:
  if (param_4 != (long *)0x0) {
    *param_4 = (long)(plVar1 + (long)param_3 * 2);
  }
  return pcVar2;
}



// ==================================================
// Function: FUN_00404a20
// ==================================================

long FUN_00404a20(long param_1,long param_2,ulong param_3)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 *local_10;
  
  if (param_2 == 0) {
    lVar2 = 0;
    if (*(char *)(*(long *)(param_1 + 0x10) + -8) == 'F') {
      lVar2 = FUN_00407880(*(undefined8 *)(*(long *)(*(long *)(param_1 + 0x10) + -0x10) + 0x18),
                           param_3 & 0xffffffff,0);
      return lVar2;
    }
  }
  else {
    local_10 = (undefined8 *)0x0;
    lVar2 = FUN_00404930(param_1,*(undefined8 *)(param_2 + 0x88),param_3,&local_10);
    if (lVar2 != 0) {
      puVar1 = *(undefined8 **)(param_1 + 0x10);
      *puVar1 = *local_10;
      *(undefined1 *)(puVar1 + 1) = *(undefined1 *)(local_10 + 1);
      *(undefined8 **)(param_1 + 0x10) = puVar1 + 2;
    }
  }
  return lVar2;
}



// ==================================================
// Function: FUN_00404aa0
// ==================================================

void FUN_00404aa0(long param_1,long param_2,undefined8 param_3)

{
  long lVar1;
  undefined8 *local_10;
  
  local_10 = (undefined8 *)0x0;
  lVar1 = FUN_00404930(param_1,*(undefined8 *)(param_2 + 0x88),param_3,&local_10);
  if (lVar1 != 0) {
    lVar1 = *(long *)(param_1 + 0x10);
    *local_10 = *(undefined8 *)(lVar1 + -0x10);
    *(undefined1 *)(local_10 + 1) = *(undefined1 *)(lVar1 + -8);
    *(long *)(param_1 + 0x10) = lVar1 + -0x10;
  }
  return;
}



// ==================================================
// Function: FUN_00404af0
// ==================================================

ulong FUN_00404af0(long param_1,char *param_2,long param_3)

{
  char cVar1;
  long *plVar2;
  undefined8 *puVar3;
  ulong uVar4;
  char *pcVar5;
  undefined8 uVar6;
  char *pcVar7;
  int iVar8;
  long *plVar9;
  long lVar10;
  int iVar11;
  long lVar12;
  uint local_5c;
  undefined1 local_48 [8];
  undefined1 local_40;
  
  cVar1 = *param_2;
  if (cVar1 == '>') {
    pcVar5 = param_2 + 1;
    plVar9 = (long *)(*(long *)(param_1 + 0x10) + -0x10);
    *(long **)(param_1 + 0x10) = plVar9;
    cVar1 = param_2[1];
  }
  else {
    plVar9 = (long *)**(undefined8 **)(param_3 + 0x88);
    pcVar5 = param_2;
  }
  lVar12 = 0;
  if ((*(byte *)(plVar9 + 1) & 0xdf) == 0x46) {
    lVar12 = *plVar9;
  }
  pcVar7 = pcVar5;
  if (cVar1 == '\0') {
    local_5c = 1;
  }
  else {
    do {
      if ((byte)(cVar1 + 0xb4U) < 0x2a) {
                    /* WARNING: Could not recover jumptable at 0x00404b63. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        uVar4 = (**(code **)(&DAT_00422430 + (ulong)(byte)(cVar1 + 0xb4U) * 8))();
        return uVar4;
      }
      local_5c = 0;
      pcVar7 = pcVar7 + 1;
      cVar1 = *pcVar7;
    } while (cVar1 != '\0');
  }
  pcVar7 = strchr(pcVar5,0x66);
  if (pcVar7 != (char *)0x0) {
    plVar2 = *(long **)(param_1 + 0x10);
    *plVar2 = *plVar9;
    *(char *)(plVar2 + 1) = (char)plVar9[1];
    *(long **)(param_1 + 0x10) = plVar2 + 2;
  }
  pcVar5 = strchr(pcVar5,0x4c);
  if (pcVar5 != (char *)0x0) {
    if ((lVar12 == 0) || (*(char *)(lVar12 + 8) != '\x06')) {
      lVar12 = *(long *)(param_1 + 0x10);
      *(undefined1 *)(lVar12 + 8) = 0;
      *(long *)(param_1 + 0x10) = lVar12 + 0x10;
    }
    else {
      lVar12 = *(long *)(lVar12 + 0x18);
      iVar11 = *(int *)(lVar12 + 0x2c);
      uVar6 = FUN_0040d4a0(param_1);
      puVar3 = *(undefined8 **)(param_1 + 0x10);
      *(undefined1 *)(puVar3 + 1) = 0x45;
      pcVar5 = *(char **)(lVar12 + 0x58);
      *puVar3 = uVar6;
      *(undefined8 **)(param_1 + 0x10) = puVar3 + 2;
      if (pcVar5 != (char *)0x0) {
        local_40 = 0x11;
        iVar8 = 0;
        if ((*(byte *)(lVar12 + 0xb) & 3) != 0) {
          if (*pcVar5 == -0x80) {
            iVar8 = 1;
            iVar11 = FUN_00404770(lVar12,0);
          }
          else {
            iVar11 = iVar11 + *pcVar5;
            iVar8 = 1;
          }
        }
        if (iVar8 < *(int *)(lVar12 + 0x1c)) {
          lVar10 = (long)iVar8;
          while( true ) {
            if (pcVar5[lVar10] == -0x80) {
              iVar11 = FUN_00404770(lVar12,iVar8);
            }
            else {
              iVar11 = iVar11 + pcVar5[lVar10];
            }
            FUN_0040ddb0(param_1,uVar6,(long)iVar11,local_48);
            iVar8 = iVar8 + 1;
            lVar10 = lVar10 + 1;
            if (*(int *)(lVar12 + 0x1c) <= iVar8) break;
            pcVar5 = *(char **)(lVar12 + 0x58);
          }
        }
      }
    }
  }
  return (ulong)local_5c;
}



// ==================================================
// Function: FUN_00404f70
// ==================================================

void FUN_00404f70(undefined8 param_1,undefined8 param_2,long param_3,undefined4 param_4)

{
  long lVar1;
  undefined1 auStack_58 [64];
  
  if (param_3 != 0) {
    lVar1 = (long)*(char *)(param_3 + 0xb);
    if (*(char *)(param_3 + 0xb) < '\0') {
      lVar1 = *(long *)(param_3 + 0x10);
      param_3 = *(long *)(param_3 + 0x18);
    }
    else {
      param_3 = param_3 + 0x18;
    }
    FUN_0040b100(auStack_58,param_3,lVar1);
    FUN_0040b050(param_1,"%s:%d: %s",auStack_58,param_4,param_2);
    return;
  }
  FUN_0040b050(param_1,&DAT_00422580,param_2);
  return;
}



// ==================================================
// Function: FUN_00404ff0
// ==================================================

void FUN_00404ff0(long param_1)

{
  byte bVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 *puVar4;
  
  puVar4 = *(undefined8 **)(param_1 + 0x10);
  bVar1 = *(byte *)(puVar4 + -1);
  if (*(long *)(param_1 + 0xa8) != 0) {
    puVar2 = (undefined8 *)(*(long *)(param_1 + 0xa8) + *(long *)(param_1 + 0x30));
    *(byte *)(puVar4 + 1) = bVar1;
    *puVar4 = puVar4[-2];
    puVar4[-2] = *puVar2;
    *(undefined1 *)(puVar4 + -1) = *(undefined1 *)(puVar2 + 1);
    *(undefined8 **)(param_1 + 0x10) = puVar4 + 2;
    FUN_00406d50(param_1,puVar4 + -2,1);
    puVar4 = *(undefined8 **)(param_1 + 0x10);
    bVar1 = *(byte *)(puVar4 + -1);
  }
  if ((bVar1 & 0xf) == 0) {
    lVar3 = FUN_0040c3c0(param_1,"<no error object>",0x11);
    puVar4[-2] = lVar3;
    *(byte *)(puVar4 + -1) = *(byte *)(lVar3 + 8) | 0x40;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,2);
}



// ==================================================
// Function: FUN_00405080
// ==================================================

void FUN_00405080(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 long param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  undefined8 *puVar1;
  long lVar2;
  char in_AL;
  undefined4 uVar3;
  long lVar4;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined1 *local_d8;
  undefined1 *local_d0;
  undefined1 local_c8 [16];
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  
  if (in_AL != '\0') {
    local_98 = param_1;
    local_88 = param_2;
    local_78 = param_3;
    local_68 = param_4;
    local_58 = param_5;
    local_48 = param_6;
    local_38 = param_7;
    local_28 = param_8;
  }
  puVar1 = *(undefined8 **)(param_9 + 0x20);
  local_b8 = param_11;
  local_b0 = param_12;
  local_a8 = param_13;
  local_a0 = param_14;
  if (*(long *)(*(long *)(param_9 + 0x18) + 0x18) < 1) {
    FUN_00409c10(param_9);
  }
  local_d8 = &stack0x00000008;
  local_e0 = 0x10;
  local_d0 = local_c8;
  local_dc = 0x30;
  lVar4 = FUN_0040ac60(param_9,param_10,&local_e0);
  if (lVar4 != 0) {
    if ((*(byte *)((long)puVar1 + 0x3d) & 0x80) == 0) goto LAB_0040513b;
    do {
      FUN_00404ff0(param_9);
LAB_0040513b:
      uVar3 = FUN_00404800(puVar1);
      FUN_00404f70(param_9,lVar4,*(undefined8 *)(*(long *)(*(long *)*puVar1 + 0x18) + 0x70),uVar3);
      lVar2 = *(long *)(param_9 + 0x10);
      *(undefined8 *)(lVar2 + -0x20) = *(undefined8 *)(lVar2 + -0x10);
      *(undefined1 *)(lVar2 + -0x18) = *(undefined1 *)(lVar2 + -8);
      *(long *)(param_9 + 0x10) = lVar2 + -0x10;
    } while( true );
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_9,4);
}



// ==================================================
// Function: FUN_004051a0
// ==================================================

void FUN_004051a0(long param_1,undefined8 param_2)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 local_20;
  
  local_20 = 0;
  lVar1 = FUN_004044f0(param_1,*(undefined8 *)(param_1 + 0x20),&local_20);
  if (lVar1 == 0) {
    uVar2 = FUN_00404650(param_1,param_2);
  }
  else {
    uVar2 = FUN_0040b050(param_1," (%s \'%s\')",lVar1,local_20);
  }
  uVar3 = FUN_0040e240(param_1,param_2);
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"attempt to %s a %s value%s","call",uVar3,uVar2);
}



// ==================================================
// Function: FUN_00405220
// ==================================================

void FUN_00405220(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = FUN_0040e240();
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"bad \'for\' %s (number expected, got %s)",param_3,uVar1);
}



// ==================================================
// Function: FUN_00405250
// ==================================================

void FUN_00405250(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 local_20 [8];
  
  iVar1 = FUN_0040fdf0(param_2,local_20,0);
  if (iVar1 == 0) {
    param_3 = param_2;
  }
  uVar2 = FUN_00404650(param_1,param_3);
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"number%s has no integer representation",uVar2);
}



// ==================================================
// Function: FUN_004052a0
// ==================================================

void FUN_004052a0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  char *__s1;
  char *__s2;
  
  __s1 = (char *)FUN_0040e240();
  __s2 = (char *)FUN_0040e240(param_1,param_3);
  iVar1 = strcmp(__s1,__s2);
  if (iVar1 == 0) {
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"attempt to compare two %s values",__s1);
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"attempt to compare %s with %s",__s1,__s2);
}



// ==================================================
// Function: FUN_00405300
// ==================================================

void FUN_00405300(undefined8 param_1,long param_2,int param_3)

{
  long lVar1;
  long *plVar2;
  undefined1 *puVar3;
  
  puVar3 = &DAT_00422417;
  if (0 < param_3) {
    plVar2 = (long *)((long)(param_3 + -1) * 0x10 + *(long *)(*(long *)(param_2 + 0x18) + 0x38));
    if ((*(byte *)(plVar2 + 1) & 0xf) == 4) {
      lVar1 = *plVar2;
      if (*(char *)(lVar1 + 0xb) < '\0') {
        puVar3 = *(undefined1 **)(lVar1 + 0x18);
      }
      else {
        puVar3 = (undefined1 *)(lVar1 + 0x18);
      }
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"global \'%s\' already defined",puVar3);
}



// ==================================================
// Function: FUN_00405360
// ==================================================

void FUN_00405360(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = FUN_00404650();
  uVar2 = FUN_0040e240(param_1,param_2);
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"attempt to %s a %s value%s",param_3,uVar2,uVar1);
}



// ==================================================
// Function: FUN_004053a0
// ==================================================

void FUN_004053a0(undefined8 param_1,long param_2,long param_3)

{
  if ((*(byte *)(param_2 + 8) & 0xf) - 3 < 2) {
    param_2 = param_3;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405360(param_1,param_2,"concatenate");
}



// ==================================================
// Function: FUN_004053c0
// ==================================================

void FUN_004053c0(undefined8 param_1,long param_2,long param_3,undefined8 param_4)

{
  if ((*(byte *)(param_2 + 8) & 0xf) != 3) {
    param_3 = param_2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405360(param_1,param_3,param_4);
}



// ==================================================
// Function: FUN_004053f0
// ==================================================

undefined4 FUN_004053f0(long param_1)

{
  undefined8 *puVar1;
  long lVar2;
  undefined4 uVar3;
  
  puVar1 = *(undefined8 **)(param_1 + 0x20);
  lVar2 = *(long *)(*(long *)*puVar1 + 0x18);
  *(undefined4 *)(puVar1 + 5) = 1;
  uVar3 = 1;
  if (((puVar1[4] == *(long *)(lVar2 + 0x40)) && (uVar3 = 0, (*(byte *)(lVar2 + 0xb) & 3) == 0)) &&
     (uVar3 = 1, (*(byte *)((long)puVar1 + 0x3e) & 0x80) == 0)) {
    FUN_00406090();
    return 1;
  }
  return uVar3;
}



// ==================================================
// Function: FUN_00405450
// ==================================================

undefined8 FUN_00405450(long param_1,undefined4 *param_2)

{
  int *piVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  undefined8 *puVar5;
  long lVar6;
  long lVar7;
  bool bVar8;
  int iVar9;
  int iVar10;
  undefined4 uVar11;
  char *pcVar12;
  int iVar13;
  int iVar14;
  bool bVar15;
  
  uVar3 = *(uint *)(param_1 + 0xc4);
  puVar5 = *(undefined8 **)(param_1 + 0x20);
  if ((uVar3 & 0xc) == 0) {
    *(undefined4 *)(puVar5 + 5) = 0;
    return 0;
  }
  lVar6 = *(long *)(*(long *)*puVar5 + 0x18);
  puVar5[4] = param_2 + 1;
  if ((uVar3 & 8) == 0) {
LAB_0040548d:
    if ((uVar3 & 4) == 0) {
      return 1;
    }
    uVar4 = *(uint *)((long)puVar5 + 0x3c);
    bVar8 = false;
  }
  else {
    piVar1 = (int *)(param_1 + 0xc0);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 != 0) goto LAB_0040548d;
    bVar8 = true;
    *(undefined4 *)(param_1 + 0xc0) = *(undefined4 *)(param_1 + 0xbc);
    uVar4 = *(uint *)((long)puVar5 + 0x3c);
  }
  if ((uVar4 & 0x800000) != 0) {
    *(uint *)((long)puVar5 + 0x3c) = uVar4 & 0xff7fffff;
    return 1;
  }
  iVar9 = FUN_0040b300(*param_2);
  if (iVar9 == 0) {
    *(undefined8 *)(param_1 + 0x10) = puVar5[1];
  }
  if (bVar8) {
    FUN_00405ee0(param_1,3,0xffffffff,0,0);
  }
  if ((uVar3 & 4) == 0) goto LAB_004055cd;
  iVar9 = *(int *)(param_1 + 0xb4);
  if (*(int *)(lVar6 + 0x18) <= *(int *)(param_1 + 0xb4)) {
    iVar9 = 0;
  }
  iVar10 = (int)((long)(param_2 + 1) - *(long *)(lVar6 + 0x40) >> 2);
  iVar14 = iVar10 + -1;
  if (iVar9 < iVar14) {
    lVar7 = *(long *)(lVar6 + 0x58);
    if (lVar7 != 0) {
      if (iVar14 - iVar9 < 0x40) {
        pcVar12 = (char *)(lVar7 + 1 + (long)iVar9);
        iVar13 = 0;
        do {
          cVar2 = *pcVar12;
          if (cVar2 == -0x80) goto LAB_00405587;
          pcVar12 = pcVar12 + 1;
          iVar13 = iVar13 + cVar2;
        } while ((char *)((ulong)(uint)((iVar10 + -2) - iVar9) + lVar7 + 2 + (long)iVar9) != pcVar12
                );
        bVar15 = iVar13 != 0;
      }
      else {
LAB_00405587:
        iVar9 = FUN_00404770(lVar6);
        iVar10 = FUN_00404770(lVar6,iVar14);
        bVar15 = iVar9 != iVar10;
      }
      if (bVar15) goto LAB_004055a9;
    }
  }
  else {
LAB_004055a9:
    uVar11 = FUN_00404770(lVar6,iVar14);
    FUN_00405ee0(param_1,2,uVar11,0,0);
  }
  *(int *)(param_1 + 0xb4) = iVar14;
LAB_004055cd:
  if (*(char *)(param_1 + 0xb) != '\x01') {
    return 1;
  }
  if (bVar8) {
    *(undefined4 *)(param_1 + 0xc0) = 1;
  }
  *(uint *)((long)puVar5 + 0x3c) = *(uint *)((long)puVar5 + 0x3c) | 0x800000;
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,1);
}



// ==================================================
// Function: FUN_00405670
// ==================================================

void FUN_00405670(undefined8 param_1,undefined8 *param_2)

{
  FUN_00407560(param_1,*param_2,*(undefined1 *)(param_2 + 1),0);
  return;
}



// ==================================================
// Function: FUN_00405680
// ==================================================

int FUN_00405680(long param_1,undefined8 *param_2,uint param_3)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  byte bVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  
  puVar3 = (undefined8 *)FUN_0040e1e0(param_1,param_2,0x17);
  bVar4 = *(byte *)(puVar3 + 1);
  if ((bVar4 & 0xf) == 0) {
    FUN_004051a0(param_1,param_2);
  }
  else {
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    puVar5 = puVar1;
    if (param_2 < puVar1) {
      do {
        puVar6 = puVar5 + -2;
        *puVar5 = puVar5[-2];
        *(undefined1 *)(puVar5 + 1) = *(undefined1 *)(puVar5 + -1);
        puVar5 = puVar6;
      } while (param_2 < puVar6);
      bVar4 = *(byte *)(puVar3 + 1);
    }
    uVar2 = *puVar3;
    *(undefined8 **)(param_1 + 0x10) = puVar1 + 2;
    *param_2 = uVar2;
    *(byte *)(param_2 + 1) = bVar4;
    if ((param_3 & 0xf00) != 0xf00) {
      return param_3 + 0x100;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"\'__call\' chain too long");
}



// ==================================================
// Function: FUN_00405720
// ==================================================

undefined8 FUN_00405720(long param_1,undefined8 param_2,int param_3)

{
  long lVar1;
  long *plVar2;
  
  plVar2 = (long *)(*(long *)(param_1 + 0x10) + (long)param_3 * -0x10);
  *(long **)(param_1 + 0x10) = plVar2;
  lVar1 = FUN_0040c420();
  *plVar2 = lVar1;
  *(byte *)(plVar2 + 1) = *(byte *)(lVar1 + 8) | 0x40;
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + 0x10;
  return 2;
}



// ==================================================
// Function: FUN_00405760
// ==================================================

void FUN_00405760(long param_1)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  
  lVar1 = *(long *)(param_1 + 0x38);
  lVar2 = *(long *)(param_1 + 0x30);
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + lVar2;
  *(long *)(param_1 + 0x40) = *(long *)(param_1 + 0x40) + lVar2;
  for (; lVar1 != 0; lVar1 = *(long *)(lVar1 + 0x18)) {
    *(long *)(lVar1 + 0x10) = *(long *)(lVar1 + 0x10) + lVar2;
  }
  for (plVar3 = *(long **)(param_1 + 0x20); plVar3 != (long *)0x0; plVar3 = (long *)plVar3[2]) {
    plVar3[1] = plVar3[1] + lVar2;
    *plVar3 = *plVar3 + lVar2;
    if ((*(byte *)((long)plVar3 + 0x3d) & 0x80) == 0) {
      *(undefined4 *)(plVar3 + 5) = 1;
    }
  }
  return;
}



// ==================================================
// Function: FUN_004057b0
// ==================================================

void FUN_004057b0(long param_1,char param_2,long *param_3)

{
  long lVar1;
  
  if (param_2 != '\x04') {
    lVar1 = *(long *)(param_1 + 0x10);
    *param_3 = *(long *)(lVar1 + -0x10);
    *(undefined1 *)(param_3 + 1) = *(undefined1 *)(lVar1 + -8);
    *(long **)(param_1 + 0x10) = param_3 + 2;
    return;
  }
  lVar1 = *(long *)(*(long *)(param_1 + 0x18) + 0x108);
  *param_3 = lVar1;
  *(byte *)(param_3 + 1) = *(byte *)(lVar1 + 8) | 0x40;
  *(long **)(param_1 + 0x10) = param_3 + 2;
  return;
}



// ==================================================
// Function: FUN_00405800
// ==================================================

void FUN_00405800(long param_1,char param_2)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  undefined8 *puVar5;
  long lVar6;
  undefined1 uVar7;
  uint uVar8;
  
  if (*(long *)(param_1 + 0x58) != 0) {
    *(char *)(*(long *)(param_1 + 0x58) + 0xd0) = param_2;
    if ((param_2 == '\x02') && (*(char *)(*(long *)(param_1 + 0x10) + -8) == '\x03')) {
      uVar3 = *(undefined8 *)(*(long *)(param_1 + 0x10) + -0x10);
      uVar1 = *(int *)(param_1 + 0xd0) + 1;
      *(uint *)(param_1 + 0xd0) = uVar1;
      if (((ulong)(long)(int)uVar1 % 0x111088 == 0) && (*(uint *)(param_1 + 0xd4) < 0xf)) {
        uVar8 = (uint)((ulong)uVar3 >> 0x20);
        uVar8 = (uint)(byte)((ulong)uVar3 >> 0x38) ^ (uint)(ushort)((ulong)uVar3 >> 0x30) ^
                (uint)uVar3 ^ uVar8 >> 8 ^ uVar8 ^ (uint)((ulong)uVar3 >> 0x18) ^
                (uint)((ulong)uVar3 >> 0x10) ^ (uint)((ulong)uVar3 >> 8);
        printf("Iteration %d Collapsed: %02x\n",(ulong)uVar1,(ulong)(uVar8 & 0xff));
        iVar2 = *(int *)(param_1 + 0xd4);
        *(byte *)(param_1 + 0xd8 + (long)iVar2) = (byte)uVar8 ^ (&DAT_004227e0)[iVar2];
        *(int *)(param_1 + 0xd4) = iVar2 + 1;
        printf("Flag: %s\n",param_1 + 0xd8);
      }
    }
                    /* WARNING: Subroutine does not return */
    _longjmp((__jmp_buf_tag *)(*(long *)(param_1 + 0x58) + 8),1);
  }
  lVar4 = *(long *)(param_1 + 0x18);
  uVar7 = FUN_0040b880(param_1,param_2);
  *(undefined1 *)(param_1 + 0xb) = uVar7;
  if (*(long *)(lVar4 + 0x5e0) != 0) {
    puVar5 = *(undefined8 **)(lVar4 + 0x598);
    *(undefined8 **)(lVar4 + 0x598) = puVar5 + 2;
    lVar6 = *(long *)(param_1 + 0x10);
    *puVar5 = *(undefined8 *)(lVar6 + -0x10);
    *(undefined1 *)(puVar5 + 1) = *(undefined1 *)(lVar6 + -8);
                    /* WARNING: Subroutine does not return */
    FUN_00405800(lVar4 + 0x588,uVar7);
  }
  if (*(code **)(lVar4 + 0x100) != (code *)0x0) {
    (**(code **)(lVar4 + 0x100))(param_1);
                    /* WARNING: Subroutine does not return */
    abort();
  }
                    /* WARNING: Subroutine does not return */
  abort();
}



// ==================================================
// Function: FUN_00405960
// ==================================================

void FUN_00405960(undefined8 param_1,undefined8 *param_2)

{
  long *plVar1;
  long lVar2;
  byte *pbVar3;
  uint uVar4;
  char *pcVar5;
  undefined8 uVar6;
  char *__s;
  
  __s = (char *)param_2[10];
  plVar1 = (long *)*param_2;
  if (__s == (char *)0x0) {
    __s = "bt";
  }
  lVar2 = *plVar1;
  *plVar1 = lVar2 + -1;
  if (lVar2 == 0) {
    uVar4 = FUN_00414790();
  }
  else {
    pbVar3 = (byte *)plVar1[1];
    plVar1[1] = (long)(pbVar3 + 1);
    uVar4 = (uint)*pbVar3;
  }
  if (uVar4 == 0x1b) {
    pcVar5 = strchr(__s,0x42);
    uVar6 = 1;
    if (pcVar5 == (char *)0x0) {
      pcVar5 = strchr(__s,0x62);
      if (pcVar5 == (char *)0x0) {
        pcVar5 = "binary";
        goto LAB_00405a51;
      }
      uVar6 = 0;
    }
    uVar6 = FUN_0040f530(param_1,*param_2,param_2[0xb],uVar6);
  }
  else {
    pcVar5 = strchr(__s,0x74);
    if (pcVar5 == (char *)0x0) {
      pcVar5 = "text";
LAB_00405a51:
      FUN_0040b050(param_1,"attempt to load a %s chunk (mode is \'%s\')",pcVar5,__s);
                    /* WARNING: Subroutine does not return */
      FUN_00405800(param_1,3);
    }
    uVar6 = FUN_00401f40(param_1,*param_2,param_2 + 1,param_2 + 4,param_2[0xb],uVar4);
  }
  FUN_00407300(param_1,uVar6);
  return;
}



// ==================================================
// Function: FUN_00405a80
// ==================================================

void FUN_00405a80(long param_1,undefined1 param_2)

{
  long *plVar1;
  long *plVar2;
  
  if ((*(long **)(param_1 + 0x58) != (long *)0x0) &&
     (plVar1 = (long *)**(long **)(param_1 + 0x58), plVar1 != (long *)0x0)) {
    do {
      plVar2 = plVar1;
      plVar1 = (long *)*plVar2;
    } while (plVar1 != (long *)0x0);
    *(long **)(param_1 + 0x58) = plVar2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,param_2);
}



// ==================================================
// Function: FUN_00405ac0
// ==================================================

undefined1 FUN_00405ac0(long param_1,code *param_2,undefined8 param_3)

{
  undefined4 uVar1;
  int iVar2;
  undefined8 local_e8;
  __jmp_buf_tag local_e0;
  undefined1 local_18;
  
  local_e8 = *(undefined8 *)(param_1 + 0x58);
  uVar1 = *(undefined4 *)(param_1 + 0xb0);
  *(undefined8 **)(param_1 + 0x58) = &local_e8;
  local_18 = 0;
  iVar2 = _setjmp(&local_e0);
  if (iVar2 == 0) {
    (*param_2)(param_1,param_3);
  }
  *(undefined8 *)(param_1 + 0x58) = local_e8;
  *(undefined4 *)(param_1 + 0xb0) = uVar1;
  return local_18;
}



// ==================================================
// Function: FUN_00405b40
// ==================================================

void FUN_00405b40(long param_1)

{
  long *plVar1;
  long lVar2;
  
  lVar2 = FUN_0040c3c0(param_1,"error in error handling",0x17);
  plVar1 = *(long **)(param_1 + 0x10);
  *plVar1 = lVar2;
  *(byte *)(plVar1 + 1) = *(byte *)(lVar2 + 8) | 0x40;
  *(long **)(param_1 + 0x10) = plVar1 + 2;
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,5);
}



// ==================================================
// Function: FUN_00405b80
// ==================================================

bool FUN_00405b80(long param_1)

{
  bool bVar1;
  
  bVar1 = false;
  if ((int)(*(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x30) >> 4) < 0xf4218) {
    bVar1 = *(ushort *)(param_1 + 0xb0) < 0xc6;
  }
  return bVar1;
}



// ==================================================
// Function: FUN_00405bb0
// ==================================================

undefined8 FUN_00405bb0(long param_1,int param_2,int param_3)

{
  undefined1 uVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  int iVar5;
  long lVar6;
  undefined8 uVar7;
  long lVar8;
  
  lVar6 = *(long *)(param_1 + 0x30);
  lVar8 = *(long *)(param_1 + 0x28);
  lVar2 = *(long *)(param_1 + 0x38);
  lVar3 = *(long *)(param_1 + 0x18);
  uVar1 = *(undefined1 *)(lVar3 + 0x6d);
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) - lVar6;
  *(long *)(param_1 + 0x40) = *(long *)(param_1 + 0x40) - lVar6;
  for (; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x18)) {
    *(long *)(lVar2 + 0x10) = *(long *)(lVar2 + 0x10) - lVar6;
  }
  for (plVar4 = *(long **)(param_1 + 0x20); plVar4 != (long *)0x0; plVar4 = (long *)plVar4[2]) {
    plVar4[1] = plVar4[1] - lVar6;
    *plVar4 = *plVar4 - lVar6;
  }
  *(undefined1 *)(lVar3 + 0x6d) = 1;
  iVar5 = (int)(lVar8 - lVar6 >> 4);
  lVar8 = (long)(param_2 + 5) * 0x10;
  lVar6 = FUN_0040a000(param_1,lVar6,(long)(iVar5 + 5) << 4,lVar8);
  *(undefined1 *)(*(long *)(param_1 + 0x18) + 0x6d) = uVar1;
  if (lVar6 == 0) {
    FUN_00405760(param_1);
    if (param_3 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_00405800();
    }
    uVar7 = 0;
  }
  else {
    *(long *)(param_1 + 0x30) = lVar6;
    FUN_00405760(param_1);
    *(long *)(param_1 + 0x28) = *(long *)(param_1 + 0x30) + -0x50 + lVar8;
    if (iVar5 + 5 <= param_2 + 4) {
      lVar8 = (long)iVar5 * 0x10 + lVar6;
      do {
        *(undefined1 *)(lVar8 + 0x58) = 0;
        lVar8 = lVar8 + 0x10;
      } while (lVar8 != ((long)iVar5 + 1 + (ulong)(uint)((param_2 + -1) - iVar5)) * 0x10 + lVar6);
    }
    uVar7 = 1;
  }
  return uVar7;
}



// ==================================================
// Function: FUN_00405ce0
// ==================================================

undefined8 FUN_00405ce0(long param_1,int param_2,int param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = (int)(*(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x30) >> 4);
  if (iVar1 < 0xf4241) {
    if (param_2 < 1000000) {
      iVar1 = iVar1 + (iVar1 >> 1);
      param_2 = param_2 + (int)(*(long *)(param_1 + 0x10) - *(long *)(param_1 + 0x30) >> 4);
      if (iVar1 < 0xf4241) {
        if (param_2 <= iVar1) {
          uVar2 = FUN_00405bb0(param_1,iVar1,param_3);
          return uVar2;
        }
        if (param_2 < 0xf4241) {
          uVar2 = FUN_00405bb0(param_1,param_2,param_3);
          return uVar2;
        }
      }
      else if (param_2 < 0xf4241) {
        uVar2 = FUN_00405bb0(param_1,1000000,param_3);
        return uVar2;
      }
    }
    FUN_00405bb0(param_1,0xf4308,param_3);
    if (param_3 != 0) {
LAB_00405da9:
                    /* WARNING: Subroutine does not return */
      FUN_00405080(param_1,"stack overflow");
    }
  }
  else if (param_3 != 0) {
    FUN_00405b40();
    goto LAB_00405da9;
  }
  return 0;
}



// ==================================================
// Function: FUN_00405dc0
// ==================================================

void FUN_00405dc0(long param_1)

{
  ulong *puVar1;
  long lVar2;
  ulong uVar3;
  int iVar4;
  
  lVar2 = *(long *)(param_1 + 0x20);
  uVar3 = *(ulong *)(param_1 + 0x10);
  while (lVar2 != 0) {
    puVar1 = (ulong *)(lVar2 + 8);
    lVar2 = *(long *)(lVar2 + 0x10);
    if (uVar3 < *puVar1) {
      uVar3 = *puVar1;
    }
  }
  lVar2 = *(long *)(param_1 + 0x30);
  iVar4 = (int)((long)(uVar3 - lVar2) >> 4) + 1;
  if (iVar4 < 0x14) {
    if ((int)(*(long *)(param_1 + 0x28) - lVar2 >> 4) < 0x3d) goto LAB_00405e0d;
    FUN_00405bb0(param_1,0x28,0);
  }
  else {
    if (iVar4 < 0x51616) {
      if ((int)(*(long *)(param_1 + 0x28) - lVar2 >> 4) <= iVar4 * 3) goto LAB_00405e0d;
    }
    else {
      if ((1000000 < iVar4) || ((int)(*(long *)(param_1 + 0x28) - lVar2 >> 4) < 0xf4241)) {
LAB_00405e0d:
        FUN_0040b640(param_1);
        return;
      }
      if (500000 < iVar4) {
        FUN_00405bb0(param_1,1000000,0);
        goto LAB_00405e41;
      }
    }
    FUN_00405bb0(param_1,iVar4 * 2,0);
  }
LAB_00405e41:
  FUN_0040b640(param_1);
  return;
}



// ==================================================
// Function: FUN_00405eb0
// ==================================================

void FUN_00405eb0(long param_1)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x10) + 0x10;
  *(long *)(param_1 + 0x10) = lVar1;
  if (0x10 < *(long *)(param_1 + 0x28) - lVar1) {
    return;
  }
  FUN_00405ce0(param_1,1,1);
  return;
}



// ==================================================
// Function: FUN_00405ee0
// ==================================================

void FUN_00405ee0(long param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
                 undefined4 param_5)

{
  code *pcVar1;
  long lVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  ulong uVar7;
  undefined4 local_b8 [12];
  undefined4 local_88;
  long local_30;
  
  pcVar1 = *(code **)(param_1 + 0xa0);
  if ((pcVar1 != (code *)0x0) && (*(char *)(param_1 + 10) != '\0')) {
    lVar2 = *(long *)(param_1 + 0x20);
    uVar3 = *(ulong *)(param_1 + 0x10);
    lVar4 = *(long *)(param_1 + 0x30);
    uVar5 = *(ulong *)(lVar2 + 8);
    *(undefined4 *)(param_1 + 200) = param_4;
    *(undefined4 *)(param_1 + 0xcc) = param_5;
    uVar7 = uVar3;
    if (((*(byte *)(lVar2 + 0x3d) & 0x80) == 0) && (uVar3 < uVar5)) {
      *(ulong *)(param_1 + 0x10) = uVar5;
      uVar7 = uVar5;
    }
    local_b8[0] = param_2;
    local_88 = param_3;
    local_30 = lVar2;
    if ((long)(*(long *)(param_1 + 0x28) - uVar7) < 0x141) {
      FUN_00405ce0(param_1,0x14,1);
      uVar7 = *(ulong *)(param_1 + 0x10);
    }
    if (*(ulong *)(lVar2 + 8) < uVar7 + 0x140) {
      *(ulong *)(lVar2 + 8) = uVar7 + 0x140;
    }
    *(undefined1 *)(param_1 + 10) = 0;
    *(uint *)(lVar2 + 0x3c) = *(uint *)(lVar2 + 0x3c) | 0x100000;
    (*pcVar1)(param_1,local_b8);
    lVar6 = *(long *)(param_1 + 0x30);
    *(undefined1 *)(param_1 + 10) = 1;
    *(ulong *)(lVar2 + 8) = (uVar5 - lVar4) + lVar6;
    *(ulong *)(param_1 + 0x10) = (uVar3 - lVar4) + lVar6;
    *(uint *)(lVar2 + 0x3c) = *(uint *)(lVar2 + 0x3c) & 0xffefffff;
  }
  return;
}



// ==================================================
// Function: FUN_00405fe0
// ==================================================

void FUN_00405fe0(long param_1,long *param_2,int param_3)

{
  long lVar1;
  undefined8 *puVar2;
  long *plVar3;
  long lVar4;
  
  if ((*(uint *)(param_1 + 0xc4) & 2) != 0) {
    lVar1 = *(long *)(param_1 + 0x10);
    lVar4 = 0;
    plVar3 = (long *)*param_2;
    if (((*(byte *)((long)param_2 + 0x3d) & 0x80) == 0) &&
       ((*(byte *)(*(long *)(*plVar3 + 0x18) + 0xb) & 1) != 0)) {
      lVar4 = (long)(int)((uint)*(byte *)(*(long *)(*plVar3 + 0x18) + 10) +
                          *(int *)((long)param_2 + 0x2c) + 1);
      plVar3 = plVar3 + lVar4 * 2;
      lVar4 = lVar4 * -0x10;
    }
    *param_2 = (long)plVar3;
    FUN_00405ee0(param_1,1,0xffffffff,(lVar1 + (long)param_3 * -0x10) - (long)plVar3 >> 4,param_3);
    *param_2 = *param_2 + lVar4;
  }
  puVar2 = (undefined8 *)param_2[2];
  if ((*(byte *)((long)puVar2 + 0x3d) & 0x80) == 0) {
    *(int *)(param_1 + 0xb4) =
         (int)(puVar2[4] - *(long *)(*(long *)(*(long *)*puVar2 + 0x18) + 0x40) >> 2) + -1;
  }
  return;
}



// ==================================================
// Function: FUN_00406090
// ==================================================

void FUN_00406090(long param_1,undefined8 *param_2)

{
  long lVar1;
  
  *(undefined4 *)(param_1 + 0xb4) = 0;
  if ((*(uint *)(param_1 + 0xc4) & 1) == 0) {
    return;
  }
  lVar1 = *(long *)(*(long *)*param_2 + 0x18);
  param_2[4] = param_2[4] + 4;
  FUN_00405ee0(param_1,*(uint *)((long)param_2 + 0x3c) >> 0x14 & 4,0xffffffff,1,
               *(undefined1 *)(lVar1 + 10));
  param_2[4] = param_2[4] + -4;
  return;
}



// ==================================================
// Function: FUN_004060e0
// ==================================================

void FUN_004060e0(long param_1,undefined8 *param_2,int param_3)

{
  uint *puVar1;
  uint uVar2;
  undefined8 *puVar3;
  long lVar4;
  undefined8 *puVar5;
  long lVar6;
  undefined8 *puVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  long lVar11;
  undefined1 *puVar12;
  int iVar13;
  
  uVar2 = *(uint *)((long)param_2 + 0x3c);
  uVar8 = uVar2 & 0x400ff;
  iVar13 = param_3;
  if (*(int *)(param_1 + 0xc4) != 0) {
    if ((uVar2 & 0x40000) == 0) {
      FUN_00405fe0(param_1,param_2,param_3);
      puVar3 = (undefined8 *)*param_2;
      if (uVar8 == 1) goto LAB_004062a0;
      if (uVar8 == 0) goto LAB_00406228;
      if (uVar8 != 2) {
        lVar4 = *(long *)(param_1 + 0x10);
        iVar9 = (uVar2 & 0xff) - 1;
        goto LAB_00406146;
      }
    }
    else {
      puVar3 = (undefined8 *)*param_2;
      if (uVar8 == 1) {
LAB_004062a0:
        *(undefined8 **)(param_1 + 0x10) = puVar3;
        goto LAB_00406280;
      }
      if (uVar8 == 0) {
LAB_00406228:
        if (0 < param_3) {
          puVar7 = puVar3 + 1;
          puVar12 = (undefined1 *)(*(long *)(param_1 + 0x10) + 8 + (long)param_3 * -0x10);
          do {
            puVar5 = puVar7 + 2;
            puVar7[-1] = *(undefined8 *)(puVar12 + -8);
            *(undefined1 *)puVar7 = *puVar12;
            puVar7 = puVar5;
            puVar12 = puVar12 + 0x10;
          } while (puVar5 != puVar3 + (ulong)(param_3 - 1) * 2 + 3);
        }
        *(undefined8 **)(param_1 + 0x10) = puVar3 + (long)param_3 * 2;
        goto LAB_00406280;
      }
      if (uVar8 != 2) {
        iVar9 = (uVar2 & 0xff) - 1;
        goto LAB_004062c9;
      }
    }
LAB_004061f8:
    if (param_3 == 0) {
      *(undefined1 *)(puVar3 + 1) = 0;
    }
    else {
      puVar7 = (undefined8 *)(*(long *)(param_1 + 0x10) + (long)param_3 * -0x10);
      *puVar3 = *puVar7;
      *(undefined1 *)(puVar3 + 1) = *(undefined1 *)(puVar7 + 1);
    }
    *(undefined8 **)(param_1 + 0x10) = puVar3 + 2;
    goto LAB_00406280;
  }
  puVar3 = (undefined8 *)*param_2;
  if (uVar8 == 1) goto LAB_004062a0;
  if (uVar8 == 0) goto LAB_00406228;
  if (uVar8 == 2) goto LAB_004061f8;
  iVar9 = (uVar2 & 0xff) - 1;
  if ((uVar2 & 0x40000) == 0) {
    lVar4 = *(long *)(param_1 + 0x10);
LAB_00406146:
    lVar11 = (long)iVar9;
    iVar10 = iVar9;
    if (iVar9 < param_3) {
      iVar13 = iVar9;
    }
  }
  else {
LAB_004062c9:
    lVar11 = (long)param_3;
    lVar4 = *(long *)(param_1 + 0x20);
    puVar1 = (uint *)(lVar4 + 0x3c);
    *puVar1 = *puVar1 | 0x20000;
    *(int *)(lVar4 + 0x38) = param_3;
    puVar3 = (undefined8 *)FUN_00407560(param_1,puVar3,6,1);
    lVar4 = *(long *)(param_1 + 0x20);
    iVar10 = *(int *)(param_1 + 0xc4);
    puVar1 = (uint *)(lVar4 + 0x3c);
    *puVar1 = *puVar1 & 0xfffdffff;
    if (iVar10 != 0) {
      lVar6 = *(long *)(param_1 + 0x30);
      FUN_00405fe0(param_1,lVar4,param_3);
      puVar3 = (undefined8 *)((long)puVar3 + (*(long *)(param_1 + 0x30) - lVar6));
    }
    lVar4 = *(long *)(param_1 + 0x10);
    iVar10 = param_3;
    if (iVar9 != -1) goto LAB_00406146;
  }
  if (iVar13 < 1) {
    iVar13 = 0;
  }
  else {
    lVar6 = 0;
    lVar4 = lVar4 + (long)param_3 * -0x10;
    do {
      *(undefined8 *)((long)puVar3 + lVar6) = *(undefined8 *)(lVar4 + lVar6);
      *(undefined1 *)((long)puVar3 + lVar6 + 8) = *(undefined1 *)(lVar4 + 8 + lVar6);
      lVar6 = lVar6 + 0x10;
    } while (lVar6 != ((ulong)(iVar13 - 1) + 1) * 0x10);
  }
  if (iVar13 < iVar10) {
    puVar7 = puVar3 + (long)iVar13 * 2;
    do {
      *(undefined1 *)(puVar7 + 1) = 0;
      puVar7 = puVar7 + 2;
    } while (puVar7 != puVar3 + ((ulong)(uint)((iVar10 + -1) - iVar13) + (long)iVar13) * 2 + 2);
  }
  *(undefined8 **)(param_1 + 0x10) = puVar3 + lVar11 * 2;
LAB_00406280:
  *(undefined8 *)(param_1 + 0x20) = param_2[2];
  return;
}



// ==================================================
// Function: FUN_00406390
// ==================================================

void FUN_00406390(long param_1)

{
  int iVar1;
  code *pcVar2;
  undefined4 uVar3;
  uint uVar4;
  long *plVar5;
  long lVar6;
  long lVar7;
  uint uVar8;
  uint uVar9;
  
  do {
    lVar7 = *(long *)(param_1 + 0x20);
    if (lVar7 == param_1 + 0x60) {
      return;
    }
    while (uVar4 = *(uint *)(lVar7 + 0x3c), (uVar4 & 0x8000) != 0) {
      if ((uVar4 & 0x20000) == 0) {
        pcVar2 = *(code **)(lVar7 + 0x20);
        uVar8 = 1;
        lVar6 = lVar7;
        if ((uVar4 & 0x200000) != 0) {
          uVar9 = uVar4 >> 0xc & 7;
          if (uVar9 != 0) {
            iVar1 = *(int *)(lVar7 + 0x38);
            *(byte *)(param_1 + 10) = (byte)(uVar4 >> 0x13) & 1;
            plVar5 = (long *)FUN_00407560(param_1,(long)iVar1 + *(long *)(param_1 + 0x30),uVar9,1);
            if ((char)uVar9 == '\x04') {
              lVar6 = *(long *)(*(long *)(param_1 + 0x18) + 0x108);
              *plVar5 = lVar6;
              *(byte *)(plVar5 + 1) = *(byte *)(lVar6 + 8) | 0x40;
            }
            else {
              lVar6 = *(long *)(param_1 + 0x10);
              *plVar5 = *(long *)(lVar6 + -0x10);
              *(undefined1 *)(plVar5 + 1) = *(undefined1 *)(lVar6 + -8);
            }
            *(long **)(param_1 + 0x10) = plVar5 + 2;
            FUN_00405dc0(param_1);
            lVar6 = *(long *)(param_1 + 0x20);
            uVar4 = *(uint *)(lVar7 + 0x3c) & 0xffff8fff;
            uVar8 = uVar9;
          }
          *(uint *)(lVar7 + 0x3c) = uVar4 & 0xffdfffff;
          *(undefined8 *)(param_1 + 0xa8) = *(undefined8 *)(lVar7 + 0x28);
        }
        if (*(ulong *)(lVar6 + 8) < *(ulong *)(param_1 + 0x10)) {
          *(ulong *)(lVar6 + 8) = *(ulong *)(param_1 + 0x10);
        }
        uVar3 = (*pcVar2)(param_1,uVar8,*(undefined8 *)(lVar7 + 0x30));
      }
      else {
        uVar3 = *(undefined4 *)(lVar7 + 0x38);
      }
      FUN_004060e0(param_1,lVar7,uVar3);
      lVar7 = *(long *)(param_1 + 0x20);
      if (lVar7 == param_1 + 0x60) {
        return;
      }
    }
    FUN_00410c40(param_1);
    FUN_00410d50(param_1,lVar7);
  } while( true );
}



// ==================================================
// Function: FUN_004064e0
// ==================================================

undefined4 FUN_004064e0(long param_1,long *param_2,long *param_3,int param_4,int param_5)

{
  byte bVar1;
  uint uVar2;
  code *pcVar3;
  byte bVar4;
  uint uVar5;
  undefined4 uVar6;
  long lVar7;
  undefined8 *puVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  
  uVar5 = 0;
  while( true ) {
    lVar9 = *(long *)(param_1 + 0x10);
    bVar4 = *(byte *)(param_3 + 1) & 0x3f;
    lVar10 = *(long *)(param_1 + 0x28) - lVar9;
    if (bVar4 == 0x16) {
      pcVar3 = (code *)*param_3;
      if (lVar10 < 0x141) {
        lVar9 = *(long *)(param_1 + 0x30);
        FUN_00405ce0(param_1,0x14,1);
        param_3 = (long *)((long)param_3 + (*(long *)(param_1 + 0x30) - lVar9));
        lVar9 = *(long *)(param_1 + 0x10);
      }
      puVar8 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 0x18);
      if (puVar8 == (undefined8 *)0x0) {
        puVar8 = (undefined8 *)FUN_0040b600(param_1);
      }
      uVar2 = *(uint *)(param_1 + 0xc4);
      *puVar8 = param_3;
      *(uint *)((long)puVar8 + 0x3c) = uVar5 | 0x8000;
      puVar8[1] = lVar9 + 0x140;
      *(undefined8 **)(param_1 + 0x20) = puVar8;
      if ((uVar2 & 1) != 0) {
        FUN_00405ee0(param_1,0,0xffffffff,1,
                     (int)(*(long *)(param_1 + 0x10) - (long)param_3 >> 4) + -1);
      }
      uVar6 = (*pcVar3)(param_1);
      FUN_004060e0(param_1,puVar8,uVar6);
      return uVar6;
    }
    if (bVar4 == 0x26) {
      pcVar3 = *(code **)(*param_3 + 0x18);
      if (lVar10 < 0x141) {
        lVar9 = *(long *)(param_1 + 0x30);
        FUN_00405ce0(param_1,0x14,1);
        param_3 = (long *)((long)param_3 + (*(long *)(param_1 + 0x30) - lVar9));
        lVar9 = *(long *)(param_1 + 0x10);
      }
      puVar8 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 0x18);
      if (puVar8 == (undefined8 *)0x0) {
        puVar8 = (undefined8 *)FUN_0040b600(param_1);
      }
      uVar2 = *(uint *)(param_1 + 0xc4);
      *puVar8 = param_3;
      *(uint *)((long)puVar8 + 0x3c) = uVar5 | 0x8000;
      puVar8[1] = lVar9 + 0x140;
      *(undefined8 **)(param_1 + 0x20) = puVar8;
      if ((uVar2 & 1) != 0) {
        FUN_00405ee0(param_1,0,0xffffffff,1,
                     (int)(*(long *)(param_1 + 0x10) - (long)param_3 >> 4) + -1);
      }
      uVar6 = (*pcVar3)(param_1);
      FUN_004060e0(param_1,puVar8,uVar6);
      return uVar6;
    }
    if (bVar4 == 6) break;
    if (lVar10 < 0x11) {
      lVar9 = *(long *)(param_1 + 0x30);
      FUN_00405ce0(param_1,1,1);
      param_3 = (long *)((long)param_3 + (*(long *)(param_1 + 0x30) - lVar9));
    }
    uVar5 = FUN_00405680(param_1,param_3,uVar5);
    param_4 = param_4 + 1;
  }
  lVar9 = *(long *)(*param_3 + 0x18);
  bVar4 = *(byte *)(lVar9 + 0xc);
  bVar1 = *(byte *)(lVar9 + 10);
  iVar11 = (uint)bVar4 - param_5;
  if (lVar10 >> 4 <= (long)iVar11) {
    lVar10 = *(long *)(param_1 + 0x30);
    FUN_00405ce0(param_1,iVar11,1);
    param_3 = (long *)((long)param_3 + (*(long *)(param_1 + 0x30) - lVar10));
  }
  uVar5 = (uint)bVar1;
  lVar10 = *param_2 + (long)param_5 * -0x10;
  *param_2 = lVar10;
  if (0 < param_4) {
    lVar7 = 0;
    do {
      *(undefined8 *)(lVar10 + lVar7) = *(undefined8 *)((long)param_3 + lVar7);
      *(undefined1 *)(lVar10 + 8 + lVar7) = *(undefined1 *)((long)param_3 + lVar7 + 8);
      lVar7 = lVar7 + 0x10;
    } while (lVar7 != ((ulong)(param_4 - 1) + 1) * 0x10);
    if ((int)uVar5 < param_4) goto LAB_00406601;
  }
  lVar7 = (long)param_4 * 0x10 + lVar10;
  do {
    *(undefined1 *)(lVar7 + 8) = 0;
    lVar7 = lVar7 + 0x10;
  } while (lVar7 != lVar10 + 0x10 + ((ulong)(uVar5 - param_4) + (long)param_4) * 0x10);
  param_4 = uVar5 + 1;
LAB_00406601:
  param_2[1] = ((ulong)(uint)bVar4 + 1) * 0x10 + lVar10;
  lVar9 = *(long *)(lVar9 + 0x40);
  *(uint *)((long)param_2 + 0x3c) = *(uint *)((long)param_2 + 0x3c) | 0x400000;
  param_2[4] = lVar9;
  *(long *)(param_1 + 0x10) = lVar10 + (long)param_4 * 0x10;
  return 0xffffffff;
}



// ==================================================
// Function: FUN_00406860
// ==================================================

undefined8 * FUN_00406860(long param_1,long *param_2,int param_3)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  undefined8 uVar4;
  code *pcVar5;
  byte bVar6;
  undefined4 uVar7;
  undefined8 *puVar8;
  long lVar9;
  long lVar10;
  undefined1 *puVar11;
  int iVar12;
  uint uVar13;
  ulong uVar14;
  
  uVar13 = param_3 + 1;
  while( true ) {
    lVar9 = *(long *)(param_1 + 0x10);
    bVar6 = *(byte *)(param_2 + 1) & 0x3f;
    lVar10 = *(long *)(param_1 + 0x28) - lVar9;
    if (bVar6 == 0x16) {
      pcVar5 = (code *)*param_2;
      if (lVar10 < 0x141) {
        lVar9 = *(long *)(param_1 + 0x30);
        FUN_00405ce0(param_1,0x14,1);
        param_2 = (long *)((long)param_2 + (*(long *)(param_1 + 0x30) - lVar9));
        lVar9 = *(long *)(param_1 + 0x10);
      }
      puVar8 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 0x18);
      if (puVar8 == (undefined8 *)0x0) {
        puVar8 = (undefined8 *)FUN_0040b600(param_1);
      }
      uVar2 = *(uint *)(param_1 + 0xc4);
      *puVar8 = param_2;
      *(uint *)((long)puVar8 + 0x3c) = uVar13 | 0x8000;
      puVar8[1] = lVar9 + 0x140;
      *(undefined8 **)(param_1 + 0x20) = puVar8;
      if ((uVar2 & 1) != 0) {
        FUN_00405ee0(param_1,0,0xffffffff,1,
                     (int)(*(long *)(param_1 + 0x10) - (long)param_2 >> 4) + -1);
      }
      uVar7 = (*pcVar5)(param_1);
      FUN_004060e0(param_1,puVar8,uVar7);
      return (undefined8 *)0x0;
    }
    if (bVar6 == 0x26) break;
    if (bVar6 == 6) {
      lVar9 = lVar9 - (long)param_2;
      lVar3 = *(long *)(*param_2 + 0x18);
      bVar6 = *(byte *)(lVar3 + 0xc);
      bVar1 = *(byte *)(lVar3 + 10);
      if (lVar10 >> 4 <= (long)(ulong)bVar6) {
        lVar10 = *(long *)(param_1 + 0x30);
        FUN_00405ce0(param_1,bVar6,1);
        param_2 = (long *)((long)param_2 + (*(long *)(param_1 + 0x30) - lVar10));
      }
      puVar8 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 0x18);
      if (puVar8 == (undefined8 *)0x0) {
        puVar8 = (undefined8 *)FUN_0040b600(param_1);
      }
      uVar4 = *(undefined8 *)(lVar3 + 0x40);
      *puVar8 = param_2;
      *(uint *)((long)puVar8 + 0x3c) = uVar13;
      puVar8[1] = param_2 + ((ulong)bVar6 + 1) * 2;
      *(undefined8 **)(param_1 + 0x20) = puVar8;
      puVar8[4] = uVar4;
      iVar12 = (int)(lVar9 >> 4);
      if (iVar12 <= (int)(uint)bVar1) {
        uVar14 = (ulong)((uint)bVar1 - iVar12);
        lVar9 = *(long *)(param_1 + 0x10);
        puVar11 = (undefined1 *)(lVar9 + 8);
        do {
          *puVar11 = 0;
          puVar11 = puVar11 + 0x10;
        } while ((undefined1 *)(lVar9 + 0x18 + uVar14 * 0x10) != puVar11);
        *(ulong *)(param_1 + 0x10) = (uVar14 + 1) * 0x10 + lVar9;
      }
      return puVar8;
    }
    if (lVar10 < 0x11) {
      lVar9 = *(long *)(param_1 + 0x30);
      FUN_00405ce0(param_1,1,1);
      param_2 = (long *)((long)param_2 + (*(long *)(param_1 + 0x30) - lVar9));
    }
    uVar13 = FUN_00405680(param_1,param_2,uVar13);
  }
  pcVar5 = *(code **)(*param_2 + 0x18);
  if (lVar10 < 0x141) {
    lVar9 = *(long *)(param_1 + 0x30);
    FUN_00405ce0(param_1,0x14,1);
    param_2 = (long *)((long)param_2 + (*(long *)(param_1 + 0x30) - lVar9));
    lVar9 = *(long *)(param_1 + 0x10);
  }
  puVar8 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 0x18);
  if (puVar8 == (undefined8 *)0x0) {
    puVar8 = (undefined8 *)FUN_0040b600(param_1);
  }
  uVar2 = *(uint *)(param_1 + 0xc4);
  *puVar8 = param_2;
  *(uint *)((long)puVar8 + 0x3c) = uVar13 | 0x8000;
  puVar8[1] = lVar9 + 0x140;
  *(undefined8 **)(param_1 + 0x20) = puVar8;
  if ((uVar2 & 1) != 0) {
    FUN_00405ee0(param_1,0,0xffffffff,1,(int)(*(long *)(param_1 + 0x10) - (long)param_2 >> 4) + -1);
  }
  uVar7 = (*pcVar5)(param_1);
  FUN_004060e0(param_1,puVar8,uVar7);
  return (undefined8 *)0x0;
}



// ==================================================
// Function: FUN_00406b90
// ==================================================

void FUN_00406b90(long param_1,int *param_2)

{
  uint uVar1;
  long lVar2;
  ulong uVar3;
  ulong extraout_RDX;
  long lVar4;
  
  uVar3 = (ulong)*param_2;
  lVar2 = *(long *)(param_1 + 0x10);
  lVar4 = lVar2 + uVar3 * -0x10;
  if (*(char *)(param_1 + 0xb) != '\0') {
    lVar2 = *(long *)(param_1 + 0x20);
    *(undefined1 *)(param_1 + 0xb) = 0;
    if ((*(byte *)(lVar2 + 0x3d) & 0x80) != 0) {
      if (*(code **)(lVar2 + 0x20) != (code *)0x0) {
        uVar1 = (**(code **)(lVar2 + 0x20))(param_1,1,*(undefined8 *)(lVar2 + 0x30));
        uVar3 = (ulong)uVar1;
      }
      FUN_004060e0(param_1,lVar2,uVar3);
      FUN_00406390(param_1,0);
      return;
    }
    *(long *)(lVar2 + 0x20) = *(long *)(lVar2 + 0x20) + -4;
    *(long *)(param_1 + 0x10) = lVar4;
    FUN_00410d50(param_1,lVar2);
    FUN_00406390(param_1,0);
    return;
  }
  lVar4 = lVar4 + -0x10;
  if (199 < *(ushort *)(param_1 + 0xb0)) {
    if (*(long *)(param_1 + 0x28) == lVar2 || *(long *)(param_1 + 0x28) - lVar2 < 0) {
      lVar2 = *(long *)(param_1 + 0x30);
      FUN_00405ce0(param_1,0,1);
      lVar4 = *(long *)(param_1 + 0x30) + (lVar4 - lVar2);
      uVar3 = extraout_RDX;
    }
    FUN_0040b6a0(param_1,lVar4,uVar3);
  }
  lVar2 = FUN_00406860(param_1,lVar4,0xffffffff);
  if (lVar2 != 0) {
    *(uint *)(lVar2 + 0x3c) = *(uint *)(lVar2 + 0x3c) | 0x10000;
    FUN_00410d50(param_1,lVar2);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00406cb0
// ==================================================

void FUN_00406cb0(long param_1,long param_2,undefined4 param_3)

{
  int iVar1;
  long lVar2;
  
  iVar1 = *(int *)(param_1 + 0xb0) + 1;
  *(int *)(param_1 + 0xb0) = iVar1;
  if (199 < (ushort)iVar1) {
    if (*(long *)(param_1 + 0x28) == *(long *)(param_1 + 0x10) ||
        *(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x10) < 0) {
      lVar2 = *(long *)(param_1 + 0x30);
      FUN_00405ce0(param_1,0,1);
      param_2 = *(long *)(param_1 + 0x30) + (param_2 - lVar2);
    }
    FUN_0040b6a0(param_1);
  }
  lVar2 = FUN_00406860(param_1,param_2,param_3);
  if (lVar2 != 0) {
    *(uint *)(lVar2 + 0x3c) = *(uint *)(lVar2 + 0x3c) | 0x10000;
    FUN_00410d50(param_1,lVar2);
  }
  *(int *)(param_1 + 0xb0) = *(int *)(param_1 + 0xb0) + -1;
  return;
}



// ==================================================
// Function: FUN_00406d50
// ==================================================

void FUN_00406d50(long param_1,long param_2,undefined4 param_3)

{
  int iVar1;
  long lVar2;
  
  iVar1 = *(int *)(param_1 + 0xb0) + 0x10001;
  *(int *)(param_1 + 0xb0) = iVar1;
  if (199 < (ushort)iVar1) {
    if (*(long *)(param_1 + 0x28) == *(long *)(param_1 + 0x10) ||
        *(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x10) < 0) {
      lVar2 = *(long *)(param_1 + 0x30);
      FUN_00405ce0(param_1,0,1);
      param_2 = *(long *)(param_1 + 0x30) + (param_2 - lVar2);
    }
    FUN_0040b6a0(param_1);
  }
  lVar2 = FUN_00406860(param_1,param_2,param_3);
  if (lVar2 != 0) {
    *(uint *)(lVar2 + 0x3c) = *(uint *)(lVar2 + 0x3c) | 0x10000;
    FUN_00410d50(param_1,lVar2);
  }
  *(int *)(param_1 + 0xb0) = *(int *)(param_1 + 0xb0) + -0x10001;
  return;
}



// ==================================================
// Function: FUN_00406df0
// ==================================================

ulong FUN_00406df0(long param_1,long param_2,ulong param_3,undefined4 *param_4)

{
  ushort uVar1;
  uint uVar2;
  long *plVar3;
  long lVar4;
  byte bVar5;
  int iVar6;
  ulong uVar7;
  long *plVar8;
  int local_1c [3];
  
  local_1c[0] = (int)param_3;
  if (*(char *)(param_1 + 0xb) == '\0') {
    if (*(long **)(param_1 + 0x20) != (long *)(param_1 + 0x60)) {
      uVar7 = FUN_00405720(param_1,"cannot resume non-suspended coroutine");
      return uVar7;
    }
    if (*(long *)(param_1 + 0x10) - (**(long **)(param_1 + 0x20) + 0x10) >> 4 == (long)local_1c[0])
    {
LAB_00406e78:
      uVar7 = FUN_00405720(param_1,"cannot resume dead coroutine",param_3);
      return uVar7;
    }
  }
  else if (*(char *)(param_1 + 0xb) != '\x01') {
    param_3 = param_3 & 0xffffffff;
    goto LAB_00406e78;
  }
  if (param_2 == 0) {
    iVar6 = 1;
  }
  else {
    uVar1 = *(ushort *)(param_2 + 0xb0);
    *(uint *)(param_1 + 0xb0) = (uint)uVar1;
    if (199 < uVar1) {
      uVar7 = FUN_00405720(param_1,"C stack overflow",param_3 & 0xffffffff);
      return uVar7;
    }
    iVar6 = uVar1 + 1;
  }
  *(int *)(param_1 + 0xb0) = iVar6;
  bVar5 = FUN_00405ac0(param_1,FUN_00406b90,local_1c);
  do {
    if (bVar5 < 2) {
      plVar8 = *(long **)(param_1 + 0x20);
      if (bVar5 == 1) {
        uVar7 = 1;
        *param_4 = (int)plVar8[7];
      }
      else {
LAB_00406f61:
        uVar7 = (ulong)bVar5;
        *param_4 = (int)(*(long *)(param_1 + 0x10) - (*plVar8 + 0x10) >> 4);
      }
      return uVar7;
    }
    plVar8 = *(long **)(param_1 + 0x20);
    if (plVar8 == (long *)0x0) {
LAB_00406f04:
      *(byte *)(param_1 + 0xb) = bVar5;
      plVar3 = *(long **)(param_1 + 0x10);
      if (bVar5 == 4) {
        lVar4 = *(long *)(*(long *)(param_1 + 0x18) + 0x108);
        *plVar3 = lVar4;
        *(byte *)(plVar3 + 1) = *(byte *)(lVar4 + 8) | 0x40;
      }
      else {
        *plVar3 = plVar3[-2];
        *(char *)(plVar3 + 1) = (char)plVar3[-1];
      }
      *(long **)(param_1 + 0x10) = plVar3 + 2;
      plVar8[1] = (long)(plVar3 + 2);
      goto LAB_00406f61;
    }
    uVar2 = *(uint *)((long)plVar8 + 0x3c);
    plVar3 = plVar8;
    while ((uVar2 & 0x200000) == 0) {
      plVar3 = (long *)plVar3[2];
      if (plVar3 == (long *)0x0) goto LAB_00406f04;
      uVar2 = *(uint *)((long)plVar3 + 0x3c);
    }
    *(long **)(param_1 + 0x20) = plVar3;
    *(uint *)((long)plVar3 + 0x3c) = uVar2 & 0xffff8fff | (uint)bVar5 << 0xc;
    bVar5 = FUN_00405ac0(param_1,FUN_00406390,0);
  } while( true );
}



// ==================================================
// Function: FUN_00406fc0
// ==================================================

bool FUN_00406fc0(long param_1)

{
  return (*(uint *)(param_1 + 0xb0) & 0xffff0000) == 0;
}



// ==================================================
// Function: FUN_00406fd0
// ==================================================

undefined8 FUN_00406fd0(long param_1,undefined4 param_2,undefined8 param_3,long param_4)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x20);
  if ((*(uint *)(param_1 + 0xb0) & 0xffff0000) != 0) {
    if (param_1 != *(long *)(param_1 + 0x18) + 0x588) {
                    /* WARNING: Subroutine does not return */
      FUN_00405080(param_1,"attempt to yield across a C-call boundary");
    }
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"attempt to yield from outside a coroutine");
  }
  *(undefined1 *)(param_1 + 0xb) = 1;
  *(undefined4 *)(lVar1 + 0x38) = param_2;
  if ((*(byte *)(lVar1 + 0x3d) & 0x80) == 0) {
    return 0;
  }
  *(long *)(lVar1 + 0x20) = param_4;
  if (param_4 != 0) {
    *(undefined8 *)(lVar1 + 0x30) = param_3;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,1);
}



// ==================================================
// Function: FUN_00407050
// ==================================================

char FUN_00407050(long param_1,long param_2,char param_3)

{
  undefined1 uVar1;
  undefined8 uVar2;
  char cVar3;
  long local_38;
  char local_30;
  
  uVar2 = *(undefined8 *)(param_1 + 0x20);
  uVar1 = *(undefined1 *)(param_1 + 10);
  local_30 = param_3;
  while( true ) {
    local_38 = *(long *)(param_1 + 0x30) + param_2;
    cVar3 = FUN_00405ac0(param_1,FUN_00405670,&local_38);
    if (cVar3 == '\0') break;
    *(undefined8 *)(param_1 + 0x20) = uVar2;
    *(undefined1 *)(param_1 + 10) = uVar1;
    local_30 = cVar3;
  }
  return local_30;
}



// ==================================================
// Function: FUN_004070b0
// ==================================================

ulong FUN_004070b0(long param_1,undefined8 param_2,undefined8 param_3,long param_4,
                  undefined8 param_5)

{
  undefined1 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  long lVar4;
  byte bVar5;
  ulong uVar6;
  long *plVar7;
  
  uVar2 = *(undefined8 *)(param_1 + 0xa8);
  *(undefined8 *)(param_1 + 0xa8) = param_5;
  uVar3 = *(undefined8 *)(param_1 + 0x20);
  uVar1 = *(undefined1 *)(param_1 + 10);
  uVar6 = FUN_00405ac0();
  if ((char)uVar6 != '\0') {
    *(undefined8 *)(param_1 + 0x20) = uVar3;
    *(undefined1 *)(param_1 + 10) = uVar1;
    bVar5 = FUN_00407050(param_1,param_4,uVar6 & 0xff);
    plVar7 = (long *)(param_4 + *(long *)(param_1 + 0x30));
    if (bVar5 == 4) {
      lVar4 = *(long *)(*(long *)(param_1 + 0x18) + 0x108);
      *plVar7 = lVar4;
      *(byte *)(plVar7 + 1) = *(byte *)(lVar4 + 8) | 0x40;
    }
    else {
      lVar4 = *(long *)(param_1 + 0x10);
      *plVar7 = *(long *)(lVar4 + -0x10);
      *(undefined1 *)(plVar7 + 1) = *(undefined1 *)(lVar4 + -8);
    }
    *(long **)(param_1 + 0x10) = plVar7 + 2;
    FUN_00405dc0(param_1);
    uVar6 = (ulong)bVar5;
  }
  *(undefined8 *)(param_1 + 0xa8) = uVar2;
  return uVar6;
}



// ==================================================
// Function: FUN_00407170
// ==================================================

undefined4 FUN_00407170(long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined4 uVar1;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_60;
  undefined8 local_58;
  int local_4c;
  undefined8 local_48;
  int local_3c;
  undefined8 local_38;
  int local_2c;
  undefined8 local_28;
  undefined8 local_20;
  
  *(int *)(param_1 + 0xb0) = *(int *)(param_1 + 0xb0) + 0x10000;
  local_58 = 0;
  local_4c = 0;
  local_48 = 0;
  local_3c = 0;
  local_38 = 0;
  local_2c = 0;
  local_70 = 0;
  local_60 = 0;
  local_78 = param_2;
  local_28 = param_4;
  local_20 = param_3;
  uVar1 = FUN_004070b0(param_1,FUN_00405960,&local_78,
                       *(long *)(param_1 + 0x10) - *(long *)(param_1 + 0x30),
                       *(undefined8 *)(param_1 + 0xa8));
  local_70 = FUN_0040a060(param_1,local_70,local_60,0);
  local_60 = 0;
  FUN_00409fe0(param_1,local_58,(long)local_4c * 0x18);
  FUN_00409fe0(param_1,local_48,(long)local_3c * 0x18);
  FUN_00409fe0(param_1,local_38,(long)local_2c * 0x18);
  *(int *)(param_1 + 0xb0) = *(int *)(param_1 + 0xb0) + -0x10000;
  return uVar1;
}



// ==================================================
// Function: FUN_00407280
// ==================================================

void FUN_00407280(undefined8 param_1,ulong param_2)

{
  long lVar1;
  
  lVar1 = FUN_004099b0(param_1,0x26,((param_2 & 0xffffffff) + 2) * 0x10);
  *(char *)(lVar1 + 10) = (char)(param_2 & 0xffffffff);
  return;
}



// ==================================================
// Function: FUN_004072a0
// ==================================================

void FUN_004072a0(undefined8 param_1,uint param_2)

{
  long lVar1;
  long lVar2;
  
  lVar1 = FUN_004099b0(param_1,6,(ulong)param_2 * 8 + 0x20);
  *(undefined8 *)(lVar1 + 0x18) = 0;
  *(char *)(lVar1 + 10) = (char)param_2;
  if (param_2 != 0) {
    lVar2 = lVar1 + (long)(int)param_2 * 8;
    do {
      *(undefined8 *)(lVar2 + 0x18) = 0;
      lVar2 = lVar2 + -8;
    } while (lVar2 != (long)(int)param_2 * 8 + -8 + (ulong)(param_2 - 1) * -8 + lVar1);
  }
  return;
}



// ==================================================
// Function: FUN_00407300
// ==================================================

void FUN_00407300(undefined8 param_1,long param_2)

{
  long lVar1;
  long lVar2;
  
  if (*(char *)(param_2 + 10) == '\0') {
    return;
  }
  lVar2 = 0;
  do {
    while( true ) {
      lVar1 = FUN_004099b0(param_1,9,0x28);
      *(undefined1 *)(lVar1 + 0x20) = 0;
      *(long *)(lVar1 + 0x10) = lVar1 + 0x18;
      *(long *)(param_2 + 0x20 + lVar2 * 8) = lVar1;
      if (((*(byte *)(param_2 + 9) & 0x20) != 0) && ((*(byte *)(lVar1 + 9) & 0x18) != 0)) break;
      lVar2 = lVar2 + 1;
      if ((int)(uint)*(byte *)(param_2 + 10) <= (int)lVar2) {
        return;
      }
    }
    lVar2 = lVar2 + 1;
    FUN_00409840(param_1,param_2,lVar1);
  } while ((int)lVar2 < (int)(uint)*(byte *)(param_2 + 10));
  return;
}



// ==================================================
// Function: FUN_00407380
// ==================================================

void FUN_00407380(long param_1,ulong param_2)

{
  long lVar1;
  ulong uVar2;
  long lVar3;
  long *plVar4;
  
  lVar1 = *(long *)(param_1 + 0x38);
  plVar4 = (long *)(param_1 + 0x38);
  if (lVar1 != 0) {
    uVar2 = *(ulong *)(lVar1 + 0x10);
    while (param_2 <= uVar2) {
      if (param_2 == uVar2) {
        return;
      }
      plVar4 = (long *)(lVar1 + 0x18);
      lVar1 = *(long *)(lVar1 + 0x18);
      if (lVar1 == 0) break;
      uVar2 = *(ulong *)(lVar1 + 0x10);
    }
  }
  lVar3 = FUN_004099b0(param_1,9,0x28);
  lVar1 = *plVar4;
  *(ulong *)(lVar3 + 0x10) = param_2;
  *(long *)(lVar3 + 0x18) = lVar1;
  *(long **)(lVar3 + 0x20) = plVar4;
  if (lVar1 != 0) {
    *(long *)(lVar1 + 0x20) = lVar3 + 0x18;
  }
  *plVar4 = lVar3;
  if (param_1 != *(long *)(param_1 + 0x50)) {
    return;
  }
  *(undefined8 *)(param_1 + 0x50) = *(undefined8 *)(*(long *)(param_1 + 0x18) + 0xf8);
  *(long *)(*(long *)(param_1 + 0x18) + 0xf8) = param_1;
  return;
}



// ==================================================
// Function: FUN_00407420
// ==================================================

void FUN_00407420(long param_1,long param_2)

{
  long lVar1;
  long lVar2;
  undefined1 *puVar3;
  
  if ((*(byte *)(param_2 + 8) != 1) && ((*(byte *)(param_2 + 8) & 0xf) != 0)) {
    lVar1 = FUN_0040e1e0(param_1,param_2,0x18);
    if ((*(byte *)(lVar1 + 8) & 0xf) != 0) {
      lVar1 = *(long *)(param_1 + 0x40);
      while( true ) {
        lVar2 = param_2 - lVar1 >> 4;
        if ((uint)lVar2 < 0x10000) break;
        *(undefined2 *)(lVar1 + 0xffffa) = 0;
        lVar1 = lVar1 + 0xffff0;
      }
      *(short *)(param_2 + 10) = (short)lVar2;
      *(long *)(param_1 + 0x40) = param_2;
      return;
    }
    puVar3 = (undefined1 *)
             FUN_00404930(param_1,*(long **)(param_1 + 0x20),
                          param_2 - **(long **)(param_1 + 0x20) >> 4,0);
    if (puVar3 == (undefined1 *)0x0) {
      puVar3 = &DAT_00422417;
    }
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"variable \'%s\' got a non-closable value",puVar3);
  }
  return;
}



// ==================================================
// Function: FUN_004074c0
// ==================================================

void FUN_004074c0(long param_1)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x18);
  **(long **)(param_1 + 0x20) = lVar1;
  if (lVar1 != 0) {
    *(undefined8 *)(lVar1 + 0x20) = *(undefined8 *)(param_1 + 0x20);
  }
  return;
}



// ==================================================
// Function: FUN_004074e0
// ==================================================

void FUN_004074e0(long param_1,long *param_2)

{
  byte bVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  
  while ((lVar4 = *(long *)(param_1 + 0x38), lVar4 != 0 &&
         (plVar2 = *(long **)(lVar4 + 0x10), param_2 <= plVar2))) {
    lVar3 = *(long *)(lVar4 + 0x18);
    **(long **)(lVar4 + 0x20) = lVar3;
    if (lVar3 != 0) {
      *(undefined8 *)(lVar3 + 0x20) = *(undefined8 *)(lVar4 + 0x20);
    }
    lVar3 = *plVar2;
    *(long *)(lVar4 + 0x18) = lVar3;
    bVar1 = *(byte *)(plVar2 + 1);
    *(long *)(lVar4 + 0x10) = lVar4 + 0x18;
    *(byte *)(lVar4 + 0x20) = bVar1;
    if ((*(byte *)(lVar4 + 9) & 0x18) == 0) {
      *(byte *)(lVar4 + 9) = *(byte *)(lVar4 + 9) | 0x20;
      if (((bVar1 & 0x40) != 0) && ((*(byte *)(lVar3 + 9) & 0x18) != 0)) {
        FUN_00409840(param_1);
      }
    }
  }
  return;
}



// ==================================================
// Function: FUN_00407560
// ==================================================

undefined8 * FUN_00407560(long param_1,undefined8 *param_2,char param_3,int param_4)

{
  undefined1 uVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  
  lVar2 = *(long *)(param_1 + 0x30);
  FUN_004074e0();
  puVar4 = *(undefined8 **)(param_1 + 0x40);
  if (param_2 <= puVar4) {
    do {
      if (param_3 == '\0') {
        puVar6 = puVar4 + 2;
        *(undefined8 **)(param_1 + 0x10) = puVar6;
        puVar3 = (undefined8 *)FUN_0040e1e0(param_1,puVar4,0x18);
        puVar4[2] = *puVar3;
        uVar1 = *(undefined1 *)(puVar3 + 1);
        puVar4[4] = *puVar4;
        *(undefined1 *)(puVar4 + 3) = uVar1;
        puVar3 = puVar4 + 6;
        *(undefined1 *)(puVar4 + 5) = *(undefined1 *)(puVar4 + 1);
      }
      else {
        puVar5 = (undefined8 *)0x0;
        if (param_3 != '\x06') {
          puVar5 = puVar4 + 2;
          FUN_004057b0(param_1,param_3,puVar5);
        }
        puVar6 = *(undefined8 **)(param_1 + 0x10);
        puVar3 = (undefined8 *)FUN_0040e1e0(param_1,puVar4,0x18);
        *puVar6 = *puVar3;
        *(undefined1 *)(puVar6 + 1) = *(undefined1 *)(puVar3 + 1);
        puVar6[2] = *puVar4;
        *(undefined1 *)(puVar6 + 3) = *(undefined1 *)(puVar4 + 1);
        if (puVar5 == (undefined8 *)0x0) {
          puVar3 = puVar6 + 4;
        }
        else {
          puVar3 = puVar6 + 6;
          puVar6[4] = *puVar5;
          *(undefined1 *)(puVar6 + 5) = *(undefined1 *)(puVar5 + 1);
        }
      }
      *(undefined8 **)(param_1 + 0x10) = puVar3;
      if (param_4 == 0) {
        FUN_00406d50(param_1,puVar6,0);
      }
      else {
        FUN_00406cb0();
      }
      for (puVar4 = (undefined8 *)
                    (*(long *)(param_1 + 0x40) +
                    (ulong)*(ushort *)(*(long *)(param_1 + 0x40) + 10) * -0x10);
          (*(undefined8 **)(param_1 + 0x30) < puVar4 && (*(short *)((long)puVar4 + 10) == 0));
          puVar4 = puVar4 + -0x1fffe) {
      }
      puVar3 = (undefined8 *)((long)*(undefined8 **)(param_1 + 0x30) + ((long)param_2 - lVar2));
      *(undefined8 **)(param_1 + 0x40) = puVar4;
    } while (puVar3 <= puVar4);
    return puVar3;
  }
  return param_2;
}



// ==================================================
// Function: FUN_004076f0
// ==================================================

void FUN_004076f0(undefined8 param_1)

{
  long lVar1;
  
  lVar1 = FUN_004099b0(param_1,10,0x80);
  *(undefined8 *)(lVar1 + 0x38) = 0;
  *(undefined8 *)(lVar1 + 0x48) = 0;
  *(undefined8 *)(lVar1 + 0x40) = 0;
  *(undefined8 *)(lVar1 + 0x58) = 0;
  *(undefined8 *)(lVar1 + 0x60) = 0;
  *(undefined8 *)(lVar1 + 0x50) = 0;
  *(undefined2 *)(lVar1 + 10) = 0;
  *(undefined1 *)(lVar1 + 0xc) = 0;
  *(undefined8 *)(lVar1 + 0x68) = 0;
  *(undefined8 *)(lVar1 + 0x10) = 0;
  *(undefined8 *)(lVar1 + 0x18) = 0;
  *(undefined8 *)(lVar1 + 0x20) = 0;
  *(undefined8 *)(lVar1 + 0x28) = 0;
  *(undefined4 *)(lVar1 + 0x30) = 0;
  *(undefined8 *)(lVar1 + 0x70) = 0;
  return;
}



// ==================================================
// Function: FUN_00407780
// ==================================================

long FUN_00407780(long param_1)

{
  long lVar1;
  
  lVar1 = ((ulong)*(uint *)(param_1 + 0x20) + 0x10 +
          ((ulong)*(uint *)(param_1 + 0x14) + (ulong)*(uint *)(param_1 + 0x24) +
          (ulong)*(uint *)(param_1 + 0x10)) * 2) * 8;
  if ((*(byte *)(param_1 + 0xb) & 4) == 0) {
    lVar1 = lVar1 + (ulong)*(uint *)(param_1 + 0x28) * 8 + (ulong)*(uint *)(param_1 + 0x18) * 4 +
                    (ulong)*(uint *)(param_1 + 0x1c);
  }
  return lVar1;
}



// ==================================================
// Function: FUN_004077c0
// ==================================================

void FUN_004077c0(undefined8 param_1,long param_2)

{
  if ((*(byte *)(param_2 + 0xb) & 4) == 0) {
    FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x40),(long)*(int *)(param_2 + 0x18) << 2);
    FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x58),(long)*(int *)(param_2 + 0x1c));
    FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x60),(long)*(int *)(param_2 + 0x28) << 3);
  }
  FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x48),(long)*(int *)(param_2 + 0x20) << 3);
  FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x38),(long)*(int *)(param_2 + 0x14) << 4);
  FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x68),(long)*(int *)(param_2 + 0x24) << 4);
  FUN_00409fe0(param_1,*(undefined8 *)(param_2 + 0x50),(long)*(int *)(param_2 + 0x10) << 4);
  FUN_00409fe0(param_1,param_2,0x80);
  return;
}



// ==================================================
// Function: FUN_00407880
// ==================================================

long FUN_00407880(long param_1,int param_2,int param_3)

{
  long *plVar1;
  long *plVar2;
  long lVar3;
  long *plVar4;
  
  if ((0 < *(int *)(param_1 + 0x24)) &&
     (plVar2 = *(long **)(param_1 + 0x68), (int)plVar2[1] <= param_3)) {
    plVar4 = plVar2;
    do {
      if (param_3 < *(int *)((long)plVar4 + 0xc)) {
        param_2 = param_2 + -1;
        if (param_2 == 0) {
          lVar3 = *plVar4;
          if (-1 < *(char *)(lVar3 + 0xb)) {
            return lVar3 + 0x18;
          }
          return *(long *)(lVar3 + 0x18);
        }
      }
    } while ((plVar2 + (ulong)(*(int *)(param_1 + 0x24) - 1) * 2 != plVar4) &&
            (plVar1 = plVar4 + 3, plVar4 = plVar4 + 2, (int)*plVar1 <= param_3));
  }
  return 0;
}



// ==================================================
// Function: FUN_004078e0
// ==================================================

void FUN_004078e0(long param_1,int param_2)

{
  long *plVar1;
  long *plVar2;
  long *plVar3;
  long *plVar4;
  long *plVar5;
  
  plVar4 = *(long **)(param_1 + 0xb0);
  if (*(long **)(param_1 + 0xb0) == (long *)0x0) {
    plVar3 = (long *)(param_1 + 0xb0);
  }
  else {
    do {
      plVar3 = plVar4;
      plVar4 = (long *)*plVar3;
    } while ((long *)*plVar3 != (long *)0x0);
  }
  plVar4 = *(long **)(param_1 + 0xe8);
  plVar1 = *(long **)(param_1 + 0x80);
  plVar2 = (long *)(param_1 + 0x80);
  while (plVar5 = plVar2, plVar2 = plVar1, plVar4 != plVar2) {
    plVar1 = (long *)*plVar2;
    if ((*(byte *)((long)plVar2 + 9) & 0x18) != 0 || param_2 != 0) {
      if (*(long **)(param_1 + 0xe0) == plVar2) {
        *(long **)(param_1 + 0xe0) = plVar1;
      }
      *plVar5 = (long)plVar1;
      *plVar2 = *plVar3;
      *plVar3 = (long)plVar2;
      plVar4 = *(long **)(param_1 + 0xe8);
      plVar1 = (long *)*plVar5;
      plVar3 = plVar2;
      plVar2 = plVar5;
    }
  }
  return;
}



// ==================================================
// Function: FUN_00407990
// ==================================================

void FUN_00407990(long *param_1)

{
  long lVar1;
  byte bVar2;
  long *plVar3;
  
  lVar1 = *param_1;
joined_r0x00407999:
  do {
    while( true ) {
      if (lVar1 == 0) {
        return;
      }
      switch(*(char *)(lVar1 + 8)) {
      case '\x05':
        plVar3 = (long *)(lVar1 + 0x28);
        break;
      case '\x06':
      case '&':
        plVar3 = (long *)(lVar1 + 0x10);
        break;
      case '\a':
        plVar3 = (long *)(lVar1 + 0x20);
        break;
      case '\b':
        plVar3 = (long *)(lVar1 + 0x48);
        break;
      default:
        plVar3 = (long *)0x0;
        break;
      case '\n':
        plVar3 = (long *)(lVar1 + 0x78);
      }
      bVar2 = *(byte *)(lVar1 + 9);
      if ((bVar2 & 0x18) == 0) break;
LAB_004079ee:
      lVar1 = *plVar3;
      *param_1 = lVar1;
    }
    if ((bVar2 & 7) != 5) {
      if (*(char *)(lVar1 + 8) != '\b') {
        if ((bVar2 & 7) == 6) {
          bVar2 = bVar2 & 0xf8 | 4;
        }
        *(byte *)(lVar1 + 9) = bVar2 | 0x20;
        goto LAB_004079ee;
      }
      lVar1 = *plVar3;
      param_1 = plVar3;
      goto joined_r0x00407999;
    }
    *(byte *)(lVar1 + 9) = bVar2 & 0xf8 | 0x26;
    lVar1 = *plVar3;
    param_1 = plVar3;
  } while( true );
}



// ==================================================
// Function: FUN_00407a80
// ==================================================

long FUN_00407a80(long param_1)

{
  long lVar1;
  
  switch(*(undefined1 *)(param_1 + 8)) {
  case 4:
    return (ulong)((int)*(char *)(param_1 + 0xb) + 1) + 0x18;
  case 5:
    lVar1 = FUN_0040d4e0();
    return lVar1;
  case 6:
    return (ulong)*(byte *)(param_1 + 10) * 8 + 0x20;
  case 7:
    break;
  case 8:
    lVar1 = FUN_0040b6d0();
    return lVar1;
  case 9:
    return 0x28;
  case 10:
    lVar1 = FUN_00407780();
    return lVar1;
  default:
    return 0;
  case 0x14:
    lVar1 = FUN_0040c310(*(undefined8 *)(param_1 + 0x10),(int)*(char *)(param_1 + 0xb));
    return lVar1;
  case 0x26:
    return ((ulong)*(byte *)(param_1 + 10) + 2) * 0x10;
  }
  lVar1 = 0x20;
  if (*(ushort *)(param_1 + 10) != 0) {
    lVar1 = (ulong)*(ushort *)(param_1 + 10) * 0x10 + 0x28;
  }
  return lVar1 + *(long *)(param_1 + 0x10);
}



// ==================================================
// Function: FUN_00407b30
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00407b30(long param_1,long param_2)

{
  long *plVar1;
  code *pcVar2;
  byte bVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  
LAB_00407b3c:
  lVar4 = FUN_00407a80(param_2);
  *(long *)(param_1 + 0x20) = *(long *)(param_1 + 0x20) + lVar4;
  switch(*(undefined1 *)(param_2 + 8)) {
  case 4:
  case 0x14:
switchD_00407b56_caseD_4:
    *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199 | 0x20;
    return;
  case 5:
  case 6:
  case 8:
  case 10:
  case 0x26:
    uVar5 = *(undefined8 *)(param_1 + 0x88);
    switch(*(undefined1 *)(param_2 + 8)) {
    case 5:
      puVar6 = (undefined8 *)(param_2 + 0x28);
      break;
    case 6:
    case 0x26:
      puVar6 = (undefined8 *)(param_2 + 0x10);
      break;
    case 7:
      goto switchD_00407bd6_caseD_7;
    case 8:
      puVar6 = (undefined8 *)(param_2 + 0x48);
      break;
    default:
                    /* WARNING: Does not return */
      pcVar2 = (code *)invalidInstructionException();
      _DAT_00000000 = uVar5;
      (*pcVar2)();
    case 10:
      puVar6 = (undefined8 *)(param_2 + 0x78);
    }
    break;
  case 7:
    if (*(short *)(param_2 + 10) == 0) {
      if ((*(long *)(param_2 + 0x18) != 0) &&
         ((*(byte *)(*(long *)(param_2 + 0x18) + 9) & 0x18) != 0)) {
        FUN_00407b30(param_1);
      }
      goto switchD_00407b56_caseD_4;
    }
    uVar5 = *(undefined8 *)(param_1 + 0x88);
switchD_00407bd6_caseD_7:
    puVar6 = (undefined8 *)(param_2 + 0x20);
    break;
  case 9:
    goto switchD_00407b56_caseD_9;
  default:
    return;
  }
  *puVar6 = uVar5;
  *(long *)(param_1 + 0x88) = param_2;
  *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199;
  return;
switchD_00407b56_caseD_9:
  plVar1 = *(long **)(param_2 + 0x10);
  bVar3 = *(byte *)(param_2 + 9) & 199;
  if (plVar1 == (long *)(param_2 + 0x18)) {
    bVar3 = bVar3 | 0x20;
  }
  *(byte *)(param_2 + 9) = bVar3;
  if ((*(byte *)(plVar1 + 1) & 0x40) == 0) {
    return;
  }
  param_2 = *plVar1;
  if ((*(byte *)(param_2 + 9) & 0x18) == 0) {
    return;
  }
  goto LAB_00407b3c;
}



// ==================================================
// Function: FUN_00407c70
// ==================================================

void FUN_00407c70(long param_1)

{
  long *plVar1;
  
  plVar1 = (long *)(param_1 + 0x1d8);
  do {
    while ((*plVar1 != 0 && ((*(byte *)(*plVar1 + 9) & 0x18) != 0))) {
      plVar1 = plVar1 + 1;
      FUN_00407b30(param_1);
      if (plVar1 == (long *)(param_1 + 0x220)) {
        return;
      }
    }
    plVar1 = plVar1 + 1;
  } while (plVar1 != (long *)(param_1 + 0x220));
  return;
}



// ==================================================
// Function: FUN_00407cc0
// ==================================================

void FUN_00407cc0(long param_1)

{
  long *plVar1;
  
  plVar1 = *(long **)(param_1 + 0xb0);
  do {
    if (plVar1 == (long *)0x0) {
      return;
    }
    while ((*(byte *)((long)plVar1 + 9) & 0x18) == 0) {
      plVar1 = (long *)*plVar1;
      if (plVar1 == (long *)0x0) {
        return;
      }
    }
    FUN_00407b30(param_1,plVar1);
    plVar1 = (long *)*plVar1;
  } while( true );
}



// ==================================================
// Function: FUN_00407d10
// ==================================================

void FUN_00407d10(undefined8 param_1,long *param_2,long *param_3)

{
  byte bVar1;
  
  if (param_2 == param_3) {
    return;
  }
  do {
    while ((bVar1 = *(byte *)((long)param_2 + 9), (bVar1 & 7) == 3 &&
           (*(byte *)((long)param_2 + 9) = bVar1 & 0xf8 | 4, (bVar1 & 0x20) != 0))) {
      FUN_00407b30(param_1,param_2);
      param_2 = (long *)*param_2;
      if (param_3 == param_2) {
        return;
      }
    }
    param_2 = (long *)*param_2;
  } while (param_3 != param_2);
  return;
}



// ==================================================
// Function: FUN_00407d70
// ==================================================

void FUN_00407d70(undefined8 param_1,long param_2)

{
  char cVar1;
  long lVar2;
  
  switch(*(undefined1 *)(param_2 + 8)) {
  case 4:
    FUN_0040c380();
    lVar2 = (ulong)((int)*(char *)(param_2 + 0xb) + 1) + 0x18;
    break;
  case 5:
    FUN_0040d520();
    return;
  case 6:
    lVar2 = (ulong)*(byte *)(param_2 + 10) * 8 + 0x20;
    break;
  case 7:
    lVar2 = 0x20;
    if (*(ushort *)(param_2 + 10) != 0) {
      lVar2 = (ulong)*(ushort *)(param_2 + 10) * 0x10 + 0x28;
    }
    lVar2 = lVar2 + *(long *)(param_2 + 0x10);
    break;
  case 8:
    FUN_0040b840();
    return;
  case 9:
    if (*(long *)(param_2 + 0x10) != param_2 + 0x18) {
      FUN_004074c0(param_2);
    }
    lVar2 = 0x28;
    break;
  case 10:
    FUN_004077c0();
    return;
  case 0xb:
  case 0xc:
  case 0xd:
  case 0xe:
  case 0xf:
  case 0x10:
  case 0x11:
  case 0x12:
  case 0x13:
  case 0x15:
  case 0x16:
  case 0x17:
  case 0x18:
  case 0x19:
  case 0x1a:
  case 0x1b:
  case 0x1c:
  case 0x1d:
  case 0x1e:
  case 0x1f:
  case 0x20:
  case 0x21:
  case 0x22:
  case 0x23:
  case 0x24:
  case 0x25:
    return;
  case 0x14:
    cVar1 = *(char *)(param_2 + 0xb);
    lVar2 = *(long *)(param_2 + 0x10);
    if (cVar1 == -3) {
      (**(code **)(param_2 + 0x20))
                (*(undefined8 *)(param_2 + 0x28),*(undefined8 *)(param_2 + 0x18),lVar2 + 1,0);
      cVar1 = *(char *)(param_2 + 0xb);
      lVar2 = *(long *)(param_2 + 0x10);
    }
    lVar2 = FUN_0040c310(lVar2,(int)cVar1);
    break;
  case 0x26:
    lVar2 = ((ulong)*(byte *)(param_2 + 10) + 2) * 0x10;
    break;
  default:
    return;
  }
  FUN_00409fe0(param_1,param_2,lVar2);
  return;
}



// ==================================================
// Function: FUN_00407ea0
// ==================================================

undefined8 * FUN_00407ea0(long param_1,undefined8 *param_2,long param_3)

{
  byte bVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  
  puVar2 = (undefined8 *)*param_2;
  bVar1 = *(byte *)(*(long *)(param_1 + 0x18) + 0x6a);
  do {
    if (puVar2 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    while( true ) {
      puVar3 = puVar2;
      param_3 = param_3 + -1;
      if (param_3 == -1) {
        return param_2;
      }
      puVar2 = (undefined8 *)*puVar3;
      if (((bVar1 ^ 0x18) & *(byte *)((long)puVar3 + 9)) != 0) break;
      *(byte *)((long)puVar3 + 9) = *(byte *)((long)puVar3 + 9) & 0xc0 | bVar1 & 0x18;
      param_2 = puVar3;
      if (puVar2 == (undefined8 *)0x0) {
        return (undefined8 *)0x0;
      }
    }
    *param_2 = puVar2;
    FUN_00407d70(param_1);
    puVar2 = (undefined8 *)*param_2;
  } while( true );
}



// ==================================================
// Function: FUN_00407f30
// ==================================================

void FUN_00407f30(long param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *(long *)(param_1 + 0x18);
  *(undefined1 *)(lVar1 + 0x6b) = 3;
  lVar2 = lVar1 + 0x70;
  do {
    lVar2 = FUN_00407ea0(param_1,lVar2,1);
  } while (lVar1 + 0x70 == lVar2);
  *(long *)(lVar1 + 0x78) = lVar2;
  return;
}



// ==================================================
// Function: FUN_00407f70
// ==================================================

void FUN_00407f70(long param_1,undefined8 *param_2)

{
  byte bVar1;
  long lVar2;
  undefined8 *puVar3;
  
  lVar2 = *(long *)(param_1 + 0x18);
LAB_00407f80:
  do {
    puVar3 = (undefined8 *)*param_2;
    while( true ) {
      if (puVar3 == (undefined8 *)0x0) {
        return;
      }
      bVar1 = *(byte *)((long)puVar3 + 9);
      if ((bVar1 & 0x18) != 0) {
        *param_2 = *puVar3;
        FUN_00407d70(param_1);
        goto LAB_00407f80;
      }
      *(byte *)((long)puVar3 + 9) = bVar1 & 0xf8 | 4;
      param_2 = puVar3;
      if (*(char *)(puVar3 + 1) == '\b') {
        puVar3[9] = *(undefined8 *)(lVar2 + 0x90);
        *(undefined8 **)(lVar2 + 0x90) = puVar3;
        *(byte *)((long)puVar3 + 9) = *(byte *)((long)puVar3 + 9) & 199;
        goto LAB_00407f80;
      }
      if ((*(char *)(puVar3 + 1) == '\t') && ((undefined8 *)puVar3[2] != puVar3 + 3)) break;
      *(byte *)((long)puVar3 + 9) = bVar1 & 0xf8 | 0x24;
      puVar3 = (undefined8 *)*puVar3;
    }
    *(byte *)((long)puVar3 + 9) = bVar1 & 0xc0 | 4;
  } while( true );
}



// ==================================================
// Function: FUN_00408010
// ==================================================

long * FUN_00408010(undefined8 param_1,long param_2,long *param_3,long *param_4,long *param_5,
                   long *param_6)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  long *plVar7;
  
  lVar6 = 0;
  bVar1 = *(byte *)(param_2 + 0x6a);
  while (plVar4 = (long *)*param_3, plVar7 = param_3, (long *)*param_3 != param_4) {
    while (param_3 = plVar4, bVar2 = *(byte *)((long)param_3 + 9), (bVar2 & 0x18) == 0) {
      if ((bVar2 & 7) == 0) {
        *(byte *)((long)param_3 + 9) = bVar2 & 0xc0 | bVar1 & 0x18 | 1;
      }
      else {
        bVar3 = (&DAT_00423108)[bVar2 & 7];
        *(byte *)((long)param_3 + 9) = bVar2 & 0xf8 | bVar3;
        if ((bVar3 & 7) == 3) {
          lVar5 = FUN_00407a80(param_3);
          lVar6 = lVar6 + lVar5;
          if (*param_5 == 0) {
            *param_5 = (long)param_3;
          }
        }
      }
      plVar4 = (long *)*param_3;
      plVar7 = param_3;
      if ((long *)*param_3 == param_4) goto LAB_0040806f;
    }
    *plVar7 = *param_3;
    FUN_00407d70(param_1);
    param_3 = plVar7;
  }
LAB_0040806f:
  *param_6 = *param_6 + lVar6;
  return param_3;
}



// ==================================================
// Function: FUN_004080f0
// ==================================================

void FUN_004080f0(undefined8 param_1,long param_2,undefined1 param_3)

{
  undefined8 uVar1;
  
  *(undefined1 *)(param_2 + 0x6c) = param_3;
  *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_2 + 0x20);
  *(undefined8 *)(param_2 + 0xc0) = 0;
  *(undefined8 *)(param_2 + 200) = 0;
  *(undefined8 *)(param_2 + 0xd0) = 0;
  *(undefined8 *)(param_2 + 0xe0) = 0;
  *(undefined8 *)(param_2 + 0xe8) = 0;
  *(undefined8 *)(param_2 + 0xf0) = 0;
  FUN_00407f30();
  uVar1 = FUN_0040a580(*(undefined1 *)(param_2 + 0x69),100);
  FUN_0040b5d0(param_2,uVar1);
  return;
}



// ==================================================
// Function: FUN_00408160
// ==================================================

void FUN_00408160(long param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_0040a580(*(undefined1 *)(param_1 + 100),*(undefined8 *)(param_1 + 0x28));
  FUN_0040b5d0(param_1,uVar1);
  return;
}



// ==================================================
// Function: FUN_00408180
// ==================================================

void FUN_00408180(long param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = FUN_0040a580(*(undefined1 *)(param_1 + 0x67),*(undefined8 *)(param_1 + 0x20));
  lVar2 = (lVar1 - *(long *)(param_1 + 0x10)) + *(long *)(param_1 + 0x18);
  lVar1 = 0;
  if (-1 < lVar2) {
    lVar1 = lVar2;
  }
  FUN_0040b5d0(param_1,lVar1);
  return;
}



// ==================================================
// Function: FUN_004081b0
// ==================================================

void FUN_004081b0(long param_1)

{
  uint *puVar1;
  byte bVar2;
  undefined1 uVar3;
  long lVar4;
  undefined8 *puVar5;
  long lVar6;
  char cVar7;
  undefined8 *puVar8;
  undefined8 *local_38;
  byte local_30;
  
  lVar4 = *(long *)(param_1 + 0x18);
  local_38 = *(undefined8 **)(lVar4 + 0xb0);
  *(undefined8 *)(lVar4 + 0xb0) = *local_38;
  *local_38 = *(undefined8 *)(lVar4 + 0x70);
  *(undefined8 **)(lVar4 + 0x70) = local_38;
  bVar2 = *(byte *)((long)local_38 + 9);
  *(byte *)((long)local_38 + 9) = bVar2 & 0xbf;
  if ((byte)(*(char *)(lVar4 + 0x6b) - 3U) < 4) {
    *(byte *)((long)local_38 + 9) = bVar2 & 0x87 | *(byte *)(lVar4 + 0x6a) & 0x18;
  }
  else if ((bVar2 & 7) == 3) {
    *(undefined8 **)(lVar4 + 0xd8) = local_38;
  }
  local_30 = *(byte *)(local_38 + 1) | 0x40;
  puVar8 = (undefined8 *)FUN_0040e1e0(param_1,&local_38,2);
  if ((*(byte *)(puVar8 + 1) & 0xf) != 0) {
    bVar2 = *(byte *)(lVar4 + 0x6e);
    uVar3 = *(undefined1 *)(param_1 + 10);
    *(byte *)(lVar4 + 0x6e) = bVar2 | 2;
    puVar5 = *(undefined8 **)(param_1 + 0x10);
    *(undefined1 *)(param_1 + 10) = 0;
    *puVar5 = *puVar8;
    *(undefined1 *)(puVar5 + 1) = *(undefined1 *)(puVar8 + 1);
    *(undefined8 **)(param_1 + 0x10) = puVar5 + 4;
    puVar5[2] = local_38;
    *(byte *)(puVar5 + 3) = local_30;
    lVar6 = *(long *)(param_1 + 0x30);
    puVar1 = (uint *)(*(long *)(param_1 + 0x20) + 0x3c);
    *puVar1 = *puVar1 | 0x1000000;
    cVar7 = FUN_004070b0(param_1,FUN_004082f0,0,(long)puVar5 - lVar6,0);
    puVar1 = (uint *)(*(long *)(param_1 + 0x20) + 0x3c);
    *puVar1 = *puVar1 & 0xfeffffff;
    *(undefined1 *)(param_1 + 10) = uVar3;
    *(byte *)(lVar4 + 0x6e) = bVar2;
    if (cVar7 != '\0') {
      FUN_0040bcd0(param_1,&DAT_00422238);
      *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x10;
    }
  }
  return;
}



// ==================================================
// Function: FUN_004082f0
// ==================================================

void FUN_004082f0(long param_1)

{
  FUN_00406d50(param_1,*(long *)(param_1 + 0x10) + -0x20,0);
  return;
}



// ==================================================
// Function: FUN_00408300
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00408300(long param_1,long param_2)

{
  code *pcVar1;
  undefined8 *puVar2;
  byte bVar3;
  
  bVar3 = *(byte *)(param_2 + 9) & 7;
  if (bVar3 == 5) {
    switch(*(undefined1 *)(param_2 + 8)) {
    case 5:
      puVar2 = (undefined8 *)(param_2 + 0x28);
      break;
    case 6:
    case 0x26:
      puVar2 = (undefined8 *)(param_2 + 0x10);
      break;
    case 7:
      puVar2 = (undefined8 *)(param_2 + 0x20);
      break;
    case 8:
      puVar2 = (undefined8 *)(param_2 + 0x48);
      break;
    default:
                    /* WARNING: Does not return */
      pcVar1 = (code *)invalidInstructionException();
      _DAT_00000000 = *(undefined8 *)(param_1 + 0x90);
      (*pcVar1)();
    case 10:
      puVar2 = (undefined8 *)(param_2 + 0x78);
    }
    *puVar2 = *(undefined8 *)(param_1 + 0x90);
    *(long *)(param_1 + 0x90) = param_2;
    *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199;
    return;
  }
  if (bVar3 != 6) {
    return;
  }
  *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 0xf8 | 4;
  return;
}



// ==================================================
// Function: FUN_004083a0
// ==================================================

undefined8 FUN_004083a0(undefined8 param_1,int param_2,long *param_3)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  
  if (param_2 == 0) {
    return 0;
  }
  uVar2 = 0;
  lVar3 = 4;
  do {
    if ((((*(byte *)(*param_3 + lVar3) & 0x40) != 0) &&
        (lVar1 = *(long *)(*param_3 + 0x18 + lVar3 * -8), lVar1 != 0)) &&
       ((*(byte *)(lVar1 + 9) & 0x18) != 0)) {
      FUN_00407b30(param_1);
      uVar2 = 1;
    }
    lVar3 = lVar3 + 1;
  } while ((ulong)(param_2 - 1) + 5 != lVar3);
  return uVar2;
}



// ==================================================
// Function: FUN_00408420
// ==================================================

undefined8 FUN_00408420(undefined8 param_1,long param_2)

{
  if ((*(byte *)(param_2 + 9) & 0x18) == 0) {
    return 0;
  }
  FUN_00407b30();
  return 0;
}



// ==================================================
// Function: FUN_00408440
// ==================================================

void FUN_00408440(undefined8 param_1,long param_2)

{
  ulong uVar1;
  long lVar2;
  uint uVar3;
  ulong uVar4;
  
  if (param_2 == 0) {
    return;
  }
  do {
    uVar4 = *(ulong *)(param_2 + 0x18);
    uVar1 = uVar4 + (ulong)(uint)(1 << (*(byte *)(param_2 + 0xb) & 0x1f)) * 0x18;
joined_r0x00408479:
    if (uVar4 < uVar1) {
      do {
        if (((*(byte *)(uVar4 + 9) & 0x40) == 0) || (lVar2 = *(long *)(uVar4 + 0x10), lVar2 == 0)) {
LAB_004084bc:
          if ((*(byte *)(uVar4 + 8) & 0xf) != 0) goto code_r0x004084c2;
        }
        else {
          if ((*(byte *)(lVar2 + 8) & 0xf) == 4) {
            uVar3 = FUN_00408420(param_1);
          }
          else {
            uVar3 = *(byte *)(lVar2 + 9) & 0x18;
          }
          if (uVar3 == 0) goto LAB_004084bc;
          *(undefined1 *)(uVar4 + 8) = 0x10;
        }
        if ((*(byte *)(uVar4 + 9) & 0x40) != 0) {
          *(undefined1 *)(uVar4 + 9) = 0xb;
        }
        uVar4 = uVar4 + 0x18;
        if (uVar1 <= uVar4) break;
      } while( true );
    }
    param_2 = *(long *)(param_2 + 0x28);
    if (param_2 == 0) {
      return;
    }
  } while( true );
code_r0x004084c2:
  uVar4 = uVar4 + 0x18;
  goto joined_r0x00408479;
}



// ==================================================
// Function: FUN_004084f0
// ==================================================

void FUN_004084f0(undefined8 param_1,long param_2,long param_3)

{
  long *plVar1;
  int iVar2;
  long lVar3;
  byte bVar4;
  uint uVar5;
  long lVar6;
  long *plVar7;
  
  do {
    if (param_2 == param_3) {
      return;
    }
    plVar7 = *(long **)(param_2 + 0x18);
    plVar1 = plVar7 + (ulong)(uint)(1 << (*(byte *)(param_2 + 0xb) & 0x1f)) * 3;
    iVar2 = *(int *)(param_2 + 0xc);
    if (iVar2 != 0) {
      lVar6 = 4;
      do {
        if (((*(byte *)(*(long *)(param_2 + 0x10) + lVar6) & 0x40) != 0) &&
           (lVar3 = *(long *)(*(long *)(param_2 + 0x10) + 0x18 + lVar6 * -8), lVar3 != 0)) {
          if ((*(byte *)(lVar3 + 8) & 0xf) == 4) {
            uVar5 = FUN_00408420(param_1);
          }
          else {
            uVar5 = *(byte *)(lVar3 + 9) & 0x18;
          }
          if (uVar5 != 0) {
            *(undefined1 *)(*(long *)(param_2 + 0x10) + lVar6) = 0x10;
          }
        }
        lVar6 = lVar6 + 1;
      } while (lVar6 != (ulong)(iVar2 - 1) + 5);
      plVar7 = *(long **)(param_2 + 0x18);
    }
    for (; plVar7 < plVar1; plVar7 = plVar7 + 3) {
      bVar4 = *(byte *)(plVar7 + 1);
      if (((bVar4 & 0x40) == 0) || (lVar6 = *plVar7, lVar6 == 0)) {
LAB_004085e1:
        if ((bVar4 & 0xf) == 0) goto LAB_004085a4;
      }
      else {
        if ((*(byte *)(lVar6 + 8) & 0xf) == 4) {
          uVar5 = FUN_00408420(param_1);
        }
        else {
          uVar5 = *(byte *)(lVar6 + 9) & 0x18;
        }
        if (uVar5 == 0) {
          bVar4 = *(byte *)(plVar7 + 1);
          goto LAB_004085e1;
        }
        *(undefined1 *)(plVar7 + 1) = 0x10;
LAB_004085a4:
        if ((*(byte *)((long)plVar7 + 9) & 0x40) != 0) {
          *(undefined1 *)((long)plVar7 + 9) = 0xb;
        }
      }
    }
    param_2 = *(long *)(param_2 + 0x28);
  } while( true );
}



// ==================================================
// Function: FUN_00408630
// ==================================================

undefined4 FUN_00408630(long param_1,long param_2,int param_3)

{
  long lVar1;
  bool bVar2;
  bool bVar3;
  byte bVar4;
  undefined4 uVar5;
  uint uVar6;
  byte bVar7;
  long *plVar8;
  int iVar9;
  uint uVar10;
  long lVar11;
  
  iVar9 = 1 << (*(byte *)(param_2 + 0xb) & 0x1f);
  uVar5 = FUN_004083a0(param_1,*(undefined4 *)(param_2 + 0xc),param_2 + 0x10);
  if (iVar9 == 0) {
    if (*(char *)(param_1 + 0x6b) != '\0') goto LAB_00408813;
  }
  else {
    uVar10 = iVar9 - 1;
    lVar11 = 0;
    bVar2 = false;
    bVar3 = false;
    do {
      while( true ) {
        lVar1 = lVar11;
        if (param_3 != 0) {
          lVar1 = (ulong)uVar10 * 0x18;
        }
        plVar8 = (long *)(*(long *)(param_2 + 0x18) + lVar1);
        bVar7 = *(byte *)(plVar8 + 1);
        bVar4 = *(byte *)((long)plVar8 + 9) & 0x40;
        if ((bVar7 & 0xf) != 0) break;
        if (bVar4 != 0) {
          *(undefined1 *)((long)plVar8 + 9) = 0xb;
        }
LAB_00408688:
        uVar10 = uVar10 - 1;
        lVar11 = lVar11 + 0x18;
        if (uVar10 == 0xffffffff) goto LAB_00408710;
      }
      if ((bVar4 == 0) || (lVar1 = plVar8[2], lVar1 == 0)) {
        bVar7 = bVar7 & 0x40;
LAB_0040874b:
        if ((bVar7 != 0) && ((*(byte *)(*plVar8 + 9) & 0x18) != 0)) {
          FUN_00407b30(param_1);
          uVar5 = 1;
        }
        goto LAB_00408688;
      }
      if ((*(byte *)(lVar1 + 8) & 0xf) == 4) {
        uVar6 = FUN_00408420(param_1);
        bVar7 = *(byte *)(plVar8 + 1);
      }
      else {
        uVar6 = *(byte *)(lVar1 + 9) & 0x18;
      }
      bVar7 = bVar7 & 0x40;
      if (uVar6 == 0) goto LAB_0040874b;
      bVar3 = true;
      if (bVar7 == 0) goto LAB_00408688;
      if ((*(byte *)(*plVar8 + 9) & 0x18) != 0) {
        bVar2 = true;
      }
      uVar10 = uVar10 - 1;
      lVar11 = lVar11 + 0x18;
    } while (uVar10 != 0xffffffff);
LAB_00408710:
    if (*(char *)(param_1 + 0x6b) != '\0') {
      if (bVar2) {
        *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_1 + 0xa0);
        *(long *)(param_1 + 0xa0) = param_2;
        *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199;
        return uVar5;
      }
      if (bVar3) {
        *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_1 + 0xa8);
        *(long *)(param_1 + 0xa8) = param_2;
        *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199;
        return uVar5;
      }
LAB_00408813:
      FUN_00408300(param_1,param_2);
      return uVar5;
    }
  }
  *(undefined8 *)(param_2 + 0x28) = *(undefined8 *)(param_1 + 0x90);
  *(long *)(param_1 + 0x90) = param_2;
  *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199;
  return uVar5;
}



// ==================================================
// Function: FUN_00408830
// ==================================================

ulong FUN_00408830(long param_1)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  long *plVar7;
  ulong uVar8;
  char *pcVar9;
  int iVar10;
  byte bVar11;
  ulong uVar12;
  long lVar13;
  char *pcVar14;
  long *plVar15;
  bool bVar16;
  
  lVar1 = *(long *)(param_1 + 0x88);
  *(byte *)(lVar1 + 9) = *(byte *)(lVar1 + 9) | 0x20;
  switch(*(undefined1 *)(lVar1 + 8)) {
  case 5:
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(lVar1 + 0x28);
    lVar13 = *(long *)(lVar1 + 0x20);
    if (lVar13 == 0) {
LAB_004089e8:
      bVar5 = *(byte *)(lVar1 + 0xb);
      lVar13 = *(long *)(lVar1 + 0x18);
      FUN_004083a0(param_1,*(undefined4 *)(lVar1 + 0xc),lVar1 + 0x10);
      for (plVar7 = *(long **)(lVar1 + 0x18);
          plVar7 < (long *)(lVar13 + (ulong)(uint)(1 << (bVar5 & 0x1f)) * 0x18); plVar7 = plVar7 + 3
          ) {
        bVar11 = *(byte *)(plVar7 + 1);
        bVar4 = *(byte *)((long)plVar7 + 9) & 0x40;
        if ((bVar11 & 0xf) == 0) {
          if (bVar4 != 0) {
            *(undefined1 *)((long)plVar7 + 9) = 0xb;
          }
        }
        else {
          if ((bVar4 != 0) && ((*(byte *)(plVar7[2] + 9) & 0x18) != 0)) {
            FUN_00407b30(param_1);
            bVar11 = *(byte *)(plVar7 + 1);
          }
          if (((bVar11 & 0x40) != 0) && ((*(byte *)(*plVar7 + 9) & 0x18) != 0)) {
            FUN_00407b30(param_1);
          }
        }
      }
    }
    else {
      if ((*(byte *)(lVar13 + 9) & 0x18) != 0) {
        FUN_00407b30(param_1,lVar13);
        lVar13 = *(long *)(lVar1 + 0x20);
        if (lVar13 == 0) goto LAB_004089e8;
      }
      if ((((*(byte *)(lVar13 + 10) & 8) != 0) ||
          (plVar7 = (long *)FUN_0040e1a0(lVar13,3,*(undefined8 *)(param_1 + 0x128)),
          plVar7 == (long *)0x0)) || ((*(byte *)(plVar7 + 1) & 0xf) != 4)) goto LAB_004089e8;
      lVar13 = *plVar7;
      if (*(char *)(lVar13 + 0xb) < '\0') {
        pcVar14 = *(char **)(lVar13 + 0x18);
      }
      else {
        pcVar14 = (char *)(lVar13 + 0x18);
      }
      pcVar9 = strchr(pcVar14,0x6b);
      pcVar14 = strchr(pcVar14,0x76);
      bVar5 = pcVar14 != (char *)0x0 | (pcVar9 != (char *)0x0) * '\x02';
      if (bVar5 == 2) {
        FUN_00408630(param_1,lVar1,0);
        goto LAB_00408a2b;
      }
      if (bVar5 == 3) {
        if (*(char *)(param_1 + 0x6b) != '\0') {
          *(undefined8 *)(lVar1 + 0x28) = *(undefined8 *)(param_1 + 0xa8);
          *(long *)(param_1 + 0xa8) = lVar1;
          *(byte *)(lVar1 + 9) = *(byte *)(lVar1 + 9) & 199;
          goto LAB_00408a2b;
        }
LAB_00408f30:
        *(undefined8 *)(lVar1 + 0x28) = *(undefined8 *)(param_1 + 0x90);
        *(long *)(param_1 + 0x90) = lVar1;
        *(byte *)(lVar1 + 9) = *(byte *)(lVar1 + 9) & 199;
        goto LAB_00408a2b;
      }
      if (bVar5 != 1) goto LAB_004089e8;
      plVar15 = *(long **)(lVar1 + 0x18);
      bVar16 = *(int *)(lVar1 + 0xc) != 0;
      plVar7 = plVar15 + (ulong)(uint)(1 << (*(byte *)(lVar1 + 0xb) & 0x1f)) * 3;
      for (; plVar15 < plVar7; plVar15 = plVar15 + 3) {
        bVar5 = *(byte *)((long)plVar15 + 9) & 0x40;
        if ((*(byte *)(plVar15 + 1) & 0xf) == 0) {
          if (bVar5 != 0) {
            *(undefined1 *)((long)plVar15 + 9) = 0xb;
          }
        }
        else {
          if ((bVar5 != 0) && ((*(byte *)(plVar15[2] + 9) & 0x18) != 0)) {
            FUN_00407b30(param_1);
          }
          if (((!bVar16) && ((*(byte *)(plVar15 + 1) & 0x40) != 0)) &&
             (lVar13 = *plVar15, lVar13 != 0)) {
            if ((*(byte *)(lVar13 + 8) & 0xf) == 4) {
              uVar6 = FUN_00408420(param_1);
            }
            else {
              uVar6 = *(byte *)(lVar13 + 9) & 0x18;
            }
            bVar16 = uVar6 != 0;
          }
        }
      }
      if (*(char *)(param_1 + 0x6b) == '\0') goto LAB_00408f30;
      if (bVar16) {
        *(undefined8 *)(lVar1 + 0x28) = *(undefined8 *)(param_1 + 0x98);
        *(long *)(param_1 + 0x98) = lVar1;
        *(byte *)(lVar1 + 9) = *(byte *)(lVar1 + 9) & 199;
        goto LAB_00408a2b;
      }
    }
    FUN_00408300(param_1,lVar1);
LAB_00408a2b:
    return (ulong)(uint)(*(int *)(lVar1 + 0xc) + 1 + (2 << (*(byte *)(lVar1 + 0xb) & 0x1f)));
  case 6:
    lVar13 = *(long *)(lVar1 + 0x18);
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(lVar1 + 0x10);
    if ((lVar13 != 0) && ((*(byte *)(lVar13 + 9) & 0x18) != 0)) {
      FUN_00407b30();
    }
    lVar13 = 0;
    if (*(char *)(lVar1 + 10) != '\0') {
      do {
        while ((lVar2 = *(long *)(lVar1 + 0x20 + lVar13 * 8), lVar2 == 0 ||
               ((*(byte *)(lVar2 + 9) & 0x18) == 0))) {
          uVar6 = (uint)*(byte *)(lVar1 + 10);
          lVar13 = lVar13 + 1;
          if ((int)(uint)*(byte *)(lVar1 + 10) <= (int)lVar13) goto LAB_00408b10;
        }
        lVar13 = lVar13 + 1;
        FUN_00407b30(param_1);
        uVar6 = (uint)*(byte *)(lVar1 + 10);
      } while ((int)lVar13 < (int)(uint)*(byte *)(lVar1 + 10));
      goto LAB_00408b10;
    }
    break;
  case 7:
    lVar13 = *(long *)(lVar1 + 0x18);
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(lVar1 + 0x20);
    if ((lVar13 != 0) && ((*(byte *)(lVar13 + 9) & 0x18) != 0)) {
      FUN_00407b30();
    }
    lVar13 = 0;
    if (*(short *)(lVar1 + 10) != 0) {
      do {
        while (((*(byte *)(lVar1 + 0x30 + lVar13 * 0x10) & 0x40) == 0 ||
               ((*(byte *)(*(long *)(lVar1 + 0x28 + lVar13 * 0x10) + 9) & 0x18) == 0))) {
          lVar13 = lVar13 + 1;
          if ((int)(uint)*(ushort *)(lVar1 + 10) <= (int)lVar13) goto LAB_00408b8b;
        }
        lVar13 = lVar13 + 1;
        FUN_00407b30(param_1);
      } while ((int)lVar13 < (int)(uint)*(ushort *)(lVar1 + 10));
    }
LAB_00408b8b:
    FUN_00408300(param_1,lVar1);
    return (ulong)*(ushort *)(lVar1 + 10) + 1;
  case 8:
    plVar7 = *(long **)(lVar1 + 0x30);
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(lVar1 + 0x48);
    if (((*(byte *)(lVar1 + 9) & 6) != 0) || (*(char *)(param_1 + 0x6b) == '\0')) {
      *(undefined8 *)(lVar1 + 0x48) = *(undefined8 *)(param_1 + 0x90);
      *(long *)(param_1 + 0x90) = lVar1;
      *(byte *)(lVar1 + 9) = *(byte *)(lVar1 + 9) & 199;
    }
    if (plVar7 == (long *)0x0) {
      return 0;
    }
    for (; plVar7 < *(long **)(lVar1 + 0x10); plVar7 = plVar7 + 2) {
      if (((*(byte *)(plVar7 + 1) & 0x40) != 0) && ((*(byte *)(*plVar7 + 9) & 0x18) != 0)) {
        FUN_00407b30(param_1);
      }
    }
    for (lVar13 = *(long *)(lVar1 + 0x38); lVar13 != 0; lVar13 = *(long *)(lVar13 + 0x18)) {
      while ((*(byte *)(lVar13 + 9) & 0x18) == 0) {
        lVar13 = *(long *)(lVar13 + 0x18);
        if (lVar13 == 0) goto LAB_00408ccf;
      }
      FUN_00407b30(param_1,lVar13);
    }
LAB_00408ccf:
    if (*(char *)(param_1 + 0x6b) == '\x02') {
      if (*(char *)(param_1 + 0x6f) == '\0') {
        FUN_00405dc0(lVar1);
      }
      lVar13 = *(long *)(lVar1 + 0x28);
      uVar8 = *(ulong *)(lVar1 + 0x10);
      for (uVar12 = uVar8; uVar12 < lVar13 + 0x50U; uVar12 = uVar12 + 0x10) {
        *(undefined1 *)(uVar12 + 8) = 0;
      }
      if ((lVar1 == *(long *)(lVar1 + 0x50)) && (*(long *)(lVar1 + 0x38) != 0)) {
        *(undefined8 *)(lVar1 + 0x50) = *(undefined8 *)(param_1 + 0xf8);
        *(long *)(param_1 + 0xf8) = lVar1;
      }
    }
    else {
      uVar8 = *(ulong *)(lVar1 + 0x10);
    }
    return ((long)(uVar8 - *(long *)(lVar1 + 0x30)) >> 4) + 1;
  default:
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  case 10:
    lVar13 = *(long *)(lVar1 + 0x70);
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(lVar1 + 0x78);
    if ((lVar13 != 0) && ((*(byte *)(lVar13 + 9) & 0x18) != 0)) {
      FUN_00407b30();
    }
    lVar13 = 0;
    if (0 < *(int *)(lVar1 + 0x14)) {
      do {
        while ((plVar7 = (long *)(lVar13 * 0x10 + *(long *)(lVar1 + 0x38)),
               (*(byte *)(plVar7 + 1) & 0x40) == 0 || ((*(byte *)(*plVar7 + 9) & 0x18) == 0))) {
          lVar13 = lVar13 + 1;
          if (*(int *)(lVar1 + 0x14) <= (int)lVar13) goto LAB_004088d0;
        }
        lVar13 = lVar13 + 1;
        FUN_00407b30(param_1);
      } while ((int)lVar13 < *(int *)(lVar1 + 0x14));
    }
LAB_004088d0:
    lVar13 = 0;
    if (0 < *(int *)(lVar1 + 0x10)) {
      do {
        while ((lVar2 = *(long *)(lVar13 * 0x10 + *(long *)(lVar1 + 0x50)), lVar2 == 0 ||
               ((*(byte *)(lVar2 + 9) & 0x18) == 0))) {
          lVar13 = lVar13 + 1;
          if (*(int *)(lVar1 + 0x10) <= (int)lVar13) goto LAB_00408915;
        }
        lVar13 = lVar13 + 1;
        FUN_00407b30(param_1);
      } while ((int)lVar13 < *(int *)(lVar1 + 0x10));
    }
LAB_00408915:
    lVar13 = 0;
    if (0 < *(int *)(lVar1 + 0x20)) {
      do {
        while ((lVar2 = *(long *)(*(long *)(lVar1 + 0x48) + lVar13 * 8), lVar2 == 0 ||
               ((*(byte *)(lVar2 + 9) & 0x18) == 0))) {
          lVar13 = lVar13 + 1;
          if (*(int *)(lVar1 + 0x20) <= (int)lVar13) goto LAB_00408957;
        }
        lVar13 = lVar13 + 1;
        FUN_00407b30(param_1);
      } while ((int)lVar13 < *(int *)(lVar1 + 0x20));
    }
LAB_00408957:
    iVar10 = *(int *)(lVar1 + 0x24);
    lVar13 = 0;
    if (0 < iVar10) {
      do {
        while ((lVar2 = *(long *)(lVar13 * 0x10 + *(long *)(lVar1 + 0x68)), lVar2 != 0 &&
               ((*(byte *)(lVar2 + 9) & 0x18) != 0))) {
          lVar13 = lVar13 + 1;
          FUN_00407b30(param_1);
          iVar10 = *(int *)(lVar1 + 0x24);
          if (iVar10 <= (int)lVar13) goto LAB_0040899e;
        }
        lVar13 = lVar13 + 1;
      } while ((int)lVar13 < iVar10);
    }
LAB_0040899e:
    return (long)(*(int *)(lVar1 + 0x14) + 1 + *(int *)(lVar1 + 0x10) + *(int *)(lVar1 + 0x20) +
                 iVar10);
  case 0x26:
    lVar13 = 0;
    *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(lVar1 + 0x10);
    if (*(char *)(lVar1 + 10) != '\0') {
      do {
        if (((*(byte *)(lVar1 + 0x28 + lVar13 * 0x10) & 0x40) != 0) &&
           ((*(byte *)(*(long *)(lVar1 + 0x20 + lVar13 * 0x10) + 9) & 0x18) != 0)) {
          FUN_00407b30(param_1);
        }
        lVar13 = lVar13 + 1;
        uVar6 = (uint)*(byte *)(lVar1 + 10);
      } while ((int)lVar13 < (int)uVar6);
      goto LAB_00408b10;
    }
  }
  uVar6 = 0;
LAB_00408b10:
  return (long)(int)(uVar6 + 1);
}



// ==================================================
// Function: FUN_00408fd0
// ==================================================

void FUN_00408fd0(long param_1)

{
  long lVar1;
  bool bVar2;
  bool bVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  
  uVar6 = 0;
  do {
    lVar5 = *(long *)(param_1 + 0xa0);
    *(undefined8 *)(param_1 + 0xa0) = 0;
    if (lVar5 == 0) {
      return;
    }
    bVar3 = false;
    do {
      while( true ) {
        bVar2 = bVar3;
        *(byte *)(lVar5 + 9) = *(byte *)(lVar5 + 9) | 0x20;
        lVar1 = *(long *)(lVar5 + 0x28);
        iVar4 = FUN_00408630(param_1,lVar5,uVar6);
        lVar5 = lVar1;
        if (iVar4 != 0) break;
        bVar3 = bVar2;
        if (lVar1 == 0) goto LAB_0040901f;
      }
      while (*(long *)(param_1 + 0x88) != 0) {
        FUN_00408830(param_1);
      }
      bVar2 = true;
      bVar3 = true;
    } while (lVar1 != 0);
LAB_0040901f:
    uVar6 = uVar6 ^ 1;
    if (!bVar2) {
      return;
    }
  } while( true );
}



// ==================================================
// Function: FUN_00409060
// ==================================================

void FUN_00409060(long param_1)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long *plVar10;
  
  lVar2 = *(long *)(param_1 + 0x18);
  lVar3 = *(long *)(lVar2 + 0x90);
  *(undefined1 *)(lVar2 + 0x6b) = 2;
  *(undefined8 *)(lVar2 + 0x90) = 0;
  if ((*(byte *)(param_1 + 9) & 0x18) != 0) {
    FUN_00407b30(lVar2,param_1);
  }
  if (((*(byte *)(lVar2 + 0x48) & 0x40) != 0) &&
     ((*(byte *)(*(long *)(lVar2 + 0x40) + 9) & 0x18) != 0)) {
    FUN_00407b30(lVar2);
  }
  FUN_00407c70(lVar2);
  lVar9 = *(long *)(lVar2 + 0x88);
  while (lVar9 != 0) {
    FUN_00408830(lVar2);
    lVar9 = *(long *)(lVar2 + 0x88);
  }
  lVar9 = *(long *)(lVar2 + 0xf8);
  plVar10 = (long *)(lVar2 + 0xf8);
LAB_004090d8:
  do {
    if (lVar9 == 0) {
LAB_00409158:
      while (*(long *)(lVar2 + 0x88) != 0) {
        FUN_00408830(lVar2);
      }
      *(long *)(lVar2 + 0x88) = lVar3;
      while (lVar3 != 0) {
        FUN_00408830(lVar2);
        lVar3 = *(long *)(lVar2 + 0x88);
      }
      FUN_00408fd0(lVar2);
      FUN_004084f0(lVar2,*(undefined8 *)(lVar2 + 0x98),0);
      FUN_004084f0(lVar2,*(undefined8 *)(lVar2 + 0xa8),0);
      uVar5 = *(undefined8 *)(lVar2 + 0x98);
      uVar6 = *(undefined8 *)(lVar2 + 0xa8);
      FUN_004078e0(lVar2,0);
      FUN_00407cc0();
      lVar3 = *(long *)(lVar2 + 0x88);
      while (lVar3 != 0) {
        FUN_00408830(lVar2);
        lVar3 = *(long *)(lVar2 + 0x88);
      }
      FUN_00408fd0(lVar2);
      FUN_00408440(lVar2,*(undefined8 *)(lVar2 + 0xa0));
      FUN_00408440(lVar2,*(undefined8 *)(lVar2 + 0xa8));
      FUN_004084f0(lVar2,*(undefined8 *)(lVar2 + 0x98),uVar5);
      FUN_004084f0(lVar2,*(undefined8 *)(lVar2 + 0xa8),uVar6);
      FUN_0040c210(lVar2);
      *(byte *)(lVar2 + 0x6a) = *(byte *)(lVar2 + 0x6a) ^ 0x18;
      return;
    }
    lVar4 = *(long *)(lVar9 + 0x38);
    bVar1 = *(byte *)(lVar9 + 9);
    lVar8 = *(long *)(lVar9 + 0x50);
    while (lVar7 = lVar8, (bVar1 & 0x18) == 0) {
      if (lVar4 == 0) {
        *plVar10 = lVar7;
        *(long *)(lVar9 + 0x50) = lVar9;
        lVar9 = *plVar10;
        goto LAB_004090d8;
      }
      plVar10 = (long *)(lVar9 + 0x50);
      if (lVar7 == 0) goto LAB_00409158;
      lVar4 = *(long *)(lVar7 + 0x38);
      lVar8 = *(long *)(lVar7 + 0x50);
      lVar9 = lVar7;
      bVar1 = *(byte *)(lVar7 + 9);
    }
    *plVar10 = lVar7;
    *(long *)(lVar9 + 0x50) = lVar9;
    for (; lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x18)) {
      if ((((*(byte *)(lVar4 + 9) & 0x18) == 0) &&
          ((*(byte *)(*(long **)(lVar4 + 0x10) + 1) & 0x40) != 0)) &&
         ((*(byte *)(**(long **)(lVar4 + 0x10) + 9) & 0x18) != 0)) {
        FUN_00407b30(lVar2);
      }
    }
    lVar9 = *plVar10;
  } while( true );
}



// ==================================================
// Function: FUN_004092a0
// ==================================================

void FUN_004092a0(long param_1,long param_2)

{
  long lVar1;
  int iVar2;
  int iVar3;
  undefined8 *puVar4;
  
  puVar4 = (undefined8 *)FUN_00407990(param_2 + 0x90);
  *puVar4 = *(undefined8 *)(param_2 + 0x98);
  *(undefined8 *)(param_2 + 0x98) = 0;
  puVar4 = (undefined8 *)FUN_00407990(puVar4);
  *puVar4 = *(undefined8 *)(param_2 + 0xa8);
  *(undefined8 *)(param_2 + 0xa8) = 0;
  puVar4 = (undefined8 *)FUN_00407990(puVar4);
  *puVar4 = *(undefined8 *)(param_2 + 0xa0);
  *(undefined8 *)(param_2 + 0xa0) = 0;
  FUN_00407990(puVar4);
  if (*(char *)(param_2 + 0x6f) == '\0') {
    iVar3 = *(int *)(param_2 + 0x3c);
    iVar2 = iVar3 + 3;
    if (-1 < iVar3) {
      iVar2 = iVar3;
    }
    if (*(int *)(param_2 + 0x38) < iVar2 >> 2) {
      FUN_0040bf50(param_1,iVar3 / 2);
      *(undefined1 *)(param_2 + 0x6b) = 0;
      if (*(char *)(param_2 + 0x6f) != '\0') {
        return;
      }
    }
    else {
      *(undefined1 *)(param_2 + 0x6b) = 0;
    }
    iVar3 = FUN_00405b80(param_1);
    if ((iVar3 != 0) && (lVar1 = *(long *)(param_1 + 0x18), *(long *)(lVar1 + 0xb0) != 0)) {
      do {
        FUN_004081b0(param_1);
      } while (*(long *)(lVar1 + 0xb0) != 0);
      return;
    }
  }
  else {
    *(undefined1 *)(param_2 + 0x6b) = 0;
  }
  return;
}



// ==================================================
// Function: FUN_004093b0
// ==================================================

void FUN_004093b0(undefined8 param_1,long param_2)

{
  undefined8 uVar1;
  
  *(undefined8 *)(param_2 + 0x90) = 0;
  *(undefined8 *)(param_2 + 0x88) = 0;
  *(undefined8 *)(param_2 + 0xa0) = 0;
  *(undefined8 *)(param_2 + 0xa8) = 0;
  *(undefined8 *)(param_2 + 0x98) = 0;
  *(undefined1 *)(param_2 + 0x6b) = 3;
  FUN_00407f70();
  uVar1 = *(undefined8 *)(param_2 + 0x70);
  *(undefined8 *)(param_2 + 0xd8) = 0;
  *(undefined8 *)(param_2 + 0xc0) = uVar1;
  *(undefined8 *)(param_2 + 200) = uVar1;
  *(undefined8 *)(param_2 + 0xd0) = uVar1;
  FUN_00407f70(param_1,param_2 + 0x80);
  uVar1 = *(undefined8 *)(param_2 + 0x80);
  *(undefined8 *)(param_2 + 0xe0) = uVar1;
  *(undefined8 *)(param_2 + 0xe8) = uVar1;
  *(undefined8 *)(param_2 + 0xf0) = uVar1;
  FUN_00407f70(param_1,param_2 + 0xb0);
  uVar1 = *(undefined8 *)(param_2 + 0x20);
  *(undefined1 *)(param_2 + 0x6c) = 1;
  *(undefined8 *)(param_2 + 0x20) = 0;
  *(undefined8 *)(param_2 + 0x28) = uVar1;
  FUN_004092a0(param_1,param_2);
  return;
}



// ==================================================
// Function: FUN_00409480
// ==================================================

undefined8 FUN_00409480(long param_1,int param_2)

{
  long lVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  
  lVar1 = *(long *)(param_1 + 0x18);
  *(undefined1 *)(lVar1 + 0x6d) = 1;
  switch(*(undefined1 *)(lVar1 + 0x6b)) {
  case 0:
    if ((param_2 == 0) && (*(long *)(lVar1 + 0x88) != 0)) {
      uVar4 = FUN_00408830(lVar1);
    }
    else {
      *(undefined1 *)(lVar1 + 0x6b) = 1;
      uVar4 = 1;
    }
    break;
  case 1:
    FUN_00409060();
    if (*(char *)(lVar1 + 0x6c) == '\x02') {
      lVar7 = *(long *)(lVar1 + 0x10) - *(long *)(lVar1 + 0x18);
      lVar6 = FUN_0040a580(*(undefined1 *)(lVar1 + 0x65),lVar7 - *(long *)(lVar1 + 0x28));
      lVar5 = *(long *)(lVar1 + 0x20);
      if (lVar6 < lVar7 - lVar5) {
        FUN_004093b0(param_1,lVar1);
        FUN_00408160(lVar1);
        uVar4 = 0xffffffffffffffff;
        break;
      }
    }
    else {
      lVar5 = *(long *)(lVar1 + 0x20);
    }
    *(long *)(lVar1 + 0x28) = lVar5;
    FUN_00407f30(param_1);
    uVar4 = 0xfffffffffffffffe;
    break;
  default:
    return 0;
  case 3:
    lVar5 = *(long *)(lVar1 + 0x78);
    if (lVar5 == 0) {
      *(undefined1 *)(lVar1 + 0x6b) = 4;
      *(long *)(lVar1 + 0x78) = lVar1 + 0x80;
      uVar4 = 0x14;
      break;
    }
    goto LAB_0040955d;
  case 4:
    lVar5 = *(long *)(lVar1 + 0x78);
    if (lVar5 == 0) {
      *(undefined1 *)(lVar1 + 0x6b) = 5;
      *(long *)(lVar1 + 0x78) = lVar1 + 0xb0;
      uVar4 = 0x14;
      break;
    }
    goto LAB_0040955d;
  case 5:
    lVar5 = *(long *)(lVar1 + 0x78);
    if (lVar5 == 0) {
      *(undefined1 *)(lVar1 + 0x6b) = 6;
      uVar4 = 0x14;
      break;
    }
LAB_0040955d:
    uVar4 = 0x7fffffffffffffff;
    if (param_2 == 0) {
      uVar4 = 0x14;
    }
    uVar4 = FUN_00407ea0(param_1,lVar5,uVar4);
    *(undefined8 *)(lVar1 + 0x78) = uVar4;
    uVar4 = 0x14;
    break;
  case 6:
    if (*(char *)(lVar1 + 0x6f) == '\0') {
      iVar3 = *(int *)(lVar1 + 0x3c);
      iVar2 = iVar3 + 3;
      if (-1 < iVar3) {
        iVar2 = iVar3;
      }
      if (*(int *)(lVar1 + 0x38) < iVar2 >> 2) {
        FUN_0040bf50(param_1,iVar3 / 2);
      }
    }
    *(undefined1 *)(lVar1 + 0x6b) = 7;
    uVar4 = 0x14;
    break;
  case 7:
    if (((*(long *)(lVar1 + 0xb0) == 0) || (*(char *)(lVar1 + 0x6f) != '\0')) ||
       (iVar3 = FUN_00405b80(), iVar3 == 0)) {
      *(undefined1 *)(lVar1 + 0x6b) = 8;
      uVar4 = 0xfffffffffffffffd;
    }
    else {
      *(undefined1 *)(lVar1 + 0x6d) = 0;
      FUN_004081b0(param_1);
      uVar4 = 10;
    }
    break;
  case 8:
    *(undefined8 *)(lVar1 + 0x90) = 0;
    *(undefined8 *)(lVar1 + 0x88) = 0;
    *(undefined8 *)(lVar1 + 0xa0) = 0;
    *(undefined8 *)(lVar1 + 0xa8) = 0;
    *(undefined8 *)(lVar1 + 0x98) = 0;
    *(undefined8 *)(lVar1 + 0x20) = 0;
    if ((*(byte *)(lVar1 + 0x591) & 0x18) != 0) {
      FUN_00407b30(lVar1,lVar1 + 0x588);
    }
    if (((*(byte *)(lVar1 + 0x48) & 0x40) != 0) &&
       ((*(byte *)(*(long *)(lVar1 + 0x40) + 9) & 0x18) != 0)) {
      FUN_00407b30(lVar1);
    }
    FUN_00407c70(lVar1);
    FUN_00407cc0(lVar1);
    *(undefined1 *)(lVar1 + 0x6b) = 0;
    uVar4 = 1;
  }
  *(undefined1 *)(lVar1 + 0x6d) = 0;
  return uVar4;
}



// ==================================================
// Function: FUN_00409740
// ==================================================

void FUN_00409740(long param_1,long param_2)

{
  long lVar1;
  
  if (*(byte *)(param_2 + 0x6b) < 3) {
    FUN_00407f30();
  }
  lVar1 = *(long *)(param_1 + 0x18);
  if (*(char *)(lVar1 + 0x6b) == '\b') {
LAB_00409780:
    do {
      FUN_00409480(param_1,1);
    } while (*(char *)(lVar1 + 0x6b) != '\a');
    lVar1 = *(long *)(param_1 + 0x18);
    if (*(char *)(lVar1 + 0x6b) == '\b') goto LAB_004097b3;
  }
  else {
    do {
      FUN_00409480(param_1,1);
    } while (*(char *)(lVar1 + 0x6b) != '\b');
    lVar1 = *(long *)(param_1 + 0x18);
    if (*(char *)(lVar1 + 0x6b) != '\a') goto LAB_00409780;
  }
  do {
    FUN_00409480(param_1,1);
  } while (*(char *)(lVar1 + 0x6b) != '\b');
LAB_004097b3:
  FUN_00408180(param_2);
  return;
}



// ==================================================
// Function: FUN_004097d0
// ==================================================

void FUN_004097d0(long param_1,undefined8 param_2)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x18);
  if (*(char *)(lVar1 + 0x6b) != '\b') {
    do {
      FUN_00409480(param_1,1);
    } while (*(char *)(lVar1 + 0x6b) != '\b');
    lVar1 = *(long *)(param_1 + 0x18);
    if (*(char *)(lVar1 + 0x6b) == '\0') goto LAB_0040981b;
  }
  do {
    FUN_00409480(param_1,1);
  } while (*(char *)(lVar1 + 0x6b) != '\0');
LAB_0040981b:
  FUN_00409060(param_1);
  FUN_004093b0(param_1,param_2);
  FUN_00408160(param_2);
  return;
}



// ==================================================
// Function: FUN_00409840
// ==================================================

void FUN_00409840(long param_1,long param_2,long param_3)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x18);
  if (*(byte *)(lVar1 + 0x6b) < 3) {
    FUN_00407b30(lVar1,param_3);
    if ((*(byte *)(param_2 + 9) & 6) != 0) {
      *(byte *)(param_3 + 9) = *(byte *)(param_3 + 9) & 0xf8 | 2;
    }
    return;
  }
  if (*(char *)(lVar1 + 0x6c) != '\x01') {
    *(byte *)(param_2 + 9) = *(byte *)(param_2 + 9) & 199 | *(byte *)(lVar1 + 0x6a) & 0x18;
    return;
  }
  return;
}



// ==================================================
// Function: FUN_004098a0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_004098a0(long param_1,long param_2)

{
  long lVar1;
  undefined8 uVar2;
  code *pcVar3;
  byte bVar4;
  undefined8 *puVar5;
  
  bVar4 = *(byte *)(param_2 + 9);
  if ((bVar4 & 7) != 6) {
    lVar1 = *(long *)(param_1 + 0x18);
    uVar2 = *(undefined8 *)(lVar1 + 0x90);
    switch(*(undefined1 *)(param_2 + 8)) {
    case 5:
      puVar5 = (undefined8 *)(param_2 + 0x28);
      break;
    case 6:
    case 0x26:
      puVar5 = (undefined8 *)(param_2 + 0x10);
      break;
    case 7:
      puVar5 = (undefined8 *)(param_2 + 0x20);
      break;
    case 8:
      puVar5 = (undefined8 *)(param_2 + 0x48);
      break;
    default:
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      _DAT_00000000 = uVar2;
      (*pcVar3)();
    case 10:
      puVar5 = (undefined8 *)(param_2 + 0x78);
    }
    *puVar5 = uVar2;
    *(long *)(lVar1 + 0x90) = param_2;
    bVar4 = *(byte *)(param_2 + 9);
  }
  *(byte *)(param_2 + 9) = bVar4 & 199;
  if ((bVar4 & 6) != 0) {
    *(byte *)(param_2 + 9) = bVar4 & 0xc0 | 5;
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00409940
// ==================================================

void FUN_00409940(long param_1,undefined8 *param_2)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x18);
  *(byte *)((long)param_2 + 9) = *(byte *)((long)param_2 + 9) & 0xc0 | 4;
  *(undefined8 *)(lVar1 + 0x70) = *param_2;
  *param_2 = *(undefined8 *)(lVar1 + 0xb8);
  *(undefined8 **)(lVar1 + 0xb8) = param_2;
  return;
}



// ==================================================
// Function: FUN_00409970
// ==================================================

void FUN_00409970(long param_1,byte param_2,undefined8 param_3,long param_4)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  
  lVar2 = *(long *)(param_1 + 0x18);
  lVar3 = FUN_0040a0a0(param_1,param_3,param_2 & 0xf);
  bVar1 = *(byte *)(lVar2 + 0x6a);
  puVar4 = (undefined8 *)(lVar3 + param_4);
  *(byte *)(puVar4 + 1) = param_2;
  *(byte *)((long)puVar4 + 9) = bVar1 & 0x18;
  *puVar4 = *(undefined8 *)(lVar2 + 0x70);
  *(undefined8 **)(lVar2 + 0x70) = puVar4;
  return;
}



// ==================================================
// Function: FUN_004099b0
// ==================================================

void FUN_004099b0(undefined8 param_1,undefined1 param_2,undefined8 param_3)

{
  FUN_00409970(param_1,param_2,param_3,0);
  return;
}



// ==================================================
// Function: FUN_004099c0
// ==================================================

void FUN_004099c0(long param_1,undefined8 *param_2,long param_3)

{
  long lVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  
  if ((((*(byte *)((long)param_2 + 9) & 0x40) != 0) || (param_3 == 0)) ||
     ((*(byte *)(param_3 + 10) & 4) != 0)) {
    return;
  }
  lVar1 = *(long *)(param_1 + 0x18);
  lVar3 = FUN_0040e1a0(param_3,2,*(undefined8 *)(lVar1 + 0x120));
  if (lVar3 == 0) {
    return;
  }
  if ((*(byte *)(lVar1 + 0x6e) & 4) != 0) {
    return;
  }
  if ((byte)(*(char *)(lVar1 + 0x6b) - 3U) < 4) {
    *(byte *)((long)param_2 + 9) =
         *(byte *)((long)param_2 + 9) & 199 | *(byte *)(lVar1 + 0x6a) & 0x18;
    puVar2 = *(undefined8 **)(lVar1 + 0x78);
    puVar4 = puVar2;
    if (puVar2 == param_2) {
      do {
        puVar4 = (undefined8 *)FUN_00407ea0(param_1,puVar4,1);
      } while (puVar2 == puVar4);
      *(undefined8 **)(lVar1 + 0x78) = puVar4;
      uVar5 = *param_2;
      goto LAB_00409a3c;
    }
  }
  else {
    uVar5 = *param_2;
    if (param_2 == *(undefined8 **)(lVar1 + 0xc0)) {
      *(undefined8 *)(lVar1 + 0xc0) = uVar5;
      uVar5 = *param_2;
    }
    if (param_2 == *(undefined8 **)(lVar1 + 200)) {
      *(undefined8 *)(lVar1 + 200) = uVar5;
      uVar5 = *param_2;
    }
    if (param_2 == *(undefined8 **)(lVar1 + 0xd0)) {
      *(undefined8 *)(lVar1 + 0xd0) = uVar5;
      uVar5 = *param_2;
    }
    if (param_2 != *(undefined8 **)(lVar1 + 0xd8)) goto LAB_00409a3c;
    *(undefined8 *)(lVar1 + 0xd8) = uVar5;
  }
  uVar5 = *param_2;
LAB_00409a3c:
  puVar2 = *(undefined8 **)(lVar1 + 0x70);
  if (*(undefined8 **)(lVar1 + 0x70) == param_2) {
    puVar4 = (undefined8 *)(lVar1 + 0x70);
  }
  else {
    do {
      puVar4 = puVar2;
      puVar2 = (undefined8 *)*puVar4;
    } while (param_2 != (undefined8 *)*puVar4);
  }
  *puVar4 = uVar5;
  *param_2 = *(undefined8 *)(lVar1 + 0x80);
  *(undefined8 **)(lVar1 + 0x80) = param_2;
  *(byte *)((long)param_2 + 9) = *(byte *)((long)param_2 + 9) | 0x40;
  return;
}



// ==================================================
// Function: FUN_00409b20
// ==================================================

void FUN_00409b20(long param_1,uint param_2)

{
  long lVar1;
  uint uVar2;
  
  lVar1 = *(long *)(param_1 + 0x18);
  uVar2 = (uint)*(byte *)(lVar1 + 0x6c);
  if (*(byte *)(lVar1 + 0x6c) == 2) {
    *(undefined1 *)(lVar1 + 0x6c) = 0;
    uVar2 = 0;
  }
  if (param_2 != uVar2) {
    if (param_2 == 0) {
      FUN_004080f0(param_1,lVar1,0);
      return;
    }
    FUN_004097d0(param_1,lVar1);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00409b60
// ==================================================

void FUN_00409b60(long param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  
  lVar1 = *(long *)(param_1 + 0x18);
  *(undefined1 *)(lVar1 + 0x6e) = 4;
  FUN_00409b20(param_1,0);
  FUN_004078e0(lVar1,1);
  lVar2 = *(long *)(param_1 + 0x18);
  lVar3 = *(long *)(lVar2 + 0xb0);
  while (lVar3 != 0) {
    FUN_004081b0(param_1);
    lVar3 = *(long *)(lVar2 + 0xb0);
  }
  puVar4 = *(undefined8 **)(lVar1 + 0x70);
  while ((undefined8 *)(lVar1 + 0x588) != puVar4) {
    puVar4 = (undefined8 *)*puVar4;
    FUN_00407d70(param_1);
  }
  puVar4 = *(undefined8 **)(lVar1 + 0xb8);
  while (puVar4 != (undefined8 *)0x0) {
    puVar4 = (undefined8 *)*puVar4;
    FUN_00407d70(param_1);
  }
  return;
}



// ==================================================
// Function: FUN_00409c10
// ==================================================

/* WARNING: Type propagation algorithm not settling */

void FUN_00409c10(long param_1)

{
  char cVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  undefined8 *puVar6;
  long lVar7;
  long local_48 [3];
  
  lVar2 = *(long *)(param_1 + 0x18);
  if (*(byte *)(lVar2 + 0x6e) == 0) {
    cVar1 = *(char *)(lVar2 + 0x6c);
    if (cVar1 == '\x01') {
      lVar7 = *(long *)(lVar2 + 0x20);
      local_48[0] = 0;
      if (*(long *)(lVar2 + 0xd8) != 0) {
        FUN_00407d10(lVar2,*(long *)(lVar2 + 0xd8),*(undefined8 *)(lVar2 + 0xd0));
        *(undefined8 *)(lVar2 + 0xd8) = 0;
      }
      FUN_00407d10(lVar2,*(undefined8 *)(lVar2 + 0x80),*(undefined8 *)(lVar2 + 0xf0));
      FUN_00407d10(lVar2,*(undefined8 *)(lVar2 + 0xb0),0);
      FUN_00409060(param_1);
      *(undefined1 *)(lVar2 + 0x6b) = 3;
      puVar6 = (undefined8 *)
               FUN_00408010(param_1,lVar2,lVar2 + 0x70,*(undefined8 *)(lVar2 + 0xc0),lVar2 + 0xd8,
                            local_48);
      FUN_00408010(param_1,lVar2,puVar6,*(undefined8 *)(lVar2 + 200),lVar2 + 0xd8,local_48);
      *(undefined8 *)(lVar2 + 0xd0) = *(undefined8 *)(lVar2 + 200);
      local_48[1] = 0;
      *(undefined8 *)(lVar2 + 200) = *puVar6;
      *(undefined8 *)(lVar2 + 0xc0) = *(undefined8 *)(lVar2 + 0x70);
      puVar6 = (undefined8 *)
               FUN_00408010(param_1,lVar2,lVar2 + 0x80,*(undefined8 *)(lVar2 + 0xe0),local_48 + 1,
                            local_48);
      FUN_00408010(param_1,lVar2,puVar6,*(undefined8 *)(lVar2 + 0xe8),local_48 + 1,local_48);
      *(undefined8 *)(lVar2 + 0xf0) = *(undefined8 *)(lVar2 + 0xe8);
      *(undefined8 *)(lVar2 + 0xe8) = *puVar6;
      *(undefined8 *)(lVar2 + 0xe0) = *(undefined8 *)(lVar2 + 0x80);
      FUN_00408010(param_1,lVar2,lVar2 + 0xb0,0,local_48 + 1,local_48);
      *(long *)(lVar2 + 0x20) = lVar7 + local_48[0];
      lVar7 = FUN_0040a580(*(undefined1 *)(lVar2 + 0x66),*(undefined8 *)(lVar2 + 0x28));
      if ((lVar7 == 0) || (*(long *)(lVar2 + 0x20) < lVar7)) {
        FUN_004092a0(param_1,lVar2);
      }
      else {
        FUN_004080f0(param_1,lVar2,2);
        *(undefined8 *)(lVar2 + 0x20) = 0;
      }
      FUN_00408160(lVar2);
      return;
    }
    if ((cVar1 == '\0') || (cVar1 == '\x02')) {
      lVar3 = FUN_0040a580(*(undefined1 *)(lVar2 + 0x69),100);
      lVar7 = lVar3 + 7;
      if (-1 < lVar3) {
        lVar7 = lVar3;
      }
      lVar4 = FUN_0040a580(*(undefined1 *)(lVar2 + 0x68),lVar7 >> 3);
      lVar7 = lVar4;
      do {
        lVar5 = FUN_00409480(param_1,lVar4 == 0);
        if (lVar5 == -1) {
          return;
        }
      } while (((lVar5 != -3) && ((lVar5 != -2 || (lVar4 == 0)))) &&
              ((lVar7 = lVar7 - lVar5, 0 < lVar7 || (lVar4 == 0))));
      if (*(char *)(lVar2 + 0x6b) == '\b') {
        FUN_00408180(lVar2);
      }
      else {
        FUN_0040b5d0(lVar2,lVar3);
      }
    }
  }
  else if ((*(byte *)(lVar2 + 0x6e) & 1) != 0) {
    FUN_0040b5d0(lVar2,20000);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00409ef0
// ==================================================

void FUN_00409ef0(long param_1,undefined1 param_2)

{
  char cVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_1 + 0x18);
  cVar1 = *(char *)(lVar2 + 0x6c);
  *(undefined1 *)(lVar2 + 0x6f) = param_2;
  if (cVar1 == '\x01') {
    FUN_004080f0(param_1,lVar2,0);
    FUN_004097d0(param_1,lVar2);
    *(undefined1 *)(lVar2 + 0x6f) = 0;
    return;
  }
  if (cVar1 != '\0') {
    if (cVar1 == '\x02') {
      *(undefined1 *)(lVar2 + 0x6c) = 0;
      FUN_00409740(param_1,lVar2);
      *(undefined1 *)(lVar2 + 0x6c) = 2;
    }
    *(undefined1 *)(lVar2 + 0x6f) = 0;
    return;
  }
  FUN_00409740(param_1,lVar2);
  *(undefined1 *)(lVar2 + 0x6f) = 0;
  return;
}



// ==================================================
// Function: FUN_00409f70
// ==================================================

undefined8 FUN_00409f70(long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  if (((*(byte *)(puVar1 + 0xb) & 0xf) == 0) && (*(char *)((long)puVar1 + 0x6d) == '\0')) {
    FUN_00409ef0(param_1,1);
                    /* WARNING: Could not recover jumptable at 0x00409fb7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (*(code *)*puVar1)(puVar1[1],param_2,param_3,param_4);
    return uVar2;
  }
  return 0;
}



// ==================================================
// Function: FUN_00409fd0
// ==================================================

void FUN_00409fd0(undefined8 param_1)

{
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"memory allocation error: block too big");
}



// ==================================================
// Function: FUN_00409fe0
// ==================================================

void FUN_00409fe0(long param_1,undefined8 param_2,long param_3)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  (*(code *)*puVar1)(puVar1[1],param_2,param_3,0);
  puVar1[3] = puVar1[3] + param_3;
  return;
}



// ==================================================
// Function: FUN_0040a000
// ==================================================

void FUN_0040a000(long param_1,undefined8 param_2,long param_3,long param_4)

{
  undefined8 *puVar1;
  long lVar2;
  
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  lVar2 = (*(code *)*puVar1)(puVar1[1]);
  if (((lVar2 != 0) || (param_4 == 0)) ||
     (lVar2 = FUN_00409f70(param_1,param_2,param_3,param_4), lVar2 != 0)) {
    puVar1[3] = puVar1[3] - (param_4 - param_3);
  }
  return;
}



// ==================================================
// Function: FUN_0040a060
// ==================================================

void FUN_0040a060(undefined8 param_1,undefined8 param_2,undefined8 param_3,long param_4)

{
  long lVar1;
  
  lVar1 = FUN_0040a000();
  if ((lVar1 == 0) && (param_4 != 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_00405800(param_1,4);
  }
  return;
}



// ==================================================
// Function: FUN_0040a0a0
// ==================================================

long FUN_0040a0a0(long param_1,long param_2,int param_3)

{
  undefined8 *puVar1;
  long lVar2;
  
  if (param_2 == 0) {
    return 0;
  }
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  lVar2 = (*(code *)*puVar1)(puVar1[1],0,(long)param_3,param_2);
  if (lVar2 == 0) {
    lVar2 = FUN_00409f70(param_1,0,(long)param_3,param_2);
    if (lVar2 == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_00405800(param_1,4);
    }
  }
  puVar1[3] = puVar1[3] - param_2;
  return lVar2;
}



// ==================================================
// Function: FUN_0040a120
// ==================================================

ulong FUN_0040a120(undefined8 param_1,undefined4 param_2,ulong param_3,ulong param_4)

{
  ulong uVar1;
  
  switch(param_2) {
  case 0:
    return param_3 + param_4;
  case 1:
    return param_3 - param_4;
  case 2:
    return param_3 * param_4;
  case 3:
    uVar1 = FUN_00410b70(param_1,param_3,param_4);
    return uVar1;
  default:
    return 0;
  case 6:
    uVar1 = FUN_00410b20(param_1,param_3,param_4);
    return uVar1;
  case 7:
    return param_3 & param_4;
  case 8:
    return param_3 | param_4;
  case 9:
    return param_3 ^ param_4;
  case 10:
    goto switchD_0040a12e_caseD_a;
  case 0xb:
    param_4 = -param_4;
switchD_0040a12e_caseD_a:
    uVar1 = FUN_00410c00(param_3,param_4);
    return uVar1;
  case 0xc:
    return -param_3;
  case 0xd:
    return ~param_3;
  }
}



// ==================================================
// Function: FUN_0040a1c0
// ==================================================

byte * FUN_0040a1c0(byte *param_1,double *param_2)

{
  byte bVar1;
  byte bVar2;
  double dVar3;
  byte *local_20 [2];
  
  dVar3 = strtod((char *)param_1,(char **)local_20);
  *param_2 = dVar3;
  if (local_20[0] != param_1) {
    bVar1 = *local_20[0];
    bVar2 = (&DAT_00424681)[bVar1];
    while ((bVar2 & 8) != 0) {
      local_20[0] = local_20[0] + 1;
      bVar1 = *local_20[0];
      bVar2 = (&DAT_00424681)[bVar1];
    }
    if (bVar1 == 0) {
      return local_20[0];
    }
  }
  return (byte *)0x0;
}



// ==================================================
// Function: FUN_0040a240
// ==================================================

void FUN_0040a240(undefined8 *param_1,void *param_2,ulong param_3)

{
  void *__src;
  long lVar1;
  long lVar2;
  void *__dest;
  size_t __n;
  
  if (*(int *)(param_1 + 4) != 0) {
    return;
  }
  lVar2 = param_1[2];
  __n = param_1[3];
  __dest = (void *)param_1[1];
  if (lVar2 - __n < param_3) {
    if (0x3fffffffffffffff - __n < param_3) {
      memcpy((void *)(__n + (long)__dest),param_2,lVar2 - __n);
      *(undefined4 *)(param_1 + 4) = 2;
      param_1[3] = param_1[2];
      return;
    }
    lVar1 = lVar2 + param_3;
    __src = (void *)((long)param_1 + 0x24);
    if (__src == __dest) {
      __dest = (void *)FUN_0040a000(*param_1,0,0,lVar1);
    }
    else {
      __dest = (void *)FUN_0040a000(*param_1,__dest,lVar2,lVar1);
    }
    if (__dest == (void *)0x0) {
      *(undefined4 *)(param_1 + 4) = 1;
      return;
    }
    __n = param_1[3];
    if (__src == (void *)param_1[1]) {
      __dest = memcpy(__dest,__src,__n);
      __n = param_1[3];
    }
    param_1[1] = __dest;
    param_1[2] = lVar1;
  }
  memcpy((void *)(__n + (long)__dest),param_2,param_3);
  param_1[3] = param_1[3] + param_3;
  return;
}



// ==================================================
// Function: FUN_0040a340
// ==================================================

void FUN_0040a340(long param_1,long param_2)

{
  long *plVar1;
  long lVar2;
  
  if (*(int *)(param_2 + 0x20) != 1) {
    lVar2 = *(long *)(param_2 + 0x18);
    if (*(int *)(param_2 + 0x20) == 2) {
      if ((ulong)(*(long *)(param_2 + 0x10) - lVar2) < 3) {
        *(undefined4 *)(*(long *)(param_2 + 8) + -3 + lVar2) = 0x2e2e2e;
        lVar2 = *(long *)(param_2 + 0x18);
      }
      else {
        *(undefined4 *)(*(long *)(param_2 + 8) + lVar2) = 0x2e2e2e;
        lVar2 = *(long *)(param_2 + 0x18) + 3;
        *(long *)(param_2 + 0x18) = lVar2;
      }
    }
    lVar2 = FUN_0040c3c0(param_1,*(undefined8 *)(param_2 + 8),lVar2);
    plVar1 = *(long **)(param_1 + 0x10);
    *plVar1 = lVar2;
    *(byte *)(plVar1 + 1) = *(byte *)(lVar2 + 8) | 0x40;
    *(long **)(param_1 + 0x10) = plVar1 + 2;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,4);
}



// ==================================================
// Function: FUN_0040a3c0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double FUN_0040a3c0(double param_1,double param_2,undefined8 param_3,undefined4 param_4)

{
  double dVar1;
  
  switch(param_4) {
  case 0:
    return param_1 + param_2;
  case 1:
    return param_1 - param_2;
  case 2:
    return param_1 * param_2;
  case 3:
    dVar1 = (double)FUN_00410bc0();
    return dVar1;
  case 4:
    if (param_2 != _DAT_004235c0) {
      dVar1 = pow(param_1,param_2);
      return dVar1;
    }
    return param_1 * param_1;
  case 5:
    return param_1 / param_2;
  case 6:
    param_1 = param_1 / param_2;
    if ((double)((ulong)param_1 & DAT_004235e0) < DAT_004235c8) {
      return (double)(~DAT_004235e0 & (ulong)param_1 |
                     (ulong)((double)(long)param_1 -
                            (double)(-(ulong)(param_1 < (double)(long)param_1) & DAT_004235d0)));
    }
    break;
  default:
    param_1 = 0.0;
    break;
  case 0xc:
    return (double)((ulong)param_1 ^ _DAT_004235f0);
  }
  return param_1;
}



// ==================================================
// Function: FUN_0040a490
// ==================================================

void FUN_0040a490(long param_1,uint param_2)

{
  int iVar1;
  byte *pbVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = 0x3f;
  pbVar2 = (byte *)(param_1 + 7);
  do {
    uVar3 = param_2 >> 6;
    uVar4 = uVar4 >> 1;
    iVar1 = (int)pbVar2;
    *pbVar2 = (byte)param_2 & 0x3f | 0x80;
    pbVar2 = pbVar2 + -1;
    param_2 = uVar3;
  } while (uVar4 < uVar3);
  *(byte *)(param_1 + (8 - (((int)(byte *)(param_1 + 7) + 2) - iVar1))) =
       (byte)uVar3 | ~(byte)uVar4 * '\x02';
  return;
}



// ==================================================
// Function: FUN_0040a4e0
// ==================================================

uint FUN_0040a4e0(int param_1)

{
  ulong uVar1;
  ulong uVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  
  uVar4 = param_1 - 1;
  if (0xff < uVar4) {
    iVar3 = 0;
    uVar5 = (ulong)uVar4;
    do {
      uVar1 = uVar5 >> 8;
      iVar3 = iVar3 + 8;
      uVar2 = uVar5 >> 8;
      uVar5 = uVar1;
    } while (0xff < (uint)uVar2);
    return CONCAT31((int3)((uint)iVar3 >> 8),(char)iVar3 + (&DAT_004234c0)[uVar1]);
  }
  return (uint)(byte)(&DAT_004234c0)[uVar4];
}



// ==================================================
// Function: FUN_0040a520
// ==================================================

ulong FUN_0040a520(uint param_1)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  
  uVar2 = 0xffffffff;
  if (param_1 < 0x60e00) {
    uVar6 = param_1 * 0x80 + 99;
    uVar2 = (ulong)uVar6 / 100;
    uVar5 = (uint)uVar2;
    if (0x63f < uVar6) {
      iVar4 = 0;
      uVar3 = uVar2;
      if (0x63ff < uVar6) {
        do {
          uVar2 = uVar3 >> 8;
          iVar4 = iVar4 + 8;
          uVar1 = uVar3 >> 8;
          uVar3 = uVar2;
        } while (0xff < (uint)uVar1);
      }
      uVar2 = (ulong)((uVar5 >> ((char)((uint)(byte)(&DAT_004234c0)[uVar2] + iVar4) - 5U & 0x1f)) -
                      0x10 | ((uint)(byte)(&DAT_004234c0)[uVar2] + iVar4 + -4) * 0x10);
    }
  }
  return uVar2;
}



// ==================================================
// Function: FUN_0040a580
// ==================================================

long FUN_0040a580(uint param_1,long param_2)

{
  uint uVar1;
  byte bVar2;
  
  uVar1 = param_1 & 0xf;
  bVar2 = (byte)param_1 >> 4;
  if (bVar2 == 0) {
    bVar2 = 7;
    if (param_2 < 0x421084210842108) goto LAB_0040a5e4;
    param_2 = param_2 >> 7;
  }
  else {
    uVar1 = uVar1 + 0x10;
    if (-1 < (int)(bVar2 - 8)) {
      bVar2 = (byte)(bVar2 - 8);
      if (param_2 < 0x421084210842108 >> (bVar2 & 0x3f)) {
        return (int)uVar1 * param_2 << (bVar2 & 0x3f);
      }
      return 0x7fffffffffffffff;
    }
    bVar2 = 8 - bVar2;
    if (param_2 < 0x421084210842108) {
LAB_0040a5e4:
      return (int)uVar1 * param_2 >> (bVar2 & 0x3f);
    }
    param_2 = param_2 >> (bVar2 & 0x3f);
    if (0x421084210842107 < param_2) {
      return 0x7fffffffffffffff;
    }
  }
  return (int)uVar1 * param_2;
}



// ==================================================
// Function: FUN_0040a630
// ==================================================

undefined8
FUN_0040a630(undefined8 param_1,uint param_2,double *param_3,double *param_4,undefined8 *param_5)

{
  char cVar1;
  int iVar2;
  ulong uVar3;
  undefined8 uVar4;
  double dVar5;
  double dVar6;
  double local_38;
  double local_30 [2];
  
  cVar1 = *(char *)(param_3 + 1);
  if (param_2 < 0xe) {
    uVar3 = 1L << ((byte)param_2 & 0x3f);
    if ((uVar3 & 0x2f80) != 0) {
      if (cVar1 == '\x03') {
        local_38 = *param_3;
      }
      else {
        iVar2 = FUN_0040fdf0(param_3,&local_38,0);
        if (iVar2 == 0) {
          return 0;
        }
      }
      if (*(char *)(param_4 + 1) == '\x03') {
        local_30[0] = *param_4;
        dVar5 = local_30[0];
        dVar6 = local_38;
      }
      else {
        iVar2 = FUN_0040fdf0(param_4,local_30,0);
        dVar5 = local_30[0];
        dVar6 = local_38;
        if (iVar2 == 0) {
          return 0;
        }
      }
      goto LAB_0040a689;
    }
    if ((uVar3 & 0x30) == 0) goto LAB_0040a6c0;
    if (cVar1 == '\x13') goto LAB_0040a6ce;
    if (cVar1 != '\x03') {
      return 0;
    }
    dVar5 = (double)(long)*param_3;
LAB_0040a6d2:
    if (*(char *)(param_4 + 1) != '\x13') {
      if (*(char *)(param_4 + 1) != '\x03') {
        return 0;
      }
      dVar6 = (double)(long)*param_4;
      goto LAB_0040a6ec;
    }
  }
  else {
LAB_0040a6c0:
    if (cVar1 != '\x03') {
      if (cVar1 != '\x13') {
        return 0;
      }
LAB_0040a6ce:
      dVar5 = *param_3;
      goto LAB_0040a6d2;
    }
    if (*(char *)(param_4 + 1) == '\x03') {
      dVar5 = *param_4;
      dVar6 = *param_3;
LAB_0040a689:
      uVar4 = FUN_0040a120(param_1,param_2,dVar6,dVar5);
      *(undefined1 *)(param_5 + 1) = 3;
      *param_5 = uVar4;
      return 1;
    }
    if (*(char *)(param_4 + 1) != '\x13') {
      return 0;
    }
    dVar5 = (double)(long)*param_3;
  }
  dVar6 = *param_4;
LAB_0040a6ec:
  uVar4 = FUN_0040a3c0(dVar5,dVar6,param_1,param_2);
  *(undefined1 *)(param_5 + 1) = 0x13;
  *param_5 = uVar4;
  return 1;
}



// ==================================================
// Function: FUN_0040a7c0
// ==================================================

void FUN_0040a7c0(undefined8 param_1,int param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5)

{
  int iVar1;
  
  iVar1 = FUN_0040a630();
  if (iVar1 != 0) {
    return;
  }
  FUN_0040e450(param_1,param_3,param_4,param_5,param_2 + 6);
  return;
}



// ==================================================
// Function: FUN_0040a810
// ==================================================

long FUN_0040a810(byte *param_1,ulong *param_2)

{
  byte bVar1;
  bool bVar2;
  byte bVar3;
  byte *pbVar4;
  byte *pbVar5;
  long lVar6;
  char *pcVar7;
  size_t sVar8;
  ulong uVar9;
  lconv *plVar10;
  ulong uVar11;
  uint uVar12;
  char *pcVar13;
  uint uVar14;
  byte bVar15;
  ulong local_100;
  char local_f8 [208];
  
  bVar15 = 0;
  bVar3 = *param_1;
  bVar1 = (&DAT_00424681)[bVar3];
  pbVar4 = param_1;
  while ((bVar1 & 8) != 0) {
    pbVar4 = pbVar4 + 1;
    bVar3 = *pbVar4;
    bVar1 = (&DAT_00424681)[bVar3];
  }
  if (bVar3 == 0x2d) {
    pbVar4 = pbVar4 + 1;
  }
  else {
    pbVar4 = pbVar4 + (bVar3 == 0x2b);
  }
  uVar14 = (uint)(bVar3 == 0x2d);
  bVar3 = *pbVar4;
  if ((bVar3 == 0x30) && ((pbVar4[1] & 0xdf) == 0x58)) {
    pbVar5 = pbVar4 + 2;
    bVar3 = pbVar4[2];
    uVar11 = (ulong)bVar3;
    bVar1 = (&DAT_00424681)[uVar11];
    if ((bVar1 & 0x10) == 0) {
LAB_0040aa40:
      bVar2 = true;
      uVar9 = 0;
    }
    else {
      uVar9 = 0;
      do {
        if (((&DAT_00424680)[(char)uVar11 + 1] & 2) == 0) {
          uVar12 = ((uint)uVar11 | 0x20) - 0x57;
        }
        else {
          uVar12 = (uint)uVar11 - 0x30;
        }
        pbVar5 = pbVar5 + 1;
        bVar3 = *pbVar5;
        uVar11 = (ulong)bVar3;
        uVar9 = uVar9 * 0x10 + (ulong)(uVar12 & 0xff);
        bVar1 = (&DAT_00424681)[uVar11];
      } while ((bVar1 & 0x10) != 0);
LAB_0040a938:
      bVar2 = false;
    }
    while ((bVar1 & 8) != 0) {
      pbVar5 = pbVar5 + 1;
      bVar3 = *pbVar5;
      bVar1 = (&DAT_00424681)[bVar3];
    }
    if ((bVar3 != 0) || (bVar2)) goto LAB_0040a8db;
    *(undefined1 *)(param_2 + 1) = 3;
    if (uVar14 != 0) {
      uVar9 = -uVar9;
    }
    lVar6 = (long)pbVar5 - (long)param_1;
    *param_2 = uVar9;
LAB_0040a985:
    lVar6 = lVar6 + 1;
  }
  else {
    bVar1 = (&DAT_00424681)[bVar3];
    pbVar5 = pbVar4;
    if ((bVar1 & 2) == 0) goto LAB_0040aa40;
    uVar9 = 0;
    uVar11 = (ulong)((int)(char)bVar3 - 0x30);
    do {
      pbVar5 = pbVar5 + 1;
      uVar9 = uVar11 + uVar9 * 10;
      bVar3 = *pbVar5;
      bVar1 = (&DAT_00424681)[bVar3];
      if ((bVar1 & 2) == 0) goto LAB_0040a938;
      uVar11 = (ulong)((int)(char)bVar3 - 0x30U);
    } while ((uVar9 < 0xccccccccccccccc) ||
            ((uVar9 == 0xccccccccccccccc && ((int)((int)(char)bVar3 - 0x30U) <= (int)(uVar14 + 7))))
            );
LAB_0040a8db:
    pbVar4 = (byte *)strpbrk((char *)param_1,".xXnN");
    if (pbVar4 == (byte *)0x0) {
      bVar3 = 0;
LAB_0040a906:
      lVar6 = FUN_0040a1c0(param_1,&local_100,bVar3);
      if (lVar6 != 0) {
        lVar6 = lVar6 - (long)param_1;
LAB_0040a922:
        *(undefined1 *)(param_2 + 1) = 0x13;
        *param_2 = local_100;
        goto LAB_0040a985;
      }
      pcVar7 = strchr((char *)param_1,0x2e);
      if ((pcVar7 != (char *)0x0) && (sVar8 = strlen((char *)param_1), sVar8 < 0xc9)) {
        uVar9 = sVar8 + 1;
        pbVar4 = param_1;
        pcVar13 = local_f8;
        if (7 < (uint)uVar9) {
          for (uVar11 = uVar9 >> 3 & 0x1fffffff; uVar11 != 0; uVar11 = uVar11 - 1) {
            *(undefined8 *)pcVar13 = *(undefined8 *)pbVar4;
            pbVar4 = pbVar4 + (ulong)bVar15 * -0x10 + 8;
            pcVar13 = pcVar13 + ((ulong)bVar15 * -2 + 1) * 8;
          }
        }
        lVar6 = 0;
        if ((uVar9 & 4) != 0) {
          *(undefined4 *)pcVar13 = *(undefined4 *)pbVar4;
          lVar6 = 4;
        }
        if ((uVar9 & 2) != 0) {
          *(undefined2 *)(pcVar13 + lVar6) = *(undefined2 *)(pbVar4 + lVar6);
          lVar6 = lVar6 + 2;
        }
        if ((uVar9 & 1) != 0) {
          pcVar13[lVar6] = pbVar4[lVar6];
        }
        plVar10 = localeconv();
        pcVar7[(long)local_f8 - (long)param_1] = *plVar10->decimal_point;
        lVar6 = FUN_0040a1c0(local_f8,&local_100,bVar3);
        if ((lVar6 != 0) && (lVar6 = lVar6 - (long)local_f8, param_1 + lVar6 != (byte *)0x0))
        goto LAB_0040a922;
      }
    }
    else {
      bVar3 = *pbVar4 | 0x20;
      if (bVar3 != 0x6e) goto LAB_0040a906;
    }
    lVar6 = 0;
  }
  return lVar6;
}



// ==================================================
// Function: FUN_0040ab10
// ==================================================

int FUN_0040ab10(double *param_1,char *param_2)

{
  double dVar1;
  int iVar2;
  size_t sVar3;
  lconv *plVar4;
  double dVar5;
  
  dVar1 = *param_1;
  if (*(char *)(param_1 + 1) == '\x03') {
    iVar2 = snprintf(param_2,0x40,"%lld",dVar1);
    return iVar2;
  }
  iVar2 = snprintf(param_2,0x40,"%.15g",dVar1);
  dVar5 = strtod(param_2,(char **)0x0);
  if (dVar1 != dVar5) {
    iVar2 = snprintf(param_2,0x40,"%.17g",dVar1);
  }
  sVar3 = strspn(param_2,"-0123456789");
  if (param_2[sVar3] == '\0') {
    plVar4 = localeconv();
    param_2[iVar2] = *plVar4->decimal_point;
    param_2[iVar2 + 1] = '0';
    return iVar2 + 2;
  }
  return iVar2;
}



// ==================================================
// Function: FUN_0040abf0
// ==================================================

void FUN_0040abf0(undefined8 param_1,undefined8 param_2)

{
  undefined4 uVar1;
  undefined1 auStack_48 [64];
  
  uVar1 = FUN_0040ab10(param_2,auStack_48);
  FUN_0040a240(param_1,auStack_48,uVar1);
  return;
}



// ==================================================
// Function: FUN_0040ac20
// ==================================================

void FUN_0040ac20(undefined8 param_1,long *param_2)

{
  undefined4 uVar1;
  long lVar2;
  undefined1 auStack_58 [72];
  
  uVar1 = FUN_0040ab10(param_2,auStack_58);
  lVar2 = FUN_0040c3c0(param_1,auStack_58,uVar1);
  *param_2 = lVar2;
  *(byte *)(param_2 + 1) = *(byte *)(lVar2 + 8) | 0x40;
  return;
}



// ==================================================
// Function: FUN_0040ac60
// ==================================================

long FUN_0040ac60(long param_1,char *param_2,uint *param_3)

{
  uint uVar1;
  long lVar2;
  char cVar3;
  int iVar4;
  char *pcVar5;
  size_t sVar6;
  undefined8 *puVar7;
  long *plVar8;
  int *piVar9;
  undefined4 *puVar10;
  long lVar11;
  char *__s;
  undefined8 uVar12;
  undefined8 local_158;
  undefined1 local_150;
  long local_118;
  undefined1 *local_110;
  undefined8 local_108;
  undefined8 local_100;
  undefined4 local_f8;
  undefined1 local_f4 [220];
  
  local_110 = local_f4;
  local_108 = 0xdb;
  local_100 = 0;
  local_f8 = 0;
  local_118 = param_1;
  do {
    pcVar5 = strchr(param_2,0x25);
    if (pcVar5 == (char *)0x0) {
      sVar6 = strlen(param_2);
      FUN_0040a240(&local_118,param_2,sVar6);
      lVar2 = local_118;
      cVar3 = FUN_00405ac0(local_118,FUN_0040a340,&local_118);
      lVar11 = 0;
      if (cVar3 == '\0') {
        lVar11 = *(long *)(*(long *)(lVar2 + 0x10) + -0x10);
        if (*(char *)(lVar11 + 0xb) < '\0') {
          lVar11 = *(long *)(lVar11 + 0x18);
        }
        else {
          lVar11 = lVar11 + 0x18;
        }
      }
      if (local_110 != local_f4) {
        FUN_00409fe0(lVar2,local_110,local_108);
      }
      return lVar11;
    }
    FUN_0040a240(&local_118,param_2,(long)pcVar5 - (long)param_2);
    switch(pcVar5[1]) {
    case '%':
      FUN_0040a240(&local_118,&DAT_0042323a,1);
      break;
    default:
      FUN_0040a240(&local_118,pcVar5,2);
      break;
    case 'I':
      uVar1 = *param_3;
      if (uVar1 < 0x30) {
        plVar8 = (long *)((ulong)uVar1 + *(long *)(param_3 + 4));
        *param_3 = uVar1 + 8;
      }
      else {
        plVar8 = *(long **)(param_3 + 2);
        *(long **)(param_3 + 2) = plVar8 + 1;
      }
      local_158 = *plVar8;
      goto LAB_0040ae86;
    case 'U':
      uVar1 = *param_3;
      if (uVar1 < 0x30) {
        *param_3 = uVar1 + 8;
        uVar12 = *(undefined8 *)((ulong)uVar1 + *(long *)(param_3 + 4));
        if (0x7f < (uint)uVar12) goto LAB_0040af8a;
LAB_0040ae47:
        local_158 = CONCAT17((char)uVar12,(undefined7)local_158);
        iVar4 = 1;
        lVar11 = 7;
      }
      else {
        puVar7 = *(undefined8 **)(param_3 + 2);
        *(undefined8 **)(param_3 + 2) = puVar7 + 1;
        uVar12 = *puVar7;
        if ((uint)uVar12 < 0x80) goto LAB_0040ae47;
LAB_0040af8a:
        iVar4 = FUN_0040a490(&local_158);
        lVar11 = 8 - (long)iVar4;
      }
      FUN_0040a240(&local_118,(long)&local_158 + lVar11,iVar4);
      break;
    case 'c':
      uVar1 = *param_3;
      if (uVar1 < 0x30) {
        puVar10 = (undefined4 *)((ulong)uVar1 + *(long *)(param_3 + 4));
        *param_3 = uVar1 + 8;
      }
      else {
        puVar10 = *(undefined4 **)(param_3 + 2);
        *(undefined4 **)(param_3 + 2) = puVar10 + 2;
      }
      local_158 = CONCAT71(local_158._1_7_,(char)*puVar10);
      FUN_0040a240(&local_118,&local_158,1);
      break;
    case 'd':
      uVar1 = *param_3;
      if (uVar1 < 0x30) {
        piVar9 = (int *)((ulong)uVar1 + *(long *)(param_3 + 4));
        *param_3 = uVar1 + 8;
      }
      else {
        piVar9 = *(int **)(param_3 + 2);
        *(int **)(param_3 + 2) = piVar9 + 2;
      }
      local_158 = (long)*piVar9;
LAB_0040ae86:
      local_150 = 3;
      FUN_0040abf0(&local_118,&local_158);
      break;
    case 'f':
      uVar1 = param_3[1];
      if (uVar1 < 0xb0) {
        plVar8 = (long *)((ulong)uVar1 + *(long *)(param_3 + 4));
        param_3[1] = uVar1 + 0x10;
      }
      else {
        plVar8 = *(long **)(param_3 + 2);
        *(long **)(param_3 + 2) = plVar8 + 1;
      }
      local_158 = *plVar8;
      local_150 = 0x13;
      FUN_0040abf0(&local_118,&local_158);
      break;
    case 'p':
      uVar1 = *param_3;
      if (uVar1 < 0x30) {
        puVar7 = (undefined8 *)((ulong)uVar1 + *(long *)(param_3 + 4));
        *param_3 = uVar1 + 8;
      }
      else {
        puVar7 = *(undefined8 **)(param_3 + 2);
        *(undefined8 **)(param_3 + 2) = puVar7 + 1;
      }
      iVar4 = snprintf((char *)&local_158,0x40,"%p",*puVar7);
      FUN_0040a240(&local_118,&local_158,iVar4);
      break;
    case 's':
      uVar1 = *param_3;
      if (uVar1 < 0x30) {
        *param_3 = uVar1 + 8;
        __s = *(char **)((ulong)uVar1 + *(long *)(param_3 + 4));
        if (__s == (char *)0x0) goto LAB_0040b022;
LAB_0040ad0f:
        sVar6 = strlen(__s);
      }
      else {
        plVar8 = *(long **)(param_3 + 2);
        *(long **)(param_3 + 2) = plVar8 + 1;
        __s = (char *)*plVar8;
        if (__s != (char *)0x0) goto LAB_0040ad0f;
LAB_0040b022:
        sVar6 = 6;
        __s = "(null)";
      }
      FUN_0040a240(&local_118,__s,sVar6);
    }
    param_2 = pcVar5 + 2;
  } while( true );
}



// ==================================================
// Function: FUN_0040b050
// ==================================================

void FUN_0040b050(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  long lVar1;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined1 *local_c8;
  undefined1 *local_c0;
  undefined1 local_b8 [16];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c8 = &stack0x00000008;
  local_d0 = 0x10;
  local_c0 = local_b8;
  local_cc = 0x30;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  lVar1 = FUN_0040ac60(param_9,param_10,&local_d0);
  if (lVar1 != 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_9,4);
}



// ==================================================
// Function: FUN_0040b100
// ==================================================

void FUN_0040b100(undefined8 *param_1,char *param_2,ulong param_3)

{
  char cVar1;
  undefined8 uVar2;
  uint uVar3;
  char *pcVar4;
  long lVar5;
  void *pvVar6;
  uint uVar7;
  undefined2 *puVar8;
  undefined2 *puVar9;
  ulong uVar10;
  ulong uVar11;
  
  if (*param_2 == '=') {
    if (0x3c < param_3) {
      uVar2 = *(undefined8 *)(param_2 + 9);
      *param_1 = *(undefined8 *)(param_2 + 1);
      param_1[1] = uVar2;
      uVar2 = *(undefined8 *)(param_2 + 0x19);
      param_1[2] = *(undefined8 *)(param_2 + 0x11);
      param_1[3] = uVar2;
      uVar2 = *(undefined8 *)(param_2 + 0x29);
      param_1[4] = *(undefined8 *)(param_2 + 0x21);
      param_1[5] = uVar2;
      param_1[6] = *(undefined8 *)(param_2 + 0x31);
      *(undefined2 *)(param_1 + 7) = *(undefined2 *)(param_2 + 0x39);
      cVar1 = param_2[0x3b];
      *(undefined1 *)((long)param_1 + 0x3b) = 0;
      *(char *)((long)param_1 + 0x3a) = cVar1;
      return;
    }
  }
  else {
    if (*param_2 != '@') {
      pcVar4 = strchr(param_2,10);
      *(undefined1 *)(param_1 + 1) = 0x22;
      *param_1 = 0x20676e697274735b;
      pvVar6 = (void *)((long)param_1 + 9);
      if ((param_3 < 0x2d) && (pcVar4 == (char *)0x0)) {
        pvVar6 = memcpy(pvVar6,param_2,param_3);
        puVar9 = (undefined2 *)(param_3 + (long)pvVar6);
      }
      else {
        if (pcVar4 != (char *)0x0) {
          param_3 = (long)pcVar4 - (long)param_2;
        }
        if (0x2d < param_3) {
          param_3 = 0x2d;
        }
        uVar3 = (uint)param_3;
        if (uVar3 < 8) {
          if ((param_3 & 4) == 0) {
            if ((uVar3 != 0) && (*(char *)((long)param_1 + 9) = *param_2, (param_3 & 2) != 0)) {
              *(undefined2 *)((long)param_1 + (param_3 & 0xffffffff) + 7) =
                   *(undefined2 *)(param_2 + ((param_3 & 0xffffffff) - 2));
            }
          }
          else {
            *(undefined4 *)((long)param_1 + 9) = *(undefined4 *)param_2;
            *(undefined4 *)((long)param_1 + (param_3 & 0xffffffff) + 5) =
                 *(undefined4 *)(param_2 + ((param_3 & 0xffffffff) - 4));
          }
        }
        else {
          uVar11 = (long)param_1 + 0x11U & 0xfffffffffffffff8;
          *(undefined8 *)((long)param_1 + 9) = *(undefined8 *)param_2;
          *(undefined8 *)((long)param_1 + (param_3 & 0xffffffff) + 1) =
               *(undefined8 *)(param_2 + ((param_3 & 0xffffffff) - 8));
          lVar5 = (long)pvVar6 - uVar11;
          uVar3 = (int)lVar5 + uVar3 & 0xfffffff8;
          if (7 < uVar3) {
            uVar7 = 0;
            do {
              uVar10 = (ulong)uVar7;
              uVar7 = uVar7 + 8;
              *(undefined8 *)(uVar11 + uVar10) = *(undefined8 *)(param_2 + (uVar10 - lVar5));
            } while (uVar7 < uVar3);
          }
        }
        puVar8 = (undefined2 *)(param_3 + (long)pvVar6);
        *puVar8 = 0x2e2e;
        puVar9 = (undefined2 *)((long)puVar8 + 3);
        *(undefined1 *)(puVar8 + 1) = 0x2e;
      }
      *(undefined1 *)(puVar9 + 1) = 0;
      *puVar9 = 0x5d22;
      return;
    }
    if (0x3c < param_3) {
      param_2 = param_2 + (param_3 - 0x38);
      *(undefined1 *)((long)param_1 + 2) = 0x2e;
      *(undefined2 *)param_1 = 0x2e2e;
      uVar2 = *(undefined8 *)(param_2 + 8);
      *(undefined8 *)((long)param_1 + 3) = *(undefined8 *)param_2;
      *(undefined8 *)((long)param_1 + 0xb) = uVar2;
      uVar2 = *(undefined8 *)(param_2 + 0x18);
      *(undefined8 *)((long)param_1 + 0x13) = *(undefined8 *)(param_2 + 0x10);
      *(undefined8 *)((long)param_1 + 0x1b) = uVar2;
      uVar2 = *(undefined8 *)(param_2 + 0x28);
      *(undefined8 *)((long)param_1 + 0x23) = *(undefined8 *)(param_2 + 0x20);
      *(undefined8 *)((long)param_1 + 0x2b) = uVar2;
      *(undefined8 *)((long)param_1 + 0x33) = *(undefined8 *)(param_2 + 0x30);
      *(char *)((long)param_1 + 0x3b) = param_2[0x38];
      return;
    }
  }
  memcpy(param_1,param_2 + 1,param_3);
  return;
}



// ==================================================
// Function: FUN_0040b300
// ==================================================

bool FUN_0040b300(uint param_1)

{
  if ((param_1 & 0x7f) != 0x4e) {
    return ((&DAT_00423600)[param_1 & 0x7f] & 0x20) != 0 && (param_1 & 0xff0000) == 0;
  }
  return (param_1 & 0x3f0000) == 0;
}



// ==================================================
// Function: FUN_0040b340
// ==================================================

void FUN_0040b340(long param_1,undefined8 param_2)

{
  long lVar1;
  undefined1 *puVar2;
  
  lVar1 = FUN_0040a0a0(param_2,0x2d0,0);
  *(long *)(param_1 + 0x30) = lVar1;
  puVar2 = (undefined1 *)(lVar1 + 8);
  *(long *)(param_1 + 0x40) = lVar1;
  do {
    *puVar2 = 0;
    puVar2 = puVar2 + 0x10;
  } while (puVar2 != (undefined1 *)(lVar1 + 0x2d8));
  *(long *)(param_1 + 0x60) = lVar1;
  *(long *)(param_1 + 0x28) = lVar1 + 0x280;
  *(long *)(param_1 + 0x20) = param_1 + 0x60;
  *(undefined1 *)(lVar1 + 8) = 0;
  *(long *)(param_1 + 0x68) = lVar1 + 0x150;
  *(undefined8 *)(param_1 + 0x80) = 0;
  *(undefined4 *)(param_1 + 0x9c) = 0x8000;
  *(undefined1 *)(param_1 + 0xb) = 0;
  *(undefined8 *)(param_1 + 0xa8) = 0;
  *(long *)(param_1 + 0x10) = lVar1 + 0x10;
  return;
}



// ==================================================
// Function: FUN_0040b3d0
// ==================================================

void FUN_0040b3d0(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  long local_28;
  undefined1 local_20;
  
  lVar1 = *(long *)(param_1 + 0x18);
  FUN_0040b340(param_1,param_1);
  uVar2 = FUN_0040d4a0(param_1);
  *(undefined1 *)(lVar1 + 0x48) = 0x45;
  *(undefined8 *)(lVar1 + 0x40) = uVar2;
  FUN_0040cd20(param_1,uVar2,3,0);
  local_20 = 1;
  FUN_0040ddb0(param_1,uVar2,1,&local_28);
  local_20 = 0x48;
  local_28 = param_1;
  FUN_0040ddb0(param_1,uVar2,3,&local_28);
  local_28 = FUN_0040d4a0(param_1);
  local_20 = 0x45;
  FUN_0040ddb0(param_1,uVar2,2,&local_28);
  FUN_0040c260(param_1);
  FUN_0040e150(param_1);
  FUN_00416c70(param_1);
  *(undefined1 *)(lVar1 + 0x6e) = 0;
  *(undefined1 *)(lVar1 + 0x58) = 0;
  return;
}



// ==================================================
// Function: FUN_0040b4a0
// ==================================================

void FUN_0040b4a0(long param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *(long *)(param_1 + 0x78);
  *(long *)(param_1 + 0x20) = param_1 + 0x60;
  *(undefined8 *)(param_1 + 0x78) = 0;
  while (lVar1 != 0) {
    lVar2 = *(long *)(lVar1 + 0x18);
    FUN_00409fe0(param_1,lVar1,0x40);
    *(int *)(param_1 + 0xb8) = *(int *)(param_1 + 0xb8) + -1;
    lVar1 = lVar2;
  }
  FUN_00409fe0(param_1,*(long *)(param_1 + 0x30),
               (long)((int)(*(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x30) >> 4) + 5) << 4);
  return;
}



// ==================================================
// Function: FUN_0040b510
// ==================================================

void FUN_0040b510(long param_1)

{
  undefined8 *puVar1;
  long lVar2;
  
  puVar1 = *(undefined8 **)(param_1 + 0x18);
  if ((*(byte *)(puVar1 + 0xb) & 0xf) == 0) {
    *(long *)(param_1 + 0x20) = param_1 + 0x60;
    lVar2 = *(long *)(param_1 + 0x30);
    *(long *)(param_1 + 0x60) = lVar2;
    *(undefined1 *)(lVar2 + 8) = 0;
    *(long *)(param_1 + 0x68) = lVar2 + 0x150;
    *(undefined8 *)(param_1 + 0x80) = 0;
    *(undefined4 *)(param_1 + 0x9c) = 0x8000;
    *(undefined1 *)(param_1 + 0xb) = 0;
    *(undefined8 *)(param_1 + 0xa8) = 0;
    FUN_00407050(param_1,1,0);
    *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x30) + 0x10;
  }
  FUN_00409b60(param_1);
  FUN_00409fe0(param_1,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x30),
               (long)*(int *)(*(long *)(param_1 + 0x18) + 0x3c) << 3);
  if (*(long *)(param_1 + 0x30) != 0) {
    FUN_0040b4a0(param_1);
  }
                    /* WARNING: Could not recover jumptable at 0x0040b5c7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)*puVar1)(puVar1[1],puVar1,0x680,0);
  return;
}



// ==================================================
// Function: FUN_0040b5d0
// ==================================================

void FUN_0040b5d0(long param_1,long param_2)

{
  long lVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_1 + 0x10) - *(long *)(param_1 + 0x18);
  lVar1 = 0x7fffffffffffffff - lVar2;
  if (param_2 < lVar1) {
    lVar1 = param_2;
  }
  *(long *)(param_1 + 0x18) = lVar1;
  *(long *)(param_1 + 0x10) = lVar2 + lVar1;
  return;
}



// ==================================================
// Function: FUN_0040b600
// ==================================================

void FUN_0040b600(long param_1)

{
  long lVar1;
  long lVar2;
  
  lVar2 = FUN_0040a0a0(param_1,0x40,0);
  lVar1 = *(long *)(param_1 + 0x20);
  *(long *)(lVar1 + 0x18) = lVar2;
  *(long *)(lVar2 + 0x10) = lVar1;
  *(undefined8 *)(lVar2 + 0x18) = 0;
  *(undefined4 *)(lVar2 + 0x28) = 0;
  *(int *)(param_1 + 0xb8) = *(int *)(param_1 + 0xb8) + 1;
  return;
}



// ==================================================
// Function: FUN_0040b640
// ==================================================

void FUN_0040b640(long param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  
  lVar1 = *(long *)(*(long *)(param_1 + 0x20) + 0x18);
  if (lVar1 != 0) {
    lVar2 = *(long *)(lVar1 + 0x18);
    while (lVar2 != 0) {
      lVar3 = *(long *)(lVar2 + 0x18);
      *(long *)(lVar1 + 0x18) = lVar3;
      *(int *)(param_1 + 0xb8) = *(int *)(param_1 + 0xb8) + -1;
      FUN_00409fe0(param_1,lVar2,0x40);
      if (lVar3 == 0) {
        return;
      }
      lVar2 = *(long *)(lVar3 + 0x18);
      *(long *)(lVar3 + 0x10) = lVar1;
      lVar1 = lVar3;
    }
  }
  return;
}



// ==================================================
// Function: FUN_0040b6a0
// ==================================================

ulong FUN_0040b6a0(long param_1)

{
  ushort uVar1;
  ulong uVar2;
  
  uVar1 = *(ushort *)(param_1 + 0xb0);
  if (uVar1 == 200) {
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"C stack overflow");
  }
  if (uVar1 < 0xdc) {
    return (ulong)uVar1;
  }
  FUN_00405b40();
  uVar2 = ((ulong)*(uint *)(param_1 + 0xb8) + 4) * 0x40;
  if (*(long *)(param_1 + 0x30) != 0) {
    uVar2 = uVar2 + (ulong)((int)(*(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x30) >> 4) + 5) *
                    0x10;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_0040b6d0
// ==================================================

long FUN_0040b6d0(long param_1)

{
  long lVar1;
  
  lVar1 = ((ulong)*(uint *)(param_1 + 0xb8) + 4) * 0x40;
  if (*(long *)(param_1 + 0x30) != 0) {
    lVar1 = lVar1 + (ulong)((int)(*(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x30) >> 4) + 5) *
                    0x10;
  }
  return lVar1;
}



// ==================================================
// Function: FUN_0040b700
// ==================================================

long FUN_0040b700(long param_1)

{
  undefined4 uVar1;
  long lVar2;
  long *plVar3;
  undefined8 uVar4;
  long lVar5;
  
  lVar2 = *(long *)(param_1 + 0x18);
  if (*(long *)(lVar2 + 0x18) < 1) {
    FUN_00409c10();
  }
  lVar5 = FUN_00409970(param_1,8,0x100,8);
  plVar3 = *(long **)(param_1 + 0x10);
  *(undefined1 *)(plVar3 + 1) = 0x48;
  *plVar3 = lVar5;
  *(long **)(param_1 + 0x10) = plVar3 + 2;
  *(undefined8 *)(lVar5 + 0xa0) = 0;
  *(undefined2 *)(lVar5 + 10) = 1;
  *(undefined4 *)(lVar5 + 0xc4) = 0;
  *(undefined8 *)(lVar5 + 0xd0) = 0;
  uVar1 = *(undefined4 *)(param_1 + 0xc4);
  *(undefined4 *)(lVar5 + 0xbc) = 0;
  *(undefined4 *)(lVar5 + 0xc4) = uVar1;
  uVar1 = *(undefined4 *)(param_1 + 0xbc);
  uVar4 = *(undefined8 *)(param_1 + 0xa0);
  *(long *)(lVar5 + 0x18) = lVar2;
  *(undefined8 *)(lVar5 + 0x30) = 0;
  *(undefined8 *)(lVar5 + 0x20) = 0;
  *(undefined4 *)(lVar5 + 0xb8) = 0;
  *(long *)(lVar5 + 0x50) = lVar5;
  *(undefined4 *)(lVar5 + 0xb0) = 0;
  *(undefined8 *)(lVar5 + 0x58) = 0;
  *(undefined8 *)(lVar5 + 0x38) = 0;
  *(undefined8 *)(lVar5 + 0xa8) = 0;
  *(undefined4 *)(lVar5 + 0xb4) = 0;
  *(undefined8 *)(lVar5 + 0x78) = 0;
  *(undefined8 *)(lVar5 + 0x70) = 0;
  *(undefined4 *)(lVar5 + 0xbc) = uVar1;
  *(undefined8 *)(lVar5 + 0xa0) = uVar4;
  *(undefined4 *)(lVar5 + 0xc0) = uVar1;
  *(undefined8 *)(lVar5 + -8) = *(undefined8 *)(lVar2 + 0x580);
  FUN_0040b340(lVar5,param_1);
  return lVar5;
}



// ==================================================
// Function: FUN_0040b840
// ==================================================

void FUN_0040b840(undefined8 param_1,long param_2)

{
  FUN_004074e0(param_2,*(undefined8 *)(param_2 + 0x30));
  if (*(long *)(param_2 + 0x30) != 0) {
    FUN_0040b4a0(param_2);
  }
  FUN_00409fe0(param_1,param_2 + -8,0x100);
  return;
}



// ==================================================
// Function: FUN_0040b880
// ==================================================

undefined4 FUN_0040b880(long param_1,char param_2)

{
  undefined4 uVar1;
  long lVar2;
  
  *(long *)(param_1 + 0x20) = param_1 + 0x60;
  lVar2 = *(long *)(param_1 + 0x30);
  *(long *)(param_1 + 0x60) = lVar2;
  *(undefined1 *)(lVar2 + 8) = 0;
  if (param_2 == '\x01') {
    param_2 = '\0';
  }
  *(long *)(param_1 + 0x68) = lVar2 + 0x150;
  *(undefined8 *)(param_1 + 0x80) = 0;
  *(undefined4 *)(param_1 + 0x9c) = 0x8000;
  *(undefined1 *)(param_1 + 0xb) = 0;
  *(undefined8 *)(param_1 + 0xa8) = 0;
  uVar1 = FUN_00407050(param_1,1,param_2);
  lVar2 = *(long *)(param_1 + 0x30);
  if ((char)uVar1 == '\0') {
    *(long *)(param_1 + 0x10) = lVar2 + 0x10;
  }
  else {
    FUN_004057b0(param_1,(char)uVar1);
    lVar2 = *(long *)(param_1 + 0x30);
  }
  FUN_00405bb0(param_1,*(long *)(*(long *)(param_1 + 0x20) + 8) - lVar2 >> 4,0);
  return uVar1;
}



// ==================================================
// Function: FUN_0040b940
// ==================================================

undefined8 *
FUN_0040b940(code *param_1,code *param_2,undefined8 param_3,undefined8 param_4,undefined8 param_5,
            undefined8 param_6)

{
  undefined8 *puVar1;
  byte bVar2;
  undefined1 uVar3;
  char cVar4;
  ulong uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  undefined4 extraout_EDX;
  code *pcVar8;
  
  if (param_2 == (code *)0x0) {
    *(undefined4 *)(param_1 + 0xb0) = 0;
    bVar2 = FUN_0040b880(param_1,param_1[0xb]);
    return (undefined8 *)(ulong)bVar2;
  }
  *(uint *)(param_1 + 0xb0) = (uint)*(ushort *)(param_2 + 0xb0);
  uVar5 = FUN_0040b880(param_1,param_1[0xb]);
  if (param_2 != param_1) {
    return (undefined8 *)(uVar5 & 0xff);
  }
  uVar5 = uVar5 & 0xff;
  pcVar8 = param_2;
  FUN_00405a80();
  puVar6 = (undefined8 *)(*pcVar8)(uVar5,0,8,0x680,param_5,param_6,param_1,param_2);
  if (puVar6 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  *(undefined1 *)((long)puVar6 + 0x6a) = 8;
  puVar1 = puVar6 + 0xb1;
  puVar6[0xe] = puVar1;
  *(undefined2 *)((long)puVar6 + 0x592) = 1;
  *(undefined2 *)(puVar6 + 0xb2) = 0x808;
  puVar6[0xc5] = 0;
  puVar6[0xb4] = puVar6;
  puVar6[0xb7] = 0;
  puVar6[0xb5] = 0;
  *(undefined4 *)(puVar6 + 200) = 0;
  puVar6[0xbb] = puVar1;
  puVar6[0xbc] = 0;
  *(undefined4 *)((long)puVar6 + 0x64c) = 0;
  *(undefined8 *)((long)puVar6 + 0x644) = 0;
  puVar6[0xb8] = 0;
  puVar6[0xc0] = 0;
  puVar6[0xbf] = 0;
  puVar6[0xcb] = 0;
  puVar6[0xb1] = 0;
  puVar6[0xc6] = 0;
  puVar6[199] = 0x10000;
  *puVar6 = pcVar8;
  puVar6[1] = uVar5;
  puVar6[0xae] = 0;
  puVar6[0xaf] = 0;
  *(undefined4 *)(puVar6 + 0xc) = extraout_EDX;
  puVar6[6] = 0;
  puVar6[7] = 0;
  *(undefined1 *)(puVar6 + 9) = 0;
  puVar6[0x20] = 0;
  *(undefined1 *)((long)puVar6 + 0x6b) = 8;
  *(undefined4 *)((long)puVar6 + 0x6c) = 0x20000;
  puVar6[0x17] = 0;
  puVar6[0x16] = 0;
  puVar6[0x10] = 0;
  puVar6[0x1a] = 0;
  puVar6[0x19] = 0;
  puVar6[0x18] = 0;
  puVar6[0x1b] = 0;
  puVar6[0x1e] = 0;
  puVar6[0x1d] = 0;
  puVar6[0x1c] = 0;
  puVar6[0xf] = 0;
  puVar6[0x12] = 0;
  puVar6[0x11] = 0;
  puVar6[0x15] = 0;
  puVar6[0x14] = 0;
  puVar6[0x13] = 0;
  puVar6[0x1f] = 0;
  puVar6[2] = 0x680;
  puVar6[4] = 0;
  puVar6[3] = 0;
  puVar6[10] = 0;
  *(undefined1 *)(puVar6 + 0xb) = 3;
  uVar3 = FUN_0040a520(0xfa);
  *(undefined1 *)((long)puVar6 + 0x67) = uVar3;
  uVar3 = FUN_0040a520(200);
  *(undefined1 *)(puVar6 + 0xd) = uVar3;
  uVar3 = FUN_0040a520(0x2580);
  *(undefined1 *)((long)puVar6 + 0x69) = uVar3;
  uVar3 = FUN_0040a520(0x14);
  *(undefined1 *)((long)puVar6 + 100) = uVar3;
  uVar3 = FUN_0040a520(0x46);
  *(undefined1 *)((long)puVar6 + 0x66) = uVar3;
  uVar3 = FUN_0040a520(0x32);
  *(undefined1 *)((long)puVar6 + 0x65) = uVar3;
  puVar7 = puVar6 + 0x3b;
  do {
    *puVar7 = 0;
    puVar7 = puVar7 + 1;
  } while (puVar7 != puVar6 + 0x44);
  cVar4 = FUN_00405ac0(puVar1,FUN_0040b3d0,0);
  if (cVar4 == '\0') {
    return puVar1;
  }
  FUN_0040b510(puVar1);
  return (undefined8 *)0x0;
}



// ==================================================
// Function: FUN_0040b9b0
// ==================================================

undefined8 * FUN_0040b9b0(code *param_1,undefined8 param_2,undefined4 param_3)

{
  undefined8 *puVar1;
  undefined1 uVar2;
  char cVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  
  puVar4 = (undefined8 *)(*param_1)(param_2,0,8,0x680);
  if (puVar4 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  *(undefined1 *)((long)puVar4 + 0x6a) = 8;
  puVar1 = puVar4 + 0xb1;
  puVar4[0xe] = puVar1;
  *(undefined2 *)((long)puVar4 + 0x592) = 1;
  *(undefined2 *)(puVar4 + 0xb2) = 0x808;
  puVar4[0xc5] = 0;
  puVar4[0xb4] = puVar4;
  puVar4[0xb7] = 0;
  puVar4[0xb5] = 0;
  *(undefined4 *)(puVar4 + 200) = 0;
  puVar4[0xbb] = puVar1;
  puVar4[0xbc] = 0;
  *(undefined4 *)((long)puVar4 + 0x64c) = 0;
  *(undefined8 *)((long)puVar4 + 0x644) = 0;
  puVar4[0xb8] = 0;
  puVar4[0xc0] = 0;
  puVar4[0xbf] = 0;
  puVar4[0xcb] = 0;
  puVar4[0xb1] = 0;
  puVar4[0xc6] = 0;
  puVar4[199] = 0x10000;
  *puVar4 = param_1;
  puVar4[1] = param_2;
  puVar4[0xae] = 0;
  puVar4[0xaf] = 0;
  *(undefined4 *)(puVar4 + 0xc) = param_3;
  puVar4[6] = 0;
  puVar4[7] = 0;
  *(undefined1 *)(puVar4 + 9) = 0;
  puVar4[0x20] = 0;
  *(undefined1 *)((long)puVar4 + 0x6b) = 8;
  *(undefined4 *)((long)puVar4 + 0x6c) = 0x20000;
  puVar4[0x17] = 0;
  puVar4[0x16] = 0;
  puVar4[0x10] = 0;
  puVar4[0x1a] = 0;
  puVar4[0x19] = 0;
  puVar4[0x18] = 0;
  puVar4[0x1b] = 0;
  puVar4[0x1e] = 0;
  puVar4[0x1d] = 0;
  puVar4[0x1c] = 0;
  puVar4[0xf] = 0;
  puVar4[0x12] = 0;
  puVar4[0x11] = 0;
  puVar4[0x15] = 0;
  puVar4[0x14] = 0;
  puVar4[0x13] = 0;
  puVar4[0x1f] = 0;
  puVar4[2] = 0x680;
  puVar4[4] = 0;
  puVar4[3] = 0;
  puVar4[10] = 0;
  *(undefined1 *)(puVar4 + 0xb) = 3;
  uVar2 = FUN_0040a520(0xfa);
  *(undefined1 *)((long)puVar4 + 0x67) = uVar2;
  uVar2 = FUN_0040a520(200);
  *(undefined1 *)(puVar4 + 0xd) = uVar2;
  uVar2 = FUN_0040a520(0x2580);
  *(undefined1 *)((long)puVar4 + 0x69) = uVar2;
  uVar2 = FUN_0040a520(0x14);
  *(undefined1 *)((long)puVar4 + 100) = uVar2;
  uVar2 = FUN_0040a520(0x46);
  *(undefined1 *)((long)puVar4 + 0x66) = uVar2;
  uVar2 = FUN_0040a520(0x32);
  *(undefined1 *)((long)puVar4 + 0x65) = uVar2;
  puVar5 = puVar4 + 0x3b;
  do {
    *puVar5 = 0;
    puVar5 = puVar5 + 1;
  } while (puVar5 != puVar4 + 0x44);
  cVar3 = FUN_00405ac0(puVar1,FUN_0040b3d0,0);
  if (cVar3 == '\0') {
    return puVar1;
  }
  FUN_0040b510(puVar1);
  return (undefined8 *)0x0;
}



// ==================================================
// Function: FUN_0040bc90
// ==================================================

void FUN_0040bc90(long param_1)

{
  FUN_0040b510(*(long *)(param_1 + 0x18) + 0x588);
  return;
}



// ==================================================
// Function: FUN_0040bca0
// ==================================================

void FUN_0040bca0(long param_1)

{
  code *UNRECOVERED_JUMPTABLE;
  
  UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 0x18) + 0x570);
  if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x0040bcb7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x578));
    return;
  }
  return;
}



// ==================================================
// Function: FUN_0040bcd0
// ==================================================

void FUN_0040bcd0(long param_1,undefined8 param_2)

{
  long lVar1;
  code *UNRECOVERED_JUMPTABLE;
  long lVar2;
  char *pcVar3;
  
  pcVar3 = "error object is not a string";
  if ((*(byte *)(*(long *)(param_1 + 0x10) + -8) & 0xf) == 4) {
    lVar2 = *(long *)(*(long *)(param_1 + 0x10) + -0x10);
    if (-1 < *(char *)(lVar2 + 0xb)) {
      lVar1 = *(long *)(param_1 + 0x18);
      pcVar3 = (char *)(lVar2 + 0x18);
      UNRECOVERED_JUMPTABLE = *(code **)(lVar1 + 0x570);
      goto joined_r0x0040bdce;
    }
    pcVar3 = *(char **)(lVar2 + 0x18);
  }
  lVar1 = *(long *)(param_1 + 0x18);
  UNRECOVERED_JUMPTABLE = *(code **)(lVar1 + 0x570);
joined_r0x0040bdce:
  if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
    (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(lVar1 + 0x578),"error in ",1);
    UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 0x18) + 0x570);
    if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
      (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x578),param_2,1);
      UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 0x18) + 0x570);
      if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
        (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x578),&DAT_0042367c,1)
        ;
        UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 0x18) + 0x570);
        if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
          (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x578),pcVar3,1);
          UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 0x18) + 0x570);
          if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x0040bda9. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            (*UNRECOVERED_JUMPTABLE)(*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x578),")",0);
            return;
          }
        }
      }
    }
  }
  return;
}



// ==================================================
// Function: FUN_0040bdf0
// ==================================================

void FUN_0040bdf0(long param_1,char *param_2)

{
  undefined4 uVar1;
  long lVar2;
  undefined8 uVar3;
  
  uVar3 = 0x20;
  if ((*param_2 != -2) && (uVar3 = 0x21, *param_2 != -1)) {
    uVar3 = 0x30;
  }
  uVar1 = *(undefined4 *)(*(long *)(param_1 + 0x18) + 0x60);
  lVar2 = FUN_004099b0(param_1,0x14,uVar3);
  *(undefined4 *)(lVar2 + 0xc) = uVar1;
  *(undefined1 *)(lVar2 + 10) = 0;
  *(long *)(param_2 + 0x18) = lVar2;
  return;
}



// ==================================================
// Function: FUN_0040be40
// ==================================================

void FUN_0040be40(long *param_1,int param_2,int param_3)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  
  if (0 < param_2) {
    plVar3 = param_1;
    do {
      lVar1 = *plVar3;
      *plVar3 = 0;
      while (lVar1 != 0) {
        lVar2 = *(long *)(lVar1 + 0x10);
        *(long *)(lVar1 + 0x10) = param_1[param_3 - 1U & *(uint *)(lVar1 + 0xc)];
        param_1[param_3 - 1U & *(uint *)(lVar1 + 0xc)] = lVar1;
        lVar1 = lVar2;
      }
      plVar3 = plVar3 + 1;
    } while (param_1 + (ulong)(param_2 - 1) + 1 != plVar3);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_0040bea0
// ==================================================

bool FUN_0040bea0(long param_1,long param_2)

{
  char cVar1;
  int iVar2;
  size_t sVar3;
  size_t __n;
  void *__s2;
  void *__s1;
  
  __n = (size_t)*(char *)(param_1 + 0xb);
  if (*(char *)(param_1 + 0xb) < '\0') {
    cVar1 = *(char *)(param_2 + 0xb);
    __n = *(size_t *)(param_1 + 0x10);
    __s1 = *(void **)(param_1 + 0x18);
  }
  else {
    cVar1 = *(char *)(param_2 + 0xb);
    __s1 = (void *)(param_1 + 0x18);
  }
  if (cVar1 < '\0') {
    sVar3 = *(size_t *)(param_2 + 0x10);
    __s2 = *(void **)(param_2 + 0x18);
  }
  else {
    sVar3 = (size_t)cVar1;
    __s2 = (void *)(param_2 + 0x18);
  }
  if (__n != sVar3) {
    return false;
  }
  iVar2 = memcmp(__s1,__s2,__n);
  return iVar2 == 0;
}



// ==================================================
// Function: FUN_0040bf00
// ==================================================

void FUN_0040bf00(long param_1)

{
  uint uVar1;
  long lVar2;
  
  if (*(char *)(param_1 + 10) == '\0') {
    lVar2 = *(long *)(param_1 + 0x10);
    uVar1 = *(uint *)(param_1 + 0xc) ^ (uint)lVar2;
    while (lVar2 != 0) {
      lVar2 = lVar2 + -1;
      uVar1 = uVar1 ^ uVar1 * 0x20 + (uVar1 >> 2) +
                      (uint)*(byte *)(*(long *)(param_1 + 0x18) + lVar2);
    }
    *(uint *)(param_1 + 0xc) = uVar1;
    *(undefined1 *)(param_1 + 10) = 1;
  }
  return;
}



// ==================================================
// Function: FUN_0040bf50
// ==================================================

void FUN_0040bf50(long param_1,uint param_2)

{
  long lVar1;
  uint uVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  long lVar6;
  long lVar7;
  undefined8 *puVar8;
  
  lVar1 = (long)(int)param_2 * 8;
  lVar3 = *(long *)(param_1 + 0x18);
  uVar2 = *(uint *)(lVar3 + 0x3c);
  lVar7 = (long)(int)uVar2 * 8;
  if ((int)param_2 < (int)uVar2) {
    FUN_0040be40(*(undefined8 *)(lVar3 + 0x30),uVar2,param_2);
    lVar7 = FUN_0040a000(param_1,*(undefined8 *)(lVar3 + 0x30),lVar7,lVar1);
    if (lVar7 == 0) {
      lVar6 = *(long *)(lVar3 + 0x30);
      puVar8 = (undefined8 *)(lVar1 + lVar6);
      do {
        *puVar8 = 0;
        puVar8 = puVar8 + 1;
        uVar4 = uVar2;
        uVar5 = param_2;
      } while ((undefined8 *)(lVar6 + 8 + ((long)(int)param_2 + (ulong)(~param_2 + uVar2)) * 8) !=
               puVar8);
LAB_0040bfe8:
      FUN_0040be40(lVar6,uVar5,uVar4);
      return;
    }
    *(long *)(lVar3 + 0x30) = lVar7;
    *(uint *)(lVar3 + 0x3c) = param_2;
  }
  else {
    lVar6 = FUN_0040a000(param_1,*(undefined8 *)(lVar3 + 0x30),lVar7,lVar1);
    if (lVar6 != 0) {
      *(long *)(lVar3 + 0x30) = lVar6;
      *(uint *)(lVar3 + 0x3c) = param_2;
      if ((int)uVar2 < (int)param_2) {
        puVar8 = (undefined8 *)(lVar6 + lVar7);
        do {
          *puVar8 = 0;
          puVar8 = puVar8 + 1;
          uVar4 = param_2;
          uVar5 = uVar2;
        } while (puVar8 != (undefined8 *)
                           (lVar6 + ((long)(int)uVar2 + 1 + (ulong)((param_2 - 1) - uVar2)) * 8));
        goto LAB_0040bfe8;
      }
    }
  }
  return;
}



// ==================================================
// Function: FUN_0040c090
// ==================================================

long FUN_0040c090(long param_1,void *param_2,size_t param_3)

{
  long lVar1;
  int iVar2;
  long lVar3;
  size_t sVar4;
  uint uVar5;
  long *plVar6;
  int local_44;
  
  lVar1 = *(long *)(param_1 + 0x18);
  uVar5 = *(uint *)(lVar1 + 0x60) ^ (uint)param_3;
  sVar4 = param_3;
  while (sVar4 != 0) {
    sVar4 = sVar4 - 1;
    uVar5 = uVar5 ^ uVar5 * 0x20 + (uVar5 >> 2) + (uint)*(byte *)((long)param_2 + sVar4);
  }
  local_44 = *(int *)(lVar1 + 0x3c);
  plVar6 = (long *)(*(long *)(lVar1 + 0x30) + (ulong)(local_44 - 1U & uVar5) * 8);
  lVar3 = *plVar6;
  while( true ) {
    if (lVar3 == 0) {
      if (local_44 <= *(int *)(lVar1 + 0x38)) {
        if (*(int *)(lVar1 + 0x38) == 0x7fffffff) {
          FUN_00409ef0(param_1,1);
          if (*(int *)(lVar1 + 0x38) == 0x7fffffff) {
                    /* WARNING: Subroutine does not return */
            FUN_00405800(param_1,4);
          }
          local_44 = *(int *)(lVar1 + 0x3c);
        }
        if (local_44 < 0x40000000) {
          FUN_0040bf50(param_1,local_44 * 2);
          local_44 = *(int *)(lVar1 + 0x3c);
        }
        plVar6 = (long *)(*(long *)(lVar1 + 0x30) + (ulong)(local_44 - 1U & uVar5) * 8);
      }
      lVar3 = FUN_004099b0(param_1,4,param_3 + 0x19);
      *(uint *)(lVar3 + 0xc) = uVar5;
      *(undefined1 *)(lVar3 + 10) = 0;
      *(char *)(lVar3 + 0xb) = (char)param_3;
      *(undefined1 *)(lVar3 + 0x18 + param_3) = 0;
      memcpy((void *)(lVar3 + 0x18),param_2,param_3);
      *(long *)(lVar3 + 0x10) = *plVar6;
      *plVar6 = lVar3;
      *(int *)(lVar1 + 0x38) = *(int *)(lVar1 + 0x38) + 1;
      return lVar3;
    }
    if (((uint)(int)*(char *)(lVar3 + 0xb) == param_3) &&
       (iVar2 = memcmp(param_2,(void *)(lVar3 + 0x18),param_3), iVar2 == 0)) break;
    lVar3 = *(long *)(lVar3 + 0x10);
  }
  if (((*(byte *)(lVar1 + 0x6a) ^ 0x18) & *(byte *)(lVar3 + 9)) == 0) {
    return lVar3;
  }
  *(byte *)(lVar3 + 9) = *(byte *)(lVar3 + 9) ^ 0x18;
  return lVar3;
}



// ==================================================
// Function: FUN_0040c210
// ==================================================

void FUN_0040c210(long param_1)

{
  long *plVar1;
  
  plVar1 = (long *)(param_1 + 0x220);
  do {
    if ((*(byte *)(*plVar1 + 9) & 0x18) != 0) {
      *plVar1 = *(long *)(param_1 + 0x108);
    }
    if ((*(byte *)(plVar1[1] + 9) & 0x18) != 0) {
      plVar1[1] = *(long *)(param_1 + 0x108);
    }
    plVar1 = plVar1 + 2;
  } while (plVar1 != (long *)(param_1 + 0x570));
  return;
}



// ==================================================
// Function: FUN_0040c260
// ==================================================

void FUN_0040c260(long param_1)

{
  long lVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  lVar1 = *(long *)(param_1 + 0x18);
  puVar2 = (undefined8 *)FUN_0040a0a0(param_1,0x400,0);
  *(undefined8 **)(lVar1 + 0x30) = puVar2;
  puVar4 = puVar2;
  do {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  } while (puVar4 != puVar2 + 0x80);
  FUN_0040be40(puVar2,0,0x80);
  *(undefined4 *)(lVar1 + 0x3c) = 0x80;
  uVar3 = FUN_0040c090(param_1,"not enough memory",0x11);
  *(undefined8 *)(lVar1 + 0x108) = uVar3;
  FUN_00409940(param_1,uVar3);
  uVar3 = *(undefined8 *)(lVar1 + 0x108);
  puVar4 = (undefined8 *)(lVar1 + 0x220);
  do {
    *puVar4 = uVar3;
    puVar2 = puVar4 + 2;
    puVar4[1] = uVar3;
    puVar4 = puVar2;
  } while ((undefined8 *)(lVar1 + 0x570) != puVar2);
  return;
}



// ==================================================
// Function: FUN_0040c310
// ==================================================

long FUN_0040c310(long param_1,int param_2)

{
  long lVar1;
  
  lVar1 = 0x20;
  if (param_2 != -2) {
    lVar1 = 0x30;
    if (param_2 == -1) {
      lVar1 = param_1 + 0x21;
    }
  }
  return lVar1;
}



// ==================================================
// Function: FUN_0040c330
// ==================================================

void FUN_0040c330(long param_1,long param_2)

{
  undefined4 uVar1;
  long lVar2;
  
  uVar1 = *(undefined4 *)(*(long *)(param_1 + 0x18) + 0x60);
  lVar2 = FUN_004099b0(param_1,0x14,param_2 + 0x21);
  *(undefined2 *)(lVar2 + 10) = 0xff00;
  *(undefined4 *)(lVar2 + 0xc) = uVar1;
  *(long *)(lVar2 + 0x10) = param_2;
  *(long *)(lVar2 + 0x18) = lVar2 + 0x20;
  *(undefined1 *)(lVar2 + 0x20 + param_2) = 0;
  return;
}



// ==================================================
// Function: FUN_0040c380
// ==================================================

void FUN_0040c380(long param_1,long param_2)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  long lVar4;
  
  lVar1 = *(long *)(param_1 + 0x18);
  plVar3 = (long *)(*(long *)(lVar1 + 0x30) +
                   (ulong)(*(int *)(lVar1 + 0x3c) - 1U & *(uint *)(param_2 + 0xc)) * 8);
  lVar2 = *plVar3;
  if (*plVar3 != param_2) {
    do {
      lVar4 = lVar2;
      lVar2 = *(long *)(lVar4 + 0x10);
    } while (lVar2 != param_2);
    plVar3 = (long *)(lVar4 + 0x10);
  }
  *plVar3 = *(long *)(param_2 + 0x10);
  *(int *)(lVar1 + 0x38) = *(int *)(lVar1 + 0x38) + -1;
  return;
}



// ==================================================
// Function: FUN_0040c3c0
// ==================================================

long FUN_0040c3c0(long param_1,char *param_2,ulong param_3)

{
  int iVar1;
  long lVar2;
  size_t sVar3;
  long lVar4;
  long *plVar5;
  char *pcVar6;
  
  if (param_3 < 0x29) {
    lVar2 = FUN_0040c090();
    return lVar2;
  }
  if (0x7fffffffffffffce < param_3) {
    FUN_00409fd0();
    iVar1 = (int)(((ulong)param_2 & 0xffffffff) * 0x3521cfb3 >> 0x20);
    plVar5 = (long *)(((ulong)((int)param_2 +
                              (iVar1 + ((uint)((int)param_2 - iVar1) >> 1) >> 5) * -0x35) + 0x22) *
                      0x10 + *(long *)(param_1 + 0x18));
    lVar2 = *plVar5;
    pcVar6 = (char *)(lVar2 + 0x18);
    if (*(char *)(lVar2 + 0xb) < '\0') {
      pcVar6 = *(char **)(lVar2 + 0x18);
    }
    iVar1 = strcmp(param_2,pcVar6);
    lVar4 = lVar2;
    if (iVar1 != 0) {
      lVar4 = plVar5[1];
      pcVar6 = (char *)(lVar4 + 0x18);
      if (*(char *)(lVar4 + 0xb) < '\0') {
        pcVar6 = *(char **)(lVar4 + 0x18);
      }
      iVar1 = strcmp(param_2,pcVar6);
      if (iVar1 != 0) {
        plVar5[1] = lVar2;
        sVar3 = strlen(param_2);
        lVar4 = FUN_0040c3c0(param_1,param_2,sVar3);
        *plVar5 = lVar4;
      }
    }
    return lVar4;
  }
  lVar2 = FUN_0040c330(param_1,param_3);
  memcpy(*(void **)(lVar2 + 0x18),param_2,param_3);
  return lVar2;
}



// ==================================================
// Function: FUN_0040c420
// ==================================================

long FUN_0040c420(long param_1,char *param_2)

{
  long lVar1;
  int iVar2;
  size_t sVar3;
  long lVar4;
  long *plVar5;
  char *pcVar6;
  
  iVar2 = (int)(((ulong)param_2 & 0xffffffff) * 0x3521cfb3 >> 0x20);
  plVar5 = (long *)(((ulong)((int)param_2 +
                            (iVar2 + ((uint)((int)param_2 - iVar2) >> 1) >> 5) * -0x35) + 0x22) *
                    0x10 + *(long *)(param_1 + 0x18));
  lVar1 = *plVar5;
  pcVar6 = (char *)(lVar1 + 0x18);
  if (*(char *)(lVar1 + 0xb) < '\0') {
    pcVar6 = *(char **)(lVar1 + 0x18);
  }
  iVar2 = strcmp(param_2,pcVar6);
  lVar4 = lVar1;
  if (iVar2 != 0) {
    lVar4 = plVar5[1];
    pcVar6 = (char *)(lVar4 + 0x18);
    if (*(char *)(lVar4 + 0xb) < '\0') {
      pcVar6 = *(char **)(lVar4 + 0x18);
    }
    iVar2 = strcmp(param_2,pcVar6);
    if (iVar2 != 0) {
      plVar5[1] = lVar1;
      sVar3 = strlen(param_2);
      lVar4 = FUN_0040c3c0(param_1,param_2,sVar3);
      *plVar5 = lVar4;
    }
  }
  return lVar4;
}



// ==================================================
// Function: FUN_0040c4d0
// ==================================================

void FUN_0040c4d0(undefined8 param_1,ulong param_2,ushort param_3,code *param_4,undefined8 param_5)

{
  char cVar1;
  long lVar2;
  undefined1 *puVar3;
  long extraout_RDX;
  undefined1 uStack_60;
  long lStack_48;
  
  if (param_3 == 0) {
    if (0x7fffffffffffffdf < param_2) goto LAB_0040c580;
    lVar2 = FUN_004099b0(param_1,7,param_2 + 0x20);
    *(ulong *)(lVar2 + 0x10) = param_2;
    *(undefined2 *)(lVar2 + 10) = 0;
    *(undefined8 *)(lVar2 + 0x18) = 0;
  }
  else {
    if ((ulong)param_3 * -0x10 + 0x7fffffffffffffd7 < param_2) {
LAB_0040c580:
      FUN_00409fd0();
      if (param_4 == (code *)0x0) {
        uStack_60 = 0xfe;
        FUN_0040bdf0();
      }
      else {
        uStack_60 = 0xfd;
        cVar1 = FUN_00405ac0();
        if (cVar1 != '\0') {
          (*param_4)(param_5,param_2,extraout_RDX + 1,0);
                    /* WARNING: Subroutine does not return */
          FUN_00405800(param_1,4);
        }
        *(code **)(lStack_48 + 0x20) = param_4;
        *(undefined8 *)(lStack_48 + 0x28) = param_5;
      }
      *(long *)(lStack_48 + 0x10) = extraout_RDX;
      *(ulong *)(lStack_48 + 0x18) = param_2;
      *(undefined1 *)(lStack_48 + 0xb) = uStack_60;
      return;
    }
    lVar2 = FUN_004099b0(param_1,7,(ulong)param_3 * 0x10 + 0x28 + param_2);
    *(ushort *)(lVar2 + 10) = param_3;
    puVar3 = (undefined1 *)(lVar2 + 0x30);
    *(ulong *)(lVar2 + 0x10) = param_2;
    *(undefined8 *)(lVar2 + 0x18) = 0;
    do {
      *puVar3 = 0;
      puVar3 = puVar3 + 0x10;
    } while (puVar3 != (undefined1 *)(lVar2 + 0x40 + (ulong)(param_3 - 1) * 0x10));
  }
  return;
}



// ==================================================
// Function: FUN_0040c590
// ==================================================

void FUN_0040c590(undefined8 param_1,undefined8 param_2,long param_3,code *param_4,
                 undefined8 param_5)

{
  char cVar1;
  undefined1 local_48 [24];
  long local_30;
  
  if (param_4 == (code *)0x0) {
    local_48[0] = 0xfe;
    FUN_0040bdf0(param_1,local_48);
  }
  else {
    local_48[0] = 0xfd;
    cVar1 = FUN_00405ac0(param_1,FUN_0040bdf0,local_48);
    if (cVar1 != '\0') {
      (*param_4)(param_5,param_2,param_3 + 1,0);
                    /* WARNING: Subroutine does not return */
      FUN_00405800(param_1,4);
    }
    *(code **)(local_30 + 0x20) = param_4;
    *(undefined8 *)(local_30 + 0x28) = param_5;
  }
  *(long *)(local_30 + 0x10) = param_3;
  *(undefined8 *)(local_30 + 0x18) = param_2;
  *(undefined1 *)(local_30 + 0xb) = local_48[0];
  return;
}



// ==================================================
// Function: FUN_0040c620
// ==================================================

long FUN_0040c620(undefined8 param_1,long param_2)

{
  long lVar1;
  
  if (0x28 < *(ulong *)(param_2 + 0x10)) {
    return param_2;
  }
  lVar1 = FUN_0040c090(param_1,*(undefined8 *)(param_2 + 0x18));
  return lVar1;
}



// ==================================================
// Function: FUN_0040c640
// ==================================================

long FUN_0040c640(byte param_1,long param_2,ulong param_3)

{
  uint uVar1;
  
  uVar1 = (1 << (param_1 & 0x1f)) - 1U | 1;
  if (param_3 < 0x80000000) {
    return param_2 + (long)(int)((long)((ulong)(uint)((int)param_3 >> 0x1f) << 0x20 |
                                       param_3 & 0xffffffff) % (long)(int)uVar1) * 0x18;
  }
  return param_2 + (param_3 % (ulong)uVar1) * 0x18;
}



// ==================================================
// Function: FUN_0040c680
// ==================================================

undefined * FUN_0040c680(long param_1,long param_2)

{
  undefined *puVar1;
  
  for (puVar1 = (undefined *)
                FUN_0040c640(*(undefined1 *)(param_1 + 0xb),*(undefined8 *)(param_1 + 0x18),param_2)
      ; (puVar1[9] != '\x03' || (*(long *)(puVar1 + 0x10) != param_2));
      puVar1 = puVar1 + (long)*(int *)(puVar1 + 0xc) * 0x18) {
    if (*(int *)(puVar1 + 0xc) == 0) {
      return &DAT_004237a0;
    }
  }
  return puVar1;
}



// ==================================================
// Function: FUN_0040c6c0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long FUN_0040c6c0(long param_1,double param_2,uint param_3)

{
  uint uVar1;
  long lVar2;
  double dVar3;
  int local_1c [3];
  
  lVar2 = *(long *)(param_1 + 0x18);
  switch(param_3 & 0x3f) {
  default:
    lVar2 = lVar2 + (((ulong)param_2 & 0xffffffff) %
                    (ulong)((1 << (*(byte *)(param_1 + 0xb) & 0x1f)) - 1U | 1)) * 0x18;
  case 1:
    return lVar2;
  case 3:
    lVar2 = FUN_0040c640(*(undefined1 *)(param_1 + 0xb),lVar2,param_2);
    return lVar2;
  case 4:
    return lVar2 + (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) &
                          *(uint *)((long)param_2 + 0xc)) * 0x18;
  case 0x11:
    return lVar2 + (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) & 1) * 0x18;
  case 0x13:
    dVar3 = frexp(param_2,local_1c);
    dVar3 = dVar3 * _DAT_004237c8;
    if ((dVar3 < _DAT_004237d0) || (_DAT_004237d8 <= dVar3)) {
      param_2 = 0.0;
    }
    else {
      uVar1 = (int)(long)dVar3 + local_1c[0];
      param_2 = (double)(ulong)(uVar1 ^ (int)uVar1 >> 0x1f);
    }
  case 2:
  case 0x16:
    return lVar2 + (((ulong)param_2 & 0xffffffff) %
                   (ulong)((1 << (*(byte *)(param_1 + 0xb) & 0x1f)) - 1U | 1)) * 0x18;
  case 0x14:
    uVar1 = FUN_0040bf00(param_2);
    return lVar2 + (ulong)(uVar1 & ~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f))) * 0x18;
  }
}



// ==================================================
// Function: FUN_0040c830
// ==================================================

undefined8 FUN_0040c830(long param_1,undefined8 *param_2,undefined8 *param_3,undefined1 *param_4)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  bool bVar7;
  
  puVar3 = (undefined8 *)FUN_0040c6c0(param_1,*param_2,*(undefined1 *)(param_2 + 1));
  if (((*(byte *)(puVar3 + 1) & 0xf) != 0) ||
     (puVar4 = puVar3, (*(byte *)(param_1 + 10) & 0x40) != 0)) {
    puVar4 = *(undefined8 **)(param_1 + 0x18);
    if (*(byte *)(param_1 + 0xb) < 3) {
      puVar6 = puVar4 + (ulong)((1 << (*(byte *)(param_1 + 0xb) & 0x1f)) - 1) * 3;
      do {
        if (*(char *)((long)puVar6 + 9) == '\0') goto LAB_0040c915;
        bVar7 = puVar4 != puVar6;
        puVar6 = puVar6 + -3;
      } while (bVar7);
    }
    else {
      while (puVar5 = (undefined8 *)puVar4[-1], puVar4 < puVar5) {
        puVar6 = puVar5 + -3;
        cVar1 = *(char *)((long)puVar5 + -0xf);
        puVar4[-1] = puVar6;
        if (cVar1 == '\0') {
          if (puVar6 == (undefined8 *)0x0) {
            return 0;
          }
          goto LAB_0040c915;
        }
        puVar4 = *(undefined8 **)(param_1 + 0x18);
      }
    }
    return 0;
  }
LAB_0040c866:
  puVar4[2] = *param_2;
  *(undefined1 *)((long)puVar4 + 9) = *(undefined1 *)(param_2 + 1);
  *puVar4 = *param_3;
  *(undefined1 *)(puVar4 + 1) = *param_4;
  return 1;
LAB_0040c915:
  puVar4 = (undefined8 *)FUN_0040c6c0(param_1,puVar3[2],*(undefined1 *)((long)puVar3 + 9));
  if (puVar3 == puVar4) {
    if (*(int *)((long)puVar3 + 0xc) != 0) {
      *(int *)((long)puVar6 + 0xc) =
           (int)((long)puVar3 + ((long)*(int *)((long)puVar3 + 0xc) * 0x18 - (long)puVar6) >> 3) *
           -0x55555555;
    }
    *(int *)((long)puVar3 + 0xc) = (int)((long)puVar6 - (long)puVar3 >> 3) * -0x55555555;
    puVar4 = puVar6;
  }
  else {
    do {
      puVar5 = puVar4;
      puVar4 = puVar5 + (long)*(int *)((long)puVar5 + 0xc) * 3;
    } while (puVar3 != puVar4);
    *(int *)((long)puVar5 + 0xc) = (int)((long)puVar6 - (long)puVar5 >> 3) * -0x55555555;
    uVar2 = puVar4[1];
    *puVar6 = *puVar4;
    puVar6[1] = uVar2;
    puVar6[2] = puVar4[2];
    if (*(int *)((long)puVar4 + 0xc) != 0) {
      *(int *)((long)puVar6 + 0xc) =
           *(int *)((long)puVar6 + 0xc) + (int)((long)puVar4 - (long)puVar6 >> 3) * -0x55555555;
      *(undefined4 *)((long)puVar4 + 0xc) = 0;
    }
    *(undefined1 *)(puVar4 + 1) = 0x10;
  }
  goto LAB_0040c866;
}



// ==================================================
// Function: FUN_0040c9f0
// ==================================================

void FUN_0040c9f0(long param_1,long *param_2,undefined8 *param_3)

{
  int iVar1;
  ulong uVar2;
  
  if ((char)param_2[1] == '\x03') {
    if ((*param_2 - 1U < (ulong)*(uint *)(param_1 + 0xc)) && (iVar1 = (int)*param_2, iVar1 != 0)) {
      uVar2 = (ulong)(iVar1 - 1);
      *(undefined1 *)(*(long *)(param_1 + 0x10) + 4 + uVar2) = *(undefined1 *)(param_3 + 1);
      *(undefined8 *)(*(long *)(param_1 + 0x10) + uVar2 * -8 + -8) = *param_3;
      return;
    }
  }
  FUN_0040c830();
  return;
}



// ==================================================
// Function: FUN_0040ca40
// ==================================================

undefined * FUN_0040ca40(undefined8 param_1,double *param_2,uint param_3)

{
  byte bVar1;
  byte bVar2;
  double dVar3;
  uint uVar4;
  undefined *puVar5;
  
  puVar5 = (undefined *)FUN_0040c6c0(param_1,*param_2,*(undefined1 *)(param_2 + 1));
  do {
    bVar1 = *(byte *)(param_2 + 1);
    bVar2 = puVar5[9];
    dVar3 = *param_2;
    if (bVar1 == bVar2) {
      if (bVar1 != 3) {
        if (bVar1 < 4) {
          if (bVar1 < 2) {
            return puVar5;
          }
        }
        else {
          if (bVar1 == 0x13) {
            uVar4 = (uint)(!NAN(dVar3) && !NAN(*(double *)(puVar5 + 0x10)));
            if (dVar3 != *(double *)(puVar5 + 0x10)) {
              uVar4 = 0;
            }
            goto LAB_0040ca89;
          }
          if (bVar1 < 0x14) {
            if (bVar1 == 0x11) {
              return puVar5;
            }
          }
          else if ((bVar1 != 0x16) && (bVar1 == 0x54)) goto LAB_0040cac7;
        }
      }
LAB_0040ca80:
      uVar4 = (uint)(*(double *)(puVar5 + 0x10) == dVar3);
LAB_0040ca89:
      if (uVar4 != 0) {
        return puVar5;
      }
    }
    else {
      if ((bVar1 == 0x54) && (bVar2 == 0x44)) {
LAB_0040cac7:
        uVar4 = FUN_0040bea0(dVar3,*(undefined8 *)(puVar5 + 0x10));
        goto LAB_0040ca89;
      }
      if ((bVar2 == 0xb) && (((param_3 & 1) != 0 && ((bVar1 & 0x40) != 0)))) goto LAB_0040ca80;
    }
    if (*(int *)(puVar5 + 0xc) == 0) {
      return &DAT_004237a0;
    }
    puVar5 = puVar5 + (long)*(int *)(puVar5 + 0xc) * 0x18;
  } while( true );
}



// ==================================================
// Function: FUN_0040cb30
// ==================================================

void FUN_0040cb30(undefined8 param_1,long param_2)

{
  long lVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_2 + 0x18);
  lVar1 = (ulong)(uint)(1 << (*(byte *)(param_2 + 0xb) & 0x1f)) * 0x18;
  if (2 < *(byte *)(param_2 + 0xb)) {
    lVar2 = lVar2 + -8;
    lVar1 = lVar1 + 8;
  }
  FUN_00409fe0(param_1,lVar2,lVar1);
  return;
}



// ==================================================
// Function: FUN_0040cb60
// ==================================================

undefined8 FUN_0040cb60(undefined8 param_1,long param_2,long *param_3)

{
  uint uVar1;
  long *plVar2;
  ulong uVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  byte bVar7;
  long *plVar8;
  uint uVar9;
  uint uVar10;
  
  uVar1 = *(uint *)(param_2 + 0xc);
  if ((*(byte *)(param_3 + 1) & 0xf) == 0) {
    uVar9 = 0;
  }
  else if (((*(byte *)(param_3 + 1) != 3) || ((ulong)uVar1 <= *param_3 - 1U)) ||
          (uVar9 = (uint)*param_3, uVar9 == 0)) {
    lVar5 = FUN_0040ca40(param_2,param_3,1);
    if (*(char *)(lVar5 + 8) == ' ') {
                    /* WARNING: Subroutine does not return */
      FUN_00405080(param_1,"invalid key to \'next\'");
    }
    uVar9 = uVar1 + 1 + (int)(lVar5 - *(long *)(param_2 + 0x18) >> 3) * -0x55555555;
  }
  if (uVar1 <= uVar9) {
LAB_0040cbfb:
    uVar10 = uVar9 - uVar1;
    uVar4 = 1 << (*(byte *)(param_2 + 0xb) & 0x1f);
    if (uVar4 <= uVar10) {
      return 0;
    }
    lVar5 = *(long *)(param_2 + 0x18);
    plVar8 = (long *)(lVar5 + (ulong)uVar10 * 0x18);
    if ((*(byte *)(plVar8 + 1) & 0xf) == 0) {
      plVar2 = (long *)(lVar5 + (ulong)(uVar10 + 1) * 0x18);
      do {
        plVar8 = plVar2;
        if (plVar8 == (long *)(lVar5 + ((ulong)((uVar4 - 1) + (uVar1 - uVar9)) + (ulong)(uVar10 + 1)
                                       ) * 0x18)) {
          return 0;
        }
        plVar2 = plVar8 + 3;
      } while ((*(byte *)(plVar8 + 1) & 0xf) == 0);
    }
    *param_3 = plVar8[2];
    *(undefined1 *)(param_3 + 1) = *(undefined1 *)((long)plVar8 + 9);
    param_3[2] = *plVar8;
    *(char *)(param_3 + 3) = (char)plVar8[1];
    return 1;
  }
  lVar5 = *(long *)(param_2 + 0x10);
  uVar6 = (ulong)uVar9;
  bVar7 = *(byte *)(lVar5 + 4 + uVar6);
  if ((bVar7 & 0xf) == 0) {
    uVar3 = (ulong)(uVar9 + 1);
    do {
      uVar6 = uVar3;
      uVar9 = (uint)uVar6;
      if (uVar1 <= uVar9) goto LAB_0040cbfb;
      bVar7 = *(byte *)(lVar5 + 4 + uVar6);
      uVar3 = uVar6 + 1;
    } while ((bVar7 & 0xf) == 0);
  }
  *(undefined1 *)(param_3 + 1) = 3;
  *(byte *)(param_3 + 3) = bVar7;
  *param_3 = (long)(int)(uVar9 + 1);
  param_3[2] = *(long *)(lVar5 + uVar6 * -8 + -8);
  return 1;
}



// ==================================================
// Function: FUN_0040cd20
// ==================================================

void FUN_0040cd20(undefined8 param_1,long param_2,ulong param_3,int param_4)

{
  size_t sVar1;
  undefined1 uVar2;
  uint uVar3;
  undefined8 uVar4;
  byte bVar5;
  int iVar6;
  long lVar7;
  ulong uVar8;
  undefined8 *puVar9;
  long lVar10;
  uint uVar11;
  long lVar12;
  uint uVar13;
  uint *puVar14;
  byte bVar15;
  size_t __n;
  long local_88;
  undefined1 local_80;
  undefined8 local_78;
  byte local_70 [8];
  undefined1 local_68 [10];
  undefined2 local_5e;
  undefined8 *local_50;
  
  uVar3 = *(uint *)(param_2 + 0xc);
  uVar11 = (uint)param_3;
  if (0x80000000 < uVar11) {
LAB_0040d189:
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"table overflow");
  }
  local_5e = local_5e & 0xff00;
  if (param_4 == 0) {
    local_50 = (undefined8 *)&DAT_004237b0;
    local_5e._0_1_ = 0x40;
    local_5e._1_1_ = 0;
  }
  else {
    bVar5 = FUN_0040a4e0(param_4);
    if (0x1e < bVar5) goto LAB_0040d189;
    uVar13 = 1 << (bVar5 & 0x1f);
    lVar7 = (ulong)uVar13 * 0x18;
    if (bVar5 < 3) {
      local_50 = (undefined8 *)FUN_0040a0a0(param_1,lVar7,0);
    }
    else {
      puVar9 = (undefined8 *)FUN_0040a0a0(param_1,lVar7 + 8,0);
      local_50 = puVar9 + 1;
      *puVar9 = local_50 + (ulong)uVar13 * 3;
    }
    local_5e._0_1_ = (byte)local_5e & 0xbf;
    iVar6 = 0;
    puVar9 = local_50 + 1;
    do {
      iVar6 = iVar6 + 1;
      *(undefined4 *)((long)puVar9 + 4) = 0;
      *(undefined1 *)((long)puVar9 + 1) = 0;
      *(undefined1 *)puVar9 = 0x10;
      puVar9 = puVar9 + 3;
      local_5e._1_1_ = bVar5;
    } while (iVar6 < (int)uVar13);
  }
  if (uVar11 < uVar3) {
    uVar2 = *(undefined1 *)(param_2 + 0xb);
    uVar4 = *(undefined8 *)(param_2 + 0x18);
    lVar7 = (param_3 & 0xffffffff) + 4;
    *(byte *)(param_2 + 0xb) = local_5e._1_1_;
    *(undefined8 **)(param_2 + 0x18) = local_50;
    bVar5 = (byte)local_5e & 0x40;
    local_5e = CONCAT11(uVar2,(byte)local_5e & 0xbf | *(byte *)(param_2 + 10) & 0x40);
    *(byte *)(param_2 + 10) = *(byte *)(param_2 + 10) & 0xbf | bVar5;
    lVar10 = (ulong)(~uVar11 + uVar3) + 5 + (param_3 & 0xffffffff);
    local_50 = (undefined8 *)uVar4;
    do {
      while( true ) {
        bVar5 = *(byte *)(*(long *)(param_2 + 0x10) + lVar7);
        if ((bVar5 & 0xf) == 0) break;
        local_88 = lVar7 + -3;
        local_80 = 3;
        local_78 = *(undefined8 *)(*(long *)(param_2 + 0x10) + 0x18 + lVar7 * -8);
        lVar7 = lVar7 + 1;
        local_70[0] = bVar5;
        FUN_0040c830(param_2,&local_88,&local_78,local_70);
        if (lVar10 == lVar7) goto LAB_0040d022;
      }
      lVar7 = lVar7 + 1;
    } while (lVar10 != lVar7);
LAB_0040d022:
    bVar5 = *(byte *)(param_2 + 0xb);
    puVar9 = *(undefined8 **)(param_2 + 0x18);
    *(byte *)(param_2 + 0xb) = local_5e._1_1_;
    *(undefined8 **)(param_2 + 0x18) = local_50;
    bVar15 = (byte)local_5e & 0x40;
    local_5e._0_1_ = (byte)local_5e & 0xbf | *(byte *)(param_2 + 10) & 0x40;
    *(byte *)(param_2 + 10) = *(byte *)(param_2 + 10) & 0xbf | bVar15;
    local_50 = puVar9;
    local_5e._1_1_ = bVar5;
    if (uVar11 == 0) {
      lVar7 = *(long *)(param_2 + 0x10) + (ulong)uVar3 * -8;
LAB_0040d087:
      lVar10 = (ulong)uVar3 * 9 + 4;
LAB_0040d08c:
      puVar14 = (uint *)0x0;
      FUN_00409fe0(param_1,lVar7,lVar10);
      goto LAB_0040ce25;
    }
LAB_0040cd82:
    __n = (param_3 & 0xffffffff) * 9 + 4;
    lVar7 = FUN_0040a000(param_1,0,0,__n);
    if (lVar7 == 0) goto LAB_0040d168;
    puVar14 = (uint *)((param_3 & 0xffffffff) * 8 + lVar7);
    if (uVar3 != 0) {
      lVar7 = *(long *)(param_2 + 0x10);
      sVar1 = (ulong)uVar3 * 9 + 4;
      uVar8 = param_3 & 0xffffffff;
      if (uVar3 <= uVar11) {
        uVar8 = (ulong)uVar3;
      }
      if (uVar3 < uVar11) {
        __n = sVar1;
      }
      memcpy(puVar14 + uVar8 * -2,(void *)(lVar7 + uVar8 * -8),__n);
      FUN_00409fe0(param_1,lVar7 + (ulong)uVar3 * -8,sVar1);
    }
  }
  else {
    if (uVar3 != uVar11) {
      if (uVar11 == 0) {
        lVar7 = *(long *)(param_2 + 0x10) + (ulong)uVar3 * -8;
        lVar10 = 0;
        if (uVar3 != 0) goto LAB_0040d087;
        goto LAB_0040d08c;
      }
      goto LAB_0040cd82;
    }
    puVar14 = *(uint **)(param_2 + 0x10);
  }
  if ((puVar14 != (uint *)0x0) || (uVar11 == 0)) {
LAB_0040ce25:
    bVar5 = *(byte *)(param_2 + 0xb);
    *(uint **)(param_2 + 0x10) = puVar14;
    lVar7 = *(long *)(param_2 + 0x18);
    *(uint *)(param_2 + 0xc) = uVar11;
    *(byte *)(param_2 + 0xb) = local_5e._1_1_;
    *(undefined8 **)(param_2 + 0x18) = local_50;
    bVar15 = (byte)local_5e & 0x40;
    local_5e = CONCAT11(bVar5,(byte)local_5e & 0xbf | *(byte *)(param_2 + 10) & 0x40);
    *(byte *)(param_2 + 10) = *(byte *)(param_2 + 10) & 0xbf | bVar15;
    if (puVar14 != (uint *)0x0) {
      *puVar14 = (uint)(param_3 >> 1) & 0x7fffffff;
    }
    if (uVar3 < uVar11) {
      lVar10 = (ulong)uVar3 + 4;
      while( true ) {
        *(undefined1 *)((long)puVar14 + lVar10) = 0x10;
        lVar10 = lVar10 + 1;
        if ((ulong)uVar3 + 5 + (ulong)((uVar11 - 1) - uVar3) == lVar10) break;
        puVar14 = *(uint **)(param_2 + 0x10);
      }
    }
    iVar6 = 1 << (bVar5 & 0x1f);
    local_50 = (undefined8 *)lVar7;
    if (iVar6 != 0) {
      lVar7 = 0;
      lVar10 = ((ulong)(iVar6 - 1) * 3 + 3) * 8;
      do {
        while (lVar12 = (long)local_50 + lVar7, (*(byte *)(lVar12 + 8) & 0xf) == 0) {
          lVar7 = lVar7 + 0x18;
          if (lVar7 == lVar10) goto LAB_0040cf16;
        }
        local_78 = *(undefined8 *)(lVar12 + 0x10);
        lVar7 = lVar7 + 0x18;
        local_70[0] = *(byte *)(lVar12 + 9);
        FUN_0040c9f0(param_2,&local_78);
      } while (lVar7 != lVar10);
    }
LAB_0040cf16:
    if ((local_5e & 0x40) == 0) {
      FUN_0040cb30(param_1,local_68);
    }
    return;
  }
LAB_0040d168:
  if (((byte)local_5e & 0x40) == 0) {
    FUN_0040cb30(param_1,local_68);
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405800(param_1,4);
}



// ==================================================
// Function: FUN_0040d1a0
// ==================================================

void FUN_0040d1a0(undefined8 param_1,long param_2,long *param_3,long param_4)

{
  long lVar1;
  bool bVar2;
  byte bVar3;
  int iVar4;
  uint uVar5;
  int *piVar6;
  uint uVar7;
  ulong uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int *piVar13;
  int local_d4;
  int local_bc [32];
  int local_3c [3];
  
  if ((*(byte *)(param_4 + 8) & 0xf) == 0) {
    return;
  }
  iVar4 = FUN_0040c830(param_2,param_3,param_4,param_4 + 8);
  if (iVar4 == 0) {
    piVar13 = local_bc;
    piVar6 = piVar13;
    do {
      *piVar6 = 0;
      piVar6 = piVar6 + 1;
    } while (local_3c != piVar6);
    local_d4 = 0;
    if (((char)param_3[1] == '\x03') && (*param_3 - 1U < 0x80000000)) {
      bVar3 = FUN_0040a4e0();
      local_d4 = 1;
      local_bc[bVar3] = local_bc[bVar3] + 1;
    }
    uVar12 = 1;
    uVar8 = (ulong)(uint)(1 << (*(byte *)(param_2 + 0xb) & 0x1f));
    bVar2 = false;
LAB_0040d268:
    uVar7 = (int)uVar8 - 1;
    if (uVar7 != 0xffffffff) {
      while( true ) {
        uVar8 = (ulong)uVar7;
        lVar1 = *(long *)(param_2 + 0x18) + uVar8 * 0x18;
        if ((*(byte *)(lVar1 + 8) & 0xf) == 0) break;
        if ((*(char *)(lVar1 + 9) == '\x03') && (*(long *)(lVar1 + 0x10) - 1U < 0x80000000)) {
          uVar12 = uVar12 + 1;
          bVar3 = FUN_0040a4e0();
          local_d4 = local_d4 + 1;
          uVar8 = (ulong)uVar7;
          local_bc[bVar3] = local_bc[bVar3] + 1;
          goto LAB_0040d268;
        }
        uVar12 = uVar12 + 1;
        uVar7 = uVar7 - 1;
        if (uVar7 == 0xffffffff) goto LAB_0040d29c;
      }
      bVar2 = true;
      goto LAB_0040d268;
    }
LAB_0040d29c:
    uVar7 = *(uint *)(param_2 + 0xc);
    if (local_d4 != 0) {
      iVar4 = 0;
      uVar5 = 1;
      uVar11 = 1;
      piVar6 = piVar13;
      do {
        if (uVar7 < uVar11) {
          uVar10 = uVar7;
          if (uVar7 < uVar5) break;
LAB_0040d3c0:
          iVar9 = 0;
          do {
            iVar9 = (iVar9 + 1) -
                    (uint)((*(byte *)(*(long *)(param_2 + 0x10) + 4 + (ulong)(uVar5 - 1)) & 0xf) ==
                          0);
            uVar5 = uVar5 + 1;
          } while (uVar5 <= uVar10);
          iVar4 = iVar4 + iVar9;
        }
        else {
          uVar10 = uVar11;
          if (uVar5 <= uVar11) goto LAB_0040d3c0;
          iVar9 = 0;
        }
        *piVar6 = *piVar6 + iVar9;
        piVar6 = piVar6 + 1;
        uVar11 = uVar11 * 2;
      } while (local_3c != piVar6);
      uVar7 = 0;
      uVar5 = 0;
      uVar10 = 0;
      uVar11 = 1;
      do {
        if ((ulong)(uint)(local_d4 + iVar4) * 3 < (ulong)uVar11) break;
        uVar10 = uVar10 + *piVar13;
        if ((*piVar13 != 0) && ((ulong)uVar11 <= (ulong)uVar10 * 3)) {
          uVar5 = uVar10;
          uVar7 = uVar11;
        }
        piVar13 = piVar13 + 1;
        uVar11 = uVar11 * 2;
      } while (local_3c != piVar13);
      uVar12 = (iVar4 + uVar12) - uVar5;
    }
    if (bVar2) {
      uVar12 = (uVar12 >> 2) + uVar12;
    }
    FUN_0040cd20(param_1,param_2,uVar7,uVar12);
    FUN_0040c9f0(param_2,param_3,param_4);
  }
  if ((((*(byte *)(param_3 + 1) & 0x40) != 0) && ((*(byte *)(param_2 + 9) & 0x20) != 0)) &&
     ((*(byte *)(*param_3 + 9) & 0x18) != 0)) {
    FUN_004098a0(param_1,param_2);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_0040d480
// ==================================================

void FUN_0040d480(void)

{
  FUN_0040cd20();
  return;
}



// ==================================================
// Function: FUN_0040d4a0
// ==================================================

void FUN_0040d4a0(undefined8 param_1)

{
  long lVar1;
  
  lVar1 = FUN_004099b0(param_1,5,0x30);
  *(undefined8 *)(lVar1 + 0x20) = 0;
  *(undefined **)(lVar1 + 0x18) = &DAT_004237b0;
  *(undefined2 *)(lVar1 + 10) = 0x7f;
  *(undefined4 *)(lVar1 + 0xc) = 0;
  *(undefined8 *)(lVar1 + 0x10) = 0;
  return;
}



// ==================================================
// Function: FUN_0040d4e0
// ==================================================

long FUN_0040d4e0(long param_1)

{
  long lVar1;
  
  lVar1 = 0x30;
  if (*(uint *)(param_1 + 0xc) != 0) {
    lVar1 = (ulong)*(uint *)(param_1 + 0xc) * 9 + 0x34;
  }
  if ((*(byte *)(param_1 + 10) & 0x40) == 0) {
    lVar1 = lVar1 + (ulong)(uint)(1 << (*(byte *)(param_1 + 0xb) & 0x1f)) * 0x18 +
            (ulong)(2 < *(byte *)(param_1 + 0xb)) * 8;
  }
  return lVar1;
}



// ==================================================
// Function: FUN_0040d520
// ==================================================

void FUN_0040d520(undefined8 param_1,long param_2)

{
  uint uVar1;
  
  if ((*(byte *)(param_2 + 10) & 0x40) == 0) {
    FUN_0040cb30();
  }
  uVar1 = *(uint *)(param_2 + 0xc);
  if (uVar1 != 0) {
    FUN_00409fe0(param_1,*(long *)(param_2 + 0x10) + (ulong)uVar1 * -8,(ulong)uVar1 * 9 + 4);
  }
  FUN_00409fe0(param_1,param_2,0x30);
  return;
}



// ==================================================
// Function: FUN_0040d570
// ==================================================

byte FUN_0040d570(long param_1,long param_2,undefined8 *param_3)

{
  long lVar1;
  byte bVar2;
  undefined8 *puVar3;
  ulong uVar4;
  
  if ((param_2 - 1U < (ulong)*(uint *)(param_1 + 0xc)) && ((int)param_2 != 0)) {
    lVar1 = *(long *)(param_1 + 0x10);
    uVar4 = (ulong)((int)param_2 - 1);
    bVar2 = *(byte *)(lVar1 + 4 + uVar4);
    if ((bVar2 & 0xf) != 0) {
      *(byte *)(param_3 + 1) = bVar2;
      *param_3 = *(undefined8 *)(lVar1 + uVar4 * -8 + -8);
      return bVar2;
    }
  }
  else {
    puVar3 = (undefined8 *)FUN_0040c680();
    bVar2 = *(byte *)(puVar3 + 1);
    if ((bVar2 & 0xf) != 0) {
      *param_3 = *puVar3;
      *(byte *)(param_3 + 1) = bVar2;
      bVar2 = *(byte *)(puVar3 + 1);
    }
    bVar2 = bVar2 & 0x3f;
  }
  return bVar2;
}



// ==================================================
// Function: FUN_0040d5d0
// ==================================================

undefined * FUN_0040d5d0(long param_1,long param_2)

{
  undefined *puVar1;
  
  for (puVar1 = (undefined *)
                (*(long *)(param_1 + 0x18) +
                (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) & *(uint *)(param_2 + 0xc)) *
                0x18); (puVar1[9] != 'D' || (*(long *)(puVar1 + 0x10) != param_2));
      puVar1 = puVar1 + (long)*(int *)(puVar1 + 0xc) * 0x18) {
    if (*(int *)(puVar1 + 0xc) == 0) {
      return &DAT_004237a0;
    }
  }
  return puVar1;
}



// ==================================================
// Function: FUN_0040d620
// ==================================================

byte FUN_0040d620(long param_1,long param_2,undefined8 *param_3)

{
  byte bVar1;
  undefined8 *puVar2;
  
  for (puVar2 = (undefined8 *)
                (*(long *)(param_1 + 0x18) +
                (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) & *(uint *)(param_2 + 0xc)) *
                0x18); (*(char *)((long)puVar2 + 9) != 'D' || (param_2 != puVar2[2]));
      puVar2 = puVar2 + (long)*(int *)((long)puVar2 + 0xc) * 3) {
    if (*(int *)((long)puVar2 + 0xc) == 0) {
      return 0x20;
    }
  }
  bVar1 = *(byte *)(puVar2 + 1);
  if ((bVar1 & 0xf) != 0) {
    *param_3 = *puVar2;
    *(byte *)(param_3 + 1) = bVar1;
    bVar1 = *(byte *)(puVar2 + 1);
  }
  return bVar1 & 0x3f;
}



// ==================================================
// Function: FUN_0040d680
// ==================================================

byte FUN_0040d680(long param_1,long param_2,undefined8 *param_3)

{
  byte bVar1;
  undefined8 *puVar2;
  long local_18;
  byte local_10;
  
  if (*(char *)(param_2 + 0xb) < '\0') {
    local_10 = *(byte *)(param_2 + 8) | 0x40;
    local_18 = param_2;
    puVar2 = (undefined8 *)FUN_0040ca40(param_1,&local_18,0);
  }
  else {
    for (puVar2 = (undefined8 *)
                  (*(long *)(param_1 + 0x18) +
                  (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) & *(uint *)(param_2 + 0xc)) *
                  0x18); (*(char *)((long)puVar2 + 9) != 'D' || (param_2 != puVar2[2]));
        puVar2 = puVar2 + (long)*(int *)((long)puVar2 + 0xc) * 3) {
      if (*(int *)((long)puVar2 + 0xc) == 0) {
        return 0x20;
      }
    }
  }
  bVar1 = *(byte *)(puVar2 + 1);
  if ((bVar1 & 0xf) != 0) {
    *param_3 = *puVar2;
    *(byte *)(param_3 + 1) = bVar1;
    bVar1 = *(byte *)(puVar2 + 1);
  }
  return bVar1 & 0x3f;
}



// ==================================================
// Function: FUN_0040d730
// ==================================================

ulong FUN_0040d730(long param_1,long *param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 *puVar2;
  ulong uVar3;
  uint uVar4;
  byte bVar5;
  undefined8 local_20;
  
  bVar5 = *(byte *)(param_2 + 1) & 0x3f;
  if (bVar5 == 3) {
    uVar3 = FUN_0040d570(param_1,*param_2,param_3);
    return uVar3;
  }
  if (bVar5 < 4) {
    uVar4 = 0x20;
    if (bVar5 == 0) goto LAB_0040d7b9;
  }
  else {
    if (bVar5 == 4) {
      puVar2 = (undefined8 *)
               (*(long *)(param_1 + 0x18) +
               (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) & *(uint *)(*param_2 + 0xc)) *
               0x18);
      do {
        if (*(char *)((long)puVar2 + 9) == 'D') {
          if (*param_2 == puVar2[2]) goto LAB_0040d785;
          iVar1 = *(int *)((long)puVar2 + 0xc);
        }
        else {
          iVar1 = *(int *)((long)puVar2 + 0xc);
        }
        if (iVar1 == 0) {
          return 0x20;
        }
        puVar2 = puVar2 + (long)iVar1 * 3;
      } while( true );
    }
    if ((bVar5 == 0x13) && (iVar1 = FUN_0040fd10(*param_2,&local_20,0), iVar1 != 0)) {
      uVar3 = FUN_0040d570(param_1,local_20,param_3);
      return uVar3;
    }
  }
  puVar2 = (undefined8 *)FUN_0040ca40(param_1,param_2,0);
LAB_0040d785:
  bVar5 = *(byte *)(puVar2 + 1);
  uVar4 = (uint)bVar5;
  if ((bVar5 & 0xf) != 0) {
    *param_3 = *puVar2;
    *(byte *)(param_3 + 1) = bVar5;
    return (ulong)(*(byte *)(puVar2 + 1) & 0x3f);
  }
LAB_0040d7b9:
  return (ulong)(uVar4 & 0x3f);
}



// ==================================================
// Function: FUN_0040d860
// ==================================================

int FUN_0040d860(long param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 *puVar2;
  
  puVar2 = (undefined8 *)FUN_0040c680();
  if ((*(byte *)(puVar2 + 1) & 0xf) != 0) {
    *puVar2 = *param_3;
    *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(param_3 + 1);
    return 0;
  }
  iVar1 = 1;
  if (*(byte *)(puVar2 + 1) != 0x20) {
    iVar1 = (int)((long)puVar2 - *(long *)(param_1 + 0x18) >> 3) * -0x55555555 + 3;
  }
  return iVar1;
}



// ==================================================
// Function: FUN_0040d8b0
// ==================================================

ulong FUN_0040d8b0(long param_1,long param_2,undefined8 *param_3)

{
  byte *pbVar1;
  ulong uVar2;
  
  if ((ulong)*(uint *)(param_1 + 0xc) <= param_2 - 1U) {
    uVar2 = FUN_0040d860();
    return uVar2;
  }
  pbVar1 = (byte *)(*(long *)(param_1 + 0x10) + 3 + param_2);
  if (((*(long *)(param_1 + 0x20) != 0) && ((*(byte *)(*(long *)(param_1 + 0x20) + 10) & 2) == 0))
     && ((*pbVar1 & 0xf) == 0)) {
    return (ulong)(uint)-(int)param_2;
  }
  *pbVar1 = *(byte *)(param_3 + 1);
  *(undefined8 *)(*(long *)(param_1 + 0x10) + (param_2 - 1U) * -8 + -8) = *param_3;
  return 0;
}



// ==================================================
// Function: FUN_0040d920
// ==================================================

int FUN_0040d920(long param_1,long param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 *puVar2;
  byte bVar3;
  long local_28;
  byte local_20;
  
  for (puVar2 = (undefined8 *)
                (*(long *)(param_1 + 0x18) +
                (ulong)(~(-1 << (*(byte *)(param_1 + 0xb) & 0x1f)) & *(uint *)(param_2 + 0xc)) *
                0x18); (*(char *)((long)puVar2 + 9) != 'D' || (param_2 != puVar2[2]));
      puVar2 = puVar2 + (long)*(int *)((long)puVar2 + 0xc) * 3) {
    if (*(int *)((long)puVar2 + 0xc) == 0) {
      puVar2 = (undefined8 *)&DAT_004237a0;
      bVar3 = 0x20;
LAB_0040d99b:
      if ((*(long *)(param_1 + 0x20) == 0) || ((*(byte *)(*(long *)(param_1 + 0x20) + 10) & 2) != 0)
         ) {
        if ((*(byte *)(param_3 + 1) & 0xf) == 0) {
          return 0;
        }
        if ((bVar3 == 0x20) &&
           (((*(byte *)(param_1 + 9) & 0x20) == 0 || ((*(byte *)(param_2 + 9) & 0x18) == 0)))) {
          local_20 = *(byte *)(param_2 + 8) | 0x40;
          local_28 = param_2;
          iVar1 = FUN_0040c830(param_1,&local_28,param_3,param_3 + 1);
          if (iVar1 != 0) {
            *(byte *)(param_1 + 10) = *(byte *)(param_1 + 10) & 0xc0;
            return 0;
          }
        }
      }
      if (*(char *)(puVar2 + 1) == ' ') {
        return 1;
      }
      return (int)((long)puVar2 - *(long *)(param_1 + 0x18) >> 3) * -0x55555555 + 3;
    }
  }
  bVar3 = *(byte *)(puVar2 + 1);
  if ((bVar3 & 0xf) != 0) {
    *puVar2 = *param_3;
    *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(param_3 + 1);
    return 0;
  }
  goto LAB_0040d99b;
}



// ==================================================
// Function: FUN_0040da30
// ==================================================

ulong FUN_0040da30(long param_1,long param_2,undefined8 *param_3)

{
  ulong uVar1;
  undefined8 *puVar2;
  long local_28;
  byte local_20;
  
  if (*(char *)(param_2 + 0xb) < '\0') {
    local_20 = *(byte *)(param_2 + 8) | 0x40;
    local_28 = param_2;
    puVar2 = (undefined8 *)FUN_0040ca40(param_1,&local_28,0);
    if ((*(byte *)(puVar2 + 1) & 0xf) != 0) {
      *puVar2 = *param_3;
      *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(param_3 + 1);
      return 0;
    }
    uVar1 = 1;
    if (*(byte *)(puVar2 + 1) != 0x20) {
      return (ulong)((int)((long)puVar2 - *(long *)(param_1 + 0x18) >> 3) * -0x55555555 + 3);
    }
  }
  else {
    uVar1 = FUN_0040d920();
  }
  return uVar1;
}



// ==================================================
// Function: FUN_0040dac0
// ==================================================

ulong FUN_0040dac0(long param_1,undefined8 *param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 *puVar2;
  ulong uVar3;
  byte bVar4;
  undefined8 local_20;
  
  bVar4 = *(byte *)(param_2 + 1) & 0x3f;
  if (bVar4 == 3) {
    uVar3 = FUN_0040d8b0(param_1,*param_2,param_3);
    return uVar3;
  }
  if (bVar4 < 4) {
    if (bVar4 == 0) {
      return 1;
    }
  }
  else {
    if (bVar4 == 4) {
      uVar3 = FUN_0040d920(param_1,*param_2,param_3);
      return uVar3;
    }
    if ((bVar4 == 0x13) && (iVar1 = FUN_0040fd10(*param_2,&local_20,0), iVar1 != 0)) {
      uVar3 = FUN_0040d8b0(param_1,local_20,param_3);
      return uVar3;
    }
  }
  puVar2 = (undefined8 *)FUN_0040ca40(param_1,param_2,0);
  if ((*(byte *)(puVar2 + 1) & 0xf) != 0) {
    *puVar2 = *param_3;
    *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(param_3 + 1);
    return 0;
  }
  if (*(byte *)(puVar2 + 1) == 0x20) {
    return 1;
  }
  return (ulong)((int)((long)puVar2 - *(long *)(param_1 + 0x18) >> 3) * -0x55555555 + 3);
}



// ==================================================
// Function: FUN_0040dbd0
// ==================================================

void FUN_0040dbd0(long param_1,long param_2,double *param_3,undefined8 *param_4,uint param_5)

{
  undefined8 *puVar1;
  double dVar2;
  undefined1 uVar3;
  byte bVar4;
  long *plVar5;
  int iVar6;
  long lVar7;
  undefined1 local_30 [8];
  double local_28;
  undefined1 local_20;
  
  if (param_5 != 1) {
    uVar3 = *(undefined1 *)(param_4 + 1);
    if (0 < (int)param_5) {
      puVar1 = (undefined8 *)(*(long *)(param_2 + 0x18) + -0x48 + (long)(int)param_5 * 0x18);
      *puVar1 = *param_4;
      *(undefined1 *)(puVar1 + 1) = uVar3;
      return;
    }
    *(undefined1 *)(*(long *)(param_2 + 0x10) + 4 + (ulong)~param_5) = uVar3;
    *(undefined8 *)(*(long *)(param_2 + 0x10) + (ulong)~param_5 * -8 + -8) = *param_4;
    return;
  }
  bVar4 = *(byte *)(param_3 + 1);
  if ((bVar4 & 0xf) != 0) {
    if (bVar4 == 0x13) {
      dVar2 = *param_3;
      iVar6 = FUN_0040fd10(dVar2,local_30,0);
      if (iVar6 == 0) {
        if (NAN(dVar2)) {
                    /* WARNING: Subroutine does not return */
          FUN_00405080(param_1,"table index is NaN",param_3,param_4);
        }
      }
      else {
        local_20 = 3;
        param_3 = &local_28;
      }
    }
    else if ((bVar4 == 0x54) && (*(char *)((long)*param_3 + 0xb) != -1)) {
      lVar7 = FUN_0040c620();
      plVar5 = *(long **)(param_1 + 0x10);
      *(long **)(param_1 + 0x10) = plVar5 + 2;
      *plVar5 = lVar7;
      *(byte *)(plVar5 + 1) = *(byte *)(lVar7 + 8) | 0x40;
      FUN_0040d1a0(param_1,param_2,plVar5,param_4);
      *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x10;
      return;
    }
    FUN_0040d1a0(param_1,param_2,param_3);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00405080(param_1,"table index is nil");
}



// ==================================================
// Function: FUN_0040dd50
// ==================================================

void FUN_0040dd50(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  
  iVar1 = FUN_0040dac0(param_2,param_3,param_4);
  if (iVar1 == 0) {
    return;
  }
  FUN_0040dbd0(param_1,param_2,param_3,param_4,iVar1);
  return;
}



// ==================================================
// Function: FUN_0040ddb0
// ==================================================

void FUN_0040ddb0(undefined8 param_1,long param_2,long param_3,undefined8 *param_4)

{
  ulong uVar1;
  undefined8 *puVar2;
  long local_28;
  undefined1 local_20;
  
  if ((param_3 - 1U < (ulong)*(uint *)(param_2 + 0xc)) && ((int)param_3 != 0)) {
    uVar1 = (ulong)((int)param_3 - 1);
    *(undefined1 *)(*(long *)(param_2 + 0x10) + 4 + uVar1) = *(undefined1 *)(param_4 + 1);
    *(undefined8 *)(*(long *)(param_2 + 0x10) + uVar1 * -8 + -8) = *param_4;
    return;
  }
  puVar2 = (undefined8 *)FUN_0040c680(param_2,param_3);
  if (*(char *)(puVar2 + 1) != ' ') {
    *puVar2 = *param_4;
    *(undefined1 *)(puVar2 + 1) = *(undefined1 *)(param_4 + 1);
    return;
  }
  local_20 = 3;
  local_28 = param_3;
  FUN_0040d1a0(param_1,param_2,&local_28,param_4);
  return;
}



// ==================================================
// Function: FUN_0040de60
// ==================================================

ulong FUN_0040de60(long param_1,long param_2)

{
  uint *puVar1;
  byte bVar2;
  uint uVar3;
  long lVar4;
  uint uVar5;
  uint uVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  ulong uVar10;
  
  uVar3 = *(uint *)(param_2 + 0xc);
  uVar10 = (ulong)uVar3;
  if (uVar3 == 0) goto LAB_0040def0;
  puVar1 = *(uint **)(param_2 + 0x10);
  uVar6 = *puVar1;
  uVar8 = (ulong)uVar6;
  if (uVar6 == 0) {
    if ((puVar1[1] & 0xf) == 0) {
LAB_0040de8d:
      uVar7 = 1;
LAB_0040de92:
      uVar10 = 0;
      while( true ) {
        uVar3 = (uint)uVar10;
        if ((int)uVar7 - uVar3 < 2) break;
        uVar3 = (int)uVar7 + uVar3 >> 1;
        if ((*(byte *)((long)puVar1 + (ulong)(uVar3 - 1) + 4) & 0xf) == 0) {
          uVar7 = (ulong)uVar3;
        }
        else {
          uVar10 = (ulong)uVar3;
        }
      }
      *puVar1 = uVar3;
      return uVar10;
    }
    uVar8 = 1;
  }
  else {
    uVar7 = (ulong)(uVar6 - 1);
    if ((*(byte *)((long)puVar1 + uVar7 + 4) & 0xf) == 0) {
      if (1 < uVar6) {
        if ((*(byte *)((long)puVar1 + (ulong)(uVar6 - 2) + 4) & 0xf) != 0) {
          *puVar1 = uVar6 - 1;
          return uVar7;
        }
        while ((uVar3 = (uint)uVar7, uVar6 - uVar3 < 4 && (1 < uVar3))) {
          uVar5 = uVar3 - 1;
          uVar7 = (ulong)uVar5;
          if ((*(byte *)((long)puVar1 + (ulong)(uVar3 - 2) + 4) & 0xf) != 0) {
            *puVar1 = uVar5;
            return (ulong)uVar5;
          }
        }
        goto LAB_0040de92;
      }
      goto LAB_0040de8d;
    }
  }
  uVar6 = (uint)uVar8;
  if (uVar6 < uVar3) {
    if ((*(byte *)((long)puVar1 + uVar8 + 4) & 0xf) == 0) {
      *puVar1 = uVar6;
    }
    else {
      uVar5 = 0;
      do {
        uVar6 = uVar6 + 1;
        uVar8 = (ulong)uVar6;
        uVar5 = uVar5 + 1;
        if ((3 < uVar5) || (uVar3 <= uVar6)) goto LAB_0040ded8;
      } while ((*(byte *)((long)puVar1 + uVar8 + 4) & 0xf) != 0);
      *puVar1 = uVar6;
    }
    return uVar8;
  }
LAB_0040ded8:
  if ((*(byte *)((long)puVar1 + (ulong)(uVar3 - 1) + 4) & 0xf) == 0) {
    while( true ) {
      uVar3 = (uint)uVar8;
      if ((int)uVar10 - uVar3 < 2) break;
      uVar3 = (int)uVar10 + uVar3 >> 1;
      if ((*(byte *)((long)puVar1 + (ulong)(uVar3 - 1) + 4) & 0xf) == 0) {
        uVar10 = (ulong)uVar3;
      }
      else {
        uVar8 = (ulong)uVar3;
      }
    }
    *puVar1 = uVar3;
    return uVar8;
  }
  *puVar1 = uVar3;
LAB_0040def0:
  if ((*(byte *)(param_2 + 10) & 0x40) == 0) {
    uVar8 = (ulong)(uVar3 + 1);
    lVar4 = FUN_0040c680(param_2,uVar8);
    if ((*(byte *)(lVar4 + 8) & 0xf) != 0) {
      uVar7 = 1;
      uVar3 = *(uint *)(*(long *)(param_1 + 0x18) + 0x60);
      if ((int)uVar10 != 0) {
        bVar2 = FUN_0040a4e0(uVar10 & 0xffffffff);
        uVar6 = ~(-1 << (bVar2 & 0x1f)) & uVar3;
        uVar3 = uVar3 >> (bVar2 & 0x1f);
        uVar7 = (ulong)(uVar6 + 1);
      }
      uVar9 = 0x3ffffffffffffffe;
      uVar10 = uVar7 + uVar8;
      do {
        lVar4 = FUN_0040c680(param_2,uVar10);
        if ((*(byte *)(lVar4 + 8) & 0xf) == 0) {
LAB_0040e05b:
          while (uVar7 = uVar10, 1 < uVar7 - uVar8) {
            uVar10 = uVar7 + uVar8 >> 1;
            lVar4 = FUN_0040c680(param_2,uVar10);
            if ((*(byte *)(lVar4 + 8) & 0xf) != 0) {
              uVar8 = uVar10;
              uVar10 = uVar7;
            }
          }
          return uVar8;
        }
        uVar8 = uVar10;
        if (uVar9 < uVar10) {
          lVar4 = FUN_0040c680(param_2,0x7fffffffffffffff);
          uVar10 = 0x7fffffffffffffff;
          if ((*(byte *)(lVar4 + 8) & 0xf) != 0) {
            return 0x7fffffffffffffff;
          }
          goto LAB_0040e05b;
        }
        uVar10 = (ulong)(uVar3 & 1) + uVar10 * 2;
        uVar3 = uVar3 >> 1;
      } while( true );
    }
  }
  return uVar10 & 0xffffffff;
}



// ==================================================
// Function: FUN_0040e150
// ==================================================

void FUN_0040e150(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  int iVar4;
  long lVar5;
  char *pcVar6;
  
  pcVar6 = "__index";
  lVar5 = 0;
  while( true ) {
    lVar1 = *(long *)(param_1 + 0x18);
    uVar2 = FUN_0040c420(param_1,pcVar6);
    iVar4 = (int)lVar5;
    lVar5 = lVar5 + 1;
    lVar3 = (long)iVar4 + 0x22;
    *(undefined8 *)(lVar1 + lVar3 * 8) = uVar2;
    FUN_00409940(param_1,*(undefined8 *)(*(long *)(param_1 + 0x18) + lVar3 * 8));
    if (lVar5 == 0x19) break;
    pcVar6 = *(char **)(&UNK_00423900 + lVar5 * 8);
  }
  return;
}



// ==================================================
// Function: FUN_0040e1a0
// ==================================================

long FUN_0040e1a0(long param_1,byte param_2,undefined8 param_3)

{
  long lVar1;
  
  lVar1 = FUN_0040d5d0(param_1,param_3);
  if ((*(byte *)(lVar1 + 8) & 0xf) != 0) {
    return lVar1;
  }
  *(byte *)(param_1 + 10) = *(byte *)(param_1 + 10) | (byte)(1 << (param_2 & 0x1f));
  return 0;
}



// ==================================================
// Function: FUN_0040e1e0
// ==================================================

long FUN_0040e1e0(long param_1,long *param_2,uint param_3)

{
  long lVar1;
  char cVar2;
  long lVar3;
  
  lVar1 = *(long *)(param_1 + 0x18);
  cVar2 = (char)(*(byte *)(param_2 + 1) & 0xf);
  if (cVar2 == '\x05') {
    lVar3 = *(long *)(*param_2 + 0x20);
  }
  else if (cVar2 == '\a') {
    lVar3 = *(long *)(*param_2 + 0x18);
  }
  else {
    lVar3 = *(long *)(lVar1 + 0x1d8 + (ulong)(*(byte *)(param_2 + 1) & 0xf) * 8);
  }
  if (lVar3 != 0) {
    lVar1 = FUN_0040d5d0(lVar3,*(undefined8 *)(lVar1 + 0x110 + (ulong)param_3 * 8));
    return lVar1;
  }
  return lVar1 + 0x50;
}



// ==================================================
// Function: FUN_0040e240
// ==================================================

undefined * FUN_0040e240(undefined8 param_1,long *param_2)

{
  byte bVar1;
  long lVar2;
  uint uVar3;
  undefined8 uVar4;
  long *plVar5;
  
  bVar1 = *(byte *)(param_2 + 1);
  uVar3 = (uint)bVar1;
  if (bVar1 == 0x45) {
    lVar2 = *(long *)(*param_2 + 0x20);
  }
  else {
    if (bVar1 != 0x47) goto LAB_0040e252;
    lVar2 = *(long *)(*param_2 + 0x18);
  }
  if (lVar2 != 0) {
    uVar4 = FUN_0040c420(param_1,"__name");
    plVar5 = (long *)FUN_0040d5d0(lVar2,uVar4);
    if ((*(byte *)(plVar5 + 1) & 0xf) == 4) {
      lVar2 = *plVar5;
      if (-1 < *(char *)(lVar2 + 0xb)) {
        return (undefined *)(lVar2 + 0x18);
      }
      return *(undefined **)(lVar2 + 0x18);
    }
    uVar3 = (uint)*(byte *)(param_2 + 1);
  }
LAB_0040e252:
  return (&PTR_s_nil_004239e8)[uVar3 & 0xf];
}



// ==================================================
// Function: FUN_0040e2d0
// ==================================================

void FUN_0040e2d0(long param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4,
                 undefined8 *param_5)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_1 + 0x10);
  *puVar1 = *param_2;
  *(undefined1 *)(puVar1 + 1) = *(undefined1 *)(param_2 + 1);
  puVar1[2] = *param_3;
  *(undefined1 *)(puVar1 + 3) = *(undefined1 *)(param_3 + 1);
  puVar1[4] = *param_4;
  *(undefined1 *)(puVar1 + 5) = *(undefined1 *)(param_4 + 1);
  puVar1[6] = *param_5;
  *(undefined1 *)(puVar1 + 7) = *(undefined1 *)(param_5 + 1);
  *(undefined8 **)(param_1 + 0x10) = puVar1 + 8;
  if ((*(uint *)(*(long *)(param_1 + 0x20) + 0x3c) & 0x108000) == 0) {
    FUN_00406cb0();
    return;
  }
  FUN_00406d50(param_1,puVar1,0);
  return;
}



// ==================================================
// Function: FUN_0040e340
// ==================================================

byte FUN_0040e340(long param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4,
                 long param_5)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  
  lVar2 = *(long *)(param_1 + 0x30);
  puVar4 = *(undefined8 **)(param_1 + 0x10);
  *puVar4 = *param_2;
  *(undefined1 *)(puVar4 + 1) = *(undefined1 *)(param_2 + 1);
  puVar4[2] = *param_3;
  *(undefined1 *)(puVar4 + 3) = *(undefined1 *)(param_3 + 1);
  puVar4[4] = *param_4;
  *(undefined1 *)(puVar4 + 5) = *(undefined1 *)(param_4 + 1);
  *(undefined8 **)(param_1 + 0x10) = puVar4 + 6;
  if ((*(uint *)(*(long *)(param_1 + 0x20) + 0x3c) & 0x108000) == 0) {
    FUN_00406cb0();
  }
  else {
    FUN_00406d50(param_1,puVar4,1);
  }
  lVar3 = *(long *)(param_1 + 0x10);
  puVar4 = (undefined8 *)(*(long *)(param_1 + 0x30) + (param_5 - lVar2));
  *(long *)(param_1 + 0x10) = lVar3 + -0x10;
  *puVar4 = *(undefined8 *)(lVar3 + -0x10);
  bVar1 = *(byte *)(lVar3 + -8);
  *(byte *)(puVar4 + 1) = bVar1;
  return bVar1 & 0x3f;
}



// ==================================================
// Function: FUN_0040e3e0
// ==================================================

ulong FUN_0040e3e0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined4 param_5)

{
  byte bVar1;
  long lVar2;
  
  lVar2 = FUN_0040e1e0(param_1,param_2,param_5);
  if (((*(byte *)(lVar2 + 8) & 0xf) == 0) &&
     (lVar2 = FUN_0040e1e0(param_1,param_3,param_5), (*(byte *)(lVar2 + 8) & 0xf) == 0)) {
    return 0xffffffff;
  }
  bVar1 = FUN_0040e340(param_1,lVar2,param_2,param_3,param_4);
  return (ulong)bVar1;
}



// ==================================================
// Function: FUN_0040e450
// ==================================================

void FUN_0040e450(long param_1,long param_2,long param_3,undefined8 param_4,uint param_5)

{
  long lVar1;
  int iVar2;
  int iVar3;
  long lVar5;
  long lVar4;
  
  iVar2 = FUN_0040e3e0();
  if (-1 < iVar2) {
    return;
  }
  if ((param_5 < 0x14) && ((1L << ((byte)param_5 & 0x3f) & 0xbe000U) != 0)) {
    if (((*(byte *)(param_2 + 8) & 0xf) != 3) || ((*(byte *)(param_3 + 8) & 0xf) != 3)) {
      FUN_004053c0(param_1,param_2,param_3,"perform bitwise operation on");
    }
    FUN_00405250(param_1,param_2,param_3);
  }
  FUN_004053c0(param_1,param_2,param_3,"perform arithmetic on");
  lVar1 = *(long *)(param_1 + 0x10);
  lVar5 = lVar1 + -0x20;
  lVar4 = lVar5;
  iVar2 = FUN_0040e3e0();
  iVar3 = (int)lVar4;
  if (-1 < iVar2) {
    return;
  }
  FUN_004053a0(param_1,lVar5,lVar1 + -0x10);
  if (iVar3 != 0) {
    FUN_0040e450();
    return;
  }
  FUN_0040e450();
  return;
}



// ==================================================
// Function: FUN_0040e4f0
// ==================================================

void FUN_0040e4f0(long param_1)

{
  long lVar1;
  int iVar2;
  int iVar3;
  long lVar5;
  long lVar4;
  
  lVar1 = *(long *)(param_1 + 0x10) + -0x10;
  lVar5 = *(long *)(param_1 + 0x10) + -0x20;
  lVar4 = lVar5;
  iVar2 = FUN_0040e3e0(param_1,lVar5,lVar1,lVar5,0x16);
  iVar3 = (int)lVar4;
  if (-1 < iVar2) {
    return;
  }
  FUN_004053a0(param_1,lVar5,lVar1);
  if (iVar3 != 0) {
    FUN_0040e450();
    return;
  }
  FUN_0040e450();
  return;
}



// ==================================================
// Function: FUN_0040e530
// ==================================================

void FUN_0040e530(undefined8 param_1,undefined8 param_2,undefined8 param_3,int param_4,
                 undefined8 param_5,undefined4 param_6)

{
  if (param_4 != 0) {
    FUN_0040e450(param_1,param_3,param_2,param_5,param_6);
    return;
  }
  FUN_0040e450(param_1,param_2,param_3,param_5,param_6);
  return;
}



// ==================================================
// Function: FUN_0040e560
// ==================================================

void FUN_0040e560(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 local_18;
  undefined1 local_10;
  
  local_10 = 3;
  local_18 = param_3;
  FUN_0040e530(param_1,param_2,&local_18);
  return;
}



// ==================================================
// Function: FUN_0040e580
// ==================================================

bool FUN_0040e580(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  uint uVar1;
  
  uVar1 = FUN_0040e3e0();
  if (-1 < (int)uVar1) {
    return uVar1 != 1 && (uVar1 & 0xf) != 0;
  }
                    /* WARNING: Subroutine does not return */
  FUN_004052a0(param_1,param_2,param_3);
}



// ==================================================
// Function: FUN_0040e5d0
// ==================================================

void FUN_0040e5d0(undefined8 param_1,undefined1 *param_2,int param_3,int param_4,int param_5,
                 undefined4 param_6)

{
  double *pdVar1;
  double *pdVar2;
  double local_18;
  undefined1 local_10;
  
  if (param_5 == 0) {
    local_18 = (double)(long)param_3;
    local_10 = 3;
  }
  else {
    local_10 = 0x13;
    local_18 = (double)param_3;
  }
  pdVar1 = (double *)param_2;
  pdVar2 = &local_18;
  if (param_4 == 0) {
    pdVar1 = &local_18;
    pdVar2 = (double *)param_2;
  }
  FUN_0040e580(param_1,pdVar2,pdVar1,param_6);
  return;
}



// ==================================================
// Function: FUN_0040e620
// ==================================================

void FUN_0040e620(long param_1,long *param_2,long param_3)

{
  byte bVar1;
  byte bVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  int iVar8;
  long lVar9;
  long lVar10;
  undefined8 *puVar11;
  int iVar12;
  long lVar13;
  long local_58;
  byte local_50;
  long local_48;
  undefined1 local_40;
  
  puVar6 = *(undefined8 **)(param_1 + 0x10);
  puVar11 = (undefined8 *)*param_2;
  bVar1 = *(byte *)(param_3 + 10);
  lVar10 = (ulong)bVar1 + 1;
  iVar8 = (int)((long)puVar6 - (long)puVar11 >> 4) + -1;
  iVar12 = iVar8 - (uint)bVar1;
  if ((*(byte *)(param_3 + 0xb) & 2) != 0) {
    uVar3 = FUN_0040d4a0();
    puVar6 = *(undefined8 **)(param_1 + 0x10);
    *puVar6 = uVar3;
    *(undefined1 *)(puVar6 + 1) = 0x45;
    *(undefined8 **)(param_1 + 0x10) = puVar6 + 2;
    FUN_0040cd20(param_1,uVar3,iVar12,1);
    local_58 = FUN_0040c420(param_1,"n");
    local_40 = 3;
    local_50 = *(byte *)(local_58 + 8) | 0x40;
    local_48 = (long)iVar12;
    FUN_0040dd50(param_1,uVar3,&local_58,&local_48);
    if (0 < iVar12) {
      puVar11 = puVar11 + lVar10 * 2;
      lVar9 = 1;
      do {
        lVar13 = lVar9 + 1;
        FUN_0040ddb0(param_1,uVar3,lVar9,puVar11);
        puVar11 = puVar11 + 2;
        lVar9 = lVar13;
      } while ((ulong)(iVar12 - 1) + 2 != lVar13);
    }
    if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
      FUN_00409c10(param_1);
    }
    lVar9 = *(long *)(param_1 + 0x10);
    puVar11 = (undefined8 *)(lVar10 * 0x10 + *param_2);
    *puVar11 = *(undefined8 *)(lVar9 + -0x10);
    *(undefined1 *)(puVar11 + 1) = *(undefined1 *)(lVar9 + -8);
    return;
  }
  bVar2 = *(byte *)(param_3 + 0xc);
  lVar9 = *(long *)(param_1 + 0x28);
  *(int *)((long)param_2 + 0x2c) = iVar12;
  iVar12 = bVar2 + 1;
  if (lVar9 - (long)puVar6 >> 4 <= (long)iVar12) {
    FUN_00405ce0(param_1,iVar12,1);
    puVar6 = *(undefined8 **)(param_1 + 0x10);
    puVar11 = (undefined8 *)*param_2;
  }
  *(undefined8 **)(param_1 + 0x10) = puVar6 + 2;
  *puVar6 = *puVar11;
  *(undefined1 *)(puVar6 + 1) = *(undefined1 *)(puVar11 + 1);
  if (bVar1 != 0) {
    puVar4 = puVar6 + 4;
    puVar7 = puVar11 + 3;
    do {
      uVar3 = puVar7[-1];
      *(undefined8 **)(param_1 + 0x10) = puVar4;
      puVar5 = puVar4 + 2;
      puVar4[-2] = uVar3;
      *(undefined1 *)(puVar4 + -1) = *(undefined1 *)puVar7;
      *(undefined1 *)puVar7 = 0;
      puVar4 = puVar5;
      puVar7 = puVar7 + 2;
    } while (puVar5 != puVar6 + (ulong)(bVar1 - 1) * 2 + 6);
  }
  lVar9 = (long)iVar8 + 1;
  param_2[1] = param_2[1] + lVar9 * 0x10;
  *param_2 = (long)(puVar11 + lVar9 * 2);
  *(undefined1 *)(puVar11 + lVar9 * 2 + lVar10 * 2 + 1) = 0;
  return;
}



// ==================================================
// Function: FUN_0040e840
// ==================================================

void FUN_0040e840(long *param_1,long *param_2,long *param_3)

{
  long *plVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  char *pcVar5;
  long lVar6;
  long local_30 [2];
  
  uVar2 = *(uint *)((long)param_1 + 0x2c);
  if ((char)param_3[1] == '\x03') {
    local_30[0] = *param_3;
  }
  else {
    iVar4 = FUN_0040fdf0(param_3,local_30,0);
    if (iVar4 == 0) {
      if ((*(byte *)(param_3 + 1) & 0xf) == 4) {
        lVar3 = *param_3;
        lVar6 = (long)*(char *)(lVar3 + 0xb);
        if (*(char *)(lVar3 + 0xb) < '\0') {
          lVar6 = *(long *)(lVar3 + 0x10);
          pcVar5 = *(char **)(lVar3 + 0x18);
        }
        else {
          pcVar5 = (char *)(lVar3 + 0x18);
        }
        if ((lVar6 == 1) && (*pcVar5 == 'n')) {
          *(undefined1 *)(param_2 + 1) = 3;
          *param_2 = (long)(int)uVar2;
          return;
        }
      }
      goto LAB_0040e86f;
    }
  }
  if (local_30[0] - 1U < (ulong)uVar2) {
    plVar1 = (long *)(*param_1 + -0x10 + ((long)(int)local_30[0] - (long)(int)uVar2) * 0x10);
    *param_2 = *plVar1;
    *(char *)(param_2 + 1) = (char)plVar1[1];
    return;
  }
LAB_0040e86f:
  *(undefined1 *)(param_2 + 1) = 0;
  return;
}



// ==================================================
// Function: FUN_0040e920
// ==================================================

void FUN_0040e920(long param_1,long *param_2,long param_3,int param_4,int param_5)

{
  char cVar1;
  undefined8 uVar2;
  ulong uVar3;
  long lVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  int iVar8;
  int local_4c;
  ulong local_48 [3];
  
  if ((param_5 < 0) || (lVar4 = *(long *)(((long)param_5 + 1) * 0x10 + *param_2), lVar4 == 0)) {
    local_48[0] = (ulong)*(uint *)((long)param_2 + 0x2c);
    lVar4 = 0;
  }
  else {
    uVar2 = FUN_0040c420(param_1,"n");
    cVar1 = FUN_0040d620(lVar4,uVar2,local_48);
    if ((cVar1 != '\x03') || (0x3fffffff < local_48[0])) {
                    /* WARNING: Subroutine does not return */
      FUN_00405080(param_1,"vararg table has no proper \'n\'");
    }
  }
  iVar5 = (int)local_48[0];
  iVar8 = iVar5;
  if (param_4 < 0) {
    if (*(long *)(param_1 + 0x28) - *(long *)(param_1 + 0x10) >> 4 <= (long)iVar5) {
      lVar7 = *(long *)(param_1 + 0x30);
      FUN_00405ce0(param_1,local_48[0] & 0xffffffff,1);
      param_3 = (param_3 - lVar7) + *(long *)(param_1 + 0x30);
    }
    *(long *)(param_1 + 0x10) = (long)iVar5 * 0x10 + param_3;
    local_4c = iVar5;
    if (lVar4 != 0) goto LAB_0040e9b4;
LAB_0040ea6f:
    if (0 < iVar8) {
      lVar4 = 0;
      lVar7 = (long)iVar5 * -0x10 + *param_2;
      do {
        *(undefined8 *)(param_3 + lVar4) = *(undefined8 *)(lVar7 + lVar4);
        *(undefined1 *)(param_3 + 8 + lVar4) = *(undefined1 *)(lVar7 + 8 + lVar4);
        lVar4 = lVar4 + 0x10;
      } while (((ulong)(iVar8 - 1) + 1) * 0x10 != lVar4);
      goto LAB_0040e9f3;
    }
  }
  else {
    iVar8 = param_4;
    if (iVar5 < param_4) {
      iVar8 = iVar5;
    }
    local_4c = param_4;
    if (lVar4 == 0) goto LAB_0040ea6f;
LAB_0040e9b4:
    if (0 < iVar8) {
      lVar6 = 1;
      lVar7 = param_3;
      do {
        uVar3 = FUN_0040d570(lVar4,lVar6,lVar7);
        if ((uVar3 & 0xf) == 0) {
          *(undefined1 *)(lVar7 + 8) = 0;
        }
        lVar6 = lVar6 + 1;
        lVar7 = lVar7 + 0x10;
      } while (lVar6 != (ulong)(iVar8 - 1) + 2);
      goto LAB_0040e9f3;
    }
  }
  iVar8 = 0;
LAB_0040e9f3:
  if (iVar8 < local_4c) {
    lVar4 = (long)iVar8 * 0x10 + param_3;
    do {
      *(undefined1 *)(lVar4 + 8) = 0;
      lVar4 = lVar4 + 0x10;
    } while (lVar4 != param_3 + 0x10 + ((ulong)(uint)((local_4c + -1) - iVar8) + (long)iVar8) * 0x10
            );
  }
  return;
}



// ==================================================
// Function: FUN_0040eb00
// ==================================================

void FUN_0040eb00(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  FUN_0040b050(*param_1,"%s: bad binary format (%s)",param_2,param_3);
                    /* WARNING: Subroutine does not return */
  FUN_00405800(*param_1,3);
}



// ==================================================
// Function: FUN_0040eb30
// ==================================================

void FUN_0040eb30(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = FUN_0040b050(*param_1,"%s %s mismatch",param_3,param_2);
                    /* WARNING: Subroutine does not return */
  FUN_0040eb00(param_1,param_1[2],uVar1);
}



// ==================================================
// Function: FUN_0040eb60
// ==================================================

ulong FUN_0040eb60(long param_1)

{
  long *plVar1;
  long lVar2;
  byte *pbVar3;
  ulong uVar4;
  
  plVar1 = *(long **)(param_1 + 8);
  lVar2 = *plVar1;
  *plVar1 = lVar2 + -1;
  if (lVar2 == 0) {
    uVar4 = FUN_00414790();
    if ((int)uVar4 == -1) {
                    /* WARNING: Subroutine does not return */
      FUN_0040eb00(param_1,*(undefined8 *)(param_1 + 0x10),"truncated chunk");
    }
  }
  else {
    pbVar3 = (byte *)plVar1[1];
    plVar1[1] = (long)(pbVar3 + 1);
    uVar4 = (ulong)*pbVar3;
  }
  *(long *)(param_1 + 0x20) = *(long *)(param_1 + 0x20) + 1;
  return uVar4;
}



// ==================================================
// Function: FUN_0040ebb0
// ==================================================

ulong FUN_0040ebb0(long param_1,uint param_2,undefined8 param_3)

{
  byte bVar1;
  uint uVar2;
  ulong uVar3;
  char *pcVar4;
  
  bVar1 = FUN_0040eb60();
  if (bVar1 == param_2) {
    return (ulong)bVar1;
  }
  pcVar4 = "size";
  FUN_0040eb30(param_1,"size",param_3);
  uVar3 = 0;
  uVar2 = FUN_0040eb60();
  do {
    uVar3 = uVar3 << 7 | (ulong)(uVar2 & 0x7f);
    if (-1 < (char)uVar2) {
      return uVar3;
    }
    uVar2 = FUN_0040eb60(param_1);
  } while (uVar3 <= (ulong)pcVar4 >> 7);
                    /* WARNING: Subroutine does not return */
  FUN_0040eb00(param_1,*(undefined8 *)(param_1 + 0x10),"integer overflow");
}



// ==================================================
// Function: FUN_0040ebe0
// ==================================================

ulong FUN_0040ebe0(long param_1,ulong param_2)

{
  uint uVar1;
  ulong uVar2;
  
  uVar2 = 0;
  uVar1 = FUN_0040eb60();
  do {
    uVar2 = uVar2 << 7 | (ulong)(uVar1 & 0x7f);
    if (-1 < (char)uVar1) {
      return uVar2;
    }
    uVar1 = FUN_0040eb60(param_1);
  } while (uVar2 <= param_2 >> 7);
                    /* WARNING: Subroutine does not return */
  FUN_0040eb00(param_1,*(undefined8 *)(param_1 + 0x10),"integer overflow");
}



// ==================================================
// Function: FUN_0040ec40
// ==================================================

void FUN_0040ec40(long param_1,long param_2)

{
  long lVar1;
  
  lVar1 = FUN_004148c0(*(undefined8 *)(param_1 + 8));
  *(long *)(param_1 + 0x20) = *(long *)(param_1 + 0x20) + param_2;
  if (lVar1 != 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_0040eb00(param_1,*(undefined8 *)(param_1 + 0x10),"truncated fixed buffer");
}



// ==================================================
// Function: FUN_0040ec80
// ==================================================

void FUN_0040ec80(long param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  
  lVar1 = FUN_00414840(*(undefined8 *)(param_1 + 8));
  if (lVar1 == 0) {
    *(long *)(param_1 + 0x20) = *(long *)(param_1 + 0x20) + param_3;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_0040eb00(param_1,*(undefined8 *)(param_1 + 0x10),"truncated chunk");
}



// ==================================================
// Function: FUN_0040ecc0
// ==================================================

void FUN_0040ecc0(long param_1,char *param_2,undefined8 param_3)

{
  int iVar1;
  size_t __n;
  undefined1 auStack_48 [40];
  
  __n = strlen(param_2);
  FUN_0040ec80(param_1,auStack_48,__n);
  iVar1 = memcmp(param_2,auStack_48,__n);
  if (iVar1 == 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_0040eb00(param_1,*(undefined8 *)(param_1 + 0x10),param_3);
}



// ==================================================
// Function: FUN_0040ed20
// ==================================================

void FUN_0040ed20(undefined8 *param_1,long param_2,long *param_3)

{
  ulong uVar1;
  undefined8 uVar2;
  byte bVar3;
  long lVar4;
  undefined8 uVar5;
  long lVar6;
  long local_68;
  byte local_60;
  
  uVar2 = *param_1;
  lVar4 = FUN_0040ebe0(param_1,0x7fffffffffffffff);
  if (lVar4 == 0) {
    lVar4 = FUN_0040ebe0(param_1,0xffffffffffffffff);
    if (lVar4 == 0) {
      return;
    }
    bVar3 = FUN_0040d570(param_1[3],lVar4,&local_68);
    if ((bVar3 & 0xf) != 4) {
                    /* WARNING: Subroutine does not return */
      FUN_0040eb00(param_1,param_1[2],"invalid string index");
    }
    *param_3 = local_68;
    if ((*(byte *)(param_2 + 9) & 0x20) == 0) {
      return;
    }
    if ((*(byte *)(local_68 + 9) & 0x18) == 0) {
      return;
    }
    FUN_00409840(uVar2,param_2);
    return;
  }
  uVar1 = lVar4 - 1;
  if (uVar1 < 0x29) {
    FUN_0040ec80(param_1,&local_68,lVar4);
    lVar6 = FUN_0040c3c0(uVar2,&local_68,uVar1);
    *param_3 = lVar6;
    if ((*(byte *)(param_2 + 9) & 0x20) == 0) goto LAB_0040eda8;
    bVar3 = *(byte *)(lVar6 + 9);
  }
  else {
    if (*(char *)(param_1 + 6) == '\0') {
      lVar6 = FUN_0040c330(uVar2,uVar1);
      *param_3 = lVar6;
      if (((*(byte *)(param_2 + 9) & 0x20) != 0) && ((*(byte *)(lVar6 + 9) & 0x18) != 0)) {
        FUN_00409840(uVar2,param_2,lVar6);
      }
      FUN_0040ec80(param_1,*(undefined8 *)(lVar6 + 0x18),lVar4);
      goto LAB_0040eda8;
    }
    uVar5 = FUN_0040ec40(param_1,lVar4);
    lVar6 = FUN_0040c590(uVar2,uVar5,uVar1,0,0);
    *param_3 = lVar6;
    if ((*(byte *)(param_2 + 9) & 0x20) == 0) goto LAB_0040eda8;
    bVar3 = *(byte *)(lVar6 + 9);
  }
  if ((bVar3 & 0x18) != 0) {
    FUN_00409840(uVar2,param_2,lVar6,&local_68);
  }
LAB_0040eda8:
  lVar4 = param_1[5];
  param_1[5] = lVar4 + 1;
  local_60 = *(byte *)(lVar6 + 8) | 0x40;
  local_68 = lVar6;
  FUN_0040ddb0(uVar2,param_1[3],lVar4 + 1,&local_68);
  if (((*(byte *)(param_1[3] + 9) & 0x20) != 0) && ((*(byte *)(lVar6 + 9) & 0x18) != 0)) {
    FUN_004098a0(uVar2);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_0040ef60
// ==================================================

void FUN_0040ef60(undefined8 *param_1,long param_2)

{
  ulong *puVar1;
  undefined1 uVar2;
  byte bVar3;
  undefined4 uVar4;
  int iVar5;
  undefined8 uVar6;
  undefined8 *puVar7;
  ulong uVar8;
  undefined1 *puVar9;
  undefined8 *puVar10;
  ulong uVar11;
  long lVar12;
  long lVar13;
  long lVar14;
  ulong local_30;
  
  uVar4 = FUN_0040ebe0(param_1,0x7fffffff);
  *(undefined4 *)(param_2 + 0x2c) = uVar4;
  uVar4 = FUN_0040ebe0(param_1,0x7fffffff);
  *(undefined4 *)(param_2 + 0x30) = uVar4;
  uVar2 = FUN_0040eb60(param_1);
  *(undefined1 *)(param_2 + 10) = uVar2;
  bVar3 = FUN_0040eb60(param_1);
  *(byte *)(param_2 + 0xb) = bVar3 & 0xfb;
  if (*(char *)(param_1 + 6) != '\0') {
    *(byte *)(param_2 + 0xb) = bVar3 & 0xfb | 4;
  }
  uVar2 = FUN_0040eb60(param_1);
  *(undefined1 *)(param_2 + 0xc) = uVar2;
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  if ((param_1[4] & 3) != 0) {
    FUN_0040ec80(param_1,&local_30);
  }
  lVar12 = (long)iVar5 << 2;
  if (*(char *)(param_1 + 6) == '\0') {
    uVar6 = FUN_0040a0a0(*param_1,lVar12,0);
    *(int *)(param_2 + 0x18) = iVar5;
    *(undefined8 *)(param_2 + 0x40) = uVar6;
    FUN_0040ec80(param_1,uVar6,lVar12);
  }
  else {
    uVar6 = FUN_0040ec40(param_1,lVar12);
    *(int *)(param_2 + 0x18) = iVar5;
    *(undefined8 *)(param_2 + 0x40) = uVar6;
  }
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  lVar12 = FUN_0040a0a0(*param_1,(long)iVar5 << 4,0);
  *(int *)(param_2 + 0x14) = iVar5;
  *(long *)(param_2 + 0x38) = lVar12;
  if (0 < iVar5) {
    puVar9 = (undefined1 *)(lVar12 + 8);
    lVar14 = (ulong)(iVar5 - 1) * 0x10;
    do {
      *puVar9 = 0;
      puVar9 = puVar9 + 0x10;
    } while ((undefined1 *)(lVar12 + 0x18 + lVar14) != puVar9);
    lVar13 = 0;
    do {
      puVar1 = (ulong *)(lVar12 + lVar13);
      uVar2 = FUN_0040eb60(param_1);
      switch(uVar2) {
      case 0:
        *(undefined1 *)(puVar1 + 1) = 0;
        break;
      case 1:
        *(undefined1 *)(puVar1 + 1) = 1;
        break;
      default:
                    /* WARNING: Subroutine does not return */
        FUN_0040eb00(param_1,param_1[2],"invalid constant");
      case 3:
        uVar8 = FUN_0040ebe0(param_1,0xffffffffffffffff);
        *(undefined1 *)(puVar1 + 1) = 3;
        uVar11 = uVar8 >> 1;
        if ((uVar8 & 1) != 0) {
          uVar11 = ~(uVar8 >> 1);
        }
        *puVar1 = uVar11;
        break;
      case 4:
      case 0x14:
        FUN_0040ed20(param_1,param_2,param_2 + 0x70);
        uVar11 = *(ulong *)(param_2 + 0x70);
        if (uVar11 == 0) {
                    /* WARNING: Subroutine does not return */
          FUN_0040eb00(param_1,param_1[2],"bad format for constant string");
        }
        *puVar1 = uVar11;
        *(byte *)(puVar1 + 1) = *(byte *)(uVar11 + 8) | 0x40;
        *(undefined8 *)(param_2 + 0x70) = 0;
        break;
      case 0x11:
        *(undefined1 *)(puVar1 + 1) = 0x11;
        if (lVar13 != lVar14) goto LAB_0040f0a9;
        goto LAB_0040f0c8;
      case 0x13:
        FUN_0040ec80(param_1,&local_30,8);
        *(undefined1 *)(puVar1 + 1) = 0x13;
        *puVar1 = local_30;
      }
      if (lVar13 == lVar14) break;
LAB_0040f0a9:
      lVar12 = *(long *)(param_2 + 0x38);
      lVar13 = lVar13 + 0x10;
    } while( true );
  }
LAB_0040f0c8:
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  puVar7 = (undefined8 *)FUN_0040a0a0(*param_1,(long)iVar5 << 4,0);
  *(int *)(param_2 + 0x10) = iVar5;
  *(undefined8 **)(param_2 + 0x50) = puVar7;
  if (0 < iVar5) {
    puVar10 = puVar7;
    do {
      *puVar10 = 0;
      puVar10 = puVar10 + 2;
    } while (puVar7 + (ulong)(iVar5 - 1) * 2 + 2 != puVar10);
    lVar12 = 0;
    while( true ) {
      uVar2 = FUN_0040eb60(param_1);
      *(undefined1 *)((long)puVar7 + lVar12 + 8) = uVar2;
      lVar14 = *(long *)(param_2 + 0x50);
      uVar2 = FUN_0040eb60(param_1);
      *(undefined1 *)(lVar14 + lVar12 + 9) = uVar2;
      lVar14 = *(long *)(param_2 + 0x50);
      uVar2 = FUN_0040eb60(param_1);
      *(undefined1 *)(lVar14 + lVar12 + 10) = uVar2;
      if ((ulong)(iVar5 - 1) * 0x10 == lVar12) break;
      puVar7 = *(undefined8 **)(param_2 + 0x50);
      lVar12 = lVar12 + 0x10;
    }
  }
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  puVar7 = (undefined8 *)FUN_0040a0a0(*param_1,(long)iVar5 << 3,0);
  *(int *)(param_2 + 0x20) = iVar5;
  *(undefined8 **)(param_2 + 0x48) = puVar7;
  if (0 < iVar5) {
    puVar10 = puVar7;
    do {
      *puVar10 = 0;
      puVar10 = puVar10 + 1;
    } while (puVar10 != puVar7 + (ulong)(iVar5 - 1) + 1);
    lVar12 = 0;
    while( true ) {
      uVar6 = FUN_004076f0(*param_1);
      *(undefined8 *)((long)puVar7 + lVar12) = uVar6;
      lVar14 = *(long *)(*(long *)(param_2 + 0x48) + lVar12);
      if (((*(byte *)(param_2 + 9) & 0x20) == 0) || ((*(byte *)(lVar14 + 9) & 0x18) == 0)) {
        FUN_0040ef60(param_1,lVar14);
      }
      else {
        FUN_00409840(*param_1,param_2);
        FUN_0040ef60(param_1,*(undefined8 *)(*(long *)(param_2 + 0x48) + lVar12));
      }
      if (lVar12 == (ulong)(iVar5 - 1) * 8) break;
      puVar7 = *(undefined8 **)(param_2 + 0x48);
      lVar12 = lVar12 + 8;
    }
  }
  FUN_0040ed20(param_1,param_2,param_2 + 0x70);
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  if (*(char *)(param_1 + 6) == '\0') {
    uVar6 = FUN_0040a0a0(*param_1,(long)iVar5,0);
    *(int *)(param_2 + 0x1c) = iVar5;
    *(undefined8 *)(param_2 + 0x58) = uVar6;
    FUN_0040ec80(param_1,uVar6,(long)iVar5);
  }
  else {
    uVar6 = FUN_0040ec40(param_1,(long)iVar5);
    *(int *)(param_2 + 0x1c) = iVar5;
    *(undefined8 *)(param_2 + 0x58) = uVar6;
  }
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  if (0 < iVar5) {
    if ((param_1[4] & 3) != 0) {
      FUN_0040ec80(param_1,&local_30);
    }
    lVar12 = (long)iVar5 << 3;
    if (*(char *)(param_1 + 6) == '\0') {
      uVar6 = FUN_0040a0a0(*param_1,lVar12,0);
      *(int *)(param_2 + 0x28) = iVar5;
      *(undefined8 *)(param_2 + 0x60) = uVar6;
      FUN_0040ec80(param_1,uVar6,lVar12);
    }
    else {
      uVar6 = FUN_0040ec40(param_1,lVar12);
      *(int *)(param_2 + 0x28) = iVar5;
      *(undefined8 *)(param_2 + 0x60) = uVar6;
    }
  }
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  puVar7 = (undefined8 *)FUN_0040a0a0(*param_1,(long)iVar5 << 4,0);
  *(int *)(param_2 + 0x24) = iVar5;
  *(undefined8 **)(param_2 + 0x68) = puVar7;
  if (0 < iVar5) {
    puVar10 = puVar7;
    do {
      *puVar10 = 0;
      puVar10 = puVar10 + 2;
    } while (puVar7 + (ulong)(iVar5 - 1) * 2 + 2 != puVar10);
    lVar12 = 0;
    while( true ) {
      FUN_0040ed20(param_1,param_2,(long)puVar7 + lVar12);
      lVar14 = *(long *)(param_2 + 0x68);
      uVar4 = FUN_0040ebe0(param_1,0x7fffffff);
      *(undefined4 *)(lVar14 + lVar12 + 8) = uVar4;
      lVar14 = *(long *)(param_2 + 0x68);
      uVar4 = FUN_0040ebe0(param_1,0x7fffffff);
      *(undefined4 *)(lVar14 + lVar12 + 0xc) = uVar4;
      if ((ulong)(iVar5 - 1) * 0x10 == lVar12) break;
      puVar7 = *(undefined8 **)(param_2 + 0x68);
      lVar12 = lVar12 + 0x10;
    }
  }
  iVar5 = FUN_0040ebe0(param_1,0x7fffffff);
  if ((iVar5 != 0) && (iVar5 = *(int *)(param_2 + 0x10), 0 < iVar5)) {
    lVar12 = 0;
    do {
      lVar14 = *(long *)(param_2 + 0x50) + lVar12;
      lVar12 = lVar12 + 0x10;
      FUN_0040ed20(param_1,param_2,lVar14);
    } while (lVar12 != ((ulong)(iVar5 - 1) + 1) * 0x10);
  }
  return;
}



// ==================================================
// Function: FUN_0040f530
// ==================================================

ulong FUN_0040f530(long param_1,undefined8 param_2,char *param_3,undefined1 param_4)

{
  ulong *puVar1;
  undefined8 *puVar2;
  char cVar3;
  undefined1 uVar4;
  uint uVar5;
  ulong uVar6;
  long lVar7;
  size_t sVar8;
  size_t sVar9;
  char *__s2;
  char *pcVar10;
  long *plVar11;
  long *__s1;
  size_t sVar12;
  size_t sVar13;
  int local_60;
  undefined4 uStack_5c;
  long local_58;
  undefined8 local_50;
  char *local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined1 local_28;
  
  cVar3 = *param_3;
  if ((cVar3 == '@') || (cVar3 == '=')) {
    param_3 = param_3 + 1;
  }
  else if (cVar3 == '\x1b') {
    param_3 = "binary string";
  }
  local_38 = 1;
  local_58 = param_1;
  local_50 = param_2;
  local_48 = param_3;
  local_28 = param_4;
  FUN_0040ecc0(&local_58,"Satellua","not a binary chunk");
  cVar3 = FUN_0040eb60(&local_58);
  if (cVar3 != 'U') {
                    /* WARNING: Subroutine does not return */
    FUN_0040eb00(&local_58,local_48,"version mismatch");
  }
  cVar3 = FUN_0040eb60(&local_58);
  if (cVar3 != '\x01') {
                    /* WARNING: Subroutine does not return */
    FUN_0040eb00(&local_58,local_48,"format mismatch");
  }
  FUN_0040ecc0(&local_58,&DAT_00423bf4,"corrupted chunk");
  FUN_0040ebb0(&local_58,4,"int");
  FUN_0040ec80(&local_58,&local_60,4);
  if (local_60 == -0x5678) {
    FUN_0040ebb0(&local_58,4,"instruction");
    FUN_0040ec80(&local_58,&local_60,4);
    if (local_60 == 0x12345678) {
      FUN_0040ebb0(&local_58,8,"Lua integer");
      FUN_0040ec80(&local_58,&local_60,8);
      if (CONCAT44(uStack_5c,local_60) == -0x5678) {
        FUN_0040ebb0(&local_58,8,"Lua number");
        FUN_0040ec80(&local_58,&local_60,8);
        if (DAT_00423c20 == (double)CONCAT44(uStack_5c,local_60)) {
          uVar4 = FUN_0040eb60(&local_58);
          uVar6 = FUN_004072a0(param_1,uVar4);
          puVar1 = *(ulong **)(param_1 + 0x10);
          *puVar1 = uVar6;
          *(undefined1 *)(puVar1 + 1) = 0x46;
          FUN_00405eb0(param_1);
          local_40 = FUN_0040d4a0(param_1);
          puVar2 = *(undefined8 **)(param_1 + 0x10);
          local_30 = 0;
          *puVar2 = local_40;
          *(undefined1 *)(puVar2 + 1) = 0x45;
          FUN_00405eb0(param_1);
          lVar7 = FUN_004076f0(param_1);
          *(long *)(uVar6 + 0x18) = lVar7;
          if (((*(byte *)(uVar6 + 9) & 0x20) != 0) && ((*(byte *)(lVar7 + 9) & 0x18) != 0)) {
            FUN_00409840(param_1,uVar6,lVar7);
            lVar7 = *(long *)(uVar6 + 0x18);
          }
          FUN_0040ef60(&local_58,lVar7);
          if ((uint)*(byte *)(uVar6 + 10) == *(uint *)(*(long *)(uVar6 + 0x18) + 0x10)) {
            *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x10;
            return uVar6;
          }
        }
        else {
          FUN_0040eb30(&local_58,"format","Lua number");
        }
                    /* WARNING: Subroutine does not return */
        FUN_0040eb00(&local_58,local_48,"corrupted chunk");
      }
      goto LAB_0040f7dc;
    }
  }
  else {
    FUN_0040eb30(&local_58,"format","int");
  }
  FUN_0040eb30(&local_58,"format","instruction");
LAB_0040f7dc:
  pcVar10 = "format";
  plVar11 = &local_58;
  FUN_0040eb30(plVar11,"format","Lua integer");
  __s1 = plVar11 + 3;
  sVar12 = (size_t)*(char *)((long)plVar11 + 0xb);
  if (*(char *)((long)plVar11 + 0xb) < '\0') {
    sVar12 = plVar11[2];
    __s1 = (long *)plVar11[3];
  }
  sVar13 = (size_t)pcVar10[0xb];
  __s2 = pcVar10 + 0x18;
  if (-1 < pcVar10[0xb]) goto LAB_0040f869;
  __s2 = *(char **)(pcVar10 + 0x18);
  sVar13 = *(size_t *)(pcVar10 + 0x10);
  uVar5 = strcoll((char *)__s1,__s2);
  while( true ) {
    if (uVar5 != 0) {
      return (ulong)uVar5;
    }
    sVar8 = strlen((char *)__s1);
    sVar9 = strlen(__s2);
    if (sVar13 == sVar9) break;
    if (sVar12 == sVar8) {
      return 0xffffffff;
    }
    __s1 = (long *)((long)__s1 + sVar8 + 1);
    sVar12 = sVar12 - (sVar8 + 1);
    __s2 = __s2 + sVar9 + 1;
    sVar13 = sVar13 - (sVar9 + 1);
LAB_0040f869:
    uVar5 = strcoll((char *)__s1,__s2);
  }
  return (ulong)(sVar12 != sVar8);
}



// ==================================================
// Function: FUN_0040f7f0
// ==================================================

uint FUN_0040f7f0(long param_1,long param_2)

{
  uint uVar1;
  size_t sVar2;
  size_t sVar3;
  char *__s2;
  char *__s1;
  size_t sVar4;
  size_t sVar5;
  
  __s1 = (char *)(param_1 + 0x18);
  sVar4 = (size_t)*(char *)(param_1 + 0xb);
  if (*(char *)(param_1 + 0xb) < '\0') {
    sVar4 = *(size_t *)(param_1 + 0x10);
    __s1 = *(char **)(param_1 + 0x18);
  }
  sVar5 = (size_t)*(char *)(param_2 + 0xb);
  __s2 = (char *)(param_2 + 0x18);
  if (-1 < *(char *)(param_2 + 0xb)) goto LAB_0040f869;
  __s2 = *(char **)(param_2 + 0x18);
  sVar5 = *(size_t *)(param_2 + 0x10);
  uVar1 = strcoll(__s1,__s2);
  while( true ) {
    if (uVar1 != 0) {
      return uVar1;
    }
    sVar2 = strlen(__s1);
    sVar3 = strlen(__s2);
    if (sVar5 == sVar3) break;
    if (sVar4 == sVar2) {
      return 0xffffffff;
    }
    __s1 = __s1 + sVar2 + 1;
    sVar4 = sVar4 - (sVar2 + 1);
    __s2 = __s2 + sVar3 + 1;
    sVar5 = sVar5 - (sVar3 + 1);
LAB_0040f869:
    uVar1 = strcoll(__s1,__s2);
  }
  return (uint)(sVar4 != sVar2);
}



// ==================================================
// Function: FUN_0040f8b0
// ==================================================

void FUN_0040f8b0(long param_1,int param_2,long param_3)

{
  void *__dest;
  long lVar1;
  ulong uVar2;
  size_t __n;
  void *__src;
  long *plVar3;
  uint uVar4;
  long lVar5;
  
  uVar2 = (ulong)param_2;
  lVar5 = 0;
  plVar3 = (long *)(param_1 + uVar2 * -0x10);
  do {
    lVar1 = *plVar3;
    __n = (size_t)*(char *)(lVar1 + 0xb);
    if (*(char *)(lVar1 + 0xb) < '\0') {
      __n = *(size_t *)(lVar1 + 0x10);
      __src = *(void **)(lVar1 + 0x18);
    }
    else {
      __src = (void *)(lVar1 + 0x18);
    }
    __dest = (void *)(param_3 + lVar5);
    uVar4 = (int)uVar2 - 1;
    uVar2 = (ulong)uVar4;
    lVar5 = lVar5 + __n;
    memcpy(__dest,__src,__n);
    plVar3 = plVar3 + 2;
  } while (0 < (int)uVar4);
  return;
}



// ==================================================
// Function: FUN_0040f920
// ==================================================

ulong FUN_0040f920(undefined8 param_1,undefined8 *param_2,undefined8 *param_3)

{
  uint uVar1;
  ulong uVar2;
  
  if (((*(byte *)(param_2 + 1) & 0xf) == 4) && ((*(byte *)(param_3 + 1) & 0xf) == 4)) {
    uVar1 = FUN_0040f7f0(*param_2,*param_3);
    return (ulong)(uVar1 >> 0x1f);
  }
  uVar2 = FUN_0040e580();
  return uVar2;
}



// ==================================================
// Function: FUN_0040f960
// ==================================================

ulong FUN_0040f960(undefined8 param_1,undefined8 *param_2,undefined8 *param_3)

{
  int iVar1;
  ulong uVar2;
  
  if (((*(byte *)(param_2 + 1) & 0xf) == 4) && ((*(byte *)(param_3 + 1) & 0xf) == 4)) {
    iVar1 = FUN_0040f7f0(*param_2,*param_3);
    return (ulong)(iVar1 < 1);
  }
  uVar2 = FUN_0040e580();
  return uVar2;
}



// ==================================================
// Function: FUN_0040f9a0
// ==================================================

void FUN_0040f9a0(long param_1,int param_2)

{
  byte bVar1;
  char cVar2;
  byte bVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  uint uVar7;
  long *plVar8;
  int iVar9;
  ulong uVar10;
  ulong uVar11;
  long lVar12;
  long local_80;
  undefined1 local_68 [56];
  
  lVar6 = *(long *)(param_1 + 0x10);
  do {
    bVar1 = *(byte *)(lVar6 + -0x18);
    if ((bVar1 & 0xf) - 3 < 2) {
      bVar3 = *(byte *)(lVar6 + -8);
      if ((bVar3 & 0xf) != 4) {
        if ((bVar3 & 0xf) != 3) goto LAB_0040f9ca;
        FUN_0040ac20(param_1,lVar6 + -0x10);
        bVar3 = *(byte *)(lVar6 + -8);
        bVar1 = *(byte *)(lVar6 + -0x18);
      }
      lVar12 = *(long *)(lVar6 + -0x10);
      if ((bVar3 == 0x44) && (*(char *)(lVar12 + 0xb) == '\0')) {
        param_2 = param_2 + -1;
        lVar12 = -0x10;
        if ((bVar1 & 0xf) == 3) {
          FUN_0040ac20(param_1,lVar6 + -0x20);
        }
        goto LAB_0040f9dc;
      }
      if ((bVar1 != 0x44) || (*(char *)(*(long *)(lVar6 + -0x20) + 0xb) != '\0')) {
        uVar11 = (ulong)*(char *)(lVar12 + 0xb);
        if (*(char *)(lVar12 + 0xb) < '\0') {
          uVar11 = *(ulong *)(lVar12 + 0x10);
        }
        if (param_2 < 2) {
          lVar12 = 0;
          uVar5 = 1;
          local_80 = -0x10;
        }
        else {
          plVar8 = (long *)(lVar6 + -0x20);
          uVar10 = 1;
          do {
            iVar9 = (int)uVar10;
            if ((*(byte *)(plVar8 + 1) & 0xf) != 4) {
              if ((*(byte *)(plVar8 + 1) & 0xf) != 3) {
                local_80 = uVar10 * -0x10;
                param_2 = param_2 - (iVar9 + -1);
                uVar5 = uVar10 & 0xffffffff;
                lVar12 = uVar10 * -0x10 + 0x10;
                goto LAB_0040fba9;
              }
              FUN_0040ac20(param_1,plVar8);
            }
            cVar2 = *(char *)(*plVar8 + 0xb);
            uVar5 = (ulong)cVar2;
            if (cVar2 < '\0') {
              uVar5 = *(ulong *)(*plVar8 + 0x10);
            }
            if (0x7fffffffffffffcf - uVar11 <= uVar5) {
              *(long *)(param_1 + 0x10) = lVar6 + (long)param_2 * -0x10;
                    /* WARNING: Subroutine does not return */
              FUN_00405080(param_1,"string length overflow");
            }
            uVar11 = uVar11 + uVar5;
            uVar7 = iVar9 + 1;
            uVar5 = (ulong)uVar7;
            uVar10 = uVar10 + 1;
            plVar8 = plVar8 + -2;
          } while ((ulong)(param_2 - 2) + 2 != uVar10);
          param_2 = param_2 - iVar9;
          local_80 = (long)(int)uVar7 * -0x10;
          lVar12 = (long)(int)uVar7 * -0x10 + 0x10;
        }
LAB_0040fba9:
        if (uVar11 < 0x29) {
          FUN_0040f8b0(lVar6,uVar5,local_68);
          lVar4 = FUN_0040c3c0(param_1,local_68,uVar11);
        }
        else {
          lVar4 = FUN_0040c330(param_1,uVar11);
          FUN_0040f8b0(lVar6,uVar5,*(undefined8 *)(lVar4 + 0x18));
        }
        *(long *)(lVar6 + local_80) = lVar4;
        *(byte *)((long *)(lVar6 + local_80) + 1) = *(byte *)(lVar4 + 8) | 0x40;
        goto LAB_0040f9dc;
      }
      *(byte *)(lVar6 + -0x18) = bVar3;
      param_2 = param_2 + -1;
      *(undefined8 *)(lVar6 + -0x20) = *(undefined8 *)(lVar6 + -0x10);
      lVar6 = *(long *)(param_1 + 0x10) + -0x10;
      *(long *)(param_1 + 0x10) = lVar6;
    }
    else {
LAB_0040f9ca:
      param_2 = param_2 + -1;
      lVar12 = -0x10;
      FUN_0040e4f0(param_1);
LAB_0040f9dc:
      lVar6 = *(long *)(param_1 + 0x10) + lVar12;
      *(long *)(param_1 + 0x10) = lVar6;
    }
    if (param_2 < 2) {
      return;
    }
  } while( true );
}



// ==================================================
// Function: FUN_0040fc60
// ==================================================

undefined8 FUN_0040fc60(long *param_1,double *param_2)

{
  long lVar1;
  long lVar2;
  double local_28;
  char local_20;
  
  lVar2 = *param_1;
  if (*(byte *)(param_1 + 1) == 3) {
    *param_2 = (double)lVar2;
    return 1;
  }
  if ((*(byte *)(param_1 + 1) & 0xf) != 4) {
    return 0;
  }
  if (*(char *)(lVar2 + 0xb) < '\0') {
    lVar1 = *(long *)(lVar2 + 0x10);
    lVar2 = *(long *)(lVar2 + 0x18);
  }
  else {
    lVar1 = (long)*(char *)(lVar2 + 0xb);
    lVar2 = lVar2 + 0x18;
  }
  lVar2 = FUN_0040a810(lVar2,&local_28);
  if (lVar2 == lVar1 + 1) {
    if (local_20 == '\x03') {
      local_28 = (double)(long)local_28;
    }
    *param_2 = local_28;
    return 1;
  }
  return 0;
}



// ==================================================
// Function: FUN_0040fd10
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0040fd10(double param_1,long *param_2,int param_3)

{
  double dVar1;
  
  dVar1 = param_1;
  if ((double)((ulong)param_1 & DAT_004235e0) < DAT_004235c8) {
    dVar1 = (double)(~DAT_004235e0 & (ulong)param_1 |
                    (ulong)((double)(long)param_1 -
                           (double)(-(ulong)(param_1 < (double)(long)param_1) & (ulong)DAT_004235d0)
                           ));
  }
  if (param_1 != dVar1) {
    if (param_3 == 0) {
      return 0;
    }
    if (param_3 == 2) {
      dVar1 = dVar1 + DAT_004235d0;
    }
  }
  if ((_DAT_004237d0 <= dVar1) && (dVar1 < _DAT_004237d8)) {
    *param_2 = (long)dVar1;
    return 1;
  }
  return 0;
}



// ==================================================
// Function: FUN_0040fdd0
// ==================================================

void FUN_0040fdd0(undefined8 *param_1,undefined8 param_2,undefined4 param_3)

{
  FUN_0040fd10(*param_1,param_2,param_3);
  return;
}



// ==================================================
// Function: FUN_0040fdf0
// ==================================================

undefined8 FUN_0040fdf0(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  
  if (*(char *)(param_1 + 1) == '\x13') {
    uVar1 = FUN_0040fdd0();
    return uVar1;
  }
  if (*(char *)(param_1 + 1) != '\x03') {
    return 0;
  }
  *param_2 = *param_1;
  return 1;
}



// ==================================================
// Function: FUN_0040fe20
// ==================================================

ulong FUN_0040fe20(long *param_1,long *param_2,undefined4 param_3)

{
  byte bVar1;
  long *plVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  long local_38;
  byte local_30;
  
  bVar1 = *(byte *)(param_1 + 1);
  plVar2 = param_1;
  if ((bVar1 & 0xf) == 4) {
    lVar4 = *param_1;
    if (*(char *)(lVar4 + 0xb) < '\0') {
      lVar5 = *(long *)(lVar4 + 0x10);
      lVar4 = *(long *)(lVar4 + 0x18);
    }
    else {
      lVar5 = (long)*(char *)(lVar4 + 0xb);
      lVar4 = lVar4 + 0x18;
    }
    lVar4 = FUN_0040a810(lVar4,&local_38);
    bVar1 = local_30;
    plVar2 = &local_38;
    if (lVar4 != lVar5 + 1) {
      bVar1 = *(byte *)(param_1 + 1);
      plVar2 = param_1;
    }
  }
  if (bVar1 == 0x13) {
    uVar3 = FUN_0040fdd0(plVar2,param_2,param_3);
    return uVar3;
  }
  if (bVar1 == 3) {
    *param_2 = *plVar2;
  }
  return (ulong)(bVar1 == 3);
}



// ==================================================
// Function: FUN_0040fed0
// ==================================================

ulong FUN_0040fed0(long param_1,long *param_2,undefined8 param_3,long param_4,ulong param_5)

{
  byte bVar1;
  long lVar2;
  long *plVar3;
  long *plVar4;
  ulong uVar5;
  int iVar6;
  
  param_5 = param_5 & 0xffffffff;
  iVar6 = 0;
LAB_0040fef0:
  if ((char)param_5 == '0') goto LAB_0040ff50;
  lVar2 = *(long *)(*param_2 + 0x20);
  if (((lVar2 == 0) || ((*(byte *)(lVar2 + 10) & 1) != 0)) ||
     (plVar4 = (long *)FUN_0040e1a0(lVar2,0,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x110)),
     plVar4 == (long *)0x0)) {
    *(undefined1 *)(param_4 + 8) = 0;
    param_5 = 0;
  }
  else {
    bVar1 = *(byte *)(plVar4 + 1);
    plVar3 = param_2;
    while( true ) {
      param_2 = plVar4;
      if ((bVar1 & 0xf) == 6) {
        uVar5 = FUN_0040e340(param_1,param_2,plVar3,param_3,param_4);
        return uVar5;
      }
      if (bVar1 == 0x45) break;
      iVar6 = iVar6 + 1;
      if (iVar6 == 2000) goto LAB_0040ffc6;
LAB_0040ff50:
      plVar4 = (long *)FUN_0040e1e0(param_1,param_2,0);
      bVar1 = *(byte *)(plVar4 + 1);
      plVar3 = param_2;
      if ((bVar1 & 0xf) == 0) {
                    /* WARNING: Subroutine does not return */
        FUN_00405360(param_1,param_2,"index");
      }
    }
    param_5 = FUN_0040d730(*param_2,param_3,param_4);
    if ((param_5 & 0xf) == 0) goto code_r0x0040ffb2;
  }
  return param_5;
code_r0x0040ffb2:
  iVar6 = iVar6 + 1;
  if (iVar6 == 2000) {
LAB_0040ffc6:
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"\'__index\' chain too long; possible loop");
  }
  goto LAB_0040fef0;
}



// ==================================================
// Function: FUN_00410010
// ==================================================

void FUN_00410010(long param_1,long *param_2,undefined8 param_3,long *param_4,int param_5)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  long *plVar5;
  int iVar6;
  
  iVar6 = 0;
LAB_00410033:
  if (param_5 == 2) goto LAB_0041009e;
  lVar2 = *param_2;
  lVar3 = *(long *)(lVar2 + 0x20);
  if (((lVar3 == 0) || ((*(byte *)(lVar3 + 10) & 2) != 0)) ||
     (plVar5 = (long *)FUN_0040e1a0(lVar3,1,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x118)),
     plVar5 == (long *)0x0)) {
    plVar5 = *(long **)(param_1 + 0x10);
    *plVar5 = lVar2;
    *(undefined1 *)(plVar5 + 1) = 0x45;
    *(long **)(param_1 + 0x10) = plVar5 + 2;
    FUN_0040dbd0(param_1,lVar2,param_3,param_4,param_5);
    *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x10;
    *(byte *)(lVar2 + 10) = *(byte *)(lVar2 + 10) & 0xc0;
    if ((*(byte *)(param_4 + 1) & 0x40) == 0) {
      return;
    }
    if ((*(byte *)(lVar2 + 9) & 0x20) == 0) {
      return;
    }
    bVar1 = *(byte *)(*param_4 + 9);
  }
  else {
    bVar1 = *(byte *)(plVar5 + 1);
    plVar4 = param_2;
    while( true ) {
      param_2 = plVar5;
      if ((bVar1 & 0xf) == 6) {
        FUN_0040e2d0(param_1,param_2,plVar4,param_3,param_4);
        return;
      }
      if (bVar1 == 0x45) break;
      iVar6 = iVar6 + 1;
      if (iVar6 == 2000) goto LAB_00410120;
LAB_0041009e:
      plVar5 = (long *)FUN_0040e1e0(param_1,param_2,1);
      bVar1 = *(byte *)(plVar5 + 1);
      plVar4 = param_2;
      if ((bVar1 & 0xf) == 0) {
                    /* WARNING: Subroutine does not return */
        FUN_00405360(param_1,param_2,"index");
      }
    }
    param_5 = FUN_0040dac0(*param_2,param_3,param_4);
    if (param_5 != 0) goto code_r0x0041010c;
    if ((*(byte *)(param_4 + 1) & 0x40) == 0) {
      return;
    }
    lVar2 = *param_2;
    if ((*(byte *)(lVar2 + 9) & 0x20) == 0) {
      return;
    }
    bVar1 = *(byte *)(*param_4 + 9);
  }
  if ((bVar1 & 0x18) == 0) {
    return;
  }
  FUN_004098a0(param_1,lVar2);
  return;
code_r0x0041010c:
  iVar6 = iVar6 + 1;
  if (iVar6 == 2000) {
LAB_00410120:
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"\'__newindex\' chain too long; possible loop");
  }
  goto LAB_00410033;
}



// ==================================================
// Function: FUN_004101f0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong FUN_004101f0(undefined8 param_1,double *param_2,double *param_3)

{
  byte bVar1;
  double dVar2;
  double dVar3;
  ulong uVar4;
  double dVar5;
  
  if (((*(byte *)(param_2 + 1) & 0xf) != 3) || (bVar1 = *(byte *)(param_3 + 1), (bVar1 & 0xf) != 3))
  {
    uVar4 = FUN_0040f920();
    return uVar4;
  }
  dVar2 = *param_2;
  dVar3 = *param_3;
  if (*(byte *)(param_2 + 1) != 3) {
    if (bVar1 == 0x13) {
      return (ulong)(dVar2 < dVar3);
    }
    if ((long)dVar3 + 0x20000000000000U < 0x40000000000001) {
      return (ulong)(dVar2 < (double)(long)dVar3);
    }
    dVar5 = dVar2;
    if ((double)((ulong)dVar2 & DAT_004235e0) < DAT_004235c8) {
      dVar5 = (double)(~DAT_004235e0 & (ulong)dVar2 |
                      (ulong)((double)(long)dVar2 -
                             (double)(-(ulong)(dVar2 < (double)(long)dVar2) & (ulong)DAT_004235d0)))
      ;
    }
    if ((_DAT_004237d0 <= dVar5) && (dVar5 < _DAT_004237d8)) {
      return (ulong)((long)dVar5 < (long)dVar3);
    }
    return (ulong)(dVar2 < 0.0);
  }
  if (bVar1 == 3) {
    return (ulong)((long)dVar2 < (long)dVar3);
  }
  if ((long)dVar2 + 0x20000000000000U < 0x40000000000001) {
    return (ulong)((double)(long)dVar2 < dVar3);
  }
  dVar5 = dVar3;
  if ((double)((ulong)dVar3 & DAT_004235e0) < DAT_004235c8) {
    dVar5 = (double)(~DAT_004235e0 & (ulong)dVar3 |
                    (ulong)((double)(long)dVar3 -
                           (double)(-(ulong)(dVar3 < (double)(long)dVar3) & (ulong)DAT_004235d0)));
  }
  if (dVar3 != dVar5) {
    dVar5 = dVar5 + DAT_004235d0;
  }
  if ((_DAT_004237d0 <= dVar5) && (dVar5 < _DAT_004237d8)) {
    return (ulong)((long)dVar2 < (long)dVar5);
  }
  return (ulong)(_DAT_00424208 < dVar3);
}



// ==================================================
// Function: FUN_00410440
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong FUN_00410440(undefined8 param_1,double *param_2,double *param_3)

{
  byte bVar1;
  double dVar2;
  double dVar3;
  ulong uVar4;
  double dVar5;
  
  if (((*(byte *)(param_2 + 1) & 0xf) != 3) || (bVar1 = *(byte *)(param_3 + 1), (bVar1 & 0xf) != 3))
  {
    uVar4 = FUN_0040f960();
    return uVar4;
  }
  dVar2 = *param_2;
  dVar3 = *param_3;
  if (*(byte *)(param_2 + 1) != 3) {
    if (bVar1 == 0x13) {
      return (ulong)(dVar2 <= dVar3);
    }
    if ((long)dVar3 + 0x20000000000000U < 0x40000000000001) {
      return (ulong)(dVar2 <= (double)(long)dVar3);
    }
    dVar5 = dVar2;
    if ((double)((ulong)dVar2 & DAT_004235e0) < DAT_004235c8) {
      dVar5 = (double)(~DAT_004235e0 & (ulong)dVar2 |
                      (ulong)((double)(long)dVar2 -
                             (double)(-(ulong)(dVar2 < (double)(long)dVar2) & (ulong)DAT_004235d0)))
      ;
    }
    if (dVar2 != dVar5) {
      dVar5 = dVar5 + DAT_004235d0;
    }
    if ((_DAT_004237d0 <= dVar5) && (dVar5 < _DAT_004237d8)) {
      return (ulong)((long)dVar5 <= (long)dVar3);
    }
    return (ulong)(dVar2 < 0.0);
  }
  if (bVar1 == 3) {
    return (ulong)((long)dVar2 <= (long)dVar3);
  }
  if ((long)dVar2 + 0x20000000000000U < 0x40000000000001) {
    return (ulong)((double)(long)dVar2 <= dVar3);
  }
  dVar5 = dVar3;
  if ((double)((ulong)dVar3 & DAT_004235e0) < DAT_004235c8) {
    dVar5 = (double)(~DAT_004235e0 & (ulong)dVar3 |
                    (ulong)((double)(long)dVar3 -
                           (double)(-(ulong)(dVar3 < (double)(long)dVar3) & (ulong)DAT_004235d0)));
  }
  if ((_DAT_004237d0 <= dVar5) && (dVar5 < _DAT_004237d8)) {
    return (ulong)((long)dVar2 <= (long)dVar5);
  }
  return (ulong)(_DAT_00424208 < dVar3);
}



// ==================================================
// Function: FUN_004106b0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong FUN_004106b0(long param_1,double *param_2,double *param_3)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  ulong uVar4;
  double dVar5;
  double dVar6;
  
  bVar2 = *(byte *)(param_3 + 1) ^ *(byte *)(param_2 + 1);
  if ((bVar2 & 0xf) != 0) {
    return 0;
  }
  bVar1 = *(byte *)(param_2 + 1) & 0x3f;
  if ((bVar2 & 0x3f) != 0) {
    if (bVar1 != 4) {
      if (bVar1 < 5) {
        if (bVar1 != 3) {
          return 0;
        }
        dVar5 = *param_3;
        dVar6 = dVar5;
        if ((double)((ulong)dVar5 & DAT_004235e0) < DAT_004235c8) {
          dVar6 = (double)(~DAT_004235e0 & (ulong)dVar5 |
                          (ulong)((double)(long)dVar5 -
                                 (double)(-(ulong)(dVar5 < (double)(long)dVar5) & DAT_004235d0)));
        }
        if (dVar5 != dVar6) {
          return 0;
        }
        if (dVar6 < _DAT_004237d0) {
          return 0;
        }
        if (dVar6 < _DAT_004237d8) {
          return (ulong)(*param_2 == (double)(long)dVar6);
        }
        return 0;
      }
      if (bVar1 == 0x13) {
        dVar5 = *param_2;
        dVar6 = dVar5;
        if ((double)((ulong)dVar5 & DAT_004235e0) < DAT_004235c8) {
          dVar6 = (double)(~DAT_004235e0 & (ulong)dVar5 |
                          (ulong)((double)(long)dVar5 -
                                 (double)(-(ulong)(dVar5 < (double)(long)dVar5) & DAT_004235d0)));
        }
        if (dVar5 != dVar6) {
          return 0;
        }
        if (dVar6 < _DAT_004237d0) {
          return 0;
        }
        if (dVar6 < _DAT_004237d8) {
          return (ulong)(*param_3 == (double)(long)dVar6);
        }
        return 0;
      }
      if (bVar1 != 0x14) {
        return 0;
      }
    }
    uVar4 = FUN_0040bea0(*param_2,*param_3);
    return uVar4;
  }
  switch(bVar1) {
  case 0:
  case 1:
  case 0x11:
    goto switchD_00410708_caseD_0;
  case 2:
  case 3:
  case 0x16:
    return (ulong)(*param_2 == *param_3);
  case 4:
  case 6:
  case 8:
  case 9:
  case 10:
  case 0xb:
  case 0xc:
  case 0xd:
  case 0xe:
  case 0xf:
  case 0x10:
  case 0x12:
  case 0x15:
    return (ulong)(*param_2 == *param_3);
  case 5:
    dVar5 = *param_3;
    if (*param_2 == dVar5) {
      return 1;
    }
    if (param_1 == 0) {
      return 0;
    }
    lVar3 = *(long *)((long)*param_2 + 0x20);
    if ((lVar3 == 0) || ((*(byte *)(lVar3 + 10) & 0x20) != 0)) {
LAB_00410847:
      lVar3 = *(long *)((long)dVar5 + 0x20);
      goto joined_r0x0041098a;
    }
    lVar3 = FUN_0040e1a0(lVar3,5,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x138));
    if (lVar3 == 0) {
      dVar5 = *param_3;
      goto LAB_00410847;
    }
    break;
  case 7:
    dVar5 = *param_3;
    if (*param_2 == dVar5) {
      return 1;
    }
    if (param_1 == 0) {
      return 0;
    }
    lVar3 = *(long *)((long)*param_2 + 0x18);
    if ((lVar3 != 0) && ((*(byte *)(lVar3 + 10) & 0x20) == 0)) {
      lVar3 = FUN_0040e1a0(lVar3,5,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x138));
      if (lVar3 != 0) break;
      dVar5 = *param_3;
    }
    lVar3 = *(long *)((long)dVar5 + 0x18);
joined_r0x0041098a:
    if (lVar3 == 0) {
      return 0;
    }
    if ((*(byte *)(lVar3 + 10) & 0x20) != 0) {
      return 0;
    }
    lVar3 = FUN_0040e1a0(lVar3,5,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x138));
    if (lVar3 == 0) {
      return 0;
    }
    break;
  case 0x13:
    if (*param_2 != *param_3) {
      return 0;
    }
    return (ulong)(!NAN(*param_2) && !NAN(*param_3));
  case 0x14:
    uVar4 = FUN_0040bea0(*param_2,*param_3);
    return uVar4;
  default:
    return (ulong)(*param_2 == *param_3);
  }
  bVar2 = FUN_0040e340(param_1,lVar3,param_2,param_3,*(undefined8 *)(param_1 + 0x10));
  if ((bVar2 == 1) || ((bVar2 & 0xf) == 0)) {
    return 0;
  }
switchD_00410708_caseD_0:
  return 1;
}



// ==================================================
// Function: FUN_00410a00
// ==================================================

void FUN_00410a00(undefined8 param_1,int param_2)

{
  if (param_2 != 1) {
    FUN_0040f9a0();
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00410a10
// ==================================================

void FUN_00410a10(long param_1,long *param_2,long *param_3)

{
  char cVar1;
  long lVar2;
  byte bVar3;
  long lVar4;
  
  bVar3 = *(byte *)(param_3 + 1) & 0x3f;
  if (bVar3 == 5) {
    lVar2 = *param_3;
    lVar4 = *(long *)(lVar2 + 0x20);
    if (((lVar4 == 0) || ((*(byte *)(lVar4 + 10) & 0x10) != 0)) ||
       (lVar4 = FUN_0040e1a0(lVar4,4,*(undefined8 *)(*(long *)(param_1 + 0x18) + 0x130)), lVar4 == 0
       )) {
      lVar4 = FUN_0040de60(param_1,lVar2);
      *(undefined1 *)(param_2 + 1) = 3;
      *param_2 = lVar4;
      return;
    }
  }
  else {
    if (bVar3 == 0x14) {
      lVar4 = *(long *)(*param_3 + 0x10);
      *(undefined1 *)(param_2 + 1) = 3;
      *param_2 = lVar4;
      return;
    }
    if (bVar3 == 4) {
      cVar1 = *(char *)(*param_3 + 0xb);
      *(undefined1 *)(param_2 + 1) = 3;
      *param_2 = (long)cVar1;
      return;
    }
    lVar4 = FUN_0040e1e0(param_1,param_3,4);
    if ((*(byte *)(lVar4 + 8) & 0xf) == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_00405360(param_1,param_3,"get length of");
    }
  }
  FUN_0040e340(param_1,lVar4,param_3,param_3,param_2);
  return;
}



// ==================================================
// Function: FUN_00410b20
// ==================================================

long FUN_00410b20(undefined8 param_1,ulong param_2,ulong param_3)

{
  long lVar1;
  
  if (param_3 + 1 < 2) {
    if (param_3 != 0) {
      return -param_2;
    }
                    /* WARNING: Subroutine does not return */
    FUN_00405080(param_1,"attempt to divide by zero");
  }
  lVar1 = (long)param_2 / (long)param_3;
  if (-1 < (long)(param_3 ^ param_2)) {
    return lVar1;
  }
  if ((long)param_2 % (long)param_3 != 0) {
    lVar1 = lVar1 + -1;
  }
  return lVar1;
}



// ==================================================
// Function: FUN_00410b70
// ==================================================

ulong FUN_00410b70(undefined8 param_1,long param_2,ulong param_3)

{
  ulong uVar1;
  
  if (param_3 + 1 < 2) {
    if (param_3 == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_00405080(param_1,"attempt to perform \'n%%0\'");
    }
    uVar1 = 0;
  }
  else {
    uVar1 = param_2 % (long)param_3;
    if ((uVar1 != 0) && ((long)(param_3 ^ uVar1) < 0)) {
      uVar1 = uVar1 + param_3;
    }
  }
  return uVar1;
}



// ==================================================
// Function: FUN_00410bc0
// ==================================================

double FUN_00410bc0(double param_1,double param_2)

{
  double dVar1;
  
  dVar1 = fmod(param_1,param_2);
  if (dVar1 <= 0.0) {
    if (0.0 <= dVar1) {
      return dVar1;
    }
    if (param_2 <= 0.0) {
      return dVar1;
    }
  }
  else if (0.0 <= param_2) {
    return dVar1;
  }
  return dVar1 + param_2;
}



// ==================================================
// Function: FUN_00410c00
// ==================================================

ulong FUN_00410c00(ulong param_1,long param_2)

{
  ulong uVar1;
  
  if (param_2 < 0) {
    uVar1 = 0;
    if (-0x40 < param_2) {
      return param_1 >> (-(byte)param_2 & 0x3f);
    }
  }
  else {
    uVar1 = 0;
    if (param_2 < 0x40) {
      uVar1 = param_1 << ((byte)param_2 & 0x3f);
    }
  }
  return uVar1;
}



// ==================================================
// Function: FUN_00410c40
// ==================================================

void FUN_00410c40(long param_1)

{
  long lVar1;
  byte bVar2;
  uint uVar3;
  long *plVar4;
  long lVar5;
  undefined8 *puVar6;
  uint uVar7;
  
  plVar4 = *(long **)(param_1 + 0x20);
  lVar5 = plVar4[4];
  uVar3 = *(uint *)(lVar5 + -4);
  lVar1 = *plVar4 + 0x10;
  switch(uVar3 & 0x7f) {
  case 0x1d:
  case 0x1e:
  case 0x1f:
  case 0x20:
  case 0x21:
  case 0x31:
  case 0x32:
  case 0x34:
    goto LAB_00410d1e;
  case 0x2e:
  case 0x2f:
  case 0x30:
    uVar3 = *(uint *)(lVar5 + -8);
LAB_00410d1e:
    lVar5 = *(long *)(param_1 + 0x10);
    puVar6 = (undefined8 *)((ulong)(uVar3 >> 7 & 0xff) * 0x10 + lVar1);
    *(long *)(param_1 + 0x10) = lVar5 + -0x10;
    *puVar6 = *(undefined8 *)(lVar5 + -0x10);
    *(undefined1 *)(puVar6 + 1) = *(undefined1 *)(lVar5 + -8);
    return;
  case 0x35:
    lVar5 = *(long *)(param_1 + 0x10);
    *(undefined8 *)(lVar5 + -0x30) = *(undefined8 *)(lVar5 + -0x10);
    *(undefined1 *)(lVar5 + -0x28) = *(undefined1 *)(lVar5 + -8);
    *(long *)(param_1 + 0x10) = lVar5 + -0x20;
    if ((int)((long)((lVar5 + -0x20) - (((ulong)(uVar3 >> 7) & 0xff) * 0x10 + lVar1)) >> 4) != 1) {
      FUN_0040f9a0();
      return;
    }
    break;
  case 0x39:
  case 0x3a:
  case 0x3b:
  case 0x4a:
  case 0x4b:
  case 0x4c:
  case 0x4d:
    uVar7 = 0;
    bVar2 = *(byte *)(*(long *)(param_1 + 0x10) + -8);
    if (bVar2 != 1) {
      uVar7 = (uint)((bVar2 & 0xf) != 0);
    }
    *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + -0x10;
    if ((uVar3 >> 0xf & 1) != uVar7) {
      plVar4[4] = lVar5 + 4;
      return;
    }
    break;
  case 0x40:
    *(ulong *)(param_1 + 0x10) = lVar1 + ((ulong)(uVar3 >> 7 & 0xff) + (long)(int)plVar4[7]) * 0x10;
  case 0x36:
    plVar4[4] = lVar5 + -4;
  }
  return;
}



// ==================================================
// Function: FUN_00410d50
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00410d50(long param_1,long *param_2)

{
  byte *pbVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long *plVar7;
  bool bVar8;
  byte bVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  double dVar14;
  undefined8 uVar15;
  double dVar16;
  double dVar17;
  char cVar18;
  uint *puVar19;
  double *pdVar20;
  undefined8 *puVar21;
  double *pdVar22;
  double *pdVar23;
  undefined8 *puVar24;
  uint *puVar25;
  uint *puVar26;
  uint uVar27;
  double *pdVar28;
  ulong uVar29;
  uint uVar30;
  long lVar31;
  ulong uVar32;
  long *plVar33;
  double *local_a0;
  double *local_98;
  double local_70;
  double local_68;
  double local_60;
  double local_58;
  double local_50;
  double local_48;
  undefined1 local_40;
  
LAB_00410d67:
  iVar11 = *(int *)(param_1 + 0xc4);
  plVar33 = param_2;
LAB_00410d74:
  puVar19 = (uint *)plVar33[4];
  lVar4 = *(long *)*plVar33;
  pdVar28 = (double *)((long *)*plVar33 + 2);
  lVar5 = *(long *)(*(long *)(lVar4 + 0x18) + 0x38);
  if (iVar11 != 0) {
    iVar10 = FUN_004053f0(param_1);
    iVar11 = 0;
    if (iVar10 == 0) goto LAB_00410dc8;
    goto LAB_00410dba;
  }
LAB_00410d99:
  local_a0 = (double *)(puVar19 + 1);
  uVar12 = *puVar19;
                    /* WARNING (jumptable): Sanity check requires truncation of jumptable */
                    /* WARNING: Could not find normalized switch variable to match jumptable */
  switch(uVar12 & 0x7f) {
  case 0:
switchD_00410da4_caseD_0:
    iVar10 = (uVar12 >> 0x18) - 0x7f;
    pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    if (*(char *)(pdVar22 + 1) == '\x03') {
      puVar26 = (uint *)((long)local_a0 + 4);
      dVar14 = *pdVar22;
      *(undefined1 *)(pdVar20 + 1) = 3;
      *pdVar20 = (double)((long)iVar10 + (long)dVar14);
      puVar19 = (uint *)((long)local_a0 + 8);
    }
    else {
      puVar26 = (uint *)local_a0;
      puVar19 = (uint *)((long)local_a0 + 4);
      if (*(char *)(pdVar22 + 1) == '\x13') {
        dVar14 = *pdVar22;
        *(undefined1 *)(pdVar20 + 1) = 0x13;
        *pdVar20 = (double)iVar10 + dVar14;
        puVar26 = (uint *)((long)local_a0 + 4);
        puVar19 = (uint *)((long)local_a0 + 8);
      }
    }
joined_r0x00412820:
    local_a0 = (double *)puVar19;
    if (iVar11 != 0) {
      iVar11 = FUN_00405450(param_1,puVar26);
      pdVar28 = (double *)(*plVar33 + 0x10);
    }
    uVar12 = *puVar26;
                    /* WARNING (jumptable): Sanity check requires truncation of jumptable */
                    /* WARNING: Could not find normalized switch variable to match jumptable */
    switch(uVar12 & 0x7f) {
    case 0:
      goto switchD_00410da4_caseD_0;
    case 1:
switchD_00410da4_caseD_1:
      pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 != '\x03') goto LAB_00412865;
LAB_004128f8:
      puVar19 = (uint *)((long)local_a0 + 4);
      if (*(char *)(pdVar22 + 1) == '\x03') {
        dVar14 = (double)((long)*pdVar20 + (long)*pdVar22);
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
LAB_004129d5:
        *pdVar20 = dVar14;
        *(undefined1 *)(pdVar20 + 1) = 3;
        puVar26 = puVar19;
        puVar19 = (uint *)((long)local_a0 + 8);
        goto joined_r0x00412820;
      }
      puVar26 = (uint *)local_a0;
      if (*(char *)(pdVar22 + 1) != '\x13') goto joined_r0x00412820;
      dVar14 = (double)(long)*pdVar20;
LAB_00412920:
      dVar16 = *pdVar22;
      break;
    case 2:
switchD_00410da4_caseD_2:
      pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 != '\x03') goto LAB_00412810;
LAB_00412999:
      puVar19 = (uint *)((long)local_a0 + 4);
      if (*(char *)(pdVar22 + 1) == '\x03') {
        dVar14 = (double)((long)*pdVar20 - (long)*pdVar22);
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        goto LAB_004129d5;
      }
      puVar26 = (uint *)local_a0;
      if (*(char *)(pdVar22 + 1) == '\x13') {
        dVar14 = (double)(long)*pdVar20;
LAB_004129bd:
        dVar16 = *pdVar22;
        goto LAB_0041294a;
      }
      goto joined_r0x00412820;
    case 3:
switchD_00410da4_caseD_3:
      pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 != '\x03') goto LAB_00412c0c;
LAB_00412ce8:
      puVar19 = (uint *)((long)local_a0 + 4);
      if (*(char *)(pdVar22 + 1) == '\x03') {
        dVar14 = (double)((long)*pdVar20 * (long)*pdVar22);
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        goto LAB_004129d5;
      }
      puVar26 = (uint *)local_a0;
      if (*(char *)(pdVar22 + 1) == '\x13') {
        dVar14 = (double)(long)*pdVar20;
LAB_00412d0c:
        dVar16 = *pdVar22;
        goto LAB_00412c3a;
      }
      goto joined_r0x00412820;
    case 4:
switchD_00410da4_caseD_4:
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 != '\x03') goto LAB_00412b81;
LAB_00412c95:
      puVar19 = (uint *)((long)local_a0 + 4);
      if (*(char *)(pdVar22 + 1) == '\x03') {
        pdVar23 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        dVar14 = (double)FUN_00410b70(param_1,*pdVar20,*pdVar22);
        puVar25 = (uint *)local_a0;
        local_a0 = pdVar28;
LAB_00412d32:
        *pdVar23 = dVar14;
        *(undefined1 *)(pdVar23 + 1) = 3;
        puVar26 = puVar19;
        pdVar28 = local_a0;
        puVar19 = puVar25 + 2;
      }
      else {
        puVar26 = (uint *)local_a0;
        if (*(char *)(pdVar22 + 1) == '\x13') {
          dVar14 = (double)(long)*pdVar20;
LAB_00412cb7:
          dVar16 = *pdVar22;
          goto LAB_00412baf;
        }
      }
      goto joined_r0x00412820;
    case 5:
switchD_00410da4_caseD_5:
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      if (*(char *)(pdVar20 + 1) == '\x13') {
        dVar14 = *pdVar20;
      }
      else {
        if (*(char *)(pdVar20 + 1) != '\x03') goto LAB_00412a5a;
        dVar14 = (double)(long)*pdVar20;
      }
      pdVar20 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
      if (*(char *)(pdVar20 + 1) == '\x13') {
        dVar16 = *pdVar20;
      }
      else {
        if (*(char *)(pdVar20 + 1) != '\x03') goto LAB_00412a5a;
        dVar16 = (double)(long)*pdVar20;
      }
      local_a0 = (double *)((long)local_a0 + 4);
      if (dVar16 == _DAT_004235c0) {
        dVar14 = dVar14 * dVar14;
      }
      else {
        dVar14 = pow(dVar14,dVar16);
      }
      pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14;
      *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
LAB_00412a5a:
      if (iVar11 != 0) {
        iVar11 = FUN_00405450(param_1,local_a0);
        pdVar28 = (double *)(*plVar33 + 0x10);
      }
LAB_00410dda:
      uVar12 = *(uint *)local_a0;
      local_a0 = (double *)((long)local_a0 + 4);
                    /* WARNING (jumptable): Sanity check requires truncation of jumptable */
                    /* WARNING: Could not find normalized switch variable to match jumptable */
      switch(uVar12 & 0x7f) {
      case 0:
        goto switchD_00410da4_caseD_0;
      case 1:
        goto switchD_00410da4_caseD_1;
      case 2:
        goto switchD_00410da4_caseD_2;
      case 3:
        goto switchD_00410da4_caseD_3;
      case 4:
        goto switchD_00410da4_caseD_4;
      case 6:
switchD_00410da4_caseD_6:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        if (*(char *)(pdVar20 + 1) == '\x13') {
          dVar14 = *pdVar20;
LAB_00412af7:
          pdVar20 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
          if (*(char *)(pdVar20 + 1) == '\x13') {
            dVar16 = *pdVar20;
          }
          else {
            if (*(char *)(pdVar20 + 1) != '\x03') goto LAB_00412a15;
            dVar16 = (double)(long)*pdVar20;
          }
          local_a0 = (double *)((long)local_a0 + 4);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14 / dVar16;
        }
        else if (*(char *)(pdVar20 + 1) == '\x03') {
          dVar14 = (double)(long)*pdVar20;
          goto LAB_00412af7;
        }
LAB_00412a15:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 7:
        goto switchD_00410da4_caseD_7;
      case 8:
switchD_00410da4_caseD_8:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        uVar32 = *(ulong *)(lVar5 + (ulong)(uVar12 >> 0x18) * 0x10);
        if (*(char *)(pdVar20 + 1) == '\x03') {
          dVar14 = *pdVar20;
LAB_00412d96:
          local_a0 = (double *)((long)local_a0 + 4);
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)((ulong)dVar14 & uVar32);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_48,0), dVar14 = local_48, iVar10 != 0))
        goto LAB_00412d96;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 9:
switchD_00410da4_caseD_9:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        uVar32 = *(ulong *)(lVar5 + (ulong)(uVar12 >> 0x18) * 0x10);
        if (*(char *)(pdVar20 + 1) == '\x03') {
          dVar14 = *pdVar20;
LAB_00411cf9:
          local_a0 = (double *)((long)local_a0 + 4);
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)((ulong)dVar14 | uVar32);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_48,0), dVar14 = local_48, iVar10 != 0))
        goto LAB_00411cf9;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 10:
switchD_00410da4_caseD_a:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        uVar32 = *(ulong *)(lVar5 + (ulong)(uVar12 >> 0x18) * 0x10);
        if (*(char *)(pdVar20 + 1) == '\x03') {
          dVar14 = *pdVar20;
LAB_00411c88:
          local_a0 = (double *)((long)local_a0 + 4);
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)((ulong)dVar14 ^ uVar32);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_48,0), dVar14 = local_48, iVar10 != 0))
        goto LAB_00411c88;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0xb:
switchD_00410da4_caseD_b:
        iVar10 = (uVar12 >> 0x18) - 0x7f;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_70 = *pdVar20;
LAB_00413b7d:
          local_a0 = (double *)((long)local_a0 + 4);
          if ((long)local_70 < 0) {
            dVar14 = 0.0;
            if (-0x40 < (long)local_70) {
              dVar14 = (double)((ulong)(long)iVar10 >> (-SUB81(local_70,0) & 0x3f));
            }
          }
          else {
            dVar14 = 0.0;
            if ((long)local_70 < 0x40) {
              dVar14 = (double)((long)iVar10 << (SUB81(local_70,0) & 0x3f));
            }
          }
          *pdVar22 = dVar14;
          *(undefined1 *)(pdVar22 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar13 = FUN_0040fdd0(pdVar20,&local_70,0), iVar13 != 0)) goto LAB_00413b7d;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0xc:
switchD_00410da4_caseD_c:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_68 = *pdVar20;
LAB_00413afa:
          local_a0 = (double *)((long)local_a0 + 4);
          iVar10 = 0x7f - (uVar12 >> 0x18);
          if (iVar10 < 0) {
            dVar14 = 0.0;
            if (-0x40 < iVar10) {
              dVar14 = (double)((ulong)local_68 >> (-(byte)iVar10 & 0x3f));
            }
          }
          else {
            dVar14 = 0.0;
            if (iVar10 < 0x40) {
              dVar14 = (double)((long)local_68 << ((byte)iVar10 & 0x3f));
            }
          }
          *pdVar22 = dVar14;
          *(undefined1 *)(pdVar22 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_68,0), iVar10 != 0)) goto LAB_00413afa;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0xd:
switchD_00410da4_caseD_d:
        pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = pdVar28[(ulong)(uVar12 >> 0x10 & 0xff) * 2];
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) =
             *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2 + 1);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0xe:
switchD_00410da4_caseD_e:
        pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)(long)(int)((uVar12 >> 0xf) - 0xffff);
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0xf:
switchD_00410da4_caseD_f:
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
        pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)(int)((uVar12 >> 0xf) - 0xffff);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x10:
switchD_00410da4_caseD_10:
        pdVar20 = (double *)((ulong)(uVar12 >> 0xf) * 0x10 + lVar5);
        pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = *pdVar20;
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) =
             *(undefined1 *)(pdVar20 + 1);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x11:
        goto switchD_00410da4_caseD_11;
      case 0x12:
switchD_00410da4_caseD_12:
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 1;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x13:
        goto switchD_00410da4_caseD_13;
      case 0x14:
switchD_00410da4_caseD_14:
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x11;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x15:
switchD_00410da4_caseD_15:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        do {
          pdVar22 = pdVar20 + 2;
          *(undefined1 *)(pdVar20 + 1) = 0;
          pdVar20 = pdVar22;
        } while (pdVar22 !=
                 pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 +
                 ((ulong)(uVar12 >> 0x10 & 0xff) + 1) * 2);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x16:
switchD_00410da4_caseD_16:
        pdVar20 = *(double **)(*(long *)(lVar4 + 0x20 + (ulong)(uVar12 >> 0x10 & 0xff) * 8) + 0x10);
        pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = *pdVar20;
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) =
             *(undefined1 *)(pdVar20 + 1);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x17:
switchD_00410da4_caseD_17:
        lVar31 = *(long *)(lVar4 + 0x20 + (ulong)(uVar12 >> 0x10 & 0xff) * 8);
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        pdVar20 = *(double **)(lVar31 + 0x10);
        *pdVar20 = *pdVar22;
        *(undefined1 *)(pdVar20 + 1) = *(undefined1 *)(pdVar22 + 1);
        if (((((ulong)pdVar22[1] & 0x40) != 0) && ((*(byte *)(lVar31 + 9) & 0x20) != 0)) &&
           ((*(byte *)((long)*pdVar22 + 9) & 0x18) != 0)) {
          FUN_00409840();
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x18:
        goto switchD_00410da4_caseD_18;
      case 0x19:
switchD_00410da4_caseD_19:
        plVar7 = *(long **)(*(long *)(lVar4 + 0x20 + (ulong)(uVar12 >> 7 & 0xff) * 8) + 0x10);
        puVar24 = (undefined8 *)((ulong)(uVar12 >> 0x10 & 0xff) * 0x10 + lVar5);
        if ((uVar12 & 0x8000) == 0) {
          pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        }
        else {
          pdVar20 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        }
        if (((char)plVar7[1] == 'E') &&
           (iVar10 = FUN_0040d920(*plVar7,*puVar24,pdVar20), iVar10 == 0)) {
          if (((((ulong)pdVar20[1] & 0x40) != 0) && ((*(byte *)(*plVar7 + 9) & 0x20) != 0)) &&
             ((*(byte *)((long)*pdVar20 + 9) & 0x18) != 0)) {
            FUN_004098a0();
          }
        }
        else {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_00410010(param_1,plVar7,puVar24);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x1a:
switchD_00410da4_caseD_1a:
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        if ((uVar12 & 0x8000) == 0) {
          pdVar23 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        }
        else {
          pdVar23 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        }
        iVar10 = 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          if (*(char *)(pdVar22 + 1) != 'E') goto LAB_004132a0;
          dVar14 = *pdVar22;
          dVar16 = *pdVar20;
          if ((long)dVar16 - 1U < (ulong)*(uint *)((long)dVar14 + 0xc)) {
            pbVar1 = (byte *)(*(long *)((long)dVar14 + 0x10) + 3 + (long)dVar16);
            if (((*(long *)((long)dVar14 + 0x20) != 0) &&
                ((*(byte *)(*(long *)((long)dVar14 + 0x20) + 10) & 2) == 0)) &&
               ((*pbVar1 & 0xf) == 0)) {
              iVar10 = -SUB84(dVar16,0);
              goto LAB_00413509;
            }
            *pbVar1 = *(byte *)(pdVar23 + 1);
            *(double *)(*(long *)((long)dVar14 + 0x10) + ((long)dVar16 - 1U) * -8 + -8) = *pdVar23;
          }
          else {
            iVar10 = FUN_0040d860(dVar14,dVar16,pdVar23);
LAB_00413509:
            if (iVar10 != 0) goto LAB_004132a0;
          }
          if (((((ulong)pdVar23[1] & 0x40) != 0) && ((*(byte *)((long)*pdVar22 + 9) & 0x20) != 0))
             && ((*(byte *)((long)*pdVar23 + 9) & 0x18) != 0)) {
            FUN_004098a0();
          }
        }
        else {
          if (*(char *)(pdVar22 + 1) == 'E') {
            iVar10 = FUN_0040dac0(*pdVar22,pdVar20,pdVar23);
            goto LAB_00413509;
          }
LAB_004132a0:
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_00410010(param_1,pdVar22,pdVar20,pdVar23,iVar10);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x1b:
switchD_00410da4_caseD_1b:
        uVar30 = uVar12 >> 0x10 & 0xff;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if ((uVar12 & 0x8000) == 0) {
          pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        }
        else {
          pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        }
        if (*(char *)(pdVar20 + 1) == 'E') {
          dVar14 = *pdVar20;
          lVar31 = (long)(int)uVar30;
          if (lVar31 - 1U < (ulong)*(uint *)((long)dVar14 + 0xc)) {
            pbVar1 = (byte *)(*(long *)((long)dVar14 + 0x10) + 3 + lVar31);
            if (((*(long *)((long)dVar14 + 0x20) != 0) &&
                ((*(byte *)(*(long *)((long)dVar14 + 0x20) + 10) & 2) == 0)) &&
               ((*pbVar1 & 0xf) == 0)) {
              iVar10 = -uVar30;
              goto LAB_00413168;
            }
            *pbVar1 = *(byte *)(pdVar22 + 1);
            *(double *)(*(long *)((long)dVar14 + 0x10) + (lVar31 - 1U) * -8 + -8) = *pdVar22;
          }
          else {
            iVar10 = FUN_0040d860(dVar14,lVar31,pdVar22);
LAB_00413168:
            if (iVar10 != 0) goto LAB_004131b5;
          }
          if (((((ulong)pdVar22[1] & 0x40) != 0) && ((*(byte *)((long)*pdVar20 + 9) & 0x20) != 0))
             && ((*(byte *)((long)*pdVar22 + 9) & 0x18) != 0)) {
            FUN_004098a0();
          }
        }
        else {
          iVar10 = 2;
LAB_004131b5:
          local_48 = (double)(long)(int)uVar30;
          local_40 = 3;
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_00410010(param_1,pdVar20,&local_48,pdVar22,iVar10);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x1c:
switchD_00410da4_caseD_1c:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        puVar24 = (undefined8 *)(lVar5 + (ulong)(uVar12 >> 0x10 & 0xff) * 0x10);
        if ((uVar12 & 0x8000) == 0) {
          pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        }
        else {
          pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        }
        if ((*(char *)(pdVar20 + 1) == 'E') &&
           (iVar10 = FUN_0040d920(*pdVar20,*puVar24,pdVar22), iVar10 == 0)) {
          if (((((ulong)pdVar22[1] & 0x40) != 0) && ((*(byte *)((long)*pdVar20 + 9) & 0x20) != 0))
             && ((*(byte *)((long)*pdVar22 + 9) & 0x18) != 0)) {
            FUN_004098a0();
          }
        }
        else {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_00410010(param_1,pdVar20,puVar24);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x1d:
switchD_00410da4_caseD_1d:
        bVar9 = 0x30;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        puVar21 = (undefined8 *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        puVar24 = *(undefined8 **)
                   (*(long *)(lVar4 + 0x20 + (ulong)(uVar12 >> 0x10 & 0xff) * 8) + 0x10);
        if ((*(char *)(puVar24 + 1) != 'E') ||
           (bVar9 = FUN_0040d620(*puVar24,*puVar21,pdVar20,pdVar20,0x30), (bVar9 & 0xf) == 0)) {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040fed0(param_1,puVar24,puVar21,pdVar20,bVar9);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x1e:
switchD_00410da4_caseD_1e:
        bVar9 = 0x30;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        pdVar23 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          if (*(char *)(pdVar23 + 1) == 'E') {
            dVar14 = *pdVar23;
            dVar16 = *pdVar22;
            if ((ulong)*(uint *)((long)dVar14 + 0xc) <= (long)dVar16 - 1U) {
              bVar9 = FUN_0040d570(dVar14,dVar16,pdVar20,pdVar20,0x30);
              goto LAB_004123a2;
            }
            lVar31 = *(long *)((long)dVar14 + 0x10);
            bVar9 = *(byte *)(lVar31 + 3 + (long)dVar16);
            if ((bVar9 & 0xf) != 0) {
              *(byte *)(pdVar20 + 1) = bVar9;
              *pdVar20 = *(double *)(lVar31 + ((long)dVar16 - 1U) * -8 + -8);
              goto LAB_004122ed;
            }
          }
LAB_004122c5:
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040fed0(param_1,pdVar23,pdVar22,pdVar20,bVar9);
          iVar11 = (int)plVar33[5];
        }
        else {
          if (*(char *)(pdVar23 + 1) != 'E') goto LAB_004122c5;
          bVar9 = FUN_0040d730(*pdVar23,pdVar22,pdVar20);
LAB_004123a2:
          if ((bVar9 & 0xf) == 0) goto LAB_004122c5;
        }
LAB_004122ed:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x1f:
switchD_00410da4_caseD_1f:
        bVar9 = 0x30;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar22 + 1) == 'E') {
          dVar14 = *pdVar22;
          uVar32 = (ulong)(uVar12 >> 0x18);
          if (uVar32 - 1 < (ulong)*(uint *)((long)dVar14 + 0xc)) {
            lVar31 = *(long *)((long)dVar14 + 0x10);
            bVar9 = *(byte *)(lVar31 + 3 + uVar32);
            if ((bVar9 & 0xf) == 0) goto LAB_00412225;
            *(byte *)(pdVar20 + 1) = bVar9;
            *pdVar20 = *(double *)(lVar31 + (uVar32 - 1) * -8 + -8);
          }
          else {
            bVar9 = FUN_0040d570(dVar14,uVar32,pdVar20,pdVar20,0x30);
            if ((bVar9 & 0xf) == 0) goto LAB_00412225;
          }
        }
        else {
LAB_00412225:
          local_48 = (double)(ulong)(uVar12 >> 0x18);
          local_40 = 3;
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040fed0(param_1,pdVar22,&local_48,pdVar20,bVar9);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x20:
switchD_00410da4_caseD_20:
        bVar9 = 0x30;
        puVar24 = (undefined8 *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if ((*(char *)(pdVar22 + 1) != 'E') ||
           (bVar9 = FUN_0040d620(*pdVar22,*puVar24,pdVar20,pdVar20,0x30), (bVar9 & 0xf) == 0)) {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040fed0(param_1,pdVar22,puVar24,pdVar20,bVar9);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x21:
switchD_00410da4_caseD_21:
        bVar9 = 0x30;
        puVar24 = (undefined8 *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
        uVar15 = *puVar24;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        pdVar20[2] = *pdVar22;
        *(undefined1 *)(pdVar20 + 3) = *(undefined1 *)(pdVar22 + 1);
        if ((*(char *)(pdVar22 + 1) != 'E') ||
           (bVar9 = FUN_0040d620(*pdVar22,uVar15,pdVar20,pdVar20,0x30), (bVar9 & 0xf) == 0)) {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040fed0(param_1,pdVar22,puVar24,pdVar20,bVar9);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x22:
        goto switchD_00410da4_caseD_22;
      case 0x23:
        goto switchD_00410da4_caseD_23;
      case 0x24:
        goto switchD_00410da4_caseD_24;
      case 0x25:
        goto switchD_00410da4_caseD_25;
      case 0x26:
switchD_00410da4_caseD_26:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        if (*(char *)(pdVar22 + 1) == '\x13') {
          dVar14 = *pdVar22;
          cVar18 = *(char *)(pdVar20 + 1);
          if (cVar18 != '\x13') goto LAB_00413cae;
LAB_00413cf4:
          dVar16 = *pdVar20;
LAB_00413cbc:
          local_a0 = (double *)((long)local_a0 + 4);
          if (dVar16 == _DAT_004235c0) {
            dVar14 = dVar14 * dVar14;
          }
          else {
            dVar14 = pow(dVar14,dVar16);
          }
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14;
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
        }
        else if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar14 = (double)(long)*pdVar22;
          cVar18 = *(char *)(pdVar20 + 1);
          if (cVar18 == '\x13') goto LAB_00413cf4;
LAB_00413cae:
          if (cVar18 == '\x03') {
            dVar16 = (double)(long)*pdVar20;
            goto LAB_00413cbc;
          }
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x27:
switchD_00410da4_caseD_27:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        if (*(char *)(pdVar22 + 1) == '\x13') {
          dVar14 = *pdVar22;
          cVar18 = *(char *)(pdVar20 + 1);
          if (cVar18 != '\x13') goto LAB_004141d2;
LAB_00414215:
          dVar16 = *pdVar20;
LAB_004141e4:
          local_a0 = (double *)((long)local_a0 + 4);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14 / dVar16;
        }
        else if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar14 = (double)(long)*pdVar22;
          cVar18 = *(char *)(pdVar20 + 1);
          if (cVar18 == '\x13') goto LAB_00414215;
LAB_004141d2:
          if (cVar18 == '\x03') {
            dVar16 = (double)(long)*pdVar20;
            goto LAB_004141e4;
          }
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x28:
        goto switchD_00410da4_caseD_28;
      case 0x29:
switchD_00410da4_caseD_29:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_50 = *pdVar20;
LAB_00413db5:
          if (*(char *)(pdVar22 + 1) == '\x03') {
            dVar14 = *pdVar22;
          }
          else if ((*(char *)(pdVar22 + 1) != '\x13') ||
                  (iVar10 = FUN_0040fdd0(pdVar22,&local_48,0), dVar14 = local_48, iVar10 == 0))
          goto LAB_00413ddf;
          local_a0 = (double *)((long)local_a0 + 4);
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)((ulong)dVar14 & (ulong)local_50);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_50,0), iVar10 != 0)) goto LAB_00413db5;
LAB_00413ddf:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x2a:
switchD_00410da4_caseD_2a:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_50 = *pdVar20;
LAB_00413e81:
          if (*(char *)(pdVar22 + 1) == '\x03') {
            dVar14 = *pdVar22;
          }
          else if ((*(char *)(pdVar22 + 1) != '\x13') ||
                  (iVar10 = FUN_0040fdd0(pdVar22,&local_48,0), dVar14 = local_48, iVar10 == 0))
          goto LAB_00413eab;
          local_a0 = (double *)((long)local_a0 + 4);
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)((ulong)dVar14 | (ulong)local_50);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_50,0), iVar10 != 0)) goto LAB_00413e81;
LAB_00413eab:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x2b:
switchD_00410da4_caseD_2b:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_50 = *pdVar20;
LAB_004138e1:
          if (*(char *)(pdVar22 + 1) == '\x03') {
            dVar14 = *pdVar22;
          }
          else if ((*(char *)(pdVar22 + 1) != '\x13') ||
                  (iVar10 = FUN_0040fdd0(pdVar22,&local_48,0), dVar14 = local_48, iVar10 == 0))
          goto LAB_0041390f;
          local_a0 = (double *)((long)local_a0 + 4);
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = (double)((ulong)dVar14 ^ (ulong)local_50);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_50,0), iVar10 != 0)) goto LAB_004138e1;
LAB_0041390f:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x2c:
switchD_00410da4_caseD_2c:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_50 = *pdVar20;
LAB_00411f3e:
          if (*(char *)(pdVar22 + 1) == '\x03') {
            dVar14 = *pdVar22;
          }
          else if ((*(char *)(pdVar22 + 1) != '\x13') ||
                  (iVar10 = FUN_0040fdd0(pdVar22,&local_48,0), dVar14 = local_48, iVar10 == 0))
          goto LAB_00411f85;
          local_a0 = (double *)((long)local_a0 + 4);
          if ((long)dVar14 < 0) {
            dVar16 = 0.0;
            if (-0x40 < (long)dVar14) {
              dVar16 = (double)((ulong)local_50 >> (-SUB81(dVar14,0) & 0x3f));
            }
          }
          else {
            dVar16 = 0.0;
            if ((long)dVar14 < 0x40) {
              dVar16 = (double)((long)local_50 << (SUB81(dVar14,0) & 0x3f));
            }
          }
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar16;
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_50,0), iVar10 != 0)) goto LAB_00411f3e;
LAB_00411f85:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x2d:
switchD_00410da4_caseD_2d:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
        if (*(char *)(pdVar20 + 1) == '\x03') {
          local_50 = *pdVar20;
LAB_00411e9d:
          if (*(char *)(pdVar22 + 1) == '\x03') {
            dVar14 = *pdVar22;
          }
          else if ((*(char *)(pdVar22 + 1) != '\x13') ||
                  (iVar10 = FUN_0040fdd0(pdVar22,&local_48,0), dVar14 = local_48, iVar10 == 0))
          goto LAB_00411eea;
          local_a0 = (double *)((long)local_a0 + 4);
          lVar31 = -(long)dVar14;
          if (lVar31 < 0) {
            dVar16 = (double)((ulong)local_50 >> (SUB81(dVar14,0) & 0x3f));
            if (dVar14 == 3.16202013338398e-322 || lVar31 < -0x40) {
              dVar16 = 0.0;
            }
          }
          else {
            dVar16 = (double)((long)local_50 << ((byte)lVar31 & 0x3f));
            if (0x3f < lVar31) {
              dVar16 = 0.0;
            }
          }
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar16;
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 3;
        }
        else if ((*(char *)(pdVar20 + 1) == '\x13') &&
                (iVar10 = FUN_0040fdd0(pdVar20,&local_50,0), iVar10 != 0)) goto LAB_00411e9d;
LAB_00411eea:
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x2e:
switchD_00410da4_caseD_2e:
        uVar30 = *(uint *)((long)local_a0 + -8);
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        FUN_0040e450(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                     pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2,
                     pdVar28 + (ulong)(uVar30 >> 7 & 0xff) * 2,uVar12 >> 0x18);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x2f:
switchD_00410da4_caseD_2f:
        uVar30 = *(uint *)((long)local_a0 + -8);
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        FUN_0040e560(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                     (long)(int)((uVar12 >> 0x10 & 0xff) - 0x7f),uVar12 >> 0xf & 1,
                     pdVar28 + (ulong)(uVar30 >> 7 & 0xff) * 2,uVar12 >> 0x18);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x30:
switchD_00410da4_caseD_30:
        uVar30 = *(uint *)((long)local_a0 + -8);
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        FUN_0040e530(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                     (ulong)(uVar12 >> 0x10 & 0xff) * 0x10 + lVar5,uVar12 >> 0xf & 1,
                     pdVar28 + (ulong)(uVar30 >> 7 & 0xff) * 2,uVar12 >> 0x18);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x31:
switchD_00410da4_caseD_31:
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar14 = *pdVar22;
          *(undefined1 *)(pdVar20 + 1) = 3;
          *pdVar20 = (double)-(long)dVar14;
        }
        else if (*(char *)(pdVar22 + 1) == '\x13') {
          dVar14 = (double)((ulong)*pdVar22 ^ _DAT_004235f0);
          *(undefined1 *)(pdVar20 + 1) = 0x13;
          *pdVar20 = dVar14;
        }
        else {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040e450(param_1,pdVar22,pdVar22,pdVar20,0x12);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x32:
switchD_00410da4_caseD_32:
        pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          local_60 = *pdVar22;
LAB_00414333:
          *(undefined1 *)(pdVar20 + 1) = 3;
          *pdVar20 = (double)~(ulong)local_60;
        }
        else {
          if ((*(char *)(pdVar22 + 1) == '\x13') &&
             (iVar10 = FUN_0040fdd0(pdVar22,&local_60,0), iVar10 != 0)) goto LAB_00414333;
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
          FUN_0040e450(param_1,pdVar22,pdVar22);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x33:
switchD_00410da4_caseD_33:
        cVar18 = '\x11';
        if (*(byte *)(pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2 + 1) != 1) {
          cVar18 = (-((*(byte *)(pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2 + 1) & 0xf) == 0) &
                   0x10U) + 1;
        }
        *(char *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = cVar18;
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x34:
switchD_00410da4_caseD_34:
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        FUN_00410a10(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                     pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x35:
switchD_00410da4_caseD_35:
        uVar30 = uVar12 >> 0x10 & 0xff;
        *(double **)(param_1 + 0x10) = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + (ulong)uVar30 * 2
        ;
        plVar33[4] = (long)local_a0;
        if (uVar30 != 1) {
          FUN_0040f9a0();
        }
        iVar11 = (int)plVar33[5];
        if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
          plVar33[4] = (long)local_a0;
          FUN_00409c10();
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x36:
switchD_00410da4_caseD_36:
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        FUN_00407560(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,0);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x37:
switchD_00410da4_caseD_37:
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        FUN_00407420(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x38:
        goto switchD_00410da4_caseD_38;
      case 0x39:
        goto switchD_00410da4_caseD_39;
      case 0x3a:
        goto switchD_00410da4_caseD_3a;
      case 0x3b:
        goto switchD_00410da4_caseD_3b;
      case 0x3c:
        goto switchD_00410da4_caseD_3c;
      case 0x3d:
        goto switchD_00410da4_caseD_3d;
      case 0x3e:
switchD_00410da4_caseD_3e:
        uVar30 = uVar12 >> 0x10 & 0xff;
        if (uVar30 != 0) {
          *(double **)(param_1 + 0x10) =
               pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + (long)(int)uVar30 * 2;
        }
        plVar33[4] = (long)local_a0;
        param_2 = (long *)FUN_00406860(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                                       (uVar12 >> 0x18) - 1);
        if (param_2 != (long *)0x0) goto LAB_00410d67;
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x3f:
        goto switchD_00410da4_caseD_3f;
      case 0x40:
        goto switchD_00410da4_caseD_40;
      case 0x41:
        goto switchD_00410da4_caseD_41;
      case 0x42:
        goto switchD_00410da4_caseD_42;
      case 0x43:
switchD_00410da4_caseD_43:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        if (*(char *)(pdVar20 + 3) == '\x03') {
          if (*pdVar20 != 0.0) {
            *pdVar20 = (double)((long)*pdVar20 + -1);
            pdVar20[4] = (double)((long)pdVar20[4] + (long)pdVar20[2]);
            local_a0 = (double *)((long)local_a0 + -(ulong)(uVar12 >> 0xf) * 4);
          }
        }
        else {
          dVar14 = pdVar20[4] + pdVar20[2];
          if (pdVar20[2] <= _DAT_00424208) {
            bVar8 = *pdVar20 <= dVar14;
          }
          else {
            bVar8 = dVar14 <= *pdVar20;
          }
          if (bVar8) {
            pdVar20[4] = dVar14;
            local_a0 = (double *)((long)local_a0 + -(ulong)(uVar12 >> 0xf) * 4);
          }
        }
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x44:
switchD_00410da4_caseD_44:
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        local_98 = pdVar20 + 2;
        if (*(char *)(pdVar20 + 1) == '\x03') goto LAB_004117dc;
LAB_00411659:
        pdVar22 = pdVar28;
        if (*(char *)(pdVar20 + 3) != '\x13') goto LAB_004117aa;
        local_50 = pdVar20[2];
        do {
          if (*(char *)(pdVar20 + 5) != '\x13') goto LAB_0041176a;
          local_48 = pdVar20[4];
          do {
            if (*(char *)(pdVar20 + 1) == '\x13') {
              local_58 = *pdVar20;
LAB_0041169d:
              if (local_48 == 0.0) goto LAB_00414650;
              if (local_48 <= 0.0) {
                bVar8 = local_58 < local_50;
              }
              else {
                bVar8 = local_50 < local_58;
              }
              if (bVar8) goto LAB_00411726;
              *(undefined1 *)(pdVar20 + 1) = 0x13;
              *(undefined1 *)(pdVar20 + 3) = 0x13;
              *(undefined1 *)(pdVar20 + 5) = 0x13;
              *pdVar20 = local_50;
              pdVar20[2] = local_48;
              pdVar20[4] = local_58;
              goto LAB_004116ee;
            }
            iVar10 = FUN_0040fc60(pdVar20,&local_58);
            if (iVar10 != 0) goto LAB_0041169d;
            FUN_00405220(param_1,pdVar20,"initial value");
LAB_0041176a:
            iVar10 = FUN_0040fc60(pdVar20 + 4,&local_48);
          } while (iVar10 != 0);
          pdVar22 = pdVar28;
          FUN_00405220(param_1,pdVar20 + 4,&DAT_00423f39);
          local_98 = pdVar28;
LAB_004117aa:
          pdVar28 = pdVar22;
          iVar10 = FUN_0040fc60(pdVar20 + 2,&local_50);
        } while (iVar10 != 0);
LAB_004117ca:
        FUN_00405220(param_1,local_98,"limit");
LAB_004117dc:
        if (*(char *)(pdVar20 + 5) == '\x03') {
          dVar14 = *pdVar20;
          dVar16 = pdVar20[4];
          if (dVar16 == 0.0) {
LAB_00414650:
                    /* WARNING: Subroutine does not return */
            FUN_00405080(param_1,"\'for\' step is zero");
          }
          if ((long)dVar16 < 0) {
            iVar10 = FUN_0040fe20(pdVar20 + 2,&local_50,2);
            dVar17 = local_50;
            if (iVar10 == 0) goto LAB_00411af5;
            goto LAB_00414596;
          }
          iVar10 = FUN_0040fe20(pdVar20 + 2,&local_50,1);
          dVar17 = local_50;
          if (iVar10 == 0) {
LAB_00411af5:
            if (*(char *)(pdVar20 + 3) != '\x13') goto LAB_004145d1;
            local_48 = pdVar20[2];
            goto LAB_00414601;
          }
          goto LAB_00414630;
        }
        goto LAB_00411659;
      case 0x45:
switchD_00410da4_caseD_45:
        uVar30 = uVar12 >> 7 & 0xff;
        uVar2 = *(undefined1 *)(pdVar28 + (ulong)uVar30 * 2 + 7);
        dVar14 = pdVar28[(ulong)uVar30 * 2 + 6];
        pdVar28[(ulong)uVar30 * 2 + 6] = pdVar28[(ulong)uVar30 * 2 + 4];
        uVar3 = *(undefined1 *)(pdVar28 + (ulong)uVar30 * 2 + 5);
        *(undefined1 *)(pdVar28 + (ulong)uVar30 * 2 + 5) = uVar2;
        *(undefined1 *)(pdVar28 + (ulong)uVar30 * 2 + 7) = uVar3;
        lVar31 = plVar33[1];
        pdVar28[(ulong)uVar30 * 2 + 4] = dVar14;
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = lVar31;
        FUN_00407420(param_1,pdVar28 + (ulong)uVar30 * 2 + 4);
        uVar30 = uVar12 >> 0xf;
        uVar12 = *(uint *)((long)local_a0 + (ulong)uVar30 * 4);
        local_a0 = (double *)((uint *)((long)local_a0 + (ulong)uVar30 * 4) + 1);
      case 0x46:
switchD_00410da4_caseD_46:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        pdVar20[10] = pdVar20[6];
        *(undefined1 *)(pdVar20 + 0xb) = *(undefined1 *)(pdVar20 + 7);
        pdVar20[8] = pdVar20[2];
        *(undefined1 *)(pdVar20 + 9) = *(undefined1 *)(pdVar20 + 3);
        pdVar20[6] = *pdVar20;
        *(undefined1 *)(pdVar20 + 7) = *(undefined1 *)(pdVar20 + 1);
        *(double **)(param_1 + 0x10) = pdVar20 + 0xc;
        plVar33[4] = (long)local_a0;
        FUN_00406cb0(param_1,pdVar20 + 6,uVar12 >> 0x18);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        uVar12 = *(uint *)local_a0;
        local_a0 = (double *)((long)local_a0 + 4);
switchD_00410da4_caseD_47:
        if (((ulong)pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2 + 7] & 0xf) != 0) {
          local_a0 = (double *)((long)local_a0 + -(ulong)(uVar12 >> 0xf) * 4);
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x47:
        goto switchD_00410da4_caseD_47;
      case 0x48:
        goto switchD_00410da4_caseD_48;
      case 0x49:
        goto switchD_00410da4_caseD_49;
      case 0x4a:
        goto switchD_00410da4_caseD_4a;
      case 0x4b:
        goto switchD_00410da4_caseD_4b;
      case 0x4c:
        goto switchD_00410da4_caseD_4c;
      case 0x4d:
        goto switchD_00410da4_caseD_4d;
      case 0x4e:
switchD_00410da4_caseD_4e:
        do {
          pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
          dVar14 = *pdVar20;
          uVar30 = uVar12 >> 0x10 & 0x3f;
          if (uVar30 == 0) {
            uVar30 = (int)(*(long *)(param_1 + 0x10) - (long)pdVar20 >> 4) - 1;
          }
          else {
            *(long *)(param_1 + 0x10) = plVar33[1];
          }
          uVar27 = uVar30 + (uVar12 >> 0x16);
          puVar19 = (uint *)local_a0;
          pdVar22 = (double *)((long)local_a0 + 4);
          if ((uVar12 & 0x8000) != 0) {
            uVar27 = uVar27 + (*(uint *)local_a0 >> 7) * 0x400;
            puVar19 = (uint *)((long)local_a0 + 4);
            pdVar22 = (double *)((long)local_a0 + 8);
          }
          local_a0 = pdVar22;
          if (*(uint *)((long)dVar14 + 0xc) < uVar27) {
            FUN_0040d480(param_1,dVar14,uVar27);
          }
          uVar32 = (ulong)uVar27;
          if (uVar30 != 0) {
            pdVar20 = pdVar20 + (ulong)uVar30 * 2;
            do {
              uVar12 = (int)uVar32 - 1;
              uVar32 = (ulong)uVar12;
              *(undefined1 *)(*(long *)((long)dVar14 + 0x10) + 4 + uVar32) =
                   *(undefined1 *)(pdVar20 + 1);
              *(double *)(*(long *)((long)dVar14 + 0x10) + uVar32 * -8 + -8) = *pdVar20;
              if (((((ulong)pdVar20[1] & 0x40) != 0) && ((*(byte *)((long)dVar14 + 9) & 0x20) != 0))
                 && ((*(byte *)((long)*pdVar20 + 9) & 0x18) != 0)) {
                FUN_004098a0(param_1,dVar14);
              }
              pdVar20 = pdVar20 + -2;
            } while (uVar12 != uVar27 - uVar30);
          }
          if (iVar11 != 0) {
            iVar11 = FUN_00405450(param_1,puVar19);
            pdVar28 = (double *)(*plVar33 + 0x10);
          }
          uVar12 = *puVar19;
                    /* WARNING (jumptable): Sanity check requires truncation of jumptable */
                    /* WARNING: Could not find normalized switch variable to match jumptable */
          switch(uVar12 & 0x7f) {
          case 0:
            goto switchD_00410da4_caseD_0;
          case 1:
            goto switchD_00410da4_caseD_1;
          case 2:
            goto switchD_00410da4_caseD_2;
          case 3:
            goto switchD_00410da4_caseD_3;
          case 4:
            goto switchD_00410da4_caseD_4;
          case 5:
            goto switchD_00410da4_caseD_5;
          case 6:
            goto switchD_00410da4_caseD_6;
          case 7:
            goto switchD_00410da4_caseD_7;
          case 8:
            goto switchD_00410da4_caseD_8;
          case 9:
            goto switchD_00410da4_caseD_9;
          case 10:
            goto switchD_00410da4_caseD_a;
          case 0xb:
            goto switchD_00410da4_caseD_b;
          case 0xc:
            goto switchD_00410da4_caseD_c;
          case 0xd:
            goto switchD_00410da4_caseD_d;
          case 0xe:
            goto switchD_00410da4_caseD_e;
          case 0xf:
            goto switchD_00410da4_caseD_f;
          case 0x10:
            goto switchD_00410da4_caseD_10;
          case 0x11:
            goto switchD_00410da4_caseD_11;
          case 0x12:
            goto switchD_00410da4_caseD_12;
          case 0x13:
            goto switchD_00410da4_caseD_13;
          case 0x14:
            goto switchD_00410da4_caseD_14;
          case 0x15:
            goto switchD_00410da4_caseD_15;
          case 0x16:
            goto switchD_00410da4_caseD_16;
          case 0x17:
            goto switchD_00410da4_caseD_17;
          case 0x18:
            goto switchD_00410da4_caseD_18;
          case 0x19:
            goto switchD_00410da4_caseD_19;
          case 0x1a:
            goto switchD_00410da4_caseD_1a;
          case 0x1b:
            goto switchD_00410da4_caseD_1b;
          case 0x1c:
            goto switchD_00410da4_caseD_1c;
          case 0x1d:
            goto switchD_00410da4_caseD_1d;
          case 0x1e:
            goto switchD_00410da4_caseD_1e;
          case 0x1f:
            goto switchD_00410da4_caseD_1f;
          case 0x20:
            goto switchD_00410da4_caseD_20;
          case 0x21:
            goto switchD_00410da4_caseD_21;
          case 0x22:
            goto switchD_00410da4_caseD_22;
          case 0x23:
            goto switchD_00410da4_caseD_23;
          case 0x24:
            goto switchD_00410da4_caseD_24;
          case 0x25:
            goto switchD_00410da4_caseD_25;
          case 0x26:
            goto switchD_00410da4_caseD_26;
          case 0x27:
            goto switchD_00410da4_caseD_27;
          case 0x28:
            goto switchD_00410da4_caseD_28;
          case 0x29:
            goto switchD_00410da4_caseD_29;
          case 0x2a:
            goto switchD_00410da4_caseD_2a;
          case 0x2b:
            goto switchD_00410da4_caseD_2b;
          case 0x2c:
            goto switchD_00410da4_caseD_2c;
          case 0x2d:
            goto switchD_00410da4_caseD_2d;
          case 0x2e:
            goto switchD_00410da4_caseD_2e;
          case 0x2f:
            goto switchD_00410da4_caseD_2f;
          case 0x30:
            goto switchD_00410da4_caseD_30;
          case 0x31:
            goto switchD_00410da4_caseD_31;
          case 0x32:
            goto switchD_00410da4_caseD_32;
          case 0x33:
            goto switchD_00410da4_caseD_33;
          case 0x34:
            goto switchD_00410da4_caseD_34;
          case 0x35:
            goto switchD_00410da4_caseD_35;
          case 0x36:
            goto switchD_00410da4_caseD_36;
          case 0x37:
            goto switchD_00410da4_caseD_37;
          case 0x38:
            goto switchD_00410da4_caseD_38;
          case 0x39:
            goto switchD_00410da4_caseD_39;
          case 0x3a:
            goto switchD_00410da4_caseD_3a;
          case 0x3b:
            goto switchD_00410da4_caseD_3b;
          case 0x3c:
            goto switchD_00410da4_caseD_3c;
          case 0x3d:
            goto switchD_00410da4_caseD_3d;
          case 0x3e:
            goto switchD_00410da4_caseD_3e;
          case 0x3f:
            goto switchD_00410da4_caseD_3f;
          case 0x40:
            goto switchD_00410da4_caseD_40;
          case 0x41:
            goto switchD_00410da4_caseD_41;
          case 0x42:
            goto switchD_00410da4_caseD_42;
          case 0x43:
            goto switchD_00410da4_caseD_43;
          case 0x44:
            goto switchD_00410da4_caseD_44;
          case 0x45:
            goto switchD_00410da4_caseD_45;
          case 0x46:
            goto switchD_00410da4_caseD_46;
          case 0x47:
            goto switchD_00410da4_caseD_47;
          case 0x48:
            goto switchD_00410da4_caseD_48;
          case 0x49:
            goto switchD_00410da4_caseD_49;
          case 0x4a:
            goto switchD_00410da4_caseD_4a;
          case 0x4b:
            goto switchD_00410da4_caseD_4b;
          case 0x4c:
            goto switchD_00410da4_caseD_4c;
          case 0x4d:
            goto switchD_00410da4_caseD_4d;
          case 0x4f:
            goto switchD_00410da4_caseD_4f;
          case 0x50:
            goto switchD_00410da4_caseD_50;
          case 0x51:
            goto switchD_00410da4_caseD_51;
          case 0x52:
            goto switchD_00410da4_caseD_52;
          case 0x53:
            goto switchD_00410da4_caseD_53;
          case 0x54:
            goto switchD_00410da4_caseD_54;
          }
        } while( true );
      case 0x4f:
switchD_00410da4_caseD_4f:
        pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        lVar31 = *(long *)(*(long *)(*(long *)(lVar4 + 0x18) + 0x48) + (ulong)(uVar12 >> 0xf) * 8);
        plVar33[4] = (long)local_a0;
        iVar10 = *(int *)(lVar31 + 0x10);
        lVar6 = *(long *)(lVar31 + 0x50);
        *(long *)(param_1 + 0x10) = plVar33[1];
        dVar14 = (double)FUN_004072a0(param_1,iVar10);
        *(long *)((long)dVar14 + 0x18) = lVar31;
        *pdVar20 = dVar14;
        *(undefined1 *)(pdVar20 + 1) = 0x46;
        if (0 < iVar10) {
          lVar31 = 0;
          do {
            uVar32 = (ulong)*(byte *)(lVar6 + 9 + lVar31 * 2);
            if (*(char *)(lVar6 + 8 + lVar31 * 2) == '\0') {
              *(undefined8 *)((long)dVar14 + 0x20U + lVar31) =
                   *(undefined8 *)(lVar4 + 0x20 + uVar32 * 8);
            }
            else {
              uVar15 = FUN_00407380(param_1,pdVar28 + uVar32 * 2);
              *(undefined8 *)((long)dVar14 + 0x20U + lVar31) = uVar15;
            }
            if (((*(byte *)((long)dVar14 + 9) & 0x20) != 0) &&
               ((*(byte *)(*(long *)((long)dVar14 + 0x20U + lVar31) + 9) & 0x18) != 0)) {
              FUN_00409840(param_1,dVar14);
            }
            lVar31 = lVar31 + 8;
          } while ((ulong)(iVar10 - 1) * 8 + 8 != lVar31);
        }
        if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
          plVar33[4] = (long)local_a0;
          *(double **)(param_1 + 0x10) = pdVar20 + 2;
          FUN_00409c10(param_1);
          iVar11 = (int)plVar33[5];
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x50:
switchD_00410da4_caseD_50:
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        uVar30 = uVar12 >> 0x10 & 0xff;
        if ((uVar12 & 0x8000) == 0) {
          uVar30 = 0xffffffff;
        }
        FUN_0040e920(param_1,plVar33,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,(uVar12 >> 0x18) - 1,
                     uVar30);
        iVar11 = (int)plVar33[5];
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x51:
switchD_00410da4_caseD_51:
        FUN_0040e840(plVar33,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                     pdVar28 + (ulong)(uVar12 >> 0x18) * 2);
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x52:
switchD_00410da4_caseD_52:
        if (((ulong)pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2 + 1] & 0xf) != 0) {
          plVar33[4] = (long)local_a0;
          *(long *)(param_1 + 0x10) = plVar33[1];
                    /* WARNING: Subroutine does not return */
          FUN_00405300(param_1,lVar4,uVar12 >> 0xf);
        }
        if (iVar11 != 0) {
          iVar11 = FUN_00405450(param_1,local_a0);
          pdVar28 = (double *)(*plVar33 + 0x10);
        }
        goto LAB_00410dda;
      case 0x53:
switchD_00410da4_caseD_53:
        plVar33[4] = (long)local_a0;
        FUN_0040e620(param_1,plVar33,*(undefined8 *)(lVar4 + 0x18));
        iVar11 = 0;
        if ((int)plVar33[5] != 0) {
          FUN_00406090(param_1,plVar33);
          *(undefined4 *)(param_1 + 0xb4) = 1;
          iVar11 = FUN_00405450(param_1,local_a0);
        }
        pdVar28 = (double *)(*plVar33 + 0x10);
        goto LAB_00410dda;
      case 0x54:
        goto switchD_00410da4_caseD_54;
      }
      goto switchD_00410da4_caseD_5;
    case 6:
      goto switchD_00410da4_caseD_6;
    case 7:
switchD_00410da4_caseD_7:
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      pdVar22 = (double *)((ulong)(uVar12 >> 0x18) * 0x10 + lVar5);
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 != '\x03') goto LAB_00412e0c;
LAB_00412ee6:
      puVar19 = (uint *)((long)local_a0 + 4);
      if (*(char *)(pdVar22 + 1) == '\x03') {
        pdVar23 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
        dVar14 = (double)FUN_00410b20(param_1,*pdVar20,*pdVar22);
        puVar25 = (uint *)local_a0;
        local_a0 = pdVar28;
        goto LAB_00412d32;
      }
      puVar26 = (uint *)local_a0;
      if (*(char *)(pdVar22 + 1) == '\x13') {
        dVar14 = (double)(long)*pdVar20;
LAB_00412f0c:
        dVar16 = *pdVar22;
LAB_00412e3a:
        dVar14 = dVar14 / dVar16;
        if ((double)((ulong)dVar14 & DAT_004235e0) < DAT_004235c8) {
          dVar14 = (double)(~DAT_004235e0 & (ulong)dVar14 |
                           (ulong)((double)(long)dVar14 -
                                  (double)(-(ulong)(dVar14 < (double)(long)dVar14) &
                                          (ulong)DAT_004235d0)));
        }
        pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14;
        *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
        puVar26 = puVar19;
        puVar19 = puVar19 + 1;
      }
      goto joined_r0x00412820;
    case 8:
      goto switchD_00410da4_caseD_8;
    case 9:
      goto switchD_00410da4_caseD_9;
    case 10:
      goto switchD_00410da4_caseD_a;
    case 0xb:
      goto switchD_00410da4_caseD_b;
    case 0xc:
      goto switchD_00410da4_caseD_c;
    case 0xd:
      goto switchD_00410da4_caseD_d;
    case 0xe:
      goto switchD_00410da4_caseD_e;
    case 0xf:
      goto switchD_00410da4_caseD_f;
    case 0x10:
      goto switchD_00410da4_caseD_10;
    case 0x11:
      goto switchD_00410da4_caseD_11;
    case 0x12:
      goto switchD_00410da4_caseD_12;
    case 0x13:
      goto switchD_00410da4_caseD_13;
    case 0x14:
      goto switchD_00410da4_caseD_14;
    case 0x15:
      goto switchD_00410da4_caseD_15;
    case 0x16:
      goto switchD_00410da4_caseD_16;
    case 0x17:
      goto switchD_00410da4_caseD_17;
    case 0x18:
      goto switchD_00410da4_caseD_18;
    case 0x19:
      goto switchD_00410da4_caseD_19;
    case 0x1a:
      goto switchD_00410da4_caseD_1a;
    case 0x1b:
      goto switchD_00410da4_caseD_1b;
    case 0x1c:
      goto switchD_00410da4_caseD_1c;
    case 0x1d:
      goto switchD_00410da4_caseD_1d;
    case 0x1e:
      goto switchD_00410da4_caseD_1e;
    case 0x1f:
      goto switchD_00410da4_caseD_1f;
    case 0x20:
      goto switchD_00410da4_caseD_20;
    case 0x21:
      goto switchD_00410da4_caseD_21;
    case 0x22:
switchD_00410da4_caseD_22:
      pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 == '\x03') goto LAB_004128f8;
LAB_00412865:
      puVar19 = (uint *)((long)local_a0 + 4);
      puVar26 = (uint *)local_a0;
      if (cVar18 != '\x13') goto joined_r0x00412820;
      dVar14 = *pdVar20;
      if (*(char *)(pdVar22 + 1) == '\x13') goto LAB_00412920;
      if (*(char *)(pdVar22 + 1) != '\x03') goto joined_r0x00412820;
      dVar16 = (double)(long)*pdVar22;
      break;
    case 0x23:
switchD_00410da4_caseD_23:
      pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 == '\x03') goto LAB_00412999;
LAB_00412810:
      puVar19 = (uint *)((long)local_a0 + 4);
      puVar26 = (uint *)local_a0;
      if (cVar18 == '\x13') {
        dVar14 = *pdVar20;
        if (*(char *)(pdVar22 + 1) == '\x13') goto LAB_004129bd;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar16 = (double)(long)*pdVar22;
LAB_0041294a:
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14 - dVar16;
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
          puVar26 = puVar19;
          puVar19 = puVar19 + 1;
        }
      }
      goto joined_r0x00412820;
    case 0x24:
switchD_00410da4_caseD_24:
      pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 == '\x03') goto LAB_00412ce8;
LAB_00412c0c:
      puVar19 = (uint *)((long)local_a0 + 4);
      puVar26 = (uint *)local_a0;
      if (cVar18 == '\x13') {
        dVar14 = *pdVar20;
        if (*(char *)(pdVar22 + 1) == '\x13') goto LAB_00412d0c;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar16 = (double)(long)*pdVar22;
LAB_00412c3a:
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14 * dVar16;
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
          puVar26 = puVar19;
          puVar19 = puVar19 + 1;
        }
      }
      goto joined_r0x00412820;
    case 0x25:
switchD_00410da4_caseD_25:
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 == '\x03') goto LAB_00412c95;
LAB_00412b81:
      puVar19 = (uint *)((long)local_a0 + 4);
      puVar26 = (uint *)local_a0;
      if (cVar18 == '\x13') {
        dVar14 = *pdVar20;
        if (*(char *)(pdVar22 + 1) == '\x13') goto LAB_00412cb7;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar16 = (double)(long)*pdVar22;
LAB_00412baf:
          dVar14 = (double)FUN_00410bc0(dVar14,dVar16);
          *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
          pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14;
          puVar26 = puVar19;
          puVar19 = puVar19 + 1;
        }
      }
      goto joined_r0x00412820;
    case 0x26:
      goto switchD_00410da4_caseD_26;
    case 0x27:
      goto switchD_00410da4_caseD_27;
    case 0x28:
switchD_00410da4_caseD_28:
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x18) * 2;
      pdVar20 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
      cVar18 = *(char *)(pdVar20 + 1);
      if (cVar18 == '\x03') goto LAB_00412ee6;
LAB_00412e0c:
      puVar19 = (uint *)((long)local_a0 + 4);
      puVar26 = (uint *)local_a0;
      if (cVar18 == '\x13') {
        dVar14 = *pdVar20;
        if (*(char *)(pdVar22 + 1) == '\x13') goto LAB_00412f0c;
        if (*(char *)(pdVar22 + 1) == '\x03') {
          dVar16 = (double)(long)*pdVar22;
          goto LAB_00412e3a;
        }
      }
      goto joined_r0x00412820;
    case 0x29:
      goto switchD_00410da4_caseD_29;
    case 0x2a:
      goto switchD_00410da4_caseD_2a;
    case 0x2b:
      goto switchD_00410da4_caseD_2b;
    case 0x2c:
      goto switchD_00410da4_caseD_2c;
    case 0x2d:
      goto switchD_00410da4_caseD_2d;
    case 0x2e:
      goto switchD_00410da4_caseD_2e;
    case 0x2f:
      goto switchD_00410da4_caseD_2f;
    case 0x30:
      goto switchD_00410da4_caseD_30;
    case 0x31:
      goto switchD_00410da4_caseD_31;
    case 0x32:
      goto switchD_00410da4_caseD_32;
    case 0x33:
      goto switchD_00410da4_caseD_33;
    case 0x34:
      goto switchD_00410da4_caseD_34;
    case 0x35:
      goto switchD_00410da4_caseD_35;
    case 0x36:
      goto switchD_00410da4_caseD_36;
    case 0x37:
      goto switchD_00410da4_caseD_37;
    case 0x38:
      goto switchD_00410da4_caseD_38;
    case 0x39:
      goto switchD_00410da4_caseD_39;
    case 0x3a:
      goto switchD_00410da4_caseD_3a;
    case 0x3b:
      goto switchD_00410da4_caseD_3b;
    case 0x3c:
      goto switchD_00410da4_caseD_3c;
    case 0x3d:
      goto switchD_00410da4_caseD_3d;
    case 0x3e:
      goto switchD_00410da4_caseD_3e;
    case 0x3f:
      goto switchD_00410da4_caseD_3f;
    case 0x40:
      goto switchD_00410da4_caseD_40;
    case 0x41:
      goto switchD_00410da4_caseD_41;
    case 0x42:
      goto switchD_00410da4_caseD_42;
    case 0x43:
      goto switchD_00410da4_caseD_43;
    case 0x44:
      goto switchD_00410da4_caseD_44;
    case 0x45:
      goto switchD_00410da4_caseD_45;
    case 0x46:
      goto switchD_00410da4_caseD_46;
    case 0x47:
      goto switchD_00410da4_caseD_47;
    case 0x48:
      goto switchD_00410da4_caseD_48;
    case 0x49:
      goto switchD_00410da4_caseD_49;
    case 0x4a:
      goto switchD_00410da4_caseD_4a;
    case 0x4b:
      goto switchD_00410da4_caseD_4b;
    case 0x4c:
      goto switchD_00410da4_caseD_4c;
    case 0x4d:
      goto switchD_00410da4_caseD_4d;
    case 0x4e:
      goto switchD_00410da4_caseD_4e;
    case 0x4f:
      goto switchD_00410da4_caseD_4f;
    case 0x50:
      goto switchD_00410da4_caseD_50;
    case 0x51:
      goto switchD_00410da4_caseD_51;
    case 0x52:
      goto switchD_00410da4_caseD_52;
    case 0x53:
      goto switchD_00410da4_caseD_53;
    case 0x54:
      goto switchD_00410da4_caseD_54;
    }
    pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14 + dVar16;
    *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 0x13;
    puVar26 = puVar19;
    puVar19 = puVar19 + 1;
    goto joined_r0x00412820;
  case 1:
    goto switchD_00410da4_caseD_1;
  case 2:
    goto switchD_00410da4_caseD_2;
  case 3:
    goto switchD_00410da4_caseD_3;
  case 4:
    goto switchD_00410da4_caseD_4;
  case 5:
    goto switchD_00410da4_caseD_5;
  case 6:
    goto switchD_00410da4_caseD_6;
  case 7:
    goto switchD_00410da4_caseD_7;
  case 8:
    goto switchD_00410da4_caseD_8;
  case 9:
    goto switchD_00410da4_caseD_9;
  case 10:
    goto switchD_00410da4_caseD_a;
  case 0xb:
    goto switchD_00410da4_caseD_b;
  case 0xc:
    goto switchD_00410da4_caseD_c;
  case 0xd:
    goto switchD_00410da4_caseD_d;
  case 0xe:
    goto switchD_00410da4_caseD_e;
  case 0xf:
    goto switchD_00410da4_caseD_f;
  case 0x10:
    goto switchD_00410da4_caseD_10;
  case 0x11:
switchD_00410da4_caseD_11:
    pdVar20 = (double *)((ulong)(*(uint *)local_a0 >> 7) * 0x10 + lVar5);
    pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = *pdVar20;
    *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = *(undefined1 *)(pdVar20 + 1);
    goto joined_r0x0041263e;
  case 0x12:
    goto switchD_00410da4_caseD_12;
  case 0x13:
switchD_00410da4_caseD_13:
    *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = 1;
joined_r0x0041263e:
    puVar19 = (uint *)((long)local_a0 + 4);
    goto joined_r0x00413727;
  case 0x14:
    goto switchD_00410da4_caseD_14;
  case 0x15:
    goto switchD_00410da4_caseD_15;
  case 0x16:
    goto switchD_00410da4_caseD_16;
  case 0x17:
    goto switchD_00410da4_caseD_17;
  case 0x18:
switchD_00410da4_caseD_18:
    uVar30 = uVar12 >> 0x16;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    uVar27 = uVar12 >> 0x10 & 0x3f;
    iVar10 = 0;
    if (uVar27 != 0) {
      iVar10 = 1 << ((char)uVar27 - 1U & 0x1f);
    }
    if ((uVar12 & 0x8000) != 0) {
      uVar30 = uVar30 + (*(uint *)local_a0 >> 7) * 0x400;
    }
    puVar19 = (uint *)((long)local_a0 + 4);
    *(double **)(param_1 + 0x10) = pdVar20 + 2;
    dVar14 = (double)FUN_0040d4a0(param_1);
    *pdVar20 = dVar14;
    *(undefined1 *)(pdVar20 + 1) = 0x45;
    if (iVar10 != 0 || uVar30 != 0) {
      FUN_0040cd20(param_1,dVar14);
    }
    if (*(long *)(*(long *)(param_1 + 0x18) + 0x18) < 1) {
      plVar33[4] = (long)puVar19;
      *(double **)(param_1 + 0x10) = pdVar20 + 2;
      FUN_00409c10();
      iVar11 = (int)plVar33[5];
    }
    goto joined_r0x00413727;
  case 0x19:
    goto switchD_00410da4_caseD_19;
  case 0x1a:
    goto switchD_00410da4_caseD_1a;
  case 0x1b:
    goto switchD_00410da4_caseD_1b;
  case 0x1c:
    goto switchD_00410da4_caseD_1c;
  case 0x1d:
    goto switchD_00410da4_caseD_1d;
  case 0x1e:
    goto switchD_00410da4_caseD_1e;
  case 0x1f:
    goto switchD_00410da4_caseD_1f;
  case 0x20:
    goto switchD_00410da4_caseD_20;
  case 0x21:
    goto switchD_00410da4_caseD_21;
  case 0x22:
    goto switchD_00410da4_caseD_22;
  case 0x23:
    goto switchD_00410da4_caseD_23;
  case 0x24:
    goto switchD_00410da4_caseD_24;
  case 0x25:
    goto switchD_00410da4_caseD_25;
  case 0x26:
    goto switchD_00410da4_caseD_26;
  case 0x27:
    goto switchD_00410da4_caseD_27;
  case 0x28:
    goto switchD_00410da4_caseD_28;
  case 0x29:
    goto switchD_00410da4_caseD_29;
  case 0x2a:
    goto switchD_00410da4_caseD_2a;
  case 0x2b:
    goto switchD_00410da4_caseD_2b;
  case 0x2c:
    goto switchD_00410da4_caseD_2c;
  case 0x2d:
    goto switchD_00410da4_caseD_2d;
  case 0x2e:
    goto switchD_00410da4_caseD_2e;
  case 0x2f:
    goto switchD_00410da4_caseD_2f;
  case 0x30:
    goto switchD_00410da4_caseD_30;
  case 0x31:
    goto switchD_00410da4_caseD_31;
  case 0x32:
    goto switchD_00410da4_caseD_32;
  case 0x33:
    goto switchD_00410da4_caseD_33;
  case 0x34:
    goto switchD_00410da4_caseD_34;
  case 0x35:
    goto switchD_00410da4_caseD_35;
  case 0x36:
    goto switchD_00410da4_caseD_36;
  case 0x37:
    goto switchD_00410da4_caseD_37;
  case 0x38:
switchD_00410da4_caseD_38:
    iVar11 = (int)plVar33[5];
    puVar19 = (uint *)((long)local_a0 + (long)(int)((uVar12 >> 7) - 0xffffff) * 4);
    goto joined_r0x00413727;
  case 0x39:
switchD_00410da4_caseD_39:
    plVar33[4] = (long)local_a0;
    *(long *)(param_1 + 0x10) = plVar33[1];
    uVar30 = FUN_004106b0(param_1,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                          pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2);
    iVar11 = (int)plVar33[5];
    puVar19 = (uint *)local_a0;
    local_a0 = pdVar28;
    goto LAB_004136f5;
  case 0x3a:
switchD_00410da4_caseD_3a:
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
    puVar19 = (uint *)local_a0;
    if (*(byte *)(pdVar20 + 1) == 3) {
      if (*(byte *)(pdVar22 + 1) == 3) {
        uVar30 = (uint)((long)*pdVar20 < (long)*pdVar22);
      }
      else {
        if ((*(byte *)(pdVar22 + 1) & 0xf) != 3) goto LAB_00414022;
        dVar16 = *pdVar20;
        dVar14 = *pdVar22;
        if ((long)dVar16 + 0x20000000000000U < 0x40000000000001) {
          uVar30 = (uint)((double)(long)dVar16 < dVar14);
        }
        else {
          dVar17 = dVar14;
          if ((double)((ulong)dVar14 & DAT_004235e0) < DAT_004235c8) {
            dVar17 = (double)(~DAT_004235e0 & (ulong)dVar14 |
                             (ulong)((double)(long)dVar14 -
                                    (double)(-(ulong)(dVar14 < (double)(long)dVar14) &
                                            (ulong)DAT_004235d0)));
          }
          if (dVar14 != dVar17) {
            dVar17 = dVar17 + DAT_004235d0;
          }
          if ((dVar17 < _DAT_004237d0) || (_DAT_004237d8 <= dVar17)) {
            uVar30 = (uint)(_DAT_00424208 < dVar14);
          }
          else {
            uVar30 = (uint)((long)dVar16 < (long)dVar17);
          }
        }
      }
    }
    else if (((*(byte *)(pdVar20 + 1) & 0xf) == 3) && ((*(byte *)(pdVar22 + 1) & 0xf) == 3)) {
      dVar16 = *pdVar22;
      dVar14 = *pdVar20;
      if (*(byte *)(pdVar22 + 1) == 0x13) {
        uVar30 = (uint)(dVar14 < dVar16);
      }
      else if ((long)dVar16 + 0x20000000000000U < 0x40000000000001) {
        uVar30 = (uint)(dVar14 < (double)(long)dVar16);
      }
      else {
        dVar17 = dVar14;
        if ((double)((ulong)dVar14 & DAT_004235e0) < DAT_004235c8) {
          dVar17 = (double)(~DAT_004235e0 & (ulong)dVar14 |
                           (ulong)((double)(long)dVar14 -
                                  (double)(-(ulong)(dVar14 < (double)(long)dVar14) &
                                          (ulong)DAT_004235d0)));
        }
        if ((dVar17 < _DAT_004237d0) || (_DAT_004237d8 <= dVar17)) {
LAB_004144a2:
          uVar30 = (uint)(dVar14 < 0.0);
          puVar19 = (uint *)local_a0;
        }
        else {
          uVar30 = (uint)((long)dVar17 < (long)dVar16);
        }
      }
    }
    else {
LAB_00414022:
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      uVar30 = FUN_0040f920();
      iVar11 = (int)plVar33[5];
    }
    break;
  case 0x3b:
switchD_00410da4_caseD_3b:
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    pdVar22 = pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2;
    puVar19 = (uint *)local_a0;
    if (*(byte *)(pdVar20 + 1) == 3) {
      if (*(byte *)(pdVar22 + 1) == 3) {
        uVar30 = (uint)((long)*pdVar20 <= (long)*pdVar22);
      }
      else {
        if ((*(byte *)(pdVar22 + 1) & 0xf) != 3) goto LAB_00413692;
        dVar16 = *pdVar20;
        dVar14 = *pdVar22;
        if ((long)dVar16 + 0x20000000000000U < 0x40000000000001) {
          uVar30 = (uint)((double)(long)dVar16 <= dVar14);
        }
        else {
          dVar17 = dVar14;
          if ((double)((ulong)dVar14 & DAT_004235e0) < DAT_004235c8) {
            dVar17 = (double)(~DAT_004235e0 & (ulong)dVar14 |
                             (ulong)((double)(long)dVar14 -
                                    (double)(-(ulong)(dVar14 < (double)(long)dVar14) &
                                            (ulong)DAT_004235d0)));
          }
          if ((dVar17 < _DAT_004237d0) || (_DAT_004237d8 <= dVar17)) {
            uVar30 = (uint)(_DAT_00424208 < dVar14);
          }
          else {
            uVar30 = (uint)((long)dVar16 <= (long)dVar17);
          }
        }
      }
    }
    else if (((*(byte *)(pdVar20 + 1) & 0xf) == 3) && ((*(byte *)(pdVar22 + 1) & 0xf) == 3)) {
      dVar16 = *pdVar22;
      dVar14 = *pdVar20;
      if (*(byte *)(pdVar22 + 1) == 0x13) {
        uVar30 = (uint)(dVar14 <= dVar16);
      }
      else if ((long)dVar16 + 0x20000000000000U < 0x40000000000001) {
        uVar30 = (uint)(dVar14 <= (double)(long)dVar16);
      }
      else {
        dVar17 = dVar14;
        if ((double)((ulong)dVar14 & DAT_004235e0) < DAT_004235c8) {
          dVar17 = (double)(~DAT_004235e0 & (ulong)dVar14 |
                           (ulong)((double)(long)dVar14 -
                                  (double)(-(ulong)(dVar14 < (double)(long)dVar14) &
                                          (ulong)DAT_004235d0)));
        }
        if (dVar14 != dVar17) {
          dVar17 = dVar17 + DAT_004235d0;
        }
        if ((dVar17 < _DAT_004237d0) || (_DAT_004237d8 <= dVar17)) goto LAB_004144a2;
        uVar30 = (uint)((long)dVar17 <= (long)dVar16);
      }
    }
    else {
LAB_00413692:
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      uVar30 = FUN_0040f960();
      iVar11 = (int)plVar33[5];
    }
    break;
  case 0x3c:
switchD_00410da4_caseD_3c:
    uVar30 = 0;
    if (*(byte *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) != 1) {
      uVar30 = (uint)((*(byte *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) & 0xf) != 0);
    }
    puVar19 = (uint *)local_a0;
    local_a0 = pdVar28;
    if ((uVar12 >> 0xf & 1) == uVar30) goto LAB_004113ba;
    goto LAB_00411409;
  case 0x3d:
switchD_00410da4_caseD_3d:
    bVar9 = *(byte *)(pdVar28 + (ulong)(uVar12 >> 0x10 & 0xff) * 2 + 1);
    puVar19 = (uint *)local_a0;
    if ((bool)((byte)(uVar12 >> 0xf) & 1) == (bVar9 == 1 || (bVar9 & 0xf) == 0)) goto LAB_00411409;
    dVar14 = pdVar28[(ulong)(uVar12 >> 0x10 & 0xff) * 2];
    *(byte *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1) = bVar9;
    pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2] = dVar14;
    local_a0 = pdVar28;
    goto LAB_004113ba;
  case 0x3e:
    goto switchD_00410da4_caseD_3e;
  case 0x3f:
    goto switchD_00410da4_caseD_3f;
  case 0x40:
switchD_00410da4_caseD_40:
    uVar32 = (ulong)(uVar12 >> 7 & 0xff);
    uVar30 = (uVar12 >> 0x10 & 0xff) - 1;
    uVar29 = (ulong)uVar30;
    pdVar20 = pdVar28 + uVar32 * 2;
    if (uVar30 == 0xffffffff) {
      uVar29 = *(long *)(param_1 + 0x10) - (long)pdVar20 >> 4;
    }
    plVar33[4] = (long)local_a0;
    if ((uVar12 & 0x8000) != 0) {
      *(int *)(plVar33 + 7) = (int)uVar29;
      if (*(ulong *)(param_1 + 0x10) < (ulong)plVar33[1]) {
        *(long *)(param_1 + 0x10) = plVar33[1];
      }
      FUN_00407560(param_1,pdVar28,6);
      if ((int)plVar33[5] != 0) {
        pdVar20 = (double *)(*plVar33 + 0x10 + uVar32 * 0x10);
      }
    }
    if (uVar12 >> 0x18 != 0) {
      *plVar33 = *plVar33 + (long)(int)(*(int *)((long)plVar33 + 0x2c) + (uVar12 >> 0x18)) * -0x10;
    }
    uVar32 = uVar29 & 0xffffffff;
    *(double **)(param_1 + 0x10) = pdVar20 + (long)(int)uVar29 * 2;
    goto LAB_004111ac;
  case 0x41:
switchD_00410da4_caseD_41:
    if (*(int *)(param_1 + 0xc4) == 0) {
      uVar30 = *(uint *)((long)plVar33 + 0x3c);
      lVar4 = plVar33[2];
      pdVar22 = pdVar28 + -2;
      *(double **)(param_1 + 0x10) = pdVar22;
      *(long *)(param_1 + 0x20) = lVar4;
      if ((uVar30 & 0xfe) != 0) {
        uVar32 = (ulong)((uVar30 & 0xff) - 2);
        pdVar20 = pdVar28 + -1;
        do {
          *(undefined1 *)pdVar20 = 0;
          pdVar20 = pdVar20 + 2;
        } while (pdVar28 + uVar32 * 2 + 1 != pdVar20);
        goto LAB_00411206;
      }
    }
    else {
      uVar15 = 0;
      *(double **)(param_1 + 0x10) = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
      plVar33[4] = (long)local_a0;
LAB_00411233:
      iVar11 = 1;
      FUN_004060e0(param_1,plVar33,uVar15);
      uVar30 = *(uint *)((long)plVar33 + 0x3c);
    }
    goto joined_r0x004110f1;
  case 0x42:
switchD_00410da4_caseD_42:
    if (*(int *)(param_1 + 0xc4) != 0) {
      uVar15 = 1;
      *(double **)(param_1 + 0x10) = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 2;
      plVar33[4] = (long)local_a0;
      goto LAB_00411233;
    }
    uVar30 = *(uint *)((long)plVar33 + 0x3c);
    uVar27 = uVar30 & 0xff;
    *(long *)(param_1 + 0x20) = plVar33[2];
    if (uVar27 == 1) {
      *(double **)(param_1 + 0x10) = pdVar28 + -2;
    }
    else {
      pdVar28[-2] = pdVar28[(ulong)(uVar12 >> 7 & 0xff) * 2];
      *(undefined1 *)(pdVar28 + -1) = *(undefined1 *)(pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2 + 1)
      ;
      *(double **)(param_1 + 0x10) = pdVar28;
      if (1 < (int)(uVar27 - 1)) {
        uVar32 = (ulong)(uVar27 - 3);
        pdVar20 = pdVar28 + 1;
        do {
          *(undefined1 *)pdVar20 = 0;
          pdVar20 = pdVar20 + 2;
          pdVar22 = pdVar28;
        } while (pdVar28 + uVar32 * 2 + 3 != pdVar20);
LAB_00411206:
        *(double **)(param_1 + 0x10) = pdVar22 + (uVar32 + 1) * 2;
      }
    }
    goto joined_r0x004110f1;
  case 0x43:
    goto switchD_00410da4_caseD_43;
  case 0x44:
    goto switchD_00410da4_caseD_44;
  case 0x45:
    goto switchD_00410da4_caseD_45;
  case 0x46:
    goto switchD_00410da4_caseD_46;
  case 0x47:
    goto switchD_00410da4_caseD_47;
  case 0x48:
switchD_00410da4_caseD_48:
    uVar30 = FUN_004106b0(0,pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2,
                          (ulong)(uVar12 >> 0x10 & 0xff) * 0x10 + lVar5);
    puVar19 = (uint *)local_a0;
    local_a0 = pdVar28;
LAB_004136f5:
    pdVar28 = local_a0;
    if ((uVar12 >> 0xf & 1) == uVar30) goto LAB_004113ba;
    goto LAB_00411409;
  case 0x49:
switchD_00410da4_caseD_49:
    iVar10 = (uVar12 >> 0x10 & 0xff) - 0x7f;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    if (*(char *)(pdVar20 + 1) == '\x03') {
      uVar30 = (uint)(*pdVar20 == (double)(long)iVar10);
    }
    else {
      uVar30 = 0;
      if ((*(char *)(pdVar20 + 1) == '\x13') && (dVar14 = (double)iVar10, dVar14 == *pdVar20)) {
        uVar30 = (uint)(!NAN(dVar14) && !NAN(*pdVar20));
      }
    }
    puVar19 = (uint *)local_a0;
    local_a0 = pdVar28;
    if ((uVar12 >> 0xf & 1) != uVar30) goto LAB_00411409;
    goto LAB_004113ba;
  case 0x4a:
switchD_00410da4_caseD_4a:
    iVar10 = (uVar12 >> 0x10 & 0xff) - 0x7f;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    puVar19 = (uint *)local_a0;
    if (*(char *)(pdVar20 + 1) == '\x03') {
      uVar30 = (uint)((long)*pdVar20 < (long)iVar10);
    }
    else if (*(char *)(pdVar20 + 1) == '\x13') {
      dVar14 = (double)iVar10;
      uVar30 = (uint)(*pdVar20 <= dVar14 && dVar14 != *pdVar20);
    }
    else {
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      local_a0 = pdVar28;
LAB_00411c28:
      uVar30 = FUN_0040e5d0(param_1);
      iVar11 = (int)plVar33[5];
      pdVar28 = local_a0;
    }
    break;
  case 0x4b:
switchD_00410da4_caseD_4b:
    iVar10 = (uVar12 >> 0x10 & 0xff) - 0x7f;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    puVar19 = (uint *)local_a0;
    if (*(char *)(pdVar20 + 1) == '\x03') {
      uVar30 = (uint)((long)*pdVar20 <= (long)iVar10);
    }
    else {
      if (*(char *)(pdVar20 + 1) != '\x13') {
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        local_a0 = pdVar28;
        goto LAB_00411c28;
      }
      uVar30 = (uint)(*pdVar20 <= (double)iVar10);
    }
    break;
  case 0x4c:
switchD_00410da4_caseD_4c:
    iVar10 = (uVar12 >> 0x10 & 0xff) - 0x7f;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    puVar19 = (uint *)local_a0;
    if (*(char *)(pdVar20 + 1) == '\x03') {
      uVar30 = (uint)((long)iVar10 < (long)*pdVar20);
    }
    else if (*(char *)(pdVar20 + 1) == '\x13') {
      uVar30 = (uint)((double)iVar10 < *pdVar20);
    }
    else {
      plVar33[4] = (long)local_a0;
      *(long *)(param_1 + 0x10) = plVar33[1];
      local_a0 = pdVar28;
LAB_004114b5:
      uVar30 = FUN_0040e5d0(param_1);
      iVar11 = (int)plVar33[5];
      pdVar28 = local_a0;
    }
    break;
  case 0x4d:
switchD_00410da4_caseD_4d:
    iVar10 = (uVar12 >> 0x10 & 0xff) - 0x7f;
    pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
    puVar19 = (uint *)local_a0;
    if (*(char *)(pdVar20 + 1) == '\x03') {
      uVar30 = (uint)((long)iVar10 <= (long)*pdVar20);
    }
    else {
      if (*(char *)(pdVar20 + 1) != '\x13') {
        plVar33[4] = (long)local_a0;
        *(long *)(param_1 + 0x10) = plVar33[1];
        local_a0 = pdVar28;
        goto LAB_004114b5;
      }
      uVar30 = (uint)((double)iVar10 <= *pdVar20);
    }
    break;
  case 0x4e:
    goto switchD_00410da4_caseD_4e;
  case 0x4f:
    goto switchD_00410da4_caseD_4f;
  case 0x50:
    goto switchD_00410da4_caseD_50;
  case 0x51:
    goto switchD_00410da4_caseD_51;
  case 0x52:
    goto switchD_00410da4_caseD_52;
  case 0x53:
    goto switchD_00410da4_caseD_53;
  case 0x54:
    goto switchD_00410da4_caseD_54;
  }
  local_a0 = pdVar28;
  if ((uVar12 >> 0xf & 1) == uVar30) {
LAB_004113ba:
    iVar11 = (int)plVar33[5];
    puVar19 = puVar19 + (long)(int)((*puVar19 >> 7) - 0xffffff) + 1;
    pdVar28 = local_a0;
  }
  else {
LAB_00411409:
    puVar19 = puVar19 + 1;
  }
joined_r0x00413727:
  if (iVar11 != 0) {
LAB_00410dba:
    iVar11 = FUN_00405450(param_1,puVar19);
LAB_00410dc8:
    pdVar28 = (double *)(*plVar33 + 0x10);
  }
  goto LAB_00410d99;
switchD_00410da4_caseD_54:
  if (iVar11 != 0) {
    iVar11 = FUN_00405450(param_1,local_a0);
    pdVar28 = (double *)(*plVar33 + 0x10);
  }
  goto LAB_00410dda;
LAB_004145d1:
  iVar10 = FUN_0040fc60(pdVar20 + 2,&local_48);
  if (iVar10 != 0) {
LAB_00414601:
    if (local_48 <= _DAT_00424208) {
      if (0 < (long)dVar16) goto LAB_00411726;
      dVar17 = -0.0;
      local_50 = -0.0;
    }
    else {
      if ((long)dVar16 < 0) goto LAB_00411726;
      dVar17 = NAN;
      local_50 = NAN;
    }
    if ((long)dVar16 < 1) {
LAB_00414596:
      if ((long)dVar14 < (long)dVar17) goto LAB_00411726;
      dVar17 = (double)((ulong)((long)dVar14 - (long)dVar17) / (ulong)-(long)dVar16);
    }
    else {
LAB_00414630:
      if ((long)dVar17 < (long)dVar14) goto LAB_00411726;
      dVar17 = (double)((ulong)((long)dVar17 - (long)dVar14) / (ulong)dVar16);
    }
    *pdVar20 = dVar17;
    pdVar20[2] = dVar16;
    *(undefined1 *)(pdVar20 + 3) = 3;
    pdVar20[4] = dVar14;
    goto LAB_004116ee;
  }
  goto LAB_004117ca;
LAB_00411726:
  local_a0 = (double *)((long)local_a0 + ((ulong)(uVar12 >> 0xf) + 1) * 4);
LAB_004116ee:
  if (iVar11 != 0) {
    iVar11 = FUN_00405450(param_1,local_a0);
    pdVar28 = (double *)(*plVar33 + 0x10);
  }
  goto LAB_00410dda;
switchD_00410da4_caseD_3f:
  iVar11 = 0;
  uVar30 = uVar12 >> 0x10 & 0xff;
  uVar32 = (ulong)uVar30;
  pdVar20 = pdVar28 + (ulong)(uVar12 >> 7 & 0xff) * 2;
  if (uVar12 >> 0x18 != 0) {
    iVar11 = (uVar12 >> 0x18) + *(int *)((long)plVar33 + 0x2c);
  }
  if (uVar30 == 0) {
    uVar32 = *(long *)(param_1 + 0x10) - (long)pdVar20 >> 4;
  }
  else {
    *(double **)(param_1 + 0x10) = pdVar20 + (long)(int)uVar30 * 2;
  }
  plVar33[4] = (long)local_a0;
  if ((uVar12 & 0x8000) != 0) {
    FUN_004074e0(param_1,pdVar28);
  }
  uVar12 = FUN_004064e0(param_1,plVar33,pdVar20,uVar32 & 0xffffffff,iVar11);
  param_2 = plVar33;
  if ((int)uVar12 < 0) goto LAB_00410d67;
  uVar32 = (ulong)uVar12;
  *plVar33 = *plVar33 + (long)iVar11 * -0x10;
LAB_004111ac:
  FUN_004060e0(param_1,plVar33,uVar32);
  uVar30 = *(uint *)((long)plVar33 + 0x3c);
  iVar11 = (int)plVar33[5];
joined_r0x004110f1:
  if ((uVar30 & 0x10000) != 0) {
    return;
  }
  plVar33 = (long *)plVar33[2];
  goto LAB_00410d74;
}



// ==================================================
// Function: FUN_00414790
// ==================================================

ulong FUN_00414790(long *param_1)

{
  byte *pbVar1;
  ulong uVar2;
  long local_10;
  
  pbVar1 = (byte *)(*(code *)param_1[2])(param_1[4],param_1[3],&local_10);
  if ((pbVar1 == (byte *)0x0) || (local_10 == 0)) {
    uVar2 = 0xffffffff;
  }
  else {
    *param_1 = local_10 + -1;
    param_1[1] = (long)(pbVar1 + 1);
    uVar2 = (ulong)*pbVar1;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_004147e0
// ==================================================

bool FUN_004147e0(long *param_1)

{
  int iVar1;
  
  if (*param_1 != 0) {
    return true;
  }
  iVar1 = FUN_00414790();
  if (iVar1 != -1) {
    *param_1 = *param_1 + 1;
    param_1[1] = param_1[1] + -1;
  }
  return iVar1 != -1;
}



// ==================================================
// Function: FUN_00414820
// ==================================================

void FUN_00414820(undefined8 param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  param_2[4] = param_1;
  param_2[2] = param_3;
  param_2[3] = param_4;
  *param_2 = 0;
  param_2[1] = 0;
  return;
}



// ==================================================
// Function: FUN_00414840
// ==================================================

ulong FUN_00414840(ulong *param_1,void *param_2,ulong param_3)

{
  int iVar1;
  ulong __n;
  
  if (param_3 == 0) {
    return 0;
  }
  do {
    iVar1 = FUN_004147e0(param_1);
    if (iVar1 == 0) {
      return param_3;
    }
    __n = param_3;
    if (*param_1 <= param_3) {
      __n = *param_1;
    }
    memcpy(param_2,(void *)param_1[1],__n);
    *param_1 = *param_1 - __n;
    param_1[1] = param_1[1] + __n;
    param_3 = param_3 - __n;
    param_2 = (void *)((long)param_2 + __n);
  } while (param_3 != 0);
  return 0;
}



// ==================================================
// Function: FUN_004148c0
// ==================================================

ulong FUN_004148c0(ulong *param_1,ulong param_2)

{
  ulong uVar1;
  int iVar2;
  
  iVar2 = FUN_004147e0();
  if ((iVar2 != 0) && (param_2 <= *param_1)) {
    uVar1 = param_1[1];
    *param_1 = *param_1 - param_2;
    param_1[1] = param_2 + uVar1;
    return uVar1;
  }
  return 0;
}



// ==================================================
// Function: FUN_00414910
// ==================================================

undefined8 FUN_00414910(undefined8 param_1,undefined8 *param_2,long *param_3)

{
  if (param_2[1] != 0) {
    *param_3 = param_2[1];
    param_2[1] = 0;
    return *param_2;
  }
  return 0;
}



// ==================================================
// Function: FUN_00414940
// ==================================================

undefined8 FUN_00414940(undefined8 param_1,undefined4 param_2,int param_3)

{
  int iVar1;
  
  if (param_3 == 0) {
    return 0;
  }
  iVar1 = FUN_004025c0(param_1,0xffffffff);
  if (iVar1 == 5) {
    FUN_00402ab0(param_1);
    while (iVar1 = FUN_00403b30(param_1,0xfffffffe), iVar1 != 0) {
      iVar1 = FUN_004025c0(param_1,0xfffffffe);
      if (iVar1 == 4) {
        iVar1 = FUN_00402670(param_1,param_2,0xffffffff);
        if (iVar1 != 0) {
          FUN_00402310(param_1,0xfffffffe);
          return 1;
        }
        iVar1 = FUN_00414940(param_1,param_2,param_3 + -1);
        if (iVar1 != 0) {
          FUN_00402c10(param_1,&DAT_004247c7);
          FUN_00402520(param_1,0xffffffff,0xfffffffd);
          FUN_00402310(param_1,0xfffffffe);
          FUN_00403ba0(param_1,3);
          return 1;
        }
      }
      FUN_00402310(param_1,0xfffffffe);
    }
  }
  return 0;
}



// ==================================================
// Function: FUN_00414a40
// ==================================================

undefined8 FUN_00414a40(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  int __errnum;
  int *piVar1;
  long lVar2;
  char *pcVar3;
  
  piVar1 = __errno_location();
  __errnum = *piVar1;
  lVar2 = FUN_004028b0(param_1,param_3,0);
  if (__errnum == 0) {
    FUN_00402ce0(param_1,"cannot %s %s",param_2,lVar2 + 1);
  }
  else {
    pcVar3 = strerror(__errnum);
    FUN_00402ce0(param_1,"cannot %s %s: %s",param_2,lVar2 + 1,pcVar3);
  }
  FUN_00402410(param_1,param_3,0xffffffff);
  FUN_00402310(param_1,0xfffffffe);
  return 6;
}



// ==================================================
// Function: FUN_00414ae0
// ==================================================

long FUN_00414ae0(undefined8 param_1,undefined8 param_2,long param_3)

{
  long *plVar1;
  code *pcVar2;
  long lVar3;
  undefined8 local_30 [2];
  
  plVar1 = (long *)FUN_004029d0();
  if (plVar1[1] == param_3) {
    return *plVar1;
  }
  pcVar2 = (code *)FUN_00403c30(param_1,local_30);
  lVar3 = (*pcVar2)(local_30[0],*plVar1,plVar1[1],param_3);
  if ((lVar3 == 0) && (param_3 != 0)) {
    FUN_00402c10(param_1,"not enough memory");
    FUN_00403b00(param_1);
  }
  *plVar1 = lVar3;
  plVar1[1] = param_3;
  return lVar3;
}



// ==================================================
// Function: FUN_00414b70
// ==================================================

undefined8 FUN_00414b70(undefined8 param_1)

{
  FUN_00414ae0(param_1,1,0);
  return 0;
}



// ==================================================
// Function: FUN_00414b90
// ==================================================

uint * FUN_00414b90(undefined8 param_1,uint *param_2,ulong *param_3)

{
  int iVar1;
  size_t sVar2;
  uint *puVar3;
  
  if (*param_2 == 0) {
    puVar3 = (uint *)0x0;
    iVar1 = feof(*(FILE **)(param_2 + 2));
    if (iVar1 == 0) {
      sVar2 = fread(param_2 + 4,1,0x2000,*(FILE **)(param_2 + 2));
      *param_3 = sVar2;
      return param_2 + 4;
    }
  }
  else {
    *param_3 = (ulong)*param_2;
    puVar3 = param_2 + 4;
    *param_2 = 0;
  }
  return puVar3;
}



// ==================================================
// Function: FUN_00414bf0
// ==================================================

void * FUN_00414bf0(undefined8 param_1,void *param_2,undefined8 param_3,size_t param_4)

{
  void *pvVar1;
  
  if (param_4 != 0) {
    pvVar1 = realloc(param_2,param_4);
    return pvVar1;
  }
  free(param_2);
  return (void *)0x0;
}



// ==================================================
// Function: FUN_00414c10
// ==================================================

void FUN_00414c10(void)

{
  undefined1 *puVar1;
  undefined1 local_18 [12];
  undefined1 auStack_c [12];
  
  puVar1 = local_18;
  time((time_t *)0x0);
  do {
    puVar1 = puVar1 + 4;
  } while (auStack_c != puVar1);
  return;
}



// ==================================================
// Function: FUN_00414c50
// ==================================================

undefined4 FUN_00414c50(undefined8 param_1,char *param_2,int param_3)

{
  long lVar1;
  byte *pbVar2;
  byte *pbVar3;
  bool bVar4;
  bool bVar5;
  bool bVar6;
  
  if ((param_3 != 0) || (*param_2 != '@')) {
    return 0;
  }
  bVar4 = &stack0x00000000 < (undefined1 *)0x18;
  bVar6 = &stack0x00000000 == (undefined1 *)0x18;
  lVar1 = 4;
  pbVar2 = (byte *)(param_2 + 1);
  pbVar3 = &DAT_0042422e;
  do {
    if (lVar1 == 0) break;
    lVar1 = lVar1 + -1;
    bVar4 = *pbVar2 < *pbVar3;
    bVar6 = *pbVar2 == *pbVar3;
    pbVar2 = pbVar2 + 1;
    pbVar3 = pbVar3 + 1;
  } while (bVar6);
  bVar5 = false;
  if ((!bVar4 && !bVar6) == bVar4) {
    FUN_00403c50(param_1,thunk_FUN_00414c50,param_1);
  }
  else {
    lVar1 = 3;
    bVar4 = false;
    pbVar2 = (byte *)(param_2 + 1);
    pbVar3 = (byte *)0x42381f;
    do {
      if (lVar1 == 0) break;
      lVar1 = lVar1 + -1;
      bVar5 = *pbVar2 < *pbVar3;
      bVar4 = *pbVar2 == *pbVar3;
      pbVar2 = pbVar2 + 1;
      pbVar3 = pbVar3 + 1;
    } while (bVar4);
    if ((!bVar5 && !bVar4) == bVar5) {
      FUN_00403c50(param_1,FUN_00414e80,param_1);
    }
  }
  return 1;
}



// ==================================================
// Function: FUN_00414d00
// ==================================================

undefined8 FUN_00414d00(undefined8 param_1)

{
  int iVar1;
  char *pcVar2;
  
  iVar1 = FUN_004025c0(param_1,0xffffffff);
  pcVar2 = "error object is not a string";
  if (iVar1 == 4) {
    pcVar2 = (char *)FUN_004028b0(param_1,0xffffffff,0);
  }
  fprintf(stderr,"PANIC: unprotected error in call to Lua API (%s)\n",pcVar2);
  fflush(stderr);
  return 0;
}



// ==================================================
// Function: FUN_00414d60
// ==================================================

undefined8 FUN_00414d60(FILE *param_1,int *param_2)

{
  int iVar1;
  
  iVar1 = getc(param_1);
  if (iVar1 != 0xef) {
LAB_00414d7a:
    *param_2 = iVar1;
    if (iVar1 != 0x23) {
      return 0;
    }
    do {
      iVar1 = getc(param_1);
      if (iVar1 == -1) break;
    } while (iVar1 != 10);
    iVar1 = getc(param_1);
    *param_2 = iVar1;
    return 1;
  }
  iVar1 = getc(param_1);
  if (iVar1 == 0xbb) {
    iVar1 = getc(param_1);
    if (iVar1 == 0xbf) {
      iVar1 = getc(param_1);
      goto LAB_00414d7a;
    }
  }
  *param_2 = 0xef;
  return 0;
}



// ==================================================
// Function: FUN_00414e00
// ==================================================

void FUN_00414e00(undefined8 param_1,char *param_2,int param_3)

{
  fputs(param_2,stderr);
  fflush(stderr);
  if (param_3 != 0) {
    FUN_00403c50(param_1,FUN_00414e00,param_1);
    return;
  }
  fputc(10,stderr);
  fflush(stderr);
  FUN_00403c50(param_1,FUN_00414e80,param_1);
  return;
}



// ==================================================
// Function: FUN_00414e80
// ==================================================

void FUN_00414e80(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  int iVar1;
  
  iVar1 = FUN_00414c50();
  if (iVar1 != 0) {
    return;
  }
  fwrite("Lua warning: ",1,0xd,stderr);
  fflush(stderr);
  FUN_00414e00(param_1,param_2,param_3);
  return;
}



// ==================================================
// Function: FUN_00414ee0
// ==================================================

void FUN_00414ee0(undefined8 param_1,long *param_2,uint param_3)

{
  uint uVar1;
  long lVar2;
  
  lVar2 = *param_2;
  while (lVar2 != 0) {
    lVar2 = param_2[1];
    if (lVar2 == 0) {
      FUN_00402e80(param_1,0);
    }
    else {
      uVar1 = 0;
      if (0 < (int)param_3) {
        do {
          uVar1 = uVar1 + 1;
          FUN_00402590(param_1,-param_3);
        } while (param_3 != uVar1);
        lVar2 = param_2[1];
      }
      FUN_00402dc0(param_1,lVar2,param_3);
    }
    lVar2 = *param_2;
    param_2 = param_2 + 2;
    FUN_004032b0(param_1,-2 - param_3,lVar2);
    lVar2 = *param_2;
  }
  FUN_00402310(param_1,~param_3);
  return;
}



// ==================================================
// Function: FUN_00414f90
// ==================================================

void FUN_00414f90(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined1 auStack_98 [48];
  int local_68;
  undefined1 local_4c [68];
  
  iVar1 = FUN_004048e0(param_1,param_2,auStack_98);
  if (iVar1 != 0) {
    FUN_00404af0(param_1,&DAT_00424278,auStack_98);
    if (0 < local_68) {
      FUN_00402ce0(param_1,"%s:%d: ",local_4c);
      return;
    }
  }
  FUN_00402ce0(param_1,&DAT_004258ec);
  return;
}



// ==================================================
// Function: FUN_00415000
// ==================================================

void FUN_00415000(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined1 *local_d8;
  undefined1 *local_d0;
  undefined1 local_c8 [16];
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  
  if (in_AL != '\0') {
    local_98 = param_1;
    local_88 = param_2;
    local_78 = param_3;
    local_68 = param_4;
    local_58 = param_5;
    local_48 = param_6;
    local_38 = param_7;
    local_28 = param_8;
  }
  local_d8 = &stack0x00000008;
  local_e0 = 0x10;
  local_d0 = local_c8;
  local_dc = 0x30;
  local_b8 = param_11;
  local_b0 = param_12;
  local_a8 = param_13;
  local_a0 = param_14;
  FUN_00414f90(param_9,1);
  FUN_00402ca0(param_9,param_10,&local_e0);
  FUN_00403ba0(param_9,2);
  FUN_00403b00(param_9);
  return;
}



// ==================================================
// Function: FUN_004150d0
// ==================================================

undefined8 FUN_004150d0(undefined8 param_1,int param_2,long param_3)

{
  int __errnum;
  int *piVar1;
  char *pcVar2;
  
  if (param_2 != 0) {
    FUN_00402e80(param_1,1);
    return 1;
  }
  piVar1 = __errno_location();
  __errnum = *piVar1;
  FUN_00402ab0(param_1);
  pcVar2 = "(no extra info)";
  if (__errnum != 0) {
    pcVar2 = strerror(__errnum);
  }
  if (param_3 == 0) {
    FUN_00402c10(param_1,pcVar2);
  }
  else {
    FUN_00402ce0(param_1,"%s: %s",param_3);
  }
  FUN_00402af0(param_1,(long)__errnum);
  return 3;
}



// ==================================================
// Function: FUN_00415160
// ==================================================

undefined8 FUN_00415160(undefined8 param_1,uint param_2)

{
  char cVar1;
  int *piVar2;
  undefined8 uVar3;
  uint uVar4;
  long lVar5;
  char *pcVar6;
  
  if (param_2 == 0) {
LAB_004151f0:
    lVar5 = 0;
    pcVar6 = "exit";
    FUN_00402e80(param_1,1);
  }
  else {
    piVar2 = __errno_location();
    if (*piVar2 != 0) {
      uVar3 = FUN_004150d0(param_1,0,0);
      return uVar3;
    }
    uVar4 = param_2 & 0x7f;
    if (uVar4 == 0) {
      uVar4 = param_2 >> 8 & 0xff;
      if (uVar4 == 0) goto LAB_004151f0;
      pcVar6 = "exit";
    }
    else {
      cVar1 = (char)((char)uVar4 + '\x01') >> 1;
      if (cVar1 < '\x01') {
        uVar4 = param_2;
      }
      pcVar6 = "signal";
      if (cVar1 < '\x01') {
        pcVar6 = "exit";
      }
    }
    lVar5 = (long)(int)uVar4;
    FUN_00402ab0(param_1);
  }
  FUN_00402c10(param_1,pcVar6);
  FUN_00402af0(param_1,lVar5);
  return 3;
}



// ==================================================
// Function: FUN_00415210
// ==================================================

bool FUN_00415210(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  
  iVar1 = FUN_00402f60(param_1,0xbffffc19,param_2);
  if (iVar1 == 0) {
    FUN_00402310(param_1,0xfffffffe);
    FUN_00403130(param_1,0,2);
    FUN_00402c10(param_1,param_2);
    FUN_004032b0(param_1,0xfffffffe,"__name");
    FUN_00402590(param_1,0xffffffff);
    FUN_004032b0(param_1,0xbffffc19,param_2);
  }
  return iVar1 == 0;
}



// ==================================================
// Function: FUN_004152a0
// ==================================================

void FUN_004152a0(undefined8 param_1,undefined8 param_2)

{
  FUN_00402f60(param_1,0xbffffc19,param_2);
  FUN_00403490(param_1,0xfffffffe);
  return;
}



// ==================================================
// Function: FUN_004152c0
// ==================================================

long FUN_004152c0(undefined8 param_1,undefined4 param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  
  lVar2 = FUN_004029d0();
  if (lVar2 != 0) {
    iVar1 = FUN_004031a0(param_1,param_2);
    if (iVar1 != 0) {
      FUN_00402f60(param_1,0xbffffc19,param_3);
      iVar1 = FUN_00402670(param_1,0xffffffff,0xfffffffe);
      if (iVar1 == 0) {
        lVar2 = 0;
      }
      FUN_00402310(param_1,0xfffffffd);
      return lVar2;
    }
  }
  return 0;
}



// ==================================================
// Function: FUN_00415350
// ==================================================

void FUN_00415350(undefined8 param_1,undefined8 param_2,long param_3)

{
  int iVar1;
  
  iVar1 = FUN_004021c0();
  if (iVar1 != 0) {
    return;
  }
  if (param_3 != 0) {
    FUN_00415000(param_1,"stack overflow (%s)",param_3);
    return;
  }
  FUN_00415000(param_1,"stack overflow");
  return;
}



// ==================================================
// Function: FUN_004153b0
// ==================================================

undefined4 FUN_004153b0(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  int iVar2;
  byte *pbVar3;
  long lVar4;
  int iVar5;
  byte *pbVar6;
  byte *pbVar7;
  undefined1 uVar8;
  undefined1 uVar9;
  byte bVar10;
  
  bVar10 = 0;
  iVar1 = FUN_004022f0();
  FUN_00404af0(param_1,&DAT_00425680,param_2);
  FUN_00402f60(param_1,0xbffffc19,"_LOADED");
  iVar5 = iVar1 + 1;
  FUN_00415350(param_1,6,"not enough stack");
  iVar2 = FUN_00414940(param_1,iVar5,2);
  if (iVar2 == 0) {
    FUN_00402310(param_1,iVar1);
    return 0;
  }
  uVar8 = 0;
  uVar9 = 1;
  pbVar3 = (byte *)FUN_004028b0(param_1,0xffffffff);
  lVar4 = 3;
  pbVar6 = pbVar3;
  pbVar7 = &DAT_004242cc;
  do {
    if (lVar4 == 0) break;
    lVar4 = lVar4 + -1;
    uVar8 = *pbVar6 < *pbVar7;
    uVar9 = *pbVar6 == *pbVar7;
    pbVar6 = pbVar6 + (ulong)bVar10 * -2 + 1;
    pbVar7 = pbVar7 + (ulong)bVar10 * -2 + 1;
  } while ((bool)uVar9);
  if ((!(bool)uVar8 && !(bool)uVar9) == (bool)uVar8) {
    FUN_00402c10(param_1,pbVar3 + 3);
    FUN_00402410(param_1,0xfffffffe,0xffffffff);
    FUN_00402310(param_1,0xfffffffe);
  }
  FUN_00402520(param_1,0xffffffff,iVar5);
  FUN_00402310(param_1,iVar5);
  return 1;
}



// ==================================================
// Function: FUN_004154c0
// ==================================================

void FUN_004154c0(undefined8 param_1,uint param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  byte *pbVar3;
  char *pcVar4;
  bool bVar5;
  bool bVar6;
  byte bVar7;
  undefined1 auStack_b8 [8];
  undefined1 *local_b0;
  byte *local_a8;
  byte local_79;
  
  bVar7 = 0;
  iVar1 = FUN_004048e0(param_1,0,auStack_b8);
  if (iVar1 == 0) {
    FUN_00415000(param_1,"bad argument #%d (%s)",param_2,param_3);
    return;
  }
  FUN_00404af0(param_1,"nt",auStack_b8);
  if ((int)(uint)local_79 < (int)param_2) {
    lVar2 = 7;
    bVar5 = param_2 < local_79;
    param_2 = param_2 - local_79;
    bVar6 = param_2 == 0;
    pcVar4 = "argument";
    pbVar3 = (byte *)0x422224;
    do {
      if (lVar2 == 0) break;
      lVar2 = lVar2 + -1;
      bVar5 = *local_a8 < *pbVar3;
      bVar6 = *local_a8 == *pbVar3;
      local_a8 = local_a8 + (ulong)bVar7 * -2 + 1;
      pbVar3 = pbVar3 + (ulong)bVar7 * -2 + 1;
    } while (bVar6);
    if (((!bVar5 && !bVar6) == bVar5) && (param_2 = param_2 - 1, param_2 == 0)) {
      FUN_00415000(param_1,"calling \'%s\' on bad self (%s)",local_b0,param_3);
      return;
    }
  }
  else {
    pcVar4 = "extra argument";
  }
  if (local_b0 == (undefined1 *)0x0) {
    iVar1 = FUN_004153b0(param_1,auStack_b8);
    local_b0 = &DAT_00422417;
    if (iVar1 != 0) {
      local_b0 = (undefined1 *)FUN_004028b0(param_1,0xffffffff,0);
    }
  }
  FUN_00415000(param_1,"bad %s #%d to \'%s\' (%s)",pcVar4,param_2,local_b0,param_3);
  return;
}



// ==================================================
// Function: FUN_004155f0
// ==================================================

long FUN_004155f0(long *param_1,ulong param_2,undefined4 param_3)

{
  long lVar1;
  int iVar2;
  ulong uVar3;
  void *pvVar4;
  undefined8 *puVar5;
  
  lVar1 = param_1[3];
  uVar3 = param_1[1];
  if (param_2 < 0x7fffffffffffffffU - param_1[2]) {
    param_2 = param_1[2] + 1 + param_2;
    if (uVar3 < 0x5555555555555555) {
      uVar3 = (uVar3 >> 1) + uVar3;
    }
    if (param_2 < uVar3) {
      param_2 = uVar3;
    }
  }
  else {
    iVar2 = FUN_00415000(lVar1,"resulting string too large");
    param_2 = (ulong)iVar2;
  }
  if ((long *)*param_1 == param_1 + 4) {
    FUN_00402410(lVar1,param_3,0xffffffff);
    FUN_00402310(lVar1,0xfffffffe);
    puVar5 = (undefined8 *)FUN_00403c80(lVar1,0x10,0);
    *puVar5 = 0;
    puVar5[1] = 0;
    iVar2 = FUN_00415210(lVar1,"_UBOX*");
    if (iVar2 != 0) {
      FUN_00415350(lVar1,0,"too many upvalues");
      FUN_00414ee0(lVar1,&PTR_DAT_00424560,0);
    }
    FUN_00403490(lVar1,0xfffffffe);
    FUN_00402410(lVar1,param_3,1);
    FUN_00403b60(lVar1,param_3);
    pvVar4 = (void *)FUN_00414ae0(lVar1,param_3,param_2);
    pvVar4 = memcpy(pvVar4,(void *)*param_1,param_1[2]);
  }
  else {
    pvVar4 = (void *)FUN_00414ae0(lVar1,param_3,param_2);
  }
  param_1[1] = param_2;
  *param_1 = (long)pvVar4;
  return param_1[2] + (long)pvVar4;
}



// ==================================================
// Function: FUN_00415770
// ==================================================

void FUN_00415770(long *param_1,void *param_2,ulong param_3)

{
  void *__dest;
  
  if ((ulong)(param_1[1] - param_1[2]) < param_3) {
    __dest = (void *)FUN_004155f0(param_1,param_3,0xffffffff);
  }
  else {
    __dest = (void *)(param_1[2] + *param_1);
  }
  memcpy(__dest,param_2,param_3);
  param_1[2] = param_1[2] + param_3;
  return;
}



// ==================================================
// Function: FUN_004157c0
// ==================================================

void FUN_004157c0(undefined8 param_1,undefined4 param_2)

{
  int iVar1;
  
  iVar1 = FUN_004025c0();
  if (iVar1 != -1) {
    return;
  }
  FUN_004154c0(param_1,param_2,"value expected");
  return;
}



// ==================================================
// Function: FUN_00415800
// ==================================================

long FUN_00415800(long *param_1,ulong param_2)

{
  long lVar1;
  
  if (param_2 <= (ulong)(param_1[1] - param_1[2])) {
    return param_1[2] + *param_1;
  }
  lVar1 = FUN_004155f0(param_1,param_2,0xffffffff);
  return lVar1;
}



// ==================================================
// Function: FUN_00415830
// ==================================================

void FUN_00415830(undefined8 param_1,undefined8 param_2,long param_3)

{
  if (param_3 != 0) {
    FUN_00415770();
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00415850
// ==================================================

void FUN_00415850(undefined8 param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  if (sVar1 != 0) {
    FUN_00415770(param_1,param_2,sVar1);
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00415890
// ==================================================

void FUN_00415890(long *param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  undefined8 uVar5;
  undefined8 local_30 [2];
  
  lVar1 = param_1[3];
  if ((long *)*param_1 == param_1 + 4) {
    FUN_00402b10(lVar1,(long *)*param_1,param_1[2]);
  }
  else {
    plVar4 = (long *)FUN_004029d0(lVar1,0xffffffff);
    uVar5 = FUN_00403c30(lVar1,local_30);
    lVar2 = param_1[2];
    FUN_00414ae0(lVar1,0xffffffff,lVar2 + 1);
    lVar3 = *plVar4;
    *(undefined1 *)(lVar3 + lVar2) = 0;
    plVar4[1] = 0;
    *plVar4 = 0;
    FUN_00402ba0(lVar1,lVar3,lVar2,uVar5,local_30[0]);
    FUN_004023d0(lVar1,0xfffffffe);
    FUN_004038a0(lVar1,5,lVar2);
  }
  FUN_00402410(lVar1,0xfffffffe,0xffffffff);
  FUN_00402310(lVar1,0xfffffffe);
  return;
}



// ==================================================
// Function: FUN_00415970
// ==================================================

void FUN_00415970(long param_1,long param_2)

{
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + param_2;
  FUN_00415890();
  return;
}



// ==================================================
// Function: FUN_00415980
// ==================================================

void FUN_00415980(long *param_1)

{
  long lVar1;
  void *__src;
  void *__dest;
  ulong local_20;
  
  lVar1 = param_1[3];
  __src = (void *)FUN_004028b0(lVar1,0xffffffff,&local_20);
  if ((ulong)(param_1[1] - param_1[2]) < local_20) {
    __dest = (void *)FUN_004155f0(param_1,local_20,0xfffffffe);
  }
  else {
    __dest = (void *)(param_1[2] + *param_1);
  }
  memcpy(__dest,__src,local_20);
  param_1[2] = param_1[2] + local_20;
  FUN_00402310(lVar1,0xfffffffe);
  return;
}



// ==================================================
// Function: FUN_00415a10
// ==================================================

void FUN_00415a10(undefined8 param_1,undefined8 param_2,long param_3,int param_4)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  int iVar4;
  int iVar5;
  undefined1 local_4e8 [8];
  undefined8 local_4e0;
  char *local_4d8;
  char *local_4d0;
  int local_4b8;
  undefined4 local_4b4;
  char local_4a8;
  undefined1 local_49c [68];
  undefined1 *local_458;
  long local_450;
  long local_448;
  undefined8 local_440;
  undefined1 local_438 [1032];
  
  iVar1 = 1;
  iVar2 = 1;
  while (iVar4 = iVar1, iVar1 = FUN_004048e0(param_2,iVar4,&local_458), iVar1 != 0) {
    iVar1 = iVar4 * 2;
    iVar2 = iVar4;
  }
  if (iVar2 < iVar4) {
    do {
      while( true ) {
        iVar5 = iVar2 + iVar4 >> 1;
        iVar1 = FUN_004048e0(param_2,iVar5,&local_458);
        if (iVar1 != 0) break;
        iVar4 = iVar5;
        if (iVar5 <= iVar2) goto LAB_00415a98;
      }
      iVar2 = iVar5 + 1;
    } while (iVar2 < iVar4);
  }
LAB_00415a98:
  local_458 = local_438;
  iVar1 = 10;
  if ((iVar4 + -1) - param_4 < 0x16) {
    iVar1 = -1;
  }
  local_448 = 0;
  local_450 = 0x400;
  local_440 = param_1;
  FUN_00402ea0(param_1,&local_458);
  if (param_3 != 0) {
    FUN_00415850(&local_458,param_3);
    if (local_448 == local_450) {
      FUN_004155f0(&local_458,1,0xffffffff);
    }
    local_458[local_448] = 10;
    local_448 = local_448 + 1;
  }
  FUN_00415850(&local_458,"stack traceback:");
  while( true ) {
    iVar5 = param_4 + 1;
    iVar2 = FUN_004048e0(param_2,param_4,local_4e8);
    if (iVar2 == 0) break;
    iVar2 = iVar1 + -1;
    if (iVar1 == 0) {
      iVar2 = ((iVar4 + -1) - iVar5) + -10;
      FUN_00402ce0(param_1,"\n\t...\t(skipping %d levels)",iVar2);
      FUN_00415980(&local_458);
      iVar1 = -1;
      param_4 = iVar2 + iVar5;
    }
    else {
      FUN_00404af0(param_2,&DAT_0042439a,local_4e8);
      if (local_4b8 < 1) {
        FUN_00402ce0(param_1,"\n\t%s: in ",local_49c);
      }
      else {
        FUN_00402ce0(param_1,"\n\t%s:%d: in ",local_49c);
      }
      FUN_00415980(&local_458);
      if (*local_4d8 == '\0') {
        if (*local_4d0 == 'm') {
          FUN_00402c10(param_1,"main chunk");
        }
        else {
          iVar1 = FUN_004153b0(param_1,local_4e8);
          if (iVar1 == 0) {
            if (*local_4d0 == 'C') {
              FUN_00402c10(param_1,&DAT_00422417);
            }
            else {
              FUN_00402ce0(param_1,"function <%s:%d>",local_49c,local_4b4);
            }
          }
          else {
            uVar3 = FUN_004028b0(param_1,0xffffffff,0);
            FUN_00402ce0(param_1,"function \'%s\'",uVar3);
            FUN_00402410(param_1,0xfffffffe,0xffffffff);
            FUN_00402310(param_1,0xfffffffe);
          }
        }
      }
      else {
        FUN_00402ce0(param_1,"%s \'%s\'",local_4d8,local_4e0);
      }
      FUN_00415980(&local_458);
      iVar1 = iVar2;
      param_4 = iVar5;
      if (local_4a8 != '\0') {
        FUN_00415850(&local_458,"\n\t(...tail calls...)");
      }
    }
  }
  FUN_00415890(&local_458);
  return;
}



// ==================================================
// Function: FUN_00415d70
// ==================================================

void FUN_00415d70(long param_1,long *param_2)

{
  param_2[3] = param_1;
  *param_2 = (long)(param_2 + 4);
  param_2[2] = 0;
  param_2[1] = 0x400;
  FUN_00402ea0();
  return;
}



// ==================================================
// Function: FUN_00415d90
// ==================================================

long FUN_00415d90(long param_1,long *param_2,ulong param_3)

{
  long lVar1;
  
  *param_2 = (long)(param_2 + 4);
  param_2[3] = param_1;
  param_2[2] = 0;
  param_2[1] = 0x400;
  FUN_00402ea0();
  if (param_3 <= (ulong)(param_2[1] - param_2[2])) {
    return param_2[2] + *param_2;
  }
  lVar1 = FUN_004155f0(param_2,param_3,0xffffffff);
  return lVar1;
}



// ==================================================
// Function: FUN_00415e00
// ==================================================

int FUN_00415e00(undefined8 param_1,undefined4 param_2)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  
  iVar1 = FUN_004025c0(param_1,0xffffffff);
  if (iVar1 == 0) {
    FUN_00402310(param_1,0xfffffffe);
    return -1;
  }
  uVar2 = FUN_004022c0(param_1,param_2);
  iVar1 = FUN_00403090(param_1,uVar2,1);
  if (iVar1 == 3) {
    iVar1 = FUN_00402840(param_1,0xffffffff,0);
    FUN_00402310(param_1,0xfffffffe);
    if (iVar1 != 0) {
      lVar3 = (long)iVar1;
      FUN_00403090(param_1,uVar2,lVar3);
      FUN_00403420(param_1,uVar2,1);
      goto LAB_00415e78;
    }
  }
  else {
    FUN_00402af0(param_1,0);
    FUN_00403420(param_1,uVar2,1);
    FUN_00402310(param_1,0xfffffffe);
  }
  iVar1 = FUN_00402970(param_1,uVar2);
  iVar1 = iVar1 + 1;
  lVar3 = (long)iVar1;
LAB_00415e78:
  FUN_00403420(param_1,uVar2,lVar3);
  return iVar1;
}



// ==================================================
// Function: FUN_00415f00
// ==================================================

undefined4 FUN_00415f00(undefined8 param_1,char *param_2,undefined8 param_3)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  int *piVar4;
  ulong uVar5;
  undefined8 uVar6;
  undefined1 uVar7;
  int local_204c;
  uint local_2048 [2];
  FILE *local_2040;
  undefined1 auStack_2038 [8200];
  
  iVar1 = FUN_004022f0();
  iVar1 = iVar1 + 1;
  piVar4 = __errno_location();
  if (param_2 == (char *)0x0) {
    FUN_00402c10(param_1,&DAT_004243fd);
    local_2040 = stdin;
  }
  else {
    FUN_00402ce0(param_1,&DAT_00424404,param_2);
    *piVar4 = 0;
    local_2040 = fopen64(param_2,"r");
    if (local_2040 == (FILE *)0x0) {
      uVar3 = FUN_00414a40(param_1,"open",iVar1);
      return uVar3;
    }
  }
  local_2048[0] = 0;
  iVar2 = FUN_00414d60(local_2040,&local_204c);
  if (iVar2 == 0) {
    if (local_204c == 0x1b) goto LAB_00416055;
LAB_00415f93:
    if (local_204c != -1) goto LAB_00415f98;
LAB_00415fa8:
    uVar6 = FUN_004028b0(param_1,0xffffffff,0);
    uVar3 = FUN_004037d0(param_1,FUN_00414b90,local_2048,uVar6,param_3);
    iVar2 = ferror(local_2040);
    *piVar4 = 0;
    if (param_2 == (char *)0x0) goto LAB_00415ff6;
  }
  else {
    uVar5 = (ulong)local_2048[0];
    local_2048[0] = local_2048[0] + 1;
    auStack_2038[uVar5] = 10;
    if (local_204c != 0x1b) goto LAB_00415f93;
LAB_00416055:
    local_2048[0] = 0;
    if (param_2 == (char *)0x0) {
      uVar7 = 0x1b;
      local_2048[0] = 1;
      uVar5 = 0;
LAB_00415f9f:
      auStack_2038[uVar5] = uVar7;
      goto LAB_00415fa8;
    }
    *piVar4 = 0;
    local_2040 = freopen64(param_2,"rb",local_2040);
    if (local_2040 == (FILE *)0x0) {
      uVar3 = FUN_00414a40(param_1,"reopen",iVar1);
      return uVar3;
    }
    FUN_00414d60(local_2040,&local_204c);
    if (local_204c != -1) {
LAB_00415f98:
      uVar7 = (undefined1)local_204c;
      uVar5 = (ulong)local_2048[0];
      local_2048[0] = local_2048[0] + 1;
      goto LAB_00415f9f;
    }
    uVar6 = FUN_004028b0(param_1,0xffffffff,0);
    uVar3 = FUN_004037d0(param_1,FUN_00414b90,local_2048,uVar6,param_3);
    iVar2 = ferror(local_2040);
    *piVar4 = 0;
  }
  fclose(local_2040);
LAB_00415ff6:
  if (iVar2 == 0) {
    FUN_00402410(param_1,iVar1,0xffffffff);
    FUN_00402310(param_1,0xfffffffe);
  }
  else {
    FUN_00402310(param_1,iVar1);
    uVar3 = FUN_00414a40(param_1,"read",iVar1);
  }
  return uVar3;
}



// ==================================================
// Function: FUN_00416190
// ==================================================

void FUN_00416190(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 local_18;
  undefined8 local_10;
  
  local_18 = param_2;
  local_10 = param_3;
  FUN_004037d0(param_1,FUN_00414910,&local_18);
  return;
}



// ==================================================
// Function: FUN_004161b0
// ==================================================

ulong FUN_004161b0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  uint uVar1;
  ulong uVar2;
  
  uVar2 = FUN_004031a0();
  if ((int)uVar2 == 0) {
    return uVar2;
  }
  FUN_00402c10(param_1,param_3);
  uVar1 = FUN_00403050(param_1,0xfffffffe);
  if (uVar1 == 0) {
    FUN_00402310(param_1,0xfffffffd);
    return 0;
  }
  FUN_00402410(param_1,0xfffffffe,0xffffffff);
  FUN_00402310(param_1,0xfffffffe);
  return (ulong)uVar1;
}



// ==================================================
// Function: FUN_00416240
// ==================================================

void FUN_00416240(undefined8 param_1,ulong param_2,undefined8 param_3)

{
  int iVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  char *pcVar4;
  undefined8 extraout_RDX;
  
  iVar1 = FUN_004161b0(param_1,param_2,"__name");
  if (iVar1 == 4) {
    pcVar4 = (char *)FUN_004028b0(param_1,0xffffffff,0);
  }
  else {
    iVar1 = FUN_004025c0(param_1,param_2 & 0xffffffff);
    pcVar4 = "light userdata";
    if (iVar1 != 2) {
      uVar2 = FUN_004025c0(param_1,param_2 & 0xffffffff,extraout_RDX,"light userdata");
      pcVar4 = (char *)FUN_004025e0(param_1,uVar2);
    }
  }
  uVar3 = FUN_00402ce0(param_1,"%s expected, got %s",param_3,pcVar4);
  FUN_004154c0(param_1,param_2 & 0xffffffff,uVar3);
  return;
}



// ==================================================
// Function: FUN_004162d0
// ==================================================

long FUN_004162d0(undefined8 param_1,undefined4 param_2,undefined8 param_3)

{
  long lVar1;
  
  lVar1 = FUN_004152c0();
  if (lVar1 == 0) {
    FUN_00416240(param_1,param_2,param_3);
  }
  return lVar1;
}



// ==================================================
// Function: FUN_00416310
// ==================================================

void FUN_00416310(undefined8 param_1,undefined4 param_2,int param_3)

{
  undefined8 uVar1;
  int iVar2;
  
  iVar2 = FUN_004025c0();
  if (iVar2 == param_3) {
    return;
  }
  uVar1 = FUN_004025e0(param_1,param_3);
  FUN_00416240(param_1,param_2,uVar1);
  return;
}



// ==================================================
// Function: FUN_00416350
// ==================================================

long FUN_00416350(undefined8 param_1,undefined4 param_2)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = FUN_004028b0();
  if (lVar1 == 0) {
    uVar2 = FUN_004025e0(param_1,4);
    FUN_00416240(param_1,param_2,uVar2);
  }
  return lVar1;
}



// ==================================================
// Function: FUN_00416390
// ==================================================

char * FUN_00416390(undefined8 param_1,undefined4 param_2,char *param_3,size_t *param_4)

{
  int iVar1;
  size_t sVar2;
  char *pcVar3;
  
  iVar1 = FUN_004025c0();
  if (iVar1 < 1) {
    if (param_4 != (size_t *)0x0) {
      sVar2 = 0;
      if (param_3 != (char *)0x0) {
        sVar2 = strlen(param_3);
      }
      *param_4 = sVar2;
    }
    return param_3;
  }
  pcVar3 = (char *)FUN_00416350(param_1,param_2,param_4);
  return pcVar3;
}



// ==================================================
// Function: FUN_004163f0
// ==================================================

ulong FUN_004163f0(undefined8 param_1,ulong param_2,long param_3,long *param_4)

{
  int iVar1;
  char *__s2;
  undefined8 uVar2;
  ulong uVar3;
  char *__s1;
  
  if (param_3 == 0) {
    __s2 = (char *)FUN_00416350(param_1,param_2,0);
  }
  else {
    __s2 = (char *)FUN_00416390();
  }
  __s1 = (char *)*param_4;
  if (__s1 != (char *)0x0) {
    uVar3 = 0;
    do {
      iVar1 = strcmp(__s1,__s2);
      if (iVar1 == 0) {
        return uVar3 & 0xffffffff;
      }
      uVar3 = uVar3 + 1;
      __s1 = (char *)param_4[uVar3];
    } while (__s1 != (char *)0x0);
  }
  uVar2 = FUN_00402ce0(param_1,"invalid option \'%s\'",__s2);
  uVar3 = FUN_004154c0(param_1,param_2 & 0xffffffff,uVar2);
  return uVar3;
}



// ==================================================
// Function: FUN_00416480
// ==================================================

undefined8 FUN_00416480(undefined8 param_1,ulong param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  int local_1c [3];
  
  uVar2 = FUN_004027f0(param_1,param_2,local_1c);
  if (local_1c[0] == 0) {
    uVar1 = FUN_004025e0(param_1,3);
    FUN_00416240(param_1,param_2 & 0xffffffff,uVar1);
  }
  return uVar2;
}



// ==================================================
// Function: FUN_004164d0
// ==================================================

void FUN_004164d0(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  int iVar1;
  
  iVar1 = FUN_004025c0();
  if (iVar1 < 1) {
    return;
  }
  FUN_00416480(param_1,param_2,param_3);
  return;
}



// ==================================================
// Function: FUN_00416510
// ==================================================

undefined8 FUN_00416510(undefined8 param_1,ulong param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int local_1c;
  
  uVar2 = FUN_00402840(param_1,param_2,&local_1c);
  if (local_1c == 0) {
    iVar1 = FUN_00402620(param_1,param_2 & 0xffffffff);
    if (iVar1 == 0) {
      uVar3 = FUN_004025e0(param_1,3);
      FUN_00416240(param_1,param_2 & 0xffffffff,uVar3);
    }
    else {
      FUN_004154c0(param_1,param_2 & 0xffffffff,"number has no integer representation");
    }
  }
  return uVar2;
}



// ==================================================
// Function: FUN_00416580
// ==================================================

undefined8 FUN_00416580(undefined8 param_1,undefined4 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004025c0();
  if (iVar1 < 1) {
    return param_3;
  }
  uVar2 = FUN_00416510(param_1,param_2);
  return uVar2;
}



// ==================================================
// Function: FUN_004165b0
// ==================================================

undefined8 FUN_004165b0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined4 uVar1;
  undefined8 uVar2;
  
  uVar1 = FUN_004022c0();
  uVar2 = FUN_004161b0(param_1,uVar1,param_3);
  if ((int)uVar2 != 0) {
    FUN_00402590(param_1,uVar1);
    FUN_00403620(param_1,1,1,0,0);
    uVar2 = 1;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_00416600
// ==================================================

undefined8 FUN_00416600(undefined8 param_1)

{
  undefined8 uVar1;
  int local_1c [3];
  
  FUN_00403c10();
  uVar1 = FUN_00402840(param_1,0xffffffff,local_1c);
  if (local_1c[0] == 0) {
    FUN_00415000(param_1,"object length is not an integer");
  }
  FUN_00402310(param_1,0xfffffffe);
  return uVar1;
}



// ==================================================
// Function: FUN_00416660
// ==================================================

void FUN_00416660(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined4 uVar1;
  int iVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  char *pcVar6;
  undefined1 auStack_68 [64];
  
  uVar1 = FUN_004022c0();
  iVar2 = FUN_004165b0(param_1,uVar1,"__tostring");
  if (iVar2 == 0) {
    iVar2 = FUN_004025c0(param_1,uVar1);
    if (iVar2 == 1) {
      iVar2 = FUN_00402890(param_1,uVar1);
      pcVar6 = "true";
      if (iVar2 == 0) {
        pcVar6 = "false";
      }
      FUN_00402c10(param_1,pcVar6);
    }
    else {
      if (iVar2 < 2) {
        if (iVar2 == 0) {
          FUN_00402c10(param_1,"nil");
          goto LAB_0041669d;
        }
      }
      else {
        if (iVar2 == 3) {
          FUN_00402790(param_1,uVar1,auStack_68);
          FUN_00402c10(param_1,auStack_68);
          goto LAB_0041669d;
        }
        if (iVar2 == 4) {
          FUN_00402590(param_1,uVar1);
          goto LAB_0041669d;
        }
      }
      iVar2 = FUN_004161b0(param_1,uVar1,"__name");
      if (iVar2 == 4) {
        uVar4 = FUN_004028b0(param_1,0xffffffff,0);
        uVar5 = FUN_00402a40(param_1,uVar1);
        FUN_00402ce0(param_1,"%s: %p",uVar4,uVar5);
      }
      else {
        uVar3 = FUN_004025c0(param_1,uVar1);
        uVar4 = FUN_004025e0(param_1,uVar3);
        uVar5 = FUN_00402a40(param_1,uVar1);
        FUN_00402ce0(param_1,"%s: %p",uVar4,uVar5);
        if (iVar2 == 0) goto LAB_0041669d;
      }
      FUN_00402410(param_1,0xfffffffe,0xffffffff);
      FUN_00402310(param_1,0xfffffffe);
    }
  }
  else {
    iVar2 = FUN_00402650(param_1,0xffffffff);
    if (iVar2 == 0) {
      FUN_00415000(param_1,"\'__tostring\' must return a string");
    }
  }
LAB_0041669d:
  FUN_004028b0(param_1,0xffffffff,param_3);
  return;
}



// ==================================================
// Function: FUN_00416830
// ==================================================

void FUN_00416830(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  FUN_00415350(param_1,param_3,"too many upvalues");
  FUN_00414ee0(param_1,param_2,param_3);
  return;
}



// ==================================================
// Function: FUN_00416860
// ==================================================

bool FUN_00416860(undefined8 param_1,undefined4 param_2,undefined8 param_3)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = FUN_00402f60();
  if (iVar1 != 5) {
    FUN_00402310(param_1,0xfffffffe);
    uVar2 = FUN_004022c0(param_1,param_2);
    FUN_00403130(param_1,0,0);
    FUN_00402590(param_1,0xffffffff);
    FUN_004032b0(param_1,uVar2,param_3);
  }
  return iVar1 == 5;
}



// ==================================================
// Function: FUN_004168d0
// ==================================================

void FUN_004168d0(undefined8 param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  int iVar1;
  
  FUN_00416860(param_1,0xbffffc19,"_LOADED");
  FUN_00402f60(param_1,0xffffffff,param_2);
  iVar1 = FUN_00402890(param_1,0xffffffff);
  if (iVar1 == 0) {
    FUN_00402310(param_1,0xfffffffe);
    FUN_00402dc0(param_1,param_3,0);
    FUN_00402c10(param_1,param_2);
    FUN_00403620(param_1,1,1,0,0);
    FUN_00402590(param_1,0xffffffff);
    FUN_004032b0(param_1,0xfffffffd,param_2);
  }
  FUN_00402410(param_1,0xfffffffe,0xffffffff);
  FUN_00402310(param_1,0xfffffffe);
  if (param_4 == 0) {
    return;
  }
  FUN_00402590(param_1,0xffffffff);
  FUN_00403270(param_1,param_2);
  return;
}



// ==================================================
// Function: FUN_004169e0
// ==================================================

void FUN_004169e0(undefined8 param_1,char *param_2,char *param_3,undefined8 param_4)

{
  size_t sVar1;
  char *pcVar2;
  
  sVar1 = strlen(param_3);
  while( true ) {
    pcVar2 = strstr(param_2,param_3);
    if (pcVar2 == (char *)0x0) break;
    if (pcVar2 != param_2) {
      FUN_00415770(param_1,param_2);
    }
    param_2 = pcVar2 + sVar1;
    FUN_00415850(param_1,param_4);
  }
  FUN_00415850(param_1,param_2);
  return;
}



// ==================================================
// Function: FUN_00416a60
// ==================================================

void FUN_00416a60(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 *local_448;
  undefined8 local_440;
  undefined8 local_438;
  undefined8 local_430;
  undefined1 local_428 [1032];
  
  local_448 = local_428;
  local_438 = 0;
  local_440 = 0x400;
  local_430 = param_1;
  FUN_00402ea0(param_1,&local_448);
  FUN_004169e0(&local_448,param_2,param_3,param_4);
  FUN_00415890(&local_448);
  FUN_004028b0(param_1,0xffffffff,0);
  return;
}



// ==================================================
// Function: FUN_00416af0
// ==================================================

long FUN_00416af0(void)

{
  undefined4 uVar1;
  long lVar2;
  
  uVar1 = FUN_00414c10();
  lVar2 = FUN_0040b9b0(FUN_00414bf0,0,uVar1);
  if (lVar2 != 0) {
    FUN_00402290(lVar2,FUN_00414d00);
    FUN_00403c50(lVar2,FUN_00414e80,lVar2);
  }
  return lVar2;
}



// ==================================================
// Function: FUN_00416b30
// ==================================================

void FUN_00416b30(double param_1,undefined8 param_2,long param_3)

{
  double dVar1;
  
  dVar1 = (double)FUN_004022b0();
  if (param_3 != 0x88) {
    FUN_00415000(param_2,"core and library have incompatible numeric types");
    return;
  }
  if (dVar1 != param_1) {
    FUN_00415000(param_1,dVar1,param_2,"version mismatch: app. needs %f, Lua core provides %f");
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00416bb0
// ==================================================

void FUN_00416bb0(undefined8 param_1,uint param_2,uint param_3)

{
  undefined **ppuVar1;
  undefined **ppuVar2;
  uint uVar3;
  undefined *puVar4;
  
  uVar3 = 1;
  ppuVar2 = &PTR_DAT_004245c0;
  FUN_00416860(param_1,0xbffffc19,"_PRELOAD");
  puVar4 = &DAT_00424590;
  do {
    while ((param_2 & uVar3) != 0) {
      ppuVar1 = ppuVar2 + 1;
      ppuVar2 = ppuVar2 + 2;
      uVar3 = uVar3 * 2;
      FUN_004168d0(param_1,puVar4,*ppuVar1,1);
      FUN_00402310(param_1,0xfffffffe);
      puVar4 = *ppuVar2;
      if (puVar4 == (undefined *)0x0) goto LAB_00416c32;
    }
    if ((param_3 & uVar3) != 0) {
      FUN_00402dc0(param_1,ppuVar2[1],0);
      FUN_004032b0(param_1,0xfffffffe,*ppuVar2);
    }
    ppuVar2 = ppuVar2 + 2;
    puVar4 = *ppuVar2;
    uVar3 = uVar3 * 2;
  } while (puVar4 != (undefined *)0x0);
LAB_00416c32:
  FUN_00402310(param_1,0xfffffffe);
  return;
}



// ==================================================
// Function: FUN_00416c70
// ==================================================

void FUN_00416c70(undefined8 param_1)

{
  undefined8 uVar1;
  long lVar2;
  long lVar3;
  char *pcVar4;
  
  lVar3 = 1;
  uVar1 = FUN_0040c3c0(param_1,&DAT_004221e5,4);
  FUN_00409940(param_1,uVar1);
  pcVar4 = "and";
  while( true ) {
    lVar2 = FUN_0040c420(param_1,pcVar4);
    FUN_00409940(param_1,lVar2);
    *(char *)(lVar2 + 10) = (char)lVar3;
    if (lVar3 == 0x17) break;
    pcVar4 = *(char **)(&UNK_00424820 + lVar3 * 8);
    lVar3 = lVar3 + 1;
  }
  return;
}



// ==================================================
// Function: FUN_00416cd0
// ==================================================

undefined8 FUN_00416cd0(void)

{
  return 4;
}



// ==================================================
// Function: FUN_00416ce0
// ==================================================

int FUN_00416ce0(void)

{
  int iVar1;
  
  iVar1 = FUN_004022f0();
  return iVar1 + -1;
}



// ==================================================
// Function: FUN_00416d00
// ==================================================

undefined8 FUN_00416d00(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 == -1) {
    FUN_004154c0(param_1,1,"value expected");
  }
  uVar2 = FUN_004025e0(param_1,iVar1);
  FUN_00402c10(param_1,uVar2);
  return 1;
}



// ==================================================
// Function: FUN_00416d60
// ==================================================

undefined8 FUN_00416d60(undefined8 param_1)

{
  FUN_004157c0(param_1,1);
  FUN_00416660(param_1,1,0);
  return 1;
}



// ==================================================
// Function: FUN_00416d90
// ==================================================

int FUN_00416d90(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  char *pcVar3;
  long lVar4;
  long lVar5;
  
  iVar1 = FUN_004022f0();
  iVar2 = FUN_004025c0(param_1,1);
  if (iVar2 == 4) {
    pcVar3 = (char *)FUN_004028b0(param_1,1,0);
    if (*pcVar3 == '#') {
      FUN_00402af0(param_1,(long)(iVar1 + -1));
      return 1;
    }
  }
  lVar5 = (long)iVar1;
  lVar4 = FUN_00416510(param_1,1);
  if (lVar4 < 0) {
    lVar5 = lVar5 + lVar4;
  }
  else if (lVar4 <= lVar5) {
    lVar5 = lVar4;
  }
  if (lVar5 < 1) {
    FUN_004154c0(param_1,1,"index out of range");
  }
  return iVar1 - (int)lVar5;
}



// ==================================================
// Function: FUN_00416e30
// ==================================================

undefined8 FUN_00416e30(undefined8 param_1)

{
  byte bVar1;
  ushort uVar2;
  ushort *puVar3;
  bool bVar4;
  int iVar5;
  ulong uVar6;
  char *__s;
  size_t sVar7;
  ushort **ppuVar8;
  __int32_t **pp_Var9;
  long lVar10;
  ulong uVar11;
  uint uVar12;
  long lVar13;
  byte *pbVar14;
  long local_40 [2];
  
  iVar5 = FUN_004025c0(param_1,2);
  if (iVar5 < 1) {
    iVar5 = FUN_004025c0(param_1,1);
    if (iVar5 == 3) {
      FUN_00402310(param_1,1);
      return 1;
    }
    lVar10 = FUN_004028b0(param_1,1,local_40);
    if ((lVar10 != 0) && (lVar10 = FUN_004027d0(param_1,lVar10), lVar10 == local_40[0] + 1)) {
      return 1;
    }
    FUN_004157c0(param_1,1);
  }
  else {
    uVar6 = FUN_00416510(param_1,2);
    FUN_00416310(param_1,1,4);
    __s = (char *)FUN_004028b0(param_1,1,local_40);
    if (0x22 < uVar6 - 2) {
      FUN_004154c0(param_1,2,"base out of range");
    }
    sVar7 = strspn(__s," \f\n\r\t\v");
    pbVar14 = (byte *)(__s + sVar7);
    bVar1 = *pbVar14;
    uVar11 = (ulong)bVar1;
    if (bVar1 == 0x2d) {
      bVar4 = true;
      uVar11 = (ulong)pbVar14[1];
      pbVar14 = pbVar14 + 1;
    }
    else {
      bVar4 = false;
      if (bVar1 == 0x2b) {
        uVar11 = (ulong)pbVar14[1];
        pbVar14 = pbVar14 + 1;
      }
    }
    ppuVar8 = __ctype_b_loc();
    puVar3 = *ppuVar8;
    uVar2 = puVar3[uVar11];
    if ((uVar2 & 8) == 0) {
LAB_00416f63:
      pbVar14 = (byte *)0x0;
      lVar13 = 0;
    }
    else {
      lVar10 = 0;
      do {
        if ((uVar2 & 0x800) == 0) {
          pp_Var9 = __ctype_toupper_loc();
          uVar12 = (*pp_Var9)[uVar11] - 0x37;
        }
        else {
          uVar12 = (int)(char)uVar11 - 0x30;
        }
        if ((uint)uVar6 <= uVar12) goto LAB_00416f63;
        pbVar14 = pbVar14 + 1;
        uVar11 = (ulong)*pbVar14;
        uVar2 = puVar3[uVar11];
        lVar10 = (ulong)uVar12 + lVar10 * (uVar6 & 0xffffffff);
      } while ((uVar2 & 8) != 0);
      sVar7 = strspn((char *)pbVar14," \f\n\r\t\v");
      pbVar14 = pbVar14 + sVar7;
      lVar13 = -lVar10;
      if (!bVar4) {
        lVar13 = lVar10;
      }
    }
    if (pbVar14 == (byte *)(__s + local_40[0])) {
      FUN_00402af0(param_1,lVar13);
      return 1;
    }
  }
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_00417050
// ==================================================

undefined8 FUN_00417050(undefined8 param_1)

{
  FUN_00416310(param_1,1,5);
  FUN_004157c0(param_1,2);
  FUN_004157c0(param_1,3);
  FUN_00402310(param_1,3);
  FUN_00403400(param_1,1);
  return 1;
}



// ==================================================
// Function: FUN_004170a0
// ==================================================

undefined8 FUN_004170a0(undefined8 param_1)

{
  FUN_00416310(param_1,1,5);
  FUN_004157c0(param_1,2);
  FUN_00402310(param_1,2);
  FUN_00403050(param_1,1);
  return 1;
}



// ==================================================
// Function: FUN_004170f0
// ==================================================

undefined8 FUN_004170f0(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (1 < iVar1 - 4U) {
    FUN_00416240(param_1,1,"table or string");
  }
  uVar2 = FUN_00402970(param_1,1);
  FUN_00402af0(param_1,uVar2);
  return 1;
}



// ==================================================
// Function: FUN_00417140
// ==================================================

undefined8 FUN_00417140(undefined8 param_1)

{
  undefined4 uVar1;
  
  FUN_004157c0(param_1,1);
  FUN_004157c0(param_1,2);
  uVar1 = FUN_00402670(param_1,1,2);
  FUN_00402e80(param_1,uVar1);
  return 1;
}



// ==================================================
// Function: FUN_00417180
// ==================================================

undefined8 FUN_00417180(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  int iVar3;
  int iVar4;
  
  iVar1 = FUN_004022f0();
  FUN_00416350(param_1,1,0);
  if (1 < iVar1) {
    iVar3 = 2;
    do {
      iVar4 = iVar3 + 1;
      FUN_00416350(param_1,iVar3,0);
      iVar3 = iVar4;
    } while (iVar4 != iVar1 + 1);
    iVar3 = 1;
    do {
      iVar4 = iVar3 + 1;
      uVar2 = FUN_004028b0(param_1,iVar3,0);
      thunk_FUN_0040bca0(param_1,uVar2,1);
      iVar3 = iVar4;
    } while (iVar1 != iVar4);
  }
  uVar2 = FUN_004028b0(param_1,iVar1,0);
  thunk_FUN_0040bca0(param_1,uVar2,0);
  return 0;
}



// ==================================================
// Function: FUN_00417230
// ==================================================

undefined8 FUN_00417230(undefined8 param_1)

{
  int iVar1;
  void *__ptr;
  int iVar2;
  size_t local_30;
  
  iVar1 = FUN_004022f0();
  if (0 < iVar1) {
    __ptr = (void *)FUN_00416660(param_1,1,&local_30);
    iVar2 = 1;
    while( true ) {
      iVar2 = iVar2 + 1;
      fwrite(__ptr,1,local_30,stdout);
      FUN_00402310(param_1,0xfffffffe);
      if (iVar1 + 1 == iVar2) break;
      __ptr = (void *)FUN_00416660(param_1,iVar2,&local_30);
      fwrite(&DAT_004258eb,1,1,stdout);
    }
  }
  fwrite(&DAT_00423bf9,1,1,stdout);
  fflush(stdout);
  return 0;
}



// ==================================================
// Function: FUN_00417310
// ==================================================

undefined8 FUN_00417310(undefined8 param_1)

{
  FUN_004157c0(param_1,1);
  FUN_00402dc0(param_1,FUN_004174c0,0);
  FUN_00402590(param_1,1);
  FUN_00402af0(param_1,0);
  return 3;
}



// ==================================================
// Function: FUN_00417350
// ==================================================

undefined8 FUN_00417350(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  FUN_00416310(param_1,1,5);
  FUN_00402310(param_1,2);
  iVar1 = FUN_00403b30(param_1,1);
  uVar2 = 2;
  if (iVar1 == 0) {
    FUN_00402ab0(param_1);
    uVar2 = 1;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_004173a0
// ==================================================

undefined8 FUN_004173a0(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  FUN_00415350(param_1,2,"too many nested functions");
  FUN_00402590(param_1,1);
  FUN_00403620(param_1,0,1,0,0);
  iVar1 = FUN_004025c0(param_1,0xffffffff);
  if (iVar1 != 0) {
    iVar1 = FUN_00402650(param_1,0xffffffff);
    if (iVar1 == 0) {
      FUN_00415000(param_1,"reader function must return a string");
    }
    FUN_00402520(param_1,0xffffffff,5);
    FUN_00402310(param_1,0xfffffffe);
    uVar2 = FUN_004028b0(param_1,5,param_3);
    return uVar2;
  }
  FUN_00402310(param_1,0xfffffffe);
  *param_3 = 0;
  return 0;
}



// ==================================================
// Function: FUN_00417470
// ==================================================

char * FUN_00417470(undefined8 param_1,ulong param_2)

{
  char *__s;
  char *pcVar1;
  
  __s = (char *)FUN_00416390(param_1,param_2,&DAT_004226c6,0);
  pcVar1 = strchr(__s,0x42);
  if (pcVar1 != (char *)0x0) {
    FUN_004154c0(param_1,param_2 & 0xffffffff,"invalid mode");
  }
  return __s;
}



// ==================================================
// Function: FUN_004174c0
// ==================================================

char FUN_004174c0(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  
  lVar2 = FUN_00416510(param_1,2);
  FUN_00402af0(param_1,lVar2 + 1);
  iVar1 = FUN_00402f80(param_1,1,lVar2 + 1);
  return (iVar1 != 0) + '\x01';
}



// ==================================================
// Function: FUN_00417510
// ==================================================

void FUN_00417510(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = FUN_00416580(param_1,2,1);
  FUN_00402310(param_1,1);
  iVar2 = FUN_004025c0(param_1,1);
  if ((0 < iVar1) && (iVar2 == 4)) {
    FUN_00414f90(param_1,iVar1);
    FUN_00402590(param_1,1);
    FUN_00403ba0(param_1,2);
    FUN_00403b00(param_1);
    return;
  }
  FUN_00403b00(param_1);
  return;
}



// ==================================================
// Function: FUN_004175a0
// ==================================================

ulong FUN_004175a0(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  ulong uVar3;
  
  uVar2 = FUN_00416390(param_1,1,0,0);
  FUN_00402310(param_1,1);
  iVar1 = FUN_00415f00(param_1,uVar2,0);
  if (iVar1 == 0) {
    FUN_00403620(param_1,0,0xffffffff,0,FUN_00416ce0);
    iVar1 = FUN_004022f0(param_1);
    return (ulong)(iVar1 - 1);
  }
  uVar3 = FUN_00403b00(param_1);
  return uVar3;
}



// ==================================================
// Function: FUN_00417620
// ==================================================

int FUN_00417620(undefined8 param_1,uint param_2,int param_3)

{
  int iVar1;
  
  if (param_2 < 2) {
    iVar1 = FUN_004022f0();
    iVar1 = iVar1 - param_3;
  }
  else {
    FUN_00402e80(param_1,0);
    FUN_00402590(param_1,0xfffffffe);
    iVar1 = 2;
  }
  return iVar1;
}



// ==================================================
// Function: FUN_00417660
// ==================================================

void FUN_00417660(undefined8 param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  iVar1 = FUN_004022f0();
  FUN_00416310(param_1,2,6);
  FUN_00402e80(param_1,1);
  FUN_00402590(param_1,1);
  FUN_00402410(param_1,3,2);
  uVar2 = FUN_004036b0(param_1,iVar1 + -2,0xffffffff,2,2,FUN_00417620);
  FUN_00417620(param_1,uVar2,2);
  return;
}



// ==================================================
// Function: FUN_004176f0
// ==================================================

void FUN_004176f0(undefined8 param_1)

{
  int iVar1;
  undefined4 uVar2;
  
  FUN_004157c0(param_1,1);
  FUN_00402e80(param_1,1);
  FUN_00402410(param_1,1,1);
  iVar1 = FUN_004022f0(param_1);
  uVar2 = FUN_004036b0(param_1,iVar1 + -2,0xffffffff,0,0,FUN_00417620);
  FUN_00417620(param_1,uVar2,0);
  return;
}



// ==================================================
// Function: FUN_00417750
// ==================================================

undefined8 FUN_00417750(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004025c0(param_1,2);
  FUN_00416310(param_1,1,5);
  if ((iVar1 != 0) && (iVar1 != 5)) {
    FUN_00416240(param_1,2,"nil or table");
  }
  iVar1 = FUN_004161b0(param_1,1,"__metatable");
  if (iVar1 == 0) {
    FUN_00402310(param_1,2);
    FUN_00403490(param_1,1);
    return 1;
  }
  uVar2 = FUN_00415000(param_1,"cannot change a protected metatable");
  return uVar2;
}



// ==================================================
// Function: FUN_004177f0
// ==================================================

undefined8 FUN_004177f0(undefined8 param_1)

{
  int iVar1;
  
  FUN_004157c0(param_1,1);
  iVar1 = FUN_004161b0(param_1,1,"__pairs");
  if (iVar1 == 0) {
    FUN_00402dc0(param_1,FUN_00417350,0);
    FUN_00402590(param_1,1);
    FUN_00402ab0(param_1);
    FUN_00402ab0(param_1);
    return 4;
  }
  FUN_00402590(param_1,1);
  FUN_00403620(param_1,1,4,0,FUN_00416cd0);
  return 4;
}



// ==================================================
// Function: FUN_00417880
// ==================================================

undefined8 FUN_00417880(undefined8 param_1,int param_2,int param_3)

{
  long lVar1;
  
  if (param_2 == 0) {
    if (param_3 != 0) {
      FUN_00402590(param_1,param_3);
      lVar1 = FUN_00403db0(param_1,0xfffffffe,1);
      if (lVar1 == 0) {
        FUN_00402310(param_1,0xfffffffe);
      }
    }
    return 1;
  }
  FUN_00402ab0();
  FUN_00402410(param_1,0xfffffffe,1);
  return 2;
}



// ==================================================
// Function: FUN_004178f0
// ==================================================

void FUN_004178f0(undefined8 param_1)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int iVar4;
  undefined4 uVar5;
  undefined8 local_30 [2];
  
  lVar1 = FUN_004028b0(param_1,1,local_30);
  uVar2 = FUN_00417470(param_1,3);
  iVar4 = FUN_004025c0(param_1,4);
  if (lVar1 == 0) {
    uVar3 = FUN_00416390(param_1,2,"=(load)",0);
    FUN_00416310(param_1,1,6);
    FUN_00402310(param_1,5);
    uVar5 = FUN_004037d0(param_1,FUN_004173a0,0,uVar3,uVar2);
  }
  else {
    uVar3 = FUN_00416390(param_1,2,lVar1,0);
    uVar5 = FUN_00416190(param_1,lVar1,local_30[0],uVar3,uVar2);
  }
  FUN_00417880(param_1,uVar5,(ulong)(iVar4 != -1) << 2);
  return;
}



// ==================================================
// Function: FUN_004179d0
// ==================================================

void FUN_004179d0(undefined8 param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  int iVar3;
  undefined4 uVar4;
  
  uVar1 = FUN_00416390(param_1,1,0,0);
  uVar2 = FUN_00417470(param_1,2);
  iVar3 = FUN_004025c0(param_1,3);
  uVar4 = FUN_00415f00(param_1,uVar1,uVar2);
  FUN_00417880(param_1,uVar4,(iVar3 != -1) * '\x03');
  return;
}



// ==================================================
// Function: FUN_00417a40
// ==================================================

undefined8 FUN_00417a40(undefined8 param_1)

{
  int iVar1;
  
  FUN_004157c0(param_1,1);
  iVar1 = FUN_004031a0(param_1,1);
  if (iVar1 != 0) {
    FUN_004161b0(param_1,1,"__metatable");
    return 1;
  }
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_00417a90
// ==================================================

void FUN_00417a90(undefined8 param_1)

{
  int iVar1;
  
  iVar1 = FUN_00402890(param_1,1);
  if (iVar1 != 0) {
    FUN_004022f0(param_1);
    return;
  }
  FUN_004157c0(param_1,1);
  FUN_00402410(param_1,1,0xffffffff);
  FUN_00402310(param_1,0xfffffffe);
  FUN_00402c10(param_1,"assertion failed!");
  FUN_00402310(param_1,1);
  FUN_00417510(param_1);
  return;
}



// ==================================================
// Function: FUN_00417b00
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_00417b00(undefined8 param_1)

{
  char cVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  char *pcVar5;
  undefined8 uVar6;
  
  iVar2 = FUN_004163f0(param_1,1,"collect",&PTR_DAT_00424c00);
  switch((&DAT_00424bd8)[iVar2]) {
  case 3:
    iVar2 = FUN_004038a0(param_1,3);
    iVar4 = FUN_004038a0(param_1,4);
    if (iVar2 != -1) {
      FUN_00402ad0((double)iVar4 * _DAT_00424e00 + (double)iVar2,param_1);
      return 1;
    }
    goto LAB_00417c94;
  default:
    iVar2 = FUN_004038a0(param_1);
    if (iVar2 != -1) {
      FUN_00402af0(param_1,(long)iVar2);
      return 1;
    }
    goto LAB_00417c94;
  case 5:
    uVar6 = FUN_00416580(param_1,2,0);
    iVar2 = FUN_004038a0(param_1,5,uVar6);
    break;
  case 6:
    iVar2 = FUN_004038a0(param_1,6);
    break;
  case 7:
    uVar6 = 7;
    goto LAB_00417c35;
  case 8:
    uVar6 = 8;
LAB_00417c35:
    iVar2 = FUN_004038a0(param_1,uVar6);
    if (iVar2 != -1) {
      pcVar5 = "incremental";
      if (iVar2 != 8) {
        pcVar5 = "generational";
      }
      FUN_00402c10(param_1,pcVar5);
      return 1;
    }
    goto LAB_00417c94;
  case 9:
    iVar2 = FUN_004163f0(param_1,2,0,&PTR_s_minormul_00424ba0);
    cVar1 = (&DAT_00424aa9)[iVar2];
    uVar3 = FUN_00416580(param_1,3,0xffffffffffffffff);
    iVar2 = FUN_004038a0(param_1,9,(int)cVar1,uVar3);
    FUN_00402af0(param_1,(long)iVar2);
    return 1;
  }
  if (iVar2 != -1) {
    FUN_00402e80(param_1,iVar2);
    return 1;
  }
LAB_00417c94:
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_00417cd0
// ==================================================

undefined8 FUN_00417cd0(undefined8 param_1)

{
  FUN_00403090(param_1,0xbffffc19,2);
  FUN_00416830(param_1,&PTR_s_assert_00424c60,0);
  FUN_00402590(param_1,0xffffffff);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00424590);
  FUN_00402c10(param_1,"Lua 5.5");
  FUN_004032b0(param_1,0xfffffffe,"_VERSION");
  return 1;
}



// ==================================================
// Function: FUN_00417d40
// ==================================================

void FUN_00417d40(undefined8 param_1)

{
  undefined4 uVar1;
  
  uVar1 = FUN_004022f0();
  FUN_00406fd0(param_1,uVar1,0,0);
  return;
}



// ==================================================
// Function: FUN_00417d60
// ==================================================

uint FUN_00417d60(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  int iVar1;
  uint uVar2;
  uint local_1c;
  
  iVar1 = FUN_004021c0(param_2,param_3);
  if (iVar1 == 0) {
    FUN_00402c10(param_1,"too many arguments to resume");
    local_1c = 0xffffffff;
  }
  else {
    FUN_00402220(param_1,param_2,param_3);
    uVar2 = FUN_00406df0(param_2,param_1,param_3,&local_1c);
    if (uVar2 < 2) {
      iVar1 = FUN_004021c0(param_1,local_1c + 1);
      if (iVar1 == 0) {
        FUN_00402310(param_2,~local_1c);
        FUN_00402c10(param_1,"too many results to resume");
        local_1c = 0xffffffff;
      }
      else {
        FUN_00402220(param_2,param_1,local_1c);
      }
    }
    else {
      FUN_00402220(param_2,param_1,1);
      local_1c = 0xffffffff;
    }
  }
  return local_1c;
}



// ==================================================
// Function: FUN_00417e40
// ==================================================

void FUN_00417e40(undefined8 param_1)

{
  undefined8 uVar1;
  undefined4 uVar2;
  int iVar3;
  uint uVar4;
  
  uVar1 = FUN_00402a20(param_1,0xbffffc18);
  uVar2 = FUN_004022f0(param_1);
  iVar3 = FUN_00417d60(param_1,uVar1,uVar2);
  if (-1 < iVar3) {
    return;
  }
  uVar4 = FUN_00403890(uVar1);
  if (1 < uVar4) {
    iVar3 = FUN_0040b940(uVar1,param_1);
    FUN_00402220(uVar1,param_1,1);
    if (iVar3 == 4) goto LAB_00417e97;
  }
  iVar3 = FUN_004025c0(param_1,0xffffffff);
  if (iVar3 == 4) {
    FUN_00414f90(param_1,1);
    FUN_00402410(param_1,0xfffffffe,1);
    FUN_00403ba0(param_1,2);
  }
LAB_00417e97:
  FUN_00403b00(param_1);
  return;
}



// ==================================================
// Function: FUN_00417f00
// ==================================================

undefined8 FUN_00417f00(undefined8 param_1)

{
  undefined4 uVar1;
  
  uVar1 = FUN_00402ec0();
  FUN_00402e80(param_1,uVar1);
  return 2;
}



// ==================================================
// Function: FUN_00417f20
// ==================================================

undefined8 FUN_00417f20(undefined8 param_1)

{
  undefined8 uVar1;
  
  FUN_00416310(param_1,1,6);
  uVar1 = FUN_0040b700(param_1);
  FUN_00402590(param_1,1);
  FUN_00402220(param_1,uVar1,1);
  return 1;
}



// ==================================================
// Function: FUN_00417f70
// ==================================================

undefined8 FUN_00417f70(undefined8 param_1)

{
  FUN_00417f20();
  FUN_00402dc0(param_1,FUN_00417e40,1);
  return 1;
}



// ==================================================
// Function: FUN_00417fa0
// ==================================================

long FUN_00417fa0(undefined8 param_1)

{
  long lVar1;
  
  lVar1 = FUN_00402a20(param_1,1);
  if (lVar1 == 0) {
    FUN_00416240(param_1,1,"thread");
  }
  return lVar1;
}



// ==================================================
// Function: FUN_00417fe0
// ==================================================

char FUN_00417fe0(long param_1,long param_2)

{
  char cVar1;
  int iVar2;
  undefined1 auStack_98 [144];
  
  if (param_1 == param_2) {
    return '\0';
  }
  iVar2 = FUN_00403890(param_2);
  if (iVar2 == 0) {
    iVar2 = FUN_004048e0(param_2,0,auStack_98);
    cVar1 = '\x03';
    if (iVar2 == 0) {
      iVar2 = FUN_004022f0(param_2);
      return (iVar2 != 0) + '\x01';
    }
  }
  else {
    cVar1 = (iVar2 == 1) + '\x01';
  }
  return cVar1;
}



// ==================================================
// Function: FUN_00418060
// ==================================================

undefined8 FUN_00418060(long param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  undefined8 uVar4;
  
  iVar1 = FUN_004025c0(param_1,1);
  lVar2 = param_1;
  if (iVar1 != -1) {
    lVar2 = FUN_00417fa0(param_1);
  }
  iVar1 = FUN_00417fe0(param_1,lVar2);
  if (iVar1 < 3) {
    if (0 < iVar1) {
      iVar1 = FUN_0040b940(lVar2,param_1);
      if (iVar1 != 0) {
        FUN_00402e80(param_1,0);
        FUN_00402220(lVar2,param_1,1);
        return 2;
      }
      FUN_00402e80(param_1,1);
      return 1;
    }
    if (iVar1 == 0) {
      FUN_00402f80(param_1,0xbffffc19,3);
      lVar3 = FUN_00402a20(param_1,0xffffffff);
      if (lVar3 == lVar2) {
        uVar4 = FUN_00415000(param_1,"cannot close main thread");
        return uVar4;
      }
      FUN_0040b940(lVar2,param_1);
      return 0;
    }
  }
  else if (iVar1 == 3) {
    uVar4 = FUN_00415000(param_1,"cannot close a %s coroutine","normal");
    return uVar4;
  }
  return 0;
}



// ==================================================
// Function: FUN_00418180
// ==================================================

undefined8 FUN_00418180(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = FUN_00417fa0();
  iVar1 = FUN_00417fe0(param_1,uVar2);
  FUN_00402c10(param_1,*(undefined8 *)(&DAT_00424f60 + (long)iVar1 * 8));
  return 1;
}



// ==================================================
// Function: FUN_004181b0
// ==================================================

int FUN_004181b0(undefined8 param_1)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  
  uVar3 = FUN_00417fa0();
  iVar1 = FUN_004022f0(param_1);
  uVar2 = FUN_00417d60(param_1,uVar3,iVar1 + -1);
  if ((int)uVar2 < 0) {
    FUN_00402e80(param_1,0);
    FUN_00402410(param_1,0xfffffffe,1);
    iVar1 = 2;
  }
  else {
    FUN_00402e80(param_1,1);
    FUN_00402410(param_1,~uVar2,1);
    iVar1 = uVar2 + 1;
  }
  return iVar1;
}



// ==================================================
// Function: FUN_00418230
// ==================================================

undefined8 FUN_00418230(undefined8 param_1)

{
  int iVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  
  iVar1 = FUN_004025c0(param_1,1);
  uVar3 = param_1;
  if (iVar1 != -1) {
    uVar3 = FUN_00417fa0(param_1);
  }
  uVar2 = FUN_00406fc0(uVar3);
  FUN_00402e80(param_1,uVar2);
  return 1;
}



// ==================================================
// Function: FUN_00418270
// ==================================================

undefined8 FUN_00418270(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,8);
  FUN_00416830(param_1,&PTR_s_create_00424ec0,0);
  return 1;
}



// ==================================================
// Function: FUN_004182b0
// ==================================================

undefined8 FUN_004182b0(undefined8 param_1)

{
  FUN_00402590(param_1,0xbffffc19);
  return 1;
}



// ==================================================
// Function: FUN_004182d0
// ==================================================

int FUN_004182d0(undefined8 param_1,uint param_2)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  
  uVar1 = FUN_00416510(param_1,2);
  FUN_00416310(param_1,1,6);
  if (param_2 == 0) {
    lVar3 = FUN_00403db0(param_1,1,uVar1);
  }
  else {
    lVar3 = FUN_00403cf0();
  }
  iVar2 = 0;
  if (lVar3 != 0) {
    FUN_00402c10(param_1);
    FUN_00402410(param_1,~param_2,1);
    iVar2 = param_2 + 1;
  }
  return iVar2;
}



// ==================================================
// Function: FUN_00418350
// ==================================================

void FUN_00418350(undefined8 param_1)

{
  FUN_004157c0(param_1,3);
  FUN_004182d0(param_1,0);
  return;
}



// ==================================================
// Function: FUN_00418370
// ==================================================

void FUN_00418370(undefined8 param_1)

{
  FUN_004182d0(param_1,1);
  return;
}



// ==================================================
// Function: FUN_00418380
// ==================================================

undefined8 FUN_00418380(undefined8 param_1)

{
  int iVar1;
  
  iVar1 = FUN_004025c0(param_1,2);
  if ((iVar1 != 0) && (iVar1 != 5)) {
    FUN_00416240(param_1,2,"nil or table");
  }
  FUN_00402310(param_1,2);
  FUN_00403490(param_1,1);
  return 1;
}



// ==================================================
// Function: FUN_004183e0
// ==================================================

void FUN_004183e0(long param_1,long param_2,undefined4 param_3)

{
  int iVar1;
  
  if (param_1 == param_2) {
    return;
  }
  iVar1 = FUN_004021c0(param_2,param_3);
  if (iVar1 == 0) {
    FUN_00415000(param_1,"stack overflow");
    return;
  }
  return;
}



// ==================================================
// Function: FUN_00418420
// ==================================================

void FUN_00418420(long param_1,long param_2,undefined8 param_3)

{
  if (param_1 == param_2) {
    FUN_00402410(param_1,0xfffffffe,1);
  }
  else {
    FUN_00402220(param_2,param_1,1);
  }
  FUN_004032b0(param_1,0xfffffffe,param_3);
  return;
}



// ==================================================
// Function: FUN_00418480
// ==================================================

undefined8 FUN_00418480(undefined8 param_1)

{
  undefined4 uVar1;
  int iVar2;
  
  uVar1 = FUN_00416580(param_1,3,1);
  FUN_00416310(param_1,1,7);
  FUN_004157c0(param_1,2);
  FUN_00402310(param_1,2);
  iVar2 = FUN_004035a0(param_1,1,uVar1);
  if (iVar2 != 0) {
    return 1;
  }
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_00418510
// ==================================================

long FUN_00418510(undefined8 param_1,undefined4 param_2,undefined4 param_3,undefined4 *param_4)

{
  undefined4 uVar1;
  long lVar2;
  
  uVar1 = FUN_00416510(param_1,param_3);
  FUN_00416310(param_1,param_2,6);
  lVar2 = FUN_00403eb0(param_1,param_2,uVar1);
  if (param_4 != (undefined4 *)0x0) {
    if (lVar2 == 0) {
      FUN_004154c0(param_1,param_3,"invalid upvalue index");
    }
    *param_4 = uVar1;
  }
  return lVar2;
}



// ==================================================
// Function: FUN_00418590
// ==================================================

undefined8 FUN_00418590(undefined8 param_1)

{
  long lVar1;
  
  lVar1 = FUN_00418510(param_1,1,2,0);
  if (lVar1 != 0) {
    FUN_00402ea0(param_1,lVar1);
    return 1;
  }
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_004185d0
// ==================================================

undefined8 FUN_004185d0(undefined8 param_1)

{
  int iVar1;
  undefined4 local_10;
  undefined4 local_c;
  
  FUN_00418510(param_1,1,2,&local_10);
  FUN_00418510(param_1,3,4,&local_c);
  iVar1 = FUN_004025f0(param_1,1);
  if (iVar1 != 0) {
    FUN_004154c0(param_1,1,"Lua function expected");
  }
  iVar1 = FUN_004025f0(param_1,3);
  if (iVar1 != 0) {
    FUN_004154c0(param_1,3,"Lua function expected");
  }
  FUN_00403f20(param_1,1,local_10,3,local_c);
  return 0;
}



// ==================================================
// Function: FUN_00418680
// ==================================================

undefined8 FUN_00418680(undefined8 param_1)

{
  int iVar1;
  
  FUN_004157c0(param_1,1);
  iVar1 = FUN_004031a0(param_1,1);
  if (iVar1 != 0) {
    return 1;
  }
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_004186c0
// ==================================================

undefined8 FUN_004186c0(undefined8 param_1)

{
  undefined4 uVar1;
  int iVar2;
  undefined8 uVar3;
  
  uVar1 = FUN_00416580(param_1,2,1);
  iVar2 = FUN_004025c0(param_1,1);
  if (iVar2 == 7) {
    iVar2 = FUN_00403210(param_1,1,uVar1);
    uVar3 = 1;
    if (iVar2 != -1) {
      FUN_00402e80(param_1,1);
      uVar3 = 2;
    }
  }
  else {
    FUN_00402ab0(param_1);
    uVar3 = 1;
  }
  return uVar3;
}



// ==================================================
// Function: FUN_00418740
// ==================================================

undefined8 FUN_00418740(undefined8 param_1)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  char *pcVar5;
  long lVar6;
  uint *puVar7;
  uint *puVar8;
  byte *pbVar9;
  bool bVar10;
  bool bVar11;
  byte bVar12;
  uint local_118 [64];
  
  bVar12 = 0;
  do {
    fwrite("lua_debug> ",1,0xb,stderr);
    fflush(stderr);
    pcVar5 = fgets((char *)local_118,0xfa,stdin);
    bVar10 = false;
    if (pcVar5 == (char *)0x0) {
      return 0;
    }
    lVar6 = 6;
    bVar11 = false;
    puVar8 = local_118;
    pbVar9 = (byte *)"cont\n";
    do {
      if (lVar6 == 0) break;
      lVar6 = lVar6 + -1;
      bVar10 = *(byte *)puVar8 < *pbVar9;
      bVar11 = *(byte *)puVar8 == *pbVar9;
      puVar8 = (uint *)((long)puVar8 + (ulong)bVar12 * -2 + 1);
      pbVar9 = pbVar9 + (ulong)bVar12 * -2 + 1;
    } while (bVar11);
    puVar8 = local_118;
    if ((!bVar10 && !bVar11) == bVar10) {
      return 0;
    }
    do {
      puVar7 = puVar8;
      uVar1 = *puVar7 + 0xfefefeff & ~*puVar7;
      uVar2 = uVar1 & 0x80808080;
      puVar8 = puVar7 + 1;
    } while (uVar2 == 0);
    if ((uVar1 & 0x8080) == 0) {
      puVar8 = (uint *)((long)puVar7 + 6);
      uVar2 = uVar2 >> 0x10;
    }
    iVar3 = FUN_00416190(param_1,local_118,
                         (long)puVar8 +
                         ((-3 - (ulong)CARRY1((byte)uVar2,(byte)uVar2)) - (long)local_118),
                         "=(debug command)",0);
    if ((iVar3 != 0) || (iVar3 = FUN_004036b0(param_1,0,0,0,0,0), iVar3 != 0)) {
      uVar4 = FUN_00416660(param_1,0xffffffff,0);
      fprintf(stderr,"%s\n",uVar4);
      fflush(stderr);
    }
    FUN_00402310(param_1,0);
  } while( true );
}



// ==================================================
// Function: FUN_00418880
// ==================================================

undefined8 FUN_00418880(undefined8 param_1,undefined4 *param_2)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 != 8) {
    *param_2 = 0;
    return param_1;
  }
  *param_2 = 1;
  uVar2 = FUN_00402a20(param_1,1);
  return uVar2;
}



// ==================================================
// Function: FUN_004188d0
// ==================================================

undefined8 FUN_004188d0(long param_1)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  int local_1c;
  
  lVar3 = FUN_00418880(param_1,&local_1c);
  lVar4 = FUN_004028b0(param_1,local_1c + 1,0);
  if (lVar4 == 0) {
    iVar2 = FUN_004025c0(param_1,local_1c + 1);
    if (0 < iVar2) {
      FUN_00402590(param_1,local_1c + 1);
      return 1;
    }
  }
  uVar1 = FUN_00416580(param_1,local_1c + 2,param_1 == lVar3);
  FUN_00415a10(param_1,lVar3,lVar4,uVar1);
  return 1;
}



// ==================================================
// Function: FUN_00418970
// ==================================================

undefined8 FUN_00418970(undefined8 param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  int local_bc;
  undefined1 local_b8 [152];
  
  uVar4 = FUN_00418880(param_1,&local_bc);
  uVar1 = FUN_00416510(param_1,local_bc + 1);
  uVar2 = FUN_00416510(param_1,local_bc + 2);
  iVar3 = FUN_004048e0(uVar4,uVar1,local_b8);
  if (iVar3 == 0) {
    uVar4 = FUN_004154c0(param_1,local_bc + 1,"level out of range");
  }
  else {
    FUN_004157c0(param_1,local_bc + 3);
    FUN_00402310(param_1,local_bc + 3);
    FUN_004183e0(param_1,uVar4,1);
    FUN_00402220(param_1,uVar4,1);
    lVar5 = FUN_00404aa0(uVar4,local_b8,uVar2);
    if (lVar5 == 0) {
      FUN_00402310(uVar4,0xfffffffe);
    }
    FUN_00402c10(param_1,lVar5);
    uVar4 = 1;
  }
  return uVar4;
}



// ==================================================
// Function: FUN_00418a80
// ==================================================

undefined8 FUN_00418a80(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  char *pcVar4;
  char *pcVar5;
  char *pcVar6;
  byte bVar7;
  byte bVar8;
  code *pcVar9;
  int local_3c [3];
  
  uVar3 = FUN_00418880(param_1,local_3c);
  iVar1 = FUN_004025c0(param_1,local_3c[0] + 1);
  if (iVar1 < 1) {
    pcVar9 = (code *)0x0;
    iVar1 = 0;
    FUN_00402310(param_1,local_3c[0] + 1);
    bVar8 = 0;
  }
  else {
    pcVar4 = (char *)FUN_00416350(param_1,local_3c[0] + 2,0);
    FUN_00416310(param_1,local_3c[0] + 1,6);
    iVar1 = FUN_00416580(param_1,local_3c[0] + 3,0);
    pcVar5 = strchr(pcVar4,99);
    pcVar6 = strchr(pcVar4,0x72);
    pcVar9 = FUN_004192e0;
    bVar7 = pcVar5 != (char *)0x0;
    if (pcVar6 != (char *)0x0) {
      bVar7 = pcVar5 != (char *)0x0 | 2;
    }
    pcVar4 = strchr(pcVar4,0x6c);
    if (pcVar4 != (char *)0x0) {
      bVar7 = bVar7 | 4;
    }
    bVar8 = bVar7 | 8;
    if (iVar1 < 1) {
      bVar8 = bVar7;
    }
  }
  iVar2 = FUN_00416860(param_1,0xbffffc19,"_HOOKKEY");
  if (iVar2 == 0) {
    FUN_00402c10(param_1,"k");
    FUN_004032b0(param_1,0xfffffffe,"__mode");
    FUN_00402590(param_1,0xffffffff);
    FUN_00403490(param_1,0xfffffffe);
  }
  FUN_004183e0(param_1,uVar3,1);
  FUN_00402ec0(uVar3);
  FUN_00402220(uVar3,param_1,1);
  FUN_00402590(param_1,local_3c[0] + 1);
  FUN_00403400(param_1,0xfffffffd);
  FUN_00404830(uVar3,pcVar9,bVar8,iVar1);
  return 0;
}



// ==================================================
// Function: FUN_00418c30
// ==================================================

undefined8 FUN_00418c30(undefined8 param_1)

{
  undefined4 uVar1;
  int iVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  long lVar5;
  int local_ac;
  undefined1 local_a8 [144];
  
  uVar4 = FUN_00418880(param_1,&local_ac);
  uVar1 = FUN_00416510(param_1,local_ac + 2);
  iVar2 = FUN_004025c0(param_1,local_ac + 1);
  if (iVar2 == 6) {
    FUN_00402590(param_1,local_ac + 1);
    uVar4 = FUN_00404a20(param_1,0,uVar1);
    FUN_00402c10(param_1,uVar4);
    return 1;
  }
  uVar3 = FUN_00416510();
  iVar2 = FUN_004048e0(uVar4,uVar3,local_a8);
  if (iVar2 == 0) {
    uVar4 = FUN_004154c0(param_1,local_ac + 1,"level out of range");
  }
  else {
    FUN_004183e0(param_1,uVar4,1);
    lVar5 = FUN_00404a20(uVar4,local_a8,uVar1);
    if (lVar5 == 0) {
      FUN_00402ab0(param_1);
      return 1;
    }
    FUN_00402220(uVar4,param_1,1);
    FUN_00402c10(param_1,lVar5);
    FUN_00402410(param_1,0xfffffffe,1);
    uVar4 = 2;
  }
  return uVar4;
}



// ==================================================
// Function: FUN_00418d80
// ==================================================

undefined4 FUN_00418d80(undefined8 param_1)

{
  int iVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  char *pcVar4;
  char *pcVar5;
  int local_bc;
  undefined1 local_b8 [8];
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  int local_88;
  int local_84;
  int local_80;
  undefined1 local_7c;
  undefined1 local_7b;
  char local_7a;
  undefined1 local_79;
  char local_78;
  int local_74;
  int local_70;
  undefined1 local_6c [76];
  
  uVar3 = FUN_00418880(param_1,&local_bc);
  pcVar4 = (char *)FUN_00416390(param_1,local_bc + 2,"flnSrtu",0);
  FUN_004183e0(param_1,uVar3,3);
  if (*pcVar4 == '>') {
    FUN_004154c0(param_1,local_bc + 2,"invalid option \'>\'");
  }
  iVar1 = FUN_004025c0(param_1,local_bc + 1);
  if (iVar1 == 6) {
    pcVar4 = (char *)FUN_00402ce0(param_1,&DAT_00425006,pcVar4);
    FUN_00402590(param_1,local_bc + 1);
    FUN_00402220(param_1,uVar3,1);
  }
  else {
    uVar2 = FUN_00416510(param_1,local_bc + 1);
    iVar1 = FUN_004048e0(uVar3,uVar2,local_b8);
    if (iVar1 == 0) {
      FUN_00402ab0(param_1);
      return 1;
    }
  }
  iVar1 = FUN_00404af0(uVar3,pcVar4,local_b8);
  if (iVar1 != 0) {
    FUN_00403130(param_1,0,0);
    pcVar5 = strchr(pcVar4,0x53);
    if (pcVar5 != (char *)0x0) {
      FUN_00402b10(param_1,local_98,local_90);
      FUN_004032b0(param_1,0xfffffffe,"source");
      FUN_00402c10(param_1,local_6c);
      FUN_004032b0(param_1,0xfffffffe,"short_src");
      FUN_00402af0(param_1,(long)local_84);
      FUN_004032b0(param_1,0xfffffffe,"linedefined");
      FUN_00402af0(param_1,(long)local_80);
      FUN_004032b0(param_1,0xfffffffe,"lastlinedefined");
      FUN_00402c10(param_1,local_a0);
      FUN_004032b0(param_1,0xfffffffe,"what");
    }
    pcVar5 = strchr(pcVar4,0x6c);
    if (pcVar5 != (char *)0x0) {
      FUN_00402af0(param_1,(long)local_88);
      FUN_004032b0(param_1,0xfffffffe,"currentline");
    }
    pcVar5 = strchr(pcVar4,0x75);
    if (pcVar5 != (char *)0x0) {
      FUN_00402af0(param_1,local_7c);
      FUN_004032b0(param_1,0xfffffffe,&DAT_00425046);
      FUN_00402af0(param_1,local_7b);
      FUN_004032b0(param_1,0xfffffffe,"nparams");
      FUN_00402e80(param_1,(int)local_7a);
      FUN_004032b0(param_1,0xfffffffe,"isvararg");
    }
    pcVar5 = strchr(pcVar4,0x6e);
    if (pcVar5 != (char *)0x0) {
      FUN_00402c10(param_1,local_b0);
      FUN_004032b0(param_1,0xfffffffe,"name");
      FUN_00402c10(param_1,local_a8);
      FUN_004032b0(param_1,0xfffffffe,"namewhat");
    }
    pcVar5 = strchr(pcVar4,0x72);
    if (pcVar5 != (char *)0x0) {
      FUN_00402af0(param_1,(long)local_74);
      FUN_004032b0(param_1,0xfffffffe,"ftransfer");
      FUN_00402af0(param_1,(long)local_70);
      FUN_004032b0(param_1,0xfffffffe,"ntransfer");
    }
    pcVar5 = strchr(pcVar4,0x74);
    if (pcVar5 != (char *)0x0) {
      FUN_00402e80(param_1,(int)local_78);
      FUN_004032b0(param_1,0xfffffffe,"istailcall");
      FUN_00402af0(param_1,local_79);
      FUN_004032b0(param_1,0xfffffffe,"extraargs");
    }
    pcVar5 = strchr(pcVar4,0x4c);
    if (pcVar5 != (char *)0x0) {
      FUN_00418420(param_1,uVar3,"activelines");
    }
    pcVar4 = strchr(pcVar4,0x66);
    if (pcVar4 != (char *)0x0) {
      FUN_00418420(param_1,uVar3,&DAT_0042509a);
    }
    return 1;
  }
  uVar2 = FUN_004154c0(param_1,local_bc + 2,"invalid option");
  return uVar2;
}



// ==================================================
// Function: FUN_00419190
// ==================================================

undefined8 FUN_00419190(undefined8 param_1)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  code *pcVar4;
  undefined1 *puVar5;
  uint uVar6;
  undefined1 local_24 [7];
  undefined1 local_1d [5];
  
  uVar3 = FUN_00418880(param_1,local_24);
  uVar1 = FUN_004048c0(uVar3);
  pcVar4 = (code *)FUN_004048b0(uVar3);
  if (pcVar4 != (code *)0x0) {
    if (pcVar4 == FUN_004192e0) {
      FUN_00402f60(param_1,0xbffffc19,"_HOOKKEY");
      FUN_004183e0(param_1,uVar3,1);
      FUN_00402ec0(uVar3);
      FUN_00402220(uVar3,param_1,1);
      FUN_00403050(param_1,0xfffffffe);
      FUN_00402410(param_1,0xfffffffe,0xffffffff);
      FUN_00402310(param_1,0xfffffffe);
    }
    else {
      FUN_00402c10(param_1,"external hook");
    }
    uVar6 = uVar1 & 1;
    if (uVar6 == 0) {
      puVar5 = local_1d;
    }
    else {
      local_1d[0] = 99;
      puVar5 = local_1d + 1;
    }
    if ((uVar1 & 2) != 0) {
      uVar6 = uVar6 + 1;
      *puVar5 = 0x72;
      puVar5 = local_1d + (int)uVar6;
    }
    if ((uVar1 & 4) != 0) {
      *puVar5 = 0x6c;
      puVar5 = local_1d + (int)(uVar6 + 1);
    }
    *puVar5 = 0;
    FUN_00402c10(param_1);
    iVar2 = FUN_004048d0(uVar3);
    FUN_00402af0(param_1,(long)iVar2);
    return 3;
  }
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_004192e0
// ==================================================

void FUN_004192e0(undefined8 param_1,int *param_2)

{
  int iVar1;
  
  FUN_00402f60(param_1,0xbffffc19,"_HOOKKEY");
  FUN_00402ec0(param_1);
  iVar1 = FUN_00403050(param_1,0xfffffffe);
  if (iVar1 != 6) {
    return;
  }
  FUN_00402c10(param_1,(&PTR_s_call_00425140)[*param_2]);
  if (param_2[0xc] < 0) {
    FUN_00402ab0(param_1);
  }
  else {
    FUN_00402af0();
  }
  FUN_00403620(param_1,2,0,0,0);
  return;
}



// ==================================================
// Function: FUN_00419370
// ==================================================

undefined8 FUN_00419370(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,0x10);
  FUN_00416830(param_1,&PTR_s_debug_00425180,0);
  return 1;
}



// ==================================================
// Function: FUN_004193b0
// ==================================================

undefined8 FUN_004193b0(undefined8 param_1,long param_2)

{
  undefined8 *puVar1;
  
  FUN_00402f60(param_1,0xbffffc19,param_2);
  puVar1 = (undefined8 *)FUN_004029d0(param_1,0xffffffff);
  if (puVar1[1] == 0) {
    FUN_00415000(param_1,"default %s file is closed",param_2 + 4);
  }
  return *puVar1;
}



// ==================================================
// Function: FUN_00419410
// ==================================================

int FUN_00419410(undefined8 param_1,FILE *param_2,int param_3)

{
  int iVar1;
  uint uVar2;
  int *piVar3;
  size_t sVar4;
  undefined1 *__ptr;
  int iVar5;
  long lVar6;
  size_t local_80;
  undefined1 local_78 [72];
  
  lVar6 = 0;
  iVar1 = FUN_004022f0();
  piVar3 = __errno_location();
  *piVar3 = 0;
  iVar5 = param_3;
  if (iVar1 - param_3 != 0) {
    do {
      uVar2 = FUN_00402790(param_1,iVar5,local_78);
      local_80 = (size_t)uVar2;
      if (local_80 == 0) {
        __ptr = (undefined1 *)FUN_00416350(param_1,iVar5,&local_80);
      }
      else {
        local_80 = local_80 - 1;
        __ptr = local_78;
      }
      sVar4 = fwrite(__ptr,1,local_80,param_2);
      lVar6 = lVar6 + sVar4;
      if (sVar4 < local_80) {
        iVar5 = FUN_004150d0(param_1,0,0);
        FUN_00402af0(param_1,lVar6);
        return iVar5 + 1;
      }
      iVar5 = iVar5 + 1;
    } while (iVar5 != (iVar1 - param_3) + param_3);
  }
  return 1;
}



// ==================================================
// Function: FUN_00419500
// ==================================================

void FUN_00419500(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_004193b0(param_1,"_IO_output");
  FUN_00419410(param_1,uVar1,1);
  return;
}



// ==================================================
// Function: FUN_00419520
// ==================================================

undefined8 FUN_00419520(undefined8 param_1)

{
  long lVar1;
  
  FUN_004157c0(param_1,1);
  lVar1 = FUN_004152c0(param_1,1,"FILE*");
  if (lVar1 == 0) {
    FUN_00402ab0(param_1);
    return 1;
  }
  if (*(long *)(lVar1 + 8) != 0) {
    FUN_00402c10(param_1,"file");
    return 1;
  }
  FUN_00402c10(param_1,"closed file");
  return 1;
}



// ==================================================
// Function: FUN_00419590
// ==================================================

undefined8 FUN_00419590(undefined8 param_1)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)FUN_004162d0(param_1,1,"FILE*");
  if (puVar1[1] == 0) {
    FUN_00415000(param_1,"attempt to use a closed file");
  }
  return *puVar1;
}



// ==================================================
// Function: FUN_004195e0
// ==================================================

void FUN_004195e0(undefined8 param_1)

{
  code *UNRECOVERED_JUMPTABLE;
  long lVar1;
  
  lVar1 = FUN_004162d0(param_1,1,"FILE*");
  UNRECOVERED_JUMPTABLE = *(code **)(lVar1 + 8);
  *(undefined8 *)(lVar1 + 8) = 0;
                    /* WARNING: Could not recover jumptable at 0x00419615. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(param_1);
  return;
}



// ==================================================
// Function: FUN_00419620
// ==================================================

void FUN_00419620(undefined8 param_1)

{
  FUN_00419590();
  FUN_004195e0(param_1);
  return;
}



// ==================================================
// Function: FUN_00419640
// ==================================================

undefined8 FUN_00419640(undefined8 param_1)

{
  long *plVar1;
  
  plVar1 = (long *)FUN_004162d0(param_1,1,"FILE*");
  if ((plVar1[1] != 0) && (*plVar1 != 0)) {
    FUN_004195e0(param_1);
  }
  return 0;
}



// ==================================================
// Function: FUN_00419670
// ==================================================

undefined8 FUN_00419670(undefined8 param_1)

{
  long lVar1;
  
  lVar1 = FUN_004162d0(param_1,1,"FILE*");
  *(code **)(lVar1 + 8) = FUN_00419670;
  FUN_00402ab0(param_1);
  FUN_00402c10(param_1,"cannot close standard file");
  return 2;
}



// ==================================================
// Function: FUN_004196b0
// ==================================================

void FUN_004196b0(undefined8 param_1)

{
  FILE *__stream;
  int iVar1;
  undefined8 *puVar2;
  int *piVar3;
  
  puVar2 = (undefined8 *)FUN_004162d0(param_1,1,"FILE*");
  piVar3 = __errno_location();
  __stream = (FILE *)*puVar2;
  *piVar3 = 0;
  iVar1 = fclose(__stream);
  FUN_004150d0(param_1,iVar1 == 0,0);
  return;
}



// ==================================================
// Function: FUN_00419700
// ==================================================

long FUN_00419700(undefined8 param_1)

{
  long lVar1;
  
  lVar1 = FUN_00403c80(param_1,0x10,0);
  *(undefined8 *)(lVar1 + 8) = 0;
  FUN_004152a0(param_1,"FILE*");
  return lVar1;
}



// ==================================================
// Function: FUN_00419740
// ==================================================

void FUN_00419740(undefined8 param_1)

{
  int iVar1;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 == -1) {
    FUN_00402f60(param_1,0xbffffc19,"_IO_output");
  }
  FUN_00419590(param_1);
  FUN_004195e0(param_1);
  return;
}



// ==================================================
// Function: FUN_00419780
// ==================================================

bool FUN_00419780(undefined8 param_1,FILE *param_2,size_t param_3)

{
  void *__ptr;
  size_t sVar1;
  undefined1 auStack_438 [16];
  long local_428;
  
  FUN_00415d70(param_1,auStack_438);
  __ptr = (void *)FUN_00415800(auStack_438,param_3);
  sVar1 = fread(__ptr,1,param_3,param_2);
  local_428 = local_428 + sVar1;
  FUN_00415890(auStack_438);
  return sVar1 != 0;
}



// ==================================================
// Function: FUN_004197e0
// ==================================================

void FUN_004197e0(undefined8 param_1,FILE *param_2)

{
  void *__ptr;
  size_t sVar1;
  undefined1 auStack_428 [16];
  long local_418;
  
  FUN_00415d70(param_1,auStack_428);
  do {
    __ptr = (void *)FUN_00415800(auStack_428,0x400);
    sVar1 = fread(__ptr,1,0x400,param_2);
    local_418 = local_418 + sVar1;
  } while (sVar1 == 0x400);
  FUN_00415890(auStack_428);
  return;
}



// ==================================================
// Function: FUN_00419840
// ==================================================

undefined8 FUN_00419840(undefined8 *param_1)

{
  int iVar1;
  _IO_FILE *p_Var2;
  byte *pbVar3;
  uint uVar4;
  
  iVar1 = *(int *)((long)param_1 + 0xc);
  if (iVar1 < 200) {
    *(int *)((long)param_1 + 0xc) = iVar1 + 1;
    *(char *)((long)param_1 + (long)iVar1 + 0x10) = (char)*(undefined4 *)(param_1 + 1);
    p_Var2 = (_IO_FILE *)*param_1;
    pbVar3 = (byte *)p_Var2->_IO_read_ptr;
    if (pbVar3 < p_Var2->_IO_read_end) {
      p_Var2->_IO_read_ptr = (char *)(pbVar3 + 1);
      uVar4 = (uint)*pbVar3;
    }
    else {
      uVar4 = __uflow(p_Var2);
    }
    *(uint *)(param_1 + 1) = uVar4;
    return 1;
  }
  *(undefined1 *)(param_1 + 2) = 0;
  return 0;
}



// ==================================================
// Function: FUN_004198a0
// ==================================================

int FUN_004198a0(long param_1,int param_2)

{
  ushort uVar1;
  int iVar2;
  ushort **ppuVar3;
  int iVar4;
  
  iVar4 = 0;
  ppuVar3 = __ctype_b_loc();
  while( true ) {
    if (param_2 == 0) {
      uVar1 = (*ppuVar3)[*(int *)(param_1 + 8)] & 0x800;
    }
    else {
      uVar1 = (*ppuVar3)[*(int *)(param_1 + 8)] & 0x1000;
    }
    if ((uVar1 == 0) || (iVar2 = FUN_00419840(param_1), iVar2 == 0)) break;
    iVar4 = iVar4 + 1;
  }
  return iVar4;
}



// ==================================================
// Function: FUN_00419900
// ==================================================

bool FUN_00419900(undefined8 param_1,FILE *param_2,int param_3)

{
  byte *pbVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  long local_458;
  ulong local_450;
  ulong local_448;
  
  FUN_00415d70(param_1,&local_458);
  do {
    lVar4 = 0;
    lVar3 = FUN_00415800(&local_458,0x400);
    flockfile(param_2);
    do {
      pbVar1 = (byte *)param_2->_IO_read_ptr;
      if (pbVar1 < param_2->_IO_read_end) {
        param_2->_IO_read_ptr = (char *)(pbVar1 + 1);
        uVar2 = (uint)*pbVar1;
      }
      else {
        uVar2 = __uflow(param_2);
        if (uVar2 == 0xffffffff) {
          funlockfile(param_2);
          local_448 = local_448 + lVar4;
          FUN_00415890(&local_458);
          lVar3 = FUN_00402970(param_1,0xffffffff);
          return lVar3 != 0;
        }
      }
      if (uVar2 == 10) {
        funlockfile(param_2);
        local_448 = lVar4 + local_448;
        if (param_3 == 1) {
          FUN_00415890(&local_458);
        }
        else {
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          *(undefined1 *)(local_458 + local_448) = 10;
          local_448 = local_448 + 1;
          FUN_00415890(&local_458);
        }
        return true;
      }
      *(char *)(lVar3 + lVar4) = (char)uVar2;
      lVar4 = lVar4 + 1;
    } while (lVar4 != 0x400);
    funlockfile(param_2);
    local_448 = local_448 + 0x400;
  } while( true );
}



// ==================================================
// Function: FUN_00419a50
// ==================================================

ulong FUN_00419a50(undefined8 param_1,FILE *param_2,int param_3)

{
  char cVar1;
  byte *pbVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  int *piVar6;
  char *pcVar7;
  lconv *plVar8;
  ushort **ppuVar9;
  long lVar10;
  ulong uVar11;
  undefined *puVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int local_11c;
  FILE *local_118;
  uint local_110;
  int local_10c;
  undefined1 local_108 [216];
  
  iVar3 = FUN_004022f0();
  clearerr(param_2);
  piVar6 = __errno_location();
  *piVar6 = 0;
  if (iVar3 == 1) {
    iVar13 = param_3 + 1;
    uVar4 = FUN_00419900(param_1,param_2,1);
LAB_00419aa0:
    iVar3 = ferror(param_2);
    if (iVar3 != 0) {
LAB_00419df0:
      uVar11 = FUN_004150d0(param_1,0,0);
      return uVar11;
    }
    if (uVar4 != 0) goto LAB_00419ab9;
  }
  else {
    FUN_00415350(param_1,iVar3 + 0x13,"too many arguments");
    iVar3 = iVar3 + -2;
    iVar13 = param_3;
    do {
      iVar3 = iVar3 + iVar13;
      iVar14 = iVar13;
      while( true ) {
        iVar15 = iVar3 - iVar14;
        iVar13 = FUN_004025c0(param_1,iVar14);
        if (iVar13 == 3) break;
        pcVar7 = (char *)FUN_00416350(param_1,iVar14,0);
        cVar1 = *pcVar7;
        if (cVar1 == '*') {
          cVar1 = pcVar7[1];
        }
        if (cVar1 == 'a') {
          FUN_004197e0(param_1,param_2);
        }
        else {
          if (cVar1 < 'b') {
            if (cVar1 != 'L') {
LAB_00419d80:
              uVar11 = FUN_004154c0(param_1,iVar14,"invalid format");
              return uVar11;
            }
            uVar4 = FUN_00419900(param_1,param_2,0);
            goto LAB_00419cb9;
          }
          if (cVar1 == 'l') {
            uVar4 = FUN_00419900(param_1,param_2,1);
            goto LAB_00419cb9;
          }
          if (cVar1 != 'n') goto LAB_00419d80;
          local_10c = 0;
          local_118 = param_2;
          plVar8 = localeconv();
          cVar1 = *plVar8->decimal_point;
          flockfile(local_118);
          ppuVar9 = __ctype_b_loc();
          do {
            pbVar2 = (byte *)local_118->_IO_read_ptr;
            if (pbVar2 < local_118->_IO_read_end) {
              local_118->_IO_read_ptr = (char *)(pbVar2 + 1);
              local_110 = (uint)*pbVar2;
            }
            else {
              local_110 = __uflow(local_118);
            }
          } while ((*(byte *)((long)*ppuVar9 + (long)(int)local_110 * 2 + 1) & 0x20) != 0);
          if ((local_110 - 0x2b & 0xfffffffd) == 0) {
            FUN_00419840(&local_118);
          }
          if ((local_110 == 0x30) && (iVar13 = FUN_00419840(&local_118), iVar13 != 0)) {
            if (((local_110 & 0xffffffdf) == 0x58) &&
               (iVar13 = FUN_00419840(&local_118), iVar13 != 0)) {
              iVar13 = 1;
              local_11c = 0;
            }
            else {
              iVar13 = 0;
              local_11c = 1;
            }
          }
          else {
            iVar13 = 0;
            local_11c = 0;
          }
          iVar5 = FUN_004198a0(&local_118,iVar13);
          local_11c = local_11c + iVar5;
          if ((((int)cVar1 == local_110) || (local_110 == 0x2e)) &&
             (iVar5 = FUN_00419840(&local_118), iVar5 != 0)) {
            iVar5 = FUN_004198a0(&local_118,iVar13);
            local_11c = local_11c + iVar5;
          }
          if (0 < local_11c) {
            puVar12 = &DAT_004252f3;
            if (iVar13 == 0) {
              puVar12 = &DAT_004252f6;
            }
            if (((local_110 == (-(uint)(iVar13 == 0) & 0xfffffff5) + 0x70) ||
                ((int)(char)puVar12[1] == local_110)) &&
               (iVar13 = FUN_00419840(&local_118), iVar13 != 0)) {
              if ((local_110 - 0x2b & 0xfffffffd) == 0) {
                FUN_00419840(&local_118);
              }
              FUN_004198a0(&local_118,0);
            }
          }
          ungetc(local_110,local_118);
          funlockfile(local_118);
          local_108[local_10c] = 0;
          lVar10 = FUN_004027d0(param_1,local_108);
          if (lVar10 == 0) {
            FUN_00402ab0(param_1);
            goto LAB_00419cd3;
          }
        }
        iVar13 = iVar14 + 1;
        iVar14 = iVar13;
        if (iVar15 == 0) {
          iVar3 = ferror(param_2);
          if (iVar3 == 0) goto LAB_00419ab9;
          goto LAB_00419df0;
        }
      }
      lVar10 = FUN_00416510(param_1,iVar14);
      if (lVar10 == 0) {
        iVar3 = getc(param_2);
        ungetc(iVar3,param_2);
        FUN_00402c10(param_1,&DAT_004258ec);
        uVar4 = (uint)(iVar3 != -1);
      }
      else {
        uVar4 = FUN_00419780(param_1,param_2,lVar10);
      }
LAB_00419cb9:
      iVar13 = iVar14 + 1;
      iVar3 = iVar15 + -1;
      if (iVar15 == 0) goto LAB_00419aa0;
    } while (uVar4 != 0);
LAB_00419cd3:
    iVar13 = iVar14 + 1;
    iVar3 = ferror(param_2);
    if (iVar3 != 0) goto LAB_00419df0;
  }
  FUN_00402310(param_1,0xfffffffe);
  FUN_00402ab0(param_1);
LAB_00419ab9:
  return (ulong)(uint)(iVar13 - param_3);
}



// ==================================================
// Function: FUN_00419ec0
// ==================================================

void FUN_00419ec0(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_004193b0(param_1,"_IO_input");
  FUN_00419a50(param_1,uVar1,1);
  return;
}



// ==================================================
// Function: FUN_00419ee0
// ==================================================

void FUN_00419ee0(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_00419590();
  FUN_00419a50(param_1,uVar1,2);
  return;
}



// ==================================================
// Function: FUN_00419f00
// ==================================================

void FUN_00419f00(undefined8 param_1,FILE *param_2)

{
  int iVar1;
  int *piVar2;
  
  piVar2 = __errno_location();
  *piVar2 = 0;
  iVar1 = fflush(param_2);
  FUN_004150d0(param_1,iVar1 == 0,0);
  return;
}



// ==================================================
// Function: FUN_00419f40
// ==================================================

void FUN_00419f40(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_004193b0(param_1,"_IO_output");
  FUN_00419f00(param_1,uVar1);
  return;
}



// ==================================================
// Function: FUN_00419f60
// ==================================================

void FUN_00419f60(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_00419590();
  FUN_00419f00(param_1,uVar1);
  return;
}



// ==================================================
// Function: FUN_00419f80
// ==================================================

undefined8 FUN_00419f80(undefined8 param_1)

{
  char *__command;
  char *__modes;
  undefined8 *puVar1;
  int *piVar2;
  FILE *pFVar3;
  undefined8 uVar4;
  
  __command = (char *)FUN_00416350(param_1,1,0);
  __modes = (char *)FUN_00416390(param_1,2,&DAT_00425ca8,0);
  puVar1 = (undefined8 *)FUN_00419700();
  if (((*__modes != 'r') && (*__modes != 'w')) || (__modes[1] != '\0')) {
    FUN_004154c0(param_1,2,"invalid mode");
  }
  piVar2 = __errno_location();
  *piVar2 = 0;
  fflush((FILE *)0x0);
  pFVar3 = popen(__command,__modes);
  puVar1[1] = FUN_0041a050;
  *puVar1 = pFVar3;
  if (pFVar3 == (FILE *)0x0) {
    uVar4 = FUN_004150d0(param_1,0,__command);
    return uVar4;
  }
  return 1;
}



// ==================================================
// Function: FUN_0041a050
// ==================================================

void FUN_0041a050(undefined8 param_1)

{
  FILE *__stream;
  int iVar1;
  undefined8 *puVar2;
  int *piVar3;
  
  puVar2 = (undefined8 *)FUN_004162d0(param_1,1,"FILE*");
  piVar3 = __errno_location();
  __stream = (FILE *)*puVar2;
  *piVar3 = 0;
  iVar1 = pclose(__stream);
  FUN_00415160(param_1,iVar1);
  return;
}



// ==================================================
// Function: FUN_0041a090
// ==================================================

void FUN_0041a090(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = FUN_00419590();
  FUN_00402590(param_1,1);
  FUN_00419410(param_1,uVar1,2);
  return;
}



// ==================================================
// Function: FUN_0041a0d0
// ==================================================

void FUN_0041a0d0(undefined8 param_1,undefined8 param_2,long param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)FUN_00419700();
  *puVar1 = param_2;
  puVar1[1] = FUN_00419670;
  if (param_3 != 0) {
    FUN_00402590(param_1,0xffffffff);
    FUN_004032b0(param_1,0xbffffc19,param_3);
  }
  FUN_004032b0(param_1,0xfffffffe,param_4);
  return;
}



// ==================================================
// Function: FUN_0041a140
// ==================================================

undefined8 FUN_0041a140(undefined8 param_1)

{
  char *__filename;
  char *__modes;
  undefined8 *puVar1;
  char *pcVar2;
  size_t sVar3;
  size_t sVar4;
  int *piVar5;
  FILE *pFVar6;
  undefined8 uVar7;
  
  __filename = (char *)FUN_00416350(param_1,1,0);
  __modes = (char *)FUN_00416390(param_1,2,&DAT_00425ca8,0);
  puVar1 = (undefined8 *)FUN_00419700(param_1);
  *puVar1 = 0;
  puVar1[1] = FUN_004196b0;
  if (*__modes != '\0') {
    pcVar2 = strchr("rwa",(int)*__modes);
    if (pcVar2 != (char *)0x0) {
      pcVar2 = __modes + 2;
      if (__modes[1] != '+') {
        pcVar2 = __modes + 1;
      }
      sVar3 = strspn(pcVar2,"b");
      sVar4 = strlen(pcVar2);
      if (sVar3 == sVar4) goto LAB_0041a1eb;
    }
  }
  FUN_004154c0(param_1,2,"invalid mode");
LAB_0041a1eb:
  piVar5 = __errno_location();
  *piVar5 = 0;
  pFVar6 = fopen64(__filename,__modes);
  *puVar1 = pFVar6;
  if (pFVar6 != (FILE *)0x0) {
    return 1;
  }
  uVar7 = FUN_004150d0(param_1,0,__filename);
  return uVar7;
}



// ==================================================
// Function: FUN_0041a240
// ==================================================

void FUN_0041a240(undefined8 param_1,undefined4 param_2)

{
  int iVar1;
  
  iVar1 = FUN_004022f0();
  if (0xfa < iVar1 + -1) {
    FUN_004154c0(param_1,0xfc,"too many arguments");
  }
  FUN_00402590(param_1,1);
  FUN_00402af0(param_1,(long)(iVar1 + -1));
  FUN_00402e80(param_1,param_2);
  FUN_00402410(param_1,2,3);
  FUN_00402dc0(param_1,FUN_0041a2f0,iVar1 + 2);
  return;
}



// ==================================================
// Function: FUN_0041a2d0
// ==================================================

undefined8 FUN_0041a2d0(undefined8 param_1)

{
  FUN_00419590();
  FUN_0041a240(param_1,0);
  return 1;
}



// ==================================================
// Function: FUN_0041a2f0
// ==================================================

ulong FUN_0041a2f0(undefined8 param_1)

{
  int iVar1;
  uint uVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  ulong uVar5;
  int iVar6;
  int iVar7;
  
  puVar3 = (undefined8 *)FUN_004029d0(param_1,0xbffffc18);
  iVar1 = FUN_00402840(param_1,0xbffffc17,0);
  if (puVar3[1] == 0) {
    uVar5 = FUN_00415000(param_1,"file is already closed");
    return uVar5;
  }
  FUN_00402310(param_1,1);
  FUN_00415350(param_1,iVar1,"too many arguments");
  if (0 < iVar1) {
    iVar6 = -0x400003eb;
    do {
      iVar7 = iVar6 + -1;
      FUN_00402590(param_1,iVar6);
      iVar6 = iVar7;
    } while (iVar7 != -0x400003eb - iVar1);
  }
  uVar2 = FUN_00419a50(param_1,*puVar3,2);
  uVar5 = (ulong)uVar2;
  iVar1 = FUN_00402890(param_1,-uVar2);
  if (iVar1 == 0) {
    if (1 < (int)uVar2) {
      uVar4 = FUN_004028b0(param_1,1 - uVar2,0);
      uVar5 = FUN_00415000(param_1,&DAT_00422585,uVar4);
      return uVar5;
    }
    uVar2 = FUN_00402890(param_1,0xbffffc16);
    uVar5 = (ulong)uVar2;
    if (uVar2 != 0) {
      uVar5 = 0;
      FUN_00402310(param_1,0);
      FUN_00402590(param_1,0xbffffc18);
      FUN_004195e0(param_1);
    }
  }
  return uVar5;
}



// ==================================================
// Function: FUN_0041a440
// ==================================================

void FUN_0041a440(undefined8 param_1)

{
  int iVar1;
  FILE *__stream;
  size_t __n;
  int *piVar2;
  
  __stream = (FILE *)FUN_00419590();
  iVar1 = FUN_004163f0(param_1,2,0,&PTR_DAT_00425420);
  __n = FUN_00416580(param_1,3,0x400);
  piVar2 = __errno_location();
  *piVar2 = 0;
  iVar1 = setvbuf(__stream,(char *)0x0,*(int *)(&DAT_00425400 + (long)iVar1 * 4),__n);
  FUN_004150d0(param_1,iVar1 == 0,0);
  return;
}



// ==================================================
// Function: FUN_0041a4c0
// ==================================================

undefined8 FUN_0041a4c0(undefined8 param_1)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)FUN_004162d0(param_1,1,"FILE*");
  if (puVar1[1] != 0) {
    FUN_00402ce0(param_1,"file (%p)",*puVar1);
    return 1;
  }
  FUN_00402c10(param_1,"file (closed)");
  return 1;
}



// ==================================================
// Function: FUN_0041a510
// ==================================================

undefined8 FUN_0041a510(undefined8 param_1)

{
  undefined8 *puVar1;
  int *piVar2;
  FILE *pFVar3;
  undefined8 uVar4;
  
  puVar1 = (undefined8 *)FUN_00419700();
  *puVar1 = 0;
  puVar1[1] = FUN_004196b0;
  piVar2 = __errno_location();
  *piVar2 = 0;
  pFVar3 = tmpfile64();
  *puVar1 = pFVar3;
  if (pFVar3 != (FILE *)0x0) {
    return 1;
  }
  uVar4 = FUN_004150d0(param_1,0,0);
  return uVar4;
}



// ==================================================
// Function: FUN_0041a570
// ==================================================

void FUN_0041a570(undefined8 param_1,char *param_2,char *param_3)

{
  undefined8 *puVar1;
  FILE *pFVar2;
  int *piVar3;
  char *pcVar4;
  
  puVar1 = (undefined8 *)FUN_00419700();
  *puVar1 = 0;
  puVar1[1] = FUN_004196b0;
  pFVar2 = fopen64(param_2,param_3);
  *puVar1 = pFVar2;
  if (pFVar2 != (FILE *)0x0) {
    return;
  }
  piVar3 = __errno_location();
  pcVar4 = strerror(*piVar3);
  FUN_00415000(param_1,"cannot open file \'%s\' (%s)",param_2,pcVar4);
  return;
}



// ==================================================
// Function: FUN_0041a5f0
// ==================================================

undefined8 FUN_0041a5f0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (0 < iVar1) {
    lVar2 = FUN_004028b0(param_1,1,0);
    if (lVar2 == 0) {
      FUN_00419590(param_1);
      FUN_00402590(param_1,1);
    }
    else {
      FUN_0041a570(param_1,lVar2,param_3);
    }
    FUN_004032b0(param_1,0xbffffc19,param_2);
  }
  FUN_00402f60(param_1,0xbffffc19,param_2);
  return 1;
}



// ==================================================
// Function: FUN_0041a680
// ==================================================

void FUN_0041a680(undefined8 param_1)

{
  FUN_0041a5f0(param_1,"_IO_output","w");
  return;
}



// ==================================================
// Function: FUN_0041a690
// ==================================================

void FUN_0041a690(undefined8 param_1)

{
  FUN_0041a5f0(param_1,"_IO_input",&DAT_00425ca8);
  return;
}



// ==================================================
// Function: FUN_0041a6a0
// ==================================================

undefined8 FUN_0041a6a0(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 == -1) {
    FUN_00402ab0(param_1);
  }
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 == 0) {
    FUN_00402f60(param_1,0xbffffc19,"_IO_input");
    FUN_00402520(param_1,0xffffffff,1);
    FUN_00402310(param_1,0xfffffffe);
    FUN_00419590(param_1);
    FUN_0041a240(param_1,0);
    return 1;
  }
  uVar2 = FUN_00416350(param_1,1,0);
  FUN_0041a570(param_1,uVar2,&DAT_00425ca8);
  FUN_00402520(param_1,0xffffffff,1);
  FUN_00402310(param_1,0xfffffffe);
  FUN_0041a240(param_1,1);
  FUN_00402ab0(param_1);
  FUN_00402ab0(param_1);
  FUN_00402590(param_1,1);
  return 4;
}



// ==================================================
// Function: FUN_0041a7a0
// ==================================================

undefined8 FUN_0041a7a0(undefined8 param_1)

{
  int iVar1;
  FILE *__stream;
  __off64_t _Var2;
  int *piVar3;
  undefined8 uVar4;
  
  __stream = (FILE *)FUN_00419590();
  iVar1 = FUN_004163f0(param_1,2,&DAT_00425373,&PTR_s_set_004253e0);
  _Var2 = FUN_00416580(param_1,3,0);
  piVar3 = __errno_location();
  iVar1 = *(int *)(&DAT_00425388 + (long)iVar1 * 4);
  *piVar3 = 0;
  iVar1 = fseeko64(__stream,_Var2,iVar1);
  if (iVar1 == 0) {
    _Var2 = ftello64(__stream);
    FUN_00402af0(param_1,_Var2);
    return 1;
  }
  uVar4 = FUN_004150d0(param_1,0,0);
  return uVar4;
}



// ==================================================
// Function: FUN_0041a840
// ==================================================

undefined8 FUN_0041a840(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,0xb);
  FUN_00416830(param_1,&DAT_00425520,0);
  FUN_00415210(param_1,"FILE*");
  FUN_00416830(param_1,&PTR_s___index_00425440,0);
  FUN_00403130(param_1,0,7);
  FUN_00416830(param_1,&PTR_s_read_004254a0,0);
  FUN_004032b0(param_1,0xfffffffe,"__index");
  FUN_00402310(param_1,0xfffffffe);
  FUN_0041a0d0(param_1,stdin,"_IO_input","stdin");
  FUN_0041a0d0(param_1,stdout,"_IO_output","stdout");
  FUN_0041a0d0(param_1,stderr,0,"stderr");
  return 1;
}



// ==================================================
// Function: FUN_0041a920
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_0041a920(double param_1,undefined8 param_2)

{
  if ((_DAT_004237d0 <= param_1) && (param_1 < _DAT_004237d8)) {
    FUN_00402af0(param_2,(long)param_1);
    return;
  }
  FUN_00402ad0();
  return;
}



// ==================================================
// Function: FUN_0041a950
// ==================================================

void FUN_0041a950(undefined8 param_1,ulong *param_2,ulong param_3,ulong param_4)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  ulong uVar5;
  int iVar6;
  
  iVar6 = 0x10;
  uVar1 = 0;
  uVar4 = 0xff;
  uVar2 = param_4;
  uVar5 = param_3;
  do {
    uVar2 = uVar2 ^ uVar5;
    uVar1 = uVar1 ^ uVar4;
    uVar5 = uVar5 ^ uVar1;
    uVar1 = uVar1 >> 0x13 | uVar1 << 0x2d;
    uVar3 = uVar4 << 0x11;
    uVar4 = uVar4 ^ uVar2;
    uVar2 = uVar3 ^ uVar2;
    iVar6 = iVar6 + -1;
  } while (iVar6 != 0);
  param_2[2] = uVar2;
  *param_2 = uVar5;
  param_2[1] = uVar4;
  param_2[3] = uVar1;
  FUN_00402af0(param_1,param_3);
  FUN_00402af0(param_1,param_4);
  return;
}



// ==================================================
// Function: FUN_0041a9c0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0041a9c0(undefined8 param_1)

{
  double dVar1;
  
  dVar1 = (double)FUN_00416480(param_1,1);
  FUN_00402ad0(dVar1 * _DAT_004258b0,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041a9f0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0041a9f0(undefined8 param_1)

{
  double dVar1;
  
  dVar1 = (double)FUN_00416480(param_1,1);
  FUN_00402ad0(dVar1 * _DAT_004258b8,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041aa20
// ==================================================

undefined8 FUN_0041aa20(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  tan(__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041aa50
// ==================================================

undefined8 FUN_0041aa50(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  if (__x < 0.0) {
    sqrt(__x);
  }
  FUN_00402ad0(SQRT(__x),param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041aaa0
// ==================================================

undefined8 FUN_0041aaa0(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  sin(__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041aad0
// ==================================================

undefined8 FUN_0041aad0(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  iVar1 = FUN_004022f0();
  if (iVar1 < 1) {
    iVar4 = 1;
    FUN_004154c0(param_1,1,"value expected");
  }
  else {
    iVar4 = 1;
    if (iVar1 != 1) {
      iVar3 = 2;
      iVar4 = 1;
      do {
        iVar2 = FUN_00402710(param_1,iVar3,iVar4,1);
        if (iVar2 != 0) {
          iVar4 = iVar3;
        }
        iVar3 = iVar3 + 1;
      } while (iVar1 + 1 != iVar3);
    }
  }
  FUN_00402590(param_1,iVar4);
  return 1;
}



// ==================================================
// Function: FUN_0041ab60
// ==================================================

undefined8 FUN_0041ab60(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  iVar1 = FUN_004022f0();
  if (iVar1 < 1) {
    iVar4 = 1;
    FUN_004154c0(param_1,1,"value expected");
  }
  else {
    iVar4 = 1;
    if (iVar1 != 1) {
      iVar3 = 2;
      iVar4 = 1;
      do {
        iVar2 = FUN_00402710(param_1,iVar4,iVar3,1);
        if (iVar2 != 0) {
          iVar4 = iVar3;
        }
        iVar3 = iVar3 + 1;
      } while (iVar1 + 1 != iVar3);
    }
  }
  FUN_00402590(param_1,iVar4);
  return 1;
}



// ==================================================
// Function: FUN_0041abf0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0041abf0(undefined8 param_1)

{
  int iVar1;
  double dVar2;
  double dVar3;
  
  dVar2 = (double)FUN_00416480(param_1,1);
  iVar1 = FUN_004025c0(param_1,2);
  if (iVar1 < 1) {
    dVar2 = log(dVar2);
  }
  else {
    dVar3 = (double)FUN_00416480(param_1,2);
    if (dVar3 == _DAT_004235c0) {
      dVar2 = log2(dVar2);
    }
    else if (dVar3 == _DAT_004258c0) {
      dVar2 = log10(dVar2);
    }
    else {
      dVar2 = log(dVar2);
      dVar3 = log(dVar3);
      dVar2 = dVar2 / dVar3;
    }
  }
  FUN_00402ad0(dVar2,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041acc0
// ==================================================

undefined8 FUN_0041acc0(undefined8 param_1)

{
  int __exponent;
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  __exponent = FUN_00416510(param_1,2);
  ldexp(__x,__exponent);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041ad10
// ==================================================

undefined8 FUN_0041ad10(undefined8 param_1)

{
  ulong uVar1;
  ulong uVar2;
  
  uVar1 = FUN_00416510(param_1,1);
  uVar2 = FUN_00416510(param_1,2);
  FUN_00402e80(param_1,uVar1 < uVar2);
  return 1;
}



// ==================================================
// Function: FUN_0041ad50
// ==================================================

undefined8 FUN_0041ad50(undefined8 param_1)

{
  double __x;
  int local_c;
  
  __x = (double)FUN_00416480(param_1,1);
  frexp(__x,&local_c);
  FUN_00402ad0(param_1);
  FUN_00402af0(param_1,(long)local_c);
  return 2;
}



// ==================================================
// Function: FUN_0041ad90
// ==================================================

undefined8 FUN_0041ad90(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  exp(__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041adc0
// ==================================================

undefined8 FUN_0041adc0(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  cos(__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041adf0
// ==================================================

undefined8 FUN_0041adf0(undefined8 param_1)

{
  double __y;
  double __x;
  
  __y = (double)FUN_00416480(param_1,1);
  __x = (double)FUN_004164d0(DAT_004235d0,param_1,2);
  atan2(__y,__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041ae50
// ==================================================

undefined8 FUN_0041ae50(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  asin(__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041ae80
// ==================================================

undefined8 FUN_0041ae80(undefined8 param_1)

{
  double __x;
  
  __x = (double)FUN_00416480(param_1,1);
  acos(__x);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041aeb0
// ==================================================

undefined8 FUN_0041aeb0(undefined8 param_1)

{
  ulong uVar1;
  int iVar2;
  uint uVar3;
  ulong *puVar4;
  ulong uVar5;
  long lVar6;
  ulong uVar7;
  ulong uVar8;
  
  puVar4 = (ulong *)FUN_004029d0(param_1,0xbffffc18);
  iVar2 = FUN_004025c0(param_1,1);
  if (iVar2 == -1) {
    uVar3 = thunk_FUN_00414c10(param_1);
    uVar1 = puVar4[1];
    uVar5 = (ulong)uVar3;
    uVar7 = puVar4[3] ^ uVar1;
    uVar8 = puVar4[2] ^ *puVar4;
    lVar6 = (uVar1 * 0x280 | uVar1 * 5 >> 0x39) * 9;
    *puVar4 = *puVar4 ^ uVar7;
    puVar4[3] = uVar7 >> 0x13 | uVar7 << 0x2d;
    puVar4[1] = uVar1 ^ uVar8;
    puVar4[2] = uVar1 << 0x11 ^ uVar8;
  }
  else {
    uVar5 = FUN_00416510(param_1,1);
    lVar6 = FUN_00416580(param_1,2,0);
  }
  FUN_0041a950(param_1,puVar4,uVar5,lVar6);
  return 2;
}



// ==================================================
// Function: FUN_0041af70
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0041af70(undefined8 param_1)

{
  byte bVar1;
  ulong uVar2;
  int iVar3;
  ulong *puVar4;
  undefined8 uVar5;
  long lVar6;
  long lVar7;
  byte bVar8;
  ulong uVar9;
  ulong uVar10;
  ulong uVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  ulong uVar16;
  
  puVar4 = (ulong *)FUN_004029d0(param_1,0xbffffc18);
  uVar11 = puVar4[1];
  uVar10 = puVar4[3] ^ uVar11;
  uVar13 = puVar4[2] ^ *puVar4;
  uVar12 = (uVar11 * 0x280 | uVar11 * 5 >> 0x39) * 9;
  *puVar4 = *puVar4 ^ uVar10;
  puVar4[3] = uVar10 >> 0x13 | uVar10 << 0x2d;
  puVar4[1] = uVar11 ^ uVar13;
  puVar4[2] = uVar11 << 0x11 ^ uVar13;
  iVar3 = FUN_004022f0(param_1);
  if (iVar3 == 1) {
    lVar6 = 1;
    lVar7 = FUN_00416510(param_1,1);
    if (lVar7 == 0) {
      FUN_00402af0(param_1,uVar12);
      return 1;
    }
  }
  else {
    if (iVar3 != 2) {
      if (iVar3 == 0) {
        FUN_00402ad0((double)(uVar12 >> 0xb) * _DAT_004258c8,param_1);
        return 1;
      }
      uVar5 = FUN_00415000(param_1,"wrong number of arguments");
      return uVar5;
    }
    lVar6 = FUN_00416510(param_1,1);
    lVar7 = FUN_00416510(param_1,2);
  }
  if (lVar7 < lVar6) {
    FUN_004154c0(param_1,1,"interval is empty");
  }
  uVar10 = lVar7 - lVar6;
  uVar11 = uVar10;
  if ((uVar10 + 1 & uVar10) != 0) {
    bVar8 = 1;
    do {
      bVar1 = bVar8 & 0x3f;
      bVar8 = bVar8 * '\x02';
      uVar11 = uVar11 | uVar11 >> bVar1;
    } while ((uVar11 + 1 & uVar11) != 0);
  }
  uVar12 = uVar12 & uVar11;
  if (uVar10 < uVar12) {
    uVar13 = *puVar4;
    uVar9 = puVar4[1];
    uVar15 = puVar4[2];
    uVar14 = puVar4[3];
    do {
      uVar2 = uVar9 * 5;
      uVar14 = uVar14 ^ uVar9;
      uVar12 = uVar9 * 0x280;
      uVar16 = uVar15 ^ uVar13;
      uVar13 = uVar13 ^ uVar14;
      uVar15 = uVar9 << 0x11 ^ uVar16;
      uVar14 = uVar14 >> 0x13 | uVar14 << 0x2d;
      uVar9 = uVar9 ^ uVar16;
      uVar12 = (uVar12 | uVar2 >> 0x39) * 9 & uVar11;
    } while (uVar10 < uVar12);
    *puVar4 = uVar13;
    puVar4[1] = uVar9;
    puVar4[2] = uVar15;
    puVar4[3] = uVar14;
  }
  FUN_00402af0(param_1,uVar12 + lVar6);
  return 1;
}



// ==================================================
// Function: FUN_0041b170
// ==================================================

undefined8 FUN_0041b170(undefined8 param_1)

{
  int iVar1;
  char *pcVar2;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 != 3) {
    FUN_004157c0();
    FUN_00402ab0(param_1);
    return 1;
  }
  iVar1 = FUN_00402610(param_1,1);
  pcVar2 = "integer";
  if (iVar1 == 0) {
    pcVar2 = "float";
  }
  FUN_00402c10(param_1,pcVar2);
  return 1;
}



// ==================================================
// Function: FUN_0041b1d0
// ==================================================

undefined8 FUN_0041b1d0(undefined8 param_1)

{
  int iVar1;
  double dVar2;
  
  iVar1 = FUN_00402610(param_1,1);
  if (iVar1 != 0) {
    FUN_00402310();
    return 1;
  }
  dVar2 = (double)FUN_00416480(param_1,1);
  if ((double)((ulong)dVar2 & DAT_004235e0) < DAT_004235c8) {
    dVar2 = (double)(~DAT_004235e0 & (ulong)dVar2 |
                    (ulong)((double)(long)dVar2 +
                           (double)(-(ulong)((double)(long)dVar2 < dVar2) & DAT_004235d0)));
  }
  FUN_0041a920(dVar2,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041b270
// ==================================================

undefined8 FUN_0041b270(undefined8 param_1)

{
  int iVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  
  iVar1 = FUN_00402610(param_1,1);
  if (iVar1 == 0) {
    dVar2 = (double)FUN_00416480(param_1,1);
    dVar4 = dVar2;
    if (dVar2 < 0.0) {
      if ((double)((ulong)dVar2 & DAT_004235e0) < DAT_004235c8) {
        dVar4 = (double)((ulong)((double)(-(ulong)((double)(long)dVar2 < dVar2) & DAT_004235d0) +
                                (double)(long)dVar2) | ~DAT_004235e0 & (ulong)dVar2);
      }
    }
    else if ((double)((ulong)dVar2 & DAT_004235e0) < DAT_004235c8) {
      dVar4 = (double)((ulong)((double)(long)dVar2 -
                              (double)(-(ulong)(dVar2 < (double)(long)dVar2) & DAT_004235d0)) |
                      ~DAT_004235e0 & (ulong)dVar2);
    }
    FUN_0041a920(dVar4,param_1);
    dVar3 = 0.0;
    if (dVar2 != dVar4) {
      dVar3 = dVar2 - dVar4;
    }
    FUN_00402ad0(dVar3,param_1);
    return 2;
  }
  FUN_00402310();
  FUN_00402ad0(0,param_1);
  return 2;
}



// ==================================================
// Function: FUN_0041b3a0
// ==================================================

undefined8 FUN_0041b3a0(undefined8 param_1)

{
  int iVar1;
  double dVar2;
  
  iVar1 = FUN_00402610(param_1,1);
  if (iVar1 != 0) {
    FUN_00402310();
    return 1;
  }
  dVar2 = (double)FUN_00416480(param_1,1);
  if ((double)((ulong)dVar2 & DAT_004235e0) < DAT_004235c8) {
    dVar2 = (double)(~DAT_004235e0 & (ulong)dVar2 |
                    (ulong)((double)(long)dVar2 -
                           (double)(-(ulong)(dVar2 < (double)(long)dVar2) & DAT_004235d0)));
  }
  FUN_0041a920(dVar2,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041b440
// ==================================================

undefined8 FUN_0041b440(undefined8 param_1)

{
  undefined8 uVar1;
  int local_c;
  
  uVar1 = FUN_00402840(param_1,1,&local_c);
  if (local_c == 0) {
    FUN_004157c0(param_1,1);
    FUN_00402ab0(param_1);
  }
  else {
    FUN_00402af0(param_1,uVar1);
  }
  return 1;
}



// ==================================================
// Function: FUN_0041b490
// ==================================================

undefined8 FUN_0041b490(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  ulong uVar3;
  
  iVar1 = FUN_00402610(param_1,1);
  if (iVar1 != 0) {
    lVar2 = FUN_00402840(param_1,1,0);
    if (lVar2 < 0) {
      lVar2 = -lVar2;
    }
    FUN_00402af0(param_1,lVar2);
    return 1;
  }
  uVar3 = FUN_00416480(param_1,1);
  FUN_00402ad0(uVar3 & DAT_004235e0,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041b500
// ==================================================

undefined8 FUN_0041b500(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  double __y;
  double __x;
  
  iVar1 = FUN_00402610(param_1,1);
  if ((iVar1 != 0) && (iVar1 = FUN_00402610(param_1,2), iVar1 != 0)) {
    lVar2 = FUN_00402840(param_1,2,0);
    if (lVar2 + 1U < 2) {
      if (lVar2 == 0) {
        FUN_004154c0(param_1,2,"zero");
      }
      FUN_00402af0(param_1,0);
      return 1;
    }
    lVar3 = FUN_00402840(param_1,1,0);
    FUN_00402af0(param_1,lVar3 % lVar2);
    return 1;
  }
  __y = (double)FUN_00416480(param_1,2);
  __x = (double)FUN_00416480(param_1,1);
  fmod(__x,__y);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041b5e0
// ==================================================

undefined8 FUN_0041b5e0(undefined8 param_1)

{
  undefined4 uVar1;
  undefined8 uVar2;
  
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,0x1d);
  FUN_00416830(param_1,&PTR_DAT_004256a0,0);
  FUN_00402ad0(DAT_004258d0,param_1);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425612);
  FUN_00402ad0(DAT_004258d8,param_1);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425615);
  FUN_00402af0(param_1,0x7fffffffffffffff);
  FUN_004032b0(param_1,0xfffffffe,"maxinteger");
  FUN_00402af0(param_1,0x8000000000000000);
  FUN_004032b0(param_1,0xfffffffe,"mininteger");
  uVar2 = FUN_00403c80(param_1,0x20,0);
  uVar1 = thunk_FUN_00414c10(param_1);
  FUN_0041a950(param_1,uVar2,uVar1,0);
  FUN_00402310(param_1,0xfffffffd);
  FUN_00416830(param_1,&PTR_s_random_00425880,1);
  return 1;
}



// ==================================================
// Function: FUN_0041b700
// ==================================================

void FUN_0041b700(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  undefined1 auStack_448 [16];
  long local_438;
  
  iVar1 = FUN_00402f60(param_1,0xbffffc18,"searchers");
  if (iVar1 != 5) {
    FUN_00415000(param_1,"\'package.searchers\' must be a table");
  }
  lVar3 = 1;
  FUN_00415d70(param_1,auStack_448);
  FUN_00415850(auStack_448,&DAT_004258ea);
  while( true ) {
    iVar1 = FUN_00403090(param_1,3,lVar3);
    if (iVar1 == 0) {
      FUN_00402310(param_1,0xfffffffe);
      local_438 = local_438 + -2;
      FUN_00415890(auStack_448);
      uVar2 = FUN_004028b0(param_1,0xffffffff,0);
      FUN_00415000(param_1,"module \'%s\' not found:%s",param_2,uVar2);
    }
    FUN_00402c10(param_1,param_2);
    FUN_00403620(param_1,1,2,0,0);
    iVar1 = FUN_004025c0(param_1,0xfffffffe);
    if (iVar1 == 6) break;
    iVar1 = FUN_00402650(param_1,0xfffffffe);
    if (iVar1 == 0) {
      FUN_00402310(param_1,0xfffffffd);
    }
    else {
      FUN_00402310(param_1,0xfffffffe);
      FUN_00415980(auStack_448);
      FUN_00415850(auStack_448,&DAT_004258ea);
    }
    lVar3 = lVar3 + 1;
  }
  return;
}



// ==================================================
// Function: FUN_0041b850
// ==================================================

undefined8 FUN_0041b850(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = FUN_00416350(param_1,1,0);
  FUN_00402310(param_1,1);
  FUN_00402f60(param_1,0xbffffc19,"_LOADED");
  FUN_00402f60(param_1,2,uVar2);
  iVar1 = FUN_00402890(param_1,0xffffffff);
  if (iVar1 != 0) {
    return 1;
  }
  FUN_00402310(param_1,0xfffffffe);
  FUN_0041b700(param_1,uVar2);
  FUN_00402410(param_1,0xfffffffe,1);
  FUN_00402590(param_1,1);
  FUN_00402590(param_1,0xfffffffd);
  FUN_00403620(param_1,2,1,0,0);
  iVar1 = FUN_004025c0(param_1,0xffffffff);
  if (iVar1 == 0) {
    FUN_00402310(param_1,0xfffffffe);
  }
  else {
    FUN_004032b0(param_1,2,uVar2);
  }
  iVar1 = FUN_00402f60(param_1,2,uVar2);
  if (iVar1 == 0) {
    FUN_00402e80(param_1,1);
    FUN_00402520(param_1,0xffffffff,0xfffffffe);
    FUN_004032b0(param_1,2,uVar2);
  }
  FUN_00402410(param_1,0xfffffffe,1);
  return 2;
}



// ==================================================
// Function: FUN_0041b9c0
// ==================================================

undefined8
FUN_0041b9c0(undefined8 param_1,char *param_2,undefined8 param_3,char *param_4,undefined8 param_5)

{
  char *pcVar1;
  char *pcVar2;
  FILE *__stream;
  undefined8 uVar3;
  char *__s;
  char *local_868;
  ulong local_860;
  ulong local_858;
  undefined1 local_448 [1056];
  
  if ((*param_4 != '\0') && (pcVar1 = strchr(param_2,(int)*param_4), pcVar1 != (char *)0x0)) {
    param_2 = (char *)FUN_00416a60(param_1,param_2,param_4,param_5);
  }
  FUN_00415d70(param_1,&local_868);
  FUN_004169e0(&local_868,param_3,&DAT_00422417,param_2);
  if (local_860 <= local_858) {
    FUN_00415800(&local_868,1);
  }
  local_868[local_858] = '\0';
  pcVar1 = local_868 + local_858;
  local_858 = local_858 + 1;
  do {
    __s = local_868;
    if (__s == pcVar1) {
LAB_0041bac8:
      FUN_00415890(&local_868);
      uVar3 = FUN_004028b0(param_1,0xffffffff,0);
      FUN_00415d70(param_1,local_448);
      FUN_00415850(local_448,"no file \'");
      FUN_004169e0(local_448,uVar3,&DAT_00425994,"\'\n\tno file \'");
      FUN_00415850(local_448,"\'");
      FUN_00415890(local_448);
      return 0;
    }
    if (*__s == '\0') {
      *__s = ';';
      __s = __s + 1;
    }
    pcVar2 = strchr(__s,0x3b);
    if (pcVar2 == (char *)0x0) {
      *pcVar1 = '\0';
      __stream = fopen64(__s,"r");
      if (__stream == (FILE *)0x0) goto LAB_0041bac8;
      goto LAB_0041ba9a;
    }
    *pcVar2 = '\0';
    __stream = fopen64(__s,"r");
    local_868 = pcVar2;
    if (__stream != (FILE *)0x0) {
LAB_0041ba9a:
      fclose(__stream);
      uVar3 = FUN_00402c10(param_1,__s);
      return uVar3;
    }
  } while( true );
}



// ==================================================
// Function: FUN_0041bb90
// ==================================================

undefined8 FUN_0041bb90(void)

{
  dlclose();
  return 0;
}



// ==================================================
// Function: FUN_0041bba0
// ==================================================

undefined8 FUN_0041bba0(undefined8 param_1,undefined8 param_2,char *param_3)

{
  long lVar1;
  undefined8 uVar2;
  
  FUN_00402f60(param_1,0xbffffc19,"_CLIBS");
  FUN_00402f60(param_1,0xffffffff,param_2);
  lVar1 = FUN_004029d0(param_1,0xffffffff);
  FUN_00402310(param_1,0xfffffffd);
  if (lVar1 == 0) {
    uVar2 = 0x102;
    if (*param_3 != '*') {
      uVar2 = 2;
    }
    lVar1 = dlopen(param_2,uVar2);
    if (lVar1 == 0) {
      uVar2 = dlerror();
      FUN_00402c10(param_1,uVar2);
      return 1;
    }
    FUN_00402f60(param_1,0xbffffc19,"_CLIBS");
    FUN_00402ea0(param_1,lVar1);
    FUN_004032b0(param_1,0xfffffffe,param_2);
    FUN_00402ba0(param_1,"01234567890",0xb,FUN_0041bb90,lVar1);
    FUN_00415e00(param_1,0xfffffffe);
    FUN_00402310(param_1,0xfffffffe);
  }
  if (*param_3 != '*') {
    lVar1 = dlsym(lVar1,param_3);
    if (lVar1 == 0) {
      uVar2 = dlerror();
      FUN_00402c10(param_1,uVar2);
      uVar2 = 2;
    }
    else {
      FUN_00402dc0(param_1,lVar1,0);
      uVar2 = 0;
    }
    return uVar2;
  }
  FUN_00402e80(param_1,1);
  return 0;
}



// ==================================================
// Function: FUN_0041bd20
// ==================================================

undefined8 FUN_0041bd20(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  char *pcVar4;
  
  uVar2 = FUN_00416350(param_1,1,0);
  uVar3 = FUN_00416350(param_1,2,0);
  iVar1 = FUN_0041bba0(param_1,uVar2,uVar3);
  uVar2 = 1;
  if (iVar1 != 0) {
    FUN_00402ab0(param_1);
    FUN_00402410(param_1,0xfffffffe,1);
    pcVar4 = "open";
    if (iVar1 != 1) {
      pcVar4 = "init";
    }
    FUN_00402c10(param_1,pcVar4);
    uVar2 = 3;
  }
  return uVar2;
}



// ==================================================
// Function: FUN_0041bdc0
// ==================================================

void FUN_0041bdc0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  char *__s;
  char *pcVar2;
  undefined8 uVar3;
  
  __s = (char *)FUN_00416a60(param_1,param_3,&DAT_004247c7,&DAT_00425945);
  pcVar2 = strchr(__s,0x2d);
  if (pcVar2 != (char *)0x0) {
    uVar3 = FUN_00402b10(param_1,__s,(long)pcVar2 - (long)__s);
    uVar3 = FUN_00402ce0(param_1,"luaopen_%s",uVar3);
    iVar1 = FUN_0041bba0(param_1,param_2,uVar3);
    if (iVar1 != 2) {
      return;
    }
    __s = pcVar2 + 1;
  }
  uVar3 = FUN_00402ce0(param_1,"luaopen_%s",__s);
  FUN_0041bba0(param_1,param_2,uVar3);
  return;
}



// ==================================================
// Function: FUN_0041be70
// ==================================================

undefined8 FUN_0041be70(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = FUN_00416350(param_1,1,0);
  FUN_00402f60(param_1,0xbffffc19,"_PRELOAD");
  iVar1 = FUN_00402f60(param_1,0xffffffff,uVar2);
  if (iVar1 == 0) {
    FUN_00402ce0(param_1,"no field package.preload[\'%s\']",uVar2);
    return 1;
  }
  FUN_00402c10(param_1,":preload:");
  return 2;
}



// ==================================================
// Function: FUN_0041bef0
// ==================================================

void FUN_0041bef0(undefined8 param_1,undefined8 param_2,char *param_3,uint *param_4)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  char *pcVar4;
  char *pcVar5;
  size_t sVar6;
  uint *puVar7;
  uint *puVar8;
  long local_458;
  ulong local_450;
  ulong local_448;
  
  pcVar4 = (char *)FUN_00402ce0(param_1,&DAT_00425984,param_3,&DAT_0042597f);
  pcVar4 = getenv(pcVar4);
  if ((pcVar4 != (char *)0x0) || (pcVar4 = getenv(param_3), puVar8 = param_4, pcVar4 != (char *)0x0)
     ) {
    FUN_00402f60(param_1,0xbffffc19,"LUA_NOENV");
    iVar1 = FUN_00402890(param_1,0xffffffff);
    FUN_00402310(param_1,0xfffffffe);
    puVar8 = param_4;
    if (iVar1 == 0) {
      pcVar5 = strstr(pcVar4,";;");
      if (pcVar5 == (char *)0x0) {
        FUN_00402c10(param_1,pcVar4);
      }
      else {
        sVar6 = strlen(pcVar4);
        FUN_00415d70(param_1,&local_458);
        if (pcVar4 < pcVar5) {
          FUN_00415830(&local_458,pcVar4,(long)pcVar5 - (long)pcVar4);
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          *(undefined1 *)(local_458 + local_448) = 0x3b;
          local_448 = local_448 + 1;
        }
        FUN_00415850(&local_458,param_4);
        if (pcVar5 < pcVar4 + (sVar6 - 2)) {
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          *(undefined1 *)(local_458 + local_448) = 0x3b;
          local_448 = local_448 + 1;
          FUN_00415830(&local_458,pcVar5 + 2,(long)(pcVar4 + (sVar6 - 2)) - (long)pcVar5);
        }
        FUN_00415890(&local_458);
      }
      goto LAB_0041bfb1;
    }
  }
  do {
    puVar7 = puVar8;
    uVar2 = *puVar7 + 0xfefefeff & ~*puVar7;
    uVar3 = uVar2 & 0x80808080;
    puVar8 = puVar7 + 1;
  } while (uVar3 == 0);
  if ((uVar2 & 0x8080) == 0) {
    puVar8 = (uint *)((long)puVar7 + 6);
    uVar3 = uVar3 >> 0x10;
  }
  FUN_00402ba0(param_1,param_4,
               (long)puVar8 + ((-3 - (ulong)CARRY1((byte)uVar3,(byte)uVar3)) - (long)param_4),0,0);
LAB_0041bfb1:
  FUN_004032b0(param_1,0xfffffffd,param_2);
  FUN_00402310(param_1,0xfffffffe);
  return;
}



// ==================================================
// Function: FUN_0041c120
// ==================================================

void FUN_0041c120(undefined8 param_1,undefined8 param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = FUN_004028b0(param_1,0xffffffff,0);
  uVar2 = FUN_004028b0(param_1,1,0);
  FUN_00415000(param_1,"error loading module \'%s\' from file \'%s\':\n\t%s",uVar2,param_2,uVar1);
  return;
}



// ==================================================
// Function: FUN_0041c170
// ==================================================

undefined8 FUN_0041c170(undefined8 param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  long lVar5;
  
  uVar1 = FUN_00416390(param_1,4,&DAT_004247c3,0);
  uVar2 = FUN_00416390(param_1,3,&DAT_004247c7,0);
  uVar3 = FUN_00416350(param_1,2,0);
  uVar4 = FUN_00416350(param_1,1,0);
  lVar5 = FUN_0041b9c0(param_1,uVar4,uVar3,uVar2,uVar1);
  if (lVar5 != 0) {
    return 1;
  }
  FUN_00402ab0(param_1);
  FUN_00402410(param_1,0xfffffffe,1);
  return 2;
}



// ==================================================
// Function: FUN_0041c230
// ==================================================

void FUN_0041c230(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  FUN_00402f60(param_1,0xbffffc18);
  lVar1 = FUN_004028b0(param_1,0xffffffff,0);
  if (lVar1 == 0) {
    FUN_00415000(param_1,"\'package.%s\' must be a string",param_3);
  }
  FUN_0041b9c0(param_1,param_2,lVar1,&DAT_004247c7,&DAT_004247c3);
  return;
}



// ==================================================
// Function: FUN_0041c2b0
// ==================================================

undefined8 FUN_0041c2b0(undefined8 param_1)

{
  int iVar1;
  char *__s;
  char *pcVar2;
  undefined8 uVar3;
  long lVar4;
  
  __s = (char *)FUN_00416350(param_1,1,0);
  pcVar2 = strchr(__s,0x2e);
  if (pcVar2 == (char *)0x0) {
    return 0;
  }
  FUN_00402b10(param_1,__s,(long)pcVar2 - (long)__s);
  uVar3 = FUN_004028b0(param_1,0xffffffff,0);
  lVar4 = FUN_0041c230(param_1,uVar3,"cpath");
  if (lVar4 == 0) {
    uVar3 = 1;
  }
  else {
    iVar1 = FUN_0041bdc0(param_1,lVar4,__s);
    if (iVar1 != 0) {
      if (iVar1 != 2) {
        uVar3 = FUN_0041c120(param_1,lVar4);
        return uVar3;
      }
      FUN_00402ce0(param_1,"no module \'%s\' in file \'%s\'",__s,lVar4);
      return 1;
    }
    FUN_00402c10(param_1,lVar4);
    uVar3 = 2;
  }
  return uVar3;
}



// ==================================================
// Function: FUN_0041c3a0
// ==================================================

undefined8 FUN_0041c3a0(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  
  uVar2 = FUN_00416350(param_1,1,0);
  lVar3 = FUN_0041c230(param_1,uVar2,"cpath");
  if (lVar3 == 0) {
    return 1;
  }
  iVar1 = FUN_0041bdc0(param_1,lVar3,uVar2);
  if (iVar1 == 0) {
    FUN_00402c10();
    return 2;
  }
  uVar2 = FUN_0041c120(param_1,lVar3);
  return uVar2;
}



// ==================================================
// Function: FUN_0041c420
// ==================================================

undefined8 FUN_0041c420(undefined8 param_1)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  
  uVar2 = FUN_00416350(param_1,1,0);
  lVar3 = FUN_0041c230(param_1,uVar2,"path");
  if (lVar3 == 0) {
    return 1;
  }
  iVar1 = FUN_00415f00(param_1,lVar3,0);
  if (iVar1 == 0) {
    FUN_00402c10();
    return 2;
  }
  uVar2 = FUN_0041c120(param_1,lVar3);
  return uVar2;
}



// ==================================================
// Function: FUN_0041c4a0
// ==================================================

undefined8 FUN_0041c4a0(undefined8 param_1)

{
  long lVar1;
  code *pcVar2;
  
  pcVar2 = FUN_0041be70;
  lVar1 = 1;
  FUN_00416860(param_1,0xbffffc19,"_CLIBS");
  FUN_00402310(param_1,0xfffffffe);
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,7);
  FUN_00416830(param_1,&PTR_s_loadlib_00425ba0,0);
  FUN_00403130(param_1,4,0);
  do {
    FUN_00402590(param_1,0xfffffffe);
    FUN_00402dc0(param_1,pcVar2,1);
    FUN_00403420(param_1,0xfffffffe,lVar1);
    lVar1 = lVar1 + 1;
    pcVar2 = *(code **)("preload" + lVar1 * 8 + 7);
  } while (pcVar2 != (code *)0x0);
  FUN_004032b0(param_1,0xfffffffe,"searchers");
  FUN_0041bef0(param_1,"path","LUA_PATH",
               "/usr/local/share/lua/5.5/?.lua;/usr/local/share/lua/5.5/?/init.lua;/usr/local/lib/lua/5.5/?.lua;/usr/local/lib/lua/5.5/?/init.lua;./?.lua;./?/init.lua"
              );
  FUN_0041bef0(param_1,"cpath","LUA_CPATH",
               "/usr/local/lib/lua/5.5/?.so;/usr/local/lib/lua/5.5/loadall.so;./?.so");
  FUN_00402c10(param_1,"/\n;\n?\n!\n-\n");
  FUN_004032b0(param_1,0xfffffffe,"config");
  FUN_00416860(param_1,0xbffffc19,"_LOADED");
  FUN_004032b0(param_1,0xfffffffe,"loaded");
  FUN_00416860(param_1,0xbffffc19,"_PRELOAD");
  FUN_004032b0(param_1,0xfffffffe,"preload");
  FUN_00403090(param_1,0xbffffc19,2);
  FUN_00402590(param_1,0xfffffffe);
  FUN_00416830(param_1,&PTR_s_require_00425b80,1);
  FUN_00402310(param_1,0xfffffffe);
  return 1;
}



// ==================================================
// Function: FUN_0041c650
// ==================================================

ulong FUN_0041c650(undefined8 param_1,undefined8 param_2,uint param_3,int param_4)

{
  bool bVar1;
  int iVar2;
  long lVar3;
  ulong uVar4;
  int local_2c;
  
  iVar2 = FUN_00402f60(param_1,0xffffffff,param_2);
  lVar3 = FUN_00402840(param_1,0xffffffff,&local_2c);
  if (local_2c == 0) {
    if (iVar2 != 0) {
      uVar4 = FUN_00415000(param_1,"field \'%s\' is not an integer",param_2);
      return uVar4;
    }
    if ((int)param_3 < 0) {
      uVar4 = FUN_00415000(param_1,"field \'%s\' missing in date table",param_2);
      return uVar4;
    }
  }
  else {
    if (lVar3 < 0) {
      bVar1 = lVar3 < param_4 + -0x80000000;
    }
    else {
      bVar1 = 0x7fffffff < lVar3 - param_4;
    }
    param_3 = (int)lVar3 - param_4;
    if (bVar1) {
      uVar4 = FUN_00415000(param_1,"field \'%s\' is out-of-bound",param_2);
      return uVar4;
    }
  }
  FUN_00402310(param_1,0xfffffffe);
  return (ulong)param_3;
}



// ==================================================
// Function: FUN_0041c750
// ==================================================

undefined8 FUN_0041c750(undefined8 param_1)

{
  int iVar1;
  char *pcVar2;
  
  pcVar2 = (char *)FUN_00416390(param_1,1,0,0);
  iVar1 = FUN_004163f0(param_1,2,"all",&PTR_s_all_00425e40);
  pcVar2 = setlocale(*(int *)(&DAT_00425dc0 + (long)iVar1 * 4),pcVar2);
  FUN_00402c10(param_1,pcVar2);
  return 1;
}



// ==================================================
// Function: FUN_0041c7b0
// ==================================================

void FUN_0041c7b0(undefined8 param_1)

{
  int iVar1;
  char *__old;
  char *__new;
  int *piVar2;
  
  __old = (char *)FUN_00416350(param_1,1,0);
  __new = (char *)FUN_00416350(param_1,2,0);
  piVar2 = __errno_location();
  *piVar2 = 0;
  iVar1 = rename(__old,__new);
  FUN_004150d0(param_1,iVar1 == 0,0);
  return;
}



// ==================================================
// Function: FUN_0041c810
// ==================================================

void FUN_0041c810(undefined8 param_1)

{
  int iVar1;
  char *__filename;
  int *piVar2;
  
  __filename = (char *)FUN_00416350(param_1,1,0);
  piVar2 = __errno_location();
  *piVar2 = 0;
  iVar1 = remove(__filename);
  FUN_004150d0(param_1,iVar1 == 0,__filename);
  return;
}



// ==================================================
// Function: FUN_0041c860
// ==================================================

undefined8 FUN_0041c860(undefined8 param_1)

{
  char *pcVar1;
  
  pcVar1 = (char *)FUN_00416350(param_1,1,0);
  pcVar1 = getenv(pcVar1);
  FUN_00402c10(param_1,pcVar1);
  return 1;
}



// ==================================================
// Function: FUN_0041c890
// ==================================================

undefined8 FUN_0041c890(long param_1)

{
  int iVar1;
  uint __status;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 == 1) {
    iVar1 = FUN_00402890(param_1,1);
    __status = (uint)(iVar1 == 0);
  }
  else {
    __status = FUN_00416580(param_1,1,0);
  }
  iVar1 = FUN_00402890(param_1,2);
  if (iVar1 != 0) {
    FUN_0040bc90(param_1);
  }
  if (param_1 == 0) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  exit(__status);
}



// ==================================================
// Function: FUN_0041c920
// ==================================================

undefined8 FUN_0041c920(undefined8 param_1)

{
  int iVar1;
  char *__command;
  int *piVar2;
  undefined8 uVar3;
  
  __command = (char *)FUN_00416390(param_1,1,0,0);
  piVar2 = __errno_location();
  *piVar2 = 0;
  iVar1 = system(__command);
  if (__command != (char *)0x0) {
    uVar3 = FUN_00415160();
    return uVar3;
  }
  FUN_00402e80(param_1,iVar1);
  return 1;
}



// ==================================================
// Function: FUN_0041c980
// ==================================================

undefined8 FUN_0041c980(undefined8 param_1)

{
  time_t __time1;
  time_t __time0;
  
  __time1 = FUN_00416510(param_1,1);
  __time0 = FUN_00416510(param_1,2);
  difftime(__time1,__time0);
  FUN_00402ad0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041c9d0
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0041c9d0(undefined8 param_1)

{
  clock_t cVar1;
  
  cVar1 = clock();
  FUN_00402ad0((double)cVar1 / _DAT_00425f40,param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041ca00
// ==================================================

undefined8 FUN_0041ca00(undefined8 param_1)

{
  int __fd;
  undefined8 uVar1;
  char local_28 [8];
  char acStack_20 [24];
  
  local_28 = (char  [8])s__tmp_lua_XXXXXX_00425f50._0_8_;
  acStack_20._0_8_ = s__tmp_lua_XXXXXX_00425f50._8_8_;
  __fd = mkstemp64(local_28);
  if (__fd == -1) {
    uVar1 = FUN_00415000(param_1,"unable to generate a unique filename");
    return uVar1;
  }
  close(__fd);
  FUN_00402c10(param_1,local_28);
  return 1;
}



// ==================================================
// Function: FUN_0041ca60
// ==================================================

void FUN_0041ca60(undefined8 param_1,int *param_2)

{
  FUN_00402af0(param_1,(long)param_2[5] + 0x76c);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425ca5);
  FUN_00402af0(param_1,(long)param_2[4] + 1);
  FUN_004032b0(param_1,0xfffffffe,"month");
  FUN_00402af0(param_1,(long)param_2[3]);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425cbf);
  FUN_00402af0(param_1,(long)param_2[2]);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425cb0);
  FUN_00402af0(param_1,(long)param_2[1]);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425679);
  FUN_00402af0(param_1,(long)*param_2);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425cb5);
  FUN_00402af0(param_1,(long)param_2[7] + 1);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425cb9);
  FUN_00402af0(param_1,(long)param_2[6] + 1);
  FUN_004032b0(param_1,0xfffffffe,&DAT_00425cbe);
  if (-1 < param_2[8]) {
    FUN_00402e80(param_1);
    FUN_004032b0(param_1,0xfffffffe,"isdst");
    return;
  }
  return;
}



// ==================================================
// Function: FUN_0041cba0
// ==================================================

undefined8 FUN_0041cba0(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  tm local_58;
  
  iVar1 = FUN_004025c0(param_1,1);
  if (iVar1 < 1) {
    lVar2 = time((time_t *)0x0);
  }
  else {
    FUN_00416310(param_1,1,5);
    FUN_00402310(param_1,1);
    local_58.tm_year = FUN_0041c650(param_1,&DAT_00425ca5,0xffffffff,0x76c);
    local_58.tm_mon = FUN_0041c650(param_1,"month",0xffffffff,1);
    local_58.tm_mday = FUN_0041c650(param_1,&DAT_00425cbf,0xffffffff,0);
    local_58.tm_hour = FUN_0041c650(param_1,&DAT_00425cb0,0xc,0);
    local_58.tm_min = FUN_0041c650(param_1,&DAT_00425679,0,0);
    local_58.tm_sec = FUN_0041c650(param_1,&DAT_00425cb5,0,0);
    iVar1 = FUN_00402f60(param_1,0xffffffff,"isdst");
    if (iVar1 == 0) {
      local_58.tm_isdst = -1;
    }
    else {
      local_58.tm_isdst = FUN_00402890(param_1,0xffffffff);
    }
    FUN_00402310(param_1,0xfffffffe);
    lVar2 = mktime(&local_58);
    FUN_0041ca60(param_1,&local_58);
  }
  if (lVar2 != -1) {
    FUN_00402af0(param_1,lVar2);
    return 1;
  }
  uVar3 = FUN_00415000(param_1,"time result cannot be represented in this installation");
  return uVar3;
}



// ==================================================
// Function: FUN_0041cd20
// ==================================================

undefined8 FUN_0041cd20(undefined8 param_1)

{
  char cVar1;
  int iVar2;
  byte *pbVar3;
  undefined8 uVar4;
  char *__s;
  size_t sVar5;
  long lVar6;
  char *__s2;
  byte *pbVar7;
  byte *pbVar8;
  byte *pbVar9;
  ulong uVar10;
  bool bVar11;
  bool bVar12;
  byte bVar13;
  tm *local_4c8;
  char local_4ac;
  undefined1 local_4ab [3];
  long local_4a8;
  time_t local_4a0;
  tm local_498;
  long local_458;
  ulong local_450;
  ulong local_448;
  
  bVar13 = 0;
  pbVar3 = (byte *)FUN_00416390(param_1,1,&DAT_00425db4,&local_4a8);
  iVar2 = FUN_004025c0(param_1,2);
  if (iVar2 < 1) {
    local_4a0 = time((time_t *)0x0);
  }
  else {
    local_4a0 = FUN_00416510(param_1,2);
  }
  if (*pbVar3 == 0x21) {
    local_4c8 = gmtime_r(&local_4a0,&local_498);
    pbVar7 = pbVar3 + 1;
  }
  else {
    local_4c8 = localtime_r(&local_4a0,&local_498);
    pbVar7 = pbVar3;
  }
  bVar11 = false;
  if (local_4c8 == (tm *)0x0) {
    uVar4 = FUN_00415000(param_1,"date result cannot be represented in this installation");
  }
  else {
    lVar6 = 3;
    bVar12 = false;
    pbVar8 = pbVar7;
    pbVar9 = &DAT_00425db7;
    do {
      if (lVar6 == 0) break;
      lVar6 = lVar6 + -1;
      bVar11 = *pbVar8 < *pbVar9;
      bVar12 = *pbVar8 == *pbVar9;
      pbVar8 = pbVar8 + (ulong)bVar13 * -2 + 1;
      pbVar9 = pbVar9 + (ulong)bVar13 * -2 + 1;
    } while (bVar12);
    if ((!bVar11 && !bVar12) == bVar11) {
      FUN_00403130(param_1,0,9);
      FUN_0041ca60(param_1,local_4c8);
      uVar4 = 1;
    }
    else {
      pbVar3 = pbVar3 + local_4a8;
      local_4ac = '%';
      FUN_00415d70(param_1,&local_458);
      while (pbVar7 < pbVar3) {
        while (pbVar8 = pbVar7 + 1, *pbVar7 != 0x25) {
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          uVar10 = local_448 + 1;
          *(byte *)(local_458 + local_448) = *pbVar7;
          pbVar7 = pbVar8;
          local_448 = uVar10;
          if (pbVar3 <= pbVar8) goto LAB_0041ce1b;
        }
        __s = (char *)FUN_00415800(&local_458,0xfa);
        if (pbVar3 != pbVar8) {
          uVar10 = 1;
          __s2 = "aAbBcCdDeFgGhHIjmMnprRStTuUVwWxXyYzZ%||EcECExEXEyEYOdOeOHOIOmOMOSOuOUOVOwOWOy";
          cVar1 = 'a';
          do {
            if (cVar1 == '|') {
              uVar10 = (ulong)((int)uVar10 + 1);
              __s2 = __s2 + uVar10;
              cVar1 = *__s2;
            }
            else {
              iVar2 = memcmp(pbVar8,__s2,uVar10);
              if (iVar2 == 0) {
                pbVar7 = pbVar8 + uVar10;
                memcpy(local_4ab,pbVar8,uVar10);
                local_4ab[uVar10] = 0;
                goto LAB_0041cf35;
              }
              __s2 = __s2 + uVar10;
              cVar1 = *__s2;
            }
          } while ((cVar1 != '\0') && (uVar10 <= (ulong)((long)pbVar3 - (long)pbVar8)));
        }
        uVar4 = FUN_00402ce0(param_1,"invalid conversion specifier \'%%%s\'",pbVar8);
        FUN_004154c0(param_1,1,uVar4);
        pbVar7 = pbVar8;
LAB_0041cf35:
        sVar5 = strftime(__s,0xfa,&local_4ac,local_4c8);
        local_448 = local_448 + sVar5;
      }
LAB_0041ce1b:
      FUN_00415890(&local_458);
      uVar4 = 1;
    }
  }
  return uVar4;
}



// ==================================================
// Function: FUN_0041cfc0
// ==================================================

undefined8 FUN_0041cfc0(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,0xb);
  FUN_00416830(param_1,&PTR_s_clock_00425e80,0);
  return 1;
}



// ==================================================
// Function: FUN_0041d000
// ==================================================

undefined8 FUN_0041d000(undefined8 param_1)

{
  undefined8 local_10;
  
  FUN_00416350(param_1,1,&local_10);
  FUN_00402af0(param_1,local_10);
  return 1;
}



// ==================================================
// Function: FUN_0041d030
// ==================================================

ulong FUN_0041d030(undefined8 param_1,long param_2,int param_3,int param_4,uint param_5)

{
  ulong uVar1;
  long lVar2;
  ulong uVar3;
  int iVar4;
  uint uVar5;
  long lVar6;
  char cVar7;
  
  iVar4 = 8;
  if (param_4 < 9) {
    iVar4 = param_4;
  }
  uVar5 = iVar4 - 1;
  if ((int)uVar5 < 0) {
    uVar1 = 0;
  }
  else {
    lVar6 = (long)(int)uVar5;
    uVar1 = 0;
    do {
      lVar2 = (long)(int)(((param_4 - iVar4) + uVar5) - (int)lVar6);
      if (param_3 != 0) {
        lVar2 = lVar6;
      }
      lVar6 = lVar6 + -1;
      uVar1 = uVar1 << 8 | (ulong)*(byte *)(param_2 + lVar2);
    } while (lVar6 != ((long)iVar4 + -2) - (ulong)uVar5);
  }
  if (param_4 < 8) {
    if (param_5 != 0) {
      uVar3 = 1L << ((char)param_4 * '\b' - 1U & 0x3f);
      uVar1 = (uVar1 ^ uVar3) - uVar3;
    }
  }
  else if (param_4 != 8) {
    if (((param_5 & 1) == 0) || (cVar7 = -1, -1 < (long)uVar1)) {
      cVar7 = '\0';
    }
    lVar6 = (long)iVar4;
    do {
      iVar4 = iVar4 + 1;
      lVar2 = (long)(param_4 - iVar4);
      if (param_3 != 0) {
        lVar2 = lVar6;
      }
      if (*(char *)(param_2 + lVar2) != cVar7) {
        FUN_00415000(param_1,"%d-byte integer does not fit into Lua Integer",param_4);
      }
      lVar6 = lVar6 + 1;
    } while (iVar4 < param_4);
  }
  return uVar1;
}



// ==================================================
// Function: FUN_0041d170
// ==================================================

void FUN_0041d170(undefined8 *param_1,undefined8 *param_2,uint param_3,int param_4)

{
  uint uVar1;
  ulong uVar2;
  uint uVar3;
  undefined8 *puVar4;
  undefined1 *puVar6;
  long lVar7;
  undefined8 *puVar5;
  
  if (param_4 == 1) {
    if (param_3 < 8) {
      if ((param_3 & 4) != 0) {
        *(undefined4 *)param_1 = *(undefined4 *)param_2;
        *(undefined4 *)((long)param_1 + ((ulong)param_3 - 4)) =
             *(undefined4 *)((long)param_2 + ((ulong)param_3 - 4));
        return;
      }
      if ((param_3 != 0) && (*(undefined1 *)param_1 = *(undefined1 *)param_2, (param_3 & 2) != 0)) {
        *(undefined2 *)((long)param_1 + ((ulong)param_3 - 2)) =
             *(undefined2 *)((long)param_2 + ((ulong)param_3 - 2));
        return;
      }
    }
    else {
      *param_1 = *param_2;
      *(undefined8 *)((long)param_1 + ((ulong)param_3 - 8)) =
           *(undefined8 *)((long)param_2 + ((ulong)param_3 - 8));
      lVar7 = (long)param_1 - ((ulong)(param_1 + 1) & 0xfffffffffffffff8);
      uVar3 = param_3 + (int)lVar7 & 0xfffffff8;
      if (7 < uVar3) {
        uVar1 = 0;
        do {
          uVar2 = (ulong)uVar1;
          uVar1 = uVar1 + 8;
          *(undefined8 *)(((ulong)(param_1 + 1) & 0xfffffffffffffff8) + uVar2) =
               *(undefined8 *)((long)param_2 + (uVar2 - lVar7));
        } while (uVar1 < uVar3);
        return;
      }
    }
  }
  else {
    puVar5 = param_2;
    puVar6 = (undefined1 *)((long)param_1 + (ulong)(param_3 - 1));
    do {
      puVar4 = (undefined8 *)((long)puVar5 + 1);
      *puVar6 = *(undefined1 *)puVar5;
      puVar5 = puVar4;
      puVar6 = puVar6 + -1;
    } while ((undefined8 *)((ulong)param_3 + (long)param_2) != puVar4);
  }
  return;
}



// ==================================================
// Function: FUN_0041d210
// ==================================================

void FUN_0041d210(long param_1,ulong param_2,int param_3,uint param_4,ulong param_5)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  ulong uVar3;
  ulong uVar4;
  
  puVar1 = (undefined1 *)FUN_00415800(param_1,(ulong)param_4);
  puVar2 = puVar1;
  if (param_3 == 0) {
    puVar2 = puVar1 + (param_4 - 1);
  }
  *puVar2 = (char)param_2;
  if (1 < param_4) {
    uVar3 = 1;
    do {
      uVar4 = (ulong)((param_4 - 1) - (int)uVar3);
      if (param_3 != 0) {
        uVar4 = uVar3;
      }
      uVar3 = uVar3 + 1;
      puVar1[uVar4] = (char)(param_2 >> 8);
      param_2 = param_2 >> 8;
    } while (uVar3 != (ulong)(param_4 - 2) + 2);
    if (8 < param_4) {
      uVar3 = 8;
      if ((param_5 & 1) != 0) {
        do {
          uVar4 = (ulong)((param_4 - 1) - (int)uVar3);
          if (param_3 != 0) {
            uVar4 = uVar3;
          }
          uVar3 = uVar3 + 1;
          puVar1[uVar4] = 0xff;
        } while ((uint)uVar3 < param_4);
      }
    }
  }
  *(long *)(param_1 + 0x10) = *(long *)(param_1 + 0x10) + (ulong)param_4;
  return;
}



// ==================================================
// Function: FUN_0041d2d0
// ==================================================

undefined8 FUN_0041d2d0(undefined8 param_1)

{
  long lVar1;
  long lVar2;
  __int32_t **pp_Var3;
  ulong uVar4;
  ulong local_440;
  undefined1 local_438 [1064];
  
  lVar1 = FUN_00416350(param_1,1,&local_440);
  lVar2 = FUN_00415d90(param_1,local_438,local_440);
  if (local_440 != 0) {
    pp_Var3 = __ctype_toupper_loc();
    uVar4 = 0;
    do {
      *(char *)(lVar2 + uVar4) = (char)(*pp_Var3)[*(byte *)(lVar1 + uVar4)];
      uVar4 = uVar4 + 1;
    } while (uVar4 < local_440);
  }
  FUN_00415970(local_438);
  return 1;
}



// ==================================================
// Function: FUN_0041d350
// ==================================================

undefined8 FUN_0041d350(undefined8 param_1)

{
  long lVar1;
  long lVar2;
  ulong uVar3;
  ulong local_440;
  undefined1 local_438 [1064];
  
  lVar1 = FUN_00416350(param_1,1,&local_440);
  lVar2 = FUN_00415d90(param_1,local_438,local_440);
  if (local_440 != 0) {
    uVar3 = 0;
    do {
      *(undefined1 *)(lVar2 + uVar3) = *(undefined1 *)(local_440 + lVar1 + ~uVar3);
      uVar3 = uVar3 + 1;
    } while (uVar3 < local_440);
  }
  FUN_00415970(local_438);
  return 1;
}



// ==================================================
// Function: FUN_0041d3d0
// ==================================================

undefined8 FUN_0041d3d0(undefined8 param_1)

{
  undefined1 auVar1 [16];
  void *__src;
  long lVar2;
  void *__src_00;
  undefined8 uVar3;
  void *pvVar4;
  ulong uVar5;
  long lVar6;
  ulong local_458;
  size_t local_450;
  undefined1 local_448 [1056];
  
  __src = (void *)FUN_00416350(param_1,1,&local_458);
  lVar2 = FUN_00416510(param_1,2);
  __src_00 = (void *)FUN_00416390(param_1,3,&DAT_004258ec,&local_450);
  if (lVar2 < 1) {
    FUN_00402c10(param_1,&DAT_004258ec);
    return 1;
  }
  uVar5 = 0x7fffffffffffffff - local_450;
  if (local_458 <= uVar5) {
    auVar1._8_8_ = 0;
    auVar1._0_8_ = SUB168(SEXT816(0x7fffffffffffffff),8);
    auVar1 = auVar1 << 0x40 | ZEXT816(0x7fffffffffffffff);
    uVar5 = SUB168(auVar1 % SEXT816(lVar2),0);
    if ((long)(local_450 + local_458) <= SUB168(auVar1 / SEXT816(lVar2),0)) {
      lVar6 = (local_450 + local_458) * lVar2 - local_450;
      pvVar4 = (void *)FUN_00415d90(param_1,local_448,lVar6);
      while (lVar2 = lVar2 + -1, lVar2 != 0) {
        while( true ) {
          pvVar4 = memcpy(pvVar4,__src,local_458);
          pvVar4 = (void *)((long)pvVar4 + local_458);
          if (local_450 == 0) break;
          pvVar4 = memcpy(pvVar4,__src_00,local_450);
          pvVar4 = (void *)(local_450 + (long)pvVar4);
          lVar2 = lVar2 + -1;
          if (lVar2 == 0) goto LAB_0041d4db;
        }
      }
LAB_0041d4db:
      memcpy(pvVar4,__src,local_458);
      FUN_00415970(local_448,lVar6);
      return 1;
    }
  }
  uVar3 = FUN_00415000(param_1,"resulting string too large",uVar5);
  return uVar3;
}



// ==================================================
// Function: FUN_0041d530
// ==================================================

undefined8 FUN_0041d530(undefined8 param_1)

{
  long lVar1;
  long lVar2;
  __int32_t **pp_Var3;
  ulong uVar4;
  ulong local_440;
  undefined1 local_438 [1064];
  
  lVar1 = FUN_00416350(param_1,1,&local_440);
  lVar2 = FUN_00415d90(param_1,local_438,local_440);
  if (local_440 != 0) {
    pp_Var3 = __ctype_tolower_loc();
    uVar4 = 0;
    do {
      *(char *)(lVar2 + uVar4) = (char)(*pp_Var3)[*(byte *)(lVar1 + uVar4)];
      uVar4 = uVar4 + 1;
    } while (uVar4 < local_440);
  }
  FUN_00415970(local_438);
  return 1;
}



// ==================================================
// Function: FUN_0041d5b0
// ==================================================

ushort FUN_0041d5b0(int param_1,int param_2)

{
  __int32_t **pp_Var1;
  ushort **ppuVar2;
  ushort *puVar3;
  ushort uVar4;
  
  if (param_2 + 0x80U < 0x180) {
    pp_Var1 = __ctype_tolower_loc();
    switch((*pp_Var1)[param_2]) {
    case 0x61:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x400;
      break;
    default:
      goto switchD_0041d5f6_caseD_62;
    case 99:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 2;
      break;
    case 100:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x800;
      break;
    case 0x67:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x8000;
      break;
    case 0x6c:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x200;
      break;
    case 0x70:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 4;
      break;
    case 0x73:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x2000;
      break;
    case 0x75:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x100;
      break;
    case 0x77:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 8;
      break;
    case 0x78:
      ppuVar2 = __ctype_b_loc();
      puVar3 = *ppuVar2;
      uVar4 = puVar3[param_1] & 0x1000;
      break;
    case 0x7a:
      ppuVar2 = __ctype_b_loc();
      uVar4 = (ushort)(param_1 == 0);
      puVar3 = *ppuVar2;
    }
    if ((*(byte *)((long)puVar3 + (long)param_2 * 2 + 1) & 2) == 0) {
      return (ushort)(uVar4 == 0);
    }
  }
  else {
switchD_0041d5f6_caseD_62:
    uVar4 = (ushort)(param_2 == param_1);
  }
  return uVar4;
}



// ==================================================
// Function: FUN_0041d760
// ==================================================

uint FUN_0041d760(uint param_1,ulong param_2,ulong param_3)

{
  ulong uVar1;
  byte bVar2;
  ulong uVar3;
  int iVar4;
  uint uVar5;
  
  uVar5 = 1;
  if (*(char *)(param_2 + 1) != '^') goto LAB_0041d7ad;
  uVar5 = 0;
  uVar1 = param_2 + 2;
  uVar3 = param_2 + 1;
  do {
    if (param_3 <= uVar1) {
      return uVar5 ^ 1;
    }
    bVar2 = *(byte *)(uVar3 + 1);
    if (bVar2 == 0x25) {
      iVar4 = FUN_0041d5b0(param_1,*(char *)(uVar3 + 2));
      param_2 = uVar3 + 2;
      if (iVar4 != 0) {
        return uVar5;
      }
    }
    else if ((*(char *)(uVar3 + 2) == '-') && (param_2 = uVar3 + 3, param_2 < param_3)) {
      if (((int)(uint)bVar2 <= (int)param_1) && ((int)param_1 <= (int)(uint)*(byte *)(uVar3 + 3))) {
        return uVar5;
      }
    }
    else {
      param_2 = uVar1;
      if (param_1 == bVar2) {
        return uVar5;
      }
    }
LAB_0041d7ad:
    uVar1 = param_2 + 1;
    uVar3 = param_2;
  } while( true );
}



// ==================================================
// Function: FUN_0041d810
// ==================================================

byte * FUN_0041d810(byte *param_1)

{
  ushort **ppuVar1;
  
  ppuVar1 = __ctype_b_loc();
  if ((*(byte *)((long)*ppuVar1 + (ulong)*param_1 * 2 + 1) & 8) != 0) {
    param_1 = param_1 + (ulong)((*(byte *)((long)*ppuVar1 + (ulong)param_1[1] * 2 + 1) & 8) != 0) +
                        1;
  }
  return param_1;
}



// ==================================================
// Function: FUN_0041d850
// ==================================================

undefined8 FUN_0041d850(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  undefined1 auStack_458 [1064];
  
  iVar1 = FUN_004022f0();
  lVar2 = FUN_00415d90(param_1,auStack_458,iVar1);
  if (0 < iVar1) {
    uVar4 = 1;
    do {
      uVar3 = FUN_00416510(param_1,uVar4 & 0xffffffff);
      if (0xff < uVar3) {
        FUN_004154c0(param_1,uVar4 & 0xffffffff,"value out of range");
      }
      *(char *)(lVar2 + -1 + uVar4) = (char)uVar3;
      uVar4 = uVar4 + 1;
    } while (uVar4 != (ulong)(iVar1 - 1) + 2);
  }
  FUN_00415970(auStack_458,iVar1);
  return 1;
}



// ==================================================
// Function: FUN_0041d8f0
// ==================================================

void FUN_0041d8f0(undefined8 param_1,long param_2,char *param_3,uint param_4)

{
  byte bVar1;
  size_t sVar2;
  byte *pbVar3;
  ushort **ppuVar4;
  ulong uVar5;
  
  sVar2 = strspn((char *)(param_2 + 1),param_3);
  bVar1 = ((char *)(param_2 + 1))[sVar2];
  uVar5 = (ulong)bVar1;
  if (bVar1 != 0x30) {
    pbVar3 = (byte *)FUN_0041d810();
    uVar5 = (ulong)*pbVar3;
    if ((*pbVar3 == 0x2e) && ((param_4 & 1) != 0)) {
      pbVar3 = (byte *)FUN_0041d810(pbVar3 + 1);
      uVar5 = (ulong)*pbVar3;
    }
  }
  ppuVar4 = __ctype_b_loc();
  if ((*(byte *)((long)*ppuVar4 + uVar5 * 2 + 1) & 4) != 0) {
    return;
  }
  FUN_00415000(param_1,"invalid conversion specification: \'%s\'",param_2);
  return;
}



// ==================================================
// Function: FUN_0041d980
// ==================================================

void FUN_0041d980(uint *param_1,char *param_2)

{
  undefined1 *__dest;
  undefined1 uVar1;
  uint uVar2;
  uint uVar3;
  size_t sVar4;
  uint *puVar5;
  uint *puVar6;
  long lVar7;
  
  puVar6 = param_1;
  do {
    puVar5 = puVar6;
    uVar2 = *puVar5 + 0xfefefeff & ~*puVar5;
    uVar3 = uVar2 & 0x80808080;
    puVar6 = puVar5 + 1;
  } while (uVar3 == 0);
  if ((uVar2 & 0x8080) == 0) {
    puVar6 = (uint *)((long)puVar5 + 6);
    uVar3 = uVar3 >> 0x10;
  }
  sVar4 = strlen(param_2);
  lVar7 = (-3 - (ulong)CARRY1((byte)uVar3,(byte)uVar3)) - (long)param_1;
  __dest = (undefined1 *)((long)puVar6 + (long)param_1 + lVar7 + -1);
  uVar1 = *__dest;
  lVar7 = (long)puVar6 + sVar4 + lVar7;
  memcpy(__dest,param_2,sVar4 + 1);
  *(undefined1 *)((long)param_1 + lVar7) = 0;
  *(undefined1 *)((long)param_1 + lVar7 + -1) = uVar1;
  return;
}



// ==================================================
// Function: FUN_0041da00
// ==================================================

void FUN_0041da00(undefined8 *param_1)

{
  char *pcVar1;
  ulong uVar2;
  char *pcVar3;
  
  uVar2 = 0;
  pcVar1 = (char *)*param_1;
  do {
    pcVar3 = pcVar1 + 1;
    *param_1 = pcVar3;
    uVar2 = (ulong)((int)*pcVar1 - 0x30) + uVar2 * 10;
    if (9 < (int)*pcVar3 - 0x30U) {
      return;
    }
    pcVar1 = pcVar3;
  } while (uVar2 < 0xccccccccccccccc);
  return;
}



// ==================================================
// Function: FUN_0041da50
// ==================================================

long FUN_0041da50(undefined8 *param_1,undefined8 *param_2,long param_3)

{
  long lVar1;
  
  if (9 < (int)*(char *)*param_2 - 0x30U) {
    return param_3;
  }
  lVar1 = FUN_0041da00(param_2);
  if (lVar1 - 1U < 0x10) {
    return lVar1;
  }
  lVar1 = FUN_00415000(*param_1,"integral size (%d) out of limits [1,%d]",lVar1,0x10);
  return lVar1;
}



// ==================================================
// Function: FUN_0041dab0
// ==================================================

undefined8 FUN_0041dab0(undefined8 *param_1,long *param_2,ulong *param_3)

{
  undefined1 uVar1;
  undefined1 *puVar2;
  undefined4 uVar3;
  uint uVar4;
  undefined8 uVar5;
  ulong uVar6;
  
  puVar2 = (undefined1 *)*param_2;
  *param_2 = (long)(puVar2 + 1);
  uVar1 = *puVar2;
  *param_3 = 0;
  switch(uVar1) {
  case 0x20:
    return 10;
  case 0x21:
    uVar3 = FUN_0041da50(param_1,param_2,8);
    *(undefined4 *)((long)param_1 + 0xc) = uVar3;
    uVar5 = 10;
    break;
  default:
    FUN_00415000(*param_1,"invalid format option \'%c\'");
    uVar5 = 10;
    break;
  case 0x3c:
  case 0x3d:
    *(undefined4 *)(param_1 + 1) = 1;
    return 10;
  case 0x3e:
    *(undefined4 *)(param_1 + 1) = 0;
    uVar5 = 10;
    break;
  case 0x42:
    *param_3 = 1;
    uVar5 = 1;
    break;
  case 0x48:
    *param_3 = 2;
    uVar5 = 1;
    break;
  case 0x49:
    uVar4 = FUN_0041da50(param_1,param_2,4);
    *param_3 = (ulong)uVar4;
    uVar5 = 1;
    break;
  case 0x4a:
  case 0x4c:
  case 0x54:
    *param_3 = 8;
    uVar5 = 1;
    break;
  case 0x58:
    uVar5 = 9;
    break;
  case 0x62:
    *param_3 = 1;
    uVar5 = 0;
    break;
  case 99:
    if ((int)(char)puVar2[1] - 0x30U < 10) {
      uVar6 = FUN_0041da00(param_2);
      *param_3 = uVar6;
      if (uVar6 != 0xffffffffffffffff) {
        return 5;
      }
    }
    else {
      *param_3 = 0xffffffffffffffff;
    }
    FUN_00415000(*param_1,"missing size for format option \'c\'");
    uVar5 = 5;
    break;
  case 100:
    *param_3 = 8;
    uVar5 = 4;
    break;
  case 0x66:
    *param_3 = 4;
    uVar5 = 2;
    break;
  case 0x68:
    *param_3 = 2;
    uVar5 = 0;
    break;
  case 0x69:
    uVar4 = FUN_0041da50(param_1,param_2,4);
    *param_3 = (ulong)uVar4;
    uVar5 = 0;
    break;
  case 0x6a:
  case 0x6c:
    *param_3 = 8;
    uVar5 = 0;
    break;
  case 0x6e:
    *param_3 = 8;
    uVar5 = 3;
    break;
  case 0x73:
    uVar4 = FUN_0041da50(param_1,param_2,8);
    *param_3 = (ulong)uVar4;
    uVar5 = 6;
    break;
  case 0x78:
    *param_3 = 1;
    uVar5 = 8;
    break;
  case 0x7a:
    uVar5 = 7;
  }
  return uVar5;
}



// ==================================================
// Function: FUN_0041dd00
// ==================================================

int FUN_0041dd00(undefined8 *param_1,uint param_2,undefined8 *param_3,ulong *param_4,uint *param_5)

{
  undefined8 uVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  ulong local_40 [2];
  
  iVar2 = FUN_0041dab0(param_1,param_3,param_4);
  local_40[0] = *param_4;
  if ((iVar2 == 9) &&
     (((*(char *)*param_3 == '\0' || (iVar3 = FUN_0041dab0(param_1,param_3,local_40), iVar3 == 5))
      || (local_40[0] == 0)))) {
    FUN_004154c0(*param_1,1,"invalid next option for option \'X\'");
  }
  if ((iVar2 == 5) || (local_40[0] < 2)) {
    *param_5 = 0;
  }
  else {
    if (*(uint *)((long)param_1 + 0xc) < local_40[0]) {
      local_40[0] = (ulong)*(uint *)((long)param_1 + 0xc);
    }
    if ((local_40[0] - 1 & local_40[0]) == 0) {
      uVar4 = (int)local_40[0] - 1;
      *param_5 = (int)local_40[0] - (param_2 & uVar4) & uVar4;
    }
    else {
      uVar1 = *param_1;
      *param_5 = 0;
      FUN_004154c0(uVar1,1,"format asks for alignment not power of 2");
    }
  }
  return iVar2;
}



// ==================================================
// Function: FUN_0041de10
// ==================================================

undefined8 FUN_0041de10(undefined8 param_1)

{
  int iVar1;
  ulong uVar2;
  uint local_3c;
  char *local_38;
  long local_30;
  undefined8 local_28;
  undefined8 local_20;
  
  local_38 = (char *)FUN_00416350(param_1,1,0);
  local_20 = 0x100000001;
  local_28 = param_1;
  if (*local_38 == '\0') {
    uVar2 = 0;
  }
  else {
    uVar2 = 0;
    do {
      iVar1 = FUN_0041dd00(&local_28,uVar2,&local_38,&local_30,&local_3c);
      if (iVar1 - 6U < 2) {
        FUN_004154c0(param_1,1,"variable-length format");
      }
      local_30 = (ulong)local_3c + local_30;
      if (0x7fffffffffffffffU - local_30 < uVar2) {
        FUN_004154c0(param_1,1,"format result too large");
      }
      uVar2 = uVar2 + local_30;
    } while (*local_38 != '\0');
  }
  FUN_00402af0(param_1,uVar2);
  return 1;
}



// ==================================================
// Function: FUN_0041df00
// ==================================================

int FUN_0041df00(undefined8 param_1)

{
  char *__s;
  uint uVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  size_t sVar5;
  undefined8 uVar6;
  int iVar7;
  long lVar8;
  int iVar9;
  int iVar10;
  ulong uVar11;
  double dVar12;
  uint local_6c;
  char *local_68;
  ulong local_60;
  undefined4 local_58;
  undefined4 uStack_54;
  float local_50;
  undefined4 uStack_4c;
  undefined8 local_48;
  ulong local_40;
  
  local_68 = (char *)FUN_00416350(param_1,1,0);
  lVar2 = FUN_00416350(param_1,2,&local_60);
  uVar4 = local_60;
  lVar3 = FUN_00416580(param_1,3,1);
  if (lVar3 < 1) {
    uVar11 = 0;
    if ((lVar3 == 0) || (lVar3 < (long)-uVar4)) goto LAB_0041df70;
    lVar3 = uVar4 + 1 + lVar3;
  }
  uVar11 = lVar3 - 1;
  if (local_60 < uVar11) {
    FUN_004154c0(param_1,3,"initial position out of string");
  }
LAB_0041df70:
  local_40 = 0x100000001;
  local_48 = param_1;
  if (*local_68 == '\0') {
    iVar10 = 1;
  }
  else {
    iVar7 = 0;
    do {
      uVar1 = FUN_0041dd00(&local_48,uVar11,&local_68,&local_58,&local_6c);
      uVar4 = (ulong)local_6c;
      if (local_60 - uVar11 < CONCAT44(uStack_54,local_58) + uVar4) {
        FUN_004154c0(param_1,2,"data string too short");
        uVar4 = (ulong)local_6c;
      }
      lVar3 = uVar4 + uVar11;
      FUN_00415350(param_1,2,"too many results");
      iVar9 = iVar7 + 1;
      iVar10 = iVar9;
      switch(uVar1) {
      case 0:
      case 1:
        uVar6 = FUN_0041d030(param_1,lVar2 + lVar3,local_40 & 0xffffffff,local_58,uVar1 ^ 1);
        FUN_00402af0(param_1,uVar6);
        iVar10 = iVar7 + 2;
        iVar7 = iVar9;
        break;
      case 2:
        FUN_0041d170(&local_50,lVar2 + lVar3,4,local_40 & 0xffffffff);
        dVar12 = (double)local_50;
        goto LAB_0041e02a;
      case 3:
      case 4:
        FUN_0041d170(&local_50,lVar2 + lVar3,8,local_40 & 0xffffffff);
        dVar12 = (double)CONCAT44(uStack_4c,local_50);
LAB_0041e02a:
        FUN_00402ad0(dVar12,param_1);
        iVar10 = iVar7 + 2;
        iVar7 = iVar9;
        break;
      case 5:
        FUN_00402b10(param_1,lVar2 + lVar3,CONCAT44(uStack_54,local_58));
        iVar10 = iVar7 + 2;
        iVar7 = iVar9;
        break;
      case 6:
        uVar4 = FUN_0041d030(param_1,lVar2 + lVar3,local_40 & 0xffffffff,local_58,0);
        lVar8 = CONCAT44(uStack_54,local_58);
        if ((local_60 - lVar8) - lVar3 < uVar4) {
          FUN_004154c0(param_1,2,"data string too short");
          lVar8 = CONCAT44(uStack_54,local_58);
        }
        FUN_00402b10(param_1,lVar8 + lVar3 + lVar2,uVar4);
        iVar10 = iVar7 + 2;
        lVar3 = lVar3 + uVar4;
        iVar7 = iVar9;
        break;
      case 7:
        __s = (char *)(lVar2 + lVar3);
        sVar5 = strlen(__s);
        if (local_60 <= lVar3 + sVar5) {
          FUN_004154c0(param_1,2,"unfinished string for format \'z\'");
        }
        lVar3 = lVar3 + sVar5 + 1;
        FUN_00402b10(param_1,__s,sVar5);
      default:
        iVar10 = iVar7 + 2;
        iVar7 = iVar9;
        break;
      case 8:
      case 9:
      case 10:
        break;
      }
      uVar11 = lVar3 + CONCAT44(uStack_54,local_58);
    } while (*local_68 != '\0');
  }
  FUN_00402af0(param_1,uVar11 + 1);
  return iVar10;
}



// ==================================================
// Function: FUN_0041e240
// ==================================================

undefined8 FUN_0041e240(undefined8 param_1)

{
  uint uVar1;
  undefined4 uVar2;
  ulong uVar3;
  long lVar4;
  char *__s;
  size_t sVar5;
  undefined8 uVar6;
  void *__s_00;
  undefined8 uVar7;
  long lVar8;
  ulong uVar9;
  int iVar10;
  int iVar11;
  bool bVar12;
  double dVar13;
  uint local_484;
  char *local_480;
  undefined4 local_478;
  undefined4 uStack_474;
  size_t local_470;
  undefined8 local_468;
  ulong local_460;
  long local_458;
  ulong local_450;
  ulong local_448;
  
  local_480 = (char *)FUN_00416350(param_1,1,0);
  local_460 = 0x100000001;
  local_468 = param_1;
  FUN_00402ab0(param_1);
  FUN_00415d70(param_1,&local_458);
  if (*local_480 != '\0') {
    lVar8 = 0;
    iVar10 = 1;
    do {
      uVar2 = FUN_0041dd00(&local_468,lVar8,&local_480,&local_478,&local_484);
      uVar3 = (ulong)local_484 + CONCAT44(uStack_474,local_478);
      if (0x7fffffffffffffffU - lVar8 < uVar3) {
        FUN_004154c0(param_1,iVar10,"result too long");
        uVar3 = (ulong)local_484 + CONCAT44(uStack_474,local_478);
      }
      lVar8 = lVar8 + uVar3;
      bVar12 = local_484 == 0;
      local_484 = local_484 - 1;
      if (bVar12) {
        local_484 = 0xffffffff;
      }
      else {
        do {
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          uVar3 = local_448 + 1;
          *(undefined1 *)(local_458 + local_448) = 0;
          uVar1 = local_484 - 1;
          bVar12 = local_484 != 0;
          local_484 = uVar1;
          local_448 = uVar3;
        } while (bVar12);
      }
      iVar11 = iVar10 + 1;
      switch(uVar2) {
      case 0:
        uVar3 = FUN_00416510(param_1,iVar11);
        if ((CONCAT44(uStack_474,local_478) < 8) &&
           ((lVar4 = 1L << ((char)local_478 * '\b' - 1U & 0x3f),
            -uVar3 != lVar4 && (long)uVar3 <= -lVar4 || (lVar4 <= (long)uVar3)))) {
          FUN_004154c0(param_1,iVar11,"integer overflow");
        }
        uVar9 = uVar3 >> 0x3f;
        goto LAB_0041e3f4;
      case 1:
        uVar3 = FUN_00416510(param_1,iVar11);
        if ((CONCAT44(uStack_474,local_478) < 8) &&
           ((ulong)(1L << ((char)local_478 * '\b' & 0x3fU)) <= uVar3)) {
          FUN_004154c0(param_1,iVar11,"unsigned overflow");
        }
        uVar9 = 0;
LAB_0041e3f4:
        FUN_0041d210(&local_458,uVar3,local_460 & 0xffffffff,local_478,uVar9);
        iVar10 = iVar11;
        break;
      case 2:
        dVar13 = (double)FUN_00416480(param_1,iVar11);
        local_470 = CONCAT44(local_470._4_4_,(float)dVar13);
        uVar6 = FUN_00415800(&local_458,4);
        uVar7 = 4;
        goto LAB_0041e389;
      case 3:
      case 4:
        local_470 = FUN_00416480(param_1,iVar11);
        uVar6 = FUN_00415800(&local_458,8);
        uVar7 = 8;
LAB_0041e389:
        FUN_0041d170(uVar6,&local_470,uVar7,(undefined4)local_460);
        local_448 = local_448 + CONCAT44(uStack_474,local_478);
        iVar10 = iVar11;
        break;
      case 5:
        uVar6 = FUN_00416350(param_1,iVar11,&local_470);
        if (CONCAT44(uStack_474,local_478) < local_470) {
          FUN_004154c0(param_1,iVar11,"string longer than given size");
        }
        FUN_00415830(&local_458,uVar6,local_470);
        iVar10 = iVar11;
        if (local_470 < CONCAT44(uStack_474,local_478)) {
          sVar5 = CONCAT44(uStack_474,local_478) - local_470;
          __s_00 = (void *)FUN_00415800(&local_458);
          memset(__s_00,0,sVar5);
          local_448 = local_448 + sVar5;
        }
        break;
      case 6:
        uVar6 = FUN_00416350(param_1,iVar11,&local_470);
        if ((CONCAT44(uStack_474,local_478) < 8) &&
           ((ulong)(1L << ((char)local_478 * '\b' & 0x3fU)) <= local_470)) {
          FUN_004154c0(param_1,iVar11,"string length does not fit in given size");
        }
        FUN_0041d210(&local_458,local_470,local_460 & 0xffffffff,local_478,0);
        FUN_00415830(&local_458,uVar6,local_470);
        lVar8 = lVar8 + local_470;
        iVar10 = iVar11;
        break;
      case 7:
        __s = (char *)FUN_00416350(param_1,iVar11,&local_470);
        sVar5 = strlen(__s);
        if (sVar5 != local_470) {
          FUN_004154c0(param_1,iVar11,"string contains zeros");
        }
        FUN_00415830(&local_458,__s,local_470);
        if (local_450 <= local_448) {
          FUN_00415800(&local_458,1);
        }
        *(undefined1 *)(local_458 + local_448) = 0;
        lVar8 = lVar8 + 1 + local_470;
        iVar10 = iVar11;
        local_448 = local_448 + 1;
        break;
      case 8:
        if (local_450 <= local_448) {
          FUN_00415800(&local_458,1);
        }
        *(undefined1 *)(local_458 + local_448) = 0;
        local_448 = local_448 + 1;
      }
    } while (*local_480 != '\0');
  }
  FUN_00415890(&local_458);
  return 1;
}



// ==================================================
// Function: FUN_0041e6f0
// ==================================================

char * FUN_0041e6f0(undefined8 *param_1,undefined8 *param_2,char *param_3)

{
  char *pcVar1;
  char *pcVar2;
  
  pcVar2 = param_3 + 1;
  if (*param_3 == '%') {
    if (pcVar2 == (char *)*param_1) {
      FUN_00415000(*param_2,"malformed pattern (ends with \'%%\')");
    }
    return param_3 + 2;
  }
  if (*param_3 == '[') {
    if (param_3[1] != '^') goto LAB_0041e748;
    pcVar2 = param_3 + 2;
    if ((char *)*param_1 != pcVar2) goto LAB_0041e74e;
LAB_0041e720:
    FUN_00415000(*param_2,"malformed pattern (missing \']\')");
    pcVar1 = pcVar2 + 1;
    if (*pcVar2 == '%') goto LAB_0041e757;
    while (pcVar2 = pcVar1, *pcVar1 != ']') {
LAB_0041e748:
      while( true ) {
        if ((char *)*param_1 == pcVar2) goto LAB_0041e720;
LAB_0041e74e:
        pcVar1 = pcVar2 + 1;
        if (*pcVar2 != '%') break;
LAB_0041e757:
        pcVar2 = pcVar2 + 2;
        if ((char *)*param_1 <= pcVar1) {
          pcVar2 = pcVar1;
        }
        if (*pcVar2 == ']') goto LAB_0041e768;
      }
    }
LAB_0041e768:
    pcVar2 = pcVar2 + 1;
  }
  return pcVar2;
}



// ==================================================
// Function: FUN_0041e7c0
// ==================================================

ulong FUN_0041e7c0(char *param_1,char *param_2,long param_3)

{
  char cVar1;
  char cVar2;
  ulong uVar3;
  
  cVar1 = *param_2;
  cVar2 = *param_1;
  if (cVar1 == '.') {
    return 1;
  }
  if (cVar1 != '[') {
    if (cVar1 != '%') {
      return (ulong)(cVar2 == cVar1);
    }
    uVar3 = FUN_0041d5b0(cVar2,param_2[1]);
    return uVar3;
  }
  uVar3 = FUN_0041d760(cVar2,param_2,param_3 + -1);
  return uVar3;
}



// ==================================================
// Function: FUN_0041e810
// ==================================================

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_0041e810(undefined8 param_1)

{
  byte *pbVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  char *pcVar7;
  size_t sVar8;
  char *pcVar9;
  undefined8 uVar10;
  byte *pbVar11;
  ushort **ppuVar12;
  long lVar13;
  void *pvVar14;
  lconv *plVar15;
  undefined1 *puVar16;
  ulong uVar17;
  undefined *puVar18;
  uint *puVar19;
  uint *puVar20;
  char *pcVar21;
  int iVar22;
  char *pcVar23;
  double dVar24;
  char *local_4c0;
  long local_498;
  long local_490;
  size_t local_488 [2];
  undefined4 local_478;
  long local_458;
  ulong local_450;
  ulong local_448;
  
  iVar3 = FUN_004022f0();
  pcVar7 = (char *)FUN_00416350(param_1,1,&local_498);
  pcVar21 = pcVar7 + local_498;
  FUN_00415d70(param_1,&local_458);
  if (pcVar7 < pcVar21) {
    iVar22 = 1;
    do {
      while( true ) {
        pcVar23 = pcVar7 + 1;
        if (*pcVar7 != '%') {
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          *(char *)(local_458 + local_448) = *pcVar7;
          local_448 = local_448 + 1;
          goto LAB_0041e8a7;
        }
        if (pcVar7[1] != '%') break;
        if (local_450 <= local_448) {
          FUN_00415800(&local_458,1);
        }
        uVar17 = local_448 + 1;
        pcVar23 = pcVar7 + 2;
        *(char *)(local_458 + local_448) = pcVar7[1];
        pcVar7 = pcVar23;
        local_448 = uVar17;
        if (pcVar21 <= pcVar23) goto LAB_0041e900;
      }
      iVar22 = iVar22 + 1;
      local_4c0 = (char *)FUN_00415800(&local_458,0x78);
      if (iVar3 < iVar22) {
        uVar10 = FUN_004154c0(param_1,iVar22,"no value");
        return uVar10;
      }
      sVar8 = strspn(pcVar23,"-+#0 123456789.");
      if (0x15 < sVar8 + 1) {
        FUN_00415000(param_1,"invalid format (too long)");
      }
      local_478._0_1_ = '%';
      memcpy((void *)((long)&local_478 + 1),pcVar23,sVar8 + 1);
      pcVar7 = pcVar23 + sVar8;
      *(undefined1 *)((long)&local_478 + sVar8 + 2) = 0;
      pcVar23 = pcVar7 + 1;
      switch(*pcVar7) {
      case 'A':
      case 'a':
        FUN_0041d8f0(param_1,&local_478,"-+#0 ",1);
        FUN_0041d980(&local_478,&DAT_004258ec);
        uVar10 = FUN_00416480(param_1,iVar22);
        sVar8 = 0x78;
        goto LAB_0041eaba;
      default:
        uVar10 = FUN_00415000(param_1,"invalid conversion \'%s\' to \'format\'",&local_478);
        return uVar10;
      case 'E':
      case 'G':
      case 'e':
      case 'g':
        sVar8 = 0x78;
        goto LAB_0041ea76;
      case 'X':
      case 'o':
      case 'x':
        puVar18 = &DAT_00426650;
        goto LAB_0041e9fd;
      case 'c':
        FUN_0041d8f0(param_1,&local_478,&DAT_004269d4,0);
        uVar4 = FUN_00416510(param_1,iVar22);
        uVar4 = snprintf(local_4c0,0x78,(char *)&local_478,(ulong)uVar4);
        local_448 = uVar4 + local_448;
        break;
      case 'd':
      case 'i':
        puVar18 = &DAT_00426648;
        goto LAB_0041e9fd;
      case 'f':
        sVar8 = 0x1a2;
        local_4c0 = (char *)FUN_00415800(&local_458,0x1a2);
LAB_0041ea76:
        uVar10 = FUN_00416480(param_1,iVar22);
        FUN_0041d8f0(param_1,&local_478,"-+#0 ",1);
        FUN_0041d980(&local_478,&DAT_004258ec);
LAB_0041eaba:
        uVar4 = snprintf(local_4c0,sVar8,(char *)&local_478,uVar10);
        uVar17 = (ulong)uVar4;
LAB_0041eacb:
        local_448 = uVar17 + local_448;
        break;
      case 'p':
        pcVar7 = (char *)FUN_00402a40(param_1,iVar22);
        FUN_0041d8f0(param_1,&local_478,&DAT_004269d4,0);
        if (pcVar7 == (char *)0x0) {
          puVar20 = &local_478;
          do {
            puVar19 = puVar20;
            uVar5 = *puVar19 + 0xfefefeff & ~*puVar19;
            uVar4 = uVar5 & 0x80808080;
            puVar20 = puVar19 + 1;
          } while (uVar4 == 0);
          if ((uVar5 & 0x8080) == 0) {
            puVar20 = (uint *)((long)puVar19 + 6);
            uVar4 = uVar4 >> 0x10;
          }
          pcVar7 = "(null)";
          *(undefined1 *)((long)puVar20 + (-4 - (ulong)CARRY1((byte)uVar4,(byte)uVar4))) = 0x73;
        }
        goto LAB_0041ea3c;
      case 'q':
        if (local_478._2_1_ != '\0') {
          uVar10 = FUN_00415000(param_1,"specifier \'%%q\' cannot have modifiers");
          return uVar10;
        }
        uVar4 = FUN_004025c0(param_1,iVar22);
        if (uVar4 == 3) {
          pcVar7 = (char *)FUN_00415800(&local_458,0x78);
          iVar6 = FUN_00402610(param_1,iVar22);
          if (iVar6 == 0) {
            dVar24 = (double)FUN_004027f0();
            if (dVar24 == DAT_004258d8) {
              pcVar9 = "1e9999";
            }
            else if (dVar24 == _DAT_00426c40) {
              pcVar9 = "-1e9999";
            }
            else {
              if (!NAN(dVar24)) {
                iVar6 = snprintf(pcVar7,0x78,"%a");
                uVar17 = (ulong)iVar6;
                pvVar14 = memchr(pcVar7,0x2e,uVar17);
                if (pvVar14 == (void *)0x0) {
                  plVar15 = localeconv();
                  puVar16 = memchr(pcVar7,(int)*plVar15->decimal_point,uVar17);
                  if (puVar16 != (undefined1 *)0x0) {
                    *puVar16 = 0x2e;
                  }
                }
                goto LAB_0041eff1;
              }
              pcVar9 = "(0/0)";
            }
            iVar6 = snprintf(pcVar7,0x78,"%s",pcVar9);
            uVar17 = (ulong)iVar6;
          }
          else {
            lVar13 = FUN_00402840(param_1,iVar22,0);
            pcVar9 = "0x%llx";
            if (lVar13 != -0x8000000000000000) {
              pcVar9 = "%lld";
            }
            uVar4 = snprintf(pcVar7,0x78,pcVar9,lVar13);
            uVar17 = (ulong)uVar4;
          }
LAB_0041eff1:
          local_448 = local_448 + uVar17;
        }
        else if ((int)uVar4 < 4) {
          if (uVar4 < 2) {
            FUN_00416660(param_1,iVar22,0);
            FUN_00415980(&local_458);
          }
          else {
LAB_0041ee08:
            FUN_004154c0(param_1,iVar22,"value has no literal form");
          }
        }
        else {
          if (uVar4 != 4) goto LAB_0041ee08;
          pbVar11 = (byte *)FUN_004028b0(param_1,iVar22,&local_490);
          lVar13 = local_490;
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          uVar17 = local_448 + 1;
          *(undefined1 *)(local_458 + local_448) = 0x22;
          pbVar1 = pbVar11 + lVar13;
          local_448 = uVar17;
          if (lVar13 != 0) {
            do {
              bVar2 = *pbVar11;
              if ((bVar2 == 0x22 || bVar2 == 0x5c) || (bVar2 == 10)) {
                uVar17 = local_448;
                if (local_450 <= local_448) {
                  FUN_00415800(&local_458,1);
                  uVar17 = local_448;
                }
                local_448 = uVar17 + 1;
                *(undefined1 *)(local_458 + uVar17) = 0x5c;
                if (local_450 <= local_448) {
LAB_0041eeea:
                  FUN_00415800(&local_458,1);
                }
LAB_0041ee7f:
                *(byte *)(local_458 + local_448) = *pbVar11;
                local_448 = local_448 + 1;
              }
              else {
                ppuVar12 = __ctype_b_loc();
                if (((*ppuVar12)[bVar2] & 2) == 0) {
                  if (local_450 <= local_448) goto LAB_0041eeea;
                  goto LAB_0041ee7f;
                }
                if ((*(byte *)((long)*ppuVar12 + (ulong)pbVar11[1] * 2 + 1) & 8) == 0) {
                  snprintf((char *)local_488,10,"\\%d",(ulong)bVar2);
                }
                else {
                  snprintf((char *)local_488,10,"\\%03d",(ulong)bVar2);
                }
                FUN_00415850(&local_458,local_488);
              }
              pbVar11 = pbVar11 + 1;
            } while (pbVar1 != pbVar11);
          }
          if (local_450 <= local_448) {
            FUN_00415800(&local_458,1);
          }
          *(undefined1 *)(local_458 + local_448) = 0x22;
          local_448 = local_448 + 1;
        }
        break;
      case 's':
        pcVar7 = (char *)FUN_00416660(param_1,iVar22,local_488);
        if (local_478._2_1_ == '\0') {
LAB_0041ee30:
          FUN_00415980(&local_458);
          uVar17 = 0;
        }
        else {
          sVar8 = strlen(pcVar7);
          if (sVar8 != local_488[0]) {
            FUN_004154c0(param_1,iVar22,"string contains zeros");
          }
          FUN_0041d8f0(param_1,&local_478,&DAT_004269d4,1);
          pcVar9 = strchr((char *)&local_478,0x2e);
          if ((pcVar9 == (char *)0x0) && (99 < local_488[0])) goto LAB_0041ee30;
          uVar4 = snprintf(local_4c0,0x78,(char *)&local_478,pcVar7);
          FUN_00402310(param_1,0xfffffffe);
          uVar17 = (ulong)uVar4;
        }
        goto LAB_0041eacb;
      case 'u':
        puVar18 = &DAT_0042664d;
LAB_0041e9fd:
        pcVar7 = (char *)FUN_00416510(param_1,iVar22);
        FUN_0041d8f0(param_1,&local_478,puVar18,1);
        FUN_0041d980(&local_478,"ll");
LAB_0041ea3c:
        uVar4 = snprintf(local_4c0,0x78,(char *)&local_478,pcVar7);
        local_448 = uVar4 + local_448;
      }
LAB_0041e8a7:
      pcVar7 = pcVar23;
    } while (pcVar23 < pcVar21);
  }
LAB_0041e900:
  FUN_00415890(&local_458);
  return 1;
}



// ==================================================
// Function: FUN_0041f100
// ==================================================

bool FUN_0041f100(undefined8 param_1,undefined4 param_2)

{
  int iVar1;
  long lVar2;
  bool bVar3;
  long local_20 [2];
  
  iVar1 = FUN_004025c0();
  if (iVar1 != 3) {
    lVar2 = FUN_004028b0(param_1,param_2,local_20);
    bVar3 = false;
    if (lVar2 != 0) {
      lVar2 = FUN_004027d0(param_1);
      bVar3 = local_20[0] + 1 == lVar2;
    }
    return bVar3;
  }
  FUN_00402590(param_1,param_2);
  return true;
}



// ==================================================
// Function: FUN_0041f170
// ==================================================

undefined8 FUN_0041f170(undefined8 param_1,undefined4 param_2,long param_3)

{
  int iVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  
  iVar1 = FUN_0041f100(param_1,1);
  if ((iVar1 != 0) && (iVar1 = FUN_0041f100(param_1,2), iVar1 != 0)) {
    FUN_004026c0(param_1,param_2);
    return 1;
  }
  FUN_00402310(param_1,2);
  iVar1 = FUN_004025c0(param_1,2);
  if ((iVar1 == 4) || (iVar1 = FUN_004161b0(param_1,2,param_3), iVar1 == 0)) {
    uVar2 = FUN_004025c0(param_1,0xffffffff);
    uVar3 = FUN_004025e0(param_1,uVar2);
    uVar2 = FUN_004025c0(param_1,0xfffffffe);
    uVar4 = FUN_004025e0(param_1,uVar2);
    FUN_00415000(param_1,"attempt to %s a \'%s\' with a \'%s\'",param_3 + 2,uVar4,uVar3);
  }
  FUN_00402410(param_1,0xfffffffd,1);
  FUN_00403620(param_1,2,1,0,0);
  return 1;
}



// ==================================================
// Function: FUN_0041f280
// ==================================================

void FUN_0041f280(undefined8 param_1)

{
  FUN_0041f170(param_1,0xc,"__unm");
  return;
}



// ==================================================
// Function: FUN_0041f290
// ==================================================

void FUN_0041f290(undefined8 param_1)

{
  FUN_0041f170(param_1,6,"__idiv");
  return;
}



// ==================================================
// Function: FUN_0041f2a0
// ==================================================

void FUN_0041f2a0(undefined8 param_1)

{
  FUN_0041f170(param_1,5,"__div");
  return;
}



// ==================================================
// Function: FUN_0041f2b0
// ==================================================

void FUN_0041f2b0(undefined8 param_1)

{
  FUN_0041f170(param_1,4,"__pow");
  return;
}



// ==================================================
// Function: FUN_0041f2c0
// ==================================================

void FUN_0041f2c0(undefined8 param_1)

{
  FUN_0041f170(param_1,3,"__mod");
  return;
}



// ==================================================
// Function: FUN_0041f2d0
// ==================================================

void FUN_0041f2d0(undefined8 param_1)

{
  FUN_0041f170(param_1,2,"__mul");
  return;
}



// ==================================================
// Function: FUN_0041f2e0
// ==================================================

void FUN_0041f2e0(undefined8 param_1)

{
  FUN_0041f170(param_1,1,"__sub");
  return;
}



// ==================================================
// Function: FUN_0041f2f0
// ==================================================

void FUN_0041f2f0(undefined8 param_1)

{
  FUN_0041f170(param_1,0,"__add");
  return;
}



// ==================================================
// Function: FUN_0041f300
// ==================================================

int FUN_0041f300(undefined8 param_1)

{
  undefined1 uVar1;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  undefined1 *puVar5;
  uint uVar6;
  int iVar7;
  ulong uVar8;
  ulong local_40 [2];
  
  lVar2 = FUN_00416350(param_1,1,local_40);
  uVar3 = FUN_00416580(param_1,2,1);
  uVar8 = uVar3;
  if ((((long)uVar3 < 1) && (uVar8 = 1, uVar3 != 0)) && ((long)-local_40[0] <= (long)uVar3)) {
    uVar8 = local_40[0] + 1 + uVar3;
  }
  uVar4 = FUN_00416580(param_1,3,uVar3);
  uVar3 = local_40[0];
  if (((long)uVar4 <= (long)local_40[0]) && (uVar3 = uVar4, (long)uVar4 < 0)) {
    uVar3 = 0;
    if ((long)-local_40[0] <= (long)uVar4) {
      uVar3 = local_40[0] + 1 + uVar4;
    }
  }
  iVar7 = 0;
  if (uVar8 <= uVar3) {
    if (uVar3 - uVar8 < 0x7fffffff) {
      uVar6 = (int)uVar3 - (int)uVar8;
      iVar7 = uVar6 + 1;
      FUN_00415350(param_1,iVar7,"string slice too long");
      if (0 < iVar7) {
        puVar5 = (undefined1 *)(lVar2 + -1 + uVar8);
        do {
          uVar1 = *puVar5;
          puVar5 = puVar5 + 1;
          FUN_00402af0(param_1,uVar1);
        } while ((undefined1 *)((ulong)uVar6 + lVar2 + uVar8) != puVar5);
      }
    }
    else {
      iVar7 = FUN_00415000(param_1,"string slice too long");
    }
  }
  return iVar7;
}



// ==================================================
// Function: FUN_0041f420
// ==================================================

undefined8 FUN_0041f420(long param_1)

{
  ulong uVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long *plVar5;
  long lVar6;
  ulong local_38;
  long local_30 [2];
  
  lVar2 = FUN_00416350(param_1,1,&local_38);
  lVar3 = FUN_00416350(param_1,2,local_30);
  uVar1 = local_38;
  lVar4 = FUN_00416580(param_1,3,1);
  if (lVar4 < 1) {
    if ((lVar4 == 0) || (lVar4 < (long)-uVar1)) {
      FUN_00402310(param_1,2);
      plVar5 = (long *)FUN_00403c80(param_1,0x240,0);
      lVar6 = lVar2;
      goto LAB_0041f4da;
    }
    lVar4 = uVar1 + 1 + lVar4;
  }
  FUN_00402310(param_1,2);
  plVar5 = (long *)FUN_00403c80(param_1,0x240,0);
  lVar6 = lVar2 + 1 + local_38;
  if (lVar4 - 1U <= local_38) {
    lVar6 = lVar2 + (lVar4 - 1U);
  }
LAB_0041f4da:
  plVar5[6] = param_1;
  plVar5[4] = local_38 + lVar2;
  plVar5[3] = lVar2;
  plVar5[1] = lVar3;
  plVar5[5] = local_30[0] + lVar3;
  *(undefined4 *)(plVar5 + 7) = 200;
  *plVar5 = lVar6;
  plVar5[2] = 0;
  FUN_00402dc0(param_1,FUN_004205c0,3);
  return 1;
}



// ==================================================
// Function: FUN_0041f530
// ==================================================

undefined8 FUN_0041f530(undefined8 param_1)

{
  long lVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  ulong local_30 [2];
  
  lVar1 = FUN_00416350(param_1,1,local_30);
  uVar3 = local_30[0];
  uVar2 = FUN_00416510(param_1,2);
  uVar4 = uVar2;
  if ((((long)uVar2 < 1) && (uVar4 = 1, uVar2 != 0)) && ((long)-uVar3 <= (long)uVar2)) {
    uVar4 = uVar3 + 1 + uVar2;
  }
  uVar2 = FUN_00416580(param_1,3,0xffffffffffffffff);
  uVar3 = local_30[0];
  if ((((long)uVar2 <= (long)local_30[0]) && (uVar3 = uVar2, (long)uVar2 < 0)) &&
     (uVar3 = local_30[0] + 1 + uVar2, (long)uVar2 < (long)-local_30[0])) {
    uVar3 = 0;
  }
  if (uVar3 < uVar4) {
    FUN_00402c10(param_1,&DAT_004258ec);
    return 1;
  }
  FUN_00402b10(param_1,lVar1 + -1 + uVar4,(uVar3 - uVar4) + 1);
  return 1;
}



// ==================================================
// Function: FUN_0041f620
// ==================================================

void FUN_0041f620(long *param_1,int param_2,long param_3,long param_4)

{
  long lVar1;
  
  if (param_2 < *(int *)((long)param_1 + 0x24)) {
    lVar1 = param_1[3];
    param_4 = param_1[(long)param_2 * 2 + 6];
    param_3 = param_1[(long)param_2 * 2 + 5];
    if (param_4 == -1) {
      FUN_00415000(lVar1,"unfinished capture");
      lVar1 = param_1[3];
    }
    else if (param_4 == -2) {
      FUN_00402af0(lVar1,(param_3 - *param_1) + 1);
      return;
    }
  }
  else {
    if (param_2 != 0) {
      FUN_00415000(param_1[3],"invalid capture index %%%d",param_2 + 1);
    }
    param_4 = param_4 - param_3;
    if (param_4 == -2) {
      return;
    }
    lVar1 = param_1[3];
  }
  FUN_00402b10(lVar1,param_3,param_4);
  return;
}



// ==================================================
// Function: FUN_0041f700
// ==================================================

int FUN_0041f700(long param_1,long param_2,undefined8 param_3)

{
  int iVar1;
  int iVar2;
  
  iVar2 = *(int *)(param_1 + 0x24);
  if ((iVar2 == 0) && (param_2 != 0)) {
    iVar2 = 1;
    FUN_00415350(*(undefined8 *)(param_1 + 0x18),1,"too many captures");
    FUN_0041f620(param_1,0,param_2,param_3);
  }
  else {
    FUN_00415350(*(undefined8 *)(param_1 + 0x18),iVar2,"too many captures");
    if (0 < iVar2) {
      iVar1 = 0;
      do {
        FUN_0041f620(param_1,iVar1,param_2,param_3);
        iVar1 = iVar1 + 1;
      } while (iVar2 != iVar1);
      return iVar2;
    }
  }
  return iVar2;
}



// ==================================================
// Function: FUN_0041f790
// ==================================================

byte * FUN_0041f790(undefined8 *param_1,byte *param_2,byte *param_3)

{
  long *plVar1;
  int iVar2;
  byte *pbVar3;
  byte *pbVar4;
  undefined8 *puVar5;
  long lVar6;
  byte bVar7;
  byte *pbVar8;
  ulong __n;
  long lVar9;
  bool bVar10;
  
  iVar2 = *(int *)(param_1 + 4);
  *(int *)(param_1 + 4) = iVar2 + -1;
  if (iVar2 == 0) {
    FUN_00415000(param_1[3],"pattern too complex");
  }
LAB_0041f7c2:
  pbVar8 = (byte *)param_1[2];
  pbVar3 = param_2;
  if (pbVar8 == param_3) goto LAB_0041f932;
  bVar7 = *param_3;
  if (bVar7 == 0x25) {
    bVar7 = param_3[1];
    if (bVar7 == 0x62) {
      if (pbVar8 + -1 <= param_3 + 2) {
        FUN_00415000(param_1[3],"malformed pattern (missing arguments to \'%%b\')");
      }
      if (*param_2 != param_3[2]) goto LAB_0041f930;
      iVar2 = 1;
      do {
        while( true ) {
          pbVar8 = param_2;
          param_2 = pbVar8 + 1;
          if ((byte *)param_1[1] <= param_2) goto LAB_0041f930;
          if (param_3[3] == pbVar8[1]) break;
          iVar2 = iVar2 + (uint)(param_3[2] == pbVar8[1]);
        }
        iVar2 = iVar2 + -1;
      } while (iVar2 != 0);
      param_2 = pbVar8 + 2;
      if (param_2 == (byte *)0x0) goto LAB_0041f930;
      param_3 = param_3 + 4;
      goto LAB_0041f7c2;
    }
    if ('b' < (char)bVar7) {
      if (bVar7 != 0x66) goto LAB_0041f898;
      pbVar8 = param_3 + 2;
      if (param_3[2] != 0x5b) {
        FUN_00415000(param_1[3],"missing \'[\' after \'%%f\' in pattern");
      }
      param_3 = (byte *)FUN_0041e6f0(param_1 + 2,param_1 + 3,pbVar8);
      bVar7 = 0;
      if ((byte *)*param_1 != param_2) {
        bVar7 = param_2[-1];
      }
      iVar2 = FUN_0041d760(bVar7,pbVar8,param_3 + -1);
      if ((iVar2 != 0) || (iVar2 = FUN_0041d760(*param_2,pbVar8,param_3 + -1), iVar2 == 0))
      goto LAB_0041f930;
      goto LAB_0041f7c2;
    }
    if ((byte)(bVar7 - 0x30) < 10) {
      iVar2 = (char)bVar7 + -0x31;
      if ((iVar2 == -1) || (*(int *)((long)param_1 + 0x24) <= iVar2)) {
LAB_0041f9ea:
        iVar2 = FUN_00415000(param_1[3],"invalid capture index %%%d",(char)bVar7 + -0x30);
        lVar6 = (long)iVar2;
        __n = param_1[(lVar6 + 2) * 2 + 2];
      }
      else {
        lVar6 = (long)iVar2;
        __n = param_1[(lVar6 + 2) * 2 + 2];
        if (__n == 0xffffffffffffffff) goto LAB_0041f9ea;
      }
      if ((((ulong)(param_1[1] - (long)param_2) < __n) ||
          (iVar2 = memcmp((void *)param_1[(lVar6 + 2) * 2 + 1],param_2,__n), iVar2 != 0)) ||
         (param_2 = param_2 + __n, param_2 == (byte *)0x0)) goto LAB_0041f930;
      param_3 = param_3 + 2;
      goto LAB_0041f7c2;
    }
  }
  else {
    if ((char)bVar7 < '&') {
      if ((bVar7 != 0x24) || (pbVar8 != param_3 + 1)) goto LAB_0041f898;
      if ((byte *)param_1[1] == param_2) goto LAB_0041f932;
      goto LAB_0041f930;
    }
    if (bVar7 == 0x28) {
      iVar2 = *(int *)((long)param_1 + 0x24);
      if (param_3[1] == 0x29) {
        param_3 = param_3 + 2;
        if (0x1f < iVar2) {
          FUN_00415000(param_1[3],"too many captures");
        }
        param_1[(long)iVar2 * 2 + 5] = param_2;
        param_1[(long)iVar2 * 2 + 6] = 0xfffffffffffffffe;
      }
      else {
        param_3 = param_3 + 1;
        if (0x1f < iVar2) {
          FUN_00415000(param_1[3],"too many captures");
        }
        param_1[(long)iVar2 * 2 + 5] = param_2;
        param_1[(long)iVar2 * 2 + 6] = 0xffffffffffffffff;
      }
      *(int *)((long)param_1 + 0x24) = iVar2 + 1;
      pbVar3 = (byte *)FUN_0041f790(param_1,param_2,param_3);
      if (pbVar3 == (byte *)0x0) {
        *(int *)((long)param_1 + 0x24) = *(int *)((long)param_1 + 0x24) + -1;
      }
      goto LAB_0041f932;
    }
    if (bVar7 == 0x29) {
      iVar2 = *(int *)((long)param_1 + 0x24) + -1;
      if (iVar2 < 0) goto LAB_0041f833;
      lVar6 = (long)iVar2;
      if (param_1[(lVar6 + 2) * 2 + 2] == -1) goto LAB_0041f846;
      puVar5 = param_1 + (long)*(int *)((long)param_1 + 0x24) * 2;
      goto LAB_0041f82b;
    }
  }
LAB_0041f898:
  pbVar4 = (byte *)FUN_0041e6f0(param_1 + 2,param_1 + 3,param_3);
  pbVar8 = (byte *)param_1[1];
  if (param_2 < pbVar8) {
    iVar2 = FUN_0041e7c0(param_2,param_3,pbVar4);
    bVar7 = *pbVar4;
    if (iVar2 != 0) {
      if (bVar7 == 0x2b) {
        param_2 = param_2 + 1;
LAB_0041f951:
        lVar6 = 0;
        if (pbVar8 <= param_2) goto LAB_0041f982;
        lVar9 = 0;
        goto LAB_0041f962;
      }
      if ((char)bVar7 < ',') {
        if (bVar7 == 0x2a) goto LAB_0041f951;
      }
      else {
        if (bVar7 == 0x2d) {
          goto LAB_0041fb24;
        }
        if (bVar7 == 0x3f) {
          pbVar3 = (byte *)FUN_0041f790(param_1,param_2 + 1,pbVar4 + 1);
          param_3 = pbVar4 + 1;
          if (pbVar3 != (byte *)0x0) goto LAB_0041f932;
          goto LAB_0041f7c2;
        }
      }
      param_2 = param_2 + 1;
      param_3 = pbVar4;
      goto LAB_0041f7c2;
    }
  }
  else {
    bVar7 = *pbVar4;
  }
  if ((0x3f < bVar7) || ((0x8000240000000000U >> ((ulong)bVar7 & 0x3f) & 1) == 0))
  goto LAB_0041f930;
  param_3 = pbVar4 + 1;
  goto LAB_0041f7c2;
LAB_0041f833:
  iVar2 = FUN_00415000(param_1[3],"invalid pattern capture");
  goto LAB_0041f843;
  while (lVar9 = lVar6 + 1, lVar6 = (long)pbVar8 - (long)param_2,
        lVar9 != (long)pbVar8 - (long)param_2) {
LAB_0041f962:
    lVar6 = lVar9;
    iVar2 = FUN_0041e7c0(param_2 + lVar6,param_3,pbVar4);
    if (iVar2 == 0) break;
  }
LAB_0041f982:
  pbVar8 = param_2 + lVar6;
  do {
    pbVar3 = (byte *)FUN_0041f790(param_1,pbVar8,pbVar4 + 1);
    if (pbVar3 != (byte *)0x0) goto LAB_0041f932;
    bVar10 = param_2 != pbVar8;
    pbVar8 = pbVar8 + -1;
  } while (bVar10);
LAB_0041f930:
  pbVar3 = (byte *)0x0;
  goto LAB_0041f932;
LAB_0041fb24:
  pbVar3 = (byte *)FUN_0041f790(param_1,param_2,pbVar4 + 1);
  if (pbVar3 != (byte *)0x0) goto LAB_0041f932;
  if (((byte *)param_1[1] <= param_2) || (iVar2 = FUN_0041e7c0(param_2,param_3,pbVar4), iVar2 == 0))
  goto LAB_0041f930;
  param_2 = param_2 + 1;
  goto LAB_0041fb24;
  while (plVar1 = puVar5 + 2, puVar5 = puVar5 + -2, *plVar1 != -1) {
LAB_0041f82b:
    iVar2 = iVar2 + -1;
    if (iVar2 == -1) goto LAB_0041f833;
  }
LAB_0041f843:
  lVar6 = (long)iVar2;
LAB_0041f846:
  param_1[lVar6 * 2 + 6] = (long)param_2 - param_1[lVar6 * 2 + 5];
  pbVar3 = (byte *)FUN_0041f790(param_1,param_2,param_3 + 1);
  if (pbVar3 == (byte *)0x0) {
    param_1[lVar6 * 2 + 6] = 0xffffffffffffffff;
  }
LAB_0041f932:
  *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
  return pbVar3;
}



// ==================================================
// Function: FUN_0041fce0
// ==================================================

ulong FUN_0041fce0(undefined8 param_1,int param_2)

{
  void *__s1;
  char cVar1;
  int iVar2;
  void *pvVar3;
  char *pcVar4;
  long lVar5;
  void *pvVar6;
  char *pcVar7;
  ulong uVar8;
  void *__s;
  size_t sVar9;
  ulong uVar10;
  ulong local_280;
  ulong local_278;
  ulong local_270;
  void *local_268;
  void *local_260;
  char *local_258;
  undefined8 local_250;
  undefined4 local_248;
  undefined4 local_244;
  
  pvVar3 = (void *)FUN_00416350(param_1,1,&local_278);
  pcVar4 = (char *)FUN_00416350(param_1,2,&local_270);
  uVar8 = local_278;
  lVar5 = FUN_00416580(param_1,3,1);
  if (lVar5 < 1) {
    if ((lVar5 != 0) && ((long)-uVar8 <= lVar5)) {
      lVar5 = uVar8 + 1 + lVar5;
      goto LAB_0041fe35;
    }
    local_280 = 0;
    pvVar6 = pvVar3;
  }
  else {
LAB_0041fe35:
    local_280 = lVar5 - 1;
    pvVar6 = (void *)((long)pvVar3 + local_280);
    if (local_278 < local_280) goto LAB_0041fe4d;
  }
  uVar8 = local_270;
  if (param_2 == 0) {
LAB_0041fd6d:
    cVar1 = *pcVar4;
    if (cVar1 == '^') {
      uVar8 = uVar8 - 1;
      pcVar4 = pcVar4 + 1;
      local_270 = uVar8;
    }
    local_258 = pcVar4 + uVar8;
    local_248 = 200;
    local_260 = (void *)(local_278 + (long)pvVar3);
    local_268 = pvVar3;
    local_250 = param_1;
    do {
      local_244 = 0;
      lVar5 = FUN_0041f790(&local_268,pvVar6,pcVar4);
      if (lVar5 != 0) {
        if (param_2 != 0) {
          FUN_00402af0(param_1,(long)pvVar6 + (1 - (long)pvVar3));
          FUN_00402af0(param_1,lVar5 - (long)pvVar3);
          iVar2 = FUN_0041f700(&local_268,0,0);
          return (ulong)(iVar2 + 2);
        }
        uVar8 = FUN_0041f700(&local_268,pvVar6,lVar5);
        return uVar8;
      }
    } while ((pvVar6 < local_260) && (pvVar6 = (void *)((long)pvVar6 + 1), cVar1 != '^'));
  }
  else {
    iVar2 = FUN_00402890(param_1,4);
    uVar8 = local_270;
    if (iVar2 == 0) {
      uVar10 = 0;
      do {
        pcVar7 = strpbrk(pcVar4 + uVar10,"^$*+?.([%-");
        if (pcVar7 != (char *)0x0) goto LAB_0041fd6d;
        sVar9 = strlen(pcVar4 + uVar10);
        uVar10 = uVar10 + 1 + sVar9;
      } while (uVar10 <= uVar8);
    }
    if (uVar8 == 0) {
      if (pvVar6 != (void *)0x0) {
LAB_0041ff9c:
        FUN_00402af0(param_1,(long)pvVar6 + (1 - (long)pvVar3));
        FUN_00402af0(param_1,(long)pvVar6 + (local_270 - (long)pvVar3));
        return 2;
      }
    }
    else if (uVar8 <= local_278 - local_280) {
      sVar9 = (local_278 - local_280) - (uVar8 - 1);
      if (sVar9 != 0) {
        cVar1 = *pcVar4;
        __s = pvVar6;
        do {
          pvVar6 = memchr(__s,(int)cVar1,sVar9);
          if (pvVar6 == (void *)0x0) break;
          __s1 = (void *)((long)pvVar6 + 1);
          iVar2 = memcmp(__s1,pcVar4 + 1,uVar8 - 1);
          if (iVar2 == 0) goto LAB_0041ff9c;
          sVar9 = sVar9 - ((long)__s1 - (long)__s);
          __s = __s1;
        } while (sVar9 != 0);
      }
    }
  }
LAB_0041fe4d:
  FUN_00402ab0(param_1);
  return 1;
}



// ==================================================
// Function: FUN_0041ffd0
// ==================================================

void FUN_0041ffd0(undefined8 param_1)

{
  FUN_0041fce0(param_1,0);
  return;
}



// ==================================================
// Function: FUN_0041ffe0
// ==================================================

void FUN_0041ffe0(undefined8 param_1)

{
  FUN_0041fce0(param_1,1);
  return;
}



// ==================================================
// Function: FUN_0041fff0
// ==================================================

undefined8 FUN_0041fff0(undefined8 param_1)

{
  char cVar1;
  byte bVar2;
  size_t sVar3;
  char *pcVar4;
  int iVar5;
  undefined4 uVar6;
  int iVar7;
  uint uVar8;
  char *pcVar9;
  long lVar10;
  char *pcVar11;
  void *__s;
  char *pcVar12;
  ushort **ppuVar13;
  void *pvVar14;
  undefined8 uVar15;
  char *pcVar16;
  char *pcVar17;
  char *pcVar18;
  long lVar19;
  char *local_6d8;
  uint local_6c0;
  long local_6a0;
  long local_698;
  size_t local_690;
  char *local_688;
  char *local_680 [3];
  undefined4 local_668;
  int local_664;
  long local_458;
  ulong local_450;
  ulong local_448;
  
  pcVar9 = (char *)FUN_00416350(param_1,1,&local_6a0);
  local_6d8 = (char *)FUN_00416350(param_1,2,&local_698);
  iVar5 = FUN_004025c0(param_1,3);
  lVar10 = FUN_00416580(param_1,4,local_6a0 + 1);
  cVar1 = *local_6d8;
  if (3 < iVar5 - 3U) {
    FUN_00416240(param_1,3,"string/function/table");
  }
  FUN_00415d70(param_1,&local_458);
  if (cVar1 == '^') {
    local_6d8 = local_6d8 + 1;
    local_698 = local_698 + -1;
  }
  local_668 = 200;
  local_680[1] = local_6d8 + local_698;
  local_680[0] = pcVar9 + local_6a0;
  local_688 = pcVar9;
  local_680[2] = (char *)param_1;
  if (0 < lVar10) {
    local_6c0 = 0;
    lVar19 = 0;
    pcVar17 = (char *)0x0;
    do {
      local_664 = 0;
      pcVar11 = (char *)FUN_0041f790(&local_688,pcVar9,local_6d8);
      pcVar4 = local_680[2];
      if ((pcVar11 == pcVar17) || (pcVar11 == (char *)0x0)) {
        if (local_680[0] <= pcVar9) goto LAB_0042020a;
        if (local_450 <= local_448) {
          FUN_00415800(&local_458,1);
        }
        *(char *)(local_458 + local_448) = *pcVar9;
        pcVar9 = pcVar9 + 1;
        local_448 = local_448 + 1;
      }
      else {
        lVar19 = lVar19 + 1;
        pcVar17 = pcVar11;
        if (iVar5 == 5) {
          FUN_0041f620(&local_688,0,pcVar9,pcVar11);
          FUN_00402ef0(pcVar4,3);
        }
        else {
          if (iVar5 != 6) {
            __s = (void *)FUN_004028b0(local_680[2],3,&local_690);
            pcVar12 = pcVar11 + -(long)pcVar9;
            while (sVar3 = local_690, pvVar14 = memchr(__s,0x25,local_690), pvVar14 != (void *)0x0)
            {
              FUN_00415830(&local_458,__s,(long)pvVar14 - (long)__s);
              bVar2 = *(byte *)((long)pvVar14 + 1);
              if (bVar2 == 0x25) {
                if (local_450 <= local_448) {
                  FUN_00415800(&local_458,1);
                }
                *(undefined1 *)(local_458 + local_448) = *(undefined1 *)((long)pvVar14 + 1);
                local_448 = local_448 + 1;
              }
              else if (bVar2 == 0x30) {
                FUN_00415830(&local_458,pcVar9,pcVar12);
              }
              else {
                ppuVar13 = __ctype_b_loc();
                if ((*(byte *)((long)*ppuVar13 + (ulong)bVar2 * 2 + 1) & 8) == 0) {
                  FUN_00415000(pcVar4,"invalid use of \'%c\' in replacement string",0x25);
                }
                else {
                  iVar7 = (char)bVar2 + -0x31;
                  if (iVar7 < local_664) {
                    pcVar16 = local_680[((long)iVar7 + 2) * 2 + 1];
                    pcVar18 = local_680[((long)iVar7 + 2) * 2];
                    if (pcVar16 == (char *)0xffffffffffffffff) {
                      FUN_00415000(local_680[2],"unfinished capture");
                      pcVar16 = (char *)0xffffffffffffffff;
                    }
                    else if (pcVar16 == (char *)0xfffffffffffffffe) {
                      FUN_00402af0(local_680[2],pcVar18 + (1 - (long)local_688));
                      goto LAB_0042043e;
                    }
                  }
                  else {
                    if (iVar7 != 0) {
                      FUN_00415000(local_680[2],"invalid capture index %%%d",(char)bVar2 + -0x30);
                    }
                    pcVar16 = pcVar12;
                    pcVar18 = pcVar9;
                    if (pcVar12 == (char *)0xfffffffffffffffe) {
LAB_0042043e:
                      FUN_00415980(&local_458);
                      goto LAB_00420328;
                    }
                  }
                  FUN_00415830(&local_458,pcVar18,pcVar16);
                }
              }
LAB_00420328:
              local_690 = (long)__s + (local_690 - ((long)pvVar14 + 2));
              __s = (void *)((long)pvVar14 + 2);
            }
            FUN_00415830(&local_458,__s,sVar3);
            local_6c0 = local_6c0 | 1;
            pcVar9 = pcVar11;
            goto joined_r0x00420199;
          }
          FUN_00402590(local_680[2],3);
          uVar6 = FUN_0041f700(&local_688,pcVar9,pcVar11);
          FUN_00403620(pcVar4,uVar6,1,0,0);
        }
        iVar7 = FUN_00402890(pcVar4,0xffffffff);
        if (iVar7 == 0) {
          FUN_00402310(pcVar4,0xfffffffe);
          FUN_00415830(&local_458,pcVar9,(long)pcVar11 - (long)pcVar9);
          pcVar9 = pcVar11;
        }
        else {
          iVar7 = FUN_00402650(pcVar4,0xffffffff);
          if (iVar7 == 0) {
            uVar6 = FUN_004025c0(pcVar4,0xffffffff);
            uVar15 = FUN_004025e0(pcVar4,uVar6);
            uVar8 = FUN_00415000(pcVar4,"invalid replacement value (a %s)",uVar15);
            local_6c0 = local_6c0 | uVar8;
            pcVar9 = pcVar11;
          }
          else {
            FUN_00415980(&local_458);
            local_6c0 = local_6c0 | 1;
            pcVar9 = pcVar11;
          }
        }
      }
joined_r0x00420199:
      if ((cVar1 == '^') || (lVar10 <= lVar19)) goto LAB_0042020a;
    } while( true );
  }
  lVar19 = 0;
LAB_004204f0:
  FUN_00402590(param_1,1);
LAB_0042023b:
  FUN_00402af0(param_1,lVar19);
  return 2;
LAB_0042020a:
  if (local_6c0 != 0) {
    FUN_00415830(&local_458,pcVar9,(long)local_680[0] - (long)pcVar9);
    FUN_00415890(&local_458);
    goto LAB_0042023b;
  }
  goto LAB_004204f0;
}



// ==================================================
// Function: FUN_004205c0
// ==================================================

undefined8 FUN_004205c0(ulong param_1)

{
  ulong *puVar1;
  ulong uVar2;
  undefined8 uVar3;
  ulong uVar4;
  
  puVar1 = (ulong *)FUN_004029d0(param_1,0xbffffc16);
  puVar1[6] = param_1;
  uVar4 = *puVar1;
  if (uVar4 <= puVar1[4]) {
    do {
      *(undefined4 *)((long)puVar1 + 0x3c) = 0;
      uVar2 = FUN_0041f790(puVar1 + 3,uVar4,puVar1[1]);
      if ((uVar2 != 0) && (puVar1[2] != uVar2)) {
        puVar1[2] = uVar2;
        *puVar1 = uVar2;
        uVar3 = FUN_0041f700(puVar1 + 3,uVar4,uVar2);
        return uVar3;
      }
      uVar4 = uVar4 + 1;
    } while (uVar4 <= puVar1[4]);
  }
  return 0;
}



// ==================================================
// Function: FUN_00420640
// ==================================================

undefined8 FUN_00420640(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,0x10);
  FUN_00416830(param_1,&PTR_DAT_00426a80,0);
  FUN_00403130(param_1,0,9);
  FUN_00416830(param_1,&PTR_s___add_00426ba0,0);
  FUN_00402c10(param_1,&DAT_004258ec);
  FUN_00402590(param_1,0xfffffffe);
  FUN_00403490(param_1,0xfffffffe);
  FUN_00402310(param_1,0xfffffffe);
  FUN_00402590(param_1,0xfffffffe);
  FUN_004032b0(param_1,0xfffffffe,"__index");
  FUN_00402310(param_1,0xfffffffe);
  return 1;
}



// ==================================================
// Function: FUN_00420700
// ==================================================

undefined8 FUN_00420700(undefined8 param_1)

{
  ulong uVar1;
  ulong uVar2;
  
  uVar1 = FUN_00416510(param_1,1);
  uVar2 = FUN_00416580(param_1,2,0);
  if (0x7fffffff < uVar1) {
    FUN_004154c0(param_1,1,"out of range");
  }
  if (0x7fffffff < uVar2) {
    FUN_004154c0(param_1,2,"out of range");
  }
  FUN_00403130(param_1,uVar1 & 0xffffffff,uVar2 & 0xffffffff);
  return 1;
}



// ==================================================
// Function: FUN_00420780
// ==================================================

ulong FUN_00420780(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  long lVar5;
  long lVar6;
  
  lVar2 = FUN_00416580(param_1,2,1);
  iVar1 = FUN_004025c0(param_1,3);
  if (iVar1 < 1) {
    lVar3 = FUN_00416600(param_1,1);
  }
  else {
    lVar3 = FUN_00416510(param_1,3);
  }
  if (lVar2 <= lVar3) {
    if ((ulong)(lVar3 - lVar2) < 0x7fffffff) {
      iVar1 = FUN_004021c0(param_1);
      if (iVar1 != 0) {
        lVar5 = lVar2;
        if (lVar2 < lVar3) {
          do {
            lVar6 = lVar5 + 1;
            FUN_00402f80(param_1,1,lVar5);
            lVar5 = lVar6;
          } while (lVar3 != lVar6);
        }
        FUN_00402f80(param_1,1,lVar3);
        return (lVar3 - lVar2) + 1U & 0xffffffff;
      }
    }
    uVar4 = FUN_00415000(param_1,"too many results to unpack");
    return uVar4;
  }
  return 0;
}



// ==================================================
// Function: FUN_00420880
// ==================================================

undefined8 FUN_00420880(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  iVar1 = FUN_004022f0();
  FUN_00403130(param_1,iVar1,1);
  lVar4 = (long)iVar1;
  FUN_00402410(param_1,1,1);
  if (0 < iVar1) {
    lVar2 = lVar4;
    lVar3 = lVar4 + -1;
    while( true ) {
      FUN_004032d0(param_1,1,lVar2);
      if (lVar3 == (lVar4 + -1) - (ulong)(iVar1 - 1)) break;
      lVar2 = lVar3;
      lVar3 = lVar3 + -1;
    }
  }
  FUN_00402af0(param_1,lVar4);
  FUN_004032b0(param_1,1,"n");
  return 1;
}



// ==================================================
// Function: FUN_00420920
// ==================================================

void FUN_00420920(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  
  FUN_00402f80(param_1,1);
  iVar1 = FUN_00402650(param_1,0xffffffff);
  if (iVar1 == 0) {
    uVar2 = FUN_004025c0(param_1,0xffffffff);
    uVar3 = FUN_004025e0(param_1,uVar2);
    FUN_00415000(param_1,"invalid value (%s) at index %I in table for \'concat\'",uVar3,param_3);
  }
  FUN_00415980(param_2);
  return;
}



// ==================================================
// Function: FUN_00420990
// ==================================================

void FUN_00420990(undefined8 param_1,undefined4 param_2,ulong param_3)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  
  iVar1 = FUN_004025c0();
  if (iVar1 == 5) {
    return;
  }
  iVar1 = FUN_004031a0(param_1,param_2);
  if (iVar1 != 0) {
    uVar2 = 0xfffffffe;
    uVar3 = 1;
    if ((param_3 & 1) != 0) {
      FUN_00402c10(param_1,"__index");
      iVar1 = FUN_00403050(param_1,0xfffffffe);
      if (iVar1 == 0) goto LAB_00420a3c;
      uVar2 = 0xfffffffd;
      uVar3 = 2;
    }
    if ((param_3 & 2) != 0) {
      FUN_00402c10(param_1,"__newindex");
      iVar1 = FUN_00403050(param_1,uVar2);
      if (iVar1 == 0) goto LAB_00420a3c;
      uVar3 = uVar3 + 1;
      uVar2 = ~uVar3;
    }
    if ((param_3 & 4) != 0) {
      FUN_00402c10(param_1,"__len");
      iVar1 = FUN_00403050(param_1,uVar2);
      if (iVar1 == 0) goto LAB_00420a3c;
      uVar2 = ~(uVar3 + 1);
    }
    FUN_00402310(param_1,uVar2);
    return;
  }
LAB_00420a3c:
  FUN_00416310(param_1,param_2,5);
  return;
}



// ==================================================
// Function: FUN_00420aa0
// ==================================================

undefined8 FUN_00420aa0(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  char cVar5;
  bool bVar6;
  
  lVar2 = FUN_00416510(param_1,2);
  lVar3 = FUN_00416510(param_1,3);
  lVar4 = FUN_00416510(param_1,4);
  iVar1 = FUN_004025c0(param_1,5);
  FUN_00420990(param_1,1,1);
  cVar5 = (0 < iVar1) * '\x04' + '\x01';
  FUN_00420990(param_1,cVar5,2);
  if (lVar2 <= lVar3) {
    if ((lVar2 < 1) && (lVar2 + 0x7ffffffffffffffe < lVar3)) {
      FUN_004154c0(param_1,3,"too many elements to move");
    }
    if (0x7fffffffffffffff - (lVar3 - lVar2) < lVar4) {
      FUN_004154c0(param_1,4,"destination wrap around");
    }
    if (((lVar3 < lVar4) || (lVar4 <= lVar2)) ||
       ((cVar5 != '\x01' && (iVar1 = FUN_00402710(param_1,1,cVar5,0), iVar1 == 0)))) {
      lVar3 = (lVar3 - lVar2) + 1 + lVar2;
      lVar4 = lVar4 - lVar2;
      do {
        FUN_00402f80(param_1,1,lVar2);
        FUN_004032d0(param_1,cVar5,lVar4 + lVar2);
        lVar2 = lVar2 + 1;
      } while (lVar3 != lVar2);
    }
    else {
      do {
        FUN_00402f80(param_1,1,lVar3);
        FUN_004032d0(param_1,cVar5,(lVar4 - lVar2) + lVar3);
        bVar6 = lVar3 != lVar2;
        lVar3 = lVar3 + -1;
      } while (bVar6);
    }
  }
  FUN_00402590(param_1,cVar5);
  return 1;
}



// ==================================================
// Function: FUN_00420c70
// ==================================================

undefined8 FUN_00420c70(undefined8 param_1)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  
  FUN_00420990(param_1,1,7);
  uVar2 = FUN_00416600(param_1,1);
  uVar3 = FUN_00416580(param_1,2,uVar2);
  if (uVar2 == uVar3) {
    FUN_00402f80(param_1,1,uVar2);
    uVar3 = uVar2;
  }
  else {
    if (uVar2 < uVar3 - 1) {
      FUN_004154c0(param_1,2,"position out of bounds");
    }
    FUN_00402f80(param_1,1,uVar3);
    uVar4 = uVar3;
    if ((long)uVar3 < (long)uVar2) {
      do {
        uVar1 = uVar4 + 1;
        FUN_00402f80(param_1,1,uVar1);
        FUN_004032d0(param_1,1,uVar4);
        uVar4 = uVar1;
        uVar3 = uVar2;
      } while (uVar1 != uVar2);
    }
  }
  FUN_00402ab0(param_1);
  FUN_004032d0(param_1,1,uVar3);
  return 1;
}



// ==================================================
// Function: FUN_00420d70
// ==================================================

undefined8 FUN_00420d70(undefined8 param_1)

{
  ulong uVar1;
  int iVar2;
  long lVar3;
  ulong uVar4;
  undefined8 uVar5;
  
  FUN_00420990(param_1,1,7);
  lVar3 = FUN_00416600(param_1,1);
  uVar1 = lVar3 + 1;
  iVar2 = FUN_004022f0(param_1);
  uVar4 = uVar1;
  if (iVar2 != 2) {
    if (iVar2 != 3) {
      uVar5 = FUN_00415000(param_1,"wrong number of arguments to \'insert\'");
      return uVar5;
    }
    uVar4 = FUN_00416510(param_1,2);
    if (uVar1 <= uVar4 - 1) {
      FUN_004154c0(param_1,2,"position out of bounds");
    }
    while ((long)uVar4 < (long)uVar1) {
      FUN_00402f80(param_1,1,uVar1 - 1);
      FUN_004032d0(param_1,1,uVar1);
      uVar1 = uVar1 - 1;
    }
  }
  FUN_004032d0(param_1,1,uVar4);
  return 0;
}



// ==================================================
// Function: FUN_00420e60
// ==================================================

undefined8 FUN_00420e60(undefined8 param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  undefined8 local_450;
  undefined1 local_448 [1064];
  
  FUN_00420990(param_1,1,5);
  uVar1 = FUN_00416600(param_1,1);
  uVar2 = FUN_00416390(param_1,2,&DAT_004258ec,&local_450);
  lVar3 = FUN_00416580(param_1,3,1);
  lVar4 = FUN_00416580(param_1,4,uVar1);
  FUN_00415d70(param_1,local_448);
  lVar5 = lVar3;
  if (lVar3 < lVar4) {
    do {
      lVar3 = lVar5 + 1;
      FUN_00420920(param_1,local_448,lVar5);
      FUN_00415830(local_448,uVar2,local_450);
      lVar5 = lVar3;
    } while (lVar4 != lVar3);
  }
  else if (lVar4 != lVar3) goto LAB_00420f23;
  FUN_00420920(param_1,local_448,lVar3);
LAB_00420f23:
  FUN_00415890(local_448);
  return 1;
}



// ==================================================
// Function: FUN_00420f50
// ==================================================

ulong FUN_00420f50(undefined8 param_1,int param_2,int param_3)

{
  int iVar1;
  uint uVar2;
  ulong uVar3;
  
  iVar1 = FUN_004025c0(param_1,2);
  if (iVar1 == 0) {
    uVar3 = FUN_00402710(param_1,param_2,param_3,1);
    return uVar3;
  }
  FUN_00402590(param_1,2);
  FUN_00402590(param_1,param_2 + -1);
  FUN_00402590(param_1,param_3 + -2);
  FUN_00403620(param_1,2,1,0,0);
  uVar2 = FUN_00402890(param_1,0xffffffff);
  FUN_00402310(param_1,0xfffffffe);
  return (ulong)uVar2;
}



// ==================================================
// Function: FUN_00420fe0
// ==================================================

void FUN_00420fe0(undefined8 param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint local_50;
  uint local_4c;
  
  local_50 = param_3;
  local_4c = param_4;
  if (param_2 < param_3) {
    do {
      FUN_00402f80(param_1,1,param_2);
      FUN_00402f80(param_1,1,local_50);
      iVar1 = FUN_00420f50(param_1,0xffffffff,0xfffffffe);
      if (iVar1 == 0) {
        FUN_00402310(param_1,0xfffffffd);
      }
      else {
        FUN_004032d0(param_1,1,param_2);
        FUN_004032d0(param_1,1,local_50);
      }
      uVar4 = local_50 - param_2;
      if (uVar4 == 1) {
        return;
      }
      if ((uVar4 < 100) || (local_4c == 0)) {
        uVar3 = param_2 + local_50 >> 1;
      }
      else {
        uVar3 = (uVar4 >> 2) + param_2 + (local_50 ^ param_2 ^ local_4c) % ((uVar4 >> 2) * 2);
      }
      FUN_00402f80(param_1,1,uVar3);
      FUN_00402f80(param_1,1,param_2);
      iVar1 = FUN_00420f50(param_1,0xfffffffe,0xffffffff);
      if (iVar1 == 0) {
        FUN_00402310(param_1,0xfffffffe);
        FUN_00402f80(param_1,1,local_50);
        iVar1 = FUN_00420f50(param_1,0xffffffff,0xfffffffe);
        if (iVar1 == 0) {
          FUN_00402310(param_1,0xfffffffd);
        }
        else {
          FUN_004032d0(param_1,1,uVar3);
          FUN_004032d0(param_1,1,local_50);
        }
      }
      else {
        FUN_004032d0(param_1,1,uVar3);
        FUN_004032d0(param_1,1,param_2);
      }
      if (uVar4 == 2) {
        return;
      }
      FUN_00402f80(param_1,1,uVar3);
      FUN_00402590(param_1,0xffffffff);
      uVar2 = local_50 - 1;
      FUN_00402f80(param_1,1,uVar2);
      FUN_004032d0(param_1,1,uVar3);
      FUN_004032d0(param_1,1,uVar2);
      uVar4 = param_2;
      uVar3 = uVar2;
      while( true ) {
        while( true ) {
          uVar5 = uVar4 + 1;
          FUN_00402f80(param_1,1,uVar5);
          iVar1 = FUN_00420f50(param_1,0xffffffff,0xfffffffe);
          if (iVar1 == 0) break;
          if (uVar2 == uVar5) {
            FUN_00415000(param_1,"invalid order function for sorting");
          }
          FUN_00402310(param_1,0xfffffffe);
          uVar4 = uVar5;
        }
        while( true ) {
          uVar3 = uVar3 - 1;
          FUN_00402f80(param_1,1,uVar3);
          iVar1 = FUN_00420f50(param_1,0xfffffffd,0xffffffff);
          if (iVar1 == 0) break;
          if (uVar3 < uVar5) {
            FUN_00415000(param_1,"invalid order function for sorting");
          }
          FUN_00402310(param_1,0xfffffffe);
        }
        if (uVar3 < uVar5) break;
        FUN_004032d0(param_1,1,uVar5);
        FUN_004032d0(param_1,1,uVar3);
        uVar4 = uVar5;
      }
      uVar6 = uVar4 + 2;
      FUN_00402310(param_1,0xfffffffe);
      FUN_004032d0(param_1,1,uVar2);
      FUN_004032d0(param_1,1,uVar5);
      uVar3 = uVar5 - param_2;
      uVar5 = local_50 - uVar5;
      if (uVar3 < uVar5) {
        FUN_00420fe0(param_1,param_2,uVar4,local_4c);
        param_2 = uVar6;
        if (uVar3 < local_50 - uVar6 >> 7) {
LAB_0042138e:
          local_4c = thunk_FUN_00414c10(param_1);
        }
      }
      else {
        FUN_00420fe0(param_1,uVar6,local_50,local_4c);
        local_50 = uVar4;
        if (uVar5 < uVar4 - param_2 >> 7) goto LAB_0042138e;
      }
    } while (param_2 < local_50);
  }
  return;
}



// ==================================================
// Function: FUN_004213e0
// ==================================================

undefined8 FUN_004213e0(undefined8 param_1)

{
  int iVar1;
  ulong uVar2;
  
  FUN_00420990(param_1,1,7);
  uVar2 = FUN_00416600(param_1,1);
  if (1 < (long)uVar2) {
    if (0x7ffffffe < (long)uVar2) {
      FUN_004154c0(param_1,1,"array too big");
    }
    iVar1 = FUN_004025c0(param_1,2);
    if (0 < iVar1) {
      FUN_00416310(param_1,2,6);
    }
    FUN_00402310(param_1,2);
    FUN_00420fe0(param_1,1,uVar2 & 0xffffffff,0);
  }
  return 0;
}



// ==================================================
// Function: FUN_00421480
// ==================================================

undefined8 FUN_00421480(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,8);
  FUN_00416830(param_1,&DAT_00426d40,0);
  return 1;
}



// ==================================================
// Function: FUN_004214c0
// ==================================================

byte * FUN_004214c0(byte *param_1,uint *param_2,int param_3)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  uint uVar5;
  
  bVar1 = *param_1;
  uVar5 = (uint)bVar1;
  uVar2 = (uint)bVar1;
  if (-1 < (char)bVar1) {
LAB_00421560:
    if (param_2 != (uint *)0x0) {
      *param_2 = uVar2;
    }
    return param_1 + 1;
  }
  if (((bVar1 & 0x40) != 0) && (bVar1 = param_1[1], (bVar1 & 0xc0) == 0x80)) {
    lVar4 = 1;
    uVar2 = 0;
    do {
      uVar5 = uVar5 * 2;
      iVar3 = (int)lVar4;
      uVar2 = uVar2 << 6 | bVar1 & 0x3f;
      if ((uVar5 & 0x40) == 0) {
        uVar2 = (uVar5 & 0x7f) << ((char)lVar4 * '\x05' & 0x1fU) | uVar2;
        if (5 < iVar3) {
          return (byte *)0x0;
        }
        if ((int)uVar2 < 0) {
          return (byte *)0x0;
        }
        if (uVar2 < *(uint *)(&UNK_00426e70 + (long)iVar3 * 4)) {
          return (byte *)0x0;
        }
        param_1 = param_1 + iVar3;
        if (param_3 != 0) {
          if (uVar2 - 0xd800 < 0x800) {
            return (byte *)0x0;
          }
          if (0x10ffff < uVar2) {
            return (byte *)0x0;
          }
        }
        goto LAB_00421560;
      }
      bVar1 = param_1[lVar4 + 1];
      lVar4 = lVar4 + 1;
    } while ((bVar1 & 0xc0) == 0x80);
  }
  return (byte *)0x0;
}



// ==================================================
// Function: FUN_00421570
// ==================================================

undefined8 FUN_00421570(undefined8 param_1)

{
  int iVar1;
  char *pcVar2;
  code *pcVar3;
  
  iVar1 = FUN_00402890(param_1,2);
  pcVar2 = (char *)FUN_00416350(param_1,1,0);
  if (((int)*pcVar2 & 0xc0U) == 0x80) {
    FUN_004154c0(param_1,1,"invalid UTF-8 code");
  }
  pcVar3 = FUN_004216f0;
  if (iVar1 == 0) {
    pcVar3 = FUN_004216e0;
  }
  FUN_00402dc0(param_1,pcVar3,0);
  FUN_00402590(param_1,1);
  FUN_00402af0(param_1,0);
  return 3;
}



// ==================================================
// Function: FUN_00421600
// ==================================================

undefined8 FUN_00421600(undefined8 param_1,undefined4 param_2)

{
  long lVar1;
  ulong uVar2;
  char *pcVar3;
  undefined8 uVar4;
  undefined4 local_24;
  ulong local_20;
  
  lVar1 = FUN_00416350(param_1,1,&local_20);
  uVar2 = FUN_00402840(param_1,2,0);
  uVar4 = 0;
  if (uVar2 < local_20) {
    pcVar3 = (char *)(lVar1 + uVar2);
    if (((int)*pcVar3 & 0xc0U) == 0x80) {
      do {
        uVar2 = uVar2 + 1;
        pcVar3 = (char *)(lVar1 + uVar2);
      } while (((int)*(char *)(lVar1 + uVar2) & 0xc0U) == 0x80);
      if (local_20 <= uVar2) {
        return 0;
      }
    }
    pcVar3 = (char *)FUN_004214c0(pcVar3,&local_24,param_2);
    if ((pcVar3 == (char *)0x0) || (((int)*pcVar3 & 0xc0U) == 0x80)) {
      uVar4 = FUN_00415000(param_1,"invalid UTF-8 code");
      return uVar4;
    }
    FUN_00402af0(param_1,uVar2 + 1);
    FUN_00402af0(param_1,local_24);
    uVar4 = 2;
  }
  return uVar4;
}



// ==================================================
// Function: FUN_004216e0
// ==================================================

void FUN_004216e0(undefined8 param_1)

{
  FUN_00421600(param_1,1);
  return;
}



// ==================================================
// Function: FUN_004216f0
// ==================================================

void FUN_004216f0(undefined8 param_1)

{
  FUN_00421600(param_1,0);
  return;
}



// ==================================================
// Function: FUN_00421700
// ==================================================

void FUN_00421700(undefined8 param_1,undefined4 param_2)

{
  ulong uVar1;
  
  uVar1 = FUN_00416510();
  if (0x7fffffff < uVar1) {
    FUN_004154c0(param_1,param_2,"value out of range");
  }
  FUN_00402ce0(param_1,&DAT_00426de3,uVar1);
  return;
}



// ==================================================
// Function: FUN_00421750
// ==================================================

undefined8 FUN_00421750(undefined8 param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined1 auStack_438 [1056];
  
  iVar1 = FUN_004022f0();
  if (iVar1 == 1) {
    FUN_00421700(param_1,1);
  }
  else {
    FUN_00415d70(param_1,auStack_438);
    if (0 < iVar1) {
      iVar2 = 1;
      do {
        iVar3 = iVar2 + 1;
        FUN_00421700(param_1,iVar2);
        FUN_00415980(auStack_438);
        iVar2 = iVar3;
      } while (iVar3 != iVar1 + 1);
    }
    FUN_00415890(auStack_438);
  }
  return 1;
}



// ==================================================
// Function: FUN_004217d0
// ==================================================

undefined8 FUN_004217d0(undefined8 param_1)

{
  ulong uVar1;
  byte *pbVar2;
  long lVar3;
  undefined8 uVar4;
  long lVar5;
  long lVar6;
  byte *pbVar7;
  ulong local_40 [2];
  
  pbVar2 = (byte *)FUN_00416350(param_1,1,local_40);
  lVar3 = FUN_00416510(param_1,2);
  uVar1 = local_40[0];
  lVar5 = 1;
  if (lVar3 < 0) {
    lVar5 = local_40[0] + 1;
  }
  lVar5 = FUN_00416580(param_1,3,lVar5);
  if (lVar5 < 0) {
    if ((ulong)-lVar5 < uVar1 || -uVar1 == lVar5) {
      lVar5 = lVar5 + 1 + uVar1;
      goto LAB_004218e5;
    }
    FUN_004154c0(param_1,3,"position out of bounds");
    lVar5 = 0;
    pbVar7 = pbVar2;
    if (lVar3 != 0) goto LAB_00421960;
LAB_00421860:
    lVar6 = 1;
  }
  else {
LAB_004218e5:
    if ((lVar5 < 1) || (lVar5 = lVar5 + -1, (long)local_40[0] < lVar5)) {
      FUN_004154c0(param_1,3,"position out of bounds");
    }
    pbVar7 = pbVar2 + lVar5;
    if (lVar3 == 0) {
      if ((0 < lVar5) && (((int)(char)*pbVar7 & 0xc0U) == 0x80)) {
        do {
          lVar6 = lVar5;
          lVar5 = lVar6 + -1;
          pbVar7 = pbVar2 + lVar5;
          if (lVar5 == 0) goto LAB_00421860;
        } while (((int)(char)pbVar2[lVar6 + -1] & 0xc0U) == 0x80);
        goto LAB_00421865;
      }
    }
    else {
LAB_00421960:
      if (((int)(char)*pbVar7 & 0xc0U) == 0x80) goto LAB_00421a14;
      if (lVar3 < 0) {
        if (lVar5 < 1) {
LAB_004219f8:
          FUN_00402ab0(param_1);
          return 1;
        }
        do {
          lVar6 = lVar3;
          lVar5 = lVar5 + -1;
          if (lVar5 == 0) break;
          lVar3 = lVar6;
        } while ((((int)(char)pbVar2[lVar5] & 0xc0U) == 0x80) || (lVar3 = lVar6 + 1, lVar6 + 1 < 0))
        ;
        if (lVar6 != -1) goto LAB_004219f8;
        pbVar7 = pbVar2 + lVar5;
      }
      else {
        lVar3 = lVar3 + -1;
        if (lVar3 != 0) {
          do {
            if ((long)local_40[0] <= lVar5) goto LAB_004219f8;
            do {
              lVar6 = lVar5;
              lVar5 = lVar6 + 1;
              pbVar7 = pbVar2 + lVar5;
            } while (((int)(char)pbVar2[lVar5] & 0xc0U) == 0x80);
            lVar3 = lVar3 + -1;
          } while (lVar3 != 0);
          lVar6 = lVar6 + 2;
          goto LAB_00421865;
        }
      }
    }
    lVar6 = lVar5 + 1;
  }
LAB_00421865:
  FUN_00402af0(param_1,lVar6);
  if ((char)*pbVar7 < '\0') {
    if ((*pbVar7 & 0xc0) == 0x80) {
LAB_00421a14:
      uVar4 = FUN_00415000(param_1,"initial position is a continuation byte");
      return uVar4;
    }
    if (((int)(char)pbVar2[lVar5 + 1] & 0xc0U) == 0x80) {
      do {
        lVar6 = lVar5;
        lVar5 = lVar6 + 1;
      } while (((int)(char)pbVar2[lVar6 + 2] & 0xc0U) == 0x80);
      lVar6 = lVar6 + 2;
    }
  }
  FUN_00402af0(param_1,lVar6);
  return 2;
}



// ==================================================
// Function: FUN_00421a70
// ==================================================

undefined8 FUN_00421a70(undefined8 param_1)

{
  ulong uVar1;
  ulong uVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  ulong local_40 [2];
  
  lVar4 = FUN_00416350(param_1,1,local_40);
  uVar1 = local_40[0];
  lVar5 = FUN_00416580(param_1,2,1);
  uVar2 = local_40[0];
  if (lVar5 < 0) {
    if ((ulong)-lVar5 <= uVar1) {
      lVar5 = uVar1 + 1 + lVar5;
      goto LAB_00421ba5;
    }
    lVar6 = FUN_00416580(param_1,3,0xffffffffffffffff);
    if (lVar6 < 0) {
      lVar5 = 0;
      if (uVar2 < (ulong)-lVar6) {
        lVar8 = -1;
        lVar5 = 0;
        iVar3 = FUN_00402890(param_1,4);
        goto LAB_00421b10;
      }
      goto LAB_00421bd4;
    }
    lVar8 = lVar6 + -1;
    lVar5 = 0;
    iVar3 = FUN_00402890(param_1,4);
LAB_00421b10:
    FUN_004154c0(param_1,2,"initial position out of bounds");
    if (lVar8 < (long)local_40[0]) goto LAB_00421b30;
  }
  else {
LAB_00421ba5:
    lVar6 = FUN_00416580(param_1,3,0xffffffffffffffff);
    lVar8 = lVar6 + -1;
    if ((lVar6 < 0) && (lVar8 = -1, (ulong)-lVar6 < uVar2 || -uVar2 == lVar6)) {
LAB_00421bd4:
      lVar8 = uVar2 + lVar6;
    }
    iVar3 = FUN_00402890(param_1,4);
    if (lVar5 < 1) goto LAB_00421b10;
    lVar5 = lVar5 + -1;
    if ((long)local_40[0] < lVar5) goto LAB_00421b10;
    if (lVar8 < (long)local_40[0]) goto LAB_00421b30;
  }
  FUN_004154c0(param_1,3,"final position out of bounds");
LAB_00421b30:
  if (lVar8 < lVar5) {
    lVar6 = 0;
  }
  else {
    lVar6 = 0;
    do {
      lVar7 = FUN_004214c0(lVar4 + lVar5,0,iVar3 == 0);
      if (lVar7 == 0) {
        FUN_00402ab0(param_1);
        FUN_00402af0(param_1,lVar5 + 1);
        return 2;
      }
      lVar5 = lVar7 - lVar4;
      lVar6 = lVar6 + 1;
    } while (lVar5 <= lVar8);
  }
  FUN_00402af0(param_1,lVar6);
  return 1;
}



// ==================================================
// Function: FUN_00421c70
// ==================================================

int FUN_00421c70(undefined8 param_1)

{
  ulong uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  int iVar7;
  undefined4 local_44;
  ulong local_40 [2];
  
  lVar3 = FUN_00416350(param_1,1,local_40);
  uVar6 = local_40[0];
  lVar4 = FUN_00416580(param_1,2,1);
  uVar1 = local_40[0];
  if (lVar4 < 0) {
    if ((ulong)-lVar4 <= uVar6) {
      lVar4 = uVar6 + 1 + lVar4;
      goto LAB_00421dbd;
    }
    lVar5 = FUN_00416580(param_1,3,0);
    if (lVar5 < 0) {
      if (uVar1 < (ulong)-lVar5) {
        lVar4 = 0;
        lVar5 = 0;
        iVar2 = FUN_00402890(param_1,4);
        goto LAB_00421e33;
      }
      lVar4 = 0;
LAB_00421cf1:
      lVar5 = lVar5 + 1 + uVar1;
      goto LAB_00421cf6;
    }
    lVar4 = 0;
    iVar2 = FUN_00402890(param_1,4);
LAB_00421e33:
    FUN_004154c0(param_1,2,"out of bounds");
    if (lVar5 <= (long)local_40[0]) goto LAB_00421d1a;
  }
  else {
LAB_00421dbd:
    lVar5 = FUN_00416580(param_1,3,lVar4);
    if (lVar5 < 0) {
      if ((ulong)-lVar5 < uVar1 || -uVar1 == lVar5) goto LAB_00421cf1;
      lVar5 = 0;
    }
LAB_00421cf6:
    iVar2 = FUN_00402890(param_1,4);
    if (lVar4 < 1) goto LAB_00421e33;
    if (lVar5 <= (long)local_40[0]) goto LAB_00421d1a;
  }
  FUN_004154c0(param_1,3,"out of bounds");
LAB_00421d1a:
  if (lVar4 <= lVar5) {
    if (0x7ffffffe < lVar5 - lVar4) {
      iVar2 = FUN_00415000(param_1,"string slice too long");
      return iVar2;
    }
    uVar6 = lVar3 + -1 + lVar4;
    FUN_00415350(param_1,((int)lVar5 - (int)lVar4) + 1,"string slice too long");
    if (uVar6 < (ulong)(lVar3 + lVar5)) {
      iVar7 = 0;
      do {
        uVar6 = FUN_004214c0(uVar6,&local_44,iVar2 == 0);
        if (uVar6 == 0) {
          iVar2 = FUN_00415000(param_1,"invalid UTF-8 code");
          return iVar2;
        }
        iVar7 = iVar7 + 1;
        FUN_00402af0(param_1,local_44);
      } while (uVar6 < (ulong)(lVar3 + lVar5));
      return iVar7;
    }
  }
  return 0;
}



// ==================================================
// Function: FUN_00421e80
// ==================================================

undefined8 FUN_00421e80(undefined8 param_1)

{
  FUN_00416b30(DAT_00422040,param_1,0x88);
  FUN_00403130(param_1,0,6);
  FUN_00416830(param_1,&PTR_s_offset_00426ea0,0);
  FUN_00402b10(param_1,&DAT_00426e4d,0xe);
  FUN_004032b0(param_1,0xfffffffe,"charpattern");
  return 1;
}



// ==================================================
// Function: FUN_00421ee0
// ==================================================

void FUN_00421ee0(undefined4 param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  _DT_INIT();
  lVar1 = 0;
  do {
    (*(code *)(&__DT_INIT_ARRAY)[lVar1])(param_1,param_2,param_3);
    lVar1 = lVar1 + 1;
  } while (lVar1 != 1);
  return;
}



// ==================================================
// Function: FUN_00421f50
// ==================================================

void FUN_00421f50(void)

{
  return;
}



// ==================================================
// Function: _DT_FINI
// ==================================================

void _DT_FINI(void)

{
  return;
}


