
// Function: FUN_080000e0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_080000e0(void)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  uint uVar3;
  undefined8 uVar4;
  
  _IME = 0x4000000;
  if ((DAT_080001b8 & 0x8000000) == 0) {
    FUN_0800019e(0x2240,0x8000000,0x2000000,DAT_080001bc + -0x2000000);
    (*(code *)&LAB_02000000)();
    return;
  }
  FUN_08000188(0x2000000);
  FUN_08000188(DAT_080001c0,DAT_080001c4 - DAT_080001c0);
  uVar1 = FUN_08000188(DAT_080001c8,DAT_080001cc - DAT_080001c8);
  uVar1 = FUN_0800019c(uVar1,DAT_080001d0,DAT_080001d4);
  uVar1 = FUN_0800019c(uVar1,DAT_080001dc,DAT_080001e0);
  if (DAT_080001e8 != DAT_080001ec) {
    uVar1 = FUN_0800019e(uVar1,DAT_080001ec,DAT_080001f0);
  }
  FUN_0800019c(uVar1,DAT_080001f4,DAT_080001f8);
  *DAT_08000200 = DAT_08000204;
  FUN_0800019a();
  uVar4 = FUN_0800019a(0,0);
  puVar2 = (undefined4 *)uVar4;
  software_interrupt(0);
  for (uVar3 = (int)((ulonglong)uVar4 >> 0x20) + 3U & 0xfffffffc; uVar3 != 0; uVar3 = uVar3 - 4) {
    *puVar2 = 0;
    puVar2 = puVar2 + 1;
  }
  return;
}


// Function: FUN_08000188

void FUN_08000188(undefined4 *param_1,int param_2)

{
  uint uVar1;
  
  for (uVar1 = param_2 + 3U & 0xfffffffc; uVar1 != 0; uVar1 = uVar1 - 4) {
    *param_1 = 0;
    param_1 = param_1 + 1;
  }
  return;
}


// Function: FUN_0800019a

void FUN_0800019a(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800019a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800019c

void FUN_0800019c(undefined4 param_1,undefined4 *param_2,undefined4 *param_3)

{
  undefined4 uVar1;
  uint uVar2;
  int unaff_r4;
  
  for (uVar2 = (unaff_r4 - (int)param_3) + 3U & 0xfffffffc; uVar2 != 0; uVar2 = uVar2 - 4) {
    uVar1 = *param_2;
    param_2 = param_2 + 1;
    *param_3 = uVar1;
    param_3 = param_3 + 1;
  }
  return;
}


// Function: FUN_0800019e

void FUN_0800019e(undefined4 param_1,undefined4 *param_2,undefined4 *param_3,int param_4)

{
  undefined4 uVar1;
  uint uVar2;
  
  for (uVar2 = param_4 + 3U & 0xfffffffc; uVar2 != 0; uVar2 = uVar2 - 4) {
    uVar1 = *param_2;
    param_2 = param_2 + 1;
    *param_3 = uVar1;
    param_3 = param_3 + 1;
  }
  return;
}


// Function: FUN_08000270

uint FUN_08000270(int *param_1)

{
  uint uVar1;
  int iVar2;
  
  if (((param_1 == (int *)0x0) || (*param_1 == 0)) || (iVar2 = param_1[2], param_1[1] <= iVar2)) {
    uVar1 = 0xffffffff;
  }
  else {
    param_1[2] = iVar2 + 1;
    uVar1 = (uint)*(byte *)(*param_1 + iVar2);
  }
  return uVar1;
}


// Function: FUN_08000290

void FUN_08000290(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080002ec;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080002ec);
  iVar1 = (int)&uStack_4 + DAT_080002ec;
  *(undefined4 *)(&stack0x00000004 + DAT_080002ec) = DAT_080002f0;
  (&stack0x00000008)[DAT_080002ec] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_080002ec) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080002ec) = &stack0x00000008 + DAT_080002ec;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080002ec,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080002f4

void FUN_080002f4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08000350;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08000350);
  iVar1 = (int)&uStack_4 + DAT_08000350;
  *(undefined4 *)(&stack0x00000004 + DAT_08000350) = DAT_08000354;
  (&stack0x00000008)[DAT_08000350] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08000350) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08000350) = &stack0x00000008 + DAT_08000350;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08000350,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08000358

void FUN_08000358(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08000398;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08000398);
  iVar1 = (int)&uStack_4 + DAT_08000398;
  *(undefined4 *)(&stack0x00000004 + DAT_08000398) = DAT_0800039c;
  (&stack0x00000008)[DAT_08000398] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08000398) = &stack0x00000008 + DAT_08000398;
  *(undefined4 *)(&stack0x00000000 + DAT_08000398) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08000398,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080003a0

void FUN_080003a0(undefined1 param_1,int param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  
  if (((param_2 != 0) && (piVar3 = *(int **)(param_2 + 0xc), piVar3 != (int *)0x0)) &&
     (iVar2 = piVar3[1], iVar2 < piVar3[2])) {
    iVar1 = *piVar3;
    *(undefined1 *)(iVar1 + iVar2) = param_1;
    ((undefined1 *)(iVar1 + iVar2))[1] = 0;
    piVar3[1] = iVar2 + 1;
  }
  return;
}


// Function: FUN_080003c4

void FUN_080003c4(void)

{
  int *piVar1;
  undefined4 *puVar2;
  bool bVar3;
  int iVar4;
  undefined1 *puVar5;
  undefined1 uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  byte bVar12;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar13;
  int iVar14;
  uint uVar15;
  byte *pbVar16;
  int *piVar17;
  undefined4 uVar18;
  undefined4 uVar19;
  undefined1 *puVar20;
  uint uVar21;
  int *piVar22;
  undefined8 uVar29;
  uint uStack_4;
  int *piVar23;
  undefined4 *puVar24;
  int *piVar25;
  int *piVar26;
  undefined4 *puVar27;
  int *piVar28;
  
  iVar4 = DAT_080006f8;
  piVar22 = (int *)(&stack0xffffffdc + DAT_080006f8);
  piVar23 = (int *)(&stack0xffffffdc + DAT_080006f8);
  puVar24 = (undefined4 *)(&stack0xffffffdc + DAT_080006f8);
  piVar25 = (int *)(&stack0xffffffdc + DAT_080006f8);
  piVar26 = (int *)(&stack0xffffffdc + DAT_080006f8);
  puVar27 = (undefined4 *)(&stack0xffffffdc + DAT_080006f8);
  piVar28 = (int *)(&stack0xffffffdc + DAT_080006f8);
  FUN_08007064();
  FUN_08006b68(&stack0x00000058 + iVar4,DAT_080006fc,0,0);
  FUN_08010b58(&stack0x0000005c + iVar4,DAT_08000700,DAT_08000704,0);
  FUN_08010b58(&stack0x00000060 + iVar4,DAT_08000708,0,DAT_08000704);
  thunk_FUN_080169e0(&stack0x00000090 + iVar4,DAT_0800070c,0x34);
  FUN_0800bed4(&stack0x000000c4 + iVar4,&stack0x00000090 + iVar4);
  (&stack0x00000108)[iVar4] = 1;
  piVar1 = (int *)(&stack0x000002f0 + iVar4);
  *(undefined1 **)(&stack0x000002f0 + iVar4) = &stack0x000002fc + iVar4;
  *(undefined4 *)(&stack0x000002f4 + iVar4) = 0;
  *(undefined4 *)(&stack0x000002f8 + iVar4) = 0x80;
  *(undefined1 **)(&stack0x000004fc + iVar4) = &stack0xffffffdc + DAT_08000710 + iVar4;
  *(undefined4 *)(&stack0xffffffdc + DAT_08000714 + iVar4) = 0;
  *(undefined4 *)(&stack0x00000504 + iVar4) = 0x200;
  (&stack0x00000044)[DAT_08000718 + iVar4] = 0;
  *(undefined1 **)(&stack0x000001e0 + iVar4) = &stack0x000001ec + iVar4;
  *(undefined4 *)(&stack0x000001e8 + iVar4) = 0x100;
  (&stack0x000001ec)[iVar4] = 0;
  *(undefined4 *)(&stack0xffffffec + iVar4) = 0;
  *(undefined4 *)(&stack0x000001e4 + iVar4) = 0;
  *(undefined4 *)(&stack0x00000044 + iVar4) = DAT_08000720;
  uVar18 = DAT_0800071c;
LAB_08000470:
  do {
    iVar14 = DAT_08000724;
    iVar7 = FUN_0800f4b0(&stack0x0000005c + iVar4);
    iVar8 = FUN_0800f4b8(&stack0x0000005c + iVar4);
    iVar9 = FUN_08009a4c();
    iVar10 = FUN_08009a2c();
    iVar11 = FUN_08009a6c();
    iVar7 = iVar10 * 0x1000 + (-iVar9 & 0xfffff000U) + iVar7;
    iVar9 = FUN_08009a7c();
    if (0x70000 < iVar7) {
      iVar7 = 0x70000;
    }
    if (iVar7 < iVar14) {
      iVar7 = DAT_08000724;
    }
    iVar14 = iVar9 * 0x1000 + (-iVar11 & 0xfffff000U) + iVar8;
    if (0x48000 < iVar14) {
      iVar14 = 0x48000;
    }
    if (iVar14 < DAT_08000728) {
      iVar14 = DAT_08000728;
    }
    FUN_0800f4c0(&stack0x0000005c + iVar4,iVar7,iVar14);
    iVar14 = FUN_0800f4b0(&stack0x0000005c + iVar4);
    iVar7 = FUN_0800f4b0(&stack0x00000060 + iVar4);
    iVar8 = FUN_0800f4b8(&stack0x0000005c + iVar4);
    iVar9 = FUN_0800f4b8(&stack0x00000060 + iVar4);
    iVar8 = (int)((iVar8 - iVar9 >> 0x1f & 0x3fU) + (iVar8 - iVar9)) >> 6;
    iVar14 = (int)((iVar14 - iVar7 >> 0x1f & 0x3fU) + (iVar14 - iVar7)) >> 6;
    iVar14 = iVar8 * iVar8 + iVar14 * iVar14;
    if (iVar14 == 0x190000) {
      iVar14 = 0;
LAB_08000616:
      iVar7 = FUN_080099ec();
      if (iVar7 == 0) {
        iVar7 = *(int *)(&stack0x000002f4 + iVar4);
        if (0 < iVar7) {
          iVar9 = *piVar1;
          iVar8 = 0;
          goto LAB_0800053a;
        }
        *(undefined4 *)(&stack0x000002f4 + iVar4) = 0;
        iVar8 = 0;
      }
      else {
        **(undefined1 **)(&stack0x000001e0 + iVar4) = 0;
        *(undefined4 *)(&stack0x000001e4 + iVar4) = 0;
        **(undefined1 **)(&stack0x000004fc + iVar4) = 0;
        *(undefined4 *)(&stack0xffffffdc + DAT_08000714 + iVar4) = 0;
        iVar7 = *(int *)(&stack0x000002f4 + iVar4);
        if (0 < iVar7) {
          *(undefined4 *)(&stack0xffffffec + iVar4) = 0;
          iVar8 = 1;
          iVar9 = *piVar1;
          goto LAB_0800053a;
        }
        *(undefined4 *)(&stack0x000002f4 + iVar4) = 0;
        *(undefined4 *)(&stack0xffffffec + iVar4) = 0;
        iVar8 = 1;
      }
LAB_080005f8:
      *(undefined4 *)(&stack0x00000170 + iVar4) = uVar18;
      *(undefined4 *)(&stack0x00000174 + iVar4) = DAT_0800072c;
      *piVar22 = (int)piVar1;
      FUN_0800d904(&stack0x000000c4 + iVar4,0,0x3c000,&stack0x00000170 + iVar4);
    }
    else {
      if (iVar14 < 0x190000) {
        iVar14 = -1;
        goto LAB_08000616;
      }
      iVar7 = *(int *)(&stack0x000002f4 + iVar4);
      piVar17 = piVar1;
      if (iVar7 < 1) {
        FUN_08000d1e();
      }
      iVar9 = *piVar17;
      iVar14 = 1;
      iVar8 = 0;
LAB_0800053a:
      iVar10 = 0;
      do {
        iVar10 = iVar10 + 1;
        FUN_08010ea8(iVar9);
        iVar9 = iVar9 + 4;
      } while (iVar10 != iVar7);
      *(undefined4 *)(&stack0x000002f4 + iVar4) = 0;
      if (iVar14 != 1) goto LAB_080005f8;
    }
    FUN_08006eb4();
    if (iVar8 != 0) {
      do {
        iVar14 = FUN_08009a5c();
        if (iVar14 != 0) {
          thunk_FUN_08016924(*(int *)(&stack0xffffffec + iVar4) + 0x5e,0x5f);
          *(undefined4 *)(&stack0xffffffec + iVar4) = extraout_r1;
        }
        iVar14 = FUN_08009a3c();
        if (iVar14 != 0) {
          thunk_FUN_08016924(*(int *)(&stack0xffffffec + iVar4) + 1,0x5f);
          *(undefined4 *)(&stack0xffffffec + iVar4) = extraout_r1_00;
        }
        iVar14 = FUN_080099ec();
        if ((iVar14 != 0) &&
           (iVar14 = *(int *)(&stack0xffffffdc + DAT_08000714 + iVar4),
           iVar14 < *(int *)(&stack0x00000504 + iVar4))) {
          iVar7 = *(int *)(&stack0x000004fc + iVar4);
          *(undefined1 *)(iVar7 + iVar14) =
               *(undefined1 *)(DAT_08000e10 + *(int *)(&stack0xffffffec + iVar4));
          ((undefined1 *)(iVar7 + iVar14))[1] = 0;
          *(int *)(&stack0xffffffdc + DAT_08000e14 + iVar4) = iVar14 + 1;
        }
        iVar14 = FUN_080099fc();
        if ((iVar14 != 0) && (*(int *)(&stack0xffffffdc + DAT_08000714 + iVar4) != 0)) {
          iVar14 = *(int *)(&stack0xffffffdc + DAT_08000714 + iVar4) + -1;
          *(undefined1 *)(*(int *)(&stack0x000004fc + iVar4) + iVar14) = 0;
          *(int *)(&stack0xffffffdc + DAT_08000e14 + iVar4) = iVar14;
        }
        iVar14 = FUN_08009a1c();
        *(int *)(&stack0x00000028 + iVar4) = iVar14;
        if (iVar14 == 0) {
LAB_080005c2:
          iVar14 = FUN_08009a0c();
          iVar9 = 0;
          iVar7 = *piVar1;
          iVar10 = *(int *)(&stack0x000002f4 + iVar4);
          if (iVar14 != 0) goto code_r0x080005d0;
          if (0 < iVar10) {
            do {
              iVar9 = iVar9 + 1;
              FUN_08010ea8(iVar7);
              iVar7 = iVar7 + 4;
            } while (iVar10 != iVar9);
          }
          *(undefined4 *)(&stack0x000002f4 + iVar4) = 0;
          *piVar23 = (int)piVar1;
          *(undefined4 *)(&stack0x00000170 + iVar4) = *(undefined4 *)(&stack0x00000044 + iVar4);
          *(undefined4 *)(&stack0x00000174 + iVar4) = DAT_08000730;
          FUN_0800d904(&stack0x000000c4 + iVar4,0,0x10000,&stack0x00000170 + iVar4);
          *(undefined1 **)(&stack0x0000006c + iVar4) = &stack0x00000078 + iVar4;
          *(undefined4 *)(&stack0x00000074 + iVar4) = 0x14;
          *(undefined2 *)(&stack0x00000078 + iVar4) = 0x3e;
          *(undefined4 *)(&stack0x00000070 + iVar4) = 1;
          iVar7 = *(int *)(&stack0xffffffdc + DAT_08000714 + iVar4);
          iVar14 = iVar7;
          if (iVar7 < 0x13) {
            iVar14 = 0x13;
          }
          iVar14 = iVar14 + -0x13;
          iVar9 = iVar8;
          if (iVar14 < iVar7) {
            while( true ) {
              iVar7 = *(int *)(&stack0x0000006c + iVar4);
              *(undefined1 *)(iVar7 + iVar9) =
                   *(undefined1 *)(*(int *)(&stack0x000004fc + iVar4) + iVar14);
              ((undefined1 *)(iVar7 + iVar9))[1] = 0;
              iVar7 = *(int *)(&stack0xffffffdc + DAT_08000714 + iVar4);
              iVar9 = iVar9 + 1;
              iVar14 = iVar14 + 1;
              *(int *)(&stack0x00000070 + iVar4) = iVar9;
              if (iVar7 <= iVar14) break;
              if (iVar9 == *(int *)(&stack0x00000074 + iVar4)) {
                *puVar24 = DAT_08000734;
                    /* WARNING: Subroutine does not return */
                FUN_08000358(DAT_08000740,DAT_0800073c,DAT_08000738,DAT_08000744);
              }
            }
          }
          *(int *)(&stack0x00000170 + iVar4) = *(int *)(&stack0x0000006c + iVar4);
          *(int *)(&stack0x00000174 + iVar4) = *(int *)(&stack0x0000006c + iVar4) + iVar9;
          *piVar25 = (int)piVar1;
          FUN_0800d904(&stack0x000000c4 + iVar4,0,0x28000,&stack0x00000170 + iVar4);
          puVar2 = (undefined4 *)(&stack0x0000017c + iVar4);
          *(undefined4 **)(&stack0x00000170 + iVar4) = puVar2;
          *(undefined4 *)(&stack0x00000178 + iVar4) = 0x60;
          uVar19 = DAT_08000e18[1];
          *puVar2 = *DAT_08000e18;
          *(undefined4 *)(&stack0x00000180 + iVar4) = uVar19;
          (&stack0x00000184)[iVar4] = *(undefined1 *)(DAT_08000e18 + 2);
          (&stack0x00000185)[iVar4] =
               *(undefined1 *)(DAT_08000e10 + *(int *)(&stack0xffffffec + iVar4));
          *(undefined4 **)(&stack0x00000110 + iVar4) = puVar2;
          *(undefined2 *)(&stack0x00000186 + iVar4) = 0x5d;
          *(undefined4 *)(&stack0x00000174 + iVar4) = 0xb;
          *(undefined1 **)(&stack0x00000114 + iVar4) = &stack0x00000187 + iVar4;
          *piVar26 = (int)piVar1;
          FUN_0800d904(&stack0x000000c4 + iVar4,0,0x38000,&stack0x00000110 + iVar4);
          if (*(int *)(&stack0x000001e4 + iVar4) != 0) goto LAB_08000d92;
        }
        else {
          **(undefined1 **)(&stack0x000001e0 + iVar4) = 0;
          uVar19 = DAT_08000af8;
          *(undefined4 *)(&stack0x000001e4 + iVar4) = 0;
          *(undefined4 *)(&stack0x00000178 + iVar4) = 0;
          *(undefined4 *)(&stack0x00000170 + iVar4) = *(undefined4 *)(&stack0x000004fc + iVar4);
          *(undefined4 *)(&stack0x00000174 + iVar4) =
               *(undefined4 *)(&stack0xffffffdc + DAT_08000af4 + iVar4);
          *(undefined1 **)(&stack0x0000017c + iVar4) = &stack0x000001e0 + iVar4;
          *(undefined4 *)(&stack0xfffffff8 + iVar4) = DAT_08000af8;
          thunk_FUN_080168dc(DAT_08000af8,0,0x400);
          *(undefined4 *)(&stack0x00000040 + iVar4) = DAT_08000afc;
          thunk_FUN_080168dc(DAT_08000afc,0,0x100);
          thunk_FUN_080169e0(uVar19,DAT_08000b00,0xa9);
          *(undefined4 *)(&stack0x00000030 + iVar4) = 0;
          *(undefined4 *)(&stack0xfffffff4 + iVar4) = 0;
          *(undefined4 *)(&stack0x0000001c + iVar4) = 0;
          *(undefined4 *)(&stack0x0000003c + iVar4) = 0;
          *(undefined4 *)(&stack0x00000020 + iVar4) = DAT_08000b04;
          *(undefined4 *)(&stack0x00000024 + iVar4) = DAT_08000b08;
          bVar3 = false;
          iVar7 = 0;
          *(undefined4 *)(&stack0x00000048 + iVar4) = uVar18;
          iVar14 = DAT_08000b0c;
          do {
            if ((bVar3) || (iVar7 == 0xa9)) {
              uVar18 = *(undefined4 *)(&stack0x00000048 + iVar4);
              iVar9 = *(int *)(&stack0x00000028 + iVar4);
              goto LAB_0800082c;
            }
            bVar12 = *(byte *)(*(int *)(&stack0xfffffff8 + iVar4) + iVar7);
            *(uint *)(&stack0xfffffff0 + iVar4) = iVar7 + 1U & 0xffff;
            uVar15 = (uint)*(byte *)(*(int *)(&stack0x00000020 + iVar4) +
                                    ((iVar7 * 0xd + 0x5aU ^ (uint)bVar12) & 0xf));
            if (uVar15 < 0x10) {
                    /* WARNING: Could not recover jumptable at 0x080007f2. Too many branches */
                    /* WARNING: Treating indirect jump as call */
              (**(code **)(*(int *)(&stack0x00000024 + iVar4) + uVar15 * 4))();
              return;
            }
            bVar3 = true;
            iVar9 = *(int *)(&stack0x00000028 + iVar4);
            iVar7 = *(int *)(&stack0xfffffff0 + iVar4);
            iVar14 = iVar14 + -1;
          } while (iVar14 != 0);
          uVar18 = *(undefined4 *)(&stack0x00000048 + iVar4);
LAB_0800082c:
          iVar14 = 0;
          if (*(int *)(&stack0x0000003c + iVar4) == 0) {
            *(undefined4 *)(&stack0x00000030 + iVar4) = DAT_08000b10;
            iVar14 = DAT_08000b14;
          }
          *(uint *)(&stack0x00000034 + iVar4) =
               *(uint *)(&stack0x0000001c + iVar4) ^ *(uint *)(&stack0x00000030 + iVar4);
          *(int *)(&stack0x00000038 + iVar4) = iVar14;
          uVar13 = *(uint *)(&stack0x00000034 + iVar4);
          iVar7 = *(int *)(&stack0x00000038 + iVar4);
          *(uint *)(&stack0x00000000 + iVar4) = iVar14 * -0x80000000 + (uVar13 >> 1);
          *(uint *)((int)&uStack_4 + iVar4) = uVar13 << 0x1f;
          uVar15 = *(uint *)((int)&uStack_4 + iVar4) + uVar13;
          *(uint *)(&stack0x00000008 + iVar4) =
               (*(int *)(&stack0x00000000 + iVar4) + iVar7 +
               (uint)CARRY4(*(uint *)((int)&uStack_4 + iVar4),uVar13)) * 8 + (uVar15 >> 0x1d);
          *(uint *)(&stack0x00000004 + iVar4) = uVar15 * 8;
          uVar15 = *(uint *)(&stack0x00000004 + iVar4) - uVar13;
          *(uint *)(&stack0x00000010 + iVar4) =
               ((*(int *)(&stack0x00000008 + iVar4) - iVar7) -
               (uint)(*(uint *)(&stack0x00000004 + iVar4) < uVar13)) * 4 + (uVar15 >> 0x1e);
          *(uint *)(&stack0x0000000c + iVar4) = uVar15 * 4;
          uVar15 = *(uint *)(&stack0x0000000c + iVar4) - uVar13;
          *(uint *)(&stack0x00000014 + iVar4) = uVar15 * 8;
          *(uint *)(&stack0x00000018 + iVar4) =
               ((*(int *)(&stack0x00000010 + iVar4) - iVar7) -
               (uint)(*(uint *)(&stack0x0000000c + iVar4) < uVar13)) * 8 + (uVar15 >> 0x1d);
          uVar15 = *(uint *)(&stack0x00000014 + iVar4) + uVar13;
          uVar21 = *(int *)(&stack0x00000018 + iVar4) * 2 + iVar7 * 3 +
                   (uint)CARRY4(*(uint *)(&stack0x00000014 + iVar4),uVar13) * 2 +
                   (uint)CARRY4(uVar15,uVar15) + (uint)CARRY4(uVar15 * 2,uVar13);
          uVar29 = thunk_FUN_080168a0(uVar21 >> 1 ^ uVar15 * 2 + uVar13,uVar21,DAT_08000b18,
                                      DAT_08000b1c);
          uVar15 = (uint)((ulonglong)uVar29 >> 0x20);
          uVar29 = thunk_FUN_080168a0((uint)uVar29 ^ uVar15 >> 1,uVar15,DAT_08000b20,DAT_08000b24);
          puVar5 = DAT_08000e28;
          uVar15 = (uint)((ulonglong)uVar29 >> 0x20);
          if ((DAT_08000b28 != (uVar15 >> 1 ^ (uint)uVar29) || DAT_08000b2c != uVar15) ||
             (iVar9 == 0)) {
            if (*(int *)(&stack0x000001e4 + iVar4) == 0) {
              *(undefined4 *)(&stack0x00000110 + iVar4) = 0x12;
              if (*(int *)(&stack0x000001e8 + iVar4) < 0x12) goto LAB_08000d76;
              iVar14 = *(int *)(&stack0x000001e0 + iVar4);
              thunk_FUN_080169e0(iVar14,DAT_08000b30,0x12);
              *(undefined1 *)(iVar14 + 0x12) = 0;
              *(undefined4 *)(&stack0x000001e4 + iVar4) = 0x12;
            }
            goto LAB_080005c2;
          }
          uVar6 = 0x54;
          puVar20 = DAT_08000e24;
          do {
            puVar20 = puVar20 + 1;
            FUN_080003a0(uVar6,&stack0x00000170 + iVar4);
            uVar6 = *puVar20;
          } while (puVar20 != puVar5);
          if (*(int *)(&stack0x000001e4 + iVar4) != 0) goto LAB_080005c2;
          *(undefined4 *)(&stack0x00000110 + iVar4) = 3;
          if (2 < *(int *)(&stack0x000001e8 + iVar4)) {
            iVar14 = *(int *)(&stack0x000001e0 + iVar4);
            thunk_FUN_080169e0(iVar14,DAT_08000e2c,3);
            *(undefined1 *)(iVar14 + 3) = 0;
            *(undefined4 *)(&stack0x000001e4 + iVar4) = 3;
            goto LAB_080005c2;
          }
LAB_08000d76:
          *(undefined1 **)(&stack0xffffffe8 + iVar4) = &stack0x000001e8 + iVar4;
          *(undefined4 *)(&stack0xffffffe4 + iVar4) = DAT_08000e30;
          *(undefined1 **)(&stack0xffffffe0 + iVar4) = &stack0x00000110 + iVar4;
          *puVar27 = DAT_08000e34;
          FUN_08000290(DAT_08000e40,DAT_08000e3c,DAT_08000e38,DAT_08000e44);
LAB_08000d92:
          *(undefined4 *)(&stack0x00000118 + iVar4) = 0x50;
          *(undefined1 **)(&stack0x00000110 + iVar4) = &stack0x0000011c + iVar4;
          uVar19 = DAT_08000e48[1];
          *(undefined4 *)(&stack0x0000011c + iVar4) = *DAT_08000e48;
          *(undefined4 *)(&stack0x00000120 + iVar4) = uVar19;
          (&stack0x00000124)[iVar4] = *(undefined1 *)(DAT_08000e48 + 2);
          (&stack0x00000125)[iVar4] = 0;
          iVar14 = 9;
          while( true ) {
            *(int *)(&stack0x00000114 + iVar4) = iVar14;
            if ((*(int *)(&stack0x000001e4 + iVar4) <= iVar14 + -9) ||
               (*(int *)(&stack0x00000118 + iVar4) <= iVar14)) break;
            bVar12 = *(byte *)(*(int *)(&stack0x000001e0 + iVar4) + iVar14 + -9);
            if (0x5e < bVar12 - 0x20) {
              bVar12 = 0x2e;
            }
            pbVar16 = (byte *)(*(int *)(&stack0x00000110 + iVar4) + iVar14);
            iVar14 = iVar14 + 1;
            *pbVar16 = bVar12;
            pbVar16[1] = 0;
          }
          *(int *)(&stack0x00000064 + iVar4) = *(int *)(&stack0x00000110 + iVar4);
          *(int *)(&stack0x00000068 + iVar4) = *(int *)(&stack0x00000110 + iVar4) + iVar14;
          *piVar28 = (int)piVar1;
          FUN_0800d904(&stack0x000000c4 + iVar4,0,0x48000,&stack0x00000064 + iVar4);
        }
        FUN_08006eb4();
      } while( true );
    }
  } while( true );
code_r0x080005d0:
  if (0 < iVar10) {
    do {
      iVar9 = iVar9 + 1;
      FUN_08010ea8(iVar7);
      iVar7 = iVar7 + 4;
    } while (iVar10 != iVar9);
  }
  *(undefined4 *)(&stack0x000002f4 + iVar4) = 0;
  FUN_08006eb4();
  goto LAB_08000470;
}


// Function: FUN_0800047e

/* WARNING: Removing unreachable block (ram,0x080008f0) */
/* WARNING: Removing unreachable block (ram,0x08000d46) */

void FUN_0800047e(void)

{
  byte *pbVar1;
  undefined1 *puVar2;
  undefined1 uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  byte bVar9;
  int extraout_r1;
  int extraout_r1_00;
  int iVar10;
  uint extraout_r1_01;
  uint extraout_r1_02;
  uint extraout_r1_03;
  uint extraout_r1_04;
  int *piVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  undefined1 *puVar16;
  uint uVar17;
  uint uVar18;
  int unaff_r7;
  int iVar19;
  int unaff_r8;
  uint uVar20;
  int *unaff_r9;
  undefined4 *unaff_r10;
  int unaff_r11;
  uint uVar21;
  undefined8 uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  int *in_stack_00000000;
  int in_stack_00000010;
  uint uStack00000018;
  uint uStack00000040;
  uint uStack00000054;
  uint uStack00000060;
  undefined4 in_stack_00000068;
  undefined4 *in_stack_00000088;
  undefined1 *in_stack_0000008c;
  undefined2 *in_stack_00000090;
  int in_stack_00000094;
  undefined4 in_stack_00000098;
  undefined2 in_stack_0000009c;
  undefined4 *in_stack_00000134;
  int in_stack_00000138;
  undefined4 in_stack_0000013c;
  undefined4 in_stack_00000140;
  undefined4 in_stack_00000144;
  undefined1 uStack00000148;
  undefined1 uStack00000149;
  undefined4 *in_stack_00000194;
  int in_stack_00000198;
  undefined4 in_stack_0000019c;
  undefined1 *in_stack_000001a0;
  int in_stack_000001a4;
  undefined1 uStack000001a8;
  undefined1 uStack000001a9;
  undefined2 uStack000001aa;
  undefined1 *in_stack_00000204;
  int in_stack_00000208;
  int in_stack_0000020c;
  undefined4 *in_stack_00000520;
  int in_stack_00000528;
  
code_r0x0800047e:
  iVar4 = FUN_0800f4b0(&stack0x00000080);
  iVar5 = FUN_0800f4b8(&stack0x00000080);
  iVar6 = FUN_08009a4c();
  iVar7 = FUN_08009a2c();
  iVar8 = FUN_08009a6c();
  iVar4 = iVar7 * 0x1000 + (-iVar6 & 0xfffff000U) + iVar4;
  iVar6 = FUN_08009a7c();
  if (unaff_r8 < iVar4) {
    iVar4 = 0x70000;
  }
  if (iVar4 < unaff_r7) {
    iVar4 = DAT_08000724;
  }
  iVar5 = iVar6 * 0x1000 + (-iVar8 & 0xfffff000U) + iVar5;
  if (unaff_r11 < iVar5) {
    iVar5 = 0x48000;
  }
  if (iVar5 < DAT_08000728) {
    iVar5 = DAT_08000728;
  }
  FUN_0800f4c0(&stack0x00000080,iVar4,iVar5);
  iVar4 = FUN_0800f4b0(&stack0x00000080);
  iVar5 = FUN_0800f4b0(&stack0x00000084);
  iVar6 = FUN_0800f4b8(&stack0x00000080);
  iVar7 = FUN_0800f4b8(&stack0x00000084);
  iVar6 = (int)((iVar6 - iVar7 >> 0x1f & 0x3fU) + (iVar6 - iVar7)) >> 6;
  iVar4 = (int)((iVar4 - iVar5 >> 0x1f & 0x3fU) + (iVar4 - iVar5)) >> 6;
  iVar4 = iVar6 * iVar6 + iVar4 * iVar4;
  if (iVar4 == 0x190000) {
    iVar4 = 0;
LAB_08000616:
    iVar5 = FUN_080099ec();
    if (iVar5 == 0) {
      iVar5 = unaff_r9[1];
      if (0 < iVar5) {
        iVar7 = *unaff_r9;
        iVar6 = 0;
        goto LAB_0800053a;
      }
      unaff_r9[1] = 0;
      iVar6 = 0;
    }
    else {
      *in_stack_00000204 = 0;
      in_stack_00000208 = 0;
      *(undefined1 *)in_stack_00000520 = 0;
      *(undefined4 *)((int)&stack0x00000000 + DAT_08000714) = 0;
      iVar5 = unaff_r9[1];
      if (0 < iVar5) {
        in_stack_00000010 = 0;
        iVar6 = 1;
        iVar7 = *unaff_r9;
        goto LAB_0800053a;
      }
      unaff_r9[1] = 0;
      in_stack_00000010 = 0;
      iVar6 = 1;
    }
LAB_080005f8:
    in_stack_00000198 = DAT_0800072c;
    in_stack_00000000 = unaff_r9;
    in_stack_00000194 = unaff_r10;
    FUN_0800d904(&stack0x000000e8,0,0x3c000,&stack0x00000194);
  }
  else {
    if (iVar4 < 0x190000) {
      iVar4 = -1;
      goto LAB_08000616;
    }
    iVar5 = unaff_r9[1];
    piVar11 = unaff_r9;
    if (iVar5 < 1) {
      FUN_08000d1e();
    }
    iVar7 = *piVar11;
    iVar4 = 1;
    iVar6 = 0;
LAB_0800053a:
    iVar8 = 0;
    do {
      iVar8 = iVar8 + 1;
      FUN_08010ea8(iVar7);
      iVar7 = iVar7 + 4;
    } while (iVar8 != iVar5);
    unaff_r9[1] = 0;
    if (iVar4 != 1) goto LAB_080005f8;
  }
  FUN_08006eb4();
  if (iVar6 != 0) {
LAB_0800055e:
    iVar4 = FUN_08009a5c();
    if (iVar4 != 0) {
      thunk_FUN_08016924(in_stack_00000010 + 0x5e,0x5f);
      in_stack_00000010 = extraout_r1;
    }
    iVar4 = FUN_08009a3c();
    if (iVar4 != 0) {
      thunk_FUN_08016924(in_stack_00000010 + 1,0x5f);
      in_stack_00000010 = extraout_r1_00;
    }
    iVar4 = FUN_080099ec();
    if ((iVar4 != 0) &&
       (iVar4 = *(int *)((int)&stack0x00000000 + DAT_08000714), iVar4 < in_stack_00000528)) {
      *(undefined1 *)((int)in_stack_00000520 + iVar4) =
           *(undefined1 *)(DAT_08000e10 + in_stack_00000010);
      ((undefined1 *)((int)in_stack_00000520 + iVar4))[1] = 0;
      *(int *)((int)&stack0x00000000 + DAT_08000e14) = iVar4 + 1;
    }
    iVar4 = FUN_080099fc();
    if ((iVar4 != 0) && (*(int *)((int)&stack0x00000000 + DAT_08000714) != 0)) {
      iVar4 = *(int *)((int)&stack0x00000000 + DAT_08000714) + -1;
      *(undefined1 *)((int)in_stack_00000520 + iVar4) = 0;
      *(int *)((int)&stack0x00000000 + DAT_08000e14) = iVar4;
    }
    iVar4 = FUN_08009a1c();
    if (iVar4 != 0) {
      *in_stack_00000204 = 0;
      iVar5 = DAT_08000af8;
      in_stack_00000208 = 0;
      in_stack_0000019c = 0;
      in_stack_00000198 = *(undefined4 *)((int)&stack0x00000000 + DAT_08000af4);
      in_stack_000001a0 = &stack0x00000204;
      in_stack_00000194 = in_stack_00000520;
      thunk_FUN_080168dc(DAT_08000af8,0,0x400);
      iVar7 = DAT_08000afc;
      thunk_FUN_080168dc(DAT_08000afc,0,0x100);
      thunk_FUN_080169e0(iVar5,DAT_08000b00,0xa9);
      iVar8 = DAT_08000b04;
      uStack00000054 = 0;
      uStack00000018 = 0;
      uStack00000040 = 0;
      uStack00000060 = 0;
      iVar19 = 0;
      uVar21 = 0;
      uVar17 = 0;
      iVar15 = DAT_08000b0c;
LAB_080007b2:
      uVar20 = uStack00000018;
      iVar10 = DAT_08000e0c;
      iVar14 = iVar4;
      if ((iVar19 == 0) && (uVar17 != 0xa9)) {
        iVar19 = 0;
LAB_080007c2:
        uVar12 = uVar17 * 0xd + 0x5a ^ (uint)*(byte *)(iVar5 + uVar17);
        uVar18 = uVar17 + 1 & 0xffff;
        uVar13 = (uVar12 << 0x18) >> 0x1c;
        iVar14 = iVar19;
        switch(*(undefined1 *)(iVar8 + (uVar12 & 0xf))) {
        case 0:
          goto switchD_080007f2_caseD_0;
        case 1:
          uStack00000040 = uVar13 + uStack00000040 & 0xff;
          goto switchD_080007f2_caseD_0;
        case 2:
          uStack00000018 = (uint)*(byte *)(iVar7 + uStack00000040);
          iVar14 = 0;
          iVar19 = 0;
          goto LAB_0800081e;
        case 3:
          *(char *)(iVar7 + uStack00000040) = (char)uStack00000018;
          iVar14 = 0;
          iVar19 = 0;
          goto LAB_0800081e;
        case 4:
          uStack00000018 = (uStack00000018 ^ *(byte *)(iVar7 + uStack00000040)) << 0x18;
          break;
        case 5:
          uStack00000018 = *(byte *)(iVar7 + uStack00000040) + uStack00000018;
          goto LAB_08000812;
        case 6:
          if (uVar13 == 0) {
            uVar13 = 1;
          }
          uStack00000018 = uStack00000018 >> (-(uVar13 & 7) & 7) | uStack00000018 << (uVar13 & 7);
LAB_08000812:
          uStack00000018 = uStack00000018 << 0x18;
          break;
        case 7:
          uVar3 = *(undefined1 *)(iVar7 + uStack00000040);
          uStack00000018 = 0;
          uVar17 = 1;
          iVar19 = 6;
          do {
            thunk_FUN_080168c4(uVar20,3);
            thunk_FUN_080168c4(uVar3,3);
            uVar20 = thunk_FUN_080168e8(uVar20,3);
            uVar3 = thunk_FUN_080168e8(uVar3,3);
            uStack00000018 =
                 *(byte *)(iVar10 + (extraout_r1_03 & 0xff) * 3 + (extraout_r1_04 & 0xff)) * uVar17
                 + uStack00000018 & 0xff;
            uVar17 = uVar17 * 0x3000000 >> 0x18;
            iVar19 = iVar19 + -1;
            uVar20 = uVar20 & 0xff;
          } while (iVar19 != 0);
          iVar14 = 0;
          iVar19 = 0;
          goto LAB_0800081e;
        case 8:
          iVar19 = FUN_08000270(&stack0x00000194);
          if (iVar19 == -1) {
            uStack00000018 = 0;
            iVar14 = 0;
            iVar19 = 0;
            goto LAB_0800081e;
          }
          uStack00000018 = iVar19 << 0x18;
          break;
        case 9:
          FUN_080003a0(uStack00000018,&stack0x00000194);
          iVar14 = 0;
          iVar19 = 0;
          goto LAB_0800081e;
        case 10:
          if (uStack00000060 == 0) {
            uStack00000054 = DAT_08000e1c;
            uVar21 = DAT_08000e20;
          }
          uVar22 = thunk_FUN_080168a0(uStack00000054 ^ uStack00000018,uVar21,0x1b3,0x100);
          uVar23 = thunk_FUN_080168a0((uint)uVar22 ^ uStack00000040,(int)((ulonglong)uVar22 >> 0x20)
                                      ,0x1b3,0x100);
          iVar19 = DAT_08000b34;
          uVar3 = *(undefined1 *)(iVar7 + uStack00000040);
          iVar10 = 6;
          uVar20 = 1;
          uVar17 = 0;
          uVar21 = uStack00000018;
          do {
            thunk_FUN_080168c4(uVar21,3);
            thunk_FUN_080168c4(uVar3,3);
            uVar21 = thunk_FUN_080168e8(uVar21,3);
            uVar3 = thunk_FUN_080168e8(uVar3,3);
            uVar13 = *(byte *)(iVar19 + (extraout_r1_01 & 0xff) * 3 + (extraout_r1_02 & 0xff)) *
                     uVar20 + uVar17;
            uVar17 = uVar13 & 0xff;
            uVar20 = uVar20 * 0x3000000 >> 0x18;
            iVar10 = iVar10 + -1;
            uVar21 = uVar21 & 0xff;
          } while (iVar10 != 0);
          uVar24 = thunk_FUN_080168ac(uVar17,0,(uStack00000040 & 7) << 3);
          uVar22 = thunk_FUN_080168a0((int)(uVar23 ^ uVar24),(int)((uVar23 ^ uVar24) >> 0x20),
                                      DAT_08000b38,DAT_08000b3c);
          uVar21 = (uint)((ulonglong)uVar22 >> 0x20);
          uStack00000054 = uVar21 >> 1 ^ (uint)uVar22;
          uStack00000040 = (uVar13 & 1) + uStack00000040 + 1 & 0xff;
          uStack00000060 = uVar21 | uStack00000054;
          iVar14 = 0;
          iVar19 = 0;
          goto LAB_0800081e;
        case 0xb:
          if (uVar18 == 0xa9) {
            uVar13 = 0;
LAB_08000d16:
            uVar12 = 0;
            uVar18 = 0xa9;
            iVar14 = 1;
          }
          else {
            uVar12 = uVar17 + 2 & 0xffff;
            uVar13 = (uVar18 * 0xd + 0x5a ^ (uint)*(byte *)(iVar5 + uVar18)) & 0xff;
            if (uVar12 == 0xa9) goto LAB_08000d16;
            uVar12 = (uVar12 * 0xd + 0x5a ^ (uint)*(byte *)(iVar5 + uVar12)) & 0xff;
            uVar18 = uVar17 + 3 & 0xffff;
          }
          iVar19 = iVar14;
          if (uStack00000018 == 0) {
LAB_08000984:
            uVar17 = uVar12 << 8 | uVar13;
            if (uVar17 < 0xa9) goto LAB_08000d00;
            iVar14 = iVar4;
            iVar19 = 1;
          }
          goto LAB_0800081e;
        case 0xc:
          if (uVar18 != 0xa9) {
            uVar13 = (uVar18 * 0xd + 0x5a ^ (uint)*(byte *)(iVar5 + uVar18)) & 0xff;
            uVar18 = uVar17 + 2 & 0xffff;
            if (uVar18 == 0xa9) {
              uVar12 = 0;
              uVar18 = 0xa9;
              iVar14 = 1;
            }
            else {
              uVar12 = (uVar18 * 0xd + 0x5a ^ (uint)*(byte *)(iVar5 + uVar18)) & 0xff;
              uVar18 = uVar17 + 3 & 0xffff;
            }
            goto LAB_08000984;
          }
          iVar14 = 1;
          uVar17 = 0;
LAB_08000d00:
          iVar15 = iVar15 + -1;
          if ((iVar15 == 0) || (iVar19 = iVar14, iVar14 != 0)) goto LAB_0800082c;
          goto LAB_080007c2;
        default:
          iVar14 = iVar4;
          iVar19 = 1;
          goto LAB_0800081e;
        case 0xe:
          if (uVar18 == 0xa9) {
            uStack00000040 = 0;
            iVar14 = iVar4;
            iVar19 = 1;
          }
          else {
            iVar10 = uVar18 * 0xd;
            pbVar1 = (byte *)(iVar5 + uVar18);
            uVar18 = uVar17 + 2 & 0xffff;
            iVar14 = 0;
            uStack00000040 = (iVar10 + 0x5aU ^ (uint)*pbVar1) & 0xff;
          }
          goto LAB_0800081e;
        case 0xf:
          uStack00000018 = (uint)(uStack00000060 != 0);
          iVar14 = 0;
          iVar19 = 0;
          goto LAB_0800081e;
        }
        uStack00000018 = uStack00000018 >> 0x18;
        goto switchD_080007f2_caseD_0;
      }
      goto LAB_0800082c;
    }
    goto LAB_080005c2;
  }
  goto LAB_08000470;
switchD_080007f2_caseD_0:
  iVar14 = 0;
  iVar19 = 0;
LAB_0800081e:
  iVar15 = iVar15 + -1;
  uVar17 = uVar18;
  if (iVar15 == 0) goto LAB_0800082c;
  goto LAB_080007b2;
LAB_0800082c:
  if (uStack00000060 == 0) {
    uStack00000054 = DAT_08000b10;
    uVar21 = DAT_08000b14;
  }
  uStack00000040 = uStack00000040 ^ uStack00000054;
  uVar17 = uVar21 * 0x1b3 + (uStack00000040 >> 1) * 0x200 +
           (uint)CARRY4(uStack00000040 * -0x80000000,uStack00000040) * 0x200 +
           (uStack00000040 * -0x7fffffff >> 0x1d) * 0x40 +
           (uint)(uStack00000040 * 8 < uStack00000040) * -0x40 + (uStack00000040 * 7 >> 0x1e) * 0x10
           + (uint)(uStack00000040 * 0x1c < uStack00000040) * -0x10 +
           (uStack00000040 * 0x1b >> 0x1d) * 2 +
           (uint)CARRY4(uStack00000040 * 0xd8,uStack00000040) * 2 +
           (uint)CARRY4(uStack00000040 * 0xd9,uStack00000040 * 0xd9) +
           (uint)CARRY4(uStack00000040 * 0x1b2,uStack00000040);
  uVar22 = thunk_FUN_080168a0(uVar17 >> 1 ^ uStack00000040 * 0x1b3,uVar17,DAT_08000b18,DAT_08000b1c)
  ;
  uVar17 = (uint)((ulonglong)uVar22 >> 0x20);
  uVar22 = thunk_FUN_080168a0((uint)uVar22 ^ uVar17 >> 1,uVar17,DAT_08000b20,DAT_08000b24);
  puVar2 = DAT_08000e28;
  uVar17 = (uint)((ulonglong)uVar22 >> 0x20);
  if ((DAT_08000b28 == (uVar17 >> 1 ^ (uint)uVar22) && DAT_08000b2c == uVar17) && (iVar14 != 0)) {
    uVar3 = 0x54;
    puVar16 = DAT_08000e24;
    do {
      puVar16 = puVar16 + 1;
      FUN_080003a0(uVar3,&stack0x00000194);
      uVar3 = *puVar16;
    } while (puVar16 != puVar2);
    in_stack_00000134 = (undefined4 *)0x3;
    if (2 < in_stack_0000020c) {
      thunk_FUN_080169e0(in_stack_00000204,DAT_08000e2c,3);
      in_stack_00000204[3] = 0;
      in_stack_00000208 = 3;
      goto LAB_080005c2;
    }
LAB_08000d76:
    in_stack_00000000 = (int *)DAT_08000e34;
    FUN_08000290(DAT_08000e40,DAT_08000e3c,DAT_08000e38,DAT_08000e44);
  }
  else {
    in_stack_00000134 = (undefined4 *)&DAT_00000012;
    if (in_stack_0000020c < 0x12) goto LAB_08000d76;
    thunk_FUN_080169e0(in_stack_00000204,DAT_08000b30,0x12);
    in_stack_00000204[0x12] = 0;
    in_stack_00000208 = 0x12;
LAB_080005c2:
    iVar4 = FUN_08009a0c();
    iVar7 = 0;
    iVar5 = *unaff_r9;
    iVar8 = unaff_r9[1];
    if (iVar4 != 0) goto code_r0x080005d0;
    if (0 < iVar8) {
      do {
        iVar7 = iVar7 + 1;
        FUN_08010ea8(iVar5);
        iVar5 = iVar5 + 4;
      } while (iVar8 != iVar7);
    }
    unaff_r9[1] = 0;
    in_stack_00000194 = (undefined4 *)in_stack_00000068;
    in_stack_00000198 = DAT_08000730;
    FUN_0800d904(&stack0x000000e8,0,0x10000,&stack0x00000194);
    in_stack_00000090 = &stack0x0000009c;
    in_stack_00000098 = 0x14;
    in_stack_0000009c = 0x3e;
    in_stack_00000094 = 1;
    iVar5 = *(int *)((int)&stack0x00000000 + DAT_08000714);
    iVar4 = iVar5;
    if (iVar5 < 0x13) {
      iVar4 = 0x13;
    }
    iVar4 = iVar4 + -0x13;
    iVar7 = iVar6;
    if (iVar4 < iVar5) {
      while( true ) {
        *(undefined1 *)((int)&stack0x0000009c + iVar7) =
             *(undefined1 *)((int)in_stack_00000520 + iVar4);
        *(undefined1 *)((int)&stack0x0000009c + iVar7 + 1) = 0;
        iVar7 = iVar7 + 1;
        iVar4 = iVar4 + 1;
        in_stack_00000094 = iVar7;
        if (*(int *)((int)&stack0x00000000 + DAT_08000714) <= iVar4) break;
        if (iVar7 == 0x14) {
          in_stack_00000000 = (int *)DAT_08000734;
                    /* WARNING: Subroutine does not return */
          FUN_08000358(DAT_08000740,DAT_0800073c,DAT_08000738,DAT_08000744);
        }
      }
    }
    in_stack_00000198 = (int)&stack0x0000009c + iVar7;
    in_stack_00000194 = (undefined4 *)&stack0x0000009c;
    FUN_0800d904(&stack0x000000e8,0,0x28000,&stack0x00000194);
    in_stack_00000134 = &stack0x000001a0;
    in_stack_0000019c = 0x60;
    in_stack_000001a0 = (undefined1 *)*DAT_08000e18;
    in_stack_000001a4 = DAT_08000e18[1];
    uStack000001a8 = (undefined1)DAT_08000e18[2];
    uStack000001a9 = *(undefined1 *)(DAT_08000e10 + in_stack_00000010);
    uStack000001aa = 0x5d;
    in_stack_00000198 = 0xb;
    in_stack_00000138 = (int)&stack0x000001a8 + 3;
    in_stack_00000000 = unaff_r9;
    in_stack_00000194 = in_stack_00000134;
    FUN_0800d904(&stack0x000000e8,0,0x38000,&stack0x00000134);
    if (in_stack_00000208 == 0) goto LAB_08000cc6;
  }
  in_stack_00000088 = &stack0x00000140;
  in_stack_0000013c = 0x50;
  in_stack_00000140 = *DAT_08000e48;
  in_stack_00000144 = DAT_08000e48[1];
  uStack00000148 = *(undefined1 *)(DAT_08000e48 + 2);
  uStack00000149 = 0;
  for (in_stack_00000138 = 9;
      (in_stack_00000138 + -9 < in_stack_00000208 && (in_stack_00000138 < 0x50));
      in_stack_00000138 = in_stack_00000138 + 1) {
    bVar9 = in_stack_00000204[in_stack_00000138 + -9];
    if (0x5e < bVar9 - 0x20) {
      bVar9 = 0x2e;
    }
    *(byte *)((int)in_stack_00000088 + in_stack_00000138) = bVar9;
    *(undefined1 *)((int)&stack0x00000140 + in_stack_00000138 + 1) = 0;
  }
  in_stack_0000008c = (undefined1 *)((int)in_stack_00000088 + in_stack_00000138);
  in_stack_00000000 = unaff_r9;
  in_stack_00000134 = in_stack_00000088;
  FUN_0800d904(&stack0x000000e8,0,0x48000,&stack0x00000088);
LAB_08000cc6:
  FUN_08006eb4();
  goto LAB_0800055e;
code_r0x080005d0:
  if (0 < iVar8) {
    do {
      iVar7 = iVar7 + 1;
      FUN_08010ea8(iVar5);
      iVar5 = iVar5 + 4;
    } while (iVar8 != iVar7);
  }
  unaff_r9[1] = 0;
  FUN_08006eb4();
LAB_08000470:
  unaff_r8 = 0x70000;
  unaff_r11 = 0x48000;
  unaff_r7 = DAT_08000724;
  goto code_r0x0800047e;
}


// Function: FUN_08000d1e

/* WARNING: Removing unreachable block (ram,0x080008f0) */

void FUN_08000d1e(void)

{
  byte *pbVar1;
  undefined1 *puVar2;
  undefined1 uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  byte bVar7;
  int extraout_r1;
  int extraout_r1_00;
  int iVar8;
  uint extraout_r1_01;
  uint extraout_r1_02;
  uint extraout_r1_03;
  uint extraout_r1_04;
  int *piVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  undefined1 *puVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  int unaff_r8;
  int *unaff_r9;
  undefined4 *unaff_r10;
  uint uVar20;
  undefined8 uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  int *in_stack_00000000;
  int in_stack_00000010;
  uint uStack00000018;
  uint uStack00000040;
  uint uStack00000054;
  uint uStack00000060;
  undefined4 in_stack_00000068;
  undefined4 *in_stack_00000088;
  undefined1 *in_stack_0000008c;
  undefined2 *in_stack_00000090;
  int in_stack_00000094;
  undefined4 in_stack_00000098;
  undefined2 in_stack_0000009c;
  undefined4 *in_stack_00000134;
  int in_stack_00000138;
  undefined4 in_stack_0000013c;
  undefined4 in_stack_00000140;
  undefined4 in_stack_00000144;
  undefined1 uStack00000148;
  undefined1 uStack00000149;
  undefined4 *in_stack_00000194;
  int in_stack_00000198;
  undefined4 in_stack_0000019c;
  undefined1 *in_stack_000001a0;
  int in_stack_000001a4;
  undefined1 uStack000001a8;
  undefined1 uStack000001a9;
  undefined2 uStack000001aa;
  undefined1 *in_stack_00000204;
  int in_stack_00000208;
  int in_stack_0000020c;
  undefined4 *in_stack_00000520;
  int in_stack_00000528;
  
  unaff_r9[1] = 0;
  FUN_08006eb4();
  FUN_0800047e();
LAB_08000d2c:
  puVar2 = DAT_08000e28;
  uVar3 = 0x54;
  puVar14 = DAT_08000e24;
  do {
    puVar14 = puVar14 + 1;
    FUN_080003a0(uVar3,&stack0x00000194);
    uVar3 = *puVar14;
  } while (puVar14 != puVar2);
  if (in_stack_00000208 == 0) {
    in_stack_00000134 = (undefined4 *)0x3;
    if (in_stack_0000020c < 3) goto LAB_08000d76;
    thunk_FUN_080169e0(in_stack_00000204,DAT_08000e2c,3);
    in_stack_00000204[3] = 0;
    in_stack_00000208 = 3;
  }
LAB_080005c2:
  iVar6 = FUN_08009a0c();
  iVar15 = 0;
  iVar13 = *unaff_r9;
  iVar17 = unaff_r9[1];
  if (iVar6 == 0) {
    if (0 < iVar17) {
      do {
        iVar15 = iVar15 + 1;
        FUN_08010ea8(iVar13);
        iVar13 = iVar13 + 4;
      } while (iVar17 != iVar15);
    }
    unaff_r9[1] = 0;
    in_stack_00000194 = (undefined4 *)in_stack_00000068;
    in_stack_00000198 = DAT_08000730;
    FUN_0800d904(&stack0x000000e8,0,0x10000,&stack0x00000194);
    in_stack_00000090 = &stack0x0000009c;
    in_stack_00000098 = 0x14;
    in_stack_0000009c = 0x3e;
    in_stack_00000094 = 1;
    iVar13 = *(int *)((int)&stack0x00000000 + DAT_08000714);
    iVar6 = iVar13;
    if (iVar13 < 0x13) {
      iVar6 = 0x13;
    }
    iVar6 = iVar6 + -0x13;
    iVar15 = unaff_r8;
    if (iVar6 < iVar13) {
      while( true ) {
        *(undefined1 *)((int)&stack0x0000009c + iVar15) =
             *(undefined1 *)((int)in_stack_00000520 + iVar6);
        *(undefined1 *)((int)&stack0x0000009c + iVar15 + 1) = 0;
        iVar15 = iVar15 + 1;
        iVar6 = iVar6 + 1;
        in_stack_00000094 = iVar15;
        if (*(int *)((int)&stack0x00000000 + DAT_08000714) <= iVar6) break;
        if (iVar15 == 0x14) {
          in_stack_00000000 = (int *)DAT_08000734;
                    /* WARNING: Subroutine does not return */
          FUN_08000358(DAT_08000740,DAT_0800073c,DAT_08000738,DAT_08000744);
        }
      }
    }
    in_stack_00000198 = (int)&stack0x0000009c + iVar15;
    in_stack_00000194 = (undefined4 *)&stack0x0000009c;
    FUN_0800d904(&stack0x000000e8,0,0x28000,&stack0x00000194);
    in_stack_00000134 = &stack0x000001a0;
    in_stack_0000019c = 0x60;
    in_stack_000001a0 = (undefined1 *)*DAT_08000e18;
    in_stack_000001a4 = DAT_08000e18[1];
    uStack000001a8 = (undefined1)DAT_08000e18[2];
    uStack000001a9 = *(undefined1 *)(DAT_08000e10 + in_stack_00000010);
    uStack000001aa = 0x5d;
    in_stack_00000198 = 0xb;
    in_stack_00000138 = (int)&stack0x000001a8 + 3;
    in_stack_00000000 = unaff_r9;
    in_stack_00000194 = in_stack_00000134;
    FUN_0800d904(&stack0x000000e8,0,0x38000,&stack0x00000134);
    if (in_stack_00000208 != 0) goto LAB_08000d92;
    goto LAB_08000cc6;
  }
  if (0 < iVar17) {
    do {
      iVar15 = iVar15 + 1;
      FUN_08010ea8(iVar13);
      iVar13 = iVar13 + 4;
    } while (iVar17 != iVar15);
  }
  unaff_r9[1] = 0;
  FUN_08006eb4();
  do {
    iVar6 = DAT_08000724;
    iVar13 = FUN_0800f4b0(&stack0x00000080);
    iVar15 = FUN_0800f4b8(&stack0x00000080);
    iVar17 = FUN_08009a4c();
    iVar4 = FUN_08009a2c();
    iVar5 = FUN_08009a6c();
    iVar13 = iVar4 * 0x1000 + (-iVar17 & 0xfffff000U) + iVar13;
    iVar17 = FUN_08009a7c();
    if (0x70000 < iVar13) {
      iVar13 = 0x70000;
    }
    if (iVar13 < iVar6) {
      iVar13 = DAT_08000724;
    }
    iVar6 = iVar17 * 0x1000 + (-iVar5 & 0xfffff000U) + iVar15;
    if (0x48000 < iVar6) {
      iVar6 = 0x48000;
    }
    if (iVar6 < DAT_08000728) {
      iVar6 = DAT_08000728;
    }
    FUN_0800f4c0(&stack0x00000080,iVar13,iVar6);
    iVar6 = FUN_0800f4b0(&stack0x00000080);
    iVar13 = FUN_0800f4b0(&stack0x00000084);
    iVar15 = FUN_0800f4b8(&stack0x00000080);
    iVar17 = FUN_0800f4b8(&stack0x00000084);
    iVar15 = (int)((iVar15 - iVar17 >> 0x1f & 0x3fU) + (iVar15 - iVar17)) >> 6;
    iVar6 = (int)((iVar6 - iVar13 >> 0x1f & 0x3fU) + (iVar6 - iVar13)) >> 6;
    iVar6 = iVar15 * iVar15 + iVar6 * iVar6;
    if (iVar6 == 0x190000) {
      iVar6 = 0;
LAB_08000616:
      iVar13 = FUN_080099ec();
      if (iVar13 == 0) {
        iVar13 = unaff_r9[1];
        if (0 < iVar13) {
          iVar15 = *unaff_r9;
          unaff_r8 = 0;
          goto LAB_0800053a;
        }
        unaff_r9[1] = 0;
        unaff_r8 = 0;
      }
      else {
        *in_stack_00000204 = 0;
        in_stack_00000208 = 0;
        *(undefined1 *)in_stack_00000520 = 0;
        *(undefined4 *)((int)&stack0x00000000 + DAT_08000714) = 0;
        iVar13 = unaff_r9[1];
        if (0 < iVar13) {
          in_stack_00000010 = 0;
          unaff_r8 = 1;
          iVar15 = *unaff_r9;
          goto LAB_0800053a;
        }
        unaff_r9[1] = 0;
        in_stack_00000010 = 0;
        unaff_r8 = 1;
      }
LAB_080005f8:
      in_stack_00000198 = DAT_0800072c;
      in_stack_00000000 = unaff_r9;
      in_stack_00000194 = unaff_r10;
      FUN_0800d904(&stack0x000000e8,0,0x3c000,&stack0x00000194);
    }
    else {
      if (iVar6 < 0x190000) {
        iVar6 = -1;
        goto LAB_08000616;
      }
      iVar13 = unaff_r9[1];
      piVar9 = unaff_r9;
      if (iVar13 < 1) {
        FUN_08000d1e();
      }
      iVar15 = *piVar9;
      iVar6 = 1;
      unaff_r8 = 0;
LAB_0800053a:
      iVar17 = 0;
      do {
        iVar17 = iVar17 + 1;
        FUN_08010ea8(iVar15);
        iVar15 = iVar15 + 4;
      } while (iVar17 != iVar13);
      unaff_r9[1] = 0;
      if (iVar6 != 1) goto LAB_080005f8;
    }
    FUN_08006eb4();
  } while (unaff_r8 == 0);
LAB_0800055e:
  iVar6 = FUN_08009a5c();
  if (iVar6 != 0) {
    thunk_FUN_08016924(in_stack_00000010 + 0x5e,0x5f);
    in_stack_00000010 = extraout_r1;
  }
  iVar6 = FUN_08009a3c();
  if (iVar6 != 0) {
    thunk_FUN_08016924(in_stack_00000010 + 1,0x5f);
    in_stack_00000010 = extraout_r1_00;
  }
  iVar6 = FUN_080099ec();
  if ((iVar6 != 0) &&
     (iVar6 = *(int *)((int)&stack0x00000000 + DAT_08000714), iVar6 < in_stack_00000528)) {
    *(undefined1 *)((int)in_stack_00000520 + iVar6) =
         *(undefined1 *)(DAT_08000e10 + in_stack_00000010);
    ((undefined1 *)((int)in_stack_00000520 + iVar6))[1] = 0;
    *(int *)((int)&stack0x00000000 + DAT_08000e14) = iVar6 + 1;
  }
  iVar6 = FUN_080099fc();
  if ((iVar6 != 0) && (*(int *)((int)&stack0x00000000 + DAT_08000714) != 0)) {
    iVar6 = *(int *)((int)&stack0x00000000 + DAT_08000714) + -1;
    *(undefined1 *)((int)in_stack_00000520 + iVar6) = 0;
    *(int *)((int)&stack0x00000000 + DAT_08000e14) = iVar6;
  }
  iVar6 = FUN_08009a1c();
  if (iVar6 != 0) {
    *in_stack_00000204 = 0;
    iVar13 = DAT_08000af8;
    in_stack_00000208 = 0;
    in_stack_0000019c = 0;
    in_stack_00000198 = *(undefined4 *)((int)&stack0x00000000 + DAT_08000af4);
    in_stack_000001a0 = &stack0x00000204;
    in_stack_00000194 = in_stack_00000520;
    thunk_FUN_080168dc(DAT_08000af8,0,0x400);
    iVar15 = DAT_08000afc;
    thunk_FUN_080168dc(DAT_08000afc,0,0x100);
    thunk_FUN_080169e0(iVar13,DAT_08000b00,0xa9);
    iVar17 = DAT_08000b04;
    uStack00000054 = 0;
    uStack00000018 = 0;
    uStack00000040 = 0;
    uStack00000060 = 0;
    iVar5 = 0;
    uVar20 = 0;
    uVar16 = 0;
    iVar4 = DAT_08000b0c;
LAB_080007b2:
    uVar19 = uStack00000018;
    iVar8 = DAT_08000e0c;
    iVar12 = iVar6;
    if ((iVar5 == 0) && (uVar16 != 0xa9)) {
      iVar5 = 0;
LAB_080007c2:
      uVar10 = uVar16 * 0xd + 0x5a ^ (uint)*(byte *)(iVar13 + uVar16);
      uVar18 = uVar16 + 1 & 0xffff;
      uVar11 = (uVar10 << 0x18) >> 0x1c;
      iVar12 = iVar5;
      switch(*(undefined1 *)(iVar17 + (uVar10 & 0xf))) {
      case 0:
        goto switchD_080007f2_caseD_0;
      case 1:
        uStack00000040 = uVar11 + uStack00000040 & 0xff;
        goto switchD_080007f2_caseD_0;
      case 2:
        uStack00000018 = (uint)*(byte *)(iVar15 + uStack00000040);
        iVar12 = 0;
        iVar5 = 0;
        goto LAB_0800081e;
      case 3:
        *(char *)(iVar15 + uStack00000040) = (char)uStack00000018;
        iVar12 = 0;
        iVar5 = 0;
        goto LAB_0800081e;
      case 4:
        uStack00000018 = (uStack00000018 ^ *(byte *)(iVar15 + uStack00000040)) << 0x18;
        break;
      case 5:
        uStack00000018 = *(byte *)(iVar15 + uStack00000040) + uStack00000018;
        goto LAB_08000812;
      case 6:
        if (uVar11 == 0) {
          uVar11 = 1;
        }
        uStack00000018 = uStack00000018 >> (-(uVar11 & 7) & 7) | uStack00000018 << (uVar11 & 7);
LAB_08000812:
        uStack00000018 = uStack00000018 << 0x18;
        break;
      case 7:
        uVar3 = *(undefined1 *)(iVar15 + uStack00000040);
        uStack00000018 = 0;
        uVar16 = 1;
        iVar5 = 6;
        do {
          thunk_FUN_080168c4(uVar19,3);
          thunk_FUN_080168c4(uVar3,3);
          uVar19 = thunk_FUN_080168e8(uVar19,3);
          uVar3 = thunk_FUN_080168e8(uVar3,3);
          uStack00000018 =
               *(byte *)(iVar8 + (extraout_r1_03 & 0xff) * 3 + (extraout_r1_04 & 0xff)) * uVar16 +
               uStack00000018 & 0xff;
          uVar16 = uVar16 * 0x3000000 >> 0x18;
          iVar5 = iVar5 + -1;
          uVar19 = uVar19 & 0xff;
        } while (iVar5 != 0);
        iVar12 = 0;
        iVar5 = 0;
        goto LAB_0800081e;
      case 8:
        iVar5 = FUN_08000270(&stack0x00000194);
        if (iVar5 == -1) {
          uStack00000018 = 0;
          iVar12 = 0;
          iVar5 = 0;
          goto LAB_0800081e;
        }
        uStack00000018 = iVar5 << 0x18;
        break;
      case 9:
        FUN_080003a0(uStack00000018,&stack0x00000194);
        iVar12 = 0;
        iVar5 = 0;
        goto LAB_0800081e;
      case 10:
        if (uStack00000060 == 0) {
          uStack00000054 = DAT_08000e1c;
          uVar20 = DAT_08000e20;
        }
        uVar21 = thunk_FUN_080168a0(uStack00000054 ^ uStack00000018,uVar20,0x1b3,0x100);
        uVar22 = thunk_FUN_080168a0((uint)uVar21 ^ uStack00000040,(int)((ulonglong)uVar21 >> 0x20),
                                    0x1b3,0x100);
        iVar5 = DAT_08000b34;
        uVar3 = *(undefined1 *)(iVar15 + uStack00000040);
        iVar8 = 6;
        uVar19 = 1;
        uVar16 = 0;
        uVar20 = uStack00000018;
        do {
          thunk_FUN_080168c4(uVar20,3);
          thunk_FUN_080168c4(uVar3,3);
          uVar20 = thunk_FUN_080168e8(uVar20,3);
          uVar3 = thunk_FUN_080168e8(uVar3,3);
          uVar11 = *(byte *)(iVar5 + (extraout_r1_01 & 0xff) * 3 + (extraout_r1_02 & 0xff)) * uVar19
                   + uVar16;
          uVar16 = uVar11 & 0xff;
          uVar19 = uVar19 * 0x3000000 >> 0x18;
          iVar8 = iVar8 + -1;
          uVar20 = uVar20 & 0xff;
        } while (iVar8 != 0);
        uVar23 = thunk_FUN_080168ac(uVar16,0,(uStack00000040 & 7) << 3);
        uVar21 = thunk_FUN_080168a0((int)(uVar22 ^ uVar23),(int)((uVar22 ^ uVar23) >> 0x20),
                                    DAT_08000b38,DAT_08000b3c);
        uVar20 = (uint)((ulonglong)uVar21 >> 0x20);
        uStack00000054 = uVar20 >> 1 ^ (uint)uVar21;
        uStack00000040 = (uVar11 & 1) + uStack00000040 + 1 & 0xff;
        uStack00000060 = uVar20 | uStack00000054;
        iVar12 = 0;
        iVar5 = 0;
        goto LAB_0800081e;
      case 0xb:
        if (uVar18 == 0xa9) {
          uVar11 = 0;
LAB_08000d16:
          uVar10 = 0;
          uVar18 = 0xa9;
          iVar12 = 1;
        }
        else {
          uVar10 = uVar16 + 2 & 0xffff;
          uVar11 = (uVar18 * 0xd + 0x5a ^ (uint)*(byte *)(iVar13 + uVar18)) & 0xff;
          if (uVar10 == 0xa9) goto LAB_08000d16;
          uVar10 = (uVar10 * 0xd + 0x5a ^ (uint)*(byte *)(iVar13 + uVar10)) & 0xff;
          uVar18 = uVar16 + 3 & 0xffff;
        }
        iVar5 = iVar12;
        if (uStack00000018 == 0) {
LAB_08000984:
          uVar16 = uVar10 << 8 | uVar11;
          if (uVar16 < 0xa9) goto LAB_08000d00;
          iVar12 = iVar6;
          iVar5 = 1;
        }
        goto LAB_0800081e;
      case 0xc:
        if (uVar18 != 0xa9) {
          uVar11 = (uVar18 * 0xd + 0x5a ^ (uint)*(byte *)(iVar13 + uVar18)) & 0xff;
          uVar18 = uVar16 + 2 & 0xffff;
          if (uVar18 == 0xa9) {
            uVar10 = 0;
            uVar18 = 0xa9;
            iVar12 = 1;
          }
          else {
            uVar10 = (uVar18 * 0xd + 0x5a ^ (uint)*(byte *)(iVar13 + uVar18)) & 0xff;
            uVar18 = uVar16 + 3 & 0xffff;
          }
          goto LAB_08000984;
        }
        iVar12 = 1;
        uVar16 = 0;
LAB_08000d00:
        iVar4 = iVar4 + -1;
        if ((iVar4 == 0) || (iVar5 = iVar12, iVar12 != 0)) goto LAB_0800082c;
        goto LAB_080007c2;
      default:
        iVar12 = iVar6;
        iVar5 = 1;
        goto LAB_0800081e;
      case 0xe:
        if (uVar18 == 0xa9) {
          uStack00000040 = 0;
          iVar12 = iVar6;
          iVar5 = 1;
        }
        else {
          iVar8 = uVar18 * 0xd;
          pbVar1 = (byte *)(iVar13 + uVar18);
          uVar18 = uVar16 + 2 & 0xffff;
          iVar12 = 0;
          uStack00000040 = (iVar8 + 0x5aU ^ (uint)*pbVar1) & 0xff;
        }
        goto LAB_0800081e;
      case 0xf:
        uStack00000018 = (uint)(uStack00000060 != 0);
        iVar12 = 0;
        iVar5 = 0;
        goto LAB_0800081e;
      }
      uStack00000018 = uStack00000018 >> 0x18;
      goto switchD_080007f2_caseD_0;
    }
    goto LAB_0800082c;
  }
  goto LAB_080005c2;
switchD_080007f2_caseD_0:
  iVar12 = 0;
  iVar5 = 0;
LAB_0800081e:
  iVar4 = iVar4 + -1;
  uVar16 = uVar18;
  if (iVar4 == 0) goto LAB_0800082c;
  goto LAB_080007b2;
LAB_0800082c:
  if (uStack00000060 == 0) {
    uStack00000054 = DAT_08000b10;
    uVar20 = DAT_08000b14;
  }
  uStack00000040 = uStack00000040 ^ uStack00000054;
  uVar16 = uVar20 * 0x1b3 + (uStack00000040 >> 1) * 0x200 +
           (uint)CARRY4(uStack00000040 * -0x80000000,uStack00000040) * 0x200 +
           (uStack00000040 * -0x7fffffff >> 0x1d) * 0x40 +
           (uint)(uStack00000040 * 8 < uStack00000040) * -0x40 + (uStack00000040 * 7 >> 0x1e) * 0x10
           + (uint)(uStack00000040 * 0x1c < uStack00000040) * -0x10 +
           (uStack00000040 * 0x1b >> 0x1d) * 2 +
           (uint)CARRY4(uStack00000040 * 0xd8,uStack00000040) * 2 +
           (uint)CARRY4(uStack00000040 * 0xd9,uStack00000040 * 0xd9) +
           (uint)CARRY4(uStack00000040 * 0x1b2,uStack00000040);
  uVar21 = thunk_FUN_080168a0(uVar16 >> 1 ^ uStack00000040 * 0x1b3,uVar16,DAT_08000b18,DAT_08000b1c)
  ;
  uVar16 = (uint)((ulonglong)uVar21 >> 0x20);
  uVar21 = thunk_FUN_080168a0((uint)uVar21 ^ uVar16 >> 1,uVar16,DAT_08000b20,DAT_08000b24);
  uVar16 = (uint)((ulonglong)uVar21 >> 0x20);
  if ((DAT_08000b28 == (uVar16 >> 1 ^ (uint)uVar21) && DAT_08000b2c == uVar16) && (iVar12 != 0))
  goto LAB_08000d2c;
  in_stack_00000134 = (undefined4 *)&DAT_00000012;
  if (0x11 < in_stack_0000020c) goto LAB_080008fe;
LAB_08000d76:
  in_stack_00000000 = (int *)DAT_08000e34;
  FUN_08000290(DAT_08000e40,DAT_08000e3c,DAT_08000e38,DAT_08000e44);
LAB_08000d92:
  in_stack_00000088 = &stack0x00000140;
  in_stack_0000013c = 0x50;
  in_stack_00000140 = *DAT_08000e48;
  in_stack_00000144 = DAT_08000e48[1];
  uStack00000148 = *(undefined1 *)(DAT_08000e48 + 2);
  uStack00000149 = 0;
  for (in_stack_00000138 = 9;
      (in_stack_00000138 + -9 < in_stack_00000208 && (in_stack_00000138 < 0x50));
      in_stack_00000138 = in_stack_00000138 + 1) {
    bVar7 = in_stack_00000204[in_stack_00000138 + -9];
    if (0x5e < bVar7 - 0x20) {
      bVar7 = 0x2e;
    }
    *(byte *)((int)in_stack_00000088 + in_stack_00000138) = bVar7;
    *(undefined1 *)((int)&stack0x00000140 + in_stack_00000138 + 1) = 0;
  }
  in_stack_0000008c = (undefined1 *)((int)in_stack_00000088 + in_stack_00000138);
  in_stack_00000000 = unaff_r9;
  in_stack_00000134 = in_stack_00000088;
  FUN_0800d904(&stack0x000000e8,0,0x48000,&stack0x00000088);
LAB_08000cc6:
  FUN_08006eb4();
  goto LAB_0800055e;
LAB_080008fe:
  thunk_FUN_080169e0(in_stack_00000204,DAT_08000b30,0x12);
  in_stack_00000204[0x12] = 0;
  in_stack_00000208 = 0x12;
  goto LAB_080005c2;
}


// Function: FUN_08000e4c

void FUN_08000e4c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08000e98;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08000e98);
  iVar1 = (int)&uStack_4 + DAT_08000e98;
  *(undefined4 *)(&stack0x00000004 + DAT_08000e98) = DAT_08000e9c;
  (&stack0x00000008)[DAT_08000e98] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08000e98) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08000e98) = &stack0x00000008 + DAT_08000e98;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08000e98,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08000ea0

void FUN_08000ea0(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08000eec;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08000eec);
  iVar1 = (int)&uStack_4 + DAT_08000eec;
  *(undefined4 *)(&stack0x00000004 + DAT_08000eec) = DAT_08000ef0;
  (&stack0x00000008)[DAT_08000eec] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08000eec) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08000eec) = &stack0x00000008 + DAT_08000eec;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08000eec,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08000ef4

undefined4 FUN_08000ef4(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08000f50;
  thunk_FUN_080168dc(DAT_08000f50,0,0x1c0);
  *(int *)(iVar1 + 0xb4) = iVar1 + 0xcc;
  *(int *)(iVar1 + 0xb8) = iVar1 + 0x16c;
  *(undefined4 *)(iVar1 + 0xbc) = 7;
  *(undefined4 *)(iVar1 + 0xc0) = 8;
  thunk_FUN_080168dc(iVar1 + 0x16c,0);
  *(undefined4 *)(iVar1 + 400) = 0x1000;
  *(undefined1 *)(iVar1 + 0x1b5) = 3;
  *(undefined1 *)(iVar1 + 0x1bd) = 1;
  FUN_08011c90();
  FUN_08011434();
  return in_lr;
}


// Function: FUN_08000f54

undefined4 FUN_08000f54(void)

{
  undefined4 in_lr;
  
  FUN_080114b0();
  FUN_08011ca8();
  return in_lr;
}


// Function: FUN_08000f64

undefined8 FUN_08000f64(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  undefined4 in_lr;
  
  uVar4 = 0;
  if (*(int *)(DAT_08000fcc + 200) != 0) {
    uVar1 = *(uint *)(DAT_08000fcc + 0xbc);
    if (0 < (int)(uVar1 + 1)) {
      uVar2 = 0;
      uVar3 = param_1;
      while( true ) {
        uVar3 = uVar1 & uVar3;
        uVar4 = 0;
        if (*(char *)(*(int *)(DAT_08000fcc + 0xb8) + uVar3) == '\0') break;
        puVar5 = (uint *)(*(int *)(DAT_08000fcc + 0xb4) + uVar3 * 0x14);
        if (param_1 == *puVar5) {
          uVar4 = (uint)(puVar5 + 1) & -(uint)(uVar1 + 1 != uVar3);
          break;
        }
        uVar3 = uVar3 + 1;
        if (uVar2 == uVar1) {
          uVar4 = 0;
          break;
        }
        uVar2 = uVar2 + 1;
      }
    }
  }
  return CONCAT44(in_lr,uVar4);
}


// Function: FUN_08000fd0

void FUN_08000fd0(void)

{
  *(byte *)(DAT_08000fe4 + 0x1bd) = *(byte *)(DAT_08000fe4 + 0x1bb) ^ 1;
  return;
}


// Function: FUN_08000fe8

undefined4 FUN_08000fe8(void)

{
  undefined4 in_lr;
  
  if (*(char *)(DAT_08001008 + 0x1bd) == '\0') {
    FUN_08001010();
    FUN_08011d80();
  }
  return in_lr;
}


// Function: FUN_08001010

void FUN_08001010(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08001010. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08001014

undefined4 FUN_08001014(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_0800103c;
  if (*(char *)(DAT_0800103c + 0x1bd) != '\0') {
    FUN_08001044();
    FUN_08011d80();
    FUN_08011f7c();
    *(undefined1 *)(iVar1 + 0x1bd) = 0;
  }
  return in_lr;
}


// Function: FUN_08001044

void FUN_08001044(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08001044. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08001048

undefined4 FUN_08001048(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  char *pcVar4;
  undefined4 in_lr;
  
  iVar2 = DAT_080010bc;
  *(undefined4 *)(DAT_080010bc + 0x194) = 0;
  if (*(int *)(iVar2 + 200) != 0) {
    iVar1 = *(int *)(iVar2 + 0xc4);
    if (*(int *)(iVar2 + 0xc0) <= iVar1) {
      iVar3 = *(int *)(iVar2 + 0xb8);
      pcVar4 = (char *)(*(int *)(iVar2 + 0xc0) + iVar3);
      while( true ) {
        if (*pcVar4 != '\0') {
          *pcVar4 = '\0';
        }
        if (pcVar4 == (char *)(iVar1 + iVar3)) break;
        pcVar4 = pcVar4 + 1;
      }
    }
    *(int *)(iVar2 + 0xc0) = *(int *)(iVar2 + 0xbc) + 1;
    *(undefined4 *)(iVar2 + 0xc4) = 0;
    *(undefined4 *)(iVar2 + 200) = 0;
  }
  FUN_08011ce8();
  FUN_08011570();
  iVar2 = FUN_080115b8();
  if (iVar2 != 0) {
    FUN_08013d70(0);
  }
  FUN_080119fc();
  return in_lr;
}


// Function: FUN_080010c0

void FUN_080010c0(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800110c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800110c);
  iVar1 = (int)&uStack_4 + DAT_0800110c;
  *(undefined4 *)(&stack0x00000004 + DAT_0800110c) = DAT_08001110;
  (&stack0x00000008)[DAT_0800110c] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800110c) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800110c) = &stack0x00000008 + DAT_0800110c;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800110c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001114

void FUN_08001114(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001160;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001160);
  iVar1 = (int)&uStack_4 + DAT_08001160;
  *(undefined4 *)(&stack0x00000004 + DAT_08001160) = DAT_08001164;
  (&stack0x00000008)[DAT_08001160] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08001160) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001160) = &stack0x00000008 + DAT_08001160;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001160,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001168

void FUN_08001168(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080011b4;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080011b4);
  iVar1 = (int)&uStack_4 + DAT_080011b4;
  *(undefined4 *)(&stack0x00000004 + DAT_080011b4) = DAT_080011b8;
  (&stack0x00000008)[DAT_080011b4] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_080011b4) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080011b4) = &stack0x00000008 + DAT_080011b4;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080011b4,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080011bc

void FUN_080011bc(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080011fc;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080011fc);
  iVar1 = (int)&uStack_4 + DAT_080011fc;
  *(undefined4 *)(&stack0x00000004 + DAT_080011fc) = DAT_08001200;
  (&stack0x00000008)[DAT_080011fc] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080011fc) = &stack0x00000008 + DAT_080011fc;
  *(undefined4 *)(&stack0x00000000 + DAT_080011fc) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080011fc,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001204

void FUN_08001204(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001244;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001244);
  iVar1 = (int)&uStack_4 + DAT_08001244;
  *(undefined4 *)(&stack0x00000004 + DAT_08001244) = DAT_08001248;
  (&stack0x00000008)[DAT_08001244] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001244) = &stack0x00000008 + DAT_08001244;
  *(undefined4 *)(&stack0x00000000 + DAT_08001244) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001244,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800124c

void FUN_0800124c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800128c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800128c);
  iVar1 = (int)&uStack_4 + DAT_0800128c;
  *(undefined4 *)(&stack0x00000004 + DAT_0800128c) = DAT_08001290;
  (&stack0x00000008)[DAT_0800128c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800128c) = &stack0x00000008 + DAT_0800128c;
  *(undefined4 *)(&stack0x00000000 + DAT_0800128c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800128c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001294

void FUN_08001294(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080012d4;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080012d4);
  iVar1 = (int)&uStack_4 + DAT_080012d4;
  *(undefined4 *)(&stack0x00000004 + DAT_080012d4) = DAT_080012d8;
  (&stack0x00000008)[DAT_080012d4] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080012d4) = &stack0x00000008 + DAT_080012d4;
  *(undefined4 *)(&stack0x00000000 + DAT_080012d4) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080012d4,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080012dc

void FUN_080012dc(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800131c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800131c);
  iVar1 = (int)&uStack_4 + DAT_0800131c;
  *(undefined4 *)(&stack0x00000004 + DAT_0800131c) = DAT_08001320;
  (&stack0x00000008)[DAT_0800131c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800131c) = &stack0x00000008 + DAT_0800131c;
  *(undefined4 *)(&stack0x00000000 + DAT_0800131c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800131c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001324

void FUN_08001324(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001364;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001364);
  iVar1 = (int)&uStack_4 + DAT_08001364;
  *(undefined4 *)(&stack0x00000004 + DAT_08001364) = DAT_08001368;
  (&stack0x00000008)[DAT_08001364] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001364) = &stack0x00000008 + DAT_08001364;
  *(undefined4 *)(&stack0x00000000 + DAT_08001364) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001364,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800136c

void FUN_0800136c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080013ac;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080013ac);
  iVar1 = (int)&uStack_4 + DAT_080013ac;
  *(undefined4 *)(&stack0x00000004 + DAT_080013ac) = DAT_080013b0;
  (&stack0x00000008)[DAT_080013ac] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080013ac) = &stack0x00000008 + DAT_080013ac;
  *(undefined4 *)(&stack0x00000000 + DAT_080013ac) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080013ac,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080013b4

void FUN_080013b4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001400;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001400);
  iVar1 = (int)&uStack_4 + DAT_08001400;
  *(undefined4 *)(&stack0x00000004 + DAT_08001400) = DAT_08001404;
  (&stack0x00000008)[DAT_08001400] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08001400) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001400) = &stack0x00000008 + DAT_08001400;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001400,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001408

/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined4 FUN_08001408(void)

{
  byte bVar1;
  undefined2 uVar2;
  uint uVar3;
  uint uVar4;
  undefined4 uVar5;
  uint *puVar6;
  byte *pbVar7;
  int iVar8;
  uint uVar9;
  byte *pbVar10;
  byte *pbVar11;
  byte *pbVar12;
  byte *pbVar13;
  byte *pbVar14;
  byte *pbVar15;
  int iVar16;
  byte *pbVar17;
  byte *unaff_r10;
  undefined4 in_lr;
  uint local_6c;
  byte *local_68;
  uint local_64;
  uint *local_5c;
  int local_58;
  int local_54;
  byte *local_4c;
  byte *local_48;
  uint local_44;
  byte *local_40;
  uint local_3c;
  uint uStack_38;
  uint uStack_34;
  uint local_30;
  uint uStack_2c;
  
  pbVar17 = DAT_08001764;
  pbVar10 = *(byte **)(DAT_08001764 + 0x1a4);
  local_64 = (uint)DAT_08001764[0x1ba];
  local_6c = (uint)DAT_08001764[0x1b7];
  bVar1 = DAT_08001764[0x1b8];
  local_68 = (byte *)(uint)DAT_08001764[0x1b9];
  uVar4 = 0;
  if (DAT_08001764[0x1b6] != 0) {
    uVar4 = FUN_08011534();
    local_6c = local_6c & (uVar4 == 0) - 1;
  }
  uVar3 = 0;
  if (bVar1 != 0) {
    uVar3 = FUN_080115b8();
    local_68 = (byte *)((uint)local_68 & (uVar3 == 0) - 1);
  }
  if (pbVar10 == (byte *)0x0) {
    FUN_08011a5c();
    iVar16 = *(int *)(pbVar17 + 0x194);
joined_r0x08001882:
    pbVar7 = (byte *)0x0;
    if (iVar16 < 1) {
      pbVar10 = (byte *)0x0;
      pbVar17[0x194] = 0;
      pbVar17[0x195] = 0;
      pbVar17[0x196] = 0;
      pbVar17[0x197] = 0;
      if (uVar4 != 0) {
        uVar5 = FUN_08013de4();
        *(undefined4 *)(pbVar17 + 0x19c) = uVar5;
      }
      goto LAB_080014ec;
    }
LAB_0800147e:
    pbVar13 = pbVar17 + 0x1aa;
    pbVar15 = pbVar13 + iVar16;
    pbVar14 = pbVar17;
    do {
      switch(*pbVar13) {
      case 0:
        FUN_08011684(*pbVar14);
        break;
      case 1:
        FUN_08011554(*(undefined4 *)pbVar14,pbVar14[8]);
        FUN_08013d5c((int)((*(int *)(pbVar14 + 4) >> 0x1f & 3U) + *(int *)(pbVar14 + 4)) >> 2);
        FUN_08013df0(0x400);
        FUN_08013fa8(0x400);
        local_6c = 0;
        uVar4 = 1;
        break;
      case 2:
        FUN_08011570();
        uVar4 = 0;
        local_6c = 0;
        break;
      case 3:
        if (uVar4 != 0) {
          FUN_08011588();
          local_6c = uVar4;
        }
        break;
      case 4:
        if (uVar4 != 0) {
          FUN_080115a0();
          local_6c = 0;
        }
        break;
      case 5:
        if (uVar4 != 0) {
          FUN_08014340(*(undefined4 *)pbVar14,0);
LAB_080017ee:
          uVar4 = 1;
        }
        break;
      case 6:
        if (uVar4 != 0) {
          FUN_08013d5c((int)((*(int *)pbVar14 >> 0x1f & 3U) + *(int *)pbVar14) >> 2);
        }
        break;
      case 7:
        if (uVar4 != 0) {
          FUN_08013df0((int)((*(int *)pbVar14 >> 0x1f & 3U) + *(int *)pbVar14) >> 2);
          goto LAB_080017ee;
        }
        break;
      case 8:
        if (uVar4 != 0) {
          FUN_08013fa8((int)((*(int *)pbVar14 >> 0x1f & 3U) + *(int *)pbVar14) >> 2);
          goto LAB_080017ee;
        }
        break;
      case 9:
        FUN_080115d8(*(undefined4 *)pbVar14);
        FUN_08013d70((int)((*(int *)(pbVar14 + 4) >> 0x1f & 3U) + *(int *)(pbVar14 + 4)) >> 2);
        local_68 = (byte *)0x0;
        uVar3 = 1;
        break;
      case 10:
        FUN_080115f4();
        uVar3 = 0;
        local_68 = (byte *)0x0;
        break;
      case 0xb:
        if (uVar3 != 0) {
          FUN_0801160c();
          local_68 = (byte *)uVar3;
        }
        break;
      case 0xc:
        if (uVar3 != 0) {
          FUN_08011624();
          local_68 = (byte *)0x0;
        }
        break;
      case 0xd:
        if (uVar3 != 0) {
          FUN_08013d70((int)((*(int *)pbVar14 >> 0x1f & 3U) + *(int *)pbVar14) >> 2);
        }
        break;
      case 0xe:
        FUN_08011e08(*(undefined4 *)pbVar14,pbVar14[8],*(undefined4 *)(pbVar14 + 4),pbVar14[9]);
        local_64 = 0;
        pbVar7 = pbVar10;
        break;
      case 0xf:
        FUN_08011ce8();
        local_64 = 0;
        pbVar7 = (byte *)0x0;
        break;
      case 0x10:
        if (pbVar7 != (byte *)0x0) {
          FUN_08011d0c();
          local_64 = 1;
        }
        break;
      case 0x11:
        if (pbVar7 != (byte *)0x0) {
          FUN_08011d30();
          local_64 = 0;
        }
        break;
      case 0x12:
        if (pbVar7 != (byte *)0x0) {
          FUN_08011e8c(*(undefined4 *)pbVar14,*(undefined4 *)(pbVar14 + 4));
        }
        break;
      case 0x13:
        if (pbVar7 != (byte *)0x0) {
          FUN_08011ed8(*(undefined4 *)pbVar14,*(undefined4 *)(pbVar14 + 4));
        }
        break;
      case 0x14:
        *DAT_0800176c = (*DAT_0800176c & 0xfffc) + (ushort)*pbVar14;
        break;
      case 0x15:
        local_58 = FUN_08000f64(*(undefined2 *)(pbVar14 + 6));
        if (local_58 != 0) {
          FUN_08011900(&local_3c,(int)*(short *)(pbVar14 + 4),*(undefined4 *)pbVar14);
LAB_0800168c:
          local_5c = &local_3c;
          thunk_FUN_080169e0(local_58 + 0xc,local_5c,3);
        }
        break;
      case 0x16:
        local_58 = FUN_08000f64(*(undefined2 *)(pbVar14 + 6));
        if (local_58 != 0) {
          FUN_08011944(&local_3c,(int)*(short *)(pbVar14 + 4),*(undefined4 *)pbVar14,
                       *(undefined4 *)(pbVar14 + 0xc),*(undefined4 *)(pbVar14 + 8),
                       *(undefined4 *)(pbVar14 + 0x10));
          goto LAB_0800168c;
        }
        break;
      case 0x17:
        iVar16 = FUN_08000f64(*(undefined2 *)pbVar14);
        if ((iVar16 != 0) && (*(char *)(iVar16 + 0xe) != '\0')) {
          FUN_08011b88(*(undefined2 *)(iVar16 + 0xc));
        }
        break;
      case 0x18:
        iVar16 = FUN_08000f64(*(undefined2 *)pbVar14);
        if ((iVar16 != 0) && (*(char *)(iVar16 + 0xe) != '\0')) {
          FUN_08011ba8(*(undefined2 *)(iVar16 + 0xc));
        }
        break;
      case 0x19:
        iVar16 = FUN_08000f64(*(undefined2 *)(pbVar14 + 8));
        if ((iVar16 != 0) && (*(char *)(iVar16 + 0xe) != '\0')) {
          FUN_08011744(*(undefined2 *)(iVar16 + 0xc),*(undefined4 *)pbVar14,
                       *(undefined4 *)(pbVar14 + 4));
        }
        break;
      case 0x1a:
        iVar16 = FUN_08000f64(*(undefined2 *)(pbVar14 + 4));
        if ((iVar16 != 0) && (*(char *)(iVar16 + 0xe) != '\0')) {
          uVar2 = *(undefined2 *)(iVar16 + 0xc);
          iVar8 = *(int *)pbVar14;
          iVar16 = FUN_08013694();
          if (iVar16 != 0) {
            iVar8 = iVar8 + 0x1000;
            if (iVar8 < 0x2000) {
              uVar9 = ((iVar8 >> 0x1f & 0x1fU) + iVar8) * 0x80000 >> 0x18;
            }
            else {
              uVar9 = 0xff;
            }
            FUN_08013660(uVar2,uVar9);
          }
        }
        break;
      case 0x1b:
        FUN_080119fc();
        break;
      case 0x1c:
        FUN_0801364c((int)((*(int *)pbVar14 >> 0x1f & 3U) + *(int *)pbVar14) >> 2);
      }
      pbVar13 = pbVar13 + 1;
      pbVar14 = pbVar14 + 0x14;
    } while (pbVar13 != pbVar15);
    pbVar17[0x194] = 0;
    pbVar17[0x195] = 0;
    pbVar17[0x196] = 0;
    pbVar17[0x197] = 0;
    if (uVar4 != 0) {
      uVar5 = FUN_08013de4();
      *(undefined4 *)(pbVar17 + 0x19c) = uVar5;
    }
    pbVar10 = pbVar7;
    unaff_r10 = pbVar17;
    if (pbVar7 == (byte *)0x0) goto LAB_080014ec;
  }
  else {
    iVar16 = FUN_08011cc0();
    if (iVar16 == 0) {
      FUN_08011a5c();
      iVar16 = *(int *)(pbVar17 + 0x194);
      local_64 = 0;
      goto joined_r0x08001882;
    }
    FUN_08011a5c();
    iVar16 = *(int *)(pbVar17 + 0x194);
    pbVar7 = pbVar10;
    if (0 < iVar16) goto LAB_0800147e;
    pbVar17[0x194] = 0;
    pbVar17[0x195] = 0;
    pbVar17[0x196] = 0;
    pbVar17[0x197] = 0;
    if (uVar4 != 0) {
      uVar5 = FUN_08013de4();
      *(undefined4 *)(pbVar17 + 0x19c) = uVar5;
    }
  }
  FUN_08011d54(&local_48,&local_44);
  local_40 = local_48;
  local_3c = local_44;
  if ((byte *)0x3ffffff < local_48) {
                    /* WARNING: Subroutine does not return */
    FUN_080010c0(DAT_08001b84,DAT_08001b80,DAT_08001b7c,0x2d,DAT_08001b78,&local_40);
  }
  if (0x3f < local_44) {
                    /* WARNING: Subroutine does not return */
    FUN_08001114(DAT_08001b8c,DAT_08001b80,DAT_08001b7c,0x2e,DAT_08001b88,&local_3c);
  }
  *(uint *)(pbVar17 + 0x184) = local_44 << 0x1a | (uint)local_48 & 0x3ffffff;
LAB_080014ec:
  pbVar17[0x1b6] = (byte)uVar4;
  pbVar17[0x1b7] = (byte)local_6c;
  pbVar17[0x1b8] = (byte)uVar3;
  pbVar17[0x1b9] = (byte)local_68;
  *(byte **)(pbVar17 + 0x1a4) = pbVar10;
  pbVar17[0x1ba] = (byte)local_64;
  pbVar7 = *(byte **)(pbVar17 + 0xc0);
  pbVar14 = (byte *)(*(int *)(pbVar17 + 0xbc) + 1);
  if (pbVar14 != pbVar7) {
    do {
      iVar16 = *(int *)(pbVar17 + 0xb4) + (int)pbVar7 * 0x14;
      if ((*(char *)(iVar16 + 0x12) == '\0') ||
         (iVar16 = FUN_08013694(*(undefined2 *)(iVar16 + 0x10)), iVar16 == 0)) {
        uVar4 = *(uint *)(pbVar17 + 0xb8);
        local_40 = pbVar7;
        if (pbVar7[uVar4] == 0) {
          pbVar13 = (byte *)FUN_080013b4(DAT_08001b6c,DAT_08001b68,DAT_08001b74,0x3dc,DAT_08001b70,
                                         &local_40);
          uVar4 = local_64;
          pbVar7 = pbVar10;
          pbVar15 = local_4c;
          pbVar14 = unaff_r10;
        }
        else {
          iVar16 = *(int *)(pbVar17 + 0xb4);
          pbVar7[uVar4] = 0;
          local_5c = (uint *)(*(int *)(pbVar17 + 200) + -1);
          *(uint **)(pbVar17 + 200) = local_5c;
          pbVar13 = *(byte **)(pbVar17 + 0xbc);
          if (local_5c == (uint *)0x0) {
            pbVar15 = pbVar13 + 1;
            *(byte **)(pbVar17 + 0xc0) = pbVar15;
            pbVar17[0xc4] = 0;
            pbVar17[0xc5] = 0;
            pbVar17[0xc6] = 0;
            pbVar17[199] = 0;
            goto LAB_08001582;
          }
          pbVar15 = *(byte **)(pbVar17 + 0xc0);
          if (pbVar7 == pbVar15) {
            bVar1 = pbVar7[uVar4];
            while (bVar1 == 0) {
              pbVar15 = pbVar15 + 1;
              bVar1 = pbVar15[uVar4];
            }
            *(byte **)(pbVar17 + 0xc0) = pbVar15;
            pbVar15 = *(byte **)(pbVar17 + 0xc4);
          }
          else {
            pbVar15 = *(byte **)(pbVar17 + 0xc4);
          }
          if (pbVar7 == pbVar15) {
            bVar1 = pbVar7[uVar4];
            while (bVar1 == 0) {
              pbVar15 = pbVar15 + -1;
              bVar1 = pbVar15[uVar4];
            }
            *(byte **)(pbVar17 + 0xc4) = pbVar15;
          }
          local_68 = (byte *)((uint)(pbVar7 + 1) & (uint)pbVar13);
          pbVar15 = pbVar7;
          unaff_r10 = local_68;
          if (local_68[uVar4] != 0) {
            iVar8 = 0;
            pbVar10 = local_68;
            do {
              pbVar10 = (byte *)((uint)(pbVar10 + 1) & (uint)pbVar13);
              iVar8 = iVar8 + 1;
            } while (pbVar10[uVar4] != 0);
            local_54 = 0;
            pbVar10 = pbVar13;
LAB_080018f2:
            puVar6 = (uint *)(iVar16 + (int)local_68 * 0x14);
            local_3c = *puVar6;
            uStack_38 = puVar6[1];
            uStack_34 = puVar6[2];
            local_30 = puVar6[3];
            uStack_2c = puVar6[4];
            pbVar11 = (byte *)*puVar6;
            local_68[uVar4] = 0;
            *(int *)(pbVar17 + 200) = (int)local_5c + -1;
            uVar5 = 0;
            if ((int)local_5c + -1 == 0) goto LAB_0800197c;
            pbVar13 = *(byte **)(pbVar17 + 0xc0);
            if (local_68 == pbVar13) {
              bVar1 = local_68[uVar4];
              while (bVar1 == 0) {
                pbVar13 = pbVar13 + 1;
                bVar1 = pbVar13[uVar4];
              }
              *(byte **)(pbVar17 + 0xc0) = pbVar13;
            }
            pbVar12 = *(byte **)(pbVar17 + 0xc4);
            pbVar13 = pbVar10;
            if (local_68 == pbVar12) {
              bVar1 = local_68[uVar4];
              while (bVar1 == 0) {
                pbVar12 = pbVar12 + -1;
                bVar1 = pbVar12[uVar4];
              }
              *(byte **)(pbVar17 + 0xc4) = pbVar12;
            }
            do {
              uVar3 = (uint)pbVar11 & (uint)pbVar13;
              do {
                puVar6 = (uint *)(iVar16 + uVar3 * 0x14);
                if (*(char *)(uVar4 + uVar3) == '\0') {
                  *puVar6 = local_3c;
                  puVar6[1] = uStack_38;
                  puVar6[2] = uStack_34;
                  puVar6[3] = local_30;
                  puVar6[4] = uStack_2c;
                  *(undefined1 *)(uVar4 + uVar3) = 1;
                  if ((int)uVar3 < *(int *)(pbVar17 + 0xc0)) {
                    *(uint *)(pbVar17 + 0xc0) = uVar3;
                    uVar9 = *(uint *)(pbVar17 + 0xc4);
                  }
                  else {
                    *(int *)(pbVar17 + 0xc0) = *(int *)(pbVar17 + 0xc0);
                    uVar9 = *(uint *)(pbVar17 + 0xc4);
                  }
                  if ((int)uVar9 < (int)uVar3) {
                    uVar9 = uVar3;
                  }
                  *(uint *)(pbVar17 + 0xc4) = uVar9;
                  *(uint **)(pbVar17 + 200) = local_5c;
LAB_08001a66:
                  local_54 = local_54 + 1;
                  pbVar10 = pbVar7;
                  unaff_r10 = pbVar14;
                  local_64 = uVar4;
                  local_4c = pbVar7;
                  if (iVar8 == local_54) goto LAB_08001abc;
                  local_5c = *(uint **)(pbVar17 + 200);
                  local_68 = (byte *)((uint)(local_68 + 1) & (uint)pbVar13);
                  pbVar10 = pbVar13;
                  goto LAB_080018f2;
                }
                if (pbVar11 == (byte *)*puVar6) goto LAB_08001a66;
                uVar3 = uVar3 + 1 & (uint)pbVar13;
              } while (((uint)pbVar11 & (uint)pbVar13) != uVar3);
              uVar5 = DAT_08001b64;
              pbVar11 = pbVar17;
              pbVar10 = (byte *)FUN_080012dc(DAT_08001b6c,DAT_08001b68,DAT_08001b64,0x314,
                                             DAT_08001b60);
              pbVar17 = pbVar13;
LAB_0800197c:
              *(byte **)(pbVar17 + 0xc0) = pbVar10 + 1;
              *(undefined4 *)(pbVar17 + 0xc4) = uVar5;
              pbVar13 = pbVar10;
            } while( true );
          }
        }
LAB_08001abc:
        while ((int)pbVar7 <= *(int *)(pbVar17 + 0xc4)) {
          if (pbVar15[uVar4] != 0) goto LAB_08001582;
          pbVar15 = pbVar15 + 1;
          pbVar7 = pbVar15;
        }
        pbVar15 = pbVar13 + 1;
      }
      else {
        iVar16 = *(int *)(pbVar17 + 0xc4);
        pbVar15 = pbVar7 + 1;
        if ((int)pbVar15 <= iVar16) {
          do {
            if (pbVar15[*(int *)(pbVar17 + 0xb8)] != 0) {
              if ((int)pbVar15 <= iVar16) goto LAB_08001582;
              break;
            }
            pbVar15 = pbVar15 + 1;
          } while ((int)pbVar15 <= iVar16);
        }
        pbVar15 = (byte *)(*(int *)(pbVar17 + 0xbc) + 1);
      }
LAB_08001582:
      pbVar7 = pbVar15;
    } while (pbVar14 != pbVar15);
  }
  FUN_080114c8(pbVar17[0x1bc]);
  return in_lr;
}


// Function: FUN_08001b90

void FUN_08001b90(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001bd0;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001bd0);
  iVar1 = (int)&uStack_4 + DAT_08001bd0;
  *(undefined4 *)(&stack0x00000004 + DAT_08001bd0) = DAT_08001bd4;
  (&stack0x00000008)[DAT_08001bd0] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001bd0) = &stack0x00000008 + DAT_08001bd0;
  *(undefined4 *)(&stack0x00000000 + DAT_08001bd0) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001bd0,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001bd8

undefined4 FUN_08001bd8(int *param_1,undefined4 *param_2)

{
  bool bVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  uint uVar4;
  undefined4 *puVar5;
  undefined4 *puVar6;
  int iVar7;
  undefined4 *puVar8;
  undefined4 in_lr;
  
  if (param_2 == (undefined4 *)0x0) {
    return in_lr;
  }
  *(byte *)((int)param_2 + -1) = *(byte *)((int)param_2 + -1) & 0x7f;
  *param_2 = 0;
  param_2[1] = 0;
  uVar4 = (int)(param_2[-1] << 1) >> 1;
  param_1[3] = param_1[3] + uVar4;
  puVar3 = (undefined4 *)param_2[-2];
  if ((puVar3 == (undefined4 *)0x0) || (*(char *)((int)puVar3 + 7) < '\0')) {
    bVar1 = false;
    puVar3 = param_2 + -2;
  }
  else {
    uVar4 = (int)((((int)(puVar3[1] << 1) >> 1) + uVar4) * 2) >> 1;
    bVar1 = true;
    puVar3[1] = puVar3[1] & 0x80000000 | uVar4 & 0x7fffffff;
  }
  puVar2 = (undefined4 *)((int)puVar3 + uVar4);
  puVar8 = (undefined4 *)(*param_1 + param_1[2]);
  if (puVar8 != puVar2) {
    if (-1 < *(char *)((int)puVar2 + 7)) {
      puVar6 = (undefined4 *)puVar2[2];
      if (puVar6 != (undefined4 *)0x0) {
        if (puVar3 == puVar6) {
          puVar3[3] = puVar2[3];
        }
        else {
          puVar6[3] = puVar3;
          puVar3[2] = puVar6;
        }
      }
      iVar7 = puVar2[3];
      if (iVar7 != 0) {
        *(undefined4 **)(iVar7 + 8) = puVar3;
        puVar3[3] = iVar7;
      }
      puVar6 = (undefined4 *)param_1[1];
      if (puVar6 != puVar2) {
        uVar4 = (int)((puVar2[1] + uVar4) * 2) >> 1;
        puVar2 = (undefined4 *)((int)puVar3 + uVar4);
        puVar3[1] = puVar3[1] & 0x80000000 | uVar4 & 0x7fffffff;
        if (puVar8 != puVar2) {
          *puVar2 = puVar3;
        }
        if (puVar6 == (undefined4 *)0x0) goto LAB_08001c5c;
        goto LAB_08001c8a;
      }
      uVar4 = (int)((puVar2[1] + uVar4) * 2) >> 1;
      puVar2 = (undefined4 *)((int)puVar3 + uVar4);
      puVar3[1] = puVar3[1] & 0x80000000 | uVar4 & 0x7fffffff;
      if (puVar2 != puVar8) {
        *puVar2 = puVar3;
        param_1[1] = (int)puVar3;
        return in_lr;
      }
      goto LAB_08001c5c;
    }
    *puVar2 = puVar3;
  }
  puVar6 = (undefined4 *)param_1[1];
  if (puVar6 != (undefined4 *)0x0) {
    puVar2 = puVar6;
    puVar8 = (undefined4 *)0x0;
    if (!bVar1) {
      do {
        puVar5 = puVar2;
        if (puVar3 <= puVar5) {
          puVar5[2] = puVar3;
          puVar3[3] = puVar5;
          if (puVar8 == (undefined4 *)0x0) goto LAB_08001c8a;
          break;
        }
        puVar2 = (undefined4 *)puVar5[3];
        puVar8 = puVar5;
      } while ((undefined4 *)puVar5[3] != (undefined4 *)0x0);
      puVar8[3] = puVar3;
      puVar3[2] = puVar8;
    }
LAB_08001c8a:
    if (puVar6 <= puVar3) {
      return in_lr;
    }
    param_1[1] = (int)puVar3;
    return in_lr;
  }
LAB_08001c5c:
  param_1[1] = (int)puVar3;
  return in_lr;
}


// Function: FUN_08001ce8

void FUN_08001ce8(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001d28;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001d28);
  iVar1 = (int)&uStack_4 + DAT_08001d28;
  *(undefined4 *)(&stack0x00000004 + DAT_08001d28) = DAT_08001d2c;
  (&stack0x00000008)[DAT_08001d28] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001d28) = &stack0x00000008 + DAT_08001d28;
  *(undefined4 *)(&stack0x00000000 + DAT_08001d28) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001d28,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001d30

void FUN_08001d30(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001d7c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001d7c);
  iVar1 = (int)&uStack_4 + DAT_08001d7c;
  *(undefined4 *)(&stack0x00000004 + DAT_08001d7c) = DAT_08001d80;
  (&stack0x00000008)[DAT_08001d7c] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08001d7c) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001d7c) = &stack0x00000008 + DAT_08001d7c;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001d7c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001d84

void FUN_08001d84(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001dd0;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001dd0);
  iVar1 = (int)&uStack_4 + DAT_08001dd0;
  *(undefined4 *)(&stack0x00000004 + DAT_08001dd0) = DAT_08001dd4;
  (&stack0x00000008)[DAT_08001dd0] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08001dd0) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001dd0) = &stack0x00000008 + DAT_08001dd0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001dd0,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001dd8

void FUN_08001dd8(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08001e18;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08001e18);
  iVar1 = (int)&uStack_4 + DAT_08001e18;
  *(undefined4 *)(&stack0x00000004 + DAT_08001e18) = DAT_08001e1c;
  (&stack0x00000008)[DAT_08001e18] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08001e18) = &stack0x00000008 + DAT_08001e18;
  *(undefined4 *)(&stack0x00000000 + DAT_08001e18) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08001e18,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08001e20

undefined4 FUN_08001e20(uint *param_1,uint *param_2,uint param_3)

{
  uint uVar1;
  undefined4 in_lr;
  uint local_c;
  
  uVar1 = param_3 & DAT_08001ed0;
  local_c = param_3;
  if ((param_3 & DAT_08001ed0) != 0) {
                    /* WARNING: Subroutine does not return */
    FUN_08001d30(DAT_08001ee0,DAT_08001edc,DAT_08001ed8,300,DAT_08001ed4,&local_c);
  }
  if (param_1[3] == param_1[2]) {
    if ((int)param_3 < 0x10) {
      *param_1 = uVar1;
      param_1[1] = uVar1;
      param_1[2] = uVar1;
      param_1[3] = uVar1;
    }
    else {
      if (param_2 == (uint *)0x0) goto LAB_08001eaa;
      uVar1 = (uint)param_2 & 7;
      if (((uint)param_2 & 7) == 0) {
        *param_2 = uVar1;
        param_2[1] = param_3 & 0x7fffffff;
        param_2[2] = uVar1;
        param_2[3] = uVar1;
        *param_1 = (uint)param_2;
        param_1[1] = (uint)param_2;
        param_1[2] = param_3;
        param_1[3] = param_3;
      }
      else {
        if (((uint)param_2 & 3) != 0) {
                    /* WARNING: Subroutine does not return */
          FUN_08001324(DAT_08001ee8,DAT_08001edc,DAT_08001ed8,0x13c,DAT_08001ef0);
        }
        FUN_08001e20(param_1,param_2 + 1,param_3 - 4);
      }
    }
    return in_lr;
  }
  FUN_08001ce8(DAT_08001ee8,DAT_08001edc,DAT_08001ed8,0x12d,DAT_08001ee4);
LAB_08001eaa:
                    /* WARNING: Subroutine does not return */
  FUN_08001dd8(DAT_08001ee8,DAT_08001edc,DAT_08001ed8,0x131,DAT_08001eec);
}


// Function: FUN_08001ef4

undefined4 FUN_08001ef4(short *param_1,uint param_2,int param_3,short *param_4)

{
  uint uVar1;
  undefined4 in_lr;
  
  if ((int)(param_2 << 0x1f) < 0) {
    *param_4 = (short)param_3 + *param_1;
    param_1 = param_1 + 1;
    param_4 = param_4 + 1;
    param_2 = param_2 - 1;
  }
  if ((((uint)param_1 | (uint)param_4) & 3) == 0) {
    uVar1 = param_2 >> 4;
    if (uVar1 != 0) {
      thunk_FUN_080169f8(param_1,uVar1,param_3 * 0x10001,param_4);
      param_1 = param_1 + uVar1 * 0x10;
      param_4 = param_4 + uVar1 * 0x10;
      param_2 = param_2 + uVar1 * -0x10;
    }
    if (param_2 >> 1 != 0) {
      thunk_FUN_080168f4(param_1,param_2 >> 1,param_3 * 0x10001,param_4);
    }
  }
  else if (param_2 != 0) {
    thunk_FUN_080168b8(param_1,param_2,param_3,param_4);
  }
  return in_lr;
}


// Function: FUN_08001f68

undefined4
FUN_08001f68(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined2 *param_4)

{
  undefined4 in_lr;
  
  FUN_08010f74();
  FUN_08010ec8(param_1,param_3);
  FUN_08010f74(param_1,*param_4);
  return in_lr;
}


// Function: FUN_08001f8c

undefined4
FUN_08001f8c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 *param_4)

{
  undefined4 in_lr;
  
  FUN_08010f74();
  FUN_08010ec8(param_1,param_3);
  FUN_08010f74(param_1,*param_4);
  return in_lr;
}


// Function: FUN_08001fb0

undefined1 FUN_08001fb0(char *param_1)

{
  return *(undefined1 *)(DAT_08001fc4 + *param_1 * 0x18 + 0x12);
}


// Function: FUN_08001fc8

void FUN_08001fc8(uint *param_1,char *param_2)

{
  ushort uVar1;
  int iVar2;
  
  iVar2 = DAT_08001fe4 + *param_2 * 0x18;
  uVar1 = *(ushort *)(iVar2 + 0x10);
  *param_1 = (uint)*(ushort *)(iVar2 + 0xe);
  param_1[1] = (uint)uVar1;
  return;
}


// Function: FUN_08001fe8

byte FUN_08001fe8(char *param_1)

{
  return *(byte *)(*param_1 * 0x18 + DAT_08001ffc + 5) >> 7;
}


// Function: FUN_08002000

int FUN_08002000(char *param_1)

{
  return (int)(uint)*(byte *)(DAT_08002014 + *param_1 * 0x18 + 0x12) >> 3;
}


// Function: FUN_08002018

undefined1 FUN_08002018(char *param_1)

{
  return *(undefined1 *)(DAT_0800202c + *param_1 * 0x18 + 0x12);
}


// Function: FUN_08002030

void FUN_08002030(uint *param_1,char *param_2)

{
  ushort uVar1;
  int iVar2;
  
  iVar2 = DAT_0800204c + *param_2 * 0x18;
  uVar1 = *(ushort *)(iVar2 + 0x10);
  *param_1 = (uint)*(ushort *)(iVar2 + 0xe);
  param_1[1] = (uint)uVar1;
  return;
}


// Function: FUN_08002050

int FUN_08002050(char *param_1)

{
  return (int)(uint)*(byte *)(DAT_08002064 + *param_1 * 0x18 + 0x12) >> 3;
}


// Function: FUN_08002068

undefined4 FUN_08002068(void)

{
  byte bVar1;
  char cVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  int iVar13;
  uint uVar14;
  undefined4 uVar15;
  undefined4 in_lr;
  int local_158;
  uint local_150;
  undefined1 auStack_13c [8];
  byte *local_134;
  uint local_130;
  undefined4 local_12c;
  byte local_128 [260];
  
  local_134 = local_128;
  local_128[0] = 0;
  local_12c = 0xff;
  local_130 = 0;
  FUN_08010ec0(auStack_13c,&local_134);
  iVar5 = DAT_08002428;
  iVar13 = *(int *)(DAT_08002428 + 0x1a8);
  FUN_08010ec8(auStack_13c,DAT_0800242c);
  FUN_08010f74(auStack_13c,0x10 - iVar13);
  FUN_0801135c(&local_134);
  local_134 = local_128;
  local_128[0] = 0;
  local_12c = 0xff;
  local_130 = 0;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_0801127c(auStack_13c,0x5b);
  FUN_0801135c(&local_134);
  uVar11 = DAT_08002444;
  uVar10 = DAT_08002440;
  uVar9 = DAT_0800243c;
  uVar8 = DAT_08002438;
  uVar7 = DAT_08002434;
  uVar6 = DAT_08002430;
  bVar1 = *(byte *)(iVar5 + 0x14);
  do {
    while( true ) {
      uVar4 = (uint)bVar1;
      if (uVar4 == 0x11) {
        local_134 = local_128;
        local_128[0] = 0;
        local_130 = 0;
        local_12c = 0xff;
        FUN_08010ec0(auStack_13c,&local_134);
        FUN_0801127c(auStack_13c,0x5d);
        FUN_0801135c(&local_134);
        local_134 = local_128;
        local_128[0] = 0;
        local_130 = 0;
        local_12c = 0xff;
        FUN_08010ec0(auStack_13c,&local_134);
        FUN_08010ec8(auStack_13c,DAT_08002468);
        FUN_08010f74(auStack_13c,*(undefined4 *)(iVar5 + 0x1d0));
        FUN_0801135c(&local_134);
        local_134 = local_128;
        local_128[0] = 0;
        local_130 = 0;
        local_12c = 0xff;
        FUN_08010ec0(auStack_13c,&local_134);
        FUN_08010ec8(auStack_13c,DAT_0800246c);
        FUN_08010f74(auStack_13c,*(undefined4 *)(iVar5 + 0x1d4));
        FUN_0801135c(&local_134);
        return in_lr;
      }
      iVar13 = iVar5 + uVar4 * 0x18;
      bVar1 = *(byte *)(iVar13 + 0x15);
      local_130 = bVar1 & 3;
      if ((bVar1 & 3) != 0) break;
      local_134 = local_128;
      local_12c = 0xff;
      local_128[0] = (byte)local_130;
      FUN_08010ec0(auStack_13c,&local_134);
      FUN_08010ec8(auStack_13c,uVar6);
      FUN_08010ec8(auStack_13c,DAT_08002470);
      FUN_08010ec8(auStack_13c,uVar7);
      FUN_08010f74(auStack_13c,*(undefined1 *)(iVar13 + 0x12));
      FUN_08010ec8(auStack_13c,uVar8);
      FUN_08010f74(auStack_13c,*(undefined1 *)(iVar13 + 0x13));
      FUN_0801135c(&local_134);
LAB_080021b6:
      bVar1 = *(byte *)(iVar5 + uVar4 * 0x18 + 0x14);
    }
    uVar14 = (uint)bVar1 * 0x2000000;
    local_130 = uVar14 >> 0x1f;
    if ((int)uVar14 < 0) {
      local_134 = local_128;
      local_12c = 0xff;
      local_128[0] = 0;
      local_130 = 0;
      FUN_08010ec0(auStack_13c,&local_134);
      if ((*(byte *)(iVar13 + 0x15) & 3) == 1) {
        local_150 = DAT_08002480;
      }
      else {
        local_150 = DAT_08002448;
      }
      if ((int)((uint)*(byte *)(iVar5 + uVar4 * 0x18 + 0x16) << 0x1f) < 0) {
        local_158 = DAT_0800244c;
      }
      else {
        local_158 = DAT_08002474;
      }
      iVar13 = iVar5 + uVar4 * 0x18;
      uVar3 = *(ushort *)(iVar13 + 0xe);
      FUN_08010ec8(auStack_13c,uVar6);
      FUN_08010ec8(auStack_13c,local_150);
      FUN_08010ec8(auStack_13c,local_158);
      FUN_08010ec8(auStack_13c,uVar7);
      FUN_08010f74(auStack_13c,*(undefined1 *)(iVar13 + 0x12));
      FUN_08010ec8(auStack_13c,uVar8);
      FUN_08010f74(auStack_13c,*(undefined1 *)(iVar13 + 0x13));
      FUN_08010ec8(auStack_13c,DAT_0800243c);
      FUN_08011190(auStack_13c,*(undefined4 *)(iVar5 + uVar4 * 0x18));
      FUN_08010ec8(auStack_13c,DAT_08002440);
      FUN_080110e0(auStack_13c,*(undefined4 *)(iVar13 + 4));
      FUN_08010ec8(auStack_13c,DAT_08002450);
      FUN_08010f74(auStack_13c,(int)(uint)uVar3 >> 4);
      FUN_0801135c(&local_134);
      goto LAB_080021b6;
    }
    local_134 = local_128;
    local_12c = 0xff;
    local_128[0] = (byte)(uVar14 >> 0x1f);
    FUN_08010ec0(auStack_13c,&local_134);
    uVar12 = DAT_08002448;
    if ((*(byte *)(iVar13 + 0x15) & 3) == 1) {
      uVar12 = DAT_08002480;
    }
    iVar13 = iVar5 + uVar4 * 0x18;
    cVar2 = *(char *)(iVar13 + 0x15);
    if ((int)((uint)*(byte *)(iVar13 + 0x16) << 0x1f) < 0) {
      if (*(char *)(iVar13 + 0xb) == '\0') {
        local_150 = 0xffffffff;
        uVar15 = DAT_08002454;
      }
      else {
        local_150 = (uint)*(byte *)(iVar5 + *(char *)(iVar13 + 10) * 0x18 + 0x12);
        uVar15 = DAT_080024b0;
      }
    }
    else if (*(char *)(iVar13 + 9) == '\0') {
      local_150 = 0xffffffff;
      uVar15 = DAT_0800247c;
    }
    else {
      local_150 = (uint)*(byte *)(iVar5 + *(char *)(iVar13 + 8) * 0x18 + 0x12);
      uVar15 = DAT_080024b4;
    }
    iVar13 = iVar5 + uVar4 * 0x18;
    if (*(char *)(iVar13 + 0xd) == '\0') {
      local_158 = -1;
    }
    else {
      local_158 = (int)*(char *)(iVar13 + 0xc);
    }
    FUN_08010ec8(auStack_13c,uVar6);
    FUN_08010ec8(auStack_13c,uVar12);
    FUN_08010ec8(auStack_13c,uVar15);
    FUN_08010ec8(auStack_13c,uVar7);
    iVar13 = iVar5 + uVar4 * 0x18;
    FUN_08010f74(auStack_13c,*(undefined1 *)(iVar13 + 0x12));
    FUN_08010ec8(auStack_13c,uVar8);
    FUN_08010f74(auStack_13c,*(undefined1 *)(iVar13 + 0x13));
    FUN_08010ec8(auStack_13c,uVar9);
    FUN_08011190(auStack_13c,*(undefined4 *)(iVar5 + uVar4 * 0x18));
    FUN_08010ec8(auStack_13c,uVar10);
    FUN_080110e0(auStack_13c,*(undefined4 *)(iVar13 + 4));
    FUN_08010ec8(auStack_13c,uVar11);
    FUN_08010f74(auStack_13c,*(undefined2 *)(iVar13 + 0xe));
    FUN_08010ec8(auStack_13c,DAT_08002458);
    FUN_08010f74(auStack_13c,*(undefined2 *)(iVar13 + 0x10));
    FUN_08010ec8(auStack_13c,DAT_0800245c);
    uVar12 = DAT_08002460;
    if (-1 < cVar2) {
      uVar12 = DAT_08002478;
    }
    FUN_08010ec8(auStack_13c,uVar12);
    FUN_08010ec8(auStack_13c,DAT_08002450);
    FUN_08010f74(auStack_13c,local_150);
    FUN_08010ec8(auStack_13c,DAT_08002464);
    FUN_08010f74(auStack_13c,local_158);
    FUN_0801135c(&local_134);
    bVar1 = *(byte *)(iVar5 + uVar4 * 0x18 + 0x14);
  } while( true );
}


// Function: FUN_080024b8

undefined4 FUN_080024b8(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_0800254c;
  iVar4 = param_1 * 0x18;
  iVar2 = DAT_0800254c + iVar4;
  iVar3 = *(int *)(iVar2 + 4) + -1;
  *(int *)(iVar2 + 4) = iVar3;
  if (iVar3 == 0) {
    *(byte *)(iVar2 + 0x15) = *(byte *)(iVar2 + 0x15) & 0xfc | 2;
    *(uint *)(iVar1 + 0x1d4) = *(int *)(iVar1 + 0x1d4) + (uint)*(byte *)(iVar2 + 0x13);
    if (*(char *)(iVar2 + 9) != '\0') {
      if (-1 < *(char *)(iVar1 + 8 + iVar4)) {
        FUN_080024b8();
      }
      *(undefined1 *)(iVar1 + param_1 * 0x18 + 9) = 0;
    }
    if (*(char *)(iVar1 + param_1 * 0x18 + 0xb) != '\0') {
      if (-1 < *(char *)(iVar1 + 10 + iVar4)) {
        FUN_080024b8();
      }
      *(undefined1 *)(iVar1 + param_1 * 0x18 + 0xb) = 0;
    }
    iVar2 = iVar1 + param_1 * 0x18;
    if (*(char *)(iVar2 + 0xd) != '\0') {
      FUN_0800b3a0(iVar1 + iVar4 + 0xc);
      *(undefined1 *)(iVar2 + 0xd) = 0;
    }
  }
  return in_lr;
}


// Function: FUN_08002550

undefined8 FUN_08002550(char *param_1)

{
  undefined4 in_lr;
  
  if (-1 < *param_1) {
    FUN_080024b8();
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08002568

undefined8 FUN_08002568(int *param_1,int param_2,undefined4 *param_3)

{
  char cVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  char *pcVar8;
  int iVar9;
  undefined4 in_lr;
  
  iVar3 = DAT_080027cc;
  iVar6 = *(int *)(DAT_080027cc + 0x1a8) + -1;
  *(int *)(DAT_080027cc + 0x1a8) = iVar6;
  cVar1 = *(char *)(iVar3 + iVar6 + 0x198);
  iVar7 = (int)cVar1;
  iVar9 = iVar7 * 0x18;
  *(undefined4 *)(iVar3 + iVar9) = *param_3;
  iVar6 = iVar3 + iVar9;
  *(undefined4 *)(iVar6 + 4) = param_3[1];
  pcVar8 = (char *)(iVar3 + iVar9 + 8);
  if (*(char *)((int)param_3 + 9) == '\0') {
    if (*(char *)(iVar6 + 9) != '\0') {
      if (*pcVar8 < '\0') {
        *(undefined1 *)(iVar3 + iVar7 * 0x18 + 9) = 0;
      }
      else {
        FUN_080024b8();
        *(undefined1 *)(iVar3 + iVar7 * 0x18 + 9) = 0;
      }
    }
  }
  else {
    iVar4 = (int)*(char *)(param_3 + 2);
    if (*(char *)(iVar6 + 9) == '\0') {
      *pcVar8 = *(char *)(param_3 + 2);
      iVar4 = iVar3 + iVar4 * 0x18;
      *(int *)(iVar4 + 4) = *(int *)(iVar4 + 4) + 1;
      *(undefined1 *)(iVar6 + 9) = 1;
    }
    else if (*(char *)(iVar6 + 8) != iVar4) {
      if (-1 < *(char *)(iVar6 + 8)) {
        FUN_080024b8();
        iVar4 = (int)*(char *)(param_3 + 2);
      }
      *(char *)(iVar3 + iVar7 * 0x18 + 8) = (char)iVar4;
      iVar6 = iVar3 + iVar4 * 0x18;
      *(int *)(iVar6 + 4) = *(int *)(iVar6 + 4) + 1;
    }
  }
  iVar6 = iVar3 + iVar7 * 0x18;
  pcVar8 = (char *)(iVar3 + iVar9 + 10);
  if (*(char *)((int)param_3 + 0xb) == '\0') {
    if (*(char *)(iVar6 + 0xb) != '\0') {
      if (*pcVar8 < '\0') {
        *(undefined1 *)(iVar3 + iVar7 * 0x18 + 0xb) = 0;
      }
      else {
        FUN_080024b8();
        *(undefined1 *)(iVar3 + iVar7 * 0x18 + 0xb) = 0;
      }
    }
  }
  else {
    iVar4 = (int)*(char *)((int)param_3 + 10);
    if (*(char *)(iVar6 + 0xb) == '\0') {
      *pcVar8 = *(char *)((int)param_3 + 10);
      iVar4 = iVar3 + iVar4 * 0x18;
      *(int *)(iVar4 + 4) = *(int *)(iVar4 + 4) + 1;
      *(undefined1 *)(iVar6 + 0xb) = 1;
    }
    else if (*(char *)(iVar6 + 10) != iVar4) {
      if (-1 < *(char *)(iVar6 + 10)) {
        FUN_080024b8();
        iVar4 = (int)*(char *)((int)param_3 + 10);
      }
      *(char *)(iVar3 + iVar7 * 0x18 + 10) = (char)iVar4;
      iVar6 = iVar3 + iVar4 * 0x18;
      *(int *)(iVar6 + 4) = *(int *)(iVar6 + 4) + 1;
    }
  }
  iVar6 = iVar3 + iVar7 * 0x18;
  if (*(char *)((int)param_3 + 0xd) == '\0') {
    if (*(char *)(iVar6 + 0xd) != '\0') {
      FUN_0800b3a0(iVar3 + iVar9 + 0xc);
      *(undefined1 *)(iVar6 + 0xd) = 0;
    }
  }
  else if (*(char *)(iVar6 + 0xd) == '\0') {
    FUN_08009c84();
    *(undefined1 *)(iVar6 + 0xd) = 1;
  }
  else {
    FUN_0800b358(iVar3 + iVar9 + 0xc,param_3 + 3);
  }
  iVar9 = iVar3 + iVar7 * 0x18;
  *(undefined2 *)(iVar9 + 0xe) = *(undefined2 *)((int)param_3 + 0xe);
  *(undefined2 *)(iVar9 + 0x10) = *(undefined2 *)(param_3 + 4);
  *(undefined1 *)(iVar9 + 0x12) = *(undefined1 *)((int)param_3 + 0x12);
  *(undefined1 *)(iVar9 + 0x13) = *(undefined1 *)((int)param_3 + 0x13);
  *(undefined1 *)(iVar9 + 0x14) = *(undefined1 *)(param_3 + 5);
  *(byte *)(iVar9 + 0x15) = *(byte *)(iVar9 + 0x15) & 0xfc | *(byte *)((int)param_3 + 0x15) & 3;
  *(byte *)(iVar9 + 0x15) =
       (*(byte *)((int)param_3 + 0x15) >> 2 & 3) << 2 | *(byte *)(iVar9 + 0x15) & 0xf3;
  *(byte *)(iVar9 + 0x15) =
       (*(byte *)((int)param_3 + 0x15) >> 4 & 3) << 4 | *(byte *)(iVar9 + 0x15) & 0xcf;
  bVar2 = *(byte *)(iVar9 + 0x15);
  bVar5 = (*(byte *)((int)param_3 + 0x15) >> 6 & 1) << 6;
  *(byte *)(iVar9 + 0x15) = bVar5 | bVar2 & 0xbf;
  *(byte *)(iVar9 + 0x15) = bVar5 | bVar2 & 0x3f | *(byte *)((int)param_3 + 0x15) & 0x80;
  *(byte *)(iVar9 + 0x16) = *(byte *)(iVar9 + 0x16) & 0xfe | *(byte *)((int)param_3 + 0x16) & 1;
  *(byte *)(iVar9 + 0x16) =
       (*(byte *)((int)param_3 + 0x16) >> 1 & 1) << 1 | *(byte *)(iVar9 + 0x16) & 0xfd;
  iVar6 = iVar3 + param_2 * 0x18;
  *(undefined1 *)(iVar9 + 0x14) = *(undefined1 *)(iVar6 + 0x14);
  *(char *)(iVar6 + 0x14) = cVar1;
  *param_1 = iVar7;
  param_1[1] = iVar3;
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_080027d0

undefined4 FUN_080027d0(void)

{
  char cVar1;
  int iVar2;
  int iVar3;
  undefined1 *puVar4;
  int iVar5;
  undefined4 in_lr;
  
  iVar3 = DAT_08002858;
  thunk_FUN_080168dc(DAT_08002858,0,0x1e4);
  *(undefined1 *)(iVar3 + 0x14) = 0x11;
  puVar4 = (undefined1 *)(iVar3 + 0x2c);
  do {
    *puVar4 = 0x11;
    iVar2 = DAT_0800285c;
    puVar4 = puVar4 + 0x18;
  } while (puVar4 != (undefined1 *)(iVar3 + 0x1ac));
  iVar3 = 1;
  do {
    iVar5 = iVar3;
    *(char *)(iVar2 + iVar5) = (char)iVar5;
    iVar3 = iVar5 + 1;
  } while (iVar5 + 1 != 0x11);
  iVar3 = iVar2 + -0x197;
  *(undefined4 *)(iVar3 + iVar5 + 0x1bc) = 5;
  *(undefined1 *)(iVar3 + iVar5 + 0x1d0) = 1;
  *(undefined4 *)(iVar3 + iVar5 + 0x198) = 0xf;
  cVar1 = *(char *)(iVar2 + 0x10);
  iVar3 = cVar1 * 0x18 + iVar3;
  *(ushort *)(iVar3 + 0x14) = *(ushort *)(iVar3 + 0x14) & 0xf00 | 0x11;
  *(byte *)(iVar3 + 0x16) = *(byte *)(iVar3 + 0x16) & 0xfc;
  *(undefined1 *)(iVar3 + 0x13) = 0x20;
  *(undefined1 *)(iVar3 + 0x14) = *(undefined1 *)(iVar2 + -0x183);
  *(char *)(iVar2 + -0x183) = cVar1;
  *(undefined4 *)(iVar2 + 0x39) = 0x20;
  return in_lr;
}


// Function: FUN_08002860

uint FUN_08002860(int param_1)

{
  return ((uint)*(byte *)(param_1 * 0x18 + DAT_08002874 + 6) << 0x1e) >> 0x1f;
}


// Function: FUN_08002878

undefined4 FUN_08002878(void)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  undefined4 in_lr;
  uint local_40;
  int local_38;
  int local_30;
  int local_2c;
  
  iVar3 = DAT_08002ad4;
  if ((*(int *)(DAT_08002ad4 + 0x1d4) != 0) || (*(char *)(DAT_08002ad4 + 0x1e1) != '\0')) {
    *(undefined4 *)(DAT_08002ad4 + 0x1d4) = 0;
    *(undefined1 *)(iVar3 + 0x1e1) = 0;
    if (*(byte *)(iVar3 + 0x14) == 0x11) {
      local_2c = 0;
      local_30 = 0;
    }
    else {
      local_38 = *(int *)(iVar3 + 0x1a8);
      bVar1 = false;
      local_2c = 0;
      local_30 = 0;
      local_40 = 0x11;
      uVar5 = (uint)*(byte *)(iVar3 + 0x14);
      uVar8 = 0;
      do {
        uVar6 = uVar5;
        iVar9 = iVar3 + uVar6 * 0x18;
        if ((*(byte *)(iVar9 + 0x15) & 3) == 2) {
          *(undefined4 *)(iVar3 + uVar6 * 0x18) = 0;
          *(undefined2 *)(iVar9 + 0xe) = 0;
          *(undefined2 *)(iVar9 + 0x10) = 0;
          *(byte *)(iVar9 + 0x15) = *(byte *)(iVar9 + 0x15) & 0xfc;
          *(byte *)(iVar9 + 0x16) = *(byte *)(iVar9 + 0x16) & 0xfd;
          iVar10 = (uint)*(byte *)(iVar9 + 0x13) + *(int *)(iVar3 + 0x1d0);
          *(int *)(iVar3 + 0x1d0) = iVar10;
          uVar5 = (uint)*(byte *)(iVar9 + 0x14);
          if (uVar5 == 0x11) {
            if (local_40 == 0x11) break;
          }
          else {
            bVar2 = false;
            do {
              iVar7 = iVar3 + uVar5 * 0x18;
              bVar4 = *(byte *)(iVar7 + 0x15) & 3;
              if (bVar4 == 1) {
                if (bVar2) {
                  *(int *)(iVar3 + 0x1d0) = iVar10;
                }
                goto LAB_08002a1e;
              }
              *(char *)(iVar9 + 0x13) = *(char *)(iVar7 + 0x13) + *(char *)(iVar9 + 0x13);
              if (bVar4 == 2) {
                iVar10 = iVar10 + (uint)*(byte *)(iVar7 + 0x13);
                bVar2 = true;
              }
              bVar4 = *(byte *)(iVar9 + 0x14);
              *(byte *)(iVar3 + 0x198 + local_38) = bVar4;
              bVar4 = *(byte *)(iVar3 + (uint)bVar4 * 0x18 + 0x14);
              uVar5 = (uint)bVar4;
              bVar1 = true;
              *(byte *)(iVar9 + 0x14) = bVar4;
              local_38 = local_38 + 1;
            } while (uVar5 != 0x11);
            if (bVar2) {
              *(int *)(iVar3 + 0x1d0) = iVar10;
            }
            bVar1 = true;
LAB_08002a1e:
            if (local_40 == 0x11) goto LAB_080028de;
          }
          iVar9 = iVar3 + uVar8 * 0x18;
          bVar4 = *(byte *)(iVar9 + 0x15) & 3;
          if (bVar4 != 1) {
            iVar10 = uVar6 * 0x18 + iVar3;
            *(char *)(iVar10 + 0x13) = *(char *)(iVar10 + 0x13) + *(char *)(iVar9 + 0x13);
            if (bVar4 == 2) {
              *(uint *)(iVar3 + 0x1d0) = *(int *)(iVar3 + 0x1d0) + (uint)*(byte *)(iVar9 + 0x13);
            }
            *(undefined1 *)(iVar3 + uVar6 * 0x18 + 0x12) =
                 *(undefined1 *)(iVar3 + uVar8 * 0x18 + 0x12);
            iVar10 = iVar3 + local_38;
            local_38 = local_38 + 1;
            bVar1 = true;
            iVar9 = iVar3 + local_40 * 0x18;
            bVar4 = *(byte *)(iVar9 + 0x14);
            *(byte *)(iVar10 + 0x198) = bVar4;
            *(undefined1 *)(iVar9 + 0x14) = *(undefined1 *)(iVar3 + (uint)bVar4 * 0x18 + 0x14);
            uVar8 = local_40;
          }
LAB_080028de:
          local_40 = uVar8;
          bVar4 = *(byte *)(iVar3 + uVar6 * 0x18 + 0x14);
        }
        else {
          if (-1 < (int)((uint)*(byte *)(iVar9 + 0x16) << 0x1e)) goto LAB_080028de;
          if (((uint)*(byte *)(iVar9 + 0x15) << 0x1c) >> 0x1e == 0) {
            *(char *)(iVar3 + local_30 + 0x1ac) = (char)uVar6;
            local_30 = local_30 + 1;
            goto LAB_080028de;
          }
          *(char *)(iVar3 + local_2c + 0x1bc) = (char)uVar6;
          local_2c = local_2c + 1;
          bVar4 = *(byte *)(iVar3 + uVar6 * 0x18 + 0x14);
          local_40 = uVar8;
        }
        uVar5 = (uint)bVar4;
        uVar8 = uVar6;
      } while (bVar4 != 0x11);
      if (bVar1) {
        *(int *)(iVar3 + 0x1a8) = local_38;
      }
    }
    *(int *)(iVar3 + 0x1d8) = local_30;
    *(int *)(iVar3 + 0x1dc) = local_2c;
  }
  *(undefined1 *)(iVar3 + 0x1e2) = 0;
  return in_lr;
}


// Function: FUN_08002ad8

void FUN_08002ad8(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002b24;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002b24);
  iVar1 = (int)&uStack_4 + DAT_08002b24;
  *(undefined4 *)(&stack0x00000004 + DAT_08002b24) = DAT_08002b28;
  (&stack0x00000008)[DAT_08002b24] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08002b24) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002b24) = &stack0x00000008 + DAT_08002b24;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002b24,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002b2c

void FUN_08002b2c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002b78;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002b78);
  iVar1 = (int)&uStack_4 + DAT_08002b78;
  *(undefined4 *)(&stack0x00000004 + DAT_08002b78) = DAT_08002b7c;
  (&stack0x00000008)[DAT_08002b78] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002b78) = &stack0x00000008 + DAT_08002b78;
  *(undefined4 *)(&stack0x00000000 + DAT_08002b78) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002b78,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined2 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002b80

void FUN_08002b80(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002bd0;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002bd0);
  iVar1 = (int)&uStack_4 + DAT_08002bd0;
  *(undefined4 *)(&stack0x00000004 + DAT_08002bd0) = DAT_08002bd4;
  (&stack0x00000008)[DAT_08002bd0] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002bd0) = &stack0x00000008 + DAT_08002bd0;
  *(undefined4 *)(&stack0x00000000 + DAT_08002bd0) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002bd0,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08001f68(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2),
               *(undefined4 *)(&stack0x00000228 + iVar2),*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002bd8

void FUN_08002bd8(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002c28;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002c28);
  iVar1 = (int)&uStack_4 + DAT_08002c28;
  *(undefined4 *)(&stack0x00000004 + DAT_08002c28) = DAT_08002c2c;
  (&stack0x00000008)[DAT_08002c28] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002c28) = &stack0x00000008 + DAT_08002c28;
  *(undefined4 *)(&stack0x00000000 + DAT_08002c28) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002c28,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08001f8c(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2),
               *(undefined4 *)(&stack0x00000228 + iVar2),*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002c30

void FUN_08002c30(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002c80;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002c80);
  iVar1 = (int)&uStack_4 + DAT_08002c80;
  *(undefined4 *)(&stack0x00000004 + DAT_08002c80) = DAT_08002c84;
  (&stack0x00000008)[DAT_08002c80] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002c80) = &stack0x00000008 + DAT_08002c80;
  *(undefined4 *)(&stack0x00000000 + DAT_08002c80) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002c80,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08001f8c(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2),
               *(undefined4 *)(&stack0x00000228 + iVar2),*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002c88

void FUN_08002c88(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002cc8;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002cc8);
  iVar1 = (int)&uStack_4 + DAT_08002cc8;
  *(undefined4 *)(&stack0x00000004 + DAT_08002cc8) = DAT_08002ccc;
  (&stack0x00000008)[DAT_08002cc8] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002cc8) = &stack0x00000008 + DAT_08002cc8;
  *(undefined4 *)(&stack0x00000000 + DAT_08002cc8) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002cc8,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002cd0

void FUN_08002cd0(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002d1c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002d1c);
  iVar1 = (int)&uStack_4 + DAT_08002d1c;
  *(undefined4 *)(&stack0x00000004 + DAT_08002d1c) = DAT_08002d20;
  (&stack0x00000008)[DAT_08002d1c] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08002d1c) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002d1c) = &stack0x00000008 + DAT_08002d1c;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002d1c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002d24

undefined4 FUN_08002d24(undefined4 param_1,int param_2,int param_3,int param_4,undefined4 param_5)

{
  undefined4 *puVar1;
  undefined4 in_lr;
  
  puVar1 = DAT_08002d7c;
  if (param_2 == 2) {
    FUN_08002d88(param_1,param_5,param_3,DAT_08002d80);
  }
  else if (param_2 == 3) {
    FUN_080165a4(param_1,param_5);
  }
  else if (param_2 == 1) {
    FUN_08002d88(param_1,param_5,param_3,DAT_08002d84);
  }
  else if (param_4 == 0) {
    thunk_FUN_0801695c(param_5,param_1,(param_3 >> 1) << 2);
  }
  else {
    DAT_08002d7c[2] = 0;
    *puVar1 = param_1;
    puVar1[1] = param_5;
    puVar1[2] = param_3 >> 1 | 0x84000000;
  }
  return in_lr;
}


// Function: FUN_08002d88

void FUN_08002d88(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08002d88. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08002d8c

void FUN_08002d8c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002dd8;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002dd8);
  iVar1 = (int)&uStack_4 + DAT_08002dd8;
  *(undefined4 *)(&stack0x00000004 + DAT_08002dd8) = DAT_08002ddc;
  (&stack0x00000008)[DAT_08002dd8] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08002dd8) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002dd8) = &stack0x00000008 + DAT_08002dd8;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002dd8,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002de0

void FUN_08002de0(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08002e20;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08002e20);
  iVar1 = (int)&uStack_4 + DAT_08002e20;
  *(undefined4 *)(&stack0x00000004 + DAT_08002e20) = DAT_08002e24;
  (&stack0x00000008)[DAT_08002e20] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08002e20) = &stack0x00000008 + DAT_08002e20;
  *(undefined4 *)(&stack0x00000000 + DAT_08002e20) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08002e20,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08002e28

undefined8 FUN_08002e28(int param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  undefined4 in_lr;
  undefined4 local_24;
  
  iVar1 = DAT_08002f00;
  uVar2 = (uint)*(byte *)(DAT_08002f00 + 0x14);
  if (uVar2 == 0x11) {
    uVar2 = 0x11;
  }
  else {
    do {
      if (param_1 == *(int *)(DAT_08002f00 + uVar2 * 0x18)) {
        iVar3 = DAT_08002f00 + uVar2 * 0x18;
        uVar4 = (uint)*(byte *)(iVar3 + 0x15);
        if (((((int)(uVar4 << 0x19) < 0) && ((uVar4 << 0x1c) >> 0x1e == param_2)) &&
            (param_3 == *(ushort *)(iVar3 + 0xe))) && ((*(byte *)(iVar3 + 0x16) & 1) == param_4)) {
          if ((uVar4 & 3) == 1) {
            *(int *)(iVar3 + 4) = *(int *)(iVar3 + 4) + 1;
          }
          else {
            if ((uVar4 & 3) != 2) {
              if ((*(byte *)(iVar3 + 0x15) & 3) != 0) {
                local_24 = 3;
                    /* WARNING: Subroutine does not return */
                FUN_08002d8c(DAT_08002f10,DAT_08002f0c,DAT_08002f08,DAT_08002f14,DAT_08002f04,
                             &local_24);
              }
                    /* WARNING: Subroutine does not return */
              FUN_08002de0(DAT_08002f10,DAT_08002f0c,DAT_08002f08,0x308,DAT_08002f18);
            }
            *(undefined4 *)(iVar3 + 4) = 1;
            *(byte *)(iVar3 + 0x15) = *(byte *)(iVar3 + 0x15) & 0xfc | 1;
            *(uint *)(iVar1 + 0x1d4) = *(int *)(iVar1 + 0x1d4) - (uint)*(byte *)(iVar3 + 0x13);
          }
          goto LAB_08002eb8;
        }
      }
      uVar2 = (uint)*(byte *)(DAT_08002f00 + uVar2 * 0x18 + 0x14);
    } while (uVar2 != 0x11);
  }
  uVar2 = uVar2 - 0x12;
LAB_08002eb8:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_08002f1c

undefined4 FUN_08002f1c(int param_1,int param_2)

{
  int iVar1;
  byte bVar2;
  undefined4 in_lr;
  undefined4 local_c [3];
  
  iVar1 = DAT_08002f78;
  bVar2 = *(byte *)(param_1 + 0x15) & 3;
  if (bVar2 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_08002de0(DAT_08002f88,DAT_08002f84,DAT_08002f80,DAT_08002f94,DAT_08002f90);
  }
  if (bVar2 == 2) {
    *(int *)(DAT_08002f78 + 0x1d0) = *(int *)(DAT_08002f78 + 0x1d0) + param_2;
    *(int *)(iVar1 + 0x1d4) = *(int *)(iVar1 + 0x1d4) - param_2;
  }
  else if ((*(byte *)(param_1 + 0x15) & 3) != 0) {
    local_c[0] = 3;
                    /* WARNING: Subroutine does not return */
    FUN_08002d8c(DAT_08002f88,DAT_08002f84,DAT_08002f80,DAT_08002f8c,DAT_08002f7c,local_c);
  }
  return in_lr;
}


// Function: FUN_08002f98

void FUN_08002f98(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08003020;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08003020);
  iVar1 = (int)&uStack_4 + DAT_08003020;
  *(undefined4 *)(&stack0x00000004 + DAT_08003020) = DAT_08003024;
  (&stack0x00000008)[DAT_08003020] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08003020) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08003020) = &stack0x00000008 + DAT_08003020;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08003020,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000224 + iVar2));
  FUN_08011190(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000228 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000022c + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000230 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000234 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000238 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000023c + iVar2));
  FUN_08011024(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000240 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08003028

void FUN_08003028(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080030c0;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080030c0);
  iVar1 = (int)&uStack_4 + DAT_080030c0;
  *(undefined4 *)(&stack0x00000004 + DAT_080030c0) = DAT_080030c4;
  (&stack0x00000008)[DAT_080030c0] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_080030c0) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080030c0) = &stack0x00000008 + DAT_080030c0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080030c0,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000224 + iVar2));
  FUN_08011190(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000228 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000022c + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000230 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000234 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000238 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000023c + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000240 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000244 + iVar2));
  FUN_08011024(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000248 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080030c8

void FUN_080030c8(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08003108;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08003108);
  iVar1 = (int)&uStack_4 + DAT_08003108;
  *(undefined4 *)(&stack0x00000004 + DAT_08003108) = DAT_0800310c;
  (&stack0x00000008)[DAT_08003108] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08003108) = &stack0x00000008 + DAT_08003108;
  *(undefined4 *)(&stack0x00000000 + DAT_08003108) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08003108,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08003110

void FUN_08003110(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08003160;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08003160);
  iVar1 = (int)&uStack_4 + DAT_08003160;
  *(undefined4 *)(&stack0x00000004 + DAT_08003160) = DAT_08003164;
  (&stack0x00000008)[DAT_08003160] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08003160) = &stack0x00000008 + DAT_08003160;
  *(undefined4 *)(&stack0x00000000 + DAT_08003160) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08003160,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08001f8c(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2),
               *(undefined4 *)(&stack0x00000228 + iVar2),*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08003168

undefined8 FUN_08003168(char *param_1)

{
  undefined4 in_lr;
  
  if (*(char *)(DAT_0800319c + *param_1 * 0x18 + 9) != '\0') {
    return CONCAT44(in_lr,*param_1 * 0x18 + 8 + DAT_0800319c);
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_080031ac,DAT_080031a8,DAT_080031a4,0x1c0,DAT_080031a0);
}


// Function: FUN_080031b0

undefined8 FUN_080031b0(char *param_1)

{
  undefined4 in_lr;
  
  if (*(char *)(DAT_080031e4 + *param_1 * 0x18 + 0xb) != '\0') {
    return CONCAT44(in_lr,*param_1 * 0x18 + 10 + DAT_080031e4);
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_080031f4,DAT_080031f0,DAT_080031ec,0x1c0,DAT_080031e8);
}


// Function: FUN_080031f8

void FUN_080031f8(char *param_1)

{
  if (*(char *)(DAT_08003230 + *param_1 * 0x18 + 0xd) != '\0') {
    FUN_08009cac(*param_1 * 0x18 + 0xc + DAT_08003230);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08003240,DAT_0800323c,DAT_08003238,0x1c0,DAT_08003234);
}


// Function: FUN_08003244

undefined4 FUN_08003244(int param_1,int param_2,int param_3)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint extraout_r1;
  uint extraout_r1_00;
  int extraout_r1_01;
  uint extraout_r1_02;
  int iVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  undefined4 in_lr;
  uint local_38;
  
  iVar8 = DAT_0800338c;
  iVar2 = *(int *)(DAT_0800338c + param_1 * 0x18);
  if (iVar2 != 0) {
    iVar7 = DAT_0800338c + param_1 * 0x18;
    iVar5 = (((uint)*(byte *)(iVar7 + 0x15) << 0x1a) >> 0x1e) + 5;
    iVar10 = 1 << iVar5;
    iVar3 = (iVar10 >> 1) + -0x10;
    param_3 = param_3 - iVar3;
    uVar6 = (uint)*(ushort *)(iVar7 + 0xe);
    thunk_FUN_08016924(param_2 - iVar3,uVar6);
    uVar11 = (uint)*(ushort *)(iVar7 + 0x10);
    if ((int)extraout_r1 < 0) {
      thunk_FUN_08016924(param_3,uVar11);
      uVar9 = extraout_r1 + uVar6;
      local_38 = extraout_r1_02;
    }
    else {
      thunk_FUN_08016924(param_3,uVar11);
      uVar9 = extraout_r1;
      local_38 = extraout_r1_00;
    }
    if ((int)local_38 < 0) {
      local_38 = local_38 + uVar11;
    }
    uVar12 = iVar10 - 1U & uVar9;
    uVar11 = iVar10 - uVar12;
    thunk_FUN_08016924(uVar11 + uVar9,uVar6);
    iVar3 = extraout_r1_01;
    if (extraout_r1_01 < 0) {
      iVar3 = extraout_r1_01 + uVar6;
    }
    if (*(char *)(iVar7 + 0xb) == '\0') {
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_0800339c,DAT_08003398,DAT_08003394,0x1ac,DAT_08003390);
    }
    iVar4 = iVar2 + uVar6 * local_38 + uVar9;
    iVar2 = iVar2 + uVar6 * local_38 + iVar3;
    iVar3 = (uint)*(byte *)(param_1 * 0x18 + iVar8 + 0x12) * 0x800 + 0x6000000 +
            ((iVar10 - 1U & local_38) << iVar5) + uVar12;
    bVar1 = *(byte *)(*(char *)(iVar7 + 10) * 0x18 + iVar8 + 0x12);
    iVar8 = iVar3 - uVar12;
    if ((bVar1 & 7) == 0) {
      thunk_FUN_08016940(iVar3,iVar4,(int)uVar11 / 2 << 1);
      thunk_FUN_08016940(iVar8,iVar2,((int)uVar12 >> 1) << 1);
    }
    else {
      uVar6 = (bVar1 & 7) * 0x20200000 >> 0x10;
      FUN_08001ef4(iVar4,uVar11 >> 1,uVar6);
      FUN_08001ef4(iVar2,uVar12 >> 1,uVar6,iVar8);
    }
  }
  return in_lr;
}


// Function: FUN_080033a0

undefined4 FUN_080033a0(int param_1,undefined4 param_2,int param_3)

{
  undefined4 in_lr;
  
  FUN_08003244(param_1,param_2,
               (1 << (((uint)*(byte *)(param_1 * 0x18 + DAT_080033cc + 5) << 0x1a) >> 0x1e) + 5) +
               -1 + param_3);
  return in_lr;
}


// Function: FUN_080033d0

undefined4 FUN_080033d0(int param_1,int param_2,int param_3)

{
  byte bVar1;
  int iVar2;
  uint extraout_r1;
  uint extraout_r1_00;
  int extraout_r1_01;
  uint uVar3;
  uint extraout_r1_02;
  int iVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  undefined4 in_lr;
  
  iVar17 = DAT_080035ac;
  iVar4 = *(int *)(DAT_080035ac + param_1 * 0x18);
  if (iVar4 != 0) {
    iVar13 = param_1 * 0x18 + DAT_080035ac;
    iVar5 = (((uint)*(byte *)(iVar13 + 0x15) << 0x1a) >> 0x1e) + 5;
    iVar11 = 1 << iVar5;
    uVar6 = iVar11 - 1;
    uVar7 = (uint)*(ushort *)(iVar13 + 0xe);
    uVar8 = (uint)*(ushort *)(iVar13 + 0x10);
    iVar2 = (iVar11 >> 1) + -0x10;
    param_3 = param_3 - iVar2;
    thunk_FUN_08016924(param_2 - iVar2,uVar7);
    if ((int)extraout_r1 < 0) {
      thunk_FUN_08016924(param_3,uVar8);
      uVar16 = extraout_r1 + uVar7;
      uVar10 = extraout_r1_02;
    }
    else {
      thunk_FUN_08016924(param_3,uVar8);
      uVar16 = extraout_r1;
      uVar10 = extraout_r1_00;
    }
    if ((int)uVar10 < 0) {
      uVar10 = uVar10 + uVar8;
    }
    uVar15 = iVar11 - 1U & uVar16;
    uVar12 = iVar11 - uVar15;
    thunk_FUN_08016924(uVar12 + uVar16,uVar7);
    iVar2 = extraout_r1_01;
    if (extraout_r1_01 < 0) {
      iVar2 = extraout_r1_01 + uVar7;
    }
    if (*(char *)(iVar13 + 0xb) == '\0') {
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_080035bc,DAT_080035b8,DAT_080035b4,0x1ac,DAT_080035b0);
    }
    iVar11 = (uint)*(byte *)(param_1 * 0x18 + iVar17 + 0x12) * 0x800 + 0x6000000;
    bVar1 = *(byte *)(*(char *)(iVar13 + 10) * 0x18 + iVar17 + 0x12);
    iVar17 = uVar6 + uVar10;
    if ((bVar1 & 7) == 0) {
      uVar3 = uVar10 - uVar8;
      do {
        uVar9 = uVar10;
        if ((int)uVar8 <= (int)uVar10) {
          uVar9 = uVar3;
        }
        iVar13 = iVar11 + ((uVar6 & uVar10) << iVar5) + uVar15;
        thunk_FUN_08016940(iVar13,uVar9 * uVar7 + uVar16 + iVar4,(int)uVar12 / 2 << 1);
        thunk_FUN_08016940(iVar13 - uVar15,uVar9 * uVar7 + iVar2 + iVar4,((int)uVar15 >> 1) << 1);
        uVar10 = uVar10 + 1;
        uVar3 = uVar3 + 1;
      } while ((int)uVar10 <= iVar17);
    }
    else {
      uVar9 = (bVar1 & 7) * 0x20200000 >> 0x10;
      uVar3 = uVar10 - uVar8;
      do {
        uVar14 = uVar10;
        if ((int)uVar8 <= (int)uVar10) {
          uVar14 = uVar3;
        }
        iVar13 = iVar11 + ((uVar6 & uVar10) << iVar5) + uVar15;
        FUN_08001ef4(uVar14 * uVar7 + uVar16 + iVar4,uVar12 >> 1,uVar9,iVar13);
        FUN_08001ef4(uVar14 * uVar7 + iVar2 + iVar4,uVar15 >> 1,uVar9,iVar13 - uVar15);
        uVar10 = uVar10 + 1;
        uVar3 = uVar3 + 1;
      } while ((int)uVar10 <= iVar17);
    }
  }
  return in_lr;
}


// Function: FUN_080035c0

undefined4 FUN_080035c0(int param_1,int param_2,int param_3)

{
  byte bVar1;
  short sVar2;
  int iVar3;
  int iVar4;
  uint extraout_r1;
  uint extraout_r1_00;
  int extraout_r1_01;
  uint extraout_r1_02;
  ushort *puVar5;
  ushort *puVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  byte *pbVar11;
  byte *pbVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  undefined4 in_lr;
  
  iVar13 = DAT_080038c4;
  iVar3 = *(int *)(DAT_080038c4 + param_1 * 0x18);
  if (iVar3 != 0) {
    iVar17 = DAT_080038c4 + param_1 * 0x18;
    iVar7 = (((uint)*(byte *)(iVar17 + 0x15) << 0x1a) >> 0x1e) + 5;
    uVar15 = 1 << iVar7;
    uVar16 = (uint)*(ushort *)(iVar17 + 0xe);
    uVar8 = uVar15 - 1;
    iVar4 = ((int)uVar15 >> 1) + -0x10;
    uVar9 = (uint)*(ushort *)(iVar17 + 0x10);
    param_3 = param_3 - iVar4;
    thunk_FUN_08016924(param_2 - iVar4,uVar16);
    if ((int)extraout_r1 < 0) {
      uVar18 = extraout_r1 + uVar16;
      thunk_FUN_08016924(param_3,uVar9);
      uVar14 = extraout_r1_02;
    }
    else {
      thunk_FUN_08016924(param_3,uVar9);
      uVar18 = extraout_r1;
      uVar14 = extraout_r1_00;
    }
    if ((int)uVar14 < 0) {
      uVar14 = uVar14 + uVar9;
    }
    uVar10 = uVar8 & uVar14;
    thunk_FUN_08016924((uVar14 + uVar15) - uVar10,uVar9);
    iVar4 = extraout_r1_01;
    if (extraout_r1_01 < 0) {
      iVar4 = extraout_r1_01 + uVar9;
    }
    if (*(char *)(iVar17 + 0xb) == '\0') {
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_080038d4,DAT_080038d0,DAT_080038cc,0x1ac,DAT_080038c8);
    }
    pbVar11 = (byte *)(uVar16 * uVar14 + uVar18 + iVar3);
    puVar6 = (ushort *)
             ((uint)*(byte *)(iVar13 + param_1 * 0x18 + 0x12) * 0x800 + 0x6000000 +
             (uVar10 << iVar7) + (uVar8 & uVar18));
    bVar1 = *(byte *)(iVar13 + *(char *)(iVar17 + 10) * 0x18 + 0x12);
    uVar9 = bVar1 & 7;
    iVar13 = 1 << iVar7 * 2;
    pbVar12 = (byte *)(uVar16 * iVar4 + uVar18 + iVar3);
    iVar3 = uVar9 << 5;
    if ((bVar1 & 7) == 0) {
      if ((uVar18 & 1) == 0) {
        puVar5 = puVar6;
        uVar9 = uVar10;
        if ((int)uVar10 < (int)uVar15) {
          do {
            uVar9 = uVar9 + 1;
            *puVar5 = (ushort)*pbVar11 | *puVar5 & 0xff00;
            pbVar11 = pbVar11 + uVar16;
            puVar5 = (ushort *)((int)puVar5 + uVar15);
          } while (uVar9 != uVar15);
          if (uVar10 == 0) {
            return in_lr;
          }
          iVar13 = ((uVar8 - uVar10 << iVar7) + uVar15) - iVar13;
        }
        else {
          iVar13 = -iVar13;
        }
        puVar6 = (ushort *)((int)puVar6 + iVar13);
        iVar13 = 0;
        do {
          iVar13 = iVar13 + 1;
          *puVar6 = (ushort)*pbVar12 | *puVar6 & 0xff00;
          pbVar12 = pbVar12 + uVar16;
          puVar6 = (ushort *)((int)puVar6 + uVar15);
        } while (iVar13 < (int)uVar10);
      }
      else {
        uVar9 = uVar10;
        puVar5 = puVar6;
        if ((int)uVar10 < (int)uVar15) {
          do {
            uVar9 = uVar9 + 1;
            *(ushort *)((int)puVar5 + -1) =
                 (ushort)*pbVar11 << 8 | *(ushort *)((int)puVar5 + -1) & 0xff;
            pbVar11 = pbVar11 + uVar16;
            puVar5 = (ushort *)((int)puVar5 + uVar15);
          } while (uVar9 != uVar15);
          if (uVar10 == 0) {
            return in_lr;
          }
          iVar13 = (int)puVar6 + (((uVar8 - uVar10 << iVar7) + uVar15) - iVar13);
        }
        else {
          iVar13 = (int)puVar6 - iVar13;
        }
        do {
          iVar3 = iVar3 + 1;
          *(ushort *)(iVar13 + -1) = (ushort)*pbVar12 << 8 | *(ushort *)(iVar13 + -1) & 0xff;
          iVar13 = iVar13 + uVar15;
          pbVar12 = pbVar12 + uVar16;
        } while (iVar3 < (int)uVar10);
      }
    }
    else {
      sVar2 = (short)((uVar9 << 0x15) >> 0x10);
      if ((uVar18 & 1) == 0) {
        uVar9 = uVar10;
        puVar5 = puVar6;
        if ((int)uVar10 < (int)uVar15) {
          do {
            uVar9 = uVar9 + 1;
            *puVar5 = *puVar5 & 0xff00 | sVar2 + (ushort)*pbVar11;
            pbVar11 = pbVar11 + uVar16;
            puVar5 = (ushort *)((int)puVar5 + uVar15);
          } while (uVar9 != uVar15);
          if (uVar10 == 0) {
            return in_lr;
          }
          iVar13 = ((uVar8 - uVar10 << iVar7) + uVar15) - iVar13;
        }
        else {
          iVar13 = -iVar13;
        }
        puVar6 = (ushort *)((int)puVar6 + iVar13);
        iVar13 = 0;
        do {
          iVar13 = iVar13 + 1;
          *puVar6 = *puVar6 & 0xff00 | (ushort)*pbVar12 + sVar2;
          pbVar12 = pbVar12 + uVar16;
          puVar6 = (ushort *)((int)puVar6 + uVar15);
        } while (iVar13 < (int)uVar10);
      }
      else {
        uVar9 = uVar10;
        puVar5 = puVar6;
        if ((int)uVar10 < (int)uVar15) {
          do {
            *(ushort *)((int)puVar5 + -1) =
                 ((ushort)*pbVar11 + sVar2) * 0x100 | *(ushort *)((int)puVar5 + -1) & 0xff;
            uVar9 = uVar9 + 1;
            pbVar11 = pbVar11 + uVar16;
            puVar5 = (ushort *)((int)puVar5 + uVar15);
          } while (uVar9 != uVar15);
          if (uVar10 == 0) {
            return in_lr;
          }
          iVar13 = ((uVar8 - uVar10 << iVar7) + uVar15) - iVar13;
        }
        else {
          iVar13 = -iVar13;
        }
        iVar13 = (int)puVar6 + iVar13;
        iVar3 = 0;
        do {
          iVar3 = iVar3 + 1;
          *(ushort *)(iVar13 + -1) =
               ((ushort)*pbVar12 + sVar2) * 0x100 | *(ushort *)(iVar13 + -1) & 0xff;
          iVar13 = iVar13 + uVar15;
          pbVar12 = pbVar12 + uVar16;
        } while (iVar3 < (int)uVar10);
      }
    }
  }
  return in_lr;
}


// Function: FUN_080038d8

undefined4 FUN_080038d8(int param_1,int param_2)

{
  undefined4 in_lr;
  
  FUN_080035c0(param_1,(1 << (((uint)*(byte *)(param_1 * 0x18 + DAT_08003904 + 5) << 0x1a) >> 0x1e)
                             + 5) + -1 + param_2);
  return in_lr;
}


// Function: FUN_08003908

undefined4 FUN_08003908(int param_1,undefined4 param_2,undefined4 param_3)

{
  byte bVar1;
  int iVar2;
  uint extraout_r1;
  uint extraout_r1_00;
  int extraout_r1_01;
  int iVar3;
  uint extraout_r1_02;
  int extraout_r1_03;
  int iVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  undefined4 in_lr;
  int local_30;
  
  iVar2 = DAT_08003a90;
  iVar4 = *(int *)(DAT_08003a90 + param_1 * 0x18);
  if (iVar4 == 0) {
    return in_lr;
  }
  iVar8 = DAT_08003a90 + param_1 * 0x18;
  uVar10 = (uint)*(ushort *)(iVar8 + 0xe);
  uVar5 = (uint)*(ushort *)(iVar8 + 0x10);
  thunk_FUN_08016924(param_2,uVar10);
  if ((int)extraout_r1 < 0) {
    uVar9 = extraout_r1 + uVar10;
    thunk_FUN_08016924(param_3,uVar5);
    uVar7 = extraout_r1_02;
    if ((int)extraout_r1_02 < 0) {
      uVar7 = extraout_r1_02 + uVar5;
    }
    uVar5 = uVar9 & 0x1f;
    local_30 = 0x20 - uVar5;
    thunk_FUN_08016924(local_30 + uVar9,uVar10);
    iVar3 = extraout_r1_03;
    if (extraout_r1_03 < 0) {
      iVar3 = extraout_r1_03 + uVar10;
    }
  }
  else {
    thunk_FUN_08016924(param_3,uVar5);
    uVar7 = extraout_r1_00;
    if ((int)extraout_r1_00 < 0) {
      uVar7 = extraout_r1_00 + uVar5;
    }
    uVar5 = extraout_r1 & 0x1f;
    local_30 = 0x20 - uVar5;
    thunk_FUN_08016924(extraout_r1 + local_30,uVar10);
    uVar9 = extraout_r1;
    iVar3 = extraout_r1_01;
  }
  if ((*(char *)(iVar8 + 9) != '\0') && (*(char *)(iVar8 + 0xd) != '\0')) {
    bVar1 = *(byte *)(iVar2 + param_1 * 0x18 + 0x12);
    iVar11 = (*(byte *)(iVar2 + *(char *)(iVar8 + 8) * 0x18 + 0x12) & 7) << 6;
    iVar2 = FUN_08009cac(iVar8 + 0xc);
    if (iVar2 == 1) {
      iVar11 = iVar11 >> 1;
    }
    if (*(char *)(iVar8 + 0xd) != '\0') {
      iVar2 = iVar4 + (uVar10 * uVar7 + uVar9) * 2;
      iVar4 = iVar4 + (uVar10 * uVar7 + iVar3) * 2;
      iVar6 = (uint)bVar1 * 0x800 + 0x6000000 + ((uVar7 & 0x1f) * 0x20 + uVar5) * 2;
      iVar3 = iVar6 + uVar5 * -2;
      if (iVar11 != 0 || *(char *)(iVar8 + 0xc) != 0) {
        uVar10 = *(char *)(iVar8 + 0xc) * 0x1000 + iVar11;
        FUN_08001ef4(iVar2,local_30,uVar10 & 0xffff);
        FUN_08001ef4(iVar4,uVar5,uVar10 & 0xffff,iVar3);
        return in_lr;
      }
      thunk_FUN_08016940(iVar6,iVar2,local_30 << 1);
      thunk_FUN_08016940(iVar3,iVar4,uVar5 * 2);
      return in_lr;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08003aa0,DAT_08003a9c,DAT_08003a98,0x1ac,DAT_08003a94);
}


// Function: FUN_08003aa4

undefined4 FUN_08003aa4(int param_1,undefined4 param_2,undefined4 param_3)

{
  byte bVar1;
  short sVar2;
  int iVar3;
  short *psVar4;
  uint extraout_r1;
  uint extraout_r1_00;
  int extraout_r1_01;
  int extraout_r1_02;
  uint extraout_r1_03;
  uint uVar5;
  short *psVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  short *psVar10;
  int iVar11;
  short *psVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  undefined4 in_lr;
  uint local_34;
  
  iVar3 = DAT_08003c7c;
  iVar7 = *(int *)(DAT_08003c7c + param_1 * 0x18);
  if (iVar7 == 0) {
    return in_lr;
  }
  iVar14 = DAT_08003c7c + param_1 * 0x18;
  uVar8 = (uint)*(ushort *)(iVar14 + 0xe);
  uVar5 = (uint)*(ushort *)(iVar14 + 0x10);
  thunk_FUN_08016924(param_2,uVar8);
  if ((int)extraout_r1 < 0) {
    thunk_FUN_08016924(param_3,uVar5);
    uVar15 = extraout_r1 + uVar8;
    uVar13 = extraout_r1_03;
  }
  else {
    thunk_FUN_08016924(param_3,uVar5);
    uVar15 = extraout_r1;
    uVar13 = extraout_r1_00;
  }
  if ((int)uVar13 < 0) {
    uVar13 = uVar13 + uVar5;
    local_34 = uVar13 & 0x1f;
    thunk_FUN_08016924((uVar13 + 0x20) - local_34,uVar5);
    iVar11 = extraout_r1_02;
    if (extraout_r1_02 < 0) {
      iVar11 = extraout_r1_02 + uVar5;
    }
  }
  else {
    local_34 = uVar13 & 0x1f;
    thunk_FUN_08016924((uVar13 + 0x20) - local_34,uVar5);
    iVar11 = extraout_r1_01;
  }
  if ((*(char *)(iVar14 + 9) != '\0') && (*(char *)(iVar14 + 0xd) != '\0')) {
    bVar1 = *(byte *)(iVar3 + param_1 * 0x18 + 0x12);
    iVar9 = (*(byte *)(iVar3 + *(char *)(iVar14 + 8) * 0x18 + 0x12) & 7) << 6;
    iVar3 = FUN_08009cac(iVar14 + 0xc);
    if (iVar3 == 1) {
      iVar9 = iVar9 >> 1;
    }
    if (*(char *)(iVar14 + 0xd) != '\0') {
      psVar12 = (short *)(iVar7 + (uVar13 * uVar8 + uVar15) * 2);
      psVar10 = (short *)(iVar7 + (uVar8 * iVar11 + uVar15) * 2);
      psVar4 = (short *)((uint)bVar1 * 0x800 + 0x6000000 + (local_34 * 0x20 + (uVar15 & 0x1f)) * 2);
      if (iVar9 == 0 && *(char *)(iVar14 + 0xc) == '\0') {
        psVar6 = psVar4;
        do {
          *psVar6 = *psVar12;
          psVar6 = psVar6 + 0x20;
          psVar12 = psVar12 + uVar8;
        } while (psVar4 + local_34 * -0x20 + 0x400 != psVar6);
        if (local_34 != 0) {
          psVar12 = (short *)((int)psVar4 + DAT_08003c80 + (0x1f - local_34) * 0x40);
          iVar3 = DAT_08003c80 + local_34 * 0x40 + (0x1f - local_34) * 0x40;
          do {
            *psVar12 = *psVar10;
            psVar12 = psVar12 + 0x20;
            psVar10 = psVar10 + uVar8;
          } while ((short *)((int)psVar4 + iVar3) != psVar12);
        }
      }
      else {
        sVar2 = *(char *)(iVar14 + 0xc) * 0x1000 + (short)iVar9;
        psVar6 = psVar4;
        do {
          *psVar6 = sVar2 + *psVar12;
          psVar6 = psVar6 + 0x20;
          psVar12 = psVar12 + uVar8;
        } while (psVar4 + local_34 * -0x20 + 0x400 != psVar6);
        if (local_34 != 0) {
          psVar12 = (short *)((int)psVar4 + DAT_08003c80 + (0x1f - local_34) * 0x40);
          iVar3 = DAT_08003c80 + local_34 * 0x40 + (0x1f - local_34) * 0x40;
          do {
            *psVar12 = sVar2 + *psVar10;
            psVar12 = psVar12 + 0x20;
            psVar10 = psVar10 + uVar8;
          } while ((short *)((int)psVar4 + iVar3) != psVar12);
        }
      }
      return in_lr;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08003c90,DAT_08003c8c,DAT_08003c88,0x1ac,DAT_08003c84);
}


// Function: FUN_08003c94

undefined4 FUN_08003c94(int param_1,undefined4 param_2,undefined4 param_3)

{
  byte bVar1;
  int iVar2;
  uint extraout_r1;
  uint extraout_r1_00;
  int extraout_r1_01;
  uint extraout_r1_02;
  int extraout_r1_03;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  undefined4 in_lr;
  int local_40;
  int local_34;
  
  iVar2 = DAT_08003e90;
  iVar11 = *(int *)(DAT_08003e90 + param_1 * 0x18);
  if (iVar11 == 0) {
    return in_lr;
  }
  iVar7 = param_1 * 0x18 + DAT_08003e90;
  uVar4 = (uint)*(ushort *)(iVar7 + 0xe);
  uVar5 = (uint)*(ushort *)(iVar7 + 0x10);
  thunk_FUN_08016924(param_2,uVar4);
  if ((int)extraout_r1 < 0) {
    thunk_FUN_08016924(param_3,uVar5);
    uVar13 = extraout_r1 + uVar4;
    uVar9 = extraout_r1_02;
    if ((int)extraout_r1_02 < 0) {
      uVar9 = extraout_r1_02 + uVar5;
    }
    uVar3 = uVar13 & 0x1f;
    local_34 = 0x20 - uVar3;
    thunk_FUN_08016924(local_34 + uVar13,uVar4);
    local_40 = extraout_r1_03;
    if (extraout_r1_03 < 0) {
      local_40 = extraout_r1_03 + uVar4;
    }
  }
  else {
    thunk_FUN_08016924(param_3,uVar5);
    uVar9 = extraout_r1_00;
    if ((int)extraout_r1_00 < 0) {
      uVar9 = extraout_r1_00 + uVar5;
    }
    uVar3 = extraout_r1 & 0x1f;
    local_34 = 0x20 - uVar3;
    thunk_FUN_08016924(local_34 + extraout_r1,uVar4);
    uVar13 = extraout_r1;
    local_40 = extraout_r1_01;
  }
  if ((*(char *)(iVar7 + 9) != '\0') && (*(char *)(iVar7 + 0xd) != '\0')) {
    bVar1 = *(byte *)(param_1 * 0x18 + iVar2 + 0x12);
    iVar10 = (*(byte *)(*(char *)(iVar7 + 8) * 0x18 + iVar2 + 0x12) & 7) << 6;
    iVar2 = FUN_08009cac(iVar7 + 0xc);
    if (iVar2 == 1) {
      iVar10 = iVar10 >> 1;
    }
    if (*(char *)(iVar7 + 0xd) != '\0') {
      iVar2 = (uint)bVar1 * 0x800 + 0x6000000;
      iVar14 = uVar9 + 0x1f;
      if (iVar10 != 0 || *(char *)(iVar7 + 0xc) != 0) {
        uVar12 = uVar9 - uVar5;
        uVar6 = *(char *)(iVar7 + 0xc) * 0x1000 + iVar10 & 0xffff;
        do {
          uVar8 = uVar9;
          if ((int)uVar5 <= (int)uVar9) {
            uVar8 = uVar12;
          }
          iVar7 = iVar2 + ((uVar8 & 0x1f) * 0x20 + uVar3) * 2;
          FUN_08001ef4((uVar8 * uVar4 + uVar13) * 2 + iVar11,local_34,uVar6,iVar7);
          FUN_08001ef4((uVar8 * uVar4 + local_40) * 2 + iVar11,uVar3,uVar6,iVar7 + uVar3 * -2);
          uVar9 = uVar9 + 1;
          uVar12 = uVar12 + 1;
        } while ((int)uVar9 <= iVar14);
        return in_lr;
      }
      uVar6 = uVar9 - uVar5;
      do {
        uVar12 = uVar9;
        if ((int)uVar5 <= (int)uVar9) {
          uVar12 = uVar6;
        }
        iVar7 = iVar2 + ((uVar12 & 0x1f) * 0x20 + uVar3) * 2;
        thunk_FUN_08016940(iVar7,(uVar12 * uVar4 + uVar13) * 2 + iVar11,local_34 << 1);
        thunk_FUN_08016940(iVar7 + uVar3 * -2,(uVar12 * uVar4 + local_40) * 2 + iVar11,uVar3 * 2);
        uVar9 = uVar9 + 1;
        uVar6 = uVar6 + 1;
      } while ((int)uVar9 <= iVar14);
      return in_lr;
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08003ea0,DAT_08003e9c,DAT_08003e98,0x1ac,DAT_08003e94);
}


// Function: FUN_08003ea4

undefined4 FUN_08003ea4(int param_1,char *param_2,char *param_3)

{
  char cVar1;
  int iVar2;
  char cVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  char *pcVar10;
  int unaff_r8;
  int unaff_r9;
  undefined4 in_lr;
  int local_40;
  char *local_3c;
  uint local_30;
  int local_2c [2];
  
  iVar4 = FUN_08009cac(param_3);
  iVar2 = DAT_0800412c;
  iVar8 = (int)*param_2;
  iVar5 = iVar8 * 2;
  uVar6 = (int)(uint)*(ushort *)(DAT_0800412c + iVar8 * 0x18 + 0xe) >> 4;
  if (iVar4 == 1) {
    if ((0x800 < uVar6) || ((uVar6 == 0 || ((uVar6 & 1) != 0)))) goto LAB_08004090;
LAB_08003eea:
    iVar7 = param_1 * 2;
    unaff_r8 = param_1 * 0x18;
    unaff_r9 = DAT_0800412c + unaff_r8;
    if (*(char *)(unaff_r9 + 9) != '\0') {
      if (*(char *)(unaff_r9 + 0xd) != '\0') {
        local_40 = (*(byte *)(DAT_0800412c + *(char *)(unaff_r9 + 8) * 0x18 + 0x12) & 7) << 6;
        iVar5 = FUN_08009cac(unaff_r9 + 0xc);
        if (iVar5 == 1) {
          local_40 = local_40 >> 1;
        }
        if (*(char *)(unaff_r9 + 0xd) == '\0') goto LAB_0800406a;
        cVar1 = *(char *)(unaff_r9 + 0xc);
        local_3c = (char *)(iVar2 + unaff_r8 + 8);
        iVar8 = (int)*param_2;
        if (*(char *)(iVar2 + param_1 * 0x18 + 9) == '\0') {
          iVar5 = iVar8 << 1;
          goto LAB_08003f5e;
        }
        cVar3 = *local_3c;
        iVar5 = iVar8 << 1;
        if (cVar3 != iVar8) goto LAB_08003f1a;
        goto LAB_08003f96;
      }
      local_3c = (char *)(DAT_0800412c + unaff_r8 + 8);
      cVar3 = *(char *)(DAT_0800412c + unaff_r8 + 8);
      if (iVar8 != cVar3) {
        cVar1 = -1;
        local_40 = -1;
LAB_08003f1a:
        iVar5 = (int)(uint)*(byte *)(iVar2 + (iVar5 + iVar8) * 8 + 0x12) >> 3;
        if ((int)(uint)*(byte *)(iVar2 + *(char *)(iVar2 + param_1 * 0x18 + 8) * 0x18 + 0x12) >> 3
            != iVar5) goto LAB_08003f68;
        goto LAB_08003f44;
      }
      goto LAB_080040b2;
    }
    local_3c = (char *)(DAT_0800412c + unaff_r8 + 8);
    cVar1 = -1;
    local_40 = -1;
LAB_08003f5e:
    iVar5 = (int)(uint)*(byte *)(iVar2 + (iVar5 + iVar8) * 8 + 0x12) >> 3;
LAB_08003f68:
    iVar9 = iVar2 + param_1 * 0x18;
    FUN_080059d4(*(undefined1 *)(iVar9 + 0x12),iVar5);
    iVar8 = (int)*param_2;
    if (*(char *)(iVar9 + 9) == '\0') {
      *local_3c = *param_2;
      *param_2 = -1;
      *(undefined1 *)(iVar9 + 9) = 1;
    }
    else {
      cVar3 = *local_3c;
LAB_08003f44:
      *local_3c = (char)iVar8;
      *param_2 = cVar3;
    }
LAB_08003f96:
    pcVar10 = (char *)(iVar2 + unaff_r8 + 0xc);
    if (*(char *)(iVar2 + param_1 * 0x18 + 0xd) == '\0') goto LAB_08003fc2;
    if (*pcVar10 != *param_3) {
      iVar5 = FUN_08009cac(pcVar10);
      if (iVar5 != iVar4) goto LAB_08003fc2;
      goto LAB_08003fd2;
    }
  }
  else {
    if ((uVar6 < 0x401) && (uVar6 != 0)) goto LAB_08003eea;
LAB_08004090:
    local_30 = uVar6;
    local_2c[0] = iVar4;
    FUN_08003110(DAT_08004150,DAT_0800414c,DAT_08004148,DAT_08004154,DAT_08004144,&local_30,
                 DAT_08004140,local_2c);
    iVar7 = unaff_r8;
LAB_080040b2:
    cVar1 = -1;
    local_40 = -1;
    pcVar10 = (char *)(iVar2 + unaff_r8 + 0xc);
LAB_08003fc2:
    FUN_08005a68(*(undefined1 *)(iVar2 + (iVar7 + param_1) * 8 + 0x12),iVar4);
LAB_08003fd2:
    iVar4 = iVar2 + (iVar7 + param_1) * 8;
    if (*(char *)(iVar4 + 0xd) == '\0') {
      *pcVar10 = *param_3;
      *param_3 = -1;
      *(undefined1 *)(iVar4 + 0xd) = 1;
    }
    else {
      cVar3 = *pcVar10;
      *pcVar10 = *param_3;
      *param_3 = cVar3;
    }
  }
  if ((*(char *)(unaff_r9 + 9) != '\0') && (*(char *)(unaff_r9 + 0xd) != '\0')) {
    iVar5 = (*(byte *)(iVar2 + *(char *)(unaff_r9 + 8) * 0x18 + 0x12) & 7) << 6;
    iVar4 = FUN_08009cac(unaff_r9 + 0xc);
    if (iVar4 == 1) {
      iVar5 = iVar5 >> 1;
    }
    if (iVar5 == local_40) {
      if (*(char *)(unaff_r9 + 0xd) == '\0') goto LAB_0800406a;
      if (*(char *)(unaff_r9 + 0xc) == cVar1) {
        return in_lr;
      }
    }
    iVar4 = iVar2 + (iVar7 + param_1) * 8;
    *(byte *)(iVar4 + 0x16) = *(byte *)(iVar4 + 0x16) | 2;
    *(undefined1 *)(iVar2 + 0x1e1) = 1;
    return in_lr;
  }
LAB_0800406a:
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_0800413c,DAT_08004138,DAT_08004134,0x1ac,DAT_08004130);
}


// Function: FUN_08004158

undefined4 FUN_08004158(int param_1,char *param_2)

{
  byte bVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  char cVar5;
  char *pcVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  undefined4 in_lr;
  int local_30;
  undefined4 local_2c [2];
  
  iVar3 = DAT_08004374;
  iVar9 = param_1 * 0x18;
  pcVar6 = (char *)(DAT_08004374 + iVar9 + 8);
  if ((*(char *)(DAT_08004374 + iVar9 + 9) != '\0') && ((int)*pcVar6 == (int)*param_2)) {
    return in_lr;
  }
  if (*(char *)(DAT_08004374 + param_1 * 0x18 + 0xd) == '\0') goto LAB_08004362;
  uVar7 = (int)(uint)*(ushort *)(DAT_08004374 + *param_2 * 0x18 + 0xe) >> 4;
  iVar8 = DAT_08004374 + iVar9 + 0xc;
  iVar4 = FUN_08009cac(iVar8);
  if (iVar4 == 1) {
    if ((uVar7 < 0x801) && ((uVar7 != 0 && ((uVar7 & 1) == 0)))) {
LAB_080041d6:
      iVar4 = iVar3 + param_1 * 0x18;
      iVar9 = iVar3 + iVar9;
      if (*(char *)(iVar4 + 9) == '\0') {
        iVar4 = -1;
        iVar8 = (int)(uint)*(byte *)(iVar3 + *param_2 * 0x18 + 0x12) >> 3;
LAB_080042e6:
        FUN_080059d4(*(undefined1 *)(iVar3 + param_1 * 0x18 + 0x12),iVar8);
        cVar5 = *param_2;
      }
      else {
        if ((*(char *)(iVar9 + 9) == '\0') || (*(char *)(iVar9 + 0xd) == '\0')) goto LAB_080042fa;
        bVar1 = *(byte *)(iVar3 + *(char *)(iVar4 + 8) * 0x18 + 0x12);
        iVar4 = (*(byte *)(iVar3 + *(char *)(iVar9 + 8) * 0x18 + 0x12) & 7) << 6;
        iVar8 = FUN_08009cac(iVar9 + 0xc);
        if (iVar8 == 1) {
          iVar4 = iVar4 >> 1;
        }
        cVar5 = *param_2;
        iVar8 = (int)(uint)*(byte *)(iVar3 + cVar5 * 0x18 + 0x12) >> 3;
        if ((int)(uint)bVar1 >> 3 != iVar8) goto LAB_080042e6;
      }
      iVar8 = iVar3 + param_1 * 0x18;
      if (*(char *)(iVar8 + 9) == '\0') {
        *pcVar6 = cVar5;
        *param_2 = -1;
        *(undefined1 *)(iVar8 + 9) = 1;
      }
      else {
        cVar2 = *pcVar6;
        *pcVar6 = cVar5;
        *param_2 = cVar2;
      }
      if ((*(char *)(iVar9 + 9) != '\0') && (*(char *)(iVar9 + 0xd) != '\0')) {
        iVar8 = (*(byte *)(iVar3 + *(char *)(iVar9 + 8) * 0x18 + 0x12) & 7) << 6;
        iVar9 = FUN_08009cac(iVar9 + 0xc);
        if (iVar9 == 1) {
          iVar8 = iVar8 >> 1;
        }
        if (iVar4 != iVar8) {
          iVar9 = iVar3 + param_1 * 0x18;
          *(byte *)(iVar9 + 0x16) = *(byte *)(iVar9 + 0x16) | 2;
          *(undefined1 *)(iVar3 + 0x1e1) = 1;
        }
        return in_lr;
      }
LAB_080042fa:
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_08004384,DAT_08004380,DAT_0800437c,0x1ac,DAT_08004378);
    }
  }
  else if ((uVar7 < 0x401) && (uVar7 != 0)) goto LAB_080041d6;
  local_30 = (int)(uint)*(ushort *)(iVar3 + *param_2 * 0x18 + 0xe) >> 4;
  if (*(char *)(iVar3 + param_1 * 0x18 + 0xd) != '\0') {
    local_2c[0] = FUN_08009cac(iVar8);
    FUN_08002bd8(DAT_08004398,DAT_08004394,DAT_08004390,DAT_0800439c,DAT_0800438c,&local_30,
                 DAT_08004388,local_2c);
  }
LAB_08004362:
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08004384,DAT_08004380,DAT_0800437c,0x1b6,DAT_08004378);
}


// Function: FUN_080043a0

undefined4 FUN_080043a0(int param_1,char *param_2)

{
  char cVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  undefined4 in_lr;
  uint local_30;
  int local_2c [2];
  
  iVar3 = DAT_08004584;
  iVar9 = param_1 * 0x18;
  pcVar6 = (char *)(DAT_08004584 + iVar9 + 0xc);
  if ((*(char *)(DAT_08004584 + iVar9 + 0xd) != '\0') && (*pcVar6 == *param_2)) {
    return in_lr;
  }
  iVar4 = FUN_08009cac(param_2);
  iVar7 = iVar3 + param_1 * 0x18;
  if (*(char *)(iVar7 + 9) == '\0') goto LAB_08004570;
  local_30 = (int)(uint)*(ushort *)(iVar3 + *(char *)(iVar7 + 8) * 0x18 + 0xe) >> 4;
  if (iVar4 == 1) {
    if ((local_30 < 0x801) && ((local_30 != 0 && ((local_30 & 1) == 0)))) {
LAB_08004416:
      iVar9 = iVar3 + iVar9;
      if (*(char *)(iVar3 + param_1 * 0x18 + 0xd) == '\0') {
        iVar8 = -1;
        cVar2 = -1;
LAB_0800442c:
        FUN_08005a68(*(undefined1 *)(iVar3 + param_1 * 0x18 + 0x12),iVar4);
      }
      else {
        iVar7 = FUN_08009cac(pcVar6);
        if ((*(char *)(iVar9 + 9) == '\0') || (*(char *)(iVar9 + 0xd) == '\0')) goto LAB_08004518;
        iVar8 = (*(byte *)(iVar3 + *(char *)(iVar9 + 8) * 0x18 + 0x12) & 7) << 6;
        iVar5 = FUN_08009cac(iVar9 + 0xc);
        if (iVar5 == 1) {
          iVar8 = iVar8 >> 1;
        }
        if (*(char *)(iVar9 + 0xd) == '\0') goto LAB_08004518;
        cVar2 = *(char *)(iVar9 + 0xc);
        if (iVar7 != iVar4) goto LAB_0800442c;
      }
      iVar4 = iVar3 + param_1 * 0x18;
      if (*(char *)(iVar4 + 0xd) == '\0') {
        *pcVar6 = *param_2;
        *param_2 = -1;
        *(undefined1 *)(iVar4 + 0xd) = 1;
      }
      else {
        cVar1 = *pcVar6;
        *pcVar6 = *param_2;
        *param_2 = cVar1;
      }
      if ((*(char *)(iVar9 + 9) != '\0') && (*(char *)(iVar9 + 0xd) != '\0')) {
        iVar7 = (*(byte *)(iVar3 + *(char *)(iVar9 + 8) * 0x18 + 0x12) & 7) << 6;
        iVar4 = FUN_08009cac(iVar9 + 0xc);
        if (iVar4 == 1) {
          iVar7 = iVar7 >> 1;
        }
        if (iVar8 == iVar7) {
          if (*(char *)(iVar9 + 0xd) == '\0') goto LAB_08004518;
          if (*(char *)(iVar9 + 0xc) == cVar2) {
            return in_lr;
          }
        }
        iVar9 = iVar3 + param_1 * 0x18;
        *(byte *)(iVar9 + 0x16) = *(byte *)(iVar9 + 0x16) | 2;
        *(undefined1 *)(iVar3 + 0x1e1) = 1;
        return in_lr;
      }
LAB_08004518:
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_08004594,DAT_08004590,DAT_0800458c,0x1ac,DAT_08004588);
    }
  }
  else if ((local_30 < 0x401) && (local_30 != 0)) goto LAB_08004416;
  local_2c[0] = iVar4;
  FUN_08002bd8(DAT_080045a8,DAT_080045a4,DAT_080045a0,DAT_080045ac,DAT_0800459c,&local_30,
               DAT_08004598,local_2c);
LAB_08004570:
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08004594,DAT_08004590,DAT_0800458c,0x1b6,DAT_08004588);
}


// Function: FUN_080045b0

undefined8 FUN_080045b0(int param_1,int param_2,char *param_3,char *param_4)

{
  char cVar1;
  char cVar2;
  byte bVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  char cVar10;
  undefined4 in_lr;
  char local_30 [4];
  undefined4 local_2c [2];
  
  iVar6 = DAT_08004860;
  bVar3 = *(byte *)(DAT_08004860 + 0x14);
  do {
    uVar7 = (uint)bVar3;
    if (uVar7 == 0x11) {
      uVar7 = 0xffffffff;
LAB_08004722:
      return CONCAT44(in_lr,uVar7);
    }
    if (param_2 == *(int *)(DAT_08004860 + uVar7 * 0x18)) {
      iVar9 = DAT_08004860 + uVar7 * 0x18;
      bVar3 = *(byte *)(iVar9 + 0x15);
      if (((((-1 < (int)((uint)bVar3 << 0x19)) &&
            ((uint)*(ushort *)(iVar9 + 0xe) == *(uint *)(param_1 + 4))) &&
           (*(uint *)(param_1 + 8) == (uint)*(ushort *)(iVar9 + 0x10))) &&
          (((uint)*(byte *)(param_1 + 0xe) == ((uint)bVar3 << 0x1c) >> 0x1e &&
           (bVar3 >> 7 == *(byte *)(param_1 + 0xf))))) &&
         (-1 < (int)((uint)*(byte *)(iVar9 + 0x16) << 0x1f))) {
        cVar10 = *(char *)(iVar9 + 0xd);
        if (*(char *)(iVar9 + 9) == '\0') {
          if (cVar10 != '\0') {
LAB_08004658:
            if (*(char *)(DAT_08004860 + uVar7 * 0x18 + 0xc) != *param_4) goto LAB_080045d0;
            cVar10 = '\x01';
          }
LAB_0800466e:
          iVar4 = uVar7 * 0x18;
          iVar8 = DAT_08004860 + iVar4;
          bVar3 = *(byte *)(iVar8 + 0x15) & 3;
          if (bVar3 == 1) {
            *(int *)(iVar8 + 4) = *(int *)(iVar8 + 4) + 1;
            goto LAB_08004722;
          }
          if (bVar3 != 2) {
            if ((*(byte *)(iVar8 + 0x15) & 3) == 0) {
                    /* WARNING: Subroutine does not return */
              FUN_08002de0(DAT_08004870,DAT_0800486c,DAT_08004868,DAT_08004874,DAT_08004864);
            }
            local_2c[0] = 3;
                    /* WARNING: Subroutine does not return */
            FUN_08002d8c(DAT_08004870,DAT_0800486c,DAT_08004868,DAT_0800487c,DAT_08004878,local_2c);
          }
          iVar5 = *(int *)(DAT_08004860 + 0x1d4);
          if (*(char *)(iVar9 + 9) == '\0') {
            if (cVar10 == '\0') {
              *(undefined4 *)(iVar8 + 4) = 1;
              *(byte *)(iVar8 + 0x15) = *(byte *)(iVar8 + 0x15) & 0xfc | 1;
              *(uint *)(iVar6 + 0x1d4) = iVar5 - (uint)*(byte *)(iVar8 + 0x13);
            }
            else {
              if (*param_4 == *(char *)(DAT_08004860 + 0xc + iVar4)) {
                iVar9 = DAT_08004860 + uVar7 * 0x18;
                *(undefined4 *)(iVar9 + 4) = 1;
                *(byte *)(iVar9 + 0x15) = *(byte *)(iVar9 + 0x15) & 0xfc | 1;
                *(uint *)(iVar6 + 0x1d4) = iVar5 - (uint)*(byte *)(iVar9 + 0x13);
                goto LAB_080046f4;
              }
              iVar9 = DAT_08004860 + uVar7 * 0x18;
              *(undefined4 *)(iVar9 + 4) = 1;
              *(byte *)(iVar9 + 0x15) = *(byte *)(iVar9 + 0x15) & 0xfc | 1;
              *(uint *)(iVar6 + 0x1d4) = iVar5 - (uint)*(byte *)(iVar9 + 0x13);
            }
          }
          else {
            cVar1 = *(char *)(DAT_08004860 + 8 + iVar4);
            cVar2 = *param_3;
            if ((cVar10 != '\0') && (*(char *)(DAT_08004860 + 0xc + iVar4) == *param_4)) {
              iVar9 = DAT_08004860 + uVar7 * 0x18;
              *(undefined4 *)(iVar9 + 4) = 1;
              *(byte *)(iVar9 + 0x15) = *(byte *)(iVar9 + 0x15) & 0xfc | 1;
              *(uint *)(iVar6 + 0x1d4) = iVar5 - (uint)*(byte *)(iVar9 + 0x13);
              if (cVar1 != cVar2) {
LAB_080046f4:
                iVar6 = iVar6 + *param_3 * 0x18;
                local_2c[0] = CONCAT31(local_2c[0]._1_3_,*param_3);
                *(int *)(iVar6 + 4) = *(int *)(iVar6 + 4) + 1;
                FUN_08004158(uVar7,local_2c);
                if (-1 < (char)local_2c[0]) {
                  FUN_080024b8();
                }
              }
              goto LAB_08004722;
            }
            iVar9 = DAT_08004860 + uVar7 * 0x18;
            *(undefined4 *)(iVar9 + 4) = 1;
            *(byte *)(iVar9 + 0x15) = *(byte *)(iVar9 + 0x15) & 0xfc | 1;
            *(uint *)(iVar6 + 0x1d4) = iVar5 - (uint)*(byte *)(iVar9 + 0x13);
            if (cVar1 == cVar2) {
              FUN_08009c84(local_2c,param_4);
              FUN_080043a0(uVar7,local_2c);
              FUN_0800b3a0(local_2c);
              goto LAB_08004722;
            }
          }
          cVar10 = *param_3;
          iVar6 = iVar6 + cVar10 * 0x18;
          *(int *)(iVar6 + 4) = *(int *)(iVar6 + 4) + 1;
          FUN_08009c84(local_2c,param_4);
          local_30[0] = cVar10;
          FUN_08003ea4(uVar7,local_30,local_2c);
          iVar6 = (int)local_30[0];
          FUN_0800b3a0(local_2c);
          if (-1 < iVar6) {
            FUN_080024b8(iVar6);
          }
          goto LAB_08004722;
        }
        if (cVar10 == '\0') {
          if (*param_3 == *(char *)(iVar9 + 8)) goto LAB_0800466e;
        }
        else if (*param_3 == *(char *)(iVar9 + 8)) goto LAB_08004658;
      }
    }
LAB_080045d0:
    bVar3 = *(byte *)(DAT_08004860 + uVar7 * 0x18 + 0x14);
  } while( true );
}


// Function: FUN_08004880

undefined4 FUN_08004880(int *param_1,undefined4 param_2)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  undefined4 in_lr;
  
  iVar7 = *param_1;
  if (iVar7 == 0) {
    return in_lr;
  }
  bVar1 = *(byte *)((int)param_1 + 0x15);
  uVar2 = (uint)bVar1;
  if ((int)(uVar2 << 0x19) < 0) {
    FUN_08002d24(iVar7,(uVar2 << 0x1c) >> 0x1e,*(undefined2 *)((int)param_1 + 0xe),param_2,
                 (uint)*(byte *)((int)param_1 + 0x12) * 0x800 + 0x6000000);
    return in_lr;
  }
  if ((int)((uint)*(byte *)((int)param_1 + 0x16) << 0x1f) < 0) {
    if ((char)bVar1 < '\0') {
      return in_lr;
    }
    if (*(char *)((int)param_1 + 0xb) != '\0') {
      iVar8 = (uint)*(byte *)((int)param_1 + 0x12) * 0x800 + 0x6000000;
      bVar1 = *(byte *)(DAT_08004a38 + *(char *)((int)param_1 + 10) * 0x18 + 0x12);
      uVar3 = (uint)*(ushort *)((int)param_1 + 0xe);
      uVar2 = (uVar2 << 0x1c) >> 0x1e;
      iVar6 = (int)(uVar3 * *(ushort *)(param_1 + 4)) >> 1;
      if ((bVar1 & 7) != 0) {
        if (uVar2 != 0) {
          if (uVar2 == 2) {
            FUN_08004a54(iVar7,iVar8,uVar3,DAT_08004a50);
            iVar7 = iVar8;
          }
          else if (uVar2 == 3) {
            FUN_080165a4(iVar7,iVar8);
            iVar7 = iVar8;
          }
          else {
            FUN_08004a54(iVar7,iVar8,uVar3,DAT_08004a4c);
            iVar7 = iVar8;
          }
        }
        FUN_08001ef4(iVar7,iVar6,(bVar1 & 7) * 0x2020,iVar8);
        return in_lr;
      }
      FUN_08002d24(iVar7,uVar2,iVar6,param_2,iVar8);
      return in_lr;
    }
  }
  else {
    if ((char)bVar1 < '\0') {
      return in_lr;
    }
    if ((*(char *)((int)param_1 + 9) != '\0') && (*(char *)((int)param_1 + 0xd) != '\0')) {
      uVar2 = (uVar2 << 0x1c) >> 0x1e;
      bVar1 = *(byte *)((int)param_1 + 0x12);
      iVar8 = (*(byte *)(DAT_08004a38 + (char)param_1[2] * 0x18 + 0x12) & 7) << 6;
      iVar6 = FUN_08009cac(param_1 + 3);
      if (iVar6 == 1) {
        iVar8 = iVar8 >> 1;
      }
      if (*(char *)((int)param_1 + 0xd) != '\0') {
        iVar4 = (uint)bVar1 * 0x800 + 0x6000000;
        iVar6 = (int)(char)param_1[3];
        iVar5 = (uint)*(ushort *)((int)param_1 + 0xe) * (uint)*(ushort *)(param_1 + 4);
        if (uVar2 == 0) {
          if (iVar8 != 0 || iVar6 != 0) goto LAB_080049aa;
        }
        else if (iVar8 != 0 || iVar6 != 0) {
          if (uVar2 == 2) {
            FUN_08004a54(iVar7,iVar4,2,DAT_08004a50);
            iVar7 = iVar4;
          }
          else if (uVar2 == 3) {
            FUN_080165a4();
            iVar7 = iVar4;
          }
          else {
            FUN_08004a54(iVar7,iVar4,uVar2,DAT_08004a4c);
            iVar7 = iVar4;
          }
LAB_080049aa:
          FUN_08001ef4(iVar7,iVar5,iVar6 * 0x1000 + iVar8 & 0xffff,iVar4);
          return in_lr;
        }
        FUN_08002d24(iVar7,uVar2,iVar5,param_2,iVar4);
        return in_lr;
      }
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08004a48,DAT_08004a44,DAT_08004a40,0x1ac,DAT_08004a3c);
}


// Function: FUN_08004a54

void FUN_08004a54(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08004a54. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08004a58

undefined4 FUN_08004a58(undefined4 param_1)

{
  int iVar1;
  byte *pbVar2;
  int iVar3;
  byte *pbVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_08004aa8;
  iVar3 = *(int *)(DAT_08004aa8 + 0x1d8);
  if (iVar3 != 0) {
    if (0 < iVar3) {
      pbVar2 = (byte *)(DAT_08004aa8 + 0x1ac);
      pbVar4 = pbVar2 + iVar3;
      do {
        iVar3 = iVar1 + (uint)*pbVar2 * 0x18;
        *(byte *)(iVar3 + 0x16) = *(byte *)(iVar3 + 0x16) & 0xfd;
        pbVar2 = pbVar2 + 1;
        FUN_08004880(iVar3,param_1);
      } while (pbVar2 != pbVar4);
    }
    *(undefined4 *)(iVar1 + 0x1d8) = 0;
  }
  return in_lr;
}


// Function: FUN_08004aac

undefined4 FUN_08004aac(void)

{
  int iVar1;
  byte *pbVar2;
  int iVar3;
  byte *pbVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_08004af0;
  iVar3 = *(int *)(DAT_08004af0 + 0x1dc);
  if (iVar3 != 0) {
    if (0 < iVar3) {
      pbVar2 = (byte *)(DAT_08004af0 + 0x1bc);
      pbVar4 = pbVar2 + iVar3;
      do {
        iVar3 = iVar1 + (uint)*pbVar2 * 0x18;
        *(byte *)(iVar3 + 0x16) = *(byte *)(iVar3 + 0x16) & 0xfd;
        pbVar2 = pbVar2 + 1;
        FUN_08004880(iVar3,0);
      } while (pbVar2 != pbVar4);
    }
    *(undefined4 *)(iVar1 + 0x1dc) = 0;
  }
  return in_lr;
}


// Function: FUN_08004af4

undefined8 FUN_08004af4(int param_1,int param_2,uint param_3,int *param_4)

{
  byte bVar1;
  char cVar2;
  undefined1 uVar3;
  int iVar4;
  int iVar5;
  char cVar6;
  int iVar7;
  undefined4 uVar8;
  byte bVar9;
  uint uVar10;
  int iVar11;
  char *pcVar12;
  int *piVar13;
  int unaff_r8;
  undefined4 *unaff_r10;
  undefined4 in_lr;
  int local_60;
  int local_5c;
  undefined1 auStack_50 [8];
  int local_48 [2];
  undefined4 local_40 [2];
  char cStack_38;
  char local_37;
  char cStack_36;
  char local_35;
  undefined1 uStack_34;
  char local_33;
  char local_2e;
  undefined1 local_2d;
  undefined1 local_2c;
  
  iVar5 = DAT_08004e44;
  uVar10 = param_4[1];
  piVar13 = (int *)(DAT_08004e44 + param_1 * 0x18);
  if (param_2 != 0) {
    if (*(int *)(DAT_08004e44 + 0x1a8) == 0) {
      FUN_080011bc(DAT_08004fd0,DAT_08004fcc,DAT_08004fc8,DAT_08004fd4,DAT_08004fc4);
LAB_08004f12:
      FUN_080024b8();
      cVar2 = *(char *)((int)unaff_r10 + 0xb);
      *(undefined1 *)((int)piVar13 + 9) = 0;
      cVar6 = *(char *)((int)piVar13 + 0xb);
      pcVar12 = (char *)(iVar5 + local_5c + 10);
      if (cVar2 == '\0') goto LAB_08004b9c;
      iVar7 = (int)*(char *)((int)unaff_r10 + 10);
      if (cVar6 == '\0') {
        *pcVar12 = *(char *)((int)unaff_r10 + 10);
        iVar7 = iVar5 + iVar7 * 0x18;
        *(int *)(iVar7 + 4) = *(int *)(iVar7 + 4) + 1;
        *(undefined1 *)((int)piVar13 + 0xb) = 1;
      }
      else if (iVar7 != *(char *)((int)piVar13 + 10)) {
        if (-1 < *(char *)((int)piVar13 + 10)) {
          FUN_080024b8();
          iVar7 = (int)*(char *)((int)unaff_r10 + 10);
        }
        *(char *)(iVar5 + (unaff_r8 + local_60) * 8 + 10) = (char)iVar7;
        iVar7 = iVar5 + iVar7 * 0x18;
        *(int *)(iVar7 + 4) = *(int *)(iVar7 + 4) + 1;
      }
    }
    else {
      iVar7 = (uint)*(byte *)((int)piVar13 + 0x13) - param_2;
      unaff_r10 = local_40;
      *(char *)((int)piVar13 + 0x13) = (char)param_2;
      FUN_08002f1c(piVar13,iVar7);
      thunk_FUN_080168dc(unaff_r10,0,0x18);
      local_2c = 0x11;
      local_2e = *(char *)((int)piVar13 + 0x12) + *(char *)((int)piVar13 + 0x13);
      local_2d = (char)iVar7;
      iVar7 = *(int *)(iVar5 + 0x1a8) + -1;
      *(int *)(iVar5 + 0x1a8) = iVar7;
      local_60 = (int)*(char *)(iVar5 + iVar7 + 0x198);
      unaff_r8 = local_60 * 2;
      local_5c = local_60 * 0x18;
      *(undefined4 *)(iVar5 + local_5c) = 0;
      piVar13 = (int *)(iVar5 + local_5c);
      piVar13[1] = 0;
      if (*(char *)((int)piVar13 + 9) != '\0') {
        if (-1 < *(char *)(iVar5 + 8 + local_5c)) goto LAB_08004f12;
        *(undefined1 *)((int)piVar13 + 9) = 0;
      }
      cVar6 = *(char *)((int)piVar13 + 0xb);
      pcVar12 = (char *)(iVar5 + local_5c + 10);
LAB_08004b9c:
      if (cVar6 != '\0') {
        if (-1 < *pcVar12) {
          FUN_080024b8();
        }
        *(undefined1 *)(iVar5 + (unaff_r8 + local_60) * 8 + 0xb) = 0;
      }
    }
    iVar7 = iVar5 + (unaff_r8 + local_60) * 8;
    if (*(char *)((int)unaff_r10 + 0xd) == '\0') {
      if (*(char *)(iVar7 + 0xd) == '\0') {
        cVar6 = '\0';
      }
      else {
        FUN_0800b3a0(iVar5 + local_5c + 0xc);
        *(undefined1 *)(iVar7 + 0xd) = 0;
        cVar6 = *(char *)((int)unaff_r10 + 0xd);
      }
    }
    else {
      iVar11 = iVar5 + local_5c + 0xc;
      if (*(char *)(iVar7 + 0xd) == '\0') {
        FUN_08009c84(iVar11,&uStack_34);
        *(undefined1 *)(iVar7 + 0xd) = 1;
        cVar6 = *(char *)((int)unaff_r10 + 0xd);
      }
      else {
        FUN_0800b358(iVar11,&uStack_34);
        cVar6 = *(char *)((int)unaff_r10 + 0xd);
      }
    }
    iVar7 = iVar5 + (unaff_r8 + local_60) * 8;
    *(undefined2 *)(iVar7 + 0xe) = *(undefined2 *)((int)unaff_r10 + 0xe);
    *(undefined2 *)(iVar7 + 0x10) = *(undefined2 *)(unaff_r10 + 4);
    *(undefined2 *)(iVar7 + 0x12) = *(undefined2 *)((int)unaff_r10 + 0x12);
    *(undefined2 *)(iVar7 + 0x14) = *(undefined2 *)(unaff_r10 + 5);
    *(byte *)(iVar7 + 0x16) = *(byte *)((int)unaff_r10 + 0x16) & 3 | *(byte *)(iVar7 + 0x16) & 0xfc;
    iVar11 = iVar5 + param_1 * 0x18;
    *(undefined1 *)(iVar7 + 0x14) = *(undefined1 *)(iVar11 + 0x14);
    *(char *)(iVar11 + 0x14) = (char)local_60;
    piVar13 = (int *)(iVar5 + local_5c);
    if (cVar6 != '\0') {
      FUN_0800b3a0(&uStack_34);
    }
    if ((*(char *)((int)unaff_r10 + 0xb) != '\0') && (-1 < *(char *)((int)unaff_r10 + 10))) {
      FUN_080024b8();
    }
    param_1 = local_60;
    if ((*(char *)((int)unaff_r10 + 9) != '\0') && (-1 < *(char *)(unaff_r10 + 2))) {
      FUN_080024b8();
    }
  }
  bVar1 = *(byte *)((int)param_4 + 0x15);
  iVar7 = *(byte *)((int)piVar13 + 0x13) - uVar10;
  if (*(byte *)((int)piVar13 + 0x13) != uVar10) {
    if (*(int *)(iVar5 + 0x1a8) == 0) {
      FUN_080011bc(DAT_08004fd0,DAT_08004fcc,DAT_08004fc8,DAT_08004fd8,DAT_08004fc4);
      goto LAB_08004f9a;
    }
    bVar9 = *(byte *)((int)piVar13 + 0x12);
    uVar3 = (undefined1)iVar7;
    if ((bVar1 == 0) ||
       (((bVar9 & 7) != 0 &&
        (iVar11 = uVar10 + bVar9 + -1,
        (int)(uint)bVar9 >> 3 == (int)((iVar11 >> 0x1f & 7U) + iVar11) >> 3)))) {
      thunk_FUN_080168dc(local_40,0,0x18);
      local_2c = 0x11;
      local_2e = bVar9 + (char)uVar10;
      local_2d = uVar3;
      FUN_08002568(auStack_50,param_1,local_40);
    }
    else {
      *(undefined1 *)((int)piVar13 + 0x13) = uVar3;
      FUN_08002f1c(piVar13,iVar7);
      thunk_FUN_080168dc(local_40,0,0x18);
      local_2c = 0x11;
      local_2e = *(char *)((int)piVar13 + 0x13) + bVar9;
      FUN_08002568(local_48,param_1,local_40);
      piVar13 = (int *)(iVar5 + local_48[0] * 0x18);
      param_1 = local_48[0];
    }
    if (local_33 != '\0') {
      FUN_0800b3a0(&uStack_34);
    }
    if ((local_35 != '\0') && (-1 < cStack_36)) {
      FUN_080024b8();
    }
    if ((local_37 != '\0') && (-1 < cStack_38)) {
      FUN_080024b8();
    }
  }
  bVar9 = *(byte *)((int)piVar13 + 0x15) & 3;
  if (bVar9 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_08002de0(DAT_08004fd0,DAT_08004fcc,DAT_08004fc8,DAT_08004fe8,DAT_08004fe4);
  }
  if (bVar9 == 2) {
    iVar7 = 0xea;
  }
  else {
    if ((*(byte *)((int)piVar13 + 0x15) & 3) != 0) {
LAB_08004f9a:
      local_40[0] = 3;
                    /* WARNING: Subroutine does not return */
      FUN_08002d8c(DAT_08004fd0,DAT_08004fcc,DAT_08004fc8,DAT_08004fe0,DAT_08004fdc,local_40);
    }
    iVar7 = 0xe8;
  }
  *(uint *)(iVar5 + iVar7 * 2) = *(int *)(iVar5 + iVar7 * 2) - uVar10;
  iVar7 = *param_4;
  *(char *)((int)piVar13 + 0x13) = (char)uVar10;
  uVar8 = *(undefined4 *)(iVar5 + 0x1cc);
  *piVar13 = iVar7;
  *(byte *)((int)piVar13 + 0x15) =
       ((char)uVar8 + -5) * '\x10' & 0x30U | (*(byte *)(param_4 + 6) & 3) << 2 |
       *(byte *)((int)piVar13 + 0x15) & 0xc3;
  if (*(char *)((int)param_4 + 0x11) == '\0') {
    if (*(char *)((int)piVar13 + 9) != '\0') {
      if (-1 < (char)piVar13[2]) {
        FUN_080024b8();
      }
      *(undefined1 *)((int)piVar13 + 9) = 0;
    }
  }
  else if (*(char *)((int)piVar13 + 9) == '\0') {
    *(char *)(piVar13 + 2) = (char)param_4[4];
    *(undefined1 *)(param_4 + 4) = 0xff;
    *(undefined1 *)((int)piVar13 + 9) = 1;
  }
  else {
    iVar11 = piVar13[2];
    *(char *)(piVar13 + 2) = (char)param_4[4];
    *(char *)(param_4 + 4) = (char)iVar11;
  }
  if (*(char *)((int)param_4 + 0x13) == '\0') {
    if (*(char *)((int)piVar13 + 0xb) != '\0') {
      if (-1 < *(char *)((int)piVar13 + 10)) {
        FUN_080024b8();
      }
      *(undefined1 *)((int)piVar13 + 0xb) = 0;
    }
  }
  else if (*(char *)((int)piVar13 + 0xb) == '\0') {
    *(undefined1 *)((int)piVar13 + 10) = *(undefined1 *)((int)param_4 + 0x12);
    *(undefined1 *)((int)param_4 + 0x12) = 0xff;
    *(undefined1 *)((int)piVar13 + 0xb) = 1;
  }
  else {
    uVar3 = *(undefined1 *)((int)piVar13 + 10);
    *(undefined1 *)((int)piVar13 + 10) = *(undefined1 *)((int)param_4 + 0x12);
    *(undefined1 *)((int)param_4 + 0x12) = uVar3;
  }
  if (*(char *)((int)param_4 + 0x15) == '\0') {
    if (*(char *)((int)piVar13 + 0xd) != '\0') {
      FUN_0800b3a0(piVar13 + 3);
      *(undefined1 *)((int)piVar13 + 0xd) = 0;
    }
  }
  else {
    iVar11 = param_4[5];
    if (*(char *)((int)piVar13 + 0xd) == '\0') {
      *(undefined1 *)(param_4 + 5) = 0xff;
      *(char *)(piVar13 + 3) = (char)iVar11;
      *(undefined1 *)((int)piVar13 + 0xd) = 1;
    }
    else {
      iVar4 = piVar13[3];
      *(char *)(piVar13 + 3) = (char)iVar11;
      *(char *)(param_4 + 5) = (char)iVar4;
    }
  }
  *(short *)((int)piVar13 + 0xe) = (short)param_4[2];
  iVar11 = param_4[3];
  piVar13[1] = 1;
  *(short *)(piVar13 + 4) = (short)iVar11;
  bVar9 = *(byte *)((int)param_4 + 0x1a);
  *(byte *)((int)piVar13 + 0x15) =
       *(char *)((int)param_4 + 0x19) << 7 | (bVar1 ^ 1) << 6 | 1 |
       *(byte *)((int)piVar13 + 0x15) & 0x3c;
  *(byte *)((int)piVar13 + 0x16) = *(byte *)((int)piVar13 + 0x16) & 0xfe | bVar9 & 1;
  if (iVar7 != 0) {
    if (param_3 != 0) {
      *(undefined1 *)(iVar5 + 0x1e1) = 1;
      goto LAB_08004dd4;
    }
    FUN_08004880(piVar13,0);
  }
  param_3 = 0;
LAB_08004dd4:
  *(byte *)((int)piVar13 + 0x16) =
       *(byte *)((int)piVar13 + 0x16) & 0xfd | (byte)((param_3 & 1) << 1);
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08004fec

undefined8 FUN_08004fec(int param_1)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  undefined4 uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  undefined4 in_lr;
  int local_30;
  int local_2c;
  
  iVar2 = DAT_080051e4;
  do {
    uVar6 = *(uint *)(param_1 + 4);
    uVar3 = (uint)*(byte *)(iVar2 + 0x14);
    if ((*(int *)(iVar2 + 0x1d4) < (int)uVar6) ||
       ((*(char *)(iVar2 + 0x1e2) == '\0' && (*(char *)(param_1 + 0x18) != '\0')))) {
      if (((int)uVar6 <= *(int *)(iVar2 + 0x1d0)) && (uVar3 != 0x11)) {
LAB_0800504c:
        uVar9 = 0x11;
        local_2c = 0;
        uVar4 = DAT_080051e8;
        do {
          iVar7 = iVar2 + uVar3 * 0x18;
          bVar1 = *(byte *)(iVar7 + 0x15);
          while (uVar11 = uVar3, (bVar1 & 3) == 0) {
            uVar3 = uVar6;
            if (*(char *)(param_1 + 0x1b) == '\0') {
              iVar10 = iVar2 + uVar11 * 0x18;
              uVar8 = (uint)*(byte *)(iVar10 + 0x13);
              local_30 = 0;
              iVar7 = 0;
              if ((int)uVar8 <= (int)uVar6) goto LAB_080050f4;
            }
            else {
              uVar8 = *(byte *)(iVar7 + 0x12) & 7;
              if (*(char *)(param_1 + 0x16) == '\x02') {
                if ((*(byte *)(iVar7 + 0x12) & 7) == 0) goto LAB_0800510e;
LAB_08005090:
                local_30 = 8 - uVar8;
                uVar3 = local_30 + uVar6;
              }
              else {
                iVar7 = 8;
                if (*(char *)(param_1 + 0x16) == '\0') {
                  iVar7 = (-(uint)(*(char *)(param_1 + 0x17) != '\0') & 0x10) + 0x10;
                }
                if (iVar7 < (int)(uVar6 + uVar8)) goto LAB_08005090;
LAB_0800510e:
                local_30 = 0;
              }
              iVar10 = iVar2 + uVar11 * 0x18;
              uVar8 = (uint)*(byte *)(iVar10 + 0x13);
              iVar7 = local_30;
              if ((int)uVar8 <= (int)uVar3) {
LAB_080050f4:
                if (uVar8 == uVar3) {
                  uVar5 = FUN_08004af4(uVar11,local_30,*(undefined1 *)(iVar2 + 0x1e2),param_1);
                  goto LAB_0800518c;
                }
                break;
              }
            }
            local_30 = iVar7;
            if ((int)uVar4 <= (int)uVar8) break;
            uVar3 = (uint)*(byte *)(iVar10 + 0x14);
            uVar9 = uVar11;
            local_2c = local_30;
            if (uVar3 == 0x11) goto LAB_080051d2;
            iVar7 = iVar2 + uVar3 * 0x18;
            uVar4 = uVar8;
            bVar1 = *(byte *)(iVar7 + 0x15);
          }
          uVar3 = (uint)*(byte *)(iVar2 + uVar11 * 0x18 + 0x14);
        } while (uVar3 != 0x11);
        if (uVar9 != 0x11) {
LAB_080051d2:
          uVar5 = FUN_08004af4(uVar9,local_2c,*(undefined1 *)(iVar2 + 0x1e2),param_1);
          goto LAB_0800518c;
        }
      }
    }
    else {
      uVar9 = uVar3;
      if (uVar3 != 0x11) {
        do {
          iVar7 = iVar2 + uVar9 * 0x18;
          if ((*(byte *)(iVar7 + 0x15) & 3) == 2) {
            uVar4 = uVar6;
            if (*(char *)(param_1 + 0x1b) == '\0') {
LAB_0800519e:
              uVar11 = 0;
            }
            else {
              bVar1 = *(byte *)(iVar7 + 0x12);
              uVar11 = bVar1 & 7;
              if (*(char *)(param_1 + 0x16) == '\x02') {
                if ((bVar1 & 7) == 0) goto LAB_08005174;
              }
              else {
                iVar7 = 8;
                if (*(char *)(param_1 + 0x16) == '\0') {
                  iVar7 = (uint)(*(char *)(param_1 + 0x17) != '\0') * 0x10 + 0x10;
                }
                if ((int)(uVar6 + uVar11) <= iVar7) goto LAB_0800519e;
              }
              uVar11 = 8 - uVar11;
              uVar4 = uVar6 + uVar11;
            }
LAB_08005174:
            if (*(byte *)(iVar2 + uVar9 * 0x18 + 0x13) == uVar4) {
              uVar5 = FUN_08004af4(uVar9,uVar11,1,param_1);
              goto LAB_0800518c;
            }
          }
          uVar9 = (uint)*(byte *)(iVar2 + uVar9 * 0x18 + 0x14);
        } while (uVar9 != 0x11);
        if ((int)uVar6 <= *(int *)(iVar2 + 0x1d0)) goto LAB_0800504c;
      }
    }
    if (*(int *)(iVar2 + 0x1d4) == 0) {
      uVar5 = 0xffffffff;
LAB_0800518c:
      return CONCAT44(in_lr,uVar5);
    }
    FUN_08002878();
    *(undefined1 *)(iVar2 + 0x1e2) = 1;
  } while( true );
}


// Function: FUN_080051ec

undefined8 FUN_080051ec(int *param_1,int param_2)

{
  undefined1 uVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined4 in_lr;
  int local_4c;
  uint local_48;
  int local_44;
  int local_40;
  int local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined2 local_30;
  char local_2e;
  undefined1 local_2d;
  undefined1 local_2c;
  undefined1 local_2b;
  undefined2 local_2a;
  
  iVar5 = *param_1;
  uVar4 = param_1[1] - iVar5 >> 5;
  iVar2 = param_1[2];
  uVar1 = *(undefined1 *)((int)param_1 + 9);
  iVar6 = uVar4 * 0x10;
  local_4c = iVar5;
  local_48 = uVar4;
  iVar3 = FUN_08002e28(iVar5,uVar1,iVar6,0);
  if (iVar3 == -1) {
    iVar7 = ((int)((iVar6 >> 0x1f & 0x3ffU) + iVar6) >> 10) + (uint)((uVar4 & 0x3f) != 0);
    local_38 = 1;
    local_2e = (*(byte *)(DAT_08005300 + 0x1e0) ^ 1) << 1;
    local_34 = 0;
    local_2b = 0;
    local_2a = 0x100;
    local_30 = 0;
    local_44 = iVar5;
    local_40 = iVar7;
    local_3c = iVar6;
    local_2d = (char)iVar2;
    local_2c = uVar1;
    iVar3 = FUN_08004fec(&local_44);
    if (local_30._1_1_ != '\0') goto LAB_080052f6;
    while( true ) {
      if ((local_34._3_1_ != '\0') && (-1 < local_34._2_1_)) {
        FUN_080024b8();
      }
      if ((local_34._1_1_ != '\0') && (-1 < (char)local_34)) {
        FUN_080024b8();
      }
      if ((-1 < iVar3) || (param_2 != 0)) break;
      FUN_08002068();
      local_44 = iVar7;
      FUN_08002f98(DAT_08005324,DAT_08005320,DAT_0800531c,DAT_08005328,DAT_08005318,DAT_08005314,
                   &local_4c,DAT_08005310,&local_48,DAT_0800530c,&local_44,DAT_08005308,DAT_08005304
                  );
LAB_080052f6:
      FUN_0800b3a0(&local_30);
    }
  }
  return CONCAT44(in_lr,iVar3);
}


// Function: FUN_0800532c

undefined8
FUN_0800532c(int param_1,undefined4 ****param_2,char *param_3,undefined1 *param_4,char param_5)

{
  char cVar1;
  char cVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  undefined4 ****ppppuVar7;
  int iVar8;
  undefined4 in_lr;
  undefined4 ***local_54 [2];
  int local_4c;
  int local_48;
  undefined4 ***local_44;
  int local_40;
  int local_3c;
  int local_38;
  char local_34;
  undefined1 local_33;
  undefined2 local_32;
  undefined1 local_30;
  char local_2f;
  undefined1 local_2e;
  undefined1 local_2d;
  char local_2c;
  char local_2b;
  undefined2 local_2a;
  
  cVar1 = *(char *)(param_1 + 0xe);
  cVar2 = *(char *)(param_1 + 0xf);
  local_54[0] = param_2;
  uVar4 = FUN_080045b0();
  iVar6 = DAT_08005544;
  if (uVar4 != 0xffffffff) goto LAB_0800543e;
  uVar4 = (uint)param_2 & 3;
  if (((uint)param_2 & 3) == 0) {
    uVar3 = *(ushort *)(DAT_08005544 + *param_3 * 0x18 + 0xe);
    iVar5 = FUN_08009cac(param_4);
    ppppuVar7 = (undefined4 ****)((int)(uint)uVar3 >> 4);
    if (iVar5 == 1) {
      if ((uVar4 + (ppppuVar7 < (undefined4 ****)0x801) != 0) &&
         ((ppppuVar7 != (undefined4 ****)0x0 && (((uint)ppppuVar7 & 1) == 0)))) goto LAB_080053a4;
LAB_0800549a:
      local_48 = (int)(uint)*(ushort *)(iVar6 + *param_3 * 0x18 + 0xe) >> 4;
      local_44 = (undefined4 ***)FUN_08009cac(param_4);
      FUN_08002bd8(DAT_08005564,DAT_08005550,DAT_0800554c,DAT_08005568,DAT_08005560,&local_48,
                   DAT_0800555c,&local_44);
    }
    else {
      if ((uVar4 + (ppppuVar7 < (undefined4 ****)0x401) == 0) || (ppppuVar7 == (undefined4 ****)0x0)
         ) goto LAB_0800549a;
LAB_080053a4:
      if ((cVar1 == '\0') || (cVar2 == '\0')) {
        iVar5 = *(int *)(param_1 + 4);
        iVar6 = *(int *)(param_1 + 8);
        iVar8 = 1;
        if (cVar2 == '\0') {
          uVar4 = iVar5 * iVar6;
          iVar8 = ((int)(((int)uVar4 >> 0x1f & 0x3ffU) + uVar4) >> 10) +
                  (uint)((uVar4 & 0x3ff) != 0);
        }
        local_2d = FUN_08009cac(param_4);
        local_34 = *param_3;
        *param_3 = -1;
        ppppuVar7 = &local_44;
        local_33 = 1;
        local_2f = '\x01';
        local_2e = 3;
        local_30 = *param_4;
        local_32 = 0;
        local_2a = 0;
        *param_4 = 0xff;
        local_44 = param_2;
        local_40 = iVar8;
        local_3c = iVar5;
        local_38 = iVar6;
        local_2c = cVar1;
        local_2b = cVar2;
        uVar4 = FUN_08004fec(ppppuVar7);
        if (local_2f != '\0') goto LAB_0800547e;
        goto LAB_08005410;
      }
    }
    FUN_08002c88(DAT_08005570,DAT_08005550,DAT_0800554c,DAT_08005574,DAT_0800556c);
  }
  else {
    FUN_080012dc(DAT_08005554,DAT_08005550,DAT_0800554c,DAT_08005558,DAT_08005548);
    ppppuVar7 = param_2;
LAB_0800547e:
    FUN_0800b3a0(&local_30);
LAB_08005410:
    if ((*(char *)((int)ppppuVar7 + 0x13) != '\0') && (-1 < *(char *)((int)ppppuVar7 + 0x12))) {
      FUN_080024b8();
    }
    if ((*(char *)((int)ppppuVar7 + 0x11) != '\0') && (-1 < *(char *)(ppppuVar7 + 4))) {
      FUN_080024b8();
    }
    if ((-1 < (int)uVar4) || (param_5 != '\0')) {
LAB_0800543e:
      return CONCAT44(in_lr,uVar4);
    }
  }
  FUN_08002068();
  local_4c = *(int *)(param_1 + 4);
  local_48 = *(int *)(param_1 + 8);
  local_44 = (undefined4 ***)0x1;
  if (cVar2 == '\0') {
    uVar4 = local_48 * local_4c;
    local_44 = (undefined4 ***)
               (((int)(((int)uVar4 >> 0x1f & 0x3ffU) + uVar4) >> 10) + (uint)((uVar4 & 0x3ff) != 0))
    ;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08003028(DAT_08005570,DAT_08005550,DAT_0800554c,DAT_08005594,DAT_08005590,DAT_0800558c,
               local_54,DAT_08005588,&local_4c,DAT_08005584,&local_48,DAT_08005580,ppppuVar7,
               DAT_0800557c,DAT_08005578);
}


// Function: FUN_08005598

undefined8 FUN_08005598(undefined1 *param_1,int param_2,int param_3)

{
  char cVar1;
  undefined1 uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 in_lr;
  char local_20 [4];
  int local_1c;
  
  local_1c = param_3;
  if ((*(char *)(param_2 + 0x26) == '\0') || (*(short *)(param_2 + 0x24) == 1)) {
    if ((-1 < param_3) && (param_3 < (int)(uint)*(ushort *)(param_2 + 0x24))) {
      iVar4 = *(int *)(param_2 + 0x1c);
      iVar3 = *(int *)(param_2 + 0x20);
      iVar5 = *(int *)(param_2 + 0x18);
      cVar1 = FUN_080051ec(param_2,0);
      FUN_0800aff0(&local_1c,param_2 + 0xc);
      local_20[0] = cVar1;
      uVar2 = FUN_0800532c(param_2 + 0x18,iVar5 + param_3 * iVar4 * iVar3 * 2,local_20,&local_1c,0);
      iVar3 = (int)local_20[0];
      FUN_0800b3a0(&local_1c);
      if (-1 < iVar3) {
        FUN_080024b8(iVar3);
      }
      *param_1 = uVar2;
      return CONCAT44(in_lr,param_1);
    }
  }
  else {
    param_2 = param_2 + 0x24;
    FUN_08002b2c(DAT_08005660,DAT_0800565c,DAT_08005658,0xae,DAT_08005654,param_2);
  }
                    /* WARNING: Subroutine does not return */
  FUN_08002b80(DAT_0800566c,DAT_0800565c,DAT_08005658,0xb0,DAT_08005668,&local_1c,DAT_08005664,
               param_2 + 0x24);
}


// Function: FUN_08005670

void FUN_08005670(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080056bc;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080056bc);
  iVar1 = (int)&uStack_4 + DAT_080056bc;
  *(undefined4 *)(&stack0x00000004 + DAT_080056bc) = DAT_080056c0;
  (&stack0x00000008)[DAT_080056bc] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_080056bc) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080056bc) = &stack0x00000008 + DAT_080056bc;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080056bc,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080056c4

undefined8 FUN_080056c4(int param_1)

{
  int iVar1;
  uint uVar2;
  int *piVar3;
  uint uVar4;
  int *piVar5;
  undefined4 in_lr;
  
  uVar2 = 1;
  uVar4 = (uint)*(byte *)(param_1 + 0x8d) << 0x1c;
  if ((int)uVar4 < 0) {
    piVar3 = *(int **)(DAT_0800572c + 0x254);
    piVar5 = piVar3 + *(int *)(DAT_0800572c + 600);
    for (; piVar5 != piVar3; piVar3 = piVar3 + 1) {
      iVar1 = *piVar3;
      if ((param_1 != iVar1) && (*(char *)(param_1 + 0x7d) == *(char *)(iVar1 + 0x7d))) {
        uVar2 = 0;
        if (*(char *)(iVar1 + 0x7d) == '\0') goto LAB_08005716;
        if (*(char *)(iVar1 + 0x7c) == *(char *)(param_1 + 0x7c)) {
          uVar2 = 0;
          goto LAB_08005716;
        }
      }
    }
    uVar2 = uVar4 >> 0x1f;
  }
LAB_08005716:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_08005730

undefined4 FUN_08005730(int param_1)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_0800576c;
  if ((*(char *)(DAT_0800576c + DAT_08005770) == '\0') &&
     ((int)((uint)*(byte *)(param_1 + 0x8d) << 0x1d) < 0)) {
    iVar2 = DAT_0800576c + (*(char *)(param_1 + 0x8c) + -2) * 0x10;
    uVar3 = *(undefined4 *)(param_1 + 0x68);
    uVar4 = *(undefined4 *)(param_1 + 0x6c);
    *(undefined4 *)(iVar2 + 0x288) = *(undefined4 *)(param_1 + 100);
    *(undefined4 *)(iVar2 + 0x28c) = uVar3;
    *(undefined4 *)(iVar2 + 0x290) = uVar4;
    *(undefined4 *)(iVar2 + 0x294) = *(undefined4 *)(param_1 + 0x70);
    *(undefined1 *)(iVar1 + DAT_08005774) = 1;
  }
  return in_lr;
}


// Function: FUN_08005778

undefined4 FUN_08005778(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_0800580c;
  thunk_FUN_080168dc(DAT_0800580c,0,0x2b4);
  FUN_080112c4(iVar1,iVar1 + 0x14,4);
  *(int *)(iVar1 + 0x254) = iVar1 + 0x260;
  *(undefined4 *)(iVar1 + 600) = 0;
  *(undefined4 *)(iVar1 + 0x25c) = 4;
  thunk_FUN_080168dc(iVar1 + 0x270,0,8);
  thunk_FUN_080168dc(iVar1 + 0x278,0,0x10);
  *(undefined4 *)(iVar1 + 0x288) = 0x100;
  *(undefined4 *)(iVar1 + 0x28c) = 0x1000000;
  *(undefined4 *)(iVar1 + 0x290) = 0;
  *(undefined4 *)(iVar1 + 0x294) = 0;
  *(undefined4 *)(iVar1 + 0x298) = 0x100;
  *(undefined4 *)(iVar1 + 0x29c) = 0x1000000;
  *(undefined4 *)(iVar1 + 0x2a0) = 0;
  *(undefined4 *)(iVar1 + 0x2a4) = 0;
  *(undefined4 *)(iVar1 + 0x2a8) = 0xffffffff;
  *(undefined4 *)(iVar1 + 0x2ac) = 0xffffffff;
  *(undefined4 *)(iVar1 + 0x2b0) = 0;
  return in_lr;
}


// Function: FUN_08005820

undefined4 FUN_08005820(uint *param_1)

{
  byte bVar1;
  int *piVar2;
  uint *puVar3;
  char *pcVar4;
  int *piVar5;
  undefined4 in_lr;
  
  puVar3 = param_1;
  do {
    *puVar3 = *puVar3 & 0xfffffff0;
    puVar3 = puVar3 + 1;
  } while (puVar3 != param_1 + 4);
  piVar2 = *(int **)(DAT_08005898 + 0x254);
  piVar5 = piVar2 + *(int *)(DAT_08005898 + 600);
  do {
    if (piVar5 == piVar2) {
      return in_lr;
    }
    while( true ) {
      bVar1 = *(byte *)(*piVar2 + 0x8c);
      if ((char)bVar1 < '\0') break;
      pcVar4 = (char *)(*piVar2 + 0x78);
      puVar3 = param_1;
      do {
        if (*pcVar4 != '\0') {
          *puVar3 = *puVar3 | 1 << (uint)bVar1;
        }
        puVar3 = puVar3 + 1;
        pcVar4 = pcVar4 + 1;
      } while (puVar3 != param_1 + 4);
      piVar2 = piVar2 + 1;
      if (piVar5 == piVar2) {
        return in_lr;
      }
    }
    piVar2 = piVar2 + 1;
  } while( true );
}


// Function: FUN_0800589c

undefined4 FUN_0800589c(void)

{
  int iVar1;
  int *piVar2;
  undefined2 *puVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int *piVar8;
  int *piVar9;
  undefined4 in_lr;
  
  iVar1 = DAT_080059c8;
  piVar8 = *(int **)(DAT_080059c8 + 0x254);
  piVar9 = piVar8 + *(int *)(DAT_080059c8 + 600);
  do {
    while( true ) {
      if (piVar9 == piVar8) {
        return in_lr;
      }
      iVar7 = *piVar8;
      if (*(char *)(iVar7 + 0x81) != '\0') break;
LAB_08005920:
      piVar8 = piVar8 + 1;
    }
    if (*(char *)(iVar7 + 0x7d) != '\0') {
      iVar4 = *(int *)(iVar7 + 4);
      iVar5 = *(int *)(iVar7 + 8);
      piVar2 = (int *)FUN_08006ca8();
      iVar4 = ((*piVar2 >> 0xc) - (iVar4 >> 0xc)) + -0x78 + *(int *)(iVar7 + 0x5c);
      iVar5 = ((piVar2[1] >> 0xc) - (iVar5 >> 0xc)) + -0x50 + *(int *)(iVar7 + 0x60);
      *(int *)(iVar7 + 0x54) = iVar4;
      *(int *)(iVar7 + 0x58) = iVar5;
      if ((int)((uint)*(byte *)(iVar7 + 0x8d) << 0x1c) < 0) {
        *(byte *)(iVar7 + 0x8d) = *(byte *)(iVar7 + 0x8d) | 0x10;
      }
      if ((*(char *)(iVar1 + DAT_080059cc) == '\0') &&
         ((int)((uint)*(byte *)(iVar7 + 0x8d) << 0x1d) < 0)) {
        puVar3 = (undefined2 *)(iVar1 + (*(char *)(iVar7 + 0x8c) + 0x9e) * 4);
        *puVar3 = (short)iVar4;
        puVar3[1] = (short)iVar5;
        *(undefined1 *)(iVar1 + DAT_080059d0) = 1;
      }
      goto LAB_08005920;
    }
    piVar2 = (int *)FUN_08006ca8();
    iVar4 = *(int *)(iVar7 + 4) - *piVar2;
    iVar6 = *(int *)(iVar7 + 8) - piVar2[1];
    *(int *)(iVar7 + 0xc) = iVar4;
    *(int *)(iVar7 + 0x10) = iVar6;
    iVar5 = (iVar4 >> 0xc) + 0x78;
    iVar6 = (iVar6 >> 0xc) + 0x50;
    iVar4 = (*(int *)(iVar7 + 0x1c) + *(int *)(iVar7 + 0x14) >> 4) -
            (iVar5 * *(short *)(iVar7 + 0x42) + iVar6 * *(short *)(iVar7 + 0x44));
    *(int *)(iVar7 + 0x4c) = iVar4;
    iVar5 = (*(int *)(iVar7 + 0x20) + *(int *)(iVar7 + 0x18) >> 4) -
            (*(short *)(iVar7 + 0x46) * iVar5 + *(short *)(iVar7 + 0x48) * iVar6);
    *(int *)(iVar7 + 0x50) = iVar5;
    *(int *)(iVar7 + 0x54) = iVar4;
    *(int *)(iVar7 + 0x6c) = iVar4;
    if ((int)((uint)*(byte *)(iVar7 + 0x8d) << 0x1c) < 0) {
      *(byte *)(iVar7 + 0x8d) = *(byte *)(iVar7 + 0x8d) | 0x10;
    }
    *(int *)(iVar7 + 0x70) = iVar5;
    *(int *)(iVar7 + 0x58) = iVar5;
    piVar8 = piVar8 + 1;
    FUN_08005730(iVar7);
  } while( true );
}


// Function: FUN_080059d4

undefined4 FUN_080059d4(int param_1,short param_2)

{
  ushort uVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  int *piVar6;
  undefined4 in_lr;
  
  iVar2 = DAT_08005a5c;
  piVar4 = *(int **)(DAT_08005a5c + 0x254);
  piVar6 = piVar4 + *(int *)(DAT_08005a5c + 600);
  if (piVar6 != piVar4) {
    do {
      while ((iVar5 = *piVar4, *(char *)(iVar5 + 0x7d) != '\0' &&
             (iVar3 = FUN_08001fb0(), iVar3 == param_1))) {
        uVar1 = *(ushort *)(iVar5 + 0x82) & 0xfff3 | param_2 << 2;
        *(ushort *)(iVar5 + 0x82) = uVar1;
        if ((*(char *)(iVar2 + DAT_08005a60) != '\0') ||
           (-1 < (int)((uint)*(byte *)(iVar5 + 0x8d) << 0x1d))) break;
        *(ushort *)(iVar2 + (*(char *)(iVar5 + 0x8c) + 0x138) * 2) = uVar1;
        piVar4 = piVar4 + 1;
        *(undefined1 *)(iVar2 + DAT_08005a64) = 1;
        if (piVar6 == piVar4) {
          return in_lr;
        }
      }
      piVar4 = piVar4 + 1;
    } while (piVar6 != piVar4);
  }
  return in_lr;
}


// Function: FUN_08005a68

undefined4 FUN_08005a68(int param_1,int param_2)

{
  int iVar1;
  int iVar2;
  ushort uVar3;
  int *piVar4;
  int iVar5;
  int *piVar6;
  undefined4 in_lr;
  
  iVar1 = DAT_08005af4;
  piVar4 = *(int **)(DAT_08005af4 + 0x254);
  piVar6 = piVar4 + *(int *)(DAT_08005af4 + 600);
  do {
    while( true ) {
      if (piVar6 == piVar4) {
        return in_lr;
      }
      iVar5 = *piVar4;
      if ((*(char *)(iVar5 + 0x7d) != '\0') && (iVar2 = FUN_08001fb0(), iVar2 == param_1)) break;
LAB_08005a8c:
      piVar4 = piVar4 + 1;
    }
    if (param_2 == 1) {
      uVar3 = *(ushort *)(iVar5 + 0x82) | 0x80;
    }
    else {
      uVar3 = *(ushort *)(iVar5 + 0x82) & 0xff7f;
    }
    *(ushort *)(iVar5 + 0x82) = uVar3;
    if ((*(char *)(iVar1 + DAT_08005af8) != '\0') ||
       (-1 < (int)((uint)*(byte *)(iVar5 + 0x8d) << 0x1d))) goto LAB_08005a8c;
    *(ushort *)(iVar1 + (*(char *)(iVar5 + 0x8c) + 0x138) * 2) = uVar3;
    piVar4 = piVar4 + 1;
    *(undefined1 *)(iVar1 + DAT_08005afc) = 1;
  } while( true );
}


// Function: FUN_08005bd8

undefined4 FUN_08005bd8(int param_1)

{
  int iVar1;
  int *piVar2;
  undefined4 in_lr;
  
  piVar2 = DAT_08005c24;
  iVar1 = DAT_08005c20;
  if (*(char *)(DAT_08005c20 + DAT_08005c1c) != '\0') {
    if (param_1 == 0) {
      thunk_FUN_0801695c(DAT_08005c28,DAT_08005c20 + 0x270,0x38);
    }
    else {
      DAT_08005c24[2] = 0;
      *piVar2 = iVar1 + 0x270;
      piVar2[1] = DAT_08005c28;
      piVar2[2] = DAT_08005c2c;
    }
    *(undefined1 *)(iVar1 + DAT_08005c1c) = 0;
  }
  return in_lr;
}


// Function: FUN_08005c30

void FUN_08005c30(void)

{
  int iVar1;
  int *piVar2;
  
  iVar1 = DAT_08005c50;
  *(undefined2 *)(DAT_08005c4c + DAT_08005c50) = 0;
  piVar2 = DAT_08005c54;
  *DAT_08005c54 = iVar1 + -0x1b2;
  piVar2[1] = 0x1000000;
  piVar2[2] = 0;
  piVar2[3] = 0;
  return;
}


// Function: FUN_08005c58

void FUN_08005c58(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08005ca4;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08005ca4);
  iVar1 = (int)&uStack_4 + DAT_08005ca4;
  *(undefined4 *)(&stack0x00000004 + DAT_08005ca4) = DAT_08005ca8;
  (&stack0x00000008)[DAT_08005ca4] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08005ca4) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08005ca4) = &stack0x00000008 + DAT_08005ca4;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08005ca4,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08005cac

void FUN_08005cac(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08005cec;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08005cec);
  iVar1 = (int)&uStack_4 + DAT_08005cec;
  *(undefined4 *)(&stack0x00000004 + DAT_08005cec) = DAT_08005cf0;
  (&stack0x00000008)[DAT_08005cec] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08005cec) = &stack0x00000008 + DAT_08005cec;
  *(undefined4 *)(&stack0x00000000 + DAT_08005cec) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08005cec,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08005cf4

undefined4 FUN_08005cf4(void)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int *piVar11;
  undefined4 in_lr;
  
  piVar5 = *(int **)(DAT_08005ee8 + 0x254);
  piVar11 = piVar5 + *(int *)(DAT_08005ee8 + 600);
  do {
    while( true ) {
      if (piVar5 == piVar11) {
        return in_lr;
      }
      iVar7 = *piVar5;
      uVar6 = (uint)*(byte *)(iVar7 + 0x8d);
      if ((int)(uVar6 << 0x1b) < 0) break;
LAB_08005d34:
      piVar5 = piVar5 + 1;
    }
    if (*(char *)(iVar7 + 0x7d) == '\0') {
      if (*(char *)(iVar7 + 0x7f) == '\0') {
                    /* WARNING: Subroutine does not return */
        FUN_0800136c(DAT_08005ef8,DAT_08005ef4,DAT_08005ef0,0x1b6,DAT_08005eec);
      }
      iVar4 = (int)*(char *)(iVar7 + 0x7e);
      iVar8 = (int)*(short *)(iVar7 + 0x84);
      iVar3 = (int)*(short *)(iVar7 + 0x86);
      iVar10 = (int)*(short *)(iVar7 + 0x88);
      iVar9 = (int)*(short *)(iVar7 + 0x8a);
      *(short *)(iVar7 + 0x84) = *(short *)(iVar7 + 0x88);
      *(short *)(iVar7 + 0x86) = *(short *)(iVar7 + 0x8a);
      bVar1 = (byte)(uVar6 & 0xffffffef);
      *(byte *)(iVar7 + 0x8d) = bVar1;
      iVar2 = iVar8;
      if ((int)((uVar6 & 0xffffffef) << 0x1a) < 0) {
        *(byte *)(iVar7 + 0x8d) = bVar1 & 0xdf;
        FUN_080033d0(iVar4,iVar10,iVar9);
      }
      else {
        while (iVar10 < iVar2) {
          FUN_080035c0(iVar4,iVar2 + -1,iVar9);
          iVar8 = iVar10;
          iVar2 = iVar2 + -1;
        }
        while (iVar7 = iVar3, iVar8 < iVar10) {
          iVar8 = iVar8 + 1;
          FUN_080038d8(iVar4,iVar8,iVar9);
        }
        while (iVar9 < iVar7) {
          FUN_08003244(iVar4,iVar10,iVar7 + -1);
          iVar3 = iVar9;
          iVar7 = iVar7 + -1;
        }
        while (iVar3 < iVar9) {
          iVar3 = iVar3 + 1;
          FUN_080033a0(iVar4,iVar10,iVar3);
        }
      }
      goto LAB_08005d34;
    }
    iVar4 = (int)*(char *)(iVar7 + 0x7c);
    iVar8 = (int)*(short *)(iVar7 + 0x84);
    iVar3 = (int)*(short *)(iVar7 + 0x86);
    iVar10 = (int)*(short *)(iVar7 + 0x88);
    iVar9 = (int)*(short *)(iVar7 + 0x8a);
    *(short *)(iVar7 + 0x84) = *(short *)(iVar7 + 0x88);
    *(short *)(iVar7 + 0x86) = *(short *)(iVar7 + 0x8a);
    bVar1 = (byte)(uVar6 & 0xffffffef);
    *(byte *)(iVar7 + 0x8d) = bVar1;
    iVar2 = iVar8;
    if ((int)((uVar6 & 0xffffffef) << 0x1a) < 0) {
      *(byte *)(iVar7 + 0x8d) = bVar1 & 0xdf;
      FUN_08003c94(iVar4,iVar10,iVar9);
      goto LAB_08005d34;
    }
    while (iVar10 < iVar2) {
      FUN_08003aa4(iVar4,iVar2 + -1,iVar9);
      iVar8 = iVar10;
      iVar2 = iVar2 + -1;
    }
    for (; iVar7 = iVar3, iVar8 < iVar10; iVar8 = iVar8 + 1) {
      FUN_08003aa4(iVar4,iVar8 + 0x20,iVar9);
    }
    while (iVar9 < iVar7) {
      FUN_08003908(iVar4,iVar10,iVar7 + -1);
      iVar3 = iVar9;
      iVar7 = iVar7 + -1;
    }
    if (iVar9 <= iVar3) goto LAB_08005d34;
    do {
      iVar7 = iVar3 + 1;
      FUN_08003908(iVar4,iVar10,iVar3 + 0x20);
      iVar3 = iVar7;
    } while (iVar7 < iVar9);
    piVar5 = piVar5 + 1;
  } while( true );
}


// Function: FUN_08005efc

undefined4 FUN_08005efc(int param_1)

{
  short sVar1;
  short sVar2;
  int iVar3;
  uint uVar4;
  int *piVar5;
  ushort uVar6;
  int iVar7;
  ushort uVar8;
  int iVar9;
  undefined4 in_lr;
  int local_28;
  int local_24;
  int local_20;
  int local_1c;
  
  iVar7 = param_1 + 0x7c;
  if (*(char *)(param_1 + 0x7d) == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_0800136c(DAT_080060a4,DAT_080060a0,DAT_0800609c,0x1ca,DAT_08006098);
  }
  uVar6 = *(ushort *)(param_1 + 0x82);
  FUN_08003168(iVar7);
  sVar1 = FUN_08002000();
  sVar2 = FUN_08001fb0(iVar7);
  uVar6 = (uVar6 & 0xfff3 | sVar1 << 2) & (ushort)DAT_08006084;
  iVar3 = FUN_080031f8(iVar7);
  if (iVar3 == 1) {
    uVar6 = uVar6 | sVar2 << 8 | 0x80;
  }
  else {
    uVar6 = uVar6 & 0xff7f | sVar2 << 8;
  }
  FUN_08001fc8(&local_20,iVar7);
  uVar4 = FUN_08001fe8(iVar7);
  *(byte *)(param_1 + 0x8d) = *(byte *)(param_1 + 0x8d) & 0xf7 | (byte)((uVar4 & 1) << 3);
  iVar7 = local_1c * 4;
  local_28 = local_20 * 4;
  if (uVar4 == 0) {
    if (local_1c == 0x40) {
      *(byte *)(param_1 + 0x8d) = *(byte *)(param_1 + 0x8d) & 0xcf;
      *(ushort *)(param_1 + 0x82) = ((local_20 == 0x40) + 2) * 0x4000 | uVar6 & 0x3fff;
      if (local_28 < 0) goto LAB_0800604a;
      goto LAB_08005fc0;
    }
    uVar8 = (ushort)(local_20 == 0x40) * 0x4000;
  }
  else {
    uVar8 = 0;
  }
  *(byte *)(param_1 + 0x8d) =
       *(byte *)(param_1 + 0x8d) & 0xcf | (byte)((uVar4 & 1) << 4) | (byte)((uVar4 & 1) << 5);
  *(ushort *)(param_1 + 0x82) = uVar8 | uVar6 & 0x3fff;
  local_24 = iVar7;
  if (local_28 < 0) {
LAB_0800604a:
                    /* WARNING: Subroutine does not return */
    FUN_08001d30(DAT_08006094,DAT_08006090,DAT_0800608c,0x2d,DAT_08006088,&local_28);
  }
  if (iVar7 < 0) {
                    /* WARNING: Subroutine does not return */
    FUN_08005c58(DAT_080060ac,DAT_08006090,DAT_0800608c,0x2e,DAT_080060a8,&local_24);
  }
LAB_08005fc0:
  *(int *)(param_1 + 0x5c) = local_28;
  *(int *)(param_1 + 0x60) = iVar7;
  iVar9 = *(int *)(param_1 + 4) >> 0xc;
  iVar3 = *(int *)(param_1 + 8) >> 0xc;
  if (*(char *)(param_1 + 0x81) != '\0') {
    piVar5 = (int *)FUN_08006ca8();
    iVar9 = iVar9 - (*piVar5 >> 0xc);
    iVar3 = iVar3 - (piVar5[1] >> 0xc);
    uVar4 = ((uint)*(byte *)(param_1 + 0x8d) << 0x1c) >> 0x1f;
    local_28 = *(int *)(param_1 + 0x5c);
    iVar7 = *(int *)(param_1 + 0x60);
  }
  *(int *)(param_1 + 0x54) = (local_28 - iVar9) + -0x78;
  *(int *)(param_1 + 0x58) = (iVar7 - iVar3) + -0x50;
  if (uVar4 != 0) {
    *(byte *)(param_1 + 0x8d) = *(byte *)(param_1 + 0x8d) | 0x10;
  }
  return in_lr;
}


// Function: FUN_08006118

void FUN_08006118(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08006158;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08006158);
  iVar1 = (int)&uStack_4 + DAT_08006158;
  *(undefined4 *)(&stack0x00000004 + DAT_08006158) = DAT_0800615c;
  (&stack0x00000008)[DAT_08006158] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08006158) = &stack0x00000008 + DAT_08006158;
  *(undefined4 *)(&stack0x00000000 + DAT_08006158) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08006158,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08006160

void FUN_08006160(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_080061a0;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_080061a0);
  iVar1 = (int)&uStack_4 + DAT_080061a0;
  *(undefined4 *)(&stack0x00000004 + DAT_080061a0) = DAT_080061a4;
  (&stack0x00000008)[DAT_080061a0] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_080061a0) = &stack0x00000008 + DAT_080061a0;
  *(undefined4 *)(&stack0x00000000 + DAT_080061a0) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_080061a0,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_080061a8

undefined4 FUN_080061a8(int param_1,int param_2,ushort *param_3)

{
  byte *pbVar1;
  ushort uVar2;
  short sVar3;
  short sVar4;
  ushort uVar5;
  undefined4 uVar6;
  int iVar7;
  undefined4 in_lr;
  int local_28;
  int local_24;
  int local_20;
  int local_1c;
  
  if (*(char *)(param_1 + 0x7f) == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_0800136c(DAT_080062a0,DAT_080062b0,DAT_080062ac,0x1b6,DAT_080062a8);
  }
  FUN_08002030(&local_28);
  uVar2 = *(ushort *)(param_1 + 0x82);
  iVar7 = param_2 + 800;
  do {
    FUN_08002030(&local_20,param_2);
    if (local_20 == local_28) {
      if (local_1c != local_24) goto LAB_08006258;
      FUN_080031b0(param_2);
      sVar3 = FUN_08002050();
      sVar4 = FUN_08002018(param_2);
      uVar5 = (ushort)DAT_0800628c & (uVar2 & 0xfff3 | sVar3 << 2) & 0xfffc | sVar4 << 8 |
              (short)*(char *)(param_2 + 1);
      if (*(char *)(param_2 + 2) != '\0') goto LAB_08006268;
      uVar5 = uVar5 & (ushort)DAT_08006290;
      if (*(char *)(param_2 + 3) == '\0') goto LAB_08006274;
LAB_08006234:
      uVar5 = uVar5 | 0x40;
    }
    else {
LAB_08006258:
      uVar6 = DAT_080062a4;
      FUN_08001204(DAT_080062a0,DAT_0800629c,DAT_08006298,DAT_080062a4,DAT_08006294);
      uVar5 = (ushort)uVar6;
LAB_08006268:
      uVar5 = uVar5 | 0x2000;
      if (*(char *)(param_2 + 3) != '\0') goto LAB_08006234;
LAB_08006274:
      uVar5 = uVar5 & 0xffbf;
    }
    pbVar1 = (byte *)(param_2 + 4);
    param_2 = param_2 + 5;
    *param_3 = uVar5 & 0xffcf | (ushort)*pbVar1 << 4;
    param_3 = param_3 + 1;
    if (param_2 == iVar7) {
      return in_lr;
    }
  } while( true );
}


// Function: FUN_080062b4

undefined4 FUN_080062b4(int param_1,int param_2,ushort *param_3)

{
  byte *pbVar1;
  ushort uVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  ushort uVar6;
  int iVar7;
  uint unaff_r9;
  undefined4 in_lr;
  int local_30;
  int local_2c;
  int local_28;
  int local_24;
  
  if (*(char *)(param_1 + 0x7d) == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_0800136c(DAT_080063b8,DAT_080063c8,DAT_080063c4,0x1b6,DAT_080063c0);
  }
  FUN_08001fc8(&local_30);
  uVar2 = *(ushort *)(param_1 + 0x82);
  iVar7 = param_2 + 0x280;
  do {
    FUN_08001fc8(&local_28,param_2);
    if (local_28 == local_30) {
      if (local_24 != local_2c) goto LAB_08006374;
      FUN_08003168(param_2);
      uVar3 = FUN_08002000();
      iVar4 = FUN_08001fb0(param_2);
      uVar3 = DAT_080063a8 & (uVar2 & 0xfffffff3 | (uVar3 & 0x3fff) << 2);
      unaff_r9 = uVar3 | iVar4 << 8 & 0xffffU;
      iVar5 = FUN_080031f8(param_2);
      if (iVar5 == 1) goto LAB_08006384;
      uVar6 = (ushort)uVar3 & 0xff7f | (ushort)(iVar4 << 8);
    }
    else {
LAB_08006374:
      FUN_08001204(DAT_080063b8,DAT_080063b4,DAT_080063b0,DAT_080063bc,DAT_080063ac);
LAB_08006384:
      uVar6 = (ushort)unaff_r9 | 0x80;
    }
    uVar6 = (short)*(char *)(param_2 + 1) | uVar6 & 0xfffc;
    if (*(char *)(param_2 + 2) == '\0') {
      uVar6 = uVar6 & 0xffbf;
    }
    else {
      uVar6 = uVar6 | 0x40;
    }
    pbVar1 = (byte *)(param_2 + 3);
    param_2 = param_2 + 4;
    *param_3 = uVar6 & 0xffcf | (ushort)*pbVar1 << 4;
    param_3 = param_3 + 1;
    if (param_2 == iVar7) {
      return in_lr;
    }
  } while( true );
}


// Function: FUN_080063cc

undefined4 FUN_080063cc(void)

{
  char cVar1;
  short sVar2;
  short sVar3;
  uint uVar4;
  undefined4 uVar5;
  uint uVar6;
  int *piVar7;
  undefined2 *puVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int *piVar13;
  undefined4 uVar14;
  uint uVar15;
  undefined4 in_lr;
  int local_3c;
  int local_38;
  int local_34;
  uint local_2c [2];
  
  iVar12 = iRam0800660c;
  *(undefined2 *)(iRam0800660c + iRam08006610) = 0x100;
  uVar6 = (uint)*(byte *)(iVar12 + iRam08006614);
  if (uVar6 != 0) {
    FUN_08007280(4);
    FUN_080072b8();
    FUN_08007448();
    local_38 = 4;
    iVar10 = 2;
    local_34 = 1;
    goto LAB_080064b6;
  }
  if (*(int *)(iVar12 + 0x2a8) == -1) {
    piVar7 = *(int **)(iVar12 + 0x254);
    piVar13 = piVar7 + *(int *)(iVar12 + 600);
    if (piVar7 == piVar13) goto LAB_080065dc;
    local_38 = 0;
    do {
      if (*(char *)(*piVar7 + 0x7f) != '\0') {
        local_38 = local_38 - ((int)((uint)*(byte *)(*piVar7 + 0x8d) << 0x1d) >> 0x1f);
      }
      piVar7 = piVar7 + 1;
    } while (piVar13 != piVar7);
    if (2 < local_38) {
      uVar5 = 0x800660b;
      iVar10 = iRam08006644;
      FUN_08005cac(uRam08006624,uRam08006620,uRam0800661c,iRam08006644,uRam08006640);
      iVar12 = DAT_08006788;
      if (*(char *)(DAT_08006788 + DAT_0800678c) != '\0') {
        FUN_080063cc(0,iVar10 << 0x1f,0);
      }
      piVar13 = *(int **)(iVar12 + 0x254);
      piVar7 = piVar13 + *(int *)(iVar12 + 600);
      do {
        if (piVar13 == piVar7) {
          return uVar5;
        }
        iVar12 = *piVar13;
        uVar6 = (uint)*(byte *)(iVar12 + 0x8d) * 0x10000000;
        uVar15 = uVar6 >> 0x1f;
        if (-1 < (int)uVar6) goto LAB_080066ca;
        if (*(char *)(iVar12 + 0x7d) == '\0') {
          if (*(char *)(iVar12 + 0x7f) == '\0') {
                    /* WARNING: Subroutine does not return */
            FUN_0800136c(DAT_0800679c,DAT_08006798,DAT_08006794,0x1b6,DAT_08006790);
          }
          iVar10 = ((*(int *)(iVar12 + 0x60) + -0x50) - (*(int *)(iVar12 + 0x10) >> 0xc)) +
                   (*(int *)(iVar12 + 0x20) >> 0xc);
          uVar6 = ((*(int *)(iVar12 + 0x5c) + -0x78) - (*(int *)(iVar12 + 0xc) >> 0xc)) +
                  (*(int *)(iVar12 + 0x1c) >> 0xc) >> 3 & 0xfffffffe;
          cVar1 = *(char *)(iVar12 + 0x7e);
        }
        else {
          iVar10 = *(int *)(iVar12 + 0x58);
          cVar1 = *(char *)(iVar12 + 0x7c);
          uVar6 = *(int *)(iVar12 + 0x54) >> 3;
        }
        if ((int)((uint)*(byte *)(iVar12 + 0x8d) << 0x1a) < 0) {
LAB_080066ac:
          *(short *)(iVar12 + 0x88) = (short)uVar6;
          *(short *)(iVar12 + 0x8a) = (short)(iVar10 >> 3);
          *(byte *)(iVar12 + 0x8d) = (byte)(uVar15 << 5) | 0x10 | *(byte *)(iVar12 + 0x8d) & 0xcf;
        }
        else {
          sVar2 = *(short *)(iVar12 + 0x86);
          sVar3 = *(short *)(iVar12 + 0x84);
          iVar11 = FUN_08002860((int)cVar1);
          if (iVar11 != 0) goto LAB_080066ac;
          if (((int)((uint)*(byte *)(iVar12 + 0x8d) << 0x1b) < 0) &&
             ((int)((uint)*(byte *)(iVar12 + 0x8d) << 0x1d) < 0)) {
            iVar11 = (iVar10 >> 3) - (int)sVar2;
            uVar15 = (uint)((int)sVar3 != uVar6 || iVar11 != 0);
            if (uVar15 != 0) {
              iVar9 = uVar6 - (int)sVar3;
              uVar4 = iVar9 >> 0x1f;
              if ((int)(iVar9 + uVar4 ^ uVar4) < 9) {
                uVar15 = (uint)(8 < (iVar11 + (iVar11 >> 0x1f) ^ iVar11 >> 0x1f));
              }
              goto LAB_080066ac;
            }
          }
        }
LAB_080066ca:
        piVar13 = piVar13 + 1;
      } while( true );
    }
    FUN_08007280(local_38);
    FUN_080072b8();
    FUN_08007448();
    if (local_38 != 0) {
      iVar10 = 3;
      local_34 = -1;
      if (local_38 != 2) {
        local_38 = 1;
        iVar10 = 2;
        local_34 = 1;
      }
      goto LAB_080064b6;
    }
  }
  else {
    local_2c[0] = uVar6;
    if (0 < *(int *)(iVar12 + 600)) {
      if (*(int *)(**(int **)(iVar12 + 0x254) + 0x5c) == 0x78) {
        FUN_08007280(3);
        FUN_080072b8();
        FUN_08007448();
        local_38 = 3;
        iVar10 = 2;
        local_34 = 1;
      }
      else {
        FUN_08007280(5);
        FUN_080072b8();
        FUN_08007448();
        local_38 = 5;
        iVar10 = 2;
        local_34 = 1;
      }
      goto LAB_080064b6;
    }
    FUN_080002f4(uRam0800663c,uRam08006638,uRam08006634,0x107,uRam08006630,local_2c,uRam0800662c,
                 iVar12 + 600);
LAB_080065dc:
    FUN_08007280(0);
    FUN_080072b8();
    FUN_08007448();
  }
  iVar10 = -1;
  local_38 = 0;
  local_34 = 3;
LAB_080064b6:
  piVar13 = *(int **)(iVar12 + 0x254);
  piVar7 = piVar13 + *(int *)(iVar12 + 600);
  do {
    if (piVar13 == piVar7) {
      return in_lr;
    }
    while (iVar11 = *piVar13, -1 < (int)((uint)*(byte *)(iVar11 + 0x8d) << 0x1d)) {
      piVar13 = piVar13 + 1;
      *(undefined1 *)(iVar11 + 0x8c) = 0xff;
      if (piVar7 == piVar13) {
        return in_lr;
      }
    }
    if ((local_38 < 3) && (*(char *)(iVar11 + 0x7f) == '\0')) {
      if (local_34 < 0) {
                    /* WARNING: Subroutine does not return */
        FUN_080030c8(uRam08006624,uRam08006620,uRam0800661c,uRam08006628,uRam08006618);
      }
      uVar5 = *(undefined4 *)(iVar11 + 0x58);
      puVar8 = (undefined2 *)((local_34 + 0x9e) * 4 + iVar12);
      *puVar8 = (short)*(undefined4 *)(iVar11 + 0x54);
      puVar8[1] = (short)uVar5;
      iVar9 = local_34;
      local_3c = iVar10;
      local_34 = local_34 + -1;
    }
    else {
      iVar9 = (iVar10 + -2) * 0x10 + iVar12;
      uVar5 = *(undefined4 *)(iVar11 + 0x68);
      uVar14 = *(undefined4 *)(iVar11 + 0x6c);
      *(undefined4 *)(iVar9 + 0x288) = *(undefined4 *)(iVar11 + 100);
      *(undefined4 *)(iVar9 + 0x28c) = uVar5;
      *(undefined4 *)(iVar9 + 0x290) = uVar14;
      *(undefined4 *)(iVar9 + 0x294) = *(undefined4 *)(iVar11 + 0x70);
      local_3c = iVar10 + -1;
      iVar9 = iVar10;
    }
    *(char *)(iVar11 + 0x8c) = (char)iVar9;
    *(undefined2 *)(iVar12 + (iVar9 + 0x138) * 2) = *(undefined2 *)(iVar11 + 0x82);
    FUN_0800729c(iVar9,1);
    FUN_08007368(iVar9,*(byte *)(iVar11 + 0x8d) & 1);
    piVar13 = piVar13 + 1;
    FUN_08007388(iVar9,((uint)*(byte *)(iVar11 + 0x8d) << 0x1e) >> 0x1f);
    iVar10 = local_3c;
  } while( true );
}


// Function: FUN_08006648

undefined4 FUN_08006648(void)

{
  char cVar1;
  short sVar2;
  short sVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int *piVar10;
  uint uVar11;
  int *piVar12;
  undefined4 in_lr;
  
  iVar9 = DAT_08006788;
  if (*(char *)(DAT_08006788 + DAT_0800678c) != '\0') {
    FUN_080063cc();
  }
  piVar10 = *(int **)(iVar9 + 0x254);
  piVar12 = piVar10 + *(int *)(iVar9 + 600);
  do {
    if (piVar10 == piVar12) {
      return in_lr;
    }
    iVar9 = *piVar10;
    uVar6 = (uint)*(byte *)(iVar9 + 0x8d) * 0x10000000;
    uVar11 = uVar6 >> 0x1f;
    if (-1 < (int)uVar6) goto LAB_080066ca;
    if (*(char *)(iVar9 + 0x7d) == '\0') {
      if (*(char *)(iVar9 + 0x7f) == '\0') {
                    /* WARNING: Subroutine does not return */
        FUN_0800136c(DAT_0800679c,DAT_08006798,DAT_08006794,0x1b6,DAT_08006790);
      }
      iVar7 = ((*(int *)(iVar9 + 0x60) + -0x50) - (*(int *)(iVar9 + 0x10) >> 0xc)) +
              (*(int *)(iVar9 + 0x20) >> 0xc);
      uVar6 = ((*(int *)(iVar9 + 0x5c) + -0x78) - (*(int *)(iVar9 + 0xc) >> 0xc)) +
              (*(int *)(iVar9 + 0x1c) >> 0xc) >> 3 & 0xfffffffe;
      cVar1 = *(char *)(iVar9 + 0x7e);
    }
    else {
      iVar7 = *(int *)(iVar9 + 0x58);
      cVar1 = *(char *)(iVar9 + 0x7c);
      uVar6 = *(int *)(iVar9 + 0x54) >> 3;
    }
    if ((int)((uint)*(byte *)(iVar9 + 0x8d) << 0x1a) < 0) {
LAB_080066ac:
      *(short *)(iVar9 + 0x88) = (short)uVar6;
      *(short *)(iVar9 + 0x8a) = (short)(iVar7 >> 3);
      *(byte *)(iVar9 + 0x8d) = (byte)(uVar11 << 5) | 0x10 | *(byte *)(iVar9 + 0x8d) & 0xcf;
    }
    else {
      sVar2 = *(short *)(iVar9 + 0x86);
      sVar3 = *(short *)(iVar9 + 0x84);
      iVar4 = FUN_08002860((int)cVar1);
      if (iVar4 != 0) goto LAB_080066ac;
      if (((int)((uint)*(byte *)(iVar9 + 0x8d) << 0x1b) < 0) &&
         ((int)((uint)*(byte *)(iVar9 + 0x8d) << 0x1d) < 0)) {
        iVar4 = (iVar7 >> 3) - (int)sVar2;
        uVar11 = (uint)((int)sVar3 != uVar6 || iVar4 != 0);
        if (uVar11 != 0) {
          iVar8 = uVar6 - (int)sVar3;
          uVar5 = iVar8 >> 0x1f;
          if ((int)(iVar8 + uVar5 ^ uVar5) < 9) {
            uVar11 = (uint)(8 < (iVar4 + (iVar4 >> 0x1f) ^ iVar4 >> 0x1f));
          }
          goto LAB_080066ac;
        }
      }
    }
LAB_080066ca:
    piVar10 = piVar10 + 1;
  } while( true );
}


// Function: FUN_080067a0

undefined4 FUN_080067a0(int param_1)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  int *piVar5;
  int *piVar6;
  uint uVar7;
  int iVar8;
  undefined4 in_lr;
  
  iVar1 = DAT_080068a0;
  if ((int)((uint)*(byte *)(param_1 + 0x8d) << 0x1d) < 0) {
    *(undefined1 *)(DAT_080068a0 + DAT_080068a4) = 1;
  }
  iVar8 = *(int *)(iVar1 + 600);
  if (iVar8 != 0) {
    piVar4 = *(int **)(iVar1 + 0x254);
    piVar3 = piVar4 + iVar8;
    if (piVar3 != piVar4) {
      iVar2 = *piVar4;
      uVar7 = *(uint *)(param_1 + 0x74);
      piVar5 = piVar4;
      piVar6 = piVar4;
      if (*(char *)(param_1 + 0x7f) == '\0') {
        while (piVar6 = piVar5, uVar7 <= *(uint *)(iVar2 + 0x74)) {
          piVar6 = piVar5 + 1;
          if (piVar3 == piVar6) goto LAB_08006840;
          if (*(uint *)(piVar5[1] + 0x74) < uVar7) break;
          piVar5 = piVar5 + 2;
          if (piVar3 == piVar5) goto LAB_08006840;
          iVar2 = *piVar5;
        }
      }
      else {
        while ((*(char *)(iVar2 + 0x7f) != '\0' && (uVar7 <= *(uint *)(iVar2 + 0x74)))) {
          piVar6 = piVar6 + 1;
          if (piVar3 == piVar6) goto LAB_08006840;
          iVar2 = *piVar6;
        }
      }
      if ((piVar6 <= piVar3) && (piVar4 <= piVar6)) {
        if (iVar8 != *(int *)(iVar1 + 0x25c)) {
          *piVar3 = param_1;
          *(int *)(iVar1 + 600) = iVar8 + 1;
          for (; piVar3 != piVar6; piVar6 = piVar6 + 1) {
            iVar1 = *piVar6;
            *piVar6 = param_1;
            *piVar3 = iVar1;
            param_1 = iVar1;
          }
          return in_lr;
        }
                    /* WARNING: Subroutine does not return */
        FUN_08000358(DAT_080068c0,DAT_080068b0,DAT_080068ac,0x19e,DAT_080068b8);
      }
      FUN_08001b90(DAT_080068b4,DAT_080068b0,DAT_080068ac,0x19d,DAT_080068a8);
      goto LAB_0800687a;
    }
  }
LAB_08006840:
  if (iVar8 != *(int *)(iVar1 + 0x25c)) {
    *(int *)(iVar8 * 4 + *(int *)(iVar1 + 0x254)) = param_1;
    *(int *)(iVar1 + 600) = iVar8 + 1;
    return in_lr;
  }
LAB_0800687a:
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_080068c0,DAT_080068b0,DAT_080068bc,0x15a,DAT_080068b8);
}


// Function: FUN_080068c4

void FUN_080068c4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08006904;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08006904);
  iVar1 = (int)&uStack_4 + DAT_08006904;
  *(undefined4 *)(&stack0x00000004 + DAT_08006904) = DAT_08006908;
  (&stack0x00000008)[DAT_08006904] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08006904) = &stack0x00000008 + DAT_08006904;
  *(undefined4 *)(&stack0x00000000 + DAT_08006904) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08006904,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800690c

undefined8 FUN_0800690c(int param_1)

{
  char cVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  int *piVar5;
  undefined4 *puVar6;
  int *piVar7;
  int iVar8;
  undefined4 uVar9;
  undefined4 in_lr;
  undefined1 local_1c [4];
  
  piVar5 = DAT_08006b20;
  if (DAT_08006b20[0x97] == DAT_08006b20[0x96]) {
    FUN_08006118(DAT_08006b44,DAT_08006b40,DAT_08006b3c,DAT_08006b48,DAT_08006b38);
    goto LAB_08006aec;
  }
  if (*(char *)(param_1 + 0x28) == '\0') {
    if (*(char *)(param_1 + 0x3d) == '\0') {
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_08006b44,DAT_08006b64,DAT_08006b60,0x1ca,DAT_08006b5c);
    }
    local_1c[0] = *(undefined1 *)(param_1 + 0x3c);
    *(undefined1 *)(param_1 + 0x3c) = 0xff;
LAB_08006ad0:
    FUN_08002550(param_1 + 0x3c);
    *(undefined1 *)(param_1 + 0x3d) = 0;
  }
  else {
    FUN_08005598(local_1c,param_1,*(undefined4 *)(param_1 + 0x34));
    if (*(char *)(param_1 + 0x3d) != '\0') goto LAB_08006ad0;
  }
  if (piVar5[3] != piVar5[2]) {
    iVar8 = piVar5[4];
    if (iVar8 < piVar5[2]) {
      piVar7 = (int *)(*piVar5 + iVar8 * 0x90);
      *piVar7 = (int)(piVar7 + 0x24);
      piVar5[4] = iVar8 + 1;
    }
    puVar6 = (undefined4 *)FUN_080113b4(piVar5);
    *puVar6 = 1;
    uVar9 = *(undefined4 *)(param_1 + 0x30);
    puVar6[1] = *(undefined4 *)(param_1 + 0x2c);
    puVar6[2] = uVar9;
    puVar6[10] = 0x1000;
    puVar6[0xb] = 0x1000;
    puVar6[0xe] = 0x101;
    puVar6[0xf] = DAT_08006b24;
    puVar6[0x10] = DAT_08006b28;
    puVar6[3] = 0;
    puVar6[4] = 0;
    puVar6[5] = 0;
    puVar6[6] = 0;
    puVar6[7] = 0;
    puVar6[8] = 0;
    puVar6[9] = 0;
    puVar6[0xc] = 0;
    puVar6[0xd] = 0;
    puVar6[0x11] = 0;
    *(undefined2 *)(puVar6 + 0x12) = 0x100;
    puVar6[0x19] = 0x100;
    puVar6[0x1a] = 0x1000000;
    puVar6[0x13] = DAT_08006b2c;
    uVar9 = DAT_08006b30;
    puVar6[0x15] = 0;
    puVar6[0x14] = uVar9;
    puVar6[0x16] = 0;
    puVar6[0x17] = 0;
    puVar6[0x18] = 0;
    puVar6[0x1b] = 0;
    puVar6[0x1c] = 0;
    bVar2 = *(byte *)(param_1 + 0x41);
    *(short *)(puVar6 + 0x1d) = (short)*(undefined4 *)(param_1 + 0x38) + (short)DAT_08006b34;
    *(ushort *)((int)puVar6 + 0x76) = (ushort)bVar2;
    *(undefined1 *)(puVar6 + 0x1f) = local_1c[0];
    *(undefined1 *)((int)puVar6 + 0x7d) = 1;
    *(undefined1 *)((int)puVar6 + 0x7e) = 0;
    *(undefined1 *)((int)puVar6 + 0x7f) = 0;
    *(undefined1 *)(puVar6 + 0x20) = 0;
    local_1c[0] = 0xff;
    cVar1 = *(char *)(param_1 + 0x3f);
    *(char *)((int)puVar6 + 0x81) = cVar1;
    if (cVar1 != '\0') {
      *(undefined1 *)(puVar6 + 0x20) = *(undefined1 *)(param_1 + 0x3e);
      *(undefined1 *)(param_1 + 0x3e) = 0xff;
      FUN_08006c70(param_1 + 0x3e);
      *(undefined1 *)(param_1 + 0x3f) = 0;
    }
    bVar2 = *(byte *)(param_1 + 0x44);
    bVar3 = *(byte *)(param_1 + 0x43);
    bVar4 = *(byte *)(param_1 + 0x45);
    puVar6[0x21] = 0;
    puVar6[0x22] = 0;
    *(ushort *)(puVar6 + 0x23) =
         ((ushort)bVar3 << 8 | 0xff | (ushort)bVar2 << 9 | (ushort)bVar4 << 10) & 0x7ff |
         *(ushort *)(puVar6 + 0x23) & 0xf800;
    thunk_FUN_080168dc(puVar6 + 0x1e,1,4);
    *(ushort *)((int)puVar6 + 0x82) =
         (ushort)*(byte *)(param_1 + 0x40) << 4 | (ushort)*(byte *)(param_1 + 0x42) << 6 |
         (ushort)*(byte *)(param_1 + 0x41);
    FUN_08005efc(puVar6);
    iVar8 = FUN_080056c4(puVar6);
    if (iVar8 == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_08006160(DAT_08006b44,DAT_08006b40,DAT_08006b3c,DAT_08006b58,DAT_08006b54);
    }
    FUN_080067a0(puVar6);
    FUN_08002550(local_1c);
    return CONCAT44(in_lr,puVar6);
  }
LAB_08006aec:
                    /* WARNING: Subroutine does not return */
  FUN_080068c4(DAT_08006b44,DAT_08006b50,DAT_08006b3c,0x5f,DAT_08006b4c);
}


// Function: FUN_08006b68

undefined8
FUN_08006b68(undefined4 *param_1,undefined4 *param_2,undefined4 param_3,undefined4 param_4)

{
  undefined4 uVar1;
  undefined4 in_lr;
  undefined4 local_60;
  undefined4 uStack_5c;
  undefined4 uStack_58;
  undefined4 local_54;
  undefined4 uStack_50;
  undefined4 uStack_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 uStack_40;
  undefined4 local_3c;
  undefined1 uStack_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  undefined4 local_28;
  undefined4 local_24;
  undefined4 local_20;
  undefined2 uStack_1c;
  
  local_60 = *param_2;
  uStack_5c = param_2[1];
  uStack_58 = param_2[2];
  local_54 = param_2[3];
  uStack_50 = param_2[4];
  uStack_4c = param_2[5];
  local_48 = param_2[6];
  uStack_44 = param_2[7];
  uStack_40 = param_2[8];
  local_3c = param_2[9];
  uStack_38 = 1;
  local_2c = 0;
  local_28 = 0;
  local_24 = 0;
  local_20 = 0x300;
  uStack_1c = 0x101;
  local_34 = param_3;
  local_30 = param_4;
  uVar1 = FUN_0800690c(&local_60);
  *param_1 = uVar1;
  if (local_24._3_1_ == '\0') {
  }
  else {
    FUN_08006c70((int)&local_24 + 2);
  }
  if (local_24._1_1_ != '\0') {
    FUN_08002550(&local_24);
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08006be0

void FUN_08006be0(char *param_1,char *param_2)

{
  int iVar1;
  int iVar2;
  
  iVar2 = DAT_08006bfc + *param_2 * 0xc;
  iVar1 = *(int *)(iVar2 + 8);
  *param_1 = *param_2;
  *(int *)(iVar2 + 8) = iVar1 + 1;
  return;
}


// Function: FUN_08006c00

void FUN_08006c00(char *param_1,char *param_2)

{
  ushort uVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  
  iVar5 = DAT_08006c6c;
  cVar2 = *param_1;
  iVar3 = (int)cVar2;
  iVar4 = (int)*param_2;
  if (iVar3 != iVar4) {
    if ((-1 < iVar3) &&
       (iVar6 = iVar3 * 0xc + DAT_08006c6c, iVar3 = *(int *)(iVar6 + 8) + -1,
       *(int *)(iVar6 + 8) = iVar3, iVar3 == 0)) {
      uVar1 = *(ushort *)(iVar5 + 0x34);
      *(ushort *)(iVar5 + 0x34) = uVar1 + 1;
      *(char *)(iVar5 + (uint)uVar1 + 0x30) = cVar2;
      iVar4 = (int)*param_2;
    }
    *param_1 = (char)iVar4;
    iVar5 = iVar5 + iVar4 * 0xc;
    *(int *)(iVar5 + 8) = *(int *)(iVar5 + 8) + 1;
  }
  return;
}


// Function: FUN_08006c70

void FUN_08006c70(char *param_1)

{
  ushort uVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  
  iVar3 = DAT_08006ca4;
  cVar2 = *param_1;
  if (-1 < cVar2) {
    iVar5 = cVar2 * 0xc + DAT_08006ca4;
    iVar4 = *(int *)(iVar5 + 8) + -1;
    *(int *)(iVar5 + 8) = iVar4;
    if (iVar4 == 0) {
      uVar1 = *(ushort *)(iVar3 + 0x34);
      *(char *)(iVar3 + (uint)uVar1 + 0x30) = cVar2;
      *(ushort *)(iVar3 + 0x34) = uVar1 + 1;
    }
  }
  return;
}


// Function: FUN_08006ca8

int FUN_08006ca8(char *param_1)

{
  return *param_1 * 0xc + DAT_08006cb8;
}


// Function: FUN_08006cbc

undefined4 FUN_08006cbc(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08006cd8;
  thunk_FUN_080168dc(DAT_08006cd8,0,0x38);
  *(undefined4 *)(iVar1 + 0x30) = DAT_08006cdc;
  *(undefined2 *)(iVar1 + 0x34) = 4;
  return in_lr;
}


// Function: FUN_08006ce0

undefined4 FUN_08006ce0(void)

{
  undefined4 in_lr;
  
  if (*(char *)(DAT_08006d04 + 0x36) != '\0') {
    *(undefined1 *)(DAT_08006d04 + 0x36) = 0;
    FUN_0800772c();
    FUN_0800f868();
    FUN_0800589c();
  }
  return in_lr;
}


// Function: FUN_08006d44

undefined4 FUN_08006d44(int param_1)

{
  undefined4 in_lr;
  
  if (*DAT_08006da0 == 0x9f) {
    do {
    } while (*DAT_08006da0 == 0x9f);
  }
  else {
    FUN_0801656c();
  }
  FUN_08001048();
  FUN_08009754();
  FUN_08007c10();
  FUN_0800a374();
  FUN_08005c30();
  FUN_08007b08();
  FUN_08009a88();
  FUN_08007b84();
  FUN_080097b0();
  if (param_1 != 0) {
    FUN_08013494(0);
    FUN_08000f54();
  }
  FUN_08009bc0();
  FUN_08007bec();
  return in_lr;
}


// Function: FUN_08006da4

undefined8 FUN_08006da4(undefined4 *param_1)

{
  int iVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  undefined4 uVar5;
  undefined4 in_lr;
  
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  FUN_08006ce0();
  FUN_08010380();
  FUN_0800ed50();
  FUN_08006648();
  FUN_08002878();
  FUN_0800a980();
  FUN_0800776c();
  FUN_0800939c();
  bVar4 = 0;
  if (*(char *)(DAT_08006ea4 + 0x48) != '\0') {
    bVar4 = FUN_08009bb4();
    bVar4 = bVar4 ^ 1;
  }
  iVar1 = DAT_08006ea8;
  uVar5 = FUN_08011308(DAT_08006ea8);
  *param_1 = uVar5;
  *(undefined1 *)(iVar1 + 0x3e) = 1;
  if (*DAT_08006eac == 0x9f) {
    do {
    } while (*DAT_08006eac == 0x9f);
  }
  else {
    FUN_0801656c();
  }
  FUN_08011334(iVar1);
  param_1[2] = *(undefined4 *)(iVar1 + 0x38);
  *(undefined4 *)(iVar1 + 0x38) = 0;
  FUN_08007bec();
  FUN_08001408();
  FUN_080079bc();
  FUN_0800f8b4(bVar4);
  FUN_08005bd8(bVar4);
  FUN_0800a27c(bVar4);
  FUN_0800db60(bVar4);
  FUN_080097f8();
  FUN_08009864();
  bVar2 = FUN_08009884(bVar4);
  bVar3 = FUN_08007c48();
  FUN_08005cf4();
  FUN_08004a58(((bVar2 | bVar3) ^ 1) & bVar4);
  FUN_0800ddcc();
  FUN_08004aac();
  if (*(int *)(iVar1 + -8) != 0) {
    FUN_08006eb0();
  }
  uVar5 = FUN_08011308(iVar1);
  param_1[1] = uVar5;
  FUN_08001014();
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08006eb0

void FUN_08006eb0(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08006eb0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08006eb4

undefined4 FUN_08006eb4(void)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 in_lr;
  int local_38;
  int iStack_34;
  int iStack_30;
  int local_24;
  int local_20;
  int local_1c;
  
  piVar1 = DAT_08006f24;
  if (*DAT_08006f24 != 0) {
    FUN_08006f28();
  }
  iVar4 = piVar1[0xf] + 1;
  piVar1[0x10] = iVar4;
  if (iVar4 == 1) {
    FUN_08006da4(&local_38);
    piVar1[4] = local_38;
    piVar1[5] = iStack_34;
    piVar1[6] = iStack_30;
  }
  else {
    iVar3 = 0;
    iVar5 = 0;
    iVar2 = 0;
    if (0 < iVar4) {
      do {
        FUN_08006da4(&local_24);
        iVar3 = iVar3 + local_24;
        if (iVar5 < local_20) {
          iVar5 = local_20;
        }
        iVar2 = iVar2 + local_1c + 1;
      } while (iVar2 < iVar4);
    }
    piVar1[4] = iVar3;
    piVar1[5] = iVar5;
    piVar1[6] = iVar2 - iVar4;
  }
  FUN_08009a8c();
  return in_lr;
}


// Function: FUN_08006f28

void FUN_08006f28(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08006f28. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08006f2c

undefined4 FUN_08006f2c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  undefined2 *puVar2;
  undefined2 *puVar3;
  undefined2 *puVar4;
  int iVar5;
  ushort uVar6;
  undefined4 uVar7;
  undefined4 in_lr;
  
  iVar1 = DAT_0800703c;
  thunk_FUN_080168dc(DAT_0800703c,0,0x4c,param_4,param_4);
  FUN_080112e4(iVar1 + 0xc);
  *(undefined4 *)(iVar1 + 0x10) = 0;
  *(undefined4 *)(iVar1 + 0x14) = 0;
  *(undefined4 *)(iVar1 + 0x18) = 0;
  FUN_08012b94(iVar1 + 0x1c);
  uVar7 = DAT_08007040[1];
  *(undefined4 *)(iVar1 + 0x34) = *DAT_08007040;
  *(undefined4 *)(iVar1 + 0x38) = uVar7;
  *(undefined4 *)(iVar1 + 0x40) = 1;
  *(undefined2 *)(iVar1 + 0x48) = 1;
  *(undefined4 *)(iVar1 + 0x3c) = 0;
  *(undefined4 *)(iVar1 + 0x44) = 0;
  *(undefined1 *)(iVar1 + 0x4a) = 0;
  do {
  } while (*DAT_08007044 != 0xa0);
  do {
  } while (*DAT_08007044 != 0xa1);
  FUN_08009c18();
  FUN_08009588();
  FUN_080133dc();
  FUN_08013424(1,DAT_08007048);
  FUN_0800971c();
  FUN_08009ba8();
  FUN_08013424(0,DAT_0800704c);
  FUN_08013430(0);
  FUN_08000ef4();
  iVar5 = thunk_FUN_0801694c();
  if (iVar5 != 2) {
    uVar6 = *DAT_08007050;
    if (iVar5 < 1) {
      uVar6 = uVar6 | 0x14;
    }
    *DAT_08007050 = uVar6 | 0x4000;
  }
  *(byte *)(iVar1 + 0x49) = (byte)((uint)((iVar5 >> 0x1f) - iVar5) >> 0x1f);
  FUN_08012b7c();
  FUN_08011fb4();
  FUN_080071e0();
  FUN_08006cbc();
  FUN_0800a100(param_1);
  FUN_0800df08();
  FUN_0800f530();
  FUN_080027d0();
  FUN_08005778();
  FUN_08009b44(param_2);
  FUN_08006eb4();
  FUN_08009a8c();
  puVar4 = DAT_0800705c;
  puVar3 = DAT_08007058;
  puVar2 = DAT_08007054;
  *DAT_08007058 = 0;
  *puVar2 = 0;
  *puVar4 = 0;
  *DAT_08007060 = 0;
  *puVar3 = 0x84;
  *puVar2 = 0x81;
  FUN_08011334(iVar1 + 0xc);
  *(undefined4 *)(iVar1 + 0x10) = 0;
  *(undefined4 *)(iVar1 + 0x14) = 0;
  *(undefined4 *)(iVar1 + 0x18) = 0;
  return in_lr;
}


// Function: FUN_08007064

undefined4 FUN_08007064(void)

{
  undefined4 in_lr;
  undefined4 local_14;
  undefined4 local_10;
  undefined4 local_c;
  undefined4 uStack_4;
  
  local_14 = 0;
  local_10 = 0;
  local_c = 0;
  uStack_4 = in_lr;
  FUN_08006f2c(&local_14,&local_10);
  return uStack_4;
}


// Function: FUN_08007084

void FUN_08007084(undefined4 *param_1,char *param_2)

{
  short sVar1;
  undefined4 uVar2;
  short *psVar3;
  undefined4 extraout_r1;
  undefined4 uVar4;
  int unaff_r7;
  undefined1 auStack_40 [8];
  undefined1 auStack_38 [8];
  undefined1 auStack_30 [12];
  int iStack_24;
  undefined4 uStack_20;
  
  *param_1 = param_2;
  param_1[1] = 0;
  uVar2 = uRam080070b4;
  if (param_2 != (char *)0x0) {
    for (; *param_2 != '\0'; param_2 = param_2 + 1) {
    }
    param_1[1] = param_2;
    return;
  }
  uVar4 = 0x49;
  FUN_08001294(uRam080070c0,uRam080070bc,uRam080070b8);
  iStack_24 = unaff_r7 >> 0x19;
  uStack_20 = 0x98;
  if (*(int *)(DAT_08007134 + 8) != 0) {
    FUN_08007140();
  }
  FUN_08006d44(0);
  FUN_08007084(auStack_40,unaff_r7 >> 0xc);
  FUN_08007084(auStack_38,extraout_r1);
  FUN_08007084(auStack_30,0);
  FUN_080128f8(DAT_08007138,auStack_40,auStack_38,auStack_30,uVar4,uVar2,DAT_08007138 + 0x18);
  psVar3 = DAT_0800713c;
  do {
    sVar1 = *psVar3;
    while (sVar1 != 0x9f) {
      FUN_0801656c();
      sVar1 = *psVar3;
    }
    do {
      if (*psVar3 != 0x9f) break;
    } while (*psVar3 == 0x9f);
  } while( true );
}


// Function: FUN_080070c4

void FUN_080070c4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
                 undefined4 param_5)

{
  short sVar1;
  short *psVar2;
  undefined1 auStack_30 [8];
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [12];
  
  if (*(int *)(DAT_08007134 + 8) != 0) {
    FUN_08007140();
  }
  FUN_08006d44(0);
  FUN_08007084(auStack_30,param_1);
  FUN_08007084(auStack_28,param_2);
  FUN_08007084(auStack_20,param_3);
  FUN_080128f8(DAT_08007138,auStack_30,auStack_28,auStack_20,param_4,param_5,DAT_08007138 + 0x18);
  psVar2 = DAT_0800713c;
  do {
    sVar1 = *psVar2;
    while (sVar1 != 0x9f) {
      FUN_0801656c();
      sVar1 = *psVar2;
    }
    do {
      if (*psVar2 != 0x9f) break;
    } while (*psVar2 == 0x9f);
  } while( true );
}


// Function: FUN_08007140

void FUN_08007140(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08007140. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08007144

undefined4 FUN_08007144(void)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined4 uVar7;
  
  uVar7 = 0x800715d;
  iVar2 = FUN_080070c4();
  iVar1 = DAT_080071dc;
  piVar3 = (int *)(DAT_080071dc + iVar2 * 8 + 0x3c);
  iVar6 = *piVar3 >> 0xc;
  iVar5 = piVar3[1] >> 0xc;
  if (*(char *)(DAT_080071dc + (iVar2 / 2 + 0x3c) * 2 + 5) != '\0') {
    piVar3 = (int *)FUN_08006ca8(DAT_080071dc + (iVar2 / 2 + 0x3e) * 2);
    iVar6 = iVar6 - (*piVar3 >> 0xc);
    iVar5 = iVar5 - (piVar3[1] >> 0xc);
  }
  iVar4 = iVar1 + (iVar2 + 0xb) * 8;
  iVar6 = iVar6 + 0x78;
  if (iVar6 < 0) {
    *(undefined4 *)(iVar4 + 4) = 0;
  }
  else {
    if (0xf0 < iVar6) {
      iVar6 = 0xf0;
    }
    *(int *)(iVar4 + 4) = iVar6;
  }
  if (iVar5 + 0x50 < 0) {
    iVar5 = 0;
  }
  else {
    iVar5 = iVar5 + 0x50;
    if (0xa0 < iVar5) {
      iVar5 = 0xa0;
    }
  }
  *(undefined1 *)(iVar1 + 0xa6) = 1;
  *(int *)(iVar1 + (iVar2 + 0xb) * 8 + 8) = iVar5;
  *(undefined1 *)(iVar1 + 0x8c) = 1;
  return uVar7;
}


// Function: FUN_0800715c

undefined4 FUN_0800715c(int param_1)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 in_lr;
  
  iVar1 = DAT_080071dc;
  piVar2 = (int *)(DAT_080071dc + param_1 * 8 + 0x3c);
  iVar5 = *piVar2 >> 0xc;
  iVar4 = piVar2[1] >> 0xc;
  if (*(char *)(DAT_080071dc + (param_1 / 2 + 0x3c) * 2 + 5) != '\0') {
    piVar2 = (int *)FUN_08006ca8(DAT_080071dc + (param_1 / 2 + 0x3e) * 2);
    iVar5 = iVar5 - (*piVar2 >> 0xc);
    iVar4 = iVar4 - (piVar2[1] >> 0xc);
  }
  iVar3 = iVar1 + (param_1 + 0xb) * 8;
  iVar5 = iVar5 + 0x78;
  if (iVar5 < 0) {
    *(undefined4 *)(iVar3 + 4) = 0;
  }
  else {
    if (0xf0 < iVar5) {
      iVar5 = 0xf0;
    }
    *(int *)(iVar3 + 4) = iVar5;
  }
  if (iVar4 + 0x50 < 0) {
    iVar4 = 0;
  }
  else {
    iVar4 = iVar4 + 0x50;
    if (0xa0 < iVar4) {
      iVar4 = 0xa0;
    }
  }
  *(undefined1 *)(iVar1 + 0xa6) = 1;
  *(int *)(iVar1 + (param_1 + 0xb) * 8 + 8) = iVar4;
  *(undefined1 *)(iVar1 + 0x8c) = 1;
  return in_lr;
}


// Function: FUN_080071e0

undefined4 FUN_080071e0(void)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  undefined4 in_lr;
  
  iVar2 = DAT_0800726c;
  thunk_FUN_080168dc(DAT_0800726c,0,0xa8);
  *(undefined4 *)(iVar2 + 0x18) = 0x1000;
  uVar1 = DAT_08007270;
  *(undefined4 *)(iVar2 + 0x20) = DAT_08007270;
  *(undefined4 *)(iVar2 + 0x24) = uVar1;
  *(undefined4 *)(iVar2 + 0x2c) = 0x30;
  *(undefined4 *)(iVar2 + 0x30) = 0x30;
  *(undefined4 *)(iVar2 + 0x34) = 0x30;
  *(undefined4 *)(iVar2 + 0x38) = 0x30;
  thunk_FUN_080168dc(iVar2 + 0x3c,0,0x20);
  thunk_FUN_080168dc(iVar2 + 0x5c,0,0x20);
  *(undefined4 *)(iVar2 + 0x88) = DAT_08007274;
  *(undefined4 *)(iVar2 + 0x8c) = DAT_08007278;
  *(undefined1 *)(iVar2 + 0x91) = 1;
  thunk_FUN_080168dc(iVar2 + 0x93,0,4);
  thunk_FUN_080168dc(iVar2 + 0x97,0,4);
  uVar1 = DAT_0800727c;
  *(undefined1 *)(iVar2 + 0x9b) = 1;
  *(undefined1 *)(iVar2 + 0x9c) = 1;
  *(undefined4 *)(iVar2 + 0xa0) = uVar1;
  *(undefined1 *)(iVar2 + 0xa5) = 1;
  iVar2 = 0;
  do {
    iVar3 = iVar2 + 1;
    FUN_0800715c(iVar2);
    iVar2 = iVar3;
  } while (iVar3 != 4);
  return in_lr;
}


// Function: FUN_08007280

void FUN_08007280(uint param_1)

{
  int iVar1;
  
  iVar1 = DAT_08007298;
  if (*(byte *)(DAT_08007298 + 0x8b) != param_1) {
    *(char *)(DAT_08007298 + 0x8b) = (char)param_1;
    *(undefined2 *)(iVar1 + 0x8c) = 0x101;
  }
  return;
}


// Function: FUN_0800729c

void FUN_0800729c(int param_1,uint param_2)

{
  int iVar1;
  
  iVar1 = DAT_080072b4;
  if (*(byte *)(DAT_080072b4 + param_1 + 4) != param_2) {
    *(char *)(DAT_080072b4 + param_1 + 4) = (char)param_2;
    *(undefined2 *)(iVar1 + 0x8c) = 0x101;
  }
  return;
}


// Function: FUN_080072b8

void FUN_080072b8(void)

{
  undefined4 *puVar1;
  
  puVar1 = DAT_080072cc;
  *DAT_080072cc = 0;
  *(undefined2 *)(puVar1 + 0x22) = 0x101;
  return;
}


// Function: FUN_08007368

void FUN_08007368(int param_1,uint param_2)

{
  int iVar1;
  byte *pbVar2;
  
  iVar1 = DAT_08007384;
  pbVar2 = (byte *)(DAT_08007384 + param_1 + 0x93);
  if (*pbVar2 != param_2) {
    *pbVar2 = (byte)param_2;
    *(undefined1 *)(iVar1 + 0xa1) = 1;
    *(undefined1 *)(iVar1 + 0x8c) = 1;
  }
  return;
}


// Function: FUN_08007388

void FUN_08007388(int param_1,uint param_2)

{
  int iVar1;
  byte *pbVar2;
  
  iVar1 = DAT_080073a4;
  pbVar2 = (byte *)(DAT_080073a4 + param_1 + 0x97);
  if (*pbVar2 != param_2) {
    *pbVar2 = (byte)param_2;
    *(undefined1 *)(iVar1 + 0xa1) = 1;
    *(undefined1 *)(iVar1 + 0x8c) = 1;
  }
  return;
}


// Function: FUN_08007418

undefined1 FUN_08007418(void)

{
  return *(undefined1 *)(DAT_08007420 + 0x9f);
}


// Function: FUN_08007448

void FUN_08007448(void)

{
  int iVar1;
  
  iVar1 = DAT_08007458;
  *(undefined1 *)(DAT_08007458 + 0xa4) = 1;
  *(undefined1 *)(iVar1 + 0x8c) = 1;
  return;
}


// Function: FUN_080075c0

undefined4 FUN_080075c0(int *param_1,int *param_2,short *param_3)

{
  int iVar1;
  short sVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int *piVar6;
  undefined4 in_lr;
  
  iVar3 = param_1[1];
  iVar4 = iVar3 * 0x1000;
  if (*param_1 == 0) {
    if (iVar3 == 0) {
      piVar6 = param_2 + 0x140;
      do {
        iVar3 = *param_2 >> 0xc;
        if (*param_2 < 0) {
          iVar4 = param_2[1];
          sVar2 = 0;
          if (-1 < iVar4) goto LAB_08007644;
LAB_0800766a:
          iVar4 = 0;
        }
        else {
          if (0xa0 < iVar3) {
            iVar3 = 0xa0;
          }
          iVar4 = param_2[1];
          sVar2 = (short)(iVar3 << 8);
          if (iVar4 < 0) goto LAB_0800766a;
LAB_08007644:
          iVar4 = iVar4 >> 0xc;
          if (0xa0 < iVar4) {
            iVar4 = 0xa0;
          }
        }
        param_2 = param_2 + 2;
        *param_3 = sVar2 + (short)iVar4;
        param_3 = param_3 + 1;
      } while (piVar6 != param_2);
    }
    else {
      piVar6 = param_2 + 0x140;
      do {
        iVar3 = *param_2 >> 0xc;
        if (*param_2 < 0) {
          iVar1 = iVar4 + param_2[1];
          sVar2 = 0;
          if (-1 < iVar1) goto LAB_08007688;
LAB_080076b0:
          iVar1 = 0;
        }
        else {
          if (0xa0 < iVar3) {
            iVar3 = 0xa0;
          }
          iVar1 = iVar4 + param_2[1];
          sVar2 = (short)(iVar3 << 8);
          if (iVar1 < 0) goto LAB_080076b0;
LAB_08007688:
          iVar1 = iVar1 >> 0xc;
          if (0xa0 < iVar1) {
            iVar1 = 0xa0;
          }
        }
        param_2 = param_2 + 2;
        *param_3 = sVar2 + (short)iVar1;
        param_3 = param_3 + 1;
      } while (piVar6 != param_2);
    }
  }
  else {
    iVar1 = *param_1 * 0x1000;
    if (iVar3 == 0) {
      piVar6 = param_2 + 0x140;
      do {
        while (iVar4 = iVar1 + *param_2, iVar3 = iVar4 >> 0xc, iVar4 < 0) {
          iVar4 = param_2[1];
          sVar2 = 0;
          if (-1 < iVar4) goto LAB_080075ec;
LAB_08007614:
          param_2 = param_2 + 2;
          *param_3 = sVar2;
          param_3 = param_3 + 1;
          if (piVar6 == param_2) {
            return in_lr;
          }
        }
        if (0xa0 < iVar3) {
          iVar3 = 0xa0;
        }
        iVar4 = param_2[1];
        sVar2 = (short)(iVar3 << 8);
        if (iVar4 < 0) goto LAB_08007614;
LAB_080075ec:
        iVar4 = iVar4 >> 0xc;
        if (0xa0 < iVar4) {
          iVar4 = 0xa0;
        }
        param_2 = param_2 + 2;
        *param_3 = sVar2 + (short)iVar4;
        param_3 = param_3 + 1;
      } while (piVar6 != param_2);
    }
    else {
      piVar6 = param_2 + 0x140;
      do {
        iVar5 = iVar1 + *param_2;
        iVar3 = iVar5 >> 0xc;
        if (iVar5 < 0) {
          iVar3 = 0;
        }
        else if (0xa0 < iVar3) {
          iVar3 = 0xa0;
        }
        iVar5 = iVar4 + param_2[1] >> 0xc;
        if (iVar4 + param_2[1] < 0) {
          iVar5 = 0;
        }
        else if (0xa0 < iVar5) {
          iVar5 = 0xa0;
        }
        param_2 = param_2 + 2;
        *param_3 = (short)(iVar3 << 8) + (short)iVar5;
        param_3 = param_3 + 1;
      } while (piVar6 != param_2);
    }
  }
  return in_lr;
}


// Function: FUN_0800772c

undefined4 FUN_0800772c(void)

{
  char cVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar2 = DAT_08007768;
  if (*(char *)(DAT_08007768 + 0x7d) == '\0') {
    cVar1 = *(char *)(DAT_08007768 + 0x7f);
  }
  else {
    FUN_0800715c(0);
    FUN_0800715c(1);
    cVar1 = *(char *)(iVar2 + 0x7f);
  }
  if (cVar1 != '\0') {
    FUN_0800715c(2);
    FUN_0800715c(3);
  }
  return in_lr;
}


// Function: FUN_0800776c

undefined4 FUN_0800776c(void)

{
  char cVar1;
  int iVar2;
  ushort uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  ushort uVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  ushort uVar11;
  byte bVar12;
  undefined4 in_lr;
  
  iVar2 = DAT_080079a8;
  if (*(char *)(DAT_080079a8 + 0x8c) == '\0') {
    return in_lr;
  }
  cVar1 = *(char *)(DAT_080079a8 + 0xa1);
  if (*(char *)(DAT_080079a8 + 0xa2) == '\0') {
    if (cVar1 == '\0') goto LAB_080077be;
    bVar12 = *(byte *)(DAT_080079a8 + 0x92);
    uVar11 = (ushort)bVar12 << 6;
LAB_080078a4:
    uVar4 = 0;
    uVar6 = 0;
    do {
      if (*(char *)(DAT_080079b0 + uVar6) != '\0') {
        uVar4 = 1 << (uVar6 & 0xff) & 0xffU | uVar4;
      }
      uVar3 = (ushort)uVar4;
      uVar6 = uVar6 + 1;
    } while (uVar6 != 4);
    if (bVar12 != 1) {
      uVar3 = uVar3 | 0x30;
    }
    *(char *)(iVar2 + 0x9d) = (char)uVar3;
    uVar4 = 0;
    uVar6 = 0;
    do {
      if (*(char *)(DAT_080079b4 + uVar6) != '\0') {
        uVar4 = uVar4 | 1 << (uVar6 & 0xff) & 0xffU;
      }
      uVar6 = uVar6 + 1;
    } while (uVar6 != 4);
    uVar4 = uVar4 | -(uint)*(byte *)(iVar2 + 0x9b) & 0x10 | -(uint)*(byte *)(iVar2 + 0x9c) & 0x20;
    *(char *)(iVar2 + 0x9e) = (char)uVar4;
    *(undefined1 *)(iVar2 + 0xa1) = 0;
  }
  else {
    if (*(char *)(DAT_080079a8 + 0x9f) == '\0') {
      uVar11 = 0x40;
      bVar12 = 1;
    }
    else if (*(char *)(DAT_080079a8 + 0xa0) == '\0') {
      uVar11 = 0x80;
      bVar12 = 2;
    }
    else {
      uVar11 = 0xc0;
      bVar12 = 3;
    }
    *(byte *)(DAT_080079a8 + 0x92) = bVar12;
    *(undefined1 *)(iVar2 + 0xa2) = 0;
    if (cVar1 != '\0') goto LAB_080078a4;
    uVar3 = (ushort)*(byte *)(iVar2 + 0x9d);
    uVar4 = (uint)*(byte *)(iVar2 + 0x9e);
  }
  *(ushort *)(iVar2 + 0x84) = uVar11 | uVar3 | (ushort)(uVar4 << 8);
LAB_080077be:
  if (*(char *)(iVar2 + 0xa4) != '\0') {
    *(undefined2 *)(iVar2 + 0xa4) = 0x100;
    FUN_08005820(iVar2 + 0x2c);
  }
  if (*(char *)(iVar2 + 0x8d) != '\0') {
    uVar6 = (*(byte *)(iVar2 + 0x8b) | 0x40) ^ -(uint)*(byte *)(iVar2 + 0x8e) & 0x10 |
            (uint)*(byte *)(iVar2 + 0x8f) << 0xc;
    uVar4 = 0;
    do {
      uVar10 = uVar4;
      if (*(char *)(DAT_080079b8 + uVar10) != '\0') {
        uVar6 = uVar6 | 0x100 << (uVar10 & 0xff);
      }
      uVar4 = uVar10 + 1;
    } while (uVar10 + 1 != 4);
    *(ushort *)(iVar2 + 0x80) =
         (ushort)*(byte *)(iVar2 + uVar10 + 0x85) << 0xd | (ushort)uVar6 |
         (ushort)*(byte *)(iVar2 + 0x89) << 0xe | (ushort)*(byte *)(iVar2 + 0x8a) << 0xf;
  }
  if (*(char *)(iVar2 + 0x91) != '\0') {
    *(undefined1 *)(iVar2 + 0x91) = 0;
    iVar8 = *(int *)(iVar2 + 8);
    if (iVar8 < 0x1000) {
      uVar11 = (ushort)(((int)((iVar8 >> 0x1f & 0xffU) + iVar8) >> 8) << 8);
    }
    else {
      uVar11 = 0xf00;
    }
    iVar8 = *(int *)(iVar2 + 0xc);
    if (iVar8 < 0x1000) {
      uVar3 = (ushort)(((int)((iVar8 >> 0x1f & 0xffU) + iVar8) >> 8) << 0xc);
    }
    else {
      uVar3 = (ushort)DAT_080079ac;
    }
    iVar8 = *(int *)(iVar2 + 0x10);
    if (iVar8 < 0x1000) {
      uVar5 = (ushort)((iVar8 >> 0x1f & 0xffU) + iVar8 >> 8);
    }
    else {
      uVar5 = 0xf;
    }
    iVar8 = *(int *)(iVar2 + 0x14);
    if (iVar8 < 0x1000) {
      uVar7 = (ushort)(((int)((iVar8 >> 0x1f & 0xffU) + iVar8) >> 8) << 4);
    }
    else {
      uVar7 = 0xf0;
    }
    *(ushort *)(iVar2 + 0x82) = uVar7 | uVar11 | uVar3 | uVar5;
  }
  if (*(char *)(iVar2 + 0xa3) != '\0') {
    iVar8 = *(int *)(iVar2 + 0x20);
    *(undefined1 *)(iVar2 + 0xa3) = 0;
    if (iVar8 == DAT_080079ac) {
      iVar8 = *(int *)(iVar2 + 0x18);
    }
    iVar9 = *(int *)(iVar2 + 0x24);
    if (*(int *)(iVar2 + 0x24) == DAT_080079ac) {
      iVar9 = 0x1000 - *(int *)(iVar2 + 0x18);
      if (iVar9 < *(int *)(iVar2 + 0x1c)) {
        iVar9 = *(int *)(iVar2 + 0x1c);
      }
    }
    *(ushort *)(iVar2 + 0x86) =
         (0x10 - (short)((uint)(0x1000 - iVar9) >> 8)) * 0x100 | (ushort)((uint)iVar8 >> 8);
  }
  return in_lr;
}


// Function: FUN_080079bc

undefined4 FUN_080079bc(void)

{
  char cVar1;
  int *piVar2;
  ushort uVar3;
  undefined4 in_lr;
  
  piVar2 = DAT_08007ad8;
  if ((char)DAT_08007ad8[0x23] != '\0') {
    *(undefined1 *)(DAT_08007ad8 + 0x23) = 0;
    if (*(char *)((int)piVar2 + 0x8d) != '\0') {
      DISPCNT = *(ushort *)(piVar2 + 0x20);
      *(undefined1 *)((int)piVar2 + 0x8d) = 0;
      if ((int *)*piVar2 != (int *)0x0) {
        *(int *)*piVar2 = (-(uint)((*(ushort *)(piVar2 + 0x20) & 0x10) == 0) & 0xa000) + 0x6000000;
      }
    }
    *DAT_08007adc = *(undefined2 *)((int)piVar2 + 0x82);
    *DAT_08007ae0 = (short)piVar2[0x21];
    *DAT_08007ae4 = *(undefined2 *)((int)piVar2 + 0x86);
    *DAT_08007ae8 = (short)((piVar2[10] >> 0x1f & 0xffU) + piVar2[10] >> 8);
    if (*(char *)((int)piVar2 + 0xa5) != '\0') {
      *DAT_08007aec = (ushort)piVar2[0xb] | (ushort)(piVar2[0xc] << 8);
      *DAT_08007af0 = (ushort)piVar2[0xe] | (ushort)(piVar2[0xd] << 8);
      *(undefined1 *)((int)piVar2 + 0xa5) = 0;
    }
    if (*(char *)((int)piVar2 + 0xa6) == '\0') {
      cVar1 = *(char *)((int)piVar2 + 0xa7);
    }
    else {
      *DAT_08007af8 = (short)piVar2[0x19] + (short)piVar2[0x17] * 0x100;
      *DAT_08007afc = (short)piVar2[0x1a] + (short)piVar2[0x18] * 0x100;
      *DAT_08007b00 = (short)piVar2[0x1d] + (short)piVar2[0x1b] * 0x100;
      *DAT_08007b04 = (short)piVar2[0x1e] + (short)piVar2[0x1c] * 0x100;
      *(undefined1 *)((int)piVar2 + 0xa6) = 0;
      cVar1 = *(char *)((int)piVar2 + 0xa7);
    }
    if (cVar1 != '\0') {
      if ((char)piVar2[0x24] == '\0') {
        uVar3 = *DAT_08007af4 & 0xfffe;
      }
      else {
        uVar3 = *DAT_08007af4 | 1;
      }
      *DAT_08007af4 = uVar3;
      *(undefined1 *)((int)piVar2 + 0xa7) = 0;
    }
  }
  return in_lr;
}


// Function: FUN_08007b08

void FUN_08007b08(void)

{
  int iVar1;
  
  iVar1 = DAT_08007b2c;
  *(undefined1 *)(DAT_08007b2c + 0xa2) = 0;
  *(undefined1 *)(iVar1 + 0xa1) = 0;
  *(undefined1 *)(iVar1 + 0xa4) = 0;
  *(undefined1 *)(iVar1 + 0x8c) = 0;
  *DAT_08007b30 = 0;
  *DAT_08007b34 = 0;
  *DAT_08007b38 = 0;
  return;
}


// Function: FUN_08007b3c

void FUN_08007b3c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08007b7c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08007b7c);
  iVar1 = (int)&uStack_4 + DAT_08007b7c;
  *(undefined4 *)(&stack0x00000004 + DAT_08007b7c) = DAT_08007b80;
  (&stack0x00000008)[DAT_08007b7c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08007b7c) = &stack0x00000008 + DAT_08007b7c;
  *(undefined4 *)(&stack0x00000000 + DAT_08007b7c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08007b7c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08007b84

void FUN_08007b84(void)

{
  if (*(char *)(DAT_08007ba0 + 1) != '\0') {
    *DAT_08007ba4 = *DAT_08007ba4 | 8;
    *DAT_08007ba8 = *DAT_08007ba8 & 0xfff7;
  }
  return;
}


// Function: FUN_08007bec

undefined4 FUN_08007bec(void)

{
  undefined4 in_lr;
  
  if (*(char *)(DAT_08007c08 + DAT_08007c0c) != '\0') {
    FUN_08013494(1);
  }
  return in_lr;
}


// Function: FUN_08007c10

undefined4 FUN_08007c10(void)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar1 = DAT_08007c40;
  if (*(char *)(DAT_08007c40 + DAT_08007c3c) != '\0') {
    FUN_08013494(1);
  }
  iVar2 = DAT_08007c44;
  *(undefined2 *)(iVar1 + DAT_08007c44) = 5;
  *(undefined2 *)(iVar1 + iVar2 + 4) = 0;
  *(undefined1 *)(iVar1 + DAT_08007c3c) = 0;
  return in_lr;
}


// Function: FUN_08007c48

undefined8 FUN_08007c48(void)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  uint uVar4;
  undefined4 in_lr;
  
  iVar2 = DAT_08007ccc;
  iVar1 = DAT_08007cb8;
  if (*(char *)(DAT_08007cb8 + DAT_08007cb4) == '\0') {
    if (*(char *)(DAT_08007cb8 + DAT_08007ccc) != '\0') {
      FUN_08013430(1);
      uVar4 = (uint)*(byte *)(iVar1 + iVar2);
      goto LAB_08007c86;
    }
  }
  else {
    *(undefined1 *)(DAT_08007cb8 + DAT_08007cb4) = 0;
    iVar2 = DAT_08007ccc;
    uVar4 = (uint)*(byte *)(iVar1 + DAT_08007cbc);
    if (uVar4 != 0) {
      uVar3 = DAT_08007cd0;
      if (*(char *)(iVar1 + DAT_08007cc0) == '\0') {
        uVar3 = DAT_08007cc4;
      }
      *DAT_08007cc8 = uVar3;
      FUN_08013430(1);
      *(undefined1 *)(iVar1 + DAT_08007ccc) = 1;
      goto LAB_08007c86;
    }
    if (*(char *)(iVar1 + DAT_08007ccc) != '\0') {
      *(byte *)(iVar1 + DAT_08007ccc) = *(byte *)(iVar1 + DAT_08007cbc);
      FUN_08013494(1);
      uVar4 = (uint)*(byte *)(iVar1 + iVar2);
      goto LAB_08007c86;
    }
  }
  uVar4 = 0;
LAB_08007c86:
  return CONCAT44(in_lr,uVar4);
}


// Function: FUN_08007cd4

undefined8 FUN_08007cd4(uint param_1)

{
  undefined4 uVar1;
  uint uVar2;
  undefined4 in_lr;
  uint local_c [3];
  
  if (0xb < param_1) {
    uVar2 = param_1 - 0xc & 0xff;
    if (0x1d < uVar2) {
LAB_08007d08:
      local_c[0] = param_1;
                    /* WARNING: Subroutine does not return */
      FUN_080010c0(DAT_08007d34,DAT_08007d30,DAT_08007d2c,0xfa,DAT_08007d28,local_c);
    }
    uVar2 = 1 << uVar2;
    if ((uVar2 & DAT_08007d20) == 0) {
      uVar1 = 1;
      if ((uVar2 & DAT_08007d24) == 0) goto LAB_08007d08;
      goto LAB_08007cfc;
    }
  }
  uVar1 = 0;
LAB_08007cfc:
  return CONCAT44(in_lr,uVar1);
}


// Function: FUN_08007d38

void FUN_08007d38(int param_1)

{
  uint uVar1;
  
  *(byte *)(param_1 + 0x25) = *(byte *)(param_1 + 0x25) & 0xfd;
  uVar1 = (uint)*(byte *)(param_1 + 0x24);
  if (0x29 < uVar1) {
    FUN_0800935c();
  }
                    /* WARNING: Could not recover jumptable at 0x08007d68. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(DAT_080080c4 + uVar1 * 4))();
  return;
}


// Function: FUN_0800935c

void FUN_0800935c(void)

{
  undefined4 in_r3;
  undefined4 uStack00000000;
  undefined1 *puStack00000004;
  undefined4 uStack00000028;
  
  puStack00000004 = (undefined1 *)&stack0x00000028;
  uStack00000000 = DAT_08009390;
  uStack00000028 = in_r3;
                    /* WARNING: Subroutine does not return */
  FUN_080010c0(PTR_DAT_08009384,DAT_08009398,DAT_08009394,0x25c);
}


// Function: FUN_0800939c

undefined4 FUN_0800939c(void)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  int iVar4;
  undefined4 uVar5;
  uint uVar6;
  int iVar7;
  byte bVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  int *piVar13;
  int iVar14;
  int *piVar15;
  undefined4 in_lr;
  code *UNRECOVERED_JUMPTABLE;
  bool bVar16;
  
  iVar11 = iRam08009554;
  bVar8 = *(byte *)(iRam08009554 + 0x1a40);
  *(undefined1 *)(iRam08009554 + 0x1a40) = 0;
  iVar14 = (int)*(char *)(iVar11 + iRam08009558);
  iVar9 = (int)*(char *)(iVar11 + iRam0800955c);
  iVar4 = iVar14;
  if (iVar14 < 6) {
    for (; iVar4 <= iVar9; iVar4 = iVar4 + 1) {
      while (-1 < (int)((uint)*(byte *)(iVar11 + iVar4 * 0x28 + 0x25) << 0x1f)) {
        iVar4 = iVar4 + 1;
        if (iVar9 < iVar4) goto LAB_080093f6;
      }
      bVar3 = FUN_08007d38();
      bVar8 = bVar3 | bVar8;
    }
  }
  else {
    iVar4 = 0;
    iVar7 = iVar11;
    do {
      while (iVar12 = iVar4, (int)((uint)*(byte *)(iVar11 + iVar12 * 0x28 + 0x25) << 0x1f) < 0) {
        bVar3 = FUN_08007d38(iVar7);
        bVar8 = bVar8 | bVar3;
        if (iVar12 < iVar14) {
          iVar14 = iVar12;
        }
        iVar7 = iVar7 + 0x28;
        iVar4 = iVar12 + 1;
        iVar9 = iVar12;
        if (iVar12 + 1 == 6) goto LAB_080094dc;
      }
      iVar7 = iVar7 + 0x28;
      iVar4 = iVar12 + 1;
    } while (iVar12 + 1 != 6);
LAB_080094dc:
    if (iVar14 == 6) {
      *(undefined2 *)(iVar11 + iRam08009558) = 5;
    }
    else {
      *(char *)(iVar11 + iRam08009558) = (char)iVar14;
      *(char *)(iVar11 + iRam0800955c) = (char)iVar9;
    }
  }
LAB_080093f6:
  if (bVar8 != 0) {
    piVar13 = piRam08009564;
    if (*(char *)(iVar11 + iRam08009560) != '\0') {
      bVar8 = 0;
      piVar13 = piRam08009570;
    }
    *(byte *)(iVar11 + iRam08009560) = bVar8;
    *piVar13 = 0;
    piVar13[0xd] = 0;
    if (iVar14 <= iVar9) {
      piVar15 = (int *)(iVar14 * 0x28 + iVar11 + 0x18);
      uVar6 = 0;
LAB_08009434:
      bVar8 = (byte)uVar6;
      uVar10 = (uint)*(byte *)(iVar11 + iVar14 * 0x28 + 0x25);
      if (((int)(uVar10 << 0x1f) < 0) && (uVar10 = uVar10 << 0x1d, (int)uVar10 < 0)) {
        iVar4 = FUN_08007cd4((char)piVar15[3]);
        if (iVar4 == 0) {
          iVar4 = piVar15[1];
          iVar7 = *piVar13;
          if (iVar4 == 0) {
            iVar4 = piVar15[2];
            iVar12 = iVar4 + 0x280;
            if (*(char *)(iVar4 + 0x500) != '\0') {
              iVar12 = iVar4;
            }
          }
          else {
            iVar12 = iVar4 + 0x140;
            if (*(char *)(iVar4 + 0x280) != '\0') {
              iVar12 = iVar4;
            }
          }
          piVar13[iVar7 * 2 + 1] = iVar12;
          piVar13[iVar7 * 2 + 2] = *piVar15;
          *piVar13 = iVar7 + 1;
        }
        else {
          iVar4 = piVar13[0xd];
          if (3 < iVar4) {
            UNRECOVERED_JUMPTABLE = (code *)0x8009553;
            FUN_08001204(uRam08009580,uRam0800957c,uRam08009578,uRam08009584,uRam08009574);
            iVar4 = DAT_080096a4;
            thunk_FUN_080168dc(DAT_080096a4,0,DAT_080096a8);
            iVar11 = iVar4;
            do {
              *(undefined4 *)(iVar11 + 0xc) = 0;
              *(undefined4 *)(iVar11 + 0x10) = 0;
              *(undefined4 *)(iVar11 + 0x14) = 0;
              *(undefined4 *)(iVar11 + 0x18) = 0;
              *(undefined4 *)(iVar11 + 0x1c) = 0;
              *(undefined4 *)(iVar11 + 0x20) = 0;
              *(byte *)(iVar11 + 0x25) = *(byte *)(iVar11 + 0x25) & 0xf0;
              iVar11 = iVar11 + 0x28;
            } while (iVar11 != iVar4 + 0xf0);
            *(undefined1 *)(iVar4 + 0x370) = 0;
            *(undefined1 *)(iVar4 + DAT_080096ac) = 0;
            *(undefined1 *)(iVar4 + DAT_080096b0) = 0;
            *(undefined1 *)(iVar4 + DAT_080096b4) = 0;
            *(undefined1 *)(iVar4 + 0x1500) = 0;
            *(undefined1 *)(iVar4 + DAT_080096b8) = 0;
            iVar11 = DAT_080096c0;
            *(int *)(iVar4 + DAT_080096c0) = iVar4 + DAT_080096bc;
            iVar14 = DAT_080096c4;
            *(undefined4 *)(iVar4 + DAT_080096c4) = 6;
            iVar9 = DAT_080096cc;
            *(int *)(iVar4 + DAT_080096cc) = iVar4 + DAT_080096c8;
            *(undefined4 *)(iVar4 + iVar9 + 4) = 0;
            *(undefined4 *)(iVar4 + DAT_080096d0) = 2;
            *(int *)(iVar4 + DAT_080096d8) = iVar4 + DAT_080096d4;
            *(undefined4 *)(iVar4 + DAT_080096dc) = 0;
            *(undefined4 *)(iVar4 + DAT_080096e0) = 4;
            iVar7 = DAT_080096e8;
            iVar9 = DAT_080096e4;
            *(undefined4 *)(iVar4 + DAT_080096e4) = 5;
            *(undefined2 *)(iVar4 + iVar9 + 4) = 0;
            *(undefined4 *)(iVar4 + iVar7) = 0;
            *(undefined1 *)(iVar4 + DAT_080096ec) = 0;
            *DAT_080096f0 = DAT_080096f4;
            iVar9 = 5;
            iVar12 = 0;
            do {
              *(char *)(*(int *)(iVar4 + iVar11) + iVar12) = (char)iVar9;
              iVar12 = *(int *)(iVar4 + iVar7) + 1;
              *(int *)(iVar4 + iVar7) = iVar12;
              iVar2 = DAT_080096d0;
              iVar1 = DAT_080096cc;
              bVar16 = iVar9 == 0;
              iVar9 = iVar9 + -1;
              if (bVar16) {
                if (*(int *)(iVar4 + DAT_080096d0) != *(int *)(iVar4 + 0x1a20)) {
                  *(undefined1 *)(*(int *)(iVar4 + DAT_080096cc) + *(int *)(iVar4 + 0x1a20)) = 1;
                  iVar11 = *(int *)(iVar4 + iVar2);
                  iVar14 = *(int *)(iVar4 + 0x1a20) + 1;
                  *(int *)(iVar4 + 0x1a20) = iVar14;
                  if (iVar14 != iVar11) {
                    *(undefined1 *)(*(int *)(iVar4 + iVar1) + iVar14) = 0;
                    *(int *)(iVar4 + 0x1a20) = *(int *)(iVar4 + 0x1a20) + 1;
                    iVar9 = DAT_080096e0;
                    iVar14 = DAT_080096dc;
                    iVar11 = DAT_080096d8;
                    iVar7 = 3;
                    iVar12 = *(int *)(iVar4 + DAT_080096dc);
                    while (iVar12 != *(int *)(iVar4 + iVar9)) {
                      *(char *)(*(int *)(iVar4 + iVar11) + iVar12) = (char)iVar7;
                      iVar12 = *(int *)(iVar4 + iVar14) + 1;
                      *(int *)(iVar4 + iVar14) = iVar12;
                      bVar16 = iVar7 == 0;
                      iVar7 = iVar7 + -1;
                      if (bVar16) {
                    /* WARNING: Could not recover jumptable at 0x080096a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
                        uVar5 = (*UNRECOVERED_JUMPTABLE)();
                        return uVar5;
                      }
                    }
                  }
                }
                break;
              }
            } while (iVar12 != *(int *)(iVar4 + iVar14));
                    /* WARNING: Subroutine does not return */
            FUN_08000358(DAT_08009704,DAT_08009700,DAT_080096fc,0x15a,DAT_080096f8);
          }
          iVar12 = piVar15[2];
          iVar7 = iVar12 + 0x280;
          if (*(char *)(iVar12 + 0x500) != '\0') {
            iVar7 = iVar12;
          }
          piVar13[iVar4 * 2 + 0xe] = iVar7;
          piVar13[iVar4 * 2 + 0xf] = *piVar15;
          piVar13[0xd] = iVar4 + 1;
        }
        uVar6 = uVar10 >> 0x1f;
        bVar8 = (byte)(uVar10 >> 0x1f);
      }
      if (iVar9 < iVar14 + 1) goto LAB_08009486;
      piVar15 = piVar15 + 10;
      iVar14 = iVar14 + 1;
      goto LAB_08009434;
    }
    bVar8 = 0;
LAB_08009486:
    *(byte *)(iVar11 + iRam08009568) = bVar8;
    *(undefined1 *)(iVar11 + iRam0800956c) = 1;
  }
  return in_lr;
}


// Function: FUN_08009588

void FUN_08009588(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  code *UNRECOVERED_JUMPTABLE;
  bool bVar9;
  
  iVar1 = DAT_080096a4;
  thunk_FUN_080168dc(DAT_080096a4,0,DAT_080096a8);
  iVar7 = iVar1;
  do {
    *(undefined4 *)(iVar7 + 0xc) = 0;
    *(undefined4 *)(iVar7 + 0x10) = 0;
    *(undefined4 *)(iVar7 + 0x14) = 0;
    *(undefined4 *)(iVar7 + 0x18) = 0;
    *(undefined4 *)(iVar7 + 0x1c) = 0;
    *(undefined4 *)(iVar7 + 0x20) = 0;
    *(byte *)(iVar7 + 0x25) = *(byte *)(iVar7 + 0x25) & 0xf0;
    iVar7 = iVar7 + 0x28;
  } while (iVar7 != iVar1 + 0xf0);
  *(undefined1 *)(iVar1 + 0x370) = 0;
  *(undefined1 *)(iVar1 + DAT_080096ac) = 0;
  *(undefined1 *)(iVar1 + DAT_080096b0) = 0;
  *(undefined1 *)(iVar1 + DAT_080096b4) = 0;
  *(undefined1 *)(iVar1 + 0x1500) = 0;
  *(undefined1 *)(iVar1 + DAT_080096b8) = 0;
  iVar7 = DAT_080096c0;
  *(int *)(iVar1 + DAT_080096c0) = iVar1 + DAT_080096bc;
  iVar5 = DAT_080096c4;
  *(undefined4 *)(iVar1 + DAT_080096c4) = 6;
  iVar4 = DAT_080096cc;
  *(int *)(iVar1 + DAT_080096cc) = iVar1 + DAT_080096c8;
  *(undefined4 *)(iVar1 + iVar4 + 4) = 0;
  *(undefined4 *)(iVar1 + DAT_080096d0) = 2;
  *(int *)(iVar1 + DAT_080096d8) = iVar1 + DAT_080096d4;
  *(undefined4 *)(iVar1 + DAT_080096dc) = 0;
  *(undefined4 *)(iVar1 + DAT_080096e0) = 4;
  iVar6 = DAT_080096e8;
  iVar4 = DAT_080096e4;
  *(undefined4 *)(iVar1 + DAT_080096e4) = 5;
  *(undefined2 *)(iVar1 + iVar4 + 4) = 0;
  *(undefined4 *)(iVar1 + iVar6) = 0;
  *(undefined1 *)(iVar1 + DAT_080096ec) = 0;
  *DAT_080096f0 = DAT_080096f4;
  iVar4 = 5;
  iVar8 = 0;
  do {
    *(char *)(*(int *)(iVar1 + iVar7) + iVar8) = (char)iVar4;
    iVar8 = *(int *)(iVar1 + iVar6) + 1;
    *(int *)(iVar1 + iVar6) = iVar8;
    iVar3 = DAT_080096d0;
    iVar2 = DAT_080096cc;
    bVar9 = iVar4 == 0;
    iVar4 = iVar4 + -1;
    if (bVar9) {
      if (*(int *)(iVar1 + DAT_080096d0) != *(int *)(iVar1 + 0x1a20)) {
        *(undefined1 *)(*(int *)(iVar1 + DAT_080096cc) + *(int *)(iVar1 + 0x1a20)) = 1;
        iVar7 = *(int *)(iVar1 + iVar3);
        iVar5 = *(int *)(iVar1 + 0x1a20) + 1;
        *(int *)(iVar1 + 0x1a20) = iVar5;
        if (iVar5 != iVar7) {
          *(undefined1 *)(*(int *)(iVar1 + iVar2) + iVar5) = 0;
          *(int *)(iVar1 + 0x1a20) = *(int *)(iVar1 + 0x1a20) + 1;
          iVar4 = DAT_080096e0;
          iVar5 = DAT_080096dc;
          iVar7 = DAT_080096d8;
          iVar6 = 3;
          iVar8 = *(int *)(iVar1 + DAT_080096dc);
          while (iVar8 != *(int *)(iVar1 + iVar4)) {
            *(char *)(*(int *)(iVar1 + iVar7) + iVar8) = (char)iVar6;
            iVar8 = *(int *)(iVar1 + iVar5) + 1;
            *(int *)(iVar1 + iVar5) = iVar8;
            bVar9 = iVar6 == 0;
            iVar6 = iVar6 + -1;
            if (bVar9) {
                    /* WARNING: Could not recover jumptable at 0x080096a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
              (*UNRECOVERED_JUMPTABLE)();
              return;
            }
          }
        }
      }
      break;
    }
  } while (iVar8 != *(int *)(iVar1 + iVar5));
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_08009704,DAT_08009700,DAT_080096fc,0x15a,DAT_080096f8);
}


// Function: FUN_0800971c

undefined4 FUN_0800971c(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08009750;
  thunk_FUN_080168dc(DAT_08009750,0,0x44);
  thunk_FUN_080168dc(iVar1,0,0x18);
  *(undefined1 *)(iVar1 + 0x18) = 3;
  *(undefined1 *)(iVar1 + 0x1a) = 0;
  thunk_FUN_080168dc(iVar1 + 0x1c,0,0x18);
  return in_lr;
}


// Function: FUN_08009754

undefined4 FUN_08009754(void)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar1 = DAT_080097a8;
  *(undefined1 *)(DAT_080097a8 + 0x36) = 0;
  *(undefined4 *)(iVar1 + 8) = 0;
  *(undefined4 *)(iVar1 + 0x14) = 0;
  *(undefined1 *)(iVar1 + 0x1a) = 0;
  *(undefined4 *)(iVar1 + 0x24) = 0;
  *(undefined4 *)(iVar1 + 0x30) = 0;
  iVar2 = DAT_080097ac;
  *(undefined4 *)(*(char *)(iVar1 + 0x18) * 0xc + DAT_080097ac + 8) = 0;
  *(undefined4 *)(*(char *)(iVar1 + 0x34) * 0xc + iVar2 + 8) = 0;
  if (*(char *)(iVar1 + 0x40) != '\0') {
    *(undefined1 *)(iVar1 + 0x40) = 0;
    FUN_08013494(8);
  }
  *(undefined4 *)(iVar1 + 0x38) = 0;
  *(undefined4 *)(iVar1 + 0x3c) = 0;
  return in_lr;
}


// Function: FUN_080097b0

undefined4 FUN_080097b0(void)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar2 = DAT_080097f4;
  iVar1 = DAT_080097f0;
  *(undefined4 *)(*(char *)(DAT_080097f0 + 0x18) * 0xc + DAT_080097f4 + 8) = 0;
  *(undefined4 *)(*(char *)(iVar1 + 0x34) * 0xc + iVar2 + 8) = 0;
  if (*(char *)(iVar1 + 0x40) != '\0') {
    *(undefined1 *)(iVar1 + 0x40) = 0;
    FUN_08013494(8);
  }
  return in_lr;
}


// Function: FUN_080097f8

undefined8 FUN_080097f8(void)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 in_lr;
  
  puVar1 = DAT_08009860;
  puVar2 = (undefined4 *)0x0;
  if (*(char *)((int)DAT_08009860 + 0x36) != '\0') {
    *(undefined1 *)((int)DAT_08009860 + 0x36) = 0;
    if (*(char *)((int)puVar1 + 0x35) == '\0') {
      *(undefined1 *)((int)puVar1 + 0x35) = 1;
      puVar2 = puVar1 + 0xd;
      puVar1[7] = puVar1[10];
      puVar1[8] = puVar1[0xb];
      puVar1[9] = puVar1[0xc];
    }
    else {
      *(undefined1 *)((int)puVar1 + 0x35) = 0;
      puVar2 = puVar1 + 10;
      puVar1[10] = puVar1[7];
      puVar1[0xb] = puVar1[8];
      puVar1[0xc] = puVar1[9];
    }
  }
  if (*(char *)((int)puVar1 + 0x1a) != '\0') {
    *(undefined1 *)((int)puVar1 + 0x1a) = 0;
    if (*(char *)((int)puVar1 + 0x19) == '\0') {
      *(undefined1 *)((int)puVar1 + 0x19) = 1;
      puVar2 = (undefined4 *)puVar1[4];
      *puVar1 = puVar1[3];
      puVar1[1] = puVar2;
      puVar1[2] = puVar1[5];
    }
    else {
      *(undefined1 *)((int)puVar1 + 0x19) = 0;
      puVar2 = (undefined4 *)puVar1[1];
      puVar1[3] = *puVar1;
      puVar1[4] = puVar2;
      puVar1[5] = puVar1[2];
    }
  }
  return CONCAT44(puVar2,in_lr);
}


// Function: FUN_08009864

undefined4 FUN_08009864(void)

{
  undefined4 in_lr;
  
  if (*(int *)(DAT_08009880 + 0x38) != *(int *)(DAT_08009880 + 0x3c)) {
    *(int *)(DAT_08009880 + 0x38) = *(int *)(DAT_08009880 + 0x3c);
    FUN_08013424(8);
  }
  return in_lr;
}


// Function: FUN_08009884

undefined8 FUN_08009884(int param_1)

{
  char cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  uint uVar6;
  int iVar7;
  undefined4 uVar8;
  int iVar9;
  undefined4 in_lr;
  
  piVar5 = DAT_080099e0;
  iVar2 = DAT_080099d8;
  iVar3 = DAT_080099d8 + *(char *)(DAT_080099d8 + 0x35) * 0xc;
  uVar6 = *(uint *)(iVar3 + 0x24);
  if (uVar6 == 0) {
    *(undefined4 *)(*(char *)(DAT_080099d8 + 0x34) * 0xc + DAT_080099dc + 8) = 0;
    cVar1 = *(char *)(iVar2 + 0x40);
    uVar8 = 0;
  }
  else {
    iVar7 = *(int *)(DAT_080099d8 + 0x38);
    iVar9 = *(int *)(iVar3 + 0x1c);
    iVar3 = *(int *)(iVar3 + 0x20);
    iVar4 = iVar9 + uVar6 * 0x13e;
    if (param_1 == 0) {
      thunk_FUN_08016940(iVar3,iVar4,uVar6 << 1);
    }
    else {
      DAT_080099e0[2] = 0;
      *piVar5 = iVar4;
      piVar5[1] = iVar3;
      piVar5[2] = uVar6 | 0x80000000;
    }
    piVar5 = (int *)(*(char *)(iVar2 + 0x34) * 0xc + DAT_080099dc);
    if (iVar7 != 0) {
      cVar1 = *(char *)(iVar2 + 0x40);
      piVar5[2] = 0;
      *piVar5 = iVar9;
      piVar5[1] = iVar3;
      piVar5[2] = DAT_080099e4 | uVar6;
      if (cVar1 == '\0') {
        *(undefined1 *)(iVar2 + 0x40) = 1;
        uVar8 = 1;
        FUN_08013430(8);
      }
      else {
        uVar8 = 1;
      }
      goto LAB_080098bc;
    }
    piVar5[2] = 0;
    *piVar5 = iVar9;
    piVar5[1] = iVar3;
    piVar5[2] = DAT_080099e8 | uVar6;
    cVar1 = *(char *)(iVar2 + 0x40);
    uVar8 = 1;
  }
  if (cVar1 != '\0') {
    *(undefined1 *)(iVar2 + 0x40) = 0;
    FUN_08013494(8);
  }
LAB_080098bc:
  piVar5 = DAT_080099e0;
  iVar4 = *(char *)(iVar2 + 0x19) * 0xc;
  iVar3 = iVar2 + iVar4;
  uVar6 = *(uint *)(iVar3 + 8);
  if (uVar6 == 0) {
    *(undefined4 *)(*(char *)(iVar2 + 0x18) * 0xc + DAT_080099dc + 8) = 0;
  }
  else {
    iVar7 = *(int *)(iVar2 + iVar4);
    iVar3 = *(int *)(iVar3 + 4);
    iVar4 = iVar7 + uVar6 * 0x13e;
    if (param_1 == 0) {
      thunk_FUN_08016940(iVar3,iVar4,uVar6 << 1);
    }
    else {
      DAT_080099e0[2] = 0;
      *piVar5 = iVar4;
      piVar5[1] = iVar3;
      piVar5[2] = uVar6 | 0x80000000;
    }
    piVar5 = (int *)(*(char *)(iVar2 + 0x18) * 0xc + DAT_080099dc);
    piVar5[2] = 0;
    *piVar5 = iVar7;
    piVar5[1] = iVar3;
    uVar8 = 1;
    piVar5[2] = DAT_080099e8 | uVar6;
  }
  return CONCAT44(in_lr,uVar8);
}


// Function: FUN_080099ec

uint FUN_080099ec(void)

{
  return *(uint *)(DAT_080099f8 + 0xc) & 1;
}


// Function: FUN_080099fc

uint FUN_080099fc(void)

{
  return ((uint)*(byte *)(DAT_08009a08 + 0xc) << 0x1e) >> 0x1f;
}


// Function: FUN_08009a0c

uint FUN_08009a0c(void)

{
  return ((uint)*(byte *)(DAT_08009a18 + 0xc) << 0x1d) >> 0x1f;
}


// Function: FUN_08009a1c

uint FUN_08009a1c(void)

{
  return ((uint)*(byte *)(DAT_08009a28 + 0xc) << 0x1c) >> 0x1f;
}


// Function: FUN_08009a2c

uint FUN_08009a2c(void)

{
  return ((uint)*(byte *)(DAT_08009a38 + 8) << 0x1b) >> 0x1f;
}


// Function: FUN_08009a3c

uint FUN_08009a3c(void)

{
  return ((uint)*(byte *)(DAT_08009a48 + 0xc) << 0x1b) >> 0x1f;
}


// Function: FUN_08009a4c

uint FUN_08009a4c(void)

{
  return ((uint)*(byte *)(DAT_08009a58 + 8) << 0x1a) >> 0x1f;
}


// Function: FUN_08009a5c

uint FUN_08009a5c(void)

{
  return ((uint)*(byte *)(DAT_08009a68 + 0xc) << 0x1a) >> 0x1f;
}


// Function: FUN_08009a6c

uint FUN_08009a6c(void)

{
  return ((uint)*(byte *)(DAT_08009a78 + 8) << 0x19) >> 0x1f;
}


// Function: FUN_08009a7c

byte FUN_08009a7c(void)

{
  return *(byte *)(DAT_08009a84 + 8) >> 7;
}


// Function: FUN_08009a88

void FUN_08009a88(void)

{
  return;
}


// Function: FUN_08009a8c

undefined4 FUN_08009a8c(void)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  byte *pbVar4;
  uint uVar5;
  uint extraout_r1;
  undefined4 *puVar6;
  uint uVar7;
  undefined4 in_lr;
  undefined4 local_18;
  int local_14 [2];
  
  puVar6 = DAT_08009b28;
  uVar5 = DAT_08009b28[2];
  if (*(char *)(DAT_08009b28 + 5) == '\0') {
    uVar7 = ~(uint)*DAT_08009b2c & 0x3ff;
  }
  else {
    pbVar4 = (byte *)*DAT_08009b28;
    if ((byte *)DAT_08009b28[1] != pbVar4) {
      local_14[0] = (int)DAT_08009b28[1] - (int)pbVar4;
      local_18 = 0;
      if (0 < local_14[0]) {
        bVar1 = *pbVar4;
        local_18 = 1;
        if (local_14[0] != 1) {
          bVar2 = pbVar4[1];
          *DAT_08009b28 = pbVar4 + 2;
          uVar7 = ((bVar2 - 0x30) * 0x1000000 >> 0x13) + (bVar1 - 0x30 & 0xff);
          goto LAB_08009aa8;
        }
      }
      puVar6 = DAT_08009b38;
      FUN_08000290(DAT_08009b40,DAT_08009b3c,DAT_08009b38,0xde,DAT_08009b34,&local_18,DAT_08009b30,
                   local_14);
      uVar5 = extraout_r1;
    }
    uVar3 = *DAT_08009b2c;
    *(undefined1 *)(puVar6 + 5) = 0;
    uVar7 = ~(uint)uVar3 & 0x3ff;
  }
LAB_08009aa8:
  puVar6[2] = uVar7;
  puVar6[3] = uVar7 & ~uVar5;
  puVar6[4] = uVar5 & ~uVar7;
  return in_lr;
}


// Function: FUN_08009b44

undefined4 FUN_08009b44(int *param_1)

{
  int *piVar1;
  int iVar2;
  undefined4 in_lr;
  int local_14 [2];
  
  piVar1 = DAT_08009b94;
  thunk_FUN_080168dc(DAT_08009b94,0,0x18);
  local_14[0] = param_1[1] - *param_1;
  if (-1 < local_14[0] * -0x80000000) {
    iVar2 = param_1[1];
    *piVar1 = *param_1;
    piVar1[1] = iVar2;
    *(char *)(piVar1 + 5) = '\x01' - (*param_1 == param_1[1]);
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000e4c(DAT_08009ba4,DAT_08009ba0,DAT_08009b9c,0x54,DAT_08009b98,local_14);
}


// Function: FUN_08009ba8

undefined4 FUN_08009ba8(void)

{
  undefined4 in_lr;
  
  FUN_08012008();
  return in_lr;
}


// Function: FUN_08009bb4

void FUN_08009bb4(void)

{
  FUN_08012108();
  return;
}


// Function: FUN_08009bc0

undefined4 FUN_08009bc0(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = FUN_08012108();
  if (iVar1 != 0) {
    FUN_08012118();
  }
  return in_lr;
}


// Function: FUN_08009bd8

undefined4 FUN_08009bd8(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = FUN_08012108();
  if (iVar1 != 0) {
    FUN_08012184();
  }
  return in_lr;
}


// Function: FUN_08009bf0

undefined4 FUN_08009bf0(int param_1,undefined4 param_2)

{
  undefined4 in_lr;
  
  thunk_FUN_08016998(param_2,param_1 << 2,0);
  return in_lr;
}


// Function: FUN_08009c04

undefined4 FUN_08009c04(undefined4 param_1)

{
  undefined4 in_lr;
  
  FUN_08001bd8(DAT_08009c14,param_1);
  return in_lr;
}


// Function: FUN_08009c18

undefined4 FUN_08009c18(void)

{
  undefined4 uVar1;
  undefined4 in_lr;
  
  uVar1 = DAT_08009c38;
  thunk_FUN_080168dc(DAT_08009c38,0,0x14);
  FUN_08001e20(uVar1,DAT_08009c3c,DAT_08009c40 - DAT_08009c3c);
  return in_lr;
}


// Function: FUN_08009c44

undefined4 FUN_08009c44(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  undefined4 *puVar2;
  
  iVar1 = DAT_08009c78;
  puVar2 = (undefined4 *)(&stack0xffffffec + DAT_08009c78);
  FUN_08012f0c(&stack0xfffffff4 + DAT_08009c78,param_1);
  *puVar2 = param_2;
  FUN_08009c80(param_1,&stack0xfffffff4 + iVar1,param_4,param_3);
  return *(undefined4 *)(&stack0x00000208 + iVar1);
}


// Function: FUN_08009c80

void FUN_08009c80(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08009c80. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08009c84

void FUN_08009c84(char *param_1,char *param_2)

{
  int iVar1;
  
  iVar1 = DAT_08009ca8 + *param_2 * 0x1c;
  *param_1 = *param_2;
  *(int *)(iVar1 + 0x6a8) = *(int *)(iVar1 + 0x6a8) + 1;
  return;
}


// Function: FUN_08009cac

byte FUN_08009cac(char *param_1)

{
  return *(byte *)(*param_1 * 0x1c + DAT_08009cc4 + DAT_08009cc8) & 1;
}


// Function: FUN_08009ccc

void FUN_08009ccc(char *param_1,char *param_2)

{
  int iVar1;
  int iVar2;
  
  iVar1 = DAT_08009ce4;
  iVar2 = *param_2 * 0x1c;
  *param_1 = *param_2;
  *(int *)(iVar2 + iVar1) = *(int *)(iVar2 + iVar1) + 1;
  return;
}


// Function: FUN_08009ce8

byte FUN_08009ce8(char *param_1)

{
  return *(byte *)(*param_1 * 0x1c + DAT_08009d00 + 1) & 1;
}


// Function: FUN_08009d04

undefined4 FUN_08009d04(int *param_1)

{
  char cVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  int *piVar6;
  int *piVar7;
  int iVar8;
  undefined4 in_lr;
  undefined1 auStack_13c [8];
  undefined1 *local_134;
  undefined4 local_130;
  undefined4 local_12c;
  undefined1 local_128 [260];
  
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  iVar8 = 0;
  piVar7 = param_1 + 0x70;
  piVar6 = param_1;
  do {
    if (*piVar6 != 0) {
      iVar8 = iVar8 + *(char *)((int)piVar6 + 0x16);
    }
    piVar6 = piVar6 + 7;
  } while (piVar6 != piVar7);
  FUN_08010ec8(auStack_13c,DAT_08009e60);
  FUN_08010f74(auStack_13c,iVar8);
  FUN_0801135c(&local_134);
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_0801127c(auStack_13c,0x5b);
  FUN_0801135c(&local_134);
  uVar4 = DAT_08009e6c;
  uVar3 = DAT_08009e68;
  uVar2 = DAT_08009e64;
  piVar6 = param_1;
  do {
    while (*piVar6 == 0) {
      piVar6 = piVar6 + 7;
      if (piVar6 == piVar7) goto LAB_08009e28;
    }
    local_128[0] = 0;
    local_130 = 0;
    local_12c = 0xff;
    local_134 = local_128;
    FUN_08010ec0(auStack_13c,&local_134);
    uVar5 = DAT_08009e78;
    if ((int)((uint)*(byte *)((int)piVar6 + 0x19) << 0x1f) < 0) {
      uVar5 = DAT_08009e70;
    }
    cVar1 = *(char *)((int)piVar6 + 0x16);
    FUN_08010ec8(auStack_13c,uVar5);
    FUN_08010ec8(auStack_13c,uVar2);
    FUN_08010f74(auStack_13c,((int)piVar6 - (int)param_1 >> 2) * -0x49249249);
    FUN_08010ec8(auStack_13c,uVar3);
    FUN_08010f74(auStack_13c,(int)*(char *)((int)piVar6 + 0x16));
    FUN_08010ec8(auStack_13c,uVar4);
    FUN_08010f74(auStack_13c,(int)cVar1 << 4);
    FUN_08010ec8(auStack_13c,DAT_08009e74);
    FUN_080110e0(auStack_13c,*piVar6);
    piVar6 = piVar6 + 7;
    FUN_0801135c(&local_134);
  } while (piVar6 != piVar7);
LAB_08009e28:
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_0801127c(auStack_13c,0x5d);
  FUN_0801135c(&local_134);
  return in_lr;
}


// Function: FUN_08009e7c

undefined8 FUN_08009e7c(int *param_1,int *param_2,uint param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  ushort *puVar6;
  int *piVar7;
  int iVar8;
  undefined4 in_lr;
  
  if (param_1[0x17d] != 0) {
    uVar1 = param_1[0x17a];
    if (0 < (int)(uVar1 + 1)) {
      uVar3 = 0;
      uVar4 = param_3;
      while (uVar4 = uVar1 & uVar4, *(char *)(param_1[0x179] + uVar4) != '\0') {
        if (*(ushort *)(param_1[0x178] + uVar4 * 4) == param_3) {
          if (uVar1 + 1 != uVar4) {
            iVar5 = (int)*(short *)(param_1[0x178] + uVar4 * 4 + 2);
            piVar7 = param_1 + iVar5 * 7;
            uVar1 = *(char *)((int)piVar7 + 0x16) * 0x10;
            if ((uVar1 - (param_2[1] - *param_2 >> 1) == 0) &&
               (iVar8 = thunk_FUN_080169c8(uVar1 >> 3,*param_2,param_1 + iVar5 * 8 + 0x70),
               iVar8 == 0)) {
              *piVar7 = *piVar7 + 1;
              goto LAB_08009f44;
            }
          }
          break;
        }
        uVar4 = uVar4 + 1;
        if (uVar1 == uVar3) break;
        uVar3 = uVar3 + 1;
      }
    }
  }
  iVar8 = 0;
  if (((*param_1 == 0) || (iVar8 = 0, -1 < (int)((uint)*(byte *)((int)param_1 + 0x19) << 0x1f))) ||
     (iVar8 = (int)*(char *)((int)param_1 + 0x16), iVar8 < 0x10)) {
    iVar5 = 0xf;
    puVar6 = (ushort *)((int)param_1 + 0x1b6);
    piVar7 = param_1 + 0xe8;
    do {
      if (*puVar6 == param_3) {
        uVar1 = (char)puVar6[2] * 0x10;
        if ((uVar1 - (param_2[1] - *param_2 >> 1) == 0) &&
           (iVar2 = thunk_FUN_080169c8(uVar1 >> 3,*param_2,piVar7), iVar2 == 0)) {
          param_1[iVar5 * 7] = param_1[iVar5 * 7] + 1;
          goto LAB_08009f44;
        }
      }
      iVar5 = iVar5 + -1;
      puVar6 = puVar6 + -0xe;
      piVar7 = piVar7 + -8;
    } while (iVar8 <= iVar5);
  }
  iVar5 = -1;
LAB_08009f44:
  return CONCAT44(in_lr,iVar5);
}


// Function: FUN_08009fe0

undefined4 FUN_08009fe0(int param_1,int param_2,uint *param_3)

{
  uint uVar1;
  int iVar2;
  uint *puVar3;
  undefined4 in_lr;
  
  iVar2 = (int)((*(int *)(param_1 + 8) >> 0x1f & 0x7fU) + *(int *)(param_1 + 8)) >> 7;
  if (iVar2 != 0) {
    FUN_080126c8(param_3,iVar2,param_2,param_3);
  }
  uVar1 = DAT_0800a084;
  if (((int)((uint)*(byte *)(param_1 + 0x19) << 0x1e) < 0) && (1 < param_2)) {
    iVar2 = 0;
    puVar3 = param_3;
    do {
      iVar2 = iVar2 + 1;
      *puVar3 = *puVar3 ^ uVar1;
      puVar3 = puVar3 + 1;
    } while (iVar2 < param_2 >> 1);
  }
  iVar2 = (int)((*(int *)(param_1 + 4) >> 0x1f & 0x7fU) + *(int *)(param_1 + 4)) >> 7;
  if (iVar2 != 0) {
    if (iVar2 == 0x20) {
      FUN_08012f0c(param_3,param_3,param_2);
    }
    else {
      FUN_08009c44(param_3,iVar2,param_2,param_3);
    }
  }
  iVar2 = (int)((*(int *)(param_1 + 0xc) >> 0x1f & 0x7fU) + *(int *)(param_1 + 0xc)) >> 7;
  if (iVar2 != 0) {
    if (iVar2 == 0x20) {
      FUN_080165e4(param_3,*(undefined2 *)(param_1 + 0x10),param_2);
    }
    else {
      FUN_0800a08c(param_3,*(undefined2 *)(param_1 + 0x10),param_3,param_2,iVar2);
    }
  }
  return in_lr;
}


// Function: FUN_0800a08c

void FUN_0800a08c(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800a08c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800a090

undefined4 FUN_0800a090(int param_1,int param_2)

{
  char cVar1;
  short sVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined1 *puVar7;
  
  iVar3 = DAT_0800a0fc;
  puVar7 = &stack0xffffffec + DAT_0800a0fc;
  iVar5 = param_1 + param_2 * 0x1c;
  cVar1 = *(char *)(iVar5 + 0x16);
  iVar6 = param_1 + 0x3c0 + param_2 * 0x20;
  iVar4 = (int)cVar1 << 5;
  thunk_FUN_0801695c(iVar6,param_1 + 0x1c0 + param_2 * 0x20,iVar4);
  FUN_08009fe0(iVar5,(int)cVar1 << 4,iVar6);
  sVar2 = *(short *)(iVar5 + 0x14);
  if (sVar2 != 0) {
    thunk_FUN_0801695c(puVar7,iVar6,iVar4);
    iVar4 = *(char *)(iVar5 + 0x17) * 2;
    FUN_08012814(&stack0xffffffec + iVar4 + iVar3,(int)sVar2,(int)*(char *)(iVar5 + 0x18),
                 iVar6 + iVar4);
  }
  return *(undefined4 *)(&stack0x00000200 + iVar3);
}


// Function: FUN_0800a100

undefined4 FUN_0800a100(int param_1)

{
  undefined1 uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined2 *puVar5;
  int iVar6;
  undefined2 *puVar7;
  undefined4 in_lr;
  
  iVar2 = DAT_0800a220;
  thunk_FUN_080168dc(DAT_0800a220,0,0xd50);
  *(undefined2 *)(iVar2 + 0x16) = 0x101;
  iVar6 = iVar2;
  do {
    *(undefined2 *)(iVar6 + 0x32) = 0x101;
    iVar6 = iVar6 + 0x1c;
  } while (iVar6 != iVar2 + 0x1a4);
  thunk_FUN_080168dc(iVar2 + 0x1c0,0,0x200);
  thunk_FUN_080168dc(iVar2 + 0x3c0,0,0x200);
  *(undefined1 *)(iVar2 + 0x5c0) = 0;
  iVar6 = DAT_0800a224;
  *(undefined1 *)(iVar2 + DAT_0800a224) = 0;
  *(int *)(iVar2 + iVar6 + 0x1e) = iVar2 + iVar6 + 0x36;
  iVar4 = DAT_0800a228;
  iVar3 = iVar2 + iVar6 + 0xb6;
  *(int *)(iVar2 + DAT_0800a228) = iVar3;
  *(undefined4 *)(iVar2 + iVar4 + 4) = 0x1f;
  iVar6 = DAT_0800a22c;
  *(undefined4 *)(iVar2 + DAT_0800a22c) = 0x20;
  *(undefined4 *)(iVar2 + iVar6 + 4) = 0;
  *(undefined4 *)(iVar2 + DAT_0800a230) = 0;
  thunk_FUN_080168dc(iVar3,0,0x20);
  *(undefined4 *)(iVar2 + 0x698) = DAT_0800a234;
  thunk_FUN_080168dc(iVar2 + 0x6a8,0,0x1c0);
  puVar5 = (undefined2 *)(iVar2 + DAT_0800a238);
  *(undefined2 *)(iVar2 + DAT_0800a23c) = 0x101;
  puVar7 = (undefined2 *)(iVar2 + DAT_0800a240);
  do {
    *puVar7 = 0x101;
    puVar7 = puVar7 + 0xe;
  } while (puVar5 != puVar7);
  thunk_FUN_080168dc(iVar2 + DAT_0800a244,0,0x200);
  thunk_FUN_080168dc(iVar2 + DAT_0800a248,0,0x200);
  *(undefined1 *)(iVar2 + DAT_0800a24c) = 0;
  iVar6 = DAT_0800a250;
  *(undefined1 *)(iVar2 + DAT_0800a250) = 0;
  iVar4 = DAT_0800a254;
  *(int *)(iVar2 + DAT_0800a254) = iVar2 + iVar6 + 0x36;
  iVar6 = DAT_0800a258;
  iVar4 = iVar2 + iVar4 + 0x98;
  *(int *)(iVar2 + DAT_0800a258) = iVar4;
  *(undefined4 *)(iVar2 + iVar6 + 4) = 0x1f;
  *(undefined4 *)(iVar2 + DAT_0800a25c) = 0x20;
  *(undefined4 *)(iVar2 + DAT_0800a260) = 0;
  *(undefined4 *)(iVar2 + DAT_0800a264) = 0;
  thunk_FUN_080168dc(iVar4,0,0x20);
  *(undefined4 *)(iVar2 + 0xd40) = DAT_0800a234;
  uVar1 = *(undefined1 *)(param_1 + 2);
  thunk_FUN_080169e0(iVar2 + DAT_0800a24c,param_1,3);
  *(undefined1 *)(iVar2 + DAT_0800a268) = uVar1;
  return in_lr;
}


// Function: FUN_0800a27c

undefined4 FUN_0800a27c(int param_1)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 in_lr;
  
  piVar2 = DAT_0800a35c;
  iVar1 = DAT_0800a34c;
  iVar3 = *(int *)(DAT_0800a34c + 0x698);
  if (iVar3 != DAT_0800a350) {
    iVar5 = (*(int *)(DAT_0800a34c + DAT_0800a354) - iVar3) +
            (int)*(char *)(DAT_0800a34c + *(int *)(DAT_0800a34c + DAT_0800a354) * 0x1c + 0x16);
    iVar4 = iVar3 * 0x20 + DAT_0800a34c + 0x3c0;
    iVar3 = iVar3 * 0x20 + DAT_0800a358;
    if (param_1 == 0) {
      thunk_FUN_0801695c(iVar3,iVar4,iVar5 * 0x20);
    }
    else {
      DAT_0800a35c[2] = 0;
      *piVar2 = iVar4;
      piVar2[1] = iVar3;
      piVar2[2] = iVar5 * 8 | 0x84000000;
    }
    *(int *)(iVar1 + 0x698) = DAT_0800a350;
    *(undefined4 *)(iVar1 + DAT_0800a354) = 0;
    *(undefined1 *)(iVar1 + DAT_0800a360) = 0;
  }
  piVar2 = DAT_0800a35c;
  iVar3 = *(int *)(iVar1 + 0xd40);
  if (iVar3 != DAT_0800a350) {
    iVar5 = (*(int *)(iVar1 + DAT_0800a364) - iVar3) +
            (int)*(char *)(iVar1 + *(int *)(iVar1 + DAT_0800a364) * 0x1c + DAT_0800a368);
    iVar4 = iVar3 * 0x20 + iVar1 + DAT_0800a36c;
    if (param_1 == 0) {
      thunk_FUN_0801695c(&DAT_05000000 + iVar3 * 0x10,iVar4,iVar5 * 0x20);
    }
    else {
      DAT_0800a35c[2] = 0;
      *piVar2 = iVar4;
      piVar2[1] = (int)(&DAT_05000000 + iVar3 * 0x10);
      piVar2[2] = iVar5 * 8 | 0x84000000;
    }
    *(int *)(iVar1 + 0xd40) = DAT_0800a350;
    *(undefined4 *)(iVar1 + DAT_0800a364) = 0;
    *(undefined1 *)(iVar1 + DAT_0800a370) = 0;
  }
  return in_lr;
}


// Function: FUN_0800a374

void FUN_0800a374(void)

{
  int iVar1;
  
  iVar1 = DAT_0800a388;
  *(undefined1 *)(DAT_0800a388 + DAT_0800a38c) = 0;
  *(undefined1 *)(iVar1 + DAT_0800a390) = 0;
  DAT_05000000 = 0;
  return;
}


// Function: FUN_0800a394

void FUN_0800a394(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800a3d4;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800a3d4);
  iVar1 = (int)&uStack_4 + DAT_0800a3d4;
  *(undefined4 *)(&stack0x00000004 + DAT_0800a3d4) = DAT_0800a3d8;
  (&stack0x00000008)[DAT_0800a3d4] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800a3d4) = &stack0x00000008 + DAT_0800a3d4;
  *(undefined4 *)(&stack0x00000000 + DAT_0800a3d4) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800a3d4,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800a3dc

ulonglong FUN_0800a3dc(undefined4 *param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined4 extraout_r1;
  int *piVar4;
  undefined4 uVar5;
  int unaff_r6;
  undefined4 in_lr;
  undefined4 uVar6;
  undefined4 auStack_14 [3];
  undefined1 auStack_8 [8];
  
  piVar4 = (int *)*param_1;
  if (((uint)piVar4 & 3) == 0) {
    return CONCAT44(in_lr,param_1[1] - (int)piVar4 >> 1 | *piVar4 + piVar4[1] + piVar4[2]) &
           0xffffffff0000ffff;
  }
  auStack_14[1] = uRam0800a414;
  uVar5 = 0x28;
  uVar6 = 0x800a413;
  FUN_08001ce8(uRam0800a420,uRam0800a41c,uRam0800a418,0x28);
  iVar3 = DAT_0800a480;
  iVar2 = DAT_0800a480 + -0x20;
  iVar1 = (int)auStack_14 + DAT_0800a480;
  *(undefined4 *)((int)auStack_14 + DAT_0800a480 + 8) = DAT_0800a484;
  auStack_8[DAT_0800a480] = 0;
  *(undefined4 *)((int)auStack_14 + DAT_0800a480 + 4) = 0;
  auStack_14[0] = uVar6;
  *(undefined1 **)((int)auStack_14 + DAT_0800a480) = auStack_8 + DAT_0800a480;
  FUN_08010ec0(&stack0xffffffe4 + DAT_0800a480,iVar1);
  FUN_08010ec8(&stack0xffffffe4 + iVar3,*(undefined4 *)(&stack0x00000210 + iVar3));
  FUN_08010f74(&stack0xffffffe4 + iVar3,**(undefined4 **)(&stack0x00000214 + iVar3));
  FUN_08010ec8(&stack0xffffffe4 + iVar3,*(undefined4 *)(&stack0x00000218 + iVar3));
  FUN_08010ec8(&stack0xffffffe4 + iVar3,*(undefined4 *)(&stack0x0000021c + iVar3));
  *(int *)(auStack_8 + iVar2) = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(unaff_r6 >> 0x19,extraout_r1,0,uVar5);
}


// Function: FUN_0800a424

void FUN_0800a424(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800a480;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800a480);
  iVar1 = (int)&uStack_4 + DAT_0800a480;
  *(undefined4 *)(&stack0x00000004 + DAT_0800a480) = DAT_0800a484;
  (&stack0x00000008)[DAT_0800a480] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800a480) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800a480) = &stack0x00000008 + DAT_0800a480;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800a480,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800a488

undefined8 FUN_0800a488(int *param_1,uint *param_2,uint param_3,int param_4)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  int extraout_r1;
  int iVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined1 *puVar12;
  undefined4 *puVar13;
  int iVar17;
  undefined8 uVar18;
  undefined4 *puVar14;
  undefined4 *puVar15;
  undefined4 *puVar16;
  
  iVar17 = iRam0800a670;
  uVar8 = param_2[1];
  puVar10 = (undefined1 *)*param_2;
  iVar6 = uVar8 - (int)puVar10;
  iVar9 = iVar6 >> 1;
  iVar7 = *param_1;
  puVar13 = (undefined4 *)(&stack0xffffffe0 + iRam0800a670);
  puVar14 = (undefined4 *)(&stack0xffffffe0 + iRam0800a670);
  puVar15 = (undefined4 *)(&stack0xffffffe0 + iRam0800a670);
  puVar16 = (undefined4 *)(&stack0xffffffe0 + iRam0800a670);
  *(int *)(&stack0xfffffff0 + iRam0800a670) = iVar9;
  if (iVar7 != 0) {
    if ((int)((uint)*(byte *)((int)param_1 + 0x19) << 0x1f) < 0) {
      iVar4 = (int)*(char *)((int)param_1 + 0x16);
      goto LAB_0800a4d8;
    }
LAB_0800a4b6:
    uVar2 = 0xffffffff;
    if (param_4 != 0) {
      FUN_08009d04(param_1);
      *(undefined4 *)(&stack0xffffffec + iVar17) = uRam0800a6a8;
      *(undefined4 *)(&stack0xffffffe8 + iVar17) = uRam0800a6ac;
      *(undefined1 **)(&stack0xffffffe4 + iVar17) = &stack0xfffffff0 + iVar17;
      *puVar16 = uRam0800a6b0;
      iVar17 = 0x800a671;
      FUN_0800a424(uRam0800a6a4,uRam0800a684,uRam0800a680,0x109);
      iVar6 = 0x800a673;
      (*(code *)(iVar17 + 0xbd0))();
      (*(code *)(iVar6 + 0xffe))();
                    /* WARNING: Could not recover jumptable at 0x0800a6b4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar18 = (*(code *)(((int)uVar8 >> 0x1b) << 0x1a))(extraout_r1 >> 0x1f,extraout_r1,0);
      return uVar18;
    }
    goto LAB_0800a4c2;
  }
  iVar4 = 0;
LAB_0800a4d8:
  iVar1 = (int)((iVar6 >> 0x1f & 0xfU) + iVar9) >> 4;
  if (iVar1 <= iVar4) {
    uVar2 = 0;
    *param_1 = iVar7 + 1;
    goto LAB_0800a4c2;
  }
  iVar3 = 0;
  iVar5 = 0;
  iVar4 = iVar7;
  while( true ) {
    uVar8 = 0;
    if ((iVar4 != 0) &&
       (uVar8 = (uint)*(byte *)((int)param_1 + (iVar5 - iVar3) * 4 + 0x19) << 0x1f, -1 < (int)uVar8)
       ) goto LAB_0800a51a;
    iVar3 = iVar3 + *(char *)((int)param_1 + (iVar5 - iVar3) * 4 + 0x16);
    if (0xf < iVar3) break;
    iVar5 = iVar3 * 8;
    iVar4 = param_1[iVar3 * 7];
  }
  iVar3 = 0x10;
LAB_0800a51a:
  if (iVar3 < iVar1) goto LAB_0800a4b6;
  if (iVar7 == 0) {
    *(byte *)((int)param_1 + 0x19) = *(byte *)((int)param_1 + 0x19) | 1;
    iVar7 = 1;
  }
  else {
    iVar7 = iVar7 + 1;
  }
  *param_1 = iVar7;
  *(char *)(param_1 + 6) = (char)iVar9 + -1;
  *(char *)((int)param_1 + 0x16) = (char)iVar1;
  iVar7 = 0;
  if (iVar6 < 0x1f) {
    puVar12 = &stack0xfffffff8 + iVar17;
    thunk_FUN_080168dc(puVar12,0,0x200);
    if (param_3 != 2) goto LAB_0800a56c;
    FUN_0800a6b4(puVar10,puVar12);
    *(int *)(&stack0xfffffff4 + iVar17) = iVar9;
    puVar11 = puVar12;
joined_r0x0800a632:
    if (iVar6 < 0) {
      *(undefined1 **)(&stack0xffffffe4 + iVar17) = &stack0xfffffff4 + iVar17;
      *puVar14 = uRam0800a68c;
                    /* WARNING: Subroutine does not return */
      FUN_08002ad8(uRam0800a698,uRam0800a694,uRam0800a690,0x1d4);
    }
  }
  else {
    do {
      iVar4 = iVar7 + 1;
      *(byte *)((int)param_1 + iVar7 * 0x1c + 0x19) =
           *(byte *)((int)param_1 + iVar7 * 0x1c + 0x19) | 8;
      iVar7 = iVar4;
    } while (iVar4 < iVar1);
    puVar11 = &stack0xfffffff8 + iVar17;
    thunk_FUN_080168dc(puVar11,0,0x200);
    puVar12 = puVar11;
    if (param_3 != 2) {
LAB_0800a56c:
      if (param_3 < 3) {
        if (param_3 != 0) {
          FUN_0800a6b4(puVar10,puVar12);
          *(int *)(&stack0xfffffff4 + iVar17) = iVar9;
          puVar11 = puVar12;
          goto joined_r0x0800a632;
        }
        puVar11 = puVar10;
        if (((uint)puVar10 & 3) == 0) goto LAB_0800a58a;
        *puVar13 = uRam0800a67c;
        param_3 = 0xe6;
        FUN_08001ce8(uRam0800a688,uRam0800a684,uRam0800a680);
      }
      if (param_3 != 3) {
        *(uint *)(&stack0xfffffff4 + iVar17) = param_3;
        *(undefined1 **)(&stack0xffffffe4 + iVar17) = &stack0xfffffff4 + iVar17;
        *puVar15 = uRam0800a6a0;
                    /* WARNING: Subroutine does not return */
        FUN_08002cd0(uRam0800a6a4,uRam0800a684,uRam0800a680,0xfb);
      }
      FUN_080165a4(puVar10,puVar12);
      *(int *)(&stack0xfffffff4 + iVar17) = iVar9;
      puVar11 = puVar12;
      goto joined_r0x0800a632;
    }
    FUN_0800a6b4(puVar10,puVar11);
  }
LAB_0800a58a:
  thunk_FUN_0801695c(param_1 + 0x70,puVar11,(iVar9 - (iVar6 >> 0x1f) >> 1) << 2);
  *(byte *)((int)param_1 + 0x19) = *(byte *)((int)param_1 + 0x19) | 4;
  uVar2 = 0;
  *(undefined1 *)((int)param_1 + iRam0800a678) = 1;
LAB_0800a4c2:
  return CONCAT44(*(undefined4 *)(&stack0x00000214 + iVar17),uVar2);
}


// Function: FUN_0800a6b4

void FUN_0800a6b4(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800a6b4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800a6b8

undefined4 FUN_0800a6b8(int param_1,int param_2,uint *param_3)

{
  uint uVar1;
  uint *puVar2;
  int iVar3;
  undefined4 in_lr;
  int local_24;
  uint *local_20;
  
  iVar3 = (int)((*(int *)(param_1 + DAT_0800a810) >> 0x1f & 0x7fU) +
               *(int *)(param_1 + DAT_0800a810)) >> 7;
  if (iVar3 != 0) {
    thunk_FUN_080169ec(param_3,iVar3,param_2,param_3);
  }
  iVar3 = (int)((*(int *)(param_1 + 0x5c8) >> 0x1f & 0x7fU) + *(int *)(param_1 + 0x5c8)) >> 7;
  if (iVar3 != 0) {
    FUN_08012698(param_3,iVar3,param_2,param_3);
  }
  iVar3 = (int)((*(int *)(param_1 + DAT_0800a814) >> 0x1f & 0x7fU) +
               *(int *)(param_1 + DAT_0800a814)) >> 7;
  if (iVar3 != 0) {
    FUN_080126b0(param_3,iVar3,param_2,param_3);
  }
  iVar3 = (int)((*(int *)(param_1 + DAT_0800a818) >> 0x1f & 0x7fU) +
               *(int *)(param_1 + DAT_0800a818)) >> 7;
  if (iVar3 != 0) {
    FUN_080126c8(param_3,iVar3,param_2,param_3);
  }
  uVar1 = DAT_0800a820;
  if ((*(char *)(param_1 + DAT_0800a81c) != '\0') && (1 < param_2)) {
    iVar3 = 0;
    puVar2 = param_3;
    do {
      iVar3 = iVar3 + 1;
      *puVar2 = *puVar2 ^ uVar1;
      puVar2 = puVar2 + 1;
    } while (iVar3 < param_2 >> 1);
  }
  iVar3 = (int)((*(int *)(param_1 + 0x5d0) >> 0x1f & 0x7fU) + *(int *)(param_1 + 0x5d0)) >> 7;
  if (iVar3 != 0) {
    if (iVar3 == 0x20) {
      FUN_08012f0c(param_3,param_3,param_2);
    }
    else {
      FUN_08009c44(param_3,iVar3,param_2,param_3);
    }
  }
  iVar3 = (int)((*(int *)(param_1 + 0x5d8) >> 0x1f & 0x7fU) + *(int *)(param_1 + 0x5d8)) >> 7;
  if (iVar3 != 0) {
    if (iVar3 == 0x20) {
      FUN_080165e4(param_3,*(undefined2 *)(param_1 + 0x6a0),param_2);
    }
    else {
      FUN_0800a846(param_3,*(undefined2 *)(param_1 + 0x6a0),param_3,param_2,iVar3);
    }
  }
  if (*(int *)(param_1 + DAT_0800a824) != 0) {
    local_24 = param_2;
    local_20 = param_3;
    if (param_2 < 0) {
                    /* WARNING: Subroutine does not return */
      FUN_08002ad8(DAT_0800a838,DAT_0800a834,DAT_0800a830,0x1d4,DAT_0800a82c,&local_24);
    }
    if ((param_3 == (uint *)0x0) && (param_2 != 0)) {
                    /* WARNING: Subroutine does not return */
      FUN_08005670(DAT_0800a840,DAT_0800a834,DAT_0800a830,0x1d5,DAT_0800a83c,&local_24);
    }
    FUN_0800a844(param_3,(int)param_3 + param_2 * 2);
  }
  return in_lr;
}


// Function: FUN_0800a844

void FUN_0800a844(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800a844. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800a846

void FUN_0800a846(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800a846. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800a848

undefined4 FUN_0800a848(int param_1)

{
  char cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 in_lr;
  
  iVar3 = DAT_0800a96c;
  if (*(char *)(param_1 + DAT_0800a968) == '\0') {
    iVar5 = 0;
    iVar3 = DAT_0800a974;
    goto LAB_0800a8aa;
  }
  if (*(char *)(param_1 + DAT_0800a96c) == '\0') {
    cVar1 = *(char *)(param_1 + DAT_0800a97c);
    *(undefined1 *)(param_1 + DAT_0800a968) = 0;
    *(undefined1 *)(param_1 + DAT_0800a970) = 0;
    *(undefined1 *)(param_1 + iVar3) = 0;
    if (cVar1 != '\0') goto LAB_0800a86c;
    iVar4 = 0;
    iVar5 = 0;
    iVar3 = DAT_0800a974;
    do {
      if (((int)((uint)*(byte *)(param_1 + iVar4 * 0x1c + 0x19) << 0x1d) < 0) &&
         (FUN_0800a090(param_1,iVar4), iVar5 = iVar4, iVar4 < iVar3)) {
        iVar3 = iVar4;
      }
      iVar4 = iVar4 + *(char *)(param_1 + iVar4 * 0x1c + 0x16);
    } while (iVar4 < 0x10);
  }
  else {
    *(undefined1 *)(param_1 + DAT_0800a968) = 0;
    *(undefined1 *)(param_1 + DAT_0800a970) = 1;
    *(undefined1 *)(param_1 + iVar3) = 0;
LAB_0800a86c:
    iVar4 = 0;
    iVar5 = 0;
    iVar3 = DAT_0800a974;
    do {
      if ((*(int *)(param_1 + iVar4 * 0x1c) != 0) &&
         (FUN_0800a090(param_1,iVar4), iVar5 = iVar4, iVar4 < iVar3)) {
        iVar3 = iVar4;
      }
      iVar4 = iVar4 + *(char *)(param_1 + iVar4 * 0x1c + 0x16);
    } while (iVar4 < 0x10);
  }
  cVar1 = *(char *)(param_1 + DAT_0800a97c);
  if (*(char *)(param_1 + DAT_0800a97c + -0xe3) == '\0') {
    if ((cVar1 == '\0') || (iVar3 == DAT_0800a974)) goto LAB_0800a8aa;
    iVar2 = iVar3 << 5;
    iVar4 = iVar5 - iVar3;
  }
  else {
    *(undefined2 *)(param_1 + 0x3c0) = *(undefined2 *)(param_1 + 0x5c0);
    iVar3 = 0;
    if (cVar1 == '\0') goto LAB_0800a8aa;
    iVar2 = 0;
    iVar3 = 0;
    iVar4 = iVar5;
  }
  FUN_0800a6b8(param_1,(*(char *)(param_1 + iVar5 * 0x1c + 0x16) + iVar4) * 0x10,
               param_1 + 0x3c0 + iVar2);
LAB_0800a8aa:
  *(int *)(param_1 + 0x698) = iVar3;
  *(int *)(param_1 + DAT_0800a978) = iVar5;
  return in_lr;
}


// Function: FUN_0800a980

undefined4 FUN_0800a980(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_0800a99c;
  FUN_0800a848(DAT_0800a99c);
  FUN_0800a848(iVar1 + 0x6a8);
  return in_lr;
}


// Function: FUN_0800aa14

undefined8 FUN_0800aa14(uint *param_1,uint *param_2,uint param_3,int param_4)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined4 in_lr;
  uint local_28;
  uint local_24 [2];
  
  uVar1 = *param_2;
  iVar3 = param_2[1] - uVar1;
  uVar2 = iVar3 >> 1;
  local_28 = uVar2;
  if ((int)(param_4 - param_3) < iVar3) {
    local_24[0] = (int)(param_4 - param_3) >> 1;
    FUN_08002c30(DAT_0800ab60,DAT_0800ab5c,DAT_0800ab58,0x11,DAT_0800ab54,local_24,DAT_0800ab50,
                 &local_28);
  }
  else if ((param_3 & 3) == 0) {
    uVar4 = param_2[1];
    uVar5 = param_2[2];
    *param_1 = *param_2;
    param_1[1] = uVar4;
    param_1[2] = uVar5;
    local_24[0] = (uint)*(byte *)((int)param_2 + 9);
    if (local_24[0] == 2) {
      FUN_0800ab78(uVar1,param_3,param_2 + 3,DAT_0800ab3c);
    }
    else {
      if (2 < local_24[0]) {
        if (local_24[0] != 3) {
                    /* WARNING: Subroutine does not return */
          FUN_08002cd0(DAT_0800ab70,DAT_0800ab5c,DAT_0800ab58,0x33,DAT_0800ab74,local_24);
        }
        FUN_080165a4(uVar1,param_3);
        if (iVar3 < 0) goto LAB_0800aac4;
        if ((param_3 != 0) || (local_24[0] = uVar2, iVar3 == 0)) {
          *param_1 = param_3;
          param_1[1] = param_3 + iVar3;
          *(undefined1 *)((int)param_1 + 9) = 0;
          goto LAB_0800aa76;
        }
        goto LAB_0800ab0a;
      }
      if (local_24[0] == 0) goto LAB_0800aa76;
      FUN_0800ab78(uVar1,param_3,param_2 + 3,DAT_0800ab38);
    }
    if (iVar3 < 0) {
LAB_0800aac4:
      local_24[0] = uVar2;
                    /* WARNING: Subroutine does not return */
      FUN_08002ad8(DAT_0800ab4c,DAT_0800ab48,DAT_0800ab44,0x1d4,DAT_0800ab40,local_24);
    }
    if ((param_3 != 0) || (local_24[0] = uVar2, iVar3 == 0)) {
      *param_1 = param_3;
      param_1[1] = param_3 + iVar3;
      *(undefined1 *)((int)param_1 + 9) = 0;
LAB_0800aa76:
      return CONCAT44(in_lr,param_1);
    }
    goto LAB_0800ab0a;
  }
  FUN_0800a394(DAT_0800ab68,DAT_0800ab5c,DAT_0800ab58,0x16,DAT_0800ab64);
LAB_0800ab0a:
                    /* WARNING: Subroutine does not return */
  FUN_08005670(DAT_0800ab70,DAT_0800ab48,DAT_0800ab44,0x1d5,DAT_0800ab6c,local_24);
}


// Function: FUN_0800ab78

void FUN_0800ab78(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800ab78. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800ab7c

undefined8 FUN_0800ab7c(uint *param_1,uint *param_2,uint param_3,int param_4)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined4 in_lr;
  uint local_28;
  uint local_24 [2];
  
  uVar1 = *param_2;
  iVar3 = param_2[1] - uVar1;
  uVar2 = iVar3 >> 1;
  local_28 = uVar2;
  if ((int)(param_4 - param_3) < iVar3) {
    local_24[0] = (int)(param_4 - param_3) >> 1;
    FUN_08002c30(DAT_0800acc8,DAT_0800acc4,DAT_0800acc0,0x11,DAT_0800acbc,local_24,DAT_0800acb8,
                 &local_28);
  }
  else if ((param_3 & 3) == 0) {
    uVar4 = param_2[1];
    uVar5 = param_2[2];
    *param_1 = *param_2;
    param_1[1] = uVar4;
    param_1[2] = uVar5;
    local_24[0] = (uint)*(byte *)((int)param_2 + 9);
    if (local_24[0] == 2) {
      FUN_0800ace0(uVar1,param_3,param_2 + 3,DAT_0800aca4);
    }
    else {
      if (2 < local_24[0]) {
        if (local_24[0] != 3) {
                    /* WARNING: Subroutine does not return */
          FUN_08002cd0(DAT_0800acd8,DAT_0800acc4,DAT_0800acc0,0x33,DAT_0800acdc,local_24);
        }
        FUN_080165a4(uVar1,param_3);
        if (iVar3 < 0) goto LAB_0800ac2c;
        if ((param_3 != 0) || (local_24[0] = uVar2, iVar3 == 0)) {
          *param_1 = param_3;
          param_1[1] = param_3 + iVar3;
          *(undefined1 *)((int)param_1 + 9) = 0;
          goto LAB_0800abde;
        }
        goto LAB_0800ac72;
      }
      if (local_24[0] == 0) goto LAB_0800abde;
      FUN_0800ace0(uVar1,param_3,param_2 + 3,DAT_0800aca0);
    }
    if (iVar3 < 0) {
LAB_0800ac2c:
      local_24[0] = uVar2;
                    /* WARNING: Subroutine does not return */
      FUN_08002ad8(DAT_0800acb4,DAT_0800acb0,DAT_0800acac,0x1d4,DAT_0800aca8,local_24);
    }
    if ((param_3 != 0) || (local_24[0] = uVar2, iVar3 == 0)) {
      *param_1 = param_3;
      param_1[1] = param_3 + iVar3;
      *(undefined1 *)((int)param_1 + 9) = 0;
LAB_0800abde:
      return CONCAT44(in_lr,param_1);
    }
    goto LAB_0800ac72;
  }
  FUN_0800a394(DAT_0800acd0,DAT_0800acc4,DAT_0800acc0,0x16,DAT_0800accc);
LAB_0800ac72:
                    /* WARNING: Subroutine does not return */
  FUN_08005670(DAT_0800acd8,DAT_0800acb0,DAT_0800acac,0x1d5,DAT_0800acd4,local_24);
}


// Function: FUN_0800ace0

void FUN_0800ace0(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800ace0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800ace4

undefined4 FUN_0800ace4(undefined4 *param_1,uint param_2,undefined2 *param_3)

{
  uint uVar1;
  ushort *puVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  undefined4 in_lr;
  ulonglong uVar9;
  
  iVar6 = param_1[1];
  uVar1 = param_1[2];
  iVar4 = param_1[5];
  param_2 = param_2 & uVar1;
  uVar7 = uVar1 + 1;
  uVar9 = (ulonglong)CONCAT24(*param_3,*param_1);
  uVar5 = param_2;
  if ((iVar4 != 0) && (uVar8 = 0, uVar3 = param_2, -1 < (int)uVar1)) goto LAB_0800ad5c;
  do {
    do {
      uVar8 = (uint)*(byte *)(iVar6 + uVar5);
      puVar2 = (ushort *)((int)uVar9 + uVar5 * 4);
      if (uVar8 == 0) {
        thunk_FUN_080169e0(puVar2,param_3,4);
        *(undefined1 *)(iVar6 + uVar5) = 1;
        uVar1 = param_1[3];
        if ((int)uVar5 < (int)param_1[3]) {
          uVar1 = uVar5;
        }
        param_1[3] = uVar1;
        uVar1 = param_1[4];
        if ((int)uVar1 < (int)uVar5) goto LAB_0800adc8;
        goto LAB_0800ada8;
      }
      if ((uint)*puVar2 == (uint)(uVar9 >> 0x20)) {
        do {
          FUN_08001b90(DAT_0800addc,DAT_0800add8,DAT_0800ade4,DAT_0800ade8,DAT_0800ade0);
LAB_0800adc8:
          uVar1 = uVar5;
LAB_0800ada8:
          param_1[4] = uVar1;
          param_1[5] = iVar4 + 1;
        } while (uVar5 == uVar7);
        return in_lr;
      }
      uVar5 = uVar5 + 1 & uVar1;
    } while (uVar5 != param_2);
    uVar3 = 0x314;
    uVar1 = DAT_0800add4;
    uVar9 = FUN_080012dc(DAT_0800addc,DAT_0800add8,DAT_0800add4,0x314,DAT_0800add0);
    do {
      if ((uint)*(ushort *)((int)uVar9 + uVar3 * 4) == (uint)(uVar9 >> 0x20)) {
        uVar5 = param_2;
        if (uVar3 != uVar7) {
          thunk_FUN_080169e0((int)uVar9 + uVar3 * 4,param_3,4);
          return in_lr;
        }
        break;
      }
      uVar3 = uVar3 + 1 & uVar1;
      uVar5 = param_2;
      if (uVar8 == uVar1) break;
      uVar8 = uVar8 + 1;
LAB_0800ad5c:
      uVar5 = param_2;
    } while (*(char *)(iVar6 + uVar3) != '\0');
  } while( true );
}


// Function: FUN_0800af50

void FUN_0800af50(int *param_1,undefined4 param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  code *UNRECOVERED_JUMPTABLE;
  
  if ((char)param_1[2] == '\0') {
    uVar2 = FUN_0800a3dc();
    uVar1 = DAT_0800afe0;
    iVar3 = FUN_08009e7c(DAT_0800afe0,param_1,uVar2);
    if (iVar3 < 0) {
      iVar3 = FUN_0800adec(uVar1,param_1,uVar2,param_2);
    }
  }
  else {
    iVar3 = 0;
    if ((*(int *)(DAT_0800afe4 + 0x6a8) != 0) &&
       ((int)((uint)*(byte *)(DAT_0800afe4 + DAT_0800afe8) << 0x1f) < 0)) {
      iVar3 = (int)*(char *)(DAT_0800afe4 + DAT_0800afec);
    }
    if (iVar3 < (int)((param_1[1] - *param_1 >> 0x1f & 0xfU) + (param_1[1] - *param_1 >> 1)) >> 4) {
      iVar3 = FUN_0800a488(DAT_0800afe0,param_1,*(undefined1 *)((int)param_1 + 9),param_2);
    }
    else {
      *(int *)(DAT_0800afe4 + 0x6a8) = *(int *)(DAT_0800afe4 + 0x6a8) + 1;
      iVar3 = 0;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x0800af80. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(iVar3);
  return;
}


// Function: FUN_0800aff0

undefined8 FUN_0800aff0(undefined1 *param_1,int param_2)

{
  int iVar1;
  undefined1 uVar2;
  
  iVar1 = DAT_0800b040;
  if ((*(char *)(param_2 + 9) == '\0') || (*(char *)(param_2 + 8) == '\x01')) {
    uVar2 = FUN_0800af50(param_2,1);
  }
  else {
    thunk_FUN_080168dc(&stack0x0000000c + DAT_0800b040,0,0x200);
    FUN_0800ab7c(&stack0x00000000 + iVar1,param_2,&stack0x0000000c + iVar1,&stack0x0000020c + iVar1)
    ;
    uVar2 = FUN_0800af50(&stack0x00000000 + iVar1,1);
  }
  *param_1 = uVar2;
  return CONCAT44(*(undefined4 *)(&stack0x00000218 + iVar1),param_1);
}


// Function: FUN_0800b044

undefined8 FUN_0800b044(int *param_1,undefined4 param_2)

{
  int *piVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 in_lr;
  
  if ((char)param_1[2] == '\0') {
    uVar2 = FUN_0800a3dc();
    piVar1 = DAT_0800b0c8;
    iVar3 = FUN_08009e7c(DAT_0800b0c8,param_1,uVar2);
    if (iVar3 < 0) {
      iVar3 = FUN_0800adec(piVar1,param_1,uVar2,param_2);
    }
  }
  else {
    iVar3 = 0;
    if ((*DAT_0800b0c8 != 0) && ((int)((uint)*(byte *)((int)DAT_0800b0c8 + 0x19) << 0x1f) < 0)) {
      iVar3 = (int)*(char *)((int)DAT_0800b0c8 + 0x16);
    }
    if (iVar3 < (int)((param_1[1] - *param_1 >> 0x1f & 0xfU) + (param_1[1] - *param_1 >> 1)) >> 4) {
      iVar3 = FUN_0800a488(DAT_0800b0c8,param_1,*(undefined1 *)((int)param_1 + 9),param_2);
    }
    else {
      *DAT_0800b0c8 = *DAT_0800b0c8 + 1;
      iVar3 = 0;
    }
  }
  return CONCAT44(in_lr,iVar3);
}


// Function: FUN_0800b0cc

undefined8 FUN_0800b0cc(undefined1 *param_1,int param_2)

{
  undefined1 uVar1;
  undefined4 in_lr;
  undefined1 auStack_3c [12];
  undefined1 auStack_30 [32];
  undefined1 auStack_10 [4];
  
  if ((*(char *)(param_2 + 9) == '\0') || (*(char *)(param_2 + 8) == '\x01')) {
    uVar1 = FUN_0800b044(param_2,1);
  }
  else {
    thunk_FUN_080168dc(auStack_30,0,0x20);
    FUN_0800aa14(auStack_3c,param_2,auStack_30,auStack_10);
    uVar1 = FUN_0800b044(auStack_3c,1);
  }
  *param_1 = uVar1;
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800b114

undefined4 FUN_0800b114(int param_1,uint param_2)

{
  ushort uVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  ushort *puVar13;
  uint uVar14;
  undefined4 in_lr;
  undefined8 uVar15;
  int local_38;
  
  uVar9 = param_1 + 0x5e0;
  if (*(int *)(param_1 + 0x5f4) != 0) {
    uVar6 = *(uint *)(param_1 + 0x5e8);
    uVar7 = uVar6 + 1;
    if (0 < (int)uVar7) {
      iVar3 = *(int *)(param_1 + 0x5e0);
      uVar14 = 0;
      iVar8 = *(int *)(param_1 + 0x5e4);
      uVar10 = param_2;
      while( true ) {
        uVar10 = uVar10 & uVar6;
        if (*(char *)(iVar8 + uVar10) == '\0') break;
        if (*(ushort *)(uVar10 * 4 + iVar3) == param_2) {
          if (uVar7 == uVar10) {
            return in_lr;
          }
          iVar4 = *(int *)(param_1 + 0x5f4) + -1;
          *(undefined1 *)(iVar8 + uVar10) = 0;
          *(int *)(param_1 + 0x5f4) = iVar4;
          if (iVar4 == 0) {
            *(uint *)(param_1 + 0x5ec) = uVar7;
            *(undefined4 *)(param_1 + 0x5f0) = 0;
            return in_lr;
          }
          uVar15 = CONCAT44(*(uint *)(param_1 + 0x5ec),iVar3);
          uVar14 = uVar9;
          if (*(uint *)(param_1 + 0x5ec) == uVar10) goto LAB_0800b236;
          do {
            uVar9 = *(uint *)(uVar14 + 0x10);
            if (uVar9 == uVar10) {
              do {
                uVar9 = uVar9 - 1;
              } while (*(char *)(iVar8 + uVar9) == '\0');
              *(uint *)(uVar14 + 0x10) = uVar9;
            }
            uVar11 = uVar10 + 1 & uVar6;
            if (*(char *)(iVar8 + uVar11) == '\0') {
              return in_lr;
            }
            iVar12 = 0;
            uVar9 = uVar11;
            do {
              uVar9 = uVar9 + 1 & uVar6;
              iVar12 = iVar12 + 1;
            } while (*(char *)(iVar8 + uVar9) != '\0');
            local_38 = 0;
LAB_0800b1d4:
            uVar2 = *(ushort *)(iVar3 + uVar11 * 4 + 2);
            uVar1 = *(ushort *)(iVar3 + uVar11 * 4);
            uVar10 = (uint)uVar1;
            *(undefined1 *)(iVar8 + uVar11) = 0;
            *(int *)(uVar14 + 0x14) = iVar4 + -1;
            if (iVar4 + -1 == 0) {
              *(undefined4 *)(uVar14 + 0x10) = 0;
              *(uint *)(uVar14 + 0xc) = uVar7;
            }
            else {
              uVar9 = *(uint *)(uVar14 + 0xc);
              if (uVar9 == uVar11) {
                do {
                  uVar9 = uVar9 + 1;
                } while (*(char *)(iVar8 + uVar9) == '\0');
                *(uint *)(uVar14 + 0xc) = uVar9;
              }
              uVar9 = *(uint *)(uVar14 + 0x10);
              if (uVar9 == uVar11) {
                do {
                  uVar9 = uVar9 - 1;
                } while (*(char *)(iVar8 + uVar9) == '\0');
                *(uint *)(uVar14 + 0x10) = uVar9;
              }
            }
            uVar5 = uVar6 & uVar10;
            do {
              uVar9 = (uint)*(byte *)(iVar8 + uVar5);
              puVar13 = (ushort *)(iVar3 + uVar5 * 4);
              if (uVar9 == 0) goto LAB_0800b26e;
              if (*puVar13 == uVar10) goto LAB_0800b2a2;
              uVar5 = uVar5 + 1 & uVar6;
            } while ((uVar6 & uVar10) != uVar5);
            iVar8 = 0x314;
            uVar6 = DAT_0800b2c8;
            uVar15 = FUN_080012dc(DAT_0800b2d0,DAT_0800b2cc,DAT_0800b2c8,0x314,DAT_0800b2c4);
LAB_0800b236:
            do {
              iVar3 = (int)uVar15;
              iVar12 = (int)((ulonglong)uVar15 >> 0x20) + 1;
              uVar15 = CONCAT44(iVar12,iVar3);
            } while (*(char *)(iVar8 + iVar12) == '\0');
            *(int *)(uVar9 + 0xc) = iVar12;
            uVar14 = uVar9;
          } while( true );
        }
        uVar10 = uVar10 + 1;
        if (uVar14 == uVar6) {
          return in_lr;
        }
        uVar14 = uVar14 + 1;
      }
    }
  }
  return in_lr;
LAB_0800b26e:
  *puVar13 = uVar1;
  puVar13[1] = uVar2;
  *(undefined1 *)(iVar8 + uVar5) = 1;
  uVar9 = *(uint *)(param_1 + DAT_0800b2d4);
  if ((int)uVar5 < (int)*(uint *)(param_1 + DAT_0800b2d4)) {
    uVar9 = uVar5;
  }
  *(uint *)(uVar14 + 0xc) = uVar9;
  uVar9 = *(uint *)(param_1 + 0x5f0);
  if ((int)*(uint *)(param_1 + 0x5f0) < (int)uVar5) {
    uVar9 = uVar5;
  }
  *(uint *)(uVar14 + 0x10) = uVar9;
  *(int *)(uVar14 + 0x14) = iVar4;
LAB_0800b2a2:
  local_38 = local_38 + 1;
  if (local_38 == iVar12) {
    return in_lr;
  }
  iVar4 = *(int *)(uVar14 + 0x14);
  uVar11 = uVar11 + 1 & uVar6;
  goto LAB_0800b1d4;
}


// Function: FUN_0800b240

undefined4 FUN_0800b240(int param_1,undefined4 param_2,uint param_3,int param_4)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint unaff_r4;
  uint unaff_r5;
  ushort *puVar7;
  undefined4 unaff_r8;
  int unaff_r9;
  int unaff_r10;
  undefined8 uVar8;
  undefined4 uStack00000000;
  int iStack00000008;
  uint uStack0000000c;
  int iStack00000010;
  int iStack00000014;
  undefined4 in_stack_0000003c;
  
  do {
    uVar3 = *(uint *)(unaff_r4 + 0x10);
    if (uVar3 == unaff_r5) {
      do {
        uVar3 = uVar3 - 1;
      } while (*(char *)(param_4 + uVar3) == '\0');
      *(uint *)(unaff_r4 + 0x10) = uVar3;
    }
    uVar3 = unaff_r5 + 1 & param_3;
    if (*(char *)(param_4 + uVar3) == '\0') {
      return in_stack_0000003c;
    }
    iStack00000014 = 0;
    uVar4 = uVar3;
    do {
      uVar4 = uVar4 + 1 & param_3;
      iStack00000014 = iStack00000014 + 1;
    } while (*(char *)(param_4 + uVar4) != '\0');
    iStack00000008 = 0;
LAB_0800b1d4:
    uVar2 = *(ushort *)(param_1 + uVar3 * 4 + 2);
    iStack00000010 = (int)(short)uVar2;
    uVar1 = *(ushort *)(param_1 + uVar3 * 4);
    unaff_r5 = (uint)uVar1;
    *(undefined1 *)(param_4 + uVar3) = 0;
    *(int *)(unaff_r4 + 0x14) = unaff_r10 + -1;
    if (unaff_r10 + -1 == 0) {
      *(undefined4 *)(unaff_r4 + 0x10) = 0;
      *(undefined4 *)(unaff_r4 + 0xc) = unaff_r8;
    }
    else {
      uVar4 = *(uint *)(unaff_r4 + 0xc);
      if (uVar4 == uVar3) {
        do {
          uVar4 = uVar4 + 1;
        } while (*(char *)(param_4 + uVar4) == '\0');
        *(uint *)(unaff_r4 + 0xc) = uVar4;
      }
      uVar4 = *(uint *)(unaff_r4 + 0x10);
      if (uVar4 == uVar3) {
        do {
          uVar4 = uVar4 - 1;
        } while (*(char *)(param_4 + uVar4) == '\0');
        *(uint *)(unaff_r4 + 0x10) = uVar4;
      }
    }
    uVar4 = param_3 & unaff_r5;
    do {
      uVar6 = (uint)*(byte *)(param_4 + uVar4);
      puVar7 = (ushort *)(param_1 + uVar4 * 4);
      if (uVar6 == 0) goto LAB_0800b26e;
      if (*puVar7 == unaff_r5) goto LAB_0800b2a2;
      uVar4 = uVar4 + 1 & param_3;
    } while ((param_3 & unaff_r5) != uVar4);
    uStack00000000 = DAT_0800b2c4;
    param_4 = 0x314;
    param_3 = DAT_0800b2c8;
    uStack0000000c = unaff_r4;
    uVar8 = FUN_080012dc(DAT_0800b2d0,DAT_0800b2cc);
    iVar5 = (int)((ulonglong)uVar8 >> 0x20);
    param_1 = (int)uVar8;
    do {
      iVar5 = iVar5 + 1;
    } while (*(char *)(param_4 + iVar5) == '\0');
    *(int *)(uVar6 + 0xc) = iVar5;
    unaff_r4 = uVar6;
  } while( true );
LAB_0800b26e:
  *puVar7 = uVar1;
  puVar7[1] = uVar2;
  *(undefined1 *)(param_4 + uVar4) = 1;
  uVar6 = *(uint *)(unaff_r9 + DAT_0800b2d4);
  if ((int)uVar4 < (int)*(uint *)(unaff_r9 + DAT_0800b2d4)) {
    uVar6 = uVar4;
  }
  *(uint *)(unaff_r4 + 0xc) = uVar6;
  uVar6 = *(uint *)(unaff_r9 + 0x5f0);
  if ((int)*(uint *)(unaff_r9 + 0x5f0) < (int)uVar4) {
    uVar6 = uVar4;
  }
  *(uint *)(unaff_r4 + 0x10) = uVar6;
  *(int *)(unaff_r4 + 0x14) = unaff_r10;
LAB_0800b2a2:
  iStack00000008 = iStack00000008 + 1;
  if (iStack00000008 == iStack00000014) {
    return in_stack_0000003c;
  }
  unaff_r10 = *(int *)(unaff_r4 + 0x14);
  uVar3 = uVar3 + 1 & param_3;
  goto LAB_0800b1d4;
}


// Function: FUN_0800b2d8

undefined4 FUN_0800b2d8(int param_1,int param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 in_lr;
  undefined1 auStack_34 [22];
  undefined2 local_1e;
  
  piVar3 = (int *)(param_1 + param_2 * 0x1c);
  iVar1 = *piVar3;
  *piVar3 = iVar1 + -1;
  if (iVar1 + -1 == 0) {
    if (0 < *(char *)((int)piVar3 + 0x16)) {
      iVar1 = (int)*(char *)((int)piVar3 + 0x16) + param_2 + -1;
      do {
        iVar2 = param_1 + iVar1 * 0x1c;
        iVar1 = iVar1 + -1;
        *(byte *)(iVar2 + 0x19) = *(byte *)(iVar2 + 0x19) & 0xf7;
      } while (param_2 + -1 != iVar1);
    }
    iVar1 = param_1 + param_2 * 0x1c;
    if (-1 < (int)((uint)*(byte *)(iVar1 + 0x19) << 0x1f)) {
      FUN_0800b114(param_1,*(undefined2 *)(iVar1 + 0x12));
    }
    thunk_FUN_080168dc(auStack_34,0,0x1c);
    local_1e = 0x101;
    thunk_FUN_080169e0(piVar3,auStack_34,0x1a);
  }
  return in_lr;
}


// Function: FUN_0800b358

undefined8 FUN_0800b358(char *param_1,char *param_2)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = (int)*param_2;
  if (*param_1 != iVar1) {
    if (-1 < *param_1) {
      FUN_0800b2d8(DAT_0800b39c);
      iVar1 = (int)*param_2;
    }
    *param_1 = (char)iVar1;
    iVar1 = DAT_0800b398 + iVar1 * 0x1c;
    *(int *)(iVar1 + 0x6a8) = *(int *)(iVar1 + 0x6a8) + 1;
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800b3a0

undefined8 FUN_0800b3a0(char *param_1)

{
  undefined4 in_lr;
  
  if (-1 < *param_1) {
    FUN_0800b2d8(DAT_0800b3bc);
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800b3c0

undefined8 FUN_0800b3c0(char *param_1)

{
  undefined4 in_lr;
  
  if (-1 < *param_1) {
    FUN_0800b2d8(DAT_0800b3dc);
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800b3e0

undefined8 FUN_0800b3e0(int param_1,int param_2,int param_3,int param_4,undefined4 param_5)

{
  int iVar1;
  uint uVar2;
  undefined4 in_lr;
  
  if (param_2 == 0 && param_4 == 0) {
LAB_0800b422:
    iVar1 = thunk_FUN_08016968((param_3 * 0x20 + param_1 * 0xf) * 0x100,param_5);
    if (iVar1 + 0x10U < 0x20) {
      iVar1 = thunk_FUN_08016968((param_1 * 0xf + param_3 * -0x1f) * 0x100,param_5);
      uVar2 = (uint)(0x1f < iVar1 + 0x10U);
      goto LAB_0800b456;
    }
  }
  else {
    iVar1 = thunk_FUN_08016968((param_2 * -0xf + param_4 * -0x20) * 0x100,param_5);
    if ((iVar1 + 0x20U < 0x40) &&
       (iVar1 = thunk_FUN_08016968((param_2 * -0xf + param_4 * 0x1f) * 0x100,param_5),
       iVar1 + 0x20U < 0x40)) goto LAB_0800b422;
  }
  uVar2 = 1;
LAB_0800b456:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_0800b460

undefined8 FUN_0800b460(int param_1,int param_2,int param_3,int param_4,undefined4 param_5)

{
  int iVar1;
  uint uVar2;
  undefined4 in_lr;
  
  if (param_2 == 0 && param_4 == 0) {
LAB_0800b4a4:
    iVar1 = thunk_FUN_08016968((param_1 * 0x1f + param_3 * 0x10) * 0x100,param_5);
    if (iVar1 + 0x20U < 0x40) {
      iVar1 = thunk_FUN_08016968((param_1 * 0x1f + param_3 * -0xf) * 0x100,param_5);
      uVar2 = (uint)(0x3f < iVar1 + 0x20U);
      goto LAB_0800b4d8;
    }
  }
  else {
    iVar1 = thunk_FUN_08016968((param_2 * -0x1f + param_4 * -0x10) * 0x100,param_5);
    if ((iVar1 + 0x10U < 0x20) &&
       (iVar1 = thunk_FUN_08016968((param_2 * -0x1f + param_4 * 0xf) * 0x100,param_5),
       iVar1 + 0x10U < 0x20)) goto LAB_0800b4a4;
  }
  uVar2 = 1;
LAB_0800b4d8:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_0800b4e0

undefined8 FUN_0800b4e0(int param_1,undefined4 param_2,int param_3,uint param_4)

{
  short sVar1;
  short sVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  undefined4 in_lr;
  
  iVar6 = (int)*(short *)(param_1 + 0x1e);
  sVar1 = *(short *)(param_1 + 0x20);
  iVar5 = (int)sVar1;
  iVar7 = (int)*(short *)(param_1 + 0x22);
  sVar2 = *(short *)(param_1 + 0x24);
  iVar8 = (int)sVar2;
  if (param_3 == 1) {
    if (param_4 == 1) {
      if (((sVar1 == 0 && sVar2 == 0) ||
          ((iVar4 = thunk_FUN_08016968((iVar5 * -7 + iVar8 * -0x20) * 0x100,param_2),
           iVar4 + 0x20U < 0x40 &&
           (iVar5 = thunk_FUN_08016968((iVar5 * -7 + iVar8 * 0x1f) * 0x100,param_2),
           iVar5 + 0x20U < 0x40)))) &&
         (iVar5 = thunk_FUN_08016968((iVar6 * 7 + iVar7 * 0x20) * 0x100,param_2), iVar5 + 8U < 0x10)
         ) {
        iVar5 = thunk_FUN_08016968((iVar6 * 7 + iVar7 * -0x1f) * 0x100,param_2);
        uVar3 = (uint)(0xf < iVar5 + 8U);
        goto LAB_0800b544;
      }
LAB_0800b5c6:
      uVar3 = 1;
      goto LAB_0800b544;
    }
    if ((param_4 < 2) || ((param_4 - 2 & 0xff) < 2)) {
      uVar3 = FUN_0800b3e0(iVar6,iVar5,iVar7,iVar8,param_2);
      goto LAB_0800b544;
    }
LAB_0800b68e:
    uVar3 = 0;
  }
  else {
    if (param_3 == 2) {
      if (param_4 != 1) {
        if ((param_4 < 2) || ((param_4 - 2 & 0xff) < 2)) {
          uVar3 = FUN_0800b460(iVar6,iVar5,iVar7,iVar8,param_2);
          goto LAB_0800b544;
        }
        goto LAB_0800b68e;
      }
      if (((sVar1 != 0 || sVar2 != 0) &&
          ((iVar4 = thunk_FUN_08016968((iVar5 * -0x1f + iVar8 * -8) * 0x100,param_2),
           0xf < iVar4 + 8U ||
           (iVar5 = thunk_FUN_08016968((iVar8 * 7 + iVar5 * -0x1f) * 0x100,param_2),
           0xf < iVar5 + 8U)))) ||
         (iVar5 = thunk_FUN_08016968((iVar7 * 8 + iVar6 * 0x1f) * 0x100,param_2),
         0x3f < iVar5 + 0x20U)) goto LAB_0800b5c6;
      iVar5 = iVar6 * 0x1f + iVar7 * -8;
    }
    else {
      uVar3 = 0;
      if (param_3 != 0) goto LAB_0800b544;
      if (((sVar1 != 0 || sVar2 != 0) &&
          ((iVar4 = thunk_FUN_08016968((iVar5 * -0x1f + iVar8 * -0x20) * 0x100,param_2),
           0x3f < iVar4 + 0x20U ||
           (iVar5 = thunk_FUN_08016968((iVar8 * 0x1f + iVar5 * -0x1f) * 0x100,param_2),
           0x3f < iVar5 + 0x20U)))) ||
         (iVar5 = thunk_FUN_08016968((iVar6 * 0x1f + iVar7 * 0x20) * 0x100,param_2),
         0x3f < iVar5 + 0x20U)) goto LAB_0800b5c6;
      iVar5 = iVar6 * 0x1f + iVar7 * -0x20;
    }
    iVar5 = thunk_FUN_08016968((iVar5 + iVar7) * 0x100,param_2);
    uVar3 = (uint)(0x3f < iVar5 + 0x20U);
  }
LAB_0800b544:
  return CONCAT44(in_lr,uVar3);
}


// Function: FUN_0800b670

undefined8 FUN_0800b670(void)

{
  uint uVar1;
  int iVar2;
  int unaff_r4;
  int unaff_r5;
  int unaff_r6;
  bool in_ZR;
  bool in_CY;
  undefined4 in_stack_00000024;
  
  if (in_CY && !in_ZR) {
    uVar1 = 1;
  }
  else {
    iVar2 = thunk_FUN_08016968((unaff_r5 * 7 + unaff_r4 * -8 + unaff_r6) * 0x100);
    uVar1 = (uint)(0xf < iVar2 + 8U);
  }
  return CONCAT44(in_stack_00000024,uVar1);
}


// Function: FUN_0800b694

byte FUN_0800b694(char *param_1)

{
  return *(byte *)(DAT_0800b6a8 + *param_1 * 0x44 + 0x14) >> 7;
}


// Function: FUN_0800b6ac

byte FUN_0800b6ac(char *param_1)

{
  return *(byte *)(DAT_0800b6c0 + *param_1 * 0x44 + 0x15) >> 7;
}


// Function: FUN_0800b6c4

undefined1 FUN_0800b6c4(char *param_1)

{
  return *(undefined1 *)(*param_1 * 0x44 + DAT_0800b6d4);
}


// Function: FUN_0800b6d8

undefined4 FUN_0800b6d8(int param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined4 in_lr;
  
  iVar3 = DAT_0800b700 + param_1 * 0x44;
  iVar1 = param_1 * 0x44 + 0x30 + DAT_0800b700;
  iVar2 = *(int *)(iVar3 + 0x38);
  iVar4 = *(int *)(iVar3 + 0x30);
  *(int **)(iVar4 + 4) = param_2;
  *param_2 = iVar4;
  param_2[1] = iVar1;
  *(int **)(iVar3 + 0x30) = param_2;
  *(int *)(iVar3 + 0x38) = iVar2 + 1;
  return in_lr;
}


// Function: FUN_0800b704

undefined8 FUN_0800b704(int param_1,undefined1 *param_2)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  int iVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_0800b754 + param_1 * 0x44;
  if (*(char *)(iVar1 + 0x40) == '\0') {
    iVar3 = (int)*(short *)(iVar1 + 0x24) * (int)*(short *)(iVar1 + 0x1e);
    iVar4 = (int)*(short *)(iVar1 + 0x22) * (int)*(short *)(iVar1 + 0x20);
    if (iVar3 - iVar4 == 0) {
      uVar2 = 1;
    }
    else {
      uVar2 = FUN_0800b4e0(iVar1,iVar3 - iVar4,*param_2,param_2[1]);
    }
  }
  else {
    uVar2 = 0;
  }
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_0800b758

void FUN_0800b758(int *param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar2 = DAT_0800b78c;
  iVar3 = *(int *)(DAT_0800b78c + 0x8c0);
  if (iVar3 < 0x20) {
    *(undefined4 *)(DAT_0800b78c + 0x8c0) = 0x20;
    iVar1 = *(int *)(iVar2 + DAT_0800b790);
    *(undefined4 *)(iVar2 + DAT_0800b790) = 0;
    iVar2 = (iVar1 - iVar3) + 1;
  }
  else {
    iVar2 = 0;
    iVar3 = 0;
  }
  param_1[1] = iVar2;
  *param_1 = iVar3;
  return;
}


// Function: FUN_0800b794

void FUN_0800b794(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800b7d4;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800b7d4);
  iVar1 = (int)&uStack_4 + DAT_0800b7d4;
  *(undefined4 *)(&stack0x00000004 + DAT_0800b7d4) = DAT_0800b7d8;
  (&stack0x00000008)[DAT_0800b7d4] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800b7d4) = &stack0x00000008 + DAT_0800b7d4;
  *(undefined4 *)(&stack0x00000000 + DAT_0800b7d4) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800b7d4,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800b7dc

void FUN_0800b7dc(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800b81c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800b81c);
  iVar1 = (int)&uStack_4 + DAT_0800b81c;
  *(undefined4 *)(&stack0x00000004 + DAT_0800b81c) = DAT_0800b820;
  (&stack0x00000008)[DAT_0800b81c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800b81c) = &stack0x00000008 + DAT_0800b81c;
  *(undefined4 *)(&stack0x00000000 + DAT_0800b81c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800b81c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800b824

undefined4 FUN_0800b824(int param_1)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar1 = DAT_0800b878;
  iVar2 = DAT_0800b878 + param_1 * 0x44;
  *(undefined1 *)(iVar2 + 0x41) = 0;
  *(undefined1 *)(iVar2 + 0x42) = 0;
  iVar2 = DAT_0800b880;
  if (*(int *)(iVar1 + DAT_0800b880) != *(int *)(iVar1 + DAT_0800b87c)) {
    *(char *)(*(int *)(iVar1 + 0x880) + *(int *)(iVar1 + DAT_0800b880)) = (char)param_1;
    *(int *)(iVar1 + iVar2) = *(int *)(iVar1 + iVar2) + 1;
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800b890,DAT_0800b88c,DAT_0800b888,0x15a,DAT_0800b884);
}


// Function: FUN_0800b894

undefined8 FUN_0800b894(char *param_1)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  if (-1 < *param_1) {
    iVar2 = DAT_0800b8c4 + *param_1 * 0x44;
    iVar1 = *(int *)(iVar2 + 0x3c) + -1;
    *(int *)(iVar2 + 0x3c) = iVar1;
    if (iVar1 == 0) {
      FUN_0800b824();
    }
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800b8c8

undefined4 FUN_0800b8c8(void)

{
  byte *pbVar1;
  byte bVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int *piVar14;
  int iVar15;
  int iVar16;
  int *piVar17;
  int iVar18;
  int iVar19;
  undefined4 in_lr;
  char acStack_34 [16];
  
  iVar7 = DAT_0800bb54;
  iVar15 = *(int *)(DAT_0800bb54 + DAT_0800bb58);
  if (iVar15 < 0x20) {
    iVar18 = *(int *)(DAT_0800bb54 + DAT_0800bb5c);
    if (iVar15 <= iVar18) {
      piVar14 = (int *)(iVar15 * 0x44 + DAT_0800bb54 + 0x2c);
LAB_0800b900:
      do {
        if (*(char *)((int)piVar14 + 0x16) != '\0') {
          *(undefined1 *)((int)piVar14 + 0x16) = 0;
          iVar12 = piVar14[4];
          piVar17 = (int *)*piVar14;
          piVar14[4] = iVar12 + 1;
          if (piVar17 != piVar14 + 1) {
            do {
              pbVar1 = (byte *)((int)piVar17 + 0x37);
              piVar17 = (int *)piVar17[1];
              if ((int)((uint)*pbVar1 << 0x1a) < 0) {
                FUN_0800fc14();
              }
            } while (piVar17 != piVar14 + 1);
            iVar12 = piVar14[4] + -1;
          }
          piVar14[4] = iVar12;
          if (iVar12 == 0) {
            iVar12 = iVar15 + 1;
            FUN_0800b824(iVar15);
            piVar14 = piVar14 + 0x11;
            iVar15 = iVar12;
            if (iVar18 < iVar12) break;
            goto LAB_0800b900;
          }
        }
        iVar15 = iVar15 + 1;
        piVar14 = piVar14 + 0x11;
      } while (iVar15 <= iVar18);
    }
    *(undefined4 *)(iVar7 + DAT_0800bb58) = 0x20;
    *(undefined4 *)(iVar7 + DAT_0800bb5c) = 0;
  }
  iVar15 = *(int *)(iVar7 + 0x8b0);
  if (iVar15 < 0x20) {
    *(undefined4 *)(iVar7 + 0x8b0) = 0x20;
    iVar18 = DAT_0800bb60;
    iVar8 = *(int *)(iVar7 + DAT_0800bb60);
    *(undefined4 *)(iVar7 + DAT_0800bb60) = 0;
    iVar12 = *(int *)(iVar7 + iVar18 + 0xc);
    iVar18 = *(int *)(iVar7 + DAT_0800bb64);
    if (iVar15 <= iVar8) {
      iVar16 = iVar7 + iVar15 * 0x44;
      iVar19 = iVar7 + 0x30 + iVar15 * 0x44;
      do {
        while (*(char *)(iVar19 + 0x11) == '\0') {
joined_r0x0800ba6e:
          iVar19 = iVar19 + 0x44;
          iVar16 = iVar16 + 0x44;
          iVar15 = iVar15 + 1;
          if (iVar8 < iVar15) goto LAB_0800ba1c;
        }
        iVar13 = *(int *)(iVar7 + DAT_0800bb68) + iVar15 * 0x20;
        sVar3 = *(short *)(iVar16 + 0x1e);
        *(short *)(iVar13 + 6) = sVar3;
        sVar4 = *(short *)(iVar16 + 0x20);
        *(short *)(iVar13 + 0xe) = sVar4;
        sVar5 = *(short *)(iVar16 + 0x22);
        *(short *)(iVar13 + 0x16) = sVar5;
        sVar6 = *(short *)(iVar16 + 0x24);
        *(short *)(iVar13 + 0x1e) = sVar6;
        if (iVar15 < iVar12) {
          iVar12 = iVar15;
        }
        if (iVar18 < iVar15) {
          iVar18 = iVar15;
        }
        *(undefined1 *)(iVar19 + 0x11) = 0;
        if (*(char *)(iVar16 + 0x40) != '\0') {
          for (iVar13 = *(int *)(iVar16 + 0x2c); iVar13 != iVar19; iVar13 = *(int *)(iVar13 + 4)) {
            bVar2 = *(byte *)(iVar13 + 0x37);
            if (((bVar2 & 3) == 0) && ((int)((uint)bVar2 << 0x1d) < 0)) {
              *(byte *)(iVar13 + 0x37) = bVar2 & 0xfb;
              FUN_0800f888();
            }
          }
          goto joined_r0x0800ba6e;
        }
        iVar10 = (int)sVar3 * (int)sVar6;
        iVar11 = (int)sVar4 * (int)sVar5;
        iVar13 = iVar10 - iVar11;
        if (iVar10 - iVar11 == 0) {
          for (iVar13 = *(int *)(iVar16 + 0x2c); iVar13 != iVar19; iVar13 = *(int *)(iVar13 + 4)) {
            bVar2 = *(byte *)(iVar13 + 0x37);
            if (((bVar2 & 3) == 0) && (-1 < (int)((uint)bVar2 << 0x1d))) {
              *(byte *)(iVar13 + 0x37) = bVar2 | 4;
              FUN_0800f888();
            }
          }
          goto joined_r0x0800ba6e;
        }
        if (*(int *)(iVar16 + 0x38) != 1) {
          thunk_FUN_080168dc(acStack_34,0,0xc);
          for (iVar10 = *(int *)(iVar16 + 0x2c); iVar10 != iVar19; iVar10 = *(int *)(iVar10 + 4)) {
            if ((*(byte *)(iVar10 + 0x37) & 3) == 0) {
              iVar11 = (uint)(*(ushort *)(iVar10 + 8) >> 0xe) * 4 +
                       (uint)(*(ushort *)(iVar10 + 10) >> 0xe);
              if (acStack_34[iVar11] == '\0') {
                uVar9 = FUN_0800b4e0(iVar16,iVar13);
                acStack_34[iVar11] = (char)uVar9 + '\x01';
              }
              else {
                uVar9 = (uint)(acStack_34[iVar11] == '\x02');
              }
              if (-((int)((uint)*(byte *)(iVar10 + 0x37) << 0x1d) >> 0x1f) != uVar9) {
                *(byte *)(iVar10 + 0x37) =
                     *(byte *)(iVar10 + 0x37) & 0xfb | (byte)((uVar9 & 1) << 2);
                FUN_0800f888(iVar10 + -8);
              }
            }
          }
          goto joined_r0x0800ba6e;
        }
        iVar10 = *(int *)(iVar16 + 0x2c);
        bVar2 = *(byte *)(iVar10 + 0x37);
        if (((bVar2 & 3) != 0) ||
           (uVar9 = FUN_0800b4e0(iVar16,iVar13,*(ushort *)(iVar10 + 8) >> 0xe,
                                 *(ushort *)(iVar10 + 10) >> 0xe),
           -((int)((uint)bVar2 << 0x1d) >> 0x1f) == uVar9)) goto joined_r0x0800ba6e;
        *(byte *)(iVar10 + 0x37) = bVar2 & 0xfb | (byte)((uVar9 & 1) << 2);
        iVar15 = iVar15 + 1;
        FUN_0800f888(iVar10 + -8);
        iVar16 = iVar16 + 0x44;
        iVar19 = iVar19 + 0x44;
      } while (iVar15 <= iVar8);
    }
LAB_0800ba1c:
    *(int *)(iVar7 + 0x8c0) = iVar12;
    *(int *)(iVar7 + DAT_0800bb64) = iVar18;
  }
  return in_lr;
}


// Function: FUN_0800bb6c

undefined4 FUN_0800bb6c(undefined4 param_1)

{
  undefined4 *puVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined4 *puVar5;
  int iVar6;
  undefined4 in_lr;
  bool bVar7;
  
  puVar1 = DAT_0800bc34;
  thunk_FUN_080168dc(DAT_0800bc34,0,DAT_0800bc38);
  puVar5 = puVar1;
  do {
    puVar5[0xb] = puVar5 + 0xc;
    *puVar5 = 0;
    puVar5[1] = 0x1000;
    puVar5[2] = 0x1000;
    puVar5[3] = 0;
    puVar5[4] = 0;
    *(undefined2 *)(puVar5 + 5) = 0x101;
    *(undefined2 *)((int)puVar5 + 0x16) = 0;
    *(undefined2 *)(puVar5 + 6) = 0x1000;
    *(undefined2 *)((int)puVar5 + 0x1a) = 0x100;
    *(undefined2 *)(puVar5 + 7) = 0x100;
    *(undefined2 *)((int)puVar5 + 0x1e) = 0x100;
    *(undefined2 *)(puVar5 + 8) = 0;
    *(undefined2 *)((int)puVar5 + 0x22) = 0;
    *(undefined2 *)(puVar5 + 9) = 0x100;
    puVar5[10] = 0;
    puVar5[0xd] = 0;
    puVar5[0xe] = 0;
    puVar5[0xc] = puVar5 + 10;
    puVar5 = puVar5 + 0x11;
  } while (puVar5 != puVar1 + 0x220);
  puVar1[0x220] = (int)puVar1 + DAT_0800bc3c;
  puVar1[0x22c] = 0x20;
  *(undefined4 *)((int)puVar1 + DAT_0800bc40) = 0;
  *(undefined4 *)((int)puVar1 + DAT_0800bc44) = 0x20;
  iVar2 = DAT_0800bc4c;
  iVar4 = DAT_0800bc48;
  *(undefined4 *)((int)puVar1 + DAT_0800bc48) = 0;
  iVar3 = DAT_0800bc50;
  *(undefined4 *)((int)puVar1 + iVar2) = 0x20;
  *(undefined4 *)((int)puVar1 + iVar4 + 4) = 0x20;
  iVar4 = DAT_0800bc54;
  *(undefined4 *)((int)puVar1 + iVar3) = 0;
  *(undefined4 *)((int)puVar1 + iVar4) = 0;
  *(undefined4 *)((int)puVar1 + DAT_0800bc58) = param_1;
  iVar4 = 0x1f;
  iVar6 = 0;
  do {
    *(char *)(puVar1[0x220] + iVar6) = (char)iVar4;
    iVar6 = *(int *)((int)puVar1 + iVar3) + 1;
    *(int *)((int)puVar1 + iVar3) = iVar6;
    bVar7 = iVar4 == 0;
    iVar4 = iVar4 + -1;
    if (bVar7) {
      return in_lr;
    }
  } while (iVar6 != *(int *)((int)puVar1 + iVar2));
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800bc68,DAT_0800bc64,DAT_0800bc60,0x15a,DAT_0800bc5c);
}


// Function: FUN_0800bc6c

undefined4 FUN_0800bc6c(int param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_0800bca0 + param_1 * 0x44;
  iVar4 = *(int *)(iVar1 + 0x38);
  if (iVar4 != 0) {
    iVar2 = *param_2;
    piVar3 = (int *)param_2[1];
    *(int **)(iVar2 + 4) = piVar3;
    *piVar3 = iVar2;
    *(int *)(iVar1 + 0x38) = iVar4 + -1;
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08001dd8(DAT_0800bcb0,DAT_0800bcac,DAT_0800bca8,DAT_0800bcb4,DAT_0800bca4);
}


// Function: FUN_0800bcb8

undefined4 FUN_0800bcb8(int param_1,int param_2)

{
  undefined4 in_lr;
  
  FUN_08010348(param_2,(int)*(char *)(param_1 + 0x42));
  FUN_08010078(param_2,(int)*(char *)(param_1 + 0x43));
  *(undefined1 *)(param_2 + 0x43) = *(undefined1 *)(param_1 + 0x45);
  FUN_0800f958(param_2,*(undefined1 *)(param_1 + 0x46));
  *(undefined1 *)(param_2 + 0x46) = *(undefined1 *)(param_1 + 0x47);
  if (*(char *)(param_1 + 0x41) == '\0') {
    if (*(char *)(param_2 + 0x3d) != '\0') {
      FUN_08006c70(param_2 + 0x3c);
      *(undefined1 *)(param_2 + 0x3d) = 0;
    }
  }
  else if (*(char *)(param_2 + 0x3d) == '\0') {
    FUN_08006be0(param_2 + 0x3c);
    *(undefined1 *)(param_2 + 0x3d) = 1;
  }
  else {
    FUN_08006c00();
  }
  return in_lr;
}


// Function: FUN_0800bd20

undefined4 FUN_0800bd20(int param_1)

{
  int iVar1;
  uint uVar2;
  bool bVar3;
  undefined1 uVar4;
  undefined1 uVar5;
  undefined4 in_lr;
  uint local_14;
  
  uVar2 = (uint)*(byte *)(param_1 + 0x18);
  local_14 = (uint)*(byte *)(param_1 + 0x19);
  if (uVar2 == 1) {
    if (2 < local_14) {
      if (local_14 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800becc,DAT_0800bec4,DAT_0800bec8,0xff,DAT_0800bed0,&local_14);
      }
      uVar4 = 0x40;
      uVar5 = 0x20;
      uVar2 = 0x40;
      iVar1 = 0x20;
      goto LAB_0800bd8a;
    }
    if (local_14 == 0) {
      uVar4 = 0x10;
      uVar2 = 0x10;
    }
    else {
      uVar4 = 0x20;
      uVar2 = 0x20;
      if (local_14 == 2) {
        uVar5 = 0x10;
        uVar4 = 0x20;
        uVar2 = 0x20;
        iVar1 = 0x10;
        goto LAB_0800bd4c;
      }
    }
    uVar5 = 8;
    iVar1 = 8;
LAB_0800bd4c:
    *(undefined1 *)(param_1 + 0x49) = uVar4;
    *(undefined1 *)(param_1 + 0x4a) = uVar5;
    if (*(int *)(param_1 + 0x2c) == *(int *)(param_1 + 0x28)) {
      if (*(int *)(param_1 + 0x30) == 0) {
        bVar3 = 0x10 < uVar2;
        goto LAB_0800bd68;
      }
      goto LAB_0800be1c;
    }
    if ((int)uVar2 <= *(int *)(param_1 + 0x30)) goto LAB_0800be1c;
    bVar3 = false;
    if (uVar2 == 8) goto LAB_0800bd68;
  }
  else {
    if (uVar2 == 2) {
      if (local_14 == 2) {
        uVar4 = 0x10;
        uVar5 = 0x20;
        uVar2 = 0x10;
        iVar1 = 0x20;
      }
      else {
        if (local_14 < 3) {
          if (local_14 != 1) {
            uVar5 = 0x10;
            uVar4 = 8;
            uVar2 = 8;
            iVar1 = 0x10;
            goto LAB_0800bd4c;
          }
          uVar2 = 8;
          iVar1 = 0x20;
          *(undefined1 *)(param_1 + 0x49) = 8;
          *(undefined1 *)(param_1 + 0x4a) = 0x20;
          if ((*(int *)(param_1 + 0x28) != *(int *)(param_1 + 0x2c)) &&
             (*(int *)(param_1 + 0x30) < 8)) goto LAB_0800bda6;
          goto LAB_0800be1c;
        }
        if (local_14 != 3) {
                    /* WARNING: Subroutine does not return */
          FUN_08002ad8(DAT_0800becc,DAT_0800bec4,DAT_0800bec8,0x114,DAT_0800bed0,&local_14);
        }
        uVar4 = 0x20;
        uVar5 = 0x40;
        uVar2 = 0x20;
        iVar1 = 0x40;
      }
    }
    else {
      if (uVar2 != 0) {
        local_14 = uVar2;
                    /* WARNING: Subroutine does not return */
        FUN_08001d30(DAT_0800becc,DAT_0800bec4,DAT_0800bec8,0x119,DAT_0800bec0,&local_14);
      }
      if (local_14 == 2) {
        uVar5 = 0x20;
        uVar4 = 0x20;
        uVar2 = 0x20;
        iVar1 = 0x20;
      }
      else {
        if (local_14 < 3) {
          if (local_14 == 0) {
            uVar5 = 8;
            uVar4 = 8;
            uVar2 = 8;
            iVar1 = 8;
          }
          else {
            uVar5 = 0x10;
            uVar4 = 0x10;
            iVar1 = 0x10;
            uVar2 = 0x10;
          }
          goto LAB_0800bd4c;
        }
        if (local_14 != 3) {
                    /* WARNING: Subroutine does not return */
          FUN_08002ad8(DAT_0800becc,DAT_0800bec4,DAT_0800bec8,0xea,DAT_0800bed0,&local_14);
        }
        uVar4 = 0x40;
        uVar2 = 0x40;
        uVar5 = 0x40;
        iVar1 = 0x40;
      }
    }
LAB_0800bd8a:
    *(undefined1 *)(param_1 + 0x49) = uVar4;
    *(undefined1 *)(param_1 + 0x4a) = uVar5;
    if ((*(int *)(param_1 + 0x2c) == *(int *)(param_1 + 0x28)) ||
       ((int)uVar2 <= *(int *)(param_1 + 0x30))) {
LAB_0800be1c:
      bVar3 = true;
      goto LAB_0800bd68;
    }
  }
LAB_0800bda6:
  bVar3 = uVar2 != 0x10 || iVar1 != 0x10;
LAB_0800bd68:
  *(bool *)(param_1 + 0x4b) = bVar3;
  return in_lr;
}


// Function: FUN_0800bed4

undefined8 FUN_0800bed4(int param_1,int param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 in_lr;
  
  thunk_FUN_080169e0(param_1,param_2,0x34);
  uVar1 = *(undefined4 *)(param_2 + 0x10);
  uVar2 = *(undefined4 *)(param_2 + 0x14);
  *(undefined4 *)(param_1 + 0x34) = *(undefined4 *)(param_2 + 0xc);
  *(undefined4 *)(param_1 + 0x38) = uVar1;
  *(undefined4 *)(param_1 + 0x3c) = uVar2;
  *(undefined4 *)(param_1 + 0x40) = 0x30000;
  *(undefined4 *)(param_1 + 0x44) = 0x1000000;
  *(undefined1 *)(param_1 + 0x48) = 0;
  FUN_0800bd20(param_1,param_2 + 0x18);
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800bf0c

void FUN_0800bf0c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800bf4c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800bf4c);
  iVar1 = (int)&uStack_4 + DAT_0800bf4c;
  *(undefined4 *)(&stack0x00000004 + DAT_0800bf4c) = DAT_0800bf50;
  (&stack0x00000008)[DAT_0800bf4c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800bf4c) = &stack0x00000008 + DAT_0800bf4c;
  *(undefined4 *)(&stack0x00000000 + DAT_0800bf4c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800bf4c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800bf54

void FUN_0800bf54(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800bfb0;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800bfb0);
  iVar1 = (int)&uStack_4 + DAT_0800bfb0;
  *(undefined4 *)(&stack0x00000004 + DAT_0800bfb0) = DAT_0800bfb4;
  (&stack0x00000008)[DAT_0800bfb0] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800bfb0) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800bfb0) = &stack0x00000008 + DAT_0800bfb0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800bfb0,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined2 **)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800bfb8

void FUN_0800bfb8(uint *param_1,byte *param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  
  *param_1 = 0;
  param_1[1] = 0;
  uVar4 = (uint)*param_2;
  uVar3 = 1;
  if (0x7f < uVar4) {
    if (uVar4 - 0xc0 < 0x20) {
      bVar1 = param_2[1];
      uVar4 = (uVar4 & 0x1f) << 6;
      *param_1 = uVar4;
      if (bVar1 >> 6 != 2) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x53,DAT_0800c0e8);
      }
      uVar4 = bVar1 & 0x3f | uVar4;
      uVar3 = 2;
    }
    else if (uVar4 - 0xe0 < 0x10) {
      bVar1 = param_2[1];
      uVar4 = (uVar4 << 0x1c) >> 0x10;
      *param_1 = uVar4;
      if (bVar1 >> 6 != 2) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x5b,DAT_0800c0e8);
      }
      bVar2 = param_2[2];
      uVar4 = (bVar1 & 0x3f) << 6 | uVar4;
      *param_1 = uVar4;
      if (bVar2 >> 6 != 2) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x5e,DAT_0800c0e8);
      }
      uVar4 = bVar2 & 0x3f | uVar4;
      uVar3 = 3;
    }
    else {
      if (4 < uVar4 - 0xf0) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x72,DAT_0800c0e8);
      }
      uVar4 = (uVar4 & 0xf) << 0x12;
      bVar1 = param_2[1];
      *param_1 = uVar4;
      if (bVar1 >> 6 != 2) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x66,DAT_0800c0e8);
      }
      uVar4 = (bVar1 & 0x3f) << 0xc | uVar4;
      bVar1 = param_2[2];
      *param_1 = uVar4;
      if (bVar1 >> 6 != 2) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x69,DAT_0800c0e8);
      }
      bVar2 = param_2[3];
      uVar4 = uVar4 | (bVar1 & 0x3f) << 6;
      *param_1 = uVar4;
      if (bVar2 >> 6 != 2) {
                    /* WARNING: Subroutine does not return */
        FUN_0800124c(DAT_0800c0f4,DAT_0800c0f0,DAT_0800c0ec,0x6c,DAT_0800c0e8);
      }
      uVar4 = bVar2 & 0x3f | uVar4;
      uVar3 = 4;
    }
  }
  *param_1 = uVar4;
  param_1[1] = uVar3;
  return;
}


// Function: FUN_0800c0f8

undefined8 FUN_0800c0f8(int *param_1,int param_2,int *param_3)

{
  uint uVar1;
  uint *puVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  undefined4 in_lr;
  uint local_24;
  uint local_20;
  int local_1c;
  
  iVar3 = *param_3;
  FUN_0800bfb8(&local_20,param_2 + iVar3);
  uVar1 = param_1[1];
  local_24 = local_20;
  if (-1 < (int)uVar1) {
    uVar4 = DAT_0800c170 ^ local_20;
    iVar5 = 0;
    do {
      puVar2 = (uint *)(*param_1 + (uVar4 & uVar1) * 8);
      if (-1 < *(char *)((int)puVar2 + 7)) break;
      if (local_20 == *puVar2) {
        uVar1 = puVar2[1];
        *param_3 = local_1c + iVar3;
        return CONCAT44(in_lr,(uVar1 & 0x7fffffff) + 0x5e);
      }
      uVar4 = (uVar4 & uVar1) + 1;
      iVar5 = iVar5 + 1;
    } while (iVar5 <= (int)uVar1);
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000ea0(DAT_0800c180,DAT_0800c17c,DAT_0800c178,0x6b,DAT_0800c174,&local_24);
}


// Function: FUN_0800c184

void FUN_0800c184(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800c1e8;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800c1e8);
  iVar1 = (int)&uStack_4 + DAT_0800c1e8;
  *(undefined4 *)(&stack0x00000004 + DAT_0800c1e8) = DAT_0800c1ec;
  (&stack0x00000008)[DAT_0800c1e8] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800c1e8) = &stack0x00000008 + DAT_0800c1e8;
  *(undefined4 *)(&stack0x00000000 + DAT_0800c1e8) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800c1e8,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_0801127c(&stack0xfffffff4 + iVar2,**(undefined1 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08011024(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000022c + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000230 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800c1f0

undefined8 FUN_0800c1f0(int param_1,undefined4 *param_2)

{
  char cVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  int iVar7;
  byte *pbVar8;
  int iVar9;
  int iVar10;
  undefined4 in_lr;
  byte local_2d;
  int local_2c [2];
  
  pcVar6 = *(char **)(param_1 + 0x28);
  pbVar8 = (byte *)*param_2;
  iVar4 = *(int *)(param_1 + 0x30);
  iVar10 = param_1 + 0x1c;
  iVar9 = param_2[1] - (int)pbVar8;
  if (iVar4 == 0) {
    if (*(char **)(param_1 + 0x2c) != pcVar6) {
      iVar7 = 0;
      if (0 < iVar9) {
        local_2c[0] = 0;
        do {
          local_2d = pbVar8[local_2c[0]];
          uVar3 = (uint)local_2d;
          if (uVar3 == 0x20) {
            local_2c[0] = local_2c[0] + 1;
            iVar7 = iVar7 + *pcVar6;
          }
          else if (uVar3 == 9) {
            local_2c[0] = local_2c[0] + 1;
            iVar7 = iVar7 + *pcVar6 * 4;
          }
          else {
            if (uVar3 < 0x21) goto LAB_0800c3ec;
            if (uVar3 < 0x7f) {
              local_2c[0] = local_2c[0] + 1;
              iVar4 = uVar3 - 0x21;
            }
            else {
              iVar4 = FUN_0800c0f8(iVar10,pbVar8,local_2c);
            }
            iVar7 = iVar7 + pcVar6[iVar4 + 1];
          }
        } while (local_2c[0] < iVar9);
      }
      goto LAB_0800c272;
    }
    iVar4 = (int)*(char *)(param_1 + 0x49);
    if (0 < iVar9) {
      local_2d = *pbVar8;
      iVar7 = 0;
      local_2c[0] = 0;
      if (local_2d == 0x20) goto LAB_0800c3b2;
      do {
        if (local_2d == 9) {
          local_2c[0] = local_2c[0] + 1;
          iVar7 = iVar7 + iVar4 * 4;
        }
        else {
          if (local_2d < 0x21) goto LAB_0800c3ec;
          if (local_2d < 0x7f) {
            local_2c[0] = local_2c[0] + 1;
          }
          else {
            FUN_0800c0f8(iVar10,pbVar8,local_2c);
          }
          iVar7 = iVar7 + iVar4;
        }
        while( true ) {
          if (iVar9 <= local_2c[0]) goto LAB_0800c272;
          local_2d = pbVar8[local_2c[0]];
          if (local_2d != 0x20) break;
LAB_0800c3b2:
          local_2c[0] = local_2c[0] + 1;
          iVar7 = iVar7 + iVar4;
        }
      } while( true );
    }
  }
  else {
    if (*(char **)(param_1 + 0x2c) != pcVar6) {
      iVar7 = 0;
      local_2c[0] = 0;
      if (0 < iVar9) {
        do {
          while( true ) {
            local_2d = pbVar8[local_2c[0]];
            uVar3 = (uint)local_2d;
            if (uVar3 != 0x20) break;
            local_2c[0] = local_2c[0] + 1;
            iVar7 = iVar7 + *pcVar6 + iVar4;
            if (iVar9 <= local_2c[0]) goto LAB_0800c272;
          }
          if (uVar3 == 9) {
            iVar2 = (int)*pcVar6 << 2;
            local_2c[0] = local_2c[0] + 1;
          }
          else {
            if (uVar3 < 0x21) goto LAB_0800c3ec;
            if (uVar3 < 0x7f) {
              local_2c[0] = local_2c[0] + 1;
              iVar2 = uVar3 - 0x21;
            }
            else {
              iVar2 = FUN_0800c0f8(iVar10,pbVar8,local_2c);
            }
            iVar2 = (int)pcVar6[iVar2 + 1];
          }
          iVar7 = iVar7 + iVar2 + iVar4;
        } while (local_2c[0] < iVar9);
      }
      goto LAB_0800c272;
    }
    cVar1 = *(char *)(param_1 + 0x49);
    local_2c[0] = 0;
    if (0 < iVar9) {
      iVar5 = cVar1 + iVar4;
      local_2d = *pbVar8;
      iVar7 = 0;
      iVar2 = 0;
      if (local_2d == 0x20) goto LAB_0800c364;
      do {
        if (local_2d == 9) {
          local_2c[0] = local_2c[0] + 1;
          iVar7 = iVar7 + cVar1 * 4 + iVar4;
        }
        else {
          if (local_2d < 0x21) {
LAB_0800c3ec:
                    /* WARNING: Subroutine does not return */
            FUN_0800c184(DAT_0800c420,DAT_0800c41c,DAT_0800c418,DAT_0800c424,DAT_0800c414,&local_2d,
                         DAT_0800c410,param_2,DAT_0800c40c);
          }
          if (local_2d < 0x7f) {
            local_2c[0] = local_2c[0] + 1;
          }
          else {
            FUN_0800c0f8(iVar10,pbVar8,local_2c);
          }
          iVar7 = iVar7 + iVar5;
        }
        while( true ) {
          if (iVar9 <= local_2c[0]) goto LAB_0800c272;
          local_2d = pbVar8[local_2c[0]];
          iVar2 = local_2c[0];
          if (local_2d != 0x20) break;
LAB_0800c364:
          local_2c[0] = iVar2 + 1;
          iVar7 = iVar7 + iVar5;
        }
      } while( true );
    }
  }
  iVar7 = 0;
LAB_0800c272:
  return CONCAT44(in_lr,iVar7);
}


// Function: FUN_0800c428

void FUN_0800c428(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800c468;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800c468);
  iVar1 = (int)&uStack_4 + DAT_0800c468;
  *(undefined4 *)(&stack0x00000004 + DAT_0800c468) = DAT_0800c46c;
  (&stack0x00000008)[DAT_0800c468] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800c468) = &stack0x00000008 + DAT_0800c468;
  *(undefined4 *)(&stack0x00000000 + DAT_0800c468) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800c468,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800c470

/* WARNING: Type propagation algorithm not settling */

undefined8 FUN_0800c470(undefined4 param_1,undefined4 param_2,undefined4 *param_3,int *param_4)

{
  int iVar1;
  undefined4 in_lr;
  undefined1 auStack_84 [4];
  undefined2 local_80 [2];
  undefined2 local_7c [2];
  undefined4 local_78;
  undefined4 local_74 [2];
  char local_6c;
  undefined1 auStack_68 [32];
  undefined4 local_48;
  undefined4 uStack_44;
  undefined1 auStack_40 [12];
  undefined1 auStack_34 [2];
  char cStack_32;
  undefined1 uStack_30;
  char cStack_2f;
  undefined1 uStack_2e;
  char cStack_2d;
  undefined1 uStack_2c;
  char cStack_2b;
  
  local_80[0] = *DAT_0800c5dc;
  if (param_4[2] == param_4[1]) {
    FUN_0800c428(DAT_0800c5ec,DAT_0800c5e8,DAT_0800c5e4,0x4c,DAT_0800c5e0);
  }
  else {
    FUN_0800ed38(local_7c,8,0);
    FUN_0800e77c(local_74,local_7c);
    local_78 = CONCAT22(local_78._2_2_,local_7c[0]);
    local_7c[0] = 0xffff;
    FUN_08009ccc(auStack_84,param_2);
    FUN_080100c0(auStack_68,local_80,&local_78,auStack_84);
    FUN_0800b3c0(auStack_84);
    FUN_0800e4a0(&local_78);
    local_48 = *param_3;
    uStack_44 = param_3[1];
    FUN_0800bcb8(param_1,auStack_68,uStack_44,auStack_40);
    FUN_08010d18(&local_78,auStack_68);
    iVar1 = param_4[1];
    if (iVar1 != param_4[2]) {
      *(undefined4 *)(iVar1 * 4 + *param_4) = local_78;
      param_4[1] = iVar1 + 1;
      local_78 = 0;
      FUN_08010ea8(&local_78);
      if (local_6c == '\0') {
                    /* WARNING: Subroutine does not return */
        FUN_0800136c(DAT_0800c5ec,DAT_0800c604,DAT_0800c600,0x1b6,DAT_0800c5fc);
      }
      if (cStack_2b != '\0') {
        FUN_08006c70(&uStack_2c);
      }
      if (cStack_2d != '\0') {
        FUN_0800b894(&uStack_2e);
      }
      if (cStack_2f != '\0') {
        FUN_0800b3c0(&uStack_30);
      }
      if (cStack_32 != '\0') {
        FUN_0800e4a0(auStack_34);
      }
      FUN_0800e4a0(local_7c);
      return CONCAT44(in_lr,local_74[0]);
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800c5ec,DAT_0800c5f8,DAT_0800c5f4,0x15a,DAT_0800c5f0);
}


// Function: FUN_0800c608

/* WARNING: Type propagation algorithm not settling */

undefined8 FUN_0800c608(undefined4 param_1,undefined4 param_2,undefined4 *param_3,int *param_4)

{
  int iVar1;
  undefined4 in_lr;
  undefined1 auStack_84 [4];
  undefined2 local_80 [2];
  undefined2 local_7c [2];
  undefined4 local_78;
  undefined4 local_74 [2];
  char local_6c;
  undefined1 auStack_68 [32];
  undefined4 local_48;
  undefined4 uStack_44;
  undefined1 auStack_40 [12];
  undefined1 auStack_34 [2];
  char cStack_32;
  undefined1 uStack_30;
  char cStack_2f;
  undefined1 uStack_2e;
  char cStack_2d;
  undefined1 uStack_2c;
  char cStack_2b;
  
  local_80[0] = *(undefined2 *)(DAT_0800c774 + 4);
  if (param_4[2] == param_4[1]) {
    FUN_0800c428(DAT_0800c784,DAT_0800c780,DAT_0800c77c,0x4c,DAT_0800c778);
  }
  else {
    FUN_0800ed38(local_7c,4,0);
    FUN_0800e77c(local_74,local_7c);
    local_78 = CONCAT22(local_78._2_2_,local_7c[0]);
    local_7c[0] = 0xffff;
    FUN_08009ccc(auStack_84,param_2);
    FUN_080100c0(auStack_68,local_80,&local_78,auStack_84);
    FUN_0800b3c0(auStack_84);
    FUN_0800e4a0(&local_78);
    local_48 = *param_3;
    uStack_44 = param_3[1];
    FUN_0800bcb8(param_1,auStack_68,uStack_44,auStack_40);
    FUN_08010d18(&local_78,auStack_68);
    iVar1 = param_4[1];
    if (iVar1 != param_4[2]) {
      *(undefined4 *)(iVar1 * 4 + *param_4) = local_78;
      param_4[1] = iVar1 + 1;
      local_78 = 0;
      FUN_08010ea8(&local_78);
      if (local_6c == '\0') {
                    /* WARNING: Subroutine does not return */
        FUN_0800136c(DAT_0800c784,DAT_0800c79c,DAT_0800c798,0x1b6,DAT_0800c794);
      }
      if (cStack_2b != '\0') {
        FUN_08006c70(&uStack_2c);
      }
      if (cStack_2d != '\0') {
        FUN_0800b894(&uStack_2e);
      }
      if (cStack_2f != '\0') {
        FUN_0800b3c0(&uStack_30);
      }
      if (cStack_32 != '\0') {
        FUN_0800e4a0(auStack_34);
      }
      FUN_0800e4a0(local_7c);
      return CONCAT44(in_lr,local_74[0]);
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800c784,DAT_0800c790,DAT_0800c78c,0x15a,DAT_0800c788);
}


// Function: FUN_0800c7a0

void FUN_0800c7a0(byte *param_1,int *param_2,undefined4 *param_3,undefined4 param_4,byte *param_5,
                 int param_6,byte param_7,byte *param_8)

{
  byte bVar1;
  undefined2 uVar2;
  undefined1 auVar3 [4];
  undefined1 uVar4;
  byte *pbVar5;
  byte *pbVar6;
  int iVar7;
  undefined4 uVar8;
  byte *pbVar9;
  int iVar10;
  int iVar11;
  undefined4 uVar12;
  byte *pbVar13;
  undefined4 uVar14;
  int iVar15;
  byte *pbVar16;
  byte *pbVar17;
  byte **ppbVar18;
  int iVar19;
  byte *pbVar20;
  int iVar21;
  byte **ppbVar22;
  uint uVar23;
  byte *pbVar24;
  code *UNRECOVERED_JUMPTABLE;
  bool bVar25;
  int local_12c;
  byte bStack_120;
  byte bStack_11f;
  byte bStack_11e;
  undefined4 uStack_11d;
  int local_118;
  int local_114;
  int local_110;
  undefined1 local_10c [4];
  int local_108;
  int local_104;
  undefined1 local_100 [4];
  int local_fc;
  byte *local_f8;
  byte *local_f4;
  byte *local_f0;
  byte *local_ec;
  byte *local_e8;
  byte *local_e4;
  byte *local_e0;
  byte abStack_dc [4];
  byte *local_d8;
  byte *local_d4;
  byte *local_d0;
  byte *local_cc;
  byte *local_c8;
  byte *local_c4;
  byte *local_c0;
  byte abStack_bc [4];
  byte *local_b8;
  byte *pbStack_b4;
  byte *pbStack_b0;
  byte *pbStack_ac;
  byte *pbStack_a8;
  byte *pbStack_a4;
  int iStack_a0;
  byte abStack_9c [4];
  undefined1 auStack_98 [20];
  undefined1 auStack_84 [2];
  char cStack_82;
  undefined1 uStack_80;
  char cStack_7f;
  undefined1 uStack_7e;
  char cStack_7d;
  undefined1 uStack_7c;
  char cStack_7b;
  byte *local_70;
  byte *pbStack_6c;
  byte *pbStack_68;
  byte *pbStack_64;
  byte *pbStack_60;
  byte *pbStack_5c;
  byte *pbStack_58;
  byte *pbStack_54;
  byte *local_50;
  byte *pbStack_4c;
  undefined1 auStack_48 [12];
  undefined1 auStack_3c [2];
  char cStack_3a;
  undefined1 uStack_38;
  char cStack_37;
  undefined1 uStack_36;
  char cStack_35;
  undefined1 uStack_34;
  char cStack_33;
  
  ppbVar18 = &local_70;
  uStack_11d._1_2_ = 0;
  FUN_0800b0cc(ppbVar18,param_1 + 0x34);
  uVar4 = local_70._0_1_;
  if (uStack_11d._2_1_ == '\0') {
    local_70._0_1_ = 0xff;
    uStack_11d._2_1_ = '\x01';
  }
  else {
    local_70._0_1_ = uStack_11d._1_1_;
  }
  uStack_11d._1_1_ = uVar4;
  FUN_0800b3c0(ppbVar18);
  pbVar24 = (byte *)(-(uint)(uStack_11d._2_1_ != '\0') & (int)&uStack_11d + 1U);
  bVar1 = param_1[0x44];
  iVar19 = *param_2;
  if (bVar1 == 1) {
    iVar7 = FUN_0800c1f0(param_1,param_3);
    iVar19 = iVar19 + (iVar7 / 2) * -0x1000;
  }
  else if (bVar1 == 2) {
    iVar7 = FUN_0800c1f0(param_1,param_3);
    iVar19 = iVar19 + iVar7 * -0x1000;
  }
  else if (bVar1 != 0) {
    FUN_0800d874();
  }
  pbVar16 = *(byte **)(param_1 + 0x28);
  pbVar9 = (byte *)param_2[1];
  pbVar13 = *(byte **)(param_1 + 0x30);
  pbVar20 = *(byte **)(param_1 + 0x2c);
  bVar1 = *pbVar24;
  pbVar17 = (byte *)*param_3;
  iVar7 = param_3[1] - (int)pbVar17;
  if ((byte *)(uint)param_7 == (byte *)0x0) {
    pbVar6 = (byte *)(iVar19 + 0x10000);
    pbVar5 = (byte *)0x0;
    if (param_6 == 8) {
      if (pbVar16 == pbVar20) {
        if (param_5 != (byte *)0x8) {
          local_d4 = param_8;
          ppbVar22 = &local_d8;
          *pbVar24 = 0xff;
          local_c4 = (byte *)0x2;
          local_d8 = param_1;
          local_d0 = pbVar6;
          local_cc = pbVar9;
          local_c8 = pbVar5;
          local_c0 = pbVar13;
          abStack_bc[0] = bVar1;
          if (0 < iVar7) {
            local_110 = 0;
            do {
              iVar19 = local_110;
              bStack_11f = pbVar17[local_110];
              uVar23 = (uint)bStack_11f;
              if (uVar23 == 0x20) {
                if ((int)local_c4 < 2) {
                  thunk_FUN_08016998(local_c8 + (int)local_c4 * 0x40,0x40,0);
                  local_c4 = local_c4 + 1;
                }
                iVar15 = 0x10000;
LAB_0800d376:
                local_d0 = local_d0 + (int)local_c0 * 0x1000 + iVar15;
                local_110 = iVar19 + 1;
              }
              else {
                if (uVar23 == 9) {
                  if ((int)local_c4 < 2) {
                    thunk_FUN_08016998(local_c8 + (int)local_c4 * 0x40,(2 - (int)local_c4) * 0x40,0)
                    ;
                    local_c4 = (byte *)0x2;
                  }
                  iVar15 = 0x40000;
                  goto LAB_0800d376;
                }
                if (uVar23 < 0x21) goto code_r0x0800d854;
                if (uVar23 < 0x7f) {
                  local_110 = local_110 + 1;
                  iVar19 = uVar23 - 0x21;
                }
                else {
                  iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_110);
                }
                if (local_c4 == (byte *)0x2) {
                  local_c8 = (byte *)FUN_0800c608(local_d8,abStack_bc,&local_d0,local_d4);
                  local_c4 = (byte *)0x0;
                }
                local_10c = (undefined1  [4])iVar19;
                if (((local_d8[0xb] & 7) != 0) && (*(ushort *)(local_d8 + 8) != 1)) {
LAB_0800d664:
                    /* WARNING: Subroutine does not return */
                  FUN_0800bf0c(DAT_0800d8c8,DAT_0800d8c4,DAT_0800d8c0,0xc0);
                }
                uVar8 = DAT_0800d580;
                uVar12 = DAT_0800d584;
                uVar14 = DAT_0800d57c;
                if ((int)(uint)*(ushort *)(local_d8 + 8) <= iVar19) {
LAB_0800d53e:
                    /* WARNING: Subroutine does not return */
                  FUN_0800bf54(uVar8,uVar12,uVar14,0xc2);
                }
                local_70 = (byte *)(uint)local_d8[10];
                iVar19 = *(int *)local_d8 + (int)local_70 * iVar19 * 0x20;
                if ((local_70 != (byte *)0x0) && (iVar19 == 0)) {
LAB_0800d7ca:
                    /* WARNING: Subroutine does not return */
                  FUN_08005670(DAT_0800d8c8,DAT_0800d8d8,DAT_0800d8d4,0x1d5);
                }
                thunk_FUN_0801695c(local_c8 + (int)local_c4 * 0x40,iVar19,0x40);
                local_d0 = local_d0 + (int)local_c0 * 0x1000 + 0x10000;
                local_c4 = local_c4 + 1;
              }
            } while (local_110 < iVar7);
            if ((int)local_c4 < 2) {
              ppbVar18 = (byte **)0x2;
              thunk_FUN_08016998(local_c8 + (int)local_c4 * 0x40,(2 - (int)local_c4) * 0x40,0);
              local_c4 = (byte *)0x2;
            }
          }
          FUN_0800b3c0(abStack_bc);
          FUN_0800c9c2();
          FUN_0800c428(DAT_0800d558,DAT_0800d570,DAT_0800d56c,0x19a);
LAB_0800d30c:
          iVar19 = FUN_0800c0f8(param_4,pbVar17,local_100);
LAB_0800d15e:
          if (ppbVar18[6] == (byte *)0x2) {
            pbVar24 = (byte *)FUN_0800c470(*ppbVar18,&pbStack_54,&pbStack_68,ppbVar18[1]);
            ppbVar18[4] = pbVar24;
            ppbVar18[6] = (byte *)0x0;
          }
          else {
            pbVar24 = ppbVar18[4];
          }
          pbVar9 = *ppbVar18;
          local_fc = iVar19;
          if (((pbVar9[0xb] & 7) == 0) || (*(ushort *)(pbVar9 + 8) == 1)) {
            if (iVar19 < (int)(uint)*(ushort *)(pbVar9 + 8)) {
              local_b8 = (byte *)(uint)pbVar9[10];
              iVar19 = *(int *)pbVar9 + (int)local_b8 * iVar19 * 0x20;
              if ((iVar19 != 0) || (local_b8 == (byte *)0x0)) {
                pbVar9 = ppbVar18[6];
                thunk_FUN_0801695c(pbVar24 + (int)pbVar9 * 0x40,iVar19,0x40);
                thunk_FUN_0801695c(pbVar24 + (int)pbVar9 * 0x40 + 0x80,iVar19 + 0x40,0x40);
                ppbVar18[2] = pbStack_68 + (int)ppbVar18[5] * 0x1000 + 0x10000;
                ppbVar18[6] = ppbVar18[6] + 1;
                do {
                  if (iVar7 <= (int)local_100) {
                    pbVar24 = ppbVar18[6];
                    if ((int)pbVar24 < 2) {
                      iVar19 = (2 - (int)pbVar24) * 0x40;
                      pbVar24 = pbStack_60 + (int)pbVar24 * 0x40;
                      thunk_FUN_08016998(pbVar24,iVar19,0);
                      thunk_FUN_08016998(pbVar24 + 0x80,iVar19,0);
                      ppbVar18[6] = (byte *)0x2;
                    }
                    goto LAB_0800d1d8;
                  }
LAB_0800d13a:
                  auVar3 = local_100;
                  uVar23 = (uint)pbVar17[(int)local_100];
                  *(byte *)ppbVar22 = pbVar17[(int)local_100];
                  if (uVar23 == 0x20) {
                    if ((int)ppbVar18[6] < 2) {
                      pbVar24 = pbStack_60 + (int)ppbVar18[6] * 0x40;
                      thunk_FUN_08016998(pbVar24,0x40,0);
                      thunk_FUN_08016998(pbVar24 + 0x80,0x40,0);
                      ppbVar18[6] = ppbVar18[6] + 1;
                    }
                    iVar19 = 0x10000;
                  }
                  else {
                    if (uVar23 != 9) goto LAB_0800d14c;
                    pbVar24 = ppbVar18[6];
                    if ((int)pbVar24 < 2) {
                      pbVar9 = pbStack_60 + (int)pbVar24 * 0x40;
                      iVar19 = (2 - (int)pbVar24) * 0x40;
                      thunk_FUN_08016998(pbVar9,iVar19,0);
                      thunk_FUN_08016998(pbVar9 + 0x80,iVar19,0);
                      ppbVar18[6] = (byte *)0x2;
                    }
                    iVar19 = 0x40000;
                  }
                  local_100 = (undefined1  [4])((int)auVar3 + 1);
                  ppbVar18[2] = pbStack_68 + (int)ppbVar18[5] * 0x1000 + iVar19;
                } while( true );
              }
              goto LAB_0800d7ca;
            }
            goto LAB_0800d3cc;
          }
          goto LAB_0800d664;
        }
        local_f4 = param_8;
        *pbVar24 = 0xff;
        local_e4 = (byte *)0x4;
        pbVar24 = param_1;
        local_f8 = param_1;
        local_f0 = pbVar6;
        local_ec = pbVar9;
        local_e8 = pbVar5;
        local_e0 = pbVar13;
        abStack_dc[0] = bVar1;
        if (iVar7 < 1) goto LAB_0800d64c;
        pbVar24 = &bStack_120;
        local_118 = 0;
        do {
          iVar19 = local_118;
          uVar23 = (uint)pbVar17[local_118];
          *pbVar24 = pbVar17[local_118];
          if (uVar23 == 0x20) {
            if ((int)local_e4 < 4) {
              thunk_FUN_08016998(local_e8 + (int)local_e4 * 0x20,0x20,0);
              local_e4 = local_e4 + 1;
            }
            iVar15 = 0x8000;
LAB_0800d682:
            local_f0 = local_f0 + (int)local_e0 * 0x1000 + iVar15;
            local_118 = iVar19 + 1;
            goto LAB_0800d62e;
          }
          if (uVar23 == 9) {
            if ((int)local_e4 < 4) {
              thunk_FUN_08016998(local_e8 + (int)local_e4 * 0x20,(4 - (int)local_e4) * 0x20,0);
              local_e4 = (byte *)0x4;
            }
            iVar15 = 0x20000;
            goto LAB_0800d682;
          }
          if (uVar23 < 0x21) {
code_r0x0800d854:
                    /* WARNING: Subroutine does not return */
            FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
          }
          if (0x7e < uVar23) goto LAB_0800d656;
          local_118 = iVar19 + 1;
          iVar19 = uVar23 - 0x21;
          while( true ) {
            if (local_e4 == (byte *)0x4) {
              local_e8 = (byte *)FUN_0800c608(local_f8,abStack_dc,&local_f0,local_f4);
              local_e4 = (byte *)0x0;
            }
            local_114 = iVar19;
            if (((local_f8[0xb] & 7) != 0) && (*(ushort *)(local_f8 + 8) != 1)) goto LAB_0800d664;
            uVar8 = DAT_0800d8d0;
            uVar12 = DAT_0800d8c4;
            uVar14 = DAT_0800d8c0;
            if ((int)(uint)*(ushort *)(local_f8 + 8) <= iVar19) goto LAB_0800d53e;
            local_70 = (byte *)(uint)local_f8[10];
            iVar19 = *(int *)local_f8 + (int)local_70 * iVar19 * 0x20;
            if ((iVar19 == 0) && (local_70 != (byte *)0x0)) goto LAB_0800d7ca;
            thunk_FUN_0801695c(local_e8 + (int)local_e4 * 0x20,iVar19,0x20);
            local_f0 = local_f0 + (int)local_e0 * 0x1000 + 0x8000;
            local_e4 = local_e4 + 1;
LAB_0800d62e:
            if (local_118 < iVar7) break;
            if ((int)local_e4 < 4) {
              thunk_FUN_08016998(local_e8 + (int)local_e4 * 0x20,(4 - (int)local_e4) * 0x20,0);
              local_e4 = (byte *)0x4;
            }
LAB_0800d64c:
            FUN_0800b3c0(abStack_dc);
            FUN_0800c9c2();
LAB_0800d656:
            iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_118);
          }
        } while( true );
      }
      pbStack_68 = param_8;
      pbStack_54 = (byte *)0x20;
      local_50 = (byte *)CONCAT31(local_50._1_3_,bVar1);
      *pbVar24 = 0xff;
      pbVar24 = (byte *)0x0;
      local_b8 = pbVar5;
      local_70 = param_1;
      pbStack_6c = pbVar16;
      pbStack_64 = pbVar6;
      pbStack_60 = pbVar9;
      pbStack_5c = pbVar5;
      pbStack_58 = pbVar13;
      if (0 < iVar7) {
        uVar23 = (uint)*pbVar17;
        local_d8 = (byte *)CONCAT31(local_d8._1_3_,*pbVar17);
        if (uVar23 == 0x20) goto LAB_0800cea2;
        do {
          if (uVar23 == 9) {
            iVar19 = (int)(char)*pbStack_6c << 2;
            goto LAB_0800ceaa;
          }
          if (uVar23 < 0x21) {
            FUN_0800d834();
          }
          if (uVar23 < 0x7f) {
            local_b8 = pbVar24 + 1;
            iVar19 = uVar23 - 0x21;
          }
          else {
            iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_b8);
          }
          pbVar24 = local_b8;
          iVar15 = (int)(char)pbStack_6c[iVar19 + 1];
          if (iVar15 == 0) {
            pbStack_64 = pbStack_64 + (int)pbStack_58 * 0x1000;
            pbStack_54 = pbStack_58 + (int)pbStack_54;
          }
          else {
            pbVar9 = pbStack_58 + iVar15;
            if ((int)(pbVar9 + (int)pbStack_54) < 0x21) {
              iVar19 = *(int *)local_70 + iVar19 * 0x20;
              pbVar13 = pbStack_5c + ((int)(pbStack_54 + ((int)pbStack_54 >> 0x1f & 7)) >> 3) * 0x20
              ;
              if (((uint)pbStack_54 & 7) == 0) goto LAB_0800cf0c;
              thunk_FUN_08016980(iVar15,iVar19,(uint)pbStack_54 & 7,pbVar13);
            }
            else {
              pbVar13 = (byte *)FUN_0800c608(local_70,&local_50,&pbStack_64,pbStack_68);
              pbStack_5c = pbVar13;
              thunk_FUN_08016998(pbVar13,0x80,0);
              pbStack_54 = (byte *)0x0;
              iVar19 = *(int *)local_70 + iVar19 * 0x20;
LAB_0800cf0c:
              thunk_FUN_0801695c(pbVar13,iVar19,0x20);
            }
            pbStack_64 = pbStack_64 + (int)pbVar9 * 0x1000;
            pbStack_54 = pbVar9 + (int)pbStack_54;
          }
          while( true ) {
            if (iVar7 <= (int)pbVar24) goto LAB_0800cb3a;
            uVar23 = (uint)pbVar17[(int)pbVar24];
            local_d8 = (byte *)CONCAT31(local_d8._1_3_,pbVar17[(int)pbVar24]);
            if (uVar23 != 0x20) break;
LAB_0800cea2:
            iVar19 = (int)(char)*pbStack_6c;
LAB_0800ceaa:
            pbStack_54 = pbStack_54 + (int)(pbStack_58 + iVar19);
            pbStack_64 = pbStack_64 + (int)(pbStack_58 + iVar19) * 0x1000;
            pbVar24 = pbVar24 + 1;
            local_b8 = pbVar24;
          }
        } while( true );
      }
    }
    else {
      if (pbVar16 == pbVar20) {
        if (param_5 == (byte *)0x8) {
          pbStack_b4 = param_8;
          *pbVar24 = 0xff;
          iStack_a0 = 4;
          local_b8 = param_1;
          pbStack_b0 = pbVar6;
          pbStack_ac = pbVar9;
          pbStack_a8 = pbVar5;
          pbStack_a4 = pbVar13;
          abStack_9c[0] = bVar1;
          if (iVar7 < 1) goto LAB_0800d4e2;
          pbVar24 = &bStack_11e;
          local_108 = 0;
          do {
            iVar19 = local_108;
            uVar23 = (uint)pbVar17[local_108];
            *pbVar24 = pbVar17[local_108];
            if (uVar23 == 0x20) {
              if (iStack_a0 < 4) {
                pbVar9 = pbStack_a8 + iStack_a0 * 0x20;
                thunk_FUN_08016998(pbVar9,0x20,0);
                thunk_FUN_08016998(pbVar9 + 0x80,0x20,0);
                iStack_a0 = iStack_a0 + 1;
              }
              iVar15 = 0x8000;
            }
            else {
              if (uVar23 != 9) {
                if (0x20 < uVar23) {
                  if (0x7e < uVar23) goto LAB_0800d4ec;
                  local_108 = iVar19 + 1;
                  iVar19 = uVar23 - 0x21;
                  goto LAB_0800d440;
                }
                    /* WARNING: Subroutine does not return */
                FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
              }
              if (iStack_a0 < 4) {
                pbVar9 = pbStack_a8 + iStack_a0 * 0x20;
                iVar15 = (4 - iStack_a0) * 0x20;
                thunk_FUN_08016998(pbVar9,iVar15,0);
                thunk_FUN_08016998(pbVar9 + 0x80,iVar15,0);
                iStack_a0 = 4;
              }
              iVar15 = 0x20000;
            }
            pbStack_b0 = pbStack_b0 + (int)pbStack_a4 * 0x1000 + iVar15;
            local_108 = iVar19 + 1;
            while (iVar7 <= local_108) {
              if (iStack_a0 < 4) {
                pbVar24 = (byte *)0x4;
                iVar19 = (4 - iStack_a0) * 0x20;
                pbVar9 = pbStack_a8 + iStack_a0 * 0x20;
                thunk_FUN_08016998(pbVar9,iVar19,0);
                thunk_FUN_08016998(pbVar9 + 0x80,iVar19,0);
                iStack_a0 = 4;
              }
LAB_0800d4e2:
              FUN_0800b3c0(abStack_9c);
              FUN_0800c9c2();
LAB_0800d4ec:
              iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_108);
LAB_0800d440:
              if (iStack_a0 == 4) {
                pbStack_a8 = (byte *)FUN_0800c470(local_b8,abStack_9c,&pbStack_b0,pbStack_b4);
                iStack_a0 = 0;
              }
              local_104 = iVar19;
              if (((local_b8[0xb] & 7) != 0) && (*(ushort *)(local_b8 + 8) != 1)) goto LAB_0800d664;
              uVar8 = DAT_0800d8d0;
              uVar12 = DAT_0800d8c4;
              uVar14 = DAT_0800d8c0;
              if ((int)(uint)*(ushort *)(local_b8 + 8) <= iVar19) goto LAB_0800d53e;
              local_70 = (byte *)(uint)local_b8[10];
              iVar19 = *(int *)local_b8 + (int)local_70 * iVar19 * 0x20;
              if ((iVar19 == 0) && (local_70 != (byte *)0x0)) goto LAB_0800d7ca;
              pbVar9 = pbStack_a8 + iStack_a0 * 0x20;
              thunk_FUN_0801695c(pbVar9,iVar19,0x20);
              thunk_FUN_0801695c(pbVar9 + 0x80,iVar19 + 0x20,0x20);
              pbStack_b0 = pbStack_b0 + (int)pbStack_a4 * 0x1000 + 0x8000;
              iStack_a0 = iStack_a0 + 1;
            }
          } while( true );
        }
        local_70 = param_1;
        pbStack_6c = param_8;
        pbStack_68 = pbVar6;
        pbStack_64 = pbVar9;
        pbStack_60 = (byte *)(uint)param_7;
        pbStack_54 = (byte *)CONCAT31(pbStack_54._1_3_,bVar1);
        pbStack_5c = pbVar13;
        *pbVar24 = 0xff;
        pbStack_58 = (byte *)0x2;
        if (0 < iVar7) {
          ppbVar22 = (byte **)&uStack_11d;
          local_100 = (undefined1  [4])0x0;
          goto LAB_0800d13a;
        }
LAB_0800d1d8:
        FUN_0800b3c0(&pbStack_54);
        FUN_0800c9c2();
code_r0x0800d1e2:
                    /* WARNING: Subroutine does not return */
        FUN_0800136c(DAT_0800d558,DAT_0800d554,DAT_0800d550,0x1ca);
      }
      if (param_5 == (byte *)0x8) {
        pbStack_68 = param_8;
        pbStack_54 = (byte *)0x20;
        local_50 = (byte *)CONCAT31(local_50._1_3_,bVar1);
        *pbVar24 = 0xff;
        pbVar24 = (byte *)0x0;
        local_b8 = pbVar5;
        local_70 = param_1;
        pbStack_6c = pbVar16;
        pbStack_64 = pbVar6;
        pbStack_60 = pbVar9;
        pbStack_5c = pbVar5;
        pbStack_58 = pbVar13;
        if (0 < iVar7) {
          uVar23 = (uint)*pbVar17;
          local_d8 = (byte *)CONCAT31(local_d8._1_3_,*pbVar17);
          if (uVar23 == 0x20) goto LAB_0800cc88;
          do {
            if (uVar23 == 9) {
              iVar19 = (int)(char)*pbStack_6c << 2;
              goto LAB_0800cc90;
            }
            if (uVar23 < 0x21) {
              FUN_0800d834();
            }
            if (uVar23 < 0x7f) {
              local_b8 = pbVar24 + 1;
              iVar19 = uVar23 - 0x21;
            }
            else {
              iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_b8);
            }
            pbVar9 = pbStack_5c;
            pbVar24 = local_b8;
            iVar15 = (int)(char)pbStack_6c[iVar19 + 1];
            if (iVar15 == 0) {
              pbStack_64 = pbStack_64 + (int)pbStack_58 * 0x1000;
              pbStack_54 = pbStack_58 + (int)pbStack_54;
            }
            else {
              pbVar13 = pbStack_58 + iVar15;
              if ((int)(pbVar13 + (int)pbStack_54) < 0x21) {
                local_12c = *(int *)local_70;
                iVar11 = local_12c + iVar19 * 0x40;
                pbVar16 = pbStack_5c +
                          ((int)(pbStack_54 + ((int)pbStack_54 >> 0x1f & 7)) >> 3) * 0x20;
                if (((uint)pbStack_54 & 7) == 0) goto LAB_0800cdd6;
                thunk_FUN_08016980(iVar15,iVar11,(uint)pbStack_54 & 7);
              }
              else {
                pbVar16 = (byte *)FUN_0800c470(local_70,&local_50,&pbStack_64,pbStack_68);
                pbStack_5c = pbVar16;
                thunk_FUN_08016998(pbVar16,0x100,0);
                pbStack_54 = (byte *)0x0;
                local_12c = *(int *)local_70;
                iVar11 = local_12c + iVar19 * 0x40;
                pbVar9 = pbVar16;
LAB_0800cdd6:
                thunk_FUN_0801695c(pbVar16,iVar11,0x20);
              }
              pbVar16 = pbStack_54 + 0x20;
              local_12c = local_12c + (iVar19 * 0x10 + 8) * 4;
              if (((uint)pbVar16 & 7) == 0) {
                thunk_FUN_0801695c(pbVar9 + ((int)(pbVar16 + ((int)pbVar16 >> 0x1f & 7)) >> 3) *
                                            0x20,local_12c,0x20);
              }
              else {
                thunk_FUN_08016980(iVar15,local_12c,(uint)pbVar16 & 7);
              }
              pbStack_64 = pbStack_64 + (int)pbVar13 * 0x1000;
              pbStack_54 = pbStack_54 + (int)pbVar13;
            }
            while( true ) {
              if (iVar7 <= (int)pbVar24) goto LAB_0800cb3a;
              uVar23 = (uint)pbVar17[(int)pbVar24];
              local_d8 = (byte *)CONCAT31(local_d8._1_3_,pbVar17[(int)pbVar24]);
              if (uVar23 != 0x20) break;
LAB_0800cc88:
              iVar19 = (int)(char)*pbStack_6c;
LAB_0800cc90:
              pbStack_54 = pbStack_54 + (int)(pbStack_58 + iVar19);
              pbStack_64 = pbStack_64 + (int)(pbStack_58 + iVar19) * 0x1000;
              pbVar24 = pbVar24 + 1;
              local_b8 = pbVar24;
            }
          } while( true );
        }
      }
      else {
        pbStack_68 = param_8;
        pbStack_54 = (byte *)0x20;
        local_50 = (byte *)CONCAT31(local_50._1_3_,bVar1);
        *pbVar24 = 0xff;
        pbVar24 = (byte *)0x0;
        local_b8 = pbVar5;
        local_70 = param_1;
        pbStack_6c = pbVar16;
        pbStack_64 = pbVar6;
        pbStack_60 = pbVar9;
        pbStack_5c = pbVar5;
        pbStack_58 = pbVar13;
        if (0 < iVar7) {
          do {
            uVar23 = (uint)pbVar17[(int)pbVar24];
            local_d8 = (byte *)CONCAT31(local_d8._1_3_,pbVar17[(int)pbVar24]);
            if (uVar23 == 0x20) {
              iVar19 = (int)(char)*pbStack_6c;
LAB_0800ccb0:
              pbStack_54 = pbStack_54 + (int)(pbStack_58 + iVar19);
              pbStack_64 = pbStack_64 + (int)(pbStack_58 + iVar19) * 0x1000;
              pbVar24 = pbVar24 + 1;
              local_b8 = pbVar24;
            }
            else {
              if (uVar23 == 9) {
                iVar19 = (int)(char)*pbStack_6c << 2;
                goto LAB_0800ccb0;
              }
              if (uVar23 < 0x21) {
                uVar23 = FUN_0800d834();
              }
              if (uVar23 < 0x7f) {
                local_b8 = pbVar24 + 1;
                iVar19 = uVar23 - 0x21;
              }
              else {
                iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_b8);
              }
              pbVar9 = pbStack_5c;
              pbVar24 = local_b8;
              iVar15 = (int)(char)pbStack_6c[iVar19 + 1];
              if (iVar15 == 0) {
                pbStack_64 = pbStack_64 + (int)pbStack_58 * 0x1000;
                pbStack_54 = pbStack_58 + (int)pbStack_54;
              }
              else {
                pbVar13 = pbStack_58 + iVar15;
                iVar11 = iVar19 * 0x80 + 0x40;
                iVar19 = iVar19 * 0x80;
                if ((int)(pbVar13 + (int)pbStack_54) < 0x21) {
                  iVar21 = *(int *)local_70;
                  pbVar16 = pbStack_5c +
                            ((int)(pbStack_54 + ((int)pbStack_54 >> 0x1f & 7)) >> 3) * 0x20;
                  uVar23 = (uint)pbStack_54 & 7;
                  if (8 < iVar15) {
                    iVar10 = iVar21 + iVar19;
                    if (uVar23 == 0) goto LAB_0800cd4a;
                    thunk_FUN_08016980(iVar15,iVar10);
                    goto LAB_0800cd52;
                  }
LAB_0800caf0:
                  iVar10 = iVar21 + iVar19;
                  if (uVar23 == 0) goto LAB_0800ccfa;
                  thunk_FUN_08016980(iVar15,iVar10);
                }
                else {
                  pbVar16 = (byte *)FUN_0800c470(local_70,&local_50,&pbStack_64,pbStack_68);
                  pbStack_5c = pbVar16;
                  thunk_FUN_08016998(pbVar16,0x100,0);
                  pbStack_54 = (byte *)0x0;
                  iVar21 = *(int *)local_70;
                  iVar10 = iVar21 + iVar19;
                  pbVar9 = pbVar16;
                  if (8 < iVar15) {
LAB_0800cd4a:
                    thunk_FUN_0801695c(pbVar16,iVar10,0x20);
LAB_0800cd52:
                    pbVar16 = pbStack_54 + 0x20;
                    iVar10 = iVar21 + iVar11;
                    if (((uint)pbVar16 & 7) == 0) {
                      thunk_FUN_0801695c(pbVar9 + ((int)(pbVar16 + ((int)pbVar16 >> 0x1f & 7)) >> 3)
                                                  * 0x20,iVar10,0x20);
                    }
                    else {
                      thunk_FUN_08016980(iVar15,iVar10,(uint)pbVar16 & 7);
                    }
                    iVar21 = iVar21 + 0x20;
                    iVar15 = iVar15 + -8;
                    pbVar16 = pbVar9 + 0x20 +
                              ((int)(pbStack_54 + ((int)pbStack_54 >> 0x1f & 7)) >> 3) * 0x20;
                    uVar23 = (uint)pbStack_54 & 7;
                    pbVar9 = pbVar9 + 0x20;
                    goto LAB_0800caf0;
                  }
LAB_0800ccfa:
                  thunk_FUN_0801695c(pbVar16,iVar10,0x20);
                }
                iVar21 = iVar21 + iVar11;
                pbVar16 = pbStack_54 + 0x20;
                if (((uint)pbVar16 & 7) == 0) {
                  thunk_FUN_0801695c(pbVar9 + ((int)(pbVar16 + ((int)pbVar16 >> 0x1f & 7)) >> 3) *
                                              0x20,iVar21,0x20);
                }
                else {
                  thunk_FUN_08016980(iVar15,iVar21,(uint)pbVar16 & 7);
                }
                pbStack_64 = pbStack_64 + (int)pbVar13 * 0x1000;
                pbStack_54 = pbStack_54 + (int)pbVar13;
              }
            }
          } while ((int)pbVar24 < iVar7);
        }
      }
    }
LAB_0800cb3a:
    FUN_0800b3c0(&local_50);
  }
  else {
    pbVar5 = (byte *)(((int)param_5 / 2) * 0x1000 + iVar19);
    if (pbVar16 == pbVar20) {
      local_f4 = param_8;
      local_e8 = param_5;
      local_e0 = (byte *)CONCAT31(local_e0._1_3_,bVar1);
      *pbVar24 = 0xff;
      local_110 = 0;
      local_f8 = param_1;
      local_f0 = pbVar5;
      local_ec = pbVar9;
      local_e4 = pbVar13;
      if (0 < iVar7) {
        do {
          uVar23 = (uint)pbVar17[local_110];
          local_118 = CONCAT31(local_118._1_3_,pbVar17[local_110]);
          if (uVar23 == 0x20) {
            iVar19 = (int)local_e8 << 0xc;
LAB_0800d0c6:
            local_f0 = local_f0 + (int)local_e4 * 0x1000 + iVar19;
            local_110 = local_110 + 1;
          }
          else {
            if (uVar23 == 9) {
              iVar19 = (int)local_e8 << 0xe;
              goto LAB_0800d0c6;
            }
            iVar19 = local_110;
            if (uVar23 < 0x21) {
              FUN_0800d888();
            }
            if (uVar23 < 0x7f) {
              local_110 = iVar19 + 1;
              iVar19 = uVar23 - 0x21;
            }
            else {
              iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_110);
            }
            pbVar24 = local_f8;
            auVar3 = local_10c;
            if (*(int *)(local_f4 + 4) == *(int *)(local_f4 + 8)) {
              FUN_0800c428(DAT_0800d558,DAT_0800d570,DAT_0800d56c,0x138);
LAB_0800d3cc:
                    /* WARNING: Subroutine does not return */
              FUN_0800bf54(DAT_0800d580,DAT_0800d584,DAT_0800d57c,0xc2);
            }
            local_10c._0_2_ = local_10c._0_2_ & 0xff00;
            local_10c[3] = auVar3[3];
            local_10c[2] = 0;
            FUN_0800f2c0(ppbVar18,local_f8,iVar19);
            uVar2 = local_70._0_2_;
            bVar25 = local_10c[2] == '\0';
            if (bVar25) {
              local_70._0_2_ = 0xffff;
              local_10c[2] = 1;
              local_10c._0_2_ = uVar2;
              uVar2 = local_70._0_2_;
            }
            else {
              uVar2 = local_10c._0_2_;
              local_10c._0_2_ = local_70._0_2_;
            }
            local_70 = (byte *)CONCAT22(local_70._2_2_,uVar2);
            FUN_0800e4a0(ppbVar18);
            if (local_10c[2] == '\0') goto code_r0x0800d1e2;
            local_70 = (byte *)CONCAT22(local_70._2_2_,local_10c._0_2_);
            local_10c._0_2_ = 0xffff;
            FUN_08009ccc(&local_d8,&local_e0);
            FUN_080100c0(&local_b8,pbVar24 + 0x18,ppbVar18,&local_d8);
            FUN_0800b3c0(&local_d8);
            FUN_0800e4a0(ppbVar18);
            thunk_FUN_080169e0(auStack_98,&local_f0,8);
            FUN_0800bcb8(local_f8,&local_b8);
            pbVar24 = local_f4;
            FUN_08010d18(&local_108,&local_b8);
            iVar19 = *(int *)(pbVar24 + 4);
            if (iVar19 == *(int *)(pbVar24 + 8)) {
                    /* WARNING: Subroutine does not return */
              FUN_08000358(DAT_0800d558,DAT_0800d564,DAT_0800d560,0x15a);
            }
            *(int *)(iVar19 * 4 + *(int *)pbVar24) = local_108;
            local_108 = 0;
            *(int *)(pbVar24 + 4) = iVar19 + 1;
            FUN_08010ea8(&local_108);
            local_f0 = local_f0 + (int)local_e4 * 0x1000 + (int)local_e8 * 0x1000;
            if (cStack_7b != '\0') {
              FUN_08006c70(&uStack_7c);
            }
            if (cStack_7d != '\0') {
              FUN_0800b894(&uStack_7e);
            }
            if (cStack_7f != '\0') {
              FUN_0800b3c0(&uStack_80);
            }
            if (cStack_82 != '\0') {
              FUN_0800e4a0(auStack_84);
            }
            if (local_10c[2] != '\0') {
              FUN_0800e4a0(local_10c);
            }
          }
        } while (local_110 < iVar7);
      }
      FUN_0800b3c0(&local_e0);
    }
    else {
      local_d0 = param_8;
      local_c0 = (byte *)CONCAT31(local_c0._1_3_,bVar1);
      *pbVar24 = 0xff;
      local_104 = 0;
      local_d8 = param_1;
      local_d4 = pbVar16;
      local_cc = pbVar5;
      local_c8 = pbVar9;
      local_c4 = pbVar13;
      if (0 < iVar7) {
        do {
          uVar23 = (uint)pbVar17[local_104];
          local_114 = CONCAT31(local_114._1_3_,pbVar17[local_104]);
          if (uVar23 == 0x20) {
            iVar19 = (int)(char)*local_d4 << 0xc;
LAB_0800ca06:
            local_cc = local_cc + (int)local_c4 * 0x1000 + iVar19;
            local_104 = local_104 + 1;
          }
          else {
            if (uVar23 == 9) {
              iVar19 = (int)(char)*local_d4 << 0xe;
              goto LAB_0800ca06;
            }
            iVar19 = local_104;
            if (uVar23 < 0x21) {
              FUN_0800d854();
            }
            if (uVar23 < 0x7f) {
              local_104 = iVar19 + 1;
              iVar19 = uVar23 - 0x21;
            }
            else {
              iVar19 = FUN_0800c0f8(param_4,pbVar17,&local_104);
            }
            bVar1 = local_d4[iVar19 + 1];
            if ((char)bVar1 == 0) {
              local_cc = local_cc + (int)local_c4 * 0x1000;
            }
            else {
              if (*(int *)(local_d0 + 4) == *(int *)(local_d0 + 8)) {
                FUN_0800d2fa();
              }
              pbVar24 = local_d8;
              auVar3 = local_100;
              local_100._0_2_ = local_100._0_2_ & 0xff00;
              local_100[3] = auVar3[3];
              local_100[2] = 0;
              FUN_0800f2c0(ppbVar18,local_d8);
              uVar2 = local_70._0_2_;
              bVar25 = local_100[2] == '\0';
              if (bVar25) {
                local_70._0_2_ = 0xffff;
                local_100[2] = 1;
                local_100._0_2_ = uVar2;
                uVar2 = local_70._0_2_;
              }
              else {
                uVar2 = local_100._0_2_;
                local_100._0_2_ = local_70._0_2_;
              }
              local_70 = (byte *)CONCAT22(local_70._2_2_,uVar2);
              FUN_0800e4a0(ppbVar18);
              if (local_100[2] == '\0') {
                FUN_0800d1e2();
              }
              local_b8 = (byte *)CONCAT22(local_b8._2_2_,local_100._0_2_);
              local_100._0_2_ = 0xffff;
              FUN_08009ccc(&local_f8,&local_c0);
              FUN_080100c0(ppbVar18,pbVar24 + 0x18,&local_b8,&local_f8);
              FUN_0800b3c0(&local_f8);
              FUN_0800e4a0(&local_b8);
              local_50 = local_cc;
              pbStack_4c = local_c8;
              FUN_0800bcb8(local_d8,ppbVar18,&local_c4,auStack_48);
              pbVar24 = local_d0;
              FUN_08010d18(&local_fc,ppbVar18);
              iVar19 = *(int *)(pbVar24 + 4);
              if (iVar19 == *(int *)(pbVar24 + 8)) {
                FUN_0800d218();
              }
              *(int *)(iVar19 * 4 + *(int *)pbVar24) = local_fc;
              local_fc = 0;
              *(int *)(pbVar24 + 4) = iVar19 + 1;
              FUN_08010ea8(&local_fc);
              local_cc = local_cc + (int)local_c4 * 0x1000 + (char)bVar1 * 0x1000;
              if (cStack_33 != '\0') {
                FUN_08006c70(&uStack_34);
              }
              if (cStack_35 != '\0') {
                FUN_0800b894(&uStack_36);
              }
              if (cStack_37 != '\0') {
                FUN_0800b3c0(&uStack_38);
              }
              if (cStack_3a != '\0') {
                FUN_0800e4a0(auStack_3c);
              }
              if (local_100[2] != '\0') {
                FUN_0800e4a0(local_100);
              }
            }
          }
        } while (local_104 < iVar7);
      }
      FUN_0800b3c0(&local_c0);
    }
  }
  if (uStack_11d._2_1_ != '\0') {
    FUN_0800b3c0((int)&uStack_11d + 1);
  }
                    /* WARNING: Could not recover jumptable at 0x0800c9dc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
LAB_0800d14c:
  if (uVar23 < 0x21) {
                    /* WARNING: Subroutine does not return */
    FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
  }
  if (0x7e < uVar23) goto LAB_0800d30c;
  local_100 = (undefined1  [4])((int)auVar3 + 1);
  iVar19 = uVar23 - 0x21;
  goto LAB_0800d15e;
}


// Function: FUN_0800c9c2

void FUN_0800c9c2(void)

{
  undefined4 in_stack_00000034;
  code *UNRECOVERED_JUMPTABLE;
  
  if (in_stack_00000034._1_1_ != '\0') {
    FUN_0800b3c0(&stack0x00000034);
  }
                    /* WARNING: Could not recover jumptable at 0x0800c9dc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800d1e2

void FUN_0800d1e2(void)

{
  undefined4 uStack00000000;
  
  uStack00000000 = DAT_0800d54c;
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_0800d558,DAT_0800d554,DAT_0800d550,0x1ca);
}


// Function: FUN_0800d218

void FUN_0800d218(void)

{
  undefined4 uStack00000000;
  
  uStack00000000 = DAT_0800d55c;
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800d558,DAT_0800d564,DAT_0800d560,0x15a);
}


// Function: FUN_0800d2fa

void FUN_0800d2fa(void)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int *unaff_r4;
  byte *unaff_r6;
  uint uVar4;
  int unaff_r10;
  int unaff_r11;
  undefined4 uStack00000000;
  undefined4 in_stack_00000020;
  int in_stack_00000050;
  int in_stack_000000e8;
  int in_stack_000000f0;
  
  uStack00000000 = DAT_0800d568;
  FUN_0800c428(DAT_0800d558,DAT_0800d570,DAT_0800d56c,0x19a);
LAB_0800d30c:
  iVar1 = FUN_0800c0f8(in_stack_00000020);
LAB_0800d15e:
  if (unaff_r4[6] == 2) {
    iVar2 = FUN_0800c470(*unaff_r4,&stack0x000000fc,&stack0x000000e8,unaff_r4[1]);
    unaff_r4[4] = iVar2;
    unaff_r4[6] = 0;
  }
  else {
    iVar2 = unaff_r4[4];
  }
  piVar3 = (int *)*unaff_r4;
  if (((*(byte *)((int)piVar3 + 0xb) & 7) != 0) && (*(ushort *)(piVar3 + 2) != 1)) {
    uStack00000000 = DAT_0800d8bc;
                    /* WARNING: Subroutine does not return */
    FUN_0800bf0c(DAT_0800d8c8,DAT_0800d8c4,DAT_0800d8c0,0xc0);
  }
  if ((int)(uint)*(ushort *)(piVar3 + 2) <= iVar1) {
    uStack00000000 = DAT_0800d578;
                    /* WARNING: Subroutine does not return */
    FUN_0800bf54(DAT_0800d580,DAT_0800d584,DAT_0800d57c,0xc2);
  }
  iVar1 = *piVar3 + (uint)*(byte *)((int)piVar3 + 10) * iVar1 * 0x20;
  if ((iVar1 == 0) && (*(byte *)((int)piVar3 + 10) != 0)) {
    uStack00000000 = DAT_0800d8dc;
                    /* WARNING: Subroutine does not return */
    FUN_08005670(DAT_0800d8c8,DAT_0800d8d8,DAT_0800d8d4,0x1d5);
  }
  iVar2 = iVar2 + unaff_r4[6] * 0x40;
  thunk_FUN_0801695c(iVar2,iVar1,0x40);
  thunk_FUN_0801695c(iVar2 + 0x80,iVar1 + 0x40,0x40);
  unaff_r4[2] = in_stack_000000e8 + 0x10000 + unaff_r4[5] * 0x1000;
  unaff_r4[6] = unaff_r4[6] + 1;
  do {
    if (unaff_r11 <= in_stack_00000050) {
      iVar1 = unaff_r4[6];
      if (iVar1 < 2) {
        iVar2 = (2 - iVar1) * 0x40;
        iVar1 = in_stack_000000f0 + iVar1 * 0x40;
        thunk_FUN_08016998(iVar1,iVar2,0);
        thunk_FUN_08016998(iVar1 + 0x80,iVar2,0);
        unaff_r4[6] = 2;
      }
      FUN_0800b3c0(&stack0x000000fc);
      FUN_0800c9c2();
      uStack00000000 = DAT_0800d54c;
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_0800d558,DAT_0800d554,DAT_0800d550,0x1ca);
    }
    uVar4 = (uint)*(byte *)(unaff_r10 + in_stack_00000050);
    *unaff_r6 = *(byte *)(unaff_r10 + in_stack_00000050);
    if (uVar4 == 0x20) {
      if (unaff_r4[6] < 2) {
        iVar1 = in_stack_000000f0 + unaff_r4[6] * 0x40;
        thunk_FUN_08016998(iVar1,0x40,0);
        thunk_FUN_08016998(iVar1 + 0x80,0x40,0);
        unaff_r4[6] = unaff_r4[6] + 1;
      }
      iVar1 = 0x10000;
    }
    else {
      if (uVar4 != 9) break;
      iVar1 = unaff_r4[6];
      if (iVar1 < 2) {
        iVar2 = in_stack_000000f0 + iVar1 * 0x40;
        iVar1 = (2 - iVar1) * 0x40;
        thunk_FUN_08016998(iVar2,iVar1,0);
        thunk_FUN_08016998(iVar2 + 0x80,iVar1,0);
        unaff_r4[6] = 2;
      }
      iVar1 = 0x40000;
    }
    in_stack_00000050 = in_stack_00000050 + 1;
    unaff_r4[2] = in_stack_000000e8 + iVar1 + unaff_r4[5] * 0x1000;
  } while( true );
  if (uVar4 < 0x21) {
    uStack00000000 = DAT_0800d8e8;
                    /* WARNING: Subroutine does not return */
    FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
  }
  if (0x7e < uVar4) goto LAB_0800d30c;
  in_stack_00000050 = in_stack_00000050 + 1;
  iVar1 = uVar4 - 0x21;
  goto LAB_0800d15e;
}


// Function: FUN_0800d834

void FUN_0800d834(void)

{
  undefined4 uStack00000000;
  undefined4 uStack00000008;
  undefined4 uStack0000000c;
  undefined4 uStack00000010;
  undefined4 in_stack_0000001c;
  
  uStack00000010 = DAT_0800d8e0;
  uStack0000000c = in_stack_0000001c;
  uStack00000008 = DAT_0800d8e4;
  uStack00000000 = DAT_0800d8e8;
                    /* WARNING: Subroutine does not return */
  FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
}


// Function: FUN_0800d854

void FUN_0800d854(void)

{
  undefined4 uStack00000000;
  undefined4 uStack00000008;
  undefined4 uStack0000000c;
  undefined4 uStack00000010;
  undefined4 in_stack_0000001c;
  
  uStack00000010 = DAT_0800d8e0;
  uStack0000000c = in_stack_0000001c;
  uStack00000008 = DAT_0800d8e4;
  uStack00000000 = DAT_0800d8e8;
                    /* WARNING: Subroutine does not return */
  FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
}


// Function: FUN_0800d874

void FUN_0800d874(void)

{
  undefined4 in_r3;
  undefined4 uStack00000000;
  undefined4 uStack000000e0;
  
  uStack00000000 = DAT_0800d8f8;
  uStack000000e0 = in_r3;
                    /* WARNING: Subroutine does not return */
  FUN_08001d84(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8fc,DAT_0800d900);
}


// Function: FUN_0800d888

void FUN_0800d888(void)

{
  undefined4 uStack00000000;
  undefined1 *puStack00000004;
  undefined4 uStack00000008;
  undefined4 uStack0000000c;
  undefined4 uStack00000010;
  undefined4 in_stack_0000001c;
  
  uStack00000010 = DAT_0800d8e0;
  uStack0000000c = in_stack_0000001c;
  uStack00000008 = DAT_0800d8e4;
  puStack00000004 = &stack0x00000038;
  uStack00000000 = DAT_0800d8e8;
                    /* WARNING: Subroutine does not return */
  FUN_0800c184(DAT_0800d8c8,DAT_0800d8f0,DAT_0800d8ec,DAT_0800d8f4);
}


// Function: FUN_0800d904

undefined4
FUN_0800d904(int param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5
            )

{
  char cVar1;
  undefined4 in_lr;
  undefined4 local_10;
  undefined4 local_c;
  
  cVar1 = *(char *)(param_1 + 0x48);
  if (cVar1 == '\0') {
    cVar1 = *(char *)(param_1 + 0x4b);
  }
  local_10 = param_2;
  local_c = param_3;
  FUN_0800c7a0(param_1,&local_10,param_4,param_1 + 0x1c,(int)*(char *)(param_1 + 0x49),
               (int)*(char *)(param_1 + 0x4a),cVar1,param_5);
  return in_lr;
}


// Function: FUN_0800d944

ushort FUN_0800d944(short *param_1)

{
  return *(ushort *)(*param_1 * 0x10 + DAT_0800d958 + 4) & 0xfff;
}


// Function: FUN_0800d95c

uint FUN_0800d95c(short *param_1)

{
  return (uint)(*(int *)(*param_1 * 0x10 + DAT_0800d970 + 4) << 8) >> 0x14;
}


// Function: FUN_0800d974

undefined4 FUN_0800d974(void)

{
  byte bVar1;
  ushort uVar2;
  int iVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  int iVar12;
  int iVar13;
  undefined4 uVar14;
  undefined4 in_lr;
  undefined1 auStack_13c [8];
  undefined1 *local_134;
  undefined4 local_130;
  undefined4 local_12c;
  undefined1 local_128 [260];
  
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  iVar3 = DAT_0800db28;
  iVar12 = *(int *)(DAT_0800db28 + 0x920);
  FUN_08010ec8(auStack_13c,DAT_0800db2c);
  FUN_08010f74(auStack_13c,0x80 - iVar12);
  FUN_0801135c(&local_134);
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_0801127c(auStack_13c,0x5b);
  FUN_0801135c(&local_134);
  uVar11 = DAT_0800db4c;
  uVar10 = DAT_0800db48;
  uVar9 = DAT_0800db44;
  uVar8 = DAT_0800db40;
  uVar7 = DAT_0800db3c;
  uVar6 = DAT_0800db38;
  uVar5 = DAT_0800db34;
  uVar4 = DAT_0800db30;
  uVar2 = *(ushort *)(iVar3 + 2);
  while (uVar2 != 0x81) {
    local_128[0] = 0;
    local_130 = 0;
    local_12c = 0xff;
    local_134 = local_128;
    FUN_08010ec0(auStack_13c,&local_134);
    iVar12 = (uint)uVar2 * 0x10;
    bVar1 = *(byte *)(iVar3 + iVar12 + 0xf);
    uVar14 = uVar9;
    if (((bVar1 & 3) != 0) && (uVar14 = uVar10, (bVar1 & 3) != 1)) {
      uVar14 = uVar11;
    }
    iVar12 = iVar12 + iVar3;
    uVar2 = *(ushort *)(iVar12 + 0xc);
    iVar13 = *(int *)(iVar12 + 0xc);
    FUN_08010ec8(auStack_13c,uVar4);
    FUN_08010ec8(auStack_13c,uVar14);
    FUN_08010ec8(auStack_13c,uVar5);
    FUN_08011190(auStack_13c,*(undefined4 *)(iVar12 + 4));
    FUN_08010ec8(auStack_13c,uVar6);
    FUN_080110e0(auStack_13c,uVar2 & 0xfff);
    FUN_08010ec8(auStack_13c,uVar7);
    FUN_080110e0(auStack_13c,(uint)(iVar13 << 8) >> 0x14);
    FUN_08010ec8(auStack_13c,uVar8);
    FUN_080110e0(auStack_13c,*(undefined4 *)(iVar12 + 8));
    FUN_0801135c(&local_134);
    uVar2 = *(ushort *)(iVar12 + 2);
  }
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_0801127c(auStack_13c,0x5d);
  FUN_0801135c(&local_134);
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_08010ec8(auStack_13c,DAT_0800db50);
  FUN_08010f74(auStack_13c,*(undefined2 *)(iVar3 + DAT_0800db54));
  FUN_0801135c(&local_134);
  local_128[0] = 0;
  local_130 = 0;
  local_12c = 0xff;
  local_134 = local_128;
  FUN_08010ec0(auStack_13c,&local_134);
  FUN_08010ec8(auStack_13c,DAT_0800db58);
  FUN_08010f74(auStack_13c,*(undefined2 *)(iVar3 + DAT_0800db5c));
  FUN_0801135c(&local_134);
  return in_lr;
}


// Function: FUN_0800db60

undefined4 FUN_0800db60(int param_1)

{
  int iVar1;
  undefined4 *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  ushort *puVar7;
  ushort *puVar8;
  undefined4 uVar9;
  undefined4 in_lr;
  
  puVar2 = DAT_0800dc1c;
  iVar1 = DAT_0800dc10;
  uVar5 = *(uint *)(DAT_0800dc10 + DAT_0800dc14);
  if (uVar5 != 0) {
    puVar7 = *(ushort **)(DAT_0800dc10 + DAT_0800dc18);
    puVar8 = puVar7 + uVar5;
    if (param_1 == 0) {
      if ((uVar5 & 0x7fffffff) != 0) {
        do {
          iVar3 = iVar1 + (uint)*puVar7 * 0x10;
          thunk_FUN_0801695c((((uint)*(ushort *)(iVar3 + 0xc) << 0x14) >> 0xf) + DAT_0800dc20,
                             *(undefined4 *)(iVar3 + 4),
                             ((uint)(*(int *)(iVar3 + 0xc) << 8) >> 0x14) << 5);
          puVar7 = puVar7 + 1;
          *(byte *)(iVar3 + 0xf) = *(byte *)(iVar3 + 0xf) & 0xef;
        } while (puVar8 != puVar7);
        *(undefined4 *)(iVar1 + DAT_0800dc14) = 0;
        return in_lr;
      }
    }
    else {
      for (; puVar7 != puVar8; puVar7 = puVar7 + 1) {
        iVar6 = iVar1 + (uint)*puVar7 * 0x10;
        iVar4 = *(int *)(iVar6 + 0xc);
        iVar3 = (((uint)*(ushort *)(iVar6 + 0xc) << 0x14) >> 0xf) + DAT_0800dc20;
        uVar9 = *(undefined4 *)(iVar6 + 4);
        puVar2[2] = 0;
        *puVar2 = uVar9;
        puVar2[1] = iVar3;
        puVar2[2] = ((uint)(iVar4 << 8) >> 0x14) << 3 | 0x84000000;
        *(byte *)(iVar6 + 0xf) = *(byte *)(iVar6 + 0xf) & 0xef;
      }
    }
    *(undefined4 *)(iVar1 + DAT_0800dc14) = 0;
  }
  return in_lr;
}


// Function: FUN_0800dc24

void FUN_0800dc24(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800dc70;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800dc70);
  iVar1 = (int)&uStack_4 + DAT_0800dc70;
  *(undefined4 *)(&stack0x00000004 + DAT_0800dc70) = DAT_0800dc74;
  (&stack0x00000008)[DAT_0800dc70] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800dc70) = &stack0x00000008 + DAT_0800dc70;
  *(undefined4 *)(&stack0x00000000 + DAT_0800dc70) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800dc70,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined1 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800dc78

void FUN_0800dc78(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800dcd4;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800dcd4);
  iVar1 = (int)&uStack_4 + DAT_0800dcd4;
  *(undefined4 *)(&stack0x00000004 + DAT_0800dcd4) = DAT_0800dcd8;
  (&stack0x00000008)[DAT_0800dcd4] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800dcd4) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800dcd4) = &stack0x00000008 + DAT_0800dcd4;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800dcd4,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08011190(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08011190(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800dcdc

void FUN_0800dcdc(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800dd38;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800dd38);
  iVar1 = (int)&uStack_4 + DAT_0800dd38;
  *(undefined4 *)(&stack0x00000004 + DAT_0800dd38) = DAT_0800dd3c;
  (&stack0x00000008)[DAT_0800dd38] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800dd38) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800dd38) = &stack0x00000008 + DAT_0800dd38;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800dd38,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_080110e0(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800dd40

undefined4 FUN_0800dd40(undefined4 param_1,uint param_2,int param_3,int param_4)

{
  undefined4 in_lr;
  uint local_c [2];
  undefined4 uStack_4;
  
  uStack_4 = in_lr;
  if (param_2 == 2) {
    FUN_0800ddc8(param_1,(param_3 + DAT_0800dda8) * 0x20,param_3 + DAT_0800dda8,DAT_0800ddb0);
  }
  else if (param_2 < 3) {
    if (param_2 == 0) {
      thunk_FUN_0801695c((param_3 + DAT_0800dda8) * 0x20,param_1,param_4 << 5);
    }
    else {
      FUN_0800ddc8(param_1,(param_3 + DAT_0800dda8) * 0x20,param_3 + DAT_0800dda8,DAT_0800ddac);
    }
  }
  else {
    if (param_2 != 3) {
      local_c[0] = param_2;
                    /* WARNING: Subroutine does not return */
      FUN_08002cd0(DAT_0800ddc0,DAT_0800ddbc,DAT_0800ddb8,DAT_0800ddc4,DAT_0800ddb4,local_c);
    }
    FUN_080165a4(param_1,(param_3 + DAT_0800dda8) * 0x20);
  }
  return uStack_4;
}


// Function: FUN_0800ddc8

void FUN_0800ddc8(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x0800ddc8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0800ddcc

undefined4 FUN_0800ddcc(void)

{
  int iVar1;
  int iVar2;
  undefined4 in_r3;
  ushort *puVar3;
  ushort *puVar4;
  undefined4 in_lr;
  
  iVar1 = DAT_0800de20;
  if (*(int *)(DAT_0800de20 + DAT_0800de24) != 0) {
    puVar3 = *(ushort **)(DAT_0800de20 + DAT_0800de24 + -4);
    puVar4 = puVar3 + *(int *)(DAT_0800de20 + DAT_0800de24);
    for (; puVar4 != puVar3; puVar3 = puVar3 + 1) {
      iVar2 = iVar1 + (uint)*puVar3 * 0x10;
      FUN_0800dd40(*(undefined4 *)(iVar2 + 4),((uint)*(byte *)(iVar2 + 0xf) << 0x1c) >> 0x1e,
                   *(ushort *)(iVar2 + 0xc) & 0xfff,(uint)(*(int *)(iVar2 + 0xc) << 8) >> 0x14,in_r3
                  );
      *(byte *)(iVar2 + 0xf) = *(byte *)(iVar2 + 0xf) & 0xef;
    }
    *(undefined4 *)(iVar1 + DAT_0800de24) = 0;
  }
  return in_lr;
}


// Function: FUN_0800de28

void FUN_0800de28(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800de9c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800de9c);
  iVar1 = (int)&uStack_4 + DAT_0800de9c;
  *(undefined4 *)(&stack0x00000004 + DAT_0800de9c) = DAT_0800dea0;
  (&stack0x00000008)[DAT_0800de9c] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800de9c) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800de9c) = &stack0x00000008 + DAT_0800de9c;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800de9c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000224 + iVar2));
  FUN_08011190(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000228 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000022c + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000230 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000234 + iVar2));
  FUN_08011024(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000238 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800dea4

void FUN_0800dea4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0800df00;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0800df00);
  iVar1 = (int)&uStack_4 + DAT_0800df00;
  *(undefined4 *)(&stack0x00000004 + DAT_0800df00) = DAT_0800df04;
  (&stack0x00000008)[DAT_0800df00] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_0800df00) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0800df00) = &stack0x00000008 + DAT_0800df00;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0800df00,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000228 + iVar2));
  FUN_08011024(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_0800df08

undefined4 FUN_0800df08(void)

{
  ushort uVar1;
  short sVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  undefined4 uVar5;
  uint uVar6;
  undefined4 uVar7;
  undefined4 *puVar8;
  undefined4 *puVar9;
  int iVar10;
  undefined4 uVar11;
  undefined4 in_lr;
  
  puVar3 = DAT_0800e024;
  thunk_FUN_080168dc(DAT_0800e024,0,DAT_0800e028);
  *puVar3 = 0x82;
  uVar5 = DAT_0800e02c;
  puVar8 = (undefined4 *)(puVar3 + 0x10);
  puVar9 = (undefined4 *)(puVar3 + 0x820);
  do {
    *puVar8 = uVar5;
    puVar8 = puVar8 + 4;
  } while (puVar8 != puVar9);
  iVar10 = 0x80;
  do {
    *(short *)puVar9 = (short)iVar10;
    iVar10 = iVar10 + -1;
    puVar9 = (undefined4 *)((int)puVar9 + 2);
  } while (iVar10 != 0);
  *(undefined2 *)(puVar3 + 2) = 0x81;
  *(undefined1 **)(puVar3 + DAT_0800e034) = puVar3 + DAT_0800e030;
  puVar4 = puVar3 + DAT_0800e038;
  *(undefined1 **)(puVar3 + DAT_0800e03c) = puVar4;
  iVar10 = DAT_0800e040;
  *(undefined4 *)(puVar3 + DAT_0800e040) = 0xff;
  *(undefined4 *)(puVar3 + iVar10 + 4) = 0x100;
  *(undefined4 *)(puVar3 + DAT_0800e044) = 0;
  *(undefined4 *)(puVar3 + DAT_0800e048) = 0;
  *(undefined2 *)(puVar3 + 0x810) = 0;
  thunk_FUN_080168dc(puVar4,0);
  *(undefined1 **)(puVar3 + DAT_0800e050) = puVar3 + DAT_0800e04c;
  *(undefined4 *)(puVar3 + DAT_0800e054) = 0x80;
  *(undefined1 **)(puVar3 + DAT_0800e05c) = puVar3 + DAT_0800e058;
  *(undefined4 *)(puVar3 + DAT_0800e060) = 0;
  iVar10 = DAT_0800e064;
  *(undefined4 *)(puVar3 + DAT_0800e064) = 0x80;
  *(undefined1 **)(puVar3 + DAT_0800e068) = puVar3 + iVar10 + 0x110;
  *(undefined4 *)(puVar3 + DAT_0800e06c) = 0;
  *(undefined4 *)(puVar3 + DAT_0800e070) = 0x80;
  *(undefined1 **)(puVar3 + DAT_0800e074 + -0xc) = puVar3 + DAT_0800e074;
  *(undefined4 *)(puVar3 + DAT_0800e078) = 0;
  *(undefined4 *)(puVar3 + DAT_0800e07c) = 0x80;
  uVar5 = *DAT_0800e080;
  uVar7 = DAT_0800e080[1];
  uVar11 = DAT_0800e080[2];
  uVar6 = DAT_0800e080[3];
  *(undefined4 *)(puVar3 + 0x920) = 0x7f;
  sVar2 = *(short *)(puVar3 + DAT_0800e084);
  uVar6 = uVar6 & DAT_0800e088;
  iVar10 = sVar2 * 0x10;
  puVar8 = (undefined4 *)(puVar3 + iVar10);
  *puVar8 = uVar5;
  puVar8[1] = uVar7;
  puVar8[2] = uVar11;
  puVar8[3] = uVar6 | 0x400000;
  uVar1 = *(ushort *)(puVar3 + 0x810);
  *(short *)(puVar3 + (uint)uVar1 * 0x10 + 2) = sVar2;
  *(ushort *)(puVar3 + iVar10) = uVar1;
  *(short *)(puVar3 + 0x810) = sVar2;
  *(undefined2 *)(puVar3 + iVar10 + 2) = 0x81;
  iVar10 = DAT_0800e04c;
  *(undefined2 *)(puVar3 + DAT_0800e04c) = *(undefined2 *)(puVar3 + 2);
  *(undefined4 *)(puVar3 + iVar10 + -8) = 1;
  *(undefined2 *)(puVar3 + DAT_0800e08c) = 0x400;
  return in_lr;
}


// Function: FUN_0800e090

undefined4 FUN_0800e090(undefined2 param_1,int param_2)

{
  byte bVar1;
  int *piVar2;
  int iVar3;
  undefined4 in_lr;
  
  bVar1 = *(byte *)(param_2 + 0xf);
  *(byte *)(param_2 + 0xf) = bVar1 | 0x10;
  if (((uint)bVar1 << 0x1c) >> 0x1e == 0) {
    iVar3 = DAT_0800e0dc[1];
    piVar2 = DAT_0800e0dc;
    if (iVar3 == DAT_0800e0dc[2]) {
LAB_0800e0c8:
                    /* WARNING: Subroutine does not return */
      FUN_08000358(DAT_0800e0f0,DAT_0800e0ec,DAT_0800e0e8,0x15a,DAT_0800e0e4);
    }
  }
  else {
    iVar3 = DAT_0800e0e0[1];
    piVar2 = DAT_0800e0e0;
    if (iVar3 == DAT_0800e0e0[2]) goto LAB_0800e0c8;
  }
  *(undefined2 *)(iVar3 * 2 + *piVar2) = param_1;
  piVar2[1] = iVar3 + 1;
  return in_lr;
}


// Function: FUN_0800e0f4

undefined4 FUN_0800e0f4(uint param_1)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  ushort *puVar6;
  int iVar7;
  ushort *puVar8;
  ushort *puVar9;
  undefined4 in_lr;
  
  iVar3 = DAT_0800e1b4;
  puVar6 = *(ushort **)(DAT_0800e1b4 + DAT_0800e1b0);
  iVar7 = *(int *)(DAT_0800e1b4 + 0x1240);
  iVar4 = iVar7 * 2 >> 1;
  puVar8 = puVar6;
  while (iVar5 = iVar4, 0 < iVar4) {
    while( true ) {
      iVar4 = iVar5 >> 1;
      if ((uint)(*(int *)(DAT_0800e1b4 + param_1 * 0x10 + 0xc) << 8) >> 0x14 <
          (uint)(*(int *)(DAT_0800e1b4 + (uint)puVar8[iVar4] * 0x10 + 0xc) << 8) >> 0x14) break;
      iVar5 = (iVar5 - iVar4) + -1;
      puVar8 = puVar8 + iVar4 + 1;
      if (iVar5 < 1) goto LAB_0800e144;
    }
  }
LAB_0800e144:
  puVar9 = puVar6 + iVar7;
  if ((puVar9 < puVar8) || (puVar8 < puVar6)) {
    FUN_08001b90(DAT_0800e1c8,DAT_0800e1c4,DAT_0800e1c0,0x19d,DAT_0800e1bc);
  }
  else if (iVar7 != *(int *)(DAT_0800e1b4 + DAT_0800e1b8)) {
    *puVar9 = (ushort)param_1;
    *(int *)(iVar3 + 0x1240) = iVar7 + 1;
    uVar2 = param_1 & 0xffff;
    for (; puVar9 != puVar8; puVar8 = puVar8 + 1) {
      uVar1 = *puVar8;
      *puVar8 = (ushort)uVar2;
      *puVar9 = uVar1;
      uVar2 = (uint)uVar1;
    }
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800e1d0,DAT_0800e1c4,DAT_0800e1c0,0x19e,DAT_0800e1cc);
}


// Function: FUN_0800e1d4

/* WARNING: Possible PIC construction at 0x0800e3bc: Changing call to branch */

undefined4 FUN_0800e1d4(uint param_1)

{
  undefined2 uVar1;
  undefined2 uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  short sVar7;
  undefined2 *puVar8;
  undefined2 *puVar9;
  ushort *puVar10;
  int iVar11;
  ushort *puVar12;
  uint uVar13;
  int iVar14;
  undefined2 *puVar15;
  undefined4 *puVar16;
  int iVar17;
  undefined4 unaff_r10;
  undefined4 unaff_r11;
  undefined4 *puVar18;
  undefined4 in_lr;
  undefined4 uVar19;
  undefined8 uVar20;
  undefined4 local_28 [3];
  
  iVar14 = iRam0800e298;
  puVar10 = *(ushort **)(iRam0800e298 + iRam0800e294);
  iVar11 = *(int *)(iRam0800e298 + 0x1240);
  iVar3 = iVar11 * 2 >> 1;
  puVar12 = puVar10;
  while (iVar4 = iVar3, 0 < iVar3) {
    while (iVar3 = iVar4 >> 1,
          (uint)(*(int *)(iRam0800e298 + (uint)puVar12[iVar3] * 0x10 + 0xc) << 8) >> 0x14 <
          (uint)(*(int *)(iRam0800e298 + param_1 * 0x10 + 0xc) << 8) >> 0x14) {
      iVar4 = (iVar4 - iVar3) + -1;
      puVar12 = puVar12 + iVar3 + 1;
      if (iVar4 < 1) goto LAB_0800e22a;
    }
  }
LAB_0800e22a:
  for (; *puVar12 != param_1; puVar12 = puVar12 + 1) {
  }
  if (iVar11 != 0) {
    if ((puVar10 <= puVar12) && (puVar12 < puVar10 + iVar11)) {
      *(int *)(iRam0800e298 + 0x1240) = iVar11 + -1;
      if (puVar12 != puVar10 + iVar11 + -1) {
        thunk_FUN_080169b0(puVar12,puVar12 + 1,(int)(puVar10 + iVar11 + -1) - (int)puVar12);
      }
      return in_lr;
    }
    local_28[0] = uRam0800e29c;
    FUN_08001b90(uRam0800e2a8,uRam0800e2a4,uRam0800e2a0,uRam0800e2ac);
  }
  local_28[0] = uRam0800e2b0;
  uVar19 = 0x800e293;
  uVar20 = FUN_0800b7dc(uRam0800e2b4,uRam0800e2a4,uRam0800e2a0,uRam0800e2b8);
  iVar3 = (int)((ulonglong)uVar20 >> 0x20);
  uVar5 = (int)uVar20 * 0x100;
  iVar4 = 0x98;
  iVar17 = 0x9800;
  uVar13 = uVar5 + iVar14;
  puVar18 = local_28;
  do {
    *(undefined4 *)((int)puVar18 + -4) = uVar19;
    *(int *)((int)puVar18 + -8) = iVar17;
    *(int *)((int)puVar18 + -0xc) = iVar4;
    *(uint *)((int)puVar18 + -0x10) = uVar13;
    uVar13 = *(byte *)(iVar3 + 0xf) & 0xffffffef;
    *(char *)(iVar3 + 0xf) = (char)uVar13;
    puVar16 = puRam0800e344;
    if ((uVar13 << 0x1c) >> 0x1e == 0) {
      puVar16 = puRam0800e340;
    }
    iVar14 = puVar16[1];
    puVar10 = (ushort *)*puVar16;
    puVar12 = puVar10;
    while( true ) {
      if (puVar12 == puVar10 + iVar14) goto LAB_0800e314;
      if (*puVar12 == uVar5) break;
      puVar12 = puVar12 + 1;
    }
    if (iVar14 != 0) {
      if ((puVar12 < puVar10 + iVar14) && (puVar10 <= puVar12)) {
        puVar16[1] = iVar14 + -1;
        if (puVar12 != puVar10 + iVar14 + -1) {
          thunk_FUN_080169b0(puVar12,puVar12 + 1,(int)(puVar10 + iVar14 + -1) - (int)puVar12);
        }
LAB_0800e314:
        return *(undefined4 *)((int)puVar18 + -4);
      }
      *(undefined4 *)((int)puVar18 + -0x18) = uRam0800e348;
      FUN_08001b90(uRam0800e354,uRam0800e350,iRam0800e34c,uRam0800e358);
    }
    *(undefined4 *)((int)puVar18 + -0x18) = uRam0800e35c;
    uVar19 = 0x800e341;
    iVar3 = iRam0800e34c;
    iVar4 = iRam0800e364;
    iVar17 = FUN_0800b7dc(uRam0800e360,uRam0800e350);
    *(short *)(iVar4 + iVar3) = (short)iVar17;
    puVar10[iVar14] = (ushort)puVar10;
    iVar4 = DAT_0800e474;
    uVar5 = iVar17 * 0x10000;
    sVar7 = 0;
    *(undefined4 *)((int)puVar18 + -0x1c) = uVar19;
    *(int *)((int)puVar18 + -0x20) = (int)puVar16 << 8;
    *(undefined4 *)((int)puVar18 + -0x24) = 0x9800;
    *(undefined4 *)((int)puVar18 + -0x28) = 0x98;
    *(undefined4 **)((int)puVar18 + -0x2c) = puVar16 + iVar17 * 0x4000;
    *(undefined4 *)((int)puVar18 + -0x30) = unaff_r11;
    *(undefined4 *)((int)puVar18 + -0x34) = unaff_r10;
    *(int *)((int)puVar18 + -0x38) = iVar11 * 2;
    *(int *)((int)puVar18 + -0x3c) = iVar11;
    iVar17 = iVar17 * 0x100000;
    iVar3 = DAT_0800e474 + iVar17;
    iVar14 = *(int *)(iVar3 + 8) + -1;
    *(int *)(iVar3 + 8) = iVar14;
    if (iVar14 != 0) goto LAB_0800e388;
    uVar13 = *(byte *)(iVar3 + 0xf) & 0xfffffffc | 2;
    iVar6 = uVar13 << 0x1b;
    *(byte *)(iVar3 + 0xf) = (byte)uVar13 & 0xdf | (char)(iVar6 >> 0x1f) * -0x20;
    iVar14 = DAT_0800e47c;
    if (-1 < iVar6) {
      puVar8 = *(undefined2 **)(iVar4 + DAT_0800e478);
      iVar11 = *(int *)(iVar4 + DAT_0800e47c);
      iVar3 = iVar11 * 2 >> 1;
      puVar15 = puVar8;
      while (iVar6 = iVar3, 0 < iVar3) {
        while (iVar3 = iVar6 >> 1,
              (uint)(*(int *)(iVar4 + (uint)(ushort)puVar15[iVar3] * 0x10 + 0xc) << 8) >> 0x14 <=
              (uint)(*(int *)(iVar4 + iVar17 + 0xc) << 8) >> 0x14) {
          iVar6 = (iVar6 - iVar3) + -1;
          puVar15 = puVar15 + iVar3 + 1;
          if (iVar6 < 1) goto LAB_0800e406;
        }
      }
LAB_0800e406:
      puVar9 = puVar8 + iVar11;
      if ((puVar9 < puVar15) || (puVar15 < puVar8)) {
        *(undefined4 *)((int)puVar18 + -0x48) = DAT_0800e488;
        FUN_08001b90(DAT_0800e494,DAT_0800e490,DAT_0800e48c,0x19d);
      }
      else if (iVar11 != *(int *)(iVar4 + DAT_0800e480)) {
        *puVar9 = 0;
        *(int *)(iVar4 + iVar14) = iVar11 + 1;
        uVar2 = 0;
        iVar3 = DAT_0800e484;
        for (; DAT_0800e484 = iVar3, puVar9 != puVar15; puVar15 = puVar15 + 1) {
          uVar1 = *puVar15;
          *puVar15 = uVar2;
          *puVar9 = uVar1;
          uVar2 = uVar1;
          iVar3 = DAT_0800e484;
        }
        sVar7 = *(short *)(iVar4 + iVar3);
        *(ushort *)(iVar4 + iVar3) =
             sVar7 + ((ushort)((uint)*(undefined4 *)(iVar4 + iVar17 + 0xc) >> 8) >> 4);
LAB_0800e388:
                    /* WARNING: Could not recover jumptable at 0x0800e398. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        uVar19 = (**(code **)((int)puVar18 + -0x1c))(*(code **)((int)puVar18 + -0x1c),iVar3,sVar7);
        return uVar19;
      }
      *(undefined4 *)((int)puVar18 + -0x48) = DAT_0800e498;
                    /* WARNING: Subroutine does not return */
      FUN_08000358(DAT_0800e49c,DAT_0800e490,DAT_0800e48c,0x19e);
    }
    uVar19 = 0x800e3c1;
    uVar13 = uVar5;
    puVar18 = (undefined4 *)((int)puVar18 + -0x48);
  } while( true );
}


// Function: FUN_0800e2bc

undefined4 FUN_0800e2bc(uint param_1,int param_2)

{
  undefined2 uVar1;
  undefined2 uVar2;
  int iVar3;
  undefined4 uVar4;
  int iVar5;
  int iVar6;
  undefined2 *puVar7;
  undefined2 *puVar8;
  uint uVar9;
  int iVar10;
  ushort *puVar11;
  int iVar12;
  undefined2 *puVar13;
  ushort *puVar14;
  undefined4 *puVar15;
  int iVar16;
  undefined4 in_lr;
  code *UNRECOVERED_JUMPTABLE;
  
  uVar9 = *(byte *)(param_2 + 0xf) & 0xffffffef;
  *(char *)(param_2 + 0xf) = (char)uVar9;
  puVar15 = puRam0800e344;
  if ((uVar9 << 0x1c) >> 0x1e == 0) {
    puVar15 = puRam0800e340;
  }
  iVar10 = puVar15[1];
  puVar14 = (ushort *)*puVar15;
  puVar11 = puVar14;
  while( true ) {
    if (puVar11 == puVar14 + iVar10) {
      return in_lr;
    }
    if (*puVar11 == param_1) break;
    puVar11 = puVar11 + 1;
  }
  if (iVar10 != 0) {
    if ((puVar11 < puVar14 + iVar10) && (puVar14 <= puVar11)) {
      puVar15[1] = iVar10 + -1;
      if (puVar11 == puVar14 + iVar10 + -1) {
        return in_lr;
      }
      thunk_FUN_080169b0(puVar11,puVar11 + 1,(int)(puVar14 + iVar10 + -1) - (int)puVar11);
      return in_lr;
    }
    FUN_08001b90(uRam0800e354,uRam0800e350,iRam0800e34c,uRam0800e358,uRam0800e348);
  }
  UNRECOVERED_JUMPTABLE = (code *)0x800e341;
  iVar6 = iRam0800e34c;
  iVar12 = iRam0800e364;
  iVar3 = FUN_0800b7dc(uRam0800e360,uRam0800e350,iRam0800e34c,iRam0800e364,uRam0800e35c);
  *(short *)(iVar12 + iVar6) = (short)iVar3;
  puVar14[iVar10] = (ushort)puVar14;
  iVar10 = DAT_0800e474;
  iVar16 = iVar3 * 0x100000;
  iVar6 = DAT_0800e474 + iVar16;
  iVar12 = *(int *)(iVar6 + 8) + -1;
  *(int *)(iVar6 + 8) = iVar12;
  if (iVar12 == 0) {
    iVar12 = (*(byte *)(iVar6 + 0xf) & 0xfffffffc | 2) << 0x1b;
    *(byte *)(iVar6 + 0xf) = *(byte *)(iVar6 + 0xf) & 0xdc | 2 | (char)(iVar12 >> 0x1f) * -0x20;
    if (iVar12 < 0) {
      FUN_0800e2bc(iVar3 * 0x10000,iVar6,0);
    }
    iVar6 = DAT_0800e47c;
    puVar7 = *(undefined2 **)(iVar10 + DAT_0800e478);
    iVar3 = *(int *)(iVar10 + DAT_0800e47c);
    iVar12 = iVar3 * 2 >> 1;
    puVar13 = puVar7;
    while (iVar5 = iVar12, 0 < iVar12) {
      while (iVar12 = iVar5 >> 1,
            (uint)(*(int *)(iVar10 + (uint)(ushort)puVar13[iVar12] * 0x10 + 0xc) << 8) >> 0x14 <=
            (uint)(*(int *)(iVar10 + iVar16 + 0xc) << 8) >> 0x14) {
        iVar5 = (iVar5 - iVar12) + -1;
        puVar13 = puVar13 + iVar12 + 1;
        if (iVar5 < 1) goto LAB_0800e406;
      }
    }
LAB_0800e406:
    puVar8 = puVar7 + iVar3;
    if ((puVar8 < puVar13) || (puVar13 < puVar7)) {
      FUN_08001b90(DAT_0800e494,DAT_0800e490,DAT_0800e48c,0x19d,DAT_0800e488);
    }
    else if (iVar3 != *(int *)(iVar10 + DAT_0800e480)) {
      *puVar8 = 0;
      *(int *)(iVar10 + iVar6) = iVar3 + 1;
      uVar2 = 0;
      for (; puVar8 != puVar13; puVar13 = puVar13 + 1) {
        uVar1 = *puVar13;
        *puVar13 = uVar2;
        *puVar8 = uVar1;
        uVar2 = uVar1;
      }
      *(ushort *)(iVar10 + DAT_0800e484) =
           *(short *)(iVar10 + DAT_0800e484) +
           ((ushort)((uint)*(undefined4 *)(iVar10 + iVar16 + 0xc) >> 8) >> 4);
      goto LAB_0800e388;
    }
                    /* WARNING: Subroutine does not return */
    FUN_08000358(DAT_0800e49c,DAT_0800e490,DAT_0800e48c,0x19e,DAT_0800e498);
  }
LAB_0800e388:
                    /* WARNING: Could not recover jumptable at 0x0800e398. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar4 = (*UNRECOVERED_JUMPTABLE)();
  return uVar4;
}


// Function: FUN_0800e368

void FUN_0800e368(uint param_1)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  ushort *puVar6;
  ushort *puVar7;
  int iVar8;
  int iVar9;
  ushort *puVar10;
  int iVar11;
  code *UNRECOVERED_JUMPTABLE;
  
  iVar3 = DAT_0800e474;
  iVar11 = param_1 * 0x10;
  iVar5 = DAT_0800e474 + iVar11;
  iVar8 = *(int *)(iVar5 + 8) + -1;
  *(int *)(iVar5 + 8) = iVar8;
  if (iVar8 != 0) {
LAB_0800e388:
                    /* WARNING: Could not recover jumptable at 0x0800e398. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)();
    return;
  }
  iVar8 = (*(byte *)(iVar5 + 0xf) & 0xfffffffc | 2) << 0x1b;
  *(byte *)(iVar5 + 0xf) = *(byte *)(iVar5 + 0xf) & 0xdc | 2 | (char)(iVar8 >> 0x1f) * -0x20;
  if (iVar8 < 0) {
    FUN_0800e2bc(param_1);
  }
  iVar5 = DAT_0800e47c;
  puVar6 = *(ushort **)(iVar3 + DAT_0800e478);
  iVar9 = *(int *)(iVar3 + DAT_0800e47c);
  iVar8 = iVar9 * 2 >> 1;
  puVar10 = puVar6;
  while (iVar4 = iVar8, 0 < iVar8) {
    while( true ) {
      iVar8 = iVar4 >> 1;
      if ((uint)(*(int *)(iVar3 + iVar11 + 0xc) << 8) >> 0x14 <
          (uint)(*(int *)(iVar3 + (uint)puVar10[iVar8] * 0x10 + 0xc) << 8) >> 0x14) break;
      iVar4 = (iVar4 - iVar8) + -1;
      puVar10 = puVar10 + iVar8 + 1;
      if (iVar4 < 1) goto LAB_0800e406;
    }
  }
LAB_0800e406:
  puVar7 = puVar6 + iVar9;
  if ((puVar7 < puVar10) || (puVar10 < puVar6)) {
    FUN_08001b90(DAT_0800e494,DAT_0800e490,DAT_0800e48c,0x19d,DAT_0800e488);
  }
  else if (iVar9 != *(int *)(iVar3 + DAT_0800e480)) {
    *puVar7 = (ushort)param_1;
    *(int *)(iVar3 + iVar5) = iVar9 + 1;
    uVar2 = param_1 & 0xffff;
    for (; puVar7 != puVar10; puVar10 = puVar10 + 1) {
      uVar1 = *puVar10;
      *puVar10 = (ushort)uVar2;
      *puVar7 = uVar1;
      uVar2 = (uint)uVar1;
    }
    *(ushort *)(iVar3 + DAT_0800e484) =
         *(short *)(iVar3 + DAT_0800e484) +
         ((ushort)((uint)*(undefined4 *)(iVar3 + iVar11 + 0xc) >> 8) >> 4);
    goto LAB_0800e388;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_0800e49c,DAT_0800e490,DAT_0800e48c,0x19e,DAT_0800e498);
}


// Function: FUN_0800e4a0

undefined8 FUN_0800e4a0(short *param_1)

{
  undefined4 in_lr;
  
  if (-1 < *param_1) {
    FUN_0800e368();
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800e4b8

undefined8 FUN_0800e4b8(uint param_1,uint param_2,uint param_3)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  ushort *puVar4;
  ushort *puVar5;
  int iVar6;
  int iVar7;
  uint *puVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  undefined4 in_lr;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c [2];
  
  iVar2 = DAT_0800e6d4;
  if (*(int *)(DAT_0800e6d4 + DAT_0800e6d8) != 0) {
    uVar13 = *(uint *)(DAT_0800e6d4 + DAT_0800e6dc);
    if (0 < (int)(uVar13 + 1)) {
      uVar10 = param_1 >> 2;
      uVar3 = 0;
      while (uVar10 = uVar10 & uVar13,
            *(char *)(*(int *)(DAT_0800e6d4 + DAT_0800e6e4) + uVar10) != '\0') {
        puVar8 = (uint *)(uVar10 * 8 + *(int *)(DAT_0800e6d4 + DAT_0800e6e0));
        if (param_1 == *puVar8) {
          if (uVar13 + 1 != uVar10) {
            uVar13 = puVar8[1];
            iVar11 = uVar13 * 0x10;
            iVar9 = DAT_0800e6d4 + iVar11;
            local_38 = param_3;
            local_34 = param_1;
            if (*(uint *)(iVar9 + 4) == param_1) {
              bVar1 = *(byte *)(iVar9 + 0xf);
              uVar3 = ((uint)bVar1 << 0x1c) >> 0x1e;
              if (param_2 != uVar3) goto LAB_0800e642;
              uVar10 = (uint)(*(int *)(iVar9 + 0xc) << 8) >> 0x14;
              if (uVar10 == param_3) {
                uVar3 = bVar1 & 3;
                if (uVar3 != 1) {
                  if (uVar3 == 2) {
                    *(undefined4 *)(iVar9 + 8) = 1;
                    *(byte *)(iVar9 + 0xf) = bVar1 & 0xfc | 1;
                    puVar4 = *(ushort **)(iVar2 + DAT_0800e6e8);
                    iVar12 = *(int *)(iVar2 + DAT_0800e6ec);
                    iVar6 = iVar12 * 2 >> 1;
                    puVar5 = puVar4;
                    while (iVar7 = iVar6, 0 < iVar6) {
                      while( true ) {
                        iVar6 = iVar7 >> 1;
                        if ((uint)(*(int *)(iVar9 + 0xc) << 8) >> 0x14 <=
                            (uint)(*(int *)(iVar2 + (uint)puVar5[iVar6] * 0x10 + 0xc) << 8) >> 0x14)
                        break;
                        iVar7 = (iVar7 - iVar6) + -1;
                        puVar5 = puVar5 + iVar6 + 1;
                        if (iVar7 < 1) goto LAB_0800e5b2;
                      }
                    }
LAB_0800e5b2:
                    for (; uVar13 != *puVar5; puVar5 = puVar5 + 1) {
                    }
                    if (iVar12 != 0) {
                      if ((puVar4 <= puVar5) && (puVar5 < puVar4 + iVar12)) {
                        *(int *)(iVar2 + DAT_0800e6ec) = iVar12 + -1;
                        if (puVar4 + iVar12 + -1 != puVar5) {
                          thunk_FUN_080169b0(puVar5,puVar5 + 1,
                                             (int)(puVar4 + iVar12 + -1) - (int)puVar5);
                        }
                        iVar11 = iVar2 + iVar11;
                        *(ushort *)(iVar2 + DAT_0800e6f0) =
                             *(short *)(iVar2 + DAT_0800e6f0) -
                             ((ushort)((uint)*(undefined4 *)(iVar11 + 0xc) >> 8) >> 4);
                        if (((int)((uint)*(byte *)(iVar11 + 0xf) << 0x1a) < 0) &&
                           (uVar3 = *(byte *)(iVar11 + 0xf) & 0xffffffdf,
                           *(char *)(iVar11 + 0xf) = (char)uVar3, -1 < (int)(uVar3 << 0x1b))) {
                          FUN_0800e090(uVar13);
                        }
                        goto LAB_0800e514;
                      }
LAB_0800e684:
                      FUN_08001b90(DAT_0800e724,DAT_0800e720,DAT_0800e71c,DAT_0800e728,DAT_0800e718)
                      ;
                    }
                    uVar3 = DAT_0800e730;
                    FUN_0800b7dc(DAT_0800e704,DAT_0800e720,DAT_0800e71c,DAT_0800e730,DAT_0800e72c);
                  }
                  if (uVar3 != 0) {
                    local_2c[0] = 3;
                    /* WARNING: Subroutine does not return */
                    FUN_08002d8c(DAT_0800e704,DAT_0800e700,DAT_0800e6fc,0x240,DAT_0800e73c,local_2c)
                    ;
                  }
                    /* WARNING: Subroutine does not return */
                  FUN_08002de0(DAT_0800e704,DAT_0800e700,DAT_0800e6fc,DAT_0800e738,DAT_0800e734);
                }
                *(int *)(iVar9 + 8) = *(int *)(iVar9 + 8) + 1;
                goto LAB_0800e514;
              }
            }
            else {
              uVar3 = DAT_0800e708;
              FUN_0800dc78(DAT_0800e704,DAT_0800e700,DAT_0800e6fc,DAT_0800e708,DAT_0800e6f8,
                           &local_34,DAT_0800e6f4,DAT_0800e6d4 + iVar11 + 4);
LAB_0800e642:
              uVar10 = DAT_0800e710;
              local_30 = param_2;
              local_2c[0] = uVar3;
              FUN_08002c30(DAT_0800e704,DAT_0800e700,DAT_0800e6fc,DAT_0800e710,DAT_0800e70c,
                           &local_30,DAT_0800e6f4,local_2c);
            }
            local_2c[0] = uVar10;
            FUN_0800dcdc(DAT_0800e704,DAT_0800e700,DAT_0800e6fc,0x224,DAT_0800e714,&local_38,
                         DAT_0800e6f4,local_2c);
            goto LAB_0800e684;
          }
          break;
        }
        uVar10 = uVar10 + 1;
        if (uVar13 == uVar3) break;
        uVar3 = uVar3 + 1;
      }
    }
  }
  uVar13 = 0xffffffff;
LAB_0800e514:
  return CONCAT44(in_lr,uVar13);
}


// Function: FUN_0800e740

void FUN_0800e740(int *param_1,int param_2)

{
  int iVar1;
  int iVar2;
  
  *(undefined1 *)param_1 = 0;
  *(undefined1 *)(param_1 + 2) = 0;
  iVar1 = DAT_0800e774 + param_2 * 0x10;
  if (*(int *)(iVar1 + 4) == 0) {
    iVar2 = (((uint)*(ushort *)(iVar1 + 0xc) << 0x14) >> 0xf) + DAT_0800e778;
    iVar1 = *(int *)(iVar1 + 0xc);
    *param_1 = iVar2;
    *(undefined1 *)(param_1 + 2) = 1;
    param_1[1] = iVar2 + ((uint)(iVar1 << 8) >> 0x14) * 0x20;
  }
  return;
}


// Function: FUN_0800e77c

undefined8 FUN_0800e77c(undefined4 param_1,short *param_2)

{
  undefined4 in_lr;
  
  FUN_0800e740(param_1,(int)*param_2);
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800e790

undefined4 FUN_0800e790(uint param_1)

{
  undefined8 uVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  uint uVar15;
  undefined4 in_lr;
  undefined8 uVar16;
  
  iVar3 = DAT_0800e964;
  iVar10 = *(int *)(DAT_0800e964 + DAT_0800e968);
  if (iVar10 != 0) {
    uVar5 = *(uint *)(DAT_0800e964 + DAT_0800e96c);
    uVar11 = uVar5 + 1;
    if (0 < (int)uVar11) {
      iVar2 = *(int *)(DAT_0800e964 + DAT_0800e970);
      uVar4 = param_1 >> 2;
      iVar12 = *(int *)(DAT_0800e964 + DAT_0800e974);
      uVar15 = 0;
      while( true ) {
        uVar4 = uVar4 & uVar5;
        uVar16 = CONCAT44(uVar4,iVar2);
        if (*(char *)(iVar12 + uVar4) == '\0') break;
        if (*(uint *)(uVar4 * 8 + iVar2) == param_1) {
          if (uVar4 == uVar11) {
            return in_lr;
          }
          *(undefined1 *)(iVar12 + uVar4) = 0;
          iVar10 = iVar10 + -1;
          *(int *)(iVar3 + DAT_0800e968) = iVar10;
          if (iVar10 == 0) {
            *(uint *)(iVar3 + 0x930) = uVar11;
            *(undefined4 *)(iVar3 + DAT_0800e978) = 0;
            return in_lr;
          }
          uVar15 = *(uint *)(iVar3 + 0x930);
          iVar13 = iVar3;
          uVar1 = CONCAT44(uVar4,iVar2);
          if (uVar4 == uVar15) goto LAB_0800e8c2;
          do {
            iVar2 = (int)((ulonglong)uVar1 >> 0x20);
            iVar3 = (int)uVar1;
            iVar14 = *(int *)(iVar13 + DAT_0800e978);
            if (iVar2 == iVar14) {
              do {
                iVar14 = iVar14 + -1;
              } while (*(char *)(iVar12 + iVar14) == '\0');
              *(int *)(iVar13 + DAT_0800e978) = iVar14;
            }
            uVar4 = iVar2 + 1U & uVar5;
            if (*(char *)(iVar12 + uVar4) == '\0') {
              return in_lr;
            }
            iVar2 = 0;
            uVar15 = uVar4;
            do {
              uVar15 = uVar15 + 1 & uVar5;
              iVar2 = iVar2 + 1;
            } while (*(char *)(iVar12 + uVar15) != '\0');
            iVar14 = 0;
LAB_0800e85c:
            puVar6 = (uint *)(iVar3 + uVar4 * 8);
            uVar15 = *puVar6;
            uVar7 = puVar6[1];
            *(undefined1 *)(iVar12 + uVar4) = 0;
            *(int *)(iVar13 + DAT_0800e968) = iVar10 + -1;
            if (iVar10 + -1 == 0) {
              *(uint *)(iVar13 + 0x930) = uVar11;
              *(undefined4 *)(iVar13 + DAT_0800e978) = 0;
            }
            else {
              uVar8 = *(uint *)(iVar13 + 0x930);
              if (uVar8 == uVar4) {
                do {
                  uVar8 = uVar8 + 1;
                } while (*(char *)(iVar12 + uVar8) == '\0');
                *(uint *)(iVar13 + 0x930) = uVar8;
              }
              uVar8 = *(uint *)(iVar13 + DAT_0800e978);
              if (uVar8 == uVar4) {
                do {
                  uVar8 = uVar8 - 1;
                } while (*(char *)(iVar12 + uVar8) == '\0');
                *(uint *)(iVar13 + DAT_0800e978) = uVar8;
              }
            }
            uVar9 = uVar15 >> 2 & uVar5;
            uVar8 = uVar9;
            do {
              puVar6 = (uint *)(iVar3 + uVar8 * 8);
              if (*(char *)(iVar12 + uVar8) == '\0') goto LAB_0800e90c;
              if (uVar15 == *puVar6) goto LAB_0800e940;
              uVar8 = uVar8 + 1 & uVar5;
            } while (uVar9 != uVar8);
            iVar12 = 0x314;
            uVar5 = DAT_0800e980;
            uVar16 = FUN_080012dc(DAT_0800e988,DAT_0800e984,DAT_0800e980,0x314,DAT_0800e97c);
LAB_0800e8c2:
            do {
              uVar15 = uVar15 + 1;
            } while (*(char *)(iVar12 + uVar15) == '\0');
            *(uint *)(iVar3 + 0x930) = uVar15;
            iVar13 = iVar3;
            uVar1 = uVar16;
          } while( true );
        }
        uVar4 = uVar4 + 1;
        if (uVar5 == uVar15) {
          return in_lr;
        }
        uVar15 = uVar15 + 1;
      }
    }
  }
  return in_lr;
LAB_0800e90c:
  *puVar6 = uVar15;
  puVar6[1] = uVar7;
  *(undefined1 *)(iVar12 + uVar8) = 1;
  uVar15 = *(uint *)(iVar13 + 0x930);
  if ((int)uVar8 < (int)*(uint *)(iVar13 + 0x930)) {
    uVar15 = uVar8;
  }
  *(uint *)(iVar13 + 0x930) = uVar15;
  uVar15 = *(uint *)(iVar13 + DAT_0800e978);
  if ((int)*(uint *)(iVar13 + DAT_0800e978) < (int)uVar8) {
    uVar15 = uVar8;
  }
  *(uint *)(iVar13 + DAT_0800e978) = uVar15;
  *(int *)(iVar13 + DAT_0800e968) = iVar10;
LAB_0800e940:
  iVar14 = iVar14 + 1;
  if (iVar14 == iVar2) {
    return in_lr;
  }
  iVar10 = *(int *)(iVar13 + DAT_0800e968);
  uVar4 = uVar4 + 1 & uVar5;
  goto LAB_0800e85c;
}


// Function: FUN_0800e98c

undefined8 FUN_0800e98c(int param_1,int param_2,uint param_3,uint param_4,char param_5)

{
  byte bVar1;
  short sVar2;
  ushort uVar3;
  ushort uVar4;
  short sVar5;
  int iVar6;
  undefined4 uVar7;
  int iVar8;
  undefined4 *puVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  undefined4 in_lr;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 uStack_30;
  undefined4 local_2c;
  
  iVar6 = DAT_0800eb2c;
  iVar12 = param_1 * 0x10;
  iVar8 = DAT_0800eb2c + iVar12;
  bVar1 = *(byte *)(iVar8 + 0xf);
  if ((bVar1 & 3) == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_08002de0(DAT_0800eb58,DAT_0800eb54,DAT_0800eb50,DAT_0800eb68,DAT_0800eb64);
  }
  uVar13 = (uint)(*(int *)(iVar8 + 0xc) << 8) >> 0x14;
  if ((bVar1 & 3) == 2) {
    *(byte *)(iVar8 + 0xf) = bVar1 & 0xdf;
    FUN_0800e790(*(undefined4 *)(iVar8 + 4));
    *(short *)(iVar6 + DAT_0800eb48) = *(short *)(iVar6 + DAT_0800eb48) - (short)param_4;
  }
  else {
    if ((bVar1 & 3) != 0) {
      local_38 = 3;
                    /* WARNING: Subroutine does not return */
      FUN_08002d8c(DAT_0800eb58,DAT_0800eb54,DAT_0800eb50,0x284,DAT_0800eb60,&local_38);
    }
    *(short *)(DAT_0800eb2c + DAT_0800eb30) =
         *(short *)(DAT_0800eb2c + DAT_0800eb30) - (short)param_4;
  }
  iVar8 = uVar13 - param_4;
  if (uVar13 == param_4) {
    iVar12 = iVar6 + iVar12;
  }
  else {
    iVar11 = *(int *)(iVar6 + 0x920);
    if (iVar11 == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_0800b794(DAT_0800eb58,DAT_0800eb54,DAT_0800eb50,DAT_0800eb5c,DAT_0800eb4c);
    }
    local_38 = *DAT_0800eb34;
    uStack_34 = DAT_0800eb34[1];
    uStack_30 = DAT_0800eb34[2];
    uVar7 = DAT_0800eb34[3];
    iVar12 = iVar6 + iVar12;
    sVar2 = *(short *)(iVar12 + 0xc);
    *(uint *)(iVar12 + 0xc) = *(uint *)(iVar12 + 0xc) & DAT_0800eb38 | (uint)(iVar8 * 0x100000) >> 8
    ;
    uVar3 = *(ushort *)(iVar12 + 2);
    *(int *)(iVar6 + 0x920) = iVar11 + -1;
    sVar5 = *(short *)(iVar6 + (iVar11 + DAT_0800eb3c) * 2);
    param_1 = (int)sVar5;
    local_2c._0_2_ = (ushort)uVar7;
    local_2c = CONCAT22((short)((uint)uVar7 >> 0x10),
                        (ushort)local_2c & 0xf000 | sVar2 + (short)iVar8 & 0xfffU);
    iVar12 = param_1 * 0x10;
    puVar9 = (undefined4 *)(iVar6 + iVar12);
    *puVar9 = local_38;
    puVar9[1] = uStack_34;
    puVar9[2] = uStack_30;
    puVar9[3] = local_2c;
    iVar8 = (uint)uVar3 * 0x10;
    uVar4 = *(ushort *)(iVar6 + iVar8);
    *(short *)(iVar6 + (uint)uVar4 * 0x10 + 2) = sVar5;
    *(ushort *)(iVar6 + iVar12) = uVar4;
    iVar12 = iVar6 + iVar12;
    *(ushort *)(iVar12 + 2) = uVar3;
    *(short *)(iVar6 + iVar8) = sVar5;
  }
  *(undefined4 *)(iVar12 + 8) = 1;
  uVar13 = param_4 << 0xc & DAT_0800eb40;
  uVar10 = *(uint *)(iVar12 + 0xc) & DAT_0800eb44;
  *(int *)(iVar12 + 4) = param_2;
  *(uint *)(iVar12 + 0xc) = uVar13 | 0x1000000 | (param_3 & 3) << 0x1a | uVar10;
  if (param_2 != 0) {
    if (param_5 == '\0') {
      FUN_0800dd40(param_2,param_3,*(ushort *)(iVar12 + 0xc) & 0xfff,param_4);
    }
    else if (-1 < (int)((uint)*(byte *)(iVar12 + 0xf) << 0x1b)) {
      FUN_0800e090(param_1);
    }
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800eb6c

undefined8 FUN_0800eb6c(uint param_1)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  ushort *puVar5;
  ushort *puVar6;
  uint uVar7;
  undefined4 in_lr;
  
  iVar1 = DAT_0800ec48;
  if ((*(char *)(DAT_0800ec48 + DAT_0800ec4c) == '\0') &&
     ((int)param_1 <= (int)(uint)*(ushort *)(DAT_0800ec48 + DAT_0800ec50))) {
    puVar6 = *(ushort **)(DAT_0800ec48 + DAT_0800ec54);
    iVar3 = *(int *)(DAT_0800ec48 + DAT_0800ec54 + 4);
    puVar5 = puVar6 + iVar3;
    iVar3 = iVar3 * 2 >> 1;
    while (iVar4 = iVar3, 0 < iVar3) {
      while( true ) {
        iVar3 = iVar4 >> 1;
        if (param_1 <=
            (uint)(*(int *)(DAT_0800ec48 + (uint)puVar6[iVar3] * 0x10 + 0xc) << 8) >> 0x14) break;
        iVar4 = (iVar4 - iVar3) + -1;
        puVar6 = puVar6 + iVar3 + 1;
        if (iVar4 < 1) goto LAB_0800ebb8;
      }
    }
LAB_0800ebb8:
    if (puVar5 != puVar6) {
      uVar7 = (uint)*puVar6;
      uVar2 = FUN_0800e98c(uVar7,0,0,param_1,0);
      iVar3 = *(int *)(iVar1 + 0x1240);
      if (iVar3 != 0) {
        puVar5 = *(ushort **)(iVar1 + DAT_0800ec54);
        if ((puVar5 <= puVar6) && (puVar6 < puVar5 + iVar3)) {
          *(int *)(iVar1 + 0x1240) = iVar3 + -1;
          if (puVar6 != puVar5 + iVar3 + -1) {
            thunk_FUN_080169b0(puVar6,puVar6 + 1,(int)(puVar5 + iVar3 + -1) - (int)puVar6);
          }
          if (uVar7 != uVar2) {
            FUN_0800e0f4(uVar7);
          }
          goto LAB_0800ec0e;
        }
        FUN_08001b90(DAT_0800ec64,DAT_0800ec60,DAT_0800ec5c,DAT_0800ec68,DAT_0800ec58);
      }
      FUN_0800b7dc(DAT_0800ec70,DAT_0800ec60,DAT_0800ec5c,DAT_0800ec74,DAT_0800ec6c);
    }
  }
  uVar2 = 0xffffffff;
LAB_0800ec0e:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_0800ec78

void FUN_0800ec78(uint param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  uint local_14 [2];
  int local_c [3];
  
  uVar3 = CONCAT44(param_2,param_1);
  local_14[0] = param_1;
  if (param_2 == 0) goto LAB_0800ecca;
  if (0x20 < (int)param_1) {
    uVar2 = param_1 - 0x40 & 0xffffffbf;
    goto joined_r0x0800ecaa;
  }
  if ((int)param_1 < 2) goto LAB_0800ecac;
  for (uVar2 = DAT_0800ed04 >> (param_1 - 2 & 0xff); -1 < (int)(uVar2 << 0x1f);
      uVar2 = DAT_0800ed20 >> (uVar2 & 0xff)) {
LAB_0800ecac:
    while( true ) {
      local_c[0] = param_2;
      uVar3 = FUN_08002bd8(DAT_0800ed18,DAT_0800ed14,DAT_0800ed10,DAT_0800ed1c,DAT_0800ed0c,local_14
                           ,DAT_0800ed08,local_c);
LAB_0800ecca:
      param_2 = (int)((ulonglong)uVar3 >> 0x20);
      uVar2 = (uint)uVar3;
      if (uVar2 < 0x11) break;
      uVar2 = uVar2 - 0x20 & 0xffffffdf;
joined_r0x0800ecaa:
      if (uVar2 == 0) goto LAB_0800ec94;
    }
  }
LAB_0800ec94:
  iVar1 = FUN_0800eb6c();
  if (iVar1 < 0) {
    FUN_0800d974();
                    /* WARNING: Subroutine does not return */
    FUN_0800dea4(DAT_0800ed30,DAT_0800ed14,DAT_0800ed10,DAT_0800ed34,DAT_0800ed2c,local_14,
                 DAT_0800ed28,DAT_0800ed24);
  }
  return;
}


// Function: FUN_0800ed38

undefined8 FUN_0800ed38(undefined2 *param_1,undefined4 param_2,undefined4 param_3)

{
  undefined2 uVar1;
  undefined4 in_lr;
  
  uVar1 = FUN_0800ec78(param_2,param_3);
  *param_1 = uVar1;
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800ed50

undefined4 FUN_0800ed50(void)

{
  ushort uVar1;
  ushort uVar2;
  int iVar3;
  ushort *puVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  ushort *puVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  undefined4 in_lr;
  
  iVar3 = DAT_0800eed4;
  if (*(short *)(DAT_0800eed4 + DAT_0800eed8) != 0) {
    *(undefined2 *)(DAT_0800eed4 + DAT_0800eed8) = 0;
    puVar10 = *(ushort **)(iVar3 + DAT_0800eedc);
    puVar4 = puVar10 + *(int *)(iVar3 + DAT_0800eee0);
    uVar6 = *(ushort *)(iVar3 + DAT_0800eee4);
    uVar7 = (uint)uVar6;
    if (puVar10 != puVar4) {
      uVar6 = *(ushort *)(iVar3 + 2);
      do {
        while( true ) {
          uVar12 = (uint)*puVar10;
          iVar11 = uVar12 * 0x10;
          if (*(int *)(iVar3 + iVar11 + 4) != 0) {
            FUN_0800e790();
            *(undefined4 *)(iVar3 + iVar11 + 4) = 0;
          }
          iVar8 = iVar3 + iVar11;
          *(byte *)(iVar8 + 0xf) = *(byte *)(iVar8 + 0xf) & 0xdc;
          uVar1 = *(ushort *)(iVar8 + 2);
          uVar9 = (uint)uVar1;
          uVar5 = (*(uint *)(iVar8 + 0xc) << 8) >> 0x14;
          uVar7 = uVar7 + uVar5;
          if (uVar9 != 0x81) {
            iVar13 = uVar9 * 0x10 + iVar3;
            if ((*(byte *)(iVar13 + 0xf) & 3) == 0) {
              *(uint *)(iVar8 + 0xc) =
                   *(uint *)(iVar8 + 0xc) & DAT_0800eee8 |
                   (((uint)(*(int *)(iVar13 + 0xc) << 8) >> 0x14) + uVar5) * 0x100000 >> 8;
              FUN_0800e1d4(uVar9);
              iVar8 = *(int *)(iVar3 + 0x920);
              uVar2 = *(ushort *)(iVar13 + 2);
              *(ushort *)(iVar3 + (iVar8 + 0x410) * 2) = uVar1;
              *(int *)(iVar3 + 0x920) = iVar8 + 1;
              uVar1 = *(ushort *)(iVar3 + uVar9 * 0x10);
              *(ushort *)(iVar3 + (uint)uVar1 * 0x10 + 2) = uVar2;
              *(ushort *)(iVar3 + (uint)uVar2 * 0x10) = uVar1;
            }
          }
          if (uVar12 != uVar6) break;
LAB_0800ed8c:
          puVar10 = puVar10 + 1;
          FUN_0800e0f4(uVar12);
          if (puVar4 == puVar10) goto LAB_0800ee62;
        }
        uVar1 = *(ushort *)(iVar3 + iVar11);
        iVar8 = (uint)uVar1 * 0x10;
        iVar13 = iVar8 + iVar3;
        if ((*(byte *)(iVar13 + 0xf) & 3) != 0) goto LAB_0800ed8c;
        iVar11 = iVar3 + iVar11;
        *(ushort *)(iVar11 + 0xc) =
             *(ushort *)(iVar11 + 0xc) & 0xf000 | *(ushort *)(iVar13 + 0xc) & 0xfff;
        *(uint *)(iVar11 + 0xc) =
             *(uint *)(iVar11 + 0xc) & DAT_0800eee8 |
             (((*(uint *)(iVar11 + 0xc) << 8) >> 0x14) +
             ((uint)(*(int *)(iVar13 + 0xc) << 8) >> 0x14)) * 0x100000 >> 8;
        FUN_0800e1d4((uint)uVar1);
        iVar11 = *(int *)(iVar3 + 0x920);
        uVar2 = *(ushort *)(iVar13 + 2);
        *(int *)(iVar3 + 0x920) = iVar11 + 1;
        *(ushort *)(iVar3 + (iVar11 + 0x410) * 2) = uVar1;
        uVar1 = *(ushort *)(iVar3 + iVar8);
        *(ushort *)(iVar3 + (uint)uVar1 * 0x10 + 2) = uVar2;
        puVar10 = puVar10 + 1;
        *(ushort *)(iVar3 + (uint)uVar2 * 0x10) = uVar1;
        FUN_0800e0f4(uVar12);
      } while (puVar4 != puVar10);
LAB_0800ee62:
      uVar6 = (ushort)uVar7;
    }
    *(ushort *)(iVar3 + DAT_0800eee4) = uVar6;
    *(undefined4 *)(iVar3 + DAT_0800eee0) = 0;
  }
  *(undefined1 *)(iVar3 + DAT_0800eeec) = 0;
  return in_lr;
}


// Function: FUN_0800eef0

undefined8 FUN_0800eef0(undefined4 param_1,int param_2,uint param_3)

{
  ushort uVar1;
  int iVar2;
  uint uVar3;
  ushort *puVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  ushort *puVar9;
  uint uVar10;
  undefined4 in_lr;
  
  iVar2 = DAT_0800f0b4;
  iVar7 = DAT_0800f0b0;
  while (((int)(uint)*(ushort *)(iVar2 + iVar7) < (int)param_3 ||
         ((*(char *)(iVar2 + DAT_0800f0b8) == '\0' && (param_2 != 0))))) {
LAB_0800ef72:
    if ((int)param_3 <= (int)(uint)*(ushort *)(iVar2 + DAT_0800f0c4)) {
      puVar4 = *(ushort **)(iVar2 + DAT_0800f0c8);
      iVar5 = *(int *)(iVar2 + DAT_0800f0c8 + 4);
      puVar9 = puVar4 + iVar5;
      iVar5 = iVar5 * 2 >> 1;
      while (iVar8 = iVar5, 0 < iVar5) {
        while( true ) {
          iVar5 = iVar8 >> 1;
          if (param_3 <= (uint)(*(int *)(iVar2 + (uint)puVar4[iVar5] * 0x10 + 0xc) << 8) >> 0x14)
          break;
          iVar8 = (iVar8 - iVar5) + -1;
          puVar4 = puVar4 + iVar5 + 1;
          if (iVar8 < 1) goto LAB_0800efae;
        }
      }
LAB_0800efae:
      if (puVar4 != puVar9) {
        uVar10 = (uint)*puVar4;
        uVar3 = FUN_0800e98c(uVar10,param_1,param_2,param_3,*(undefined1 *)(iVar2 + DAT_0800f0b8));
        iVar7 = *(int *)(iVar2 + 0x1240);
        if (iVar7 == 0) goto LAB_0800f098;
        puVar9 = *(ushort **)(iVar2 + DAT_0800f0c8);
        if ((puVar4 < puVar9) || (puVar9 + iVar7 <= puVar4)) goto LAB_0800f088;
        *(int *)(iVar2 + 0x1240) = iVar7 + -1;
        if (puVar4 != puVar9 + iVar7 + -1) {
          thunk_FUN_080169b0(puVar4,puVar4 + 1,(int)(puVar9 + iVar7 + -1) - (int)puVar4);
        }
        if (uVar10 != uVar3) {
          FUN_0800e0f4(uVar10);
        }
        goto LAB_0800f022;
      }
    }
    if (*(ushort *)(iVar2 + iVar7) == 0) goto LAB_0800f0a8;
    FUN_0800ed50();
    *(undefined1 *)(iVar2 + DAT_0800f0b8) = 1;
  }
  puVar4 = *(ushort **)(iVar2 + DAT_0800f0bc);
  iVar8 = *(int *)(iVar2 + DAT_0800f0c0);
  iVar5 = iVar8 * 2 >> 1;
  puVar9 = puVar4;
  while (iVar6 = iVar5, 0 < iVar5) {
    while( true ) {
      iVar5 = iVar6 >> 1;
      if (param_3 <= (uint)(*(int *)(iVar2 + (uint)puVar9[iVar5] * 0x10 + 0xc) << 8) >> 0x14) break;
      iVar6 = (iVar6 - iVar5) + -1;
      puVar9 = puVar9 + iVar5 + 1;
      if (iVar6 < 1) goto LAB_0800ef5c;
    }
  }
LAB_0800ef5c:
  if ((puVar4 + iVar8 == puVar9) ||
     (uVar1 = *puVar9, (uint)(*(int *)(iVar2 + (uint)uVar1 * 0x10 + 0xc) << 8) >> 0x14 != param_3))
  goto LAB_0800ef72;
  if (iVar8 != 0) {
    if ((puVar4 <= puVar9) &&
       ((char)((puVar9 < puVar4) * '\x02' + (puVar4 + iVar8 <= puVar9)) == '\0')) {
      *(int *)(iVar2 + DAT_0800f0c0) = iVar8 + -1;
      if (puVar9 != puVar4 + iVar8 + -1) {
        thunk_FUN_080169b0(puVar9,puVar9 + 1,(int)(puVar4 + iVar8 + -1) - (int)puVar9);
      }
      uVar3 = FUN_0800e98c((uint)uVar1,param_1,param_2,param_3,1);
      goto LAB_0800f022;
    }
LAB_0800f088:
    FUN_08001b90(DAT_0800f0d8,DAT_0800f0d4,DAT_0800f0d0,DAT_0800f0dc,DAT_0800f0cc);
  }
LAB_0800f098:
  FUN_0800b7dc(DAT_0800f0e4,DAT_0800f0d4,DAT_0800f0d0,DAT_0800f0e8,DAT_0800f0e0);
LAB_0800f0a8:
  uVar3 = 0xffffffff;
LAB_0800f022:
  return CONCAT44(in_lr,uVar3);
}


// Function: FUN_0800f0ec

undefined4 FUN_0800f0ec(uint param_1,uint param_2)

{
  undefined1 *puVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  undefined4 in_lr;
  
  uVar4 = param_1 >> 2 & *(uint *)(DAT_0800f184 + DAT_0800f188);
  uVar3 = uVar4;
  do {
    puVar1 = (undefined1 *)(*(int *)(DAT_0800f184 + DAT_0800f190) + uVar3);
    puVar2 = (uint *)(*(int *)(DAT_0800f184 + DAT_0800f18c) + uVar3 * 8);
    iVar5 = DAT_0800f184;
    if (*(char *)(*(int *)(DAT_0800f184 + DAT_0800f190) + uVar3) == '\0') goto LAB_0800f140;
    if (*puVar2 == param_1) {
      return in_lr;
    }
    uVar3 = uVar3 + 1 & *(uint *)(DAT_0800f184 + DAT_0800f188);
  } while (uVar4 != uVar3);
  uVar3 = 0x314;
  puVar2 = DAT_0800f198;
  FUN_080012dc(DAT_0800f1a0,DAT_0800f19c,DAT_0800f198,0x314,DAT_0800f194);
LAB_0800f140:
  *puVar2 = param_1;
  puVar2[1] = param_2;
  *puVar1 = 1;
  uVar4 = *(uint *)(iVar5 + 0x930);
  if ((int)uVar3 < (int)*(uint *)(iVar5 + 0x930)) {
    uVar4 = uVar3;
  }
  *(uint *)(iVar5 + 0x930) = uVar4;
  uVar4 = *(uint *)(iVar5 + DAT_0800f1a4);
  if ((int)*(uint *)(iVar5 + DAT_0800f1a4) < (int)uVar3) {
    uVar4 = uVar3;
  }
  *(uint *)(iVar5 + DAT_0800f1a4) = uVar4;
  *(int *)(iVar5 + DAT_0800f1a8) = *(int *)(iVar5 + DAT_0800f1a8) + 1;
  return in_lr;
}


// Function: FUN_0800f1ac

undefined8 FUN_0800f1ac(int *param_1,undefined4 param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined4 in_lr;
  int local_20;
  int local_1c [2];
  
  iVar3 = *param_1;
  iVar2 = param_1[1] - iVar3 >> 5;
  local_20 = iVar3;
  local_1c[0] = iVar2;
  iVar1 = FUN_0800e4b8(iVar3,param_2,iVar2);
  if (iVar1 < 0) {
    iVar1 = FUN_0800eef0(iVar3,param_2,iVar2);
    if (iVar1 < 0) {
      FUN_0800d974();
                    /* WARNING: Subroutine does not return */
      FUN_0800de28(DAT_0800f234,DAT_0800f230,DAT_0800f22c,DAT_0800f238,DAT_0800f228,DAT_0800f224,
                   &local_20,DAT_0800f220,local_1c,DAT_0800f21c,DAT_0800f218);
    }
    FUN_0800f0ec(iVar3,iVar1);
  }
  return CONCAT44(in_lr,iVar1);
}


// Function: FUN_0800f23c

undefined8 FUN_0800f23c(undefined2 *param_1,int *param_2)

{
  undefined2 uVar1;
  undefined4 in_lr;
  uint local_14;
  int local_10;
  int local_c;
  
  if (((*(byte *)((int)param_2 + 0xb) & 7) != 0) && ((short)param_2[2] != 1)) {
                    /* WARNING: Subroutine does not return */
    FUN_0800bf0c(DAT_0800f2b0,DAT_0800f2ac,DAT_0800f2a8,0xb5,DAT_0800f2a4);
  }
  local_14 = (uint)*(byte *)((int)param_2 + 10);
  local_10 = *param_2;
  if ((local_10 == 0) && (local_14 != 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_08005670(DAT_0800f2b0,DAT_0800f2bc,DAT_0800f2b8,0x1d5,DAT_0800f2b4,&local_14);
  }
  local_c = local_10 + local_14 * 0x20;
  uVar1 = FUN_0800f1ac(&local_10,*(byte *)((int)param_2 + 0xb) & 7);
  *param_1 = uVar1;
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800f2c0

undefined8 FUN_0800f2c0(undefined2 *param_1,int *param_2,int param_3)

{
  undefined2 uVar1;
  undefined4 in_lr;
  int local_18;
  uint local_14;
  int local_10;
  int local_c;
  
  local_18 = param_3;
  if (((*(byte *)((int)param_2 + 0xb) & 7) != 0) && ((short)param_2[2] != 1)) {
                    /* WARNING: Subroutine does not return */
    FUN_0800bf0c(DAT_0800f364,DAT_0800f360,DAT_0800f35c,0xc0,DAT_0800f358);
  }
  if ((-1 < param_3) && (param_3 < (int)(uint)*(ushort *)(param_2 + 2))) {
    local_14 = (uint)*(byte *)((int)param_2 + 10);
    local_10 = *param_2 + local_14 * param_3 * 0x20;
    if ((local_14 != 0) && (local_10 == 0)) {
                    /* WARNING: Subroutine does not return */
      FUN_08005670(DAT_0800f364,DAT_0800f37c,DAT_0800f378,0x1d5,DAT_0800f374,&local_14);
    }
    local_c = local_10 + local_14 * 0x20;
    uVar1 = FUN_0800f1ac(&local_10,*(byte *)((int)param_2 + 0xb) & 7);
    *param_1 = uVar1;
    return CONCAT44(in_lr,param_1);
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800bf54(DAT_0800f370,DAT_0800f360,DAT_0800f35c,0xc2,DAT_0800f36c,&local_18,DAT_0800f368,
               param_2 + 2);
}


// Function: FUN_0800f380

undefined4 FUN_0800f380(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined4 in_lr;
  
  iVar1 = DAT_0800f3c0;
  iVar2 = (int)*(char *)(param_1 + 0x3c);
  if (-1 < iVar2) {
    iVar3 = DAT_0800f3c0 + (iVar2 + DAT_0800f3bc) * 8;
    *(undefined2 *)(iVar3 + 4) = *(undefined2 *)(param_1 + 0x10);
    *(undefined2 *)(iVar3 + 6) = *(undefined2 *)(param_1 + 0x12);
    *(undefined2 *)(iVar3 + 8) = *(undefined2 *)(param_1 + 0x14);
    if (iVar2 < *(int *)(iVar1 + DAT_0800f3c4)) {
      *(int *)(iVar1 + DAT_0800f3c4) = iVar2;
    }
    if (*(int *)(iVar1 + DAT_0800f3c8) < iVar2) {
      *(int *)(iVar1 + DAT_0800f3c8) = iVar2;
    }
  }
  return in_lr;
}


// Function: FUN_0800f3cc

undefined4
FUN_0800f3cc(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 *param_4)

{
  undefined4 in_lr;
  
  FUN_08010f74();
  FUN_08010ec8(param_1,param_3);
  FUN_08010f74(param_1,*param_4);
  return in_lr;
}


// Function: FUN_0800f3f0

undefined4 FUN_0800f3f0(int param_1)

{
  int *piVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  undefined4 in_lr;
  
  uVar3 = *(uint *)(param_1 + 0x10);
  iVar4 = ((uint)(*(ushort *)(param_1 + 0x10) >> 0xe) * 4 + (uVar3 >> 0x1e)) * 2;
  uVar2 = (uint)*(byte *)(DAT_0800f49c + iVar4);
  uVar5 = (uint)*(byte *)(iVar4 + DAT_0800f49c + 1);
  if ((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1d) < 0) {
    uVar2 = uVar2 << 1;
    uVar5 = uVar5 << 1;
  }
  iVar4 = (int)(uVar2 << 0x17) >> 0x18;
  *(char *)(param_1 + 0x3d) = (char)((uVar2 << 0x17) >> 0x18);
  iVar6 = (int)(uVar5 << 0x17) >> 0x18;
  *(char *)(param_1 + 0x3e) = (char)((uVar5 << 0x17) >> 0x18);
  iVar8 = *(int *)(param_1 + 0x18) >> 0xc;
  iVar7 = *(int *)(param_1 + 0x1c) >> 0xc;
  if (*(char *)(param_1 + 0x39) != '\0') {
    piVar1 = (int *)FUN_08006ca8();
    iVar8 = iVar8 - (*piVar1 >> 0xc);
    iVar7 = iVar7 - (piVar1[1] >> 0xc);
    uVar3 = *(uint *)(param_1 + 0x10);
    iVar4 = (int)*(char *)(param_1 + 0x3d);
    iVar6 = (int)*(char *)(param_1 + 0x3e);
  }
  uVar2 = DAT_0800f4a0;
  uVar5 = (iVar7 + 0x50) - iVar6;
  iVar4 = (iVar8 + 0x78) - iVar4;
  *(uint *)(param_1 + 0x24) = uVar5;
  *(int *)(param_1 + 0x20) = iVar4;
  *(uint *)(param_1 + 0x10) = uVar3 & uVar2 | (uVar5 & 0xffff | iVar4 * 0x10000) & DAT_0800f4a4;
  if ((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1b) < 0) {
    *(byte *)(param_1 + 0x3f) = *(byte *)(param_1 + 0x3f) | 0x80;
    *(undefined2 *)(DAT_0800f4a8 + DAT_0800f4ac) = 0x101;
  }
  return in_lr;
}


// Function: FUN_0800f4b0

undefined4 FUN_0800f4b0(int *param_1)

{
  return *(undefined4 *)(*param_1 + 0x18);
}


// Function: FUN_0800f4b8

undefined4 FUN_0800f4b8(int *param_1)

{
  return *(undefined4 *)(*param_1 + 0x1c);
}


// Function: FUN_0800f4c0

undefined4 FUN_0800f4c0(int *param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  undefined4 in_lr;
  
  iVar4 = *param_1;
  iVar1 = *(int *)(iVar4 + 0x18);
  iVar2 = *(int *)(iVar4 + 0x1c);
  *(int *)(iVar4 + 0x18) = param_2;
  *(int *)(iVar4 + 0x1c) = param_3;
  iVar1 = (param_2 >> 0xc) - (iVar1 >> 0xc);
  iVar2 = (param_3 >> 0xc) - (iVar2 >> 0xc);
  if (iVar1 != 0 || iVar2 != 0) {
    iVar1 = iVar1 + *(int *)(iVar4 + 0x20);
    uVar3 = iVar2 + *(int *)(iVar4 + 0x24);
    *(uint *)(iVar4 + 0x24) = uVar3;
    *(int *)(iVar4 + 0x20) = iVar1;
    *(uint *)(iVar4 + 0x10) =
         (uVar3 & 0xffff | iVar1 * 0x10000) & DAT_0800f524 | *(uint *)(iVar4 + 0x10) & DAT_0800f520;
    if ((int)((uint)*(byte *)(iVar4 + 0x3f) << 0x1b) < 0) {
      *(byte *)(iVar4 + 0x3f) = *(byte *)(iVar4 + 0x3f) | 0x80;
      *(undefined2 *)(DAT_0800f528 + DAT_0800f52c) = 0x101;
    }
  }
  return in_lr;
}


// Function: FUN_0800f530

undefined4 FUN_0800f530(void)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  ushort *puVar4;
  ushort *puVar5;
  undefined4 in_lr;
  
  iVar1 = DAT_0800f5bc;
  thunk_FUN_080168dc(DAT_0800f5bc,0,DAT_0800f5c0);
  FUN_080112c4(iVar1,iVar1 + 0x14,0x80);
  puVar5 = (ushort *)(iVar1 + DAT_0800f5c8);
  FUN_080112c4(puVar5,iVar1 + DAT_0800f5c4,0x10);
  *(undefined4 *)(iVar1 + DAT_0800f5cc) = 0;
  *(undefined4 *)(iVar1 + DAT_0800f5d0) = 0;
  *(undefined4 *)(iVar1 + DAT_0800f5d4) = 0;
  *(int *)(iVar1 + DAT_0800f5dc) = iVar1 + DAT_0800f5d8;
  *(int *)(iVar1 + DAT_0800f5d8) = iVar1 + DAT_0800f5cc;
  iVar2 = DAT_0800f5e0;
  *(undefined1 *)(iVar1 + DAT_0800f5e0) = 0;
  *(undefined4 *)(iVar1 + iVar2 + 4) = 0;
  *(undefined4 *)(iVar1 + DAT_0800f5e4) = 0;
  *(undefined4 *)(iVar1 + DAT_0800f5e8) = 0x7f;
  *(undefined4 *)(iVar1 + DAT_0800f5ec) = 0;
  *(undefined2 *)(iVar1 + DAT_0800f5f0) = 0;
  *(undefined1 *)(iVar1 + DAT_0800f5f4) = 0;
  uVar3 = DAT_0800f5fc;
  puVar4 = (ushort *)(iVar1 + DAT_0800f5f8);
  do {
    *puVar4 = *puVar4 & (ushort)uVar3 | 0x200;
    puVar4 = puVar4 + 4;
  } while (puVar5 != puVar4);
  FUN_0800bb6c(DAT_0800f600);
  return in_lr;
}


// Function: FUN_0800f868

undefined4 FUN_0800f868(void)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar1 = DAT_0800f884;
  iVar2 = thunk_FUN_08016894(DAT_0800f884);
  if (iVar2 != 0) {
    *(undefined2 *)(iVar1 + 0x28) = 0x101;
  }
  return in_lr;
}


// Function: FUN_0800f888

undefined4 FUN_0800f888(int param_1)

{
  undefined4 in_lr;
  
  if ((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1b) < 0) {
    *(ushort *)(param_1 + 0x10) =
         (short)((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1d) >> 0x1f) * -0x200 + 0x100U |
         *(ushort *)(param_1 + 0x10) & (ushort)DAT_0800f8b0;
  }
  FUN_0800f3f0();
  return in_lr;
}


// Function: FUN_0800f8b4

undefined4 FUN_0800f8b4(int param_1)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 in_lr;
  int local_18;
  int local_14;
  
  FUN_0800b758(&local_18);
  piVar2 = DAT_0800f954;
  iVar1 = DAT_0800f944;
  iVar3 = *(int *)(DAT_0800f944 + DAT_0800f948);
  iVar4 = *(int *)(DAT_0800f944 + DAT_0800f94c);
  if (local_14 != 0) {
    local_18 = local_18 * 4;
    iVar5 = local_18;
    if (iVar3 <= local_18) {
      iVar5 = iVar3;
    }
    iVar3 = iVar5;
    iVar5 = local_14 * 4 + local_18 + -1;
    if (iVar4 < iVar5) {
      iVar4 = iVar5;
    }
  }
  if (iVar3 < 0x80) {
    iVar5 = (iVar4 - iVar3) + 1;
    iVar4 = iVar3 * 8 + DAT_0800f950;
    iVar3 = iVar3 * 8 + 0x7000000;
    if (param_1 == 0) {
      thunk_FUN_0801695c(iVar3,iVar4,iVar5 * 8);
    }
    else {
      DAT_0800f954[2] = 0;
      *piVar2 = iVar4;
      piVar2[1] = iVar3;
      piVar2[2] = iVar5 * 2 | 0x84000000;
    }
    *(undefined4 *)(iVar1 + DAT_0800f948) = 0x80;
    *(undefined4 *)(iVar1 + DAT_0800f94c) = 0;
  }
  return in_lr;
}


// Function: FUN_0800f958

void FUN_0800f958(int param_1,int param_2)

{
  if ((param_2 != 0) && (*(char *)(param_1 + 0x45) != '\0')) {
                    /* WARNING: Subroutine does not return */
    FUN_0800bf0c(DAT_0800f990,DAT_0800f98c,DAT_0800f988,0x14b,DAT_0800f984);
  }
  *(char *)(param_1 + 0x44) = (char)param_2;
  return;
}


// Function: FUN_0800f994

undefined8 FUN_0800f994(uint param_1,uint param_2)

{
  int iVar1;
  undefined4 in_lr;
  uint local_c [3];
  
  local_c[0] = param_2;
  if (param_1 == 1) {
    if (param_2 == 2) {
      iVar1 = 0x10;
    }
    else if (param_2 < 3) {
      iVar1 = 8;
    }
    else {
      iVar1 = 0x20;
      if (param_2 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800fa5c,DAT_0800fa58,DAT_0800fa54,0x14c,DAT_0800fa50,local_c);
      }
    }
  }
  else if (param_1 == 2) {
    if (param_2 < 3) {
      iVar1 = (-(uint)(param_2 == 0) & 0xfffffff0) + 0x20;
    }
    else {
      iVar1 = 0x40;
      if (param_2 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800fa5c,DAT_0800fa58,DAT_0800fa54,0x161,DAT_0800fa50,local_c);
      }
    }
  }
  else {
    if (param_1 != 0) {
      local_c[0] = param_1;
                    /* WARNING: Subroutine does not return */
      FUN_08001d30(DAT_0800fa5c,DAT_0800fa58,DAT_0800fa54,0x166,DAT_0800fa60,local_c);
    }
    if (param_2 == 2) {
      iVar1 = 0x20;
    }
    else if (param_2 < 3) {
      iVar1 = (uint)(param_2 != 0) * 8 + 8;
    }
    else {
      iVar1 = 0x40;
      if (param_2 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800fa5c,DAT_0800fa58,DAT_0800fa54,0x137,DAT_0800fa50,local_c);
      }
    }
  }
  return CONCAT44(in_lr,iVar1);
}


// Function: FUN_0800fa64

undefined8 FUN_0800fa64(uint param_1,uint param_2)

{
  int iVar1;
  undefined4 in_lr;
  uint local_c [3];
  
  local_c[0] = param_2;
  if (param_1 == 1) {
    if (param_2 < 3) {
      iVar1 = (-(uint)(param_2 == 0) & 0xfffffff0) + 0x20;
    }
    else {
      iVar1 = 0x40;
      if (param_2 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800fb28,DAT_0800fb24,DAT_0800fb20,0xff,DAT_0800fb1c,local_c);
      }
    }
  }
  else if (param_1 == 2) {
    if (param_2 == 2) {
      iVar1 = 0x10;
    }
    else if (param_2 < 3) {
      iVar1 = 8;
    }
    else {
      iVar1 = 0x20;
      if (param_2 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800fb28,DAT_0800fb24,DAT_0800fb20,0x114,DAT_0800fb1c,local_c);
      }
    }
  }
  else {
    if (param_1 != 0) {
      local_c[0] = param_1;
                    /* WARNING: Subroutine does not return */
      FUN_08001d30(DAT_0800fb28,DAT_0800fb24,DAT_0800fb20,0x119,DAT_0800fb2c,local_c);
    }
    if (param_2 == 2) {
      iVar1 = 0x20;
    }
    else if (param_2 < 3) {
      iVar1 = (uint)(param_2 != 0) * 8 + 8;
    }
    else {
      iVar1 = 0x40;
      if (param_2 != 3) {
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_0800fb28,DAT_0800fb24,DAT_0800fb20,0xea,DAT_0800fb1c,local_c);
      }
    }
  }
  return CONCAT44(in_lr,iVar1);
}


// Function: FUN_0800fb30

undefined4 FUN_0800fb30(int param_1)

{
  int iVar1;
  ushort uVar2;
  int iVar3;
  undefined4 in_lr;
  
  iVar3 = param_1 + 0x36;
  if (*(char *)(param_1 + 0x37) != '\0') {
    iVar1 = FUN_0800b694(iVar3);
    if (iVar1 == 0) {
      *(ushort *)(param_1 + 0x12) = *(ushort *)(param_1 + 0x12) & (ushort)DAT_0800fbf0;
      iVar1 = FUN_0800b6ac(iVar3);
      uVar2 = *(ushort *)(param_1 + 0x12);
    }
    else {
      *(ushort *)(param_1 + 0x12) = *(ushort *)(param_1 + 0x12) | 0x1000;
      iVar1 = FUN_0800b6ac(iVar3);
      uVar2 = *(ushort *)(param_1 + 0x12);
    }
    if (iVar1 == 0) {
      uVar2 = uVar2 & (ushort)DAT_0800fc00;
    }
    else {
      uVar2 = uVar2 | 0x2000;
    }
    *(ushort *)(param_1 + 0x12) = uVar2;
    if ((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1b) < 0) {
      *(ushort *)(param_1 + 0x10) = *(ushort *)(param_1 + 0x10) & (ushort)DAT_0800fbf4;
    }
    FUN_0800bc6c((int)*(char *)(param_1 + 0x36),param_1 + 8);
    if (*(char *)(param_1 + 0x37) != '\0') {
      FUN_0800b894(iVar3);
      *(undefined1 *)(param_1 + 0x37) = 0;
    }
    if ((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1d) < 0) {
      *(byte *)(param_1 + 0x3f) = *(byte *)(param_1 + 0x3f) & 0xfb;
      FUN_0800f3f0(param_1);
    }
    else if (*(char *)(DAT_0800fbf8 + DAT_0800fbfc) == '\0') {
      FUN_0800f380(param_1);
    }
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_0800fc10,DAT_0800fc0c,DAT_0800fc08,0x1ca,DAT_0800fc04);
}


// Function: FUN_0800fc14

undefined4 FUN_0800fc14(void)

{
  undefined4 in_lr;
  
  FUN_0800fb30();
  return in_lr;
}


// Function: FUN_0800fc20

undefined8 FUN_0800fc20(undefined1 *param_1,int param_2)

{
  undefined4 in_lr;
  
  if (*(char *)(param_2 + 0x1c) == '\0') {
    if (*(char *)(param_2 + 0x39) == '\0') {
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_0800fc88,DAT_0800fc84,DAT_0800fc80,0x1ca,DAT_0800fc7c);
    }
    *param_1 = *(undefined1 *)(param_2 + 0x38);
    *(undefined1 *)(param_2 + 0x38) = 0xff;
  }
  else {
    FUN_0800b0cc(param_1,param_2 + 0xc);
    if (*(char *)(param_2 + 0x39) == '\0') goto LAB_0800fc3e;
  }
  FUN_0800b3c0(param_2 + 0x38);
  *(undefined1 *)(param_2 + 0x39) = 0;
LAB_0800fc3e:
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800fc8c

undefined8 FUN_0800fc8c(undefined2 *param_1,int param_2)

{
  undefined4 in_lr;
  
  if (*(char *)(param_2 + 0x1c) == '\0') {
    if (*(char *)(param_2 + 0x36) == '\0') {
                    /* WARNING: Subroutine does not return */
      FUN_0800136c(DAT_0800fcf4,DAT_0800fcf0,DAT_0800fcec,0x1ca,DAT_0800fce8);
    }
    *param_1 = *(undefined2 *)(param_2 + 0x34);
    *(undefined2 *)(param_2 + 0x34) = 0xffff;
  }
  else {
    FUN_0800f2c0(param_1,param_2,*(undefined4 *)(param_2 + 0x28));
    if (*(char *)(param_2 + 0x36) == '\0') goto LAB_0800fcaa;
  }
  FUN_0800e4a0(param_2 + 0x34);
  *(undefined1 *)(param_2 + 0x36) = 0;
LAB_0800fcaa:
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_0800fd2c

undefined4 FUN_0800fd2c(int param_1,int param_2)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  char cVar5;
  ushort uVar6;
  short sVar7;
  int *piVar8;
  uint uVar9;
  uint uVar10;
  byte bVar11;
  ushort uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  short sVar18;
  int iVar19;
  undefined4 in_lr;
  undefined1 local_29 [5];
  
  iVar16 = param_1 + 0x34;
  sVar18 = 0x34;
  if (*(char *)(param_1 + 0x35) == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_0800136c(DAT_08010064,DAT_08010060,DAT_0801005c,0x1ca,DAT_08010058);
  }
  if (*(char *)(param_1 + 0x32) == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_0800136c(DAT_08010064,DAT_08010060,DAT_08010068,0x1b6,DAT_08010058);
  }
  uVar6 = FUN_0800d944();
  iVar19 = param_1 + 0x36;
  uVar13 = (uint)*(byte *)(param_1 + 0x37);
  if (uVar13 != 0) {
    if (((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1a) < 0) &&
       (iVar15 = FUN_0800b6c4(iVar19), iVar15 != 0)) {
      cVar5 = *(char *)(param_1 + 0x34);
      iVar16 = FUN_08009ce8(iVar16);
      sVar18 = FUN_0800b694(iVar19);
      sVar7 = FUN_0800b6ac(iVar19);
      uVar13 = FUN_08007418();
      uVar13 = (uint)*(byte *)(param_2 + 0x45) << 0xb | (uint)*(byte *)(param_2 + 0x43) << 0xc |
               (uint)*(byte *)(param_2 + 0x3e) << 0xe | iVar16 << 0xd |
               ((uVar13 ^ *(byte *)(param_2 + 0x44)) << 0x18) >> 0xe;
      uVar10 = uVar13 & 0xffff;
      *(short *)(param_1 + 0x10) = (short)uVar13;
      uVar12 = sVar18 << 0xc | sVar7 << 0xd | (ushort)*(byte *)(param_2 + 0x3f) << 0xe;
      iVar16 = *(int *)(param_2 + 0x2c);
      uVar13 = (uint)uVar12;
      *(ushort *)(param_1 + 0x12) = uVar12;
      *(ushort *)(param_1 + 0x14) = (short)cVar5 << 0xc | (ushort)(iVar16 << 10) | uVar6;
      if (*(char *)(param_1 + 0x37) != '\0') {
        FUN_0800b894(iVar19);
        *(undefined1 *)(param_1 + 0x37) = 0;
        uVar10 = (uint)*(ushort *)(param_1 + 0x10);
        uVar13 = (uint)*(ushort *)(param_1 + 0x12);
      }
      goto LAB_0800ff54;
    }
    uVar14 = (uint)*(char *)(param_1 + 0x36);
    bVar11 = *(byte *)(param_1 + 0x3f) & 3;
    if (bVar11 != 1) {
      if (bVar11 == 2) {
        uVar13 = 0;
      }
      else {
        if ((*(byte *)(param_1 + 0x3f) & 3) != 0) {
          local_29[0] = 3;
          FUN_0800dc24(DAT_08010064,DAT_08010074,DAT_08010070,0xa3,DAT_0801006c,local_29);
          goto LAB_08010050;
        }
        uVar13 = FUN_0800b704(uVar14,param_2 + 0x3e);
      }
    }
    *(byte *)(param_1 + 0x3f) = *(byte *)(param_1 + 0x3f) & 0xfb | (byte)((uVar13 & 1) << 2);
    cVar5 = *(char *)(param_1 + 0x34);
    sVar18 = FUN_08009ce8(iVar16);
    uVar13 = FUN_08007418();
    bVar1 = *(byte *)(param_2 + 0x45);
    bVar2 = *(byte *)(param_2 + 0x43);
    bVar3 = *(byte *)(param_2 + 0x3e);
    bVar4 = *(byte *)(param_2 + 0x44);
    bVar11 = *(byte *)(param_2 + 0x3f);
    *(ushort *)(param_1 + 0x14) =
         (ushort)(*(int *)(param_2 + 0x2c) << 10) | (short)cVar5 << 0xc | uVar6;
    *(ushort *)(param_1 + 0x12) = (ushort)(uVar14 << 9) | (ushort)(((uint)bVar11 << 0x1e) >> 0x10);
    *(ushort *)(param_1 + 0x10) =
         (ushort)(((uVar13 ^ bVar4) << 0x18) >> 0xe) |
         (ushort)bVar1 << 0xb | (ushort)bVar2 << 0xc | (ushort)bVar3 << 0xe | sVar18 << 0xd |
         (short)((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1d) >> 0x1f) * -0x200 + 0x100U;
    FUN_0800b6d8(uVar14,param_1 + 8);
    uVar10 = (uint)*(ushort *)(param_1 + 0x10);
    uVar13 = (uint)*(ushort *)(param_1 + 0x12);
    goto LAB_0800ff54;
  }
  sVar18 = (short)*(char *)(param_1 + 0x34);
  iVar16 = FUN_08009ce8(iVar16);
  uVar13 = FUN_08007418();
  uVar13 = (uint)*(byte *)(param_2 + 0x45) << 0xb | (uint)*(byte *)(param_2 + 0x43) << 0xc |
           (uint)*(byte *)(param_2 + 0x3e) << 0xe | iVar16 << 0xd |
           ((uVar13 ^ *(byte *)(param_2 + 0x44)) << 0x18) >> 0xe;
  uVar10 = uVar13 & 0xffff;
  *(short *)(param_1 + 0x10) = (short)uVar13;
  uVar14 = (uint)*(byte *)(param_2 + 0x3f);
  if (*(char *)(param_2 + 0x3b) == '\0') {
    uVar13 = (uint)*(byte *)(param_2 + 0x41);
LAB_08010000:
    uVar9 = (uint)*(byte *)(param_2 + 0x42);
  }
  else {
    uVar13 = FUN_0800b694(param_2 + 0x3a);
    if (*(char *)(param_2 + 0x3b) == '\0') {
LAB_08010050:
      uVar10 = (uint)*(ushort *)(param_1 + 0x10);
      goto LAB_08010000;
    }
    uVar9 = FUN_0800b6ac(param_2 + 0x3a);
    uVar10 = (uint)*(ushort *)(param_1 + 0x10);
  }
  iVar16 = *(int *)(param_2 + 0x2c);
  uVar14 = uVar13 << 0xc | uVar9 << 0xd | uVar14 << 0xe;
  uVar13 = uVar14 & 0xffff;
  *(short *)(param_1 + 0x12) = (short)uVar14;
  *(ushort *)(param_1 + 0x14) = sVar18 << 0xc | (ushort)(iVar16 << 10) | uVar6;
LAB_0800ff54:
  iVar16 = ((uVar10 >> 0xe) * 4 + (uVar13 >> 0xe)) * 2;
  uVar14 = (uint)*(byte *)(DAT_08010054 + iVar16);
  uVar9 = (uint)*(byte *)(iVar16 + DAT_08010054 + 1);
  if ((int)((uint)*(byte *)(param_1 + 0x3f) << 0x1d) < 0) {
    uVar14 = uVar14 << 1;
    uVar9 = uVar9 << 1;
  }
  iVar16 = (int)(uVar14 << 0x17) >> 0x18;
  *(char *)(param_1 + 0x3d) = (char)((uVar14 << 0x17) >> 0x18);
  iVar19 = (int)(uVar9 << 0x17) >> 0x18;
  *(char *)(param_1 + 0x3e) = (char)((uVar9 << 0x17) >> 0x18);
  iVar15 = *(int *)(param_1 + 0x18) >> 0xc;
  iVar17 = *(int *)(param_1 + 0x1c) >> 0xc;
  if (*(char *)(param_1 + 0x39) != '\0') {
    piVar8 = (int *)FUN_08006ca8(param_1 + 0x38);
    iVar15 = iVar15 - (*piVar8 >> 0xc);
    iVar17 = iVar17 - (piVar8[1] >> 0xc);
    iVar19 = (int)*(char *)(param_1 + 0x3e);
    iVar16 = (int)*(char *)(param_1 + 0x3d);
    uVar10 = (uint)*(ushort *)(param_1 + 0x10);
    uVar13 = (uint)*(ushort *)(param_1 + 0x12);
  }
  iVar16 = (iVar15 + 0x78) - iVar16;
  *(int *)(param_1 + 0x20) = iVar16;
  *(ushort *)(param_1 + 0x12) = (ushort)uVar13 & 0xfe00 | (ushort)iVar16 & 0x1ff;
  iVar19 = (iVar17 + 0x50) - iVar19;
  *(int *)(param_1 + 0x24) = iVar19;
  *(ushort *)(param_1 + 0x10) = (ushort)uVar10 & 0xff00 | (ushort)iVar19 & 0xff;
  return in_lr;
}


// Function: FUN_08010078

void FUN_08010078(int param_1,int param_2)

{
  int local_c [3];
  
  if ((uint)(param_2 + DAT_080100a8) <= DAT_080100ac) {
    *(int *)(param_1 + 0x30) = param_2;
    return;
  }
  local_c[0] = param_2;
                    /* WARNING: Subroutine does not return */
  FUN_080010c0(DAT_080100bc,DAT_080100b8,DAT_080100b4,0x11f,DAT_080100b0,local_c);
}


// Function: FUN_080100c0

undefined8
FUN_080100c0(undefined1 *param_1,undefined4 param_2,undefined2 *param_3,undefined1 *param_4)

{
  undefined4 uVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  undefined1 *puVar7;
  undefined4 in_lr;
  undefined4 local_20;
  uint local_1c [2];
  
  *param_1 = 0;
  param_1[0x1c] = 0;
  *(undefined4 *)(param_1 + 0x20) = 0;
  *(undefined4 *)(param_1 + 0x24) = 0;
  *(undefined4 *)(param_1 + 0x28) = 0;
  *(undefined4 *)(param_1 + 0x2c) = 3;
  *(undefined2 *)(param_1 + 0x34) = *param_3;
  *(undefined4 *)(param_1 + 0x30) = 0;
  *param_3 = 0xffff;
  param_1[0x36] = 1;
  param_1[0x38] = *param_4;
  *param_4 = 0xff;
  param_1[0x39] = 1;
  param_1[0x3a] = 0;
  param_1[0x3b] = 0;
  param_1[0x3c] = 0;
  param_1[0x3d] = 0;
  thunk_FUN_080169e0(param_1 + 0x3e,param_2,2);
  uVar1 = DAT_08010310;
  *(undefined4 *)(param_1 + 0x40) = 0;
  *(undefined4 *)(param_1 + 0x44) = uVar1;
  uVar2 = FUN_0800d95c(param_1 + 0x34);
  if (param_1[0x39] != '\0') {
    iVar3 = FUN_08009ce8(param_1 + 0x38);
    uVar6 = (uint)(byte)param_1[0x3e];
    uVar5 = (uint)(byte)param_1[0x3f];
    puVar7 = param_1;
    if (iVar3 == 1) {
      if (uVar6 == 1) {
        if (uVar5 < 3) {
          uVar6 = 4;
          if (uVar5 == 0) goto LAB_08010166;
          uVar6 = (uint)(uVar5 == 2) * 8 + 8;
          goto LAB_08010166;
        }
        uVar6 = 0x40;
        goto joined_r0x080102ce;
      }
      if (uVar6 != 2) {
        if (uVar6 == 0) {
          if (uVar5 == 2) {
            uVar6 = 0x20;
            goto LAB_08010166;
          }
          if (uVar5 < 3) {
            uVar6 = (-(uint)(uVar5 != 0) & 6) + 2;
            goto LAB_08010166;
          }
          uVar6 = 0x80;
joined_r0x080102ec:
          if (uVar5 == 3) goto LAB_08010166;
          local_1c[0] = uVar5;
                    /* WARNING: Subroutine does not return */
          FUN_08002ad8(DAT_08010320,DAT_08010318,DAT_0801031c,0xea,DAT_08010314,local_1c);
        }
LAB_080102f6:
        local_1c[0] = uVar6;
                    /* WARNING: Subroutine does not return */
        FUN_08001d30(DAT_08010320,DAT_08010318,DAT_0801031c,0x119,DAT_08010344,local_1c);
      }
      if (uVar5 != 2) {
        if (uVar5 < 3) {
          uVar6 = (-(uint)(uVar5 != 1) & 0xfffffffc) + 8;
          goto LAB_08010166;
        }
        uVar6 = 0x40;
        goto joined_r0x080101ce;
      }
    }
    else {
      if (uVar6 == 1) {
        if (uVar5 < 3) {
          uVar6 = 2;
          if (uVar5 == 0) goto LAB_08010166;
          uVar6 = (uint)(uVar5 == 2) * 4 + 4;
          goto LAB_08010166;
        }
        uVar6 = 0x20;
joined_r0x080102ce:
        if (uVar5 == 3) goto LAB_08010166;
        local_1c[0] = uVar5;
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_08010320,DAT_08010318,DAT_0801031c,0xff,DAT_08010314,local_1c);
      }
      if (uVar6 == 2) {
        if (uVar5 == 2) {
          uVar6 = 8;
          goto LAB_08010166;
        }
        if (uVar5 < 3) {
          uVar6 = (-(uint)(uVar5 != 1) & 0xfffffffe) + 4;
          goto LAB_08010166;
        }
        uVar6 = 0x20;
joined_r0x080101ce:
        if (uVar5 == 3) goto LAB_08010166;
        local_1c[0] = uVar5;
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_08010320,DAT_08010318,DAT_0801031c,0x114,DAT_08010314,local_1c);
      }
      if (uVar6 != 0) goto LAB_080102f6;
      if (uVar5 != 2) {
        if (uVar5 < 3) {
          uVar6 = (-(uint)(uVar5 != 0) & 3) + 1;
          goto LAB_08010166;
        }
        uVar6 = 0x40;
        goto joined_r0x080102ec;
      }
    }
    while( true ) {
      uVar6 = 0x10;
LAB_08010166:
      if (uVar2 == uVar6) {
        return CONCAT44(in_lr,puVar7);
      }
      if ((param_1[0x36] == '\0') || (local_20 = FUN_0800d95c(), param_1[0x39] == '\0')) break;
      iVar3 = FUN_08009ce8(param_1 + 0x38);
      uVar2 = (uint)(byte)puVar7[0x3e];
      puVar7 = (undefined1 *)(uint)(byte)puVar7[0x3f];
      if (iVar3 == 1) {
        iVar3 = FUN_0800fa64(uVar2,puVar7);
        iVar4 = FUN_0800f994(uVar2,puVar7);
        local_1c[0] = iVar3 * iVar4 >> 5;
      }
      else {
        iVar3 = FUN_0800fa64(uVar2,puVar7);
        iVar4 = FUN_0800f994(uVar2,puVar7);
        local_1c[0] = iVar3 * iVar4 >> 6;
      }
      FUN_08002bd8(DAT_08010340,DAT_0801033c,DAT_08010338,0x27,DAT_08010334,&local_20,DAT_08010330,
                   local_1c);
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_0800136c(DAT_08010320,DAT_0801032c,DAT_08010328,0x1b6,DAT_08010324);
}


// Function: FUN_08010348

void FUN_08010348(int param_1,uint param_2)

{
  uint local_c [3];
  
  if (param_2 < 4) {
    *(uint *)(param_1 + 0x2c) = param_2;
    return;
  }
  local_c[0] = param_2;
                    /* WARNING: Subroutine does not return */
  FUN_08002d8c(DAT_0801037c,DAT_08010378,DAT_08010374,0x117,DAT_08010370,local_c);
}


// Function: FUN_08010380

undefined4 FUN_08010380(void)

{
  char cVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
  int iVar5;
  ushort *puVar6;
  int iVar7;
  ushort *puVar8;
  int iVar9;
  undefined4 in_lr;
  
  FUN_0800b8c8();
  iVar2 = DAT_08010478;
  if (*(char *)(DAT_08010478 + DAT_0801047c) != '\0') {
    *(undefined1 *)(DAT_08010478 + DAT_0801047c) = 0;
    thunk_FUN_0801698c(iVar2 + DAT_080104a4);
  }
  iVar9 = DAT_08010480;
  if (*(char *)(iVar2 + DAT_08010480) == '\0') {
    return in_lr;
  }
  *(undefined1 *)(iVar2 + DAT_08010480) = 0;
  iVar9 = *(int *)(iVar2 + iVar9 + -0x11);
  cVar1 = *(char *)(iVar2 + DAT_08010484);
  if ((cVar1 != '\0') &&
     (*(undefined1 *)(iVar2 + DAT_08010484) = 0, uVar4 = DAT_08010498, 0 < iVar9)) {
    puVar8 = (ushort *)(iVar2 + DAT_080104a8);
    puVar6 = puVar8 + iVar9 * 4;
    do {
      *puVar8 = *puVar8 & (ushort)uVar4 | 0x200;
      puVar8 = puVar8 + 4;
    } while (puVar8 != puVar6);
  }
  iVar3 = DAT_08010488;
  iVar5 = thunk_FUN_080169bc(iVar9,DAT_0801048c,DAT_08010488);
  if (iVar5 < 0) {
    iVar5 = FUN_08006118(DAT_080104b8,DAT_080104b4,DAT_080104b0,0xd2,DAT_080104ac);
  }
  else {
    iVar7 = *(int *)(iVar3 + DAT_08010490 + DAT_08010494);
    *(int *)(iVar3 + DAT_08010490 + DAT_08010494) = iVar5;
    uVar4 = DAT_08010498;
    if (iVar5 < iVar7) {
      puVar8 = (ushort *)(iVar5 * 8 + DAT_0801048c);
      puVar6 = (ushort *)(iVar7 * 8 + DAT_0801048c);
      do {
        *puVar8 = *puVar8 & (ushort)uVar4 | 0x200;
        puVar8 = puVar8 + 4;
      } while (puVar6 != puVar8);
      if (cVar1 != '\0') goto LAB_0801046a;
      iVar5 = 0x80 - iVar9;
      if (iVar7 < 0x80 - iVar9) {
        iVar5 = iVar7;
      }
      goto LAB_080103fa;
    }
  }
  if (cVar1 != '\0') {
LAB_0801046a:
    *(undefined4 *)(iVar2 + DAT_0801049c) = 0;
    *(undefined4 *)(iVar2 + DAT_080104a0) = 0x7f;
    return in_lr;
  }
LAB_080103fa:
  if (iVar5 == 0) {
    *(undefined4 *)(iVar2 + DAT_0801049c) = 0x80;
    *(undefined4 *)(iVar2 + DAT_080104a0) = 0;
  }
  else {
    *(int *)(iVar2 + DAT_0801049c) = iVar9;
    *(int *)(iVar2 + DAT_080104a0) = iVar5 + iVar9 + -1;
  }
  return in_lr;
}


// Function: FUN_080104bc

void FUN_080104bc(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0801050c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0801050c);
  iVar1 = (int)&uStack_4 + DAT_0801050c;
  *(undefined4 *)(&stack0x00000004 + DAT_0801050c) = DAT_08010510;
  (&stack0x00000008)[DAT_0801050c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0801050c) = &stack0x00000008 + DAT_0801050c;
  *(undefined4 *)(&stack0x00000000 + DAT_0801050c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0801050c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_0800f3cc(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2),
               *(undefined4 *)(&stack0x00000228 + iVar2),*(undefined4 *)(&stack0x0000022c + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08010514

undefined4 FUN_08010514(uint param_1,int param_2,ushort *param_3)

{
  char *pcVar1;
  char cVar2;
  ushort uVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  uint uVar7;
  uint uVar8;
  char *pcVar9;
  undefined4 in_lr;
  undefined4 local_28;
  uint local_24;
  
  uVar8 = param_1 & 0xff;
  uVar7 = (param_1 << 0x10) >> 0x18;
  pcVar6 = (char *)(param_2 + 2);
  pcVar9 = (char *)(DAT_080107d8 + param_2);
  do {
    iVar4 = FUN_0800d95c(pcVar6 + -2);
    iVar5 = FUN_08009ce8(pcVar6);
    if (iVar5 == 1) {
      if (uVar8 == 1) {
        if (uVar7 < 3) {
          iVar5 = 4;
          if (uVar7 != 0) {
            iVar5 = (uint)(uVar7 == 2) * 8 + 8;
          }
        }
        else {
          if (uVar7 != 3) goto LAB_08010684;
          iVar5 = 0x40;
        }
      }
      else if (uVar8 == 2) {
        if (uVar7 == 2) {
LAB_0801067c:
          iVar5 = 0x10;
        }
        else if (uVar7 < 3) {
          iVar5 = (-(uint)(uVar7 != 1) & 0xfffffffc) + 8;
        }
        else {
          if (uVar7 != 3) {
LAB_0801071a:
            local_24 = uVar7;
                    /* WARNING: Subroutine does not return */
            FUN_08002ad8(DAT_080107fc,DAT_080107f8,DAT_080107f4,0x114,DAT_080107f0,&local_24);
          }
LAB_080106a2:
          iVar5 = 0x40;
        }
      }
      else {
        if (uVar8 != 0) goto LAB_080107be;
        if (uVar7 == 2) goto LAB_0801064a;
        if (uVar7 < 3) {
          iVar5 = ((uVar7 == 0) - 1 & 6) + 2;
        }
        else {
          if (uVar7 != 3) {
LAB_080106aa:
            local_24 = uVar7;
                    /* WARNING: Subroutine does not return */
            FUN_08002ad8(DAT_080107fc,DAT_080107f8,DAT_080107f4,0xea,DAT_080107f0,&local_24);
          }
          iVar5 = 0x80;
        }
      }
    }
    else if (uVar8 == 1) {
      if (2 < uVar7) {
        if (uVar7 == 3) goto LAB_0801064a;
LAB_08010684:
        local_24 = uVar7;
                    /* WARNING: Subroutine does not return */
        FUN_08002ad8(DAT_080107fc,DAT_080107f8,DAT_080107f4,0xff,DAT_080107f0,&local_24);
      }
      iVar5 = 2;
      if (uVar7 != 0) {
        iVar5 = (uint)(uVar7 == 2) * 4 + 4;
      }
    }
    else {
      if (uVar8 == 2) goto LAB_0801061a;
      if (uVar8 != 0) {
LAB_080107be:
        local_24 = uVar8;
                    /* WARNING: Subroutine does not return */
        FUN_08001d30(DAT_080107fc,DAT_080107f8,DAT_080107f4,0x119,DAT_08010800,&local_24);
      }
      if (uVar7 == 2) goto LAB_0801067c;
      if (2 < uVar7) {
        if (uVar7 != 3) goto LAB_080106aa;
        goto LAB_080106a2;
      }
      iVar5 = ((uVar7 == 0) - 1 & 3) + 1;
    }
    while (iVar4 != iVar5) {
      local_28 = FUN_0800d95c(pcVar6 + -2);
      iVar5 = FUN_08009ce8(pcVar6);
      if (iVar5 == 1) {
        if (uVar8 == 1) {
          if (2 < uVar7) {
            local_24 = 0x40;
            goto joined_r0x080107aa;
          }
          local_24 = 4;
          if (uVar7 != 0) {
            local_24 = (uint)(uVar7 == 2) * 8 + 8;
          }
        }
        else if (uVar8 == 2) {
          if (uVar7 == 2) goto LAB_08010770;
          if (2 < uVar7) {
            local_24 = 0x40;
            goto joined_r0x08010716;
          }
          local_24 = (-(uint)(uVar7 != 1) & 0xfffffffc) + 8;
        }
        else {
          if (uVar8 != 0) goto LAB_080107be;
          if (uVar7 == 2) {
            local_24 = 0x20;
          }
          else {
            if (2 < uVar7) {
              local_24 = 0x80;
              goto joined_r0x080107b4;
            }
            uVar7 = -(uint)(uVar7 != 0);
            local_24 = (uVar7 & 6) + 2;
          }
        }
      }
      else if (uVar8 == 1) {
        if (uVar7 < 3) {
          local_24 = 2;
          if (uVar7 != 0) {
            local_24 = (uint)(uVar7 == 2) * 4 + 4;
          }
        }
        else {
          local_24 = 0x20;
joined_r0x080107aa:
          if (uVar7 != 3) goto LAB_08010684;
        }
      }
      else if (uVar8 == 2) {
        if (uVar7 == 2) {
          local_24 = 8;
        }
        else if (uVar7 < 3) {
          uVar7 = (uint)(uVar7 != 1);
          local_24 = (-uVar7 & 0xfffffffe) + 4;
        }
        else {
          local_24 = 0x20;
joined_r0x08010716:
          if (uVar7 != 3) goto LAB_0801071a;
        }
      }
      else {
        if (uVar8 != 0) goto LAB_080107be;
        if (uVar7 == 2) {
LAB_08010770:
          local_24 = 0x10;
        }
        else if (uVar7 < 3) {
          uVar7 = -(uint)(uVar7 != 0);
          local_24 = (uVar7 & 3) + 1;
        }
        else {
          local_24 = 0x40;
joined_r0x080107b4:
          if (uVar7 != 3) goto LAB_080106aa;
        }
      }
      FUN_080104bc(DAT_080107ec,DAT_080107e8,DAT_080107e4,0x558,DAT_080107e0,&local_28,DAT_080107dc,
                   &local_24);
LAB_0801061a:
      if (uVar7 == 2) {
        iVar5 = 8;
      }
      else if (uVar7 < 3) {
        iVar5 = (-(uint)(uVar7 != 1) & 0xfffffffe) + 4;
      }
      else {
        if (uVar7 != 3) goto LAB_0801071a;
LAB_0801064a:
        iVar5 = 0x20;
      }
    }
    uVar3 = FUN_0800d944();
    pcVar1 = pcVar6 + 1;
    cVar2 = *pcVar6;
    pcVar6 = pcVar6 + 4;
    *param_3 = (short)*pcVar1 << 10 | (short)cVar2 << 0xc | uVar3;
    param_3 = param_3 + 1;
    if (pcVar9 == pcVar6) {
      return in_lr;
    }
  } while( true );
}


// Function: FUN_08010804

undefined4 FUN_08010804(int *param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  uint uVar4;
  int *piVar5;
  int iVar6;
  int *piVar7;
  int *piVar8;
  undefined4 in_lr;
  
  uVar4 = 0;
  if ((char)param_1[0x8a] == '\0') {
    uVar4 = (uint)param_2[0xb] >> 0x10;
  }
  uVar4 = param_2[0xb] & 0xffffU | uVar4 << 0x10;
  piVar8 = (int *)param_1[0x86];
  piVar7 = param_1 + 0x87;
  if (piVar8 == piVar7) {
LAB_080108f0:
    if (param_1[3] == param_1[2]) {
                    /* WARNING: Subroutine does not return */
      FUN_0800b794(DAT_08010984,DAT_08010980,DAT_0801097c,0x57,DAT_08010978);
    }
    iVar2 = param_1[4];
    if (iVar2 < param_1[2]) {
      piVar8 = (int *)(*param_1 + iVar2 * 0x20);
      *piVar8 = (int)(piVar8 + 8);
      param_1[4] = iVar2 + 1;
    }
    piVar5 = (int *)FUN_080113b4(param_1);
    *piVar5 = 0;
    piVar5[3] = 0;
    piVar5[6] = 0;
    piVar5[7] = 0;
    piVar5[5] = (int)(piVar5 + 3);
    piVar5[4] = (int)(piVar5 + 5);
    iVar2 = param_1[0x87];
    piVar5[2] = uVar4;
    *(int **)(iVar2 + 4) = piVar5;
    *piVar5 = iVar2;
    piVar5[1] = (int)piVar7;
    param_1[0x87] = (int)piVar5;
  }
  else {
    iVar2 = 0;
    piVar5 = piVar8;
    do {
      piVar5 = (int *)piVar5[1];
      iVar2 = iVar2 + 1;
    } while (piVar7 != piVar5);
    do {
      do {
        iVar1 = iVar2;
        iVar2 = iVar1 >> 1;
        piVar3 = piVar8;
        iVar6 = iVar2;
        if (iVar2 == 0) {
          if ((uint)piVar8[2] < uVar4) {
            piVar8 = (int *)piVar8[1];
          }
          goto LAB_08010880;
        }
        do {
          iVar6 = iVar6 + -1;
          piVar3 = (int *)piVar3[1];
        } while (iVar6 != 0);
      } while (uVar4 <= (uint)piVar3[2]);
      iVar2 = (iVar1 - iVar2) + -1;
      piVar8 = (int *)piVar3[1];
    } while (0 < iVar2);
LAB_08010880:
    if (piVar5 == piVar8) goto LAB_080108f0;
    if (piVar8[2] == uVar4) {
      iVar2 = piVar8[7] + 1;
      goto LAB_080108cc;
    }
    if (param_1[3] == param_1[2]) {
                    /* WARNING: Subroutine does not return */
      FUN_0800b794(DAT_08010984,DAT_08010980,DAT_0801097c,0x5e,DAT_08010978);
    }
    iVar2 = param_1[4];
    if (iVar2 < param_1[2]) {
      piVar7 = (int *)(*param_1 + iVar2 * 0x20);
      *piVar7 = (int)(piVar7 + 8);
      param_1[4] = iVar2 + 1;
    }
    piVar5 = (int *)FUN_080113b4(param_1);
    *piVar5 = 0;
    piVar5[3] = 0;
    piVar5[6] = 0;
    piVar5[7] = 0;
    piVar5[5] = (int)(piVar5 + 3);
    iVar2 = *piVar8;
    piVar5[2] = uVar4;
    piVar5[4] = (int)(piVar5 + 5);
    *(int **)(iVar2 + 4) = piVar5;
    *piVar5 = iVar2;
    piVar5[1] = (int)piVar8;
    *piVar8 = (int)piVar5;
  }
  iVar2 = 1;
  param_1[0x89] = param_1[0x89] + 1;
  piVar8 = piVar5;
LAB_080108cc:
  piVar7 = (int *)piVar8[4];
  iVar6 = *piVar7;
  *(int **)(iVar6 + 4) = param_2;
  param_2[1] = (int)piVar7;
  *param_2 = iVar6;
  *piVar7 = (int)param_2;
  piVar8[7] = iVar2;
  *(short *)((int)param_2 + 0x3a) = (short)((int)piVar8 - (int)(param_1 + 0x85) >> 5);
  return in_lr;
}


// Function: FUN_08010988

undefined8 FUN_08010988(undefined4 *param_1,byte *param_2,undefined2 *param_3,undefined1 *param_4)

{
  undefined1 uVar1;
  byte bVar2;
  char cVar3;
  ushort uVar4;
  undefined4 *puVar5;
  int iVar6;
  int *piVar7;
  undefined4 uVar8;
  ushort uVar9;
  int *piVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  undefined4 in_lr;
  
  piVar7 = DAT_08010b30;
  if (DAT_08010b30[2] == DAT_08010b30[3]) {
                    /* WARNING: Subroutine does not return */
    FUN_080030c8(DAT_08010b54,DAT_08010b50,DAT_08010b4c,0x119,DAT_08010b48);
  }
  iVar11 = DAT_08010b30[4];
  if (iVar11 < DAT_08010b30[2]) {
    piVar10 = (int *)(*DAT_08010b30 + iVar11 * 0x40);
    *piVar10 = (int)(piVar10 + 0x10);
    piVar7[4] = iVar11 + 1;
  }
  puVar5 = (undefined4 *)FUN_080113b4();
  *puVar5 = 0;
  puVar5[1] = 0;
  puVar5[2] = 0;
  puVar5[3] = 0;
  uVar8 = param_1[1];
  puVar5[6] = *param_1;
  puVar5[7] = uVar8;
  puVar5[0xb] = DAT_08010b34;
  *(undefined2 *)(puVar5 + 0xc) = *param_3;
  puVar5[8] = 0;
  puVar5[9] = 0;
  puVar5[10] = 1;
  uVar1 = *param_4;
  *param_3 = 0xffff;
  *(undefined1 *)((int)puVar5 + 0x32) = 1;
  *param_4 = 0xff;
  *(undefined1 *)(puVar5 + 0xd) = uVar1;
  *(undefined1 *)((int)puVar5 + 0x35) = 1;
  *(undefined1 *)((int)puVar5 + 0x36) = 0;
  *(undefined1 *)((int)puVar5 + 0x37) = 0;
  *(undefined1 *)(puVar5 + 0xe) = 0;
  *(undefined1 *)((int)puVar5 + 0x39) = 0;
  *(undefined1 *)(puVar5 + 0xf) = 0xff;
  *(undefined1 *)((int)puVar5 + 0x3f) = 0xb0;
  uVar4 = FUN_0800d944();
  cVar3 = *(char *)(puVar5 + 0xd);
  iVar11 = FUN_08009ce8(puVar5 + 0xd);
  iVar6 = FUN_08007418();
  uVar12 = iVar6 << 10 | iVar11 << 0xd | (uint)*param_2 << 0xe;
  uVar9 = (ushort)uVar12;
  *(ushort *)(puVar5 + 4) = uVar9;
  bVar2 = param_2[1];
  *(ushort *)(puVar5 + 5) = (short)cVar3 << 0xc | uVar4 | 0xc00;
  uVar4 = (ushort)(((uint)bVar2 << 0x1e) >> 0x10);
  *(ushort *)((int)puVar5 + 0x12) = uVar4;
  iVar11 = (((uVar12 << 0x10) >> 0x1e) * 4 + (bVar2 & 3)) * 2;
  uVar13 = (uint)*(byte *)(DAT_08010b38 + iVar11);
  uVar12 = (uint)*(byte *)(iVar11 + DAT_08010b38 + 1);
  if ((int)((uint)*(byte *)((int)puVar5 + 0x3f) << 0x1d) < 0) {
    uVar13 = uVar13 << 1;
    uVar12 = uVar12 << 1;
  }
  iVar6 = (int)(uVar13 << 0x17) >> 0x18;
  *(char *)((int)puVar5 + 0x3d) = (char)((uVar13 << 0x17) >> 0x18);
  iVar11 = (int)(uVar12 << 0x17) >> 0x18;
  *(char *)((int)puVar5 + 0x3e) = (char)((uVar12 << 0x17) >> 0x18);
  iVar15 = (int)puVar5[6] >> 0xc;
  iVar14 = (int)puVar5[7] >> 0xc;
  if (*(char *)((int)puVar5 + 0x39) != '\0') {
    piVar7 = (int *)FUN_08006ca8(puVar5 + 0xe);
    iVar15 = iVar15 - (*piVar7 >> 0xc);
    iVar14 = iVar14 - (piVar7[1] >> 0xc);
    iVar6 = (int)*(char *)((int)puVar5 + 0x3d);
    iVar11 = (int)*(char *)((int)puVar5 + 0x3e);
    uVar4 = *(ushort *)((int)puVar5 + 0x12);
    uVar9 = *(ushort *)(puVar5 + 4) & 0xff00;
  }
  iVar6 = (iVar15 + 0x78) - iVar6;
  puVar5[8] = iVar6;
  iVar15 = DAT_08010b3c;
  iVar11 = (iVar14 + 0x50) - iVar11;
  *(ushort *)((int)puVar5 + 0x12) = uVar4 & 0xfe00 | (ushort)iVar6 & 0x1ff;
  *(ushort *)(puVar5 + 4) = uVar9 | (ushort)iVar11 & 0xff;
  puVar5[9] = iVar11;
  FUN_08010804(iVar15,puVar5);
  *(undefined2 *)(iVar15 + DAT_08010b40 + DAT_08010b44) = 0x101;
  return CONCAT44(in_lr,puVar5);
}


// Function: FUN_08010b58

undefined8 FUN_08010b58(undefined4 *param_1,int param_2,undefined4 param_3,undefined4 param_4)

{
  undefined4 uVar1;
  undefined4 in_lr;
  undefined1 auStack_20 [4];
  undefined1 auStack_1c [4];
  undefined4 local_18;
  undefined4 local_14;
  
  local_18 = param_3;
  local_14 = param_4;
  FUN_0800f23c(auStack_1c);
  FUN_0800b0cc(auStack_20,param_2 + 0xc);
  uVar1 = FUN_08010988(&local_18,param_2 + 0x18,auStack_1c,auStack_20);
  *param_1 = uVar1;
  FUN_0800b3c0(auStack_20);
  FUN_0800e4a0(auStack_1c);
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08010b9c

undefined8 FUN_08010b9c(int param_1)

{
  char cVar1;
  int *piVar2;
  undefined4 *puVar3;
  undefined4 uVar4;
  int *piVar5;
  int iVar6;
  undefined4 uVar7;
  undefined4 in_lr;
  undefined2 local_1c [4];
  
  piVar2 = DAT_08010cf4;
  if (DAT_08010cf4[2] == DAT_08010cf4[3]) {
                    /* WARNING: Subroutine does not return */
    FUN_080030c8(DAT_08010d14,DAT_08010d10,DAT_08010d0c,0x136,DAT_08010d08);
  }
  iVar6 = DAT_08010cf4[4];
  if (iVar6 < DAT_08010cf4[2]) {
    piVar5 = (int *)(*DAT_08010cf4 + iVar6 * 0x40);
    *piVar5 = (int)(piVar5 + 0x10);
    piVar2[4] = iVar6 + 1;
  }
  puVar3 = (undefined4 *)FUN_080113b4();
  *puVar3 = 0;
  puVar3[1] = 0;
  puVar3[2] = 0;
  puVar3[3] = 0;
  uVar4 = *(undefined4 *)(param_1 + 0x24);
  puVar3[6] = *(undefined4 *)(param_1 + 0x20);
  puVar3[7] = uVar4;
  uVar4 = DAT_08010cf8;
  puVar3[10] = 1;
  uVar7 = *(undefined4 *)(param_1 + 0x30);
  *(short *)((int)puVar3 + 0x2e) = (short)*(undefined4 *)(param_1 + 0x2c);
  *(short *)(puVar3 + 0xb) = (short)uVar7 + (short)uVar4;
  puVar3[8] = 0;
  puVar3[9] = 0;
  FUN_0800fc8c(local_1c,param_1);
  *(undefined2 *)(puVar3 + 0xc) = local_1c[0];
  local_1c[0] = 0xffff;
  *(undefined1 *)((int)puVar3 + 0x32) = 1;
  FUN_0800e4a0(local_1c);
  FUN_0800fc20(local_1c,param_1);
  *(undefined1 *)(puVar3 + 0xd) = (undefined1)local_1c[0];
  local_1c[0] = CONCAT11(local_1c[0]._1_1_,0xff);
  *(undefined1 *)((int)puVar3 + 0x35) = 1;
  FUN_0800b3c0(local_1c);
  *(undefined1 *)((int)puVar3 + 0x36) = 0;
  cVar1 = *(char *)(param_1 + 0x3b);
  *(char *)((int)puVar3 + 0x37) = cVar1;
  if (cVar1 != '\0') {
    *(undefined1 *)((int)puVar3 + 0x36) = *(undefined1 *)(param_1 + 0x3a);
    *(undefined1 *)(param_1 + 0x3a) = 0xff;
    FUN_0800b894(param_1 + 0x3a);
    *(undefined1 *)(param_1 + 0x3b) = 0;
  }
  *(undefined1 *)(puVar3 + 0xe) = 0;
  cVar1 = *(char *)(param_1 + 0x3d);
  *(char *)((int)puVar3 + 0x39) = cVar1;
  if (cVar1 != '\0') {
    *(undefined1 *)(puVar3 + 0xe) = *(undefined1 *)(param_1 + 0x3c);
    *(undefined1 *)(param_1 + 0x3c) = 0xff;
    FUN_08006c70(param_1 + 0x3c);
    *(undefined1 *)(param_1 + 0x3d) = 0;
  }
  *(undefined1 *)(puVar3 + 0xf) = 0xff;
  *(byte *)((int)puVar3 + 0x3f) =
       *(char *)(param_1 + 0x44) << 3 | *(byte *)(param_1 + 0x40) & 3 |
       *(char *)(param_1 + 0x46) << 4 | *(char *)(param_1 + 0x47) << 5 |
       *(char *)(param_1 + 0x46) << 7;
  FUN_0800fd2c(puVar3,param_1);
  iVar6 = DAT_08010cfc;
  FUN_08010804(DAT_08010cfc,puVar3);
  if ((int)((uint)*(byte *)((int)puVar3 + 0x3f) << 0x1b) < 0) {
    *(undefined2 *)(iVar6 + DAT_08010d00 + DAT_08010d04) = 0x101;
  }
  return CONCAT44(in_lr,puVar3);
}


// Function: FUN_08010d18

undefined8 FUN_08010d18(undefined4 *param_1,undefined4 param_2)

{
  undefined4 uVar1;
  undefined4 in_lr;
  
  uVar1 = FUN_08010b9c(param_2);
  *param_1 = uVar1;
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08010d2c

undefined4 FUN_08010d2c(int *param_1)

{
  int *piVar1;
  int *piVar2;
  int *extraout_r1;
  int iVar3;
  int iVar4;
  int *piVar5;
  int iVar6;
  int iVar7;
  undefined4 in_lr;
  
  iVar3 = param_1[10];
  param_1[10] = iVar3 + -1;
  iVar4 = DAT_08010e64;
  if (iVar3 + -1 == 0) {
    piVar2 = (int *)(*(short *)((int)param_1 + 0x3a) * 0x20 + DAT_08010e64);
    if (piVar2[7] == 0) {
LAB_08010e3a:
                    /* WARNING: Subroutine does not return */
      FUN_08001dd8(DAT_08010e80,DAT_08010ea0,DAT_08010e9c,DAT_08010ea4,DAT_08010e98);
    }
    piVar1 = (int *)param_1[1];
    iVar6 = *param_1;
    iVar3 = piVar2[7] + -1;
    *(int **)(iVar6 + 4) = piVar1;
    *piVar1 = iVar6;
    piVar2[7] = iVar3;
    if (iVar3 == 0) goto LAB_08010dee;
    while( true ) {
      if (*(char *)((int)param_1 + 0x37) != '\0') {
        FUN_0800bc6c((int)*(char *)((int)param_1 + 0x36),param_1 + 2);
      }
      if ((int)((uint)*(byte *)((int)param_1 + 0x3f) << 0x1b) < 0) {
        *(ushort *)(param_1 + 4) = *(ushort *)(param_1 + 4) & (ushort)DAT_08010e6c | 0x200;
        piVar2 = DAT_08010e68;
        *(undefined1 *)((int)DAT_08010e68 + DAT_08010e70) = 1;
        iVar4 = *piVar2;
      }
      else {
        iVar4 = *DAT_08010e68;
        piVar2 = DAT_08010e68;
      }
      if ((-1 < (int)param_1 - iVar4) && ((int)param_1 - iVar4 <= (piVar2[2] + -1) * 0x40)) break;
      do {
        iVar4 = DAT_08010e78;
        FUN_080011bc(DAT_08010e80,DAT_08010e7c,DAT_08010e78,0x6b,DAT_08010e74);
        piVar2 = extraout_r1;
LAB_08010dee:
        iVar3 = DAT_08010e88;
        iVar4 = iVar4 + DAT_08010e84;
        iVar6 = *(int *)(iVar4 + DAT_08010e88);
        if (iVar6 == 0) goto LAB_08010e3a;
        piVar1 = (int *)piVar2[1];
        iVar7 = *piVar2;
        *(int **)(iVar7 + 4) = piVar1;
        *piVar1 = iVar7;
        *(int *)(iVar4 + iVar3) = iVar6 + -1;
        iVar3 = (int)piVar2 - *(int *)(iVar4 + DAT_08010e8c);
      } while ((iVar3 < 0) || ((*(int *)(iVar4 + DAT_08010e90) + -1) * 0x20 < iVar3));
      piVar1 = (int *)piVar2[4];
      while (piVar1 != piVar2 + 5) {
        piVar5 = (int *)piVar1[1];
        *piVar1 = 0;
        piVar1[1] = 0;
        piVar1 = piVar5;
      }
      FUN_080112d4(DAT_08010e94);
    }
    if (*(char *)((int)param_1 + 0x39) != '\0') {
      FUN_08006c70();
    }
    if (*(char *)((int)param_1 + 0x37) != '\0') {
      FUN_0800b894((int)param_1 + 0x36);
    }
    if (*(char *)((int)param_1 + 0x35) != '\0') {
      FUN_0800b3c0();
    }
    if (*(char *)((int)param_1 + 0x32) != '\0') {
      FUN_0800e4a0();
    }
    FUN_080112d4(piVar2,param_1);
  }
  return in_lr;
}


// Function: FUN_08010ea8

undefined8 FUN_08010ea8(int *param_1)

{
  undefined4 in_lr;
  
  if (*param_1 != 0) {
    FUN_08010d2c();
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08010ec0

void FUN_08010ec0(undefined4 *param_1,undefined4 param_2)

{
  *param_1 = param_2;
  param_1[1] = 6;
  return;
}


// Function: FUN_08010ec8

undefined4 FUN_08010ec8(undefined4 *param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  int iVar3;
  int iVar4;
  int *unaff_r4;
  int iVar5;
  char in_r12;
  undefined4 in_lr;
  int local_14 [2];
  
  if (param_2 == (char *)0x0) {
    FUN_08001294(DAT_08010f58,DAT_08010f54,DAT_08010f50,0x49,DAT_08010f4c);
LAB_08010f1e:
    iVar3 = 0;
  }
  else {
    in_r12 = *param_2;
    unaff_r4 = (int *)*param_1;
    pcVar2 = param_2;
    if (in_r12 == '\0') goto LAB_08010f1e;
    do {
      pcVar1 = pcVar2 + 1;
      pcVar2 = pcVar2 + 1;
    } while (*pcVar1 != '\0');
    iVar3 = (int)pcVar2 - (int)param_2;
  }
  iVar5 = unaff_r4[1] + iVar3;
  local_14[0] = iVar5;
  if (unaff_r4[2] < iVar5) {
    unaff_r4 = unaff_r4 + 2;
    iVar3 = DAT_08010f64;
    iVar4 = DAT_08010f70;
    pcVar2 = (char *)FUN_08000290(DAT_08010f6c,DAT_08010f68,DAT_08010f64,DAT_08010f70,DAT_08010f60,
                                  local_14,DAT_08010f5c,unaff_r4);
  }
  else {
    iVar4 = *unaff_r4;
    pcVar2 = (char *)(iVar4 + unaff_r4[1]);
    if (1 < iVar3) {
      thunk_FUN_080169b0();
      iVar4 = *unaff_r4;
      goto LAB_08010f00;
    }
  }
  if (iVar3 == 1) {
    *pcVar2 = in_r12;
    iVar4 = *unaff_r4;
  }
LAB_08010f00:
  *(undefined1 *)(iVar4 + iVar5) = 0;
  unaff_r4[1] = iVar5;
  return in_lr;
}


// Function: FUN_08010f74

undefined4 FUN_08010f74(undefined4 *param_1,undefined4 param_2)

{
  undefined1 *puVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int unaff_r5;
  int iVar5;
  undefined4 in_lr;
  undefined4 uVar6;
  undefined8 uVar7;
  int aiStack_5c [2];
  undefined4 uStack_54;
  int iStack_50;
  undefined4 uStack_4c;
  undefined4 local_48;
  int *local_44;
  undefined4 local_40;
  int *local_3c;
  int local_34;
  undefined1 local_30 [36];
  
  local_34 = FUN_08012c80(param_2,local_30);
  piVar4 = (int *)*param_1;
  if (local_34 < 0) {
    local_44 = &local_34;
    local_48 = uRam08010ffc;
    FUN_08001168(uRam08011008,uRam08011004,uRam08011000,0x5c);
    iVar3 = local_34;
  }
  else {
    unaff_r5 = local_34 + piVar4[1];
    iVar3 = unaff_r5;
    if (unaff_r5 <= piVar4[2]) {
      iVar3 = *piVar4;
      puVar1 = (undefined1 *)(iVar3 + piVar4[1]);
      if (local_34 < 2) {
        if (local_34 == 1) {
          *puVar1 = local_30[0];
          iVar3 = *piVar4;
        }
      }
      else {
        local_34 = unaff_r5;
        thunk_FUN_080169b0(puVar1,local_30);
        iVar3 = *piVar4;
      }
      *(undefined1 *)(iVar3 + unaff_r5) = 0;
      piVar4[1] = unaff_r5;
      return in_lr;
    }
  }
  local_34 = iVar3;
  local_40 = uRam0801100c;
  local_44 = &local_34;
  local_3c = piVar4 + 2;
  local_48 = uRam08011010;
  uVar6 = 0x8010ffd;
  FUN_08000290(uRam0801101c,uRam08011018,uRam08011014,uRam08011020);
  uStack_54 = 0;
  iVar3 = iRam00000004 - (int)puRam00000000;
  piVar4 = *(int **)(unaff_r5 << 0x17);
  aiStack_5c[0] = iVar3;
  iStack_50 = unaff_r5;
  uStack_4c = uVar6;
  if (puRam00000000 == (undefined1 *)0x0) {
    FUN_08001294(DAT_080110bc,DAT_080110b8,DAT_080110b4,0x5b,DAT_080110b0);
LAB_08011074:
    FUN_08001168(DAT_080110c4,DAT_080110b8,DAT_080110b4,0x5c,DAT_080110c0,aiStack_5c);
    iVar5 = unaff_r5;
LAB_08011088:
    piVar4 = piVar4 + 2;
    iVar3 = DAT_080110d0;
    puVar1 = DAT_080110dc;
    uVar7 = FUN_08000290(DAT_080110d8,DAT_080110d4,DAT_080110d0,DAT_080110dc,DAT_080110cc,aiStack_5c
                         ,DAT_080110c8,piVar4);
  }
  else {
    if (iVar3 < 0) goto LAB_08011074;
    iVar5 = iVar3 + piVar4[1];
    aiStack_5c[0] = iVar5;
    if (piVar4[2] < iVar5) goto LAB_08011088;
    iVar2 = *piVar4 + piVar4[1];
    uVar7 = CONCAT44(*piVar4,iVar2);
    puVar1 = puRam00000000;
    if (1 < iVar3) {
      thunk_FUN_080169b0(iVar2,puRam00000000);
      iVar2 = *piVar4;
      goto LAB_08011056;
    }
  }
  iVar2 = (int)((ulonglong)uVar7 >> 0x20);
  if (iVar3 == 1) {
    *(undefined1 *)uVar7 = *puVar1;
    iVar2 = *piVar4;
  }
LAB_08011056:
  *(undefined1 *)(iVar2 + iVar5) = 0;
  piVar4[1] = iVar5;
  return uStack_4c;
}


// Function: FUN_08011024

undefined4 FUN_08011024(undefined4 *param_1,undefined4 *param_2)

{
  int iVar1;
  int iVar2;
  undefined1 *puVar3;
  int *piVar4;
  int unaff_r5;
  undefined4 in_lr;
  undefined8 uVar5;
  int local_14 [2];
  
  puVar3 = (undefined1 *)*param_2;
  iVar2 = param_2[1] - (int)puVar3;
  piVar4 = (int *)*param_1;
  local_14[0] = iVar2;
  if (puVar3 == (undefined1 *)0x0) {
    FUN_08001294(DAT_080110bc,DAT_080110b8,DAT_080110b4,0x5b,DAT_080110b0);
LAB_08011074:
    FUN_08001168(DAT_080110c4,DAT_080110b8,DAT_080110b4,0x5c,DAT_080110c0,local_14);
LAB_08011088:
    piVar4 = piVar4 + 2;
    iVar2 = DAT_080110d0;
    puVar3 = DAT_080110dc;
    uVar5 = FUN_08000290(DAT_080110d8,DAT_080110d4,DAT_080110d0,DAT_080110dc,DAT_080110cc,local_14,
                         DAT_080110c8,piVar4);
  }
  else {
    if (iVar2 < 0) goto LAB_08011074;
    unaff_r5 = iVar2 + piVar4[1];
    local_14[0] = unaff_r5;
    if (piVar4[2] < unaff_r5) goto LAB_08011088;
    iVar1 = *piVar4 + piVar4[1];
    uVar5 = CONCAT44(*piVar4,iVar1);
    if (1 < iVar2) {
      thunk_FUN_080169b0(iVar1,puVar3);
      iVar1 = *piVar4;
      goto LAB_08011056;
    }
  }
  iVar1 = (int)((ulonglong)uVar5 >> 0x20);
  if (iVar2 == 1) {
    *(undefined1 *)uVar5 = *puVar3;
    iVar1 = *piVar4;
  }
LAB_08011056:
  *(undefined1 *)(iVar1 + unaff_r5) = 0;
  piVar4[1] = unaff_r5;
  return in_lr;
}


// Function: FUN_080110e0

/* WARNING: Removing unreachable block (ram,0x0801119a) */
/* WARNING: Removing unreachable block (ram,0x0801120e) */
/* WARNING: Removing unreachable block (ram,0x080111a8) */
/* WARNING: Removing unreachable block (ram,0x08011222) */
/* WARNING: Removing unreachable block (ram,0x080111b4) */
/* WARNING: Removing unreachable block (ram,0x080111d8) */
/* WARNING: Removing unreachable block (ram,0x080111be) */
/* WARNING: Removing unreachable block (ram,0x080111c2) */
/* WARNING: Removing unreachable block (ram,0x080111c4) */
/* WARNING: Removing unreachable block (ram,0x080111dc) */
/* WARNING: Removing unreachable block (ram,0x080111e0) */
/* WARNING: Removing unreachable block (ram,0x080111ca) */

undefined4 FUN_080110e0(undefined4 *param_1,undefined4 param_2)

{
  undefined1 *puVar1;
  undefined4 uVar2;
  int iVar3;
  int *piVar4;
  int unaff_r5;
  undefined4 in_lr;
  code *pcVar5;
  int aiStack_78 [9];
  undefined4 uStack_54;
  int iStack_50;
  code *UNRECOVERED_JUMPTABLE;
  undefined4 local_48;
  int *local_44;
  undefined4 local_40;
  int *local_3c;
  int local_34;
  undefined1 local_30 [36];
  
  local_34 = FUN_08012bb0(param_2,local_30);
  piVar4 = (int *)*param_1;
  if (local_34 < 0) {
    local_44 = &local_34;
    local_48 = uRam08011168;
    FUN_08001168(uRam08011174,uRam08011170,uRam0801116c,0x5c);
    iVar3 = local_34;
  }
  else {
    unaff_r5 = local_34 + piVar4[1];
    iVar3 = unaff_r5;
    if (unaff_r5 <= piVar4[2]) {
      iVar3 = *piVar4;
      puVar1 = (undefined1 *)(iVar3 + piVar4[1]);
      if (local_34 < 2) {
        if (local_34 == 1) {
          *puVar1 = local_30[0];
          iVar3 = *piVar4;
        }
      }
      else {
        local_34 = unaff_r5;
        thunk_FUN_080169b0(puVar1,local_30);
        iVar3 = *piVar4;
      }
      *(undefined1 *)(iVar3 + unaff_r5) = 0;
      piVar4[1] = unaff_r5;
      return in_lr;
    }
  }
  local_34 = iVar3;
  local_40 = uRam08011178;
  local_44 = &local_34;
  local_3c = piVar4 + 2;
  local_48 = uRam0801117c;
  pcVar5 = (code *)0x8011169;
  FUN_08000290(uRam08011188,uRam08011184,uRam08011180,uRam0801118c);
  uStack_54 = 0;
  piVar4 = *(int **)(unaff_r5 << 0x17);
  iVar3 = piVar4[1] + 7;
  aiStack_78[0] = iVar3;
  iStack_50 = unaff_r5;
  UNRECOVERED_JUMPTABLE = pcVar5;
  if (iVar3 <= piVar4[2]) {
    thunk_FUN_080169e0(*piVar4 + piVar4[1],DAT_08011250,7);
    *(undefined1 *)(*piVar4 + iVar3) = 0;
    piVar4[1] = iVar3;
                    /* WARNING: Could not recover jumptable at 0x080111d6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (*UNRECOVERED_JUMPTABLE)();
    return uVar2;
  }
  do {
    piVar4 = piVar4 + 2;
    FUN_08000290(DAT_08011270,DAT_0801126c,DAT_08011268,DAT_08011278,DAT_08011274,aiStack_78,
                 DAT_08011264,piVar4);
  } while( true );
}


// Function: FUN_08011190

void FUN_08011190(undefined4 *param_1,int param_2)

{
  int *piVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  code *UNRECOVERED_JUMPTABLE;
  bool bVar5;
  int local_34;
  int local_30 [9];
  
  if (param_2 == 0) {
    piVar3 = (int *)*param_1;
    iVar4 = piVar3[1] + 7;
    local_30[0] = iVar4;
    if (piVar3[2] < iVar4) goto LAB_0801123e;
    thunk_FUN_080169e0(*piVar3 + piVar3[1],DAT_08011250,7);
    *(undefined1 *)(*piVar3 + iVar4) = 0;
    piVar3[1] = iVar4;
    goto LAB_080111d0;
  }
  local_34 = FUN_08012c50(param_2,local_30);
  piVar3 = (int *)*param_1;
  if (local_34 < 0) {
    FUN_08001168(DAT_08011260,DAT_0801125c,DAT_08011258,0x5c,DAT_08011254,&local_34);
    iVar4 = local_34;
LAB_08011222:
    local_34 = iVar4;
    piVar1 = &local_34;
    do {
      piVar3 = piVar3 + 2;
      FUN_08000290(DAT_08011270,DAT_0801126c,DAT_08011268,DAT_08011278,DAT_08011274,piVar1,
                   DAT_08011264,piVar3);
LAB_0801123e:
      piVar1 = local_30;
    } while( true );
  }
  iVar4 = local_34 + piVar3[1];
  if (piVar3[2] < iVar4) goto LAB_08011222;
  iVar2 = *piVar3;
  piVar1 = (int *)(iVar2 + piVar3[1]);
  if (local_30 < piVar1) {
    if (local_34 < 2) goto LAB_080111dc;
LAB_080111c4:
    local_34 = iVar4;
    thunk_FUN_080169b0(piVar1,local_30);
    iVar2 = *piVar3;
  }
  else {
    if (1 < local_34) goto LAB_080111c4;
LAB_080111dc:
    bVar5 = local_34 == 1;
    local_34 = iVar4;
    if (bVar5) {
      *(undefined1 *)piVar1 = (undefined1)local_30[0];
      iVar2 = *piVar3;
    }
  }
  *(undefined1 *)(iVar2 + iVar4) = 0;
  piVar3[1] = iVar4;
LAB_080111d0:
                    /* WARNING: Could not recover jumptable at 0x080111d6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_0801127c

undefined4 FUN_0801127c(undefined4 *param_1,undefined1 param_2)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  undefined4 in_lr;
  
  piVar2 = (int *)*param_1;
  iVar3 = piVar2[1];
  if (iVar3 != piVar2[2]) {
    iVar1 = *piVar2;
    *(undefined1 *)(iVar1 + iVar3) = param_2;
    ((undefined1 *)(iVar1 + iVar3))[1] = 0;
    piVar2[1] = iVar3 + 1;
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08000358(DAT_080112bc,DAT_080112b8,DAT_080112b4,DAT_080112c0,DAT_080112b0);
}


// Function: FUN_080112c4

void FUN_080112c4(undefined4 *param_1,undefined4 param_2,undefined4 param_3)

{
  *param_1 = param_2;
  param_1[1] = param_2;
  param_1[2] = param_3;
  param_1[3] = 0;
  param_1[4] = 0;
  return;
}


// Function: FUN_080112d4

void FUN_080112d4(int param_1,undefined4 *param_2)

{
  *param_2 = *(undefined4 *)(param_1 + 4);
  *(undefined4 **)(param_1 + 4) = param_2;
  *(int *)(param_1 + 0xc) = *(int *)(param_1 + 0xc) + -1;
  return;
}


// Function: FUN_080112e4

void FUN_080112e4(undefined4 *param_1)

{
  do {
  } while (*DAT_08011300 != *DAT_08011300);
  *param_1 = CONCAT22(*DAT_08011300,*DAT_08011304);
  return;
}


// Function: FUN_08011308

undefined8 FUN_08011308(int *param_1)

{
  undefined4 in_lr;
  
  do {
  } while (*DAT_0801132c != *DAT_0801132c);
  return CONCAT44(in_lr,CONCAT22(*DAT_0801132c,*DAT_08011330) - *param_1);
}


// Function: FUN_08011334

undefined4 FUN_08011334(undefined4 *param_1)

{
  undefined4 in_lr;
  
  do {
  } while (*DAT_08011354 != *DAT_08011354);
  *param_1 = CONCAT22(*DAT_08011354,*DAT_08011358);
  return in_lr;
}


// Function: FUN_0801135c

undefined4 FUN_0801135c(int *param_1)

{
  undefined2 *puVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  undefined4 in_lr;
  
  iVar2 = param_1[1];
  iVar4 = *param_1;
  *DAT_080113a4 = (short)DAT_080113a8;
  puVar1 = DAT_080113ac;
  for (; iVar2 != 0; iVar2 = iVar2 - iVar3) {
    iVar3 = iVar2;
    if (0x100 < iVar2) {
      iVar3 = 0x100;
    }
    thunk_FUN_0801690c(DAT_080113b0,iVar4,iVar3);
    *puVar1 = 0x102;
    iVar4 = iVar4 + iVar3;
  }
  return in_lr;
}


// Function: FUN_080113b4

undefined8 FUN_080113b4(int param_1)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 in_lr;
  
  if (*(int *)(param_1 + 0xc) != *(int *)(param_1 + 8)) {
    iVar3 = *(int *)(param_1 + 0xc) + 1;
    puVar1 = *(undefined4 **)(param_1 + 4);
    if (*(int *)(param_1 + 8) == iVar3) {
      uVar2 = 0;
    }
    else {
      uVar2 = *puVar1;
    }
    *(undefined4 *)(param_1 + 4) = uVar2;
    *(int *)(param_1 + 0xc) = iVar3;
    return CONCAT44(in_lr,puVar1);
  }
                    /* WARNING: Subroutine does not return */
  FUN_080068c4(DAT_080113f8,DAT_080113f4,DAT_080113f0,0x33,DAT_080113ec);
}


// Function: FUN_080113fc

longlong FUN_080113fc(int param_1,undefined1 param_2)

{
  byte bVar1;
  int iVar2;
  uint in_lr;
  
  iVar2 = DAT_08011430;
  if (param_1 == 0x2a) {
    bVar1 = *(byte *)(DAT_08011430 + 0x4f);
    if (bVar1 < 8) {
      *(undefined1 *)(DAT_08011430 + (uint)bVar1 + 0x44) = param_2;
      *(byte *)(iVar2 + 0x4f) = bVar1 + 1;
    }
  }
  return (ulonglong)in_lr << 0x20;
}


// Function: FUN_08011434

undefined4 FUN_08011434(void)

{
  int *piVar1;
  undefined4 in_lr;
  undefined1 local_34 [4];
  undefined4 local_30;
  undefined4 local_2c;
  int local_28;
  int local_24;
  int local_20;
  undefined4 local_1c;
  int local_18;
  undefined4 local_14;
  
  piVar1 = DAT_080114a0;
  thunk_FUN_080168dc(DAT_080114a0,0,0x54);
  *piVar1 = (int)(piVar1 + 2);
  FUN_080112c4(piVar1 + 2,piVar1 + 7,4);
  *(undefined2 *)(piVar1 + 0x14) = 0;
  *(undefined1 *)((int)piVar1 + 0x52) = 0;
  local_14 = DAT_080114ac;
  local_34[0] = 3;
  local_30 = 0x14;
  local_2c = 0x14;
  local_24 = DAT_080114a4 + 800;
  local_20 = DAT_080114a4 + 0x550;
  local_1c = DAT_080114a8;
  local_28 = DAT_080114a4;
  local_18 = DAT_080114a4 + 0x690;
  piVar1[0x13] = 0;
  FUN_080150a0(local_34);
  return in_lr;
}


// Function: FUN_080114b0

void FUN_080114b0(void)

{
  undefined2 *puVar1;
  
  puVar1 = DAT_080114c0;
  *(undefined2 *)(DAT_080114c4 + 0x4c) = *DAT_080114c0;
  *puVar1 = 0;
  return;
}


// Function: FUN_080114c8

undefined4 FUN_080114c8(int param_1)

{
  byte bVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 in_lr;
  
  uVar3 = DAT_08011530;
  iVar2 = DAT_0801152c;
  if (*(char *)(DAT_0801152c + 0x52) == '\0') {
    if (param_1 != 0) {
      *(undefined1 *)(DAT_0801152c + 0x52) = 1;
      FUN_08013c70(uVar3);
    }
  }
  else {
    bVar1 = *(byte *)(DAT_0801152c + 0x4f);
    *(undefined1 *)(DAT_0801152c + 0x4f) = 0;
    if (param_1 == 0) {
      *(undefined1 *)(iVar2 + 0x52) = 0;
      *(undefined1 *)(iVar2 + 0x4e) = 0;
      FUN_08013c70();
    }
    else {
      *(byte *)(iVar2 + 0x4e) = bVar1;
      if (bVar1 < 2) {
        if (bVar1 == 1) {
          *(undefined1 *)(iVar2 + 0x3c) = *(undefined1 *)(iVar2 + 0x44);
        }
      }
      else {
        thunk_FUN_080169b0(iVar2 + 0x3c,iVar2 + 0x44);
      }
    }
  }
  return in_lr;
}


// Function: FUN_08011534

undefined8 FUN_08011534(void)

{
  uint uVar1;
  int iVar2;
  undefined4 in_lr;
  
  uVar1 = (uint)*(byte *)(DAT_08011550 + 0x50);
  if (uVar1 == 0) {
    iVar2 = FUN_08013d44();
    uVar1 = (uint)(iVar2 != 0);
  }
  return CONCAT44(in_lr,uVar1);
}


// Function: FUN_08011554

undefined4 FUN_08011554(undefined4 param_1,uint param_2)

{
  undefined4 in_lr;
  
  FUN_08013f78(param_1,param_2 ^ 1);
  *(undefined1 *)(DAT_0801156c + 0x50) = 0;
  return in_lr;
}


// Function: FUN_08011570

undefined4 FUN_08011570(void)

{
  undefined4 in_lr;
  
  FUN_08013d84();
  *(undefined1 *)(DAT_08011584 + 0x50) = 0;
  return in_lr;
}


// Function: FUN_08011588

undefined4 FUN_08011588(void)

{
  undefined4 in_lr;
  
  FUN_08013c7c();
  *(undefined1 *)(DAT_0801159c + 0x50) = 1;
  return in_lr;
}


// Function: FUN_080115a0

undefined4 FUN_080115a0(void)

{
  undefined4 in_lr;
  
  FUN_08013cc8();
  *(undefined1 *)(DAT_080115b4 + 0x50) = 0;
  return in_lr;
}


// Function: FUN_080115b8

undefined8 FUN_080115b8(void)

{
  uint uVar1;
  int iVar2;
  undefined4 in_lr;
  
  uVar1 = (uint)*(byte *)(DAT_080115d4 + 0x51);
  if (uVar1 == 0) {
    iVar2 = FUN_08013d50();
    uVar1 = (uint)(iVar2 != 0);
  }
  return CONCAT44(in_lr,uVar1);
}


// Function: FUN_080115d8

undefined4 FUN_080115d8(undefined4 param_1)

{
  undefined4 in_lr;
  
  FUN_08013f48(param_1,1);
  *(undefined1 *)(DAT_080115f0 + 0x51) = 0;
  return in_lr;
}


// Function: FUN_080115f4

undefined4 FUN_080115f4(void)

{
  undefined4 in_lr;
  
  FUN_08013db8();
  *(undefined1 *)(DAT_08011608 + 0x51) = 0;
  return in_lr;
}


// Function: FUN_0801160c

undefined4 FUN_0801160c(void)

{
  undefined4 in_lr;
  
  FUN_08013cdc();
  *(undefined1 *)(DAT_08011620 + 0x51) = 1;
  return in_lr;
}


// Function: FUN_08011624

undefined4 FUN_08011624(void)

{
  undefined4 in_lr;
  
  FUN_08013d30();
  *(undefined1 *)(DAT_08011638 + 0x51) = 0;
  return in_lr;
}


// Function: FUN_0801163c

void FUN_0801163c(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_0801167c;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_0801167c);
  iVar1 = (int)&uStack_4 + DAT_0801167c;
  *(undefined4 *)(&stack0x00000004 + DAT_0801167c) = DAT_08011680;
  (&stack0x00000008)[DAT_0801167c] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_0801167c) = &stack0x00000008 + DAT_0801167c;
  *(undefined4 *)(&stack0x00000000 + DAT_0801167c) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_0801167c,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08011684

undefined4 FUN_08011684(uint param_1)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 in_lr;
  uint local_34 [4];
  int local_24;
  int local_20;
  undefined4 local_1c;
  int local_18;
  undefined4 local_14;
  
  if (param_1 < 8) {
    if (*(int *)(param_1 * 4 + DAT_08011718) < 0x421) {
      FUN_08015148();
      iVar1 = DAT_0801171c;
      FUN_08009bf0(0x2ac,DAT_0801171c);
      uVar2 = DAT_08011720;
      FUN_08009bf0(0x108,DAT_08011720);
      local_34[1] = 0x14;
      local_34[2] = 0x14;
      local_24 = iVar1 + 800;
      local_20 = iVar1 + 0x550;
      local_34[3] = iVar1;
      local_18 = iVar1 + 0x690;
      local_34[0] = CONCAT31(local_34[0]._1_3_,(char)param_1);
      local_1c = uVar2;
      local_14 = DAT_08011724;
      FUN_080150a0();
      return in_lr;
    }
    param_1 = FUN_0801163c(DAT_08011734,DAT_08011730,DAT_0801172c,0x10e,DAT_08011728);
  }
  local_34[0] = param_1;
                    /* WARNING: Subroutine does not return */
  FUN_08002d8c(DAT_08011740,DAT_08011730,DAT_0801173c,0x66,DAT_08011738,local_34);
}


// Function: FUN_08011744

undefined4 FUN_08011744(undefined4 param_1,int param_2,int param_3)

{
  int iVar1;
  undefined4 in_lr;
  int local_14;
  
  iVar1 = FUN_08013694();
  if (iVar1 != 0) {
    if (param_2 < 4) {
      param_2 = 1;
    }
    else {
      param_2 = param_2 >> 2;
    }
    local_14 = thunk_FUN_08016968(((int)((param_3 >> 0x1f & 3U) + param_3) >> 2) << 10,param_2);
    if (local_14 != 0x400) {
      if (0xffff < local_14) {
                    /* WARNING: Subroutine does not return */
        FUN_08002cd0(DAT_080117b4,DAT_080117b0,DAT_080117ac,0x1b4,DAT_080117a8,&local_14);
      }
      FUN_080136c0(param_1,local_14);
    }
  }
  return in_lr;
}


// Function: FUN_080117b8

undefined4 FUN_080117b8(int param_1,undefined2 param_2)

{
  short sVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  int *piVar5;
  int *piVar6;
  undefined4 in_lr;
  
  piVar5 = (int *)DAT_0801183c[1];
  if (piVar5 == (int *)0x0) {
    piVar5 = (int *)*DAT_0801183c;
    piVar6 = DAT_0801183c + 1;
    iVar2 = piVar5[2];
    if (piVar5[3] == iVar2) goto LAB_0801182c;
  }
  else {
    sVar1 = *(short *)((int)piVar5 + 6);
    piVar6 = DAT_0801183c + 1;
    while ((piVar3 = piVar5, sVar1 <= param_1 &&
           (piVar5 = (int *)*piVar3, piVar6 = piVar3, piVar5 != (int *)0x0))) {
      sVar1 = *(short *)((int)piVar5 + 6);
    }
    piVar5 = (int *)*DAT_0801183c;
    iVar2 = piVar5[2];
    if (piVar5[3] == iVar2) {
LAB_0801182c:
                    /* WARNING: Subroutine does not return */
      FUN_080068c4(DAT_0801184c,DAT_08011848,DAT_08011844,0x5f,DAT_08011840);
    }
  }
  iVar4 = piVar5[4];
  if (iVar4 < iVar2) {
    piVar3 = (int *)(*piVar5 + iVar4 * 8);
    *piVar3 = (int)(piVar3 + 2);
    piVar5[4] = iVar4 + 1;
  }
  piVar5 = (int *)FUN_080113b4();
  *piVar5 = 0;
  iVar2 = *piVar6;
  *(undefined2 *)(piVar5 + 1) = param_2;
  *(short *)((int)piVar5 + 6) = (short)param_1;
  *piVar6 = (int)piVar5;
  *piVar5 = iVar2;
  return in_lr;
}


// Function: FUN_08011850

undefined8 FUN_08011850(int param_1)

{
  int *piVar1;
  int *piVar2;
  int *piVar3;
  int iVar4;
  undefined4 uVar5;
  undefined4 in_lr;
  
  piVar1 = DAT_080118dc;
  iVar4 = *(int *)(*DAT_080118dc + 8);
  if (iVar4 == *(int *)(*DAT_080118dc + 0xc)) {
    if (iVar4 == 0) {
LAB_080118b6:
                    /* WARNING: Subroutine does not return */
      FUN_08001dd8(DAT_080118ec,DAT_080118f8,DAT_080118f4,0x17d,DAT_080118f0);
    }
    uVar5 = 0;
    if (param_1 < *(short *)(DAT_080118dc[1] + 6)) goto LAB_08011862;
    FUN_0801375c(*(undefined2 *)(DAT_080118dc[1] + 4));
    piVar2 = (int *)*piVar1;
    if (piVar2[3] == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_08001dd8(DAT_080118ec,DAT_080118f8,DAT_080118fc,0x1a8,DAT_080118f0);
    }
    piVar3 = (int *)piVar1[1];
    piVar1[1] = *piVar3;
    iVar4 = (int)piVar3 - *piVar2;
    if ((iVar4 < 0) || ((piVar2[2] + -1) * 8 < iVar4)) {
      FUN_080011bc(DAT_080118ec,DAT_080118e8,DAT_080118e4,0x6b,DAT_080118e0);
      goto LAB_080118b6;
    }
    FUN_080112d4();
  }
  uVar5 = 1;
LAB_08011862:
  return CONCAT44(in_lr,uVar5);
}


// Function: FUN_08011900

undefined8
FUN_08011900(undefined2 *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 in_lr;
  
  thunk_FUN_080168dc(param_1,0,4,param_4,param_4);
  iVar1 = FUN_08011850(param_2);
  if (iVar1 != 0) {
    uVar2 = FUN_08013628(param_3);
    FUN_080117b8(param_2,uVar2);
    *param_1 = (short)uVar2;
    if (*(char *)(param_1 + 1) == '\0') {
      *(undefined1 *)(param_1 + 1) = 1;
    }
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_08011944

undefined8 FUN_08011944(undefined2 *param_1,undefined4 param_2)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 in_lr;
  
  thunk_FUN_080168dc(param_1,0,4);
  iVar1 = FUN_08011850(param_2);
  if (iVar1 != 0) {
    uVar2 = FUN_08013510();
    FUN_080117b8(param_2,uVar2);
    *param_1 = (short)uVar2;
    if (*(char *)(param_1 + 1) == '\0') {
      *(undefined1 *)(param_1 + 1) = 1;
    }
  }
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_080119fc

undefined4 FUN_080119fc(void)

{
  int *piVar1;
  int *piVar2;
  int *piVar3;
  undefined4 uVar4;
  int *piVar5;
  undefined4 extraout_r1;
  int iVar6;
  int unaff_r7;
  undefined4 in_lr;
  undefined4 uVar7;
  undefined8 uVar8;
  
  FUN_080137b8();
  piVar1 = piRam08011a48;
  piVar3 = (int *)piRam08011a48[1];
  while( true ) {
    if (piVar3 == (int *)0x0) {
      piVar1[1] = 0;
      return in_lr;
    }
    iVar6 = (int)piVar3 - *(int *)*piVar1;
    if ((iVar6 < 0) || ((((int *)*piVar1)[2] + -1) * 8 < iVar6)) break;
    piVar3 = (int *)*piVar3;
    FUN_080112d4();
  }
  uVar7 = 0x8011a47;
  FUN_080011bc(uRam08011a58,uRam08011a54,uRam08011a50,0x6b,uRam08011a4c);
  *(short *)(unaff_r7 + 0x2c) = (short)piVar1;
  piVar1 = DAT_08011acc;
  uVar4 = 200;
  piVar2 = (int *)DAT_08011acc[1];
  piVar3 = DAT_08011acc + 1;
  while( true ) {
    while( true ) {
      piVar5 = piVar2;
      if (piVar5 == (int *)0x0) {
        return uVar7;
      }
      uVar8 = FUN_08013694(*(undefined2 *)(piVar5 + 1),uVar4);
      uVar4 = (undefined4)((ulonglong)uVar8 >> 0x20);
      if ((int)uVar8 == 0) break;
      piVar2 = (int *)*piVar5;
      piVar3 = piVar5;
    }
    piVar2 = (int *)*piVar1;
    if (piVar2[3] == 0) break;
    piVar5 = (int *)*piVar3;
    *piVar3 = *piVar5;
    iVar6 = (int)piVar5 - *piVar2;
    if ((iVar6 < 0) || ((piVar2[2] + -1) * 8 < iVar6)) {
      FUN_080011bc(DAT_08011adc,DAT_08011ad8,DAT_08011ad4,0x6b,DAT_08011ad0);
      break;
    }
    FUN_080112d4();
    uVar4 = extraout_r1;
    piVar2 = (int *)*piVar3;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08001dd8(DAT_08011adc,DAT_08011ae8,DAT_08011ae4,DAT_08011aec,DAT_08011ae0);
}


// Function: FUN_08011a5c

undefined4 FUN_08011a5c(void)

{
  int *piVar1;
  int *piVar2;
  int iVar3;
  int *piVar4;
  int *piVar5;
  undefined4 in_lr;
  
  piVar2 = DAT_08011acc;
  piVar4 = (int *)DAT_08011acc[1];
  piVar1 = DAT_08011acc + 1;
  while( true ) {
    while( true ) {
      piVar5 = piVar4;
      if (piVar5 == (int *)0x0) {
        return in_lr;
      }
      iVar3 = FUN_08013694(*(undefined2 *)(piVar5 + 1));
      if (iVar3 == 0) break;
      piVar4 = (int *)*piVar5;
      piVar1 = piVar5;
    }
    piVar4 = (int *)*piVar2;
    if (piVar4[3] == 0) break;
    piVar5 = (int *)*piVar1;
    *piVar1 = *piVar5;
    iVar3 = (int)piVar5 - *piVar4;
    if ((iVar3 < 0) || ((piVar4[2] + -1) * 8 < iVar3)) {
      FUN_080011bc(DAT_08011adc,DAT_08011ad8,DAT_08011ad4,0x6b,DAT_08011ad0);
      break;
    }
    FUN_080112d4();
    piVar4 = (int *)*piVar1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08001dd8(DAT_08011adc,DAT_08011ae8,DAT_08011ae4,DAT_08011aec,DAT_08011ae0);
}


// Function: FUN_08011af0

undefined4 FUN_08011af0(uint param_1)

{
  ushort uVar1;
  int *piVar2;
  int *piVar3;
  int *piVar4;
  int iVar5;
  undefined4 in_lr;
  
  piVar4 = (int *)DAT_08011b64[1];
  if (piVar4 == (int *)0x0) {
    return in_lr;
  }
  uVar1 = *(ushort *)(piVar4 + 1);
  piVar2 = DAT_08011b64 + 1;
  while (piVar3 = piVar4, uVar1 != param_1) {
    piVar4 = (int *)*piVar3;
    if (piVar4 == (int *)0x0) {
      return in_lr;
    }
    uVar1 = *(ushort *)(piVar4 + 1);
    piVar2 = piVar3;
  }
  piVar4 = (int *)*DAT_08011b64;
  if (piVar4[3] != 0) {
    piVar3 = (int *)*piVar2;
    *piVar2 = *piVar3;
    iVar5 = (int)piVar3 - *piVar4;
    if ((-1 < iVar5) && (iVar5 <= (piVar4[2] + -1) * 8)) {
      FUN_080112d4();
      return in_lr;
    }
    FUN_080011bc(DAT_08011b74,DAT_08011b70,DAT_08011b6c,0x6b,DAT_08011b68);
  }
                    /* WARNING: Subroutine does not return */
  FUN_08001dd8(DAT_08011b74,DAT_08011b80,DAT_08011b7c,DAT_08011b84,DAT_08011b78);
}


// Function: FUN_08011b88

undefined4 FUN_08011b88(undefined4 param_1)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = FUN_08013694();
  if (iVar1 != 0) {
    FUN_080136f4(param_1);
    FUN_08011af0(param_1);
  }
  return in_lr;
}


// Function: FUN_08011ba8

undefined4 FUN_08011ba8(undefined4 param_1)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = FUN_08013694();
  if (iVar1 != 0) {
    FUN_0801375c(param_1);
    FUN_08011af0(param_1);
  }
  return in_lr;
}


// Function: FUN_08011bc8

undefined4 FUN_08011bc8(void)

{
  int iVar1;
  int iVar2;
  undefined4 in_lr;
  
  iVar2 = DAT_08011c04 - DAT_08011c08;
  if (0 < iVar2) {
    iVar1 = 0;
    do {
      iVar1 = iVar1 + 1;
      FUN_08011c14();
    } while (iVar1 < iVar2 >> 2);
  }
  iVar2 = DAT_08011c0c - DAT_08011c10;
  if (0 < iVar2) {
    iVar1 = 0;
    do {
      iVar1 = iVar1 + 1;
      FUN_08011c14();
    } while (iVar1 < iVar2 >> 2);
  }
  return in_lr;
}


// Function: FUN_08011c14

void FUN_08011c14(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08011c14. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08011c18

void FUN_08011c18(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08011c58;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08011c58);
  iVar1 = (int)&uStack_4 + DAT_08011c58;
  *(undefined4 *)(&stack0x00000004 + DAT_08011c58) = DAT_08011c5c;
  (&stack0x00000008)[DAT_08011c58] = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08011c58) = &stack0x00000008 + DAT_08011c58;
  *(undefined4 *)(&stack0x00000000 + DAT_08011c58) = 0;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08011c58,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08011c60

void FUN_08011c60(void)

{
                    /* WARNING: Subroutine does not return */
  FUN_08011c18(DAT_08011c80,DAT_08011c7c,DAT_08011c78,0x48,DAT_08011c74);
}


// Function: FUN_08011c84

undefined4 FUN_08011c84(void)

{
  undefined4 in_lr;
  
  FUN_08009c04();
  return in_lr;
}


// Function: FUN_08011c90

undefined4 FUN_08011c90(void)

{
  undefined4 in_lr;
  
  thunk_FUN_080168dc(DAT_08011ca4,0,0xc);
  return in_lr;
}


// Function: FUN_08011ca8

void FUN_08011ca8(void)

{
  undefined2 *puVar1;
  
  puVar1 = DAT_08011cb8;
  *(undefined2 *)(DAT_08011cbc + 4) = *DAT_08011cb8;
  *puVar1 = 0;
  return;
}


// Function: FUN_08011cc0

undefined8 FUN_08011cc0(void)

{
  uint uVar1;
  int iVar2;
  undefined4 in_lr;
  
  uVar1 = (uint)*(byte *)(DAT_08011ce4 + 7);
  if (uVar1 == 0) {
    if (*(char *)(DAT_08011ce4 + 6) == '\0') {
      iVar2 = FUN_08015d64();
      uVar1 = (uint)(iVar2 != 0);
    }
    else {
      uVar1 = FUN_08012ea8();
    }
  }
  return CONCAT44(in_lr,uVar1);
}


// Function: FUN_08011ce8

undefined4 FUN_08011ce8(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08011d08;
  if (*(char *)(DAT_08011d08 + 6) == '\0') {
    FUN_08015dc4();
  }
  else {
    FUN_08012d3c();
  }
  *(undefined1 *)(iVar1 + 7) = 0;
  return in_lr;
}


// Function: FUN_08011d0c

undefined4 FUN_08011d0c(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08011d2c;
  if (*(char *)(DAT_08011d2c + 6) == '\0') {
    FUN_08015d70(0);
  }
  else {
    FUN_08012ed4();
  }
  *(undefined1 *)(iVar1 + 7) = 1;
  return in_lr;
}


// Function: FUN_08011d30

undefined4 FUN_08011d30(void)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08011d50;
  if (*(char *)(DAT_08011d50 + 6) == '\0') {
    FUN_08015d70(1);
  }
  else {
    FUN_08012ef4();
  }
  *(undefined1 *)(iVar1 + 7) = 0;
  return in_lr;
}


// Function: FUN_08011d54

undefined4 FUN_08011d54(undefined4 *param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  undefined4 in_lr;
  
  if (*(char *)(DAT_08011d7c + 6) == '\0') {
    FUN_08016444(param_1,param_2,0);
  }
  else {
    uVar1 = FUN_08012eb8();
    *param_1 = uVar1;
    *param_2 = 0;
  }
  return in_lr;
}


// Function: FUN_08011d80

undefined4 FUN_08011d80(void)

{
  undefined4 *puVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 in_lr;
  
  puVar1 = DAT_08011db0;
  if (*(char *)((int)DAT_08011db0 + 6) == '\0') {
    FUN_08015de8();
  }
  else if ((*(char *)(DAT_08011db0 + 2) == '\0') && (iVar2 = FUN_08012e24(), iVar2 == 0)) {
    *(undefined1 *)(puVar1 + 2) = 1;
    uVar3 = FUN_08012eb8();
    *puVar1 = uVar3;
  }
  return in_lr;
}


// Function: FUN_08011db4

void FUN_08011db4(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08011e00;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08011e00);
  iVar1 = (int)&uStack_4 + DAT_08011e00;
  *(undefined4 *)(&stack0x00000004 + DAT_08011e00) = DAT_08011e04;
  (&stack0x00000008)[DAT_08011e00] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08011e00) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08011e00) = &stack0x00000008 + DAT_08011e00;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08011e00,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_08010f74(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08011e08

undefined4 FUN_08011e08(undefined4 param_1,uint param_2,int param_3,undefined4 param_4)

{
  int iVar1;
  undefined4 in_lr;
  int local_1c [2];
  
  iVar1 = DAT_08011e78;
  local_1c[0] = param_3;
  if (*(byte *)(DAT_08011e78 + 6) != param_2) {
    if (*(byte *)(DAT_08011e78 + 6) == 0) {
      FUN_08015dc4();
    }
    else {
      FUN_08012d3c();
    }
    *(char *)(iVar1 + 6) = (char)param_2;
    *(undefined1 *)(iVar1 + 7) = 0;
  }
  if (param_2 == 0) {
    FUN_08015b20(param_1);
    FUN_08015db8(param_4);
  }
  else {
    if (local_1c[0] != 1) {
                    /* WARNING: Subroutine does not return */
      FUN_08011db4(DAT_08011e88,DAT_08011e84,DAT_08011e80,0x76,DAT_08011e7c,local_1c);
    }
    FUN_08012dfc(param_1,param_4);
  }
  *(undefined1 *)(iVar1 + 7) = 0;
  return in_lr;
}


// Function: FUN_08011e8c

undefined4 FUN_08011e8c(undefined4 param_1,int param_2)

{
  undefined4 in_lr;
  int local_c [2];
  undefined4 uStack_4;
  
  local_c[0] = param_2;
  uStack_4 = in_lr;
  if (*(char *)(DAT_08011ec4 + 6) == '\0') {
    FUN_08016468();
  }
  else {
    if (param_2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_08001114(DAT_08011ed4,DAT_08011ed0,DAT_08011ecc,0xb3,DAT_08011ec8,local_c);
    }
    FUN_08012ec4();
  }
  return uStack_4;
}


// Function: FUN_08011ed8

undefined4 FUN_08011ed8(int param_1,int param_2)

{
  undefined4 in_lr;
  
  if (*(char *)(DAT_08011f14 + 6) == '\0') {
    FUN_08015cfc((int)((param_1 >> 0x1f & 0x1ffU) + param_1) >> 9,
                 (int)((param_2 >> 0x1f & 0x1ffU) + param_2) >> 9);
    return in_lr;
  }
                    /* WARNING: Subroutine does not return */
  FUN_08006160(DAT_08011f24,DAT_08011f20,DAT_08011f1c,0xc1,DAT_08011f18);
}


// Function: FUN_08011f28

void FUN_08011f28(undefined4 param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 uStack_4;
  
  iVar2 = DAT_08011f74;
  piVar3 = (int *)(&stack0xffffffe8 + DAT_08011f74);
  iVar1 = (int)&uStack_4 + DAT_08011f74;
  *(undefined4 *)(&stack0x00000004 + DAT_08011f74) = DAT_08011f78;
  (&stack0x00000008)[DAT_08011f74] = 0;
  *(undefined4 *)(&stack0x00000000 + DAT_08011f74) = 0;
  *(undefined1 **)((int)&uStack_4 + DAT_08011f74) = &stack0x00000008 + DAT_08011f74;
  FUN_08010ec0(&stack0xfffffff4 + DAT_08011f74,iVar1);
  FUN_08010ec8(&stack0xfffffff4 + iVar2,*(undefined4 *)(&stack0x00000220 + iVar2));
  FUN_080110e0(&stack0xfffffff4 + iVar2,**(undefined4 **)(&stack0x00000224 + iVar2));
  *piVar3 = iVar1;
                    /* WARNING: Subroutine does not return */
  FUN_08007144(param_1,param_2,param_3,param_4);
}


// Function: FUN_08011f7c

undefined4 FUN_08011f7c(void)

{
  undefined2 uVar1;
  undefined4 uVar2;
  undefined4 extraout_r1;
  int iVar3;
  undefined4 in_lr;
  code *UNRECOVERED_JUMPTABLE;
  
  if (*(char *)(iRam08011fa0 + 8) == '\0') {
    return in_lr;
  }
  UNRECOVERED_JUMPTABLE = (code *)0x8011fa0;
  iVar3 = iRam08011fa8;
  uVar1 = FUN_08011f28(uRam08011fb0,uRam08011fac,iRam08011fa8,0xde,uRam08011fa4,iRam08011fa0);
  *(undefined2 *)(iVar3 + 0x30) = uVar1;
                    /* WARNING: Could not recover jumptable at 0x08011fb6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar2 = (*UNRECOVERED_JUMPTABLE)(DAT_08011fb8,extraout_r1,0);
  return uVar2;
}


// Function: FUN_08011fb4

void FUN_08011fb4(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08011fb6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)(DAT_08011fb8);
  return;
}


// Function: FUN_08012008

undefined4 FUN_08012008(void)

{
  int *piVar1;
  int iVar2;
  ushort *puVar3;
  undefined4 in_r3;
  undefined4 in_lr;
  
  piVar1 = DAT_080120dc;
  thunk_FUN_080168dc(DAT_080120dc,0,0x130,in_r3,in_r3);
  piVar1[0x12] = (int)(piVar1 + 0x16);
  piVar1[0x1a] = (int)(piVar1 + 0x1e);
  *(undefined1 *)(piVar1 + 0x11) = 0;
  *piVar1 = (int)(piVar1 + 4);
  piVar1[0x32] = (int)(piVar1 + 0x36);
  piVar1[0x34] = 7;
  piVar1[2] = 7;
  piVar1[0x14] = 7;
  piVar1[0x1c] = 7;
  *(undefined1 *)(piVar1 + 0x4a) = 0;
  *(undefined1 *)((int)piVar1 + 0x129) = 0;
  *(undefined1 *)((int)piVar1 + 0x12a) = 0;
  *(undefined1 *)((int)piVar1 + 299) = 0;
  piVar1[0xe] = DAT_080120e0;
  piVar1[0xf] = DAT_080120e4;
  iVar2 = DAT_080120ec;
  piVar1[0x10] = DAT_080120e8;
  puVar3 = DAT_080120f0;
  *(ushort *)(iVar2 + 2) = *(ushort *)(iVar2 + 2) & 0xff7f;
  *puVar3 = *puVar3 & (ushort)DAT_080120f4;
  *puVar3 = *puVar3 | (ushort)DAT_080120f8;
  FUN_08013424(7,DAT_080120fc);
  FUN_08013424(4,DAT_08012100);
  *(undefined1 *)(piVar1 + 0x11) = 0;
  piVar1[8] = -1;
  piVar1[9] = -1;
  piVar1[10] = -1;
  piVar1[0xb] = -1;
  *(undefined2 *)(piVar1 + 0xd) = 0;
  piVar1[1] = 0;
  piVar1[3] = 0;
  *(undefined1 *)((int)piVar1 + 0x36) = 0;
  piVar1[0xc] = 0;
  FUN_08012104();
  *(ushort *)(iVar2 + 2) = *(ushort *)(iVar2 + 2) & 0xff7f;
  *puVar3 = *puVar3 & (ushort)DAT_080120f4;
  *puVar3 = *puVar3 | (ushort)DAT_080120f8;
  return in_lr;
}


// Function: FUN_08012104

void FUN_08012104(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08012104. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08012108

undefined1 FUN_08012108(void)

{
  return *(undefined1 *)(DAT_08012114 + 300);
}


// Function: FUN_08012118

undefined4 FUN_08012118(void)

{
  int iVar1;
  ushort *puVar2;
  undefined4 in_lr;
  
  FUN_08013494(4);
  FUN_08013494(7);
  iVar1 = DAT_08012170;
  *(undefined1 *)(DAT_08012170 + 0x44) = 0;
  *(undefined4 *)(iVar1 + 0x20) = 0xffffffff;
  *(undefined4 *)(iVar1 + 0x24) = 0xffffffff;
  *(undefined4 *)(iVar1 + 0x28) = 0xffffffff;
  *(undefined4 *)(iVar1 + 0x2c) = 0xffffffff;
  *(undefined2 *)(iVar1 + 0x34) = 0;
  *(undefined4 *)(iVar1 + 4) = 0;
  *(undefined4 *)(iVar1 + 0xc) = 0;
  *(undefined1 *)(iVar1 + 0x36) = 0;
  *(undefined4 *)(iVar1 + 0x30) = 0;
  FUN_08012180();
  *(ushort *)(DAT_08012174 + 2) = *(ushort *)(DAT_08012174 + 2) & 0xff7f;
  puVar2 = DAT_08012178;
  *DAT_08012178 = *DAT_08012178 & (ushort)DAT_0801217c;
  *puVar2 = *puVar2 | 0x8000;
  return in_lr;
}


// Function: FUN_08012180

void FUN_08012180(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08012180. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08012184

void FUN_08012184(void)

{
  int iVar1;
  
  iVar1 = DAT_080121a8;
  if (*(char *)(DAT_080121a8 + 0x44) != '\0') {
    if (*(char *)(DAT_080121a8 + 0x36) == '\0') {
      *(int *)(DAT_080121a8 + 0x30) = *(int *)(DAT_080121a8 + 0x30) + 1;
    }
    *(undefined1 *)(iVar1 + 0x36) = 0;
  }
  return;
}


// Function: FUN_080122a0

void FUN_080122a0(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x080122a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_080122a4

undefined4 FUN_080122a4(void)

{
  ushort uVar1;
  ushort uVar2;
  byte bVar3;
  int *piVar4;
  undefined2 *puVar5;
  uint uVar6;
  int *piVar7;
  undefined2 uVar8;
  ushort *puVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  byte bVar14;
  undefined4 in_lr;
  ushort auStack_30 [2];
  undefined1 auStack_2c [8];
  byte local_24;
  byte local_23;
  
  puVar9 = DAT_08012454;
  piVar4 = DAT_08012450;
  if ((char)DAT_08012450[0x11] == '\0') {
    return in_lr;
  }
  if ((-1 < (int)((uint)*DAT_08012454 << 0x1c)) ||
     (uVar6 = *DAT_08012454 >> 6 & 1, (*DAT_08012454 >> 6 & 1) != 0)) {
    DAT_08012450[8] = -1;
    piVar4[9] = -1;
    piVar4[10] = -1;
    piVar4[0xb] = -1;
    *(undefined1 *)((int)piVar4 + 0x36) = 0;
    *(undefined2 *)(piVar4 + 0xd) = 0;
    piVar4[1] = 0;
    piVar4[3] = 0;
    piVar4[0xc] = 0;
    FUN_08012474();
    puVar5 = DAT_08012468;
    DAT_08012468[1] = DAT_08012468[1] & 0xff7f;
    puVar9 = DAT_0801246c;
    *DAT_0801246c = *DAT_0801246c & (ushort)DAT_08012470;
    *puVar9 = *puVar9 | 0x8000;
    *puVar5 = 0xffce;
    puVar5[1] = 0xc3;
    *puVar9 = *puVar9 & 0x7fff;
    puVar5 = DAT_08012460;
    puVar9 = DAT_08012454;
    *DAT_08012454 = 0;
    *puVar5 = 0;
    *puVar9 = *puVar9 | 0x2000;
    *puVar9 = *puVar9 | 0x4000;
    return in_lr;
  }
  DAT_08012450[0xc] = uVar6;
  *(undefined1 *)((int)piVar4 + 0x36) = 1;
  thunk_FUN_080168dc(auStack_2c,0,8);
  uVar1 = *puVar9;
  uVar10 = ((uint)uVar1 << 0x1a) >> 0x1e;
  bVar14 = 0;
  piVar7 = piVar4;
  puVar9 = DAT_08012458;
  uVar12 = 0;
  do {
    uVar11 = uVar12;
    uVar2 = *puVar9;
    uVar12 = (uint)uVar2;
    if (uVar12 == DAT_0801245c) {
      iVar13 = piVar7[8];
      if (-1 < iVar13) {
        if (iVar13 < 5) {
          piVar7[8] = iVar13 + 1;
          bVar14 = bVar14 + 1;
        }
        else {
          piVar7[8] = -1;
        }
      }
    }
    else {
      if (uVar10 != uVar11 && uVar12 != 0) {
        *(ushort *)((int)auStack_30 + DAT_08012464 + (int)puVar9) = uVar2;
        uVar6 = (uint)(uVar10 != uVar11 && uVar12 != 0);
      }
      bVar14 = bVar14 + 1;
      piVar7[8] = 0;
    }
    puVar9 = puVar9 + 1;
    piVar7 = piVar7 + 1;
    uVar12 = uVar11 + 1;
  } while (uVar11 + 1 != 4);
  bVar3 = (byte)(((uint)uVar1 << 0x1a) >> 0x18);
  *(byte *)((int)piVar4 + uVar11 + 0x32) = bVar3 >> 6;
  *(byte *)(piVar4 + 0xd) = bVar14;
  if (uVar10 == 0) {
    if (bVar14 < 2) goto LAB_0801235a;
  }
  else if (bVar14 <= uVar10) goto LAB_0801235a;
  if (uVar6 != 0) {
    local_24 = bVar3 >> 6;
    local_23 = bVar14;
    FUN_08012474(auStack_2c,piVar7,uVar10,piVar4[0xf]);
  }
LAB_0801235a:
  if ((int)((uint)*DAT_08012454 << 0x1d) < 0) {
    FUN_08012474();
    uVar8 = 0;
    if (piVar4[1] != 0) {
      uVar8 = *(undefined2 *)(piVar4[3] * 2 + *piVar4);
      piVar4[3] = piVar4[3] + 1U & piVar4[2];
      piVar4[1] = piVar4[1] + -1;
    }
    *DAT_08012460 = uVar8;
    if (-1 < (int)((uint)*DAT_08012454 << 0x1d)) {
      *DAT_08012454 = *DAT_08012454 | 0x80;
    }
  }
  return in_lr;
}


// Function: FUN_08012474

void FUN_08012474(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08012474. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08012478

undefined4 FUN_08012478(void)

{
  ushort uVar1;
  int *piVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  undefined4 in_lr;
  
  uVar3 = DAT_08012538;
  piVar2 = DAT_08012534;
  if ((char)DAT_08012534[0x4a] == '\0') {
    iVar9 = DAT_08012534[0x13];
    if (iVar9 != 0) {
      iVar5 = DAT_08012534[0x12];
      uVar6 = DAT_08012534[2];
      uVar11 = DAT_08012534[0x14];
      iVar7 = *DAT_08012534;
      iVar12 = DAT_08012534[0x15];
      iVar4 = 0;
      do {
        uVar1 = *(ushort *)((iVar12 + iVar4 & uVar11) * 2 + iVar5);
        if ((uVar1 - 1 & 0xffff) <= uVar3) {
          uVar8 = piVar2[1];
          if (uVar8 == uVar6 + 1) {
            if (uVar8 == 0) {
                    /* WARNING: Subroutine does not return */
              FUN_08000358(DAT_08012548,DAT_08012544,DAT_08012540,DAT_0801254c,DAT_0801253c);
            }
            uVar10 = piVar2[3] + 1U & uVar6;
            piVar2[3] = uVar10;
            uVar8 = uVar6;
            uVar13 = uVar6 + 1;
          }
          else {
            uVar10 = piVar2[3];
            uVar13 = uVar8 + 1;
          }
          *(ushort *)((uVar8 + uVar10 & uVar6) * 2 + iVar7) = uVar1;
          piVar2[1] = uVar13;
        }
        iVar4 = iVar4 + 1;
      } while (iVar9 != iVar4);
    }
    piVar2[0x13] = 0;
    piVar2[0x15] = 0;
  }
  return in_lr;
}


// Function: FUN_08012550

undefined4 FUN_08012550(undefined4 param_1)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  undefined4 in_lr;
  
  iVar1 = DAT_08012680;
  uVar3 = *(uint *)(DAT_08012680 + 0xcc);
  if (*(char *)(DAT_08012680 + 0x129) == '\0') {
    uVar2 = *(uint *)(DAT_08012680 + 0x70);
    uVar6 = uVar2 + 1;
    uVar5 = *(uint *)(DAT_08012680 + 0x6c);
    if (uVar3 != 0) {
      uVar12 = 0;
      iVar7 = *(int *)(DAT_08012680 + 200);
      iVar8 = *(int *)(DAT_08012680 + 0xd4);
      uVar9 = *(uint *)(DAT_08012680 + 0xd0);
      iVar10 = *(int *)(DAT_08012680 + 0x68);
      do {
        if (uVar5 == uVar6) {
          if (uVar5 == 0) goto LAB_08012664;
          uVar4 = *(int *)(iVar1 + 0x74) + 1U & uVar2;
          *(uint *)(iVar1 + 0x74) = uVar4;
          uVar11 = uVar5 - 1;
        }
        else {
          uVar4 = *(uint *)(iVar1 + 0x74);
          uVar11 = uVar5;
          uVar5 = uVar5 + 1;
        }
        thunk_FUN_080169e0(iVar10 + (uVar11 + uVar4 & uVar2) * 10,
                           (iVar8 + uVar12 & uVar9) * 10 + iVar7,10);
        uVar12 = uVar12 + 1;
        *(uint *)(iVar1 + 0x6c) = uVar5;
      } while (uVar12 != uVar3);
    }
    *(undefined4 *)(iVar1 + 0xcc) = 0;
    *(undefined4 *)(iVar1 + 0xd4) = 0;
    if (uVar5 == uVar6) {
      if (uVar5 == 0) goto LAB_08012664;
      uVar3 = *(int *)(iVar1 + 0x74) + 1U & uVar2;
      *(uint *)(iVar1 + 0x74) = uVar3;
      uVar5 = uVar2;
    }
    else {
      uVar6 = uVar5 + 1;
      uVar3 = *(uint *)(iVar1 + 0x74);
    }
    thunk_FUN_080169e0(*(int *)(iVar1 + 0x68) + (uVar2 & uVar5 + uVar3) * 10,param_1,10);
    *(uint *)(iVar1 + 0x6c) = uVar6;
  }
  else {
    uVar5 = *(uint *)(DAT_08012680 + 0xd0);
    if (uVar5 + 1 == uVar3) {
      if (uVar3 == 0) {
LAB_08012664:
                    /* WARNING: Subroutine does not return */
        FUN_08000358(DAT_08012690,DAT_0801268c,DAT_08012688,DAT_08012694,DAT_08012684);
      }
      uVar2 = *(int *)(DAT_08012680 + 0xd4) + 1U & uVar5;
      *(uint *)(DAT_08012680 + 0xd4) = uVar2;
      uVar6 = uVar5;
    }
    else {
      uVar2 = *(uint *)(DAT_08012680 + 0xd4);
      uVar6 = uVar3;
      uVar3 = uVar3 + 1;
    }
    thunk_FUN_080169e0(*(int *)(iVar1 + 200) + (uVar5 & uVar2 + uVar6) * 10,param_1,10);
    *(uint *)(iVar1 + 0xcc) = uVar3;
  }
  return in_lr;
}


// Function: FUN_08012698

undefined4 FUN_08012698(undefined4 param_1,int param_2)

{
  undefined4 in_lr;
  
  thunk_FUN_080169d4(param_1,DAT_080126ac + param_2 * 0x20);
  return in_lr;
}


// Function: FUN_080126b0

undefined4 FUN_080126b0(undefined4 param_1,int param_2)

{
  undefined4 in_lr;
  
  thunk_FUN_080169d4(param_1,DAT_080126c4 + param_2 * 0x20);
  return in_lr;
}


// Function: FUN_080126c8

undefined4 FUN_080126c8(ushort *param_1,int param_2,int param_3,short *param_4)

{
  ushort uVar1;
  short sVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  ushort *puVar19;
  undefined4 in_lr;
  
  if (0 < param_3) {
    piVar4 = (int *)(param_2 * 0x24 + DAT_08012810);
    iVar11 = *piVar4;
    iVar12 = piVar4[1];
    iVar13 = piVar4[2];
    iVar14 = piVar4[3];
    iVar15 = piVar4[4];
    iVar16 = piVar4[5];
    iVar17 = piVar4[6];
    iVar18 = piVar4[7];
    iVar5 = piVar4[8];
    puVar19 = param_1 + param_3;
    do {
      while( true ) {
        uVar1 = *param_1;
        iVar7 = (uVar1 & 0x1f) * 0x40;
        iVar6 = (uVar1 >> 5 & 0x1f) * 0x40;
        iVar8 = (uVar1 >> 10 & 0x1f) * 0x40;
        iVar3 = iVar6 * ((int)((iVar18 >> 0x1f & 0x3fU) + iVar18) >> 6) +
                iVar7 * ((int)((iVar17 >> 0x1f & 0x3fU) + iVar17) >> 6) +
                iVar8 * ((int)((iVar5 >> 0x1f & 0x3fU) + iVar5) >> 6);
        iVar10 = iVar3 >> 0xc;
        if (iVar3 < 0) {
          iVar10 = 0;
        }
        else if (0x1f < iVar10) {
          iVar10 = 0x1f;
        }
        iVar9 = iVar6 * ((int)((iVar15 >> 0x1f & 0x3fU) + iVar15) >> 6) +
                iVar7 * ((int)((iVar14 >> 0x1f & 0x3fU) + iVar14) >> 6) +
                iVar8 * ((int)((iVar16 >> 0x1f & 0x3fU) + iVar16) >> 6);
        iVar3 = iVar9 >> 0xc;
        if (iVar9 < 0) {
          iVar3 = 0;
        }
        else if (0x1f < iVar3) {
          iVar3 = 0x1f;
        }
        iVar6 = iVar6 * ((int)((iVar12 >> 0x1f & 0x3fU) + iVar12) >> 6) +
                iVar7 * ((int)((iVar11 >> 0x1f & 0x3fU) + iVar11) >> 6) +
                iVar8 * ((int)((iVar13 >> 0x1f & 0x3fU) + iVar13) >> 6);
        sVar2 = (short)iVar10 * 0x400 + (short)iVar3 * 0x20;
        iVar3 = iVar6 >> 0xc;
        if (iVar6 < 0) break;
        if (0x1f < iVar3) {
          iVar3 = 0x1f;
        }
        *param_4 = sVar2 + (short)iVar3;
        param_1 = param_1 + 1;
        param_4 = param_4 + 1;
        if (puVar19 == param_1) {
          return in_lr;
        }
      }
      *param_4 = sVar2;
      param_1 = param_1 + 1;
      param_4 = param_4 + 1;
    } while (puVar19 != param_1);
  }
  return in_lr;
}


// Function: FUN_08012814

undefined4 FUN_08012814(undefined2 *param_1,int param_2,int param_3,int param_4)

{
  undefined2 uVar1;
  undefined2 *puVar2;
  undefined4 in_lr;
  
  if (param_2 < 0) {
    param_2 = param_2 + param_3;
  }
  if (0 < param_3) {
    puVar2 = param_1 + param_3;
    do {
      if (param_3 <= param_2) {
        param_2 = param_2 - param_3;
      }
      uVar1 = *param_1;
      param_1 = param_1 + 1;
      *(undefined2 *)(param_4 + param_2 * 2) = uVar1;
      param_2 = param_2 + 1;
    } while (puVar2 != param_1);
  }
  return in_lr;
}


// Function: FUN_08012844

undefined4 FUN_08012844(int *param_1,undefined1 *param_2,int param_3)

{
  undefined1 *puVar1;
  int iVar2;
  int unaff_r5;
  undefined4 in_lr;
  undefined8 uVar3;
  int local_14 [2];
  
  local_14[0] = param_3;
  if (param_2 == (undefined1 *)0x0) {
    FUN_08001294(DAT_080128d4,DAT_080128d0,DAT_080128cc,0x5b,DAT_080128c8);
LAB_0801288c:
    FUN_08001168(DAT_080128dc,DAT_080128d0,DAT_080128cc,0x5c,DAT_080128d8,local_14);
LAB_080128a0:
    param_1 = param_1 + 2;
    param_3 = DAT_080128e8;
    iVar2 = DAT_080128f4;
    uVar3 = FUN_08000290(DAT_080128f0,DAT_080128ec,DAT_080128e8,DAT_080128f4,DAT_080128e4,local_14,
                         DAT_080128e0,param_1);
    param_2 = (undefined1 *)((ulonglong)uVar3 >> 0x20);
    puVar1 = (undefined1 *)uVar3;
  }
  else {
    if (param_3 < 0) goto LAB_0801288c;
    unaff_r5 = param_3 + param_1[1];
    local_14[0] = unaff_r5;
    if (param_1[2] < unaff_r5) goto LAB_080128a0;
    iVar2 = *param_1;
    puVar1 = (undefined1 *)(iVar2 + param_1[1]);
    if (1 < param_3) {
      thunk_FUN_080169b0();
      iVar2 = *param_1;
      goto LAB_0801286e;
    }
  }
  if (param_3 == 1) {
    *puVar1 = *param_2;
    iVar2 = *param_1;
  }
LAB_0801286e:
  *(undefined1 *)(iVar2 + unaff_r5) = 0;
  param_1[1] = unaff_r5;
  return in_lr;
}


// Function: FUN_080128f8

undefined4 FUN_080128f8(undefined4 param_1,int *param_2,int *param_3,int *param_4)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  int iVar5;
  undefined1 *puVar6;
  undefined1 *extraout_r1;
  int iVar7;
  int iVar8;
  int *piVar9;
  undefined4 *puVar10;
  undefined4 *puVar11;
  undefined4 *puVar12;
  
  iVar1 = DAT_08012b00;
  puVar10 = (undefined4 *)(&stack0xffffffe8 + DAT_08012b00);
  puVar11 = (undefined4 *)(&stack0xffffffe8 + DAT_08012b00);
  puVar12 = (undefined4 *)(&stack0xffffffe8 + DAT_08012b00);
  *(undefined4 *)(&stack0x00000008 + DAT_08012b00) = 0x200;
  *(undefined1 **)(&stack0x00000000 + DAT_08012b00) = &stack0x0000000c + DAT_08012b00;
  (&stack0x0000000c)[DAT_08012b00] = 0;
  *(undefined4 *)(&stack0x00000004 + DAT_08012b00) = 0;
  *DAT_08012b04 = 0;
  *DAT_08012b08 = 0;
  *DAT_08012b0c = 0;
  DISPCNT = (word)DAT_08012b10;
  FUN_08012b78(0x6000000,0,0x4b00,DAT_08012b14);
  uVar2 = FUN_08012bac(param_1);
  FUN_080130cc(3,uVar2,0);
  FUN_080133c8(0xc,0xc,0xe4,0x94);
  FUN_08013254(DAT_08012b18);
  uVar2 = DAT_08012b34;
  iVar5 = DAT_08012b1c;
  if (-1 < *(int *)(&stack0x00000228 + iVar1)) {
    *(short *)(DAT_08012b1c + 0x20) = (short)DAT_08012b30;
    FUN_08013254(uVar2);
    iVar7 = *param_3;
    piVar9 = param_3 + 1;
    param_3 = param_3 + 2;
    if (*piVar9 == iVar7) {
      FUN_08013254(DAT_08012b40);
    }
    else {
      FUN_08012844(&stack0x00000000 + iVar1,iVar7,*piVar9 - iVar7);
      FUN_08013254(*(undefined4 *)(&stack0x00000000 + iVar1));
    }
    FUN_08013254(DAT_08012b18);
    *(short *)(iVar5 + 0x20) = (short)DAT_08012b38;
    if (param_4[1] == *param_4) {
      FUN_08013254(DAT_08012b44);
    }
    else {
      **(undefined1 **)(&stack0x00000000 + iVar1) = 0;
      iVar5 = *param_4;
      iVar7 = param_4[1];
      *(undefined4 *)(&stack0x00000004 + iVar1) = 0;
      FUN_08012844(&stack0x00000000 + iVar1,iVar5,iVar7 - iVar5);
      FUN_08013254(*(undefined4 *)(&stack0x00000000 + iVar1));
      FUN_08013254(DAT_08012b3c);
    }
    FUN_08010ec0(&stack0xfffffff8 + iVar1,&stack0x00000000 + iVar1);
    uVar2 = *(undefined4 *)(&stack0x00000228 + iVar1);
    **(undefined1 **)(&stack0x00000000 + iVar1) = 0;
    *(undefined4 *)(&stack0x00000004 + iVar1) = 0;
    FUN_08010f74(&stack0xfffffff8 + iVar1,uVar2);
    FUN_08013254(*(undefined4 *)(&stack0x00000000 + iVar1));
    FUN_08013254(DAT_08012b24);
  }
  if (*param_2 != param_2[1]) {
    **(undefined1 **)(&stack0x00000000 + iVar1) = 0;
    iVar5 = *param_2;
    iVar7 = param_2[1];
    *(undefined4 *)(&stack0x00000004 + iVar1) = 0;
    FUN_08012844(&stack0x00000000 + iVar1,iVar5,iVar7 - iVar5);
    uVar2 = *(undefined4 *)(&stack0x00000000 + iVar1);
    *(short *)(DAT_08012b1c + 0x20) = (short)DAT_08012b20;
    FUN_08013254(uVar2);
    FUN_08013254(DAT_08012b24);
  }
  **(undefined1 **)(&stack0x00000000 + iVar1) = 0;
  *(undefined4 *)(&stack0x00000004 + iVar1) = 0;
  puVar6 = (undefined1 *)**(undefined4 **)(&stack0x0000022c + iVar1);
  iVar5 = (*(undefined4 **)(&stack0x0000022c + iVar1))[1] - (int)puVar6;
  *(int *)(&stack0xfffffff8 + iVar1) = iVar5;
  if (puVar6 == (undefined1 *)0x0) {
    *puVar10 = DAT_08012b48;
    FUN_08001294(DAT_08012b54,DAT_08012b50,DAT_08012b4c,0x5b);
LAB_08012ac4:
    *(undefined1 **)(&stack0xffffffec + iVar1) = &stack0xfffffff8 + iVar1;
    *puVar11 = DAT_08012b58;
    FUN_08001168(DAT_08012b5c,DAT_08012b50,DAT_08012b4c,0x5c);
LAB_08012ad8:
    *(undefined1 **)(&stack0xfffffff4 + iVar1) = &stack0x00000008 + iVar1;
    *(undefined4 *)(&stack0xfffffff0 + iVar1) = DAT_08012b60;
    *(undefined1 **)(&stack0xffffffec + iVar1) = &stack0xfffffff8 + iVar1;
    *puVar12 = DAT_08012b64;
    FUN_08000290(DAT_08012b70,DAT_08012b6c,DAT_08012b68,DAT_08012b74);
    puVar6 = extraout_r1;
  }
  else {
    if (iVar5 < 0) goto LAB_08012ac4;
    if (*(int *)(&stack0x00000008 + iVar1) < iVar5) goto LAB_08012ad8;
    param_3 = *(int **)(&stack0x00000000 + iVar1);
    if (1 < iVar5) {
      thunk_FUN_080169b0(param_3,puVar6,iVar5);
      goto LAB_080129ca;
    }
  }
  if (iVar5 == 1) {
    *(undefined1 *)param_3 = *puVar6;
  }
LAB_080129ca:
  uVar2 = DAT_08012b28;
  *(undefined1 *)((int)param_3 + iVar5) = 0;
  iVar7 = DAT_08012b1c;
  *(int *)(&stack0x00000004 + iVar1) = iVar5;
  uVar3 = *(undefined4 *)(&stack0x00000000 + iVar1);
  *(short *)(DAT_08012b1c + 0x20) = (short)uVar2;
  FUN_08013254(uVar3);
  if ((-1 < *(int *)(&stack0x00000228 + iVar1)) &&
     (**(int **)(&stack0x00000230 + iVar1) != (*(int **)(&stack0x00000230 + iVar1))[1])) {
    **(undefined1 **)(&stack0x00000000 + iVar1) = 0;
    piVar9 = *(int **)(&stack0x00000230 + iVar1);
    iVar5 = *piVar9;
    iVar8 = piVar9[1];
    *(undefined4 *)(&stack0x00000004 + iVar1) = 0;
    FUN_08012844(&stack0x00000000 + iVar1,iVar5,iVar8 - iVar5,piVar9 + 2);
    uVar3 = FUN_08013328(*(undefined4 *)(&stack0x00000000 + iVar1));
    *(short *)(iVar7 + 0x16) = 0x94 - (short)((uint)uVar3 >> 0x10);
    uVar2 = DAT_08012b2c;
    uVar4 = *(undefined4 *)(&stack0x00000000 + iVar1);
    *(short *)(iVar7 + 0x14) = 0xe4 - (short)uVar3;
    *(short *)(iVar7 + 0x20) = (short)uVar2;
    FUN_08013254(uVar4);
  }
  return *(undefined4 *)(&stack0x00000224 + iVar1);
}


// Function: FUN_08012b78

void FUN_08012b78(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08012b78. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08012b7c

undefined4 FUN_08012b7c(void)

{
  undefined4 uVar1;
  
  uVar1 = DAT_08012b90;
  *DAT_08012b8c = *DAT_08012b8c | 3;
  return uVar1;
}


// Function: FUN_08012b94

void FUN_08012b94(undefined4 *param_1)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 *puVar4;
  
  puVar1 = DAT_08012ba8;
  uVar2 = DAT_08012ba8[1];
  uVar3 = DAT_08012ba8[2];
  puVar4 = DAT_08012ba8 + 3;
  *param_1 = *DAT_08012ba8;
  param_1[1] = uVar2;
  param_1[2] = uVar3;
  uVar2 = puVar1[4];
  uVar3 = puVar1[5];
  param_1[3] = *puVar4;
  param_1[4] = uVar2;
  param_1[5] = uVar3;
  return;
}


// Function: FUN_08012bac

void FUN_08012bac(void)

{
  return;
}


// Function: FUN_08012bb0

undefined8 FUN_08012bb0(uint param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  undefined4 uVar3;
  char extraout_r1;
  undefined4 in_lr;
  
  pcVar2 = param_2;
  if (param_1 < 0x10000) {
    FUN_08016624(param_2,DAT_08012c4c,param_1);
    if (*param_2 == '\0') {
LAB_08012c38:
      pcVar2 = (char *)0x0;
      goto LAB_08012be0;
    }
    do {
      pcVar1 = pcVar2 + 1;
      pcVar2 = pcVar2 + 1;
    } while (*pcVar1 != '\0');
  }
  else {
    if (DAT_08012c44 < param_1) {
      thunk_FUN_080168c4(param_1,10);
      uVar3 = thunk_FUN_080168e8(param_1,10);
      FUN_08016624(param_2,DAT_08012c48,uVar3);
      if (*param_2 == '\0') {
        pcVar2 = (char *)0x1;
        *param_2 = extraout_r1 + '0';
      }
      else {
        do {
          pcVar1 = pcVar2 + 1;
          pcVar2 = pcVar2 + 1;
        } while (*pcVar1 != '\0');
        *pcVar2 = extraout_r1 + '0';
        pcVar2 = pcVar2 + (1 - (int)param_2);
      }
      goto LAB_08012be0;
    }
    FUN_08016624(param_2,DAT_08012c48,param_1);
    if (*param_2 == '\0') goto LAB_08012c38;
    do {
      pcVar1 = pcVar2 + 1;
      pcVar2 = pcVar2 + 1;
    } while (*pcVar1 != '\0');
  }
  pcVar2 = pcVar2 + -(int)param_2;
LAB_08012be0:
  return CONCAT44(in_lr,pcVar2);
}


// Function: FUN_08012c50

undefined8 FUN_08012c50(undefined4 param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  int iVar3;
  undefined4 in_lr;
  
  FUN_08016624(param_2,DAT_08012c7c,param_1);
  pcVar2 = param_2;
  if (*param_2 == '\0') {
    iVar3 = 0;
  }
  else {
    do {
      pcVar1 = pcVar2 + 1;
      pcVar2 = pcVar2 + 1;
    } while (*pcVar1 != '\0');
    iVar3 = (int)pcVar2 - (int)param_2;
  }
  return CONCAT44(in_lr,iVar3);
}


// Function: FUN_08012c80

undefined8 FUN_08012c80(int param_1,char *param_2,undefined4 param_3,undefined4 param_4)

{
  undefined4 uVar1;
  char extraout_r1;
  uint uVar2;
  char *pcVar3;
  char *pcVar4;
  undefined4 in_lr;
  bool bVar5;
  
  uVar2 = param_1 + (param_1 >> 0x1f) ^ param_1 >> 0x1f;
  pcVar4 = param_2;
  if ((int)uVar2 < 0x10000) {
    FUN_08016624(param_2,DAT_08012d38,param_1,uVar2,param_4);
    if (*param_2 == '\0') {
LAB_08012d20:
      pcVar4 = (char *)0x0;
      goto LAB_08012cfe;
    }
    do {
      pcVar3 = pcVar4 + 1;
      pcVar4 = pcVar4 + 1;
    } while (*pcVar3 != '\0');
  }
  else {
    if (DAT_08012d30 < (int)uVar2) {
      bVar5 = param_1 < 0;
      if (bVar5) {
        *param_2 = '-';
        param_2 = param_2 + 1;
        param_1 = -param_1;
      }
      thunk_FUN_08016924(param_1,10);
      uVar1 = thunk_FUN_08016968(param_1,10);
      FUN_08016624(param_2,DAT_08012d34,uVar1);
      pcVar3 = param_2;
      if (*param_2 == '\0') {
        pcVar4 = (char *)0x1;
      }
      else {
        do {
          pcVar4 = pcVar3 + 1;
          pcVar3 = pcVar3 + 1;
        } while (*pcVar4 != '\0');
        pcVar4 = pcVar3 + (1 - (int)param_2);
        param_2 = pcVar3;
      }
      *param_2 = extraout_r1 + '0';
      pcVar4 = pcVar4 + bVar5;
      goto LAB_08012cfe;
    }
    FUN_08016624(param_2,DAT_08012d34,param_1,uVar2,param_4);
    if (*param_2 == '\0') goto LAB_08012d20;
    do {
      pcVar3 = pcVar4 + 1;
      pcVar4 = pcVar4 + 1;
    } while (*pcVar3 != '\0');
  }
  pcVar4 = pcVar4 + -(int)param_2;
LAB_08012cfe:
  return CONCAT44(in_lr,pcVar4);
}


// Function: FUN_08012d3c

undefined4 FUN_08012d3c(void)

{
  undefined4 in_lr;
  
  *(undefined1 *)(DAT_08012da8 + 10) = 0;
  *DAT_08012dac = 0;
  *DAT_08012db0 = 0;
  *DAT_08012db4 = 0;
  *DAT_08012db8 = 0;
  *DAT_08012dbc = 0;
  *DAT_08012dc0 = 0;
  *DAT_08012dc4 = 0;
  *DAT_08012dc8 = 0;
  *DAT_08012dcc = 0;
  thunk_FUN_080168dc(DAT_08012dd0,0,0x10);
  *DAT_08012dd4 = 0;
  *DAT_08012dd8 = 0;
  *DAT_08012ddc = 0x80;
  *DAT_08012de0 = 0;
  *DAT_08012de4 = 0;
  *DAT_08012de8 = 0;
  *DAT_08012dec = 0;
  *DAT_08012df0 = 0x77;
  *DAT_08012df4 = 0xff;
  *DAT_08012df8 = 0x80;
  return in_lr;
}


// Function: FUN_08012dfc

undefined4 FUN_08012dfc(undefined4 param_1,undefined1 param_2)

{
  undefined2 *puVar1;
  undefined4 in_lr;
  
  puVar1 = DAT_08012e20;
  *DAT_08012e20 = 0;
  FUN_08012d3c();
  *(undefined1 *)(puVar1 + 1) = 1;
  *(undefined4 *)(puVar1 + -4) = param_1;
  *(undefined4 *)(puVar1 + -2) = param_1;
  *(undefined1 *)((int)puVar1 + 3) = param_2;
  return in_lr;
}


// Function: FUN_08012e24

undefined8 FUN_08012e24(void)

{
  char cVar1;
  byte bVar2;
  byte bVar3;
  undefined4 *puVar4;
  undefined4 uVar5;
  char *pcVar6;
  undefined4 in_lr;
  
  puVar4 = DAT_08012ea4;
  if (*(char *)((int)DAT_08012ea4 + 10) != '\0') {
    pcVar6 = (char *)*DAT_08012ea4;
    *DAT_08012ea4 = pcVar6 + 1;
    cVar1 = *pcVar6;
    while (cVar1 != 'a') {
      if (cVar1 == -0x4d) {
        *puVar4 = pcVar6 + 2;
        bVar2 = pcVar6[1];
        *puVar4 = pcVar6 + 3;
        *(char *)(bVar2 + 0x4000000) = pcVar6[2];
        pcVar6 = (char *)*puVar4;
      }
      else {
        if (cVar1 != 'f') {
          uVar5 = 0;
          goto LAB_08012e7c;
        }
        if (*(char *)((int)puVar4 + 0xb) == '\0') {
          FUN_08012d3c();
          break;
        }
        *puVar4 = pcVar6 + 2;
        bVar2 = pcVar6[1];
        *puVar4 = pcVar6 + 3;
        bVar3 = pcVar6[2];
        *puVar4 = pcVar6 + 4;
        pcVar6 = (char *)(puVar4[1] +
                         ((uint)(byte)pcVar6[3] << 0x10 | (uint)bVar3 << 8 | (uint)bVar2 |
                         (uint)(byte)pcVar6[4] << 0x18));
      }
      *puVar4 = pcVar6 + 1;
      cVar1 = *pcVar6;
    }
  }
  uVar5 = 1;
LAB_08012e7c:
  return CONCAT44(in_lr,uVar5);
}


// Function: FUN_08012ea8

bool FUN_08012ea8(void)

{
  return *(char *)(DAT_08012eb4 + 10) == '\x01';
}


// Function: FUN_08012eb8

int FUN_08012eb8(void)

{
  return *DAT_08012ec0 - DAT_08012ec0[1];
}


// Function: FUN_08012ec4

void FUN_08012ec4(int param_1)

{
  *DAT_08012ed0 = DAT_08012ed0[1] + param_1;
  return;
}


// Function: FUN_08012ed4

void FUN_08012ed4(void)

{
  ushort *puVar1;
  int iVar2;
  
  iVar2 = DAT_08012ef0;
  puVar1 = DAT_08012eec;
  *(ushort *)(DAT_08012ef0 + 8) = *DAT_08012eec;
  *(undefined1 *)(iVar2 + 10) = 0;
  *puVar1 = *puVar1 & 0xff;
  return;
}


// Function: FUN_08012ef4

void FUN_08012ef4(void)

{
  int iVar1;
  
  iVar1 = DAT_08012f04;
  *(undefined1 *)(DAT_08012f04 + 10) = 1;
  *DAT_08012f08 = *(undefined2 *)(iVar1 + 8);
  return;
}


// Function: FUN_08012f0c

undefined4 FUN_08012f0c(int param_1,int param_2,int param_3)

{
  ushort uVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  undefined4 in_lr;
  
  if (param_3 != 0) {
    iVar3 = 0;
    iVar2 = 0;
    do {
      uVar1 = *(ushort *)(param_2 + iVar3);
      uVar4 = ((uVar1 >> 5 & 0x1f) * 0x96 + (uVar1 & 0x1f) * 0x4c + 0x80 +
              (uVar1 >> 10 & 0x1f) * 0x1e) * 0x100;
      iVar2 = iVar2 + 1;
      *(short *)(param_1 + iVar3) = (short)((uVar4 >> 0x10) << 5) + (short)(uVar4 >> 0x10) * 0x401;
      iVar3 = iVar3 + 2;
    } while (param_3 != iVar2);
  }
  return in_lr;
}


// Function: FUN_08012f88

undefined4
FUN_08012f88(int *param_1,int param_2,int param_3,int param_4,int param_5,undefined2 param_6)

{
  int iVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  undefined4 in_lr;
  
  if ((param_2 != param_4) && (iVar2 = param_3 - param_5, param_3 != param_5)) {
    if (param_4 < param_2) {
      iVar1 = param_4;
      param_4 = param_2;
      if (param_3 <= param_5) {
        iVar2 = param_5 - param_3;
        param_5 = param_3;
      }
    }
    else {
      iVar1 = param_2;
      if (param_3 <= param_5) {
        iVar2 = param_5 - param_3;
        param_5 = param_3;
      }
    }
    uVar4 = param_1[1];
    iVar3 = *param_1 + uVar4 * param_5 + iVar1 * 2;
    do {
      iVar2 = iVar2 + -1;
      FUN_080165e4(iVar3,param_6,param_4 - iVar1);
      iVar3 = iVar3 + (uVar4 & 0xfffffffe);
    } while (iVar2 != 0);
  }
  return in_lr;
}


// Function: FUN_08012ff4

undefined4 FUN_08012ff4(int param_1)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  int iVar4;
  uint uVar5;
  int *piVar6;
  undefined2 *puVar7;
  undefined2 *puVar8;
  uint uVar9;
  undefined2 *puVar10;
  int iVar11;
  uint uVar12;
  undefined2 *puVar13;
  uint uVar14;
  undefined4 in_lr;
  
  piVar6 = (int *)DAT_080130a4[6];
  if (piVar6[1] == 0) {
    bVar3 = *(byte *)(piVar6 + 4);
  }
  else {
    bVar3 = *(byte *)(piVar6[1] + param_1);
  }
  if ((bVar3 != 0) && (bVar1 = *(byte *)((int)piVar6 + 0x11), bVar1 != 0)) {
    bVar2 = *(byte *)((int)piVar6 + 0x13);
    uVar12 = DAT_080130a4[1];
    iVar4 = DAT_080130a4[8];
    iVar11 = *piVar6 + (uint)*(ushort *)(piVar6 + 5) * param_1;
    uVar14 = 0;
    puVar13 = (undefined2 *)
              (*DAT_080130a4 +
              uVar12 * (int)*(short *)((int)DAT_080130a4 + 0x16) + (short)DAT_080130a4[5] * 2);
    do {
      uVar5 = 0;
      puVar10 = puVar13;
      do {
        uVar9 = (uint)*(byte *)(iVar11 + uVar5);
        puVar7 = puVar10;
        if (uVar9 != 0) {
          do {
            if ((uVar9 & 1) != 0) goto LAB_08013068;
            uVar9 = uVar9 >> 1;
            puVar8 = puVar7;
            while (puVar7 = puVar8 + 1, (uVar9 & 1) != 0) {
LAB_08013068:
              *puVar7 = (short)iVar4;
              uVar9 = uVar9 >> 1;
              puVar8 = puVar7;
              if (uVar9 == 0) goto LAB_08013072;
            }
            uVar9 = uVar9 >> 1;
            puVar7 = puVar8 + 2;
          } while( true );
        }
LAB_08013072:
        uVar5 = uVar5 + 1;
        puVar10 = (undefined2 *)((int)puVar10 + (uVar12 & 0xfffffffe));
      } while (uVar5 < bVar1);
      iVar11 = iVar11 + (uint)bVar2;
      uVar14 = uVar14 + 8;
      puVar13 = puVar13 + 8;
    } while (uVar14 < bVar3);
  }
  return in_lr;
}


// Function: FUN_080130cc

undefined4 FUN_080130cc(undefined4 param_1,int param_2,int param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 in_lr;
  undefined4 *puVar5;
  
  if (param_2 == 0) {
    param_2 = DAT_08013124;
  }
  FUN_08013134(param_2,param_3,0);
  puVar2 = DAT_08013114;
  puVar1 = DAT_08013110;
  uVar3 = DAT_08013114[1];
  uVar4 = DAT_08013114[2];
  puVar5 = DAT_08013114 + 3;
  *DAT_08013110 = *DAT_08013114;
  puVar1[1] = uVar3;
  puVar1[2] = uVar4;
  uVar3 = puVar2[4];
  puVar1[3] = *puVar5;
  puVar1[4] = uVar3;
  puVar1[8] = DAT_08013118;
  *(undefined2 *)(puVar1 + 9) = 0;
  puVar1[0xc] = DAT_0801311c;
  uVar3 = DAT_08013120;
  if (param_3 == 0) {
    param_3 = DAT_08013128;
  }
  puVar1[0xe] = param_3;
  puVar1[0xf] = uVar3;
  return in_lr;
}


// Function: FUN_08013134

undefined4 FUN_08013134(undefined4 param_1,int param_2,int param_3,undefined4 param_4)

{
  int iVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 in_lr;
  undefined4 *puVar6;
  
  iVar1 = DAT_08013180;
  thunk_FUN_080168dc(DAT_08013180,0,0x34,param_4,param_4);
  *(undefined4 *)(iVar1 + 4) = param_1;
  puVar2 = DAT_08013184;
  if (param_2 == 0) {
    DAT_08013184[0xe] = DAT_08013194;
  }
  else {
    DAT_08013184[0xe] = param_2;
  }
  if (param_3 == 0) {
    param_3 = DAT_08013198;
  }
  puVar2[0xf] = param_3;
  puVar3 = DAT_08013188;
  uVar4 = DAT_08013188[1];
  uVar5 = DAT_08013188[2];
  puVar6 = DAT_08013188 + 3;
  *puVar2 = *DAT_08013188;
  puVar2[1] = uVar4;
  puVar2[2] = uVar5;
  uVar4 = puVar3[4];
  puVar2[3] = *puVar6;
  puVar2[4] = uVar4;
  puVar2[8] = DAT_0801318c;
  puVar2[0xc] = DAT_08013190;
  return in_lr;
}


// Function: FUN_0801319c

undefined8 FUN_0801319c(byte *param_1,undefined4 *param_2)

{
  byte *pbVar1;
  byte bVar2;
  uint uVar3;
  undefined4 in_lr;
  
  uVar3 = (uint)*param_1;
  if (uVar3 < 0x80) {
LAB_080131d4:
    if (param_2 == (undefined4 *)0x0) goto LAB_080131be;
  }
  else {
    if (uVar3 - 0xc0 < 0x20) {
      pbVar1 = param_1 + 1;
      if (*pbVar1 >> 6 != 2) goto LAB_080131b6;
      param_1 = param_1 + 2;
      uVar3 = (uVar3 & 0x1f) << 6 | *pbVar1 & 0x3f;
      goto LAB_080131d4;
    }
    if (uVar3 - 0xe0 < 0x10) {
      bVar2 = param_1[1];
      if ((bVar2 >> 6 == 2) && (pbVar1 = param_1 + 2, *pbVar1 >> 6 == 2)) {
        param_1 = param_1 + 3;
        uVar3 = (uVar3 << 0x1c) >> 0x10 | *pbVar1 & 0x3f;
        goto LAB_08013246;
      }
    }
    else if ((((uVar3 - 0xf0 < 8) && (param_1[1] >> 6 == 2)) &&
             (bVar2 = param_1[2], bVar2 >> 6 == 2)) && (param_1[3] >> 6 == 2)) {
      uVar3 = (uVar3 & 0xf) << 0x12 | param_1[3] & 0x3f | (param_1[1] & 0x3f) << 0xc;
      param_1 = param_1 + 4;
LAB_08013246:
      uVar3 = uVar3 | (bVar2 & 0x3f) << 6;
      goto LAB_080131d4;
    }
LAB_080131b6:
    if (param_2 == (undefined4 *)0x0) goto LAB_080131be;
    param_1 = param_1 + 1;
  }
  *param_2 = param_1;
LAB_080131be:
  return CONCAT44(in_lr,uVar3);
}


// Function: FUN_08013254

undefined8 FUN_08013254(byte *param_1)

{
  byte bVar1;
  short sVar2;
  byte *pbVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  byte *pbVar7;
  undefined4 in_lr;
  byte *local_1c [2];
  
  iVar4 = DAT_08013320;
  if ((param_1 == (byte *)0x0) || (uVar6 = (uint)*param_1, pbVar3 = param_1, uVar6 == 0)) {
    iVar4 = 0;
  }
  else {
    do {
      pbVar7 = pbVar3 + 1;
      if (uVar6 == 10) {
LAB_080132de:
        *(ushort *)(iVar4 + 0x16) =
             (ushort)*(byte *)(*(int *)(iVar4 + 0x18) + 0x11) + *(short *)(iVar4 + 0x16);
        sVar2 = *(short *)(iVar4 + 0x2c);
      }
      else {
        if (uVar6 == 0xd) {
          if (pbVar3[1] == 10) {
            pbVar7 = pbVar3 + 2;
          }
          goto LAB_080132de;
        }
        local_1c[0] = pbVar7;
        if (uVar6 == 9) {
          sVar2 = thunk_FUN_08016968((int)*(short *)(iVar4 + 0x14),0x18);
          sVar2 = (sVar2 + 1) * 0x18;
        }
        else {
          if (uVar6 == 0x5c) {
            if (pbVar3[1] == 0x23) {
              uVar6 = 0x23;
              pbVar7 = pbVar3 + 2;
            }
          }
          else if (0x7f < uVar6) {
            uVar6 = FUN_0801319c(pbVar3,local_1c);
            pbVar7 = local_1c[0];
          }
          iVar5 = *(int *)(iVar4 + 0x18);
          uVar6 = uVar6 - *(ushort *)(iVar5 + 0xc);
          if (*(int *)(iVar4 + 0x1c) != 0) {
            uVar6 = (uint)*(byte *)(*(int *)(iVar4 + 0x1c) + uVar6);
          }
          if (*(int *)(iVar5 + 4) == 0) {
            bVar1 = *(byte *)(iVar5 + 0x10);
          }
          else {
            bVar1 = *(byte *)(*(int *)(iVar5 + 4) + uVar6);
          }
          if ((int)(uint)*(ushort *)(iVar4 + 0x30) <
              (int)((int)*(short *)(iVar4 + 0x14) + (uint)bVar1)) {
            *(ushort *)(iVar4 + 0x16) = (ushort)*(byte *)(iVar5 + 0x11) + *(short *)(iVar4 + 0x16);
            *(undefined2 *)(iVar4 + 0x14) = *(undefined2 *)(iVar4 + 0x2c);
          }
          FUN_08013324();
          sVar2 = (short)(((uint)bVar1 + (uint)*(ushort *)(iVar4 + 0x14)) * 0x10000 >> 0x10);
        }
      }
      *(short *)(iVar4 + 0x14) = sVar2;
      uVar6 = (uint)*pbVar7;
      pbVar3 = pbVar7;
    } while (uVar6 != 0);
    iVar4 = (int)pbVar7 - (int)param_1;
  }
  return CONCAT44(in_lr,iVar4);
}


// Function: FUN_08013324

void FUN_08013324(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08013324. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08013328

undefined8 FUN_08013328(byte *param_1)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  undefined4 in_lr;
  
  uVar4 = (uint)*param_1;
  iVar8 = *(int *)(DAT_080133c4 + 0x18);
  uVar7 = (uint)*(byte *)(iVar8 + 0x11);
  if (uVar4 == 0) {
    uVar2 = 0xc;
  }
  else {
    uVar6 = 0xc;
    uVar2 = 0;
    pbVar3 = param_1 + 1;
    uVar5 = uVar7;
    do {
      while (uVar4 == 0xd) {
        if (param_1[1] == 10) {
          pbVar3 = param_1 + 2;
        }
LAB_0801338a:
        uVar5 = uVar5 + uVar7;
        if ((int)uVar6 < (int)uVar2) {
          uVar6 = uVar2;
        }
        uVar4 = (uint)*pbVar3;
        uVar2 = 0;
        param_1 = pbVar3;
        pbVar3 = pbVar3 + 1;
        if (uVar4 == 0) goto LAB_0801339e;
      }
      if (uVar4 != 0x5c) {
        if ((uVar4 == 10) ||
           ((int)(uint)*(ushort *)(DAT_080133c4 + 0x30) < (int)(*(byte *)(iVar8 + 0x12) + uVar2)))
        goto LAB_0801338a;
        uVar4 = uVar4 - *(ushort *)(iVar8 + 0xc);
        if (*(int *)(DAT_080133c4 + 0x1c) != 0) {
          uVar4 = (uint)*(byte *)(*(int *)(DAT_080133c4 + 0x1c) + uVar4);
        }
        if (*(int *)(iVar8 + 4) == 0) {
          bVar1 = *(byte *)(iVar8 + 0x10);
        }
        else {
          bVar1 = *(byte *)(*(int *)(iVar8 + 4) + uVar4);
        }
        uVar2 = uVar2 + bVar1;
      }
      uVar4 = (uint)*pbVar3;
      param_1 = pbVar3;
      pbVar3 = pbVar3 + 1;
    } while (uVar4 != 0);
LAB_0801339e:
    uVar7 = uVar5;
    if ((int)uVar2 < (int)uVar6) {
      uVar2 = uVar6;
    }
  }
  return CONCAT44(in_lr,uVar2 & 0xffff | uVar7 << 0x10);
}


// Function: FUN_080133c8

void FUN_080133c8(undefined2 param_1,undefined2 param_2,undefined2 param_3,undefined2 param_4)

{
  int iVar1;
  
  iVar1 = DAT_080133d8;
  *(undefined2 *)(DAT_080133d8 + 0x30) = param_3;
  *(undefined2 *)(iVar1 + 0x2c) = param_1;
  *(undefined2 *)(iVar1 + 0x2e) = param_2;
  *(undefined2 *)(iVar1 + 0x32) = param_4;
  return;
}


// Function: FUN_080133dc

undefined4 FUN_080133dc(void)

{
  undefined2 *puVar1;
  undefined4 uVar2;
  undefined4 in_lr;
  
  puVar1 = DAT_08013408;
  *DAT_08013408 = 0;
  thunk_FUN_080168dc(DAT_0801340c,0,0x38);
  *DAT_08013414 = DAT_08013410;
  uVar2 = DAT_0801341c;
  *DAT_08013418 = 0;
  *DAT_08013420 = (short)uVar2;
  *puVar1 = 1;
  return in_lr;
}


// Function: FUN_08013424

void FUN_08013424(int param_1,undefined4 param_2)

{
  *(undefined4 *)(DAT_0801342c + param_1 * 4) = param_2;
  return;
}


// Function: FUN_08013430

undefined4 FUN_08013430(uint param_1)

{
  undefined2 uVar1;
  undefined4 in_lr;
  
  uVar1 = *DAT_08013488;
  *DAT_08013488 = 0;
  if (param_1 == 1) {
    *DAT_0801348c = *DAT_0801348c | 0x10;
  }
  else if (param_1 == 0) {
    *DAT_0801348c = *DAT_0801348c | 8;
  }
  else if (param_1 == 2) {
    *DAT_0801348c = *DAT_0801348c | 0x20;
  }
  *DAT_08013490 = *DAT_08013490 | (ushort)(1 << (param_1 & 0xff));
  *DAT_08013488 = uVar1;
  return in_lr;
}


// Function: FUN_08013494

undefined4 FUN_08013494(uint param_1)

{
  undefined2 uVar1;
  undefined4 in_lr;
  
  uVar1 = *DAT_080134e8;
  *DAT_080134e8 = 0;
  if (param_1 == 1) {
    *DAT_080134ec = *DAT_080134ec & 0xffef;
  }
  else if (param_1 == 0) {
    *DAT_080134ec = *DAT_080134ec & 0xfff7;
  }
  else if (param_1 == 2) {
    *DAT_080134ec = *DAT_080134ec & 0xffdf;
  }
  *DAT_080134f0 = *DAT_080134f0 & ~(ushort)(1 << (param_1 & 0xff));
  *DAT_080134e8 = uVar1;
  return in_lr;
}


// Function: FUN_080134f4

void FUN_080134f4(void)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  
  puVar1 = DAT_08013508 + 8;
  puVar2 = DAT_08013508;
  do {
    *puVar2 = 0;
    puVar2 = puVar2 + 1;
  } while (puVar1 != puVar2);
  *DAT_0801350c = 0;
  return;
}


// Function: FUN_08013510

undefined8 FUN_08013510(uint *param_1)

{
  ushort uVar1;
  uint *puVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  int *piVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  undefined4 in_lr;
  
  uVar8 = *param_1;
  uVar3 = FUN_08015224();
  puVar2 = DAT_0801360c;
  if (uVar8 < uVar3) {
    uVar1 = *(ushort *)((int)param_1 + 6);
    if (uVar1 != 0) {
      uVar3 = uVar1 & 0xff;
      uVar8 = uVar3 - 1;
      if ((uVar8 & 0xffff) < 0x10) {
        uVar9 = (uint)(uVar1 >> 8);
        if ((*(byte *)(DAT_08013614 + uVar8 * 2 + 1) == uVar9) &&
           (uVar5 = (uint)*(byte *)(DAT_08013614 + uVar8 * 2), iVar4 = uVar5 - 1, uVar5 != 0)) {
LAB_08013558:
          iVar7 = DAT_08013614;
          uVar3 = uVar3 | uVar9 << 8;
          *(char *)(DAT_08013614 + uVar8 * 2) = (char)iVar4 + '\x01';
          *(char *)(uVar8 * 2 + iVar7 + 1) = (char)uVar9;
          piVar6 = DAT_08013618;
          *puVar2 = 1 << (uVar8 & 0xff) | *puVar2;
          iVar7 = *piVar6 + iVar4 * 0x1c;
          *(undefined2 *)(iVar7 + 0x10) = 0x4c8;
          *(undefined1 *)(iVar7 + 0x17) = 0x80;
          piVar6 = (int *)(*DAT_0801361c + iVar4 * 0x10);
          iVar4 = *DAT_08013620 + *(int *)(*DAT_08013620 + (uint)(ushort)*param_1 * 4 + 0xc);
          *piVar6 = iVar4 + 0x14;
          piVar6[3] = (int)((uint)(ushort)param_1[1] * (uint)*(ushort *)(iVar4 + 0x12)) >> 8;
          piVar6[1] = 0;
          *(char *)(piVar6 + 2) = (char)((uint)(byte)param_1[2] * *DAT_08013624 >> 10);
          *(undefined1 *)((int)piVar6 + 9) = *(undefined1 *)((int)param_1 + 9);
          goto LAB_080135ce;
        }
      }
    }
    uVar8 = 0;
    do {
      if ((*DAT_0801360c & 1 << (uVar8 & 0xff)) == 0) {
        iVar4 = thunk_FUN_08016900();
        if (iVar4 != 0xff) {
          uVar9 = (uint)*DAT_08013610;
          *DAT_08013610 = *DAT_08013610 + 1;
          uVar3 = uVar8 + 1 & 0xffff;
          goto LAB_08013558;
        }
        break;
      }
      uVar8 = uVar8 + 1;
    } while (uVar8 != 0x10);
  }
  uVar3 = 0;
LAB_080135ce:
  return CONCAT44(in_lr,uVar3);
}


// Function: FUN_08013628

void FUN_08013628(undefined4 param_1)

{
  undefined4 local_14;
  undefined4 local_10;
  undefined2 local_c;
  
  local_10 = 0x400;
  local_c = (undefined2)DAT_08013648;
  local_14 = param_1;
  FUN_08013510(&local_14);
  return;
}


// Function: FUN_0801364c

void FUN_0801364c(uint param_1)

{
  if (0x400 < param_1) {
    param_1 = 0x400;
  }
  *DAT_0801365c = param_1;
  return;
}


// Function: FUN_08013660

undefined4 FUN_08013660(uint param_1)

{
  uint uVar1;
  int iVar2;
  undefined4 in_lr;
  
  uVar1 = (param_1 & 0xff) - 1;
  if ((uVar1 & 0xffff) < 0x10) {
    iVar2 = uVar1 * 2;
    if ((param_1 >> 8 == (uint)*(byte *)(DAT_08013690 + iVar2 + 1)) &&
       (uVar1 = (uint)*(byte *)(iVar2 + DAT_08013690), uVar1 != 0)) {
      FUN_08015230(uVar1 - 1);
    }
  }
  return in_lr;
}


// Function: FUN_08013694

bool FUN_08013694(uint param_1)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = (param_1 & 0xff) - 1;
  if (((uVar1 & 0xffff) < 0x10) &&
     (iVar2 = uVar1 * 2, param_1 >> 8 == (uint)*(byte *)(DAT_080136bc + iVar2 + 1))) {
    return *(char *)(iVar2 + DAT_080136bc) != '\0';
  }
  return false;
}


// Function: FUN_080136c0

undefined4 FUN_080136c0(uint param_1)

{
  uint uVar1;
  int iVar2;
  undefined4 in_lr;
  
  uVar1 = (param_1 & 0xff) - 1;
  if ((uVar1 & 0xffff) < 0x10) {
    iVar2 = uVar1 * 2;
    if ((param_1 >> 8 == (uint)*(byte *)(DAT_080136f0 + iVar2 + 1)) &&
       (uVar1 = (uint)*(byte *)(iVar2 + DAT_080136f0), uVar1 != 0)) {
      FUN_08015240(uVar1 - 1);
    }
  }
  return in_lr;
}


// Function: FUN_080136f4

undefined8 FUN_080136f4(uint param_1)

{
  uint uVar1;
  undefined4 uVar2;
  uint uVar3;
  undefined2 *puVar4;
  undefined4 in_lr;
  
  uVar3 = (param_1 & 0xff) - 1;
  if ((uVar3 & 0xffff) < 0x10) {
    puVar4 = (undefined2 *)(DAT_08013750 + uVar3 * 2);
    if ((param_1 >> 8 == (uint)*(byte *)((int)puVar4 + 1)) &&
       (uVar1 = (uint)*(byte *)(uVar3 * 2 + DAT_08013750), uVar1 != 0)) {
      *(undefined2 *)(*DAT_08013754 + (uVar1 - 1) * 0x1c + 0x10) = 0x200;
      *puVar4 = 0;
      *DAT_08013758 = *DAT_08013758 & ~(1 << (uVar3 & 0xff));
      FUN_08015258();
      uVar2 = 1;
      goto LAB_08013744;
    }
  }
  uVar2 = 0;
LAB_08013744:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_0801375c

undefined4 FUN_0801375c(uint param_1)

{
  uint uVar1;
  uint uVar2;
  undefined2 *puVar3;
  undefined4 in_lr;
  
  uVar2 = (param_1 & 0xff) - 1;
  if ((uVar2 & 0xffff) < 0x10) {
    puVar3 = (undefined2 *)(DAT_080137ac + uVar2 * 2);
    if ((param_1 >> 8 == (uint)*(byte *)((int)puVar3 + 1)) &&
       (uVar1 = (uint)*(byte *)(uVar2 * 2 + DAT_080137ac), uVar1 != 0)) {
      *(undefined1 *)(*DAT_080137b0 + (uVar1 - 1) * 0x1c + 0x11) = 2;
      *puVar3 = 0;
      *DAT_080137b4 = *DAT_080137b4 & ~(1 << (uVar2 & 0xff));
    }
  }
  return in_lr;
}


// Function: FUN_080137b8

undefined4 FUN_080137b8(void)

{
  uint *puVar1;
  undefined4 *puVar2;
  undefined4 in_r3;
  int iVar3;
  uint uVar4;
  undefined4 *puVar5;
  undefined4 in_lr;
  
  puVar2 = DAT_08013808 + 8;
  puVar5 = DAT_08013808;
  do {
    *puVar5 = 0;
    puVar1 = DAT_08013810;
    puVar5 = puVar5 + 1;
  } while (puVar2 != puVar5);
  *DAT_0801380c = 0;
  if (*puVar1 != 0) {
    uVar4 = 0;
    puVar5 = (undefined4 *)*DAT_08013814;
    iVar3 = *DAT_08013818;
    do {
      if (0x7f < *(byte *)(iVar3 + 0x17)) {
        thunk_FUN_080168dc(iVar3,0,0x1c,*(byte *)(iVar3 + 0x17),in_r3);
        *puVar5 = 0x80000000;
      }
      uVar4 = uVar4 + 1;
      iVar3 = iVar3 + 0x1c;
      puVar5 = puVar5 + 4;
    } while (uVar4 < *puVar1);
  }
  return in_lr;
}


// Function: FUN_0801381c

undefined4 FUN_0801381c(void)

{
  uint *puVar1;
  uint uVar2;
  byte *pbVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  undefined4 in_lr;
  
  puVar1 = DAT_0801389c;
  uVar7 = *DAT_0801389c;
  iVar4 = *DAT_080138a0;
  iVar5 = *DAT_080138a4;
  uVar9 = 0;
  uVar6 = 0;
  pbVar3 = DAT_080138a8;
  do {
    uVar2 = 1 << (uVar6 & 0xff);
    if (((uVar7 & uVar2) != 0) && (iVar8 = *pbVar3 - 1, *pbVar3 != 0)) {
      if (*(int *)(iVar8 * 0x10 + iVar4) < 0) {
        iVar8 = iVar8 * 0x1c + iVar5;
        *(undefined1 *)(iVar8 + 0x11) = 0;
        *(undefined1 *)(iVar8 + 0x17) = 0;
        pbVar3[0] = 0;
        pbVar3[1] = 0;
      }
      else {
        uVar9 = uVar9 | uVar2;
      }
    }
    pbVar3 = pbVar3 + 2;
    uVar6 = uVar6 + 1;
  } while (uVar6 != 0x10);
  *puVar1 = uVar9;
  return in_lr;
}


// Function: FUN_080138ac

undefined4 FUN_080138ac(undefined1 *param_1,int param_2)

{
  uint *puVar1;
  byte *pbVar2;
  int iVar3;
  undefined1 *puVar4;
  uint uVar5;
  undefined4 *puVar6;
  undefined4 in_lr;
  
  thunk_FUN_080168dc(param_1,0,param_2 * 0x28);
  if (param_2 != 0) {
    puVar4 = param_1 + param_2 * 0x28;
    do {
      *param_1 = 0xff;
      param_1 = param_1 + 0x28;
    } while (param_1 != puVar4);
  }
  pbVar2 = DAT_08013928;
  puVar1 = DAT_0801391c;
  if (*DAT_0801391c != 0) {
    puVar6 = (undefined4 *)*DAT_08013920;
    iVar3 = *DAT_08013924;
    uVar5 = 0;
    do {
      if (*pbVar2 == *(byte *)(iVar3 + 0x17) >> 6) {
        thunk_FUN_080168dc(iVar3,0,0x1c);
        *puVar6 = 0x80000000;
      }
      uVar5 = uVar5 + 1;
      iVar3 = iVar3 + 0x1c;
      puVar6 = puVar6 + 4;
    } while (uVar5 < *puVar1);
  }
  return in_lr;
}


// Function: FUN_0801392c

undefined8 FUN_0801392c(uint param_1,uint param_2,int param_3,uint param_4,byte param_5)

{
  undefined4 in_lr;
  
  if ((int)((uint)param_5 << 0x1c) < 0) {
    if (param_3 != 0) {
      param_1 = ((param_2 >> 4) + param_1) - (param_2 & 0xf);
      if ((int)param_4 < (int)param_1) {
        param_1 = param_4;
      }
      param_1 = param_1 & (int)~param_1 >> 0x1f;
    }
    goto LAB_08013966;
  }
  if (param_2 == 0xf) {
    param_1 = (int)~(param_1 - 0xf) >> 0x1f & param_1 - 0xf;
    goto LAB_08013966;
  }
  if (param_2 == 0xf0) {
    if (param_3 != 0) goto LAB_08013966;
    param_1 = param_1 + 0xf;
  }
  else {
    if ((param_2 & 0xf) != 0) {
      if (param_2 >> 4 == 0) {
        if (param_3 == 0) goto LAB_08013966;
      }
      else {
        if (param_3 != 0) goto LAB_08013966;
        if ((param_2 & 0xf) == 0xf) goto LAB_08013954;
        if (param_2 >> 4 != 0xf) goto LAB_08013966;
      }
      param_1 = param_1 - (param_2 & 0xf);
      param_1 = param_1 & (int)~param_1 >> 0x1f;
      goto LAB_08013966;
    }
    if (param_3 == 0) goto LAB_08013966;
LAB_08013954:
    param_1 = param_1 + (param_2 >> 4);
  }
  if ((int)param_4 < (int)param_1) {
    param_1 = param_4;
  }
LAB_08013966:
  return CONCAT44(in_lr,param_1);
}


// Function: FUN_080139bc

uint FUN_080139bc(uint param_1,uint param_2,int param_3)

{
  uint uVar1;
  
  if (param_3 << 0x1d < 0) {
    if (0xbf < param_2) {
      param_1 = param_1 << 1;
    }
    uVar1 = ((uint)*(ushort *)(param_2 * 2 + DAT_080139f4) * (param_1 >> 5) >> 0xb) + param_1;
    if (uVar1 >> 0x15 != 0) {
      uVar1 = 0x200000;
    }
  }
  else {
    uVar1 = 0;
    if (param_2 * 0x10 <= param_1) {
      uVar1 = param_1 + param_2 * -0x10;
    }
  }
  return uVar1;
}


// Function: FUN_080139f8

undefined4 FUN_080139f8(undefined2 *param_1,uint param_2)

{
  char *pcVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  byte bVar5;
  int iVar7;
  uint uVar8;
  undefined4 in_lr;
  uint uVar6;
  
  iVar2 = *(int *)(param_1 + 10);
  do {
    do {
      uVar8 = (uint)*(byte *)(iVar2 + param_2 + 0x4c);
      uVar6 = param_2 & 0xff;
      bVar5 = (byte)param_2;
      param_2 = param_2 + 1;
    } while (uVar8 == 0xfe);
    do {
      if (uVar8 != 0xff) {
        *(byte *)(param_1 + 1) = bVar5;
        iVar7 = *(int *)(uVar8 * 4 + *(int *)(param_1 + 8));
        *(undefined1 *)((int)param_1 + 3) = *(undefined1 *)(iVar2 + iVar7);
        iVar2 = iVar2 + iVar7 + 1;
        *param_1 = 0;
        *(int *)(param_1 + 0x12) = iVar2;
        *(int *)(param_1 + 0x10) = iVar2;
        *(undefined4 *)(param_1 + 0xe) = 0;
        return in_lr;
      }
      if (*(char *)(param_1 + 0x17) == '\x01') {
        *(char *)(param_1 + 1) = (char)uVar6;
        pcVar1 = DAT_08013a8c;
        if (*DAT_08013a8c == '\x01') {
          uVar4 = 4;
          uVar3 = DAT_08013aa0;
          iVar2 = DAT_08013aa4;
        }
        else {
          uVar4 = *DAT_08013a94;
          uVar3 = *DAT_08013a90;
          iVar2 = DAT_08013a98;
        }
        *(undefined1 *)(iVar2 + 6) = 0;
        *(undefined1 *)(iVar2 + 0x29) = 0;
        FUN_080138ac(uVar3,uVar4);
        if (*DAT_08013a9c == 0) {
          return in_lr;
        }
        FUN_08013aa8(0x2b,*pcVar1);
        return in_lr;
      }
      bVar5 = *(byte *)(iVar2 + 8);
      uVar6 = (uint)bVar5;
      uVar8 = (uint)*(byte *)(iVar2 + uVar6 + 0x4c);
      param_2 = uVar6 + 1;
    } while (uVar8 != 0xfe);
  } while( true );
}


// Function: FUN_08013aa8

void FUN_08013aa8(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08013aa8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08013aac

undefined8 FUN_08013aac(uint param_1,int param_2,char *param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  undefined4 in_lr;
  
  uVar2 = (uint)*(byte *)(param_2 + 0xd);
  if ((param_3[0x19] == '\0') || (*param_3 != '\0')) {
    uVar4 = uVar2 + *(byte *)(param_2 + 0xc);
    uVar2 = uVar4 & 0xff;
    *(char *)(param_2 + 0xd) = (char)uVar4;
  }
  iVar3 = (uint)*(byte *)(param_2 + 0xb) * (int)*(char *)(DAT_08013b30 + uVar2);
  iVar1 = iVar3 >> 8;
  if (iVar3 < 0) {
    if ((param_3[0x18] & 4U) != 0) {
      uVar2 = (param_1 >> 5) * (uint)*(ushort *)(iVar1 * -2 + DAT_08013b38) >> 0xb;
      goto LAB_08013ae6;
    }
    uVar2 = iVar1 * -0x10;
  }
  else {
    if ((param_3[0x18] & 4U) == 0) {
      uVar2 = 0;
      if ((uint)(iVar1 * 0x10) <= param_1) {
        uVar2 = param_1 + iVar1 * -0x10;
      }
      goto LAB_08013ae6;
    }
    uVar2 = (param_1 >> 5) * (uint)*(ushort *)(iVar1 * 2 + DAT_08013b34) >> 0xb;
  }
  uVar2 = uVar2 + param_1;
  if (uVar2 >> 0x15 != 0) {
    uVar2 = 0x200000;
  }
LAB_08013ae6:
  return CONCAT44(in_lr,uVar2);
}


// Function: FUN_08013b3c

undefined4 FUN_08013b3c(int param_1,uint param_2)

{
  char *pcVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 in_lr;
  
  if ((param_2 != 0) && (param_2 <= *(byte *)(param_1 + 3))) {
    *(char *)(param_1 + 1) = (char)param_2;
    do {
      iVar2 = thunk_FUN_08016974(param_1);
      pcVar1 = DAT_08013b9c;
      if (iVar2 == 0) {
        if (*DAT_08013b9c == '\x01') {
          uVar4 = 4;
          uVar3 = DAT_08013bb0;
          iVar2 = DAT_08013bb4;
        }
        else {
          uVar4 = *DAT_08013ba4;
          uVar3 = *DAT_08013ba0;
          iVar2 = DAT_08013ba8;
        }
        *(undefined1 *)(iVar2 + 6) = 0;
        *(undefined1 *)(iVar2 + 0x29) = 0;
        FUN_080138ac(uVar3,uVar4);
        if (*DAT_08013bac == 0) {
          return in_lr;
        }
        FUN_08013bb8(0x2c,*pcVar1);
        return in_lr;
      }
      param_2 = param_2 - 1;
    } while (param_2 != 0);
  }
  return in_lr;
}


// Function: FUN_08013bb8

void FUN_08013bb8(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08013bb8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08013bbc

undefined8 FUN_08013bbc(int param_1,int param_2,int param_3,int param_4,int param_5)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  undefined4 in_lr;
  
  if (param_3 != 0) {
    uVar1 = thunk_FUN_080168d0(param_5,(uint)*(ushort *)
                                              (*(int *)(param_5 + 0x14) +
                                               *(int *)(((uint)*(byte *)(param_3 + 0x15) +
                                                        DAT_08013c68) * 4 + *(int *)(param_5 + 0xc))
                                              + 2) << 2,*(undefined1 *)(param_4 + 7));
    uVar4 = *(uint *)(param_4 + 0x10);
    uVar3 = uVar1;
    if ((int)((uint)*(byte *)(param_5 + 0x18) << 0x1d) < 0) {
      if (uVar4 < uVar1) {
        uVar2 = FUN_080139bc(uVar4,param_1);
        if (uVar2 < uVar1) {
          uVar3 = uVar2;
        }
      }
      else {
        if (uVar4 <= uVar1) goto LAB_08013c36;
        uVar3 = (uVar4 >> 5) * (uint)*(ushort *)(param_1 * 2 + DAT_08013c6c) >> 0xb;
        if (uVar3 < uVar1) {
          uVar3 = uVar1;
        }
      }
    }
    else if (uVar4 < uVar1) {
      uVar2 = param_1 * 0x10 + uVar4;
      if (uVar2 >> 0x15 != 0) {
        uVar2 = 0x200000;
      }
      if (uVar2 < uVar1) {
        uVar3 = uVar2;
      }
    }
    else {
      if (uVar4 <= uVar1) goto LAB_08013c36;
      uVar2 = FUN_080139bc(uVar4,param_1);
      if (uVar1 < uVar2) {
        uVar3 = uVar2;
      }
    }
    *(uint *)(param_4 + 0x10) = uVar3;
    param_2 = (param_2 - uVar4) + uVar3;
  }
LAB_08013c36:
  return CONCAT44(in_lr,param_2);
}


// Function: FUN_08013c70

void FUN_08013c70(undefined4 param_1)

{
  *DAT_08013c78 = param_1;
  return;
}


// Function: FUN_08013c7c

void FUN_08013c7c(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  if (*(char *)(DAT_08013cb8 + 0x29) != '\0') {
    *(undefined1 *)(DAT_08013cb8 + 6) = 0;
    iVar3 = *DAT_08013cbc;
    if (iVar3 != 0) {
      iVar2 = *DAT_08013cc0;
      iVar1 = *DAT_08013cc4;
      do {
        if (*(byte *)(iVar2 + 0x17) < 0x40) {
          *(undefined4 *)(iVar1 + 0xc) = 0;
        }
        iVar3 = iVar3 + -1;
        iVar2 = iVar2 + 0x1c;
        iVar1 = iVar1 + 0x10;
      } while (iVar3 != 0);
    }
  }
  return;
}


// Function: FUN_08013cc8

void FUN_08013cc8(void)

{
  if (*(char *)(DAT_08013cd8 + 0x29) != '\0') {
    *(undefined1 *)(DAT_08013cd8 + 6) = 1;
  }
  return;
}


// Function: FUN_08013cdc

undefined4 FUN_08013cdc(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined4 in_lr;
  
  if (*(char *)(DAT_08013d20 + 0x29) != '\0') {
    *(undefined1 *)(DAT_08013d20 + 6) = 0;
    iVar3 = *DAT_08013d24;
    if (iVar3 != 0) {
      iVar2 = *DAT_08013d28;
      iVar1 = *DAT_08013d2c;
      do {
        if ((*(byte *)(iVar2 + 0x17) & 0xc0) == 0x40) {
          *(undefined4 *)(iVar1 + 0xc) = 0;
        }
        iVar3 = iVar3 + -1;
        iVar2 = iVar2 + 0x1c;
        iVar1 = iVar1 + 0x10;
      } while (iVar3 != 0);
    }
  }
  return in_lr;
}


// Function: FUN_08013d30

void FUN_08013d30(void)

{
  if (*(char *)(DAT_08013d40 + 0x29) != '\0') {
    *(undefined1 *)(DAT_08013d40 + 6) = 1;
  }
  return;
}


// Function: FUN_08013d44

undefined1 FUN_08013d44(void)

{
  return *(undefined1 *)(DAT_08013d4c + 6);
}


// Function: FUN_08013d50

undefined1 FUN_08013d50(void)

{
  return *(undefined1 *)(DAT_08013d58 + 6);
}


// Function: FUN_08013d5c

void FUN_08013d5c(uint param_1)

{
  if (0x400 < param_1) {
    param_1 = 0x400;
  }
  *(short *)(DAT_08013d6c + 0x34) = (short)param_1;
  return;
}


// Function: FUN_08013d70

void FUN_08013d70(uint param_1)

{
  if (0x400 < param_1) {
    param_1 = 0x400;
  }
  *(short *)(DAT_08013d80 + 0x34) = (short)param_1;
  return;
}


// Function: FUN_08013d84

undefined4 FUN_08013d84(void)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 in_lr;
  
  *DAT_08013da8 = 0;
  iVar1 = DAT_08013db4;
  uVar2 = *DAT_08013dac;
  uVar3 = *DAT_08013db0;
  *(undefined1 *)(DAT_08013db4 + 6) = 0;
  *(undefined1 *)(iVar1 + 0x29) = 0;
  FUN_080138ac(uVar2,uVar3);
  return in_lr;
}


// Function: FUN_08013db8

undefined4 FUN_08013db8(void)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 in_lr;
  
  *DAT_08013dd8 = 1;
  uVar2 = DAT_08013de0;
  iVar1 = DAT_08013ddc;
  *(undefined1 *)(DAT_08013ddc + 0x29) = 0;
  *(undefined1 *)(iVar1 + 6) = 0;
  FUN_080138ac(uVar2,4);
  return in_lr;
}


// Function: FUN_08013de4

undefined1 FUN_08013de4(void)

{
  return *(undefined1 *)(DAT_08013dec + 2);
}


// Function: FUN_08013df0

undefined4 FUN_08013df0(uint param_1)

{
  int iVar1;
  ushort uVar2;
  uint uVar3;
  undefined4 in_lr;
  
  if (param_1 < 0x200) {
    param_1 = 0x200;
  }
  if (0x800 < param_1) {
    param_1 = 0x800;
  }
  *DAT_08013e34 = param_1;
  iVar1 = DAT_08013e3c;
  *DAT_08013e38 = 0;
  uVar3 = (uint)*(byte *)(iVar1 + 7);
  if (uVar3 != 0) {
    uVar2 = thunk_FUN_080168e8(*DAT_08013e40,uVar3 * param_1 >> 10);
    *(ushort *)(iVar1 + 0x2a) = uVar2 & 0xfffe;
  }
  return in_lr;
}


// Function: FUN_08013e44

undefined4 FUN_08013e44(int param_1,undefined1 param_2,int param_3)

{
  byte bVar1;
  byte bVar2;
  char cVar3;
  undefined1 uVar4;
  char *pcVar5;
  ushort uVar6;
  undefined1 *puVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  undefined4 in_lr;
  
  pcVar5 = DAT_08013f28;
  *DAT_08013f28 = (char)param_3;
  iVar10 = param_1 + 8;
  if (param_3 == 0) {
    iVar12 = *DAT_08013f30;
    iVar11 = *DAT_08013f2c;
    iVar13 = DAT_08013f34;
  }
  else {
    iVar12 = 4;
    iVar11 = DAT_08013f40;
    iVar13 = DAT_08013f44;
  }
  *(undefined1 *)(iVar13 + 0x2e) = param_2;
  *(int *)(iVar13 + 0x14) = iVar10;
  FUN_080138ac(iVar11,iVar12);
  bVar1 = *(byte *)(param_1 + 9);
  bVar2 = *(byte *)(param_1 + 10);
  *(int *)(iVar13 + 8) = param_1 + 0x11c;
  *(uint *)(iVar13 + 0x10) = iVar10 + ((uint)bVar1 + (uint)bVar2 + 0x45) * 4;
  *(uint *)(iVar13 + 0xc) = iVar10 + (bVar1 + 0x45) * 4;
  FUN_080139f8(iVar13,0);
  bVar1 = *(byte *)(param_1 + 0xf);
  cVar3 = *pcVar5;
  *(byte *)(iVar13 + 7) = bVar1;
  if (cVar3 == '\0') {
    uVar6 = thunk_FUN_080168e8(*DAT_08013f3c,(uint)bVar1 * *DAT_08013f38 >> 10);
    uVar6 = uVar6 & 0xfffe;
  }
  else {
    uVar6 = thunk_FUN_080168e8((uint)bVar1 << 0xf,0x95);
  }
  *(ushort *)(iVar13 + 0x2a) = uVar6;
  *(undefined1 *)(iVar13 + 4) = *(undefined1 *)(param_1 + 0xd);
  bVar1 = *(byte *)(param_1 + 0xc);
  *(byte *)(iVar13 + 0x18) = bVar1;
  *(byte *)(iVar13 + 0x19) = bVar1 >> 1 & 1;
  *(undefined1 *)(iVar13 + 5) = *(undefined1 *)(param_1 + 0xe);
  *(undefined1 *)(iVar13 + 6) = 1;
  *(undefined1 *)(iVar13 + 0x29) = 1;
  *(undefined2 *)(iVar13 + 0x1a) = 0xff;
  if (iVar12 != 0) {
    puVar9 = (undefined1 *)(param_1 + 0x14);
    puVar8 = (undefined1 *)(iVar11 + 0xf);
    puVar7 = puVar9 + iVar12;
    do {
      uVar4 = *puVar9;
      puVar9 = puVar9 + 1;
      *puVar8 = uVar4;
      puVar8 = puVar8 + 0x28;
    } while (puVar9 != puVar7);
    puVar7 = (undefined1 *)(param_1 + 0x34);
    puVar8 = (undefined1 *)(iVar11 + 2);
    puVar9 = puVar7 + iVar12;
    do {
      uVar4 = *puVar7;
      puVar7 = puVar7 + 1;
      *puVar8 = uVar4;
      puVar8 = puVar8 + 0x28;
    } while (puVar7 != puVar9);
  }
  return in_lr;
}


// Function: FUN_08013f48

undefined4 FUN_08013f48(uint param_1,undefined4 param_2)

{
  uint uVar1;
  ushort *puVar2;
  undefined4 in_lr;
  
  uVar1 = FUN_08015218();
  if (param_1 < uVar1) {
    puVar2 = (ushort *)*DAT_08013f74;
    FUN_08013e44((int)puVar2 + *(int *)(puVar2 + (param_1 + *puVar2 + 3) * 2),param_2,1);
  }
  return in_lr;
}


// Function: FUN_08013f78

undefined4 FUN_08013f78(uint param_1,undefined4 param_2)

{
  uint uVar1;
  ushort *puVar2;
  undefined4 in_lr;
  
  uVar1 = FUN_08015218();
  if (param_1 < uVar1) {
    puVar2 = (ushort *)*DAT_08013fa4;
    FUN_08013e44((int)puVar2 + *(int *)(puVar2 + (param_1 + *puVar2 + 3) * 2),param_2,0);
  }
  return in_lr;
}


// Function: FUN_08013fa8

void FUN_08013fa8(uint param_1)

{
  if (param_1 < 0x200) {
    param_1 = 0x200;
  }
  if (0x800 < param_1) {
    param_1 = 0x800;
  }
  *DAT_08013fc4 = param_1;
  return;
}


// Function: FUN_08013fc8

undefined8 FUN_08013fc8(char *param_1,undefined4 param_2,int param_3,int param_4)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  char cVar6;
  undefined4 in_lr;
  undefined4 local_24;
  undefined4 uStack_20;
  undefined2 local_1c;
  
  cVar6 = *param_1;
  uVar3 = (uint)*(byte *)(param_3 + 3);
  if ((int)((uint)*(byte *)(*(int *)(param_1 + 0x14) + 4) << 0x1c) < 0) {
    if (uVar3 == 0) goto LAB_08013fe8;
    if (uVar3 < 0x51) {
      if (cVar6 == '\0') {
        *(byte *)(param_3 + 0xe) = *(byte *)(param_3 + 3) - 0x10;
      }
      goto LAB_08013fe8;
    }
    if ((int)(uVar3 << 0x18) < 0) {
      if (0x9f < uVar3) {
        if (uVar3 < 0xc0) {
          if (cVar6 != '\0') {
            if (uVar3 < 0xb0) {
              iVar5 = (uVar3 + 0x60) * 0x4000000;
              if (iVar5 != 0) {
                *(char *)(param_3 + 0xc) = (char)((uint)iVar5 >> 0x18);
              }
            }
            else {
              iVar5 = (uVar3 + 0x50) * 0x8000000;
              if (iVar5 != 0) {
                *(char *)(param_3 + 0xb) = (char)((uint)iVar5 >> 0x18);
              }
            }
            param_4 = FUN_08013aac(param_4,param_3,param_1);
          }
          goto LAB_08013fe8;
        }
        if (uVar3 < 0xd0) {
          if (cVar6 != '\0') goto LAB_08013fe8;
          iVar5 = (uVar3 - 0xc0) * 0x10;
          if (iVar5 != 0xf0) goto LAB_08014128;
        }
        else {
          if (0xef < uVar3) {
            if (cVar6 != '\0') {
              if (uVar3 * 0x10000000 != 0) {
                *(char *)(param_3 + 0x25) = (char)(uVar3 * 0x10000000 >> 0x18);
              }
              param_4 = FUN_08013bbc(*(undefined1 *)(param_3 + 0x25),param_4,param_2,param_3,param_1
                                    );
            }
            goto LAB_08013fe8;
          }
          if (cVar6 == '\0') goto LAB_08013fe8;
          bVar1 = *(byte *)(param_3 + 0x1e);
          if (uVar3 < 0xe0) {
            uVar2 = uVar3 + 0x30 & 0xff;
            if ((uVar3 + 0x30 & 0xff) == 0) {
              uVar2 = (uint)(bVar1 >> 4);
            }
            else {
              *(byte *)(param_3 + 0x1e) = (byte)(uVar2 << 4) | bVar1 & 0xf;
            }
            iVar5 = (uint)*(byte *)(param_3 + 2) + uVar2 * -4;
            *(byte *)(param_3 + 2) = (byte)iVar5 & (char)~(byte)((uint)iVar5 >> 0x18) >> 7;
            goto LAB_08013fe8;
          }
          uVar3 = uVar3 + 0x20;
          uVar2 = bVar1 & 0xf;
          if ((uVar3 & 0xff) != 0) {
            *(byte *)(param_3 + 0x1e) = (byte)(bVar1 & 0xf) | (byte)uVar3;
            uVar2 = uVar3 & 0xff;
          }
          uVar3 = uVar2 * 4 + (uint)*(byte *)(param_3 + 2);
          if (uVar3 < 0x100) {
            *(char *)(param_3 + 2) = (char)uVar3;
            goto LAB_08013fe8;
          }
        }
        goto LAB_0801416e;
      }
      if (cVar6 != '\0') goto LAB_08013fe8;
      uVar2 = (uint)*(byte *)(param_3 + 0xe);
      bVar1 = *(byte *)(param_3 + 0x24);
      if (uVar3 < 0x90) {
        uVar4 = uVar3 ^ 0x80;
        if (uVar3 == 0x80) {
          uVar4 = bVar1 & 0xf;
        }
        else {
          *(byte *)(param_3 + 0x24) = bVar1 & 0xf0 | (byte)uVar4;
        }
        *(byte *)(param_3 + 0xe) = (byte)(uVar2 - uVar4) & (char)~(byte)(uVar2 - uVar4 >> 0x18) >> 7
        ;
        goto LAB_08013fe8;
      }
      uVar4 = uVar3 + 0x70 & 0xff;
      if ((uVar3 + 0x70 & 0xff) == 0) {
        uVar4 = (uint)(bVar1 >> 4);
      }
      else {
        *(byte *)(param_3 + 0x24) = (byte)(uVar4 << 4) | bVar1 & 0xf;
      }
    }
    else {
      if (cVar6 == '\0') goto LAB_08013fe8;
      uVar2 = (uint)*(byte *)(param_3 + 0xe);
      bVar1 = *(byte *)(param_3 + 0x23);
      if (uVar3 < 0x70) {
        uVar3 = uVar3 - 0x60;
        uVar4 = uVar3 & 0xff;
        if ((uVar3 & 0xff) == 0) {
          uVar4 = bVar1 & 0xf;
        }
        else {
          *(byte *)(param_3 + 0x23) = bVar1 & 0xf0 | (byte)uVar3;
        }
        *(byte *)(param_3 + 0xe) = (byte)(uVar2 - uVar4) & (char)~(byte)(uVar2 - uVar4 >> 0x18) >> 7
        ;
        goto LAB_08013fe8;
      }
      uVar4 = uVar3 - 0x70 & 0xff;
      if ((uVar3 - 0x70 & 0xff) == 0) {
        uVar4 = (uint)(bVar1 >> 4);
      }
      else {
        *(byte *)(param_3 + 0x23) = (byte)(uVar4 << 4) | bVar1 & 0xf;
      }
    }
    uVar3 = uVar4 + uVar2;
    if (0x40 < uVar3) {
      *(undefined1 *)(param_3 + 0xe) = 0x40;
      goto LAB_08013fe8;
    }
  }
  else {
    if (0x40 < uVar3) {
      if (uVar3 < 0x55) {
        if (cVar6 != '\0') goto LAB_08013fe8;
        uVar2 = (uint)*(byte *)(param_3 + 0xe);
        if (0x4a < uVar3) {
          uVar3 = uVar3 - 0x4b;
joined_r0x0801417c:
          if ((uVar3 & 0xff) == 0) {
            uVar4 = (uint)*(byte *)(param_3 + 0x25);
          }
          else {
            uVar4 = uVar3 & 0xff;
            *(char *)(param_3 + 0x25) = (char)uVar3;
          }
          *(byte *)(param_3 + 0xe) =
               (byte)(uVar2 - uVar4) & (char)~(byte)(uVar2 - uVar4 >> 0x18) >> 7;
          goto LAB_08013fe8;
        }
        uVar3 = uVar3 - 0x41;
      }
      else {
        if (0x68 < uVar3) {
          if (uVar3 < 0x7d) {
            if (cVar6 != '\0') {
              if (uVar3 < 0x73) {
                uVar2 = (uVar3 - 0x69) * 0x4000000;
                uVar3 = uVar2 >> 0x18;
                if (uVar2 == 0) {
                  uVar3 = (uint)*(byte *)(param_3 + 0x19);
                }
                uVar2 = *(uint *)(param_3 + 0x10);
                *(char *)(param_3 + 0x19) = (char)uVar3;
                if ((int)((uint)(byte)param_1[0x18] << 0x1d) < 0) {
                  uVar3 = (uVar2 >> 5) * (uint)*(ushort *)(uVar3 * 2 + DAT_0801433c) >> 0xb;
                }
                else {
                  uVar3 = uVar3 * 0x10 + uVar2;
                  if (uVar3 >> 0x15 != 0) {
                    uVar3 = 0x200000;
                  }
                }
              }
              else {
                uVar2 = (uVar3 - 0x73) * 0x4000000;
                uVar3 = uVar2 >> 0x18;
                if (uVar2 == 0) {
                  uVar3 = (uint)*(byte *)(param_3 + 0x19);
                }
                uVar2 = *(uint *)(param_3 + 0x10);
                *(char *)(param_3 + 0x19) = (char)uVar3;
                uVar3 = FUN_080139bc(uVar2,uVar3,param_1[0x18]);
              }
              *(int *)(param_3 + 0x10) = param_4;
              param_4 = (uVar3 + param_4) - uVar2;
            }
            goto LAB_08013fe8;
          }
          if (0xc0 < uVar3) {
            if (uVar3 < 0xcb) {
              if (cVar6 != '\0') {
                local_24 = *DAT_08014338;
                uStack_20 = DAT_08014338[1];
                local_1c = *(undefined2 *)(DAT_08014338 + 2);
                cVar6 = *(char *)((int)&local_24 + (uVar3 + 0x3f & 0xff));
                if ((int)((uint)(byte)param_1[0x18] << 0x1f) < 0) {
                  if (cVar6 == '\0') {
                    cVar6 = *(char *)(param_3 + 0x19);
                  }
                  *(char *)(param_3 + 0x19) = cVar6;
                }
                else if (cVar6 == '\0') {
                  cVar6 = *(char *)(param_3 + 0x17);
                }
                *(char *)(param_3 + 0x17) = cVar6;
                param_4 = FUN_08013bbc(cVar6,param_4,param_2,param_3,param_1);
              }
            }
            else if ((cVar6 != '\0') && (uVar3 < 0xd5)) {
              uVar2 = uVar3 + 0x35 & 0xff;
              if ((uVar3 + 0x35 & 0xff) != 0) {
                uVar3 = uVar2 << 0x1a;
                uVar2 = uVar3 >> 0x18;
                *(char *)(param_3 + 0xc) = (char)(uVar3 >> 0x18);
              }
              param_4 = FUN_08013aac(uVar2,param_3,param_1);
            }
            goto LAB_08013fe8;
          }
          if (cVar6 != '\0') goto LAB_08013fe8;
          iVar5 = (uVar3 - 0x80) * 4;
          if (iVar5 < 0x100) {
LAB_08014128:
            *(char *)(param_3 + 2) = (char)iVar5;
            goto LAB_08013fe8;
          }
LAB_0801416e:
          *(undefined1 *)(param_3 + 2) = 0xff;
          goto LAB_08013fe8;
        }
        if (cVar6 == '\0') goto LAB_08013fe8;
        uVar2 = (uint)*(byte *)(param_3 + 0xe);
        if (0x5e < uVar3) {
          uVar3 = uVar3 - 0x5f;
          goto joined_r0x0801417c;
        }
        uVar3 = uVar3 - 0x55;
      }
      if ((uVar3 & 0xff) == 0) {
        uVar4 = (uint)*(byte *)(param_3 + 0x25);
      }
      else {
        uVar4 = uVar3 & 0xff;
        *(char *)(param_3 + 0x25) = (char)uVar3;
      }
      uVar4 = uVar4 + uVar2;
      if (0x40 < uVar4) {
        uVar4 = 0x40;
      }
      *(char *)(param_3 + 0xe) = (char)uVar4;
      goto LAB_08013fe8;
    }
    if (cVar6 != '\0') goto LAB_08013fe8;
  }
  *(char *)(param_3 + 0xe) = (char)uVar3;
LAB_08013fe8:
  return CONCAT44(in_lr,param_4);
}


// Function: FUN_08014340

undefined4 FUN_08014340(undefined4 param_1,int param_2)

{
  undefined4 in_lr;
  
  FUN_080139f8(DAT_08014360,param_1);
  if (param_2 != 0) {
    FUN_08013b3c(DAT_08014360,param_2);
  }
  return in_lr;
}


// Function: FUN_08014364

undefined8 FUN_08014364(byte *param_1,int param_2,int param_3,uint param_4)

{
  byte bVar1;
  char cVar2;
  undefined1 uVar3;
  byte bVar4;
  ushort uVar5;
  undefined2 uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  undefined4 *puVar11;
  undefined4 in_lr;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 uStack_40;
  undefined4 local_3c;
  undefined4 uStack_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined2 local_2c;
  
  uVar7 = (uint)*(byte *)(param_3 + 4);
  if (uVar7 == 0) goto switchD_080143d0_caseD_0;
  uVar8 = (uint)*(byte *)(param_3 + 5);
  bVar4 = param_1[0x18];
  local_4c = uVar7 - 1;
  if ((bVar4 & 8) == 0) {
    local_48 = *DAT_080146b4;
    uStack_44 = DAT_080146b4[1];
    uStack_40 = DAT_080146b4[2];
    local_3c = DAT_080146b4[3];
    uStack_38 = DAT_080146b4[4];
    uStack_34 = DAT_080146b4[5];
    local_30 = CONCAT22(local_30._2_2_,*(undefined2 *)(DAT_080146b4 + 6));
    cVar2 = *(char *)((int)&local_4c + uVar7 + 3);
  }
  else {
    local_48 = *DAT_080146bc;
    uStack_44 = DAT_080146bc[1];
    uStack_40 = DAT_080146bc[2];
    local_3c = DAT_080146bc[3];
    uStack_38 = DAT_080146bc[4];
    uStack_34 = DAT_080146bc[5];
    local_30 = DAT_080146bc[6];
    local_2c = *(undefined2 *)(DAT_080146bc + 7);
    cVar2 = *(char *)((int)&local_4c + uVar7 + 3);
  }
  if (cVar2 != -1) {
    iVar9 = param_3 + cVar2;
    if (uVar8 == 0) {
      bVar1 = *(byte *)(iVar9 + 0x17);
      uVar8 = (uint)bVar1;
      *(byte *)(param_3 + 5) = bVar1;
    }
    else {
      *(byte *)(iVar9 + 0x17) = *(byte *)(param_3 + 5);
    }
  }
  bVar1 = (byte)uVar8;
  switch(uVar7) {
  case 1:
    if ((*param_1 == 0) && (uVar8 != 0)) {
      param_1[5] = bVar1;
    }
    break;
  case 2:
    if (*param_1 == 0) {
      param_1[0x1a] = bVar1;
    }
    break;
  case 3:
    if ((*param_1 == 0) && (param_1[0x1b] = bVar1, param_1[0x1a] == 0xff)) {
      param_1[0x1a] = param_1[2] + 1;
    }
    break;
  case 5:
  case 6:
    bVar4 = *param_1;
    if (uVar8 >> 4 != 0xe) {
      if (uVar8 >> 4 == 0xf) {
        if (bVar4 != 0) break;
        uVar8 = uVar8 & 0xf;
      }
      else if (bVar4 == 0) break;
      if (uVar7 == 5) {
        uVar10 = *(uint *)(param_3 + 0x10);
        if (-1 < (int)((uint)param_1[0x18] << 0x1d)) {
          uVar7 = uVar8 * 0x10 + uVar10;
          goto joined_r0x0801496a;
        }
        uVar7 = (uVar10 >> 5) * (uint)*(ushort *)(uVar8 * 2 + DAT_08014a5c) >> 0xb;
      }
      else {
        uVar10 = *(uint *)(param_3 + 0x10);
        uVar7 = FUN_080139bc(uVar10,uVar8,param_1[0x18]);
      }
      goto LAB_08014456;
    }
    if (bVar4 != 0) break;
    uVar10 = *(uint *)(param_3 + 0x10);
    uVar8 = uVar8 & 0xf;
    if (uVar7 == 5) {
      if ((param_1[0x18] & 4) == 0) {
        uVar7 = uVar8 * 4 + uVar10;
joined_r0x0801496a:
        if (uVar7 >> 0x15 != 0) {
          uVar7 = 0x200000;
        }
      }
      else {
        uVar7 = (uVar10 >> 5) * (uint)*(ushort *)(uVar8 * 2 + DAT_08014a68) >> 0xb;
      }
    }
    else {
      if ((param_1[0x18] & 4) != 0) {
        uVar7 = ((uVar10 >> 5) * (uint)*(ushort *)(uVar8 * 2 + DAT_08014a58) >> 0xb) + uVar10;
        goto joined_r0x0801496a;
      }
      uVar7 = 0;
      if (uVar8 * 4 <= uVar10) {
        uVar7 = uVar10 + uVar8 * -4;
      }
    }
LAB_08014456:
    *(uint *)(param_3 + 0x10) = uVar7;
    param_4 = (uVar7 + param_4) - uVar10;
    break;
  case 7:
    if (*param_1 == 0) {
      if (-1 < (int)((uint)bVar4 << 0x1f)) {
        if (uVar8 == 0) {
          uVar8 = (uint)*(byte *)(param_3 + 0x17);
          *(byte *)(param_3 + 5) = *(byte *)(param_3 + 0x17);
        }
        *(char *)(param_3 + 0x17) = (char)uVar8;
        break;
      }
      if (uVar8 == 0) {
        uVar8 = (uint)*(byte *)(param_3 + 0x19);
        *(byte *)(param_3 + 5) = *(byte *)(param_3 + 0x19);
      }
      *(char *)(param_3 + 0x19) = (char)uVar8;
      *(char *)(param_3 + 0x17) = (char)uVar8;
    }
    else {
      uVar8 = (uint)*(byte *)(param_3 + 0x17);
    }
    param_4 = FUN_08013bbc(uVar8,param_4,param_2,param_3,param_1);
    break;
  case 8:
    if (*param_1 == 0) {
      if (uVar8 >> 4 != 0) {
        *(char *)(param_3 + 0xc) = (char)((uVar8 >> 4) << 2);
      }
      if ((uVar8 & 0xf) == 0) break;
LAB_080144a8:
      *(char *)(param_3 + 0xb) = (char)(((uVar8 & 0xf) << 2) << param_1[0x19]);
    }
    goto LAB_080144b0;
  case 10:
    if (*param_1 == 0) {
      *(undefined1 *)(param_3 + 6) = 0;
      if (param_2 == 0) break;
LAB_080144d0:
      *(undefined1 *)(param_3 + 6) = 1;
    }
    else {
      if (param_2 == 0) break;
      if (*(byte *)(param_3 + 6) < 2) {
        if (*(byte *)(param_3 + 6) != 1) goto LAB_080144d0;
        uVar3 = 2;
        uVar8 = uVar8 >> 4;
      }
      else {
        uVar3 = 0;
        uVar8 = uVar8 & 0xf;
      }
      *(undefined1 *)(param_3 + 6) = uVar3;
      if ((int)((uint)param_1[0x18] << 0x1d) < 0) {
        if (0xbf < uVar8 * 0x10) {
          param_4 = param_4 << 1;
        }
        param_4 = param_4 + ((param_4 >> 5) * (uint)*(ushort *)(uVar8 * 0x20 + DAT_08014a54) >> 0xb)
        ;
        if (param_4 >> 0x15 != 0) {
          param_4 = 0x200000;
        }
      }
      else {
        param_4 = (uint)*(ushort *)(uVar8 * 0x20 + DAT_08014a5c) * (param_4 >> 5) >> 0xb;
      }
    }
    break;
  case 0xb:
    param_4 = FUN_08013aac(param_4,param_3,param_1);
  case 4:
switchD_080143d0_caseD_4:
    uVar7 = (uint)*param_1;
LAB_080143e0:
    uVar3 = FUN_0801392c(*(undefined1 *)(param_3 + 0xe),uVar8,uVar7,0x40,param_1[0x18]);
    *(undefined1 *)(param_3 + 0xe) = uVar3;
    break;
  case 0xc:
    cVar2 = *(char *)(param_3 + 0x17);
    if (*param_1 != 0) {
LAB_080144f8:
      param_4 = FUN_08013bbc(cVar2,param_4,param_2,param_3,param_1);
      goto switchD_080143d0_caseD_4;
    }
    uVar7 = bVar4 & 1;
    if ((bVar4 & 1) != 0) {
      if (cVar2 == '\0') {
        cVar2 = *(char *)(param_3 + 0x19);
        *(char *)(param_3 + 5) = cVar2;
      }
      *(char *)(param_3 + 0x19) = cVar2;
      *(char *)(param_3 + 0x17) = cVar2;
      goto LAB_080144f8;
    }
    if (cVar2 == '\0') {
      *(char *)(param_3 + 5) = (char)uVar7;
    }
    goto LAB_080143e0;
  case 0xd:
    if ((*param_1 == 0) && (uVar8 < 0x41)) {
      *(byte *)(param_3 + 0xf) = bVar1;
    }
    break;
  case 0xe:
    uVar3 = FUN_0801392c(*(undefined1 *)(param_3 + 0xf),uVar8,*param_1,0x40,param_1[0x18]);
    *(undefined1 *)(param_3 + 0xf) = uVar3;
    break;
  case 0xf:
    if (*param_1 == 0) {
      *(byte *)(DAT_080146c0 + 9) = bVar1;
    }
    break;
  case 0x11:
    cVar2 = *(char *)(param_3 + 6);
    if (cVar2 == '\0') {
      *(byte *)(param_3 + 6) = (bVar1 & 0xf) + 1;
      break;
    }
    if (cVar2 != '\x02') {
      *(char *)(param_3 + 6) = cVar2 + -1;
      break;
    }
    *(byte *)(param_3 + 6) = (bVar1 & 0xf) + 1;
    uVar8 = uVar8 >> 4;
    bVar4 = *(byte *)(param_3 + 0xe);
    uVar7 = (uint)bVar4;
    if (uVar8 != 0) {
      if (uVar8 < 6) {
        iVar9 = uVar7 - (1 << (uVar8 - 1 & 0xff));
        bVar4 = (byte)iVar9 & (char)~(byte)((uint)iVar9 >> 0x18) >> 7;
      }
      else if (uVar8 == 6) {
        bVar4 = (byte)(uVar7 * 0xab >> 8);
      }
      else if (uVar8 == 7) {
        bVar4 = (byte)((int)uVar7 >> 1);
      }
      else if (uVar8 != 8) {
        if (uVar8 < 0xe) {
          iVar9 = (1 << (uVar8 - 9 & 0xff)) + uVar7;
          if (0x40 < iVar9) {
            iVar9 = 0x40;
          }
        }
        else {
          if (uVar8 != 0xe) {
            bVar4 = bVar4 << 1;
            if (0x20 < uVar7) {
              bVar4 = 0x40;
            }
            goto LAB_080148d4;
          }
          iVar9 = (int)(uVar7 * 0xc0) >> 7;
        }
        bVar4 = (byte)iVar9;
      }
    }
LAB_080148d4:
    *(byte *)(param_3 + 0xe) = bVar4;
    if (param_2 != 0) {
      *(byte *)(param_2 + 0x17) = *(byte *)(param_2 + 0x17) | 4;
    }
    break;
  case 0x12:
    bVar4 = param_1[0x18];
    uVar7 = (uint)*(byte *)(param_3 + 6);
    if (*param_1 != 0) {
      uVar10 = (uVar8 >> 4) * 4 + uVar7;
      uVar7 = uVar10 & 0xff;
      *(char *)(param_3 + 6) = (char)uVar10;
    }
    uVar7 = (uVar8 & 0xf) * (int)*(char *)(DAT_080146c4 + uVar7) >> 6;
    if ((int)((uint)bVar4 << 0x1c) < 0) {
      uVar7 = (int)uVar7 >> 1;
    }
    *(char *)(DAT_080146c0 + 10) = (char)uVar7;
    break;
  case 0x13:
    switch(uVar8 >> 4) {
    case 0:
      if (*param_1 != 0) break;
      uVar8 = *(byte *)(param_3 + 0xe) + uVar8;
      if (0x40 < uVar8) {
        *(undefined1 *)(param_3 + 0xe) = 0x40;
        break;
      }
      goto LAB_080146ee;
    case 1:
      if (*param_1 != 0) break;
      uVar8 = (uint)*(byte *)(param_3 + 0xe) - (uVar8 & 0xf);
      uVar8 = uVar8 & (int)~uVar8 >> 0x1f;
LAB_080146ee:
      *(char *)(param_3 + 0xe) = (char)uVar8;
      break;
    case 2:
      if (*param_1 == 0) {
        *(byte *)(param_3 + 6) = bVar1 & 0xf;
      }
      else if (*(char *)(param_3 + 6) == '\x01') {
        *(byte *)(param_3 + 6) = bVar1 & 0xf;
        if (param_2 != 0) {
          *(byte *)(param_2 + 0x17) = *(byte *)(param_2 + 0x17) | 4;
        }
      }
      else {
        *(char *)(param_3 + 6) = *(char *)(param_3 + 6) + -1;
      }
      break;
    case 6:
      if (*param_1 == 0) {
        param_1[0x1c] = bVar1 & 0xf;
      }
      break;
    case 7:
      if ((*param_1 == 0) && (uVar8 = uVar8 & 0xf, 2 < uVar8)) {
        if (uVar8 < 7) {
          *(ushort *)(param_3 + 0x14) =
               ((short)uVar8 + -3) * 0x40 | *(ushort *)(param_3 + 0x14) & 0xff3f;
        }
        else if ((param_2 != 0) && (uVar8 < 9)) {
          if (uVar8 == 7) {
            *(byte *)(param_2 + 0x17) = *(byte *)(param_2 + 0x17) & 0xdf;
          }
          else {
            *(byte *)(param_2 + 0x17) = *(byte *)(param_2 + 0x17) | 0x20;
          }
        }
      }
      break;
    case 8:
      *(char *)(param_3 + 2) = (char)(uVar8 << 4);
      break;
    case 0xb:
      if (*param_1 == 0) {
        if ((uVar8 & 0xf) == 0) {
          param_1[0x1e] = param_1[1];
          *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(DAT_08014a48 + 4);
        }
        else {
          bVar4 = param_1[0x1f];
          if (bVar4 == 0) {
            param_1[0x1f] = bVar1 & 0xf;
            param_1[0x28] = 1;
          }
          else {
            param_1[0x1f] = bVar4 - 1;
            if (bVar4 != 1) {
              param_1[0x28] = 1;
            }
          }
        }
      }
      break;
    case 0xc:
      if ((uVar8 & 0xf) == (uint)*param_1) {
        *(undefined1 *)(param_3 + 0xe) = 0;
      }
      break;
    case 0xd:
      if ((uint)*param_1 < (uVar8 & 0xf)) {
        *(char *)(DAT_08014a48 + 0xb) = (char)(uVar8 & 0xf);
      }
      break;
    case 0xe:
      if ((*param_1 == 0) && (param_1[0x1d] == 0)) {
        param_1[0x1d] = (bVar1 & 0xf) + 1;
      }
      break;
    case 0xf:
      if ((*param_1 == 0) && (*DAT_08014a4c != 0)) {
        FUN_08014ab2(0x2a,(uint)*DAT_08014a50 << 4 | uVar8 & 0xf);
      }
    }
    break;
  case 0x14:
    bVar4 = *param_1;
    if (uVar8 < 0x10) {
      if (bVar4 == 0) break;
      uVar8 = param_1[7] - uVar8;
      if ((int)uVar8 < 0x20) {
        uVar8 = 0x20;
      }
      bVar4 = *DAT_080146cc;
      param_1[7] = (byte)uVar8;
      puVar11 = DAT_080146d4;
joined_r0x08014632:
      DAT_080146d4 = puVar11;
      if (bVar4 != 0) {
        uVar6 = thunk_FUN_080168e8(uVar8 << 0xf,0x95);
        *(undefined2 *)(param_1 + 0x2a) = uVar6;
        break;
      }
      uVar8 = uVar8 * *DAT_080146d0;
    }
    else {
      if (uVar8 < 0x20) {
        if (bVar4 == 0) break;
        uVar8 = (uint)param_1[7] + (uVar8 & 0xf);
        if (uVar8 < 0x100) {
          bVar4 = (byte)uVar8;
        }
        else {
          bVar4 = 0xff;
          uVar8 = 0xff;
        }
        param_1[7] = bVar4;
        bVar4 = *DAT_08014a50;
        puVar11 = DAT_080146d4;
        goto joined_r0x08014632;
      }
      if (bVar4 != 0) break;
      bVar4 = *DAT_08014a50;
      param_1[7] = bVar1;
      if (bVar4 != 0) {
        uVar6 = thunk_FUN_080168e8(uVar8 << 0xf,0x95);
        *(undefined2 *)(param_1 + 0x2a) = uVar6;
        break;
      }
      uVar8 = *DAT_08014a60 * uVar8;
      puVar11 = DAT_08014a64;
    }
    uVar5 = thunk_FUN_080168e8(*puVar11,uVar8 >> 10);
    *(ushort *)(param_1 + 0x2a) = uVar5 & 0xfffe;
    break;
  case 0x15:
    if (*param_1 == 0) {
      if (uVar8 >> 4 != 0) {
        *(char *)(param_3 + 0xc) = (char)((uVar8 >> 4) << 2);
      }
      if ((uVar8 & 0xf) != 0) goto LAB_080144a8;
    }
LAB_080144b0:
    param_4 = FUN_08013aac(param_4,param_3,param_1);
    break;
  case 0x16:
    if (*param_1 == 0) {
      uVar7 = (uint)((bVar4 & 0x28) == 0) * 0x40 + 0x40;
      if (uVar8 < uVar7) {
        uVar7 = uVar8;
      }
      param_1[4] = (byte)uVar7;
    }
    break;
  case 0x17:
    bVar4 = FUN_0801392c(param_1[4],uVar8,*param_1,((bVar4 & 8) == 0) * '@' + '@',param_1[0x18]);
    param_1[4] = bVar4;
    break;
  case 0x18:
    if (*param_1 == 0) {
      *(byte *)(param_3 + 2) = bVar1;
    }
    break;
  case 0x1b:
    if (*param_1 == 0) {
      *(byte *)(param_3 + 0xe) = bVar1;
    }
    break;
  case 0x1c:
    if ((*param_1 == uVar8) && (param_2 != 0)) {
      *(byte *)(param_2 + 0x17) = *(byte *)(param_2 + 0x17) & 0xfe;
    }
    break;
  case 0x1e:
    if (*param_1 != 0) {
      if (*(char *)(param_3 + 6) == '\0') {
        *(undefined1 *)(param_3 + 6) = 0xff;
        if ((int)((uint)*(ushort *)(param_3 + 0x14) << 0x15) < 0) break;
      }
      else {
        uVar7 = *(ushort *)(param_3 + 0x14) ^ 0x600;
        *(short *)(param_3 + 0x14) = (short)uVar7;
        if ((int)(uVar7 << 0x15) < 0) {
          *(char *)(param_3 + 6) = (char)(uVar8 >> 4) + '\x01';
          break;
        }
        *(byte *)(param_3 + 6) = (bVar1 & 0xf) + 1;
      }
      *(undefined1 *)(DAT_080146c0 + 10) = 0xc0;
    }
  }
switchD_080143d0_caseD_0:
  return CONCAT44(in_lr,param_4);
}


// Function: FUN_08014ab2

void FUN_08014ab2(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08014ab2. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08014ab4

undefined8 FUN_08014ab4(int param_1,int param_2,uint param_3,int *param_4)

{
  byte bVar1;
  undefined2 uVar2;
  int iVar3;
  byte *pbVar4;
  undefined1 uVar5;
  byte *pbVar6;
  byte bVar7;
  uint uVar8;
  int *piVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  undefined4 in_lr;
  int local_40;
  int local_3c;
  int local_34;
  uint local_2c [2];
  
  uVar8 = (uint)*(byte *)(param_2 + 0x12);
  bVar7 = *(byte *)(param_2 + 0x17);
  uVar12 = (uint)bVar7;
  if (uVar8 == 0) {
    param_4 = (int *)(*DAT_08014dfc + (int)param_4 * 0x10);
    uVar10 = (uint)*(byte *)(param_2 + 0x15);
    if ((bVar7 & 4) == 0) {
      if (uVar10 == 0) goto LAB_08014d64;
      local_3c = *(int *)(param_1 + 0x14);
      local_40 = local_3c + *(int *)((uVar10 + DAT_08014e00) * 4 + *(int *)(param_1 + 0xc));
      uVar12 = (uint)*(byte *)(param_1 + 0x18);
      if ((*(byte *)(param_1 + 0x18) & 4) != 0) goto LAB_08014ba2;
      if (param_3 != 0) goto LAB_08014b42;
LAB_08014b7a:
      uVar12 = (uint)*(byte *)(param_2 + 0x17);
      *(undefined1 *)(param_2 + 0x10) = 0;
    }
    else {
      uVar12 = uVar12 & 0xfffffffb;
      *(char *)(param_2 + 0x17) = (char)uVar12;
      if (uVar10 != 0) {
        iVar13 = uVar10 + DAT_08014e00;
        goto LAB_08014af8;
      }
LAB_08014d64:
      *(undefined1 *)(param_2 + 0x10) = 0;
    }
LAB_08014d68:
    uVar5 = 0;
    if ((uVar12 & 0x11) == 0x10) {
      *param_4 = -0x80000000;
      if (*(char *)(param_2 + 0x11) == '\x03') {
        *(undefined1 *)((uint)*(byte *)(param_2 + 0x16) * 0x28 + *DAT_08014e24) = 0xff;
      }
      *(undefined1 *)(param_2 + 0x11) = 0;
      goto LAB_08014c3e;
    }
  }
  else {
    local_34 = uVar8 + DAT_08014e00;
    iVar13 = *(int *)(param_1 + 0x14) + *(int *)(*(int *)(param_1 + 8) + local_34 * 4);
    uVar10 = (uint)*(byte *)(iVar13 + 5);
    pbVar6 = (byte *)(iVar13 + 0xc);
    pbVar4 = pbVar6;
    if (((*(byte *)(iVar13 + 5) & 1) == 0) ||
       (pbVar4 = pbVar6 + *(byte *)(iVar13 + 0xc), -1 < (int)(uVar12 << 0x1a))) {
      if (((bVar7 & 1) == 0) &&
         (*(byte *)(param_2 + 0x17) = bVar7 | 0x12,
         (int)((uint)*(byte *)(param_1 + 0x18) << 0x1c) < 0)) {
        *(ushort *)(param_2 + 4) = bVar7 & 1;
      }
    }
    else {
      iVar3 = FUN_08014f7c(param_2 + 6,param_2 + 0x18,pbVar6,param_2,local_2c);
      if ((iVar3 == 2) && ((bVar7 & 1) == 0)) {
        *(byte *)(param_2 + 0x17) = bVar7 | 2;
      }
      *(char *)(DAT_08014f74 + 8) = (char)(*(byte *)(DAT_08014f74 + 8) * local_2c[0] >> 0xc);
      uVar10 = (uint)*(byte *)(iVar13 + 5);
    }
    pbVar6 = pbVar4;
    if ((int)(uVar10 << 0x1e) < 0) {
      pbVar6 = pbVar4 + *pbVar4;
      FUN_08014f7e(param_2 + 8,param_2 + 0x19,pbVar4,param_2,local_2c);
      *(short *)(DAT_08014e0c + 0xc) =
           (short)(local_2c[0] >> 4) + *(short *)(DAT_08014e0c + 0xc) + -0x80;
      uVar10 = (uint)*(byte *)(iVar13 + 5);
    }
    if (((uVar10 & 4) != 0) && (pbVar6[6] == 0)) {
      FUN_08014f7e(param_2 + 10,param_2 + 0x1a,pbVar6,param_2,local_2c);
      uVar12 = (local_2c[0] >> 3) + DAT_08014f68;
      if ((int)uVar12 < 0) {
        if ((*(byte *)(param_1 + 0x18) & 4) == 0) {
          if ((int)uVar12 < -0xbf) {
            param_3 = param_3 << 1;
          }
          iVar13 = uVar12 * -2;
          iVar3 = DAT_08014f6c;
          goto LAB_08014e60;
        }
        param_3 = (param_3 >> 5) * (uint)*(ushort *)(uVar12 * -2 + DAT_08014f78) >> 0xb;
      }
      else if ((*(byte *)(param_1 + 0x18) & 4) == 0) {
        param_3 = (param_3 >> 5) * (uint)*(ushort *)(uVar12 * 2 + DAT_08014f78) >> 0xb;
      }
      else {
        if (0xbf < uVar12) {
          param_3 = param_3 << 1;
        }
        iVar13 = DAT_08014f6c;
        iVar3 = uVar12 * 2;
LAB_08014e60:
        param_3 = param_3 + ((param_3 >> 5) * (uint)*(ushort *)(iVar3 + iVar13) >> 0xb);
        if (param_3 >> 0x15 != 0) {
          param_3 = 0x200000;
        }
      }
    }
    bVar7 = *(byte *)(param_2 + 0x17);
    uVar12 = (uint)bVar7;
    if ((int)(uVar12 << 0x1e) < 0) {
      iVar13 = (uint)*(ushort *)(param_2 + 4) -
               (uint)*(byte *)(*(int *)(param_1 + 0x14) +
                               *(int *)(*(int *)(param_1 + 8) + local_34 * 4) + 1);
      *(ushort *)(param_2 + 4) = (ushort)iVar13 & (short)~(ushort)((uint)iVar13 >> 0x10) >> 0xf;
    }
    if (*(byte *)(param_2 + 0x15) == 0) goto LAB_08014d64;
    iVar13 = (uint)*(byte *)(param_2 + 0x15) + DAT_08014e00;
    local_3c = *(int *)(param_1 + 0x14);
    local_40 = local_3c + *(int *)(iVar13 * 4 + *(int *)(param_1 + 0xc));
    if (*(ushort *)(local_40 + 8) != 0) {
      uVar10 = (uint)*(ushort *)(param_2 + 0xc) + (uint)*(ushort *)(local_40 + 8);
      uVar2 = 0x8000;
      uVar12 = 0x8000;
      if (uVar10 < 0x8001) {
        uVar2 = (undefined2)uVar10;
        uVar12 = uVar10;
      }
      *(undefined2 *)(param_2 + 0xc) = uVar2;
      bVar1 = *(byte *)(local_40 + 5);
      uVar10 = (uint)*(byte *)(local_40 + 6) + (uint)*(ushort *)(param_2 + 0xe) & 0xff;
      *(short *)(param_2 + 0xe) = (short)uVar10;
      iVar3 = bVar1 * uVar12 * (int)*(char *)(DAT_08014e1c + uVar10);
      iVar11 = iVar3 >> 0x17;
      if (iVar3 < 0) {
        if ((*(byte *)(param_1 + 0x18) & 4) == 0) {
          uVar12 = iVar11 * -0x10;
joined_r0x08014ef6:
          param_3 = param_3 + uVar12;
          if (param_3 >> 0x15 != 0) {
            param_3 = 0x200000;
          }
        }
        else {
          param_3 = (param_3 >> 5) * (uint)*(ushort *)(iVar11 * -2 + DAT_08014f78) >> 0xb;
        }
      }
      else {
        if ((*(byte *)(param_1 + 0x18) & 4) != 0) {
          uVar12 = (param_3 >> 5) * (uint)*(ushort *)(iVar11 * 2 + DAT_08014f6c) >> 0xb;
          goto joined_r0x08014ef6;
        }
        if (param_3 < (uint)(iVar11 * 0x10)) {
          param_3 = 0;
        }
        else {
          param_3 = param_3 + iVar11 * -0x10;
        }
      }
    }
    param_4 = (int *)(*DAT_08014dfc + (int)param_4 * 0x10);
    if ((bVar7 & 4) == 0) {
      uVar12 = (uint)*(byte *)(param_1 + 0x18);
      if ((*(byte *)(param_1 + 0x18) & 4) != 0) {
LAB_08014ba2:
        uVar10 = (uint)*(ushort *)(local_40 + 2) * 4 * (param_3 >> 8) >> 8;
        if (*DAT_08014e14 == '\0') {
          uVar10 = *DAT_08014e18 * uVar10 >> 10;
        }
        param_4[3] = uVar10 * 0x4280 >> 0x10;
        uVar10 = param_3;
        goto joined_r0x08014bd6;
      }
      if (param_3 != 0) {
LAB_08014b42:
        uVar10 = thunk_FUN_080168e8(DAT_08014e10,param_3);
        if (*DAT_08014e14 == '\0') {
          uVar10 = *DAT_08014e18 * uVar10 >> 10;
        }
        param_4[3] = uVar10 * 0x4280 >> 0x10;
        uVar10 = param_3;
        goto joined_r0x08014bd6;
      }
    }
    else {
      *(byte *)(param_2 + 0x17) = bVar7 & 0xfb;
LAB_08014af8:
      local_3c = *(int *)(param_1 + 0x14);
      piVar9 = (int *)(*(int *)(param_1 + 0xc) + iVar13 * 4);
      iVar13 = local_3c + *piVar9;
      uVar12 = (uint)*(ushort *)(iVar13 + 10);
      iVar13 = iVar13 + 0x18;
      if (uVar12 != DAT_08014e04) {
        iVar13 = *DAT_08014e08 + *(int *)(*DAT_08014e08 + uVar12 * 4 + 0xc) + 0x14;
      }
      *param_4 = iVar13;
      param_4[1] = (uint)*(byte *)(DAT_08014e0c + 9) << 0x14;
      local_40 = local_3c + *piVar9;
      uVar12 = (uint)*(byte *)(param_1 + 0x18);
      if ((int)(uVar12 << 0x1d) < 0) goto LAB_08014ba2;
      uVar10 = 0;
      if (param_3 != 0) goto LAB_08014b42;
joined_r0x08014bd6:
      param_3 = uVar10;
      local_34 = uVar8 + DAT_08014e00;
      if (uVar8 == 0) goto LAB_08014b7a;
    }
    uVar8 = (uint)*(byte *)(param_1 + 4);
    if ((int)(uVar12 << 0x1c) < 0) {
      uVar8 = (uVar8 << 0x19) >> 0x18;
    }
    uVar12 = (uint)*(ushort *)(param_1 + 0x34) *
             ((uVar8 * (uint)*(byte *)(local_3c + *(int *)(local_34 * 4 + *(int *)(param_1 + 8))) *
                       (uint)*(byte *)(local_40 + 7) * (uint)*(byte *)(DAT_08014e0c + 8) >> 10) *
              (uint)*(ushort *)(param_2 + 4) >> 10) >> 0x13;
    uVar8 = uVar12;
    if (0xff < uVar12) {
      uVar8 = 0xff;
    }
    uVar5 = (undefined1)uVar8;
    *(undefined1 *)(param_2 + 0x10) = uVar5;
    if (uVar12 == 0) {
      uVar12 = (uint)*(byte *)(param_2 + 0x17);
      goto LAB_08014d68;
    }
  }
  *(undefined1 *)(param_4 + 2) = uVar5;
  if (*param_4 < 0) {
    if (*(char *)(param_2 + 0x11) == '\x03') {
      *(undefined1 *)((uint)*(byte *)(param_2 + 0x16) * 0x28 + *DAT_08014f70) = 0xff;
    }
    *param_4 = -0x80000000;
    *(undefined1 *)(param_2 + 0x11) = 0;
  }
  else {
    iVar13 = (uint)*(byte *)(param_2 + 0x13) + (int)*(short *)(DAT_08014e0c + 0xc);
    if (iVar13 < 0x100) {
      bVar7 = (byte)iVar13 & (char)~(byte)((uint)iVar13 >> 0x18) >> 7;
    }
    else {
      bVar7 = 0xff;
    }
    *(byte *)((int)param_4 + 9) = bVar7;
  }
LAB_08014c3e:
  return CONCAT44(in_lr,param_3);
}


// Function: FUN_08014f7c

void FUN_08014f7c(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08014f7c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08014f7e

void FUN_08014f7e(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08014f7e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08014f80

undefined4 FUN_08014f80(void)

{
  int iVar1;
  uint uVar2;
  undefined4 in_lr;
  
  iVar1 = DAT_08014fc4;
  if (*(char *)(DAT_08014fc4 + 6) != '\0') {
    *DAT_08014fc8 = DAT_08014fcc;
    *DAT_08014fd0 = 4;
    *DAT_08014fd4 = 1;
    *DAT_08014fd8 = iVar1;
    uVar2 = (uint)*(ushort *)(iVar1 + 0x2a) * 2 + (uint)*(ushort *)(iVar1 + 0x2c);
    *(short *)(iVar1 + 0x2c) = (short)uVar2;
    uVar2 = uVar2 >> 0x10;
    if ((uVar2 != 0) && (FUN_08014fe0(), uVar2 != 1)) {
      FUN_08014fe0();
    }
  }
  return in_lr;
}


// Function: FUN_08014fe0

void FUN_08014fe0(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08014fe0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_080150a0

undefined8 FUN_080150a0(int param_1)

{
  ushort uVar1;
  uint *puVar2;
  undefined4 uVar3;
  uint uVar4;
  ushort *puVar5;
  uint uVar6;
  undefined4 in_lr;
  
  puVar5 = *(ushort **)(param_1 + 0x20);
  uVar1 = *puVar5;
  *DAT_08015124 = puVar5;
  *DAT_08015128 = (uint)uVar1;
  *DAT_0801512c = (uint)puVar5[1];
  *DAT_08015130 = *(undefined4 *)(param_1 + 0x10);
  *DAT_08015134 = *(undefined4 *)(param_1 + 0xc);
  puVar2 = DAT_0801513c;
  uVar6 = *(uint *)(param_1 + 4);
  *DAT_08015138 = uVar6;
  uVar4 = *(uint *)(param_1 + 8);
  *puVar2 = uVar4;
  if ((uVar6 < 0x21) && (uVar4 < 0x21)) {
    FUN_0801526c();
    *DAT_08015140 = (1 << (*puVar2 & 0xff)) + -1;
    FUN_08013d5c(0x400);
    FUN_08013d70(0x400);
    FUN_0801364c(0x400);
    FUN_08013df0(0x400);
    FUN_08013fa8(0x400);
    FUN_080134f4();
    uVar3 = 1;
    *DAT_08015144 = 1;
  }
  else {
    uVar3 = 0;
  }
  return CONCAT44(in_lr,uVar3);
}


// Function: FUN_08015148

undefined8 FUN_08015148(void)

{
  int *piVar1;
  undefined4 in_lr;
  
  *DAT_0801516c = 0;
  FUN_0801539c();
  piVar1 = DAT_08015170;
  if (*DAT_08015170 != 0) {
    FUN_08011c84();
    *piVar1 = 0;
  }
  return CONCAT44(in_lr,1);
}


// Function: FUN_08015218

undefined4 FUN_08015218(void)

{
  return *DAT_08015220;
}


// Function: FUN_08015224

undefined4 FUN_08015224(void)

{
  return *DAT_0801522c;
}


// Function: FUN_08015230

void FUN_08015230(int param_1,undefined1 param_2)

{
  *(undefined1 *)(*DAT_0801523c + param_1 * 0x10 + 9) = param_2;
  return;
}


// Function: FUN_08015240

void FUN_08015240(int param_1,int param_2)

{
  int iVar1;
  
  iVar1 = *DAT_08015254 + param_1 * 0x10;
  *(uint *)(iVar1 + 0xc) = (uint)(param_2 * *(int *)(iVar1 + 0xc)) >> 10;
  return;
}


// Function: FUN_08015258

void FUN_08015258(int param_1)

{
  *(undefined4 *)(param_1 * 0x10 + *DAT_08015268) = 0x80000000;
  return;
}


// Function: FUN_0801526c

undefined4 FUN_0801526c(byte *param_1)

{
  byte bVar1;
  ushort uVar2;
  ushort uVar3;
  int *piVar4;
  int *piVar5;
  int iVar6;
  uint *puVar7;
  undefined2 *puVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  undefined4 *puVar13;
  undefined4 *puVar14;
  int iVar15;
  undefined4 in_lr;
  
  piVar5 = DAT_08015338;
  piVar4 = DAT_08015334;
  iVar10 = *(int *)(param_1 + 8);
  iVar11 = *(int *)(param_1 + 0x14);
  *DAT_08015334 = iVar11;
  *piVar5 = iVar11 + iVar10 * 0x10;
  iVar15 = *(int *)(param_1 + 0x1c);
  *DAT_0801533c = *(undefined4 *)(param_1 + 0x18);
  bVar1 = *param_1;
  *DAT_08015340 = iVar15;
  iVar11 = DAT_08015348;
  *DAT_08015344 = iVar15;
  iVar6 = DAT_08015350;
  iVar12 = (uint)bVar1 * 2;
  *DAT_0801534c = (uint)*(ushort *)(iVar12 + iVar11);
  puVar13 = DAT_08015360;
  iVar11 = DAT_0801535c;
  puVar7 = DAT_08015358;
  uVar2 = *(ushort *)(iVar12 + iVar6);
  uVar3 = *(ushort *)(iVar12 + DAT_08015354);
  *DAT_08015358 = (uint)uVar2;
  *puVar13 = *(undefined4 *)((uint)bVar1 * 4 + iVar11);
  thunk_FUN_080168dc(iVar15,0,(uint)uVar2 << 2);
  *DAT_08015364 = 0;
  if (iVar10 != 0) {
    puVar13 = (undefined4 *)*piVar4;
    puVar14 = puVar13 + iVar10 * 4;
    do {
      *puVar13 = 0x80000000;
      puVar13 = puVar13 + 4;
    } while (puVar13 != puVar14);
  }
  *DAT_08015368 = 1;
  puVar8 = DAT_08015374;
  puVar14 = DAT_08015370;
  puVar13 = DAT_0801536c;
  *DAT_0801536c = 0;
  *puVar14 = 0;
  *puVar8 = 0;
  *puVar8 = (short)DAT_08015378;
  uVar9 = *puVar7;
  *DAT_0801537c = iVar15;
  *DAT_08015380 = uVar9 * 2 + iVar15;
  *DAT_08015384 = puVar13;
  *DAT_08015388 = puVar14;
  *DAT_0801538c = 0xb6000000;
  *DAT_08015390 = 0xb6000000;
  *DAT_08015394 = 0x80;
  *DAT_08015398 = uVar3 | 0x800000;
  return in_lr;
}


// Function: FUN_0801539c

void FUN_0801539c(void)

{
  *DAT_080153b8 = 0;
  *DAT_080153bc = 0;
  *DAT_080153c0 = 0;
  *DAT_080153c4 = 0;
  *DAT_080153c8 = 0;
  return;
}


// Function: FUN_080153cc

undefined4 FUN_080153cc(void)

{
  byte bVar1;
  ushort uVar2;
  undefined2 uVar3;
  int iVar4;
  undefined2 *puVar5;
  undefined2 *puVar6;
  undefined2 *puVar7;
  uint uVar8;
  int iVar9;
  undefined4 in_lr;
  
  *DAT_08015474 = *DAT_08015474 & (ushort)DAT_08015478;
  iVar4 = DAT_0801547c;
  uVar2 = *(ushort *)(DAT_0801547c + 0x48);
  uVar8 = (uint)uVar2;
  if (*(byte *)(DAT_0801547c + 0x57) != uVar8) {
    puVar7 = *(undefined2 **)(DAT_0801547c + (uVar8 + 0x16) * 4 + 8);
    bVar1 = *(byte *)(DAT_0801547c + uVar8 + 0x58);
    *DAT_08015480 = 0x40;
    puVar5 = puVar7 + 8;
    iVar9 = DAT_08015484 - (int)puVar7;
    puVar6 = puVar7;
    do {
      uVar3 = *puVar6;
      puVar6 = puVar6 + 1;
      *(undefined2 *)((int)puVar6 + iVar9) = uVar3;
    } while (puVar6 != puVar5);
    if ((int)((uint)bVar1 << 0x18) < 0) {
      *DAT_08015480 = 0;
      iVar9 = DAT_08015490 - (int)puVar7;
      do {
        uVar3 = *puVar5;
        puVar5 = puVar5 + 1;
        *(undefined2 *)((int)puVar5 + iVar9) = uVar3;
      } while (puVar5 != puVar7 + 0x10);
      *DAT_08015480 = 0xa0;
    }
    else {
      *DAT_08015480 = 0x80;
    }
    *(char *)(iVar4 + 0x57) = (char)uVar2;
  }
  *DAT_08015488 = *(undefined2 *)(iVar4 + 0x46);
  *DAT_0801548c = *(ushort *)(iVar4 + 0x4a) | 0x8000;
  return in_lr;
}


// Function: FUN_08015494

undefined4 FUN_08015494(void)

{
  int iVar1;
  byte *pbVar2;
  int iVar3;
  undefined4 in_lr;
  undefined4 local_30;
  undefined4 uStack_2c;
  
  pbVar2 = *(byte **)((uint)*(byte *)(DAT_08015508 + 0x11) * 4 + *(int *)(DAT_08015508 + 4));
  if (*(byte *)(DAT_08015508 + 0x10) != 0) {
    iVar3 = 0;
    do {
      iVar1 = 3;
      do {
        local_30 = *DAT_08015510;
        uStack_2c = DAT_08015510[1];
        iVar1 = iVar1 + -1;
        pbVar2 = pbVar2 + *(byte *)((int)&local_30 + (uint)(*pbVar2 >> 5));
      } while (iVar1 != 0);
      local_30 = DAT_0801550c;
      pbVar2 = pbVar2 + *(byte *)((int)&local_30 + (uint)(*pbVar2 >> 6));
      iVar3 = iVar3 + 1;
    } while (iVar3 < (int)(uint)*(byte *)(DAT_08015508 + 0x10));
  }
  *(byte **)(DAT_08015508 + 8) = pbVar2;
  return in_lr;
}


// Function: FUN_08015578

void FUN_08015578(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08015578. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08015738

undefined4 FUN_08015738(void)

{
  undefined4 in_lr;
  
  *DAT_08015784 =
       *DAT_08015784 & 0xff00 ^
       ((*(ushort *)(DAT_08015788 + 0x16) | *(ushort *)(DAT_08015788 + 0x2c) |
         *(ushort *)(DAT_08015788 + 0x44) | *(ushort *)(DAT_08015788 + 0x80)) << 8 &
        *(ushort *)(DAT_08015788 + 0x8c) ^ *DAT_08015784 & 0xff00) &
       (~(ushort)*(byte *)(DAT_08015788 + 0x14) & 0xf) * 0x1100 | *(ushort *)(DAT_08015788 + 0x8a);
  return in_lr;
}


// Function: FUN_0801578c

undefined4 FUN_0801578c(char *param_1)

{
  byte bVar1;
  bool bVar2;
  bool bVar3;
  int iVar4;
  char *pcVar5;
  char cVar6;
  ushort uVar7;
  ushort uVar8;
  uint uVar9;
  char cVar10;
  ushort uVar11;
  ushort uVar12;
  undefined4 in_lr;
  
  iVar4 = DAT_08015850;
  uVar7 = 0;
  uVar8 = 0;
  cVar6 = *param_1;
  cVar10 = '\0';
  uVar11 = 0;
  uVar12 = 0;
  if (cVar6 != '\0') {
    bVar3 = false;
    bVar2 = false;
    pcVar5 = param_1 + 1;
    do {
      while (cVar6 != '\x01') {
        if (cVar6 == '\x02') {
          uVar7 = (ushort)(byte)param_1[3];
          uVar8 = (ushort)(byte)param_1[4];
          uVar11 = (ushort)(byte)param_1[1];
          uVar12 = (ushort)(byte)param_1[2];
          bVar2 = true;
          pcVar5 = param_1 + 5;
        }
        else if (cVar6 == '\x03') {
          bVar1 = param_1[1];
          uVar9 = bVar1 & 0x3f;
          *(byte *)(iVar4 + uVar9 + 0x58) = bVar1;
          *(char **)(iVar4 + (uVar9 + 0x16) * 4 + 8) = param_1 + 2;
          pcVar5 = param_1 + 2 + ((int)((uint)bVar1 << 0x18) >> 0x1f & 0x10U) + 0x10;
        }
        cVar6 = *pcVar5;
        param_1 = pcVar5;
        pcVar5 = pcVar5 + 1;
        if (cVar6 == '\0') goto LAB_080157dc;
      }
      cVar10 = param_1[1];
      cVar6 = param_1[2];
      bVar3 = true;
      pcVar5 = param_1 + 3;
      param_1 = param_1 + 2;
    } while (cVar6 != '\0');
LAB_080157dc:
    iVar4 = DAT_08015850;
    if (bVar2) {
      *(ushort *)(DAT_08015850 + 0x80) = uVar8;
      *(ushort *)(iVar4 + 0x44) = uVar7;
      *(ushort *)(iVar4 + 0x2c) = uVar12;
      *(ushort *)(iVar4 + 0x16) = uVar11;
    }
    if (bVar3) {
      *(char *)(DAT_08015850 + 0xe) = cVar10;
    }
  }
  return in_lr;
}


// Function: FUN_08015854

undefined4 FUN_08015854(void)

{
  char cVar1;
  byte bVar2;
  undefined2 uVar3;
  int iVar4;
  undefined2 *puVar5;
  undefined2 *puVar6;
  char cVar7;
  char cVar8;
  ushort uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  undefined4 in_lr;
  undefined2 auStack_a8 [74];
  
  iVar4 = DAT_08015ad4;
  cVar1 = *(char *)(DAT_08015ad4 + 0xf);
  if (*(char *)(DAT_08015ad4 + 0x2a) == cVar1) {
    *(undefined1 *)(DAT_08015ad4 + 0x2a) = 0xff;
    *DAT_08015ad8 = *DAT_08015ad8 & (ushort)DAT_08015adc;
    *DAT_08015ae0 = 0;
    *DAT_08015ae4 = 0;
    *DAT_08015ae8 = (ushort)DAT_08015aec;
  }
  cVar7 = *(char *)(iVar4 + 0x25);
  if (*(char *)(iVar4 + 0x23) == '\0') {
    if (cVar7 != '\0') goto LAB_08015a4c;
  }
  else {
    bVar2 = *(byte *)(iVar4 + 0x24);
    if (bVar2 == 2) {
      cVar8 = '\0';
    }
    else {
      cVar8 = bVar2 + 1;
    }
    *(char *)(iVar4 + 0x24) = cVar8;
    bVar2 = *(byte *)(iVar4 + (uint)bVar2 + 0x20);
    thunk_FUN_080169e0(auStack_a8,DAT_08015afc,0x90);
    *(undefined2 *)(iVar4 + 0x1c) = auStack_a8[bVar2];
    if (cVar7 != '\0') {
LAB_08015a4c:
      iVar12 = DAT_08015b00;
      uVar11 = (uint)*(byte *)(iVar4 + 0x26) + (uint)(*(byte *)(iVar4 + 0x27) >> 4) & 0x3f;
      *(char *)(iVar4 + 0x26) = (char)uVar11;
      iVar12 = (uint)*(ushort *)(iVar4 + 0x1e) -
               ((int)((*(byte *)(iVar4 + 0x27) & 0xf) * (int)*(short *)(uVar11 * 2 + iVar12)) >> 7);
      if (iVar12 < 0x800) {
        uVar9 = (ushort)iVar12 & (short)~(ushort)((uint)iVar12 >> 0x10) >> 0xf;
      }
      else {
        uVar9 = (ushort)DAT_08015b1c;
      }
      *(ushort *)(iVar4 + 0x1c) = uVar9;
    }
    *DAT_08015ad8 = *DAT_08015ad8 & (ushort)DAT_08015adc;
    *DAT_08015ae0 = 0;
    *DAT_08015ae4 =
         *(ushort *)(iVar4 + 0x1a) | *(ushort *)(iVar4 + 0x18) | *(ushort *)(iVar4 + 0x28);
    *DAT_08015ae8 = *(ushort *)(iVar4 + 0x1c) | 0x8000;
  }
  if (*(char *)(iVar4 + 0x40) == cVar1) {
    *(undefined1 *)(iVar4 + 0x40) = 0xff;
    *DAT_08015ad8 = *DAT_08015ad8 & (ushort)DAT_08015af0;
    *DAT_08015af4 = 0;
    *DAT_08015af8 = (ushort)DAT_08015aec;
  }
  cVar7 = *(char *)(iVar4 + 0x3b);
  if (*(char *)(iVar4 + 0x39) == '\0') {
    if (cVar7 != '\0') {
LAB_080158f6:
      iVar12 = DAT_08015b00;
      uVar11 = (uint)*(byte *)(iVar4 + 0x3c) + (uint)(*(byte *)(iVar4 + 0x3d) >> 4) & 0x3f;
      *(char *)(iVar4 + 0x3c) = (char)uVar11;
      iVar12 = (uint)*(ushort *)(iVar4 + 0x34) -
               ((int)((*(byte *)(iVar4 + 0x3d) & 0xf) * (int)*(short *)(uVar11 * 2 + iVar12)) >> 7);
      if (iVar12 < 0x800) {
        uVar9 = (ushort)iVar12 & (short)~(ushort)((uint)iVar12 >> 0x10) >> 0xf;
      }
      else {
        uVar9 = (ushort)DAT_08015b1c;
      }
      *(ushort *)(iVar4 + 0x32) = uVar9;
      goto LAB_0801592c;
    }
  }
  else {
    bVar2 = *(byte *)(iVar4 + 0x3a);
    if (bVar2 == 2) {
      cVar8 = '\0';
    }
    else {
      cVar8 = bVar2 + 1;
    }
    *(char *)(iVar4 + 0x3a) = cVar8;
    bVar2 = *(byte *)(iVar4 + (uint)bVar2 + 0x36);
    thunk_FUN_080169e0(auStack_a8,DAT_08015afc,0x90);
    *(undefined2 *)(iVar4 + 0x32) = auStack_a8[bVar2];
    if (cVar7 != '\0') goto LAB_080158f6;
LAB_0801592c:
    *DAT_08015ad8 = *DAT_08015ad8 & (ushort)DAT_08015af0;
    *DAT_08015af4 =
         *(ushort *)(iVar4 + 0x30) | *(ushort *)(iVar4 + 0x2e) | *(ushort *)(iVar4 + 0x3e);
    *DAT_08015af8 = *(ushort *)(iVar4 + 0x32) | 0x8000;
  }
  if (*(char *)(iVar4 + 0x56) == cVar1) {
    *(undefined1 *)(iVar4 + 0x56) = 0xff;
    *DAT_08015ad8 = *DAT_08015ad8 & (ushort)DAT_08015b04;
    puVar6 = DAT_08015b0c;
    puVar5 = DAT_08015b08;
    uVar3 = (undefined2)DAT_08015aec;
    *DAT_08015b0c = uVar3;
    *puVar5 = 0;
    *puVar6 = uVar3;
  }
  cVar1 = *(char *)(iVar4 + 0x53);
  if (*(char *)(iVar4 + 0x51) == '\0') {
    if (cVar1 == '\0') goto LAB_080159f2;
LAB_080159b4:
    iVar12 = DAT_08015b00;
    uVar11 = (uint)*(byte *)(iVar4 + 0x54) + (uint)(*(byte *)(iVar4 + 0x55) >> 4) & 0x3f;
    *(char *)(iVar4 + 0x54) = (char)uVar11;
    uVar10 = (uint)*(ushort *)(iVar4 + 0x4c) -
             ((int)((*(byte *)(iVar4 + 0x55) & 0xf) * (int)*(short *)(uVar11 * 2 + iVar12)) >> 7);
    uVar11 = DAT_08015b1c;
    if ((int)uVar10 < 0x800) {
      uVar11 = uVar10 & (int)~uVar10 >> 0x1f;
    }
    *(short *)(iVar4 + 0x4a) = (short)uVar11;
  }
  else {
    bVar2 = *(byte *)(iVar4 + 0x52);
    if (bVar2 == 2) {
      cVar7 = '\0';
    }
    else {
      cVar7 = bVar2 + 1;
    }
    *(char *)(iVar4 + 0x52) = cVar7;
    bVar2 = *(byte *)(iVar4 + (uint)bVar2 + 0x4e);
    thunk_FUN_080169e0(auStack_a8,DAT_08015afc,0x90);
    *(undefined2 *)(iVar4 + 0x4a) = auStack_a8[bVar2];
    if (cVar1 != '\0') goto LAB_080159b4;
  }
  FUN_080153cc();
LAB_080159f2:
  if (*(char *)(iVar4 + 0x88) == *(char *)(iVar4 + 0xf)) {
    *(undefined1 *)(iVar4 + 0x88) = 0xff;
    *DAT_08015ad8 = *DAT_08015ad8 & (ushort)DAT_08015b10;
    *DAT_08015b14 = 0;
    *DAT_08015b18 = (short)DAT_08015aec;
  }
  return in_lr;
}


// Function: FUN_08015b20

undefined4 FUN_08015b20(int *param_1,int param_2)

{
  byte bVar1;
  undefined2 uVar2;
  int *piVar3;
  ushort *puVar4;
  undefined4 uVar5;
  undefined2 *puVar6;
  int iVar7;
  undefined4 in_lr;
  
  piVar3 = DAT_08015c84;
  if (param_2 < 1) {
    param_2 = 6;
  }
  iVar7 = *param_1;
  *(char *)((int)DAT_08015c84 + 0xe) = (char)param_2;
  *piVar3 = iVar7;
  piVar3[1] = (int)(param_1 + 1);
  *(undefined1 *)((int)piVar3 + 0xd) = 0;
  *(undefined1 *)((int)piVar3 + 0xf) = 0;
  piVar3[4] = 0;
  FUN_08015494();
  piVar3[0x25] = 0;
  *(undefined2 *)((int)piVar3 + 0x16) = 0x11;
  piVar3[0xb] = DAT_08015c88;
  iVar7 = DAT_08015c8c;
  piVar3[6] = 0xf000;
  piVar3[0x11] = iVar7;
  *(undefined1 *)((int)piVar3 + 0x23) = 0;
  *(undefined1 *)((int)piVar3 + 0x39) = 0;
  iVar7 = DAT_08015c90;
  *(undefined1 *)((int)piVar3 + 0x51) = 0;
  piVar3[0x20] = iVar7;
  piVar3[0x21] = 0;
  *(undefined1 *)((int)piVar3 + 0x25) = 0;
  *(undefined1 *)((int)piVar3 + 0x2a) = 0xff;
  *(undefined1 *)((int)piVar3 + 0x3b) = 0;
  *(undefined1 *)(piVar3 + 0x10) = 0xff;
  *(undefined1 *)((int)piVar3 + 0x53) = 0;
  piVar3[0x15] = DAT_08015c94;
  *(undefined1 *)(piVar3 + 0x22) = 0xff;
  *(undefined1 *)((int)piVar3 + 0x8e) = 0;
  *(undefined2 *)(piVar3 + 7) = 0;
  piVar3[0xc] = 0;
  piVar3[0x12] = 0;
  *(undefined2 *)((int)piVar3 + 0x26) = 0;
  *(undefined2 *)(piVar3 + 10) = 0;
  piVar3[0xf] = 0;
  thunk_FUN_080168dc(piVar3 + 0x16,0,8);
  piVar3[0x18] = DAT_08015c98;
  piVar3[0x19] = DAT_08015c9c;
  piVar3[0x1a] = DAT_08015ca0;
  piVar3[0x1b] = DAT_08015ca4;
  piVar3[0x1c] = DAT_08015ca8;
  piVar3[0x1d] = DAT_08015cac;
  piVar3[0x1e] = DAT_08015cb0;
  piVar3[0x1f] = DAT_08015cb4;
  if (*piVar3 != 0) {
    FUN_0801578c();
  }
  *DAT_08015cb8 = 0x80;
  puVar4 = DAT_08015cbc;
  bVar1 = *(byte *)(piVar3 + 5);
  *DAT_08015cbc = *DAT_08015cbc & ~((~(ushort)bVar1 & 0xf) * 0x1100);
  if ((bVar1 & 1) == 0) {
    *puVar4 = *puVar4 & (ushort)DAT_08015cc0;
    *DAT_08015cc4 = bVar1 & 1;
    *DAT_08015cc8 = bVar1 & 1;
    *DAT_08015ccc = (short)DAT_08015cd0;
  }
  if ((bVar1 & 2) == 0) {
    *DAT_08015cbc = *DAT_08015cbc & (ushort)DAT_08015cd4;
    *DAT_08015cd8 = bVar1 & 2;
    *DAT_08015cdc = (short)DAT_08015cd0;
  }
  if ((bVar1 & 4) == 0) {
    *DAT_08015cbc = *DAT_08015cbc & (ushort)DAT_08015ce0;
    puVar6 = DAT_08015ce8;
    puVar4 = DAT_08015ce4;
    uVar2 = (undefined2)DAT_08015cd0;
    *DAT_08015ce8 = uVar2;
    *puVar4 = bVar1 & 4;
    *puVar6 = uVar2;
  }
  if ((bVar1 & 8) == 0) {
    *DAT_08015cbc = *DAT_08015cbc & (ushort)DAT_08015cec;
    uVar5 = DAT_08015cd0;
    *DAT_08015cf0 = bVar1 & 8;
    *DAT_08015cf4 = (short)uVar5;
  }
  *(undefined2 *)((int)piVar3 + 0x8a) = 0x77;
  *(short *)(piVar3 + 0x23) = (short)DAT_08015cf8;
  *(char *)((int)piVar3 + 0xf) = *(char *)((int)piVar3 + 0xe) + -1;
  *(undefined1 *)(piVar3 + 3) = 1;
  return in_lr;
}


// Function: FUN_08015cfc

undefined4 FUN_08015cfc(uint param_1,uint param_2)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08015d5c;
  *(undefined2 *)(DAT_08015d5c + 0x8c) = 0;
  if (param_1 == 0) {
    *(undefined2 *)(iVar1 + 0x8a) = 0;
  }
  else if (param_1 < 9) {
    *(short *)(iVar1 + 0x8a) = ((short)param_1 + -1) * 0x10;
    *(short *)(iVar1 + 0x8c) = (short)DAT_08015d60;
  }
  else {
    *(undefined2 *)(iVar1 + 0x8a) = 0x70;
    *(short *)(iVar1 + 0x8c) = (short)DAT_08015d60;
  }
  if (param_2 != 0) {
    if (8 < param_2) {
      param_2 = 8;
    }
    *(ushort *)(iVar1 + 0x8a) = (short)param_2 - 1U | *(ushort *)(iVar1 + 0x8a);
    *(ushort *)(iVar1 + 0x8c) = *(ushort *)(iVar1 + 0x8c) | 0xf00;
  }
  return in_lr;
}


// Function: FUN_08015d64

undefined1 FUN_08015d64(void)

{
  return *(undefined1 *)(DAT_08015d6c + 0xc);
}


// Function: FUN_08015d70

undefined4 FUN_08015d70(int param_1)

{
  int iVar1;
  undefined4 in_lr;
  
  iVar1 = DAT_08015db0;
  *(char *)(DAT_08015db0 + 0xc) = (char)param_1;
  if (param_1 == 0) {
    *DAT_08015db4 = *DAT_08015db4 & 0xff;
  }
  else {
    *DAT_08015db4 =
         (*(ushort *)(iVar1 + 0x16) | *(ushort *)(iVar1 + 0x2c) | *(ushort *)(iVar1 + 0x44) |
         *(ushort *)(iVar1 + 0x80)) << 8 | *DAT_08015db4 & 0xff;
  }
  return in_lr;
}


// Function: FUN_08015db8

void FUN_08015db8(undefined1 param_1)

{
  *(undefined1 *)(DAT_08015dc0 + 0xd) = param_1;
  return;
}


// Function: FUN_08015dc4

void FUN_08015dc4(void)

{
  byte *pbVar1;
  
  pbVar1 = (byte *)(DAT_08015de0 + 0x14);
  *(undefined1 *)(DAT_08015de0 + 0xc) = 0;
  *DAT_08015de4 = *DAT_08015de4 & ~((~(ushort)*pbVar1 & 0xf) * 0x1100);
  return;
}


// Function: FUN_08015de8

undefined4 FUN_08015de8(void)

{
  char *pcVar1;
  byte bVar2;
  byte bVar3;
  undefined2 uVar4;
  int *piVar5;
  undefined4 *puVar6;
  undefined4 uVar7;
  undefined2 *puVar8;
  undefined2 *puVar9;
  int iVar10;
  byte *pbVar11;
  char cVar12;
  byte *pbVar13;
  byte *pbVar14;
  uint uVar15;
  undefined4 in_lr;
  byte *local_cc;
  byte *local_c4;
  undefined4 local_c0;
  undefined4 uStack_bc;
  undefined4 local_b8 [37];
  
  piVar5 = DAT_08016120;
  if ((char)DAT_08016120[3] == '\0') {
    return in_lr;
  }
  cVar12 = *(char *)((int)DAT_08016120 + 0xf) + '\x01';
  pcVar1 = (char *)((int)DAT_08016120 + 0xe);
  *(char *)((int)DAT_08016120 + 0xf) = cVar12;
  if (*pcVar1 != cVar12) {
    FUN_08015854();
    FUN_08015738();
    return in_lr;
  }
  *(undefined1 *)((int)piVar5 + 0x23) = 0;
  *(undefined1 *)((int)piVar5 + 0x39) = 0;
  *(undefined1 *)((int)piVar5 + 0x51) = 0;
  *(undefined1 *)((int)piVar5 + 0x25) = 0;
  *(undefined1 *)((int)piVar5 + 0x3b) = 0;
  *(undefined1 *)((int)piVar5 + 0x53) = 0;
  *(undefined2 *)((int)piVar5 + 0x86) = 0;
  *(undefined1 *)((int)piVar5 + 0xf) = 0;
  *(undefined2 *)(piVar5 + 10) = 0;
  *(undefined2 *)((int)piVar5 + 0x3e) = 0;
  *(undefined1 *)((int)piVar5 + 0x2a) = 0xff;
  *(undefined1 *)(piVar5 + 0x10) = 0xff;
  *(undefined1 *)((int)piVar5 + 0x56) = 0xff;
  *(undefined1 *)(piVar5 + 0x22) = 0xff;
  FUN_08015854();
  pbVar13 = (byte *)piVar5[2];
  if (pbVar13 == (byte *)0x0) {
    if (piVar5[0x25] != 0) {
      FUN_08016440(0xffffffff,0xffffffff);
    }
    if (*(char *)((int)piVar5 + 0xd) == '\0') {
      *(undefined1 *)(piVar5 + 3) = 0;
      *DAT_080163f4 = *DAT_080163f4 & ~((~(ushort)*(byte *)(piVar5 + 5) & 0xf) * 0x1100);
      return in_lr;
    }
    *(undefined1 *)((int)piVar5 + 0x11) = 0;
    FUN_08015494();
    if (*piVar5 != 0) {
      FUN_0801578c();
    }
    pbVar13 = (byte *)piVar5[2];
  }
  *(short *)((int)piVar5 + 0x12) = (short)piVar5[4];
  puVar6 = DAT_08016124;
  local_c0 = *DAT_08016124;
  uStack_bc = DAT_08016124[1];
  bVar2 = *pbVar13;
  pbVar14 = pbVar13 + *(byte *)((int)&local_c0 + (uint)(bVar2 >> 5));
  uVar15 = (uint)*(byte *)(piVar5 + 5);
  if ((int)(uVar15 << 0x1f) < 0) goto LAB_08015f68;
  pbVar11 = pbVar13 + 1;
  if ((int)((uint)bVar2 << 0x1b) < 0) {
    *(ushort *)(piVar5 + 6) = (ushort)bVar2 << 0xc;
    if ((char)bVar2 < '\0') {
LAB_0801622e:
      uVar7 = DAT_08016404;
      bVar3 = pbVar13[1];
      pbVar11 = pbVar13 + 2;
      if (bVar3 == 0xfe) {
        if ((bVar2 & 0x20) != 0) {
          *(ushort *)((int)piVar5 + 0x1a) = (pbVar13[2] & 0x30) << 2;
        }
        if ((bVar2 & 0x40) != 0) {
          FUN_08016440(pbVar13[3],(uint)pbVar13[2],DAT_08016408,
                       *(undefined4 *)((pbVar13[2] & 0xf) * 4 + DAT_08016408));
        }
        *DAT_080163f4 = *DAT_080163f4 & (ushort)DAT_08016420;
        *DAT_08016424 = 0;
        *DAT_08016428 = 0;
        *DAT_0801642c = (short)DAT_0801641c;
        uVar15 = (uint)*(byte *)(piVar5 + 5);
        goto LAB_08015f68;
      }
      *(byte *)(piVar5 + 8) = bVar3;
      thunk_FUN_080169e0(local_b8,uVar7,0x90);
      uVar4 = *(undefined2 *)((int)local_b8 + (uint)bVar3 * 2);
      piVar5[7] = CONCAT22(uVar4,uVar4);
      if ((bVar2 & 0x20) != 0) {
        *(ushort *)((int)piVar5 + 0x1a) = (pbVar13[2] & 0x30) << 2;
      }
    }
    else if ((bVar2 & 0x20) != 0) {
LAB_08015eba:
      *(ushort *)((int)piVar5 + 0x1a) = (pbVar13[1] & 0x30) << 2;
    }
    if ((bVar2 & 0x40) != 0) {
      FUN_08016440(pbVar11[1],(uint)*pbVar11,DAT_08016408,
                   *(undefined4 *)((*pbVar11 & 0xf) * 4 + DAT_08016408));
    }
LAB_08015ed2:
    *DAT_08016128 = *DAT_08016128 & (ushort)DAT_0801612c;
    *DAT_08016130 = 0;
    *DAT_08016134 =
         *(ushort *)((int)piVar5 + 0x1a) | *(ushort *)(piVar5 + 6) | *(ushort *)(piVar5 + 10);
    *DAT_08016138 = *(ushort *)(piVar5 + 7) | 0x8000;
    uVar15 = (uint)*(byte *)(piVar5 + 5);
  }
  else {
    if ((char)bVar2 < '\0') goto LAB_0801622e;
    if ((bVar2 & 0x20) != 0) goto LAB_08015eba;
    if ((bVar2 & 0x40) != 0) {
      iVar10 = FUN_08016440(pbVar13[2],(uint)pbVar13[1],DAT_0801613c,
                            *(undefined4 *)((pbVar13[1] & 0xf) * 4 + DAT_0801613c));
      if (iVar10 != 0) goto LAB_08015ed2;
      uVar15 = (uint)*(byte *)(piVar5 + 5);
    }
  }
LAB_08015f68:
  local_c0 = *puVar6;
  uStack_bc = puVar6[1];
  bVar2 = *pbVar14;
  pbVar13 = pbVar14 + *(byte *)((int)&local_c0 + (uint)(bVar2 >> 5));
  if (-1 < (int)(uVar15 << 0x1e)) {
    local_c4 = pbVar14 + 1;
    if ((int)((uint)bVar2 << 0x1b) < 0) {
      *(ushort *)((int)piVar5 + 0x2e) = (ushort)bVar2 << 0xc;
      if ((char)bVar2 < '\0') goto LAB_080161fa;
      if ((bVar2 & 0x20) != 0) goto LAB_08015fae;
joined_r0x080162c4:
      if ((bVar2 & 0x40) != 0) {
        FUN_08016440(local_c4[1],(uint)*local_c4,DAT_08016140,
                     *(undefined4 *)((*local_c4 & 0xf) * 4 + DAT_08016140));
      }
LAB_08015fd4:
      *DAT_08016128 = *DAT_08016128 & (ushort)DAT_08016144;
      *DAT_08016148 =
           *(ushort *)(piVar5 + 0xc) | *(ushort *)((int)piVar5 + 0x2e) |
           *(ushort *)((int)piVar5 + 0x3e);
      *DAT_0801614c = *(ushort *)((int)piVar5 + 0x32) | 0x8000;
    }
    else {
      if ((char)bVar2 < '\0') {
LAB_080161fa:
        uVar7 = DAT_08016404;
        bVar3 = pbVar14[1];
        local_c4 = pbVar14 + 2;
        if (bVar3 == 0xfe) {
          if ((bVar2 & 0x20) != 0) {
            *(ushort *)(piVar5 + 0xc) = (pbVar14[2] & 0x30) << 2;
          }
          if ((bVar2 & 0x40) != 0) {
            FUN_08016440(pbVar14[3],(uint)pbVar14[2],DAT_08016430,
                         *(undefined4 *)((pbVar14[2] & 0xf) * 4 + DAT_08016430));
          }
          *DAT_080163f4 = *DAT_080163f4 & (ushort)DAT_08016434;
          *DAT_08016438 = 0;
          *DAT_0801643c = (short)DAT_0801641c;
          uVar15 = (uint)*(byte *)(piVar5 + 5);
          goto LAB_08015ffa;
        }
        *(byte *)((int)piVar5 + 0x36) = bVar3;
        thunk_FUN_080169e0(local_b8,uVar7,0x90);
        uVar4 = *(undefined2 *)((int)local_b8 + (uint)bVar3 * 2);
        *(undefined2 *)(piVar5 + 0xd) = uVar4;
        *(undefined2 *)((int)piVar5 + 0x32) = uVar4;
        if ((bVar2 & 0x20) != 0) {
          bVar3 = pbVar14[2];
          goto LAB_08015fb2;
        }
        goto joined_r0x080162c4;
      }
      if ((bVar2 & 0x20) != 0) {
LAB_08015fae:
        bVar3 = pbVar14[1];
LAB_08015fb2:
        *(ushort *)(piVar5 + 0xc) = (bVar3 & 0x30) << 2;
        goto joined_r0x080162c4;
      }
      if ((bVar2 & 0x40) == 0) goto LAB_08015ffa;
      iVar10 = FUN_08016440(pbVar14[2],(uint)pbVar14[1],DAT_08016140,
                            *(undefined4 *)((pbVar14[1] & 0xf) * 4 + DAT_08016140));
      if (iVar10 != 0) goto LAB_08015fd4;
    }
    uVar15 = (uint)*(byte *)(piVar5 + 5);
  }
LAB_08015ffa:
  local_c0 = *puVar6;
  uStack_bc = puVar6[1];
  bVar2 = *pbVar13;
  pbVar14 = pbVar13 + *(byte *)((int)&local_c0 + (uint)(bVar2 >> 5));
  if (-1 < (int)(uVar15 << 0x1d)) {
    local_cc = pbVar13 + 1;
    if ((int)((uint)bVar2 << 0x1b) < 0) {
      *(ushort *)((int)piVar5 + 0x46) = (ushort)bVar2 << 0xd;
      if ((char)bVar2 < '\0') {
LAB_080161c2:
        uVar7 = DAT_08016404;
        bVar3 = pbVar13[1];
        local_cc = pbVar13 + 2;
        if (bVar3 == 0xfe) {
          if ((bVar2 & 0x20) != 0) {
            *(ushort *)(piVar5 + 0x12) = (ushort)(((uint)pbVar13[2] << 0x19) >> 0x1d);
          }
          if ((bVar2 & 0x40) != 0) {
            FUN_08016440(pbVar13[3],(uint)pbVar13[2],DAT_0801640c,
                         *(undefined4 *)((pbVar13[2] & 0xf) * 4 + DAT_0801640c));
          }
          *DAT_080163f4 = *DAT_080163f4 & (ushort)DAT_08016410;
          puVar9 = DAT_08016418;
          puVar8 = DAT_08016414;
          uVar4 = (undefined2)DAT_0801641c;
          *DAT_08016418 = uVar4;
          *puVar8 = 0;
          *puVar9 = uVar4;
          uVar15 = (uint)*(byte *)(piVar5 + 5);
          goto LAB_0801606a;
        }
        *(byte *)((int)piVar5 + 0x4e) = bVar3;
        thunk_FUN_080169e0(local_b8,uVar7,0x90);
        uVar4 = *(undefined2 *)((int)local_b8 + (uint)bVar3 * 2);
        *(undefined2 *)(piVar5 + 0x13) = uVar4;
        *(undefined2 *)((int)piVar5 + 0x4a) = uVar4;
        if ((bVar2 & 0x20) != 0) {
          bVar3 = pbVar13[2];
          goto LAB_08016042;
        }
      }
      else if ((bVar2 & 0x20) != 0) {
LAB_0801603e:
        bVar3 = pbVar13[1];
LAB_08016042:
        *(ushort *)(piVar5 + 0x12) = (ushort)(((uint)bVar3 << 0x19) >> 0x1d);
      }
      if ((bVar2 & 0x40) != 0) {
        FUN_08016440(local_cc[1],(uint)*local_cc,DAT_08016150,
                     *(undefined4 *)((*local_cc & 0xf) * 4 + DAT_08016150));
      }
LAB_08016064:
      FUN_080153cc();
    }
    else {
      if ((char)bVar2 < '\0') goto LAB_080161c2;
      if ((bVar2 & 0x20) != 0) goto LAB_0801603e;
      if ((bVar2 & 0x40) == 0) goto LAB_0801606a;
      iVar10 = FUN_08016440(pbVar13[2],(uint)pbVar13[1],DAT_08016150,
                            *(undefined4 *)((pbVar13[1] & 0xf) * 4 + DAT_08016150));
      if (iVar10 != 0) goto LAB_08016064;
    }
    uVar15 = (uint)*(byte *)(piVar5 + 5);
  }
LAB_0801606a:
  local_b8[0] = DAT_08016154;
  bVar2 = *pbVar14;
  bVar3 = *(byte *)((int)local_b8 + (uint)(bVar2 >> 6));
  if ((int)(uVar15 << 0x1c) < 0) goto LAB_08016092;
  if ((int)((uint)bVar2 << 0x1b) < 0) {
    *(ushort *)((int)piVar5 + 0x82) = (ushort)bVar2 << 0xc;
    if ((char)bVar2 < '\0') goto LAB_0801616e;
    if ((bVar2 & 0x40) == 0) goto LAB_0801619a;
    pbVar13 = pbVar14 + 1;
LAB_08016188:
    FUN_08016440(pbVar13[1],(uint)*pbVar13,DAT_080163f0,
                 *(undefined4 *)((*pbVar13 & 0xf) * 4 + DAT_080163f0));
  }
  else if ((char)bVar2 < '\0') {
LAB_0801616e:
    if (pbVar14[1] == 0xfe) {
      if ((bVar2 & 0x40) != 0) {
        FUN_08016440(pbVar14[3],(uint)pbVar14[2],DAT_080163f0,
                     *(undefined4 *)((pbVar14[2] & 0xf) * 4 + DAT_080163f0));
      }
      *DAT_080163f4 = *DAT_080163f4 & (ushort)DAT_080163f8;
      *DAT_080163fc = 0;
      *DAT_08016400 = (ushort)DAT_0801641c;
      goto LAB_08016092;
    }
    pbVar13 = pbVar14 + 2;
    *(ushort *)(piVar5 + 0x21) = (ushort)*(byte *)(DAT_080163ec + (pbVar14[1] & 0xf));
    if ((bVar2 & 0x40) != 0) goto LAB_08016188;
  }
  else if (((bVar2 & 0x40) == 0) ||
          (iVar10 = FUN_08016440(pbVar14[2],(uint)pbVar14[1],DAT_080163f0,
                                 *(undefined4 *)((pbVar14[1] & 0xf) * 4 + DAT_080163f0)),
          iVar10 == 0)) goto LAB_08016092;
LAB_0801619a:
  *DAT_080163f4 = *DAT_080163f4 & (ushort)DAT_080163f8;
  *DAT_080163fc = *(ushort *)((int)piVar5 + 0x82) | *(ushort *)((int)piVar5 + 0x86);
  *DAT_08016400 = *(ushort *)(piVar5 + 0x21) | 0x8000;
LAB_08016092:
  piVar5[2] = (int)(pbVar14 + bVar3);
  FUN_08015738();
  if (*(char *)((int)piVar5 + 0x8e) == '\0') {
    cVar12 = (char)piVar5[4] + '\x01';
    if (cVar12 == '@') {
      *(undefined1 *)(piVar5 + 4) = 0;
      *(char *)((int)piVar5 + 0x11) = *(char *)((int)piVar5 + 0x11) + '\x01';
      FUN_08015494();
    }
    else {
      *(char *)(piVar5 + 4) = cVar12;
    }
  }
  else {
    *(undefined1 *)((int)piVar5 + 0x8e) = 0;
    *(undefined1 *)(piVar5 + 4) = *(undefined1 *)((int)piVar5 + 0x8f);
    *(char *)((int)piVar5 + 0x11) = (char)piVar5[0x24];
    FUN_08015494();
  }
  return in_lr;
}


// Function: FUN_08016440

void FUN_08016440(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08016440. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08016444

void FUN_08016444(uint *param_1,uint *param_2,uint *param_3)

{
  if (param_1 != (uint *)0x0) {
    *param_1 = (uint)*(byte *)(DAT_08016464 + 0x13);
  }
  if (param_2 != (uint *)0x0) {
    *param_2 = (uint)*(byte *)(DAT_08016464 + 0x12);
  }
  if (param_3 != (uint *)0x0) {
    *param_3 = (uint)*(byte *)(DAT_08016464 + 0xf);
  }
  return;
}


// Function: FUN_08016468

undefined4 FUN_08016468(undefined1 param_1,undefined1 param_2)

{
  byte bVar1;
  undefined2 uVar2;
  int iVar3;
  undefined2 *puVar4;
  undefined4 in_lr;
  
  iVar3 = DAT_08016518;
  if (*(char *)(DAT_08016518 + 0xc) != '\0') {
    bVar1 = *(byte *)(DAT_08016518 + 0x14);
    if ((bVar1 & 1) == 0) {
      *DAT_0801651c = *DAT_0801651c & (ushort)DAT_08016520;
      *DAT_08016524 = bVar1 & 1;
      *DAT_08016528 = bVar1 & 1;
      *DAT_08016530 = (short)DAT_0801652c;
    }
    if ((bVar1 & 2) == 0) {
      *DAT_0801651c = *DAT_0801651c & (ushort)DAT_08016534;
      *DAT_08016538 = bVar1 & 2;
      *DAT_0801653c = (short)DAT_0801652c;
    }
    if ((bVar1 & 4) == 0) {
      *DAT_0801651c = *DAT_0801651c & (ushort)DAT_08016540;
      puVar4 = DAT_08016544;
      uVar2 = (undefined2)DAT_0801652c;
      *DAT_08016544 = uVar2;
      *DAT_08016548 = bVar1 & 4;
      *puVar4 = uVar2;
    }
    if ((bVar1 & 8) == 0) {
      *DAT_0801651c = *DAT_0801651c & (ushort)DAT_0801654c;
      *DAT_08016550 = bVar1 & 8;
      *DAT_08016554 = (short)DAT_0801652c;
    }
    *(char *)(iVar3 + 0xf) = *(char *)(iVar3 + 0xe) + -1;
    *(undefined1 *)(iVar3 + 0x10) = param_2;
    *(undefined1 *)(iVar3 + 0x11) = param_1;
    FUN_08015494();
  }
  return in_lr;
}


// Function: FUN_0801656c

void FUN_0801656c(void)

{
  software_interrupt(5);
  return;
}


// Function: FUN_080165a4

void FUN_080165a4(void)

{
  software_interrupt(0x13);
  return;
}


// Function: FUN_080165e4

void FUN_080165e4(undefined2 *param_1,uint param_2,uint param_3)

{
  uint uVar1;
  code *UNRECOVERED_JUMPTABLE;
  bool bVar2;
  undefined8 uVar3;
  
  if (5 < param_3) {
    if (((uint)param_1 & 2) != 0) {
      *param_1 = (short)param_2;
      param_1 = param_1 + 1;
      param_3 = param_3 - 1;
    }
    uVar3 = FUN_08016618(param_1,param_2 | param_2 << 0x10,param_3 >> 1,DAT_0801661c);
    param_1 = (undefined2 *)uVar3;
    param_3 = -((int)(param_3 << 0x1f) >> 0x1f);
    if (param_3 == 0) goto LAB_08016614;
    param_2 = (uint)((ulonglong)uVar3 >> 0x30);
  }
  if (param_3 != 0) {
    uVar1 = (param_3 - 1) * 2;
    do {
      *(short *)((int)param_1 + uVar1) = (short)param_2;
      bVar2 = 1 < uVar1;
      uVar1 = uVar1 - 2;
    } while (bVar2);
  }
LAB_08016614:
                    /* WARNING: Could not recover jumptable at 0x08016618. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08016618

void FUN_08016618(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x08016618. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_08016620

void FUN_08016620(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016622. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016888)();
  return;
}


// Function: FUN_08016624

void FUN_08016624(undefined4 param_1,undefined4 param_2,uint param_3,undefined4 param_4)

{
  byte bVar1;
  byte *pbVar2;
  byte *pbVar3;
  byte *extraout_r1;
  byte *pbVar4;
  uint uVar5;
  bool bVar6;
  uint uVar7;
  uint uVar8;
  char cVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  byte bVar13;
  uint *puVar14;
  char cVar15;
  undefined8 uVar16;
  uint local_8 [2];
  
  uVar16 = CONCAT44(param_2,param_1);
  local_8[1] = param_4;
  puVar14 = local_8;
  local_8[0] = param_3;
LAB_08016636:
  do {
    while( true ) {
      pbVar3 = (byte *)((ulonglong)uVar16 >> 0x20);
      pbVar2 = (byte *)uVar16;
      bVar13 = *pbVar3;
      pbVar3 = pbVar3 + 1;
      if (bVar13 == 0x25) break;
      *pbVar2 = bVar13;
      uVar16 = CONCAT44(pbVar3,pbVar2 + 1);
      if (bVar13 == 0) {
        return;
      }
    }
    iVar12 = 0;
    bVar13 = 0x20;
LAB_0801665e:
    bVar1 = *pbVar3;
    uVar8 = (uint)bVar1;
    pbVar3 = pbVar3 + 1;
    if (uVar8 == 100) break;
    if (uVar8 != 0x73) {
      if (uVar8 == 0x30) {
        bVar13 = 0x30;
      }
      else {
        if (uVar8 == 0x25) {
          *pbVar2 = bVar1;
          uVar16 = CONCAT44(pbVar3,pbVar2 + 1);
          goto LAB_08016636;
        }
        if (uVar8 == 0x6c) {
          uVar8 = *puVar14;
          bVar6 = true;
          if ((int)uVar8 < 0) goto LAB_080166be;
          goto LAB_080166e2;
        }
        if (uVar8 == 0x58) {
          cVar15 = '\a';
LAB_08016728:
          uVar5 = *puVar14;
          puVar14 = puVar14 + 1;
          uVar11 = 0;
          uVar8 = 0x1c;
          goto LAB_08016736;
        }
        if (uVar8 == 0x78) {
          cVar15 = '\'';
          goto LAB_08016728;
        }
        iVar12 = uVar8 - 0x30;
      }
      goto LAB_0801665e;
    }
    pbVar4 = (byte *)*puVar14;
    puVar14 = puVar14 + 1;
    while( true ) {
      uVar16 = CONCAT44(pbVar3,pbVar2);
      bVar13 = *pbVar4;
      pbVar4 = pbVar4 + 1;
      if (bVar13 == 0) break;
      *pbVar2 = bVar13;
      pbVar2 = pbVar2 + 1;
    }
  } while( true );
  uVar8 = *puVar14;
  bVar6 = false;
  if ((int)uVar8 < 0) {
LAB_080166be:
    *pbVar2 = 0x2d;
    uVar8 = -uVar8;
    if (bVar6) {
LAB_080166e2:
      puVar14 = puVar14 + 1;
      uVar16 = FUN_08016620(uVar8,10000);
      if ((int)uVar16 != 0) {
        FUN_08016770((int)uVar16,pbVar3);
        pbVar3 = extraout_r1;
      }
      uVar16 = FUN_08016770((int)((ulonglong)uVar16 >> 0x20),pbVar3);
      goto LAB_08016636;
    }
  }
  puVar14 = puVar14 + 1;
  uVar16 = FUN_08016770(uVar8);
  goto LAB_08016636;
  while( true ) {
    uVar7 = uVar7 + 0x30;
    cVar9 = cVar15;
    if (uVar7 < 0x3a) {
      cVar9 = '\0';
    }
    *pbVar2 = (char)uVar7 + cVar9;
    pbVar2 = pbVar2 + 1;
    uVar16 = CONCAT44(pbVar3,pbVar2);
    bVar6 = (int)uVar8 < 4;
    uVar8 = uVar8 - 4;
    if (bVar6) break;
LAB_08016736:
    uVar7 = uVar5 >> (uVar8 & 0xff) & 0xf;
    uVar11 = uVar11 | uVar7;
    if (uVar11 == 0) {
      uVar10 = uVar8 >> 2;
      uVar7 = uVar8 - 4;
      if ((int)uVar8 < 4) {
        *pbVar2 = 0x30;
        uVar16 = CONCAT44(pbVar3,pbVar2 + 1);
        break;
      }
      uVar8 = uVar7;
      if ((int)uVar10 < iVar12) {
        *pbVar2 = bVar13;
        pbVar2 = pbVar2 + 1;
      }
      goto LAB_08016736;
    }
  }
  goto LAB_08016636;
}


// Function: FUN_08016770

undefined8 FUN_08016770(uint param_1,undefined4 param_2)

{
  bool bVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  int iVar12;
  char *unaff_r7;
  int unaff_r8;
  char unaff_r9;
  
  uVar4 = param_1 >> 4 & 0xf;
  uVar5 = param_1 >> 8 & 0xf;
  uVar6 = param_1 >> 0xc & 0xf;
  uVar3 = (param_1 & 0xf) + (uVar6 + uVar5 + uVar4) * 6;
  uVar7 = ((((uVar3 >> 2) + uVar3 >> 1) + uVar3 >> 3) + uVar3 >> 1) + uVar3 >> 4;
  uVar4 = uVar4 + uVar7 + uVar6 * 9 + uVar5 * 5;
  if (uVar4 == 0) {
    iVar11 = unaff_r8 + -1;
    if (unaff_r8 + -1 != 0 && 0 < unaff_r8) {
      do {
        *unaff_r7 = unaff_r9;
        unaff_r7 = unaff_r7 + 1;
        iVar12 = iVar11 + -1;
        bVar1 = 0 < iVar11;
        iVar11 = iVar12;
      } while (iVar12 != 0 && bVar1);
    }
  }
  else {
    uVar8 = ((((uVar4 >> 2) + uVar4 >> 1) + uVar4 >> 3) + uVar4 >> 1) + uVar4 >> 4;
    uVar5 = uVar5 * 2 + uVar8;
    if (uVar5 == 0 && uVar6 == 0) {
      iVar11 = unaff_r8 + -2;
      if (unaff_r8 + -2 != 0 && 1 < unaff_r8) {
        do {
          *unaff_r7 = unaff_r9;
          unaff_r7 = unaff_r7 + 1;
          iVar12 = iVar11 + -1;
          bVar1 = 0 < iVar11;
          iVar11 = iVar12;
        } while (iVar12 != 0 && bVar1);
      }
    }
    else {
      uVar9 = ((uVar5 >> 2) + uVar5 >> 1) + uVar5 >> 4;
      uVar6 = uVar6 * 4 + uVar9;
      if (uVar6 == 0) {
        iVar11 = unaff_r8 + -3;
        if (unaff_r8 + -3 != 0 && 2 < unaff_r8) {
          do {
            *unaff_r7 = unaff_r9;
            unaff_r7 = unaff_r7 + 1;
            iVar12 = iVar11 + -1;
            bVar1 = 0 < iVar11;
            iVar11 = iVar12;
          } while (iVar12 != 0 && bVar1);
        }
      }
      else {
        uVar10 = ((uVar6 >> 2) + uVar6 >> 1) + uVar6 >> 4;
        cVar2 = (char)uVar10;
        if (uVar10 == 0) {
          iVar11 = unaff_r8 + -4;
          if (unaff_r8 + -4 != 0 && 3 < unaff_r8) {
            do {
              *unaff_r7 = unaff_r9;
              unaff_r7 = unaff_r7 + 1;
              iVar12 = iVar11 + -1;
              bVar1 = 0 < iVar11;
              iVar11 = iVar12;
            } while (iVar12 != 0 && bVar1);
          }
        }
        else {
          iVar11 = unaff_r8 + -4;
          while (iVar11 + -1 != 0 && 0 < iVar11) {
            *unaff_r7 = unaff_r9;
            unaff_r7 = unaff_r7 + 1;
            iVar11 = iVar11 + -1;
          }
          *unaff_r7 = cVar2 + '0';
          unaff_r7 = unaff_r7 + 1;
        }
        *unaff_r7 = (char)uVar6 + cVar2 * -10 + '0';
        unaff_r7 = unaff_r7 + 1;
      }
      *unaff_r7 = (char)uVar5 + (char)uVar9 * -10 + '0';
      unaff_r7 = unaff_r7 + 1;
    }
    *unaff_r7 = (char)uVar4 + (char)uVar8 * -10 + '0';
    unaff_r7 = unaff_r7 + 1;
  }
  *unaff_r7 = (char)uVar3 + (char)uVar7 * -10 + '0';
  return CONCAT44(param_2,unaff_r7 + 1);
}


// Function: FUN_08016894

void FUN_08016894(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016894. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016898)();
  return;
}


// Function: FUN_080168a0

void FUN_080168a0(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168a4)();
  return;
}


// Function: FUN_080168ac

void FUN_080168ac(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168ac. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168b0)();
  return;
}


// Function: FUN_080168b8

void FUN_080168b8(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168b8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168bc)();
  return;
}


// Function: FUN_080168c4

void FUN_080168c4(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168c4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168c8)();
  return;
}


// Function: FUN_080168d0

void FUN_080168d0(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168d0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168d4)();
  return;
}


// Function: FUN_080168dc

void FUN_080168dc(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168dc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168e0)();
  return;
}


// Function: FUN_080168e8

void FUN_080168e8(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168e8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168ec)();
  return;
}


// Function: FUN_080168f4

void FUN_080168f4(void)

{
                    /* WARNING: Could not recover jumptable at 0x080168f4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080168f8)();
  return;
}


// Function: FUN_08016900

void FUN_08016900(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016900. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016904)();
  return;
}


// Function: FUN_0801690c

void FUN_0801690c(void)

{
                    /* WARNING: Could not recover jumptable at 0x0801690c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016910)();
  return;
}


// Function: FUN_08016918

void FUN_08016918(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016918. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_0801691c)();
  return;
}


// Function: FUN_08016924

void FUN_08016924(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016924. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016928)();
  return;
}


// Function: FUN_08016930

void FUN_08016930(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016934. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016938)();
  return;
}


// Function: FUN_08016940

void FUN_08016940(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016940. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016944)();
  return;
}


// Function: FUN_0801694c

void FUN_0801694c(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016950. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016954)();
  return;
}


// Function: FUN_0801695c

void FUN_0801695c(void)

{
                    /* WARNING: Could not recover jumptable at 0x0801695c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016960)();
  return;
}


// Function: FUN_08016968

void FUN_08016968(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016968. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_0801696c)();
  return;
}


// Function: FUN_08016974

void FUN_08016974(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016974. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016978)();
  return;
}


// Function: FUN_08016980

void FUN_08016980(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016980. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016984)();
  return;
}


// Function: FUN_0801698c

void FUN_0801698c(void)

{
                    /* WARNING: Could not recover jumptable at 0x0801698c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_08016990)();
  return;
}


// Function: FUN_08016998

void FUN_08016998(void)

{
                    /* WARNING: Could not recover jumptable at 0x08016998. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_0801699c)();
  return;
}


// Function: FUN_080169a4

void FUN_080169a4(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169a4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169a8)();
  return;
}


// Function: FUN_080169b0

void FUN_080169b0(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169b0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169b4)();
  return;
}


// Function: FUN_080169bc

void FUN_080169bc(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169bc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169c0)();
  return;
}


// Function: FUN_080169c8

void FUN_080169c8(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169c8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169cc)();
  return;
}


// Function: FUN_080169d4

void FUN_080169d4(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169d4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169d8)();
  return;
}


// Function: FUN_080169e0

void FUN_080169e0(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169e0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169e4)();
  return;
}


// Function: FUN_080169ec

void FUN_080169ec(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169ec. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169f0)();
  return;
}


// Function: FUN_080169f8

void FUN_080169f8(void)

{
                    /* WARNING: Could not recover jumptable at 0x080169f8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_080169fc)();
  return;
}


// Function: FUN_08025320

void FUN_08025320(undefined4 *param_1,undefined4 *param_2,uint param_3)

{
  bool bVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  uint uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  
  if (((int)param_3 < 7) || ((int)(((uint)param_1 ^ (uint)param_2) << 0x1f) < 0)) {
    do {
      uVar5 = param_3 - 1;
      puVar2 = param_1;
      if (0 < (int)param_3) {
        puVar2 = (undefined4 *)((int)param_1 + 1);
        *(undefined1 *)param_1 = *(undefined1 *)param_2;
        param_2 = (undefined4 *)((int)param_2 + 1);
      }
      bVar1 = 0 < (int)param_3;
      param_1 = puVar2;
      param_3 = uVar5;
    } while (uVar5 != 0 && bVar1);
    return;
  }
  if (!(bool)((byte)(((uint)param_1 ^ (uint)param_2) >> 1) & 1)) {
    uVar5 = 4 - (int)param_1;
    puVar2 = param_1;
    puVar4 = param_2;
    if ((int)param_1 * -0x80000000 < 0) {
      puVar4 = (undefined4 *)((int)param_2 + 1);
      puVar2 = (undefined4 *)((int)param_1 + 1);
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      param_3 = param_3 - 1;
    }
    param_1 = puVar2;
    param_2 = puVar4;
    if ((bool)((byte)(uVar5 >> 1) & 1)) {
      param_2 = (undefined4 *)((int)puVar4 + 2);
      param_1 = (undefined4 *)((int)puVar2 + 2);
      *(undefined2 *)puVar2 = *(undefined2 *)puVar4;
      param_3 = param_3 - 2;
    }
    uVar5 = param_3;
    if (0x1f < (int)param_3) {
      do {
        param_3 = uVar5;
        uVar5 = param_3 - 0x20;
        if (0x1f < (int)param_3) {
          uVar6 = *param_2;
          uVar7 = param_2[1];
          uVar8 = param_2[2];
          uVar9 = param_2[3];
          uVar10 = param_2[4];
          uVar11 = param_2[5];
          uVar12 = param_2[6];
          uVar13 = param_2[7];
          param_2 = param_2 + 8;
          *param_1 = uVar6;
          param_1[1] = uVar7;
          param_1[2] = uVar8;
          param_1[3] = uVar9;
          param_1[4] = uVar10;
          param_1[5] = uVar11;
          param_1[6] = uVar12;
          param_1[7] = uVar13;
          param_1 = param_1 + 8;
        }
      } while (uVar5 != 0 && 0x1f < (int)param_3);
      if (uVar5 == 0) {
        return;
      }
    }
    if (3 < (int)param_3) {
      do {
        uVar5 = param_3;
        param_3 = uVar5 - 4;
        puVar2 = param_1;
        if (3 < (int)uVar5) {
          puVar2 = param_1 + 1;
          *param_1 = *param_2;
          param_2 = param_2 + 1;
        }
        param_1 = puVar2;
      } while (param_3 != 0 && 3 < (int)uVar5);
      if (param_3 == 0) {
        return;
      }
      puVar3 = puVar2;
      puVar4 = param_2;
      if ((bool)((byte)(param_3 >> 1) & 1)) {
        puVar4 = (undefined4 *)((int)param_2 + 2);
        puVar3 = (undefined4 *)((int)puVar2 + 2);
        *(undefined2 *)puVar2 = *(undefined2 *)param_2;
      }
      if ((int)(uVar5 * -0x80000000) < 0) {
        *(undefined1 *)puVar3 = *(undefined1 *)puVar4;
      }
      return;
    }
  }
  puVar2 = param_2;
  if (((uint)param_1 & 1) != 0) {
    puVar2 = (undefined4 *)((int)param_2 + 1);
    *(undefined1 *)param_1 = *(undefined1 *)param_2;
    param_1 = (undefined4 *)((int)param_1 + 1);
    param_3 = param_3 - 1;
  }
  do {
    uVar5 = param_3 - 2;
    puVar4 = param_1;
    if (1 < (int)param_3) {
      puVar4 = (undefined4 *)((int)param_1 + 2);
      *(undefined2 *)param_1 = *(undefined2 *)puVar2;
      puVar2 = (undefined4 *)((int)puVar2 + 2);
    }
    bVar1 = 1 < (int)param_3;
    param_1 = puVar4;
    param_3 = uVar5;
  } while (uVar5 != 0 && bVar1);
  if (uVar5 == 0) {
    return;
  }
  if (uVar5 != 0xfffffffe) {
    *(undefined1 *)puVar4 = *(undefined1 *)puVar2;
  }
  return;
}


// Function: FUN_080253fc

undefined4 FUN_080253fc(undefined4 param_1)

{
  FUN_08025320();
  return param_1;
}


// Function: FUN_080267e0

undefined8 FUN_080267e0(void)

{
  ushort uVar1;
  ushort uVar2;
  ushort *puVar3;
  int *piVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  undefined4 in_lr;
  
  puVar3 = DAT_08026870;
  uVar1 = *DAT_08026870;
  *DAT_08026870 = 0;
  uVar8 = DAT_08026878;
  piVar4 = DAT_08026874;
  if (*puVar3 == 0) {
    iVar11 = *DAT_08026874;
    iVar12 = DAT_08026874[1];
    iVar13 = DAT_08026874[2];
    *puVar3 = (ushort)DAT_08026878;
    uVar2 = *puVar3;
    if (uVar2 == uVar8) {
      iVar14 = *piVar4;
      iVar5 = piVar4[1];
      iVar6 = piVar4[2];
      *puVar3 = uVar2;
      if ((uint)*puVar3 == (uint)uVar2) {
        iVar7 = piVar4[2];
        iVar9 = piVar4[1];
        iVar10 = *piVar4;
        *puVar3 = uVar1;
        uVar8 = (uint)(iVar7 != iVar13 ||
                      (iVar9 != iVar12 ||
                      (iVar10 != iVar11 ||
                      (iVar6 != iVar13 || (iVar5 != iVar12 || iVar14 != iVar11)))));
        goto LAB_08026862;
      }
    }
  }
  uVar8 = 2;
LAB_08026862:
  return CONCAT44(in_lr,uVar8);
}

