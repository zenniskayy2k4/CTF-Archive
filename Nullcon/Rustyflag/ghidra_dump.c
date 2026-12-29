
// Function: FUN_140001000

void FUN_140001000(undefined *param_1)

{
  (*(code *)param_1)();
  return;
}


// Function: FUN_140001030

void FUN_140001030(longlong *param_1)

{
  LPVOID pvVar1;
  HANDLE pvVar2;
  
  if (*param_1 != 0) {
    pvVar1 = (LPVOID)param_1[1];
    pvVar2 = GetProcessHeap();
    HeapFree(pvVar2,0,pvVar1);
  }
  if (param_1[3] != 0) {
    pvVar1 = (LPVOID)param_1[4];
    pvVar2 = GetProcessHeap();
    HeapFree(pvVar2,0,pvVar1);
  }
  FUN_140001180((ulonglong *)(param_1 + 6));
  return;
}


// Function: FUN_140001090

void FUN_140001090(longlong *param_1)

{
  longlong lVar1;
  undefined8 *puVar2;
  HANDLE pvVar3;
  LPVOID lpMem;
  
  lVar1 = *param_1;
  if (((uint)lVar1 & 3) != 1) {
    return;
  }
  lpMem = *(LPVOID *)(lVar1 + -1);
  puVar2 = *(undefined8 **)(lVar1 + 7);
  if ((code *)*puVar2 != (code *)0x0) {
    (*(code *)*puVar2)(lpMem);
  }
  if (puVar2[1] != 0) {
    if (0x10 < (ulonglong)puVar2[2]) {
      lpMem = *(LPVOID *)((longlong)lpMem + -8);
    }
    pvVar3 = GetProcessHeap();
    HeapFree(pvVar3,0,lpMem);
  }
  pvVar3 = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x000140001120. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  HeapFree(pvVar3,0,(LPVOID)(lVar1 + -1));
  return;
}


// Function: FUN_140001180

void FUN_140001180(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  LPVOID pvVar5;
  HANDLE pvVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  undefined8 *puVar11;
  ulonglong uVar12;
  
  uVar1 = *param_1;
  uVar2 = param_1[3];
  if (uVar2 != 0) {
    uVar3 = param_1[1];
    uVar4 = param_1[2];
    uVar7 = uVar1;
    if (uVar4 < uVar1) {
      uVar7 = 0;
    }
    lVar9 = uVar4 - uVar7;
    uVar10 = uVar1 - lVar9;
    uVar12 = uVar2 - uVar10;
    if (uVar2 < uVar10) {
      uVar12 = 0;
    }
    uVar8 = lVar9 + uVar2;
    if (uVar2 >= uVar10 && uVar2 - uVar10 != 0) {
      uVar8 = uVar1;
    }
    lVar9 = uVar8 - lVar9;
    if (lVar9 != 0) {
      puVar11 = (undefined8 *)(uVar4 * 0x18 + uVar7 * -0x18 + uVar3 + 8);
      do {
        if (puVar11[-1] != 0) {
          pvVar5 = (LPVOID)*puVar11;
          pvVar6 = GetProcessHeap();
          HeapFree(pvVar6,0,pvVar5);
        }
        puVar11 = puVar11 + 3;
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
    }
    if (uVar10 < uVar2) {
      puVar11 = (undefined8 *)(uVar3 + 8);
      do {
        if (puVar11[-1] != 0) {
          pvVar5 = (LPVOID)*puVar11;
          pvVar6 = GetProcessHeap();
          HeapFree(pvVar6,0,pvVar5);
        }
        puVar11 = puVar11 + 3;
        uVar12 = uVar12 - 1;
      } while (uVar12 != 0);
    }
  }
  if (uVar1 != 0) {
    pvVar5 = (LPVOID)param_1[1];
    pvVar6 = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x000140001268. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    HeapFree(pvVar6,0,pvVar5);
    return;
  }
  return;
}


// Function: FUN_1400012e0

void FUN_1400012e0(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar3 = *param_1;
  FUN_140001380(param_1);
  uVar1 = param_1[2];
  if (uVar3 - param_1[3] < uVar1) {
    uVar4 = uVar3 - uVar1;
    uVar2 = param_1[3] - uVar4;
    if (uVar2 <= *param_1 - uVar3 && uVar2 < uVar4) {
      memcpy((void *)((longlong)param_1[1] + uVar3 * 0x18),(void *)param_1[1],uVar2 * 0x18);
      return;
    }
    uVar3 = *param_1 - uVar4;
    memmove((void *)(param_1[1] + uVar3 * 0x18),(void *)(param_1[1] + uVar1 * 0x18),uVar4 * 0x18);
    param_1[2] = uVar3;
  }
  return;
}


// Function: FUN_140001380

void FUN_140001380(ulonglong *param_1)

{
  ulonglong uVar1;
  code *pcVar2;
  undefined1 auVar3 [16];
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  int local_40 [2];
  ulonglong local_38;
  undefined8 local_30;
  ulonglong local_28;
  undefined8 local_20;
  longlong local_18;
  
  uVar1 = *param_1;
  uVar8 = 4;
  if (4 < uVar1 * 2) {
    uVar8 = uVar1 * 2;
  }
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar8;
  lVar6 = SUB168(auVar3 * ZEXT816(0x18),8);
  uVar4 = SUB168(auVar3 * ZEXT816(0x18),0);
  if (lVar6 == 0) {
    uVar5 = 0;
    uVar7 = 0;
    if (uVar4 < 0x7ffffffffffffff9) {
      if (uVar1 == 0) {
        local_20 = 0;
      }
      else {
        local_28 = param_1[1];
        local_18 = uVar1 * 0x18;
        local_20 = 8;
      }
      FUN_14001cdd0((ulonglong *)local_40,uVar4,&local_28);
      uVar5 = local_38;
      uVar7 = local_30;
      if (local_40[0] != 1) {
        param_1[1] = local_38;
        *param_1 = uVar8;
        return;
      }
    }
  }
  else {
    FUN_14001cf9c(0,lVar6,0x14001f5e0);
    uVar5 = local_38;
    uVar7 = local_30;
  }
  FUN_14001cf9c(uVar5,uVar7,0x14001f5e0);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_140001440

void FUN_140001440(ulonglong *param_1)

{
  ulonglong uVar1;
  code *pcVar2;
  ulonglong uVar3;
  int local_40 [2];
  ulonglong local_38;
  undefined8 local_30;
  ulonglong local_28;
  undefined8 local_20;
  longlong local_18;
  
  uVar1 = *param_1;
  uVar3 = 4;
  if (4 < uVar1 * 2) {
    uVar3 = uVar1 * 2;
  }
  if ((uVar1 >> 0x3c == 0) && (uVar3 * 8 < 0x7ffffffffffffff9)) {
    if (uVar1 == 0) {
      local_20 = 0;
    }
    else {
      local_28 = param_1[1];
      local_18 = uVar1 << 3;
      local_20 = 8;
    }
    FUN_14001cdd0((ulonglong *)local_40,uVar3 * 8,&local_28);
    if (local_40[0] != 1) {
      param_1[1] = local_38;
      *param_1 = uVar3;
      return;
    }
  }
  else {
    FUN_14001cf9c(0,uVar1 >> 0x3c,0x14001f4e8);
  }
  FUN_14001cf9c(local_38,local_30,0x14001f4e8);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_140007cd0

undefined8 FUN_140007cd0(void)

{
  longlong lVar1;
  code *pcVar2;
  longlong lVar3;
  HANDLE pvVar4;
  longlong lVar5;
  longlong lVar6;
  longlong unaff_GS_OFFSET;
  bool bVar7;
  undefined1 *local_78 [8];
  undefined1 local_38 [8];
  undefined8 local_30;
  
  local_30 = 0xfffffffffffffffe;
  AddVectoredExceptionHandler(0,FUN_140018480);
  local_78[0] = (undefined1 *)CONCAT44(local_78[0]._4_4_,0x5000);
  SetThreadStackGuarantee((PULONG)local_78);
  pvVar4 = GetCurrentThread();
  (*(code *)PTR_FUN_140029078)(pvVar4,"m");
  lVar1 = *(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x58) + (ulonglong)_tls_index * 8);
  lVar6 = *(longlong *)(lVar1 + 8);
  if (lVar6 == 0) {
    lVar5 = DAT_140029238;
    do {
      if (lVar5 == -1) {
        FUN_14001dc30();
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      lVar6 = lVar5 + 1;
      LOCK();
      bVar7 = lVar5 != DAT_140029238;
      lVar3 = lVar6;
      if (bVar7) {
        lVar5 = DAT_140029238;
        lVar3 = DAT_140029238;
      }
      DAT_140029238 = lVar3;
      UNLOCK();
    } while (bVar7);
    *(longlong *)(lVar1 + 8) = lVar6;
  }
  DAT_140029240 = lVar6;
  FUN_140001000(&LAB_140001500);
  if (DAT_140029150 != 3) {
    local_38[0] = 1;
    local_78[0] = local_38;
    FUN_14001dc70((uint *)&DAT_140029150,'\0',local_78,0x1400223b8,
                  &PTR_s_library_std_src_rt_rs_1400219c8);
    return 0;
  }
  return 0;
}


// Function: FUN_140007fb0

void FUN_140007fb0(ulonglong *param_1,longlong *param_2)

{
  longlong lVar1;
  code *pcVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong *plVar8;
  ulonglong local_50;
  ulonglong uStack_48;
  ulonglong local_40;
  undefined1 local_31;
  undefined8 local_30;
  
  local_30 = 0xfffffffffffffffe;
  uVar3 = param_2[1];
  if (uVar3 == 0) {
    if (param_2[3] != 0) {
      uVar6 = 0;
LAB_140008071:
      uVar3 = 0;
      if (0 < (longlong)uVar6) {
        uVar3 = uVar6;
      }
      uVar6 = uVar3 * 2;
      goto LAB_140008080;
    }
  }
  else {
    lVar1 = *param_2;
    if (uVar3 < 4) {
      uVar6 = 0;
      uVar5 = 0;
    }
    else {
      plVar8 = (longlong *)(lVar1 + 0x38);
      uVar6 = 0;
      uVar5 = 0;
      do {
        uVar6 = uVar6 + plVar8[-6] + plVar8[-4] + plVar8[-2] + *plVar8;
        uVar5 = uVar5 + 4;
        plVar8 = plVar8 + 8;
      } while ((uVar3 & 0xfffffffffffffffc) != uVar5);
    }
    if ((uVar3 & 3) != 0) {
      uVar7 = 0;
      do {
        uVar6 = uVar6 + *(longlong *)(uVar5 * 0x10 + lVar1 + 8 + uVar7);
        uVar7 = uVar7 + 0x10;
      } while (((uint)uVar3 & 3) << 4 != uVar7);
    }
    if (param_2[3] == 0) {
LAB_140008080:
      if ((longlong)uVar6 < 0) {
        FUN_14001cfe0(&PTR_s_library_alloc_src_string_rs_14001fae0);
        pcVar2 = (code *)swi(3);
        (*pcVar2)();
        return;
      }
      if (uVar6 != 0) {
        uStack_48 = FUN_14001b5f0(0,uVar6);
        if (uStack_48 != 0) goto LAB_1400080ae;
        FUN_14001cfb9(1,uVar6);
      }
    }
    else if ((0xf < uVar6) || (*(longlong *)(lVar1 + 8) != 0)) goto LAB_140008071;
  }
  uStack_48 = 1;
  uVar6 = 0;
LAB_1400080ae:
  local_40 = 0;
  local_50 = uVar6;
  uVar4 = FUN_140009150(&local_50,0x14001fa28,param_2);
  if ((char)uVar4 == '\0') {
    param_1[2] = local_40;
    *param_1 = local_50;
    param_1[1] = uStack_48;
    return;
  }
  FUN_14001d4d0("a formatting trait implementation returned an error when the underlying stream did not"
                ,0x56,&local_31,&DAT_14001fa08,&PTR_s_library_alloc_src_fmt_rs_14001fb18);
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}


// Function: FUN_1400083a0

void FUN_1400083a0(ulonglong *param_1,undefined8 *param_2)

{
  ulonglong uVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  int iVar6;
  longlong lVar7;
  longlong lVar8;
  undefined2 uStack_40;
  undefined2 uStack_3e;
  undefined1 auStack_3c [20];
  
  uVar1 = *param_1;
  lVar8 = 0x14;
  uVar5 = uVar1;
  if (999 < uVar1) {
    uVar4 = uVar1;
    lVar7 = 0x14;
    do {
      lVar8 = lVar7 + -4;
      uVar5 = uVar4 / 10000;
      iVar6 = (int)uVar4 + (int)uVar5 * -10000;
      uVar3 = (uint)(iVar6 * 0x147b) >> 0x13;
      *(undefined2 *)((longlong)&uStack_40 + lVar7) = *(undefined2 *)("0" + (ulonglong)uVar3 * 2);
      *(undefined2 *)(auStack_3c + lVar7 + -2) =
           *(undefined2 *)("0" + (ulonglong)(iVar6 + uVar3 * -100 & 0xffff) * 2);
      bVar2 = 9999999 < uVar4;
      uVar4 = uVar5;
      lVar7 = lVar8;
    } while (bVar2);
  }
  if (9 < uVar5) {
    iVar6 = (int)uVar5;
    uVar3 = ((uint)(uVar5 >> 2) & 0xffff) * 0x147b >> 0x11;
    uVar5 = (ulonglong)uVar3;
    *(undefined2 *)(auStack_3c + lVar8 + -2) =
         *(undefined2 *)("0" + (ulonglong)(iVar6 + uVar3 * -100 & 0xffff) * 2);
    lVar8 = lVar8 + -2;
  }
  if ((uVar1 == 0) || (uVar5 != 0)) {
    auStack_3c[lVar8 + -1] =
         "0010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899library\\core\\src\\fmt\\mod.rs"
         [(ulonglong)((uint)uVar5 & 0xf) * 2];
    lVar8 = lVar8 + -1;
  }
  FUN_1400084c0(param_2,'\x01',(char *)0x1,0,auStack_3c + lVar8,0x14 - lVar8);
  return;
}


// Function: FUN_1400084c0

ulonglong FUN_1400084c0(undefined8 *param_1,char param_2,char *param_3,longlong param_4,
                       undefined8 param_5,longlong param_6)

{
  undefined8 uVar1;
  longlong lVar2;
  char cVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  short sVar8;
  int iVar9;
  undefined8 unaff_RBX;
  undefined7 uVar10;
  int iVar11;
  int iVar12;
  ulonglong uVar13;
  uint uVar14;
  ushort uVar15;
  uint uVar16;
  
  if (param_2 == '\0') {
    uVar13 = param_6 + 1;
    uVar16 = *(uint *)(param_1 + 2);
    iVar9 = 0x2d;
    if ((uVar16 & 0x800000) != 0) goto LAB_140008508;
LAB_140008543:
    param_3 = (char *)0x0;
  }
  else {
    uVar16 = *(uint *)(param_1 + 2);
    iVar9 = 0x2b;
    if ((uVar16 & 0x200000) == 0) {
      iVar9 = 0x110000;
    }
    uVar13 = (ulonglong)((uVar16 & 0x200000) >> 0x15) + param_6;
    if ((uVar16 & 0x800000) == 0) goto LAB_140008543;
LAB_140008508:
    uVar5 = 0;
    if ((param_4 != 0) && (uVar5 = (ulonglong)(-0x41 < *param_3), param_4 != 1)) {
      uVar5 = uVar5 + (-0x41 < param_3[1]);
    }
    uVar13 = uVar13 + uVar5;
  }
  uVar15 = *(ushort *)((longlong)param_1 + 0x14);
  uVar10 = (undefined7)((ulonglong)unaff_RBX >> 8);
  if (uVar13 < uVar15) {
    if ((uVar16 & 0x1000000) == 0) {
      uVar14 = (uint)uVar15 - (int)uVar13;
      switch(uVar16 >> 0x1d & 3) {
      case 0:
        uVar4 = 0;
        break;
      default:
        uVar4 = uVar14;
        break;
      case 2:
        uVar4 = (uVar14 & 0xffff) >> 1;
      }
      uVar1 = *param_1;
      lVar2 = param_1[1];
      uVar5 = (ulonglong)(uVar4 + 1);
      do {
        sVar8 = (short)uVar5 + -1;
        uVar5 = CONCAT62((int6)(uVar5 >> 0x10),sVar8);
        uVar10 = (undefined7)(uVar5 >> 8);
        if (sVar8 == 0) {
          uVar6 = FUN_140008c80(uVar1,lVar2,iVar9,(longlong)param_3,param_4);
          uVar5 = CONCAT71(uVar10,1);
          if (((char)uVar6 != '\0') ||
             (cVar3 = (**(code **)(lVar2 + 0x18))(uVar1,param_5,param_6), cVar3 != '\0'))
          goto LAB_140008714;
          iVar9 = uVar14 - uVar4;
          iVar11 = 0xffff;
          goto LAB_1400086f0;
        }
        cVar3 = (**(code **)(lVar2 + 0x20))(uVar1,uVar16 & 0x1fffff);
      } while (cVar3 == '\0');
      uVar5 = CONCAT71(uVar10,1);
    }
    else {
      uVar1 = param_1[2];
      *(uint *)(param_1 + 2) = (uint)uVar1 & 0x9fe00000 | 0x20000030;
      uVar6 = *param_1;
      lVar2 = param_1[1];
      uVar7 = FUN_140008c80(uVar6,lVar2,iVar9,(longlong)param_3,param_4);
      uVar5 = CONCAT71(uVar10,1);
      if ((char)uVar7 == '\0') {
        uVar16 = ((uint)uVar15 - (int)uVar13) + 1;
        do {
          uVar15 = (short)uVar16 - 1;
          uVar16 = (uint)uVar15;
          if (uVar15 == 0) {
            cVar3 = (**(code **)(lVar2 + 0x18))(uVar6,param_5,param_6);
            if (cVar3 == '\0') {
              param_1[2] = uVar1;
              uVar5 = 0;
            }
            break;
          }
          cVar3 = (**(code **)(lVar2 + 0x20))(uVar6,0x30);
        } while (cVar3 == '\0');
      }
    }
  }
  else {
    uVar1 = *param_1;
    lVar2 = param_1[1];
    uVar6 = FUN_140008c80(uVar1,lVar2,iVar9,(longlong)param_3,param_4);
    uVar5 = CONCAT71(uVar10,1);
    if ((char)uVar6 == '\0') {
                    /* WARNING: Could not recover jumptable at 0x0001400085dc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar13 = (**(code **)(lVar2 + 0x18))(uVar1,param_5,param_6);
      return uVar13;
    }
  }
LAB_140008714:
  return uVar5 & 0xffffffff;
  while( true ) {
    cVar3 = (**(code **)(lVar2 + 0x20))(uVar1,uVar16 & 0x1fffff);
    iVar11 = iVar11 + 1;
    iVar12 = iVar11;
    if (cVar3 != '\0') break;
LAB_1400086f0:
    iVar12 = iVar9;
    if ((ushort)((((short)uVar4 + (short)uVar13) - uVar15) + (short)iVar11) == -1) break;
  }
  uVar5 = (ulonglong)CONCAT31((int3)((uint)iVar9 >> 8),(ushort)iVar12 < (ushort)iVar9);
  goto LAB_140008714;
}


// Function: FUN_140008730

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong FUN_140008730(longlong param_1,longlong param_2)

{
  undefined2 uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 (*pauVar5) [16];
  longlong lVar6;
  undefined1 (*pauVar7) [16];
  undefined1 (*pauVar8) [16];
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  longlong lVar21;
  char cVar26;
  char cVar27;
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  longlong lVar28;
  undefined1 auVar25 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  longlong lVar33;
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  longlong lVar36;
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar49 [16];
  undefined1 auVar50 [16];
  undefined1 auVar51 [16];
  
  pauVar7 = (undefined1 (*) [16])(param_1 + 7U & 0xfffffffffffffff8);
  uVar4 = param_2 - ((longlong)pauVar7 - param_1);
  uVar2 = (uint)uVar4 & 7;
  uVar9 = (longlong)pauVar7 - param_1;
  if (uVar9 == 0) {
    lVar6 = 0;
  }
  else {
    if (3 < uVar9) {
      uVar10 = (ulonglong)((uint)uVar9 & 4);
      lVar6 = 0;
      lVar21 = 0;
      uVar3 = 0;
      lVar28 = 0;
      lVar33 = 0;
      do {
        uVar1 = *(undefined2 *)(param_1 + 2 + uVar3);
        auVar16[0] = -(DAT_14001f380 < (char)*(undefined2 *)(param_1 + uVar3));
        cVar26 = -(UNK_14001f381 < (char)((ushort)*(undefined2 *)(param_1 + uVar3) >> 8));
        cVar27 = -(UNK_14001f387 < '\0');
        auVar16._8_8_ =
             (undefined8)
             (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar27,cVar27),
                                                                    -(UNK_14001f386 < '\0')),
                                                           -(UNK_14001f386 < '\0')),
                                                  -(UNK_14001f385 < '\0')),-(UNK_14001f385 < '\0')),
                                -(UNK_14001f384 < '\0')),CONCAT11(-(UNK_14001f384 < '\0'),cVar27))
             >> 8);
        auVar16[7] = -(UNK_14001f383 < '\0');
        auVar16[6] = -(UNK_14001f383 < '\0');
        auVar16[5] = -(UNK_14001f382 < '\0');
        auVar16[4] = -(UNK_14001f382 < '\0');
        auVar16[3] = cVar26;
        auVar16[2] = cVar26;
        auVar16[1] = auVar16[0];
        auVar16 = pshuflw(auVar16,auVar16,0xd4);
        auVar20._12_4_ = auVar16._12_4_;
        auVar20._0_8_ = auVar16._0_8_;
        auVar20._8_4_ = auVar16._4_4_;
        auVar20 = auVar20 & _DAT_14001f390;
        lVar6 = lVar6 + auVar20._0_8_;
        lVar21 = lVar21 + auVar20._8_8_;
        auVar31[0] = -(DAT_14001f380 < (char)uVar1);
        cVar26 = -(UNK_14001f381 < (char)((ushort)uVar1 >> 8));
        cVar27 = -(UNK_14001f387 < '\0');
        auVar31._8_8_ =
             (undefined8)
             (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar27,cVar27),
                                                                    -(UNK_14001f386 < '\0')),
                                                           -(UNK_14001f386 < '\0')),
                                                  -(UNK_14001f385 < '\0')),-(UNK_14001f385 < '\0')),
                                -(UNK_14001f384 < '\0')),CONCAT11(-(UNK_14001f384 < '\0'),cVar27))
             >> 8);
        auVar31[7] = -(UNK_14001f383 < '\0');
        auVar31[6] = -(UNK_14001f383 < '\0');
        auVar31[5] = -(UNK_14001f382 < '\0');
        auVar31[4] = -(UNK_14001f382 < '\0');
        auVar31[3] = cVar26;
        auVar31[2] = cVar26;
        auVar31[1] = auVar31[0];
        auVar16 = pshuflw(auVar20,auVar31,0xd4);
        auVar24._12_4_ = auVar16._12_4_;
        auVar24._0_8_ = auVar16._0_8_;
        auVar24._8_4_ = auVar16._4_4_;
        lVar28 = lVar28 + SUB168(auVar24 & _DAT_14001f390,0);
        lVar33 = lVar33 + SUB168(auVar24 & _DAT_14001f390,8);
        uVar3 = uVar3 + 4;
      } while (uVar10 != uVar3);
      lVar6 = lVar33 + lVar21 + lVar28 + lVar6;
      goto LAB_140008838;
    }
    lVar6 = 0;
    uVar10 = 0;
    do {
      lVar6 = lVar6 + (ulonglong)(-0x41 < *(char *)(param_1 + uVar10));
      uVar10 = uVar10 + 1;
LAB_140008838:
    } while (uVar9 != uVar10);
  }
  if ((uVar4 & 7) == 0) {
    uVar9 = 0;
  }
  else {
    uVar3 = uVar4 & 0xfffffffffffffff8;
    uVar9 = (ulonglong)(-0x41 < (char)(*pauVar7)[uVar3]);
    if (((((uVar2 != 1) && (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar3 + 1]), uVar2 != 2)) &&
         (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar3 + 2]), uVar2 != 3)) &&
        ((uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar3 + 3]), uVar2 != 4 &&
         (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar3 + 4]), uVar2 != 5)))) &&
       (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar3 + 5]), uVar2 != 6)) {
      uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar3 + 6]);
    }
  }
  lVar6 = uVar9 + lVar6;
  uVar4 = uVar4 >> 3;
  auVar13._8_4_ = 0xffffffff;
  auVar13._0_8_ = 0xffffffffffffffff;
  auVar13._12_4_ = 0xffffffff;
  do {
    pauVar8 = pauVar7;
    if (uVar4 == 0) {
      return lVar6;
    }
    uVar9 = 0xc0;
    if (uVar4 < 0xc0) {
      uVar9 = uVar4;
    }
    if (uVar4 < 4) {
      uVar3 = 0;
    }
    else {
      uVar10 = uVar9 >> 2 & 0x3fffffff;
      uVar11 = uVar10 - 1 & 0x7ffffffffffffff;
      if (uVar11 < 3) {
        uVar3 = 0;
        pauVar5 = pauVar8;
      }
      else {
        uVar11 = uVar11 + 1;
        uVar12 = uVar11 & 0xfffffffffffffffc;
        pauVar5 = pauVar8 + uVar12 * 2;
        pauVar7 = pauVar8 + 4;
        lVar21 = 0;
        lVar28 = 0;
        lVar33 = 0;
        lVar36 = 0;
        uVar3 = uVar12;
        do {
          auVar43._8_8_ = *(ulonglong *)pauVar7[-2];
          auVar43._0_8_ = *(ulonglong *)pauVar7[-4];
          auVar37._0_8_ = SUB168(auVar43 ^ auVar13,0) >> 7;
          auVar37._8_8_ = SUB168(auVar43 ^ auVar13,8) >> 7;
          auVar17._0_8_ = *(ulonglong *)pauVar7[-4] >> 6;
          auVar17._8_8_ = *(ulonglong *)pauVar7[-2] >> 6;
          auVar20 = (auVar17 | auVar37) & _DAT_14001f3a0;
          auVar40._8_8_ = *(ulonglong *)(pauVar7[-2] + 8);
          auVar40._0_8_ = *(ulonglong *)(pauVar7[-4] + 8);
          auVar29._8_8_ = *(ulonglong *)pauVar7[-1];
          auVar29._0_8_ = *(ulonglong *)pauVar7[-3];
          auVar22._8_8_ = *(ulonglong *)(pauVar7[-1] + 8);
          auVar22._0_8_ = *(ulonglong *)(pauVar7[-3] + 8);
          auVar41._8_8_ = *(ulonglong *)pauVar7[2];
          auVar41._0_8_ = *(ulonglong *)*pauVar7;
          auVar49._0_8_ = SUB168(auVar41 ^ auVar13,0) >> 7;
          auVar49._8_8_ = SUB168(auVar41 ^ auVar13,8) >> 7;
          auVar42._0_8_ = *(ulonglong *)*pauVar7 >> 6;
          auVar42._8_8_ = *(ulonglong *)pauVar7[2] >> 6;
          auVar43 = (auVar42 | auVar49) & _DAT_14001f3a0;
          auVar44._8_8_ = *(ulonglong *)(pauVar7[2] + 8);
          auVar44._0_8_ = *(ulonglong *)(*pauVar7 + 8);
          auVar38._8_8_ = *(ulonglong *)pauVar7[3];
          auVar38._0_8_ = *(ulonglong *)pauVar7[1];
          auVar34._8_8_ = *(ulonglong *)(pauVar7[3] + 8);
          auVar34._0_8_ = *(ulonglong *)(pauVar7[1] + 8);
          auVar47._0_8_ = SUB168(auVar40 ^ auVar13,0) >> 7;
          auVar47._8_8_ = SUB168(auVar40 ^ auVar13,8) >> 7;
          auVar50._0_8_ = SUB168(auVar44 ^ auVar13,0) >> 7;
          auVar50._8_8_ = SUB168(auVar44 ^ auVar13,8) >> 7;
          auVar46._0_8_ = *(ulonglong *)(pauVar7[-4] + 8) >> 6;
          auVar46._8_8_ = *(ulonglong *)(pauVar7[-2] + 8) >> 6;
          auVar45._0_8_ = *(ulonglong *)(*pauVar7 + 8) >> 6;
          auVar45._8_8_ = *(ulonglong *)(pauVar7[2] + 8) >> 6;
          auVar16 = (auVar46 | auVar47) & _DAT_14001f3a0;
          auVar46 = (auVar45 | auVar50) & _DAT_14001f3a0;
          auVar48._0_8_ = SUB168(auVar29 ^ auVar13,0) >> 7;
          auVar48._8_8_ = SUB168(auVar29 ^ auVar13,8) >> 7;
          auVar51._0_8_ = SUB168(auVar38 ^ auVar13,0) >> 7;
          auVar51._8_8_ = SUB168(auVar38 ^ auVar13,8) >> 7;
          auVar30._0_8_ = *(ulonglong *)pauVar7[-3] >> 6;
          auVar30._8_8_ = *(ulonglong *)pauVar7[-1] >> 6;
          auVar39._0_8_ = *(ulonglong *)pauVar7[1] >> 6;
          auVar39._8_8_ = *(ulonglong *)pauVar7[3] >> 6;
          auVar31 = (auVar30 | auVar48) & _DAT_14001f3a0;
          auVar40 = (auVar39 | auVar51) & _DAT_14001f3a0;
          auVar14._0_8_ = SUB168(auVar22 ^ auVar13,0) >> 7;
          auVar14._8_8_ = SUB168(auVar22 ^ auVar13,8) >> 7;
          auVar18._0_8_ = SUB168(auVar34 ^ auVar13,0) >> 7;
          auVar18._8_8_ = SUB168(auVar34 ^ auVar13,8) >> 7;
          auVar23._0_8_ = *(ulonglong *)(pauVar7[-3] + 8) >> 6;
          auVar23._8_8_ = *(ulonglong *)(pauVar7[-1] + 8) >> 6;
          auVar35._0_8_ = *(ulonglong *)(pauVar7[1] + 8) >> 6;
          auVar35._8_8_ = *(ulonglong *)(pauVar7[3] + 8) >> 6;
          auVar24 = (auVar23 | auVar14) & _DAT_14001f3a0;
          lVar21 = auVar24._0_8_ + auVar31._0_8_ + auVar16._0_8_ + auVar20._0_8_ + lVar21;
          lVar28 = auVar24._8_8_ + auVar31._8_8_ + auVar16._8_8_ + auVar20._8_8_ + lVar28;
          auVar16 = (auVar35 | auVar18) & _DAT_14001f3a0;
          lVar33 = auVar16._0_8_ + auVar40._0_8_ + auVar46._0_8_ + auVar43._0_8_ + lVar33;
          lVar36 = auVar16._8_8_ + auVar40._8_8_ + auVar46._8_8_ + auVar43._8_8_ + lVar36;
          pauVar7 = pauVar7 + 8;
          uVar3 = uVar3 - 4;
        } while (uVar3 != 0);
        uVar3 = lVar36 + lVar28 + lVar33 + lVar21;
        if (uVar11 == uVar12) goto LAB_140008912;
      }
      do {
        auVar16 = *pauVar5;
        auVar20 = pauVar5[1];
        auVar32._0_8_ = SUB168(auVar20 ^ auVar13,0) >> 7;
        auVar32._8_8_ = SUB168(auVar20 ^ auVar13,8) >> 7;
        auVar25._0_8_ = SUB168(auVar16 ^ auVar13,0) >> 7;
        auVar25._8_8_ = SUB168(auVar16 ^ auVar13,8) >> 7;
        auVar19._0_8_ = auVar20._0_8_ >> 6;
        auVar19._8_8_ = auVar20._8_8_ >> 6;
        auVar15._0_8_ = auVar16._0_8_ >> 6;
        auVar15._8_8_ = auVar16._8_8_ >> 6;
        auVar20 = (auVar19 | auVar32) & _DAT_14001f3a0;
        auVar16 = (auVar15 | auVar25) & _DAT_14001f3a0;
        uVar3 = uVar3 + auVar16._8_8_ + auVar20._8_8_ + auVar16._0_8_ + auVar20._0_8_;
        pauVar5 = pauVar5 + 2;
      } while (pauVar5 != (undefined1 (*) [16])(*pauVar8 + (uint)((int)uVar10 << 5)));
    }
LAB_140008912:
    uVar4 = uVar4 - uVar9;
    uVar2 = (uint)uVar9 & 3;
    lVar6 = (((uVar3 >> 8 & 0xff00ff00ff00ff) + (uVar3 & 0xff00ff00ff00ff)) * 0x1000100010001 >>
            0x30) + lVar6;
    pauVar7 = (undefined1 (*) [16])(*pauVar8 + (uVar9 & 0xffffffff) * 8);
    if ((uVar9 & 3) != 0) {
      uVar9 = (ulonglong)((uint)uVar9 & 0xfc);
      uVar4 = (*(ulonglong *)(*pauVar8 + uVar9 * 8) >> 6 |
              ~*(ulonglong *)(*pauVar8 + uVar9 * 8) >> 7) & 0x101010101010101;
      if ((uVar2 != 1) &&
         (uVar4 = uVar4 + ((*(ulonglong *)(*pauVar8 + uVar9 * 8 + 8) >> 6 |
                           ~*(ulonglong *)(*pauVar8 + uVar9 * 8 + 8) >> 7) & 0x101010101010101),
         uVar2 != 2)) {
        uVar4 = uVar4 + ((*(ulonglong *)(pauVar8[1] + uVar9 * 8) >> 6 |
                         ~*(ulonglong *)(pauVar8[1] + uVar9 * 8) >> 7) & 0x101010101010101);
      }
      return (((uVar4 >> 8 & 0x700ff00ff00ff) + (uVar4 & 0xff00ff00ff00ff)) * 0x1000100010001 >>
             0x30) + lVar6;
    }
  } while( true );
}


// Function: FUN_140008c80

undefined8
FUN_140008c80(undefined8 param_1,longlong param_2,int param_3,longlong param_4,undefined8 param_5)

{
  undefined8 uVar1;
  
  if (param_3 != 0x110000) {
    uVar1 = (**(code **)(param_2 + 0x20))(param_1,param_3);
    if ((char)uVar1 != '\0') {
      return CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
    }
  }
  if (param_4 == 0) {
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x000140008ccf. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar1 = (**(code **)(param_2 + 0x18))(param_1,param_4,param_5);
  return uVar1;
}


// Function: FUN_140008ce0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1 FUN_140008ce0(undefined8 *param_1,byte *param_2,byte *param_3)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  undefined8 uVar4;
  undefined1 uVar5;
  ulonglong uVar6;
  byte *pbVar7;
  ushort uVar8;
  byte *pbVar9;
  uint uVar10;
  byte *pbVar11;
  ushort uVar12;
  ushort uVar13;
  uint uVar15;
  ulonglong uVar16;
  char cVar20;
  char cVar21;
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  longlong lVar22;
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  char cVar26;
  char cVar28;
  char cVar29;
  char cVar30;
  char cVar31;
  char cVar32;
  char cVar33;
  char cVar34;
  undefined1 auVar27 [16];
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar49 [16];
  undefined1 auVar50 [16];
  undefined1 auVar51 [16];
  undefined1 auVar52 [16];
  undefined1 auVar53 [16];
  undefined1 auVar54 [16];
  undefined1 auVar55 [16];
  undefined1 auVar56 [16];
  undefined1 auVar57 [16];
  uint uVar14;
  
  uVar3 = *(uint *)(param_1 + 2);
  if ((uVar3 & 0x18000000) != 0) {
    if ((uVar3 & 0x10000000) == 0) {
      if (param_3 < (byte *)0x20) {
        if (param_3 == (byte *)0x0) {
          param_3 = (byte *)0x0;
          uVar16 = 0;
        }
        else {
          if ((byte *)0x3 < param_3) {
            uVar10 = (uint)param_3 & 0x1c;
            pbVar7 = (byte *)(ulonglong)uVar10;
            cVar26 = DAT_14001f380;
            auVar17[0] = -(cVar26 < (char)*(undefined2 *)param_2);
            cVar28 = DAT_14001f380._1_1_;
            cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)param_2 >> 8));
            cVar29 = DAT_14001f380._2_1_;
            cVar30 = DAT_14001f380._3_1_;
            cVar31 = DAT_14001f380._4_1_;
            cVar32 = DAT_14001f380._5_1_;
            cVar33 = DAT_14001f380._6_1_;
            cVar34 = DAT_14001f380._7_1_;
            cVar21 = -(cVar34 < '\0');
            auVar17._8_8_ =
                 (undefined8)
                 (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21),
                                                                        -(cVar33 < '\0')),
                                                               -(cVar33 < '\0')),-(cVar32 < '\0')),
                                             -(cVar32 < '\0')),-(cVar31 < '\0')),
                           CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8);
            auVar17[7] = -(cVar30 < '\0');
            auVar17[6] = -(cVar30 < '\0');
            auVar17[5] = -(cVar29 < '\0');
            auVar17[4] = -(cVar29 < '\0');
            auVar17[3] = cVar20;
            auVar17[2] = cVar20;
            auVar17[1] = auVar17[0];
            auVar17 = pshuflw(auVar17,auVar17,0xd4);
            auVar18._12_4_ = auVar17._12_4_;
            auVar18._0_8_ = auVar17._0_8_;
            auVar18._8_4_ = auVar17._4_4_;
            auVar19 = auVar18 & _DAT_14001f390;
            auVar23[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 2));
            cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 2) >> 8));
            cVar21 = -(cVar34 < '\0');
            auVar23._8_8_ =
                 (undefined8)
                 (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21),
                                                                        -(cVar33 < '\0')),
                                                               -(cVar33 < '\0')),-(cVar32 < '\0')),
                                             -(cVar32 < '\0')),-(cVar31 < '\0')),
                           CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8);
            auVar23[7] = -(cVar30 < '\0');
            auVar23[6] = -(cVar30 < '\0');
            auVar23[5] = -(cVar29 < '\0');
            auVar23[4] = -(cVar29 < '\0');
            auVar23[3] = cVar20;
            auVar23[2] = cVar20;
            auVar23[1] = auVar23[0];
            auVar17 = pshuflw(auVar23,auVar23,0xd4);
            auVar24._12_4_ = auVar17._12_4_;
            auVar24._0_8_ = auVar17._0_8_;
            auVar24._8_4_ = auVar17._4_4_;
            auVar25 = auVar24 & _DAT_14001f390;
            if (pbVar7 != &DAT_00000004) {
              auVar35[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 4));
              cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 4) >> 8));
              cVar21 = -(cVar34 < '\0');
              auVar35._8_8_ =
                   (undefined8)
                   (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21),
                                                                          -(cVar33 < '\0')),
                                                                 -(cVar33 < '\0')),-(cVar32 < '\0'))
                                               ,-(cVar32 < '\0')),-(cVar31 < '\0')),
                             CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8);
              auVar35[7] = -(cVar30 < '\0');
              auVar35[6] = -(cVar30 < '\0');
              auVar35[5] = -(cVar29 < '\0');
              auVar35[4] = -(cVar29 < '\0');
              auVar35[3] = cVar20;
              auVar35[2] = cVar20;
              auVar35[1] = auVar35[0];
              auVar17 = pshuflw(auVar35,auVar35,0xd4);
              auVar36._12_4_ = auVar17._12_4_;
              auVar36._0_8_ = auVar17._0_8_;
              auVar36._8_4_ = auVar17._4_4_;
              auVar47[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 6));
              cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 6) >> 8));
              cVar21 = -(cVar34 < '\0');
              auVar47._8_8_ =
                   (undefined8)
                   (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21),
                                                                          -(cVar33 < '\0')),
                                                                 -(cVar33 < '\0')),-(cVar32 < '\0'))
                                               ,-(cVar32 < '\0')),-(cVar31 < '\0')),
                             CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8);
              auVar47[7] = -(cVar30 < '\0');
              auVar47[6] = -(cVar30 < '\0');
              auVar47[5] = -(cVar29 < '\0');
              auVar47[4] = -(cVar29 < '\0');
              auVar47[3] = cVar20;
              auVar47[2] = cVar20;
              auVar47[1] = auVar47[0];
              auVar17 = pshuflw(auVar47,auVar47,0xd4);
              auVar48._12_4_ = auVar17._12_4_;
              auVar48._0_8_ = auVar17._0_8_;
              auVar48._8_4_ = auVar17._4_4_;
              lVar22 = auVar19._8_8_;
              auVar19._0_8_ = auVar19._0_8_ + SUB168(auVar36 & _DAT_14001f390,0);
              auVar19._8_8_ = lVar22 + SUB168(auVar36 & _DAT_14001f390,8);
              lVar22 = auVar25._8_8_;
              auVar25._0_8_ = auVar25._0_8_ + SUB168(auVar48 & _DAT_14001f390,0);
              auVar25._8_8_ = lVar22 + SUB168(auVar48 & _DAT_14001f390,8);
              if (uVar10 != 8) {
                auVar37[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 8));
                cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 8) >> 8));
                cVar21 = -(cVar34 < '\0');
                auVar37._8_8_ =
                     (undefined8)
                     (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21),
                                                                            -(cVar33 < '\0')),
                                                                   -(cVar33 < '\0')),
                                                          -(cVar32 < '\0')),-(cVar32 < '\0')),
                                        -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8);
                auVar37[7] = -(cVar30 < '\0');
                auVar37[6] = -(cVar30 < '\0');
                auVar37[5] = -(cVar29 < '\0');
                auVar37[4] = -(cVar29 < '\0');
                auVar37[3] = cVar20;
                auVar37[2] = cVar20;
                auVar37[1] = auVar37[0];
                auVar17 = pshuflw(auVar37,auVar37,0xd4);
                auVar38._12_4_ = auVar17._12_4_;
                auVar38._0_8_ = auVar17._0_8_;
                auVar38._8_4_ = auVar17._4_4_;
                auVar49[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 10));
                cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 10) >> 8));
                cVar21 = -(cVar34 < '\0');
                auVar49._8_8_ =
                     (undefined8)
                     (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21),
                                                                            -(cVar33 < '\0')),
                                                                   -(cVar33 < '\0')),
                                                          -(cVar32 < '\0')),-(cVar32 < '\0')),
                                        -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8);
                auVar49[7] = -(cVar30 < '\0');
                auVar49[6] = -(cVar30 < '\0');
                auVar49[5] = -(cVar29 < '\0');
                auVar49[4] = -(cVar29 < '\0');
                auVar49[3] = cVar20;
                auVar49[2] = cVar20;
                auVar49[1] = auVar49[0];
                auVar17 = pshuflw(auVar49,auVar49,0xd4);
                auVar50._12_4_ = auVar17._12_4_;
                auVar50._0_8_ = auVar17._0_8_;
                auVar50._8_4_ = auVar17._4_4_;
                auVar19._0_8_ = auVar19._0_8_ + SUB168(auVar38 & _DAT_14001f390,0);
                auVar19._8_8_ = auVar19._8_8_ + SUB168(auVar38 & _DAT_14001f390,8);
                auVar25._0_8_ = auVar25._0_8_ + SUB168(auVar50 & _DAT_14001f390,0);
                auVar25._8_8_ = auVar25._8_8_ + SUB168(auVar50 & _DAT_14001f390,8);
                if (uVar10 != 0xc) {
                  auVar39[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0xc));
                  cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0xc) >> 8));
                  cVar21 = -(cVar34 < '\0');
                  auVar39._8_8_ =
                       (undefined8)
                       (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21
                                                                                      ),
                                                                              -(cVar33 < '\0')),
                                                                     -(cVar33 < '\0')),
                                                            -(cVar32 < '\0')),-(cVar32 < '\0')),
                                          -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8)
                  ;
                  auVar39[7] = -(cVar30 < '\0');
                  auVar39[6] = -(cVar30 < '\0');
                  auVar39[5] = -(cVar29 < '\0');
                  auVar39[4] = -(cVar29 < '\0');
                  auVar39[3] = cVar20;
                  auVar39[2] = cVar20;
                  auVar39[1] = auVar39[0];
                  auVar17 = pshuflw(auVar39,auVar39,0xd4);
                  auVar40._12_4_ = auVar17._12_4_;
                  auVar40._0_8_ = auVar17._0_8_;
                  auVar40._8_4_ = auVar17._4_4_;
                  auVar51[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0xe));
                  cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0xe) >> 8));
                  cVar21 = -(cVar34 < '\0');
                  auVar51._8_8_ =
                       (undefined8)
                       (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,cVar21
                                                                                      ),
                                                                              -(cVar33 < '\0')),
                                                                     -(cVar33 < '\0')),
                                                            -(cVar32 < '\0')),-(cVar32 < '\0')),
                                          -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21)) >> 8)
                  ;
                  auVar51[7] = -(cVar30 < '\0');
                  auVar51[6] = -(cVar30 < '\0');
                  auVar51[5] = -(cVar29 < '\0');
                  auVar51[4] = -(cVar29 < '\0');
                  auVar51[3] = cVar20;
                  auVar51[2] = cVar20;
                  auVar51[1] = auVar51[0];
                  auVar17 = pshuflw(auVar51,auVar51,0xd4);
                  auVar52._12_4_ = auVar17._12_4_;
                  auVar52._0_8_ = auVar17._0_8_;
                  auVar52._8_4_ = auVar17._4_4_;
                  auVar19._0_8_ = auVar19._0_8_ + SUB168(auVar40 & _DAT_14001f390,0);
                  auVar19._8_8_ = auVar19._8_8_ + SUB168(auVar40 & _DAT_14001f390,8);
                  auVar25._0_8_ = auVar25._0_8_ + SUB168(auVar52 & _DAT_14001f390,0);
                  auVar25._8_8_ = auVar25._8_8_ + SUB168(auVar52 & _DAT_14001f390,8);
                  if (uVar10 != 0x10) {
                    auVar41[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0x10));
                    cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0x10) >> 8));
                    cVar21 = -(cVar34 < '\0');
                    auVar41._8_8_ =
                         (undefined8)
                         (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,
                                                  cVar21),-(cVar33 < '\0')),-(cVar33 < '\0')),
                                                  -(cVar32 < '\0')),-(cVar32 < '\0')),
                                            -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21)) >>
                         8);
                    auVar41[7] = -(cVar30 < '\0');
                    auVar41[6] = -(cVar30 < '\0');
                    auVar41[5] = -(cVar29 < '\0');
                    auVar41[4] = -(cVar29 < '\0');
                    auVar41[3] = cVar20;
                    auVar41[2] = cVar20;
                    auVar41[1] = auVar41[0];
                    auVar17 = pshuflw(auVar41,auVar41,0xd4);
                    auVar42._12_4_ = auVar17._12_4_;
                    auVar42._0_8_ = auVar17._0_8_;
                    auVar42._8_4_ = auVar17._4_4_;
                    auVar53[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0x12));
                    cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0x12) >> 8));
                    cVar21 = -(cVar34 < '\0');
                    auVar53._8_8_ =
                         (undefined8)
                         (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,
                                                  cVar21),-(cVar33 < '\0')),-(cVar33 < '\0')),
                                                  -(cVar32 < '\0')),-(cVar32 < '\0')),
                                            -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21)) >>
                         8);
                    auVar53[7] = -(cVar30 < '\0');
                    auVar53[6] = -(cVar30 < '\0');
                    auVar53[5] = -(cVar29 < '\0');
                    auVar53[4] = -(cVar29 < '\0');
                    auVar53[3] = cVar20;
                    auVar53[2] = cVar20;
                    auVar53[1] = auVar53[0];
                    auVar17 = pshuflw(auVar53,auVar53,0xd4);
                    auVar54._12_4_ = auVar17._12_4_;
                    auVar54._0_8_ = auVar17._0_8_;
                    auVar54._8_4_ = auVar17._4_4_;
                    auVar19._0_8_ = auVar19._0_8_ + SUB168(auVar42 & _DAT_14001f390,0);
                    auVar19._8_8_ = auVar19._8_8_ + SUB168(auVar42 & _DAT_14001f390,8);
                    auVar25._0_8_ = auVar25._0_8_ + SUB168(auVar54 & _DAT_14001f390,0);
                    auVar25._8_8_ = auVar25._8_8_ + SUB168(auVar54 & _DAT_14001f390,8);
                    if (uVar10 != 0x14) {
                      auVar43[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0x14));
                      cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0x14) >> 8));
                      cVar21 = -(cVar34 < '\0');
                      auVar43._8_8_ =
                           (undefined8)
                           (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,
                                                  cVar21),-(cVar33 < '\0')),-(cVar33 < '\0')),
                                                  -(cVar32 < '\0')),-(cVar32 < '\0')),
                                              -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21))
                           >> 8);
                      auVar43[7] = -(cVar30 < '\0');
                      auVar43[6] = -(cVar30 < '\0');
                      auVar43[5] = -(cVar29 < '\0');
                      auVar43[4] = -(cVar29 < '\0');
                      auVar43[3] = cVar20;
                      auVar43[2] = cVar20;
                      auVar43[1] = auVar43[0];
                      auVar17 = pshuflw(auVar43,auVar43,0xd4);
                      auVar44._12_4_ = auVar17._12_4_;
                      auVar44._0_8_ = auVar17._0_8_;
                      auVar44._8_4_ = auVar17._4_4_;
                      auVar55[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0x16));
                      cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0x16) >> 8));
                      cVar21 = -(cVar34 < '\0');
                      auVar55._8_8_ =
                           (undefined8)
                           (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,
                                                  cVar21),-(cVar33 < '\0')),-(cVar33 < '\0')),
                                                  -(cVar32 < '\0')),-(cVar32 < '\0')),
                                              -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21))
                           >> 8);
                      auVar55[7] = -(cVar30 < '\0');
                      auVar55[6] = -(cVar30 < '\0');
                      auVar55[5] = -(cVar29 < '\0');
                      auVar55[4] = -(cVar29 < '\0');
                      auVar55[3] = cVar20;
                      auVar55[2] = cVar20;
                      auVar55[1] = auVar55[0];
                      auVar17 = pshuflw(auVar55,auVar55,0xd4);
                      auVar56._12_4_ = auVar17._12_4_;
                      auVar56._0_8_ = auVar17._0_8_;
                      auVar56._8_4_ = auVar17._4_4_;
                      auVar19._0_8_ = auVar19._0_8_ + SUB168(auVar44 & _DAT_14001f390,0);
                      auVar19._8_8_ = auVar19._8_8_ + SUB168(auVar44 & _DAT_14001f390,8);
                      auVar25._0_8_ = auVar25._0_8_ + SUB168(auVar56 & _DAT_14001f390,0);
                      auVar25._8_8_ = auVar25._8_8_ + SUB168(auVar56 & _DAT_14001f390,8);
                      if (uVar10 != 0x18) {
                        auVar45[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0x18));
                        cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0x18) >> 8));
                        cVar21 = -(cVar34 < '\0');
                        auVar45._8_8_ =
                             (undefined8)
                             (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,
                                                  cVar21),-(cVar33 < '\0')),-(cVar33 < '\0')),
                                                  -(cVar32 < '\0')),-(cVar32 < '\0')),
                                                -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21))
                             >> 8);
                        auVar45[7] = -(cVar30 < '\0');
                        auVar45[6] = -(cVar30 < '\0');
                        auVar45[5] = -(cVar29 < '\0');
                        auVar45[4] = -(cVar29 < '\0');
                        auVar45[3] = cVar20;
                        auVar45[2] = cVar20;
                        auVar45[1] = auVar45[0];
                        auVar17 = pshuflw(auVar45,auVar45,0xd4);
                        auVar46._12_4_ = auVar17._12_4_;
                        auVar46._0_8_ = auVar17._0_8_;
                        auVar46._8_4_ = auVar17._4_4_;
                        auVar57[0] = -(cVar26 < (char)*(undefined2 *)(param_2 + 0x1a));
                        cVar20 = -(cVar28 < (char)((ushort)*(undefined2 *)(param_2 + 0x1a) >> 8));
                        cVar21 = -(cVar34 < '\0');
                        auVar57._8_8_ =
                             (undefined8)
                             (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar21,
                                                  cVar21),-(cVar33 < '\0')),-(cVar33 < '\0')),
                                                  -(cVar32 < '\0')),-(cVar32 < '\0')),
                                                -(cVar31 < '\0')),CONCAT11(-(cVar31 < '\0'),cVar21))
                             >> 8);
                        auVar57[7] = -(cVar30 < '\0');
                        auVar57[6] = -(cVar30 < '\0');
                        auVar57[5] = -(cVar29 < '\0');
                        auVar57[4] = -(cVar29 < '\0');
                        auVar57[3] = cVar20;
                        auVar57[2] = cVar20;
                        auVar57[1] = auVar57[0];
                        auVar17 = pshuflw(_DAT_14001f380,auVar57,0xd4);
                        auVar27._12_4_ = auVar17._12_4_;
                        auVar27._0_8_ = auVar17._0_8_;
                        auVar27._8_4_ = auVar17._4_4_;
                        auVar19._0_8_ = auVar19._0_8_ + SUB168(auVar46 & _DAT_14001f390,0);
                        auVar19._8_8_ = auVar19._8_8_ + SUB168(auVar46 & _DAT_14001f390,8);
                        auVar25._0_8_ = auVar25._0_8_ + SUB168(auVar27 & _DAT_14001f390,0);
                        auVar25._8_8_ = auVar25._8_8_ + SUB168(auVar27 & _DAT_14001f390,8);
                      }
                    }
                  }
                }
              }
            }
            uVar16 = auVar19._8_8_ + auVar25._8_8_ + auVar19._0_8_ + auVar25._0_8_;
            goto LAB_140009007;
          }
          uVar16 = 0;
          pbVar7 = (byte *)0x0;
          do {
            uVar16 = uVar16 + (-0x41 < (char)param_2[(longlong)pbVar7]);
            pbVar7 = pbVar7 + 1;
LAB_140009007:
          } while (param_3 != pbVar7);
        }
      }
      else {
        uVar16 = FUN_140008730((longlong)param_2,(longlong)param_3);
      }
    }
    else {
      uVar16 = (ulonglong)*(ushort *)((longlong)param_1 + 0x16);
      if (uVar16 == 0) {
        param_3 = (byte *)0x0;
      }
      else {
        pbVar9 = param_3 + (longlong)param_2;
        param_3 = (byte *)0x0;
        uVar6 = uVar16;
        pbVar7 = param_2;
        do {
          if (pbVar7 == pbVar9) goto LAB_140008db7;
          bVar1 = *pbVar7;
          if ((char)bVar1 < '\0') {
            if (bVar1 < 0xe0) {
              pbVar11 = pbVar7 + 2;
            }
            else if (bVar1 < 0xf0) {
              pbVar11 = pbVar7 + 3;
            }
            else {
              pbVar11 = pbVar7 + 4;
            }
          }
          else {
            pbVar11 = pbVar7 + 1;
          }
          param_3 = param_3 + ((longlong)pbVar11 - (longlong)pbVar7);
          uVar6 = uVar6 - 1;
          pbVar7 = pbVar11;
        } while (uVar6 != 0);
      }
      uVar6 = 0;
LAB_140008db7:
      uVar16 = uVar16 - uVar6;
    }
    uVar2 = *(ushort *)((longlong)param_1 + 0x14);
    if (uVar16 < uVar2) {
      uVar10 = (uint)uVar2 - (int)uVar16;
      switch(uVar3 >> 0x1d & 3) {
      default:
        uVar15 = 0;
        break;
      case 1:
        uVar15 = uVar10;
        break;
      case 2:
        uVar15 = (uVar10 & 0xffff) >> 1;
      }
      uVar4 = *param_1;
      lVar22 = param_1[1];
      uVar14 = uVar15 + 1;
      while (uVar12 = (short)uVar14 - 1, uVar14 = (uint)uVar12, uVar12 != 0) {
        cVar20 = (**(code **)(lVar22 + 0x20))(uVar4,uVar3 & 0x1fffff);
        if (cVar20 != '\0') {
          return 1;
        }
      }
      cVar20 = (**(code **)(lVar22 + 0x18))(uVar4,param_2,param_3);
      if (cVar20 != '\0') {
        return 1;
      }
      uVar13 = (short)uVar10 - (short)uVar15;
      uVar12 = 0xffff;
      do {
        uVar8 = uVar13;
        if ((ushort)(uVar12 + (((short)uVar15 + (short)uVar16) - uVar2)) == -1) break;
        cVar20 = (**(code **)(lVar22 + 0x20))(uVar4,uVar3 & 0x1fffff);
        uVar8 = uVar12 + 1;
        uVar12 = uVar8;
      } while (cVar20 == '\0');
      return uVar8 < uVar13;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x00014000907a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar5 = (**(code **)(param_1[1] + 0x18))(*param_1,param_2,param_3,*(code **)(param_1[1] + 0x18));
  return uVar5;
}


// Function: FUN_140009150

undefined8 FUN_140009150(undefined8 param_1,longlong param_2,longlong *param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  undefined2 uVar5;
  undefined8 uVar6;
  short sVar7;
  undefined2 uVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  longlong *plVar12;
  undefined8 local_58;
  longlong local_50;
  undefined8 local_48;
  
  local_48 = 0xe0000020;
  lVar2 = param_3[4];
  local_58 = param_1;
  local_50 = param_2;
  if (lVar2 == 0) {
    lVar2 = param_3[3];
    if (lVar2 != 0) {
      lVar3 = param_3[2];
      lVar4 = *param_3;
      lVar10 = 0;
      uVar9 = 0;
      do {
        if ((*(longlong *)(lVar4 + 8 + lVar10) != 0) &&
           (uVar6 = (**(code **)(local_50 + 0x18))(local_58,*(undefined8 *)(lVar4 + lVar10)),
           (char)uVar6 != '\0')) goto LAB_1400092f7;
        puVar1 = (undefined8 *)(lVar3 + lVar10);
        uVar6 = (*(code *)puVar1[1])(*puVar1,&local_58);
        if ((char)uVar6 != '\0') goto LAB_1400092f7;
        lVar10 = lVar10 + 0x10;
        uVar9 = uVar9 + 1;
      } while (puVar1 + 2 != (undefined8 *)(lVar2 * 0x10 + lVar3));
      goto LAB_1400092ef;
    }
    lVar2 = param_3[1];
  }
  else {
    lVar3 = param_3[5];
    if (lVar3 != 0) {
      lVar4 = param_3[2];
      plVar12 = (longlong *)(*param_3 + 8);
      lVar10 = 0;
      uVar9 = 0;
      do {
        if ((*plVar12 != 0) &&
           (uVar6 = (**(code **)(local_50 + 0x18))(local_58,plVar12[-1]), (char)uVar6 != '\0')) {
LAB_1400092f7:
          return CONCAT71((int7)((ulonglong)uVar6 >> 8),1);
        }
        sVar7 = *(short *)(lVar2 + 0x10 + lVar10);
        if (sVar7 == 0) {
          uVar5 = *(undefined2 *)(lVar2 + 0x12 + lVar10);
          sVar7 = *(short *)(lVar2 + lVar10);
joined_r0x00014000921e:
          if (sVar7 != 2) goto LAB_1400091f7;
LAB_140009220:
          uVar8 = 0;
        }
        else {
          if (sVar7 != 1) {
            uVar5 = 0;
            sVar7 = *(short *)(lVar2 + lVar10);
            goto joined_r0x00014000921e;
          }
          uVar5 = *(undefined2 *)(lVar4 + 8 + *(longlong *)(lVar2 + 0x18 + lVar10) * 0x10);
          sVar7 = *(short *)(lVar2 + lVar10);
          if (sVar7 == 2) goto LAB_140009220;
LAB_1400091f7:
          if (sVar7 == 1) {
            uVar8 = *(undefined2 *)(lVar4 + 8 + *(longlong *)(lVar2 + 8 + lVar10) * 0x10);
          }
          else {
            uVar8 = *(undefined2 *)(lVar2 + 2 + lVar10);
          }
        }
        lVar11 = *(longlong *)(lVar2 + 0x20 + lVar10) * 0x10;
        local_48 = CONCAT26(uVar8,CONCAT24(uVar5,*(undefined4 *)(lVar2 + 0x28 + lVar10)));
        uVar6 = (**(code **)(lVar4 + 8 + lVar11))(*(undefined8 *)(lVar4 + lVar11),&local_58);
        if ((char)uVar6 != '\0') goto LAB_1400092f7;
        plVar12 = plVar12 + 2;
        lVar10 = lVar10 + 0x30;
        uVar9 = uVar9 + 1;
      } while (lVar3 * 0x30 != lVar10);
LAB_1400092ef:
      if ((ulonglong)param_3[1] <= uVar9) {
        return 0;
      }
      goto LAB_14000930d;
    }
    lVar2 = param_3[1];
  }
  uVar9 = 0;
  if (lVar2 == 0) {
    return 0;
  }
LAB_14000930d:
  uVar6 = (**(code **)(local_50 + 0x18))
                    (local_58,*(undefined8 *)(*param_3 + uVar9 * 0x10),
                     *(undefined8 *)(*param_3 + 8 + uVar9 * 0x10));
  if ((char)uVar6 == '\0') {
    return 0;
  }
  return CONCAT71((int7)((ulonglong)uVar6 >> 8),1);
}


// Function: FUN_140009350

void FUN_140009350(ulonglong param_1,undefined8 *param_2)

{
  bool bVar1;
  uint uVar2;
  ulonglong uVar3;
  int iVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong lVar7;
  undefined2 uStack_40;
  undefined2 uStack_3e;
  undefined1 auStack_3c [20];
  
  lVar7 = 0x14;
  uVar3 = param_1;
  if (999 < param_1) {
    lVar5 = 0x14;
    uVar6 = param_1;
    do {
      lVar7 = lVar5 + -4;
      uVar3 = uVar6 / 10000;
      iVar4 = (int)uVar6 + (int)uVar3 * -10000;
      uVar2 = (uint)(iVar4 * 0x147b) >> 0x13;
      *(undefined2 *)((longlong)&uStack_40 + lVar5) = *(undefined2 *)("0" + (ulonglong)uVar2 * 2);
      *(undefined2 *)(auStack_3c + lVar5 + -2) =
           *(undefined2 *)("0" + (ulonglong)(iVar4 + uVar2 * -100 & 0xffff) * 2);
      bVar1 = 9999999 < uVar6;
      lVar5 = lVar7;
      uVar6 = uVar3;
    } while (bVar1);
  }
  if (9 < uVar3) {
    iVar4 = (int)uVar3;
    uVar2 = ((uint)(uVar3 >> 2) & 0xffff) * 0x147b >> 0x11;
    uVar3 = (ulonglong)uVar2;
    *(undefined2 *)(auStack_3c + lVar7 + -2) =
         *(undefined2 *)("0" + (ulonglong)(iVar4 + uVar2 * -100 & 0xffff) * 2);
    lVar7 = lVar7 + -2;
  }
  if ((param_1 == 0) || (uVar3 != 0)) {
    auStack_3c[lVar7 + -1] =
         "0010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899library\\core\\src\\fmt\\mod.rs"
         [(ulonglong)((uint)uVar3 & 0xf) * 2];
    lVar7 = lVar7 + -1;
  }
  FUN_1400084c0(param_2,'\x01',(char *)0x1,0,auStack_3c + lVar7,0x14 - lVar7);
  return;
}


// Function: FUN_140009590

void FUN_140009590(uint *param_1,uint param_2,uint3 param_3)

{
  char cVar1;
  ulonglong uVar2;
  undefined1 uVar3;
  uint uVar4;
  undefined2 uStack_2e;
  undefined2 uStack_2c;
  undefined1 uStack_2a;
  char cStack_29;
  char cStack_28;
  char cStack_27;
  char cStack_26;
  char cStack_25;
  undefined2 uStack_24;
  undefined2 uStack_22;
  undefined1 uStack_20;
  char cStack_1f;
  char cStack_1e;
  char cStack_1d;
  char cStack_1c;
  char cStack_1b;
  undefined2 uStack_1a;
  
  switch(param_2) {
  case 0:
    *(undefined2 *)param_1 = 0x305c;
    break;
  case 1:
  case 2:
  case 3:
  case 4:
  case 5:
  case 6:
  case 7:
  case 8:
  case 0xb:
  case 0xc:
  case 0xe:
  case 0xf:
  case 0x10:
  case 0x11:
  case 0x12:
  case 0x13:
  case 0x14:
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
  case 0x23:
  case 0x24:
  case 0x25:
  case 0x26:
switchD_1400095b3_caseD_1:
    if ((((byte)param_3 & 0x2ff < param_2) == 0) ||
       (uVar2 = FUN_140009910(param_2), (char)uVar2 == '\0')) {
LAB_1400096ed:
      uVar2 = FUN_1400097e0(param_2);
      if ((char)uVar2 != '\0') {
        *param_1 = param_2;
        uVar3 = 0x81;
        cVar1 = -0x80;
        goto LAB_1400097cd;
      }
      uVar4 = 0x1f;
      if ((param_2 | 1) != 0) {
        for (; (param_2 | 1) >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar4 = (uVar4 ^ 0x1c) >> 2;
      cVar1 = (char)uVar4;
      uStack_2a = 0;
      uStack_2c = 0;
      cStack_29 = "0123456789abcdef"[param_2 >> 0x14];
      cStack_28 = "0123456789abcdef"[param_2 >> 0x10 & 0xf];
      cStack_27 = "0123456789abcdef"[param_2 >> 0xc & 0xf];
      cStack_26 = "0123456789abcdef"[param_2 >> 8 & 0xf];
      cStack_25 = "0123456789abcdef"[param_2 >> 4 & 0xf];
      uStack_24 = CONCAT11(0x7d,"0123456789abcdef"[param_2 & 0xf]);
      *(undefined2 *)((longlong)&uStack_2e + (ulonglong)uVar4) = 0x755c;
      *(undefined1 *)((longlong)&uStack_2c + (ulonglong)uVar4) = 0x7b;
      *(undefined2 *)(param_1 + 2) = uStack_24;
      *(ulonglong *)param_1 =
           CONCAT17(cStack_25,
                    CONCAT16(cStack_26,
                             CONCAT15(cStack_27,
                                      CONCAT14(cStack_28,
                                               CONCAT13(cStack_29,CONCAT12(uStack_2a,uStack_2c))))))
      ;
    }
    else {
      uVar4 = 0x1f;
      if ((param_2 | 1) != 0) {
        for (; (param_2 | 1) >> uVar4 == 0; uVar4 = uVar4 - 1) {
        }
      }
      uVar4 = (uVar4 ^ 0x1c) >> 2;
      cVar1 = (char)uVar4;
      uStack_20 = 0;
      uStack_22 = 0;
      cStack_1f = "0123456789abcdef"[param_2 >> 0x14];
      cStack_1e = "0123456789abcdef"[param_2 >> 0x10 & 0xf];
      cStack_1d = "0123456789abcdef"[param_2 >> 0xc & 0xf];
      cStack_1c = "0123456789abcdef"[param_2 >> 8 & 0xf];
      cStack_1b = "0123456789abcdef"[param_2 >> 4 & 0xf];
      uStack_1a = CONCAT11(0x7d,"0123456789abcdef"[param_2 & 0xf]);
      *(undefined2 *)((longlong)&uStack_24 + (ulonglong)uVar4) = 0x755c;
      *(undefined1 *)((longlong)&uStack_22 + (ulonglong)uVar4) = 0x7b;
      *(undefined2 *)(param_1 + 2) = uStack_1a;
      *(ulonglong *)param_1 =
           CONCAT17(cStack_1b,
                    CONCAT16(cStack_1c,
                             CONCAT15(cStack_1d,
                                      CONCAT14(cStack_1e,
                                               CONCAT13(cStack_1f,CONCAT12(uStack_20,uStack_22))))))
      ;
    }
    cVar1 = cVar1 + -2;
    uVar3 = 10;
    goto LAB_1400097cd;
  case 9:
    *(undefined2 *)param_1 = 0x745c;
    break;
  case 10:
    *(undefined2 *)param_1 = 0x6e5c;
    break;
  case 0xd:
    *(undefined2 *)param_1 = 0x725c;
    break;
  case 0x22:
    if (param_3 < 0x10000) goto LAB_1400096ed;
    *(undefined2 *)param_1 = 0x225c;
    break;
  case 0x27:
    if ((param_3 & 0x100) == 0) goto LAB_1400096ed;
    *(undefined2 *)param_1 = 0x275c;
    break;
  default:
    if (param_2 != 0x5c) goto switchD_1400095b3_caseD_1;
    *(undefined2 *)param_1 = 0x5c5c;
  }
  *(undefined8 *)((longlong)param_1 + 2) = 0;
  uVar3 = 2;
  cVar1 = '\0';
LAB_1400097cd:
  *(char *)(param_1 + 3) = cVar1;
  *(undefined1 *)((longlong)param_1 + 0xd) = uVar3;
  return;
}


// Function: FUN_1400097e0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_1400097e0(uint param_1)

{
  undefined8 in_RAX;
  ulonglong uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  
  if (param_1 < 0x20) {
    uVar1 = 0;
  }
  else {
    uVar1 = CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
    if (0x7e < param_1) {
      if (param_1 < 0x10000) {
        uVar1 = FUN_140009a10(param_1,&DAT_1400207a6,0x28,0x1400207f6,0x122,"",0x129);
        return uVar1;
      }
      if (param_1 < 0x20000) {
        uVar1 = FUN_140009a10(param_1,&DAT_140020498,0x2c,0x1400204f0,0xd0,&DAT_1400205c0,0x1e6);
        return uVar1;
      }
      auVar2._0_4_ = -(uint)(_DAT_14001f3e0 < (int)(param_1 + _DAT_14001f3b0 ^ _DAT_14001f3d0));
      auVar2._4_4_ = -(uint)(_UNK_14001f3e4 < (int)(param_1 + _UNK_14001f3b4 ^ _UNK_14001f3d4));
      auVar2._8_4_ = -(uint)(_UNK_14001f3e8 < (int)(param_1 + _UNK_14001f3b8 ^ _UNK_14001f3d8));
      auVar2._12_4_ = -(uint)(_UNK_14001f3ec < (int)(param_1 + _UNK_14001f3bc ^ _UNK_14001f3dc));
      auVar3._0_4_ = -(uint)(_DAT_14001f3f0 < (int)(param_1 + _DAT_14001f3c0 ^ _DAT_14001f3d0));
      auVar3._4_4_ = -(uint)(_UNK_14001f3f4 < (int)(param_1 + _UNK_14001f3c4 ^ _UNK_14001f3d4));
      auVar3._8_4_ = -(uint)(_UNK_14001f3f8 < (int)(param_1 - 0xe0100 ^ _UNK_14001f3d8));
      auVar3._12_4_ = -(uint)(_UNK_14001f3fc < (int)(param_1 ^ _UNK_14001f3dc));
      auVar2 = packssdw(auVar2,auVar3);
      return (ulonglong)
             CONCAT31((int3)((param_1 & 0x1ffffe) >> 8),
                      ((param_1 & 0x1ffffe) != 0x2b81e && (param_1 & 0x1fffe0) != 0x2a6e0) &&
                      ((((((((((((((((SUB161(auVar2 >> 7,0) & 1) == 0 &&
                                    (SUB161(auVar2 >> 0xf,0) & 1) == 0) &&
                                   (SUB161(auVar2 >> 0x17,0) & 1) == 0) &&
                                  (SUB161(auVar2 >> 0x1f,0) & 1) == 0) &&
                                 (SUB161(auVar2 >> 0x27,0) & 1) == 0) &&
                                (SUB161(auVar2 >> 0x2f,0) & 1) == 0) &&
                               (SUB161(auVar2 >> 0x37,0) & 1) == 0) &&
                              (SUB161(auVar2 >> 0x3f,0) & 1) == 0) &&
                             (SUB161(auVar2 >> 0x47,0) & 1) == 0) &&
                            (SUB161(auVar2 >> 0x4f,0) & 1) == 0) &&
                           (SUB161(auVar2 >> 0x57,0) & 1) == 0) &&
                          (SUB161(auVar2 >> 0x5f,0) & 1) == 0) &&
                         (SUB161(auVar2 >> 0x67,0) & 1) == 0) && (SUB161(auVar2 >> 0x6f,0) & 1) == 0
                        ) && (SUB161(auVar2 >> 0x77,0) & 1) == 0) && -1 < auVar2[0xf]));
    }
  }
  return uVar1;
}


// Function: FUN_140009910

ulonglong FUN_140009910(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  
  uVar1 = param_1 * 0x800;
  uVar3 = 0;
  lVar4 = 0x11;
  if (param_1 < 0x1182f) {
    lVar4 = 0;
  }
  lVar6 = lVar4 + 8;
  if (uVar1 < (uint)(*(int *)(&DAT_140020b30 + lVar4 * 4) << 0xb)) {
    lVar6 = lVar4;
  }
  lVar4 = lVar6 + 4;
  if (uVar1 < (uint)(*(int *)(&DAT_140020b20 + lVar6 * 4) << 0xb)) {
    lVar4 = lVar6;
  }
  lVar6 = lVar4 + 2;
  if (uVar1 < (uint)(*(int *)(&DAT_140020b18 + lVar4 * 4) << 0xb)) {
    lVar6 = lVar4;
  }
  lVar4 = lVar6 + 1;
  if (uVar1 < (uint)(*(int *)(&DAT_140020b14 + lVar6 * 4) << 0xb)) {
    lVar4 = lVar6;
  }
  lVar6 = lVar4 + 1;
  if (uVar1 < (uint)(*(int *)(&DAT_140020b14 + lVar4 * 4) << 0xb)) {
    lVar6 = lVar4;
  }
  uVar7 = (ulonglong)(*(int *)(&DAT_140020b10 + lVar6 * 4) << 0xb == uVar1) + lVar6 +
          (ulonglong)((uint)(*(int *)(&DAT_140020b10 + lVar6 * 4) << 0xb) < uVar1);
  uVar2 = (ulonglong)(*(uint *)(&DAT_140020b10 + uVar7 * 4) >> 0x15);
  uVar5 = 0x2ef;
  if ((0x20 < uVar7) ||
     (uVar5 = (ulonglong)(*(uint *)(&DAT_140020b14 + uVar7 * 4) >> 0x15), uVar7 != 0)) {
    uVar3 = *(uint *)(&DAT_140020b0c + uVar7 * 4) & 0x1fffff;
  }
  if (~uVar2 + uVar5 != 0) {
    uVar1 = 0;
    do {
      uVar1 = (byte)(&DAT_14001fb30)[uVar2] + uVar1;
      if (param_1 - uVar3 < uVar1) break;
      uVar2 = uVar2 + 1;
    } while (uVar5 - 1 != uVar2);
  }
  return uVar2 & 0xffffffffffffff01;
}


// Function: FUN_140009a10

ulonglong FUN_140009a10(uint param_1,byte *param_2,longlong param_3,longlong param_4,
                       ulonglong param_5,char *param_6,longlong param_7)

{
  code *pcVar1;
  char *pcVar2;
  byte *pbVar3;
  byte *pbVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  byte bVar9;
  char *pcVar10;
  ulonglong uVar11;
  
  pbVar3 = param_2;
  uVar5 = 0;
  do {
    pbVar4 = pbVar3 + 2;
    uVar8 = uVar5 + pbVar3[1];
    bVar9 = (byte)(param_1 >> 8);
    if (*pbVar3 == bVar9) {
      uVar11 = uVar8;
      if (uVar8 < uVar5) {
        FUN_14001d3d0(uVar5,uVar8,&PTR_s_library_core_src_unicode_printab_140020480);
        param_5 = uVar8;
      }
      else if (uVar8 <= param_5) {
        uVar11 = 0;
        while (pbVar3[1] != uVar11) {
          pcVar10 = (char *)(uVar5 + param_4 + uVar11);
          uVar11 = uVar11 + 1;
          if (*pcVar10 == (char)param_1) {
            return 0;
          }
        }
        goto LAB_140009a92;
      }
      FUN_14001d1e0(uVar11,param_5,&PTR_s_library_core_src_unicode_printab_140020480);
      goto LAB_140009b28;
    }
    if (bVar9 < *pbVar3) break;
LAB_140009a92:
    pbVar3 = pbVar4;
    uVar5 = uVar8;
  } while (pbVar4 != param_2 + param_3 * 2);
  pcVar10 = param_6 + param_7;
  uVar6 = param_1 & 0xffff;
  uVar5 = CONCAT71((int7)((ulonglong)pbVar4 >> 8),1);
  do {
    uVar7 = (uint)*param_6;
    pcVar2 = param_6 + 1;
    if (*param_6 < '\0') {
      if (param_6 + 1 == pcVar10) {
LAB_140009b28:
        FUN_14001d3e0(&PTR_s_library_core_src_unicode_printab_140020468);
        pcVar1 = (code *)swi(3);
        uVar5 = (*pcVar1)();
        return uVar5;
      }
      uVar7 = (uVar7 & 0x7f) << 8 | (uint)(byte)param_6[1];
      pcVar2 = param_6 + 2;
    }
    param_6 = pcVar2;
    uVar6 = uVar6 - uVar7;
    if (((int)uVar6 < 0) || (uVar5 = uVar5 ^ 1, param_6 == pcVar10)) {
      return uVar5;
    }
  } while( true );
}


// Function: FUN_140009b40

void FUN_140009b40(uint *param_1,undefined8 *param_2)

{
  undefined1 uVar1;
  byte *pbVar2;
  uint local_c;
  
  local_c = *param_1;
  if ((*(byte *)((longlong)param_2 + 0x13) & 0x18) != 0) {
    uVar1 = (undefined1)local_c;
    if (local_c < 0x80) {
      local_c = local_c & 0xff;
      pbVar2 = (byte *)0x1;
    }
    else if (local_c < 0x800) {
      local_c = (ushort)(CONCAT11(uVar1,(char)(local_c >> 6)) | 0xc0) & 0xffff3fff | 0x8000;
      pbVar2 = (byte *)0x2;
    }
    else if (local_c < 0x10000) {
      local_c = (CONCAT12(uVar1,CONCAT11((char)(local_c >> 6),(char)(local_c >> 0xc))) & 0xff3fff |
                0x80e0) & 0xff3fffff | 0x800000;
      pbVar2 = (byte *)0x3;
    }
    else {
      local_c = CONCAT13(uVar1,CONCAT12((char)(local_c >> 6),
                                        CONCAT11((char)(local_c >> 0xc),(char)(local_c >> 0x12)))) &
                0x3f3f3fff | 0x808080f0;
      pbVar2 = &DAT_00000004;
    }
    FUN_140008ce0(param_2,(byte *)&local_c,pbVar2);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x000140009b80. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(param_2[1] + 0x20))(*param_2,local_c,*(code **)(param_2[1] + 0x20));
  return;
}


// Function: FUN_140009c40

void FUN_140009c40(undefined8 *param_1,longlong param_2,ulonglong param_3)

{
  byte bVar1;
  char cVar2;
  byte bVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  undefined1 uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined1 uVar9;
  ulonglong uVar10;
  
  uVar8 = 0;
  if (0xe < param_3) {
    uVar8 = param_3 - 0xf;
  }
  if (param_3 != 0) {
    uVar4 = 0;
    do {
      bVar1 = *(byte *)(param_2 + uVar4);
      uVar7 = (ulonglong)bVar1;
      if ((char)bVar1 < '\0') {
        cVar2 = (&DAT_140023228)[uVar7];
        uVar9 = 1;
        if (cVar2 == '\x04') {
          if (uVar4 + 1 < param_3) {
            cVar2 = *(char *)(param_2 + uVar4 + 1);
            if (uVar7 == 0xf0) {
              if ((byte)(cVar2 + 0x70U) < 0x30) goto LAB_140009ddc;
            }
            else if (bVar1 == 0xf4) {
              if (cVar2 < -0x70) {
LAB_140009ddc:
                uVar7 = uVar4 + 2;
                if (uVar7 < param_3) {
                  if (-0x41 < *(char *)(param_2 + uVar7)) goto LAB_140009e18;
                  uVar10 = uVar4 + 3;
                  if (uVar10 < param_3) {
                    if (*(char *)(param_2 + uVar10) < -0x40) goto LAB_140009c80;
                    uVar6 = 3;
                    goto LAB_140009e1a;
                  }
                }
                goto LAB_140009e0f;
              }
            }
            else if (((byte)(bVar1 + 0xf) < 3) && (cVar2 < -0x40)) goto LAB_140009ddc;
            goto LAB_140009e14;
          }
LAB_140009e0f:
          uVar6 = (undefined1)uVar7;
          uVar9 = 0;
        }
        else if (cVar2 == '\x03') {
          if (param_3 <= uVar4 + 1) goto LAB_140009e0f;
          bVar3 = *(byte *)(param_2 + uVar4 + 1);
          if (uVar7 == 0xe0) {
            if ((bVar3 & 0xe0) == 0xa0) goto LAB_140009db8;
          }
          else if (bVar1 == 0xed) {
            if ((char)bVar3 < -0x60) {
LAB_140009db8:
              uVar10 = uVar4 + 2;
              if (param_3 <= uVar10) goto LAB_140009e0f;
              if (*(char *)(param_2 + uVar10) < -0x40) goto LAB_140009c80;
LAB_140009e18:
              uVar6 = 2;
              goto LAB_140009e1a;
            }
          }
          else if ((((byte)(bVar1 + 0x1f) < 0xc) ||
                   (uVar7 = (ulonglong)(bVar1 & 0xfe), (bVar1 & 0xfe) == 0xee)) &&
                  ((char)bVar3 < -0x40)) goto LAB_140009db8;
LAB_140009e14:
          uVar6 = 1;
        }
        else {
          if (cVar2 != '\x02') goto LAB_140009e14;
          uVar10 = uVar4 + 1;
          if (param_3 <= uVar10) goto LAB_140009e0f;
          uVar6 = 1;
          if (*(char *)(param_2 + uVar10) < -0x40) {
LAB_140009c80:
            uVar4 = uVar10 + 1;
            goto LAB_140009c86;
          }
        }
LAB_140009e1a:
        param_1[1] = uVar4;
        *(undefined1 *)(param_1 + 2) = uVar9;
        *(undefined1 *)((longlong)param_1 + 0x11) = uVar6;
        uVar5 = 1;
        goto LAB_140009e2a;
      }
      if ((-(int)uVar4 - (int)param_2 & 7U) == 0) {
        while ((uVar4 < uVar8 &&
               (((*(ulonglong *)(param_2 + 8 + uVar4) | *(ulonglong *)(param_2 + uVar4)) &
                0x8080808080808080) == 0))) {
          uVar4 = uVar4 + 0x10;
        }
        if (uVar4 < param_3) {
          while (-1 < *(char *)(param_2 + uVar4)) {
            uVar4 = uVar4 + 1;
            if (param_3 == uVar4) goto LAB_140009e03;
          }
        }
      }
      else {
        uVar4 = uVar4 + 1;
      }
LAB_140009c86:
    } while (uVar4 < param_3);
  }
LAB_140009e03:
  param_1[1] = param_2;
  param_1[2] = param_3;
  uVar5 = 0;
LAB_140009e2a:
  *param_1 = uVar5;
  return;
}


// Function: FUN_140009e40

longlong *
FUN_140009e40(longlong *param_1,longlong param_2,ulonglong param_3,undefined8 param_4,
             undefined *param_5)

{
  byte bVar1;
  undefined8 *puVar2;
  char cVar3;
  undefined1 uVar4;
  undefined8 uVar5;
  char *pcVar6;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined1 *local_68;
  undefined8 *local_60;
  undefined *local_58;
  undefined8 local_50;
  undefined1 local_41;
  
  uVar4 = 1;
  if ((char)param_1[1] == '\0') {
    puVar2 = (undefined8 *)*param_1;
    bVar1 = *(byte *)((longlong)param_1 + 9);
    if ((*(byte *)((longlong)puVar2 + 0x12) & 0x80) == 0) {
      pcVar6 = " { ";
      if (bVar1 != 0) {
        pcVar6 = ", ";
      }
      cVar3 = (**(code **)(puVar2[1] + 0x18))(*puVar2,pcVar6,bVar1 ^ 3);
      if (((cVar3 == '\0') &&
          (cVar3 = (**(code **)(puVar2[1] + 0x18))(*puVar2,param_2,param_3), cVar3 == '\0')) &&
         (cVar3 = (**(code **)(puVar2[1] + 0x18))
                            (*puVar2,
                             ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
                             ,2), cVar3 == '\0')) {
        uVar4 = (*(code *)param_5)(param_4,puVar2);
      }
    }
    else {
      if (bVar1 == 0) {
        cVar3 = (**(code **)(puVar2[1] + 0x18))(*puVar2,&DAT_14002007c,3);
        uVar4 = 1;
        if (cVar3 != '\0') goto LAB_140009e61;
      }
      uVar4 = 1;
      local_41 = 1;
      local_78 = *puVar2;
      uStack_70 = puVar2[1];
      local_68 = &local_41;
      local_50 = puVar2[2];
      local_60 = &local_78;
      local_58 = &DAT_140020048;
      uVar5 = FUN_140009fd0(local_60,param_2,param_3);
      if ((((char)uVar5 == '\0') &&
          (uVar5 = FUN_140009fd0(&local_78,0x140021495,2), (char)uVar5 == '\0')) &&
         (cVar3 = (*(code *)param_5)(param_4,&local_60), cVar3 == '\0')) {
        uVar4 = (**(code **)(local_58 + 0x18))(local_60,",\n",2);
      }
    }
  }
LAB_140009e61:
  *(undefined1 *)(param_1 + 1) = uVar4;
  *(undefined1 *)((longlong)param_1 + 9) = 1;
  return param_1;
}


// Function: FUN_140009fd0

undefined8 FUN_140009fd0(undefined8 *param_1,longlong param_2,ulonglong param_3)

{
  longlong lVar1;
  char *pcVar2;
  undefined8 uVar3;
  longlong lVar4;
  undefined8 uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong *puVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  bool bVar15;
  bool bVar16;
  
  pcVar2 = (char *)param_1[2];
  uVar3 = *param_1;
  lVar4 = param_1[1];
  uVar13 = 0;
  bVar15 = false;
  uVar10 = 0;
  do {
    if (bVar15) {
      return 0;
    }
    do {
      uVar14 = uVar13;
      if (param_3 < uVar13) {
LAB_14000a203:
        bVar15 = true;
        uVar6 = param_3;
        uVar13 = uVar14;
        uVar14 = uVar10;
        if (param_3 == uVar10) {
          return 0;
        }
        goto LAB_14000a21a;
      }
      uVar6 = param_3 - uVar13;
      lVar1 = param_2 + uVar13;
      uVar14 = param_3;
      if (uVar6 < 0x10) {
        if (param_3 == uVar13) goto LAB_14000a203;
        uVar11 = 0;
        while (*(char *)(lVar1 + uVar11) != '\n') {
          uVar11 = uVar11 + 1;
          if (uVar6 == uVar11) goto LAB_14000a203;
        }
      }
      else {
        uVar8 = lVar1 + 7U & 0xfffffffffffffff8;
        uVar7 = uVar8 - lVar1;
        if (uVar7 == 0) {
LAB_14000a132:
          puVar9 = (ulonglong *)(uVar8 + 8);
          do {
            if ((~(((*puVar9 ^ 0xf5f5f5f5f5f5f5f5) + 0x101010101010101 | *puVar9) &
                  ((puVar9[-1] ^ 0xf5f5f5f5f5f5f5f5) + 0x101010101010101 | puVar9[-1])) &
                0x8080808080808080) != 0) break;
            uVar7 = uVar7 + 0x10;
            puVar9 = puVar9 + 2;
          } while (uVar7 <= uVar6 - 0x10);
        }
        else {
          uVar11 = 0;
          do {
            if (*(char *)(lVar1 + uVar11) == '\n') goto LAB_14000a1c4;
            uVar11 = uVar11 + 1;
          } while (uVar7 != uVar11);
          if (uVar7 <= uVar6 - 0x10) goto LAB_14000a132;
        }
        if (uVar6 == uVar7) goto LAB_14000a203;
        lVar12 = 0;
        while (*(char *)(lVar1 + uVar7 + lVar12) != '\n') {
          lVar12 = lVar12 + 1;
          if ((param_3 - uVar7) - uVar13 == lVar12) goto LAB_14000a203;
        }
        uVar11 = lVar12 + uVar7;
      }
LAB_14000a1c4:
      uVar6 = uVar11 + uVar13 + 1;
      uVar14 = uVar13 + uVar11;
      uVar13 = uVar6;
    } while ((param_3 <= uVar14) || (*(char *)(lVar1 + uVar11) != '\n'));
    bVar15 = false;
    uVar14 = uVar6;
LAB_14000a21a:
    if ((*pcVar2 != '\0') &&
       (uVar5 = (**(code **)(lVar4 + 0x18))(uVar3,&DAT_140020078,4), (char)uVar5 != '\0')) break;
    if (uVar6 == uVar10) {
      bVar16 = false;
    }
    else {
      bVar16 = *(char *)(param_2 + -1 + uVar6) == '\n';
    }
    *pcVar2 = bVar16;
    uVar5 = (**(code **)(lVar4 + 0x18))(uVar3,uVar10 + param_2,uVar6 - uVar10);
    uVar10 = uVar14;
  } while ((char)uVar5 == '\0');
  return CONCAT71((int7)((ulonglong)uVar5 >> 8),1);
}


// Function: FUN_14000a310

ulonglong FUN_14000a310(undefined ***param_1,undefined ***param_2,undefined8 param_3,
                       longlong param_4)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  longlong lVar4;
  undefined ***pppuVar5;
  ulonglong uVar6;
  undefined ***pppuVar7;
  undefined ***pppuVar8;
  code *pcVar9;
  undefined ***pppuVar10;
  longlong lVar11;
  uint uVar12;
  undefined ***pppuVar13;
  undefined8 unaff_R14;
  uint local_70 [3];
  byte local_64;
  byte local_63;
  longlong local_60;
  longlong local_58;
  code *local_50;
  undefined8 local_48;
  
  pcVar9 = *(code **)(param_4 + 0x20);
  cVar2 = (*pcVar9)(param_3,0x22);
  uVar6 = CONCAT71((int7)((ulonglong)unaff_R14 >> 8),1);
  if (cVar2 != '\0') goto LAB_14000a655;
  if (param_2 == (undefined ***)0x0) {
    pppuVar10 = (undefined ***)0x0;
    pppuVar7 = (undefined ***)0x0;
  }
  else {
    pppuVar5 = (undefined ***)0x0;
    pppuVar13 = (undefined ***)0x0;
    pppuVar7 = param_2;
    pppuVar10 = param_1;
    local_58 = param_4;
    local_50 = pcVar9;
    local_48 = param_3;
    do {
      while( true ) {
        lVar4 = (longlong)pppuVar10 + (longlong)pppuVar7;
        pppuVar8 = (undefined ***)0x0;
        while (((cVar2 = *(char *)((longlong)pppuVar10 + (longlong)pppuVar8),
                0xa0 < (byte)(cVar2 + 0x81U) && (cVar2 != '\"')) && (cVar2 != '\\'))) {
          pppuVar8 = (undefined ***)((longlong)pppuVar8 + 1);
          if (pppuVar7 == pppuVar8) {
            pppuVar13 = (undefined ***)((longlong)pppuVar13 + (longlong)pppuVar7);
            goto LAB_14000a5cd;
          }
        }
        pppuVar13 = (undefined ***)((longlong)pppuVar13 + (longlong)pppuVar8);
        bVar1 = *(byte *)((longlong)pppuVar10 + (longlong)pppuVar8);
        uVar6 = (ulonglong)bVar1;
        local_60 = lVar4;
        if ((char)bVar1 < '\0') break;
        pppuVar10 = (undefined ***)((longlong)pppuVar10 + (longlong)pppuVar8 + 1);
LAB_14000a470:
        uVar3 = (uint)uVar6;
        FUN_140009590(local_70,uVar3,0x10001);
        if ((byte)(local_63 - local_64) != '\x01') {
          if (pppuVar13 < pppuVar5) goto LAB_14000a66e;
          if (pppuVar5 != (undefined ***)0x0) {
            if (pppuVar5 < param_2) {
              if (-0x41 < *(char *)((longlong)param_1 + (longlong)pppuVar5)) goto LAB_14000a4db;
            }
            else if (pppuVar5 == param_2) goto LAB_14000a4db;
            goto LAB_14000a66e;
          }
LAB_14000a4db:
          if (pppuVar13 == (undefined ***)0x0) {
LAB_14000a4f7:
            pcVar9 = *(code **)(local_58 + 0x18);
            cVar2 = (*pcVar9)(local_48,(longlong)pppuVar5 + (longlong)param_1,
                              (longlong)pppuVar13 - (longlong)pppuVar5);
            if (cVar2 == '\0') {
              if ((ulonglong)local_63 < 0x81) {
                cVar2 = (*pcVar9)(local_48,(longlong)local_70 + (ulonglong)local_64,
                                  (ulonglong)local_63 - (ulonglong)local_64);
              }
              else {
                cVar2 = (*local_50)(local_48,local_70[0]);
              }
              if (cVar2 == '\0') {
                lVar4 = 1;
                if ((0x7f < uVar3) && (lVar4 = 2, 0x7ff < uVar3)) {
                  lVar4 = 4 - (ulonglong)(uVar3 < 0x10000);
                }
                pppuVar5 = (undefined ***)(lVar4 + (longlong)pppuVar13);
                goto joined_r0x00014000a59d;
              }
            }
            uVar6 = CONCAT71((int7)(uVar6 >> 8),1);
            goto LAB_14000a655;
          }
          if (pppuVar13 < param_2) {
            if (-0x41 < *(char *)((longlong)param_1 + (longlong)pppuVar13)) goto LAB_14000a4f7;
          }
          else if (pppuVar13 == param_2) goto LAB_14000a4f7;
LAB_14000a66e:
          pppuVar5 = (undefined ***)
                     FUN_14001d5d0(param_1,param_2,pppuVar5,pppuVar13,(undefined ***)&DAT_140020168)
          ;
          goto LAB_14000a68e;
        }
joined_r0x00014000a59d:
        lVar4 = 1;
        if ((0x7f < uVar3) && (lVar4 = 2, 0x7ff < uVar3)) {
          lVar4 = 4 - (ulonglong)(uVar3 < 0x10000);
        }
        pppuVar13 = (undefined ***)((longlong)pppuVar13 + lVar4);
        pppuVar7 = (undefined ***)(local_60 - (longlong)pppuVar10);
        if (pppuVar7 == (undefined ***)0x0) goto LAB_14000a5cd;
      }
      lVar11 = (longlong)pppuVar10 + (longlong)pppuVar8;
      uVar3 = bVar1 & 0x1f;
      uVar12 = *(byte *)(lVar11 + 1) & 0x3f;
      if (bVar1 < 0xe0) {
        pppuVar10 = (undefined ***)(lVar11 + 2);
        uVar6 = (ulonglong)(uVar3 << 6 | uVar12);
        goto LAB_14000a470;
      }
      uVar12 = *(byte *)(lVar11 + 2) & 0x3f | uVar12 << 6;
      if (bVar1 < 0xf0) {
        pppuVar10 = (undefined ***)(lVar11 + 3);
        uVar6 = (ulonglong)(uVar12 | uVar3 << 0xc);
        goto LAB_14000a470;
      }
      pppuVar10 = (undefined ***)(lVar11 + 4);
      uVar3 = *(byte *)(lVar11 + 3) & 0x3f | uVar12 << 6 | (bVar1 & 7) << 0x12;
      uVar6 = (ulonglong)uVar3;
      if (uVar3 != 0x110000) goto LAB_14000a470;
      pppuVar7 = (undefined ***)(lVar4 - (longlong)pppuVar10);
    } while (pppuVar7 != (undefined ***)0x0);
LAB_14000a5cd:
    if (pppuVar13 < pppuVar5) goto LAB_14000a68e;
    if (pppuVar5 == (undefined ***)0x0) {
      pppuVar7 = (undefined ***)0x0;
      if (pppuVar13 != (undefined ***)0x0) goto LAB_14000a60e;
LAB_14000a5fc:
      pppuVar10 = (undefined ***)0x0;
    }
    else {
      if (pppuVar5 < param_2) {
        pppuVar7 = pppuVar5;
        if (*(char *)((longlong)param_1 + (longlong)pppuVar5) < -0x40) goto LAB_14000a68e;
      }
      else {
        pppuVar7 = param_2;
        if (pppuVar5 != param_2) goto LAB_14000a68e;
      }
      if (pppuVar13 == (undefined ***)0x0) goto LAB_14000a5fc;
LAB_14000a60e:
      pppuVar5 = pppuVar7;
      if (pppuVar13 < param_2) {
        pppuVar10 = pppuVar13;
        if (*(char *)((longlong)param_1 + (longlong)pppuVar13) < -0x40) {
LAB_14000a68e:
          FUN_14001d5d0(param_1,param_2,pppuVar5,pppuVar13,(undefined ***)&DAT_140020180);
          pcVar9 = (code *)swi(3);
          uVar6 = (*pcVar9)();
          return uVar6;
        }
      }
      else {
        pppuVar10 = param_2;
        if (pppuVar13 != param_2) goto LAB_14000a68e;
      }
    }
    uVar6 = CONCAT71((int7)(uVar6 >> 8),1);
    pcVar9 = local_50;
    param_3 = local_48;
    param_4 = local_58;
  }
  cVar2 = (**(code **)(param_4 + 0x18))
                    (param_3,(longlong)param_1 + (longlong)pppuVar7,
                     (longlong)pppuVar10 - (longlong)pppuVar7);
  if (cVar2 == '\0') {
    uVar3 = (*pcVar9)(param_3,0x22);
    uVar6 = (ulonglong)uVar3;
  }
LAB_14000a655:
  return uVar6 & 0xffffffff;
}


// Function: FUN_14000a6b0

void FUN_14000a6b0(undefined ***param_1,undefined ***param_2,undefined ***param_3,
                  undefined ***param_4,undefined ***param_5)

{
  byte bVar1;
  code *pcVar2;
  undefined ***pppuVar3;
  undefined ***pppuVar4;
  longlong lVar5;
  undefined ***pppuVar6;
  uint uVar7;
  undefined ***pppuVar8;
  undefined8 uVar9;
  bool bVar10;
  undefined ***local_e0;
  undefined ***local_d8;
  undefined ***local_d0;
  undefined ***local_c8;
  longlong local_c0;
  undefined ***local_b8;
  undefined8 local_b0;
  undefined ***local_a8;
  undefined ***local_a0;
  undefined ****local_98;
  code *local_90;
  undefined ****local_88;
  code *local_80;
  undefined ****local_78;
  undefined1 *local_70;
  undefined ****local_68;
  undefined1 *local_60;
  undefined8 *local_58;
  undefined1 *local_50;
  undefined **local_48;
  undefined8 local_40;
  undefined8 **local_38;
  undefined8 local_30;
  undefined8 local_28;
  uint local_14;
  
  local_d8 = param_4;
  local_d0 = param_3;
  if (param_2 < (undefined ***)0x101) {
    local_b8 = (undefined ***)0x1;
    uVar9 = 0;
    pppuVar8 = param_2;
LAB_14000a737:
    pppuVar4 = param_3;
    local_b0 = uVar9;
    local_a8 = param_1;
    local_a0 = pppuVar8;
    if ((param_2 < param_3) || (pppuVar3 = param_5, pppuVar4 = param_4, param_2 < param_4)) {
      local_98 = &local_c8;
      local_90 = FUN_1400083a0;
      local_88 = &local_a8;
      local_80 = (code *)&LAB_1400120d0;
      local_78 = &local_b8;
      local_70 = &LAB_1400120d0;
      local_48 = &PTR_s_byte_index_is_not_a_char_boundar_1400203f8;
      local_40 = 3;
      local_28 = 0;
      local_38 = &local_98;
      local_30 = 3;
      pppuVar3 = &local_48;
      local_c8 = pppuVar4;
      param_2 = (undefined ***)FUN_14001d130(pppuVar3,param_5);
      param_1 = pppuVar3;
      pppuVar3 = param_5;
      param_3 = pppuVar4;
    }
    if (param_4 < param_3) {
      local_98 = &local_d0;
      local_90 = FUN_1400083a0;
      local_88 = &local_d8;
      local_80 = FUN_1400083a0;
      local_78 = &local_a8;
      local_70 = &LAB_1400120d0;
      local_68 = &local_b8;
      local_60 = &LAB_1400120d0;
      local_48 = &PTR_DAT_140020310;
      local_40 = 4;
      local_28 = 0;
      local_38 = &local_98;
      local_30 = 4;
      param_1 = &local_48;
      param_2 = (undefined ***)FUN_14001d130(param_1,pppuVar3);
    }
    bVar10 = param_3 == (undefined ***)0x0;
    pppuVar8 = (undefined ***)CONCAT71((int7)((ulonglong)pppuVar8 >> 8),bVar10);
    pppuVar4 = (undefined ***)CONCAT71((int7)((ulonglong)uVar9 >> 8),param_2 <= param_3 || bVar10);
    local_e0 = param_4;
    if ((param_2 > param_3 && !bVar10) && (*(char *)((longlong)param_1 + (longlong)param_3) < -0x40)
       ) {
      local_e0 = param_3;
    }
    pppuVar6 = param_2;
    if (local_e0 < param_2) {
      pppuVar8 = (undefined ***)0x0;
      if ((undefined ***)0x2 < local_e0) {
        pppuVar8 = (undefined ***)((longlong)local_e0 + -3);
      }
      pppuVar4 = (undefined ***)((longlong)local_e0 + 1);
      lVar5 = (longlong)pppuVar4 - (longlong)pppuVar8;
      if (pppuVar4 < pppuVar8) goto LAB_14000aa44;
      if (*(char *)((longlong)param_1 + (longlong)local_e0) < -0x40) goto LAB_14000a89a;
      lVar5 = lVar5 + -1;
      goto LAB_14000a8ca;
    }
  }
  else {
    pppuVar8 = (undefined ***)0x100;
    if ((-0x41 < *(char *)(param_1 + 0x20)) ||
       (pppuVar8 = (undefined ***)0xff, -0x41 < *(char *)((longlong)param_1 + 0xff))) {
LAB_14000a71d:
      uVar9 = 5;
      local_b8 = (undefined ***)&DAT_1400202e8;
      goto LAB_14000a737;
    }
    pppuVar4 = (undefined ***)(ulonglong)(-0x41 < *(char *)((longlong)param_1 + 0xfe));
    pppuVar8 = (undefined ***)((longlong)pppuVar4 + 0xfd);
    if (-0x41 < *(char *)((longlong)param_1 + 0xfd + (longlong)pppuVar4)) goto LAB_14000a71d;
    lVar5 = 0;
    pppuVar3 = param_2;
    param_2 = (undefined ***)FUN_14001d5d0(param_1,param_2,(undefined ***)0x0,pppuVar8,param_5);
LAB_14000a89a:
    if (*(char *)((longlong)param_1 + -2 + (longlong)pppuVar4) < -0x40) {
      if (*(char *)((longlong)param_1 + -3 + (longlong)pppuVar4) < -0x40) {
        lVar5 = lVar5 + (ulonglong)(-0x41 < *(char *)((longlong)param_1 + -4 + (longlong)pppuVar4))
                + -5;
      }
      else {
        lVar5 = lVar5 + -3;
      }
    }
    else {
      lVar5 = lVar5 + -2;
    }
LAB_14000a8ca:
    pppuVar6 = (undefined ***)(lVar5 + (longlong)pppuVar8);
  }
  if (pppuVar6 != (undefined ***)0x0) goto LAB_14000a8df;
LAB_14000a8d2:
  if (pppuVar6 == param_2) goto LAB_14000a8d7;
  bVar1 = *(byte *)((longlong)param_1 + (longlong)pppuVar6);
  pppuVar8 = (undefined ***)(ulonglong)bVar1;
  uVar7 = (uint)bVar1;
  if ((char)bVar1 < '\0') {
    do {
      local_14 = *(byte *)((longlong)param_1 + 1 + (longlong)pppuVar6) & 0x3f;
      pppuVar4 = (undefined ***)(ulonglong)local_14;
      if ((byte)uVar7 < 0xe0) {
        local_14 = (uVar7 & 0x1f) << 6 | local_14;
LAB_14000a981:
        local_c0 = 1;
        if ((0x7f < local_14) && (local_c0 = 2, 0x7ff < local_14)) {
          local_c0 = 4 - (ulonglong)(local_14 < 0x10000);
        }
        goto LAB_14000a9ad;
      }
      pppuVar4 = (undefined ***)(ulonglong)(local_14 << 6);
      local_14 = *(byte *)((longlong)param_1 + 2 + (longlong)pppuVar6) & 0x3f | local_14 << 6;
      if ((byte)pppuVar8 < 0xf0) {
        local_14 = local_14 | (uVar7 & 0x1f) << 0xc;
        goto LAB_14000a981;
      }
      local_14 = *(byte *)((longlong)param_1 + 3 + (longlong)pppuVar6) & 0x3f | local_14 << 6 |
                 (uVar7 & 7) << 0x12;
      if (local_14 != 0x110000) goto LAB_14000a981;
LAB_14000a8d7:
      param_1 = pppuVar3;
      pppuVar3 = param_1;
      param_2 = (undefined ***)FUN_14001d3e0(param_1);
LAB_14000a8df:
      if (pppuVar6 < param_2) {
        if (-0x41 < *(char *)((longlong)param_1 + (longlong)pppuVar6)) goto LAB_14000a8d2;
      }
      else if (pppuVar6 == param_2) goto LAB_14000a8d2;
      pppuVar4 = param_2;
      FUN_14001d5d0(param_1,param_2,pppuVar6,param_2,pppuVar3);
      uVar7 = (uint)pppuVar4;
      pppuVar3 = param_2;
    } while( true );
  }
  local_14 = (uint)bVar1;
  local_c0 = 1;
LAB_14000a9ad:
  local_c0 = local_c0 + (longlong)pppuVar6;
  local_98 = &local_e0;
  local_90 = FUN_1400083a0;
  local_88 = (undefined ****)&local_14;
  local_80 = (code *)&LAB_14000aa60;
  local_78 = &local_c8;
  local_70 = &LAB_14000ab00;
  local_68 = &local_a8;
  local_60 = &LAB_1400120d0;
  local_58 = &local_b8;
  local_50 = &LAB_1400120d0;
  local_48 = &PTR_s_byte_index_is_not_a_char_boundar_140020390;
  local_40 = 5;
  local_28 = 0;
  local_38 = &local_98;
  local_30 = 5;
  local_c8 = pppuVar6;
  FUN_14001d130(&local_48,pppuVar3);
LAB_14000aa44:
  FUN_14001d3d0(pppuVar8,pppuVar4,&PTR_s_library_core_src_str_mod_rs_140020428);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_14000ae50

undefined8 FUN_14000ae50(byte param_1,longlong param_2,ulonglong param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  uVar4 = (param_2 + 7U & 0xfffffffffffffff8) - param_2;
  if (uVar4 == 0) {
    uVar4 = 0;
  }
  else {
    uVar2 = 0;
    do {
      if (*(byte *)(param_2 + uVar2) == param_1) {
        return 1;
      }
      uVar2 = uVar2 + 1;
    } while (uVar4 != uVar2);
    if (param_3 - 0x10 < uVar4) goto LAB_14000aef5;
  }
  do {
    uVar2 = *(ulonglong *)(param_2 + uVar4) ^ (ulonglong)param_1 * 0x101010101010101;
    uVar1 = *(ulonglong *)(param_2 + 8 + uVar4) ^ (ulonglong)param_1 * 0x101010101010101;
    if ((~((0x101010101010100 - uVar1 | uVar1) & (0x101010101010100 - uVar2 | uVar2)) &
        0x8080808080808080) != 0) break;
    uVar4 = uVar4 + 0x10;
  } while (uVar4 <= param_3 - 0x10);
LAB_14000aef5:
  if (param_3 != uVar4) {
    lVar3 = 0;
    do {
      if (*(byte *)(param_2 + uVar4 + lVar3) == param_1) {
        return 1;
      }
      lVar3 = lVar3 + 1;
    } while (param_3 - uVar4 != lVar3);
  }
  return 0;
}


// Function: FUN_14000af40

void FUN_14000af40(undefined8 *param_1,undefined8 param_2,undefined8 param_3,void *param_4,
                  ulonglong param_5)

{
  code *pcVar1;
  int iVar2;
  ulonglong _Size;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined8 uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  
  if (param_5 == 1) {
    uVar12 = 1;
    _Size = 0;
    uVar4 = 1;
    uVar9 = 0;
  }
  else {
    uVar11 = 1;
    _Size = 0;
    uVar6 = 0;
    uVar12 = 1;
    uVar3 = 1;
    do {
      uVar5 = uVar6 + _Size;
      if (param_5 <= uVar5) goto LAB_14000b418;
      if (*(byte *)((longlong)param_4 + uVar11) < *(byte *)((longlong)param_4 + uVar5)) {
        uVar5 = uVar3 + uVar6 + 1;
        uVar12 = uVar5 - _Size;
        uVar6 = 0;
      }
      else if (*(byte *)((longlong)param_4 + uVar11) == *(byte *)((longlong)param_4 + uVar5)) {
        uVar11 = uVar6 + 1;
        uVar5 = uVar11;
        uVar6 = 0;
        if (uVar11 != uVar12) {
          uVar5 = 0;
          uVar6 = uVar11;
        }
        uVar5 = uVar5 + uVar3;
      }
      else {
        uVar5 = uVar3 + 1;
        uVar12 = 1;
        uVar6 = 0;
        _Size = uVar3;
      }
      uVar11 = uVar5 + uVar6;
      uVar3 = uVar5;
    } while (uVar11 < param_5);
    uVar11 = 1;
    uVar9 = 0;
    uVar6 = 0;
    uVar4 = 1;
    uVar3 = 1;
    do {
      uVar5 = uVar6 + uVar9;
      if (param_5 <= uVar5) goto LAB_14000b418;
      if (*(byte *)((longlong)param_4 + uVar5) < *(byte *)((longlong)param_4 + uVar11)) {
        uVar5 = uVar3 + uVar6 + 1;
        uVar4 = uVar5 - uVar9;
        uVar6 = 0;
      }
      else if (*(byte *)((longlong)param_4 + uVar11) == *(byte *)((longlong)param_4 + uVar5)) {
        uVar11 = uVar6 + 1;
        uVar5 = uVar11;
        uVar6 = 0;
        if (uVar11 != uVar4) {
          uVar5 = 0;
          uVar6 = uVar11;
        }
        uVar5 = uVar5 + uVar3;
      }
      else {
        uVar5 = uVar3 + 1;
        uVar4 = 1;
        uVar6 = 0;
        uVar9 = uVar3;
      }
      uVar11 = uVar5 + uVar6;
      uVar3 = uVar5;
    } while (uVar11 < param_5);
  }
  if (_Size <= uVar9) {
    uVar12 = uVar4;
    _Size = uVar9;
  }
  if (param_5 < _Size) {
    uVar5 = param_5;
    FUN_14001d1e0(_Size,param_5,&PTR_s_library_core_src_str_pattern_rs_140020270);
  }
  else {
    uVar5 = uVar12 + _Size;
    if (!CARRY8(uVar12,_Size)) {
      if (uVar5 <= param_5) {
        iVar2 = memcmp(param_4,(void *)((longlong)param_4 + uVar12),_Size);
        if (iVar2 == 0) {
          uVar9 = 1;
          uVar11 = 0;
          uVar3 = 1;
          uVar6 = 0;
          do {
            if (param_5 <= uVar3 + uVar11) break;
            uVar5 = (param_5 - uVar11) + ~uVar3;
            if (param_5 <= uVar5) goto LAB_14000b427;
            uVar4 = (~uVar11 + param_5) - uVar6;
            if (param_5 <= uVar4) goto LAB_14000b436;
            if (*(byte *)((longlong)param_4 + uVar5) < *(byte *)((longlong)param_4 + uVar4)) {
              uVar3 = uVar11 + uVar3 + 1;
              uVar9 = uVar3 - uVar6;
              uVar11 = 0;
            }
            else if (*(byte *)((longlong)param_4 + uVar5) == *(byte *)((longlong)param_4 + uVar4)) {
              uVar4 = uVar11 + 1;
              uVar5 = uVar4;
              uVar11 = 0;
              if (uVar4 != uVar9) {
                uVar5 = 0;
                uVar11 = uVar4;
              }
              uVar3 = uVar5 + uVar3;
            }
            else {
              uVar9 = 1;
              uVar11 = 0;
              uVar6 = uVar3;
              uVar3 = uVar3 + 1;
            }
          } while (uVar9 != uVar12);
          uVar7 = 1;
          uVar11 = 0;
          uVar3 = 0;
          uVar9 = 1;
          do {
            if (param_5 <= uVar9 + uVar11) break;
            uVar5 = (param_5 - uVar11) + ~uVar9;
            if (param_5 <= uVar5) goto LAB_14000b427;
            uVar4 = (~uVar11 + param_5) - uVar3;
            if (param_5 <= uVar4) goto LAB_14000b436;
            uVar10 = uVar9 + 1;
            if (*(byte *)((longlong)param_4 + uVar4) < *(byte *)((longlong)param_4 + uVar5)) {
              uVar10 = uVar11 + uVar9 + 1;
              uVar7 = uVar10 - uVar3;
              uVar11 = 0;
            }
            else if (*(byte *)((longlong)param_4 + uVar5) == *(byte *)((longlong)param_4 + uVar4)) {
              uVar5 = uVar11 + 1;
              uVar10 = uVar5;
              uVar11 = 0;
              if (uVar5 != uVar7) {
                uVar10 = 0;
                uVar11 = uVar5;
              }
              uVar10 = uVar10 + uVar9;
            }
            else {
              uVar7 = 1;
              uVar11 = 0;
              uVar3 = uVar9;
            }
            uVar9 = uVar10;
          } while (uVar7 != uVar12);
          if (uVar6 < uVar3) {
            uVar6 = uVar3;
          }
          uVar6 = param_5 - uVar6;
          uVar11 = param_5;
          if (uVar12 == 0) {
            uVar8 = 0;
            uVar3 = 0;
            uVar12 = 0;
          }
          else {
            uVar5 = (ulonglong)((uint)uVar12 & 3);
            if (uVar12 < 4) {
              uVar3 = 0;
              uVar9 = 0;
            }
            else {
              uVar3 = 0;
              uVar9 = 0;
              do {
                uVar3 = uVar3 | 1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar9) & 0x3f) |
                        1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar9 + 1) & 0x3f) |
                        1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar9 + 2) & 0x3f) |
                        1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar9 + 3) & 0x3f);
                uVar9 = uVar9 + 4;
              } while ((uVar12 & 0xfffffffffffffffc) != uVar9);
            }
            if (uVar5 != 0) {
              uVar4 = 0;
              do {
                uVar3 = uVar3 | 1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar4 + uVar9) &
                                      0x3f);
                uVar4 = uVar4 + 1;
              } while (uVar5 != uVar4);
            }
            uVar8 = 0;
          }
        }
        else {
          uVar11 = (ulonglong)((uint)param_5 & 3);
          if (param_5 < 4) {
            uVar3 = 0;
            uVar6 = 0;
          }
          else {
            uVar3 = 0;
            uVar6 = 0;
            do {
              uVar3 = uVar3 | 1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar6) & 0x3f) |
                      1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar6 + 1) & 0x3f) |
                      1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar6 + 2) & 0x3f) |
                      1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar6 + 3) & 0x3f);
              uVar6 = uVar6 + 4;
            } while (((uint)param_5 & 0x1c) != uVar6);
          }
          if (uVar11 != 0) {
            uVar12 = 0;
            do {
              uVar3 = uVar3 | 1L << ((ulonglong)*(byte *)((longlong)param_4 + uVar12 + uVar6) & 0x3f
                                    );
              uVar12 = uVar12 + 1;
            } while (uVar11 != uVar12);
          }
          uVar12 = param_5 - _Size;
          if (param_5 - _Size <= _Size) {
            uVar12 = _Size;
          }
          uVar12 = uVar12 + 1;
          uVar8 = 0xffffffffffffffff;
          uVar6 = _Size;
          uVar11 = 0xffffffffffffffff;
        }
        param_1[9] = param_2;
        param_1[10] = param_3;
        param_1[0xb] = param_4;
        param_1[0xc] = param_5;
        *param_1 = 1;
        param_1[1] = _Size;
        param_1[2] = uVar6;
        param_1[3] = uVar12;
        param_1[4] = uVar3;
        param_1[5] = 0;
        param_1[6] = param_3;
        param_1[7] = uVar8;
        param_1[8] = uVar11;
        return;
      }
      goto LAB_14000b406;
    }
  }
  FUN_14001d3d0(uVar12,uVar5,&PTR_s_library_core_src_str_pattern_rs_140020288);
LAB_14000b406:
  FUN_14001d1e0(uVar5,param_5,&PTR_s_library_core_src_str_pattern_rs_140020288);
LAB_14000b418:
  FUN_14001d0be(uVar5,param_5,&PTR_s_library_core_src_str_pattern_rs_1400202a0);
LAB_14000b427:
  uVar4 = FUN_14001d0be(uVar5,param_5,&PTR_s_library_core_src_str_pattern_rs_1400202b8);
LAB_14000b436:
  FUN_14001d0be(uVar4,param_5,&PTR_s_library_core_src_str_pattern_rs_1400202d0);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14000b6d0

void FUN_14000b6d0(ulonglong param_1,undefined8 *param_2)

{
  bool bVar1;
  longlong lVar2;
  byte bVar3;
  longlong lVar4;
  char cVar5;
  
  lVar2 = 0x81;
  do {
    lVar4 = lVar2;
    bVar3 = (byte)param_1 & 0xf;
    cVar5 = bVar3 + 0x57;
    if (bVar3 < 10) {
      cVar5 = bVar3 + 0x30;
    }
    (&stack0xffffffffffffff76)[lVar4] = cVar5;
    bVar1 = 0xf < param_1;
    param_1 = param_1 >> 4;
    lVar2 = lVar4 + -1;
  } while (bVar1);
  FUN_1400084c0(param_2,'\x01',"0x",2,&stack0xffffffffffffff76 + lVar4,0x81 - (lVar4 + -1));
  return;
}


// Function: FUN_14000b770

void FUN_14000b770(LPVOID param_1,ulonglong param_2)

{
  HANDLE hHeap;
  
  if (0x10 < param_2) {
    param_1 = *(LPVOID *)((longlong)param_1 + -8);
  }
  hHeap = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x00014000b795. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  HeapFree(hHeap,0,param_1);
  return;
}


// Function: FUN_14000b7a0

void FUN_14000b7a0(undefined8 param_1,undefined8 param_2)

{
  code *pcVar1;
  
  FUN_14001c0e0(param_1,param_2);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14000b7b0

void FUN_14000b7b0(undefined8 param_1,undefined *param_2)

{
  undefined **local_20;
  undefined8 local_18;
  undefined *local_10;
  
  local_18 = (*(code *)param_2)();
  local_20 = &PTR_PTR_140029028;
  LOCK();
  DAT_140029144 = 0xb830;
  UNLOCK();
  LOCK();
  DAT_14002914c = 0x29000;
  UNLOCK();
  LOCK();
  DAT_140029004 = 0x29008;
  UNLOCK();
  LOCK();
  DAT_14002900c = 0x29028;
  UNLOCK();
  LOCK();
  DAT_140029020 = 0x1d760;
  UNLOCK();
  local_10 = param_2;
                    /* WARNING: Subroutine does not return */
  _CxxThrowException(&local_20,(ThrowInfo *)&DAT_140029140);
}


// Function: FUN_14000b830

void FUN_14000b830(longlong param_1)

{
  code *pcVar1;
  
  if (*(LPVOID *)(param_1 + 8) == (LPVOID)0x0) {
    return;
  }
  FUN_14000b890(*(LPVOID *)(param_1 + 8),*(undefined8 **)(param_1 + 0x10));
  FUN_14001be20();
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14000b890

void FUN_14000b890(LPVOID param_1,undefined8 *param_2)

{
  HANDLE hHeap;
  
  if ((code *)*param_2 != (code *)0x0) {
    (*(code *)*param_2)(param_1);
  }
  if (param_2[1] != 0) {
    if (0x10 < (ulonglong)param_2[2]) {
      param_1 = *(LPVOID *)((longlong)param_1 + -8);
    }
    hHeap = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x00014000b8e7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    HeapFree(hHeap,0,param_1);
    return;
  }
  return;
}


// Function: FUN_14000b933

void FUN_14000b933(byte *param_1,undefined8 *param_2)

{
  bool bVar1;
  longlong lVar2;
  longlong lVar3;
  uint uVar4;
  char *pcVar5;
  ulonglong uVar6;
  byte bVar7;
  byte bVar8;
  char cVar9;
  undefined1 *puVar10;
  undefined1 local_88;
  undefined2 local_87;
  
  if ((*(uint *)(param_2 + 2) >> 0x19 & 1) == 0) {
    bVar8 = *param_1;
    uVar4 = (uint)bVar8;
    if ((*(uint *)(param_2 + 2) >> 0x1a & 1) == 0) {
      lVar3 = 3;
      if (9 < bVar8) {
        uVar4 = (uint)bVar8 * 0x29 >> 0xc;
        local_87 = *(undefined2 *)("0" + (ulonglong)(byte)(bVar8 + (char)uVar4 * -100) * 2);
        lVar3 = 1;
      }
      if (bVar8 == 0 || (char)uVar4 != '\0') {
        (&stack0xffffffffffffff77)[lVar3] =
             "0010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899library\\core\\src\\fmt\\mod.rs"
             [(ulonglong)uVar4 * 2];
        lVar3 = lVar3 + -1;
      }
      lVar2 = 3 - lVar3;
      puVar10 = &local_88 + lVar3;
      pcVar5 = (char *)0x1;
      lVar3 = 0;
      goto LAB_14000baa0;
    }
    uVar6 = (ulonglong)uVar4;
    lVar2 = 0x81;
    do {
      lVar3 = lVar2;
      uVar6 = uVar6 >> 4;
      bVar7 = (byte)uVar4;
      bVar8 = bVar7 & 0xf;
      cVar9 = bVar8 + 0x37;
      if (bVar8 < 10) {
        cVar9 = bVar8 + 0x30;
      }
      (&stack0xffffffffffffff76)[lVar3] = cVar9;
      lVar2 = lVar3 + -1;
      uVar4 = (uint)uVar6;
    } while (0xf < bVar7);
  }
  else {
    lVar2 = 0x81;
    bVar8 = *param_1;
    do {
      lVar3 = lVar2;
      bVar7 = bVar8 & 0xf;
      cVar9 = bVar7 + 0x57;
      if (bVar7 < 10) {
        cVar9 = bVar7 + 0x30;
      }
      (&stack0xffffffffffffff76)[lVar3] = cVar9;
      lVar2 = lVar3 + -1;
      bVar1 = 0xf < bVar8;
      bVar8 = bVar8 >> 4;
    } while (bVar1);
  }
  puVar10 = &stack0xffffffffffffff76 + lVar3;
  lVar2 = 0x81 - lVar2;
  pcVar5 = "0x";
  lVar3 = 2;
LAB_14000baa0:
  FUN_1400084c0(param_2,'\x01',pcVar5,lVar3,puVar10,lVar2);
  return;
}


// Function: FUN_14000c615

undefined1 FUN_14000c615(byte *param_1,byte *param_2)

{
  char cVar1;
  undefined1 uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  char *pcVar6;
  byte bVar7;
  byte *pbVar8;
  int iVar9;
  bool bVar10;
  undefined8 local_98 [2];
  undefined8 local_88;
  longlong lStack_80;
  undefined8 local_78;
  longlong lStack_70;
  undefined8 local_68;
  longlong lStack_60;
  undefined8 local_50;
  byte bStack_48;
  undefined7 uStack_47;
  undefined8 local_40;
  longlong lStack_38;
  
  if (*(longlong *)param_1 == 0) {
LAB_14000cb3b:
    if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) {
      return 0;
    }
    uVar2 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"?",(byte *)0x1);
    return uVar2;
  }
  iVar9 = *(int *)(param_1 + 0x18);
  *(uint *)(param_1 + 0x18) = iVar9 + 1U;
  if (500 < iVar9 + 1U) {
    if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
       (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"{recursion limit reached}",
                              (byte *)0x19), cVar1 != '\0')) {
      return 1;
    }
    param_1[0] = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = 1;
    return 0;
  }
  uVar3 = *(ulonglong *)(param_1 + 0x10);
  if (*(ulonglong *)(param_1 + 8) <= uVar3) {
LAB_14000c7cc:
    if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
       (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"{invalid syntax}",
                              (byte *)0x10), cVar1 != '\0')) {
      return 1;
    }
    param_1[0] = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = 0;
    return 0;
  }
  pbVar8 = (byte *)((ulonglong)param_2 & 0xffffffff);
  bVar7 = *(byte *)(*(longlong *)param_1 + uVar3);
  *(ulonglong *)(param_1 + 0x10) = uVar3 + 1;
  if (bVar7 < 0x4d) {
    if (bVar7 != 0x42) {
      if (bVar7 == 0x43) {
        FUN_14000ce44((undefined1 *)&local_50,(longlong *)param_1,'s');
        bVar7 = local_50._1_1_;
        if ((char)local_50 != '\x01') {
          if (*(longlong *)param_1 == 0) goto LAB_14000cb3b;
          uVar3 = CONCAT71(uStack_47,bStack_48);
          FUN_14000ceb5((undefined ***)&local_50,(longlong *)param_1);
          bVar7 = bStack_48;
          if (CONCAT44(local_50._4_4_,
                       CONCAT22(local_50._2_2_,CONCAT11(local_50._1_1_,(char)local_50))) != 0) {
            local_88 = local_40;
            lStack_80 = lStack_38;
            if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) goto LAB_14000c8fe;
            uVar4 = FUN_14000d08a(local_98,*(undefined8 **)(param_1 + 0x20));
            if ((char)uVar4 != '\0') {
              return 1;
            }
            puVar5 = *(undefined8 **)(param_1 + 0x20);
            if (((puVar5 == (undefined8 *)0x0) || (uVar3 == 0)) ||
               ((*(uint *)(puVar5 + 2) & 0x800000) != 0)) goto LAB_14000c8fe;
            cVar1 = (**(code **)(puVar5[1] + 0x18))(*puVar5,"[",1);
            if (cVar1 != '\0') {
              return 1;
            }
            cVar1 = FUN_14000b6d0(uVar3,*(undefined8 **)(param_1 + 0x20));
            if (cVar1 != '\0') {
              return 1;
            }
            cVar1 = (**(code **)((*(undefined8 **)(param_1 + 0x20))[1] + 0x18))
                              (**(undefined8 **)(param_1 + 0x20),"]",1);
            goto LAB_14000c8f6;
          }
        }
        goto LAB_14000c92e;
      }
      if (bVar7 != 0x49) goto LAB_14000c7cc;
      cVar1 = FUN_14000c615(param_1,pbVar8);
      if (cVar1 != '\0') {
        return 1;
      }
      if ((((char)pbVar8 != '\0') && (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0)) &&
         (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020ea0,(byte *)0x2),
         cVar1 != '\0')) {
        return 1;
      }
      if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
         (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020f5b,(byte *)0x1),
         cVar1 != '\0')) {
        return 1;
      }
      uVar3 = FUN_14000daaa(param_1);
      if ((uVar3 & 1) != 0) {
        return 1;
      }
      goto LAB_14000c8db;
    }
    cVar1 = FUN_14000cd5e((longlong *)param_1,(int)param_2);
  }
  else {
    if (bVar7 < 0x58) {
      if (bVar7 == 0x4d) {
LAB_14000c802:
        param_2 = param_1;
        FUN_14000ce44((undefined1 *)&local_50,(longlong *)param_1,'s');
        if ((char)local_50 == '\x01') {
          puVar5 = *(undefined8 **)(param_1 + 0x20);
          if (puVar5 == (undefined8 *)0x0) goto LAB_14000c966;
          pcVar6 = "{invalid syntax}";
          bVar7 = local_50._1_1_;
          if (local_50._1_1_ != 0) {
            pcVar6 = "{recursion limit reached}";
          }
LAB_14000c956:
          cVar1 = FUN_140008ce0(puVar5,(byte *)pcVar6,(byte *)((ulonglong)bVar7 * 9 + 0x10));
          local_50._1_1_ = bVar7;
          if (cVar1 != '\0') {
            return 1;
          }
LAB_14000c966:
          param_1[0] = 0;
          param_1[1] = 0;
          param_1[2] = 0;
          param_1[3] = 0;
          param_1[4] = 0;
          param_1[5] = 0;
          param_1[6] = 0;
          param_1[7] = 0;
          param_1[8] = local_50._1_1_;
          return 0;
        }
        FUN_14000d542((longlong)param_1);
        goto LAB_14000c867;
      }
      if (bVar7 != 0x4e) goto LAB_14000c7cc;
      uVar3 = FUN_14000d4f3((longlong *)param_1);
      if ((uVar3 & 1) != 0) {
        if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
          bVar10 = (uVar3 & 0x100) != 0;
          pcVar6 = "{recursion limit reached}";
          if (!bVar10) {
            pcVar6 = "{invalid syntax}";
          }
          cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)pcVar6,
                                (byte *)((ulonglong)bVar10 * 9 + 0x10));
          if (cVar1 != '\0') {
            return 1;
          }
        }
        param_1[0] = 0;
        param_1[1] = 0;
        param_1[2] = 0;
        param_1[3] = 0;
        param_1[4] = 0;
        param_1[5] = 0;
        param_1[6] = 0;
        param_1[7] = 0;
        param_1[8] = (byte)(uVar3 >> 8) & 1;
        return 0;
      }
      cVar1 = FUN_14000c615(param_1,pbVar8);
      if (cVar1 != '\0') {
        return 1;
      }
      if (*(longlong *)param_1 == 0) {
        if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) {
          return 0;
        }
        cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020ea0,(byte *)0x2);
        if (cVar1 != '\0') {
          return 1;
        }
        if (*(longlong *)param_1 == 0) goto LAB_14000cb3b;
      }
      FUN_14000ce44((undefined1 *)&local_50,(longlong *)param_1,'s');
      bVar7 = local_50._1_1_;
      if ((char)local_50 == '\x01') {
LAB_14000c92e:
        puVar5 = *(undefined8 **)(param_1 + 0x20);
        local_50._1_1_ = bVar7;
        if (puVar5 == (undefined8 *)0x0) goto LAB_14000c966;
        pcVar6 = "{invalid syntax}";
        if (bVar7 != 0) {
          pcVar6 = "{recursion limit reached}";
        }
        goto LAB_14000c956;
      }
      if (*(longlong *)param_1 == 0) goto LAB_14000cb3b;
      uVar4 = CONCAT71(uStack_47,bStack_48);
      FUN_14000ceb5((undefined ***)&local_50,(longlong *)param_1);
      bVar7 = bStack_48;
      if (CONCAT44(local_50._4_4_,CONCAT22(local_50._2_2_,CONCAT11(local_50._1_1_,(char)local_50)))
          == 0) goto LAB_14000c92e;
      lStack_70 = CONCAT71(uStack_47,bStack_48);
      local_68 = local_40;
      lStack_60 = lStack_38;
      iVar9 = (int)(uVar3 >> 0x20);
      if (iVar9 == 0x110000) {
        if ((lStack_38 == 0 && lStack_70 == 0) ||
           (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0)) goto LAB_14000c8fe;
        cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020ea0,(byte *)0x2);
        if (cVar1 != '\0') {
          return 1;
        }
        if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) goto LAB_14000c8fe;
        uVar3 = FUN_14000d08a(&local_78,*(undefined8 **)(param_1 + 0x20));
        cVar1 = (char)uVar3;
        goto LAB_14000c8f6;
      }
      if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
         (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"::{",(byte *)0x3),
         cVar1 != '\0')) {
        return 1;
      }
      if (iVar9 == 0x43) {
        puVar5 = *(undefined8 **)(param_1 + 0x20);
        if (puVar5 != (undefined8 *)0x0) {
          pcVar6 = "closure";
          pbVar8 = (byte *)0x7;
LAB_14000cbd2:
          cVar1 = FUN_140008ce0(puVar5,(byte *)pcVar6,pbVar8);
LAB_14000cbef:
          if (cVar1 != '\0') {
            return 1;
          }
        }
      }
      else if (iVar9 == 0x53) {
        puVar5 = *(undefined8 **)(param_1 + 0x20);
        if (puVar5 != (undefined8 *)0x0) {
          pcVar6 = "shim";
          pbVar8 = &DAT_00000004;
          goto LAB_14000cbd2;
        }
      }
      else {
        local_50._0_1_ = (char)(uVar3 >> 0x20);
        local_50._1_1_ = (byte)(uVar3 >> 0x28);
        local_50._2_2_ = (undefined2)(uVar3 >> 0x30);
        if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
          cVar1 = FUN_140009b40((uint *)&local_50,*(undefined8 **)(param_1 + 0x20));
          goto LAB_14000cbef;
        }
      }
      puVar5 = *(undefined8 **)(param_1 + 0x20);
      if (lStack_60 != 0 || lStack_70 != 0) {
        if (puVar5 == (undefined8 *)0x0) goto LAB_14000c8fe;
        cVar1 = FUN_140008ce0(puVar5,(byte *)":",(byte *)0x1);
        if (cVar1 != '\0') {
          return 1;
        }
        if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) goto LAB_14000c8fe;
        uVar3 = FUN_14000d08a(&local_78,*(undefined8 **)(param_1 + 0x20));
        if ((char)uVar3 != '\0') {
          return 1;
        }
        puVar5 = *(undefined8 **)(param_1 + 0x20);
      }
      if (puVar5 == (undefined8 *)0x0) goto LAB_14000c8fe;
      cVar1 = FUN_140008ce0(puVar5,(byte *)"#",(byte *)0x1);
      if (cVar1 != '\0') {
        return 1;
      }
      if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) goto LAB_14000c8fe;
      cVar1 = FUN_140009350(uVar4,*(undefined8 **)(param_1 + 0x20));
      if (cVar1 != '\0') {
        return 1;
      }
      puVar5 = *(undefined8 **)(param_1 + 0x20);
      if (puVar5 == (undefined8 *)0x0) goto LAB_14000c8fe;
      pbVar8 = &DAT_1400210b2;
    }
    else {
      if (bVar7 == 0x58) goto LAB_14000c802;
      if (bVar7 != 0x59) goto LAB_14000c7cc;
LAB_14000c867:
      if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
        param_2 = &DAT_140020f5b;
        cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020f5b,(byte *)0x1);
        if (cVar1 != '\0') {
          return 1;
        }
      }
      cVar1 = FUN_14000d59d(param_1,param_2);
      if (cVar1 != '\0') {
        return 1;
      }
      if (bVar7 != 0x4d) {
        if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
           (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)" as ",&DAT_00000004),
           cVar1 != '\0')) {
          return 1;
        }
        cVar1 = FUN_14000c615(param_1,(byte *)0x0);
        if (cVar1 != '\0') {
          return 1;
        }
      }
LAB_14000c8db:
      puVar5 = *(undefined8 **)(param_1 + 0x20);
      if (puVar5 == (undefined8 *)0x0) goto LAB_14000c8fe;
      pbVar8 = &DAT_140020f5a;
    }
    cVar1 = FUN_140008ce0(puVar5,pbVar8,(byte *)0x1);
  }
LAB_14000c8f6:
  if (cVar1 != '\0') {
    return 1;
  }
LAB_14000c8fe:
  if (*(longlong *)param_1 != 0) {
    *(int *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + -1;
  }
  return 0;
}


// Function: FUN_14000cd5e

undefined1 FUN_14000cd5e(longlong *param_1,uint param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 uVar5;
  char cVar6;
  char *pcVar7;
  longlong local_40;
  byte bStack_38;
  undefined7 uStack_37;
  longlong local_30;
  longlong lStack_28;
  
  if (*param_1 == 0) {
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      uVar5 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1);
      return uVar5;
    }
  }
  else {
    FUN_14000f889(&local_40,param_1);
    if (local_40 == 0) {
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        pcVar7 = "{invalid syntax}";
        if (bStack_38 != 0) {
          pcVar7 = "{recursion limit reached}";
        }
        cVar6 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar7,
                              (byte *)((ulonglong)bStack_38 * 9 + 0x10));
        if (cVar6 != '\0') {
          return 1;
        }
      }
      param_1[2] = local_30;
      param_1[3] = lStack_28;
      *param_1 = local_40;
      param_1[1] = CONCAT71(uStack_37,bStack_38);
    }
    else if (param_1[4] != 0) {
      lVar1 = *param_1;
      lVar2 = param_1[1];
      lVar3 = param_1[2];
      lVar4 = param_1[3];
      *param_1 = local_40;
      param_1[1] = CONCAT71(uStack_37,bStack_38);
      param_1[2] = local_30;
      param_1[3] = lStack_28;
      uVar5 = FUN_14000c615((byte *)param_1,(byte *)(ulonglong)param_2);
      *param_1 = lVar1;
      param_1[1] = lVar2;
      param_1[2] = lVar3;
      param_1[3] = lVar4;
      return uVar5;
    }
  }
  return 0;
}


// Function: FUN_14000ce44

void FUN_14000ce44(undefined1 *param_1,longlong *param_2,char param_3)

{
  ulonglong uVar1;
  undefined1 uVar2;
  char local_28;
  undefined1 local_27;
  longlong local_20;
  
  uVar1 = param_2[2];
  if ((uVar1 < (ulonglong)param_2[1]) && (*(char *)(*param_2 + uVar1) == param_3)) {
    param_2[2] = uVar1 + 1;
    FUN_14000dbec(&local_28,param_2);
    if (local_28 == '\0') {
      if (local_20 != -1) {
        *(longlong *)(param_1 + 8) = local_20 + 1;
        goto LAB_14000ce90;
      }
      param_1[1] = 0;
    }
    else {
      param_1[1] = local_27;
    }
    uVar2 = 1;
  }
  else {
    *(undefined8 *)(param_1 + 8) = 0;
LAB_14000ce90:
    uVar2 = 0;
  }
  *param_1 = uVar2;
  return;
}


// Function: FUN_14000ceb5

void FUN_14000ceb5(undefined ***param_1,longlong *param_2)

{
  code *pcVar1;
  undefined1 auVar2 [16];
  bool bVar3;
  byte bVar4;
  ulonglong uVar5;
  undefined ***pppuVar6;
  undefined ***pppuVar7;
  undefined ***pppuVar8;
  undefined ***pppuVar9;
  undefined ***pppuVar10;
  undefined ***pppuVar11;
  
  pppuVar7 = (undefined ***)param_2[1];
  pppuVar9 = (undefined ***)param_2[2];
  if ((pppuVar9 < pppuVar7) && (*(char *)(*param_2 + (longlong)pppuVar9) == 'u')) {
    pppuVar9 = (undefined ***)((longlong)pppuVar9 + 1);
    param_2[2] = (longlong)pppuVar9;
    bVar3 = true;
  }
  else {
    bVar3 = false;
  }
  if (pppuVar7 <= pppuVar9) goto LAB_14000cf62;
  pppuVar8 = (undefined ***)*param_2;
  bVar4 = *(char *)((longlong)pppuVar8 + (longlong)pppuVar9) - 0x30;
  if (9 < bVar4) goto LAB_14000cf62;
  pppuVar9 = (undefined ***)((longlong)pppuVar9 + 1);
  param_2[2] = (longlong)pppuVar9;
  if (bVar4 != 0) {
    pppuVar6 = (undefined ***)(ulonglong)bVar4;
    do {
      pppuVar10 = pppuVar7;
      if (pppuVar7 == pppuVar9) goto LAB_14000cf51;
      bVar4 = *(char *)((longlong)pppuVar8 + (longlong)pppuVar9) - 0x30;
      if (9 < bVar4) goto LAB_14000cf39;
      pppuVar9 = (undefined ***)((longlong)pppuVar9 + 1);
      param_2[2] = (longlong)pppuVar9;
      auVar2._8_8_ = 0;
      auVar2._0_8_ = pppuVar6;
      uVar5 = SUB168(auVar2 * ZEXT816(10),0);
    } while ((SUB168(auVar2 * ZEXT816(10),8) == 0) &&
            (pppuVar6 = (undefined ***)(uVar5 + bVar4), !CARRY8(uVar5,(ulonglong)bVar4)));
    goto LAB_14000cf62;
  }
  pppuVar6 = (undefined ***)0x0;
LAB_14000cf39:
  pppuVar10 = pppuVar9;
  if ((pppuVar9 < pppuVar7) && (*(char *)((longlong)pppuVar8 + (longlong)pppuVar9) == '_')) {
    param_2[2] = (longlong)pppuVar9 + 1;
    pppuVar10 = (undefined ***)((longlong)pppuVar9 + 1);
  }
LAB_14000cf51:
  pppuVar9 = (undefined ***)((longlong)pppuVar10 + (longlong)pppuVar6);
  if ((CARRY8((ulonglong)pppuVar10,(ulonglong)pppuVar6)) ||
     (param_2[2] = (longlong)pppuVar9, pppuVar7 < pppuVar9)) goto LAB_14000cf62;
  if (((pppuVar10 < pppuVar7) && (*(char *)((longlong)pppuVar8 + (longlong)pppuVar10) < -0x40)) ||
     ((pppuVar9 < pppuVar7 && (*(char *)((longlong)pppuVar8 + (longlong)pppuVar9) < -0x40)))) {
    pppuVar6 = (undefined ***)
               FUN_14001d5d0(pppuVar8,pppuVar7,pppuVar10,pppuVar9,
                             (undefined ***)&PTR_s__rust_deps_rustc_demangle_0_1_25_140021220);
    goto LAB_14000d06f;
  }
  pppuVar7 = (undefined ***)((longlong)pppuVar8 + (longlong)pppuVar10);
  if (!bVar3) {
    *param_1 = (undefined **)pppuVar7;
    param_1[1] = (undefined **)pppuVar6;
    param_1[2] = (undefined **)0x1;
    param_1[3] = (undefined **)0x0;
    return;
  }
  pppuVar9 = pppuVar6;
  do {
    pppuVar11 = pppuVar9;
    if (pppuVar11 == (undefined ***)0x0) {
      pppuVar10 = (undefined ***)0x1;
      pppuVar9 = (undefined ***)0x0;
      pppuVar8 = pppuVar7;
      goto LAB_14000d03b;
    }
    pppuVar9 = (undefined ***)((longlong)pppuVar11 + -1);
  } while (*(char *)((longlong)pppuVar10 + (longlong)pppuVar8 + -1 + (longlong)pppuVar11) != '_');
  if (pppuVar9 == (undefined ***)0x0) {
LAB_14000cffc:
    if (pppuVar11 < pppuVar6) {
      pppuVar8 = pppuVar11;
      if (*(char *)((longlong)pppuVar7 + (longlong)pppuVar11) < -0x40) {
LAB_14000d012:
        pppuVar8 = pppuVar6;
        pppuVar9 = pppuVar6;
        pppuVar6 = (undefined ***)
                   FUN_14001d5d0(pppuVar7,pppuVar6,pppuVar11,pppuVar6,
                                 (undefined ***)&PTR_s__rust_deps_rustc_demangle_0_1_25_140021250);
        param_1 = pppuVar7;
        pppuVar7 = pppuVar8;
        goto LAB_14000d02c;
      }
    }
    else {
      pppuVar8 = pppuVar6;
      if (pppuVar11 != pppuVar6) goto LAB_14000d012;
    }
  }
  else {
    if (pppuVar9 < pppuVar6) {
      if (*(char *)((longlong)pppuVar7 + (longlong)pppuVar9) < -0x40) goto LAB_14000d06f;
      goto LAB_14000cffc;
    }
    if (pppuVar9 != pppuVar6) {
LAB_14000d06f:
      FUN_14001d5d0(pppuVar7,pppuVar6,(undefined ***)0x0,pppuVar9,
                    (undefined ***)&PTR_s__rust_deps_rustc_demangle_0_1_25_140021238);
      pcVar1 = (code *)swi(3);
      (*pcVar1)();
      return;
    }
    if (pppuVar11 != (undefined ***)0x0) goto LAB_14000cffc;
LAB_14000d02c:
    pppuVar8 = (undefined ***)0x0;
  }
  pppuVar6 = (undefined ***)((longlong)pppuVar6 - (longlong)pppuVar8);
  pppuVar8 = (undefined ***)((longlong)pppuVar8 + (longlong)pppuVar7);
  pppuVar10 = pppuVar7;
LAB_14000d03b:
  if (pppuVar6 != (undefined ***)0x0) {
    *param_1 = (undefined **)pppuVar10;
    param_1[1] = (undefined **)pppuVar9;
    param_1[2] = (undefined **)pppuVar8;
    param_1[3] = (undefined **)pppuVar6;
    return;
  }
LAB_14000cf62:
  *(undefined1 *)(param_1 + 1) = 0;
  *param_1 = (undefined **)0x0;
  return;
}


// Function: FUN_14000d08a

/* WARNING: Type propagation algorithm not settling */

ulonglong FUN_14000d08a(undefined8 *param_1,undefined8 *param_2)

{
  byte *pbVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  char cVar6;
  byte bVar7;
  char cVar8;
  uint uVar9;
  byte *pbVar10;
  code *UNRECOVERED_JUMPTABLE;
  ulonglong uVar11;
  byte *pbVar12;
  undefined8 uVar13;
  ulonglong uVar14;
  undefined *puVar15;
  char *pcVar16;
  ulonglong uVar17;
  uint uVar18;
  ulonglong uVar19;
  undefined8 uVar20;
  ulonglong uVar21;
  bool bVar22;
  ulonglong uVar23;
  longlong lVar24;
  ulonglong uVar25;
  char *unaff_R13;
  ulonglong uVar26;
  uint *puVar27;
  bool bVar28;
  uint auStack_284 [129];
  longlong local_80;
  byte *local_78;
  longlong local_70;
  char *local_68;
  ulonglong local_60;
  longlong local_58;
  uint local_4c;
  ulonglong local_48;
  
  memset(auStack_284 + 1,0,0x200);
  local_70 = param_1[3];
  if (local_70 != 0) {
    pcVar16 = (char *)param_1[2];
    local_68 = pcVar16;
    cVar8 = *pcVar16;
    pbVar12 = (byte *)*param_1;
    local_80 = param_1[1];
    local_78 = pbVar12;
    if (local_80 == 0) {
      uVar23 = 0;
    }
    else {
      pbVar10 = pbVar12 + local_80;
      uVar23 = 0;
      do {
        bVar7 = *pbVar12;
        uVar9 = (uint)bVar7;
        if ((char)bVar7 < '\0') {
          uVar18 = bVar7 & 0x1f;
          pbVar1 = pbVar12 + 1;
          if (bVar7 < 0xe0) {
            pbVar12 = pbVar12 + 2;
            uVar9 = uVar18 << 6 | *pbVar1 & 0x3f;
          }
          else {
            uVar9 = pbVar12[2] & 0x3f | (*pbVar1 & 0x3f) << 6;
            if (bVar7 < 0xf0) {
              pbVar12 = pbVar12 + 3;
              uVar9 = uVar9 | uVar18 << 0xc;
            }
            else {
              uVar9 = pbVar12[3] & 0x3f | uVar9 << 6 | (bVar7 & 7) << 0x12;
              if (uVar9 == 0x110000) break;
              pbVar12 = pbVar12 + 4;
            }
          }
        }
        else {
          pbVar12 = pbVar12 + 1;
        }
        if (uVar23 == 0x80) goto LAB_14000d407;
        auStack_284[uVar23 + 1] = uVar9;
        uVar23 = uVar23 + 1;
      } while (pbVar12 != pbVar10);
    }
    unaff_R13 = pcVar16 + local_70;
    local_58 = uVar23 * 4 + 4;
    local_60 = 700;
    uVar26 = 0x48;
    local_48 = 0x80;
    uVar14 = 0;
    while( true ) {
      pcVar16 = pcVar16 + 1;
      uVar21 = 1;
      bVar22 = true;
      bVar28 = false;
      uVar17 = 0x24;
      uVar19 = 0;
      while( true ) {
        lVar24 = 0;
        if (uVar26 <= uVar17) {
          lVar24 = uVar17 - uVar26;
        }
        uVar25 = lVar24 + (ulonglong)(lVar24 == 0);
        if (0x19 < uVar25) {
          uVar25 = 0x1a;
        }
        if (bVar28) {
          if (pcVar16 == unaff_R13) goto LAB_14000d407;
          cVar6 = *pcVar16;
          pcVar16 = pcVar16 + 1;
        }
        else {
          cVar6 = cVar8;
          if (!bVar22) goto LAB_14000d407;
        }
        bVar7 = cVar6 + 0x9f;
        if (0x19 < bVar7) {
          if (9 < (byte)(cVar6 - 0x30U)) goto LAB_14000d407;
          bVar7 = cVar6 - 0x16;
        }
        auVar2._8_8_ = 0;
        auVar2._0_8_ = CONCAT71(0,bVar7);
        auVar4._8_8_ = 0;
        auVar4._0_8_ = uVar21;
        uVar11 = SUB168(auVar2 * auVar4,0);
        if ((SUB168(auVar2 * auVar4,8) != 0) ||
           (bVar28 = CARRY8(uVar19,uVar11), uVar19 = uVar19 + uVar11, bVar28)) goto LAB_14000d407;
        if (CONCAT71(0,bVar7) < uVar25) break;
        uVar17 = uVar17 + 0x24;
        bVar22 = false;
        auVar3._8_8_ = 0;
        auVar3._0_8_ = uVar21;
        auVar5._8_8_ = 0;
        auVar5._0_8_ = 0x24 - uVar25;
        uVar21 = SUB168(auVar3 * auVar5,0);
        bVar28 = true;
        if (SUB168(auVar3 * auVar5,8) != 0) goto LAB_14000d407;
      }
      if (CARRY8(uVar14,uVar19)) goto LAB_14000d407;
      uVar21 = uVar23 + 1;
      uVar26 = (uVar14 + uVar19) / uVar21;
      uVar14 = (uVar14 + uVar19) % uVar21;
      bVar28 = CARRY8(local_48,uVar26);
      local_48 = local_48 + uVar26;
      if ((((bVar28) || (local_48 >> 0x20 != 0)) ||
          (((uint)local_48 ^ 0xd800) - 0x110000 < 0xffef0800)) ||
         ((local_48 == 0x110000 || (0x7f < uVar23)))) goto LAB_14000d407;
      if (uVar14 < uVar23) {
        do {
          auStack_284[uVar23 + 1] = auStack_284[uVar23];
          uVar23 = uVar23 - 1;
        } while (uVar14 < uVar23);
      }
      else if (0x7f < uVar14) {
        FUN_14001d0be(uVar14,0x80,&PTR_s__rust_deps_rustc_demangle_0_1_25_140021090);
        UNRECOVERED_JUMPTABLE = (code *)swi(3);
        uVar23 = (*UNRECOVERED_JUMPTABLE)();
        return uVar23;
      }
      auStack_284[uVar14 + 1] = (uint)local_48;
      puVar27 = auStack_284;
      if (pcVar16 == unaff_R13) break;
      uVar26 = (uVar19 / local_60) / uVar21 + uVar19 / local_60;
      lVar24 = 0;
      uVar23 = uVar26;
      if (0x1c7 < uVar26) {
        do {
          uVar26 = uVar23 / 0x23;
          lVar24 = lVar24 + 0x24;
          bVar28 = 0x3e57 < uVar23;
          uVar23 = uVar26;
        } while (bVar28);
      }
      uVar14 = uVar14 + 1;
      cVar8 = *pcVar16;
      uVar26 = (ulonglong)(ushort)(((int)uVar26 * 0x24 & 0xffffU) / ((int)uVar26 + 0x26U & 0xffff))
               + lVar24;
      local_58 = local_58 + 4;
      local_60 = 2;
      uVar23 = uVar21;
    }
    lVar24 = local_58;
    do {
      puVar27 = (uint *)((longlong)puVar27 + 4);
      local_4c = *puVar27;
      uVar9 = FUN_140009b40(&local_4c,param_2);
      uVar23 = (ulonglong)uVar9;
      if ((char)uVar9 != '\0') break;
      lVar24 = lVar24 + -4;
    } while (lVar24 != 0);
    goto LAB_14000d47d;
  }
  puVar15 = (undefined *)*param_1;
  uVar20 = param_1[1];
  uVar13 = *param_2;
  UNRECOVERED_JUMPTABLE = *(code **)(param_2[1] + 0x18);
  goto LAB_14000d1b6;
LAB_14000d407:
  uVar13 = *param_2;
  UNRECOVERED_JUMPTABLE = *(code **)(param_2[1] + 0x18);
  cVar8 = (*UNRECOVERED_JUMPTABLE)(uVar13,&DAT_1400210a8,9);
  uVar23 = CONCAT71((int7)((ulonglong)unaff_R13 >> 8),1);
  if ((cVar8 != '\0') ||
     (((local_80 != 0 &&
       ((cVar8 = (*UNRECOVERED_JUMPTABLE)(uVar13,local_78), cVar8 != '\0' ||
        (cVar8 = (*UNRECOVERED_JUMPTABLE)(uVar13,&DAT_1400210b1,1), cVar8 != '\0')))) ||
      (cVar8 = (*UNRECOVERED_JUMPTABLE)(uVar13,local_68,local_70), cVar8 != '\0')))) {
LAB_14000d47d:
    return uVar23 & 0xffffffff;
  }
  puVar15 = &DAT_1400210b2;
  uVar20 = 1;
LAB_14000d1b6:
                    /* WARNING: Could not recover jumptable at 0x00014000d1c9. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar23 = (*UNRECOVERED_JUMPTABLE)(uVar13,puVar15,uVar20);
  return uVar23;
}


// Function: FUN_14000d4f3

ulonglong FUN_14000d4f3(longlong *param_1)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  bool bVar4;
  
  uVar3 = param_1[2];
  if (uVar3 < (ulonglong)param_1[1]) {
    bVar1 = *(byte *)(*param_1 + uVar3);
    param_1[2] = uVar3 + 1;
    if ((byte)(bVar1 + 0xbf) < 0x1a) {
      uVar2 = 0;
      uVar3 = (ulonglong)bVar1 << 0x20;
    }
    else {
      bVar4 = (byte)(bVar1 + 0x85) < 0xe6;
      uVar2 = (ulonglong)bVar4;
      uVar3 = 0x11000000000000;
      if (bVar4) {
        uVar3 = 0;
      }
    }
  }
  else {
    uVar2 = 1;
    uVar3 = 0;
  }
  return uVar2 | uVar3;
}


// Function: FUN_14000d542

void FUN_14000d542(longlong param_1)

{
  undefined8 uVar1;
  code *pcVar2;
  char cVar3;
  undefined1 local_19;
  
  uVar1 = *(undefined8 *)(param_1 + 0x20);
  *(undefined8 *)(param_1 + 0x20) = 0;
  cVar3 = FUN_14000c615((byte *)param_1,(byte *)0x0);
  if (cVar3 == '\0') {
    *(undefined8 *)(param_1 + 0x20) = uVar1;
    return;
  }
  FUN_14001d4d0("`fmt::Error`s should be impossible without a `fmt::Formatter`",0x3d,&local_19,"",
                &PTR_s__rust_deps_rustc_demangle_0_1_25_140021268);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_14000d59d

undefined1 FUN_14000d59d(byte *param_1,byte *param_2)

{
  int iVar1;
  ulonglong uVar2;
  undefined1 uVar3;
  char cVar4;
  char cVar5;
  char *pcVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  byte bVar9;
  longlong lVar10;
  byte *pbVar11;
  ulonglong uVar12;
  char local_48;
  byte local_47;
  byte *local_40;
  
  lVar10 = *(longlong *)param_1;
  if (lVar10 == 0) {
    puVar8 = *(undefined8 **)(param_1 + 0x20);
    if (puVar8 != (undefined8 *)0x0) {
      pcVar6 = "?";
      param_2 = (byte *)0x1;
LAB_14000d608:
      uVar3 = FUN_140008ce0(puVar8,(byte *)pcVar6,param_2);
      return uVar3;
    }
    goto LAB_14000d648;
  }
  uVar7 = *(ulonglong *)(param_1 + 8);
  uVar2 = *(ulonglong *)(param_1 + 0x10);
  if (uVar7 <= uVar2) {
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"{invalid syntax}",(byte *)0x10
                           );
LAB_14000d639:
      if (cVar4 != '\0') {
        return 1;
      }
    }
LAB_14000d63d:
    param_1[0] = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = 0;
    goto LAB_14000d648;
  }
  cVar4 = *(char *)(lVar10 + uVar2);
  uVar12 = uVar2 + 1;
  *(ulonglong *)(param_1 + 0x10) = uVar12;
  pcVar6 = FUN_14000f8ff(cVar4);
  if ((byte *)pcVar6 != (byte *)0x0) {
    puVar8 = *(undefined8 **)(param_1 + 0x20);
    if (puVar8 != (undefined8 *)0x0) goto LAB_14000d608;
    goto LAB_14000d648;
  }
  iVar1 = *(int *)(param_1 + 0x18);
  *(uint *)(param_1 + 0x18) = iVar1 + 1U;
  if (500 < iVar1 + 1U) {
    if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
       (cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"{recursion limit reached}",
                              (byte *)0x19), cVar4 != '\0')) {
      return 1;
    }
    param_1[0] = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = 1;
    goto LAB_14000d648;
  }
  switch(cVar4) {
  case 'A':
  case 'S':
    pcVar6 = (char *)param_2;
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      pcVar6 = "[";
      cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"[",(byte *)0x1);
      if (cVar5 != '\0') {
        return 1;
      }
    }
    cVar5 = FUN_14000d59d(param_1,(byte *)pcVar6);
    if (cVar5 != '\0') {
      return 1;
    }
    if (cVar4 == 'A') {
      if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
        pcVar6 = "; ";
        cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"; ",(byte *)0x2);
        if (cVar4 != '\0') {
          return 1;
        }
      }
      cVar4 = FUN_14000dc8b((longlong *)param_1,(int)CONCAT71((int7)((ulonglong)pcVar6 >> 8),1));
      if (cVar4 != '\0') {
        return 1;
      }
    }
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"]",(byte *)0x1);
      break;
    }
    goto LAB_14000da5f;
  case 'B':
    cVar4 = FUN_14000fa95((longlong *)param_1);
    break;
  default:
    *(ulonglong *)(param_1 + 0x10) = uVar2;
    cVar4 = FUN_14000c615(param_1,(byte *)0x0);
    break;
  case 'D':
    if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
       (cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"dyn ",&DAT_00000004),
       cVar4 != '\0')) {
      return 1;
    }
    uVar7 = FUN_14000fc07((longlong *)param_1);
    if ((char)uVar7 != '\0') {
      return 1;
    }
    if (((*(longlong *)param_1 == 0) ||
        (uVar7 = *(ulonglong *)(param_1 + 0x10), *(ulonglong *)(param_1 + 8) <= uVar7)) ||
       (*(char *)(*(longlong *)param_1 + uVar7) != 'L')) {
      if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
        cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"{invalid syntax}",
                              (byte *)0x10);
        goto LAB_14000d639;
      }
      goto LAB_14000d63d;
    }
    *(ulonglong *)(param_1 + 0x10) = uVar7 + 1;
    FUN_14000dbec(&local_48,(longlong *)param_1);
    if (local_48 == '\0') {
      if (local_40 == (byte *)0x0) goto LAB_14000da5f;
      if ((*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) &&
         (cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)" + ",(byte *)0x3),
         cVar4 != '\0')) {
        return 1;
      }
      cVar4 = FUN_14000e2d3((undefined8 *)param_1,(ulonglong)local_40);
      break;
    }
    puVar8 = *(undefined8 **)(param_1 + 0x20);
    if (puVar8 != (undefined8 *)0x0) {
      pcVar6 = "{invalid syntax}";
      bVar9 = local_47;
      if (local_47 != 0) {
        pcVar6 = "{recursion limit reached}";
      }
LAB_14000d7ea:
      cVar4 = FUN_140008ce0(puVar8,(byte *)pcVar6,(byte *)((ulonglong)bVar9 * 9 + 0x10));
      local_47 = bVar9;
      if (cVar4 != '\0') {
        return 1;
      }
    }
LAB_14000d7fa:
    param_1[0] = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = local_47;
    goto LAB_14000d648;
  case 'F':
    uVar7 = FUN_14000f927(param_1);
    cVar4 = (char)uVar7;
    break;
  case 'O':
  case 'P':
    pcVar6 = (char *)param_2;
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      pcVar6 = &DAT_140020f5d;
      cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020f5d,(byte *)0x1);
      if (cVar5 != '\0') {
        return 1;
      }
    }
    if (cVar4 == 'P') {
      puVar8 = *(undefined8 **)(param_1 + 0x20);
      if (puVar8 == (undefined8 *)0x0) goto LAB_14000da4c;
      pcVar6 = "const ";
      pbVar11 = (byte *)0x6;
    }
    else {
LAB_14000da26:
      puVar8 = *(undefined8 **)(param_1 + 0x20);
      if (puVar8 == (undefined8 *)0x0) goto LAB_14000da4c;
      pcVar6 = "mut ";
      pbVar11 = &DAT_00000004;
    }
    cVar4 = FUN_140008ce0(puVar8,(byte *)pcVar6,pbVar11);
    if (cVar4 != '\0') {
      return 1;
    }
    goto LAB_14000da4c;
  case 'Q':
  case 'R':
    if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) {
LAB_14000d78c:
      pcVar6 = (char *)param_2;
      if ((uVar12 < uVar7) && (*(char *)(lVar10 + uVar12) == 'L')) {
        *(ulonglong *)(param_1 + 0x10) = uVar12 + 1;
        FUN_14000dbec(&local_48,(longlong *)param_1);
        if (local_48 != '\0') {
          puVar8 = *(undefined8 **)(param_1 + 0x20);
          if (puVar8 != (undefined8 *)0x0) {
            pcVar6 = "{invalid syntax}";
            bVar9 = local_47;
            if (local_47 != 0) {
              pcVar6 = "{recursion limit reached}";
            }
            goto LAB_14000d7ea;
          }
          goto LAB_14000d7fa;
        }
        pcVar6 = (char *)local_40;
        if (local_40 != (byte *)0x0) {
          cVar5 = FUN_14000e2d3((undefined8 *)param_1,(ulonglong)local_40);
          if (cVar5 != '\0') {
            return 1;
          }
          pcVar6 = (char *)local_40;
          if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
            pcVar6 = " ";
            cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)" ",(byte *)0x1);
            if (cVar5 != '\0') {
              return 1;
            }
          }
        }
      }
    }
    else {
      param_2 = &DAT_140020f5c;
      cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020f5c,(byte *)0x1);
      if (cVar5 != '\0') {
        return 1;
      }
      lVar10 = *(longlong *)param_1;
      pcVar6 = (char *)param_2;
      if (lVar10 != 0) {
        uVar7 = *(ulonglong *)(param_1 + 8);
        uVar12 = *(ulonglong *)(param_1 + 0x10);
        goto LAB_14000d78c;
      }
    }
    if (cVar4 != 'R') goto LAB_14000da26;
LAB_14000da4c:
    cVar4 = FUN_14000d59d(param_1,(byte *)pcVar6);
    break;
  case 'T':
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      param_2 = &DAT_140020f59;
      cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020f59,(byte *)0x1);
      if (cVar4 != '\0') {
        return 1;
      }
    }
    uVar7 = FUN_14000fb74((longlong *)param_1);
    if ((uVar7 & 1) != 0) {
      return 1;
    }
    if (param_2 == (byte *)0x1) {
      if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) goto LAB_14000da5f;
      cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),&DAT_140020f58,(byte *)0x1);
      if (cVar4 != '\0') {
        return 1;
      }
    }
    if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) goto LAB_14000da5f;
    cVar4 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)")",(byte *)0x1);
  }
  uVar3 = 1;
  if (cVar4 == '\0') {
LAB_14000da5f:
    if (*(longlong *)param_1 != 0) {
      *(int *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + -1;
    }
LAB_14000d648:
    uVar3 = 0;
  }
  return uVar3;
}


// Function: FUN_14000daaa

undefined8 FUN_14000daaa(byte *param_1)

{
  char cVar1;
  longlong lVar2;
  char *pcVar3;
  byte *pbVar4;
  longlong lVar5;
  bool bVar6;
  char local_40;
  byte local_3f;
  ulonglong local_38;
  
  lVar2 = *(longlong *)param_1;
  if (lVar2 != 0) {
    lVar5 = 0;
    do {
      pbVar4 = *(byte **)(param_1 + 8);
      pcVar3 = *(char **)(param_1 + 0x10);
      if ((pcVar3 < pbVar4) && (pcVar3[lVar2] == 0x45)) {
        *(char **)(param_1 + 0x10) = pcVar3 + 1;
        return 0;
      }
      bVar6 = lVar5 == 0;
      lVar5 = lVar5 + -1;
      if ((bVar6) || (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0)) {
LAB_14000db26:
        if (pbVar4 <= pcVar3) goto LAB_14000db5f;
        if (pcVar3[lVar2] == 0x4b) {
          *(char **)(param_1 + 0x10) = pcVar3 + 1;
          cVar1 = FUN_14000dc8b((longlong *)param_1,0);
        }
        else {
          if (pcVar3[lVar2] != 0x4c) goto LAB_14000db5f;
          *(char **)(param_1 + 0x10) = pcVar3 + 1;
          FUN_14000dbec(&local_40,(longlong *)param_1);
          if (local_40 != '\0') {
            if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
              pcVar3 = "{invalid syntax}";
              if (local_3f != 0) {
                pcVar3 = "{recursion limit reached}";
              }
              cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)pcVar3,
                                    (byte *)((ulonglong)local_3f * 9 + 0x10));
              if (cVar1 != '\0') {
                return 1;
              }
            }
            param_1[0] = 0;
            param_1[1] = 0;
            param_1[2] = 0;
            param_1[3] = 0;
            param_1[4] = 0;
            param_1[5] = 0;
            param_1[6] = 0;
            param_1[7] = 0;
            param_1[8] = local_3f;
            return 0;
          }
          cVar1 = FUN_14000e2d3((undefined8 *)param_1,local_38);
        }
      }
      else {
        pcVar3 = ", ";
        cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)", ",(byte *)0x2);
        if (cVar1 != '\0') {
          return 1;
        }
        lVar2 = *(longlong *)param_1;
        if (lVar2 != 0) {
          pbVar4 = *(byte **)(param_1 + 8);
          pcVar3 = *(char **)(param_1 + 0x10);
          goto LAB_14000db26;
        }
LAB_14000db5f:
        cVar1 = FUN_14000d59d(param_1,(byte *)pcVar3);
      }
      if (cVar1 != '\0') {
        return 1;
      }
      lVar2 = *(longlong *)param_1;
    } while (lVar2 != 0);
  }
  return 0;
}


// Function: FUN_14000dbec

void FUN_14000dbec(undefined1 *param_1,longlong *param_2)

{
  char cVar1;
  undefined1 auVar2 [16];
  undefined1 uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  byte bVar6;
  ulonglong uVar7;
  
  uVar7 = param_2[2];
  if ((uVar7 < (ulonglong)param_2[1]) && (*(char *)(*param_2 + uVar7) == '_')) {
    param_2[2] = uVar7 + 1;
    *(undefined8 *)(param_1 + 8) = 0;
LAB_14000dc84:
    uVar3 = 0;
  }
  else {
    uVar5 = 0;
    while (uVar7 < (ulonglong)param_2[1]) {
      cVar1 = *(char *)(*param_2 + uVar7);
      if (cVar1 == '_') {
        param_2[2] = uVar7 + 1;
        if (uVar5 != 0xffffffffffffffff) {
          *(ulonglong *)(param_1 + 8) = uVar5 + 1;
          goto LAB_14000dc84;
        }
        break;
      }
      bVar6 = cVar1 - 0x30;
      if (9 < bVar6) {
        if ((byte)(cVar1 + 0x9fU) < 0x1a) {
          bVar6 = cVar1 + 0xa9;
        }
        else {
          if (0x19 < (byte)(cVar1 + 0xbfU)) break;
          bVar6 = cVar1 - 0x1d;
        }
      }
      uVar7 = uVar7 + 1;
      param_2[2] = uVar7;
      auVar2._8_8_ = 0;
      auVar2._0_8_ = uVar5;
      uVar4 = SUB168(auVar2 * ZEXT816(0x3e),0);
      if ((SUB168(auVar2 * ZEXT816(0x3e),8) != 0) ||
         (uVar5 = uVar4 + bVar6, CARRY8(uVar4,(ulonglong)bVar6))) break;
    }
    param_1[1] = 0;
    uVar3 = 1;
  }
  *param_1 = uVar3;
  return;
}


// Function: FUN_14000dc8b

undefined1 FUN_14000dc8b(longlong *param_1,undefined4 param_2)

{
  char *pcVar1;
  char cVar2;
  char cVar3;
  char cVar4;
  undefined1 uVar5;
  undefined8 uVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  longlong lVar9;
  char *pcVar10;
  char *pcVar11;
  byte *pbVar12;
  uint uVar13;
  longlong local_38;
  byte local_30;
  undefined7 uStack_2f;
  
  lVar9 = *param_1;
  if (lVar9 == 0) {
LAB_14000e0b4:
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      uVar5 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1);
      return uVar5;
    }
    goto LAB_14000e229;
  }
  pcVar11 = (char *)param_1[1];
  pcVar1 = (char *)param_1[2];
  if (pcVar11 <= pcVar1) goto switchD_14000dd2e_caseD_53;
  cVar2 = pcVar1[lVar9];
  pcVar10 = pcVar1 + 1;
  param_1[2] = (longlong)pcVar10;
  uVar13 = (int)param_1[3] + 1;
  *(uint *)(param_1 + 3) = uVar13;
  if (500 < uVar13) {
    if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
       (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{recursion limit reached}",
                              (byte *)0x19), cVar2 != '\0')) {
      return 1;
    }
    *param_1 = 0;
    *(undefined1 *)(param_1 + 1) = 1;
    goto LAB_14000e229;
  }
  cVar3 = (char)param_2;
  switch(cVar2) {
  case 'Q':
switchD_14000dd2e_caseD_51:
    if ((cVar3 == '\0') && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
      pcVar10 = "{";
      cVar4 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{",(byte *)0x1);
      if (cVar4 != '\0') {
        return 1;
      }
    }
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      pcVar10 = "&*@";
      cVar4 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_140020f5c,(byte *)0x1);
      if (cVar4 != '\0') {
        return 1;
      }
    }
    if ((cVar2 != 'R') && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
      pcVar10 = "mut ";
      cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"mut ",&DAT_00000004);
      if (cVar2 != '\0') {
        return 1;
      }
    }
    cVar2 = FUN_14000dc8b(param_1,(int)CONCAT71((int7)((ulonglong)pcVar10 >> 8),1));
    break;
  case 'R':
    if ((pcVar11 <= pcVar10) || (pcVar10[lVar9] != 'e')) goto switchD_14000dd2e_caseD_51;
    param_1[2] = (longlong)(pcVar1 + 2);
    cVar2 = FUN_14000e99a(param_1);
    goto LAB_14000dd75;
  case 'S':
  case 'U':
  case 'W':
  case 'X':
  case 'Y':
  case 'Z':
  case '[':
  case '\\':
  case ']':
  case '^':
  case '_':
  case '`':
  case 'd':
  case 'f':
  case 'g':
  case 'k':
  case 'q':
  case 'r':
  case 'u':
  case 'v':
  case 'w':
    goto switchD_14000dd2e_caseD_53;
  case 'T':
    if ((cVar3 == '\0') && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
      pcVar10 = "{";
      cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{",(byte *)0x1);
      if (cVar2 != '\0') {
        return 1;
      }
    }
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      pcVar10 = "(><&*@";
      cVar2 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_140020f59,(byte *)0x1);
      if (cVar2 != '\0') {
        return 1;
      }
    }
    uVar7 = FUN_14000ec8e(param_1);
    if ((uVar7 & 1) != 0) {
      return 1;
    }
    if (pcVar10 == (char *)0x1) {
      if ((undefined8 *)param_1[4] == (undefined8 *)0x0) goto LAB_14000e1bc;
      cVar2 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_140020f58,(byte *)0x1);
      if (cVar2 != '\0') {
        return 1;
      }
    }
LAB_14000e000:
    puVar8 = (undefined8 *)param_1[4];
    if (puVar8 == (undefined8 *)0x0) goto LAB_14000e1bc;
    pcVar11 = ")";
LAB_14000e1ad:
    pbVar12 = (byte *)0x1;
LAB_14000e1b3:
    cVar2 = FUN_140008ce0(puVar8,(byte *)pcVar11,pbVar12);
    break;
  case 'V':
    if ((cVar3 == '\0') && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
      pcVar10 = "{";
      cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{",(byte *)0x1);
      if (cVar2 != '\0') {
        return 1;
      }
    }
    cVar2 = FUN_14000c615((byte *)param_1,(byte *)CONCAT71((int7)((ulonglong)pcVar10 >> 8),1));
    if (cVar2 != '\0') {
      return 1;
    }
    if (*param_1 == 0) goto LAB_14000e0b4;
    uVar7 = param_1[2];
    if ((ulonglong)param_1[1] <= uVar7) {
LAB_14000e090:
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{invalid syntax}",(byte *)0x10);
        goto LAB_14000df58;
      }
      goto LAB_14000df60;
    }
    cVar2 = *(char *)(*param_1 + uVar7);
    param_1[2] = uVar7 + 1;
    if (cVar2 == 'S') {
      if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
         (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)" { ",(byte *)0x3), cVar2 != '\0'))
      {
        return 1;
      }
      uVar7 = FUN_14000edb0(param_1);
      if ((uVar7 & 1) != 0) {
        return 1;
      }
      puVar8 = (undefined8 *)param_1[4];
      if (puVar8 == (undefined8 *)0x0) goto LAB_14000e1bc;
      pcVar11 = " }";
      pbVar12 = (byte *)0x2;
      goto LAB_14000e1b3;
    }
    if (cVar2 == 'T') {
      if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
         (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_140020f59,(byte *)0x1), cVar2 != '\0')
         ) {
        return 1;
      }
      uVar7 = FUN_14000ed23(param_1);
      if ((uVar7 & 1) != 0) {
        return 1;
      }
      goto LAB_14000e000;
    }
    if (cVar2 != 'U') goto LAB_14000e090;
    goto LAB_14000e1bc;
  case 'a':
  case 'i':
  case 'l':
  case 'n':
  case 's':
  case 'x':
    if ((pcVar10 < pcVar11) && (pcVar10[lVar9] == 'n')) {
      param_1[2] = (longlong)(pcVar1 + 2);
      if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
         (cVar3 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_1400210b1,(byte *)0x1), cVar3 != '\0')
         ) {
        return 1;
      }
    }
  case 'h':
  case 'j':
  case 'm':
  case 'o':
  case 't':
  case 'y':
    cVar2 = FUN_14000e3c0(param_1,cVar2);
    goto LAB_14000dd75;
  case 'b':
    FUN_14000e5f3(&local_38,param_1);
    if (local_38 == 0) {
LAB_14000e1e8:
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        pcVar11 = "{invalid syntax}";
        if (local_30 != 0) {
          pcVar11 = "{recursion limit reached}";
        }
        cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar11,
                              (byte *)((ulonglong)local_30 * 9 + 0x10));
        if (cVar2 != '\0') {
          return 1;
        }
      }
      *param_1 = 0;
      *(byte *)(param_1 + 1) = local_30;
      goto LAB_14000e229;
    }
    lVar9 = CONCAT71(uStack_2f,local_30);
    uVar7 = FUN_14000e68f(local_38,lVar9);
    if ((uVar7 & 1) == 0) goto switchD_14000dd2e_caseD_53;
    if (lVar9 == 0) {
      puVar8 = (undefined8 *)param_1[4];
      if (puVar8 == (undefined8 *)0x0) goto LAB_14000dd80;
      pcVar11 = "false";
      pbVar12 = &DAT_00000005;
      goto LAB_14000e1de;
    }
    if (lVar9 != 1) goto switchD_14000dd2e_caseD_53;
    puVar8 = (undefined8 *)param_1[4];
    if (puVar8 != (undefined8 *)0x0) {
      pcVar11 = "true";
      pbVar12 = &DAT_00000004;
      goto LAB_14000e1de;
    }
    goto LAB_14000dd80;
  case 'c':
    FUN_14000e5f3(&local_38,param_1);
    if (local_38 == 0) goto LAB_14000e1e8;
    uVar7 = CONCAT71(uStack_2f,local_30);
    uVar6 = FUN_14000e68f(local_38,uVar7);
    uVar13 = 0x110000;
    if (0xffef07ff < ((uint)uVar7 ^ 0xd800) - 0x110000) {
      uVar13 = (uint)uVar7;
    }
    if (((uVar7 >> 0x20 == 0 & (byte)uVar6) == 1) && (uVar13 != 0x110000)) {
      uVar7 = FUN_14000e7e9((undefined8 *)param_1[4],uVar13);
      cVar2 = (char)uVar7;
      goto LAB_14000dd75;
    }
    goto switchD_14000dd2e_caseD_53;
  case 'e':
    if (((cVar3 == '\0') && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) &&
       (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{",(byte *)0x1), cVar2 != '\0')) {
      return 1;
    }
    if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
       (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_140020f5d,(byte *)0x1), cVar2 != '\0'))
    {
      return 1;
    }
    cVar2 = FUN_14000e99a(param_1);
    break;
  case 'p':
    puVar8 = (undefined8 *)param_1[4];
    if (puVar8 == (undefined8 *)0x0) goto LAB_14000dd80;
    pcVar11 = "_";
    goto LAB_14000e1d8;
  default:
    if (cVar2 == 'A') {
      if (((cVar3 == '\0') && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) &&
         (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{",(byte *)0x1), cVar2 != '\0')) {
        return 1;
      }
      if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
         (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"[",(byte *)0x1), cVar2 != '\0')) {
        return 1;
      }
      uVar7 = FUN_14000ed23(param_1);
      if ((uVar7 & 1) != 0) {
        return 1;
      }
      puVar8 = (undefined8 *)param_1[4];
      if (puVar8 == (undefined8 *)0x0) goto LAB_14000e1bc;
      pcVar11 = "]";
      goto LAB_14000e1ad;
    }
    if (cVar2 == 'B') {
      cVar2 = FUN_14000e50d(param_1,param_2);
      goto LAB_14000dd75;
    }
switchD_14000dd2e_caseD_53:
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{invalid syntax}",(byte *)0x10);
LAB_14000df58:
      if (cVar2 != '\0') {
        return 1;
      }
    }
LAB_14000df60:
    *param_1 = 0;
    *(undefined1 *)(param_1 + 1) = 0;
    goto LAB_14000e229;
  }
  uVar5 = 1;
  if (cVar2 == '\0') {
LAB_14000e1bc:
    if ((cVar3 == '\0') && (puVar8 = (undefined8 *)param_1[4], puVar8 != (undefined8 *)0x0)) {
      pcVar11 = &DAT_1400210b2;
LAB_14000e1d8:
      pbVar12 = (byte *)0x1;
LAB_14000e1de:
      cVar2 = FUN_140008ce0(puVar8,(byte *)pcVar11,pbVar12);
LAB_14000dd75:
      if (cVar2 != '\0') {
        return 1;
      }
    }
LAB_14000dd80:
    if (*param_1 != 0) {
      *(int *)(param_1 + 3) = (int)param_1[3] + -1;
    }
LAB_14000e229:
    uVar5 = 0;
  }
  return uVar5;
}


// Function: FUN_14000e2d3

undefined1 FUN_14000e2d3(undefined8 *param_1,ulonglong param_2)

{
  undefined8 *puVar1;
  char cVar2;
  undefined1 uVar3;
  ulonglong uVar4;
  uint local_34;
  
  puVar1 = (undefined8 *)param_1[4];
  if (puVar1 != (undefined8 *)0x0) {
    cVar2 = FUN_140008ce0(puVar1,(byte *)"\'",(byte *)0x1);
    if (cVar2 != '\0') {
      return 1;
    }
    if (param_2 == 0) {
      uVar3 = FUN_140008ce0(puVar1,(byte *)"_",(byte *)0x1);
      return uVar3;
    }
    uVar4 = *(uint *)(param_1 + 5) - param_2;
    if (param_2 <= *(uint *)(param_1 + 5)) {
      if (uVar4 < 0x1a) {
        local_34 = (int)uVar4 + 0x61;
        uVar3 = FUN_140009b40(&local_34,puVar1);
        return uVar3;
      }
      cVar2 = FUN_140008ce0(puVar1,(byte *)"_",(byte *)0x1);
      if (cVar2 != '\0') {
        return 1;
      }
      uVar3 = FUN_140009350(uVar4,puVar1);
      return uVar3;
    }
    cVar2 = FUN_140008ce0(puVar1,(byte *)"{invalid syntax}",(byte *)0x10);
    if (cVar2 != '\0') {
      return 1;
    }
    *param_1 = 0;
    *(undefined1 *)(param_1 + 1) = 0;
  }
  return 0;
}


// Function: FUN_14000e3c0

undefined1 FUN_14000e3c0(longlong *param_1,char param_2)

{
  code *pcVar1;
  char cVar2;
  undefined1 uVar3;
  ulonglong uVar4;
  char *pcVar5;
  byte *pbVar6;
  byte *pbVar7;
  byte *pbVar8;
  byte *local_40;
  byte local_38;
  undefined7 uStack_37;
  
  if (*param_1 == 0) {
    pbVar6 = (byte *)param_1[4];
    if (pbVar6 != (byte *)0x0) {
      pcVar5 = "?";
      pbVar8 = (byte *)0x1;
LAB_14000e444:
      uVar3 = FUN_140008ce0((undefined8 *)pbVar6,(byte *)pcVar5,pbVar8);
      return uVar3;
    }
  }
  else {
    FUN_14000e5f3((longlong *)&local_40,param_1);
    if (local_40 == (byte *)0x0) {
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        pcVar5 = "{invalid syntax}";
        if (local_38 != 0) {
          pcVar5 = "{recursion limit reached}";
        }
        cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar5,
                              (byte *)((ulonglong)local_38 * 9 + 0x10));
        if (cVar2 != '\0') {
          return 1;
        }
      }
      *param_1 = 0;
      *(byte *)(param_1 + 1) = local_38;
    }
    else {
      pbVar8 = (byte *)CONCAT71(uStack_37,local_38);
      pbVar7 = pbVar8;
      uVar4 = FUN_14000e68f((longlong)local_40,(longlong)pbVar8);
      if ((uVar4 & 1) == 0) {
        pbVar6 = (byte *)param_1[4];
        if (pbVar6 == (byte *)0x0) {
          return 0;
        }
        cVar2 = FUN_140008ce0((undefined8 *)pbVar6,(byte *)"0x",(byte *)0x2);
        if (cVar2 != '\0') {
          return 1;
        }
        cVar2 = FUN_140008ce0((undefined8 *)pbVar6,local_40,pbVar8);
        pbVar8 = local_40;
      }
      else {
        pbVar6 = (byte *)param_1[4];
        if (pbVar6 == (byte *)0x0) {
          return 0;
        }
        pbVar8 = pbVar6;
        cVar2 = FUN_140009350((ulonglong)pbVar7,(undefined8 *)pbVar6);
      }
      if (cVar2 != '\0') {
        return 1;
      }
      if ((pbVar6[0x12] & 0x80) == 0) {
        pcVar5 = FUN_14000f8ff(param_2);
        if ((byte *)pcVar5 == (byte *)0x0) {
          FUN_14001d3e0(&PTR_s__rust_deps_rustc_demangle_0_1_25_140021328);
          pcVar1 = (code *)swi(3);
          uVar3 = (*pcVar1)();
          return uVar3;
        }
        goto LAB_14000e444;
      }
    }
  }
  return 0;
}


// Function: FUN_14000e50d

undefined1 FUN_14000e50d(longlong *param_1,undefined4 param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 uVar5;
  char cVar6;
  char *pcVar7;
  longlong local_40;
  byte bStack_38;
  undefined7 uStack_37;
  longlong local_30;
  longlong lStack_28;
  
  if (*param_1 == 0) {
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      uVar5 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1);
      return uVar5;
    }
  }
  else {
    FUN_14000f889(&local_40,param_1);
    if (local_40 == 0) {
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        pcVar7 = "{invalid syntax}";
        if (bStack_38 != 0) {
          pcVar7 = "{recursion limit reached}";
        }
        cVar6 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar7,
                              (byte *)((ulonglong)bStack_38 * 9 + 0x10));
        if (cVar6 != '\0') {
          return 1;
        }
      }
      param_1[2] = local_30;
      param_1[3] = lStack_28;
      *param_1 = local_40;
      param_1[1] = CONCAT71(uStack_37,bStack_38);
    }
    else if (param_1[4] != 0) {
      lVar1 = *param_1;
      lVar2 = param_1[1];
      lVar3 = param_1[2];
      lVar4 = param_1[3];
      *param_1 = local_40;
      param_1[1] = CONCAT71(uStack_37,bStack_38);
      param_1[2] = local_30;
      param_1[3] = lStack_28;
      uVar5 = FUN_14000dc8b(param_1,param_2);
      *param_1 = lVar1;
      param_1[1] = lVar2;
      param_1[2] = lVar3;
      param_1[3] = lVar4;
      return uVar5;
    }
  }
  return 0;
}


// Function: FUN_14000e5f3

void FUN_14000e5f3(longlong *param_1,undefined8 *param_2)

{
  char cVar1;
  undefined ***pppuVar2;
  undefined ***pppuVar3;
  code *pcVar4;
  undefined ***pppuVar5;
  undefined ***pppuVar6;
  
  pppuVar2 = (undefined ***)param_2[2];
  pppuVar3 = (undefined ***)*param_2;
  pppuVar5 = pppuVar2;
  do {
    pppuVar6 = pppuVar5;
    if ((undefined ***)param_2[1] <= pppuVar6) goto LAB_14000e669;
    cVar1 = *(char *)((longlong)pppuVar3 + (longlong)pppuVar6);
    param_2[2] = (undefined ***)((longlong)pppuVar6 + 1);
    pppuVar5 = (undefined ***)((longlong)pppuVar6 + 1);
  } while ((byte)(cVar1 + 0x9fU) < 6 || (byte)(cVar1 - 0x30U) < 10);
  if (cVar1 == '_') {
    if ((pppuVar6 < pppuVar2) ||
       ((pppuVar2 != (undefined ***)0x0 &&
        (*(char *)((longlong)pppuVar3 + (longlong)pppuVar2) < -0x40)))) {
      FUN_14001d5d0(pppuVar3,(undefined ***)param_2[1],pppuVar2,pppuVar6,
                    (undefined ***)&PTR_s__rust_deps_rustc_demangle_0_1_25_140021208);
      pcVar4 = (code *)swi(3);
      (*pcVar4)();
      return;
    }
    *param_1 = (longlong)pppuVar3 + (longlong)pppuVar2;
    param_1[1] = (longlong)pppuVar6 - (longlong)pppuVar2;
  }
  else {
LAB_14000e669:
    *(undefined1 *)(param_1 + 1) = 0;
    *param_1 = 0;
  }
  return;
}


// Function: FUN_14000e68f

undefined8 FUN_14000e68f(longlong param_1,longlong param_2)

{
  byte *pbVar1;
  byte bVar2;
  code *pcVar3;
  undefined8 uVar4;
  longlong lVar5;
  byte *pbVar6;
  uint uVar7;
  uint uVar8;
  undefined **local_a8 [13];
  longlong local_40;
  longlong local_38;
  
  FUN_14000af40(local_a8,param_1,param_2,&DAT_1400210b3,1);
  do {
    FUN_14000f4ef(&local_40,local_a8);
  } while (local_40 == 0);
  lVar5 = param_2;
  if ((int)local_40 == 1) {
    lVar5 = local_38;
  }
  if ((ulonglong)(param_2 - lVar5) < 0x11) {
    uVar4 = 1;
    if (param_2 != lVar5) {
      pbVar6 = (byte *)(lVar5 + param_1);
      do {
        bVar2 = *pbVar6;
        uVar7 = (uint)bVar2;
        if ((char)bVar2 < '\0') {
          uVar8 = bVar2 & 0x1f;
          pbVar1 = pbVar6 + 1;
          if (bVar2 < 0xe0) {
            pbVar6 = pbVar6 + 2;
            uVar7 = uVar8 << 6 | *pbVar1 & 0x3f;
          }
          else {
            uVar7 = pbVar6[2] & 0x3f | (*pbVar1 & 0x3f) << 6;
            if (bVar2 < 0xf0) {
              pbVar6 = pbVar6 + 3;
              uVar7 = uVar7 | uVar8 << 0xc;
            }
            else {
              pbVar1 = pbVar6 + 3;
              pbVar6 = pbVar6 + 4;
              uVar7 = *pbVar1 & 0x3f | uVar7 << 6 | (bVar2 & 7) << 0x12;
            }
          }
        }
        else {
          pbVar6 = pbVar6 + 1;
        }
        uVar8 = uVar7 - 0x30;
        if (0x39 < uVar7) {
          uVar8 = (uVar7 - 0x41 & 0xffffffdf) + 10;
        }
        if (0xf < uVar8) {
          FUN_14001d3e0(&PTR_s__rust_deps_rustc_demangle_0_1_25_1400210b8);
          pcVar3 = (code *)swi(3);
          uVar4 = (*pcVar3)();
          return uVar4;
        }
      } while (pbVar6 != (byte *)(param_2 + param_1));
    }
  }
  else {
    uVar4 = 0;
  }
  return uVar4;
}


// Function: FUN_14000e7e9

ulonglong FUN_14000e7e9(undefined8 *param_1,uint param_2)

{
  uint uVar1;
  char cVar2;
  ulonglong uVar3;
  uint uVar4;
  undefined8 unaff_RDI;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined8 local_60;
  undefined2 local_58;
  byte local_56;
  byte local_55;
  undefined2 local_50;
  undefined2 uStack_4e;
  undefined4 uStack_4c;
  undefined2 uStack_48;
  
  if (param_1 == (undefined8 *)0x0) {
    uVar3 = 0;
  }
  else {
    cVar2 = (**(code **)(param_1[1] + 0x20))(*param_1,0x27);
    uVar3 = CONCAT71((int7)((ulonglong)unaff_RDI >> 8),1);
    if (cVar2 == '\0') {
      do {
        while (param_2 != 0x22) {
          if (param_2 == 0x110000) {
                    /* WARNING: Could not recover jumptable at 0x00014000e997. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            uVar3 = (**(code **)(param_1[1] + 0x20))(*param_1,0x27);
            return uVar3;
          }
          if ((int)param_2 < 0xd) {
            if (param_2 == 0) {
              local_50 = 0x305c;
              goto LAB_14000e8e7;
            }
            if (param_2 == 9) {
              local_50 = 0x745c;
              goto LAB_14000e8e7;
            }
            if (param_2 == 10) {
              local_50 = 0x6e5c;
              goto LAB_14000e8e7;
            }
LAB_14000e8ad:
            if (((param_2 < 0x300) || (uVar5 = FUN_140009910(param_2), (char)uVar5 == '\0')) &&
               (uVar5 = FUN_1400097e0(param_2), (char)uVar5 != '\0')) {
              local_50 = (undefined2)param_2;
              uStack_4e = (undefined2)(param_2 >> 0x10);
              uVar6 = 0x81;
              uVar5 = 0x80;
            }
            else {
              FUN_14000f295(&local_60,param_2);
              uStack_48 = local_58;
              local_50 = (undefined2)local_60;
              uStack_4e = (undefined2)((ulonglong)local_60 >> 0x10);
              uStack_4c = (undefined4)((ulonglong)local_60 >> 0x20);
              uVar5 = (ulonglong)local_56;
              uVar6 = (ulonglong)local_55;
            }
          }
          else {
            if (param_2 == 0xd) {
              local_50 = 0x725c;
            }
            else if (param_2 == 0x27) {
              local_50 = 0x275c;
            }
            else {
              if (param_2 != 0x5c) goto LAB_14000e8ad;
              local_50 = 0x5c5c;
            }
LAB_14000e8e7:
            uStack_4e = 0;
            uStack_4c = 0;
            uStack_48 = 0;
            uVar6 = 2;
            uVar5 = 0;
          }
          local_58 = uStack_48;
          uVar1 = CONCAT22(uStack_4e,local_50);
          local_60 = CONCAT44(uStack_4c,uVar1);
          while (uVar5 < uVar6) {
            uVar4 = uVar1;
            if ((byte)uVar6 < 0x81) {
              uVar4 = (uint)*(byte *)((longlong)&local_60 + uVar5);
            }
            cVar2 = (**(code **)(param_1[1] + 0x20))(*param_1,uVar4);
            uVar5 = uVar5 + 1;
            if (cVar2 != '\0') goto LAB_14000e964;
          }
          param_2 = 0x110000;
        }
        cVar2 = (**(code **)(param_1[1] + 0x20))(*param_1,0x22);
        param_2 = 0x110000;
      } while (cVar2 == '\0');
    }
  }
LAB_14000e964:
  return uVar3 & 0xffffffff;
}


// Function: FUN_14000e99a

undefined1 FUN_14000e99a(longlong *param_1)

{
  undefined8 *puVar1;
  code *pcVar2;
  char cVar3;
  byte bVar4;
  undefined1 uVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  char *pcVar9;
  ulonglong uVar10;
  longlong local_88;
  ulonglong local_80;
  longlong local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined2 local_58;
  byte local_56;
  byte local_55;
  undefined2 local_50;
  undefined2 uStack_4e;
  undefined4 uStack_4c;
  undefined2 uStack_48;
  
  if (*param_1 == 0) {
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      uVar5 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1);
      return uVar5;
    }
  }
  else {
    FUN_14000e5f3(&local_88,param_1);
    if (local_88 == 0) {
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        pcVar9 = "{invalid syntax}";
        if ((char)local_80 != '\0') {
          pcVar9 = "{recursion limit reached}";
        }
        cVar3 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar9,
                              (byte *)((local_80 & 0xff) * 9 + 0x10));
        if (cVar3 != '\0') {
          return 1;
        }
      }
      *param_1 = 0;
      *(char *)(param_1 + 1) = (char)local_80;
    }
    else {
      if ((local_80 & 1) == 0) {
        local_70 = 0;
        local_68 = 2;
        local_78 = local_88 + local_80;
        do {
          uVar7 = FUN_14000ef7f(&local_88);
        } while ((uint)uVar7 < 0x110000);
        if ((uint)uVar7 == 0x110001) {
          puVar1 = (undefined8 *)param_1[4];
          if (puVar1 == (undefined8 *)0x0) {
            return 0;
          }
          cVar3 = (**(code **)(puVar1[1] + 0x20))(*puVar1,0x22);
          if (cVar3 != '\0') {
            return 1;
          }
          local_70 = 0;
          local_68 = 2;
          local_78 = local_88 + local_80;
          do {
            while( true ) {
              uVar7 = FUN_14000ef7f(&local_88);
              uVar6 = (uint)uVar7;
              if (uVar6 == 0x110001) {
                uVar5 = (**(code **)(puVar1[1] + 0x20))(*puVar1,0x22);
                return uVar5;
              }
              if (uVar6 == 0x110000) {
                FUN_14001d4d0("called `Result::unwrap()` on an `Err` value",0x2b,&local_60,
                              &DAT_140020cd8,&PTR_s__rustc_29483883eed69d5fb4db01964_140020c70);
                pcVar2 = (code *)swi(3);
                uVar5 = (*pcVar2)();
                return uVar5;
              }
              if (uVar6 != 0x27) break;
              cVar3 = (**(code **)(puVar1[1] + 0x20))(*puVar1,0x27);
              if (cVar3 != '\0') {
                return 1;
              }
            }
            if ((int)uVar6 < 0xd) {
              if (uVar6 == 0) {
                local_50 = 0x305c;
                goto LAB_14000eb26;
              }
              if (uVar6 == 9) {
                local_50 = 0x745c;
                goto LAB_14000eb26;
              }
              if (uVar6 == 10) {
                local_50 = 0x6e5c;
                goto LAB_14000eb26;
              }
LAB_14000eaec:
              if (((uVar6 < 0x300) || (uVar10 = FUN_140009910(uVar6), (char)uVar10 == '\0')) &&
                 (uVar10 = FUN_1400097e0(uVar6), (char)uVar10 != '\0')) {
                local_50 = (undefined2)uVar7;
                uStack_4e = (undefined2)(uVar7 >> 0x10);
                uVar7 = 0x81;
                bVar4 = 0x80;
              }
              else {
                FUN_14000f295(&local_60,uVar6);
                uStack_48 = local_58;
                local_50 = (undefined2)local_60;
                uStack_4e = (undefined2)((ulonglong)local_60 >> 0x10);
                uStack_4c = (undefined4)((ulonglong)local_60 >> 0x20);
                uVar7 = (ulonglong)local_55;
                bVar4 = local_56;
              }
            }
            else {
              if (uVar6 == 0xd) {
                local_50 = 0x725c;
              }
              else if (uVar6 == 0x22) {
                local_50 = 0x225c;
              }
              else {
                if (uVar6 != 0x5c) goto LAB_14000eaec;
                local_50 = 0x5c5c;
              }
LAB_14000eb26:
              uStack_4e = 0;
              uStack_4c = 0;
              uStack_48 = 0;
              uVar7 = 2;
              bVar4 = 0;
            }
            local_58 = uStack_48;
            uVar6 = CONCAT22(uStack_4e,local_50);
            local_60 = CONCAT44(uStack_4c,uVar6);
            uVar10 = (ulonglong)bVar4;
            while (uVar10 < uVar7) {
              uVar8 = uVar6;
              if ((byte)uVar7 < 0x81) {
                uVar8 = (uint)*(byte *)((longlong)&local_60 + uVar10);
              }
              cVar3 = (**(code **)(puVar1[1] + 0x20))(*puVar1,uVar8);
              uVar10 = uVar10 + 1;
              if (cVar3 != '\0') {
                return 1;
              }
            }
          } while( true );
        }
      }
      if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
         (cVar3 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"{invalid syntax}",(byte *)0x10),
         cVar3 != '\0')) {
        return 1;
      }
      *param_1 = 0;
      *(undefined1 *)(param_1 + 1) = 0;
    }
  }
  return 0;
}


// Function: FUN_14000ec8e

undefined8 FUN_14000ec8e(longlong *param_1)

{
  ulonglong uVar1;
  char cVar2;
  longlong lVar3;
  char *in_RDX;
  longlong lVar4;
  
  lVar3 = *param_1;
  if (lVar3 != 0) {
    lVar4 = 0;
    do {
      uVar1 = param_1[2];
      if ((uVar1 < (ulonglong)param_1[1]) && (*(char *)(lVar3 + uVar1) == 'E')) {
        param_1[2] = uVar1 + 1;
        return 0;
      }
      if ((lVar4 != 0) && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
        in_RDX = ", ";
        cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)", ",(byte *)0x2);
        if (cVar2 != '\0') {
          return 1;
        }
      }
      in_RDX = (char *)CONCAT71((int7)((ulonglong)in_RDX >> 8),1);
      cVar2 = FUN_14000dc8b(param_1,(int)in_RDX);
      if (cVar2 != '\0') {
        return 1;
      }
      lVar4 = lVar4 + 1;
      lVar3 = *param_1;
    } while (lVar3 != 0);
  }
  return 0;
}


// Function: FUN_14000ed23

undefined8 FUN_14000ed23(longlong *param_1)

{
  ulonglong uVar1;
  char cVar2;
  longlong lVar3;
  char *in_RDX;
  longlong lVar4;
  bool bVar5;
  
  lVar3 = *param_1;
  if (lVar3 != 0) {
    lVar4 = 0;
    do {
      uVar1 = param_1[2];
      if ((uVar1 < (ulonglong)param_1[1]) && (*(char *)(lVar3 + uVar1) == 'E')) {
        param_1[2] = uVar1 + 1;
        return 0;
      }
      bVar5 = lVar4 != 0;
      lVar4 = lVar4 + -1;
      if ((bVar5) && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
        in_RDX = ", ";
        cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)", ",(byte *)0x2);
        if (cVar2 != '\0') {
          return 1;
        }
      }
      in_RDX = (char *)CONCAT71((int7)((ulonglong)in_RDX >> 8),1);
      cVar2 = FUN_14000dc8b(param_1,(int)in_RDX);
      if (cVar2 != '\0') {
        return 1;
      }
      lVar3 = *param_1;
    } while (lVar3 != 0);
  }
  return 0;
}


// Function: FUN_14000edb0

undefined8 FUN_14000edb0(longlong *param_1)

{
  char cVar1;
  longlong lVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  char *pcVar5;
  longlong lVar6;
  byte bVar7;
  bool bVar8;
  undefined8 local_88 [2];
  undefined8 local_78;
  undefined8 uStack_70;
  char local_60;
  byte bStack_5f;
  undefined6 uStack_5e;
  byte bStack_58;
  undefined8 local_50;
  undefined8 uStack_48;
  
  lVar2 = *param_1;
  if (lVar2 != 0) {
    lVar6 = 0;
    do {
      uVar3 = param_1[2];
      if ((uVar3 < (ulonglong)param_1[1]) && (*(char *)(lVar2 + uVar3) == 'E')) {
        param_1[2] = uVar3 + 1;
        return 0;
      }
      bVar8 = lVar6 == 0;
      lVar6 = lVar6 + -1;
      if ((bVar8) || ((undefined8 *)param_1[4] == (undefined8 *)0x0)) {
LAB_14000ee32:
        FUN_14000ce44(&local_60,param_1,'s');
        if (local_60 == '\x01') {
          puVar4 = (undefined8 *)param_1[4];
          bVar7 = bStack_5f;
          if (puVar4 != (undefined8 *)0x0) {
            pcVar5 = "{invalid syntax}";
            if (bStack_5f != 0) {
              pcVar5 = "{recursion limit reached}";
            }
LAB_14000ee69:
            cVar1 = FUN_140008ce0(puVar4,(byte *)pcVar5,(byte *)((ulonglong)bVar7 * 9 + 0x10));
            if (cVar1 != '\0') {
              return 1;
            }
          }
LAB_14000ee76:
          *param_1 = 0;
          *(byte *)(param_1 + 1) = bVar7;
        }
        else {
          if (*param_1 == 0) goto LAB_14000eefb;
          FUN_14000ceb5((undefined ***)&local_60,param_1);
          if (CONCAT62(uStack_5e,CONCAT11(bStack_5f,local_60)) == 0) {
            puVar4 = (undefined8 *)param_1[4];
            bVar7 = bStack_58;
            if (puVar4 != (undefined8 *)0x0) {
              pcVar5 = "{invalid syntax}";
              if (bStack_58 != 0) {
                pcVar5 = "{recursion limit reached}";
              }
              goto LAB_14000ee69;
            }
            goto LAB_14000ee76;
          }
          local_78 = local_50;
          uStack_70 = uStack_48;
          pcVar5 = (char *)param_1[4];
          if (pcVar5 != (char *)0x0) {
            uVar3 = FUN_14000d08a(local_88,(undefined8 *)pcVar5);
            if ((char)uVar3 != '\0') {
              return 1;
            }
            if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
              pcVar5 = 
              ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
              ;
              cVar1 = FUN_140008ce0((undefined8 *)param_1[4],
                                    (byte *)
                                    ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
                                    ,(byte *)0x2);
              if (cVar1 != '\0') {
                return 1;
              }
            }
          }
          cVar1 = FUN_14000dc8b(param_1,(int)CONCAT71((int7)((ulonglong)pcVar5 >> 8),1));
          if (cVar1 != '\0') {
            return 1;
          }
        }
      }
      else {
        cVar1 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)", ",(byte *)0x2);
        if (cVar1 != '\0') {
          return 1;
        }
        if (*param_1 != 0) goto LAB_14000ee32;
LAB_14000eefb:
        if (((undefined8 *)param_1[4] != (undefined8 *)0x0) &&
           (cVar1 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1), cVar1 != '\0'))
        {
          return 1;
        }
      }
      lVar2 = *param_1;
    } while (lVar2 != 0);
  }
  return 0;
}


// Function: FUN_14000ef7f

ulonglong FUN_14000ef7f(longlong *param_1)

{
  byte bVar1;
  code *pcVar2;
  byte *pbVar3;
  ulonglong uVar4;
  char *pcVar5;
  longlong lVar6;
  byte *pbVar7;
  uint uVar8;
  byte ***unaff_RSI;
  uint uVar9;
  uint uVar10;
  longlong lVar11;
  undefined **local_b8;
  undefined8 local_b0;
  byte ***local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  longlong local_88;
  byte **local_80;
  byte *local_78;
  byte **local_70;
  undefined1 *local_68;
  longlong *local_60;
  code *local_58;
  byte *local_50;
  longlong local_48;
  byte *local_40;
  ulonglong local_38;
  byte local_2c;
  byte local_2b [3];
  
  uVar4 = param_1[4];
  lVar6 = param_1[1] - uVar4;
  if ((ulonglong)param_1[1] < uVar4) {
    return 0x110001;
  }
  pbVar7 = (byte *)*param_1;
  *param_1 = (longlong)(pbVar7 + uVar4);
  param_1[1] = lVar6;
  if (uVar4 == 2) {
    bVar1 = *pbVar7;
    uVar9 = bVar1 - 0x30;
    if (0x39 < bVar1) {
      uVar9 = (bVar1 - 0x41 & 0xffffffdf) + 10;
    }
    if (uVar9 < 0x10) {
      bVar1 = pbVar7[1];
      uVar8 = (bVar1 - 0x41 & 0xffffffdf) + 10;
      unaff_RSI = (byte ***)(ulonglong)uVar8;
      uVar10 = bVar1 - 0x30;
      if (0x39 < bVar1) {
        uVar10 = uVar8;
      }
      if (uVar10 < 0x10) {
        local_2c = (byte)uVar10 | (char)uVar9 << 4;
        if ((char)local_2c < '\0') {
          if (local_2c < 0xc0) {
            return 0x110000;
          }
          local_38 = 2;
          if (((0xdf < local_2c) && (local_38 = 3, 0xef < local_2c)) &&
             (local_38 = 4, 0xf7 < local_2c)) {
            return 0x110000;
          }
          pbVar3 = local_2b;
          local_2b[0] = 0;
          local_2b[1] = 0;
          local_2b[2] = 0;
          lVar11 = 0;
          pbVar7 = pbVar7 + 2;
          do {
            local_40 = &local_2c;
            if ((ulonglong)(lVar6 + lVar11) < 2) {
              return 0x110000;
            }
            *param_1 = (longlong)(pbVar7 + 2);
            param_1[1] = lVar6 + lVar11 + -2;
            bVar1 = *pbVar7;
            uVar9 = bVar1 - 0x30;
            if (0x39 < bVar1) {
              uVar9 = (bVar1 - 0x41 & 0xffffffdf) + 10;
            }
            unaff_RSI = (byte ***)(ulonglong)uVar9;
            if (0xf < uVar9) goto LAB_14000f1f5;
            bVar1 = pbVar7[1];
            uVar10 = bVar1 - 0x30;
            if (0x39 < bVar1) {
              uVar10 = (bVar1 - 0x41 & 0xffffffdf) + 10;
            }
            if (0xf < uVar10) goto LAB_14000f1f5;
            *pbVar3 = (byte)uVar10 | (char)uVar9 << 4;
            lVar11 = lVar11 + -2;
            pbVar3 = pbVar3 + 1;
            pbVar7 = pbVar7 + 2;
          } while (local_38 * 2 + -2 + lVar11 != 0);
        }
        else {
          local_2b[0] = 0;
          local_2b[1] = 0;
          local_2b[2] = 0;
          local_38 = 1;
        }
        unaff_RSI = &local_80;
        local_40 = &local_2c;
        FUN_140009c40(unaff_RSI,(longlong)local_40,local_38);
        if (((ulonglong)local_80 & 1) != 0) {
          return 0x110000;
        }
        local_50 = local_78;
        local_48 = (longlong)local_70;
        pbVar7 = local_78 + (longlong)local_70;
        pcVar5 = (char *)local_78;
        if (local_70 != (byte **)0x0) {
          bVar1 = *local_78;
          uVar4 = (ulonglong)bVar1;
          if ((char)bVar1 < '\0') {
            uVar9 = bVar1 & 0x1f;
            if (bVar1 < 0xe0) {
              pbVar3 = local_78 + 2;
              uVar4 = (ulonglong)(uVar9 << 6 | local_78[1] & 0x3f);
            }
            else {
              uVar10 = local_78[2] & 0x3f | (local_78[1] & 0x3f) << 6;
              if (bVar1 < 0xf0) {
                pbVar3 = local_78 + 3;
                uVar4 = (ulonglong)(uVar10 | uVar9 << 0xc);
              }
              else {
                pbVar3 = local_78 + 4;
                uVar4 = (ulonglong)(local_78[3] & 0x3f | uVar10 << 6 | (bVar1 & 7) << 0x12);
              }
            }
          }
          else {
            pbVar3 = local_78 + 1;
          }
          if ((pbVar3 == pbVar7) && ((int)uVar4 != 0x110000)) {
            return uVar4;
          }
        }
        goto LAB_14000f21d;
      }
    }
LAB_14000f1f5:
    FUN_14001d3e0(&PTR_s__rust_deps_rustc_demangle_0_1_25_1400210e8);
  }
  pcVar5 = 
  "internal error: entered unreachable code/rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\alloc\\src\\vec\\mod.rs"
  ;
  pbVar7 = (byte *)0x28;
  FUN_14001d260("internal error: entered unreachable code/rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\alloc\\src\\vec\\mod.rs"
                ,0x28,&PTR_s__rust_deps_rustc_demangle_0_1_25_1400210d0);
LAB_14000f21d:
  local_88 = FUN_14000f36d((longlong)pcVar5,(longlong)pbVar7);
  local_60 = &local_88;
  local_80 = &local_40;
  local_78 = &LAB_14000f3a2;
  local_70 = &local_50;
  local_68 = &LAB_14000baaf;
  local_58 = FUN_1400083a0;
  local_b8 = &PTR_DAT_140021170;
  local_b0 = 4;
  local_98 = 0;
  local_a0 = 3;
  local_a8 = unaff_RSI;
  FUN_14001d130(&local_b8,&PTR_s__rust_deps_rustc_demangle_0_1_25_1400211b0);
  pcVar2 = (code *)swi(3);
  uVar4 = (*pcVar2)();
  return uVar4;
}


// Function: FUN_14000f295

void FUN_14000f295(undefined8 *param_1,uint param_2)

{
  uint uVar1;
  undefined2 uStack_c;
  undefined2 uStack_a;
  undefined1 uStack_8;
  char cStack_7;
  char cStack_6;
  char cStack_5;
  char cStack_4;
  char cStack_3;
  undefined2 uStack_2;
  
  uVar1 = 0x1f;
  if ((param_2 | 1) != 0) {
    for (; (param_2 | 1) >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  uVar1 = (uVar1 ^ 0x1c) >> 2;
  uStack_8 = 0;
  uStack_a = 0;
  cStack_7 = "0123456789abcdef"[param_2 >> 0x14];
  cStack_6 = "0123456789abcdef"[param_2 >> 0x10 & 0xf];
  cStack_5 = "0123456789abcdef"[param_2 >> 0xc & 0xf];
  cStack_4 = "0123456789abcdef"[param_2 >> 8 & 0xf];
  cStack_3 = "0123456789abcdef"[param_2 >> 4 & 0xf];
  uStack_2 = CONCAT11(0x7d,"0123456789abcdef"[param_2 & 0xf]);
  *(undefined2 *)((longlong)&uStack_c + (ulonglong)uVar1) = 0x755c;
  *(undefined1 *)((longlong)&uStack_a + (ulonglong)uVar1) = 0x7b;
  *(undefined2 *)(param_1 + 1) = uStack_2;
  *param_1 = CONCAT17(cStack_3,CONCAT16(cStack_4,CONCAT15(cStack_5,CONCAT14(cStack_6,CONCAT13(
                                                  cStack_7,CONCAT12(uStack_8,uStack_a))))));
  *(char *)((longlong)param_1 + 10) = (char)uVar1 + -2;
  *(undefined1 *)((longlong)param_1 + 0xb) = 10;
  return;
}


// Function: FUN_14000f36d

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong FUN_14000f36d(longlong param_1,longlong param_2)

{
  undefined2 uVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 (*pauVar6) [16];
  undefined1 (*pauVar7) [16];
  undefined1 (*pauVar8) [16];
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  longlong lVar21;
  char cVar26;
  char cVar27;
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  longlong lVar28;
  undefined1 auVar25 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  longlong lVar33;
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  longlong lVar36;
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar49 [16];
  undefined1 auVar50 [16];
  undefined1 auVar51 [16];
  
  uVar5 = param_2 - param_1;
  if (uVar5 < 0x20) {
    if (param_2 != param_1) {
      lVar3 = 0;
      uVar9 = 0;
      do {
        lVar3 = lVar3 + (ulonglong)(-0x41 < *(char *)(param_1 + uVar9));
        uVar9 = uVar9 + 1;
      } while (uVar5 != uVar9);
      return lVar3;
    }
    return 0;
  }
  pauVar7 = (undefined1 (*) [16])(param_1 + 7U & 0xfffffffffffffff8);
  uVar5 = uVar5 - ((longlong)pauVar7 - param_1);
  uVar2 = (uint)uVar5 & 7;
  uVar9 = (longlong)pauVar7 - param_1;
  if (uVar9 == 0) {
    lVar3 = 0;
  }
  else {
    if (3 < uVar9) {
      uVar10 = (ulonglong)((uint)uVar9 & 4);
      lVar3 = 0;
      lVar21 = 0;
      uVar4 = 0;
      lVar28 = 0;
      lVar33 = 0;
      do {
        uVar1 = *(undefined2 *)(param_1 + 2 + uVar4);
        auVar16[0] = -(DAT_14001f380 < (char)*(undefined2 *)(param_1 + uVar4));
        cVar26 = -(UNK_14001f381 < (char)((ushort)*(undefined2 *)(param_1 + uVar4) >> 8));
        cVar27 = -(UNK_14001f387 < '\0');
        auVar16._8_8_ =
             (undefined8)
             (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar27,cVar27),
                                                                    -(UNK_14001f386 < '\0')),
                                                           -(UNK_14001f386 < '\0')),
                                                  -(UNK_14001f385 < '\0')),-(UNK_14001f385 < '\0')),
                                -(UNK_14001f384 < '\0')),CONCAT11(-(UNK_14001f384 < '\0'),cVar27))
             >> 8);
        auVar16[7] = -(UNK_14001f383 < '\0');
        auVar16[6] = -(UNK_14001f383 < '\0');
        auVar16[5] = -(UNK_14001f382 < '\0');
        auVar16[4] = -(UNK_14001f382 < '\0');
        auVar16[3] = cVar26;
        auVar16[2] = cVar26;
        auVar16[1] = auVar16[0];
        auVar16 = pshuflw(auVar16,auVar16,0xd4);
        auVar20._12_4_ = auVar16._12_4_;
        auVar20._0_8_ = auVar16._0_8_;
        auVar20._8_4_ = auVar16._4_4_;
        auVar20 = auVar20 & _DAT_14001f390;
        lVar3 = lVar3 + auVar20._0_8_;
        lVar21 = lVar21 + auVar20._8_8_;
        auVar31[0] = -(DAT_14001f380 < (char)uVar1);
        cVar26 = -(UNK_14001f381 < (char)((ushort)uVar1 >> 8));
        cVar27 = -(UNK_14001f387 < '\0');
        auVar31._8_8_ =
             (undefined8)
             (CONCAT72(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(cVar27,cVar27),
                                                                    -(UNK_14001f386 < '\0')),
                                                           -(UNK_14001f386 < '\0')),
                                                  -(UNK_14001f385 < '\0')),-(UNK_14001f385 < '\0')),
                                -(UNK_14001f384 < '\0')),CONCAT11(-(UNK_14001f384 < '\0'),cVar27))
             >> 8);
        auVar31[7] = -(UNK_14001f383 < '\0');
        auVar31[6] = -(UNK_14001f383 < '\0');
        auVar31[5] = -(UNK_14001f382 < '\0');
        auVar31[4] = -(UNK_14001f382 < '\0');
        auVar31[3] = cVar26;
        auVar31[2] = cVar26;
        auVar31[1] = auVar31[0];
        auVar16 = pshuflw(auVar20,auVar31,0xd4);
        auVar24._12_4_ = auVar16._12_4_;
        auVar24._0_8_ = auVar16._0_8_;
        auVar24._8_4_ = auVar16._4_4_;
        lVar28 = lVar28 + SUB168(auVar24 & _DAT_14001f390,0);
        lVar33 = lVar33 + SUB168(auVar24 & _DAT_14001f390,8);
        uVar4 = uVar4 + 4;
      } while (uVar10 != uVar4);
      lVar3 = lVar33 + lVar21 + lVar28 + lVar3;
      goto LAB_140008838;
    }
    lVar3 = 0;
    uVar10 = 0;
    do {
      lVar3 = lVar3 + (ulonglong)(-0x41 < *(char *)(param_1 + uVar10));
      uVar10 = uVar10 + 1;
LAB_140008838:
    } while (uVar9 != uVar10);
  }
  if ((uVar5 & 7) == 0) {
    uVar9 = 0;
  }
  else {
    uVar4 = uVar5 & 0xfffffffffffffff8;
    uVar9 = (ulonglong)(-0x41 < (char)(*pauVar7)[uVar4]);
    if (((((uVar2 != 1) && (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar4 + 1]), uVar2 != 2)) &&
         (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar4 + 2]), uVar2 != 3)) &&
        ((uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar4 + 3]), uVar2 != 4 &&
         (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar4 + 4]), uVar2 != 5)))) &&
       (uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar4 + 5]), uVar2 != 6)) {
      uVar9 = uVar9 + (-0x41 < (char)(*pauVar7)[uVar4 + 6]);
    }
  }
  lVar3 = uVar9 + lVar3;
  uVar5 = uVar5 >> 3;
  auVar13._8_4_ = 0xffffffff;
  auVar13._0_8_ = 0xffffffffffffffff;
  auVar13._12_4_ = 0xffffffff;
  do {
    pauVar8 = pauVar7;
    if (uVar5 == 0) {
      return lVar3;
    }
    uVar9 = 0xc0;
    if (uVar5 < 0xc0) {
      uVar9 = uVar5;
    }
    if (uVar5 < 4) {
      uVar4 = 0;
    }
    else {
      uVar10 = uVar9 >> 2 & 0x3fffffff;
      uVar11 = uVar10 - 1 & 0x7ffffffffffffff;
      if (uVar11 < 3) {
        uVar4 = 0;
        pauVar6 = pauVar8;
      }
      else {
        uVar11 = uVar11 + 1;
        uVar12 = uVar11 & 0xfffffffffffffffc;
        pauVar6 = pauVar8 + uVar12 * 2;
        pauVar7 = pauVar8 + 4;
        lVar21 = 0;
        lVar28 = 0;
        lVar33 = 0;
        lVar36 = 0;
        uVar4 = uVar12;
        do {
          auVar43._8_8_ = *(ulonglong *)pauVar7[-2];
          auVar43._0_8_ = *(ulonglong *)pauVar7[-4];
          auVar37._0_8_ = SUB168(auVar43 ^ auVar13,0) >> 7;
          auVar37._8_8_ = SUB168(auVar43 ^ auVar13,8) >> 7;
          auVar17._0_8_ = *(ulonglong *)pauVar7[-4] >> 6;
          auVar17._8_8_ = *(ulonglong *)pauVar7[-2] >> 6;
          auVar20 = (auVar17 | auVar37) & _DAT_14001f3a0;
          auVar40._8_8_ = *(ulonglong *)(pauVar7[-2] + 8);
          auVar40._0_8_ = *(ulonglong *)(pauVar7[-4] + 8);
          auVar29._8_8_ = *(ulonglong *)pauVar7[-1];
          auVar29._0_8_ = *(ulonglong *)pauVar7[-3];
          auVar22._8_8_ = *(ulonglong *)(pauVar7[-1] + 8);
          auVar22._0_8_ = *(ulonglong *)(pauVar7[-3] + 8);
          auVar41._8_8_ = *(ulonglong *)pauVar7[2];
          auVar41._0_8_ = *(ulonglong *)*pauVar7;
          auVar49._0_8_ = SUB168(auVar41 ^ auVar13,0) >> 7;
          auVar49._8_8_ = SUB168(auVar41 ^ auVar13,8) >> 7;
          auVar42._0_8_ = *(ulonglong *)*pauVar7 >> 6;
          auVar42._8_8_ = *(ulonglong *)pauVar7[2] >> 6;
          auVar43 = (auVar42 | auVar49) & _DAT_14001f3a0;
          auVar44._8_8_ = *(ulonglong *)(pauVar7[2] + 8);
          auVar44._0_8_ = *(ulonglong *)(*pauVar7 + 8);
          auVar38._8_8_ = *(ulonglong *)pauVar7[3];
          auVar38._0_8_ = *(ulonglong *)pauVar7[1];
          auVar34._8_8_ = *(ulonglong *)(pauVar7[3] + 8);
          auVar34._0_8_ = *(ulonglong *)(pauVar7[1] + 8);
          auVar47._0_8_ = SUB168(auVar40 ^ auVar13,0) >> 7;
          auVar47._8_8_ = SUB168(auVar40 ^ auVar13,8) >> 7;
          auVar50._0_8_ = SUB168(auVar44 ^ auVar13,0) >> 7;
          auVar50._8_8_ = SUB168(auVar44 ^ auVar13,8) >> 7;
          auVar46._0_8_ = *(ulonglong *)(pauVar7[-4] + 8) >> 6;
          auVar46._8_8_ = *(ulonglong *)(pauVar7[-2] + 8) >> 6;
          auVar45._0_8_ = *(ulonglong *)(*pauVar7 + 8) >> 6;
          auVar45._8_8_ = *(ulonglong *)(pauVar7[2] + 8) >> 6;
          auVar16 = (auVar46 | auVar47) & _DAT_14001f3a0;
          auVar46 = (auVar45 | auVar50) & _DAT_14001f3a0;
          auVar48._0_8_ = SUB168(auVar29 ^ auVar13,0) >> 7;
          auVar48._8_8_ = SUB168(auVar29 ^ auVar13,8) >> 7;
          auVar51._0_8_ = SUB168(auVar38 ^ auVar13,0) >> 7;
          auVar51._8_8_ = SUB168(auVar38 ^ auVar13,8) >> 7;
          auVar30._0_8_ = *(ulonglong *)pauVar7[-3] >> 6;
          auVar30._8_8_ = *(ulonglong *)pauVar7[-1] >> 6;
          auVar39._0_8_ = *(ulonglong *)pauVar7[1] >> 6;
          auVar39._8_8_ = *(ulonglong *)pauVar7[3] >> 6;
          auVar31 = (auVar30 | auVar48) & _DAT_14001f3a0;
          auVar40 = (auVar39 | auVar51) & _DAT_14001f3a0;
          auVar14._0_8_ = SUB168(auVar22 ^ auVar13,0) >> 7;
          auVar14._8_8_ = SUB168(auVar22 ^ auVar13,8) >> 7;
          auVar18._0_8_ = SUB168(auVar34 ^ auVar13,0) >> 7;
          auVar18._8_8_ = SUB168(auVar34 ^ auVar13,8) >> 7;
          auVar23._0_8_ = *(ulonglong *)(pauVar7[-3] + 8) >> 6;
          auVar23._8_8_ = *(ulonglong *)(pauVar7[-1] + 8) >> 6;
          auVar35._0_8_ = *(ulonglong *)(pauVar7[1] + 8) >> 6;
          auVar35._8_8_ = *(ulonglong *)(pauVar7[3] + 8) >> 6;
          auVar24 = (auVar23 | auVar14) & _DAT_14001f3a0;
          lVar21 = auVar24._0_8_ + auVar31._0_8_ + auVar16._0_8_ + auVar20._0_8_ + lVar21;
          lVar28 = auVar24._8_8_ + auVar31._8_8_ + auVar16._8_8_ + auVar20._8_8_ + lVar28;
          auVar16 = (auVar35 | auVar18) & _DAT_14001f3a0;
          lVar33 = auVar16._0_8_ + auVar40._0_8_ + auVar46._0_8_ + auVar43._0_8_ + lVar33;
          lVar36 = auVar16._8_8_ + auVar40._8_8_ + auVar46._8_8_ + auVar43._8_8_ + lVar36;
          pauVar7 = pauVar7 + 8;
          uVar4 = uVar4 - 4;
        } while (uVar4 != 0);
        uVar4 = lVar36 + lVar28 + lVar33 + lVar21;
        if (uVar11 == uVar12) goto LAB_140008912;
      }
      do {
        auVar16 = *pauVar6;
        auVar20 = pauVar6[1];
        auVar32._0_8_ = SUB168(auVar20 ^ auVar13,0) >> 7;
        auVar32._8_8_ = SUB168(auVar20 ^ auVar13,8) >> 7;
        auVar25._0_8_ = SUB168(auVar16 ^ auVar13,0) >> 7;
        auVar25._8_8_ = SUB168(auVar16 ^ auVar13,8) >> 7;
        auVar19._0_8_ = auVar20._0_8_ >> 6;
        auVar19._8_8_ = auVar20._8_8_ >> 6;
        auVar15._0_8_ = auVar16._0_8_ >> 6;
        auVar15._8_8_ = auVar16._8_8_ >> 6;
        auVar20 = (auVar19 | auVar32) & _DAT_14001f3a0;
        auVar16 = (auVar15 | auVar25) & _DAT_14001f3a0;
        uVar4 = uVar4 + auVar16._8_8_ + auVar20._8_8_ + auVar16._0_8_ + auVar20._0_8_;
        pauVar6 = pauVar6 + 2;
      } while (pauVar6 != (undefined1 (*) [16])(*pauVar8 + (uint)((int)uVar10 << 5)));
    }
LAB_140008912:
    uVar5 = uVar5 - uVar9;
    uVar2 = (uint)uVar9 & 3;
    lVar3 = (((uVar4 >> 8 & 0xff00ff00ff00ff) + (uVar4 & 0xff00ff00ff00ff)) * 0x1000100010001 >>
            0x30) + lVar3;
    pauVar7 = (undefined1 (*) [16])(*pauVar8 + (uVar9 & 0xffffffff) * 8);
    if ((uVar9 & 3) != 0) {
      uVar9 = (ulonglong)((uint)uVar9 & 0xfc);
      uVar5 = (*(ulonglong *)(*pauVar8 + uVar9 * 8) >> 6 |
              ~*(ulonglong *)(*pauVar8 + uVar9 * 8) >> 7) & 0x101010101010101;
      if ((uVar2 != 1) &&
         (uVar5 = uVar5 + ((*(ulonglong *)(*pauVar8 + uVar9 * 8 + 8) >> 6 |
                           ~*(ulonglong *)(*pauVar8 + uVar9 * 8 + 8) >> 7) & 0x101010101010101),
         uVar2 != 2)) {
        uVar5 = uVar5 + ((*(ulonglong *)(pauVar8[1] + uVar9 * 8) >> 6 |
                         ~*(ulonglong *)(pauVar8[1] + uVar9 * 8) >> 7) & 0x101010101010101);
      }
      return (((uVar5 >> 8 & 0x700ff00ff00ff) + (uVar5 & 0xff00ff00ff00ff)) * 0x1000100010001 >>
             0x30) + lVar3;
    }
  } while( true );
}


// Function: FUN_14000f4ef

void FUN_14000f4ef(undefined8 *param_1,undefined ***param_2)

{
  undefined ***pppuVar1;
  byte bVar2;
  byte bVar3;
  undefined ***pppuVar4;
  undefined ***pppuVar5;
  code *pcVar6;
  undefined ***pppuVar7;
  longlong lVar8;
  undefined ***pppuVar9;
  undefined ***pppuVar10;
  undefined ***pppuVar11;
  uint uVar12;
  undefined **unaff_RSI;
  undefined ***pppuVar13;
  undefined *puVar14;
  undefined ***pppuVar15;
  undefined ***pppuVar16;
  undefined8 in_R10;
  undefined ***pppuVar17;
  undefined ***pppuVar18;
  uint uVar19;
  undefined ***pppuVar20;
  undefined8 *local_48;
  
  if (*(int *)param_2 == 1) {
    pppuVar13 = (undefined ***)param_2[5];
    pppuVar7 = (undefined ***)param_2[10];
    if (pppuVar13 == pppuVar7) goto LAB_14000f688;
    unaff_RSI = param_2[9];
    pppuVar9 = (undefined ***)param_2[0xc];
    pppuVar15 = (undefined ***)((longlong)pppuVar13 + (longlong)pppuVar9 + -1);
    pppuVar11 = param_2;
    pppuVar18 = pppuVar7;
    local_48 = param_1;
    if (pppuVar15 < pppuVar7) {
      pppuVar4 = (undefined ***)param_2[7];
      pppuVar5 = (undefined ***)param_2[1];
      pppuVar17 = (undefined ***)((longlong)param_2[3] + (longlong)pppuVar13);
      pppuVar1 = (undefined ***)((longlong)pppuVar13 + (longlong)pppuVar9);
      pppuVar18 = pppuVar13;
      pppuVar20 = pppuVar4;
LAB_14000f58d:
      if (pppuVar13 == pppuVar18) {
        if (((ulonglong)param_2[4] >>
             ((ulonglong)*(byte *)((longlong)unaff_RSI + (longlong)pppuVar15) & 0x3f) & 1) != 0) {
          pppuVar15 = pppuVar5;
          if (pppuVar5 < pppuVar20) {
            pppuVar15 = pppuVar20;
          }
          pppuVar16 = pppuVar15;
          if (pppuVar4 == (undefined ***)0xffffffffffffffff) {
            pppuVar15 = pppuVar5;
            pppuVar16 = pppuVar5;
          }
          do {
            pppuVar18 = pppuVar15;
            if (pppuVar9 <= pppuVar18) {
              pppuVar18 = pppuVar5;
              pppuVar15 = pppuVar20;
              if (pppuVar4 == (undefined ***)0xffffffffffffffff) {
                pppuVar15 = (undefined ***)0x0;
              }
              goto LAB_14000f61e;
            }
            if (pppuVar7 <= (undefined ***)((longlong)pppuVar18 + (longlong)pppuVar13)) {
              pppuVar10 = (undefined ***)((longlong)pppuVar16 + (longlong)pppuVar13);
              if ((undefined ***)((longlong)pppuVar16 + (longlong)pppuVar13) < pppuVar7) {
                pppuVar10 = pppuVar7;
              }
              puVar14 = &DAT_140021518;
              pppuVar18 = pppuVar10;
              goto LAB_14000f86e;
            }
            pppuVar15 = (undefined ***)((longlong)pppuVar18 + 1);
          } while (*(char *)((longlong)param_2[0xb] + (longlong)pppuVar18) ==
                   *(char *)((longlong)unaff_RSI + (longlong)pppuVar13 + (longlong)pppuVar18));
          pppuVar18 = (undefined ***)
                      ((longlong)pppuVar18 + (longlong)pppuVar13 + (1 - (longlong)pppuVar5));
          param_2[5] = (undefined **)pppuVar18;
          if (pppuVar4 == (undefined ***)0xffffffffffffffff) goto LAB_14000f667;
          pppuVar15 = (undefined ***)0x0;
          goto LAB_14000f660;
        }
        param_2[5] = (undefined **)pppuVar1;
        pppuVar18 = pppuVar1;
        if (pppuVar4 != (undefined ***)0xffffffffffffffff) {
          pppuVar15 = (undefined ***)0x0;
          goto LAB_14000f660;
        }
        goto LAB_14000f667;
      }
    }
LAB_14000f6dc:
    pppuVar16 = pppuVar18;
    pppuVar10 = pppuVar18;
    if (pppuVar18 == (undefined ***)0x0) {
      pppuVar9 = (undefined ***)0x0;
    }
    else {
LAB_14000f6ec:
      do {
        pppuVar18 = pppuVar10;
        if (pppuVar16 < pppuVar7) {
          pppuVar9 = pppuVar16;
          if (-0x41 < *(char *)((longlong)unaff_RSI + (longlong)pppuVar16)) goto LAB_14000f7bd;
        }
        else {
          pppuVar9 = pppuVar7;
          if (pppuVar16 == pppuVar7) goto LAB_14000f7bd;
        }
        pppuVar16 = (undefined ***)((longlong)pppuVar16 + 1);
        pppuVar10 = pppuVar18;
      } while (pppuVar16 != (undefined ***)0x0);
      pppuVar9 = (undefined ***)0x0;
    }
LAB_14000f7bd:
    if (pppuVar18 <= pppuVar9) {
      pppuVar18 = pppuVar9;
    }
    pppuVar11[5] = (undefined **)pppuVar18;
LAB_14000f82e:
    local_48[1] = pppuVar13;
    local_48[2] = pppuVar9;
    *local_48 = 1;
    return;
  }
  if (*(char *)((longlong)param_2 + 0x1a) != '\0') goto LAB_14000f688;
  bVar2 = *(byte *)(param_2 + 3);
  pppuVar18 = (undefined ***)CONCAT71((int7)((ulonglong)in_R10 >> 8),bVar2);
  *(byte *)(param_2 + 3) = bVar2 ^ 1;
  pppuVar13 = (undefined ***)param_2[1];
  pppuVar7 = (undefined ***)param_2[9];
  pppuVar11 = (undefined ***)param_2[10];
  if (pppuVar13 != (undefined ***)0x0) {
    if (pppuVar13 < pppuVar11) {
      if (*(char *)((longlong)pppuVar7 + (longlong)pppuVar13) < -0x40) {
LAB_14000f6c5:
        pppuVar7 = (undefined ***)
                   FUN_14001d5d0(pppuVar7,pppuVar11,pppuVar13,pppuVar11,
                                 (undefined ***)&DAT_140021948);
        goto LAB_14000f6dc;
      }
    }
    else if (pppuVar13 != pppuVar11) goto LAB_14000f6c5;
  }
  if (pppuVar13 == pppuVar11) {
    if (bVar2 == 0) {
      *(undefined1 *)((longlong)param_2 + 0x1a) = 1;
LAB_14000f688:
      *param_1 = 2;
      return;
    }
  }
  else {
    bVar3 = *(byte *)((longlong)pppuVar7 + (longlong)pppuVar13);
    uVar12 = (uint)bVar3;
    if ((char)bVar3 < '\0') {
      uVar19 = bVar3 & 0x1f;
      uVar12 = *(byte *)((longlong)pppuVar7 + 1 + (longlong)pppuVar13) & 0x3f;
      if (bVar3 < 0xe0) {
        uVar12 = uVar19 << 6 | uVar12;
      }
      else {
        uVar12 = *(byte *)((longlong)pppuVar7 + 2 + (longlong)pppuVar13) & 0x3f | uVar12 << 6;
        if (bVar3 < 0xf0) {
          uVar12 = uVar12 | uVar19 << 0xc;
        }
        else {
          uVar12 = *(byte *)((longlong)pppuVar7 + 3 + (longlong)pppuVar13) & 0x3f | uVar12 << 6 |
                   (bVar3 & 7) << 0x12;
        }
      }
    }
    if (bVar2 == 0) {
      lVar8 = 1;
      if ((0x7f < uVar12) && (lVar8 = 2, 0x7ff < uVar12)) {
        lVar8 = 4 - (ulonglong)(uVar12 < 0x10000);
      }
      pppuVar9 = (undefined ***)(lVar8 + (longlong)pppuVar13);
      param_2[1] = (undefined **)pppuVar9;
      local_48 = param_1;
      goto LAB_14000f82e;
    }
  }
  param_1[1] = pppuVar13;
  param_1[2] = pppuVar13;
  *param_1 = 0;
  return;
  while (*(char *)((longlong)param_2[0xb] + (longlong)pppuVar18) ==
         *(char *)((longlong)unaff_RSI + (longlong)pppuVar10)) {
LAB_14000f61e:
    if (pppuVar18 <= pppuVar15) {
      param_2[5] = (undefined **)pppuVar1;
      if (pppuVar4 != (undefined ***)0xffffffffffffffff) {
        param_2[7] = (undefined **)0x0;
      }
      *param_1 = 0;
      param_1[1] = pppuVar13;
      param_1[2] = pppuVar1;
      return;
    }
    pppuVar18 = (undefined ***)((longlong)pppuVar18 + -1);
    if (pppuVar9 <= pppuVar18) goto LAB_14000f876;
    pppuVar10 = (undefined ***)((longlong)pppuVar18 + (longlong)pppuVar13);
    if (pppuVar7 <= pppuVar10) {
      puVar14 = &DAT_140021500;
LAB_14000f86e:
      FUN_14001d0be(pppuVar10,pppuVar7,puVar14);
LAB_14000f876:
      FUN_14001d0be(pppuVar18,pppuVar9,&DAT_1400214e8);
      pcVar6 = (code *)swi(3);
      (*pcVar6)();
      return;
    }
  }
  param_2[5] = (undefined **)pppuVar17;
  pppuVar15 = (undefined ***)((longlong)pppuVar9 - (longlong)param_2[3]);
  pppuVar18 = pppuVar17;
  if (pppuVar4 != (undefined ***)0xffffffffffffffff) {
LAB_14000f660:
    param_2[7] = (undefined **)pppuVar15;
    pppuVar20 = pppuVar15;
  }
LAB_14000f667:
  pppuVar15 = (undefined ***)(((longlong)pppuVar9 - 1U) + (longlong)pppuVar18);
  pppuVar16 = pppuVar7;
  pppuVar10 = pppuVar7;
  if (pppuVar7 <= pppuVar15) goto LAB_14000f6ec;
  goto LAB_14000f58d;
}


// Function: FUN_14000f889

void FUN_14000f889(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  uint uVar2;
  char local_38;
  undefined1 local_37;
  ulonglong local_30;
  
  lVar1 = param_2[2];
  FUN_14000dbec(&local_38,param_2);
  if (local_38 == '\x01') {
    *(undefined1 *)(param_1 + 1) = local_37;
  }
  else if (local_30 < lVar1 - 1U) {
    uVar2 = (int)param_2[3] + 1;
    if (uVar2 < 0x1f5) {
      lVar1 = param_2[1];
      *param_1 = *param_2;
      param_1[1] = lVar1;
      param_1[2] = local_30;
      *(uint *)(param_1 + 3) = uVar2;
      return;
    }
    *(undefined1 *)(param_1 + 1) = 1;
  }
  else {
    *(undefined1 *)(param_1 + 1) = 0;
  }
  *param_1 = 0;
  return;
}


// Function: FUN_14000f8ff

undefined * FUN_14000f8ff(char param_1)

{
  if ((byte)(param_1 + 0x9fU) < 0x1a) {
    return (&PTR_s_i8_1400238f8)[(byte)(param_1 + 0x9fU)];
  }
  return (undefined *)0x0;
}


// Function: FUN_14000f927

ulonglong FUN_14000f927(byte *param_1)

{
  char cVar1;
  undefined1 uVar2;
  undefined7 extraout_var;
  ulonglong uVar3;
  char *pcVar4;
  undefined7 uVar5;
  longlong lVar6;
  char local_40;
  byte local_3f;
  longlong local_38;
  
  if (*(longlong *)param_1 == 0) {
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      uVar2 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"?",(byte *)0x1);
      return CONCAT71(extraout_var,uVar2);
    }
  }
  else {
    FUN_14000ce44(&local_40,(longlong *)param_1,'G');
    uVar5 = (undefined7)((ulonglong)&local_40 >> 8);
    if (local_40 != '\x01') {
      if (*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) {
        uVar3 = FUN_1400100f2(param_1);
        return uVar3;
      }
      if (local_38 == 0) {
LAB_14000fa84:
        uVar3 = FUN_1400100f2(param_1);
        *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - (int)local_38;
        return uVar3;
      }
      cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"for<",&DAT_00000004);
      uVar3 = CONCAT71(uVar5,1);
      if (cVar1 == '\0') {
        lVar6 = 0;
        do {
          if (local_38 == lVar6) {
            if ((*(undefined8 **)(param_1 + 0x20) == (undefined8 *)0x0) ||
               (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"> ",(byte *)0x2),
               cVar1 == '\0')) goto LAB_14000fa84;
            break;
          }
          if (((lVar6 != 0) && (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0)) &&
             (cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)", ",(byte *)0x2),
             cVar1 != '\0')) break;
          *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) + 1;
          cVar1 = FUN_14000e2d3((undefined8 *)param_1,1);
          lVar6 = lVar6 + 1;
        } while (cVar1 == '\0');
      }
      goto LAB_14000f9c4;
    }
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      pcVar4 = "{invalid syntax}";
      if (local_3f != 0) {
        pcVar4 = "{recursion limit reached}";
      }
      cVar1 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)pcVar4,
                            (byte *)((ulonglong)local_3f * 9 + 0x10));
      uVar3 = CONCAT71(uVar5,1);
      if (cVar1 != '\0') goto LAB_14000f9c4;
    }
    param_1[0] = 0;
    param_1[1] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[6] = 0;
    param_1[7] = 0;
    param_1[8] = local_3f;
  }
  uVar3 = 0;
LAB_14000f9c4:
  return uVar3 & 0xffffffff;
}


// Function: FUN_14000fa95

undefined1 FUN_14000fa95(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 uVar5;
  char cVar6;
  byte *pbVar7;
  char *pcVar8;
  longlong local_38;
  byte bStack_30;
  undefined7 uStack_2f;
  longlong local_28;
  longlong lStack_20;
  
  if (*param_1 == 0) {
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      uVar5 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1);
      return uVar5;
    }
  }
  else {
    pbVar7 = (byte *)param_1;
    FUN_14000f889(&local_38,param_1);
    if (local_38 == 0) {
      if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
        pcVar8 = "{invalid syntax}";
        if (bStack_30 != 0) {
          pcVar8 = "{recursion limit reached}";
        }
        cVar6 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar8,
                              (byte *)((ulonglong)bStack_30 * 9 + 0x10));
        if (cVar6 != '\0') {
          return 1;
        }
      }
      param_1[2] = local_28;
      param_1[3] = lStack_20;
      *param_1 = local_38;
      param_1[1] = CONCAT71(uStack_2f,bStack_30);
    }
    else if (param_1[4] != 0) {
      lVar1 = *param_1;
      lVar2 = param_1[1];
      lVar3 = param_1[2];
      lVar4 = param_1[3];
      *param_1 = local_38;
      param_1[1] = CONCAT71(uStack_2f,bStack_30);
      param_1[2] = local_28;
      param_1[3] = lStack_20;
      uVar5 = FUN_14000d59d((byte *)param_1,pbVar7);
      *param_1 = lVar1;
      param_1[1] = lVar2;
      param_1[2] = lVar3;
      param_1[3] = lVar4;
      return uVar5;
    }
  }
  return 0;
}


// Function: FUN_14000fb74

undefined8 FUN_14000fb74(longlong *param_1)

{
  ulonglong uVar1;
  char cVar2;
  longlong lVar3;
  char *in_RDX;
  longlong lVar4;
  
  lVar3 = *param_1;
  if (lVar3 != 0) {
    lVar4 = 0;
    do {
      uVar1 = param_1[2];
      if ((uVar1 < (ulonglong)param_1[1]) && (*(char *)(lVar3 + uVar1) == 'E')) {
        param_1[2] = uVar1 + 1;
        return 0;
      }
      if ((lVar4 != 0) && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) {
        in_RDX = ", ";
        cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)", ",(byte *)0x2);
        if (cVar2 != '\0') {
          return 1;
        }
      }
      cVar2 = FUN_14000d59d((byte *)param_1,(byte *)in_RDX);
      if (cVar2 != '\0') {
        return 1;
      }
      lVar4 = lVar4 + 1;
      lVar3 = *param_1;
    } while (lVar3 != 0);
  }
  return 0;
}


// Function: FUN_14000fc07

ulonglong FUN_14000fc07(longlong *param_1)

{
  char cVar1;
  undefined1 uVar2;
  undefined7 extraout_var;
  ulonglong uVar3;
  char *pcVar4;
  undefined7 uVar5;
  longlong lVar6;
  char local_40;
  byte local_3f;
  longlong local_38;
  
  if (*param_1 == 0) {
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      uVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"?",(byte *)0x1);
      return CONCAT71(extraout_var,uVar2);
    }
  }
  else {
    FUN_14000ce44(&local_40,param_1,'G');
    uVar5 = (undefined7)((ulonglong)&local_40 >> 8);
    if (local_40 != '\x01') {
      if ((undefined8 *)param_1[4] == (undefined8 *)0x0) {
        uVar3 = FUN_14000fd76(param_1);
      }
      else if (local_38 == 0) {
LAB_14000fd54:
        uVar3 = FUN_14000fd76(param_1);
        *(int *)(param_1 + 5) = (int)param_1[5] - (int)local_38;
      }
      else {
        cVar1 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"for<",&DAT_00000004);
        uVar3 = CONCAT71(uVar5,1);
        if (cVar1 == '\0') {
          lVar6 = 0;
          do {
            if (local_38 == lVar6) {
              if (((undefined8 *)param_1[4] == (undefined8 *)0x0) ||
                 (cVar1 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)"> ",(byte *)0x2),
                 cVar1 == '\0')) goto LAB_14000fd54;
              break;
            }
            if (((lVar6 != 0) && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) &&
               (cVar1 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)", ",(byte *)0x2),
               cVar1 != '\0')) break;
            *(int *)(param_1 + 5) = (int)param_1[5] + 1;
            cVar1 = FUN_14000e2d3(param_1,1);
            lVar6 = lVar6 + 1;
          } while (cVar1 == '\0');
        }
      }
      goto LAB_14000fd63;
    }
    if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
      pcVar4 = "{invalid syntax}";
      if (local_3f != 0) {
        pcVar4 = "{recursion limit reached}";
      }
      cVar1 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar4,
                            (byte *)((ulonglong)local_3f * 9 + 0x10));
      uVar3 = CONCAT71(uVar5,1);
      if (cVar1 != '\0') goto LAB_14000fd63;
    }
    *param_1 = 0;
    *(byte *)(param_1 + 1) = local_3f;
  }
  uVar3 = 0;
LAB_14000fd63:
  return uVar3 & 0xffffff01;
}


// Function: FUN_14000fd76

undefined8 FUN_14000fd76(longlong *param_1)

{
  byte bVar1;
  char cVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  char *pcVar7;
  longlong lVar8;
  byte *pbVar9;
  undefined **local_88 [2];
  undefined8 local_78;
  undefined8 uStack_70;
  undefined **local_60;
  byte bStack_58;
  undefined8 local_50;
  undefined8 uStack_48;
  
  lVar3 = *param_1;
  if (lVar3 != 0) {
    lVar8 = 0;
    do {
      uVar4 = param_1[2];
      if ((uVar4 < (ulonglong)param_1[1]) && (*(char *)(lVar3 + uVar4) == 'E')) {
        param_1[2] = uVar4 + 1;
        return 0;
      }
      if ((((lVar8 != 0) && ((undefined8 *)param_1[4] != (undefined8 *)0x0)) &&
          (cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)" + ",(byte *)0x3), cVar2 != '\0')
          ) || (uVar4 = FUN_14000ffab(param_1), (char)uVar4 == '\x02')) {
        return 1;
      }
      uVar4 = uVar4 & 0xffffffff;
      while (((*param_1 != 0 && (uVar5 = param_1[2], uVar5 < (ulonglong)param_1[1])) &&
             (*(char *)(*param_1 + uVar5) == 'p'))) {
        param_1[2] = uVar5 + 1;
        if ((uVar4 & 1) == 0) {
          puVar6 = (undefined8 *)param_1[4];
          uVar4 = 1;
          if (puVar6 != (undefined8 *)0x0) {
            pbVar9 = (byte *)0x1;
            pcVar7 = &DAT_140020f5b;
            goto LAB_14000fe5e;
          }
        }
        else {
          puVar6 = (undefined8 *)param_1[4];
          if (puVar6 != (undefined8 *)0x0) {
            pbVar9 = (byte *)0x2;
            pcVar7 = ", ";
LAB_14000fe5e:
            cVar2 = FUN_140008ce0(puVar6,(byte *)pcVar7,pbVar9);
            if (cVar2 != '\0') {
              return 1;
            }
          }
        }
        if (*param_1 == 0) {
          puVar6 = (undefined8 *)param_1[4];
          if (puVar6 == (undefined8 *)0x0) goto LAB_14000ff76;
          pcVar7 = "?";
          goto LAB_14000ff2a;
        }
        FUN_14000ceb5(&local_60,param_1);
        bVar1 = bStack_58;
        if (local_60 == (undefined **)0x0) {
          if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
            pcVar7 = "{invalid syntax}";
            if (bStack_58 != 0) {
              pcVar7 = "{recursion limit reached}";
            }
            cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar7,
                                  (byte *)((ulonglong)bStack_58 * 9 + 0x10));
            if (cVar2 != '\0') {
              return 1;
            }
          }
          *param_1 = 0;
          *(byte *)(param_1 + 1) = bVar1;
          goto LAB_14000ff76;
        }
        local_78 = local_50;
        uStack_70 = uStack_48;
        local_88[0] = local_60;
        pcVar7 = (char *)param_1[4];
        if ((byte *)pcVar7 != (byte *)0x0) {
          uVar5 = FUN_14000d08a(local_88,(undefined8 *)pcVar7);
          if ((char)uVar5 != '\0') {
            return 1;
          }
          if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
            pcVar7 = " = ";
            cVar2 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)" = ",(byte *)0x3);
            if (cVar2 != '\0') {
              return 1;
            }
          }
        }
        cVar2 = FUN_14000d59d((byte *)param_1,(byte *)pcVar7);
        if (cVar2 != '\0') {
          return 1;
        }
      }
      if (((uVar4 & 1) != 0) && (puVar6 = (undefined8 *)param_1[4], puVar6 != (undefined8 *)0x0)) {
        pcVar7 = &DAT_140020f5a;
LAB_14000ff2a:
        cVar2 = FUN_140008ce0(puVar6,(byte *)pcVar7,(byte *)0x1);
        if (cVar2 != '\0') {
          return 1;
        }
      }
LAB_14000ff76:
      lVar8 = lVar8 + 1;
      lVar3 = *param_1;
    } while (lVar3 != 0);
  }
  return 0;
}


// Function: FUN_14000ffab

ulonglong FUN_14000ffab(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 uVar5;
  char cVar6;
  ulonglong uVar7;
  undefined7 extraout_var;
  undefined8 uVar8;
  char *pcVar9;
  undefined8 unaff_RDI;
  longlong local_38;
  byte bStack_30;
  undefined7 uStack_2f;
  longlong local_28;
  longlong lStack_20;
  
  if ((*param_1 != 0) && (uVar7 = param_1[2], uVar7 < (ulonglong)param_1[1])) {
    cVar6 = *(char *)(*param_1 + uVar7);
    if (cVar6 == 'I') {
      param_1[2] = uVar7 + 1;
      cVar6 = FUN_14000c615((byte *)param_1,(byte *)0x0);
      uVar7 = CONCAT71((int7)((ulonglong)unaff_RDI >> 8),2);
      if ((cVar6 == '\0') &&
         (((undefined8 *)param_1[4] == (undefined8 *)0x0 ||
          (cVar6 = FUN_140008ce0((undefined8 *)param_1[4],&DAT_140020f5b,(byte *)0x1), cVar6 == '\0'
          )))) {
        uVar8 = FUN_14000daaa((byte *)param_1);
        uVar7 = CONCAT71((int7)((ulonglong)uVar8 >> 8),(char)uVar8 + '\x01');
      }
      goto LAB_14001004f;
    }
    if (cVar6 == 'B') {
      param_1[2] = uVar7 + 1;
      FUN_14000f889(&local_38,param_1);
      if (local_38 == 0) {
        if ((undefined8 *)param_1[4] != (undefined8 *)0x0) {
          pcVar9 = "{invalid syntax}";
          if (bStack_30 != 0) {
            pcVar9 = "{recursion limit reached}";
          }
          cVar6 = FUN_140008ce0((undefined8 *)param_1[4],(byte *)pcVar9,
                                (byte *)((ulonglong)bStack_30 * 9 + 0x10));
          if (cVar6 != '\0') {
            uVar7 = CONCAT71((int7)((ulonglong)&local_38 >> 8),2);
            goto LAB_14001004f;
          }
        }
        param_1[2] = local_28;
        param_1[3] = lStack_20;
        *param_1 = local_38;
        param_1[1] = CONCAT71(uStack_2f,bStack_30);
      }
      else if (param_1[4] != 0) {
        lVar1 = *param_1;
        lVar2 = param_1[1];
        lVar3 = param_1[2];
        lVar4 = param_1[3];
        *param_1 = local_38;
        param_1[1] = CONCAT71(uStack_2f,bStack_30);
        param_1[2] = local_28;
        param_1[3] = lStack_20;
        uVar7 = FUN_14000ffab(param_1);
        *param_1 = lVar1;
        param_1[1] = lVar2;
        param_1[2] = lVar3;
        param_1[3] = lVar4;
        return uVar7;
      }
      uVar7 = 0;
      goto LAB_14001004f;
    }
  }
  uVar5 = FUN_14000c615((byte *)param_1,(byte *)0x0);
  uVar7 = CONCAT71(extraout_var,uVar5) & 0xffffffff;
  uVar7 = CONCAT71((int7)(uVar7 >> 8),(char)uVar7 * '\x02');
LAB_14001004f:
  return uVar7 & 0xffffffff;
}


// Function: FUN_1400100f2

ulonglong FUN_1400100f2(byte *param_1)

{
  undefined ***pppuVar1;
  code *pcVar2;
  bool bVar3;
  undefined ***pppuVar4;
  char cVar5;
  undefined1 uVar6;
  byte *pbVar7;
  byte *pbVar8;
  ulonglong uVar9;
  undefined7 extraout_var;
  longlong lVar10;
  char *in_RDX;
  char *pcVar11;
  undefined ***unaff_RSI;
  undefined7 uVar13;
  ulonglong *puVar12;
  undefined **ppuVar14;
  undefined ***pppuVar15;
  undefined ***pppuVar16;
  longlong unaff_R15;
  ulonglong local_d0 [2];
  undefined **local_c0;
  longlong local_b8;
  undefined8 local_b0;
  longlong local_a8;
  undefined8 local_a0;
  undefined1 local_98;
  undefined2 local_90;
  undefined **local_88;
  byte local_80;
  undefined7 uStack_7f;
  longlong local_70;
  
  lVar10 = *(longlong *)param_1;
  if (lVar10 == 0) {
LAB_140010307:
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      in_RDX = "fn(";
      cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"fn(",(byte *)0x3);
      unaff_RSI = (undefined ***)CONCAT71((int7)((ulonglong)unaff_RSI >> 8),1);
      if (cVar5 != '\0') goto LAB_14001043b;
    }
    uVar9 = FUN_14000fb74((longlong *)param_1);
    unaff_RSI = (undefined ***)CONCAT71((int7)((ulonglong)unaff_RSI >> 8),1);
    if ((uVar9 & 1) != 0) goto LAB_14001043b;
    if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
      in_RDX = ")";
      cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)")",(byte *)0x1);
      if (cVar5 != '\0') goto LAB_14001043b;
    }
    if (((*(longlong *)param_1 == 0) ||
        (uVar9 = *(ulonglong *)(param_1 + 0x10), *(ulonglong *)(param_1 + 8) <= uVar9)) ||
       (*(char *)(*(longlong *)param_1 + uVar9) != 'u')) {
      if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
        in_RDX = " -> ";
        cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)" -> ",&DAT_00000004);
        if (cVar5 != '\0') goto LAB_14001043b;
      }
      uVar6 = FUN_14000d59d(param_1,(byte *)in_RDX);
      return CONCAT71(extraout_var,uVar6);
    }
    *(ulonglong *)(param_1 + 0x10) = uVar9 + 1;
  }
  else {
    in_RDX = *(char **)(param_1 + 8);
    pbVar7 = *(byte **)(param_1 + 0x10);
    if ((pbVar7 < in_RDX) && (pbVar7[lVar10] == 0x55)) {
      pbVar7 = pbVar7 + 1;
      *(byte **)(param_1 + 0x10) = pbVar7;
      bVar3 = true;
    }
    else {
      bVar3 = false;
    }
    if ((in_RDX <= pbVar7) || (pbVar7[lVar10] != 0x4b)) {
      if (bVar3) {
        ppuVar14 = (undefined **)0x0;
LAB_14001017f:
        if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
          in_RDX = "unsafe ";
          cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"unsafe ",(byte *)0x7);
          unaff_RSI = (undefined ***)CONCAT71((int7)((ulonglong)unaff_RSI >> 8),1);
          if (cVar5 != '\0') goto LAB_14001043b;
        }
        if (ppuVar14 != (undefined **)0x0) goto LAB_1400101e7;
      }
      goto LAB_140010307;
    }
    pbVar8 = pbVar7 + 1;
    *(byte **)(param_1 + 0x10) = pbVar8;
    if ((pbVar8 < in_RDX) && (pbVar8[lVar10] == 0x43)) {
      *(byte **)(param_1 + 0x10) = pbVar7 + 2;
      unaff_R15 = 1;
      local_88 = (undefined **)&DAT_140020f38;
LAB_1400101e2:
      ppuVar14 = local_88;
      if (bVar3) goto LAB_14001017f;
LAB_1400101e7:
      pppuVar1 = *(undefined ****)(param_1 + 0x20);
      if (pppuVar1 != (undefined ***)0x0) {
        in_RDX = "extern \"";
        cVar5 = FUN_140008ce0(pppuVar1,(byte *)"extern \"",&DAT_00000008);
        unaff_RSI = (undefined ***)CONCAT71((int7)((ulonglong)unaff_RSI >> 8),1);
        if (cVar5 != '\0') goto LAB_14001043b;
      }
      local_d0[0] = 0;
      local_b0 = 0;
      local_a0 = 0x5f0000005f;
      local_98 = 1;
      local_90 = 1;
      local_d0[1] = unaff_R15;
      local_c0 = ppuVar14;
      local_b8 = unaff_R15;
      local_a8 = unaff_R15;
      pbVar7 = (byte *)FUN_14001045e(local_d0);
      if (pbVar7 == (byte *)0x0) {
        FUN_14001d3e0(&PTR_s__rust_deps_rustc_demangle_0_1_25_1400212f0);
        pcVar2 = (code *)swi(3);
        uVar9 = (*pcVar2)();
        return uVar9;
      }
      if ((pppuVar1 == (undefined ***)0x0) ||
         (cVar5 = FUN_140008ce0(pppuVar1,pbVar7,(byte *)in_RDX), in_RDX = (char *)pbVar7,
         cVar5 == '\0')) {
        puVar12 = local_d0;
        pppuVar15 = &local_88;
        for (lVar10 = 9; pppuVar4 = pppuVar1, pbVar7 = (byte *)in_RDX, pppuVar16 = pppuVar1,
            lVar10 != 0; lVar10 = lVar10 + -1) {
          *pppuVar15 = (undefined **)*puVar12;
          puVar12 = puVar12 + 1;
          pppuVar15 = pppuVar15 + 1;
        }
        while (in_RDX = (char *)pbVar7, unaff_RSI = pppuVar4,
              pbVar8 = (byte *)FUN_14001045e((ulonglong *)&local_88), pbVar8 != (byte *)0x0) {
          pppuVar4 = (undefined ***)0x0;
          pbVar7 = (byte *)in_RDX;
          if (unaff_RSI != (undefined ***)0x0) {
            pbVar7 = &DAT_1400210b1;
            cVar5 = FUN_140008ce0(unaff_RSI,&DAT_1400210b1,(byte *)0x1);
            if ((cVar5 != '\0') ||
               ((pppuVar4 = (undefined ***)0x0, pppuVar16 = (undefined ***)0x0,
                pppuVar1 != (undefined ***)0x0 &&
                (cVar5 = FUN_140008ce0(pppuVar1,pbVar8,(byte *)in_RDX), pppuVar4 = pppuVar1,
                pbVar7 = pbVar8, pppuVar16 = pppuVar1, cVar5 != '\0')))) goto LAB_1400102ff;
          }
        }
        if (pppuVar16 == (undefined ***)0x0) goto LAB_140010307;
        in_RDX = "\" ";
        cVar5 = FUN_140008ce0(pppuVar16,(byte *)"\" ",(byte *)0x2);
        if (cVar5 == '\0') goto LAB_140010307;
      }
LAB_1400102ff:
      unaff_RSI = (undefined ***)CONCAT71((int7)((ulonglong)unaff_RSI >> 8),1);
      goto LAB_14001043b;
    }
    unaff_RSI = &local_88;
    in_RDX = (char *)param_1;
    FUN_14000ceb5(unaff_RSI,(longlong *)param_1);
    uVar13 = (undefined7)((ulonglong)unaff_RSI >> 8);
    if (local_88 == (undefined **)0x0) {
      if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
        pcVar11 = "{invalid syntax}";
        if (local_80 != 0) {
          pcVar11 = "{recursion limit reached}";
        }
        cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)pcVar11,
                              (byte *)((ulonglong)local_80 * 9 + 0x10));
        unaff_RSI = (undefined ***)CONCAT71(uVar13,1);
        if (cVar5 != '\0') goto LAB_14001043b;
      }
      param_1[0] = 0;
      param_1[1] = 0;
      param_1[2] = 0;
      param_1[3] = 0;
      param_1[4] = 0;
      param_1[5] = 0;
      param_1[6] = 0;
      param_1[7] = 0;
      param_1[8] = local_80;
    }
    else {
      unaff_R15 = CONCAT71(uStack_7f,local_80);
      if ((unaff_R15 != 0) && (local_70 == 0)) goto LAB_1400101e2;
      if (*(undefined8 **)(param_1 + 0x20) != (undefined8 *)0x0) {
        cVar5 = FUN_140008ce0(*(undefined8 **)(param_1 + 0x20),(byte *)"{invalid syntax}",
                              (byte *)0x10);
        unaff_RSI = (undefined ***)CONCAT71(uVar13,1);
        if (cVar5 != '\0') goto LAB_14001043b;
      }
      param_1[0] = 0;
      param_1[1] = 0;
      param_1[2] = 0;
      param_1[3] = 0;
      param_1[4] = 0;
      param_1[5] = 0;
      param_1[6] = 0;
      param_1[7] = 0;
      param_1[8] = 0;
    }
  }
  unaff_RSI = (undefined ***)0x0;
LAB_14001043b:
  return (ulonglong)unaff_RSI & 0xffffffff;
}


// Function: FUN_14001045e

longlong FUN_14001045e(ulonglong *param_1)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  code *pcVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong _Size;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  
  if (*(char *)((longlong)param_1 + 0x41) == '\0') {
    uVar2 = param_1[2];
    uVar3 = param_1[3];
    uVar4 = param_1[5];
    uVar13 = param_1[4];
    if (uVar13 <= uVar4 && uVar4 <= uVar3) {
      uVar6 = param_1[7];
      _Size = (ulonglong)(byte)uVar6;
      bVar1 = *(byte *)((longlong)param_1 + _Size + 0x2f);
      do {
        uVar11 = uVar4 - uVar13;
        uVar8 = uVar2 + uVar13;
        if (uVar11 < 0x10) {
          if (uVar4 == uVar13) {
LAB_14001052b:
            param_1[4] = uVar4;
            break;
          }
          uVar10 = 0;
          while (*(byte *)(uVar8 + uVar10) != bVar1) {
            uVar10 = uVar10 + 1;
            if (uVar11 == uVar10) goto LAB_14001052b;
          }
        }
        else {
          uVar10 = uVar8;
          uVar8 = FUN_14000ae50(bVar1,uVar8,uVar11);
          if ((uVar8 & 1) == 0) goto LAB_14001052b;
        }
        uVar13 = uVar13 + uVar10 + 1;
        param_1[4] = uVar13;
        if ((_Size <= uVar13) && (uVar13 <= uVar3)) {
          if (4 < (byte)uVar6) {
            FUN_14001d1e0(_Size,4,&DAT_140020d80);
            pcVar5 = (code *)swi(3);
            lVar9 = (*pcVar5)();
            return lVar9;
          }
          iVar7 = memcmp((void *)(uVar2 + (uVar13 - _Size)),param_1 + 6,_Size);
          if (iVar7 == 0) {
            uVar3 = *param_1;
            *param_1 = uVar13;
            return uVar2 + uVar3;
          }
        }
      } while (uVar13 <= uVar4);
    }
    *(undefined1 *)((longlong)param_1 + 0x41) = 1;
    lVar12 = uVar2 + *param_1;
    lVar9 = 0;
    if (param_1[1] != *param_1) {
      lVar9 = lVar12;
    }
    if ((char)param_1[8] != '\0') {
      lVar9 = lVar12;
    }
  }
  else {
    lVar9 = 0;
  }
  return lVar9;
}


// Function: FUN_1400106c5

void FUN_1400106c5(undefined8 *param_1,undefined ***param_2,undefined ***param_3)

{
  undefined1 auVar1 [16];
  char cVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined ***pppuVar5;
  undefined ***pppuVar6;
  byte bVar7;
  uint uVar8;
  undefined ***pppuVar9;
  undefined ***unaff_RDI;
  byte *pbVar10;
  undefined ***pppuVar11;
  char *pcVar12;
  undefined ***pppuVar13;
  undefined ***in_R10;
  undefined ***pppuVar14;
  byte bVar15;
  uint uVar16;
  undefined8 uVar17;
  longlong lVar18;
  undefined ***pppuVar19;
  undefined **ppuVar20;
  undefined **local_e8;
  undefined ***local_e0;
  undefined ***local_d0;
  undefined ***local_c8;
  undefined ***local_c0;
  undefined ***local_b8;
  undefined ***local_b0;
  undefined ***local_a8;
  ulonglong local_a0;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined ***local_88;
  longlong local_78;
  undefined ***local_70;
  undefined ***local_68;
  undefined ***local_60;
  undefined8 *local_58;
  undefined ***local_50;
  undefined ***local_48;
  
  local_58 = param_1;
  FUN_14000af40(&local_c0,param_2,param_3,".llvm./rust/deps\\rustc-demangle-0.1.25\\src\\lib.rs",6);
  pppuVar14 = param_3;
  if (((ulonglong)local_c0 & 1) == 0) {
    pppuVar9 = &local_e8;
    do {
      FUN_14000f4ef(pppuVar9,(undefined ***)&local_c0);
    } while (local_e8 == (undefined **)0x1);
    local_68 = pppuVar9;
    pppuVar19 = param_2;
    if (local_e8 == (undefined **)0x0) {
LAB_1400108e2:
      pppuVar11 = (undefined ***)((longlong)local_e0 + 6);
      if (pppuVar11 != (undefined ***)0x0) {
        if (pppuVar11 < param_3) {
          if (*(char *)((longlong)param_2 + (longlong)pppuVar11) < -0x40) {
LAB_1400108f8:
            ppuVar20 = (undefined **)&DAT_140021378;
            goto LAB_140011122;
          }
        }
        else if (pppuVar11 != param_3) goto LAB_1400108f8;
      }
      pbVar10 = (byte *)((longlong)pppuVar11 + (longlong)param_2);
      do {
        local_68 = pppuVar9;
        pppuVar19 = local_48;
        if (pbVar10 == (byte *)((longlong)param_3 + (longlong)param_2)) {
LAB_1400109a8:
          if (local_e0 == (undefined ***)0x0) {
            uVar17 = 2;
            goto LAB_14001101c;
          }
          if (local_e0 < param_3) {
            pppuVar14 = local_e0;
            if (-0x41 < *(char *)((longlong)param_2 + (longlong)local_e0)) break;
          }
          else if (local_e0 == param_3) break;
          FUN_14001d5d0(param_2,param_3,(undefined ***)0x0,local_e0,(undefined ***)&DAT_140021390);
          goto LAB_1400110e2;
        }
        bVar15 = *pbVar10;
        uVar8 = (uint)bVar15;
        if ((char)bVar15 < '\0') {
          uVar16 = bVar15 & 0x1f;
          uVar8 = pbVar10[1] & 0x3f;
          unaff_RDI = (undefined ***)(ulonglong)uVar8;
          if (bVar15 < 0xe0) {
            pbVar10 = pbVar10 + 2;
            uVar8 = uVar16 << 6 | uVar8;
          }
          else {
            unaff_RDI = (undefined ***)(ulonglong)(uVar8 << 6);
            uVar8 = pbVar10[2] & 0x3f | uVar8 << 6;
            if (bVar15 < 0xf0) {
              pbVar10 = pbVar10 + 3;
              uVar8 = uVar8 | uVar16 << 0xc;
              in_R10 = (undefined ***)(ulonglong)uVar8;
            }
            else {
              uVar8 = uVar8 << 6;
              in_R10 = (undefined ***)(ulonglong)uVar8;
              uVar8 = pbVar10[3] & 0x3f | uVar8 | (bVar15 & 7) << 0x12;
              if (uVar8 == 0x110000) goto LAB_1400109a8;
              pbVar10 = pbVar10 + 4;
            }
          }
        }
        else {
          pbVar10 = pbVar10 + 1;
        }
      } while (0xfffffff8 < uVar8 - 0x47 || 0xfffffff5 < uVar8 - 0x3a);
    }
  }
  else {
    pppuVar11 = (undefined ***)((longlong)local_60 + -1);
    pppuVar9 = local_68;
    local_48 = param_2;
    if (local_88 == (undefined ***)0xffffffffffffffff) {
      local_e0 = (undefined ***)CONCAT44(uStack_94,local_98);
      pppuVar5 = (undefined ***)((longlong)pppuVar11 + (longlong)local_e0);
      pppuVar19 = param_2;
      if (pppuVar5 < local_70) {
        local_50 = local_a8;
        pppuVar13 = (undefined ***)((longlong)local_b8 + -1);
        in_R10 = local_a8;
LAB_14001085b:
        unaff_RDI = local_b8;
        if ((local_a0 >> ((ulonglong)*(byte *)(local_78 + (longlong)pppuVar5) & 0x3f) & 1) == 0) {
          local_e0 = (undefined ***)((longlong)local_e0 + (longlong)local_60);
        }
        else {
          pppuVar5 = local_b8;
          do {
            pppuVar19 = pppuVar5;
            pppuVar5 = local_b8;
            if (local_60 <= pppuVar19) goto LAB_1400108a2;
            if (local_70 <= (undefined ***)((longlong)pppuVar19 + (longlong)local_e0))
            goto LAB_14001109b;
            pppuVar5 = (undefined ***)((longlong)pppuVar19 + 1);
            in_R10 = pppuVar19;
          } while (*(char *)((longlong)local_68 + (longlong)pppuVar19) ==
                   ((undefined1 *)(local_78 + (longlong)local_e0))[(longlong)pppuVar19]);
          local_e0 = (undefined ***)
                     ((longlong)pppuVar19 +
                     (longlong)((longlong)local_e0 + (1 - (longlong)local_b8)));
        }
        goto LAB_1400108cc;
      }
    }
    else {
      pcVar12 = (char *)CONCAT44(uStack_94,local_98);
      pppuVar5 = (undefined ***)((longlong)pppuVar11 + (longlong)pcVar12);
      local_50 = pppuVar11;
      pppuVar19 = param_2;
      if (pppuVar5 < local_70) {
        local_d0 = local_a8;
        local_c8 = (undefined ***)((longlong)local_60 - (longlong)local_a8);
        unaff_RDI = local_c8;
        in_R10 = local_a8;
LAB_140010763:
        if ((local_a0 >> ((ulonglong)*(byte *)(local_78 + (longlong)pppuVar5) & 0x3f) & 1) == 0) {
          pcVar12 = (char *)((longlong)pcVar12 + (longlong)local_60);
        }
        else {
          pppuVar5 = local_b8;
          if (local_b8 < local_88) {
            pppuVar5 = local_88;
          }
          in_R10 = (undefined ***)(local_78 + (longlong)pcVar12);
          pppuVar19 = pppuVar5;
          do {
            pppuVar6 = pppuVar19;
            pppuVar19 = local_b8;
            if (local_60 <= pppuVar6) goto LAB_1400107ca;
            pppuVar19 = local_70;
            if (local_70 <= (undefined ***)((longlong)pppuVar6 + (longlong)pcVar12))
            goto LAB_140011064;
            pppuVar19 = (undefined ***)((longlong)pppuVar6 + 1);
            unaff_RDI = pppuVar6;
          } while (*(char *)((longlong)local_68 + (longlong)pppuVar6) ==
                   *(char *)((longlong)in_R10 + (longlong)pppuVar6));
          pcVar12 = (char *)((longlong)pppuVar6 +
                            (longlong)((longlong)pcVar12 + (1 - (longlong)local_b8)));
        }
        local_88 = (undefined ***)0x0;
        goto LAB_1400107b2;
      }
    }
  }
LAB_1400109d4:
  local_48 = pppuVar19;
  if (pppuVar14 < (undefined ***)0x3) {
    uVar17 = 2;
    if (pppuVar14 != (undefined ***)0x2) goto LAB_14001101c;
    if (*(short *)param_2 == 0x4e5a) {
      lVar18 = -2;
      pppuVar11 = (undefined ***)0x2;
      pppuVar9 = (undefined ***)0x2;
      goto LAB_140010a95;
    }
LAB_140010bd4:
    pppuVar9 = (undefined ***)0x2;
    uVar17 = 2;
    if (*(char *)param_2 != 'R') goto LAB_14001101c;
LAB_140010bea:
    cVar2 = *(char *)((longlong)param_2 + 1);
    if (cVar2 < -0x40) {
LAB_1400110b4:
      ppuVar20 = &PTR_s__rust_deps_rustc_demangle_0_1_25_140020ff0;
      pppuVar11 = (undefined ***)0x1;
      param_3 = pppuVar14;
LAB_1400110f4:
      do {
        FUN_14001d5d0(param_2,pppuVar9,pppuVar11,pppuVar9,(undefined ***)ppuVar20);
        local_68 = pppuVar9;
        pppuVar14 = param_3;
LAB_140011102:
        ppuVar20 = &PTR_s__rust_deps_rustc_demangle_0_1_25_140020de0;
        pppuVar11 = (undefined ***)0x2;
        pppuVar9 = local_68;
LAB_140011122:
        FUN_14001d5d0(param_2,pppuVar14,pppuVar11,pppuVar14,(undefined ***)ppuVar20);
LAB_140011130:
        ppuVar20 = &PTR_s__rust_deps_rustc_demangle_0_1_25_140020fd8;
        pppuVar11 = (undefined ***)0x3;
        param_3 = pppuVar14;
      } while( true );
    }
    pppuVar19 = (undefined ***)((longlong)param_2 + 1);
    lVar18 = -1;
    pppuVar6 = unaff_RDI;
  }
  else {
    pppuVar9 = pppuVar14;
    if (*(char *)((longlong)param_2 + 2) == 'N' && *(short *)param_2 == 0x5a5f) {
      lVar18 = -3;
      pppuVar11 = (undefined ***)0x3;
      if (pppuVar14 == (undefined ***)0x3) {
        pppuVar9 = (undefined ***)0x3;
      }
      else if (*(char *)((longlong)param_2 + 3) < -0x40) {
        ppuVar20 = &PTR_s__rust_deps_rustc_demangle_0_1_25_140020df8;
        pppuVar9 = local_68;
        goto LAB_140011122;
      }
LAB_140010a95:
      pppuVar19 = (undefined ***)(lVar18 + (longlong)pppuVar9);
      pppuVar11 = (undefined ***)((longlong)pppuVar11 + (longlong)param_2);
      pppuVar13 = (undefined ***)((longlong)pppuVar11 + (longlong)pppuVar19);
      pppuVar5 = (undefined ***)0x0;
      do {
        if (pppuVar19 == pppuVar5) {
          if (pppuVar19 != (undefined ***)0x0) {
            bVar15 = *(byte *)pppuVar11;
            pppuVar5 = (undefined ***)(ulonglong)bVar15;
            if ((char)bVar15 < '\0') {
              uVar8 = bVar15 & 0x1f;
              uVar16 = *(byte *)((longlong)pppuVar11 + 1) & 0x3f;
              in_R10 = (undefined ***)(ulonglong)uVar16;
              if (bVar15 < 0xe0) {
                pppuVar6 = (undefined ***)((longlong)pppuVar11 + 2);
                pppuVar5 = (undefined ***)(ulonglong)(uVar8 << 6 | uVar16);
              }
              else {
                in_R10 = (undefined ***)(ulonglong)(uVar16 << 6);
                uVar16 = *(byte *)((longlong)pppuVar11 + 2) & 0x3f | uVar16 << 6;
                if (bVar15 < 0xf0) {
                  pppuVar6 = (undefined ***)((longlong)pppuVar11 + 3);
                  pppuVar5 = (undefined ***)(ulonglong)(uVar16 | uVar8 << 0xc);
                }
                else {
                  pppuVar6 = (undefined ***)((longlong)pppuVar11 + 4);
                  pppuVar5 = (undefined ***)
                             (ulonglong)
                             (*(byte *)((longlong)pppuVar11 + 3) & 0x3f | uVar16 << 6 |
                             (bVar15 & 7) << 0x12);
                  in_R10 = pppuVar5;
                }
              }
            }
            else {
              pppuVar6 = (undefined ***)((longlong)pppuVar11 + 1);
            }
            if ((int)pppuVar5 == 0x45) goto LAB_140010d53;
            if ((int)pppuVar5 != 0x110000) {
              pppuVar14 = (undefined ***)0x0;
              in_R10 = (undefined ***)0xa;
              goto LAB_140010d67;
            }
          }
          break;
        }
        pbVar10 = (byte *)((longlong)pppuVar11 + (longlong)pppuVar5);
        pppuVar5 = (undefined ***)((longlong)pppuVar5 + 1);
      } while (-1 < (char)*pbVar10);
LAB_140010b7a:
      if (pppuVar9 < (undefined ***)0x3) goto LAB_140010bd4;
    }
    else {
      if (*(short *)param_2 == 0x4e5a) {
        if (*(char *)((longlong)param_2 + 2) < -0x40) goto LAB_140011102;
        pppuVar11 = (undefined ***)0x2;
        lVar18 = -2;
        goto LAB_140010a95;
      }
      pppuVar9 = (undefined ***)0x3;
      if ((pppuVar14 != (undefined ***)0x3) && (pppuVar9 = pppuVar14, *(int *)param_2 == 0x4e5a5f5f)
         ) {
        lVar18 = -4;
        pppuVar11 = (undefined ***)&DAT_00000004;
        if (pppuVar14 < &DAT_00000005) {
          pppuVar9 = (undefined ***)&DAT_00000004;
        }
        else if (*(char *)((longlong)param_2 + 4) < -0x40) {
          ppuVar20 = &PTR_s__rust_deps_rustc_demangle_0_1_25_140020dc8;
          pppuVar9 = (undefined ***)0x3;
          goto LAB_140011122;
        }
        goto LAB_140010a95;
      }
    }
    pppuVar6 = unaff_RDI;
    if (*(short *)param_2 == 0x525f) {
      cVar2 = *(char *)((longlong)param_2 + 2);
      param_3 = pppuVar14;
      if (cVar2 < -0x40) {
LAB_1400110e2:
        ppuVar20 = &PTR_s__rust_deps_rustc_demangle_0_1_25_140021008;
        pppuVar11 = (undefined ***)0x2;
        goto LAB_1400110f4;
      }
      pppuVar19 = (undefined ***)((longlong)param_2 + 2);
      lVar18 = -2;
    }
    else {
      if (*(char *)param_2 == 'R') goto LAB_140010bea;
      uVar17 = 2;
      if ((pppuVar9 == (undefined ***)0x3) ||
         (*(char *)((longlong)param_2 + 2) != 'R' || *(short *)param_2 != 0x5f5f))
      goto LAB_14001101c;
      cVar2 = *(char *)((longlong)param_2 + 3);
      if (cVar2 < -0x40) goto LAB_140011130;
      pppuVar19 = (undefined ***)((longlong)param_2 + 3);
      lVar18 = -3;
    }
  }
  uVar17 = 2;
  if ((byte)(cVar2 + 0xbfU) < 0x1a) {
    param_3 = (undefined ***)(lVar18 + (longlong)pppuVar9);
    pppuVar14 = (undefined ***)0x0;
    do {
      if (param_3 == pppuVar14) {
        local_b0 = (undefined ***)0x0;
        local_a8 = (undefined ***)((ulonglong)local_a8 & 0xffffffff00000000);
        local_a0 = 0;
        local_98 = 0;
        local_c0 = pppuVar19;
        local_b8 = param_3;
        cVar2 = FUN_14000c615((byte *)&local_c0,(byte *)0x0);
        if (cVar2 != '\0') {
LAB_14001103c:
          pcVar12 = "";
          pppuVar19 = (undefined ***)0x3d;
          FUN_14001d4d0("`fmt::Error`s should be impossible without a `fmt::Formatter`",0x3d,
                        &local_e8,"",&PTR_s__rust_deps_rustc_demangle_0_1_25_140021060);
          pppuVar5 = param_2;
LAB_140011064:
          pppuVar13 = (undefined ***)((longlong)pppuVar5 + (longlong)pcVar12);
          if ((undefined ***)((longlong)pppuVar5 + (longlong)pcVar12) < pppuVar19) {
            pppuVar13 = pppuVar19;
          }
          FUN_14001d0be(pppuVar13,pppuVar19,&DAT_140021518);
          local_70 = pppuVar19;
          local_68 = pppuVar9;
          unaff_RDI = pppuVar6;
          local_e0 = (undefined ***)pcVar12;
LAB_14001107d:
          pppuVar19 = in_R10;
          local_60 = (undefined ***)FUN_14001d0be(pppuVar19,local_70,&DAT_140021500);
LAB_14001108c:
          FUN_14001d0be(pppuVar19,local_60,&DAT_1400214e8);
          local_70 = local_60;
          pppuVar9 = local_68;
          pppuVar14 = param_3;
LAB_14001109b:
          pppuVar11 = (undefined ***)((longlong)local_e0 + (longlong)unaff_RDI);
          if ((undefined ***)((longlong)local_e0 + (longlong)unaff_RDI) < local_70) {
            pppuVar11 = local_70;
          }
          FUN_14001d0be(pppuVar11,local_70,&DAT_140021518);
          param_2 = pppuVar13;
          goto LAB_1400110b4;
        }
        if (local_c0 == (undefined ***)0x0) break;
        if ((local_b0 < local_b8) &&
           ((byte)(*(char *)((longlong)local_c0 + (longlong)local_b0) + 0xbfU) < 0x1a)) {
          local_a0 = 0;
          local_98 = 0;
          cVar2 = FUN_14000c615((byte *)&local_c0,(byte *)0x0);
          if (cVar2 != '\0') goto LAB_14001103c;
          if (local_c0 == (undefined ***)0x0) break;
        }
        if (local_b0 != (undefined ***)0x0) {
          if (local_b8 <= local_b0) {
            if (local_b8 != local_b0) goto LAB_140010d3f;
            goto LAB_140010edf;
          }
          if (-0x41 < *(char *)((longlong)local_c0 + (longlong)local_b0)) goto LAB_140010edf;
LAB_140010d3f:
          FUN_14001d5d0(local_c0,local_b8,local_b0,local_b8,
                        (undefined ***)&PTR_s__rust_deps_rustc_demangle_0_1_25_140021078);
          pppuVar6 = local_c0;
          pppuVar11 = local_b0;
          pppuVar13 = local_b8;
LAB_140010d53:
          pppuVar14 = (undefined ***)0x0;
          goto LAB_140010d56;
        }
LAB_140010edf:
        pppuVar6 = (undefined ***)((longlong)local_c0 + (longlong)local_b0);
        lVar18 = (longlong)local_b8 - (longlong)local_b0;
        pppuVar11 = (undefined ***)0x0;
        goto LAB_140010ee8;
      }
      pcVar12 = (char *)((longlong)pppuVar19 + (longlong)pppuVar14);
      pppuVar14 = (undefined ***)((longlong)pppuVar14 + 1);
    } while (-1 < *pcVar12);
  }
LAB_14001101c:
  *local_58 = uVar17;
  return;
  while( true ) {
    if (local_60 <= pppuVar13) goto LAB_14001108c;
    in_R10 = (undefined ***)((longlong)pppuVar19 + (longlong)local_e0);
    if (local_70 <= in_R10) goto LAB_14001107d;
    pppuVar5 = pppuVar19;
    if (*(char *)((longlong)local_68 + (longlong)pppuVar19) !=
        *(char *)(local_78 + (longlong)in_R10)) break;
LAB_1400108a2:
    pppuVar19 = (undefined ***)((longlong)pppuVar5 + -1);
    if (pppuVar5 == (undefined ***)0x0) goto LAB_1400108e2;
  }
  local_e0 = (undefined ***)((longlong)local_e0 + (longlong)local_a8);
LAB_1400108cc:
  pppuVar5 = (undefined ***)((longlong)local_e0 + (longlong)pppuVar11);
  pppuVar19 = param_2;
  if (local_70 <= pppuVar5) goto LAB_1400109d4;
  goto LAB_14001085b;
  while( true ) {
    pppuVar19 = (undefined ***)((longlong)pppuVar19 + -1);
    pppuVar13 = param_2;
    if (local_60 <= pppuVar19) goto LAB_14001108c;
    in_R10 = (undefined ***)((longlong)pppuVar19 + (longlong)pcVar12);
    if (local_70 <= in_R10) goto LAB_14001107d;
    unaff_RDI = (undefined ***)
                CONCAT71((int7)((ulonglong)unaff_RDI >> 8),
                         *(char *)((longlong)local_68 + (longlong)pppuVar19));
    if (*(char *)((longlong)local_68 + (longlong)pppuVar19) !=
        *(char *)(local_78 + (longlong)in_R10)) break;
LAB_1400107ca:
    local_e0 = (undefined ***)pcVar12;
    if (pppuVar19 <= local_88) goto LAB_1400108e2;
  }
  pcVar12 = (char *)((longlong)pcVar12 + (longlong)local_a8);
  local_88 = local_c8;
LAB_1400107b2:
  pppuVar5 = (undefined ***)((longlong)pppuVar11 + (longlong)pcVar12);
  pppuVar19 = param_2;
  if (local_70 <= pppuVar5) goto LAB_1400109d4;
  goto LAB_140010763;
  while( true ) {
    uVar4 = 0;
    while (uVar8 = (int)pppuVar5 - 0x30, uVar8 < 10) {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = uVar4;
      uVar3 = SUB168(auVar1 * ZEXT816(10),0);
      if (((SUB168(auVar1 * ZEXT816(10),8) != 0) ||
          (uVar4 = uVar3 + uVar8, CARRY8(uVar3,(ulonglong)uVar8))) || (pppuVar6 == pppuVar13))
      goto LAB_140010b7a;
      bVar15 = *(byte *)pppuVar6;
      unaff_RDI = (undefined ***)CONCAT71((int7)((ulonglong)unaff_RDI >> 8),bVar15);
      pppuVar5 = (undefined ***)(ulonglong)bVar15;
      if ((char)bVar15 < '\0') {
        uVar8 = bVar15 & 0x1f;
        uVar16 = *(byte *)((longlong)pppuVar6 + 1) & 0x3f;
        if (bVar15 < 0xe0) {
          pppuVar6 = (undefined ***)((longlong)pppuVar6 + 2);
          pppuVar5 = (undefined ***)(ulonglong)(uVar8 << 6 | uVar16);
        }
        else {
          uVar16 = *(byte *)((longlong)pppuVar6 + 2) & 0x3f | uVar16 << 6;
          if (bVar15 < 0xf0) {
            pppuVar6 = (undefined ***)((longlong)pppuVar6 + 3);
            pppuVar5 = (undefined ***)(ulonglong)(uVar16 | uVar8 << 0xc);
          }
          else {
            pbVar10 = (byte *)((longlong)pppuVar6 + 3);
            pppuVar6 = (undefined ***)((longlong)pppuVar6 + 4);
            pppuVar5 = (undefined ***)
                       (ulonglong)(*pbVar10 & 0x3f | uVar16 << 6 | (bVar15 & 7) << 0x12);
          }
        }
      }
      else {
        pppuVar6 = (undefined ***)((longlong)pppuVar6 + 1);
      }
      if ((int)pppuVar5 == 0x110000) goto LAB_140010b7a;
    }
    for (; uVar4 != 0; uVar4 = uVar4 - 1) {
      if (pppuVar6 == pppuVar13) goto LAB_140010b7a;
      bVar15 = *(byte *)pppuVar6;
      pppuVar5 = (undefined ***)(ulonglong)bVar15;
      if ((char)bVar15 < '\0') {
        uVar8 = bVar15 & 0x1f;
        uVar16 = *(byte *)((longlong)pppuVar6 + 1) & 0x3f;
        if (bVar15 < 0xe0) {
          pppuVar6 = (undefined ***)((longlong)pppuVar6 + 2);
          pppuVar5 = (undefined ***)(ulonglong)(uVar8 << 6 | uVar16);
        }
        else {
          uVar16 = *(byte *)((longlong)pppuVar6 + 2) & 0x3f | uVar16 << 6;
          if (bVar15 < 0xf0) {
            pppuVar6 = (undefined ***)((longlong)pppuVar6 + 3);
            pppuVar5 = (undefined ***)(ulonglong)(uVar16 | uVar8 << 0xc);
            unaff_RDI = pppuVar5;
          }
          else {
            uVar16 = uVar16 << 6;
            unaff_RDI = (undefined ***)(ulonglong)uVar16;
            uVar8 = *(byte *)((longlong)pppuVar6 + 3) & 0x3f | uVar16 | (bVar15 & 7) << 0x12;
            pppuVar5 = (undefined ***)(ulonglong)uVar8;
            if (uVar8 == 0x110000) goto LAB_140010b7a;
            pppuVar6 = (undefined ***)((longlong)pppuVar6 + 4);
          }
        }
      }
      else {
        pppuVar6 = (undefined ***)((longlong)pppuVar6 + 1);
      }
    }
    pppuVar14 = (undefined ***)((longlong)pppuVar14 + 1);
    if ((int)pppuVar5 == 0x45) break;
LAB_140010d67:
    if (9 < (int)pppuVar5 - 0x30U) goto LAB_140010b7a;
  }
LAB_140010d56:
  lVar18 = (longlong)pppuVar13 - (longlong)pppuVar6;
  param_3 = pppuVar14;
LAB_140010ee8:
  if (lVar18 == 0) {
    lVar18 = 0;
LAB_140010ff6:
    local_58[1] = pppuVar11;
    local_58[2] = pppuVar19;
    local_58[3] = param_3;
    local_58[4] = param_2;
    local_58[5] = pppuVar9;
    local_58[6] = pppuVar6;
    local_58[7] = lVar18;
    uVar17 = 1;
  }
  else {
    uVar17 = 2;
    if (*(byte *)pppuVar6 == 0x2e) {
      bVar15 = 0x2e;
      pppuVar14 = pppuVar6;
      do {
        if ((char)bVar15 < '\0') {
          bVar7 = bVar15 & 0x1f;
          uVar8 = *(byte *)((longlong)pppuVar14 + 1) & 0x3f;
          if (bVar15 < 0xe0) {
            pppuVar14 = (undefined ***)((longlong)pppuVar14 + 2);
            uVar8 = (uint)bVar7 << 6 | uVar8;
          }
          else {
            uVar8 = *(byte *)((longlong)pppuVar14 + 2) & 0x3f | uVar8 << 6;
            if (bVar15 < 0xf0) {
              pppuVar14 = (undefined ***)((longlong)pppuVar14 + 3);
              uVar8 = uVar8 | (uint)bVar7 << 0xc;
            }
            else {
              uVar8 = *(byte *)((longlong)pppuVar14 + 3) & 0x3f | uVar8 << 6 | (bVar7 & 7) << 0x12;
              if (uVar8 == 0x110000) goto LAB_140010ff6;
              pppuVar14 = (undefined ***)((longlong)pppuVar14 + 4);
            }
          }
        }
        else {
          pppuVar14 = (undefined ***)((longlong)pppuVar14 + 1);
          uVar8 = (uint)bVar15;
        }
        if (((0xe < uVar8 - 0x21 && 9 < uVar8 - 0x30) && 0x19 < (uVar8 & 0x1fffdf) - 0x41) &&
           (((0x26 < uVar8 - 0x3a ||
             ((0x7e0000007fU >> ((ulonglong)(uVar8 - 0x3a) & 0x3f) & 1) == 0)) &&
            (uVar8 - 0x7f < 0xfffffffc)))) break;
        if (pppuVar14 == (undefined ***)((longlong)pppuVar6 + lVar18)) goto LAB_140010ff6;
        bVar15 = *(byte *)pppuVar14;
      } while( true );
    }
  }
  goto LAB_14001101c;
}


// Function: FUN_14001115f

/* WARNING: Instruction at (ram,0x0001400198da) overlaps instruction at (ram,0x0001400198d9)
    */
/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Removing unreachable block (ram,0x0001400199f5) */
/* WARNING: Removing unreachable block (ram,0x0001400199fd) */
/* WARNING: Removing unreachable block (ram,0x000140019a09) */
/* WARNING: Removing unreachable block (ram,0x000140019a11) */
/* WARNING: Removing unreachable block (ram,0x000140019972) */
/* WARNING: Removing unreachable block (ram,0x00014001995a) */
/* WARNING: Removing unreachable block (ram,0x000140019966) */
/* WARNING: Removing unreachable block (ram,0x000140019a48) */
/* WARNING: Removing unreachable block (ram,0x000140019a50) */
/* WARNING: Removing unreachable block (ram,0x000140019a58) */
/* WARNING: Removing unreachable block (ram,0x000140019a6d) */
/* WARNING: Removing unreachable block (ram,0x000140019a70) */
/* WARNING: Removing unreachable block (ram,0x00014001dc17) */
/* WARNING: Removing unreachable block (ram,0x000140019ab2) */
/* WARNING: Removing unreachable block (ram,0x0001400111f8) */
/* WARNING: Removing unreachable block (ram,0x00014001993f) */
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined *********
FUN_14001115f(undefined *********param_1,undefined *********param_2,undefined *********param_3,
             uint *param_4,char param_5)

{
  char cVar1;
  undefined **********_Dst;
  undefined3 uVar2;
  undefined ************ppppppppppppuVar3;
  undefined ************ppppppppppppuVar4;
  undefined ************ppppppppppppuVar5;
  byte bVar6;
  undefined1 uVar7;
  char cVar8;
  uint uVar9;
  int iVar10;
  DWORD DVar11;
  int iVar12;
  BOOL BVar13;
  ulonglong uVar14;
  undefined8 *puVar15;
  longlong lVar16;
  undefined ***********hHeap;
  HANDLE pvVar17;
  undefined8 uVar18;
  int *piVar19;
  undefined7 extraout_var;
  undefined4 extraout_var_00;
  undefined ************ppppppppppppuVar20;
  undefined4 extraout_var_01;
  undefined4 extraout_var_02;
  undefined4 extraout_var_03;
  undefined4 extraout_var_04;
  undefined *********pppppppppuVar21;
  undefined ***********pppppppppppuVar22;
  byte bVar23;
  ushort uVar24;
  uint *hHeap_00;
  byte *pbVar25;
  code cVar26;
  undefined2 uVar27;
  uint uVar28;
  char cVar35;
  undefined ***********pppppppppppuVar29;
  undefined ************ppppppppppppuVar30;
  undefined6 uVar36;
  undefined **ppuVar31;
  undefined ************ppppppppppppuVar32;
  code *pcVar33;
  undefined ************UNRECOVERED_JUMPTABLE_00;
  char *pcVar34;
  code *UNRECOVERED_JUMPTABLE_01;
  undefined ************unaff_RBX;
  undefined ************ppppppppppppuVar37;
  undefined ************ppppppppppppuVar38;
  undefined ************ppppppppppppuVar39;
  undefined ************ppppppppppppuVar40;
  undefined ************ppppppppppppuVar41;
  undefined ************ppppppppppppuVar42;
  undefined ************ppppppppppppuVar43;
  undefined ************ppppppppppppuVar44;
  undefined ************ppppppppppppuVar45;
  undefined ************ppppppppppppuVar46;
  undefined ************ppppppppppppuVar47;
  undefined ************ppppppppppppuVar48;
  undefined ************ppppppppppppuVar49;
  undefined ************ppppppppppppuVar50;
  undefined ************ppppppppppppuVar51;
  undefined ************ppppppppppppuVar52;
  ulonglong uVar53;
  undefined ************ppppppppppppuVar54;
  undefined ************ppppppppppppuVar55;
  undefined ************ppppppppppppuVar56;
  undefined ************ppppppppppppuVar57;
  byte bVar58;
  undefined1 uVar59;
  undefined ************unaff_RSI;
  undefined ************ppppppppppppuVar60;
  undefined ***********pppppppppppuVar61;
  LPVOID pvVar62;
  char *unaff_RDI;
  undefined7 uVar63;
  uint uVar64;
  uint *puVar65;
  undefined ***pppuVar66;
  code *pcVar67;
  code *pcVar68;
  undefined ************UNRECOVERED_JUMPTABLE;
  longlong lVar69;
  undefined ***********in_R11;
  undefined ***********unaff_R12;
  undefined ************unaff_R13;
  uint *puVar70;
  undefined7 uVar72;
  uint *puVar71;
  undefined ************ppppppppppppuVar73;
  undefined ************ppppppppppppuVar74;
  uint *_Size;
  undefined2 in_CS;
  longlong unaff_GS_OFFSET;
  bool bVar75;
  bool bVar76;
  bool bVar77;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dc_00;
  undefined4 uVar78;
  undefined4 extraout_XMM0_Dd;
  undefined4 extraout_XMM0_Dd_00;
  undefined4 uVar79;
  undefined1 auStackY_911c [35660];
  undefined ************ppppppppppppuStackY_5d0;
  undefined1 auStackY_5b0 [24];
  undefined8 uStackY_598;
  undefined1 local_570 [8];
  undefined ************local_568;
  undefined8 local_560;
  undefined ************ppppppppppppuStackY_558;
  undefined ***********pppppppppppuStackY_550;
  undefined ************ppppppppppppuStackY_548;
  undefined ***********pppppppppppuStackY_540;
  undefined ************ppppppppppppuStackY_538;
  undefined ***********local_530 [2];
  undefined1 auStackY_520 [8];
  undefined ************local_518;
  undefined8 local_500;
  undefined ***********local_4f8;
  undefined ***********local_4f0;
  undefined8 local_4e8;
  undefined8 uStack_4e0;
  undefined ***********local_4d8;
  undefined8 uStack_4d0;
  undefined ***********local_4c8;
  undefined ***********pppppppppppuStack_4c0;
  undefined ***********local_4b8;
  undefined7 local_4b0;
  undefined1 uStack_4a9;
  undefined8 local_4a8;
  longlong *local_4a0;
  undefined ***********local_498;
  undefined ***********pppppppppppuStack_490;
  undefined ***********pppppppppppuStack_488;
  undefined7 uStack_480;
  undefined1 uStack_479;
  undefined7 uStack_478;
  undefined8 uStack_470;
  undefined ************ppppppppppppuStack_468;
  undefined ************ppppppppppppuStack_460;
  undefined ************ppppppppppppuStack_458;
  undefined ************ppppppppppppuStack_450;
  ulonglong uStack_438;
  uint *puStack_430;
  longlong lStack_428;
  longlong lStack_420;
  undefined ***********pppppppppppuStack_418;
  undefined8 uStack_410;
  undefined ***********pppppppppppuStack_408;
  undefined7 uStack_400;
  undefined1 uStack_3f9;
  undefined7 uStack_3f8;
  undefined ***********pppppppppppuStack_3f0;
  undefined ************ppppppppppppuStack_3e8;
  byte bStack_3e0;
  undefined4 uStack_3df;
  undefined4 uStack_3db;
  undefined4 uStack_3d7;
  undefined4 uStack_3d3;
  undefined7 uStack_3cf;
  undefined1 uStack_3c8;
  undefined7 uStack_3c7;
  undefined1 uStack_3c0;
  undefined7 uStack_3bf;
  undefined2 uStack_3b8;
  byte bStack_3b6;
  undefined8 *puStack_3b0;
  ulonglong uStack_3a8;
  ulonglong uStack_3a0;
  undefined8 uStack_398;
  undefined4 uStack_390;
  uint uStack_38c;
  byte bStack_388;
  undefined8 uStack_387;
  undefined6 uStack_37f;
  undefined1 uStack_379;
  undefined1 uStack_378;
  undefined6 uStack_377;
  undefined1 uStack_371;
  byte bStack_360;
  char cStack_35f;
  byte bStack_35e;
  undefined ***********pppppppppppuStack_350;
  undefined ************local_100;
  undefined ***********local_f8;
  undefined ************local_f0;
  undefined ************local_e8;
  undefined ************local_e0;
  undefined ************local_d8;
  undefined ************local_d0;
  undefined1 *local_c8;
  undefined ***********local_c0;
  undefined ************local_b8;
  undefined ***********local_b0;
  undefined ************local_a8;
  LPVOID local_a0;
  undefined ***********local_98;
  undefined ************local_90;
  undefined ************local_88;
  undefined ************local_80;
  undefined8 *local_78;
  undefined ************local_70;
  undefined ************local_68;
  undefined8 local_60;
  undefined8 local_58;
  char local_49;
  undefined8 local_48;
  
  lVar16 = DAT_140029220;
  UNRECOVERED_JUMPTABLE_00 = local_530 + 1;
  ppppppppppppuVar38 = local_530 + 1;
  ppppppppppppuVar45 = local_530 + 1;
  ppppppppppppuVar54 = local_530 + 1;
  ppppppppppppuVar42 = local_530 + 1;
  ppppppppppppuVar43 = local_530 + 1;
  ppppppppppppuVar46 = local_530 + 1;
  ppppppppppppuVar47 = local_530 + 1;
  ppppppppppppuVar55 = local_530 + 1;
  ppppppppppppuVar52 = local_530 + 1;
  ppppppppppppuVar56 = local_530 + 1;
  ppppppppppppuVar50 = local_530 + 1;
  ppppppppppppuVar48 = local_530 + 1;
  ppppppppppppuVar44 = local_530 + 1;
  ppppppppppppuVar49 = local_530 + 1;
  ppppppppppppuVar51 = local_530 + 1;
  ppppppppppppuVar20 = local_530 + 1;
  ppppppppppppuVar57 = local_530 + 1;
  ppppppppppppuVar40 = local_530 + 1;
  ppppppppppppuVar37 = (undefined ************)&local_4a8;
  local_48 = 0xfffffffffffffffe;
  local_49 = (char)param_4;
  LOCK();
  DAT_140029220 = DAT_140029220 + 1;
  UNLOCK();
  local_b0 = (undefined ***********)param_1;
  local_a8 = (undefined ************)param_2;
  local_80 = (undefined ************)param_3;
  if (DAT_140029220 == 0 || lVar16 < -1) {
    ppppppppppppuVar37 = &local_98;
    local_98 = (undefined ***********)((ulonglong)local_98 & 0xffffff0000000000);
    local_d0 = &local_b0;
    local_500 = (undefined **)&DAT_1400229b0;
    local_c8 = &LAB_140009130;
LAB_140011db4:
    local_e0 = (undefined ************)&local_80;
    local_d8 = (undefined ************)&LAB_140012030;
    uStack_4e0 = (undefined ************)0x0;
    local_4f8 = (undefined ***********)0x3;
    local_4f0 = (undefined ***********)&local_e0;
    local_4e8 = (code *)0x2;
    local_530[0] = (undefined ***********)0x140011dc9;
    lVar16 = FUN_1400120f0(ppppppppppppuVar37,&local_500);
    local_530[0] = (undefined ***********)0x140011dd1;
    FUN_140012280(lVar16);
    local_530[0] = (undefined ***********)0x7;
    UNRECOVERED_JUMPTABLE_01 = (code *)swi(0x29);
    (*UNRECOVERED_JUMPTABLE_01)(7);
                    /* WARNING: Does not return */
    UNRECOVERED_JUMPTABLE_01 = (code *)invalidInstructionException();
    (*UNRECOVERED_JUMPTABLE_01)();
  }
  puVar65 = *(uint **)(unaff_GS_OFFSET + 0x58);
  pppppppppppuVar22 = *(undefined ************)((longlong)puVar65 + (ulonglong)_tls_index * 8);
  if (*(char *)(pppppppppppuVar22 + 3) != '\0') {
    local_530[0] = (undefined ***********)0x140011d47;
    local_98 = (undefined ***********)(*(code *)param_2[6])();
    if (local_98 == (undefined ***********)0x0) {
      param_2 = (undefined *********)0x0;
      local_98 = (undefined ***********)0x1;
    }
    local_d0 = &local_98;
    ppppppppppppuVar37 = (undefined ************)&local_60;
    local_60._0_4_ = 0;
    local_60._4_1_ = 0;
    local_500 = &PTR_s_panicked_at___140022a18;
    local_c8 = &LAB_1400120d0;
    local_90 = (undefined ************)param_2;
    goto LAB_140011db4;
  }
  local_c0 = pppppppppppuVar22 + 2;
  *local_c0 = (undefined **********)((longlong)*local_c0 + 1);
  *(undefined1 *)(pppppppppppuVar22 + 3) = 1;
  puVar70 = (uint *)WaitOnAddress_exref;
  pppppppppppuVar22 = (undefined ***********)GetLastError_exref;
  if (0x3ffffffd < DAT_140029200) {
    if (DAT_140029200 == 0x3fffffff) {
      iVar10 = -99;
      do {
        bVar75 = iVar10 != 0;
        iVar10 = iVar10 + 1;
      } while (bVar75);
    }
    local_530[0] = (undefined ***********)0xffffffffffffff9d;
    pppppppppppuVar61 = local_530[0];
    ppppppppppppuVar30 = (undefined ************)0xffffffffffffff9d;
    bVar75 = false;
    unaff_RBX = (undefined ************)&DAT_140029200;
    unaff_RDI = (char *)&local_500;
    do {
      uVar28 = DAT_140029200;
      if (bVar75) {
        do {
          while( true ) {
            uVar64 = uVar28;
            uVar9 = uVar64 & 0x3fffffff;
            uVar28 = uVar9 + 0xc0000002;
            uVar2 = (undefined3)(uVar28 >> 8);
            puVar65 = (uint *)(ulonglong)CONCAT31(uVar2,0xc0000002 < uVar28);
            if (((uVar64 >> 0x1e & 1) != 0 || 0xc0000002 >= uVar28) &&
               (puVar65 = (uint *)(ulonglong)CONCAT31(uVar2,uVar64 < 0x40000000),
               0x3ffffffd < uVar9 || uVar64 >= 0x40000000)) break;
            param_2 = (undefined *********)(ulonglong)(uVar64 + 1);
            LOCK();
            bVar75 = uVar64 == DAT_140029200;
            uVar28 = uVar64 + 1;
            if (!bVar75) {
              uVar64 = DAT_140029200;
              uVar28 = DAT_140029200;
            }
            DAT_140029200 = uVar28;
            UNLOCK();
            unaff_RSI = (undefined ************)pppppppppppuVar61;
            uVar28 = uVar64;
            if (bVar75) goto LAB_140011206;
          }
          if (uVar9 == 0x3ffffffe) goto LAB_1400118d4;
          if ((uVar64 >> 0x1e & 1) != 0) break;
          LOCK();
          bVar75 = uVar64 != DAT_140029200;
          uVar28 = uVar64;
          uVar9 = uVar64 | 0x40000000;
          if (bVar75) {
            uVar28 = DAT_140029200;
            uVar9 = DAT_140029200;
          }
          DAT_140029200 = uVar9;
          UNLOCK();
        } while (bVar75);
      }
      else {
        do {
          while( true ) {
            uVar64 = uVar28;
            bVar75 = 0x3fffffff < uVar64 || 0x3ffffffd < (uVar64 & 0x3fffffff);
            puVar65 = (uint *)CONCAT71((int7)((ulonglong)puVar65 >> 8),bVar75);
            if (bVar75) break;
            param_2 = (undefined *********)(ulonglong)(uVar64 + 1);
            LOCK();
            bVar75 = uVar64 == DAT_140029200;
            uVar28 = uVar64 + 1;
            if (!bVar75) {
              uVar64 = DAT_140029200;
              uVar28 = DAT_140029200;
            }
            DAT_140029200 = uVar28;
            UNLOCK();
            unaff_RSI = ppppppppppppuVar30;
            uVar28 = uVar64;
            if (bVar75) goto LAB_140011206;
          }
          if ((uVar64 & 0x3fffffff) == 0x3ffffffe) goto LAB_1400118d4;
          if ((uVar64 >> 0x1e & 1) != 0) break;
          LOCK();
          bVar75 = uVar64 != DAT_140029200;
          uVar28 = uVar64;
          uVar9 = uVar64 | 0x40000000;
          if (bVar75) {
            uVar28 = DAT_140029200;
            uVar9 = DAT_140029200;
          }
          DAT_140029200 = uVar9;
          UNLOCK();
        } while (bVar75);
      }
      local_500 = (undefined **)(CONCAT44(local_500._4_4_,uVar64) | 0x40000000);
      param_4 = (uint *)0xffffffff;
      local_530[0] = (undefined ***********)0x140011891;
      puVar65 = (uint *)(undefined ************)0x0;
      iVar10 = WaitOnAddress(&DAT_140029200,unaff_RDI,4);
      if (iVar10 != 1) {
        local_530[0] = (undefined ***********)0x140011899;
        GetLastError();
      }
      bVar75 = true;
      if (DAT_140029200 == 0x3fffffff) {
        puVar65 = (uint *)0xffffff9d;
        do {
          iVar10 = (int)puVar65;
          puVar65 = (uint *)(ulonglong)(iVar10 + 1);
        } while (iVar10 != 0);
      }
    } while( true );
  }
  DAT_140029200 = DAT_140029200 + 1;
  LOCK();
  UNLOCK();
  pppppppppppuVar22 = unaff_R12;
  puVar70 = (uint *)unaff_R13;
LAB_140011206:
  _Size = (uint *)local_a8;
  pppppppppppuVar61 = local_b0;
  unaff_RBX = (undefined ************)CONCAT71((int7)((ulonglong)unaff_RBX >> 8),param_5);
  if (DAT_140029210 != 0) {
    local_530[0] = (undefined ***********)0x1400113a5;
    local_500 = (undefined **)(*(code *)local_a8[5])(local_b0);
    puVar65 = (uint *)&local_500;
    local_4f0 = (undefined ***********)local_80;
    local_4e8._0_2_ = CONCAT11(param_5,local_49);
    local_530[0] = (undefined ***********)0x1400113dd;
    local_4f8 = (undefined ***********)param_2;
    (**(code **)(DAT_140029218 + 0x28))(DAT_140029210,puVar65);
    goto LAB_1400113dd;
  }
  local_530[0] = (undefined ***********)0x140011235;
  local_78 = (undefined8 *)(*(code *)local_a8[5])();
  uVar63 = (undefined7)((ulonglong)unaff_RDI >> 8);
  unaff_RDI = (char *)CONCAT71(uVar63,3);
  local_100 = local_80;
  ppppppppppppuVar30 = (undefined ************)param_2;
  if (((param_5 == '\0') &&
      (unaff_RDI = (char *)CONCAT71(uVar63,1), *local_c0 < (undefined **********)0x2)) &&
     (unaff_RDI = (char *)CONCAT71(uVar63,DAT_1400291f8 - 1), 2 < (byte)(DAT_1400291f8 - 1))) {
    ppuVar31 = (undefined **)0x1e;
    local_530[0] = (undefined ***********)0x14001148c;
    ppppppppppppuVar30 = (undefined ************)FUN_14001b5f0(0,0x1e);
    if (ppppppppppppuVar30 != (undefined ************)0x0) {
      local_f0 = (undefined ************)_Size;
      local_f8 = pppppppppppuVar61;
      unaff_RBX = (undefined ************)&local_500;
      local_500 = (undefined **)0xf;
      local_4f0 = (undefined ***********)0x0;
      unaff_RDI = "R";
      lVar16 = 0;
      uVar28 = 0;
      local_4f8 = (undefined ***********)ppppppppppppuVar30;
      local_e8 = (undefined ************)param_2;
      do {
        puVar70 = (uint *)local_4f0;
        pppppppppppuVar61 = local_4f8;
        if ((short)uVar28 == 0) {
          ppppppppppppuVar60 = (undefined ************)local_4f8;
          ppppppppppppuVar41 = (undefined ************)local_4f0;
          if (lVar16 == 0xe) goto joined_r0x000140011636;
          bVar23 = "R"[lVar16];
          ppuVar31 = (undefined **)CONCAT71((int7)((ulonglong)ppuVar31 >> 8),bVar23);
          uVar28 = (uint)bVar23;
          if (-1 < (char)bVar23) {
            lVar16 = lVar16 + 1;
            goto LAB_140011568;
          }
          uVar64 = (byte)"U"[lVar16] & 0x3f;
          puVar65 = (uint *)(ulonglong)uVar64;
          if (bVar23 < 0xe0) {
            lVar16 = lVar16 + 2;
            uVar28 = (uVar28 & 0x1f) << 6 | uVar64;
            goto LAB_140011568;
          }
          puVar65 = (uint *)(ulonglong)(uVar64 << 6);
          uVar64 = (byte)"S"[lVar16] & 0x3f | uVar64 << 6;
          if (bVar23 < 0xf0) {
            lVar16 = lVar16 + 3;
            uVar28 = uVar64 | (uVar28 & 0x1f) << 0xc;
          }
          else {
            pbVar25 = (byte *)("T_BAC" + lVar16);
            lVar16 = lVar16 + 4;
            uVar28 = *pbVar25 & 0x3f | uVar64 << 6 | (uVar28 & 7) << 0x12;
            ppuVar31 = (undefined **)(ulonglong)uVar28;
          }
          if (uVar28 < 0x10000) goto LAB_140011568;
          uVar24 = (ushort)(uVar28 + 0xff0000 >> 10) | 0xd800;
          pppppppppppuVar22 = (undefined ***********)(ulonglong)(uVar28 & 0x3ff | 0xdc00);
        }
        else {
LAB_140011568:
          uVar24 = (ushort)uVar28;
          pppppppppppuVar22 = (undefined ***********)0x0;
        }
        if (local_4f0 == (undefined ***********)local_500) {
          puVar65 = (uint *)(((0x11U - lVar16 >> 2) - (ulonglong)((short)pppppppppppuVar22 == 0)) +
                            2);
          param_4 = (uint *)0x2;
          local_530[0] = (undefined ***********)0x1400115a0;
          FUN_14001d880((ulonglong *)unaff_RBX,(ulonglong)local_4f0,(ulonglong)puVar65,(LPVOID)0x2,2
                       );
          ppppppppppppuVar30 = (undefined ************)local_4f8;
          ppuVar31 = (undefined **)local_4f0;
        }
        *(ushort *)((longlong)ppppppppppppuVar30 + (longlong)puVar70 * 2) = uVar24;
        local_4f0 = (undefined ***********)((longlong)puVar70 + 1);
        uVar28 = (uint)pppppppppppuVar22;
      } while( true );
    }
    local_530[0] = (undefined ***********)0x14001149c;
    FUN_14001cfb9(2,0x1e);
    goto LAB_140011ce9;
  }
  goto LAB_140011278;
LAB_1400118d4:
  local_500 = &PTR_s_too_many_active_read_locks_on_Rw_140023678;
  local_4f8 = (undefined ***********)0x1;
  local_4f0 = (undefined ***********)&DAT_00000008;
  local_4e8 = (code *)0x0;
  uStack_4e0 = (undefined ************)0x0;
  local_530[0] = (undefined ***********)0x140011905;
  FUN_14001d130(&local_500,&PTR_s_library_std_src_sys_sync_rwlock__1400236b8);
LAB_140011905:
  if ((undefined **)puVar70 == local_500) {
    ppuVar31 = &PTR_s_library_std_src_sys_pal_windows__1400230e0;
    local_530[0] = (undefined ***********)0x140011922;
    FUN_140014510(&local_500,0x1400230e0);
    *(undefined2 *)((longlong)local_4f8 + (longlong)puVar70 * 2) = 0;
    ppppppppppppuVar30 = (undefined ************)local_4f8;
    if (SBORROW8(0,(longlong)local_500)) goto LAB_1400116be;
  }
  else {
    *(undefined2 *)((longlong)ppppppppppppuVar30 + (longlong)puVar70 * 2) = 0;
  }
  local_b8 = (undefined ************)local_500;
  local_98 = (undefined ***********)0x0;
  local_90 = (undefined ************)0x2;
  local_88 = (undefined ************)0x0;
  puVar65 = (uint *)0x200;
  local_68 = (undefined ************)0x0;
  local_70 = (undefined ************)0x2;
  ppppppppppppuVar60 = (undefined ************)0x0;
  ppppppppppppuVar41 = (undefined ************)0x0;
  local_58 = ppppppppppppuVar30;
  do {
    while( true ) {
      pppppppppppuVar22 = (undefined ***********)0xffffffff;
      if (puVar65 < (undefined ************)0x201) {
        ppppppppppppuVar30 = (undefined ************)0x200;
        puVar70 = puVar65;
        ppuVar31 = (undefined **)unaff_RBX;
      }
      else {
        if ((ulonglong)((longlong)ppppppppppppuVar60 - (longlong)ppppppppppppuVar41) <
            (ulonglong)((longlong)puVar65 - (longlong)ppppppppppppuVar41)) {
          param_4 = (uint *)0x2;
          local_530[0] = (undefined ***********)0x140011aca;
          FUN_14001d880((ulonglong *)&local_98,(ulonglong)ppppppppppppuVar41,
                        (longlong)puVar65 - (longlong)ppppppppppppuVar41,(LPVOID)0x2,2);
          local_68 = (undefined ************)local_98;
          local_70 = local_90;
        }
        local_88 = (undefined ************)0xffffffff;
        ppppppppppppuVar60 = local_68;
        ppppppppppppuVar30 = local_88;
        puVar70 = (uint *)local_88;
        ppppppppppppuVar41 = local_88;
        ppuVar31 = (undefined **)local_70;
        if (local_68 < (undefined ************)0xffffffff) {
          ppppppppppppuVar30 = local_68;
          puVar70 = (uint *)local_68;
          ppppppppppppuVar41 = local_68;
          local_88 = local_68;
        }
      }
      local_530[0] = (undefined ***********)0x140011a4c;
      SetLastError(0);
      puVar65 = (uint *)((ulonglong)puVar70 & 0xffffffff);
      local_530[0] = (undefined ***********)0x140011a5f;
      ppppppppppppuVar32 = (undefined ************)ppuVar31;
      DVar11 = GetEnvironmentVariableW((LPCWSTR)local_58,(LPWSTR)ppuVar31,(DWORD)puVar70);
      if (DVar11 == 0) {
        local_530[0] = (undefined ***********)0x140011a6e;
        DVar11 = GetLastError();
        if (DVar11 != 0) {
          local_530[0] = (undefined ***********)0x140011b4c;
          DVar11 = GetLastError();
          ppppppppppppuVar73 = (undefined ************)((ulonglong)DVar11 << 0x20 | 2);
          ppuVar31 = (undefined **)ppppppppppppuVar32;
          ppppppppppppuVar30 = local_58;
          if (local_98 == (undefined ***********)0x0) goto LAB_140011b92;
          unaff_RBX = (undefined ************)0x8000000000000000;
          goto LAB_140011b7b;
        }
        puVar65 = (uint *)0x0;
      }
      else {
        puVar65 = (uint *)(ulonglong)DVar11;
      }
      if (puVar65 != puVar70) break;
      local_530[0] = (undefined ***********)0x140011a84;
      DVar11 = GetLastError();
      if (DVar11 != 0x7a) {
        local_530[0] = (undefined ***********)0x140011b01;
        FUN_14001d260("internal error: entered unreachable code/rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\alloc\\src\\vec\\mod.rs"
                      ,0x28,&PTR_s_library_std_src_sys_pal_windows__140023110);
        goto LAB_140011ce9;
      }
      puVar65 = (uint *)((longlong)puVar70 * 2);
      if ((undefined ************)0xfffffffe < puVar65) {
        puVar65 = (uint *)0xffffffff;
      }
    }
  } while (puVar70 < puVar65);
  if (ppppppppppppuVar30 < puVar65) {
    local_530[0] = (undefined ***********)0x140011ce9;
    FUN_14001d1e0(puVar65,ppppppppppppuVar30,&PTR_s_library_std_src_sys_pal_windows__1400230f8);
LAB_140011ce9:
                    /* WARNING: Does not return */
    UNRECOVERED_JUMPTABLE_01 = (code *)invalidInstructionException();
    (*UNRECOVERED_JUMPTABLE_01)();
  }
  local_530[0] = (undefined ***********)0x140011b1e;
  FUN_140016070((ulonglong *)&local_e0,(ushort *)ppuVar31,(ulonglong)puVar65);
  unaff_RBX = local_e0;
  ppppppppppppuVar60 = local_d0;
  ppppppppppppuVar30 = local_58;
  ppppppppppppuVar73 = local_d8;
  if (local_98 != (undefined ***********)0x0) {
LAB_140011b7b:
    ppppppppppppuVar30 = local_58;
    ppuVar31 = (undefined **)0x2;
    local_530[0] = (undefined ***********)0x140011b8a;
    FUN_14000b770(local_90,2);
    local_d0 = ppppppppppppuVar60;
  }
  ppppppppppppuVar60 = local_d0;
  if (SBORROW8(0,(longlong)unaff_RBX)) {
LAB_140011b92:
    unaff_RBX = (undefined ************)0x8000000000000000;
    if (((uint)ppppppppppppuVar73 & 3) == 1) {
      local_70 = (undefined ************)((longlong)ppppppppppppuVar73 + -1);
      local_a0 = *(LPVOID *)((longlong)ppppppppppppuVar73 + -1);
      local_68 = *(undefined *************)((longlong)ppppppppppppuVar73 + 7);
      if (*local_68 != (undefined ***********)0x0) {
        local_530[0] = (undefined ***********)0x140011c2d;
        (*(code *)*local_68)(local_a0);
      }
      if (local_68[1] != (undefined ***********)0x0) {
        local_530[0] = (undefined ***********)0x140011c52;
        FUN_14000b770(local_a0,(ulonglong)local_68[2]);
      }
      ppuVar31 = (undefined **)&DAT_00000008;
      local_530[0] = (undefined ***********)0x140011c61;
      FUN_14000b770(local_70,8);
      ppppppppppppuVar30 = local_58;
    }
  }
  if (local_b8 != (undefined ************)0x0) {
    ppuVar31 = (undefined **)0x2;
    local_530[0] = (undefined ***********)0x140011bbc;
    FUN_14000b770(ppppppppppppuVar30,2);
  }
  uVar63 = (undefined7)((ulonglong)ppppppppppppuVar30 >> 8);
  if (SBORROW8(0,(longlong)unaff_RBX)) {
    unaff_RDI = (char *)CONCAT71(uVar63,2);
    bVar23 = 3;
  }
  else {
    uVar72 = (undefined7)((ulonglong)ppppppppppppuVar41 >> 8);
    if (ppppppppppppuVar60 == (undefined ************)&DAT_00000004) {
      if (*(uint *)ppppppppppppuVar73 != 0x6c6c7566) goto LAB_140011c81;
      uVar14 = CONCAT71(uVar72,1);
      bVar23 = 2;
      unaff_RDI = (char *)CONCAT71(uVar63,1);
    }
    else if ((ppppppppppppuVar60 == (undefined ************)0x1) &&
            (*(code *)ppppppppppppuVar73 == (code)0x30)) {
      uVar14 = CONCAT71(uVar72,2);
      bVar23 = 3;
      unaff_RDI = (char *)CONCAT71(uVar63,2);
    }
    else {
LAB_140011c81:
      bVar23 = 1;
      uVar14 = 0;
      unaff_RDI = (char *)0x0;
    }
    if (unaff_RBX != (undefined ************)0x0) {
      local_530[0] = (undefined ***********)0x140011c9b;
      pvVar17 = GetProcessHeap();
      ppuVar31 = (undefined **)0x0;
      local_530[0] = (undefined ***********)0x140011ca9;
      HeapFree(pvVar17,0,ppppppppppppuVar73);
      unaff_RDI = (char *)(uVar14 & 0xffffffff);
      puVar65 = (uint *)ppppppppppppuVar73;
    }
  }
  goto LAB_1400116d3;
joined_r0x000140011636:
  if (ppppppppppppuVar41 < (undefined ************)0x8) goto LAB_140011683;
  if (((*(short *)ppppppppppppuVar60 == 0) || (*(short *)((longlong)ppppppppppppuVar60 + 2) == 0))
     || ((*(short *)((longlong)ppppppppppppuVar60 + 4) == 0 ||
         ((((*(short *)((longlong)ppppppppppppuVar60 + 6) == 0 ||
            (*(short *)(ppppppppppppuVar60 + 1) == 0)) ||
           (*(short *)((longlong)ppppppppppppuVar60 + 10) == 0)) ||
          ((*(short *)((longlong)ppppppppppppuVar60 + 0xc) == 0 ||
           (*(short *)((longlong)ppppppppppppuVar60 + 0xe) == 0)))))))) goto LAB_14001169c;
  ppppppppppppuVar60 = ppppppppppppuVar60 + 2;
  ppppppppppppuVar41 = ppppppppppppuVar41 + -1;
  goto joined_r0x000140011636;
LAB_140011683:
  ppuVar31 = (undefined **)0x0;
  do {
    ppppppppppppuVar30 = (undefined ************)local_4f8;
    if ((undefined ************)((longlong)ppppppppppppuVar41 * 2) ==
        (undefined ************)ppuVar31) goto LAB_140011905;
    UNRECOVERED_JUMPTABLE_01 = (code *)((longlong)ppppppppppppuVar60 + (longlong)ppuVar31);
    ppuVar31 = (undefined **)((longlong)ppuVar31 + 2);
  } while (*(short *)UNRECOVERED_JUMPTABLE_01 != 0);
LAB_14001169c:
  ppppppppppppuVar30 = (undefined ************)((longlong)&DAT_1400230c7 + 1);
  if ((undefined ************)local_500 != (undefined ************)0x0) {
    local_530[0] = (undefined ***********)0x1400116b0;
    pvVar17 = GetProcessHeap();
    ppuVar31 = (undefined **)0x0;
    local_530[0] = (undefined ***********)0x1400116be;
    HeapFree(pvVar17,0,pppppppppppuVar61);
    puVar65 = (uint *)pppppppppppuVar61;
  }
LAB_1400116be:
  unaff_RDI = (char *)CONCAT71((int7)((ulonglong)unaff_RDI >> 8),2);
  bVar23 = 3;
  if (((uint)ppppppppppppuVar30 & 3) == 1) {
    local_68 = (undefined ************)((longlong)ppppppppppppuVar30 + -1);
    local_58 = *(undefined *************)((longlong)ppppppppppppuVar30 + -1);
    local_70 = *(undefined *************)((longlong)ppppppppppppuVar30 + 7);
    if (*local_70 != (undefined ***********)0x0) {
      local_530[0] = (undefined ***********)0x140011970;
      (*(code *)*local_70)(local_58);
    }
    if (local_70[1] != (undefined ***********)0x0) {
      local_530[0] = (undefined ***********)0x14001198e;
      FUN_14000b770(local_58,(ulonglong)local_70[2]);
    }
    ppuVar31 = (undefined **)&DAT_00000008;
    local_530[0] = (undefined ***********)0x14001199d;
    FUN_14000b770(local_68,8);
  }
LAB_1400116d3:
  bVar58 = 0;
  LOCK();
  bVar75 = DAT_1400291f8 != 0;
  if (bVar75) {
    bVar58 = DAT_1400291f8;
    bVar23 = DAT_1400291f8;
  }
  DAT_1400291f8 = bVar23;
  UNLOCK();
  param_2 = (undefined *********)ppuVar31;
  ppppppppppppuVar30 = local_e8;
  pppppppppppuVar61 = local_f8;
  _Size = (uint *)local_f0;
  if ((bVar75) && (unaff_RDI = (char *)CONCAT71((int7)((ulonglong)unaff_RDI >> 8),3), bVar58 < 4)) {
    unaff_RDI = (char *)(ulonglong)(0x2010003 >> ((bVar58 & 3) << 3));
  }
LAB_140011278:
  local_98 = (undefined ***********)local_100;
  unaff_RSI = (undefined ************)ppppppppppppuVar30[3];
  local_530[0] = (undefined ***********)0x140011293;
  uVar14 = (*(code *)unaff_RSI)(local_78);
  pppppppppppuVar29 =
       (undefined ***********)
       ((ulonglong)param_2 ^ 0x63eb502cd6cb5d6d | uVar14 ^ 0xb98b1b7157a64178);
  if (pppppppppppuVar29 != (undefined ***********)0x0) goto LAB_140011406;
  local_530[0] = (undefined ***********)0x8;
  puVar15 = local_78;
LAB_1400112c3:
  local_e0 = (undefined ************)*puVar15;
  local_d8 = *(undefined *************)((longlong)local_78 + (longlong)local_530[0]);
  do {
    local_60._0_4_ = 0;
    local_60._4_1_ = 0;
    LOCK();
    bVar75 = DAT_1400291f9 == '\0';
    if (bVar75) {
      DAT_1400291f9 = '\x01';
    }
    UNLOCK();
    if (!bVar75) {
      local_530[0] = (undefined ***********)0x140011cbd;
      FUN_14001d7a0(&DAT_1400291f9);
    }
    if ((DAT_140029220 & 0x7fffffffffffffff) == 0) {
      local_58 = (undefined ************)((ulonglong)local_58 & 0xffffffff00000000);
    }
    else {
      local_530[0] = (undefined ***********)0x140011cc7;
      uVar18 = FUN_14001d860();
      local_58 = (undefined ************)(CONCAT44(local_58._4_4_,(int)uVar18) ^ 1);
    }
    local_500 = (undefined **)&local_98;
    local_4f8 = (undefined ***********)&local_e0;
    local_4f0 = (undefined ***********)&local_60;
    local_4e8 = FUN_1400227a8;
    if ((DAT_140029240 == 0) ||
       (*(longlong *)
         (*(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x58) + (ulonglong)_tls_index * 8) + 8) !=
        DAT_140029240)) {
      ppppppppppppuVar30 = (undefined ************)0x0;
      local_530[0] = (undefined ***********)0x140011453;
      pppppppppppuVar29 = (undefined ***********)FUN_1400123c0(&local_500,(char *)0x0,puVar65);
      uVar78 = extraout_XMM0_Dc_00;
      uVar79 = extraout_XMM0_Dd_00;
    }
    else {
      ppppppppppppuVar30 = (undefined ************)&DAT_140021ab8;
      puVar65 = (uint *)&DAT_00000004;
      local_530[0] = (undefined ***********)0x14001138b;
      pppppppppppuVar29 = (undefined ***********)FUN_1400123c0(&local_500,"main",4);
      uVar78 = extraout_XMM0_Dc;
      uVar79 = extraout_XMM0_Dd;
    }
    cVar1 = DAT_140029070;
    hHeap_00 = &switchD_140011465::switchdataD_1400243e0;
    uVar14 = (ulonglong)
             (int)(&switchD_140011465::switchdataD_1400243e0)[(ulonglong)unaff_RDI & 0xff];
    bVar75 = 0xfffffffebffdbc1f < uVar14;
    hHeap = (undefined ***********)((longlong)&switchD_140011465::switchdataD_1400243e0 + uVar14);
    bVar76 = hHeap == (undefined ***********)0x0;
    cVar8 = (char)hHeap;
    uVar28 = (uint)hHeap;
    uVar63 = (undefined7)((ulonglong)hHeap >> 8);
    uVar27 = SUB82(ppppppppppppuVar30,0);
    uVar36 = (undefined6)((ulonglong)ppppppppppppuVar30 >> 0x10);
    iVar10 = (int)(local_530 + 1);
    iVar12 = (int)unaff_RSI;
    ppppppppppppuVar41 = local_530 + 1;
    ppppppppppppuVar32 = local_530 + 1;
    ppppppppppppuVar73 = local_530 + 1;
    ppppppppppppuVar3 = local_530 + 1;
    ppppppppppppuVar39 = local_530 + 1;
    ppppppppppppuVar4 = local_530 + 1;
    ppppppppppppuVar60 = unaff_RSI;
    puVar71 = (uint *)pppppppppppuVar61;
    ppppppppppppuVar5 = ppppppppppppuStack_3e8;
    ppppppppppppuVar74 = (undefined ************)_Size;
    switch((ulonglong)unaff_RDI & 0xff) {
    case 0:
      local_530[0] = (undefined ***********)0x140011475;
      lVar16 = FUN_140012a40(&local_60,0);
      local_530[0] = (undefined ***********)0x14001147d;
      FUN_140012280(lVar16);
      break;
    case 1:
      local_530[0] = (undefined ***********)0x1400115f7;
      lVar16 = FUN_140012a40(&local_60,1);
      local_530[0] = (undefined ***********)0x1400115ff;
      FUN_140012280(lVar16);
      break;
    case 2:
      LOCK();
      DAT_140029070 = '\0';
      UNLOCK();
      if (cVar1 != '\0') {
        local_500 = &PTR_s_note__run_with__RUST_BACKTRACE_1_140022848;
        local_4f8 = (undefined ***********)0x1;
        local_4f0 = (undefined ***********)&DAT_00000008;
        local_4e8 = (code *)0x0;
        uStack_4e0 = (undefined ************)0x0;
        local_530[0] = (undefined ***********)0x140011746;
        lVar16 = FUN_1400120f0(&local_60,&local_500);
        local_530[0] = (undefined ***********)0x14001174e;
        FUN_140012280(lVar16);
      }
      break;
    case 3:
      break;
    case 4:
    case 7:
      UNRECOVERED_JUMPTABLE =
           (undefined ************)((longlong)UNRECOVERED_JUMPTABLE + (longlong)param_4);
    case 5:
                    /* WARNING: Could not recover jumptable at 0x0001400154d3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 = (undefined *********)(*(code *)UNRECOVERED_JUMPTABLE)();
      return pppppppppuVar21;
    case 6:
      if (ppppppppppppuVar30 == (undefined ************)0x0) {
        puVar65 = (uint *)0x0;
      }
    case 8:
      hHeap_00 = (uint *)((longlong)puVar65 + 0x1400243e8);
LAB_140015510:
      bVar75 = unaff_RDI < hHeap_00;
      puVar65 = (uint *)((longlong)unaff_RDI - (longlong)hHeap_00);
switchD_140011465_caseD_a:
      if (bVar75) {
        local_530[0] = (undefined ***********)0x140015f72;
        FUN_14001d160(hHeap_00,unaff_RDI,&PTR_s_library_std_src_path_rs_140022290);
        goto LAB_140016003;
      }
      if ((((undefined ************)puVar65 != (undefined ************)0x0) &&
          ((*(code *)((longlong)hHeap_00 + (longlong)pppppppppppuStack_350) == (code)0x2f ||
           (*(code *)((longlong)hHeap_00 + (longlong)pppppppppppuStack_350) == (code)0x5c)))) ||
         (ppppppppppppuVar38 = local_530 + 1, 1 < (byte)(cVar8 - 5U))) {
        local_530[0] = (undefined ***********)0x140015559;
        FUN_140016220((undefined1 *)&uStack_398,(byte *)pppppppppppuStack_350,
                      (undefined **)unaff_RDI);
        goto code_r0x000140015559;
      }
      goto LAB_140015d11;
    case 9:
      if (ppppppppppppuVar30 == (undefined ************)0x0) {
        puVar65 = (uint *)0x0;
      }
      hHeap_00 = (uint *)((longlong)puVar65 + 0x1400243e2);
      goto LAB_140015510;
    case 10:
      goto switchD_140011465_caseD_a;
    case 0xb:
    case 0xe:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      goto code_r0x000140015559;
    case 0xc:
      *(uint *)hHeap = *(int *)hHeap + uVar28;
      pcVar34 = (char *)((longlong)&UINT_140024368 + uVar14 + 3);
      *pcVar34 = *pcVar34 + -0x20;
      *(uint *)hHeap = *(int *)hHeap + uVar28;
      pcVar34 = (char *)((longlong)&UINT_140024368 + uVar14 + 3);
      *pcVar34 = *pcVar34 + -0x20;
      pcVar34 = (char *)((ulonglong)ppppppppppppuVar37 & 0xffffffff);
      ppppppppppppuVar37 = (undefined ************)((ulonglong)hHeap & 0xffffffff);
      switchD_140011465::switchdataD_1400243e0 =
           CONCAT31(switchD_140011465::switchdataD_1400243e0._1_3_,
                    (byte)switchD_140011465::switchdataD_1400243e0 ^ (byte)pcVar34);
      *pcVar34 = *pcVar34 + (byte)pcVar34;
code_r0x000140015559:
      hHeap_00 = (uint *)ppppppppppppuVar37[0x24];
      puVar65 = (uint *)(ulonglong)(byte)*(code *)(ppppppppppppuVar37 + 0x22);
      param_4 = &UINT_14002440c;
code_r0x000140015579:
      puVar65 = (uint *)(longlong)*(int *)((longlong)param_4 + (longlong)puVar65 * 4);
code_r0x00014001557d:
                    /* WARNING: Could not recover jumptable at 0x000140015580. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 =
           (undefined *********)(*(code *)((longlong)puVar65 + (longlong)param_4))(hHeap_00);
      return pppppppppuVar21;
    case 0xd:
      out(uVar27,cVar8);
      *(char *)hHeap = *(char *)hHeap + cVar8;
      goto code_r0x000140015579;
    case 0xf:
      *(char *)((longlong)unaff_RDI + 99) = *(char *)((longlong)unaff_RDI + 99) + -0x20;
      goto code_r0x00014001557d;
    case 0x10:
      piVar19 = (int *)((longlong)&UINT_140024364 + uVar14 + 1);
      *piVar19 = *piVar19 + 0x400243e0;
      *(undefined1 *)((longlong)unaff_RDI + 0x140024424) =
           *(undefined1 *)((longlong)unaff_RDI + 0x140024424);
      return (undefined *********)hHeap;
    case 0x11:
      goto switchD_140011465_caseD_11;
    case 0x12:
    case 0x15:
      goto switchD_140011465_caseD_12;
    case 0x13:
      ppppppppppppuVar37 = (undefined ************)((ulonglong)hHeap & 0xffffffff);
      UNRECOVERED_JUMPTABLE_00 = (undefined ************)auStackY_520;
      *(int *)local_530[1] = *(int *)local_530[1] + (int)local_530[1];
      UINT_140024368._1_1_ = UINT_140024368._1_1_ + -0x20;
      bVar75 = false;
      hHeap = local_530[1];
switchD_140011465_caseD_12:
      switchD_140011465::switchdataD_1400243e0 =
           CONCAT31(switchD_140011465::switchdataD_1400243e0._1_3_,
                    (byte)switchD_140011465::switchdataD_1400243e0 + (char)hHeap + bVar75);
      *(char *)hHeap = *(char *)hHeap + (char)hHeap;
      pppppppppppuVar22 = ppppppppppppuVar37[0x2b];
      UNRECOVERED_JUMPTABLE_00[0xffffffffffffffff] = (undefined ***********)0x1400155f7;
      FUN_140016220((undefined1 *)&switchD_140011465::switchdataD_1400243e0,
                    (byte *)pppppppppppuVar22,(undefined **)unaff_RDI);
      hHeap_00 = (uint *)ppppppppppppuVar37[0x24];
      uVar14 = (ulonglong)(byte)*(code *)(ppppppppppppuVar37 + 0x22);
code_r0x000140015611:
      puVar65 = &UINT_140024428;
      param_4 = (uint *)(longlong)(int)(&UINT_140024428)[uVar14];
code_r0x00014001561c:
                    /* WARNING: Could not recover jumptable at 0x000140015629. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 =
           (undefined *********)
           (*(code *)((longlong)param_4 + (longlong)puVar65))
                     (hHeap_00,unaff_RDI,ppppppppppppuVar37[0x2b],
                      (code *)((longlong)param_4 + (longlong)puVar65));
      return pppppppppuVar21;
    case 0x14:
      pcVar34 = (char *)((longlong)&UINT_140024368 + uVar14 + 3);
      *pcVar34 = *pcVar34 + -0x20;
      *(uint *)hHeap = *(int *)hHeap + uVar28;
    case 0x16:
      pcVar34 = (char *)((longlong)&UINT_140024368 + uVar14 + 3);
      *pcVar34 = *pcVar34 + -0x20;
      *(uint *)hHeap = *(int *)hHeap + uVar28;
      cVar8 = UINT_1400243ec._3_1_ + cVar8;
      UINT_1400243ec._1_3_ = CONCAT12(cVar8,UINT_1400243ec._1_2_);
      uVar14 = CONCAT62(uVar36,CONCAT11(0xd5,(char)ppppppppppppuVar30));
      goto code_r0x000140015611;
    case 0x17:
      hHeap_00 = (uint *)(ulonglong)*(uint *)((longlong)hHeap + (longlong)ppppppppppppuVar30 * 4);
      goto code_r0x00014001561c;
    case 0x18:
      ppppppppppppuVar38 = local_530;
      piVar19 = (int *)((longlong)&UINT_140024364 + uVar14 + 1);
      *piVar19 = *piVar19 + 0x400243e0;
      pbVar25 = (byte *)((longlong)&UINT_1400243ec + uVar14 + 3);
      *pbVar25 = *pbVar25 >> 4 | *pbVar25 << 4;
      pbVar25 = (byte *)((longlong)&switchD_140011465::switchdataD_1400243e0 + uVar14 + 1);
      *pbVar25 = *pbVar25 >> 1 | *pbVar25 << 7;
      puVar65 = (uint *)((longlong)&UINT_140024360 + uVar14 + 3);
      *puVar65 = *puVar65 >> 1 | (uint)((*puVar65 & 1) != 0) << 0x1f;
      *(uint *)hHeap = *(uint *)hHeap >> 0xb | *(int *)hHeap << 0x15;
      bVar23 = UINT_1400243e4._2_1_ & (byte)((ulonglong)unaff_RBX >> 8);
      UINT_1400243e4._1_2_ = CONCAT11(bVar23,UINT_1400243e4._1_1_);
      local_530[0] = hHeap;
      if ((undefined ************)((longlong)&UINT_1400243dc + 3U) < unaff_RDI) {
        uStack_3f8 = (undefined7)(CONCAT17(uStack_371,CONCAT61(uStack_377,uStack_378)) >> 8);
        pppppppppppuStack_418 =
             (undefined ***********)
             CONCAT44(CONCAT13((char)uStack_390,uStack_398._5_3_),
                      CONCAT13(uStack_398._4_1_,CONCAT21(uStack_398._2_2_,uStack_398._1_1_)));
        uVar78 = CONCAT13((undefined1)uStack_38c,uStack_390._1_3_);
        uVar79 = CONCAT13(bStack_388,uStack_38c._1_3_);
        goto code_r0x0001400156ac;
      }
      ppppppppppppuStackY_538 = (undefined ************)0x140015fa8;
      FUN_14001d160(&switchD_140011465::switchdataD_1400243e0,unaff_RDI,
                    &PTR_s_library_std_src_path_rs_140022290);
      goto LAB_140016003;
    case 0x19:
    case 0x1c:
      goto switchD_140011465_caseD_19;
    case 0x1a:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      *(char *)((longlong)unaff_RDI + 4) = *(char *)((longlong)unaff_RDI + 4) + -0x20;
switchD_140011465_caseD_19:
      *(uint *)hHeap = *(int *)hHeap + uVar28;
      pcVar34 = (char *)((longlong)&UINT_140024368 + uVar14 + 1);
      *pcVar34 = *pcVar34 + -0x20;
      uStack_398._1_1_ = uStack_398._1_1_ + cVar8;
      pppppppppppuStack_418 = pppppppppppuVar29;
code_r0x0001400156ac:
      uStack_410 = (undefined ***********)CONCAT44(uVar79,uVar78);
code_r0x0001400156c1:
      pbVar25 = (byte *)&uStack_398;
code_r0x0001400156c8:
      ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x1400156d3;
      FUN_140016220(pbVar25,(byte *)pppppppppppuVar61,(undefined **)unaff_RBX);
      ppppppppppppuVar30 = (undefined ************)(ulonglong)(byte)uStack_398;
code_r0x0001400156da:
      hHeap_00 = (uint *)CONCAT71((undefined7)uStack_387,bStack_388);
      puVar65 = &UINT_140024444;
code_r0x0001400156ef:
      UNRECOVERED_JUMPTABLE_01 =
           (code *)((longlong)(int)*(uint *)((longlong)puVar65 + (longlong)ppppppppppppuVar30 * 4) +
                   (longlong)puVar65);
                    /* WARNING: Could not recover jumptable at 0x0001400156fc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 =
           (undefined *********)
           (*UNRECOVERED_JUMPTABLE_01)
                     (hHeap_00,unaff_RBX,pppppppppppuVar61,UNRECOVERED_JUMPTABLE_01);
      return pppppppppuVar21;
    case 0x1b:
      ppppppppppppuVar38 =
           (undefined ************)
           (ulonglong)
           ((&switchD_140011465::switchdataD_1400243e0)[(ulonglong)unaff_RDI & 0xff] + 0x4f0243e0);
      pppppppppppuStack_418 =
           (undefined ***********)
           CONCAT44(pppppppppppuStack_418._4_4_,(int)pppppppppppuStack_418 - uVar28);
      goto code_r0x0001400156c1;
    case 0x1d:
      pbVar25 = (byte *)(ulonglong)((int)ppppppppppppuVar37 + 0x110);
      ppppppppppppuVar38 = local_530 + 1;
      goto code_r0x0001400156c8;
    case 0x1e:
      uVar28 = uVar28 | *(uint *)hHeap;
      bVar23 = *unaff_RDI;
      *unaff_RDI = *unaff_RDI + -0x20;
      ppppppppppppuVar30 =
           (undefined ************)CONCAT62(uVar36,CONCAT11(0x95,(char)ppppppppppppuVar30));
      switchD_140011465::switchdataD_1400243e0 =
           CONCAT31(switchD_140011465::switchdataD_1400243e0._1_3_,
                    (byte)switchD_140011465::switchdataD_1400243e0 + (char)uVar28 + (0x1f < bVar23))
      ;
      *(char *)(ulonglong)uVar28 = *(char *)(ulonglong)uVar28 + (char)uVar28;
      goto code_r0x0001400156da;
    case 0x1f:
      local_530[0] = (undefined ***********)ppppppppppppuVar37;
      uVar28 = in(uVar27);
      *(char *)(ulonglong)uVar28 = *(char *)(ulonglong)uVar28 + (char)uVar28;
      goto code_r0x0001400156ef;
    case 0x20:
    case 0x23:
      cVar8 = cVar8 + -0x46;
      pcVar34 = (char *)CONCAT71(uVar63,cVar8);
      *pcVar34 = *pcVar34 + cVar8;
      *pcVar34 = *pcVar34 + cVar8;
      goto code_r0x0001400158e0;
    case 0x21:
    case 0x24:
      pcVar34 = (char *)(CONCAT71(uVar63,cVar8 + *(char *)((longlong)hHeap * 2)) + -0x75);
      *pcVar34 = *pcVar34 + -0x20;
      pcVar34 = (char *)((ulonglong)local_4f0 & 0xffffffff);
      goto code_r0x00014001590f;
    case 0x22:
    case 0x25:
      if (ppppppppppppuVar30 == (undefined ************)0x0) {
        bStack_3b6 = false;
      }
      else {
        bStack_3b6 = *(code *)puVar65 == (code)0x5c || *(code *)puVar65 == (code)0x2f;
      }
      bStack_3e0 = (byte)uStack_398;
      uStack_3df = (undefined4)
                   (CONCAT44(uStack_398._4_4_,
                             CONCAT22(uStack_398._2_2_,CONCAT11(uStack_398._1_1_,(byte)uStack_398)))
                   >> 8);
      uStack_3db = CONCAT13((char)uStack_390,uStack_398._5_3_);
      uStack_3d7 = (undefined4)(CONCAT44(uStack_38c,uStack_390) >> 8);
      uStack_3d3 = CONCAT13(bStack_388,uStack_38c._1_3_);
      uStack_3cf = (undefined7)uStack_387;
      uStack_3c8 = uStack_387._7_1_;
      uStack_3c7 = (undefined7)(CONCAT17(uStack_379,CONCAT61(uStack_37f,uStack_387._7_1_)) >> 8);
      uStack_3c0 = uStack_378;
      uStack_3bf = (undefined7)(CONCAT17(uStack_371,CONCAT61(uStack_377,uStack_378)) >> 8);
      uStack_3b8 = 0x200;
      puVar71 = (uint *)&uStack_387;
      uStack_3a0 = 0;
      pppppppppppuVar22 = pppppppppppuStack_350;
      _Size = (uint *)unaff_RDI;
      cVar8 = '\x02';
      pppppppppppuStack_3f0 = pppppppppppuVar61;
      ppppppppppppuStack_3e8 = unaff_RBX;
      goto LAB_140015834;
    case 0x26:
    case 0x29:
      goto switchD_140011465_caseD_26;
    case 0x27:
      piVar19 = (int *)((ulonglong)(local_530 + 1) & 0xffffffff);
      ppppppppppppuVar40 = (undefined ************)((ulonglong)hHeap & 0xffffffff);
      *piVar19 = *piVar19 << 8;
      goto LAB_140015c09;
    case 0x28:
      *(code *)(ppppppppppppuVar30 + 0x2800486c) = (code)0x0;
      bVar75 = *(code *)(ppppppppppppuVar30 + 0x2800486c) == (code)0x0;
      ppppppppppppuVar40 = local_530 + 1;
      goto code_r0x000140015bf2;
    case 0x2a:
      goto switchD_140011465_caseD_2a;
    case 0x2b:
      goto switchD_140011465_caseD_2b;
    case 0x2c:
      goto switchD_140011465_caseD_2c;
    case 0x2d:
    case 0x30:
      return (undefined *********)hHeap;
    case 0x2e:
      ppppppppppppuVar46 = local_530 + 1;
      unaff_RSI = (undefined ************)pppppppppppuVar22;
      goto LAB_140016820;
    case 0x2f:
    case 0x32:
      ppppppppppppuVar43 = local_530 + 1;
      ppppppppppppuStack_458 = unaff_RSI;
      goto code_r0x0001400168e5;
    case 0x31:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      ppppppppppppuVar45 = local_530 + 1;
      unaff_RSI = (undefined ************)pppppppppppuVar22;
      goto code_r0x000140016892;
    case 0x33:
      goto switchD_140011465_caseD_33;
    case 0x34:
    case 0x37:
      goto switchD_140011465_caseD_34;
    case 0x35:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      pcVar34 = (char *)((longlong)&UINT_140024368 + uVar14 + 3);
      *pcVar34 = *pcVar34 + -0x20;
      goto code_r0x000140016948;
    case 0x36:
      goto switchD_140011465_caseD_36;
    case 0x38:
      goto code_r0x00014001694d;
    case 0x39:
code_r0x000140016948:
      if (hHeap != (undefined ***********)0x0) {
        *(undefined1 *)((longlong)unaff_RDI + 0x38) = 1;
                    /* WARNING: Could not recover jumptable at 0x0001400169b0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        pppppppppuVar21 =
             (undefined *********)
             (*(code *)((longlong)&UINT_1400244b0 +
                       (longlong)(int)(&UINT_1400244b0)[(longlong)local_4b8]))();
        return pppppppppuVar21;
      }
code_r0x00014001694d:
      *(undefined1 *)((longlong)unaff_RDI + 0x38) = 1;
      unaff_RBX = (undefined ************)0x1;
      unaff_RSI = (undefined ************)pppppppppppuVar22;
      in_R11 = (undefined ***********)param_4;
switchD_140011465_caseD_3b:
      goto LAB_140016760;
    case 0x3a:
    case 0x3d:
      out(0x3c,cVar8);
      ppppppppppppuVar42 = local_530 + 1;
      if (!bVar76) goto LAB_140016760;
LAB_14001697c:
      if (ppppppppppppuVar30 != (undefined ************)0x0) {
        *(undefined ************)unaff_RDI =
             (undefined ***********)((longlong)pppppppppppuVar22 + 1);
        *(undefined ************)((longlong)unaff_RDI + 8) =
             (undefined ***********)((longlong)ppppppppppppuVar30 + -1);
        *(code *)hHeap_00 = (code)0x7;
        return (undefined *********)hHeap;
      }
      goto LAB_140016ae3;
    case 0x3b:
      goto switchD_140011465_caseD_3b;
    case 0x3c:
      unaff_RBX = (undefined ************)0x400243e0;
      ppppppppppppuVar44 = local_530 + 1;
      goto LAB_14001695e;
    case 0x3e:
      unaff_RBX = (undefined ************)0x400243e0;
      ppppppppppppuVar44 = local_530 + 1;
      param_4 = (uint *)in_R11;
      goto code_r0x000140016971;
    case 0x3f:
      goto switchD_140011465_caseD_3f;
    case 0x40:
    case 0x43:
      goto code_r0x000140016bf8;
    case 0x41:
      goto switchD_140011465_caseD_41;
    case 0x42:
      pbVar25 = (byte *)(uVar14 + 0x14f4347da);
      *pbVar25 = *pbVar25 << 3 | *pbVar25 >> 5;
      pbVar25 = (byte *)((longlong)unaff_RDI + -0x73);
      *pbVar25 = *pbVar25 << 4 | *pbVar25 >> 4;
    case 0x45:
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    case 0x44:
      goto switchD_140011465_caseD_44;
    case 0x46:
      UINT_1400243e4._0_1_ = (undefined1)((ulonglong)pppppppppppuVar29 >> 0x18);
      switchD_140011465::switchdataD_1400243e0 = CONCAT31((int3)pppppppppppuVar29,(char)puVar65);
      ram0x0001400243e5 = (int)((ulonglong)pppppppppppuVar29 >> 0x20);
      ram0x0001400243e9 = uVar78;
      ram0x0001400243ed = uVar79;
      ram0x0001400243f1 = *(undefined8 *)((longlong)unaff_RDI + 0x21);
      ram0x0001400243f9 = *(undefined8 *)((longlong)unaff_RDI + 0x29);
      _UINT_140024408 = pppppppppppuVar22;
      _UINT_140024410 = (undefined ***********)param_4;
      return (undefined *********)hHeap;
    case 0x47:
      pbVar25 = (byte *)((longlong)&UINT_140024368 + uVar14 + 3);
      *pbVar25 = *pbVar25 >> 1 | *pbVar25 << 7;
      pbVar25 = (byte *)((longlong)&UINT_140024360 + uVar14 + 3);
      *pbVar25 = *pbVar25 | 0xe0;
      *(int *)((longlong)(unaff_RBX + 9) + (longlong)hHeap) =
           *(int *)((longlong)(unaff_RBX + 9) + (longlong)hHeap) + iVar12;
      pppppppppuVar21 =
           (undefined *********)
           FUN_140009150(&switchD_140011465::switchdataD_1400243e0,0x140021858,(longlong *)puVar65);
      return pppppppppuVar21;
    case 0x48:
      lVar16 = (longlong)puVar65 << 4;
      ppppppppppppuVar37 = ppppppppppppuVar30 + -2;
      do {
        ppppppppppppuVar20 = ppppppppppppuVar37;
        if (lVar16 == 0) {
          pppppppppuVar21 =
               (undefined *********)
               FUN_140017720(0xfffffff4,(undefined ***)0x1,(undefined ***)0x0,(undefined ***)param_4
                            );
          return pppppppppuVar21;
        }
        lVar16 = lVar16 + -0x10;
        ppppppppppppuVar37 = ppppppppppppuVar20 + 2;
      } while ((undefined ***)(ulonglong)*(uint *)(ppppppppppppuVar20 + 2) == (undefined ***)0x0);
      pppppppppuVar21 =
           (undefined *********)
           FUN_140017720(0xfffffff4,(undefined ***)ppppppppppppuVar20[3],
                         (undefined ***)(ulonglong)*(uint *)(ppppppppppppuVar20 + 2),
                         (undefined ***)param_4);
      return pppppppppuVar21;
    case 0x49:
      in(uVar27);
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    case 0x4a:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      *(char *)hHeap = *(char *)hHeap + cVar8;
      ppppppppppppuVar30[5][1] = (undefined **********)&PTR_s_failed_to_write_whole_buffer_140021c50
      ;
      return (undefined *********)&PTR_s_failed_to_write_whole_buffer_140021c50;
    case 0x4b:
      if ((longlong)uVar14 < -0x1400243e0) {
        return (undefined *********)hHeap;
      }
      local_530[0] = (undefined ***********)(local_530 + 1);
      ppppppppppppuStackY_538 = unaff_RSI;
      pppppppppppuStackY_540 = (undefined ***********)unaff_RDI;
      ppppppppppppuStackY_548 = unaff_RBX;
      ppppppppppppuVar50 = (undefined ************)local_570;
      ppppppppppppuVar37 = ppppppppppppuVar30 + 8;
      bVar75 = ppppppppppppuVar30[6] == (undefined ***********)0x0;
      goto code_r0x00014001737e;
    case 0x4c:
      goto code_r0x000140017499;
    case 0x4d:
      switchD_140011465::switchdataD_1400243e0 =
           CONCAT31(switchD_140011465::switchdataD_1400243e0._1_3_,
                    (byte)switchD_140011465::switchdataD_1400243e0 - cVar8);
      *(char *)hHeap = *(char *)hHeap + cVar8;
      goto LAB_1400174c0;
    case 0x4e:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      *(char *)hHeap = *(char *)hHeap + cVar8;
      local_568 = unaff_RBX;
      local_560 = (undefined ************)unaff_RDI;
      ppppppppppppuStackY_558 = unaff_RSI;
      pppppppppppuStackY_550 = pppppppppppuVar22;
      ppppppppppppuStackY_548 = (undefined ************)puVar70;
      pppppppppppuStackY_540 = pppppppppppuVar61;
      ppppppppppppuStackY_538 = (undefined ************)_Size;
      local_530[0] = (undefined ***********)ppppppppppppuVar37;
      local_518 = ppppppppppppuVar30;
      if (ppppppppppppuVar30[7][1] != (undefined **********)0x0) {
        uStackY_598 = 0x140017335;
        FUN_14000b770(ppppppppppppuVar30[6],(ulonglong)ppppppppppppuVar30[7][2]);
      }
      uStackY_598 = 0x14001733b;
      pvVar17 = GetProcessHeap();
      uStackY_598 = 0x14001734a;
      BVar13 = HeapFree(pvVar17,0,ppppppppppppuVar30[5]);
      return (undefined *********)CONCAT44(extraout_var_00,BVar13);
    case 0x4f:
      UNRECOVERED_JUMPTABLE_01 = (code *)((longlong)puVar65 + -0x39);
      *UNRECOVERED_JUMPTABLE_01 =
           (code)((byte)*UNRECOVERED_JUMPTABLE_01 >> 1 | (char)*UNRECOVERED_JUMPTABLE_01 << 7);
      *(char *)hHeap = *(char *)hHeap + cVar8;
      pcVar34 = (char *)((longlong)&UINT_1400243a4 + uVar14 + 3);
      *pcVar34 = *pcVar34 + -0x20;
      if (*pcVar34 == '\0') {
        *(char *)hHeap = *(char *)hHeap + cVar8;
        *unaff_RDI = *unaff_RDI + -0x21;
        ppppppppppppuVar54 = local_530;
        local_530[0] = (undefined ***********)unaff_RDI;
        *unaff_RDI = (byte)*unaff_RDI >> 1 | *unaff_RDI << 7;
      }
      ppppppppppppuVar54[0xffffffffffffffff] = (undefined ***********)0x14001dc60;
      pcVar34 = (char *)func_0x00017d1769a8();
      *pcVar34 = *pcVar34 + (char)pcVar34;
      ppppppppppppuVar54[0xffffffffffffffff] = (undefined ***********)0x14001dc6c;
      FUN_14001d130(&local_4d8,ppppppppppppuVar30);
      UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
      pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
      return pppppppppuVar21;
    case 0x50:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      *(char *)hHeap = *(char *)hHeap + cVar8;
      pcVar34 = (char *)((longlong)unaff_RBX + 0xff002ca);
      *pcVar34 = *pcVar34 + cVar8;
      bVar75 = *pcVar34 == '\0';
      pppppppppppuVar61 = (undefined ***********)((longlong)&UINT_140024310 + 1);
      ppppppppppppuStack_450 = unaff_RBX;
      ppppppppppppuVar55 = local_530 + 1;
      ppppppppppppuVar57 = ppppppppppppuVar37;
      ppppppppppppuStack_458 = unaff_RSI;
      goto code_r0x00014001dcc7;
    case 0x51:
      UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
      pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
      return pppppppppuVar21;
    case 0x52:
      uVar53 = (ulonglong)(iVar10 - 1);
      *(undefined *************)(uVar53 + 0x10) = ppppppppppppuVar30;
      *(undefined *************)(uVar53 - 8) = ppppppppppppuVar37;
      *(undefined8 *)(uVar53 - 0x30) = 0x14001dc2d;
      FUN_14001d654();
      UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
      pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
      return pppppppppuVar21;
    case 0x53:
      piVar19 = (int *)((longlong)&UINT_140024360 + uVar14 + 3);
      *piVar19 = *piVar19 + -1;
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    case 0x54:
      if (pppppppppppuStack_4c0[1] != (undefined **********)0x0) {
        local_530[0] = (undefined ***********)0x14001891c;
        FUN_14000b770(&switchD_140011465::switchdataD_1400243e0,(ulonglong)pppppppppppuStack_4c0[2])
        ;
      }
      local_530[0] = (undefined ***********)0x140018922;
      pvVar17 = GetProcessHeap();
      local_530[0] = (undefined ***********)0x140018931;
      BVar13 = HeapFree(pvVar17,0,uStack_4d0);
      return (undefined *********)CONCAT44(extraout_var_01,BVar13);
    case 0x55:
      local_4b8 = (undefined ***********)CONCAT44(local_4b8._4_4_,uVar28);
      ppppppppppppuVar51 = local_530 + 1;
      goto code_r0x0001400189d4;
    case 0x56:
      goto switchD_140011465_caseD_56;
    case 0x57:
      local_4c8 = (undefined ***********)(ulonglong)(uVar28 - 0x6d13);
      local_500 = &PTR_DAT_140023168;
      local_4f8 = (undefined ***********)0x2;
      uStack_4e0 = (undefined ************)0x0;
      local_4f0 = (undefined ***********)&uStack_4d0;
      local_4e8 = (code *)0x1;
      local_530[0] = (undefined ***********)0x140018e1f;
      pppppppppuVar21 = (undefined *********)FUN_1400120f0(&local_498,&local_500);
      if (((uint)pppppppppuVar21 & 3) != 1) {
        return pppppppppuVar21;
      }
      local_4b0 = (undefined7)((longlong)pppppppppuVar21 + -1);
      uStack_4a9 = (undefined1)((ulonglong)((longlong)pppppppppuVar21 + -1) >> 0x38);
      UNRECOVERED_JUMPTABLE_00 = *(undefined *************)((longlong)pppppppppuVar21 + -1);
      local_4a8._0_7_ = SUB87(UNRECOVERED_JUMPTABLE_00,0);
      local_4a8._7_1_ = (undefined1)((ulonglong)UNRECOVERED_JUMPTABLE_00 >> 0x38);
      local_4a0 = *(longlong **)((longlong)pppppppppuVar21 + 7);
      hHeap = (undefined ***********)*local_4a0;
      if (hHeap != (undefined ***********)0x0) goto switchD_14001596d_caseD_37;
      goto LAB_140018e5c;
    case 0x58:
      local_4d8 = (undefined ***********)CONCAT44(local_4d8._4_4_,iVar12);
      goto code_r0x000140018ff5;
    case 0x59:
      pvVar62 = (LPVOID)(ulonglong)*(uint *)((longlong)unaff_RDI + -8);
      goto LAB_140018e7a;
    case 0x5a:
      local_530[0] = (undefined ***********)0x140018f78;
      cVar8 = (*_DAT_0000001b)();
      if (cVar8 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x140018f97;
      cVar8 = (*(code *)unaff_RSI[1][3])(*unaff_RSI,"kind",4);
      if (cVar8 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x140018fb6;
      cVar8 = (*(code *)unaff_RSI[1][3])
                        (*unaff_RSI,
                         ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
                         ,2);
      if (cVar8 != '\0') goto LAB_1400192c3;
      ppppppppppppuStack_468 = (undefined ************)*unaff_RSI;
      ppppppppppppuVar37 = (undefined ************)(ulonglong)*(byte *)((longlong)unaff_RDI + 0x10);
      goto code_r0x000140018fc5;
    case 0x5b:
    case 0x5c:
    case 0x68:
    case 0x8e:
    case 0x9c:
      pcVar34 = (char *)0x4002007f;
      goto code_r0x0001400197bf;
    default:
      goto switchD_140011465_caseD_5d;
    case 0x5e:
      ppppppppppppuStack_468 =
           (undefined ************)(ulonglong)((int)ppppppppppppuVar30 + 0x400243e0);
      goto switchD_14001596d_caseD_b4;
    case 0x61:
    case 0x67:
      goto switchD_140011465_caseD_61;
    case 0x6a:
    case 0x6c:
      LOCK();
      UNLOCK();
      iRam00000001880243e0 = iVar10;
switchD_140011465_caseD_d1:
      hHeap_00 = (uint *)(undefined ************)0x40024974;
      ppppppppppppuStack_468 = ppppppppppppuVar30;
      goto switchD_14001596d_caseD_b4;
    case 0x80:
    case 0xc9:
      LOCK();
      *(int *)hHeap = iVar12;
      UNLOCK();
      *(uint *)hHeap = *(int *)hHeap + uVar28;
      pcVar34 = (char *)((longlong)&UINT_14002436c + uVar14 + 1);
      *pcVar34 = *pcVar34 + -0x20;
                    /* WARNING: Could not recover jumptable at 0x000140019923. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 =
           (undefined *********)
           (*(code *)((longlong)&switchD_140019923::switchdataD_14002454c +
                     (longlong)iRam00000006400b54cc))
                     ((code *)((longlong)&switchD_140019923::switchdataD_14002454c +
                              (longlong)iRam00000006400b54cc));
      return pppppppppuVar21;
    case 0xa9:
      goto switchD_140011465_caseD_a9;
    case 0xb0:
      local_4e8 = (code *)(ulonglong)((int)ppppppppppppuVar37 - 0x30);
      local_4c8 = (undefined ***********)&local_4f8;
      pppppppppppuStack_4c0 = (undefined ***********)&DAT_140020048;
      local_530[0] = (undefined ***********)0x140019813;
      local_4b8 = hHeap;
      uVar18 = FUN_140009fd0(local_4c8,0x140021f75,5);
      if ((char)uVar18 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x140019831;
      uVar18 = FUN_140009fd0(&local_4f8,0x140021495,2);
      if ((char)uVar18 == '\0') goto switchD_14001596d_caseD_3b;
      goto LAB_1400192c3;
    case 0xc6:
switchD_140011465_caseD_a9:
      switchD_140011465::switchdataD_1400243e0 = switchD_140011465::switchdataD_1400243e0 | uVar28;
switchD_140011465_caseD_61:
      *(char *)hHeap = *(char *)hHeap + cVar8;
      goto switchD_140019923_caseD_4;
    case 0xd1:
      goto switchD_140011465_caseD_d1;
    case 0xd2:
      cVar1 = *(char *)hHeap;
      *(char *)hHeap = *(char *)hHeap + cVar8;
      local_4f8 = (undefined ***********)hHeap_00;
      if (*(char *)hHeap != '\0' && SCARRY1(cVar1,cVar8) == *(char *)hHeap < '\0')
      goto LAB_1400199be;
      goto switchD_140019923_caseD_4;
    case 0xd4:
    case 0xfa:
      if (-0x1400243e1 < (longlong)uVar14) {
                    /* WARNING: Bad instruction - Truncating control flow here */
        halt_baddata();
      }
      pcVar34 = (char *)((longlong)&UINT_140024428 + uVar14 + (longlong)unaff_RBX);
      *pcVar34 = *pcVar34 + (char)((ulonglong)ppppppppppppuVar30 >> 8);
      pvVar62 = (LPVOID)((ulonglong)local_4f0 & 0xffffffff);
      local_530[0] = (undefined ***********)0x1400198d5;
      hHeap_00 = GetProcessHeap();
      local_530[0] = (undefined ***********)0x1400198e3;
      BVar13 = HeapFree(hHeap_00,0,pvVar62);
      hHeap = (undefined ***********)CONCAT44(extraout_var_04,BVar13);
switchD_140011465_caseD_5d:
      pbVar25 = (byte *)((longlong)hHeap_00 + -0x77);
      bVar23 = (byte)hHeap_00 & 7;
      *pbVar25 = *pbVar25 >> bVar23 | *pbVar25 << 8 - bVar23;
      LOCK();
      HeapFree_exref._0_4_ = (int)HeapFree_exref + 1;
      UNLOCK();
      return (undefined *********)hHeap;
    case 0xdd:
      if (!bVar76 && -0x1400243e1 < (longlong)uVar14) goto switchD_14001994d_default;
      goto switchD_14001596d_caseD_41;
    case 0xea:
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
    local_530[0] = (undefined ***********)0x140011623;
    FUN_14001a8e0(&DAT_1400291f9,(byte)local_58);
LAB_1400113dd:
    local_530[0] = (undefined ***********)0x1400113e2;
    FUN_140012290();
    *(undefined1 *)(local_c0 + 1) = 0;
    if (local_49 == '\0') {
      local_e0 = (undefined ************)((ulonglong)local_e0 & 0xffffff0000000000);
      local_500 = &PTR_s_thread_caused_non_unwinding_pani_140022a78;
      local_4f8 = (undefined ***********)0x1;
      local_4f0 = (undefined ***********)0x8;
      local_4e8 = (code *)0x0;
      uStack_4e0 = (undefined ************)0x0;
      local_530[0] = (undefined ***********)0x140011e10;
      lVar16 = FUN_1400120f0(&local_e0,&local_500);
      local_530[0] = (undefined ***********)0x140011e18;
      FUN_140012280(lVar16);
      local_530[0] = (undefined ***********)0x7;
      UNRECOVERED_JUMPTABLE_01 = (code *)swi(0x29);
      (*UNRECOVERED_JUMPTABLE_01)(7);
                    /* WARNING: Does not return */
      UNRECOVERED_JUMPTABLE_01 = (code *)invalidInstructionException();
      (*UNRECOVERED_JUMPTABLE_01)();
    }
    pppppppppppuVar29 = *(undefined ************)((longlong)_Size + 0x20);
    local_530[0] = (undefined ***********)0x140011406;
    FUN_1400122c0(pppppppppppuVar61,(undefined *)pppppppppppuVar29);
LAB_140011406:
    local_530[0] = (undefined ***********)0x14001140f;
    lVar16 = (*(code *)unaff_RSI)(local_78);
    if (pppppppppppuVar29 == (undefined ***********)0xb6e02746a204cedd &&
        lVar16 == 0x6723d68c895b2603) goto code_r0x000140011432;
    local_e0 = (undefined ************)0x140022988;
    local_530[0] = (undefined ***********)0xc;
    local_d8 = (undefined ************)local_530[0];
  } while( true );
code_r0x0001400158e0:
  in_R11 = (undefined ***********)(pcVar34 + -5);
  if (3 < (byte)((char)pcVar34 - 6U)) {
    in_R11 = (undefined ***********)0x0;
  }
  UNRECOVERED_JUMPTABLE_00 = (undefined ************)(((ulonglong)param_4 & 0xff) - 5);
  if ((byte)param_4 < 6) {
    UNRECOVERED_JUMPTABLE_00 = (undefined ************)0x0;
  }
  ppppppppppppuVar38 = local_530 + 1;
  puVar71 = (uint *)pppppppppppuVar61;
  ppppppppppppuVar74 = (undefined ************)_Size;
  if (in_R11 != (undefined ***********)UNRECOVERED_JUMPTABLE_00) goto LAB_140015d11;
code_r0x00014001590f:
  ppppppppppppuVar54 = ppppppppppppuStack_450;
  ppppppppppppuVar45 = ppppppppppppuStack_458;
  _Size = (uint *)uStack_4e0;
  pppppppppppuVar22 = (undefined ***********)local_4e8;
  pppppppppppuVar61 = local_4f8;
  if (in_R11 == (undefined ***********)&DAT_00000004) {
switchD_14001596d_caseD_0:
    ppppppppppppuVar38 = local_530 + 1;
    if (local_4f0 == (undefined ***********)ppppppppppppuStack_460) {
      local_530[0] = (undefined ***********)0x14001597e;
      iVar12 = memcmp(local_4f8,ppppppppppppuStack_468,(size_t)local_4f0);
      ppppppppppppuVar38 = local_530 + 1;
      if (iVar12 == 0) goto LAB_1400157e0;
    }
    goto LAB_140015d11;
  }
  if ((in_R11 != (undefined ***********)0x0) || (5 < (byte)param_4)) goto LAB_1400157e0;
  ppppppppppppuVar38 = local_530 + 1;
  if ((byte)pcVar34 != (byte)param_4) goto LAB_140015d11;
  param_4 = (uint *)(ulonglong)(byte)local_500._1_1_;
  in_R11 = (undefined ***********)(ulonglong)(byte)uStack_470._1_1_;
  puVar70 = &switchD_14001596d::switchdataD_140024460;
  uVar28 = (&switchD_14001596d::switchdataD_140024460)[(ulonglong)pcVar34 & 0xff];
  uVar14 = (ulonglong)(int)uVar28;
  bVar75 = 0xfffffffebffdbb9f < uVar14;
  hHeap = (undefined ***********)((longlong)&switchD_14001596d::switchdataD_140024460 + uVar14);
  bVar76 = hHeap == (undefined ***********)0x0;
  cVar8 = (char)hHeap;
  iVar12 = (int)hHeap;
  bVar23 = (byte)local_4f8;
  uVar64 = (uint)local_4f8;
  hHeap_00 = (uint *)local_4f8;
  UNRECOVERED_JUMPTABLE_00 = (undefined ************)local_4f8;
  unaff_RBX = ppppppppppppuStack_450;
  ppppppppppppuVar38 = local_530 + 1;
  ppppppppppppuVar42 = local_530 + 1;
  unaff_RSI = ppppppppppppuStack_458;
  puVar65 = (uint *)local_4f0;
  UNRECOVERED_JUMPTABLE = ppppppppppppuStack_460;
  ppppppppppppuVar74 = uStack_4e0;
  ppppppppppppuVar30 = ppppppppppppuStack_468;
  switch((ulonglong)pcVar34 & 0xff) {
  case 0:
  case 3:
    goto switchD_14001596d_caseD_0;
  case 1:
  case 4:
    ppppppppppppuVar38 = local_530 + 1;
    if (local_4f0 != (undefined ***********)ppppppppppppuStack_460) goto LAB_140015d11;
    local_530[0] = (undefined ***********)0x140015999;
    iVar12 = memcmp(local_4f8,ppppppppppppuStack_468,(size_t)local_4f0);
    ppppppppppppuVar38 = local_530 + 1;
    if ((iVar12 != 0) ||
       (ppppppppppppuVar38 = local_530 + 1, (undefined ************)_Size != ppppppppppppuVar54))
    goto LAB_140015d11;
    local_530[0] = (undefined ***********)0x1400159b8;
    iVar12 = memcmp(pppppppppppuVar22,ppppppppppppuVar45,(size_t)_Size);
    ppppppppppppuVar38 = local_530 + 1;
    if (iVar12 != 0) goto LAB_140015d11;
    break;
  case 2:
  case 5:
    ppppppppppppuVar38 = local_530 + 1;
    if (local_500._1_1_ != uStack_470._1_1_) goto LAB_140015d11;
    break;
  case 6:
  case 9:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 7:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    goto LAB_140015c67;
  case 8:
    if (SCARRY8(uVar14,0x140024460)) goto LAB_140015cba;
LAB_140015c67:
    UNRECOVERED_JUMPTABLE_00 =
         (undefined ************)
         ((longlong)&UINT_140024478 + (longlong)(int)(&UINT_140024478)[uStack_438]);
switchD_14001596d_caseD_b:
                    /* WARNING: Could not recover jumptable at 0x000140015c79. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    pppppppppuVar21 =
         (undefined *********)(*(code *)UNRECOVERED_JUMPTABLE_00)(UNRECOVERED_JUMPTABLE_00);
    return pppppppppuVar21;
  case 10:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    *(undefined2 *)((longlong)&UINT_1400243e8 + uVar14 + 3) = in_CS;
    if (*(int *)((ulonglong)(uVar28 + 0x2b024460) + 2) + 0x17 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0xb:
    goto switchD_14001596d_caseD_b;
  case 0xc:
    ppppppppppppuVar41 = (undefined ************)local_530[1];
    goto switchD_140011465_caseD_2b;
  case 0xd:
  case 0x10:
    goto switchD_14001596d_caseD_d;
  case 0xe:
    out(0x83,cVar8);
switchD_140011465_caseD_33:
    ppppppppppppuVar45 = (undefined ************)local_530[1];
    unaff_RSI = (undefined ************)pppppppppppuVar22;
    goto code_r0x000140016892;
  case 0xf:
  case 0x12:
switchD_140011465_caseD_3f:
    *(int *)unaff_RDI = *(int *)unaff_RDI + (int)hHeap_00;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x11:
    bVar76 = (char)ppppppppppppuStack_468 == '\0' && cVar8 == '\0';
    ppppppppppppuVar42 = local_530 + 1;
switchD_14001596d_caseD_d:
    hHeap = (undefined ***********)(CONCAT71((int7)((ulonglong)hHeap >> 8),bVar76) ^ 9);
    ppppppppppppuVar43 = ppppppppppppuVar42;
    UNRECOVERED_JUMPTABLE = ppppppppppppuStack_460;
switchD_14001596d_caseD_13:
    ppppppppppppuVar60 =
         (undefined ************)
         ((longlong)ppppppppppppuStack_458 + (longlong)UNRECOVERED_JUMPTABLE);
    ppppppppppppuVar30 = (undefined ************)((longlong)param_4 - (longlong)ppppppppppppuVar60);
    ppppppppppppuVar47 = ppppppppppppuVar43;
    if (ppppppppppppuVar60 <= param_4) {
      unaff_RSI = (undefined ************)
                  ((longlong)ppppppppppppuVar60 + (longlong)pppppppppppuVar22);
      *(undefined *************)unaff_RDI = unaff_RSI;
      *(undefined *************)((longlong)unaff_RDI + 8) = ppppppppppppuVar30;
      unaff_RBX = (undefined ************)0x2;
      bVar76 = (char)hHeap == '\n';
      ppppppppppppuVar73 = ppppppppppppuVar43;
      in_R11 = (undefined ***********)ppppppppppppuVar30;
switchD_140011465_caseD_36:
      ppppppppppppuVar42 = ppppppppppppuVar73;
      if (bVar76) {
LAB_140016760:
        param_4 = (uint *)in_R11;
        if ((byte)unaff_RBX <= (byte)_Size) {
          if ((byte)unaff_RBX == 0) {
                    /* WARNING: Could not recover jumptable at 0x0001400168c8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            pppppppppuVar21 =
                 (undefined *********)
                 (*(code *)((longlong)&UINT_140024494 +
                           (longlong)(int)(&UINT_140024494)[(longlong)local_4b8]))();
            return pppppppppuVar21;
          }
          hHeap = (undefined ***********)((ulonglong)unaff_RBX & 0xff);
          ppppppppppppuVar46 = ppppppppppppuVar42;
          if ((int)hHeap == 1) {
LAB_140016820:
            *(undefined1 *)((longlong)unaff_RDI + 0x38) = 2;
            ppppppppppppuStack_468 = ppppppppppppuVar30;
            pppppppppppuVar22 = (undefined ***********)unaff_RSI;
            if (((ulonglong)puVar70 & 1) == 0) goto code_r0x00014001682e;
            goto switchD_14001596d_caseD_15;
          }
          if ((undefined ************)param_4 != (undefined ************)0x0) {
            UNRECOVERED_JUMPTABLE = (undefined ************)0x0;
            if ((byte)puVar65 < 3) {
              do {
                if (*(code *)((longlong)unaff_RSI + (longlong)UNRECOVERED_JUMPTABLE) == (code)0x5c)
                goto LAB_1400168d1;
                UNRECOVERED_JUMPTABLE =
                     (undefined ************)((longlong)UNRECOVERED_JUMPTABLE + 1);
              } while ((undefined ************)param_4 != UNRECOVERED_JUMPTABLE);
            }
            else {
              do {
                cVar26 = *(code *)((longlong)unaff_RSI + (longlong)UNRECOVERED_JUMPTABLE);
                hHeap = (undefined ***********)(ulonglong)(byte)cVar26;
                if ((cVar26 == (code)0x2f) || (cVar26 == (code)0x5c)) goto LAB_1400168d1;
                UNRECOVERED_JUMPTABLE =
                     (undefined ************)((longlong)UNRECOVERED_JUMPTABLE + 1);
              } while ((undefined ************)param_4 != UNRECOVERED_JUMPTABLE);
            }
            ppppppppppppuVar60 = (undefined ************)0x0;
            UNRECOVERED_JUMPTABLE = (undefined ************)param_4;
            goto joined_r0x0001400168d9;
          }
          goto LAB_1400169b8;
        }
        goto LAB_14001670a;
      }
      goto LAB_1400169fa;
    }
    goto LAB_140016aa0;
  case 0x13:
    goto switchD_14001596d_caseD_13;
  case 0x14:
  case 0x17:
    out(0x49,cVar8);
    bVar75 = uVar64 == 1;
    goto code_r0x000140016968;
  case 0x15:
    goto switchD_14001596d_caseD_15;
  case 0x16:
LAB_1400169b8:
    *(undefined1 *)((longlong)unaff_RDI + 0x38) = 3;
LAB_14001670a:
    *(code *)hHeap_00 = (code)0xa;
    return (undefined *********)hHeap;
  case 0x18:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x19:
    *(int *)hHeap = *(int *)hHeap + iVar12;
    pcVar34 = (char *)((longlong)&UINT_14002445c + uVar14 + 3);
    *pcVar34 = *pcVar34 + bVar23;
    return (undefined *********)hHeap;
  case 0x1a:
  case 0x1d:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x1b:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x1c:
    goto switchD_14001596d_caseD_1c;
  case 0x1e:
    ppppppppppppuVar60 =
         (undefined ************)(ulonglong)(uint)((int)ppppppppppppuStack_458 + iVar10);
    goto code_r0x0001400169ee;
  case 0x1f:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x20:
  case 0x23:
    goto switchD_14001596d_caseD_20;
  case 0x21:
    bVar23 = (cVar8 - (char)*(code *)(local_4f8 + -0x10)) - bVar75;
    if (bVar23 == 0) {
      hHeap = (undefined ***********)(ulonglong)(byte)*(code *)ppppppppppppuStack_458;
      ppppppppppppuStack_460 =
           (undefined ************)(ulonglong)(*(code *)ppppppppppppuStack_458 == (code)0x5c);
      goto code_r0x000140016cd3;
    }
    bVar23 = bVar23 & (char)ppppppppppppuStack_460 == '.';
    goto joined_r0x000140016cde;
  case 0x22:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x24:
    *(code *)((longlong)local_4f0 + -0x7d) =
         (code)(((char)*(code *)((longlong)local_4f0 + -0x7d) - bVar23) - bVar75);
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x25:
    ppppppppppppuStack_468 =
         (undefined ************)CONCAT71((int7)((ulonglong)ppppppppppppuStack_468 >> 8),bVar76);
code_r0x000140016cd3:
    bVar23 = (char)hHeap == '/' | (byte)ppppppppppppuStack_460;
joined_r0x000140016cde:
    if (local_500._1_1_ == (code)0x0) {
                    /* WARNING: Could not recover jumptable at 0x000140016cf7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 =
           (undefined *********)
           (*(code *)((longlong)&UINT_1400244e0 +
                     (longlong)(int)(&UINT_1400244e0)[(byte)*(code *)(ppppppppppppuStack_468 + 2)]))
                     (local_4f8,ppppppppppppuStack_468,local_4f0,
                      (code *)((longlong)&UINT_1400244e0 +
                              (longlong)
                              (int)(&UINT_1400244e0)[(byte)*(code *)(ppppppppppppuStack_468 + 2)]));
      return pppppppppuVar21;
    }
    param_4 = (uint *)(((ulonglong)local_4f0 & 0xff) + (ulonglong)bVar23);
    hHeap = ppppppppppppuStack_468[1];
    if (hHeap < param_4) {
      local_530[0] = (undefined ***********)0x140016d6d;
      hHeap = (undefined ***********)
              FUN_14001d160(param_4,hHeap,&PTR_s_library_std_src_path_rs_1400222c8);
      goto LAB_140016d6d;
    }
    in_R11 = *ppppppppppppuStack_468;
    puVar65 = (uint *)((longlong)in_R11 + (longlong)param_4);
    if ((undefined ***********)param_4 == hHeap) {
      cVar26 = *(code *)(ppppppppppppuStack_468 + 2);
      UNRECOVERED_JUMPTABLE = (undefined ************)0x0;
      goto LAB_140016c29;
    }
    cVar26 = *(code *)(ppppppppppppuStack_468 + 2);
    ppppppppppppuVar30 = (undefined ************)(ulonglong)(byte)cVar26;
    unaff_RSI = (undefined ************)
                (((((ulonglong)local_4f0 & 0xff) + (ulonglong)bVar23) - (longlong)hHeap) + 1);
    unaff_RDI = (char *)((code *)((longlong)hHeap + (longlong)in_R11) + -1);
    UNRECOVERED_JUMPTABLE = (undefined ************)0x0;
    if ((byte)cVar26 < 3) goto LAB_140016bd0;
    goto LAB_140016bf0;
  case 0x26:
    UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
    pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
    return pppppppppuVar21;
  case 0x27:
    return (undefined *********)hHeap;
  case 0x28:
    *(int *)hHeap = *(int *)hHeap + iVar12;
    pcVar34 = (char *)((longlong)local_4f8 * 5 + -0x3a);
    *pcVar34 = *pcVar34 + bVar23;
    puVar71 = &UINT_1400244fc;
    ppppppppppppuVar37 = (undefined ************)local_4f8;
    ppppppppppppuVar20 = ppppppppppppuStack_458;
    unaff_RDI = (char *)ppppppppppppuStack_468;
    do {
      local_530[0] = (undefined ***********)0x14001720c;
      UNRECOVERED_JUMPTABLE_00 = (undefined ************)unaff_RDI;
      uVar14 = FUN_140017720(0xfffffff4,(undefined ***)unaff_RDI,(undefined ***)ppppppppppppuVar20,
                             (undefined ***)ppppppppppppuVar37);
      if ((uVar14 & 1) != 0) {
                    /* WARNING: Could not recover jumptable at 0x00014001721c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        pppppppppuVar21 =
             (undefined *********)
             (*(code *)((longlong)
                        (int)*(uint *)((longlong)puVar71 +
                                      (ulonglong)((uint)UNRECOVERED_JUMPTABLE_00 & 3) * 4) +
                       (longlong)puVar71))();
        return pppppppppuVar21;
      }
      if (UNRECOVERED_JUMPTABLE_00 == (undefined ************)0x0) {
        return (undefined *********)&PTR_s_failed_to_write_whole_buffer_140021c50;
      }
      ppppppppppppuStack_458 =
           (undefined ************)
           ((longlong)ppppppppppppuVar20 - (longlong)UNRECOVERED_JUMPTABLE_00);
      if (ppppppppppppuVar20 < UNRECOVERED_JUMPTABLE_00) {
        local_4b0 = SUB87(UNRECOVERED_JUMPTABLE_00,0);
        uStack_4a9 = (undefined1)((ulonglong)UNRECOVERED_JUMPTABLE_00 >> 0x38);
        local_530[0] = (undefined ***********)0x1400172f1;
        local_4b8 = (undefined ***********)uVar14;
        FUN_14001d160(UNRECOVERED_JUMPTABLE_00,ppppppppppppuVar20,
                      &PTR_s_library_std_src_io_mod_rs_140022238);
                    /* WARNING: Does not return */
        UNRECOVERED_JUMPTABLE_01 = (code *)invalidInstructionException();
        (*UNRECOVERED_JUMPTABLE_01)();
      }
      unaff_RDI = (char *)((longlong)unaff_RDI + (longlong)UNRECOVERED_JUMPTABLE_00);
LAB_1400171f0:
      ppppppppppppuVar20 = ppppppppppppuStack_458;
    } while (ppppppppppppuStack_458 != (undefined ************)0x0);
    return (undefined *********)(undefined ************)0x0;
  case 0x29:
    ppppppppppppuVar37 = ppppppppppppuStack_450;
    if (*(code *)(ppppppppppppuStack_468 + 2) == (code)0x23) goto LAB_1400171f0;
    return (undefined *********)ppppppppppppuStack_468;
  case 0x2a:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x2b:
    pppppppppppuVar22 = (undefined ***********)((longlong)local_4e8 - (longlong)local_4f8);
    if (pppppppppppuVar22 == (undefined ***********)0x0) {
      return (undefined *********)(undefined ***********)0x0;
    }
    unaff_RDI = (char *)((longlong)unaff_RDI + (longlong)local_4f8 * 2 * 8);
    _Size = &UINT_14002450c;
    puVar70 = (uint *)CONCAT44(HeapFree_exref._4_4_,(int)HeapFree_exref);
    ppuVar31 = &PTR_s_failed_to_write_whole_buffer_140021c50;
    goto LAB_140017449;
  case 0x2c:
    goto switchD_14001596d_caseD_2c;
  case 0x2d:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x2e:
    bVar75 = (int)local_4b8 == 0;
code_r0x00014001737e:
    if (!bVar75) {
      pppppppppppuVar22 = ppppppppppppuVar37[-1];
      ppppppppppppuVar50[0xffffffffffffffff] = (undefined ***********)&UNK_14001739a;
      hHeap = (undefined ***********)FUN_1400122d0((longlong)pppppppppppuVar22);
    }
    return (undefined *********)hHeap;
  case 0x2f:
    goto switchD_14001596d_caseD_2f;
  case 0x30:
    goto LAB_14001dd1e;
  case 0x31:
    goto switchD_14001596d_caseD_31;
  case 0x32:
    *unaff_RDI = (byte)*unaff_RDI >> (bVar23 & 7) | *unaff_RDI << 8 - (bVar23 & 7);
    *(char *)hHeap = *(char *)hHeap + cVar8;
    pbVar25 = (byte *)((longlong)&UINT_1400243ec + uVar14 + 1);
    bVar58 = *pbVar25;
    *pbVar25 = *pbVar25 + bVar23;
    cVar8 = '\x14';
    do {
      local_530[1] = local_530[1] + -1;
      ppppppppppppuVar20 = ppppppppppppuVar20 + -1;
      *ppppppppppppuVar20 = (undefined ***********)*local_530[1];
      cVar8 = cVar8 + -1;
    } while ('\0' < cVar8);
    ppppppppppppuVar55 = (undefined ************)auStackY_911c;
    cRam00000000cb4ddcaa =
         cRam00000000cb4ddcaa + (char)ppppppppppppuStack_468 + CARRY1(bVar58,bVar23);
    ppppppppppppuStackY_5d0 = local_530 + 1;
    goto LAB_14001dcc9;
  case 0x33:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    local_530[0] = (undefined ***********)0x140018976;
    BVar13 = HeapFree(hHeap,0,ppppppppppppuStack_458);
    return (undefined *********)CONCAT44(extraout_var_02,BVar13);
  case 0x34:
    goto switchD_140011465_caseD_56;
  case 0x35:
    if (bVar76 || (longlong)uVar14 < -0x140024460) {
      uVar28 = *(uint *)unaff_RDI;
      *(char *)hHeap = *(char *)hHeap + cVar8;
      pcVar34 = (char *)((longlong)&UINT_1400243ec + uVar14 + 1);
      *pcVar34 = *pcVar34 + (char)(uVar64 & uVar28);
      *(int *)((longlong)local_4f0 + -0x77) = *(int *)((longlong)local_4f0 + -0x77) + -1;
      UNRECOVERED_JUMPTABLE_01 = (code *)((longlong)local_4f0 + -0x77);
      *(int *)UNRECOVERED_JUMPTABLE_01 = *(int *)UNRECOVERED_JUMPTABLE_01 + -1;
      if ((uVar64 & uVar28) != 1 && *(int *)UNRECOVERED_JUMPTABLE_01 != 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
        halt_baddata();
      }
      pppppppppppuStack_4c0 = (undefined ***********)(ulonglong)*(uint *)((longlong)unaff_RDI + 7);
    }
    else {
      local_4c8 = *(undefined ************)((longlong)unaff_RDI + -1);
      pppppppppppuStack_4c0 = *(undefined ************)((longlong)unaff_RDI + 7);
    }
    if (*pppppppppppuStack_4c0 != (undefined **********)0x0) {
      local_530[0] = (undefined ***********)0x140018a80;
      (*(code *)*pppppppppppuStack_4c0)(local_4c8);
    }
    if (pppppppppppuStack_4c0[1] != (undefined **********)0x0) {
      pppppppppppuVar61 = local_4c8;
      if ((undefined **********)0x10 < pppppppppppuStack_4c0[2]) {
        pppppppppppuVar61 = (undefined ***********)local_4c8[-1];
      }
      local_530[0] = (undefined ***********)0x140018a9d;
      uVar18 = (*(code *)pppppppppppuVar22)();
      local_530[0] = (undefined ***********)0x140018aa8;
      (*(code *)&switchD_14001596d::switchdataD_140024460)(uVar18,0,pppppppppppuVar61);
    }
    local_530[0] = (undefined ***********)0x140018aab;
    uVar18 = (*(code *)pppppppppppuVar22)();
    local_530[0] = (undefined ***********)&UNK_140018ab7;
    (*(code *)&switchD_14001596d::switchdataD_140024460)(uVar18,0,uStack_4d0);
    hHeap_00 = (uint *)CONCAT17(uStack_4a9,local_4b0);
    hHeap = local_4b8;
    goto code_r0x0001400189d4;
  case 0x36:
    goto switchD_14001596d_caseD_36;
  case 0x37:
    goto switchD_14001596d_caseD_37;
  case 0x38:
    pcVar34 = (char *)(uVar14 + 0x14206c96f + (longlong)hHeap * 8);
    *pcVar34 = (*pcVar34 - cVar8) - bVar75;
    *(char *)hHeap = *(char *)hHeap + cVar8;
    goto code_r0x00014001907b;
  case 0x39:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x3a:
    pcVar34 = (char *)((longlong)&UINT_1400243e8 + uVar14 + 1);
    *pcVar34 = (*pcVar34 - bVar23) - bVar75;
    ppppppppppppuVar37 = (undefined ************)local_4f8;
    if (*pcVar34 == '\0') goto code_r0x000140018ff5;
code_r0x000140018fc5:
    local_530[0] = (undefined ***********)0x140018fce;
    cVar8 = FUN_14001a160((char)ppppppppppppuVar37,ppppppppppppuStack_468,(longlong)unaff_RSI[1]);
    if (cVar8 != '\0') goto LAB_1400192c3;
    if (((byte)*(code *)((longlong)unaff_RSI + 0x12) & 0x80) == 0) {
      local_530[0] = (undefined ***********)0x1400195ac;
      cVar8 = (*(code *)unaff_RSI[1][3])(*unaff_RSI,", ",2);
      if (cVar8 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x1400195cb;
      cVar8 = (*(code *)unaff_RSI[1][3])(*unaff_RSI,"message",7);
      if (cVar8 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x1400195ea;
      cVar8 = (*(code *)unaff_RSI[1][3])
                        (*unaff_RSI,
                         ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
                         ,2);
      if (cVar8 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x140019605;
      uVar14 = FUN_14000a310((undefined ***)*(undefined ************)unaff_RDI,
                             (undefined ***)*(undefined ************)((longlong)unaff_RDI + 8),
                             *unaff_RSI,(longlong)unaff_RSI[1]);
      cVar8 = (char)uVar14;
    }
    else {
      local_4f8 = (undefined ***********)CONCAT71(local_4f8._1_7_,1);
      local_4c8 = *unaff_RSI;
      pppppppppppuStack_4c0 = unaff_RSI[1];
      local_4b8 = (undefined ***********)&local_4f8;
      local_530[0] = (undefined ***********)0x140019773;
      uVar18 = FUN_140009fd0(&local_4c8,0x140021f5f,7);
      if ((char)uVar18 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x140019791;
      uVar18 = FUN_140009fd0(&local_4c8,0x140021495,2);
      if ((char)uVar18 != '\0') goto LAB_1400192c3;
      local_530[0] = (undefined ***********)0x1400197b0;
      uVar14 = FUN_14000a310((undefined ***)*(undefined ************)unaff_RDI,
                             (undefined ***)*(undefined ************)((longlong)unaff_RDI + 8),
                             &local_4c8,0x140020048);
      if ((char)uVar14 != '\0') goto LAB_1400192c3;
      pcVar34 = ",\n";
code_r0x0001400197bf:
      local_530[0] = (undefined ***********)0x1400197ce;
      uVar18 = FUN_140009fd0(&local_4c8,(longlong)pcVar34,2);
      cVar8 = (char)uVar18;
    }
    goto LAB_140019868;
  case 0x3b:
  case 0x3c:
  case 0x48:
  case 0x6e:
  case 0x7c:
    goto switchD_14001596d_caseD_3b;
  default:
    *unaff_RDI = *unaff_RDI + bVar23;
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0x3e:
    *unaff_RDI = *unaff_RDI + bVar23;
    *(char *)hHeap = *(char *)hHeap + cVar8;
    *(code *)((longlong)local_4f8 + 0x252f9) =
         (code)((char)*(code *)((longlong)local_4f8 + 0x252f9) + cVar8);
    *unaff_RDI = *unaff_RDI + bVar23;
switchD_14001994d_default:
    uVar28 = (int)hHeap_00 - 0x3c2a;
    hHeap = (undefined ***********)(ulonglong)uVar28;
    if ((uVar28 < 2) || ((int)hHeap_00 == 0x35ed)) goto switchD_140019923_caseD_79;
    goto switchD_140019923_caseD_4;
  case 0x41:
  case 0x47:
    goto switchD_14001596d_caseD_41;
  case 0x4a:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    goto switchD_140019923_caseD_4;
  case 0x4c:
    goto switchD_14001596d_caseD_4c;
  case 0x60:
  case 0xa9:
    hHeap = (undefined ***********)(ulonglong)((iVar12 - *(int *)hHeap) - (uint)bVar75);
    *(code *)((longlong)ppppppppppppuStack_458 + 0x7f) =
         (code)((char)*(code *)((longlong)ppppppppppppuStack_458 + 0x7f) +
               (char)((ulonglong)ppppppppppppuStack_450 >> 8));
    goto code_r0x000140019995;
  case 0x89:
  case 0xf0:
    goto switchD_14001596d_caseD_89;
  case 0x90:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    goto code_r0x000140019850;
  case 0xa6:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    pcVar34 = (char *)(uVar14 + 0x139840764);
    cVar1 = *pcVar34;
    cVar35 = (char)((ulonglong)ppppppppppppuStack_468 >> 8);
    *pcVar34 = *pcVar34 + cVar35;
    if (*pcVar34 != '\0' && SCARRY1(cVar1,cVar35) == *pcVar34 < '\0') {
      *(code *)((longlong)local_4f8 + 0x1f4ef9) =
           (code)((char)*(code *)((longlong)local_4f8 + 0x1f4ef9) + cVar8);
      *unaff_RDI = *unaff_RDI + bVar23;
      goto switchD_14001596d_caseD_ca;
    }
    bVar77 = SCARRY1(*(char *)hHeap,cVar8);
    *(char *)hHeap = *(char *)hHeap + cVar8;
    bVar76 = *(char *)hHeap < '\0';
    bVar75 = *(char *)hHeap == '\0';
    goto code_r0x000140019993;
  case 0xb1:
    local_4f8 = (undefined ***********)((longlong)local_4f8 + -1);
    if (local_4f8 == (undefined ***********)0x0) {
      *(char *)hHeap = *(char *)hHeap + cVar8;
      goto LAB_1400199be;
    }
    out(*(uint *)ppppppppppppuStack_458,(short)ppppppppppppuStack_468);
    goto code_r0x0001400199c6;
  case 0xb2:
    if (uVar64 == 0x4d0) {
switchD_14001596d_caseD_89:
      return (undefined *********)CONCAT71((int7)((ulonglong)hHeap >> 8),4);
    }
    goto switchD_140019923_caseD_4;
  case 0xb4:
  case 0xda:
    goto switchD_14001596d_caseD_b4;
  case 0xbd:
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  case 0xca:
switchD_14001596d_caseD_ca:
switchD_14001596d_caseD_4c:
    LOCK();
    uVar78 = *(undefined4 *)hHeap;
    *(int *)hHeap = iVar12;
    hHeap = (undefined ***********)CONCAT44((int)((ulonglong)hHeap >> 0x20),uVar78);
    UNLOCK();
    *(char *)hHeap = *(char *)hHeap + (char)uVar78;
LAB_1400199be:
    iVar10 = (int)local_4f8;
    if (iVar10 < 0x3e3) {
code_r0x0001400199c6:
      if ((int)local_4f8 == 0x150) {
        return (undefined *********)CONCAT71((int7)((ulonglong)hHeap >> 8),0xf);
      }
      if ((int)local_4f8 == 0x252) {
switchD_140019923_caseD_79:
        return (undefined *********)CONCAT71((int7)((ulonglong)hHeap >> 8),0x16);
      }
    }
    else if ((iVar10 == 0x3e3) || (iVar10 == 0x41d)) goto switchD_140019923_caseD_79;
switchD_140019923_caseD_4:
    return (undefined *********)CONCAT71((int7)((ulonglong)hHeap >> 8),0x29);
  case 0xe3:
    *(char *)hHeap = *(char *)hHeap + cVar8;
    goto code_r0x0001400199ad;
  }
LAB_1400157e0:
  pppppppppppuVar22 =
       (undefined ***********)
       CONCAT44(uStack_398._4_4_,
                CONCAT22(uStack_398._2_2_,CONCAT11(uStack_398._1_1_,(byte)uStack_398)));
  _Size = (uint *)CONCAT44(uStack_38c,uStack_390);
  puVar70 = (uint *)(ulonglong)bStack_388;
  pppppppppppuStack_418 = *(undefined ************)puVar71;
  uStack_410 = *(undefined ************)((longlong)puVar71 + 8);
  pppppppppppuStack_408 = *(undefined ************)((longlong)puVar71 + 0x10);
  uStack_400 = SUB87(*(undefined ***********)((longlong)puVar71 + 0x18),0);
  uStack_3f9 = (undefined1)((ulonglong)*(undefined ***********)((longlong)puVar71 + 0x18) >> 0x38);
  uStack_3f9 = (undefined1)*(undefined8 *)((longlong)puVar71 + 0x1f);
  uStack_3f8 = (undefined7)((ulonglong)*(undefined8 *)((longlong)puVar71 + 0x1f) >> 8);
  uStack_3a0 = (ulonglong)bStack_360;
  unaff_RSI = (undefined ************)(ulonglong)bStack_35e;
  cVar8 = cStack_35f;
LAB_140015834:
  bVar23 = (byte)puVar70;
  if (bVar23 != 6) {
    local_4a8._0_7_ = uStack_3f8;
    local_4b8 = pppppppppppuStack_408;
    local_4b0 = uStack_400;
    uStack_4a9 = uStack_3f9;
    local_4c8 = pppppppppppuStack_418;
    pppppppppppuStack_4c0 = uStack_410;
  }
  uStack_398._0_1_ = (byte)pppppppppppuVar22;
  uStack_398._1_1_ = (char)((ulonglong)pppppppppppuVar22 >> 8);
  uStack_398._2_2_ = (undefined2)((ulonglong)pppppppppppuVar22 >> 0x10);
  uStack_398._4_4_ = (undefined4)((ulonglong)pppppppppppuVar22 >> 0x20);
  uStack_390 = SUB84(_Size,0);
  uStack_38c = (uint)((ulonglong)_Size >> 0x20);
  *(ulonglong *)((longlong)puVar71 + 0x1f) = CONCAT71((undefined7)local_4a8,uStack_4a9);
  *(undefined ************)((longlong)puVar71 + 0x10) = local_4b8;
  *(undefined ***********)((longlong)puVar71 + 0x18) =
       (undefined **********)CONCAT17(uStack_4a9,local_4b0);
  *(undefined ************)puVar71 = local_4c8;
  *(undefined ************)((longlong)puVar71 + 8) = pppppppppppuStack_4c0;
  bVar58 = (byte)unaff_RSI;
  bStack_360 = (byte)uStack_3a0;
  local_530[0] = (undefined ***********)0x1400158b3;
  bStack_388 = bVar23;
  cStack_35f = cVar8;
  bStack_35e = bVar58;
  FUN_1400166c0((byte *)&local_500,&uStack_398);
  local_530[0] = (undefined ***********)0x1400158c3;
  FUN_1400166c0((byte *)&uStack_470,&pppppppppppuStack_3f0);
  pcVar34 = (char *)((ulonglong)local_500 & 0xff);
  param_4 = (uint *)(uStack_470 & 0xff);
  ppppppppppppuVar74 = (undefined ************)_Size;
  if (pcVar34 == (char *)0xa) {
    ppppppppppppuVar38 = local_530 + 1;
    if ((byte)uStack_470 != 10) goto LAB_140015d11;
    goto LAB_1400159cf;
  }
  pppppppppppuVar61 = (undefined ***********)puVar71;
  if ((byte)uStack_470 == 10) goto LAB_1400159cf;
  goto code_r0x0001400158e0;
switchD_14001596d_caseD_41:
  iVar10 = (int)hHeap_00;
  bVar77 = SBORROW4(iVar10,0x1b7f);
  bVar76 = iVar10 + -0x1b7f < 0;
  bVar75 = iVar10 == 0x1b7f;
  local_4f8 = (undefined ***********)hHeap_00;
code_r0x000140019993:
  if (bVar75 || bVar77 != bVar76) {
    iVar10 = (int)local_4f8;
    if (iVar10 == 0x781) {
      return (undefined *********)CONCAT71((int7)((ulonglong)hHeap >> 8),0x12);
    }
    if ((iVar10 != 0x1716) && (iVar10 != 0x1b64)) goto switchD_140019923_caseD_4;
  }
  else {
code_r0x000140019995:
    iVar10 = (int)local_4f8;
    if (iVar10 < 0x2022) {
      if (iVar10 != 0x1b80) {
code_r0x0001400199ad:
        if ((int)local_4f8 != 0x1f4e) goto switchD_140019923_caseD_4;
      }
    }
    else if ((iVar10 != 0x2022) && (iVar10 != 0x25e9)) goto switchD_140019923_caseD_4;
  }
  goto switchD_140019923_caseD_79;
code_r0x000140018ff5:
  uStack_4d0._0_2_ = (ushort)(byte)hHeap;
  local_530[0] = (undefined ***********)0x140019022;
  FUN_140009e40((longlong *)&local_4d8,0x140021f57,4,(longlong)&uStack_4e0 + 4,&DAT_14001a190);
  uVar28 = uStack_4e0._4_4_;
  local_530[0] = (undefined ***********)0x14001902c;
  uVar14 = FUN_1400198f0(uStack_4e0._4_4_);
  unaff_RDI = (char *)local_4d8;
  uVar59 = 1;
  uVar7 = 1;
  if ((char)uStack_4d0 == '\0') {
    unaff_RBX = (undefined ************)(uVar14 & 0xffffffff);
    uVar7 = uVar59;
    if ((*(byte *)((longlong)local_4d8 + 0x12) & 0x80) == 0) {
      pcVar34 = " { ";
      if (uStack_4d0._1_1_ != 0) {
        pcVar34 = ", ";
      }
      local_530[0] = (undefined ***********)0x140019073;
      cVar8 = (*(code *)local_4d8[1][3])(*local_4d8,pcVar34,uStack_4d0._1_1_ ^ 3);
      ppppppppppppuStack_458 = (undefined ************)0x1;
      if (cVar8 == '\0') {
code_r0x00014001907b:
        local_530[0] = (undefined ***********)0x140019092;
        cVar8 = (*(code *)(*(undefined ************)((longlong)unaff_RDI + 8))[3])
                          (*(undefined ************)unaff_RDI,"kind",4);
        uVar7 = (char)ppppppppppppuStack_458;
        if (cVar8 == '\0') {
          local_530[0] = (undefined ***********)0x1400190b1;
          cVar8 = (*(code *)(*(undefined ************)((longlong)unaff_RDI + 8))[3])
                            (*(undefined ************)unaff_RDI,
                             ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
                             ,2);
          if (cVar8 == '\0') {
            local_530[0] = (undefined ***********)0x1400190c7;
            uVar7 = FUN_14001a160((char)unaff_RBX,*(undefined ************)unaff_RDI,
                                  (longlong)*(undefined ************)((longlong)unaff_RDI + 8));
          }
        }
      }
    }
    else {
      if (uStack_4d0._1_1_ == 0) {
        local_530[0] = (undefined ***********)0x140019206;
        cVar8 = (*(code *)local_4d8[1][3])(*local_4d8,&DAT_14002007c,3);
        if (cVar8 != '\0') goto LAB_14001927f;
      }
      local_4f8 = (undefined ***********)CONCAT71(local_4f8._1_7_,1);
      local_4c8 = *(undefined ************)unaff_RDI;
      pppppppppppuStack_4c0 = *(undefined ************)((longlong)unaff_RDI + 8);
      local_4b8 = (undefined ***********)&local_4f8;
      local_530[0] = (undefined ***********)0x140019233;
      uVar18 = FUN_140009fd0(&local_4c8,0x140021f5b,4);
      if ((char)uVar18 == '\0') {
        local_530[0] = (undefined ***********)0x14001924d;
        uVar18 = FUN_140009fd0(&local_4c8,0x140021495,2);
        if ((char)uVar18 == '\0') {
          local_530[0] = (undefined ***********)0x140019263;
          cVar8 = FUN_14001a160((char)unaff_RBX,&local_4c8,0x140020048);
          if (cVar8 == '\0') {
            local_530[0] = (undefined ***********)0x14001927d;
            uVar18 = FUN_140009fd0(&local_4c8,0x14002007f,2);
            uVar7 = (undefined1)uVar18;
          }
        }
      }
    }
LAB_14001927f:
    uVar28 = uStack_4e0._4_4_;
  }
  uStack_4d0._0_2_ = CONCAT11(1,uVar7);
  local_530[0] = (undefined ***********)0x140019295;
  FUN_140019ac0((ulonglong *)&local_4f8,uVar28);
  pppppppppppuVar22 = local_4d8;
  uVar63 = (undefined7)((ulonglong)unaff_RBX >> 8);
  if ((char)uStack_4d0 == '\0') {
    if ((*(byte *)((longlong)local_4d8 + 0x12) & 0x80) != 0) {
      if (uStack_4d0._1_1_ == 0) {
        local_530[0] = (undefined ***********)0x14001937f;
        cVar8 = (*(code *)local_4d8[1][3])(*local_4d8,&DAT_14002007c,3);
        if (cVar8 != '\0') goto LAB_14001929b;
      }
      uStack_4a9 = 1;
      local_4c8 = (undefined ***********)*pppppppppppuVar22;
      pppppppppppuStack_4c0 = (undefined ***********)pppppppppppuVar22[1];
      local_4b8 = (undefined ***********)&uStack_4a9;
      local_530[0] = (undefined ***********)0x1400193b0;
      uVar18 = FUN_140009fd0(&local_4c8,0x140021f5f,7);
      if ((char)uVar18 == '\0') {
        local_530[0] = (undefined ***********)0x1400193ce;
        uVar18 = FUN_140009fd0(&local_4c8,0x140021495,2);
        if ((char)uVar18 == '\0') {
          local_530[0] = (undefined ***********)0x1400193ee;
          uVar14 = FUN_14000a310((undefined ***)local_4f0,(undefined ***)local_4e8,&local_4c8,
                                 0x140020048);
          if ((char)uVar14 == '\0') {
            local_530[0] = (undefined ***********)0x14001940c;
            uVar18 = FUN_140009fd0(&local_4c8,0x14002007f,2);
            cVar8 = (char)uVar18;
            goto LAB_14001940c;
          }
        }
      }
      goto LAB_14001929b;
    }
    pcVar34 = " { ";
    if (uStack_4d0._1_1_ != 0) {
      pcVar34 = ", ";
    }
    local_530[0] = (undefined ***********)0x140019309;
    cVar8 = (*(code *)local_4d8[1][3])(*local_4d8,pcVar34,uStack_4d0._1_1_ ^ 3);
    if (cVar8 != '\0') goto LAB_14001929b;
    local_530[0] = (undefined ***********)0x140019324;
    cVar8 = (*(code *)pppppppppppuVar22[1][3])(*pppppppppppuVar22,"message",7);
    if (cVar8 != '\0') goto LAB_14001929b;
    local_530[0] = (undefined ***********)0x140019343;
    cVar8 = (*(code *)pppppppppppuVar22[1][3])
                      (*pppppppppppuVar22,
                       ": /rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\core\\src\\str\\pattern.rs"
                       ,2);
    if (cVar8 != '\0') goto LAB_14001929b;
    local_530[0] = (undefined ***********)0x14001935f;
    uVar14 = FUN_14000a310((undefined ***)local_4f0,(undefined ***)local_4e8,*pppppppppppuVar22,
                           (longlong)pppppppppppuVar22[1]);
    cVar8 = (char)uVar14;
LAB_14001940c:
    uStack_4d0._0_2_ = CONCAT11(1,cVar8);
    unaff_RBX = (undefined ************)CONCAT71(uVar63,1);
    if (cVar8 == '\0') {
      if ((*(byte *)((longlong)local_4d8 + 0x12) & 0x80) == 0) {
        local_530[0] = (undefined ***********)0x140019442;
        uVar28 = (*(code *)local_4d8[1][3])(*local_4d8," }",2);
      }
      else {
        local_530[0] = (undefined ***********)0x140019743;
        uVar28 = (*(code *)local_4d8[1][3])(*local_4d8,&DAT_1400210b2,1);
      }
      unaff_RBX = (undefined ************)(ulonglong)uVar28;
    }
  }
  else {
LAB_14001929b:
    uStack_4d0 = (undefined ***********)CONCAT62(uStack_4d0._2_6_,0x100);
    unaff_RBX = (undefined ************)CONCAT71(uVar63,1);
  }
  pppppppppppuVar22 = local_4f0;
  uStack_4d0 = (undefined ***********)CONCAT71(uStack_4d0._1_7_,(char)unaff_RBX);
  if (local_4f8 != (undefined ***********)0x0) {
    local_530[0] = (undefined ***********)0x1400192b5;
    pvVar17 = GetProcessHeap();
    local_530[0] = (undefined ***********)0x1400192c3;
    HeapFree(pvVar17,0,pppppppppppuVar22);
  }
  goto LAB_1400192c3;
code_r0x00014001dce1:
  ppppppppppppuStack_468 = (undefined ************)(ulonglong)(uVar28 | 4);
  hHeap = (undefined ***********)0x2;
  ppppppppppppuVar38 = ppppppppppppuVar55;
switchD_14001596d_caseD_31:
  ppppppppppppuVar57 = ppppppppppppuVar37;
  ppppppppppppuVar55 = ppppppppppppuVar38;
  uVar28 = (uint)ppppppppppppuStack_468;
  LOCK();
  uVar64 = *(uint *)pppppppppppuVar61;
  bVar75 = (uint)hHeap == uVar64;
  if (bVar75) {
    *(uint *)pppppppppppuVar61 = uVar28;
  }
  else {
    hHeap = (undefined ***********)(ulonglong)uVar64;
  }
  UNLOCK();
  ppppppppppppuVar20 = ppppppppppppuStack_450;
  UNRECOVERED_JUMPTABLE_00 = ppppppppppppuStack_458;
  if (bVar75) {
LAB_14001dcf5:
    *(uint *)(ppppppppppppuVar57 + -7) = uVar28;
    *(undefined8 *)((longlong)ppppppppppppuVar55 + -8) = 0x14001dd0d;
    iVar10 = (*(code *)puVar71)(pppppppppppuVar61,ppppppppppppuVar20,4,0xffffffff);
    if (iVar10 != 1) {
      *(undefined8 *)((longlong)ppppppppppppuVar55 + -8) = 0x14001dd15;
      (*(code *)_Size)();
    }
    hHeap = (undefined ***********)(ulonglong)*(uint *)pppppppppppuVar61;
    ppppppppppppuStack_450 = ppppppppppppuVar20;
    ppppppppppppuStack_458 = UNRECOVERED_JUMPTABLE_00;
  }
  goto LAB_14001dcc9;
LAB_140017449:
  unaff_RSI = (undefined ************)((longlong)pppppppppppuVar22 << 4);
  ppppppppppppuVar37 = (undefined ************)((longlong)unaff_RDI + -0x10);
  ppppppppppppuVar20 = unaff_RSI;
  do {
    UNRECOVERED_JUMPTABLE_00 = ppppppppppppuVar37;
    if (ppppppppppppuVar20 == (undefined ************)0x0) {
      ppppppppppppuVar30 = (undefined ************)0x1;
      pppuVar66 = (undefined ***)0x0;
      goto LAB_140017488;
    }
    pppuVar66 = (undefined ***)(ulonglong)*(uint *)(UNRECOVERED_JUMPTABLE_00 + 2);
    ppppppppppppuVar20 = ppppppppppppuVar20 + -2;
    ppppppppppppuVar37 = UNRECOVERED_JUMPTABLE_00 + 2;
  } while (pppuVar66 == (undefined ***)0x0);
  ppppppppppppuVar30 = (undefined ************)UNRECOVERED_JUMPTABLE_00[3];
LAB_140017488:
  local_530[0] = (undefined ***********)0x140017495;
  hHeap = (undefined ***********)
          FUN_140017720(0xfffffff4,(undefined ***)ppppppppppppuVar30,pppuVar66,
                        (undefined ***)unaff_RBX);
  puVar71 = (uint *)ppuVar31;
  if (((ulonglong)hHeap & 1) != 0) {
code_r0x000140017499:
                    /* WARNING: Could not recover jumptable at 0x0001400174a5. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    pppppppppuVar21 =
         (undefined *********)
         (*(code *)((longlong)
                    *(int *)((longlong)_Size + (ulonglong)((uint)ppppppppppppuVar30 & 3) * 4) +
                   (longlong)_Size))();
    return pppppppppuVar21;
  }
LAB_1400174c0:
  if (ppppppppppppuVar30 == (undefined ************)0x0) {
    return (undefined *********)puVar71;
  }
  local_4b8 = hHeap;
  ppppppppppppuVar37 = (undefined ************)0x0;
  pppppppppppuVar61 = (undefined ***********)0x0;
  local_4b0 = SUB87(ppppppppppppuVar30,0);
  uStack_4a9 = (undefined1)((ulonglong)ppppppppppppuVar30 >> 0x38);
  do {
    ppppppppppppuVar20 =
         (undefined ************)
         ((longlong)ppppppppppppuVar30 -
         (longlong)(ulonglong)*(uint *)((longlong)unaff_RDI + (longlong)ppppppppppppuVar37));
    if (ppppppppppppuVar30 <
        (undefined ************)
        (ulonglong)*(uint *)((longlong)unaff_RDI + (longlong)ppppppppppppuVar37)) break;
    pppppppppppuVar61 = (undefined ***********)((longlong)pppppppppppuVar61 + 1);
    ppppppppppppuVar37 = ppppppppppppuVar37 + 2;
    ppppppppppppuVar30 = ppppppppppppuVar20;
  } while (unaff_RSI != ppppppppppppuVar37);
  if (pppppppppppuVar22 < pppppppppppuVar61) {
    local_530[0] = (undefined ***********)0x140017605;
    FUN_14001d160(pppppppppppuVar61,pppppppppppuVar22,&PTR_s_library_std_src_io_mod_rs_140022180);
LAB_14001767c:
                    /* WARNING: Does not return */
    UNRECOVERED_JUMPTABLE_01 = (code *)invalidInstructionException();
    (*UNRECOVERED_JUMPTABLE_01)();
  }
  unaff_RDI = (char *)((longlong)unaff_RDI + (longlong)pppppppppppuVar61 * 2 * 8);
  pppppppppppuVar22 =
       (undefined ***********)((longlong)pppppppppppuVar22 - (longlong)pppppppppppuVar61);
  if (pppppppppppuVar22 == (undefined ***********)0x0) {
    ppppppppppppuStack_450 = unaff_RBX;
    if (ppppppppppppuVar30 != (undefined ************)0x0) {
      local_4f0 = (undefined ***********)&PTR_s_advancing_io_slices_beyond_their_1400221c0;
      local_4e8 = (code *)0x1;
      uStack_4e0 = (undefined ************)&DAT_00000008;
      local_4d8 = (undefined ***********)0x0;
      uStack_4d0 = (undefined ***********)0x0;
      local_530[0] = (undefined ***********)0x14001767c;
      FUN_14001d130(&local_4f0,&PTR_s_library_std_src_io_mod_rs_1400221d0);
      goto LAB_14001767c;
    }
switchD_14001596d_caseD_2c:
    pppppppppppuVar22 = (undefined ***********)0x0;
    lVar16 = CONCAT17(uStack_4a9,local_4b0);
    unaff_RBX = ppppppppppppuStack_450;
    ppuVar31 = (undefined **)puVar71;
  }
  else {
    if ((undefined ************)(ulonglong)*(uint *)unaff_RDI < ppppppppppppuVar30) {
      local_4f0 = (undefined ***********)&PTR_s_advancing_IoSlice_beyond_its_len_140022210;
      local_4e8 = (code *)0x1;
      uStack_4e0 = (undefined ************)&DAT_00000008;
      local_4d8 = (undefined ***********)0x0;
      uStack_4d0 = (undefined ***********)0x0;
      local_530[0] = (undefined ***********)0x140017648;
      FUN_14001d130(&local_4f0,&PTR_s_library_std_src_sys_io_io_slice__140022220);
      goto LAB_14001767c;
    }
    *(uint *)unaff_RDI = *(uint *)unaff_RDI - (int)ppppppppppppuVar30;
    *(undefined ************)((longlong)unaff_RDI + 8) =
         (undefined ***********)
         ((longlong)*(undefined ************)((longlong)unaff_RDI + 8) +
         (longlong)ppppppppppppuVar30);
    lVar16 = CONCAT17(uStack_4a9,local_4b0);
    ppuVar31 = (undefined **)puVar71;
  }
  if ((((ulonglong)local_4b8 & 1) != 0) && (((uint)lVar16 & 3) == 1)) {
    pppppppppppuStack_4c0 = (undefined ***********)(lVar16 + -1);
    local_4b8 = *(undefined ************)(lVar16 + -1);
    puVar15 = *(undefined8 **)(lVar16 + 7);
    local_4b0 = SUB87(puVar15,0);
    uStack_4a9 = (undefined1)((ulonglong)puVar15 >> 0x38);
    if ((code *)*puVar15 != (code *)0x0) {
      local_530[0] = (undefined ***********)0x14001758e;
      (*(code *)*puVar15)(local_4b8);
    }
    if (*(longlong *)(CONCAT17(uStack_4a9,local_4b0) + 8) != 0) {
      pppppppppppuVar61 = local_4b8;
      if (0x10 < *(ulonglong *)(CONCAT17(uStack_4a9,local_4b0) + 0x10)) {
        pppppppppppuVar61 = (undefined ***********)local_4b8[-1];
      }
      local_530[0] = (undefined ***********)0x1400175ae;
      pvVar17 = GetProcessHeap();
      local_530[0] = (undefined ***********)0x1400175b9;
      (*(code *)puVar70)(pvVar17,0,pppppppppppuVar61);
    }
    local_530[0] = (undefined ***********)0x1400175bf;
    pvVar17 = GetProcessHeap();
    local_530[0] = (undefined ***********)0x1400175cb;
    (*(code *)puVar70)(pvVar17,0);
  }
  if (pppppppppppuVar22 == (undefined ***********)0x0) {
    return (undefined *********)(undefined ***********)0x0;
  }
  goto LAB_140017449;
code_r0x000140016bf8:
  while( true ) {
    ppppppppppppuVar49 = (undefined ************)local_530[1];
    if ((int)unaff_RBX == 0x5c) goto LAB_140016c0b;
    unaff_RSI = (undefined ************)((longlong)unaff_RSI + 1);
    unaff_RDI = (char *)((longlong)unaff_RDI + -1);
    bVar76 = unaff_RSI == (undefined ************)0x1;
    ppppppppppppuVar3 = (undefined ************)local_530[1];
switchD_140011465_caseD_44:
    ppppppppppppuVar48 = ppppppppppppuVar3;
    cVar26 = SUB81(ppppppppppppuVar30,0);
    if (bVar76) break;
LAB_140016bf0:
    unaff_RBX = (undefined ************)(ulonglong)(byte)*unaff_RDI;
    ppppppppppppuVar49 = ppppppppppppuVar48;
    local_530[1] = (undefined ***********)ppppppppppppuVar48;
    if ((code)*unaff_RDI == (code)0x2f) goto LAB_140016c0b;
  }
  goto LAB_140016c29;
LAB_140016c0b:
  param_4 = (uint *)((longlong)param_4 + (1 - (longlong)unaff_RSI));
  if (hHeap < param_4) {
LAB_140016d6d:
    ppppppppppppuVar49[0xffffffffffffffff] = (undefined ***********)0x140016d7f;
    uVar18 = FUN_14001d160(param_4,hHeap,&PTR_s_library_std_src_path_rs_1400222e0);
    ppppppppppppuVar49[0xffffffffffffffff] = (undefined ***********)0x140016d93;
    FUN_14001d160(2,uVar18,&PTR_s_library_std_src_path_rs_1400222b0);
    UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
    pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
    return pppppppppuVar21;
  }
  UNRECOVERED_JUMPTABLE = (undefined ************)0x1;
  in_R11 = (undefined ***********)((longlong)in_R11 + (longlong)param_4);
switchD_140011465_caseD_41:
  puVar65 = (uint *)in_R11;
  cVar26 = SUB81(ppppppppppppuVar30,0);
  goto LAB_140016c29;
code_r0x00014001682e:
  unaff_RBX = (undefined ************)0x2;
  uVar28 = (uint)puVar65;
  ppppppppppppuVar42 = ppppppppppppuVar46;
  in_R11 = (undefined ***********)param_4;
  if ((2 < uVar28) && (uVar28 != 5)) {
    if (uVar28 != 6) {
      *(code *)hHeap_00 = (code)0x6;
      return (undefined *********)hHeap;
    }
    in_R11 = (undefined ***********)(undefined ************)0x0;
    if ((undefined ***********)param_4 != (undefined ***********)0x0) {
      hHeap = (undefined ***********)(ulonglong)(byte)*(code *)unaff_RSI;
      ppppppppppppuVar44 = ppppppppppppuVar46;
      if (((undefined ***********)param_4 == (undefined ***********)0x1) ||
         (*(code *)unaff_RSI != (code)0x2e)) {
LAB_14001695e:
        bVar75 = (undefined ************)param_4 == (undefined ************)0x1;
        unaff_RSI = (undefined ************)pppppppppppuVar22;
        in_R11 = (undefined ***********)param_4;
code_r0x000140016968:
        ppppppppppppuVar42 = ppppppppppppuVar44;
        if (bVar75) {
code_r0x000140016971:
          unaff_RSI = (undefined ************)pppppppppppuVar22;
          ppppppppppppuVar42 = ppppppppppppuVar44;
          ppppppppppppuVar45 = ppppppppppppuVar44;
          in_R11 = (undefined ***********)param_4;
          pppppppppppuVar22 = (undefined ***********)unaff_RSI;
          if ((char)hHeap == '.') goto LAB_14001697c;
        }
      }
      else {
        hHeap = (undefined ***********)(ulonglong)(byte)*(code *)((longlong)unaff_RSI + 1);
        ppppppppppppuVar45 = ppppppppppppuVar46;
        if (*(code *)((longlong)unaff_RSI + 1) == (code)0x2f) goto LAB_14001697c;
code_r0x000140016892:
        ppppppppppppuVar42 = ppppppppppppuVar45;
        in_R11 = (undefined ***********)param_4;
        pppppppppppuVar22 = (undefined ***********)unaff_RSI;
        if ((int)hHeap == 0x5c) goto LAB_14001697c;
      }
    }
  }
  goto LAB_140016760;
switchD_14001596d_caseD_15:
  ppppppppppppuVar45 = ppppppppppppuVar46;
  if (ppppppppppppuStack_468 != (undefined ************)0x0) {
    *(undefined ************)unaff_RDI = (undefined ***********)((longlong)pppppppppppuVar22 + 1);
    *(undefined ************)((longlong)unaff_RDI + 8) =
         (undefined ***********)((longlong)ppppppppppppuStack_468 + -1);
    *(code *)hHeap_00 = (code)0x6;
    return (undefined *********)hHeap;
  }
  goto LAB_140016ad0;
LAB_1400168d1:
  ppppppppppppuVar60 = (undefined ************)0x1;
joined_r0x0001400168d9:
  in_R11 = (undefined ***********)param_4;
  if (UNRECOVERED_JUMPTABLE == (undefined ************)0x0) {
    ppppppppppppuVar30 = (undefined ************)((longlong)param_4 - (longlong)ppppppppppppuVar60);
    ppppppppppppuVar47 = ppppppppppppuVar42;
    if (param_4 < ppppppppppppuVar60) goto LAB_140016aa0;
    unaff_RSI = (undefined ************)((longlong)unaff_RSI + (longlong)ppppppppppppuVar60);
    *(undefined *************)unaff_RDI = unaff_RSI;
    *(undefined *************)((longlong)unaff_RDI + 8) = ppppppppppppuVar30;
    unaff_RBX = (undefined ************)0x2;
    in_R11 = (undefined ***********)ppppppppppppuVar30;
    goto LAB_140016760;
  }
  bVar76 = UNRECOVERED_JUMPTABLE == (undefined ************)0x2;
  ppppppppppppuVar32 = ppppppppppppuVar42;
  pppppppppppuVar22 = (undefined ***********)unaff_RSI;
switchD_140011465_caseD_34:
  ppppppppppppuVar43 = ppppppppppppuVar32;
  ppppppppppppuStack_458 = ppppppppppppuVar60;
  if (!bVar76) {
code_r0x0001400168e5:
    ppppppppppppuVar47 = ppppppppppppuVar43;
    ppppppppppppuStack_460 = UNRECOVERED_JUMPTABLE;
    if (UNRECOVERED_JUMPTABLE != (undefined ************)0x1) goto switchD_14001596d_caseD_1c;
    hHeap = (undefined ***********)((ulonglong)pppppppppppuStack_4c0 >> 0x20 & 0xff);
    if (*(code *)pppppppppppuVar22 != (code)0x2e) {
      hHeap = (undefined ***********)0x9;
    }
    goto switchD_14001596d_caseD_13;
  }
  hHeap = (undefined ***********)0x0;
  bVar76 = *(code *)((longlong)pppppppppppuVar22 + 1) == (code)0x2e &&
           *(code *)pppppppppppuVar22 == (code)0x2e;
  ppppppppppppuVar42 = ppppppppppppuVar32;
  ppppppppppppuStack_460 = UNRECOVERED_JUMPTABLE;
  goto switchD_14001596d_caseD_d;
LAB_1400159cf:
  uStack_478 = uStack_3f8;
  pppppppppppuStack_488 = pppppppppppuStack_408;
  uStack_480 = uStack_400;
  uStack_479 = uStack_3f9;
  local_498 = pppppppppppuStack_418;
  pppppppppppuStack_490 = uStack_410;
  ppppppppppppuVar38 = local_530 + 1;
  if (bVar58 != 2) {
    if (bVar23 != 6) {
      uStack_378 = (undefined1)uStack_3f8;
      uStack_377 = (undefined6)((uint7)uStack_3f8 >> 8);
      bStack_388 = (byte)pppppppppppuStack_408;
      uStack_387._0_7_ = (undefined7)((ulonglong)pppppppppppuStack_408 >> 8);
      uStack_387._7_1_ = (undefined1)uStack_400;
      uStack_37f = (undefined6)((uint7)uStack_400 >> 8);
      uStack_379 = uStack_3f9;
      uStack_398._0_1_ = (byte)pppppppppppuStack_418;
      uStack_398._1_1_ = (char)((ulonglong)pppppppppppuStack_418 >> 8);
      uStack_398._2_2_ = (undefined2)((ulonglong)pppppppppppuStack_418 >> 0x10);
      uStack_398._4_4_ = (undefined4)((ulonglong)pppppppppppuStack_418 >> 0x20);
      uStack_390 = SUB84(uStack_410,0);
      uStack_38c = (uint)((ulonglong)uStack_410 >> 0x20);
    }
    pppppppppppuStack_3f0 = pppppppppppuVar22;
    ppppppppppppuStack_3e8 = (undefined ************)_Size;
    bStack_3e0 = bVar23;
    uStack_3df = CONCAT22(uStack_398._2_2_,CONCAT11(uStack_398._1_1_,(byte)uStack_398));
    uStack_3db = uStack_398._4_4_;
    uStack_3d7 = uStack_390;
    uStack_3d3 = uStack_38c;
    uVar28 = uStack_3d3;
    uStack_3cf = (undefined7)CONCAT71((undefined7)uStack_387,bStack_388);
    uStack_3c8 = (undefined1)((uint7)(undefined7)uStack_387 >> 0x30);
    uStack_3c7 = CONCAT61(uStack_37f,uStack_387._7_1_);
    uStack_3c0 = uStack_379;
    uStack_3bf = (undefined7)(CONCAT62(uStack_377,CONCAT11(uStack_378,uStack_379)) >> 8);
    bStack_3b6 = bVar58;
    bVar6 = (byte)uStack_3a0;
    uStack_3b8 = CONCAT11(cVar8,bVar6);
    if (bVar6 == 2) {
      if ((undefined ************)_Size == (undefined ************)0x0) {
        _Size = (uint *)0x0;
      }
      else {
        pppppppppppuVar61 = pppppppppppuVar22;
        if (bVar23 < 3) {
          pppppppppppuVar61 = (undefined ***********)((longlong)pppppppppppuVar22 + (longlong)_Size)
          ;
          do {
            ppppppppppppuVar37 = (undefined ************)0x0;
            while (*(code *)((longlong)pppppppppppuVar22 + (longlong)ppppppppppppuVar37) !=
                   (code)0x5c) {
              ppppppppppppuVar37 = (undefined ************)((longlong)ppppppppppppuVar37 + 1);
              if ((undefined ************)_Size == ppppppppppppuVar37) goto LAB_140015b11;
            }
            if (ppppppppppppuVar37 != (undefined ************)0x0) goto LAB_140015b11;
            pppppppppppuVar22 = (undefined ***********)((longlong)pppppppppppuVar22 + 1);
            _Size = (uint *)((longlong)_Size + -1);
          } while ((undefined ************)_Size != (undefined ************)0x0);
        }
        else {
          do {
            ppppppppppppuVar37 = (undefined ************)0x0;
            do {
              if ((*(code *)((longlong)pppppppppppuVar61 + (longlong)ppppppppppppuVar37) ==
                   (code)0x2f) ||
                 (*(code *)((longlong)pppppppppppuVar61 + (longlong)ppppppppppppuVar37) ==
                  (code)0x5c)) {
                lVar69 = 1;
                lVar16 = 0;
                if (ppppppppppppuVar37 != (undefined ************)0x0) goto LAB_140015aed;
                goto LAB_140015afa;
              }
              ppppppppppppuVar37 = (undefined ************)((longlong)ppppppppppppuVar37 + 1);
            } while ((undefined ************)_Size != ppppppppppppuVar37);
            lVar69 = 0;
            ppppppppppppuVar37 = (undefined ************)_Size;
            if ((undefined ************)_Size == (undefined ************)0x0) {
              lVar16 = 0;
            }
            else {
LAB_140015aed:
              pppppppppppuVar22 = pppppppppppuVar61;
              if ((ppppppppppppuVar37 != (undefined ************)0x1) ||
                 (lVar16 = 1, *(code *)pppppppppppuVar61 != (code)0x2e)) goto LAB_140015b11;
            }
LAB_140015afa:
            ppppppppppppuVar37 = (undefined ************)(lVar16 + lVar69);
            if (_Size < ppppppppppppuVar37) {
              local_530[0] = (undefined ***********)0x140015ff2;
              FUN_14001d160(ppppppppppppuVar37,_Size,&PTR_s_library_std_src_path_rs_1400222f8);
              goto LAB_140016003;
            }
            pppppppppppuVar61 =
                 (undefined ***********)((longlong)pppppppppppuVar61 + (longlong)ppppppppppppuVar37)
            ;
            _Size = (uint *)((longlong)_Size - (longlong)ppppppppppppuVar37);
          } while ((undefined ************)_Size != (undefined ************)0x0);
        }
        _Size = (uint *)0x0;
        pppppppppppuVar22 = pppppppppppuVar61;
LAB_140015b11:
        pppppppppppuStack_3f0 = pppppppppppuVar22;
        ppppppppppppuStack_3e8 = (undefined ************)_Size;
      }
    }
    ppppppppppppuVar38 = local_530 + 1;
    pppppppppppuVar22 = pppppppppppuStack_3f0;
    if (cVar8 == '\x02') {
      hHeap = (undefined ***********)(CONCAT71(uStack_3bf,uStack_379) + 1);
      if (CONCAT71(uStack_3bf,uStack_379) == 0) {
        hHeap = (undefined ***********)0x0;
      }
      if (bVar6 < 2) {
        unaff_RBX = (undefined ************)(ulonglong)(bVar23 < 5 | bVar58);
        pppppppppppuVar61 = (undefined ***********)(ulonglong)(bVar23 == 6 || bVar6 != 0);
        uStack_3d3._3_1_ = (undefined1)(uStack_38c >> 0x18);
        hHeap_00 = (uint *)CONCAT71(uStack_3cf,uStack_3d3._3_1_);
        puStack_430 = hHeap_00 + 1;
        uStack_3d3 = uVar28;
switchD_140011465_caseD_2c:
        lStack_428 = (longlong)hHeap_00 + (longlong)hHeap + 2;
        lStack_420 = (longlong)(hHeap_00 + 2) + (longlong)hHeap;
        unaff_RSI = (undefined ************)((ulonglong)unaff_RSI & 0xff);
        uStack_438 = (ulonglong)puVar70 & 0xff;
        puVar70 = (uint *)&pppppppppppuStack_3f0;
        ppppppppppppuVar40 = local_530 + 1;
        ppppppppppppuVar37 = local_530 + 1;
        hHeap_00 = _Size;
        if (((ulonglong)unaff_RBX & 1) != 0) goto LAB_140015c07;
        do {
          if ((char)pppppppppppuVar61 == '\0') {
            ppppppppppppuVar20 = (undefined ************)0x2;
            if (_Size < (undefined ************)0x2) {
              ppppppppppppuVar40[0xffffffffffffffff] = (undefined ***********)0x140016003;
              FUN_14001d160(2,_Size,&PTR_s_library_std_src_path_rs_1400222b0);
              goto LAB_140016003;
            }
          }
          else {
            ppppppppppppuVar20 = (undefined ************)0x0;
          }
          ppppppppppppuVar37 = ppppppppppppuVar40;
          hHeap_00 = _Size;
          if (ppppppppppppuVar20 == (undefined ************)_Size) goto LAB_140015c07;
          ppppppppppppuVar30 =
               (undefined ************)
               ((code *)((longlong)pppppppppppuVar22 + (longlong)ppppppppppppuVar20) + 1);
          hHeap = (undefined ***********)
                  (ulonglong)
                  (ppppppppppppuVar30 ==
                  (undefined ************)((longlong)pppppppppppuVar22 + (longlong)_Size));
          hHeap_00 = (uint *)(ulonglong)
                             (byte)*(code *)((longlong)pppppppppppuVar22 +
                                            (longlong)ppppppppppppuVar20);
          bVar76 = *(code *)((longlong)pppppppppppuVar22 + (longlong)ppppppppppppuVar20) ==
                   (code)0x2e;
          ppppppppppppuVar39 = ppppppppppppuVar40;
          puVar71 = (uint *)pppppppppppuVar61;
switchD_140011465_caseD_26:
          if (bVar76 && (char)hHeap == '\0') {
            hHeap = (undefined ***********)(ulonglong)(byte)*(code *)ppppppppppppuVar30;
            ppppppppppppuVar41 = ppppppppppppuVar39;
switchD_140011465_caseD_2b:
            hHeap_00 = (uint *)(ulonglong)((char)hHeap == '\\');
            hHeap = (undefined ***********)(ulonglong)((char)hHeap == '/');
            ppppppppppppuVar4 = ppppppppppppuVar41;
switchD_140011465_caseD_2a:
            ppppppppppppuVar40 = ppppppppppppuVar4;
            piVar19 = (int *)(ulonglong)(byte)((byte)hHeap | (byte)hHeap_00);
            pppppppppppuVar61 = (undefined ***********)puVar71;
          }
          else {
            bVar75 = (char)hHeap_00 == '.';
            ppppppppppppuVar40 = ppppppppppppuVar39;
            pppppppppppuVar61 = (undefined ***********)puVar71;
code_r0x000140015bf2:
            piVar19 = (int *)(ulonglong)((byte)hHeap & bVar75);
          }
LAB_140015c09:
          while( true ) {
            if ((char)uStack_3a0 == '\0') goto LAB_140015c67;
            ppppppppppppuVar38 = ppppppppppppuVar40;
            if (_Size <= (undefined ************)(((ulonglong)piVar19 & 0xff) + (longlong)unaff_RSI)
               ) goto LAB_140015ced;
            *(undefined8 *)((longlong)ppppppppppppuVar40 + -8) = 0x140015c35;
            FUN_140016b00(&uStack_398,(longlong *)puVar70);
            if ((char)uStack_390 != '\n') goto LAB_140015ced;
            hHeap_00 = (uint *)((longlong)_Size -
                               CONCAT44(uStack_398._4_4_,
                                        CONCAT22(uStack_398._2_2_,
                                                 CONCAT11(uStack_398._1_1_,(byte)uStack_398))));
            if (_Size < (undefined ************)
                        CONCAT44(uStack_398._4_4_,
                                 CONCAT22(uStack_398._2_2_,
                                          CONCAT11(uStack_398._1_1_,(byte)uStack_398))))
            goto LAB_140015f88;
            ppppppppppppuStack_3e8 = (undefined ************)hHeap_00;
            ppppppppppppuVar37 = ppppppppppppuVar40;
            _Size = hHeap_00;
            if (((ulonglong)unaff_RBX & 1) == 0) break;
LAB_140015c07:
            piVar19 = (int *)0x0;
            ppppppppppppuVar40 = ppppppppppppuVar37;
            _Size = hHeap_00;
          }
        } while( true );
      }
      if ((undefined ************)_Size != (undefined ************)0x0) {
        puVar71 = (uint *)&pppppppppppuStack_3f0;
        unaff_RBX = (undefined ************)&uStack_398;
        goto LAB_140015cba;
      }
LAB_140015cea:
      _Size = (uint *)0x0;
      ppppppppppppuVar38 = local_530 + 1;
    }
LAB_140015ced:
    ppppppppppppuVar74 = (undefined ************)_Size;
    if (pppppppppppuVar22 != (undefined ***********)0x0) {
      ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015d04;
      FUN_140009c40(&uStack_398,(longlong)pppppppppppuVar22,(ulonglong)_Size);
      if (CONCAT22(uStack_398._2_2_,CONCAT11(uStack_398._1_1_,(byte)uStack_398)) != 1) {
        uStack_470 = CONCAT44(uStack_38c,uStack_390);
        ppppppppppppuStack_468 = (undefined ************)CONCAT71((undefined7)uStack_387,bStack_388)
        ;
        pppppppppppuStack_3f0 = (undefined ***********)&DAT_14002265c;
        ppppppppppppuStack_3e8 = (undefined ************)FUN_140009b40;
        bStack_3e0 = (byte)&uStack_470;
        uStack_3df = (undefined4)((ulonglong)&uStack_470 >> 8);
        uStack_3db = CONCAT13(0xd0,(int3)((ulonglong)&uStack_470 >> 0x28));
        uStack_3d7 = 0x1400120;
        uStack_3d3 = uStack_3d3 & 0xff000000;
        uStack_398._0_1_ = 0x60;
        uStack_398._1_1_ = '&';
        uStack_398._2_2_ = 0x4002;
        uStack_398._4_4_ = 1;
        uStack_390 = 2;
        uStack_38c = 0;
        uStack_378 = 0;
        uStack_377 = 0;
        uStack_371 = 0;
        bStack_388 = (byte)&pppppppppppuStack_3f0;
        uStack_387._0_7_ = (undefined7)((ulonglong)&pppppppppppuStack_3f0 >> 8);
        uStack_387._7_1_ = 2;
        uStack_37f = 0;
        uStack_379 = 0;
        uVar18 = *puStack_3b0;
        lVar16 = puStack_3b0[1];
        ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015f5e;
        uVar18 = FUN_140009150(uVar18,lVar16,&uStack_398);
        uVar28 = (uint)uVar18;
LAB_140015e86:
        uVar14 = (ulonglong)uVar28;
LAB_140015e89:
        if ((uStack_3a8 & 0x7fffffffffffffff) != 0) {
          *(undefined8 *)((longlong)ppppppppppppuVar38 + -8) = 0x140015e9e;
          pvVar17 = GetProcessHeap();
          *(undefined8 *)((longlong)ppppppppppppuVar38 + -8) = 0x140015eb0;
          HeapFree(pvVar17,0,pppppppppppuStack_350);
        }
        return (undefined *********)(uVar14 & 0xffffffff);
      }
    }
  }
LAB_140015d11:
  UNRECOVERED_JUMPTABLE_01 = (code *)((longlong)pppppppppppuStack_350 + (longlong)unaff_RDI);
  uVar18 = *puStack_3b0;
  lVar16 = puStack_3b0[1];
  ppppppppppppuVar37 = (undefined ************)0x0;
  uVar14 = CONCAT71((int7)((ulonglong)ppppppppppppuVar74 >> 8),1);
LAB_140015d2f:
  ppppppppppppuVar20 = (undefined ************)unaff_RDI;
  if (ppppppppppppuVar37 != (undefined ************)unaff_RDI) {
    pcVar33 = (code *)((longlong)pppppppppppuStack_350 + (longlong)ppppppppppppuVar37);
    UNRECOVERED_JUMPTABLE_00 = ppppppppppppuVar37;
    pcVar68 = pcVar33;
    do {
      pcVar67 = pcVar68 + 1;
      cVar26 = *pcVar68;
      lVar69 = 1;
      ppppppppppppuVar20 = ppppppppppppuVar37;
      if ((char)cVar26 < '\0') {
        if ((byte)cVar26 < 0xe0) {
          if (pcVar67 != UNRECOVERED_JUMPTABLE_01) {
            pcVar67 = pcVar68 + 2;
          }
          lVar69 = 2;
        }
        else if (cVar26 == (code)0xed) {
          if ((pcVar67 == UNRECOVERED_JUMPTABLE_01) || (pcVar68 + 2 == UNRECOVERED_JUMPTABLE_01))
          break;
          if (0x9f < (byte)pcVar68[1]) goto LAB_140015df6;
          pcVar67 = pcVar68 + 3;
          lVar69 = 3;
        }
        else {
          pcVar68 = pcVar68 + 2;
          if (pcVar67 == UNRECOVERED_JUMPTABLE_01) {
            pcVar68 = pcVar67;
          }
          pcVar67 = pcVar68 + (pcVar68 != UNRECOVERED_JUMPTABLE_01);
          lVar69 = 3;
          if (0xef < (byte)cVar26) {
            pcVar67 = pcVar67 + (pcVar67 != UNRECOVERED_JUMPTABLE_01);
            lVar69 = 4;
          }
        }
      }
      UNRECOVERED_JUMPTABLE_00 =
           (undefined ************)((longlong)UNRECOVERED_JUMPTABLE_00 + lVar69);
      pcVar68 = pcVar67;
      if (pcVar67 == UNRECOVERED_JUMPTABLE_01) break;
    } while( true );
  }
  UNRECOVERED_JUMPTABLE_01 =
       (code *)((longlong)pppppppppppuStack_350 + (longlong)ppppppppppppuVar20);
  if (ppppppppppppuVar20 == (undefined ************)0x0) {
    ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015e86;
    uVar7 = FUN_140008ce0(puStack_3b0,(byte *)UNRECOVERED_JUMPTABLE_01,
                          (byte *)((longlong)unaff_RDI - (longlong)ppppppppppppuVar20));
    uVar28 = (uint)CONCAT71(extraout_var,uVar7);
  }
  else {
    pcVar68 = *(code **)(lVar16 + 0x18);
    ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015e75;
    uVar28 = (*pcVar68)(uVar18,UNRECOVERED_JUMPTABLE_01,
                        (byte *)((longlong)unaff_RDI - (longlong)ppppppppppppuVar20));
  }
  goto LAB_140015e86;
LAB_140015df6:
  if (UNRECOVERED_JUMPTABLE_00 < ppppppppppppuVar37) {
    ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015fcd;
    FUN_14001d3d0(ppppppppppppuVar37,UNRECOVERED_JUMPTABLE_00,
                  &PTR_s_library_std_src_sys_common_wtf8__140022680);
    goto LAB_140016003;
  }
  if (unaff_RDI < UNRECOVERED_JUMPTABLE_00) {
    ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015fe1;
    FUN_14001d1e0(UNRECOVERED_JUMPTABLE_00,unaff_RDI,
                  &PTR_s_library_std_src_sys_common_wtf8__140022680);
    goto LAB_140016003;
  }
  pcVar68 = *(code **)(lVar16 + 0x18);
  ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015e15;
  cVar8 = (*pcVar68)(uVar18,pcVar33,
                     (longlong)UNRECOVERED_JUMPTABLE_00 - (longlong)ppppppppppppuVar37);
  if (cVar8 != '\0') goto LAB_140015e89;
  ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015e2c;
  cVar8 = (*pcVar68)(uVar18,&DAT_140022698,3);
  if (cVar8 != '\0') goto LAB_140015e89;
  ppppppppppppuVar37 = (undefined ************)((longlong)UNRECOVERED_JUMPTABLE_00 + 3);
  if (unaff_RDI < ppppppppppppuVar37) goto code_r0x000140015e43;
  goto LAB_140015d2f;
code_r0x000140015e43:
  ppppppppppppuVar38[0xffffffffffffffff] = (undefined ***********)0x140015e55;
  FUN_14001d160(ppppppppppppuVar37,unaff_RDI,&PTR_s_library_std_src_sys_common_wtf8__1400226a0);
  goto LAB_140016003;
code_r0x000140011432:
  puVar15 = local_78 + 1;
  local_530[0] = (undefined ***********)0x10;
  goto LAB_1400112c3;
switchD_14001596d_caseD_b4:
  UNRECOVERED_JUMPTABLE_01 =
       (code *)((longlong)(int)*(uint *)((longlong)hHeap_00 + (longlong)ppppppppppppuStack_468 * 4)
               + (longlong)hHeap_00);
                    /* WARNING: Could not recover jumptable at 0x00014001994d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pppppppppuVar21 =
       (undefined *********)(*UNRECOVERED_JUMPTABLE_01)(hHeap_00,UNRECOVERED_JUMPTABLE_01);
  return pppppppppuVar21;
switchD_14001596d_caseD_37:
  local_530[0] = (undefined ***********)0x140018e5c;
  (*(code *)hHeap)(UNRECOVERED_JUMPTABLE_00);
LAB_140018e5c:
  pvVar62 = (LPVOID)CONCAT17(local_4a8._7_1_,(undefined7)local_4a8);
  unaff_RSI = (undefined ************)CONCAT17(uStack_4a9,local_4b0);
  if (local_4a0[1] != 0) {
    if (0x10 < (ulonglong)local_4a0[2]) {
      pvVar62 = *(LPVOID *)((longlong)pvVar62 + -8);
    }
LAB_140018e7a:
    local_530[0] = (undefined ***********)0x140018e80;
    pvVar17 = GetProcessHeap();
    local_530[0] = (undefined ***********)0x140018e8e;
    HeapFree(pvVar17,0,pvVar62);
  }
  local_530[0] = (undefined ***********)0x140018e94;
  pvVar17 = GetProcessHeap();
  local_530[0] = (undefined ***********)0x140018ea2;
  BVar13 = HeapFree(pvVar17,0,unaff_RSI);
  return (undefined *********)CONCAT44(extraout_var_03,BVar13);
switchD_14001596d_caseD_2f:
  while( true ) {
    LOCK();
    bVar75 = (uint)hHeap == *(uint *)pppppppppppuVar61;
    if (bVar75) {
      *(uint *)pppppppppppuVar61 = (uint)ppppppppppppuStack_468;
    }
    else {
      hHeap = (undefined ***********)(ulonglong)*(uint *)pppppppppppuVar61;
    }
    UNLOCK();
    ppppppppppppuVar57 = ppppppppppppuVar37;
code_r0x00014001dcc7:
    ppppppppppppuVar56 = ppppppppppppuVar55;
    ppppppppppppuVar37 = ppppppppppppuVar57;
    if (bVar75) break;
LAB_14001dcc9:
    uVar28 = (uint)hHeap;
    uVar64 = uVar28 & 3;
    ppppppppppppuVar37 = ppppppppppppuVar57;
    if (1 < uVar64) {
      if (uVar64 != 2) {
        return (undefined *********)hHeap;
      }
      ppppppppppppuVar20 = ppppppppppppuStack_450;
      UNRECOVERED_JUMPTABLE_00 = ppppppppppppuStack_458;
      if (((ulonglong)hHeap & 4) == 0) goto code_r0x00014001dce1;
      goto LAB_14001dcf5;
    }
    ppppppppppppuStack_468 = (undefined ************)(ulonglong)(uVar28 & 4 | 2);
    puVar65 = (uint *)(ulonglong)uVar64;
  }
LAB_14001dd1e:
  ppppppppppppuVar37[-1] = pppppppppppuVar61;
  *(uint *)(ppppppppppppuVar37 + -7) = 3;
  *(bool *)((longlong)ppppppppppppuVar37 + -0x34) = (int)puVar65 == 1;
  pppppppppppuVar22 = ppppppppppppuStack_458[4];
  ppppppppppppuVar56[0xffffffffffffffff] = (undefined ***********)0x14001dd3f;
  (*(code *)pppppppppppuVar22)(unaff_RDI,ppppppppppppuVar37 + -7);
  LOCK();
  uVar28 = *(uint *)ppppppppppppuVar37[-1];
  *(uint *)ppppppppppppuVar37[-1] = *(uint *)(ppppppppppppuVar37 + -7);
  pppppppppppuVar22 = (undefined ***********)(ulonglong)uVar28;
  UNLOCK();
  if ((uVar28 & 4) != 0) {
    ppppppppppppuVar56[0xffffffffffffffff] = (undefined ***********)0x14001dd52;
    pppppppppppuVar22 = (undefined ***********)WakeByAddressAll();
  }
  return (undefined *********)pppppppppppuVar22;
switchD_140011465_caseD_56:
  ppppppppppppuVar52 = (undefined ************)auStackY_5b0;
  ppppppppppppuVar37 = (undefined ************)&local_560;
  local_560 = (undefined ************)0xfffffffffffffffe;
  ppppppppppppuStack_458 = (undefined ************)((longlong)hHeap_00 + 0x19);
  hHeap = (undefined ***********)0x0;
  ppppppppppppuStack_450 = (undefined ************)0xffffffff00000003;
  puVar71 = (uint *)0x600000002;
  _Size = &UINT_14002452c;
  local_568 = (undefined ************)hHeap_00;
  ppppppppppppuStackY_558 = unaff_RBX;
  pppppppppppuStackY_550 = (undefined ***********)unaff_RDI;
  ppppppppppppuStackY_548 = unaff_RSI;
  pppppppppppuStackY_540 = pppppppppppuVar22;
  ppppppppppppuStackY_538 = (undefined ************)puVar70;
  local_530[0] = (undefined ***********)unaff_RSI;
  while( true ) {
    ppppppppppppuVar37[-2] = hHeap;
    unaff_RBX = ppppppppppppuStack_450;
    ppppppppppppuVar51 = ppppppppppppuVar52;
    unaff_RSI = ppppppppppppuStack_458;
code_r0x0001400189d4:
    pppppppppppuVar22 = *(undefined ************)((longlong)hHeap_00 + 0x10);
    unaff_RDI = (char *)((longlong)pppppppppppuVar22 - (longlong)hHeap);
    if (pppppppppppuVar22 < hHeap ||
        (undefined ************)unaff_RDI == (undefined ************)0x0) {
      if (hHeap == (undefined ***********)0x0) {
        return (undefined *********)0x0;
      }
      pppppppppppuVar61 = (undefined ***********)0x0;
      ppuVar31 = (undefined **)0x0;
      if (pppppppppppuVar22 < hHeap) goto LAB_140018b6e;
      goto LAB_140018b56;
    }
    *(code *)((longlong)hHeap_00 + 0x18) = (code)0x1;
    UNRECOVERED_JUMPTABLE_00 =
         (undefined ************)
         ((longlong)*(undefined ************)((longlong)hHeap_00 + 8) + (longlong)hHeap);
    ppppppppppppuVar51[0xffffffffffffffff] = (undefined ***********)0x1400189ff;
    uVar18 = FUN_140017720(0xfffffff5,(undefined ***)UNRECOVERED_JUMPTABLE_00,
                           (undefined ***)unaff_RDI,(undefined ***)unaff_RSI);
    hHeap = (undefined ***********)(ulonglong)((byte)uVar18 & 1);
    ppppppppppppuStack_468 = UNRECOVERED_JUMPTABLE_00;
    ppppppppppppuStack_450 = unaff_RBX;
    ppppppppppppuVar52 = ppppppppppppuVar51;
    ppppppppppppuStack_458 = unaff_RSI;
switchD_14001596d_caseD_36:
    bVar23 = (undefined ***********)
             ((ulonglong)UNRECOVERED_JUMPTABLE_00 & (ulonglong)ppppppppppppuStack_450) ==
             (undefined ***********)puVar71 & (byte)hHeap;
    if (bVar23 == 0) {
      unaff_RDI = (char *)ppppppppppppuStack_468;
    }
    *(undefined1 *)(ppppppppppppuVar37[-1] + 3) = 0;
    if (bVar23 != (byte)hHeap) {
                    /* WARNING: Could not recover jumptable at 0x000140018a30. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      pppppppppuVar21 =
           (undefined *********)
           (*(code *)((longlong)*(int *)((longlong)_Size + (ulonglong)((uint)unaff_RDI & 3) * 4) +
                     (longlong)_Size))();
      return pppppppppuVar21;
    }
    if ((undefined ************)unaff_RDI == (undefined ************)0x0) break;
    hHeap = (undefined ***********)((longlong)ppppppppppppuVar37[-2] + (longlong)unaff_RDI);
    hHeap_00 = (uint *)ppppppppppppuVar37[-1];
  }
  ppuVar31 = &PTR_s_failed_to_write_the_buffered_dat_140021b90;
  pppppppppppuVar29 = ppppppppppppuVar37[-1];
  hHeap = ppppppppppppuVar37[-2];
  if (hHeap != (undefined ***********)0x0) {
    pppppppppppuVar22 = (undefined ***********)pppppppppppuVar29[2];
    pppppppppppuVar61 = (undefined ***********)((longlong)pppppppppppuVar22 - (longlong)hHeap);
    ppppppppppppuVar51 = ppppppppppppuVar52;
    if (pppppppppppuVar22 < hHeap) {
LAB_140018b6e:
      *(undefined8 *)((longlong)ppppppppppppuVar51 + -8) = 0x140018b7d;
      FUN_14001d1e0(hHeap,pppppppppppuVar22,&DAT_140021738);
      UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
      pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
      return pppppppppuVar21;
    }
    pppppppppppuVar29[2] = (undefined **********)0x0;
    if (pppppppppppuVar61 != (undefined ***********)0x0) {
      _Dst = pppppppppppuVar29[1];
      ppppppppppppuVar52[0xffffffffffffffff] = (undefined ***********)0x140018b52;
      memmove(_Dst,(code *)((longlong)hHeap + (longlong)_Dst),(size_t)pppppppppppuVar61);
      hHeap_00 = (uint *)ppppppppppppuVar37[-1];
LAB_140018b56:
      *(undefined ************)((longlong)hHeap_00 + 0x10) = pppppppppppuVar61;
    }
  }
  return (undefined *********)ppuVar31;
switchD_14001596d_caseD_3b:
  local_530[0] = (undefined ***********)0x140019848;
  cVar8 = (**(code **)(*(longlong *)((longlong)unaff_RDI + 7) + 0x18))
                    (*(undefined8 *)((longlong)unaff_RDI + -1),&local_4c8);
  if (cVar8 != '\0') goto LAB_1400192c3;
code_r0x000140019850:
  local_530[0] = (undefined ***********)0x140019868;
  cVar8 = (*(code *)pppppppppppuStack_4c0[3])(local_4c8,",\n",2);
LAB_140019868:
  if (cVar8 == '\0') {
    if (((byte)*(code *)((longlong)unaff_RSI + 0x12) & 0x80) == 0) {
      pppppppppppuVar22 = *unaff_RSI;
      pppppppppppuVar61 = unaff_RSI[1];
      pcVar34 = " }";
      uVar18 = 2;
    }
    else {
      pppppppppppuVar22 = *unaff_RSI;
      pppppppppppuVar61 = unaff_RSI[1];
      pcVar34 = "}0";
      uVar18 = 1;
    }
    local_530[0] = (undefined ***********)0x1400194dc;
    uVar28 = (*(code *)pppppppppppuVar61[3])(pppppppppppuVar22,pcVar34,uVar18);
    unaff_RBX = (undefined ************)(ulonglong)uVar28;
  }
LAB_1400192c3:
  return (undefined *********)((ulonglong)unaff_RBX & 0xffffffff);
switchD_14001596d_caseD_1c:
  ppppppppppppuVar60 =
       (undefined ************)((longlong)ppppppppppppuStack_458 + (longlong)ppppppppppppuStack_460)
  ;
  hHeap = (undefined ***********)((longlong)param_4 - (longlong)ppppppppppppuVar60);
  UNRECOVERED_JUMPTABLE = ppppppppppppuStack_460;
  if (ppppppppppppuVar60 <= param_4) {
code_r0x0001400169ee:
    *(undefined ************)unaff_RDI =
         (undefined ***********)((longlong)ppppppppppppuVar60 + (longlong)pppppppppppuVar22);
    *(undefined ************)((longlong)unaff_RDI + 8) = hHeap;
    hHeap = (undefined ***********)CONCAT71((int7)((ulonglong)hHeap >> 8),9);
LAB_1400169fa:
    *(code *)hHeap_00 = SUB81(hHeap,0);
    *(undefined ************)((longlong)hHeap_00 + 8) = pppppppppppuVar22;
    *(undefined *************)((longlong)hHeap_00 + 0x10) = UNRECOVERED_JUMPTABLE;
    return (undefined *********)hHeap;
  }
LAB_140016aa0:
  *(undefined8 *)((longlong)ppppppppppppuVar47 + -8) = 0x140016ab2;
  pppppppppppuVar22 = (undefined ***********)param_4;
  FUN_14001d160(ppppppppppppuVar60,param_4,&PTR_s_library_std_src_path_rs_140022388);
  *(undefined8 *)((longlong)ppppppppppppuVar47 + -8) = 0x140016ac1;
  FUN_14001d1e0(pppppppppppuVar22,param_4,&PTR_s_library_std_src_path_rs_140022328);
  *(undefined8 *)((longlong)ppppppppppppuVar47 + -8) = 0x140016ad0;
  FUN_14001d160(in_R11,param_4,&PTR_s_library_std_src_path_rs_140022340);
  ppppppppppppuVar45 = ppppppppppppuVar47;
LAB_140016ad0:
  *(undefined8 *)((longlong)ppppppppppppuVar45 + -8) = 0x140016ae3;
  FUN_14001d160(1,0,&PTR_s_library_std_src_path_rs_140022370);
LAB_140016ae3:
  *(undefined8 *)((longlong)ppppppppppppuVar45 + -8) = 0x140016af6;
  FUN_14001d160(1,0,&PTR_s_library_std_src_path_rs_140022358);
  UNRECOVERED_JUMPTABLE_01 = (code *)swi(3);
  pppppppppuVar21 = (undefined *********)(*UNRECOVERED_JUMPTABLE_01)();
  return pppppppppuVar21;
switchD_140011465_caseD_11:
  do {
    ppppppppppppuStack_3e8 = ppppppppppppuVar5;
    _Size = hHeap_00;
    if (bVar76) goto LAB_140015cea;
LAB_140015cba:
    local_530[0] = (undefined ***********)0x140015cc5;
    FUN_140016b00((longlong *)unaff_RBX,(longlong *)puVar71);
    ppppppppppppuVar38 = local_530 + 1;
    if ((char)uStack_390 != '\n') goto LAB_140015ced;
    hHeap_00 = (uint *)((longlong)_Size -
                       CONCAT44(uStack_398._4_4_,
                                CONCAT22(uStack_398._2_2_,
                                         CONCAT11(uStack_398._1_1_,(byte)uStack_398))));
    bVar76 = (undefined ************)hHeap_00 == (undefined ************)0x0;
    ppppppppppppuVar5 = (undefined ************)hHeap_00;
  } while ((undefined ************)
           CONCAT44(uStack_398._4_4_,
                    CONCAT22(uStack_398._2_2_,CONCAT11(uStack_398._1_1_,(byte)uStack_398))) <= _Size
          );
LAB_140015f88:
  ppppppppppppuVar40[0xffffffffffffffff] = (undefined ***********)0x140015f97;
  FUN_14001d1e0(hHeap_00,_Size,&PTR_s_library_std_src_path_rs_140022310);
LAB_140016003:
                    /* WARNING: Does not return */
  UNRECOVERED_JUMPTABLE_01 = (code *)invalidInstructionException();
  (*UNRECOVERED_JUMPTABLE_01)();
  while( true ) {
    unaff_RSI = (undefined ************)((longlong)unaff_RSI + 1);
    unaff_RDI = (char *)((longlong)unaff_RDI + -1);
    if (unaff_RSI == (undefined ************)0x1) break;
LAB_140016bd0:
    ppppppppppppuVar49 = local_530 + 1;
    if ((code)*unaff_RDI == (code)0x5c) goto LAB_140016c0b;
  }
LAB_140016c29:
  hHeap = (undefined ***********)((longlong)hHeap - (longlong)param_4);
  if (hHeap == (undefined ***********)0x0) {
    local_500._1_1_ = (code)0xa;
  }
  else if (hHeap == (undefined ***********)0x2) {
    local_500._1_1_ =
         (code)((*(code *)((longlong)puVar65 + 1) == (code)0x2e && *(code *)puVar65 == (code)0x2e) ^
               9);
  }
  else {
    local_500._1_1_ = (code)0x9;
    if ((hHeap == (undefined ***********)0x1) && (*(code *)puVar65 == (code)0x2e)) {
      puVar65 = (uint *)(ulonglong)(2 < (byte)cVar26);
      local_500._1_1_ = (code)((2 < (byte)cVar26) * '\x03' + '\a');
    }
  }
  ppppppppppppuStack_460 =
       (undefined ************)((longlong)UNRECOVERED_JUMPTABLE + (longlong)hHeap);
  local_4f8 = (undefined ***********)hHeap_00;
  local_4f0 = (undefined ***********)puVar65;
switchD_14001596d_caseD_20:
  *local_4f8 = (undefined **********)ppppppppppppuStack_460;
  *(code *)(local_4f8 + 1) = local_500._1_1_;
  local_4f8[2] = (undefined **********)local_4f0;
  local_4f8[3] = (undefined **********)hHeap;
  return (undefined *********)hHeap;
}


// Function: FUN_1400120f0

longlong FUN_1400120f0(undefined8 param_1,longlong *param_2)

{
  code *pcVar1;
  undefined8 uVar2;
  HANDLE hHeap;
  undefined **local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 uStack_48;
  undefined8 local_38;
  longlong local_30;
  LPVOID local_28;
  LPVOID local_20;
  undefined8 *local_18;
  undefined8 local_10;
  
  local_10 = 0xfffffffffffffffe;
  local_30 = 0;
  local_38 = param_1;
  uVar2 = FUN_140009150(&local_38,0x1400218e8,param_2);
  if ((char)uVar2 == '\0') {
    if (((uint)local_30 & 3) != 1) {
      return 0;
    }
    local_28 = (LPVOID)(local_30 + -1);
    local_20 = *(LPVOID *)(local_30 + -1);
    local_18 = *(undefined8 **)(local_30 + 7);
    if ((code *)*local_18 != (code *)0x0) {
      (*(code *)*local_18)(local_20);
    }
    if (local_18[1] != 0) {
      FUN_14000b770(local_20,local_18[2]);
    }
    hHeap = GetProcessHeap();
    HeapFree(hHeap,0,local_28);
    return 0;
  }
  if (local_30 != 0) {
    return local_30;
  }
  local_68 = &PTR_s_a_formatting_trait_implementatio_140022158;
  local_60 = 1;
  local_58 = 8;
  local_50 = 0;
  uStack_48 = 0;
  FUN_14001d130(&local_68,&PTR_s_library_std_src_io_mod_rs_140022168);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_140012280

void FUN_140012280(longlong param_1)

{
  undefined8 *puVar1;
  HANDLE pvVar2;
  LPVOID lpMem;
  
  if (param_1 == 0) {
    return;
  }
  if (((uint)param_1 & 3) != 1) {
    return;
  }
  lpMem = *(LPVOID *)(param_1 + -1);
  puVar1 = *(undefined8 **)(param_1 + 7);
  if ((code *)*puVar1 != (code *)0x0) {
    (*(code *)*puVar1)(lpMem);
  }
  if (puVar1[1] != 0) {
    if (0x10 < (ulonglong)puVar1[2]) {
      lpMem = *(LPVOID *)((longlong)lpMem + -8);
    }
    pvVar2 = GetProcessHeap();
    HeapFree(pvVar2,0,lpMem);
  }
  pvVar2 = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x00014001235d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  HeapFree(pvVar2,0,(LPVOID)(param_1 + -1));
  return;
}


// Function: FUN_140012290

ulonglong FUN_140012290(void)

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  
  iVar1 = DAT_140029200;
  LOCK();
  DAT_140029200 = DAT_140029200 + -1;
  UNLOCK();
  uVar2 = iVar1 - 1U & 0xbfffffff;
  if (!SBORROW4(0,uVar2)) {
    return (ulonglong)-uVar2;
  }
  uVar3 = FUN_14001dae0((uint *)&DAT_140029200,iVar1 - 1U);
  return uVar3;
}


// Function: FUN_1400122c0

void FUN_1400122c0(undefined8 param_1,undefined *param_2)

{
  code *pcVar1;
  
  FUN_14000b7b0(param_1,param_2);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_1400122d0

void FUN_1400122d0(longlong param_1)

{
  undefined8 *puVar1;
  HANDLE pvVar2;
  LPVOID lpMem;
  
  if (((uint)param_1 & 3) != 1) {
    return;
  }
  lpMem = *(LPVOID *)(param_1 + -1);
  puVar1 = *(undefined8 **)(param_1 + 7);
  if ((code *)*puVar1 != (code *)0x0) {
    (*(code *)*puVar1)(lpMem);
  }
  if (puVar1[1] != 0) {
    if (0x10 < (ulonglong)puVar1[2]) {
      lpMem = *(LPVOID *)((longlong)lpMem + -8);
    }
    pvVar2 = GetProcessHeap();
    HeapFree(pvVar2,0,lpMem);
  }
  pvVar2 = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x00014001235d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  HeapFree(pvVar2,0,(LPVOID)(param_1 + -1));
  return;
}


// Function: FUN_1400123c0

void FUN_1400123c0(longlong *param_1,char *param_2,undefined8 param_3)

{
  char ***pppcVar1;
  code *pcVar2;
  undefined8 *lpMem;
  undefined8 uVar3;
  HANDLE pvVar4;
  longlong lVar5;
  LPVOID lpMem_00;
  undefined1 local_328 [512];
  undefined **local_128;
  undefined8 local_120;
  char ***local_118;
  undefined8 local_110;
  undefined8 local_108;
  char *local_f8;
  undefined8 local_f0;
  undefined1 *local_e8;
  undefined8 local_e0;
  ulonglong local_d8;
  char **local_d0;
  undefined1 *local_c8;
  char ***local_c0;
  undefined1 *local_b8;
  longlong lStack_b0;
  undefined1 *local_a8;
  char **local_a0;
  undefined1 *local_98;
  char ***local_90;
  undefined1 *local_88;
  longlong local_80;
  undefined1 *local_78;
  undefined1 **local_70;
  longlong local_68;
  undefined8 *local_60;
  undefined8 *local_58;
  LPVOID local_50;
  undefined8 local_48;
  
  local_48 = 0xfffffffffffffffe;
  local_f8 = "<unnamed>";
  if (param_2 != (char *)0x0) {
    local_f8 = param_2;
  }
  local_f0 = 9;
  if (param_2 != (char *)0x0) {
    local_f0 = param_3;
  }
  memset(local_328,0,0x200);
  local_e0 = 0x200;
  local_d8 = 0;
  pppcVar1 = (char ***)*param_1;
  lVar5 = param_1[1];
  local_98 = &LAB_1400120d0;
  local_88 = &LAB_140012030;
  local_78 = &LAB_1400120d0;
  local_128 = &PTR_DAT_140022898;
  local_120 = 4;
  local_108 = 0;
  local_118 = &local_a0;
  local_110 = 3;
  local_70 = &local_e8;
  local_68 = 0;
  local_e8 = local_328;
  local_a0 = &local_f8;
  local_90 = pppcVar1;
  local_80 = lVar5;
  uVar3 = FUN_140009150(&local_70,0x140021858,(longlong *)&local_128);
  if ((char)uVar3 == '\0') {
    if (((uint)local_68 & 3) == 1) {
      local_60 = (undefined8 *)(local_68 + -1);
      local_50 = *(LPVOID *)(local_68 + -1);
      local_58 = *(undefined8 **)(local_68 + 7);
      if ((code *)*local_58 != (code *)0x0) {
        (*(code *)*local_58)(local_50);
      }
      if (local_58[1] != 0) {
        FUN_14000b770(local_50,local_58[2]);
      }
      pvVar4 = GetProcessHeap();
      HeapFree(pvVar4,0,local_60);
    }
    if (0x200 < local_d8) {
      FUN_14001d1e0(local_d8,0x200,&PTR_s_library_std_src_panicking_rs_140022868);
      goto LAB_1400127ee;
    }
    lVar5 = (**(code **)(param_1[3] + 0x38))(param_1[2],local_328);
    if (((uint)lVar5 & 3) != 1) {
      return;
    }
    local_58 = (undefined8 *)(lVar5 + -1);
    local_50 = *(LPVOID *)(lVar5 + -1);
    local_60 = *(undefined8 **)(lVar5 + 7);
    if ((code *)*local_60 != (code *)0x0) {
      (*(code *)*local_60)(local_50);
    }
    lVar5 = local_60[1];
    lpMem = local_58;
  }
  else {
    if (local_68 == 0) {
LAB_1400127ee:
      local_d0 = &PTR_s_a_formatting_trait_implementatio_140022158;
      local_c8 = (undefined1 *)0x1;
      local_c0 = (char ***)0x8;
      local_b8 = (undefined1 *)0x0;
      lStack_b0 = 0;
      FUN_14001d130(&local_d0,&PTR_s_library_std_src_io_mod_rs_140022168);
                    /* WARNING: Does not return */
      pcVar2 = (code *)invalidInstructionException();
      (*pcVar2)();
    }
    if (((uint)local_68 & 3) == 1) {
      local_60 = (undefined8 *)(local_68 + -1);
      local_50 = *(LPVOID *)(local_68 + -1);
      local_58 = *(undefined8 **)(local_68 + 7);
      if ((code *)*local_58 != (code *)0x0) {
        (*(code *)*local_58)(local_50);
      }
      if (local_58[1] != 0) {
        if (0x10 < (ulonglong)local_58[2]) {
          local_50 = *(LPVOID *)((longlong)local_50 + -8);
        }
        pvVar4 = GetProcessHeap();
        HeapFree(pvVar4,0,local_50);
      }
      pvVar4 = GetProcessHeap();
      HeapFree(pvVar4,0,local_60);
    }
    local_c8 = &LAB_1400120d0;
    local_b8 = &LAB_140012030;
    local_a8 = &LAB_1400120d0;
    local_a0 = &PTR_DAT_140022898;
    local_98 = (undefined1 *)0x4;
    local_80 = 0;
    local_90 = &local_d0;
    local_88 = (undefined1 *)0x3;
    local_d0 = &local_f8;
    local_c0 = pppcVar1;
    lStack_b0 = lVar5;
    lVar5 = (**(code **)(param_1[3] + 0x48))(param_1[2],&local_a0);
    if (((uint)lVar5 & 3) != 1) {
      return;
    }
    local_58 = (undefined8 *)(lVar5 + -1);
    local_50 = *(LPVOID *)(lVar5 + -1);
    local_60 = *(undefined8 **)(lVar5 + 7);
    if ((code *)*local_60 != (code *)0x0) {
      (*(code *)*local_60)(local_50);
    }
    lVar5 = local_60[1];
    lpMem = local_58;
  }
  local_58 = lpMem;
  if (lVar5 != 0) {
    lpMem_00 = local_50;
    if (0x10 < (ulonglong)local_60[2]) {
      lpMem_00 = *(LPVOID *)((longlong)local_50 + -8);
    }
    pvVar4 = GetProcessHeap();
    HeapFree(pvVar4,0,lpMem_00);
  }
  pvVar4 = GetProcessHeap();
  HeapFree(pvVar4,0,lpMem);
  return;
}


// Function: FUN_140012a40

void FUN_140012a40(undefined8 param_1,undefined1 param_2)

{
  undefined *local_50;
  undefined8 local_48;
  undefined1 **local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined1 *local_20;
  undefined1 *local_18;
  undefined1 local_9;
  
  local_20 = &local_9;
  local_18 = &LAB_140012aa0;
  local_50 = &DAT_140021ba8;
  local_48 = 1;
  local_30 = 0;
  local_40 = &local_20;
  local_38 = 1;
  local_9 = param_2;
  FUN_1400120f0(param_1,(longlong *)&local_50);
  return;
}


// Function: FUN_140013d60

undefined8
FUN_140013d60(undefined8 *param_1,longlong param_2,int *param_3,int *param_4,uint param_5,
             undefined4 param_6)

{
  longlong *plVar1;
  longlong lVar2;
  char cVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  longlong local_d0;
  undefined **local_c8;
  undefined1 *local_c0;
  undefined *local_b8;
  undefined8 uStack_b0;
  longlong **local_a8;
  undefined8 uStack_a0;
  undefined *local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  longlong *local_68;
  code *local_60;
  undefined ***local_58;
  undefined8 local_50;
  undefined8 *local_48;
  undefined8 local_40;
  
  plVar1 = (longlong *)*param_1;
  lVar2 = param_1[1];
  if ((param_2 == 0) && ((char)plVar1[4] == '\0')) {
LAB_140013d8f:
    param_1[1] = lVar2 + 1;
    uVar4 = 0;
  }
  else {
    puVar5 = (undefined8 *)*plVar1;
    local_d0 = param_2;
    if (lVar2 == 0) {
      local_68 = plVar1 + 3;
      local_60 = FUN_1400083a0;
      local_b8 = &DAT_140022ad8;
      uStack_b0 = 2;
      local_98 = &DAT_140022af8;
      uStack_90 = 1;
      local_a8 = &local_68;
      uStack_a0 = 1;
      uVar4 = FUN_140009150(*puVar5,puVar5[1],(longlong *)&local_b8);
      if ((char)uVar4 == '\0') {
        if ((char)plVar1[4] == '\x01') {
          puVar5 = (undefined8 *)*plVar1;
          local_68 = &local_d0;
          local_60 = (code *)&LAB_140014090;
          local_50 = CONCAT62(local_50._2_6_,0x12);
          local_b8 = &DAT_140022b30;
          uStack_b0 = 2;
          goto LAB_140013edf;
        }
        goto LAB_140013eff;
      }
    }
    else {
      uVar4 = (**(code **)(puVar5[1] + 0x18))(*puVar5,&DAT_140022b80,6);
      if ((char)uVar4 == '\0') {
        if ((char)plVar1[4] == '\x01') {
          puVar5 = (undefined8 *)*plVar1;
          local_68 = (longlong *)&DAT_140021ba8;
          local_60 = (code *)&LAB_1400120d0;
          local_50 = CONCAT62(local_50._2_6_,0x15);
          local_b8 = &DAT_140021ba8;
          uStack_b0 = 1;
LAB_140013edf:
          local_a8 = &local_68;
          local_58 = (undefined ***)0x0;
          uStack_90 = 1;
          local_98 = &DAT_140022b50;
          uStack_a0 = 2;
          uVar4 = FUN_140009150(*puVar5,puVar5[1],(longlong *)&local_b8);
          if ((char)uVar4 != '\0') goto LAB_14001403b;
        }
LAB_140013eff:
        if (*param_3 == 3) {
          uVar4 = (**(code **)(((undefined8 *)*plVar1)[1] + 0x18))
                            (*(undefined8 *)*plVar1,"<unknown>",9);
          cVar3 = (char)uVar4;
        }
        else {
          if ((char)plVar1[4] == '\0') {
            local_78 = *(undefined8 *)(param_3 + 0x10);
            uStack_70 = *(undefined8 *)(param_3 + 0x12);
            local_b8 = *(undefined **)param_3;
            uStack_b0 = *(undefined8 *)(param_3 + 2);
            local_a8 = *(longlong ***)(param_3 + 4);
            uStack_a0 = *(undefined8 *)(param_3 + 6);
            local_98 = *(undefined **)(param_3 + 8);
            uStack_90 = *(undefined8 *)(param_3 + 10);
            local_88 = *(undefined8 *)(param_3 + 0xc);
            uStack_80 = *(undefined8 *)(param_3 + 0xe);
            puVar5 = (undefined8 *)*plVar1;
            local_48 = &DAT_140021ac0;
            local_40 = 1;
          }
          else {
            local_78 = *(undefined8 *)(param_3 + 0x10);
            uStack_70 = *(undefined8 *)(param_3 + 0x12);
            local_b8 = *(undefined **)param_3;
            uStack_b0 = *(undefined8 *)(param_3 + 2);
            local_a8 = *(longlong ***)(param_3 + 4);
            uStack_a0 = *(undefined8 *)(param_3 + 6);
            local_98 = *(undefined **)(param_3 + 8);
            uStack_90 = *(undefined8 *)(param_3 + 10);
            local_88 = *(undefined8 *)(param_3 + 0xc);
            uStack_80 = *(undefined8 *)(param_3 + 0xe);
            puVar5 = (undefined8 *)*plVar1;
            local_48 = (undefined8 *)0x0;
          }
          local_c8 = &local_b8;
          local_60 = (code *)0x1;
          local_68 = (longlong *)&DAT_140021ba8;
          local_c0 = &LAB_140014170;
          local_58 = &local_c8;
          local_50 = 1;
          uVar4 = FUN_140009150(*puVar5,puVar5[1],(longlong *)&local_68);
          cVar3 = (char)uVar4;
        }
        if ((cVar3 == '\0') &&
           (uVar4 = (**(code **)(((undefined8 *)*plVar1)[1] + 0x18))
                              (*(undefined8 *)*plVar1,&DAT_140022897,1), (char)uVar4 == '\0')) {
          if ((*param_4 != 2) && ((param_5 & 1) != 0)) {
            uVar4 = FUN_1400143a0(plVar1,(undefined8 *)param_4,param_6);
            if ((char)uVar4 != '\0') {
              return CONCAT71((int7)((ulonglong)uVar4 >> 8),1);
            }
          }
          goto LAB_140013d8f;
        }
      }
    }
LAB_14001403b:
    uVar4 = CONCAT71((int7)((ulonglong)uVar4 >> 8),1);
  }
  return uVar4;
}


// Function: FUN_1400143a0

undefined8 FUN_1400143a0(longlong *param_1,undefined8 *param_2,undefined4 param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined4 *local_70;
  undefined1 *local_68;
  undefined8 local_60;
  undefined2 local_58;
  undefined **local_50;
  undefined8 local_48;
  undefined4 **ppuStack_40;
  undefined8 local_38;
  undefined *local_30;
  undefined8 local_28;
  undefined4 local_1c;
  
  local_1c = param_3;
  if ((char)param_1[4] == '\x01') {
    local_70 = (undefined4 *)&DAT_140021ba8;
    local_68 = &LAB_1400120d0;
    local_60 = 0;
    local_58 = 0x12;
    local_50 = (undefined **)&DAT_140021ba8;
    local_48 = 1;
    local_30 = &DAT_140022b50;
    local_28 = 1;
    ppuStack_40 = &local_70;
    local_38 = 2;
    uVar1 = FUN_140009150(*(undefined8 *)*param_1,((undefined8 *)*param_1)[1],(longlong *)&local_50)
    ;
    if ((char)uVar1 != '\0') {
      return CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
    }
  }
  uVar1 = (**(code **)(((undefined8 *)*param_1)[1] + 0x18))
                    (*(undefined8 *)*param_1,"             at ",0x10);
  uVar2 = CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
  if ((char)uVar1 == '\0') {
    local_50 = (undefined **)*param_1;
    local_48 = *param_2;
    ppuStack_40 = (undefined4 **)param_2[1];
    local_38 = param_2[2];
    uVar1 = (**(code **)(param_1[2] + 0x20))(param_1[1],local_50,&local_48);
    if ((char)uVar1 == '\0') {
      local_70 = &local_1c;
      local_68 = &LAB_140009470;
      local_50 = &PTR_s___140022b98;
      local_48 = 1;
      local_30 = (undefined *)0x0;
      ppuStack_40 = &local_70;
      local_38 = 1;
      uVar1 = FUN_140009150(*(undefined8 *)*param_1,((undefined8 *)*param_1)[1],
                            (longlong *)&local_50);
      uVar2 = CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
      if ((char)uVar1 == '\0') {
        uVar2 = (**(code **)(((undefined8 *)*param_1)[1] + 0x18))
                          (*(undefined8 *)*param_1,&DAT_140022897,1);
      }
    }
    else {
      uVar2 = CONCAT71((int7)((ulonglong)uVar1 >> 8),1);
    }
  }
  return uVar2;
}


// Function: FUN_140014510

void FUN_140014510(ulonglong *param_1,longlong param_2)

{
  code *pcVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong local_50;
  undefined8 local_48;
  ulonglong local_40;
  int local_38 [2];
  ulonglong local_30;
  longlong local_28;
  
  uVar2 = *param_1 * 2;
  uVar5 = 4;
  if (4 < uVar2) {
    uVar5 = uVar2;
  }
  if ((longlong)uVar5 < 0) {
    FUN_14001cf9c(0,param_2,param_2);
    uVar3 = local_30;
    lVar4 = local_28;
  }
  else {
    uVar3 = 0;
    lVar4 = param_2;
    if (uVar5 * 2 < 0x7fffffffffffffff) {
      if (*param_1 == 0) {
        local_48 = 0;
      }
      else {
        local_50 = param_1[1];
        local_48 = 2;
        local_40 = uVar2;
      }
      FUN_14001d960((ulonglong *)local_38,(LPVOID)0x2,uVar5 * 2,&local_50);
      uVar3 = local_30;
      lVar4 = local_28;
      if (local_38[0] != 1) {
        param_1[1] = local_30;
        *param_1 = uVar5;
        return;
      }
    }
  }
  FUN_14001cf9c(uVar3,lVar4,param_2);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_1400148e0

void FUN_1400148e0(undefined8 *param_1,byte *param_2)

{
  undefined **ppuVar1;
  char *pcVar2;
  longlong lVar3;
  longlong lVar4;
  byte *pbVar5;
  byte bVar6;
  undefined *puVar7;
  undefined8 uVar8;
  ulonglong uVar9;
  undefined ***pppuVar10;
  undefined ****ppppuVar11;
  undefined ***local_d8;
  undefined ****ppppuStack_d0;
  char **local_c8;
  undefined ***pppuStack_c0;
  undefined ****local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined *local_a0;
  undefined ***local_98;
  undefined ****ppppuStack_90;
  char **local_88;
  undefined ***pppuStack_80;
  undefined ****local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  longlong local_60;
  ulonglong local_58;
  char *local_50;
  ulonglong local_48;
  undefined8 local_40;
  
  local_40 = 0xfffffffffffffffe;
  *(undefined1 *)*param_1 = 1;
  if (*(char *)param_1[1] != '\0') goto LAB_14001491a;
  lVar3 = *(longlong *)(param_2 + 0x20);
  uVar9 = *(ulonglong *)(param_2 + 0x28);
  FUN_140009c40(&local_a0,lVar3,uVar9);
  if (((ulonglong)local_a0 & 1) == 0) {
    FUN_1400106c5(&local_a0,local_98,(undefined ***)ppppuStack_90);
    if ((int)local_a0 == 2) goto LAB_140014b04;
    pppuVar10 = pppuStack_80;
    ppppuVar11 = local_78;
    if (pppuStack_80 == (undefined ***)0x0) goto LAB_14001491a;
  }
  else {
LAB_140014b04:
    FUN_140009c40(&local_a0,lVar3,uVar9);
    pppuVar10 = local_98;
    ppppuVar11 = ppppuStack_90;
    if (((ulonglong)local_a0 & 1) != 0) goto LAB_14001491a;
  }
  uVar9 = FUN_140014bf0((undefined ***)"__rust_end_short_backtrace",0x1a,pppuVar10,
                        (ulonglong)ppppuVar11);
  pbVar5 = (byte *)param_1[2];
  if ((char)uVar9 != '\0') {
    *pbVar5 = 1;
    return;
  }
  bVar6 = 0;
  if (*pbVar5 != 0) {
    uVar9 = FUN_140014bf0((undefined ***)"__rust_begin_short_backtrace",0x1c,pppuVar10,
                          (ulonglong)ppppuVar11);
    if ((char)uVar9 != '\0') {
      *pbVar5 = 0;
      return;
    }
    bVar6 = *pbVar5;
  }
  if ((bVar6 & 1) == 0) {
    *(longlong *)param_1[3] = *(longlong *)param_1[3] + 1;
  }
LAB_14001491a:
  if (*(char *)param_1[2] != '\0') {
    pppuVar10 = (undefined ***)param_1[3];
    ppuVar1 = *pppuVar10;
    if (ppuVar1 != (undefined **)0x0) {
      pcVar2 = (char *)param_1[4];
      if (*pcVar2 == '\0') {
        local_48 = (ulonglong)(ppuVar1 != (undefined **)0x1);
        local_50 = "s      [... omitted  frame ...]\n";
        if (ppuVar1 == (undefined **)0x1) {
          local_50 = (char *)0x1;
        }
        ppppuStack_d0 = (undefined ****)FUN_1400083a0;
        local_c8 = &local_50;
        pppuStack_c0 = (undefined ***)&LAB_1400120d0;
        local_a0 = &DAT_140022620;
        local_98 = (undefined ***)0x3;
        pppuStack_80 = (undefined ***)0x0;
        ppppuStack_90 = &local_d8;
        local_88 = (char **)0x2;
        local_d8 = pppuVar10;
        FUN_140009150(**(undefined8 **)param_1[5],(*(undefined8 **)param_1[5])[1],
                      (longlong *)&local_a0);
      }
      *pcVar2 = '\0';
      *pppuVar10 = (undefined **)0x0;
    }
    local_50 = (char *)param_1[5];
    local_48 = 0;
    lVar3 = *(longlong *)(param_1[7] + 0x10);
    lVar4 = *(longlong *)(param_2 + 0x20);
    uVar9 = *(ulonglong *)(param_2 + 0x28);
    FUN_140009c40(&local_a0,lVar4,uVar9);
    pppuVar10 = (undefined ***)0x2;
    puVar7 = (undefined *)0x2;
    if ((((ulonglong)local_a0 & 1) == 0) &&
       (FUN_1400106c5(&local_a0,local_98,(undefined ***)ppppuStack_90), puVar7 = local_a0,
       local_a0 != (undefined *)0x2)) {
      local_a8 = local_68;
      local_b8 = local_78;
      uStack_b0 = uStack_70;
      local_c8 = local_88;
      pppuStack_c0 = pppuStack_80;
      local_d8 = local_98;
      ppppuStack_d0 = ppppuStack_90;
    }
    local_98 = local_d8;
    ppppuStack_90 = ppppuStack_d0;
    local_88 = local_c8;
    pppuStack_80 = pppuStack_c0;
    local_78 = local_b8;
    uStack_70 = uStack_b0;
    local_68 = local_a8;
    if ((*param_2 & 1) != 0) {
      ppppuStack_d0 = *(undefined *****)(param_2 + 8);
      local_c8 = *(char ***)(param_2 + 0x10);
      pppuVar10 = (undefined ***)0x1;
    }
    local_d8 = pppuVar10;
    local_a0 = puVar7;
    local_60 = lVar4;
    local_58 = uVar9;
    uVar8 = FUN_140013d60(&local_50,lVar3,(int *)&local_a0,(int *)&local_d8,
                          *(uint *)(param_2 + 0x18),*(undefined4 *)(param_2 + 0x1c));
    *(char *)param_1[6] = (char)uVar8;
    *(longlong *)(local_50 + 0x18) = *(longlong *)(local_50 + 0x18) + 1;
  }
  return;
}


// Function: FUN_140014bf0

/* WARNING: Removing unreachable block (ram,0x000140014c93) */
/* WARNING: Removing unreachable block (ram,0x000140014ca6) */

ulonglong FUN_140014bf0(undefined ***param_1,ulonglong param_2,void *param_3,ulonglong param_4)

{
  longlong lVar1;
  char *pcVar2;
  longlong lVar3;
  char *pcVar4;
  byte bVar5;
  code *pcVar6;
  ushort uVar7;
  char cVar8;
  char cVar9;
  char cVar10;
  char cVar11;
  char cVar12;
  char cVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  char cVar17;
  char cVar18;
  char cVar19;
  char cVar20;
  char cVar21;
  char cVar22;
  char cVar23;
  char cVar24;
  char cVar25;
  char cVar26;
  char cVar27;
  char cVar28;
  char cVar29;
  char cVar30;
  char cVar31;
  char cVar32;
  char cVar33;
  char cVar34;
  char cVar35;
  char cVar36;
  char cVar37;
  char cVar38;
  char cVar39;
  char cVar40;
  char cVar41;
  char cVar42;
  char cVar43;
  char cVar44;
  char cVar45;
  char cVar46;
  char cVar47;
  char cVar48;
  char cVar49;
  char cVar50;
  char cVar51;
  char cVar52;
  char cVar53;
  char cVar54;
  char cVar55;
  char cVar56;
  char cVar57;
  char cVar58;
  char cVar59;
  char cVar60;
  char cVar61;
  char cVar62;
  char cVar63;
  char cVar64;
  char cVar65;
  char cVar66;
  char cVar67;
  char cVar68;
  char cVar69;
  char cVar70;
  char cVar71;
  char cVar72;
  char cVar73;
  char cVar74;
  char cVar75;
  char cVar76;
  char cVar77;
  char cVar78;
  char cVar79;
  char cVar80;
  char cVar81;
  char cVar82;
  char cVar83;
  char cVar84;
  char cVar85;
  char cVar86;
  char cVar87;
  char cVar88;
  char cVar89;
  char cVar90;
  char cVar91;
  char cVar92;
  char cVar93;
  char cVar94;
  char cVar95;
  char cVar96;
  char cVar97;
  char cVar98;
  char cVar99;
  char cVar100;
  char cVar101;
  char cVar102;
  char cVar103;
  int iVar104;
  ulonglong uVar105;
  ulonglong uVar106;
  undefined8 uVar107;
  undefined ***pppuVar108;
  undefined ***pppuVar109;
  uint uVar110;
  undefined ***pppuVar111;
  undefined ***pppuVar112;
  uint uVar113;
  longlong lVar114;
  longlong lVar115;
  undefined ***pppuVar116;
  undefined1 auVar117 [16];
  undefined1 auVar118 [16];
  undefined1 auVar119 [16];
  undefined1 auVar120 [16];
  undefined1 auVar121 [16];
  undefined1 auVar122 [16];
  char cVar123;
  char cVar124;
  char cVar125;
  char cVar126;
  char cVar127;
  char cVar128;
  char cVar129;
  char cVar130;
  undefined1 auVar131 [16];
  undefined1 auVar132 [16];
  undefined1 auVar133 [16];
  undefined1 auVar134 [16];
  undefined1 auVar135 [16];
  undefined1 auVar136 [16];
  void *local_140;
  undefined ***local_138;
  longlong local_130;
  undefined8 local_128;
  ulonglong local_120;
  undefined ***local_118;
  undefined ***local_108;
  undefined ***local_f8;
  undefined ***local_f0;
  longlong local_e8;
  undefined ***local_e0;
  undefined ***local_d8;
  ulonglong local_d0;
  
  if (param_2 < param_4) {
    cVar123 = *(char *)param_1;
    lVar115 = param_2 - 1;
    cVar127 = *(char *)((longlong)param_1 + (param_2 - 1));
    lVar1 = lVar115;
    if (cVar127 == cVar123) {
      cVar127 = *(char *)((longlong)param_1 + (param_2 - 2));
      if (cVar127 == cVar123) {
        cVar127 = *(char *)((longlong)param_1 + (param_2 - 3));
        if (cVar127 == cVar123) {
          lVar1 = param_2 - 4;
          cVar127 = *(char *)((longlong)param_1 + (param_2 - 4));
          if (cVar127 == cVar123) {
            FUN_14000af40(&local_140,param_3,param_4,param_1,param_2);
            if ((int)local_140 == 1) {
              lVar115 = (longlong)local_e0 + -1;
              if (local_108 == (undefined ***)0xffffffffffffffff) {
                pppuVar108 = (undefined ***)((longlong)local_118 + lVar115);
                if (pppuVar108 < local_f0) {
LAB_14001518c:
                  if ((local_120 >>
                       ((ulonglong)*(byte *)((longlong)local_f8 + (longlong)pppuVar108) & 0x3f) & 1)
                      == 0) {
                    local_118 = (undefined ***)((longlong)local_118 + (longlong)local_e0);
                  }
                  else {
                    pppuVar108 = (undefined ***)((longlong)local_f8 + (longlong)local_118);
                    pppuVar109 = local_138;
                    do {
                      param_1 = pppuVar109;
                      pppuVar109 = local_138;
                      if (local_e0 <= param_1) goto LAB_1400151cf;
                      if (local_f0 <= (undefined ***)((longlong)param_1 + (longlong)local_118))
                      goto LAB_140015277;
                      pppuVar109 = (undefined ***)((longlong)param_1 + 1);
                    } while (*(char *)(local_e8 + (longlong)param_1) ==
                             *(char *)((longlong)pppuVar108 + (longlong)param_1));
                    local_118 = (undefined ***)
                                ((longlong)param_1 + (longlong)local_118 + (1 - (longlong)local_138)
                                );
                  }
                  goto LAB_140015181;
                }
              }
              else {
                pppuVar108 = (undefined ***)((longlong)local_118 + lVar115);
                if (pppuVar108 < local_f0) {
                  local_d0 = local_128;
                  local_d8 = (undefined ***)((longlong)local_e0 - local_128);
                  pppuVar109 = local_108;
                  param_1 = local_d8;
LAB_140014fcf:
                  if ((local_120 >>
                       ((ulonglong)*(byte *)((longlong)local_f8 + (longlong)pppuVar108) & 0x3f) & 1)
                      == 0) {
                    local_118 = (undefined ***)((longlong)local_118 + (longlong)local_e0);
                  }
                  else {
                    pppuVar116 = local_138;
                    if (local_138 < pppuVar109) {
                      pppuVar116 = pppuVar109;
                    }
                    pppuVar112 = (undefined ***)((longlong)local_f8 + (longlong)local_118);
                    pppuVar111 = pppuVar116;
                    do {
                      pppuVar108 = pppuVar111;
                      pppuVar111 = local_138;
                      if (local_e0 <= pppuVar108) goto LAB_140015031;
                      pppuVar111 = (undefined ***)((longlong)pppuVar108 + (longlong)local_118);
                      if (local_f0 <= pppuVar111) {
                        pppuVar108 = (undefined ***)((longlong)local_118 + (longlong)pppuVar116);
                        if ((undefined ***)((longlong)local_118 + (longlong)pppuVar116) < local_f0)
                        {
                          pppuVar108 = local_f0;
                        }
                        local_e0 = (undefined ***)FUN_14001d0be(pppuVar108,local_f0,&DAT_140021518);
                        pppuVar108 = pppuVar111;
                        goto LAB_140015256;
                      }
                      param_1 = pppuVar108;
                      pppuVar111 = (undefined ***)((longlong)pppuVar108 + 1);
                    } while (*(char *)(local_e8 + (longlong)pppuVar108) ==
                             *(char *)((longlong)pppuVar112 + (longlong)pppuVar108));
                    local_118 = (undefined ***)
                                ((longlong)pppuVar108 +
                                (longlong)local_118 + (1 - (longlong)local_138));
                  }
                  pppuVar109 = (undefined ***)0x0;
                  goto LAB_14001501e;
                }
              }
            }
            else if (local_128._2_1_ == '\0') {
              param_1 = (undefined ***)(local_128 & 0xff);
              while( true ) {
                if (local_138 != (undefined ***)0x0) {
                  if (local_138 < local_f0) {
                    if (*(char *)((longlong)local_f8 + (longlong)local_138) < -0x40)
                    goto LAB_14001528d;
                  }
                  else if (local_138 != local_f0) goto LAB_14001528d;
                }
                if (local_138 == local_f0) goto LAB_1400151fa;
                bVar5 = *(byte *)((longlong)local_f8 + (longlong)local_138);
                uVar113 = (uint)bVar5;
                if ((char)bVar5 < '\0') {
                  uVar110 = bVar5 & 0x1f;
                  uVar113 = *(byte *)((longlong)local_f8 + 1 + (longlong)local_138) & 0x3f;
                  if (bVar5 < 0xe0) {
                    uVar113 = uVar110 << 6 | uVar113;
                  }
                  else {
                    uVar113 = *(byte *)((longlong)local_f8 + 2 + (longlong)local_138) & 0x3f |
                              uVar113 << 6;
                    if (bVar5 < 0xf0) {
                      uVar113 = uVar113 | uVar110 << 0xc;
                    }
                    else {
                      uVar113 = *(byte *)((longlong)local_f8 + 3 + (longlong)local_138) & 0x3f |
                                uVar113 << 6 | (bVar5 & 7) << 0x12;
                    }
                  }
                }
                if (((ulonglong)param_1 & 1) != 0) break;
                lVar115 = 1;
                if ((0x7f < uVar113) && (lVar115 = 2, 0x7ff < uVar113)) {
                  lVar115 = 4 - (ulonglong)(uVar113 < 0x10000);
                }
                param_1 = (undefined ***)((ulonglong)param_1 ^ 1);
                local_138 = (undefined ***)((longlong)local_138 + lVar115);
              }
LAB_1400151f7:
              param_1 = (undefined ***)CONCAT71((int7)((ulonglong)param_1 >> 8),1);
              goto LAB_1400151fa;
            }
            goto LAB_140014cf1;
          }
        }
        else {
          lVar1 = param_2 - 3;
        }
      }
      else {
        lVar1 = param_2 - 2;
      }
    }
    if (param_2 + 0xf <= param_4) {
      lVar114 = param_2 + 0xf;
      auVar117 = pshuflw(ZEXT216(CONCAT11(cVar123,cVar123)),ZEXT216(CONCAT11(cVar123,cVar123)),0);
      cVar123 = auVar117[0];
      cVar124 = auVar117[1];
      cVar125 = auVar117[2];
      cVar126 = auVar117[3];
      auVar117 = pshuflw(ZEXT216(CONCAT11(cVar127,cVar127)),ZEXT216(CONCAT11(cVar127,cVar127)),0);
      cVar127 = auVar117[0];
      cVar128 = auVar117[1];
      cVar129 = auVar117[2];
      cVar130 = auVar117[3];
      local_130 = (longlong)param_1 + 1;
      local_138 = (undefined ***)param_4;
      local_140 = param_3;
      local_128 = lVar115;
      local_d8 = (undefined ***)lVar115;
      local_d0 = lVar1;
      if (param_2 + 0x3f < param_4) {
        param_1 = (undefined ***)0x0;
        lVar115 = 0;
        do {
          if (((ulonglong)param_1 & 1) != 0) break;
          pcVar2 = (char *)((longlong)param_3 + lVar115);
          pcVar4 = (char *)((longlong)param_3 + lVar115 + 0x10);
          cVar8 = *pcVar4;
          cVar9 = pcVar4[1];
          cVar10 = pcVar4[2];
          cVar11 = pcVar4[3];
          cVar12 = pcVar4[4];
          cVar13 = pcVar4[5];
          cVar14 = pcVar4[6];
          cVar15 = pcVar4[7];
          cVar16 = pcVar4[8];
          cVar17 = pcVar4[9];
          cVar18 = pcVar4[10];
          cVar19 = pcVar4[0xb];
          cVar20 = pcVar4[0xc];
          cVar21 = pcVar4[0xd];
          cVar22 = pcVar4[0xe];
          cVar23 = pcVar4[0xf];
          pcVar4 = (char *)((longlong)param_3 + lVar115 + 0x20);
          cVar24 = *pcVar4;
          cVar25 = pcVar4[1];
          cVar26 = pcVar4[2];
          cVar27 = pcVar4[3];
          cVar28 = pcVar4[4];
          cVar29 = pcVar4[5];
          cVar30 = pcVar4[6];
          cVar31 = pcVar4[7];
          cVar32 = pcVar4[8];
          cVar33 = pcVar4[9];
          cVar34 = pcVar4[10];
          cVar35 = pcVar4[0xb];
          cVar36 = pcVar4[0xc];
          cVar37 = pcVar4[0xd];
          cVar38 = pcVar4[0xe];
          cVar39 = pcVar4[0xf];
          pcVar4 = (char *)((longlong)param_3 + lVar115 + 0x30);
          cVar40 = *pcVar4;
          cVar41 = pcVar4[1];
          cVar42 = pcVar4[2];
          cVar43 = pcVar4[3];
          cVar44 = pcVar4[4];
          cVar45 = pcVar4[5];
          cVar46 = pcVar4[6];
          cVar47 = pcVar4[7];
          cVar48 = pcVar4[8];
          cVar49 = pcVar4[9];
          cVar50 = pcVar4[10];
          cVar51 = pcVar4[0xb];
          cVar52 = pcVar4[0xc];
          cVar53 = pcVar4[0xd];
          cVar54 = pcVar4[0xe];
          cVar55 = pcVar4[0xf];
          auVar117[0] = -(*pcVar2 == cVar123);
          auVar117[1] = -(pcVar2[1] == cVar124);
          auVar117[2] = -(pcVar2[2] == cVar125);
          auVar117[3] = -(pcVar2[3] == cVar126);
          auVar117[4] = -(pcVar2[4] == cVar123);
          auVar117[5] = -(pcVar2[5] == cVar124);
          auVar117[6] = -(pcVar2[6] == cVar125);
          auVar117[7] = -(pcVar2[7] == cVar126);
          auVar117[8] = -(pcVar2[8] == cVar123);
          auVar117[9] = -(pcVar2[9] == cVar124);
          auVar117[10] = -(pcVar2[10] == cVar125);
          auVar117[0xb] = -(pcVar2[0xb] == cVar126);
          auVar117[0xc] = -(pcVar2[0xc] == cVar123);
          auVar117[0xd] = -(pcVar2[0xd] == cVar124);
          auVar117[0xe] = -(pcVar2[0xe] == cVar125);
          auVar117[0xf] = -(pcVar2[0xf] == cVar126);
          pcVar2 = (char *)((longlong)param_3 + lVar115 + lVar1);
          pcVar4 = (char *)((longlong)param_3 + lVar115 + lVar1 + 0x10);
          cVar56 = *pcVar4;
          cVar57 = pcVar4[1];
          cVar58 = pcVar4[2];
          cVar59 = pcVar4[3];
          cVar60 = pcVar4[4];
          cVar61 = pcVar4[5];
          cVar62 = pcVar4[6];
          cVar63 = pcVar4[7];
          cVar64 = pcVar4[8];
          cVar65 = pcVar4[9];
          cVar66 = pcVar4[10];
          cVar67 = pcVar4[0xb];
          cVar68 = pcVar4[0xc];
          cVar69 = pcVar4[0xd];
          cVar70 = pcVar4[0xe];
          cVar71 = pcVar4[0xf];
          pcVar4 = (char *)((longlong)param_3 + lVar115 + lVar1 + 0x20);
          cVar72 = *pcVar4;
          cVar73 = pcVar4[1];
          cVar74 = pcVar4[2];
          cVar75 = pcVar4[3];
          cVar76 = pcVar4[4];
          cVar77 = pcVar4[5];
          cVar78 = pcVar4[6];
          cVar79 = pcVar4[7];
          cVar80 = pcVar4[8];
          cVar81 = pcVar4[9];
          cVar82 = pcVar4[10];
          cVar83 = pcVar4[0xb];
          cVar84 = pcVar4[0xc];
          cVar85 = pcVar4[0xd];
          cVar86 = pcVar4[0xe];
          cVar87 = pcVar4[0xf];
          pcVar4 = (char *)((longlong)param_3 + lVar115 + lVar1 + 0x30);
          cVar88 = *pcVar4;
          cVar89 = pcVar4[1];
          cVar90 = pcVar4[2];
          cVar91 = pcVar4[3];
          cVar92 = pcVar4[4];
          cVar93 = pcVar4[5];
          cVar94 = pcVar4[6];
          cVar95 = pcVar4[7];
          cVar96 = pcVar4[8];
          cVar97 = pcVar4[9];
          cVar98 = pcVar4[10];
          cVar99 = pcVar4[0xb];
          cVar100 = pcVar4[0xc];
          cVar101 = pcVar4[0xd];
          cVar102 = pcVar4[0xe];
          cVar103 = pcVar4[0xf];
          auVar120[0] = -(*pcVar2 == cVar127);
          auVar120[1] = -(pcVar2[1] == cVar128);
          auVar120[2] = -(pcVar2[2] == cVar129);
          auVar120[3] = -(pcVar2[3] == cVar130);
          auVar120[4] = -(pcVar2[4] == cVar127);
          auVar120[5] = -(pcVar2[5] == cVar128);
          auVar120[6] = -(pcVar2[6] == cVar129);
          auVar120[7] = -(pcVar2[7] == cVar130);
          auVar120[8] = -(pcVar2[8] == cVar127);
          auVar120[9] = -(pcVar2[9] == cVar128);
          auVar120[10] = -(pcVar2[10] == cVar129);
          auVar120[0xb] = -(pcVar2[0xb] == cVar130);
          auVar120[0xc] = -(pcVar2[0xc] == cVar127);
          auVar120[0xd] = -(pcVar2[0xd] == cVar128);
          auVar120[0xe] = -(pcVar2[0xe] == cVar129);
          auVar120[0xf] = -(pcVar2[0xf] == cVar130);
          auVar120 = auVar120 & auVar117;
          uVar7 = (ushort)(SUB161(auVar120 >> 7,0) & 1) |
                  (ushort)(SUB161(auVar120 >> 0xf,0) & 1) << 1 |
                  (ushort)(SUB161(auVar120 >> 0x17,0) & 1) << 2 |
                  (ushort)(SUB161(auVar120 >> 0x1f,0) & 1) << 3 |
                  (ushort)(SUB161(auVar120 >> 0x27,0) & 1) << 4 |
                  (ushort)(SUB161(auVar120 >> 0x2f,0) & 1) << 5 |
                  (ushort)(SUB161(auVar120 >> 0x37,0) & 1) << 6 |
                  (ushort)(SUB161(auVar120 >> 0x3f,0) & 1) << 7 |
                  (ushort)(SUB161(auVar120 >> 0x47,0) & 1) << 8 |
                  (ushort)(SUB161(auVar120 >> 0x4f,0) & 1) << 9 |
                  (ushort)(SUB161(auVar120 >> 0x57,0) & 1) << 10 |
                  (ushort)(SUB161(auVar120 >> 0x5f,0) & 1) << 0xb |
                  (ushort)(SUB161(auVar120 >> 0x67,0) & 1) << 0xc |
                  (ushort)(SUB161(auVar120 >> 0x6f,0) & 1) << 0xd |
                  (ushort)(SUB161(auVar120 >> 0x77,0) & 1) << 0xe |
                  (ushort)(byte)(auVar120[0xf] >> 7) << 0xf;
          if (uVar7 != 0) {
            uVar105 = FUN_14001d9e0((longlong *)&local_140,lVar115,(uint)uVar7,'\0');
            param_1 = (undefined ***)(uVar105 & 0xffffffff);
          }
          auVar135[0] = -(cVar8 == cVar123);
          auVar135[1] = -(cVar9 == cVar124);
          auVar135[2] = -(cVar10 == cVar125);
          auVar135[3] = -(cVar11 == cVar126);
          auVar135[4] = -(cVar12 == cVar123);
          auVar135[5] = -(cVar13 == cVar124);
          auVar135[6] = -(cVar14 == cVar125);
          auVar135[7] = -(cVar15 == cVar126);
          auVar135[8] = -(cVar16 == cVar123);
          auVar135[9] = -(cVar17 == cVar124);
          auVar135[10] = -(cVar18 == cVar125);
          auVar135[0xb] = -(cVar19 == cVar126);
          auVar135[0xc] = -(cVar20 == cVar123);
          auVar135[0xd] = -(cVar21 == cVar124);
          auVar135[0xe] = -(cVar22 == cVar125);
          auVar135[0xf] = -(cVar23 == cVar126);
          auVar136[0] = -(cVar56 == cVar127);
          auVar136[1] = -(cVar57 == cVar128);
          auVar136[2] = -(cVar58 == cVar129);
          auVar136[3] = -(cVar59 == cVar130);
          auVar136[4] = -(cVar60 == cVar127);
          auVar136[5] = -(cVar61 == cVar128);
          auVar136[6] = -(cVar62 == cVar129);
          auVar136[7] = -(cVar63 == cVar130);
          auVar136[8] = -(cVar64 == cVar127);
          auVar136[9] = -(cVar65 == cVar128);
          auVar136[10] = -(cVar66 == cVar129);
          auVar136[0xb] = -(cVar67 == cVar130);
          auVar136[0xc] = -(cVar68 == cVar127);
          auVar136[0xd] = -(cVar69 == cVar128);
          auVar136[0xe] = -(cVar70 == cVar129);
          auVar136[0xf] = -(cVar71 == cVar130);
          auVar136 = auVar136 & auVar135;
          uVar7 = (ushort)(SUB161(auVar136 >> 7,0) & 1) |
                  (ushort)(SUB161(auVar136 >> 0xf,0) & 1) << 1 |
                  (ushort)(SUB161(auVar136 >> 0x17,0) & 1) << 2 |
                  (ushort)(SUB161(auVar136 >> 0x1f,0) & 1) << 3 |
                  (ushort)(SUB161(auVar136 >> 0x27,0) & 1) << 4 |
                  (ushort)(SUB161(auVar136 >> 0x2f,0) & 1) << 5 |
                  (ushort)(SUB161(auVar136 >> 0x37,0) & 1) << 6 |
                  (ushort)(SUB161(auVar136 >> 0x3f,0) & 1) << 7 |
                  (ushort)(SUB161(auVar136 >> 0x47,0) & 1) << 8 |
                  (ushort)(SUB161(auVar136 >> 0x4f,0) & 1) << 9 |
                  (ushort)(SUB161(auVar136 >> 0x57,0) & 1) << 10 |
                  (ushort)(SUB161(auVar136 >> 0x5f,0) & 1) << 0xb |
                  (ushort)(SUB161(auVar136 >> 0x67,0) & 1) << 0xc |
                  (ushort)(SUB161(auVar136 >> 0x6f,0) & 1) << 0xd |
                  (ushort)(SUB161(auVar136 >> 0x77,0) & 1) << 0xe |
                  (ushort)(byte)(auVar136[0xf] >> 7) << 0xf;
          if (uVar7 != 0) {
            uVar107 = FUN_14001d9e0((longlong *)&local_140,lVar115 + 0x10,(uint)uVar7,(byte)param_1)
            ;
            param_1 = (undefined ***)
                      (ulonglong)
                      ((uint)CONCAT71((int7)((ulonglong)uVar107 >> 8),(byte)uVar107 | (byte)param_1)
                      & 0xffffff01);
          }
          auVar133[0] = -(cVar24 == cVar123);
          auVar133[1] = -(cVar25 == cVar124);
          auVar133[2] = -(cVar26 == cVar125);
          auVar133[3] = -(cVar27 == cVar126);
          auVar133[4] = -(cVar28 == cVar123);
          auVar133[5] = -(cVar29 == cVar124);
          auVar133[6] = -(cVar30 == cVar125);
          auVar133[7] = -(cVar31 == cVar126);
          auVar133[8] = -(cVar32 == cVar123);
          auVar133[9] = -(cVar33 == cVar124);
          auVar133[10] = -(cVar34 == cVar125);
          auVar133[0xb] = -(cVar35 == cVar126);
          auVar133[0xc] = -(cVar36 == cVar123);
          auVar133[0xd] = -(cVar37 == cVar124);
          auVar133[0xe] = -(cVar38 == cVar125);
          auVar133[0xf] = -(cVar39 == cVar126);
          auVar134[0] = -(cVar72 == cVar127);
          auVar134[1] = -(cVar73 == cVar128);
          auVar134[2] = -(cVar74 == cVar129);
          auVar134[3] = -(cVar75 == cVar130);
          auVar134[4] = -(cVar76 == cVar127);
          auVar134[5] = -(cVar77 == cVar128);
          auVar134[6] = -(cVar78 == cVar129);
          auVar134[7] = -(cVar79 == cVar130);
          auVar134[8] = -(cVar80 == cVar127);
          auVar134[9] = -(cVar81 == cVar128);
          auVar134[10] = -(cVar82 == cVar129);
          auVar134[0xb] = -(cVar83 == cVar130);
          auVar134[0xc] = -(cVar84 == cVar127);
          auVar134[0xd] = -(cVar85 == cVar128);
          auVar134[0xe] = -(cVar86 == cVar129);
          auVar134[0xf] = -(cVar87 == cVar130);
          auVar134 = auVar134 & auVar133;
          uVar7 = (ushort)(SUB161(auVar134 >> 7,0) & 1) |
                  (ushort)(SUB161(auVar134 >> 0xf,0) & 1) << 1 |
                  (ushort)(SUB161(auVar134 >> 0x17,0) & 1) << 2 |
                  (ushort)(SUB161(auVar134 >> 0x1f,0) & 1) << 3 |
                  (ushort)(SUB161(auVar134 >> 0x27,0) & 1) << 4 |
                  (ushort)(SUB161(auVar134 >> 0x2f,0) & 1) << 5 |
                  (ushort)(SUB161(auVar134 >> 0x37,0) & 1) << 6 |
                  (ushort)(SUB161(auVar134 >> 0x3f,0) & 1) << 7 |
                  (ushort)(SUB161(auVar134 >> 0x47,0) & 1) << 8 |
                  (ushort)(SUB161(auVar134 >> 0x4f,0) & 1) << 9 |
                  (ushort)(SUB161(auVar134 >> 0x57,0) & 1) << 10 |
                  (ushort)(SUB161(auVar134 >> 0x5f,0) & 1) << 0xb |
                  (ushort)(SUB161(auVar134 >> 0x67,0) & 1) << 0xc |
                  (ushort)(SUB161(auVar134 >> 0x6f,0) & 1) << 0xd |
                  (ushort)(SUB161(auVar134 >> 0x77,0) & 1) << 0xe |
                  (ushort)(byte)(auVar134[0xf] >> 7) << 0xf;
          if (uVar7 != 0) {
            uVar107 = FUN_14001d9e0((longlong *)&local_140,lVar115 + 0x20,(uint)uVar7,(byte)param_1)
            ;
            param_1 = (undefined ***)
                      (ulonglong)
                      ((uint)CONCAT71((int7)((ulonglong)uVar107 >> 8),(byte)uVar107 | (byte)param_1)
                      & 0xffffff01);
          }
          auVar131[0] = -(cVar40 == cVar123);
          auVar131[1] = -(cVar41 == cVar124);
          auVar131[2] = -(cVar42 == cVar125);
          auVar131[3] = -(cVar43 == cVar126);
          auVar131[4] = -(cVar44 == cVar123);
          auVar131[5] = -(cVar45 == cVar124);
          auVar131[6] = -(cVar46 == cVar125);
          auVar131[7] = -(cVar47 == cVar126);
          auVar131[8] = -(cVar48 == cVar123);
          auVar131[9] = -(cVar49 == cVar124);
          auVar131[10] = -(cVar50 == cVar125);
          auVar131[0xb] = -(cVar51 == cVar126);
          auVar131[0xc] = -(cVar52 == cVar123);
          auVar131[0xd] = -(cVar53 == cVar124);
          auVar131[0xe] = -(cVar54 == cVar125);
          auVar131[0xf] = -(cVar55 == cVar126);
          auVar132[0] = -(cVar88 == cVar127);
          auVar132[1] = -(cVar89 == cVar128);
          auVar132[2] = -(cVar90 == cVar129);
          auVar132[3] = -(cVar91 == cVar130);
          auVar132[4] = -(cVar92 == cVar127);
          auVar132[5] = -(cVar93 == cVar128);
          auVar132[6] = -(cVar94 == cVar129);
          auVar132[7] = -(cVar95 == cVar130);
          auVar132[8] = -(cVar96 == cVar127);
          auVar132[9] = -(cVar97 == cVar128);
          auVar132[10] = -(cVar98 == cVar129);
          auVar132[0xb] = -(cVar99 == cVar130);
          auVar132[0xc] = -(cVar100 == cVar127);
          auVar132[0xd] = -(cVar101 == cVar128);
          auVar132[0xe] = -(cVar102 == cVar129);
          auVar132[0xf] = -(cVar103 == cVar130);
          auVar132 = auVar132 & auVar131;
          uVar7 = (ushort)(SUB161(auVar132 >> 7,0) & 1) |
                  (ushort)(SUB161(auVar132 >> 0xf,0) & 1) << 1 |
                  (ushort)(SUB161(auVar132 >> 0x17,0) & 1) << 2 |
                  (ushort)(SUB161(auVar132 >> 0x1f,0) & 1) << 3 |
                  (ushort)(SUB161(auVar132 >> 0x27,0) & 1) << 4 |
                  (ushort)(SUB161(auVar132 >> 0x2f,0) & 1) << 5 |
                  (ushort)(SUB161(auVar132 >> 0x37,0) & 1) << 6 |
                  (ushort)(SUB161(auVar132 >> 0x3f,0) & 1) << 7 |
                  (ushort)(SUB161(auVar132 >> 0x47,0) & 1) << 8 |
                  (ushort)(SUB161(auVar132 >> 0x4f,0) & 1) << 9 |
                  (ushort)(SUB161(auVar132 >> 0x57,0) & 1) << 10 |
                  (ushort)(SUB161(auVar132 >> 0x5f,0) & 1) << 0xb |
                  (ushort)(SUB161(auVar132 >> 0x67,0) & 1) << 0xc |
                  (ushort)(SUB161(auVar132 >> 0x6f,0) & 1) << 0xd |
                  (ushort)(SUB161(auVar132 >> 0x77,0) & 1) << 0xe |
                  (ushort)(byte)(auVar132[0xf] >> 7) << 0xf;
          if (uVar7 != 0) {
            uVar107 = FUN_14001d9e0((longlong *)&local_140,lVar115 + 0x30,(uint)uVar7,(byte)param_1)
            ;
            param_1 = (undefined ***)
                      (ulonglong)
                      ((uint)CONCAT71((int7)((ulonglong)uVar107 >> 8),(byte)uVar107 | (byte)param_1)
                      & 0xffffff01);
          }
          lVar3 = param_2 + 0x3f + lVar115;
          lVar115 = lVar115 + 0x40;
        } while (lVar3 + 0x40U < param_4);
      }
      else {
        param_1 = (undefined ***)0x0;
        lVar115 = 0;
      }
      uVar105 = local_d0;
      if ((ulonglong)(lVar115 + lVar114) < param_4) {
        do {
          while( true ) {
            if (((ulonglong)param_1 & 1) != 0) goto LAB_140014f0d;
            pcVar2 = (char *)((longlong)param_3 + lVar115);
            pcVar4 = (char *)((longlong)param_3 + lVar115 + uVar105);
            auVar118[0] = -(*pcVar2 == cVar123);
            auVar118[1] = -(pcVar2[1] == cVar124);
            auVar118[2] = -(pcVar2[2] == cVar125);
            auVar118[3] = -(pcVar2[3] == cVar126);
            auVar118[4] = -(pcVar2[4] == cVar123);
            auVar118[5] = -(pcVar2[5] == cVar124);
            auVar118[6] = -(pcVar2[6] == cVar125);
            auVar118[7] = -(pcVar2[7] == cVar126);
            auVar118[8] = -(pcVar2[8] == cVar123);
            auVar118[9] = -(pcVar2[9] == cVar124);
            auVar118[10] = -(pcVar2[10] == cVar125);
            auVar118[0xb] = -(pcVar2[0xb] == cVar126);
            auVar118[0xc] = -(pcVar2[0xc] == cVar123);
            auVar118[0xd] = -(pcVar2[0xd] == cVar124);
            auVar118[0xe] = -(pcVar2[0xe] == cVar125);
            auVar118[0xf] = -(pcVar2[0xf] == cVar126);
            auVar121[0] = -(*pcVar4 == cVar127);
            auVar121[1] = -(pcVar4[1] == cVar128);
            auVar121[2] = -(pcVar4[2] == cVar129);
            auVar121[3] = -(pcVar4[3] == cVar130);
            auVar121[4] = -(pcVar4[4] == cVar127);
            auVar121[5] = -(pcVar4[5] == cVar128);
            auVar121[6] = -(pcVar4[6] == cVar129);
            auVar121[7] = -(pcVar4[7] == cVar130);
            auVar121[8] = -(pcVar4[8] == cVar127);
            auVar121[9] = -(pcVar4[9] == cVar128);
            auVar121[10] = -(pcVar4[10] == cVar129);
            auVar121[0xb] = -(pcVar4[0xb] == cVar130);
            auVar121[0xc] = -(pcVar4[0xc] == cVar127);
            auVar121[0xd] = -(pcVar4[0xd] == cVar128);
            auVar121[0xe] = -(pcVar4[0xe] == cVar129);
            auVar121[0xf] = -(pcVar4[0xf] == cVar130);
            auVar121 = auVar121 & auVar118;
            uVar7 = (ushort)(SUB161(auVar121 >> 7,0) & 1) |
                    (ushort)(SUB161(auVar121 >> 0xf,0) & 1) << 1 |
                    (ushort)(SUB161(auVar121 >> 0x17,0) & 1) << 2 |
                    (ushort)(SUB161(auVar121 >> 0x1f,0) & 1) << 3 |
                    (ushort)(SUB161(auVar121 >> 0x27,0) & 1) << 4 |
                    (ushort)(SUB161(auVar121 >> 0x2f,0) & 1) << 5 |
                    (ushort)(SUB161(auVar121 >> 0x37,0) & 1) << 6 |
                    (ushort)(SUB161(auVar121 >> 0x3f,0) & 1) << 7 |
                    (ushort)(SUB161(auVar121 >> 0x47,0) & 1) << 8 |
                    (ushort)(SUB161(auVar121 >> 0x4f,0) & 1) << 9 |
                    (ushort)(SUB161(auVar121 >> 0x57,0) & 1) << 10 |
                    (ushort)(SUB161(auVar121 >> 0x5f,0) & 1) << 0xb |
                    (ushort)(SUB161(auVar121 >> 0x67,0) & 1) << 0xc |
                    (ushort)(SUB161(auVar121 >> 0x6f,0) & 1) << 0xd |
                    (ushort)(SUB161(auVar121 >> 0x77,0) & 1) << 0xe |
                    (ushort)(byte)(auVar121[0xf] >> 7) << 0xf;
            if (uVar7 != 0) break;
            lVar1 = lVar114 + lVar115;
            lVar115 = lVar115 + 0x10;
            if (param_4 <= lVar1 + 0x10U) goto LAB_140014f0d;
          }
          uVar106 = FUN_14001d9e0((longlong *)&local_140,lVar115,(uint)uVar7,'\0');
          param_1 = (undefined ***)(uVar106 & 0xffffffff);
          lVar1 = lVar114 + lVar115;
          lVar115 = lVar115 + 0x10;
        } while (lVar1 + 0x10U < param_4);
      }
LAB_140014f0d:
      lVar115 = param_4 - (longlong)local_d8;
      pcVar4 = (char *)((longlong)param_3 + lVar115 + -0x10);
      pcVar2 = (char *)((longlong)param_3 + local_d0 + lVar115 + -0x10);
      auVar119[0] = -(*pcVar4 == cVar123);
      auVar119[1] = -(pcVar4[1] == cVar124);
      auVar119[2] = -(pcVar4[2] == cVar125);
      auVar119[3] = -(pcVar4[3] == cVar126);
      auVar119[4] = -(pcVar4[4] == cVar123);
      auVar119[5] = -(pcVar4[5] == cVar124);
      auVar119[6] = -(pcVar4[6] == cVar125);
      auVar119[7] = -(pcVar4[7] == cVar126);
      auVar119[8] = -(pcVar4[8] == cVar123);
      auVar119[9] = -(pcVar4[9] == cVar124);
      auVar119[10] = -(pcVar4[10] == cVar125);
      auVar119[0xb] = -(pcVar4[0xb] == cVar126);
      auVar119[0xc] = -(pcVar4[0xc] == cVar123);
      auVar119[0xd] = -(pcVar4[0xd] == cVar124);
      auVar119[0xe] = -(pcVar4[0xe] == cVar125);
      auVar119[0xf] = -(pcVar4[0xf] == cVar126);
      auVar122[0] = -(*pcVar2 == cVar127);
      auVar122[1] = -(pcVar2[1] == cVar128);
      auVar122[2] = -(pcVar2[2] == cVar129);
      auVar122[3] = -(pcVar2[3] == cVar130);
      auVar122[4] = -(pcVar2[4] == cVar127);
      auVar122[5] = -(pcVar2[5] == cVar128);
      auVar122[6] = -(pcVar2[6] == cVar129);
      auVar122[7] = -(pcVar2[7] == cVar130);
      auVar122[8] = -(pcVar2[8] == cVar127);
      auVar122[9] = -(pcVar2[9] == cVar128);
      auVar122[10] = -(pcVar2[10] == cVar129);
      auVar122[0xb] = -(pcVar2[0xb] == cVar130);
      auVar122[0xc] = -(pcVar2[0xc] == cVar127);
      auVar122[0xd] = -(pcVar2[0xd] == cVar128);
      auVar122[0xe] = -(pcVar2[0xe] == cVar129);
      auVar122[0xf] = -(pcVar2[0xf] == cVar130);
      auVar122 = auVar122 & auVar119;
      uVar7 = (ushort)(SUB161(auVar122 >> 7,0) & 1) | (ushort)(SUB161(auVar122 >> 0xf,0) & 1) << 1 |
              (ushort)(SUB161(auVar122 >> 0x17,0) & 1) << 2 |
              (ushort)(SUB161(auVar122 >> 0x1f,0) & 1) << 3 |
              (ushort)(SUB161(auVar122 >> 0x27,0) & 1) << 4 |
              (ushort)(SUB161(auVar122 >> 0x2f,0) & 1) << 5 |
              (ushort)(SUB161(auVar122 >> 0x37,0) & 1) << 6 |
              (ushort)(SUB161(auVar122 >> 0x3f,0) & 1) << 7 |
              (ushort)(SUB161(auVar122 >> 0x47,0) & 1) << 8 |
              (ushort)(SUB161(auVar122 >> 0x4f,0) & 1) << 9 |
              (ushort)(SUB161(auVar122 >> 0x57,0) & 1) << 10 |
              (ushort)(SUB161(auVar122 >> 0x5f,0) & 1) << 0xb |
              (ushort)(SUB161(auVar122 >> 0x67,0) & 1) << 0xc |
              (ushort)(SUB161(auVar122 >> 0x6f,0) & 1) << 0xd |
              (ushort)(SUB161(auVar122 >> 0x77,0) & 1) << 0xe |
              (ushort)(byte)(auVar122[0xf] >> 7) << 0xf;
      if (uVar7 != 0) {
        uVar107 = FUN_14001d9e0((longlong *)&local_140,lVar115 + -0x10,(uint)uVar7,(byte)param_1);
        param_1 = (undefined ***)
                  (ulonglong)
                  ((uint)CONCAT71((int7)((ulonglong)uVar107 >> 8),(byte)uVar107 | (byte)param_1) &
                  0xffffff01);
      }
      goto LAB_1400151fa;
    }
    do {
      iVar104 = memcmp(param_3,param_1,param_2);
      if (iVar104 == 0) goto LAB_1400151f7;
      param_3 = (void *)((longlong)param_3 + 1);
      param_4 = param_4 - 1;
    } while (param_2 <= param_4);
  }
  else if (param_2 == param_4) {
    iVar104 = memcmp(param_1,param_3,param_2);
    param_1 = (undefined ***)CONCAT71((int7)((ulonglong)param_1 >> 8),iVar104 == 0);
    goto LAB_1400151fa;
  }
LAB_140014cf1:
  param_1 = (undefined ***)0x0;
LAB_1400151fa:
  return (ulonglong)param_1 & 0xffffff01;
  while( true ) {
    pppuVar109 = local_138;
    if (local_e0 <= (undefined ***)((longlong)local_138 - 1U)) goto LAB_140015256;
    pppuVar108 = (undefined ***)((longlong)pppuVar112 + (longlong)local_118);
    if (local_f0 <= pppuVar108) goto LAB_140015268;
    param_1 = (undefined ***)0x0;
    pppuVar109 = pppuVar112;
    if (*(char *)(local_e8 + (longlong)pppuVar112) !=
        *(char *)((longlong)local_f8 + (longlong)pppuVar108)) break;
LAB_1400151cf:
    pppuVar112 = (undefined ***)((longlong)pppuVar109 + -1);
    if (pppuVar109 == (undefined ***)0x0) goto LAB_1400151f7;
  }
  local_118 = (undefined ***)((longlong)local_118 + local_128);
LAB_140015181:
  pppuVar108 = (undefined ***)((longlong)local_118 + lVar115);
  param_1 = (undefined ***)0x0;
  if (local_f0 <= pppuVar108) goto LAB_1400151fa;
  goto LAB_14001518c;
  while( true ) {
    pppuVar112 = (undefined ***)((longlong)pppuVar111 + -1);
    if (local_e0 <= pppuVar112) goto LAB_140015256;
    pppuVar108 = (undefined ***)((longlong)pppuVar112 + (longlong)local_118);
    if (local_f0 <= pppuVar108) goto LAB_140015268;
    param_1 = (undefined ***)0x0;
    pppuVar111 = pppuVar112;
    if (*(char *)(local_e8 + (longlong)pppuVar112) !=
        *(char *)((longlong)local_f8 + (longlong)pppuVar108)) break;
LAB_140015031:
    if (pppuVar111 <= pppuVar109) goto LAB_1400151f7;
  }
  local_118 = (undefined ***)((longlong)local_118 + local_128);
  pppuVar109 = local_d8;
LAB_14001501e:
  pppuVar108 = (undefined ***)((longlong)local_118 + lVar115);
  param_1 = (undefined ***)0x0;
  if (local_f0 <= pppuVar108) goto LAB_1400151fa;
  goto LAB_140014fcf;
LAB_140015256:
  FUN_14001d0be(pppuVar112,local_e0,&DAT_1400214e8);
  local_f0 = local_e0;
LAB_140015268:
  FUN_14001d0be(pppuVar108,local_f0,&DAT_140021500);
  local_118 = pppuVar108;
  local_138 = pppuVar109;
LAB_140015277:
  pppuVar108 = (undefined ***)((longlong)local_118 + (longlong)local_138);
  if ((undefined ***)((longlong)local_118 + (longlong)local_138) < local_f0) {
    pppuVar108 = local_f0;
  }
  pppuVar109 = (undefined ***)&DAT_140021518;
  FUN_14001d0be(pppuVar108,local_f0,&DAT_140021518);
  local_f8 = pppuVar108;
  local_138 = pppuVar109;
LAB_14001528d:
  FUN_14001d5d0(local_f8,local_f0,local_138,local_f0,(undefined ***)&DAT_140021948);
  pcVar6 = (code *)swi(3);
  uVar105 = (*pcVar6)();
  return uVar105;
}


// Function: FUN_1400152b0

void FUN_1400152b0(ulonglong *param_1)

{
  LPVOID lpMem;
  HANDLE hHeap;
  
  if ((*param_1 & 0x7fffffffffffffff) == 0) {
    return;
  }
  lpMem = (LPVOID)param_1[1];
  hHeap = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x0001400152e5. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  HeapFree(hHeap,0,lpMem);
  return;
}


// Function: FUN_140015370

void FUN_140015370(undefined8 param_1,longlong param_2)

{
  FUN_1400152b0(*(ulonglong **)(param_2 + 0x40));
  return;
}


// Function: FUN_1400153c0

ulonglong FUN_1400153c0(undefined8 *param_1,int *param_2,char param_3)

{
  byte *pbVar1;
  byte bVar2;
  undefined8 uVar3;
  longlong lVar4;
  code *pcVar5;
  char cVar6;
  undefined1 uVar7;
  uint uVar8;
  ulonglong uVar9;
  undefined **ppuVar10;
  undefined7 extraout_var;
  HANDLE hHeap;
  undefined **ppuVar11;
  undefined **ppuVar12;
  undefined **ppuVar13;
  byte *pbVar14;
  byte *pbVar15;
  longlong lVar16;
  undefined8 unaff_R15;
  ulonglong uVar17;
  ulonglong local_98;
  byte *local_90;
  undefined **local_88;
  undefined8 local_78;
  byte *local_50;
  undefined8 local_48;
  
  local_48 = 0xfffffffffffffffe;
  if (*param_2 == 1) {
    FUN_140016070(&local_98,*(ushort **)(param_2 + 2),*(ulonglong *)(param_2 + 4));
    uVar9 = CONCAT71(local_98._1_7_,(byte)local_98);
    local_50 = local_90;
    ppuVar13 = local_88;
  }
  else {
    FUN_140009c40(&local_98,(longlong)*(ushort **)(param_2 + 2),*(ulonglong *)(param_2 + 4));
    ppuVar13 = (undefined **)0x9;
    if ((byte)local_98 == 0) {
      ppuVar13 = local_88;
    }
    local_50 = (byte *)"<unknown>";
    if ((byte)local_98 == 0) {
      local_50 = local_90;
    }
    uVar9 = 0;
  }
  if (param_3 == '\0') {
    FUN_140016220((undefined1 *)&local_98,local_50,ppuVar13);
                    /* WARNING: Could not recover jumptable at 0x0001400154d3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar9 = (*(code *)((longlong)&UINT_1400243f0 + (longlong)(int)(&UINT_1400243f0)[(byte)local_98])
            )(local_88,local_78,ppuVar13,local_50);
    return uVar9;
  }
  pbVar1 = local_50 + (longlong)ppuVar13;
  uVar3 = *param_1;
  lVar4 = param_1[1];
  ppuVar12 = (undefined **)0x0;
  uVar17 = CONCAT71((int7)((ulonglong)unaff_R15 >> 8),1);
LAB_140015d2f:
  ppuVar10 = ppuVar13;
  if (ppuVar12 != ppuVar13) {
    ppuVar11 = ppuVar12;
    pbVar15 = local_50 + (longlong)ppuVar12;
    do {
      pbVar14 = pbVar15 + 1;
      bVar2 = *pbVar15;
      lVar16 = 1;
      ppuVar10 = ppuVar12;
      if ((char)bVar2 < '\0') {
        if (bVar2 < 0xe0) {
          if (pbVar14 != pbVar1) {
            pbVar14 = pbVar15 + 2;
          }
          lVar16 = 2;
        }
        else if (bVar2 == 0xed) {
          if ((pbVar14 == pbVar1) || (pbVar15 + 2 == pbVar1)) break;
          if (0x9f < pbVar15[1]) goto LAB_140015df6;
          pbVar14 = pbVar15 + 3;
          lVar16 = 3;
        }
        else {
          pbVar15 = pbVar15 + 2;
          if (pbVar14 == pbVar1) {
            pbVar15 = pbVar14;
          }
          pbVar14 = pbVar15 + (pbVar15 != pbVar1);
          lVar16 = 3;
          if (0xef < bVar2) {
            pbVar14 = pbVar14 + (pbVar14 != pbVar1);
            lVar16 = 4;
          }
        }
      }
      ppuVar11 = (undefined **)((longlong)ppuVar11 + lVar16);
      pbVar15 = pbVar14;
      if (pbVar14 == pbVar1) break;
    } while( true );
  }
  if (ppuVar10 == (undefined **)0x0) {
    uVar7 = FUN_140008ce0(param_1,local_50 + (longlong)ppuVar10,
                          (byte *)((longlong)ppuVar13 - (longlong)ppuVar10));
    uVar8 = (uint)CONCAT71(extraout_var,uVar7);
  }
  else {
    uVar8 = (**(code **)(lVar4 + 0x18))
                      (uVar3,local_50 + (longlong)ppuVar10,
                       (byte *)((longlong)ppuVar13 - (longlong)ppuVar10));
  }
  uVar17 = (ulonglong)uVar8;
  goto LAB_140015e89;
LAB_140015df6:
  if (ppuVar11 < ppuVar12) {
    FUN_14001d3d0(ppuVar12,ppuVar11,&PTR_s_library_std_src_sys_common_wtf8__140022680);
    goto LAB_140016003;
  }
  if (ppuVar13 < ppuVar11) {
    FUN_14001d1e0(ppuVar11,ppuVar13,&PTR_s_library_std_src_sys_common_wtf8__140022680);
    goto LAB_140016003;
  }
  pcVar5 = *(code **)(lVar4 + 0x18);
  cVar6 = (*pcVar5)(uVar3,local_50 + (longlong)ppuVar12,(longlong)ppuVar11 - (longlong)ppuVar12);
  if ((cVar6 != '\0') || (cVar6 = (*pcVar5)(uVar3,&DAT_140022698,3), cVar6 != '\0')) {
LAB_140015e89:
    if ((uVar9 & 0x7fffffffffffffff) != 0) {
      hHeap = GetProcessHeap();
      HeapFree(hHeap,0,local_50);
    }
    return uVar17 & 0xffffffff;
  }
  ppuVar12 = (undefined **)((longlong)ppuVar11 + 3);
  if (ppuVar13 < ppuVar12) {
    FUN_14001d160(ppuVar12,ppuVar13,&PTR_s_library_std_src_sys_common_wtf8__1400226a0);
LAB_140016003:
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  goto LAB_140015d2f;
}


// Function: FUN_140016070

void FUN_140016070(ulonglong *param_1,ushort *param_2,ulonglong param_3)

{
  ushort *puVar1;
  ushort uVar2;
  code *pcVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint unaff_R12D;
  bool bVar7;
  ulonglong local_68;
  ulonglong uStack_60;
  ulonglong local_58;
  undefined1 uStack_50;
  undefined7 uStack_4f;
  undefined8 local_48;
  
  local_48 = 0xfffffffffffffffe;
  if ((longlong)param_3 < 0) {
    FUN_14001cfe0(&PTR_s_library_std_src_sys_common_wtf8__1400223a0);
    pcVar3 = (code *)swi(3);
    (*pcVar3)();
    return;
  }
  if (param_3 != 0) {
    uStack_60 = FUN_14001b5f0(0,param_3);
    if (uStack_60 != 0) goto LAB_1400160c2;
    FUN_14001cfb9(1,param_3);
  }
  uStack_60 = 1;
LAB_1400160c2:
  local_58 = 0;
  uStack_50 = 1;
  puVar1 = param_2 + param_3;
  bVar7 = false;
  local_68 = param_3;
  do {
    while( true ) {
      uVar4 = unaff_R12D;
      if (!bVar7) {
        if (param_2 == puVar1) {
          param_1[2] = local_58;
          param_1[3] = CONCAT71(uStack_4f,uStack_50);
          *param_1 = local_68;
          param_1[1] = uStack_60;
          return;
        }
        uVar2 = *param_2;
        param_2 = param_2 + 1;
        uVar4 = (uint)uVar2;
      }
      uVar6 = uVar4 & 0xffff;
      if ((uVar4 & 0xf800) == 0xd800) break;
LAB_14001610f:
      bVar7 = false;
      FUN_140016da0(&local_68,uVar6);
    }
    if (uVar6 < 0xdc00) {
      if (param_2 == puVar1) {
        bVar7 = false;
        param_2 = puVar1;
      }
      else {
        uVar5 = (uint)*param_2;
        param_2 = param_2 + 1;
        if (0xfbff < (uVar5 + 0x2000 & 0xffff)) {
          uVar6 = (uint)((ulonglong)(uVar4 & 0x3ff) * 0x4000000 + 0x100000000 >> 0x10) |
                  uVar5 & 0x3ff;
          goto LAB_14001610f;
        }
        bVar7 = true;
        unaff_R12D = uVar5;
      }
    }
    else {
      bVar7 = false;
    }
    uStack_50 = 0;
    FUN_140016da0(&local_68,uVar6);
  } while( true );
}


// Function: FUN_140016220

void FUN_140016220(undefined1 *param_1,byte *param_2,undefined **param_3)

{
  code *pcVar1;
  uint uVar2;
  ulonglong uVar3;
  byte *pbVar4;
  byte *pbVar5;
  ulonglong uVar6;
  byte bVar7;
  longlong lVar8;
  longlong lVar9;
  byte bVar10;
  longlong lVar11;
  undefined **ppuVar12;
  ulonglong uVar13;
  longlong lVar14;
  uint uVar15;
  uint uVar16;
  longlong lVar17;
  undefined **ppuVar18;
  uint uVar19;
  bool bVar20;
  
  if (param_3 == (undefined **)0x0) {
    uVar13 = 0;
    bVar7 = 0;
    uVar6 = 0;
    uVar3 = 0;
    uVar19 = 0;
    bVar10 = 0;
    uVar16 = 0;
    uVar15 = 0;
  }
  else {
    uVar15 = (uint)*param_2;
    if (*param_2 == 0x2f) {
      uVar15 = 0x5c;
    }
    if (param_3 == (undefined **)0x1) {
      uVar13 = 0;
      bVar7 = 0;
      uVar6 = 0;
      uVar3 = 0;
      uVar19 = 0;
      bVar10 = 0;
      uVar16 = 0;
    }
    else {
      uVar16 = 0x5c;
      if (param_2[1] != 0x2f) {
        uVar16 = (uint)param_2[1];
      }
      if (param_3 == (undefined **)0x2) {
        uVar13 = 0;
        bVar7 = 0;
        uVar6 = 0;
        uVar3 = 0;
        uVar19 = 0;
        bVar10 = 0;
      }
      else {
        bVar10 = param_2[2];
        if (bVar10 == 0x2f) {
          bVar10 = 0x5c;
        }
        if (param_3 == (undefined **)0x3) {
          uVar13 = 0;
          bVar7 = 0;
          uVar6 = 0;
          uVar3 = 0;
          uVar19 = 0;
        }
        else {
          uVar19 = 0x5c;
          if (param_2[3] != 0x2f) {
            uVar19 = (uint)param_2[3];
          }
          if (param_3 == (undefined **)&DAT_00000004) {
            uVar13 = 0;
            bVar7 = 0;
            uVar6 = 0;
            uVar3 = 0;
          }
          else {
            uVar3 = (ulonglong)param_2[4];
            if (param_2[4] == 0x2f) {
              uVar3 = 0x5c;
            }
            if (param_3 == (undefined **)&DAT_00000005) {
              uVar13 = 0;
              bVar7 = 0;
              uVar6 = 0;
            }
            else {
              uVar2 = 0x5c;
              if (param_2[5] != 0x2f) {
                uVar2 = (uint)param_2[5];
              }
              uVar6 = (ulonglong)uVar2;
              if (param_3 == (undefined **)0x6) {
                uVar13 = 0;
                bVar7 = 0;
              }
              else {
                bVar7 = param_2[6];
                if (bVar7 == 0x2f) {
                  bVar7 = 0x5c;
                }
                if (param_3 == (undefined **)0x7) {
                  uVar13 = 0;
                }
                else {
                  uVar13 = 0x5c;
                  if (param_2[7] != 0x2f) {
                    uVar13 = (ulonglong)param_2[7];
                  }
                  uVar13 = uVar13 << 0x38;
                }
              }
            }
          }
        }
      }
    }
  }
  ppuVar12 = (undefined **)&DAT_00000008;
  if (param_3 < &DAT_00000008) {
    ppuVar12 = param_3;
  }
  if ((param_3 < (undefined **)0x2) || ((uVar15 | uVar16 << 8) != 0x5c5c)) {
    if (((undefined **)0x1 < param_3) &&
       ((param_2[1] == 0x3a && (bVar10 = *param_2, (byte)((bVar10 & 0xdf) + 0xbf) < 0x1a)))) {
      *param_1 = 5;
      param_1[1] = (0x60 < bVar10) << 5 ^ bVar10;
      return;
    }
    goto LAB_1400164bc;
  }
  if (((uint)ppuVar12 & 0xe) == 2) {
LAB_140016419:
    if (param_3 == (undefined **)0x2) goto LAB_1400164bc;
  }
  else {
    uVar16 = (uint)bVar10 | uVar19 << 8;
    if (uVar16 == 0x5c2e) {
      if ((undefined **)0x3 < param_3) {
        lVar14 = 0;
        lVar17 = (longlong)param_3 + -4;
        lVar11 = lVar14;
        if (lVar17 != 0) {
          do {
            bVar10 = (param_2 + 4)[lVar14];
            lVar11 = lVar14;
            if ((bVar10 == 0x2f) || (bVar10 == 0x5c)) break;
            lVar14 = lVar14 + 1;
            lVar11 = lVar17;
          } while (lVar17 != lVar14);
        }
        *param_1 = 3;
        *(byte **)(param_1 + 8) = param_2 + 4;
        *(longlong *)(param_1 + 0x10) = lVar11;
        return;
      }
LAB_14001668d:
      ppuVar12 = &PTR_s_library_std_src_sys_path_windows_1400231d0;
      FUN_14001d160(4,param_3,&PTR_s_library_std_src_sys_path_windows_1400231d0);
LAB_1400166a4:
      FUN_14001d160(8,ppuVar12,&PTR_s_library_std_src_sys_path_windows_1400231d0);
      pcVar1 = (code *)swi(3);
      (*pcVar1)();
      return;
    }
    if (uVar16 != 0x5c3f) goto LAB_140016419;
    if (param_3 < &DAT_00000004) {
      ppuVar12 = &PTR_s_library_std_src_sys_path_windows_1400231b8;
      FUN_14001d1e0(4,param_3,&PTR_s_library_std_src_sys_path_windows_1400231b8);
      param_3 = ppuVar12;
      goto LAB_14001668d;
    }
    if ((((*param_2 != 0x2f) && (param_2[1] != 0x2f)) && (param_2[2] != 0x2f)) &&
       (param_2[3] != 0x2f)) {
      if ((((uint)ppuVar12 & 0xc) != 4) &&
         ((uVar3 << 0x20 | uVar6 << 0x28 | (ulonglong)bVar7 << 0x30 | uVar13) == 0x5c434e5500000000)
         ) {
        ppuVar12 = param_3;
        if (&DAT_00000008 <= param_3) {
          pbVar4 = (byte *)0x1;
          ppuVar12 = param_3 + -1;
          if (ppuVar12 == (undefined **)0x0) {
            ppuVar18 = (undefined **)0x0;
LAB_14001665b:
            ppuVar12 = ppuVar18;
            lVar11 = 0;
          }
          else {
            pbVar5 = param_2 + 9;
            lVar14 = (longlong)param_3 + -10;
            lVar11 = 0;
            ppuVar18 = (undefined **)0x0;
            do {
              if (pbVar5[-1] == 0x5c) {
                pbVar4 = param_2 + 8 + (longlong)ppuVar18 + 1;
                lVar17 = (longlong)ppuVar12 - ((longlong)ppuVar18 + 1);
                if (lVar17 == 0) goto LAB_14001665b;
                lVar8 = 0;
                goto LAB_140016643;
              }
              ppuVar18 = (undefined **)((longlong)ppuVar18 + 1);
              pbVar5 = pbVar5 + 1;
              lVar14 = lVar14 + -1;
            } while (lVar14 != -2);
          }
          goto LAB_14001665e;
        }
        goto LAB_1400166a4;
      }
      pbVar4 = param_2 + 4;
      uVar13 = (longlong)param_3 - 4;
      if (uVar13 < 3) {
        uVar3 = uVar13;
        if (param_3 == (undefined **)&DAT_00000004) goto LAB_14001661d;
        if (param_3 == (undefined **)0x6) goto LAB_1400165cf;
      }
      else if ((param_2[6] == 0x2f) || (param_2[6] == 0x5c)) {
LAB_1400165cf:
        if ((param_2[5] == 0x3a) && (bVar10 = *pbVar4, (byte)((bVar10 & 0xdf) + 0xbf) < 0x1a)) {
          *param_1 = 2;
          param_1[1] = (0x60 < bVar10) << 5 ^ bVar10;
          return;
        }
      }
      uVar6 = 0;
      do {
        uVar3 = uVar6;
        if (pbVar4[uVar6] == 0x5c) break;
        uVar6 = uVar6 + 1;
        uVar3 = uVar13;
      } while ((longlong)param_3 - 4U != uVar6);
LAB_14001661d:
      *param_1 = 0;
      *(byte **)(param_1 + 8) = pbVar4;
      *(ulonglong *)(param_1 + 0x10) = uVar3;
      return;
    }
  }
  pbVar4 = param_2 + 3;
  lVar11 = (longlong)param_3 + -4;
  lVar14 = 0;
  do {
    if ((pbVar4[-1] == 0x2f) || (pbVar4[-1] == 0x5c)) {
      lVar17 = (longlong)param_3 + (-2 - (lVar14 + 1));
      if (lVar17 != 0) {
        lVar8 = 0;
        goto LAB_140016480;
      }
      break;
    }
    lVar14 = lVar14 + 1;
    pbVar4 = pbVar4 + 1;
    lVar11 = lVar11 + -1;
  } while (lVar11 != -2);
LAB_1400164bc:
  *param_1 = 6;
  return;
  while (bVar20 = lVar8 != lVar11, lVar9 = lVar17, lVar8 = lVar8 + 1, bVar20) {
LAB_140016480:
    lVar9 = lVar8;
    if ((pbVar4[lVar8] == 0x2f) || (pbVar4[lVar8] == 0x5c)) break;
  }
  if ((lVar14 != 0) && (lVar9 != 0)) {
    *param_1 = 4;
    *(byte **)(param_1 + 8) = param_2 + 2;
    *(longlong *)(param_1 + 0x10) = lVar14;
    *(byte **)(param_1 + 0x18) = param_2 + 2 + lVar14 + 1;
    *(longlong *)(param_1 + 0x20) = lVar9;
    return;
  }
  goto LAB_1400164bc;
  while (bVar20 = lVar8 != lVar14, lVar11 = lVar17, lVar8 = lVar8 + 1, bVar20) {
LAB_140016643:
    ppuVar12 = ppuVar18;
    lVar11 = lVar8;
    if (pbVar5[lVar8] == 0x5c) break;
  }
LAB_14001665e:
  *param_1 = 1;
  *(byte **)(param_1 + 8) = param_2 + 8;
  *(undefined ***)(param_1 + 0x10) = ppuVar12;
  *(byte **)(param_1 + 0x18) = pbVar4;
  *(longlong *)(param_1 + 0x20) = lVar11;
  return;
}


// Function: FUN_1400166c0

void FUN_1400166c0(byte *param_1,undefined8 *param_2)

{
  byte bVar1;
  code *pcVar2;
  char *pcVar3;
  byte bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  byte bVar7;
  char *pcVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  byte local_5c;
  
  bVar7 = *(byte *)(param_2 + 7);
  if (bVar7 != 3) {
    bVar1 = *(byte *)(param_2 + 2);
    if (*(byte *)((longlong)param_2 + 0x39) != 3) {
      local_5c = (2 < bVar1) * '\x03' + 7;
      uVar5 = param_2[1];
      pcVar3 = (char *)*param_2;
      uVar9 = uVar5;
LAB_140016760:
      do {
        do {
          uVar6 = uVar9;
          pcVar8 = pcVar3;
          if (*(byte *)((longlong)param_2 + 0x39) < bVar7) goto LAB_14001670a;
          if (bVar7 == 0) {
                    /* WARNING: Could not recover jumptable at 0x0001400168c8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            (*(code *)((longlong)&UINT_140024494 + (longlong)(int)(&UINT_140024494)[(uint)bVar1]))()
            ;
            return;
          }
          if (bVar7 != 1) {
            if (uVar6 != 0) {
              uVar11 = 0;
              if (bVar1 < 3) {
                do {
                  if (pcVar8[uVar11] == '\\') goto LAB_1400168d1;
                  uVar11 = uVar11 + 1;
                } while (uVar6 != uVar11);
              }
              else {
                do {
                  if ((pcVar8[uVar11] == '/') || (pcVar8[uVar11] == '\\')) goto LAB_1400168d1;
                  uVar11 = uVar11 + 1;
                } while (uVar6 != uVar11);
              }
              uVar9 = 0;
              uVar11 = uVar6;
              if (uVar6 != 0) goto LAB_1400168df;
              goto LAB_1400167ed;
            }
            *(undefined1 *)(param_2 + 7) = 3;
            goto LAB_14001670a;
          }
          *(undefined1 *)(param_2 + 7) = 2;
          if ((*(byte *)((longlong)param_2 + 0x3a) & 1) != 0) {
            if (uVar5 != 0) {
              *param_2 = pcVar8 + 1;
              param_2[1] = uVar5 - 1;
              *param_1 = 6;
              return;
            }
            goto LAB_140016ad0;
          }
          bVar7 = 2;
          pcVar3 = pcVar8;
          uVar9 = uVar6;
        } while ((bVar1 < 3) || (bVar1 == 5));
        if (bVar1 != 6) {
          *param_1 = 6;
          return;
        }
        uVar9 = 0;
      } while (uVar6 == 0);
      if ((uVar6 == 1) || (*pcVar8 != '.')) {
        uVar9 = uVar6;
        if ((uVar6 != 1) || (*pcVar8 != '.')) goto LAB_140016760;
      }
      else if ((pcVar8[1] != '/') && (uVar9 = uVar6, pcVar8[1] != '\\')) goto LAB_140016760;
      if (uVar5 != 0) {
        *param_2 = pcVar8 + 1;
        param_2[1] = uVar5 - 1;
        *param_1 = 7;
        return;
      }
      goto LAB_140016ae3;
    }
  }
LAB_14001670a:
  *param_1 = 10;
  return;
LAB_1400168d1:
  uVar9 = 1;
  if (uVar11 == 0) {
LAB_1400167ed:
    uVar5 = uVar6 - uVar9;
    if (uVar9 <= uVar6) {
      *param_2 = pcVar8 + uVar9;
      param_2[1] = uVar5;
      bVar7 = 2;
      pcVar3 = pcVar8 + uVar9;
      uVar9 = uVar5;
      goto LAB_140016760;
    }
    goto LAB_140016aa0;
  }
LAB_1400168df:
  if (uVar11 == 2) {
    bVar4 = (pcVar8[1] == '.' && *pcVar8 == '.') ^ 9;
switchD_14001596d_caseD_13:
    uVar10 = uVar9 + uVar11;
    uVar5 = uVar6 - uVar10;
    if (uVar10 <= uVar6) {
      *param_2 = pcVar8 + uVar10;
      param_2[1] = uVar5;
      bVar7 = 2;
      pcVar3 = pcVar8 + uVar10;
      uVar9 = uVar5;
      if (bVar4 != 10) {
LAB_1400169fa:
        *param_1 = bVar4;
        *(char **)(param_1 + 8) = pcVar8;
        *(ulonglong *)(param_1 + 0x10) = uVar11;
        return;
      }
      goto LAB_140016760;
    }
  }
  else {
    if (uVar11 == 1) {
      bVar4 = local_5c;
      if (*pcVar8 != '.') {
        bVar4 = 9;
      }
      goto switchD_14001596d_caseD_13;
    }
    uVar5 = uVar9 + uVar11;
    if (uVar5 <= uVar6) {
      *param_2 = pcVar8 + uVar5;
      param_2[1] = uVar6 - uVar5;
      bVar4 = 9;
      goto LAB_1400169fa;
    }
  }
  uVar9 = uVar9 + uVar11;
LAB_140016aa0:
  uVar5 = uVar6;
  uVar11 = uVar6;
  FUN_14001d160(uVar9,uVar6,&PTR_s_library_std_src_path_rs_140022388);
  FUN_14001d1e0(uVar5,uVar6,&PTR_s_library_std_src_path_rs_140022328);
  FUN_14001d160(uVar11,uVar6,&PTR_s_library_std_src_path_rs_140022340);
LAB_140016ad0:
  FUN_14001d160(1,0,&PTR_s_library_std_src_path_rs_140022370);
LAB_140016ae3:
  FUN_14001d160(1,0,&PTR_s_library_std_src_path_rs_140022358);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_140016b00

void FUN_140016b00(longlong *param_1,longlong *param_2)

{
  code *pcVar1;
  longlong lVar2;
  ulonglong uVar3;
  byte bVar4;
  longlong lVar5;
  char *pcVar6;
  ulonglong uVar7;
  byte bVar8;
  ulonglong uVar9;
  longlong lVar10;
  char *pcVar11;
  bool bVar12;
  
  bVar4 = *(byte *)(param_2 + 7);
  if (bVar4 < 2) {
    uVar7 = (ulonglong)*(byte *)((longlong)param_2 + 0x3a);
    if (((*(byte *)((longlong)param_2 + 0x3a) & 1) == 0) && ((byte)((char)param_2[2] - 5U) < 2)) {
      lVar2 = *param_2;
      uVar9 = param_2[1];
      if (bVar4 == 0 && (char)param_2[2] != '\x06') {
        uVar3 = 2;
        if (uVar9 < 2) goto LAB_140016d7f;
      }
      else {
        uVar3 = 0;
      }
      if (uVar3 == uVar9) goto LAB_140016b6e;
      pcVar11 = (char *)(lVar2 + uVar3 + 1);
      bVar12 = pcVar11 == (char *)(uVar9 + lVar2);
      if (*(char *)(lVar2 + uVar3) == '.' && !bVar12) {
        bVar12 = *pcVar11 == '/' || *pcVar11 == '\\';
      }
      else {
        bVar12 = bVar12 && *(char *)(lVar2 + uVar3) == '.';
      }
    }
    else {
LAB_140016b6e:
      bVar12 = false;
    }
    if (bVar4 == 0) {
                    /* WARNING: Could not recover jumptable at 0x000140016cf7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*(code *)((longlong)&UINT_1400244e0 +
                (longlong)(int)(&UINT_1400244e0)[*(byte *)(param_2 + 2)]))();
      return;
    }
  }
  else {
    uVar7 = 0;
    bVar12 = false;
  }
  uVar9 = uVar7 + bVar12;
  uVar3 = param_2[1];
  if (uVar9 <= uVar3) {
    lVar2 = *param_2;
    pcVar11 = (char *)(lVar2 + uVar9);
    if (uVar9 == uVar3) {
      bVar4 = *(byte *)(param_2 + 2);
      lVar10 = 0;
    }
    else {
      bVar4 = *(byte *)(param_2 + 2);
      lVar5 = ((uVar7 + bVar12) - uVar3) + 1;
      pcVar6 = (char *)(uVar3 + lVar2 + -1);
      lVar10 = 0;
      if (bVar4 < 3) {
        do {
          if (*pcVar6 == '\\') goto LAB_140016c0b;
          lVar5 = lVar5 + 1;
          pcVar6 = pcVar6 + -1;
        } while (lVar5 != 1);
      }
      else {
        do {
          if ((*pcVar6 == '/') || (*pcVar6 == '\\')) goto LAB_140016c0b;
          lVar5 = lVar5 + 1;
          pcVar6 = pcVar6 + -1;
        } while (lVar5 != 1);
      }
    }
LAB_140016c29:
    lVar2 = uVar3 - uVar9;
    if (lVar2 == 0) {
      bVar8 = 10;
    }
    else if (lVar2 == 2) {
      bVar8 = (pcVar11[1] == '.' && *pcVar11 == '.') ^ 9;
    }
    else {
      bVar8 = 9;
      if ((lVar2 == 1) && (*pcVar11 == '.')) {
        pcVar11 = (char *)(ulonglong)(2 < bVar4);
        bVar8 = (2 < bVar4) * '\x03' + 7;
      }
    }
    *param_1 = lVar10 + lVar2;
    *(byte *)(param_1 + 1) = bVar8;
    param_1[2] = (longlong)pcVar11;
    param_1[3] = lVar2;
    return;
  }
  uVar3 = FUN_14001d160(uVar9,uVar3,&PTR_s_library_std_src_path_rs_1400222c8);
  goto LAB_140016d6d;
LAB_140016c0b:
  uVar9 = (uVar9 - lVar5) + 1;
  if (uVar9 <= uVar3) {
    pcVar11 = (char *)(lVar2 + uVar9);
    lVar10 = 1;
    goto LAB_140016c29;
  }
LAB_140016d6d:
  uVar9 = FUN_14001d160(uVar9,uVar3,&PTR_s_library_std_src_path_rs_1400222e0);
LAB_140016d7f:
  FUN_14001d160(2,uVar9,&PTR_s_library_std_src_path_rs_1400222b0);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_140016da0

void FUN_140016da0(ulonglong *param_1,uint param_2)

{
  undefined1 uVar1;
  ulonglong uVar2;
  ulonglong _Size;
  uint local_24;
  
  uVar1 = (undefined1)param_2;
  if (param_2 < 0x80) {
    local_24 = param_2 & 0xff;
    _Size = 1;
  }
  else if (param_2 < 0x800) {
    local_24 = (ushort)(CONCAT11(uVar1,(char)(param_2 >> 6)) | 0xc0) & 0xffff3fff | 0x8000;
    _Size = 2;
  }
  else if (param_2 < 0x10000) {
    local_24 = (CONCAT12(uVar1,CONCAT11((char)(param_2 >> 6),(char)(param_2 >> 0xc))) & 0xff3fff |
               0x80e0) & 0xff3fffff | 0x800000;
    _Size = 3;
  }
  else {
    local_24 = CONCAT13(uVar1,CONCAT12((char)(param_2 >> 6),
                                       CONCAT11((char)(param_2 >> 0xc),(char)(param_2 >> 0x12)))) &
               0x3f3f3fff | 0x808080f0;
    _Size = 4;
  }
  uVar2 = param_1[2];
  if (*param_1 - uVar2 < _Size) {
    FUN_14001d880(param_1,uVar2,_Size,(LPVOID)0x1,1);
    uVar2 = param_1[2];
  }
  memcpy((void *)(param_1[1] + uVar2),&local_24,_Size);
  param_1[2] = uVar2 + _Size;
  return;
}


// Function: FUN_140017190

undefined ** FUN_140017190(undefined ***param_1,undefined **param_2,undefined **param_3)

{
  undefined8 *puVar1;
  code *pcVar2;
  ulonglong uVar3;
  HANDLE pvVar4;
  undefined ***pppuVar5;
  LPVOID lpMem;
  
  do {
    while( true ) {
      if ((undefined ***)param_3 == (undefined ***)0x0) {
        return (undefined **)0x0;
      }
      pppuVar5 = (undefined ***)param_2;
      uVar3 = FUN_140017720(0xfffffff4,(undefined ***)param_2,(undefined ***)param_3,param_1);
      if ((uVar3 & 1) != 0) break;
      if (pppuVar5 == (undefined ***)0x0) {
        return &PTR_s_failed_to_write_whole_buffer_140021c50;
      }
      if (param_3 < pppuVar5) {
        FUN_14001d160(pppuVar5,param_3,&PTR_s_library_std_src_io_mod_rs_140022238);
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      param_2 = (undefined **)((longlong)param_2 + (longlong)pppuVar5);
      param_3 = (undefined **)((longlong)param_3 - (longlong)pppuVar5);
    }
    switch((uint)pppuVar5 & 3) {
    case 0:
      if (*(char *)(pppuVar5 + 2) != '#') {
        return (undefined **)pppuVar5;
      }
      break;
    case 1:
      if (*(char *)((longlong)pppuVar5 + 0xf) != '#') {
        return (undefined **)pppuVar5;
      }
      lpMem = *(LPVOID *)((longlong)pppuVar5 + -1);
      puVar1 = *(undefined8 **)((longlong)pppuVar5 + 7);
      if ((code *)*puVar1 != (code *)0x0) {
        (*(code *)*puVar1)(lpMem);
      }
      if (puVar1[1] != 0) {
        if (0x10 < (ulonglong)puVar1[2]) {
          lpMem = *(LPVOID *)((longlong)lpMem + -8);
        }
        pvVar4 = GetProcessHeap();
        HeapFree(pvVar4,0,lpMem);
      }
      pvVar4 = GetProcessHeap();
      HeapFree(pvVar4,0,(LPVOID)((longlong)pppuVar5 + -1));
      break;
    case 2:
      goto LAB_1400172ba;
    case 3:
      if ((int)((ulonglong)pppuVar5 >> 0x20) != 0x23) {
LAB_1400172ba:
        return (undefined **)pppuVar5;
      }
    }
  } while( true );
}


// Function: FUN_140017720

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8
FUN_140017720(DWORD param_1,undefined ***param_2,undefined ***param_3,undefined ***param_4)

{
  code *pcVar1;
  byte bVar2;
  BOOL BVar3;
  UINT UVar4;
  int iVar5;
  HANDLE hConsoleHandle;
  undefined ***pppuVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined **ppuVar10;
  undefined1 local_a8 [8];
  undefined ***local_a0;
  undefined ***local_98;
  HANDLE local_90;
  undefined8 local_88;
  undefined ***local_80;
  undefined ***pppuStack_78;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined ***local_58;
  undefined ***pppuStack_50;
  ulonglong local_48;
  undefined ***pppuStack_40;
  undefined ***local_38;
  undefined8 local_30;
  
  local_30 = 0xfffffffffffffffe;
  if (param_3 == (undefined ***)0x0) {
    return 0;
  }
  pppuVar6 = param_3;
  hConsoleHandle = GetStdHandle(param_1);
  if (hConsoleHandle == (HANDLE)0x0) {
    return 1;
  }
  if (hConsoleHandle == (HANDLE)0xffffffffffffffff) {
    GetLastError();
    return 1;
  }
  local_88 = (undefined **)((ulonglong)local_88._4_4_ << 0x20);
  BVar3 = GetConsoleMode(hConsoleHandle,(LPDWORD)&local_88);
  if ((BVar3 == 0) || (UVar4 = GetConsoleOutputCP(), UVar4 == 0xfde9)) {
    local_48 = _DAT_140022ed8;
    pppuStack_40 = _UNK_140022ee0;
    pppuVar6 = (undefined ***)0xffffffff;
    if (param_3 < (undefined ***)0xffffffff) {
      pppuVar6 = param_3;
    }
    iVar5 = NtWriteFile(hConsoleHandle,0,0,0,&local_48,param_2,(int)pppuVar6,0,0);
    if (iVar5 != 0x103) {
LAB_140017811:
      if (iVar5 < 0) {
        RtlNtStatusToDosError(iVar5);
        return 1;
      }
      return 0;
    }
    WaitForSingleObject(hConsoleHandle,0xffffffff);
    iVar5 = (int)local_48;
    if ((int)local_48 != 0x103) goto LAB_140017811;
    goto LAB_140017a67;
  }
  bVar2 = *(byte *)((longlong)param_4 + 4);
  if ((ulonglong)bVar2 == 0) {
    pppuVar6 = (undefined ***)0x1000;
    if (param_3 < (undefined ***)0x1000) {
      pppuVar6 = param_3;
    }
    FUN_140009c40(&local_48,(longlong)param_2,(ulonglong)pppuVar6);
    pppuVar6 = pppuStack_40;
    if ((local_48 & 1) == 0) {
LAB_140017906:
      uVar7 = FUN_140017af0(hConsoleHandle,pppuVar6,(undefined **)local_38);
      return uVar7;
    }
    if (pppuStack_40 == (undefined ***)0x0) {
LAB_140017997:
      if ((undefined ***)(ulonglong)(byte)(&DAT_140023228)[*(byte *)param_2] <= param_3) {
        return 1;
      }
      *(byte *)param_4 = *(byte *)param_2;
      *(undefined1 *)((longlong)param_4 + 4) = 1;
      return 0;
    }
    ppuVar10 = (undefined **)pppuStack_40;
    if (param_3 < pppuStack_40) goto LAB_140017a02;
    FUN_140009c40(&local_88,(longlong)param_2,(ulonglong)pppuStack_40);
    pppuVar6 = local_80;
    local_38 = pppuStack_78;
    if ((DWORD)local_88 != 1) goto LAB_140017906;
LAB_140017a17:
    local_58 = local_80;
    pppuStack_50 = pppuStack_78;
    FUN_14001d4d0("called `Result::unwrap()` on an `Err` value",0x2b,&local_58,&DAT_1400215a0,
                  &PTR_s_library_std_src_sys_stdio_window_1400233a8);
  }
  else {
    if (3 < bVar2) {
      local_88 = &PTR_s_Unexpected_number_of_bytes_for_i_140023400;
      local_80 = (undefined ***)0x1;
      pppuStack_78 = (undefined ***)&DAT_00000008;
      local_70 = 0;
      uStack_68 = 0;
      FUN_14001d130(&local_88,&PTR_s_library_std_src_sys_stdio_window_140023410);
LAB_1400179eb:
      ppuVar10 = &PTR_s_library_std_src_sys_stdio_window_140023428;
      FUN_14001d1e0(pppuVar6,4,&PTR_s_library_std_src_sys_stdio_window_140023428);
LAB_140017a02:
      FUN_14001d1e0(ppuVar10,param_3,&PTR_s_library_std_src_sys_stdio_window_140023390);
      goto LAB_140017a17;
    }
    if (-0x41 < *(char *)param_2) {
      *(undefined1 *)((longlong)param_4 + 4) = 0;
      return 1;
    }
    *(char *)((longlong)param_4 + (ulonglong)bVar2) = *(char *)param_2;
    bVar2 = *(char *)((longlong)param_4 + 4) + 1;
    *(byte *)((longlong)param_4 + 4) = bVar2;
    param_2 = (undefined ***)(ulonglong)(byte)(&DAT_140023228)[*(byte *)param_4];
    if (bVar2 < (byte)(&DAT_140023228)[*(byte *)param_4]) {
      return 0;
    }
    pppuVar6 = (undefined ***)(ulonglong)bVar2;
    local_98 = param_2;
    if (4 < bVar2) goto LAB_1400179eb;
    FUN_140009c40(&local_48,(longlong)param_4,(ulonglong)pppuVar6);
    *(undefined1 *)((longlong)param_4 + 4) = 0;
    if ((local_48 & 1) != 0) {
      return 1;
    }
    local_a0 = local_38;
    if (local_38 == param_2) {
      uVar8 = FUN_140017af0(hConsoleHandle,pppuStack_40,(undefined **)param_2);
      if ((uVar8 & 1) != 0) {
        return 1;
      }
      if (param_2 == pppuStack_40) {
        return 0;
      }
      local_88 = (undefined **)0x0;
      local_58 = param_2;
      FUN_14001d6b6(local_a8,&local_58,&local_88,&PTR_s_library_std_src_sys_stdio_window_140023458);
      param_3 = param_4;
      goto LAB_140017997;
    }
  }
  local_88 = (undefined **)0x0;
  FUN_14001d6b6(&local_98,&local_a0,&local_88,&PTR_s_library_std_src_sys_stdio_window_140023440);
LAB_140017a67:
  local_58 = (undefined ***)((ulonglong)local_58 & 0xffffff0000000000);
  local_88 = &PTR_s_fatal_runtime_error__I_O_error__o_140022f40;
  local_80 = (undefined ***)0x1;
  pppuStack_78 = (undefined ***)0x8;
  local_70 = 0;
  uStack_68 = 0;
  local_90 = hConsoleHandle;
  lVar9 = FUN_1400120f0(&local_58,&local_88);
  FUN_140012280(lVar9);
  pcVar1 = (code *)swi(0x29);
  (*pcVar1)(7);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_140017af0

/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

undefined8 FUN_140017af0(HANDLE param_1,undefined ***param_2,undefined **param_3)

{
  code *pcVar1;
  uint nNumberOfCharsToWrite;
  BOOL BVar2;
  longlong lVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  undefined ***pppuVar6;
  ulonglong unaff_RDI;
  ulonglong unaff_R14;
  WCHAR local_2058 [4096];
  undefined **local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 uStack_38;
  undefined8 uStack_30;
  
  uStack_30 = 0x140017b00;
  pppuVar6 = (undefined ***)param_3;
  if (((((undefined **)0x1000 < param_3) &&
       (pppuVar6 = (undefined ***)0x1000, *(char *)(param_2 + 0x200) < -0x40)) &&
      (pppuVar6 = (undefined ***)0xfff, *(char *)((longlong)param_2 + 0xfff) < -0x40)) &&
     (uVar5 = (ulonglong)(-0x41 < *(char *)((longlong)param_2 + 0xffe)),
     pppuVar6 = (undefined ***)(uVar5 + 0xffd), *(char *)((longlong)param_2 + uVar5 + 0xffd) < -0x40
     )) goto LAB_140017d43;
  nNumberOfCharsToWrite =
       MultiByteToWideChar(0xfde9,8,(LPCSTR)param_2,(int)pppuVar6,local_2058,0x1000);
  if (nNumberOfCharsToWrite == 0) {
    local_58 = &PTR_s_Unexpected_error_in_MultiByteToW_1400234b0;
    local_50 = 1;
    local_48 = 8;
    local_40 = 0;
    uStack_38 = 0;
    FUN_14001d130(&local_58,&PTR_s_library_std_src_sys_stdio_window_1400234c0);
LAB_140017d0b:
    FUN_14001d1e0(unaff_R14,0x1000,&PTR_s_library_std_src_sys_stdio_window_1400234d8);
LAB_140017d1f:
    FUN_14001d1e0(unaff_RDI,unaff_R14,&PTR_s_library_std_src_sys_stdio_window_140023508);
  }
  else {
    unaff_R14 = (ulonglong)(int)nNumberOfCharsToWrite;
    if (0x1000 < nNumberOfCharsToWrite) goto LAB_140017d0b;
    local_58 = (undefined **)((ulonglong)local_58 & 0xffffffff00000000);
    BVar2 = WriteConsoleW(param_1,local_2058,nNumberOfCharsToWrite,(LPDWORD)&local_58,(LPVOID)0x0);
    if (BVar2 == 0) {
      GetLastError();
      return 1;
    }
    unaff_RDI = (ulonglong)local_58 & 0xffffffff;
    if (unaff_R14 == unaff_RDI) {
      return 0;
    }
    if (unaff_RDI < unaff_R14) {
      if ((ushort)(local_2058[unaff_RDI] + L'⌒') < 0x312) {
        local_58 = (undefined **)((ulonglong)local_58 & 0xffffffff00000000);
        BVar2 = WriteConsoleW(param_1,local_2058 + unaff_RDI,1,(LPDWORD)&local_58,(LPVOID)0x0);
        if (BVar2 == 0) {
          GetLastError();
        }
        unaff_RDI = unaff_RDI + 1;
      }
      if (unaff_RDI <= unaff_R14) {
        if (unaff_RDI == 0) {
          return 0;
        }
        lVar3 = 0;
        do {
          lVar3 = lVar3 + 2;
        } while (unaff_RDI * 2 != lVar3);
        return 0;
      }
      goto LAB_140017d1f;
    }
  }
  param_3 = &PTR_s_library_std_src_sys_stdio_window_1400234f0;
  param_2 = (undefined ***)
            FUN_14001d0be(unaff_RDI,unaff_R14,&PTR_s_library_std_src_sys_stdio_window_1400234f0);
LAB_140017d43:
  FUN_14001d5d0(param_2,(undefined ***)param_3,(undefined ***)0x0,pppuVar6,
                (undefined ***)&PTR_s_library_std_src_sys_stdio_window_140023470);
  pcVar1 = (code *)swi(3);
  uVar4 = (*pcVar1)();
  return uVar4;
}


// Function: FUN_140017fc0

void FUN_140017fc0(byte *param_1,undefined8 *param_2)

{
  bool bVar1;
  longlong lVar2;
  longlong lVar3;
  uint uVar4;
  ulonglong uVar5;
  byte bVar6;
  byte bVar7;
  char cVar8;
  undefined1 local_88;
  undefined2 local_87;
  
  if ((*(uint *)(param_2 + 2) & 0x2000000) == 0) {
    bVar7 = *param_1;
    uVar4 = (uint)bVar7;
    if ((*(uint *)(param_2 + 2) & 0x4000000) == 0) {
      lVar2 = 3;
      if (9 < bVar7) {
        uVar4 = (uint)bVar7 * 0x29 >> 0xc;
        local_87 = *(undefined2 *)("0" + (ulonglong)(byte)(bVar7 + (char)uVar4 * -100) * 2);
        lVar2 = 1;
      }
      if (bVar7 == 0 || (char)uVar4 != '\0') {
        (&stack0xffffffffffffff77)[lVar2] =
             "0010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899library\\core\\src\\fmt\\mod.rs"
             [(ulonglong)uVar4 * 2];
        lVar2 = lVar2 + -1;
      }
      FUN_1400084c0(param_2,'\x01',(char *)0x1,0,&local_88 + lVar2,3 - lVar2);
      return;
    }
    uVar5 = (ulonglong)uVar4;
    lVar2 = 0x81;
    do {
      lVar3 = lVar2;
      uVar5 = uVar5 >> 4;
      bVar6 = (byte)uVar4;
      bVar7 = bVar6 & 0xf;
      cVar8 = bVar7 + 0x37;
      if (bVar7 < 10) {
        cVar8 = bVar7 + 0x30;
      }
      (&stack0xffffffffffffff76)[lVar3] = cVar8;
      lVar2 = lVar3 + -1;
      uVar4 = (uint)uVar5;
    } while (0xf < bVar6);
  }
  else {
    lVar2 = 0x81;
    bVar7 = *param_1;
    do {
      lVar3 = lVar2;
      bVar6 = bVar7 & 0xf;
      cVar8 = bVar6 + 0x57;
      if (bVar6 < 10) {
        cVar8 = bVar6 + 0x30;
      }
      (&stack0xffffffffffffff76)[lVar3] = cVar8;
      lVar2 = lVar3 + -1;
      bVar1 = 0xf < bVar7;
      bVar7 = bVar7 >> 4;
    } while (bVar1);
  }
  FUN_1400084c0(param_2,'\x01',"0x",2,&stack0xffffffffffffff76 + lVar3,0x81 - lVar2);
  return;
}


// Function: FUN_140018480

undefined8 FUN_140018480(undefined8 *param_1,longlong param_2)

{
  longlong unaff_GS_OFFSET;
  
  if (*(int *)*param_1 == -0x3fffff03) {
    if ((DAT_140029240 == 0) ||
       (param_2 = *(longlong *)(unaff_GS_OFFSET + 0x58),
       *(longlong *)(*(longlong *)(param_2 + (ulonglong)_tls_index * 8) + 8) != DAT_140029240)) {
      FUN_140018d90((char *)0x0,param_2);
    }
    else {
      FUN_140018d90("main",4);
    }
  }
  return 0;
}


// Function: FUN_140018510

void FUN_140018510(void)

{
  code *pcVar1;
  longlong lVar2;
  undefined **local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 uStack_20;
  undefined4 local_10;
  undefined1 local_c;
  
  local_10 = 0;
  local_c = 0;
  local_40 = &PTR_s_fatal_runtime_error__initializat_1400219a0;
  local_38 = 1;
  local_30 = 8;
  local_28 = 0;
  uStack_20 = 0;
  lVar2 = FUN_1400120f0(&local_10,(longlong *)&local_40);
  FUN_140012280(lVar2);
  pcVar1 = (code *)swi(0x29);
  (*pcVar1)(7);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_140018570

void FUN_140018570(undefined8 *param_1)

{
  undefined8 local_10;
  
  local_10 = *param_1;
  FUN_1400185a0(&local_10);
  return;
}


// Function: FUN_1400185a0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_1400185a0(undefined8 *param_1)

{
  char cVar1;
  longlong lVar2;
  code *pcVar3;
  byte bVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  longlong lVar8;
  longlong unaff_GS_OFFSET;
  bool bVar9;
  ushort uStack_1a;
  char local_11 [9];
  
  local_11[1] = -2;
  local_11[2] = -1;
  local_11[3] = -1;
  local_11[4] = -1;
  local_11[5] = -1;
  local_11[6] = -1;
  local_11[7] = -1;
  local_11[8] = -1;
  cVar1 = *(char *)*param_1;
  *(char *)*param_1 = '\0';
  if (cVar1 != '\x01') goto LAB_140018723;
  local_11[0] = '\0';
  if (DAT_1400291d0 != 3) goto LAB_14001872f;
  do {
    lVar2 = *(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x58) + (ulonglong)_tls_index * 8);
    lVar8 = *(longlong *)(lVar2 + 8);
    if (lVar8 != 0) {
      if (lVar8 == DAT_140029198) {
LAB_14001860c:
        if (DAT_1400291a0 == -1) {
          return 0xffffffff;
        }
        DAT_1400291a0 = DAT_1400291a0 + 1;
      }
      else {
LAB_140018658:
        uVar7 = 0;
        LOCK();
        bVar9 = DAT_1400291a4 == 0;
        if (bVar9) {
          DAT_1400291a4 = 1;
        }
        else {
          uVar7 = (ulonglong)DAT_1400291a4;
        }
        UNLOCK();
        if (!bVar9) {
          return uVar7;
        }
        DAT_1400291a0 = 1;
        DAT_140029198 = lVar8;
      }
      if (DAT_1400291a8 != 0) {
        FUN_14001d470(&PTR_s_library_std_src_io_stdio_rs_140021fd8);
                    /* WARNING: Does not return */
        pcVar3 = (code *)invalidInstructionException();
        (*pcVar3)();
      }
      DAT_1400291a8 = -1;
      uVar7 = FUN_140018810((longlong *)&DAT_1400291b0);
      bVar4 = DAT_1400291a4;
      iRam00000001400291cc = (uint)uStack_1a << 0x10;
      _DAT_1400291c0 = 0;
      uRam00000001400291c4 = 0;
      uRam00000001400291c8 = 0;
      _DAT_1400291b0 = 0;
      uRam00000001400291b4 = 0;
      uRam00000001400291b8 = 1;
      uRam00000001400291bc = 0;
      DAT_1400291a8 = DAT_1400291a8 + 1;
      DAT_1400291a0 = DAT_1400291a0 + -1;
      if (DAT_1400291a0 != 0) {
        _DAT_1400291b0 = 0;
        uRam00000001400291b4 = 0;
        uRam00000001400291b8 = 1;
        uRam00000001400291bc = 0;
        _DAT_1400291c0 = 0;
        uRam00000001400291c4 = 0;
        uRam00000001400291c8 = 0;
        return uVar7;
      }
      DAT_140029198 = 0;
      LOCK();
      DAT_1400291a4 = 0;
      UNLOCK();
      if (bVar4 != 2) {
        DAT_140029198 = 0;
        DAT_1400291a4 = 0;
        _DAT_1400291b0 = 0;
        uRam00000001400291b4 = 0;
        uRam00000001400291b8 = 1;
        uRam00000001400291bc = 0;
        _DAT_1400291c0 = 0;
        uRam00000001400291c4 = 0;
        uRam00000001400291c8 = 0;
        return (ulonglong)bVar4;
      }
      uVar7 = WakeByAddressSingle(&DAT_1400291a4);
      return uVar7;
    }
    lVar6 = DAT_140029238;
    while (lVar6 != -1) {
      lVar8 = lVar6 + 1;
      LOCK();
      bVar9 = lVar6 == DAT_140029238;
      lVar5 = lVar8;
      if (!bVar9) {
        lVar6 = DAT_140029238;
        lVar5 = DAT_140029238;
      }
      DAT_140029238 = lVar5;
      UNLOCK();
      if (bVar9) {
        *(longlong *)(lVar2 + 8) = lVar8;
        if (lVar8 == DAT_140029198) goto LAB_14001860c;
        goto LAB_140018658;
      }
    }
    FUN_14001dc30();
LAB_140018723:
    FUN_14001d3e0(&PTR_s_library_std_src_sync_poison_once_140022408);
LAB_14001872f:
    uVar7 = FUN_14001de74(local_11);
    if (local_11[0] != '\0') {
      return uVar7;
    }
  } while( true );
}


// Function: FUN_1400187e0

void FUN_1400187e0(void)

{
  char cVar1;
  
  cVar1 = DAT_1400291a4;
  DAT_1400291a0 = DAT_1400291a0 + -1;
  if (DAT_1400291a0 == 0) {
    DAT_140029198 = 0;
    LOCK();
    DAT_1400291a4 = '\0';
    UNLOCK();
    if (cVar1 == '\x02') {
                    /* WARNING: Could not recover jumptable at 0x000140018807. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      WakeByAddressSingle(&DAT_1400291a4);
      return;
    }
  }
  return;
}


// Function: FUN_140018810

void FUN_140018810(longlong *param_1)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined **ppuVar3;
  HANDLE pvVar4;
  LPVOID pvVar5;
  
  if (((char)param_1[3] == '\0') &&
     (ppuVar3 = FUN_140018980((longlong)param_1), ((uint)ppuVar3 & 3) == 1)) {
    pvVar5 = *(LPVOID *)((longlong)ppuVar3 + -1);
    puVar2 = *(undefined8 **)((longlong)ppuVar3 + 7);
    if ((code *)*puVar2 != (code *)0x0) {
      (*(code *)*puVar2)(pvVar5);
    }
    if (puVar2[1] != 0) {
      if (0x10 < (ulonglong)puVar2[2]) {
        pvVar5 = *(LPVOID *)((longlong)pvVar5 + -8);
      }
      pvVar4 = GetProcessHeap();
      HeapFree(pvVar4,0,pvVar5);
    }
    pvVar4 = GetProcessHeap();
    HeapFree(pvVar4,0,(LPVOID)((longlong)ppuVar3 + -1));
    lVar1 = *param_1;
  }
  else {
    lVar1 = *param_1;
  }
  if (lVar1 != 0) {
    pvVar5 = (LPVOID)param_1[1];
    pvVar4 = GetProcessHeap();
                    /* WARNING: Could not recover jumptable at 0x000140018864. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    HeapFree(pvVar4,0,pvVar5);
    return;
  }
  return;
}


// Function: FUN_1400188f0

void FUN_1400188f0(undefined8 param_1,longlong param_2)

{
  HANDLE hHeap;
  
  if (*(longlong *)(*(longlong *)(param_2 + 0x38) + 8) != 0) {
    FUN_14000b770(*(LPVOID *)(param_2 + 0x30),*(ulonglong *)(*(longlong *)(param_2 + 0x38) + 0x10));
  }
  hHeap = GetProcessHeap();
  HeapFree(hHeap,0,*(LPVOID *)(param_2 + 0x28));
  return;
}


// Function: FUN_140018980

undefined ** FUN_140018980(longlong param_1)

{
  undefined8 *puVar1;
  code *pcVar2;
  byte bVar3;
  undefined8 uVar4;
  HANDLE pvVar5;
  ulonglong uVar6;
  byte bVar7;
  undefined ***pppuVar8;
  ulonglong uVar9;
  size_t _Size;
  undefined **ppuVar10;
  LPVOID lpMem;
  
  uVar6 = 0;
code_r0x0001400189d4:
  while( true ) {
    uVar9 = *(ulonglong *)(param_1 + 0x10);
    ppuVar10 = (undefined **)(uVar9 - uVar6);
    if (uVar9 < uVar6 || (undefined ***)ppuVar10 == (undefined ***)0x0) {
      if (uVar6 == 0) {
        return (undefined **)0x0;
      }
      _Size = 0;
      ppuVar10 = (undefined **)0x0;
      if (uVar6 <= uVar9) goto LAB_140018b56;
      goto LAB_140018b6e;
    }
    *(undefined1 *)(param_1 + 0x18) = 1;
    pppuVar8 = (undefined ***)(*(longlong *)(param_1 + 8) + uVar6);
    uVar4 = FUN_140017720(0xfffffff5,pppuVar8,(undefined ***)ppuVar10,
                          (undefined ***)(param_1 + 0x19));
    bVar3 = (byte)uVar4 & 1;
    bVar7 = ((ulonglong)pppuVar8 & 0xffffffff00000003) == 0x600000002 & bVar3;
    if (bVar7 == 0) {
      ppuVar10 = (undefined **)pppuVar8;
    }
    *(undefined1 *)(param_1 + 0x18) = 0;
    if (bVar7 != bVar3) break;
    if ((undefined ***)ppuVar10 == (undefined ***)0x0) {
      ppuVar10 = &PTR_s_failed_to_write_the_buffered_dat_140021b90;
      goto code_r0x000140018b1d;
    }
    uVar6 = uVar6 + (longlong)ppuVar10;
  }
  switch((uint)ppuVar10 & 3) {
  case 0:
    if (*(char *)(ppuVar10 + 2) != '#') goto code_r0x000140018b25;
    goto code_r0x0001400189d4;
  case 1:
    if (*(char *)((longlong)ppuVar10 + 0xf) == '#') {
      lpMem = *(LPVOID *)((longlong)ppuVar10 + -1);
      puVar1 = *(undefined8 **)((longlong)ppuVar10 + 7);
      if ((code *)*puVar1 != (code *)0x0) {
        (*(code *)*puVar1)(lpMem);
      }
      if (puVar1[1] != 0) {
        if (0x10 < (ulonglong)puVar1[2]) {
          lpMem = *(LPVOID *)((longlong)lpMem + -8);
        }
        pvVar5 = GetProcessHeap();
        HeapFree(pvVar5,0,lpMem);
      }
      pvVar5 = GetProcessHeap();
      HeapFree(pvVar5,0,(LPVOID)((longlong)ppuVar10 + -1));
      goto code_r0x0001400189d4;
    }
    break;
  case 3:
    goto code_r0x000140018ad0;
  }
code_r0x000140018b1d:
  goto code_r0x000140018b25;
code_r0x000140018ad0:
  if ((int)((ulonglong)ppuVar10 >> 0x20) != 0x23) {
code_r0x000140018b25:
    if (uVar6 != 0) {
      uVar9 = *(ulonglong *)(param_1 + 0x10);
      _Size = uVar9 - uVar6;
      if (uVar9 < uVar6) {
LAB_140018b6e:
        FUN_14001d1e0(uVar6,uVar9,&DAT_140021738);
        pcVar2 = (code *)swi(3);
        ppuVar10 = (undefined **)(*pcVar2)();
        return ppuVar10;
      }
      *(undefined8 *)(param_1 + 0x10) = 0;
      if (_Size != 0) {
        memmove(*(void **)(param_1 + 8),(void *)(uVar6 + (longlong)*(void **)(param_1 + 8)),_Size);
LAB_140018b56:
        *(size_t *)(param_1 + 0x10) = _Size;
      }
    }
    return (undefined **)(undefined ***)ppuVar10;
  }
  goto code_r0x0001400189d4;
}


// Function: FUN_140018c20

void FUN_140018c20(longlong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  code *pcVar2;
  size_t _Size;
  
  if (param_2 != 0) {
    uVar1 = *(ulonglong *)(param_1 + 0x10);
    _Size = uVar1 - param_2;
    if (uVar1 < param_2) {
      FUN_14001d1e0(param_2,uVar1,&DAT_140021738);
      pcVar2 = (code *)swi(3);
      (*pcVar2)();
      return;
    }
    *(undefined8 *)(param_1 + 0x10) = 0;
    if (_Size != 0) {
      memmove(*(void **)(param_1 + 8),(void *)(param_2 + (longlong)*(void **)(param_1 + 8)),_Size);
      *(size_t *)(param_1 + 0x10) = _Size;
    }
  }
  return;
}


// Function: FUN_140018c80

void FUN_140018c80(undefined8 *param_1)

{
  undefined8 *puVar1;
  undefined1 *puVar2;
  undefined8 *puVar3;
  code *pcVar4;
  uint3 uStack_1b;
  
  puVar1 = (undefined8 *)*param_1;
  puVar2 = (undefined1 *)*puVar1;
  puVar3 = (undefined8 *)puVar1[1];
  *puVar1 = 0;
  if (puVar2 != (undefined1 *)0x0) {
    *puVar2 = 1;
    *puVar3 = 0;
    *(undefined4 *)(puVar3 + 1) = 0;
    *(undefined1 *)((longlong)puVar3 + 0xc) = 0;
    *(ulonglong *)((longlong)puVar3 + 0xd) = (ulonglong)uStack_1b;
    *(undefined8 *)((longlong)puVar3 + 0x15) = 0;
    *(undefined4 *)((longlong)puVar3 + 0x1c) = 0;
    puVar3[4] = 1;
    puVar3[5] = 0;
    *(undefined1 *)(puVar3 + 6) = 0;
    *(undefined1 *)((longlong)puVar3 + 0x35) = 0;
    *(undefined4 *)((longlong)puVar3 + 0x31) = 0;
    return;
  }
  FUN_14001d3e0(&PTR_s_library_std_src_sync_poison_once_1400224b0);
  pcVar4 = (code *)swi(3);
  (*pcVar4)();
  return;
}


// Function: FUN_140018d00

void FUN_140018d00(undefined8 param_1,undefined8 param_2)

{
  HMODULE hModule;
  FARPROC pFVar1;
  
  hModule = GetModuleHandleA("kernel32");
  if (hModule == (HMODULE)0x0) {
    PTR_FUN_140029078 = FUN_140018d70;
  }
  else {
    pFVar1 = GetProcAddress(hModule,"SetThreadDescription");
    PTR_FUN_140029078 = FUN_140018d70;
    if (pFVar1 != (FARPROC)0x0) {
      PTR_FUN_140029078 = pFVar1;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x000140018d5f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)PTR_FUN_140029078)(param_1,param_2);
  return;
}


// Function: FUN_140018d70

undefined8 FUN_140018d70(void)

{
  SetLastError(0x78);
  return 0x80004001;
}


// Function: FUN_140018d90

void FUN_140018d90(char *param_1,undefined8 param_2)

{
  LPVOID lpMem;
  longlong lVar1;
  HANDLE pvVar2;
  LPVOID lpMem_00;
  undefined **ppuStack_90;
  undefined8 uStack_88;
  undefined8 **ppuStack_80;
  undefined8 uStack_78;
  undefined8 uStack_70;
  char **ppcStack_60;
  undefined1 *puStack_58;
  char *local_50;
  undefined8 local_48;
  LPVOID pvStack_40;
  LPVOID local_38;
  undefined8 *puStack_30;
  undefined4 local_28;
  undefined1 local_24;
  undefined8 local_20;
  
  local_20 = 0xfffffffffffffffe;
  local_50 = "<unknown>";
  if (param_1 != (char *)0x0) {
    local_50 = param_1;
  }
  local_48 = 9;
  if (param_1 != (char *)0x0) {
    local_48 = param_2;
  }
  local_28 = 0;
  local_24 = 0;
  ppcStack_60 = &local_50;
  puStack_58 = &LAB_1400120d0;
  ppuStack_90 = &PTR_DAT_140023168;
  uStack_88 = 2;
  uStack_70 = 0;
  ppuStack_80 = &ppcStack_60;
  uStack_78 = 1;
  lVar1 = FUN_1400120f0(&local_28,(longlong *)&ppuStack_90);
  if (((uint)lVar1 & 3) == 1) {
    pvStack_40 = (LPVOID)(lVar1 + -1);
    local_38 = *(LPVOID *)(lVar1 + -1);
    puStack_30 = *(undefined8 **)(lVar1 + 7);
    if ((code *)*puStack_30 != (code *)0x0) {
      (*(code *)*puStack_30)(local_38);
    }
    lpMem = pvStack_40;
    if (puStack_30[1] != 0) {
      lpMem_00 = local_38;
      if (0x10 < (ulonglong)puStack_30[2]) {
        lpMem_00 = *(LPVOID *)((longlong)local_38 + -8);
      }
      pvVar2 = GetProcessHeap();
      HeapFree(pvVar2,0,lpMem_00);
    }
    pvVar2 = GetProcessHeap();
    HeapFree(pvVar2,0,lpMem);
  }
  return;
}


// Function: FUN_1400198f0

undefined8 FUN_1400198f0(int param_1)

{
  undefined8 in_RAX;
  ulonglong uVar1;
  undefined7 uVar2;
  
  uVar2 = (undefined7)((ulonglong)in_RAX >> 8);
  uVar1 = CONCAT71(uVar2,1);
  if (param_1 < 0x461) {
    if (param_1 < 0x150) {
      switch(param_1) {
      case 2:
      case 3:
      case 0xf:
      case 0x35:
      case 0x43:
        return 0;
      case 5:
switchD_140019923_caseD_5:
        return uVar1;
      case 8:
      case 0xe:
        return CONCAT71(uVar2,0x26);
      case 0x11:
        return CONCAT71(uVar2,0x1f);
      case 0x13:
        return CONCAT71(uVar2,0x11);
      case 0x27:
      case 0x70:
        return CONCAT71(uVar2,0x18);
      case 0x50:
      case 0xb7:
        return CONCAT71(uVar2,0xc);
      case 0x57:
switchD_140019923_caseD_57:
        return CONCAT71(uVar2,0x14);
      case 0x6d:
      case 0xe8:
        return CONCAT71(uVar2,0xb);
      case 0x78:
        return CONCAT71(uVar2,0x24);
      case 0x79:
      case 0x102:
        goto switchD_140019923_caseD_79;
      case 0x7b:
      case 0xa1:
      case 0xce:
        return CONCAT71(uVar2,0x21);
      case 0x84:
        return CONCAT71(uVar2,0x19);
      case 0x91:
        return CONCAT71(uVar2,0x10);
      case 0xaa:
        return CONCAT71(uVar2,0x1c);
      case 0xdf:
        return CONCAT71(uVar2,0x1b);
      case 0x10b:
        return CONCAT71(uVar2,0xe);
      }
    }
    else if (param_1 < 0x3e3) {
      if (param_1 == 0x150) {
        return CONCAT71(uVar2,0xf);
      }
      if (param_1 == 0x252) goto switchD_140019923_caseD_79;
    }
    else if ((param_1 == 0x3e3) || (param_1 == 0x41d)) goto switchD_140019923_caseD_79;
  }
  else if (param_1 < 0x271d) {
    if (param_1 < 0x781) {
      if (param_1 < 0x4cf) {
        if (param_1 == 0x461) goto switchD_140019923_caseD_79;
        if (param_1 == 0x46b) {
          return CONCAT71(uVar2,0x1e);
        }
        if (param_1 == 0x476) {
          return CONCAT71(uVar2,0x20);
        }
      }
      else if (param_1 < 0x50f) {
        if (param_1 == 0x4cf) goto switchD_14001994d_caseD_2743;
        if (param_1 == 0x4d0) goto switchD_14001596d_caseD_89;
      }
      else {
        if (param_1 == 0x50f) goto switchD_14001994d_caseD_2755;
        if (param_1 == 0x5b4) goto switchD_140019923_caseD_79;
      }
    }
    else if (param_1 < 0x1b80) {
      if (param_1 == 0x781) {
        return CONCAT71(uVar2,0x12);
      }
      if ((param_1 == 0x1716) || (param_1 == 0x1b64)) goto switchD_140019923_caseD_79;
    }
    else if (param_1 < 0x2022) {
      if ((param_1 == 0x1b80) || (param_1 == 0x1f4e)) goto switchD_140019923_caseD_79;
    }
    else if ((param_1 == 0x2022) || (param_1 == 0x25e9)) goto switchD_140019923_caseD_79;
  }
  else {
    switch(param_1) {
    case 0x271d:
      goto switchD_140019923_caseD_5;
    case 0x271e:
    case 0x271f:
    case 0x2720:
    case 0x2721:
    case 0x2722:
    case 0x2723:
    case 0x2724:
    case 0x2725:
    case 0x2727:
    case 0x2728:
    case 0x2729:
    case 0x272a:
    case 0x272b:
    case 0x272c:
    case 0x272d:
    case 0x272e:
    case 0x272f:
    case 0x2730:
    case 0x2731:
    case 0x2732:
    case 0x2734:
    case 0x2735:
    case 0x2736:
    case 0x2737:
    case 0x2738:
    case 0x2739:
    case 0x273a:
    case 0x273b:
    case 0x273c:
    case 0x273d:
    case 0x273e:
    case 0x273f:
    case 0x2744:
    case 0x2747:
    case 0x2748:
    case 0x274a:
    case 0x274b:
    case 0x274e:
    case 0x274f:
    case 0x2750:
    case 0x2752:
    case 0x2753:
    case 0x2754:
      break;
    case 0x2726:
      goto switchD_140019923_caseD_57;
    case 0x2733:
      return CONCAT71(uVar2,0xd);
    case 0x2740:
      return CONCAT71(uVar2,8);
    case 0x2741:
      return CONCAT71(uVar2,9);
    case 0x2742:
      return CONCAT71(uVar2,10);
    case 0x2743:
switchD_14001994d_caseD_2743:
      return CONCAT71(uVar2,5);
    case 0x2745:
      return CONCAT71(uVar2,6);
    case 0x2746:
      return CONCAT71(uVar2,3);
    case 0x2749:
      return CONCAT71(uVar2,7);
    case 0x274c:
switchD_140019923_caseD_79:
      return CONCAT71((int7)(uVar1 >> 8),0x16);
    case 0x274d:
      return CONCAT71(uVar2,2);
    case 0x2751:
switchD_14001596d_caseD_89:
      return CONCAT71(uVar2,4);
    case 0x2755:
switchD_14001994d_caseD_2755:
      return CONCAT71(uVar2,0x1a);
    default:
      uVar1 = (ulonglong)(param_1 - 0x3c2aU);
      if ((param_1 - 0x3c2aU < 2) || (param_1 == 0x35ed)) goto switchD_140019923_caseD_79;
    }
  }
  return CONCAT71((int7)(uVar1 >> 8),0x29);
}


// Function: FUN_140019ac0

/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

void FUN_140019ac0(ulonglong *param_1,uint param_2)

{
  byte bVar1;
  WCHAR WVar2;
  code *pcVar3;
  uint uVar4;
  bool bVar5;
  DWORD DVar6;
  HMODULE lpSource;
  LPVOID pvVar7;
  HANDLE hHeap;
  uint **ppuVar8;
  LPVOID pvVar9;
  LPWSTR pWVar10;
  LPWSTR pWVar11;
  undefined **ppuVar12;
  uint uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  byte bVar16;
  WCHAR local_10b8 [2048];
  uint *local_b8;
  undefined1 *local_b0;
  DWORD *local_a8;
  undefined1 *local_a0;
  LPVOID local_98;
  DWORD local_8c;
  undefined **local_88;
  LPVOID local_80;
  uint **local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined **local_58;
  uint local_4c [3];
  
  local_4c[1] = 0xfffffffe;
  local_4c[2] = 0xffffffff;
  lpSource = (HMODULE)0x0;
  local_4c[0] = param_2;
  memset(local_10b8,0,0x1000);
  DVar6 = 0x1200;
  if ((param_2 & 0x10000000) != 0) {
    lpSource = GetModuleHandleW((LPCWSTR)"N");
    if (lpSource == (HMODULE)0x0) {
      lpSource = (HMODULE)0x0;
      DVar6 = 0x1200;
    }
    else {
      param_2 = param_2 & 0xefffffff;
      DVar6 = 0x1a00;
      local_4c[0] = param_2;
    }
  }
  DVar6 = FormatMessageW(DVar6,lpSource,param_2,0,local_10b8,0x800,(va_list *)0x0);
  if (DVar6 == 0) {
    local_8c = GetLastError();
    local_b8 = local_4c;
    local_b0 = &LAB_14000b450;
    local_a8 = &local_8c;
    local_a0 = &LAB_14000b450;
    local_88 = &PTR_s_OS_Error__FormatMessageW___retur_140022f90;
    local_80 = (LPVOID)0x3;
    local_68 = 0;
    local_78 = &local_b8;
    local_70 = 2;
    FUN_140007fb0(param_1,(longlong *)&local_88);
    return;
  }
  ppuVar12 = (undefined **)(ulonglong)DVar6;
  if (DVar6 < 0x801) {
    local_58 = (undefined **)param_1;
    pvVar7 = (LPVOID)FUN_14001b5f0(0,ppuVar12);
    if (pvVar7 != (LPVOID)0x0) {
      local_78 = (uint **)0x0;
      pWVar10 = local_10b8;
      local_88 = ppuVar12;
      local_80 = pvVar7;
      while (ppuVar8 = local_78, pvVar9 = local_80, pWVar10 != local_10b8 + (longlong)ppuVar12) {
        pWVar11 = pWVar10 + 1;
        WVar2 = *pWVar10;
        bVar16 = (byte)WVar2;
        uVar13 = (uint)(ushort)WVar2;
        if ((WVar2 & 0xf800U) == 0xd800) {
          if (((0xdbff < uVar13) || (pWVar11 == local_10b8 + (longlong)ppuVar12)) ||
             (WVar2 = *pWVar11, (ushort)(WVar2 + L'\x2000') < 0xfc00)) {
            if (local_88 != (undefined **)0x0) {
              hHeap = GetProcessHeap();
              HeapFree(hHeap,0,pvVar9);
            }
            goto LAB_140019e9b;
          }
          pWVar11 = pWVar10 + 2;
          uVar14 = ((ulonglong)(((ushort)WVar2 & 0x3ff) << 0x10) |
                   (ulonglong)(uVar13 & 0x3ff) << 0x1a) + 0x100000000;
          bVar16 = (byte)(uVar14 >> 0x10);
LAB_140019c99:
          uVar15 = 4 - (ulonglong)(uVar14 >> 0x20 == 0);
          bVar5 = false;
        }
        else {
          uVar14 = (ulonglong)(ushort)WVar2 << 0x10;
          if (uVar13 < 0x80) {
            uVar15 = 1;
            bVar5 = true;
          }
          else {
            if (0x7ff < uVar13) goto LAB_140019c99;
            uVar15 = 2;
            bVar5 = false;
          }
        }
        if ((ulonglong)((longlong)local_88 - (longlong)local_78) < uVar15) {
          FUN_14001d020((SIZE_T *)&local_88,(ulonglong)local_78,uVar15);
          pvVar7 = local_80;
          if (!bVar5) goto LAB_140019cd0;
LAB_140019bd0:
          *(byte *)((longlong)pvVar7 + (longlong)local_78) = bVar16;
        }
        else {
          if (bVar5) goto LAB_140019bd0;
LAB_140019cd0:
          if (uVar14 < 0x8000000) {
            *(byte *)((longlong)pvVar7 + (longlong)local_78) = (byte)(uVar14 >> 0x16) | 0xc0;
            *(byte *)((longlong)pvVar7 + (longlong)local_78 + 1U) = bVar16 & 0x3f | 0x80;
          }
          else if (uVar14 >> 0x20 == 0) {
            *(byte *)((longlong)pvVar7 + (longlong)local_78) = (byte)(uVar14 >> 0x1c) | 0xe0;
            *(byte *)((longlong)pvVar7 + (longlong)local_78 + 1U) =
                 (byte)((uint)uVar14 >> 0x16) & 0x3f | 0x80;
            *(byte *)((longlong)pvVar7 + (longlong)local_78 + 2U) = bVar16 & 0x3f | 0x80;
          }
          else {
            *(byte *)((longlong)pvVar7 + (longlong)local_78) = (byte)(uVar14 >> 0x22) | 0xf0;
            *(byte *)((longlong)pvVar7 + (longlong)local_78 + 1U) =
                 (byte)(uVar14 >> 0x1c) & 0x3f | 0x80;
            *(byte *)((longlong)pvVar7 + (longlong)local_78 + 2U) =
                 (byte)((uint)uVar14 >> 0x16) & 0x3f | 0x80;
            *(byte *)((longlong)pvVar7 + (longlong)local_78 + 3U) = bVar16 & 0x3f | 0x80;
          }
        }
        local_78 = (uint **)((longlong)ppuVar8 + uVar15);
        pWVar10 = pWVar11;
      }
      if (SBORROW8(0,(longlong)local_88)) {
LAB_140019e9b:
        local_b8 = local_4c;
        local_b0 = &LAB_14000b450;
        local_88 = &PTR_s_OS_Error__FormatMessageW___retur_140023048;
        local_80 = (LPVOID)0x2;
        local_68 = 0;
        local_78 = &local_b8;
        local_70 = 1;
        FUN_140007fb0((ulonglong *)local_58,(longlong *)&local_88);
        return;
      }
      if (local_78 != (uint **)0x0) {
        pvVar7 = (LPVOID)((longlong)local_80 + (longlong)local_78);
        do {
          uVar13 = (uint)(char)*(byte *)((longlong)pvVar7 + -1);
          if ((int)uVar13 < 0) {
            bVar16 = *(byte *)((longlong)pvVar7 + -2);
            if ((char)bVar16 < -0x40) {
              bVar1 = *(byte *)((longlong)pvVar7 + -3);
              if ((char)bVar1 < -0x40) {
                pvVar9 = (LPVOID)((longlong)pvVar7 + -4);
                uVar13 = bVar1 & 0x3f | (*(byte *)((longlong)pvVar7 + -4) & 7) << 6;
              }
              else {
                pvVar9 = (LPVOID)((longlong)pvVar7 + -3);
                uVar13 = bVar1 & 0xf;
              }
              uVar13 = bVar16 & 0x3f | uVar13 << 6;
            }
            else {
              pvVar9 = (LPVOID)((longlong)pvVar7 + -2);
              uVar13 = bVar16 & 0x1f;
            }
            uVar13 = (uint)(*(byte *)((longlong)pvVar7 + -1) & 0x3f) | uVar13 << 6;
          }
          else {
            pvVar9 = (LPVOID)((longlong)pvVar7 + -1);
          }
          if ((4 < uVar13 - 9) && (uVar13 != 0x20)) {
            if (0x7f < uVar13) {
              uVar4 = uVar13 >> 8;
              if (uVar4 < 0x20) {
                if (uVar4 == 0) {
                  bVar16 = (&DAT_1400215c0)[(ulonglong)uVar13 & 0xff];
                }
                else {
                  if (uVar4 != 0x16) goto LAB_14001a044;
                  bVar16 = uVar13 == 0x1680;
                }
              }
              else if (uVar4 == 0x20) {
                bVar16 = (byte)(&DAT_1400215c0)[(ulonglong)uVar13 & 0xff] >> 1;
              }
              else {
                if (uVar4 != 0x30) goto LAB_14001a044;
                bVar16 = uVar13 == 0x3000;
              }
              if ((bVar16 & 1) != 0) goto LAB_140019f20;
            }
LAB_14001a044:
            uVar14 = (longlong)pvVar7 - (longlong)local_80;
            if (((uVar14 <= local_78) && (ppuVar8 = (uint **)uVar14, uVar14 != 0)) &&
               ((uVar14 < local_78 && (*(char *)((longlong)local_80 + uVar14) < -0x40)))) {
              local_58 = local_88;
              local_98 = local_80;
              FUN_14001d260("assertion failed: self.is_char_boundary(new_len)/rustc/29483883eed69d5fb4db01964cdf2af4d86e9cb2\\library\\alloc\\src\\raw_vec\\mod.rs"
                            ,0x30,&PTR_s_library_std_src_sys_pal_windows__140023000);
                    /* WARNING: Does not return */
              pcVar3 = (code *)invalidInstructionException();
              (*pcVar3)();
            }
            goto LAB_14001a025;
          }
LAB_140019f20:
          pvVar7 = pvVar9;
        } while (local_80 != pvVar9);
      }
      ppuVar8 = (uint **)0;
LAB_14001a025:
      *local_58 = (undefined *)local_88;
      local_58[1] = local_80;
      local_58[2] = (undefined *)ppuVar8;
      return;
    }
  }
  else {
    FUN_14001d1e0(ppuVar12,0x800,&PTR_s_library_std_src_sys_pal_windows__140022fe8);
  }
  FUN_14001cfb9(1,ppuVar12);
  pcVar3 = (code *)swi(3);
  (*pcVar3)();
  return;
}


// Function: FUN_14001a160

void FUN_14001a160(char param_1,undefined8 param_2,longlong param_3)

{
                    /* WARNING: Could not recover jumptable at 0x00014001a18a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(param_3 + 0x18))
            (param_2,&DAT_140023f08 + *(int *)(&DAT_140023f08 + (longlong)param_1 * 4),
             *(undefined8 *)(&DAT_140023db8 + (longlong)param_1 * 8));
  return;
}


// Function: FUN_14001a490

undefined *** FUN_14001a490(undefined ***param_1,undefined ***param_2,undefined ***param_3)

{
  undefined8 *puVar1;
  code *pcVar2;
  ulonglong uVar3;
  HANDLE pvVar4;
  undefined ***pppuVar5;
  LPVOID lpMem;
  
  do {
    while( true ) {
      if (param_3 == (undefined ***)0x0) {
        return (undefined ***)0x0;
      }
      pppuVar5 = param_2;
      uVar3 = FUN_140017720(0xfffffff5,param_2,param_3,param_1);
      if ((uVar3 & 1) != 0) break;
      if (pppuVar5 == (undefined ***)0x0) {
        return (undefined ***)&PTR_s_failed_to_write_whole_buffer_140021c50;
      }
      if (param_3 < pppuVar5) {
        FUN_14001d160(pppuVar5,param_3,&PTR_s_library_std_src_io_mod_rs_140022238);
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      param_2 = (undefined ***)((longlong)param_2 + (longlong)pppuVar5);
      param_3 = (undefined ***)((longlong)param_3 - (longlong)pppuVar5);
    }
    switch((uint)pppuVar5 & 3) {
    case 0:
      if (*(char *)(pppuVar5 + 2) != '#') {
        return pppuVar5;
      }
      break;
    case 1:
      if (*(char *)((longlong)pppuVar5 + 0xf) != '#') {
        return pppuVar5;
      }
      lpMem = *(LPVOID *)((longlong)pppuVar5 + -1);
      puVar1 = *(undefined8 **)((longlong)pppuVar5 + 7);
      if ((code *)*puVar1 != (code *)0x0) {
        (*(code *)*puVar1)(lpMem);
      }
      if (puVar1[1] != 0) {
        if (0x10 < (ulonglong)puVar1[2]) {
          lpMem = *(LPVOID *)((longlong)lpMem + -8);
        }
        pvVar4 = GetProcessHeap();
        HeapFree(pvVar4,0,lpMem);
      }
      pvVar4 = GetProcessHeap();
      HeapFree(pvVar4,0,(LPVOID)((longlong)pppuVar5 + -1));
      break;
    case 2:
      goto switchD_14001a51c_caseD_2;
    case 3:
      if ((int)((ulonglong)pppuVar5 >> 0x20) != 0x23) {
switchD_14001a51c_caseD_2:
        return pppuVar5;
      }
    }
  } while( true );
}


// Function: FUN_14001a6a0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8
FUN_14001a6a0(HANDLE param_1,ushort *param_2,undefined **param_3,undefined **param_4,ushort *param_5
             )

{
  code *pcVar1;
  longlong lVar2;
  BOOL BVar3;
  DWORD DVar4;
  undefined **ppuVar5;
  undefined8 uVar6;
  undefined **ppuVar7;
  ushort *lpBuffer;
  _CONSOLE_READCONSOLE_CONTROL local_78;
  ushort *local_60;
  undefined **local_58;
  longlong local_50;
  DWORD local_44;
  
  local_60 = param_2;
  local_58 = param_3;
  if (*param_5 == 0) {
    if (param_3 < param_4) goto LAB_14001a83d;
    local_50 = 0;
    lpBuffer = param_2;
LAB_14001a71f:
    local_78.nLength = _DAT_14001f400;
    local_78.nInitialChars = _UNK_14001f404;
    local_78.dwCtrlWakeupMask = _UNK_14001f408;
    local_78.dwControlKeyState = _UNK_14001f40c;
    local_44 = 0;
    do {
      SetLastError(0);
      BVar3 = ReadConsoleW(param_1,lpBuffer,(DWORD)param_4,&local_44,&local_78);
      if (BVar3 == 0) {
        GetLastError();
        return 1;
      }
      if (local_44 != 0) goto LAB_14001a787;
      DVar4 = GetLastError();
    } while (DVar4 == 0x3e3);
    ppuVar5 = local_58;
    lVar2 = local_50;
    if (local_44 == 0) {
joined_r0x00014001a804:
      if (lVar2 == 0) {
        return 0;
      }
      ppuVar7 = (undefined **)(lVar2 - 1);
      local_58 = ppuVar5;
      if (ppuVar7 < ppuVar5) {
        if ((local_60[lVar2 + -1] & 0xfc00) != 0xd800) {
          return 0;
        }
        *param_5 = local_60[lVar2 + -1];
        return 0;
      }
      goto LAB_14001a85e;
    }
LAB_14001a787:
    ppuVar7 = (undefined **)((ulonglong)local_44 - 1);
    if (ppuVar7 < param_4) {
      ppuVar5 = local_58;
      lVar2 = (ulonglong)(local_44 - (lpBuffer[(ulonglong)local_44 - 1] == 0x1a)) + local_50;
      goto joined_r0x00014001a804;
    }
  }
  else {
    *param_2 = *param_5;
    *param_5 = 0;
    ppuVar5 = (undefined **)0x2;
    if (param_4 != (undefined **)0x1) {
      ppuVar5 = param_4;
    }
    if (ppuVar5 == (undefined **)0x0) {
      ppuVar7 = &PTR_s_library_std_src_sys_stdio_window_140023550;
      ppuVar5 = (undefined **)0x1;
      FUN_14001d3d0(1,0,&PTR_s_library_std_src_sys_stdio_window_140023550);
    }
    else {
      ppuVar7 = param_3;
      if (ppuVar5 <= param_3) {
        param_4 = (undefined **)((longlong)ppuVar5 - 1);
        local_50 = 1;
        lpBuffer = param_2 + 1;
        goto LAB_14001a71f;
      }
    }
    param_3 = &PTR_s_library_std_src_sys_stdio_window_140023550;
    FUN_14001d1e0(ppuVar5,ppuVar7,&PTR_s_library_std_src_sys_stdio_window_140023550);
LAB_14001a83d:
    ppuVar7 = param_4;
    FUN_14001d1e0(param_4,param_3,&PTR_s_library_std_src_sys_stdio_window_140023550);
  }
  ppuVar5 = (undefined **)
            FUN_14001d0be(ppuVar7,param_4,&PTR_s_library_std_src_sys_stdio_window_140023580);
LAB_14001a85e:
  FUN_14001d0be(ppuVar7,ppuVar5,&PTR_s_library_std_src_sys_stdio_window_140023568);
  pcVar1 = (code *)swi(3);
  uVar6 = (*pcVar1)();
  return uVar6;
}


// Function: FUN_14001a8e0

void FUN_14001a8e0(char *param_1,byte param_2)

{
  char cVar1;
  undefined8 uVar2;
  
  if (((param_2 & 1) == 0) && ((DAT_140029220 & 0x7fffffffffffffff) != 0)) {
    uVar2 = FUN_14001d860();
    if ((char)uVar2 == '\0') {
      param_1[1] = '\x01';
    }
  }
  LOCK();
  cVar1 = *param_1;
  *param_1 = '\0';
  UNLOCK();
  if (cVar1 != '\x02') {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014001a914. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  WakeByAddressSingle();
  return;
}


// Function: FUN_14001a9c0

undefined *** FUN_14001a9c0(longlong param_1,undefined ***param_2,undefined ***param_3)

{
  ulonglong *puVar1;
  code *pcVar2;
  undefined ***pppuVar3;
  longlong lVar4;
  char *pcVar5;
  undefined ***pppuVar6;
  undefined ***pppuVar7;
  undefined ***pppuVar8;
  longlong lVar9;
  longlong lVar10;
  undefined ***pppuVar11;
  longlong lVar12;
  undefined **local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 uStack_68;
  ulonglong *local_58;
  longlong local_50;
  undefined8 local_48;
  
  local_48 = 0xfffffffffffffffe;
  if (*(longlong *)(param_1 + 0x10) != 0) {
    FUN_14001d470(&PTR_s_library_std_src_io_stdio_rs_140022008);
    pcVar2 = (code *)swi(3);
    pppuVar6 = (undefined ***)(*pcVar2)();
    return pppuVar6;
  }
  pppuVar7 = (undefined ***)(((longlong)param_2 + 7U & 0xfffffffffffffff8) - (longlong)param_2);
  *(undefined8 *)(param_1 + 0x10) = 0xffffffffffffffff;
  pppuVar6 = pppuVar7;
  if (param_3 <= pppuVar7) {
    pppuVar6 = param_3;
  }
  pppuVar8 = (undefined ***)0x0;
  if (pppuVar7 <= param_3) {
    pppuVar8 = (undefined ***)(ulonglong)((int)param_3 - (int)pppuVar7 & 0xf);
  }
  pppuVar7 = (undefined ***)((longlong)param_3 - (longlong)pppuVar8);
  local_50 = param_1;
  if (param_3 < pppuVar8) {
    FUN_14001d160(pppuVar7,param_3,&PTR_s_library_core_src_slice_memchr_rs_1400201c0);
    goto LAB_14001acb3;
  }
  puVar1 = (ulonglong *)(param_1 + 0x18);
  pcVar5 = (char *)((longlong)param_3 + (longlong)param_2);
  pppuVar3 = pppuVar8;
  do {
    pppuVar11 = pppuVar3;
    pcVar5 = pcVar5 + -1;
    if (pppuVar11 == (undefined ***)0x0) {
      lVar12 = -(longlong)pppuVar8;
      lVar4 = ~(ulonglong)pppuVar8 + (longlong)param_2;
      goto LAB_14001aae0;
    }
    pppuVar3 = (undefined ***)((longlong)pppuVar11 + -1);
  } while (*pcVar5 != '\n');
  pppuVar11 = (undefined ***)((longlong)pppuVar11 + (longlong)pppuVar7);
  goto joined_r0x00014001ab6b;
  while( true ) {
    pppuVar7 = pppuVar8 + -2;
    lVar12 = lVar9 + -0x10;
    lVar4 = lVar10 + -0x10;
    if ((~(((*(ulonglong *)((longlong)(param_2 + -1) + (longlong)pppuVar8) ^ 0xf5f5f5f5f5f5f5f5) +
            0x101010101010101 | *(ulonglong *)((longlong)(param_2 + -1) + (longlong)pppuVar8)) &
          ((*(ulonglong *)((longlong)(param_2 + -2) + (longlong)pppuVar8) ^ 0xf5f5f5f5f5f5f5f5) +
           0x101010101010101 | *(ulonglong *)((longlong)(param_2 + -2) + (longlong)pppuVar8))) &
        0x8080808080808080) != 0) break;
LAB_14001aae0:
    lVar10 = lVar4;
    lVar9 = lVar12;
    pppuVar8 = pppuVar7;
    if (pppuVar8 <= pppuVar6) break;
  }
  local_58 = puVar1;
  if (param_3 < pppuVar8) {
    FUN_14001d1e0(pppuVar8,param_3,&PTR_s_library_core_src_slice_memchr_rs_1400201d8);
    goto LAB_14001acb3;
  }
  do {
    lVar12 = lVar9;
    if ((longlong)param_3 + lVar12 == 0) {
      lVar12 = *(longlong *)(param_1 + 0x28);
      if (lVar12 == 0) {
        lVar12 = 0;
LAB_14001ac30:
        pppuVar6 = (undefined ***)(*puVar1 - lVar12);
      }
      else {
        if (*(char *)(*(longlong *)(param_1 + 0x20) + -1 + lVar12) != '\n') goto LAB_14001ac30;
        pppuVar6 = (undefined ***)FUN_140018980((longlong)puVar1);
        if (pppuVar6 != (undefined ***)0x0) goto LAB_14001ac57;
        lVar12 = *(longlong *)(local_50 + 0x28);
        pppuVar6 = (undefined ***)(*puVar1 - lVar12);
      }
      if (param_3 < pppuVar6) goto LAB_14001ac3c;
      pppuVar6 = FUN_14001dee0(puVar1,param_2,param_3);
      goto LAB_14001ac57;
    }
    pcVar5 = (char *)(lVar10 + (longlong)param_3);
    lVar10 = lVar10 + -1;
    lVar9 = lVar12 + -1;
  } while (*pcVar5 != '\n');
  pppuVar11 = (undefined ***)((longlong)param_3 + lVar12);
joined_r0x00014001ab6b:
  if (param_3 < pppuVar11) {
    local_88 = &PTR_s_mid_>_len_140021540;
    local_80 = 1;
    local_78 = 8;
    local_70 = 0;
    uStack_68 = 0;
    FUN_14001d130(&local_88,&PTR_s_library_std_src_io_buffered_line_140021c18);
LAB_14001acb3:
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  param_3 = (undefined ***)((longlong)param_3 - (longlong)pppuVar11);
  lVar12 = *(longlong *)(param_1 + 0x28);
  if (lVar12 == 0) {
    pppuVar6 = FUN_14001a490((undefined ***)(param_1 + 0x31),param_2,pppuVar11);
    if (pppuVar6 != (undefined ***)0x0 && ((ulonglong)pppuVar6 & 0xffffffff00000003) != 0x600000002)
    goto LAB_14001ac57;
  }
  else {
    if (pppuVar11 < (undefined ***)(*puVar1 - lVar12)) {
      memcpy((void *)(*(longlong *)(param_1 + 0x20) + lVar12),param_2,(size_t)pppuVar11);
      *(longlong *)(param_1 + 0x28) = lVar12 + (longlong)pppuVar11;
    }
    else {
      pppuVar6 = FUN_14001dee0(puVar1,param_2,pppuVar11);
      if (pppuVar6 != (undefined ***)0x0) goto LAB_14001ac57;
    }
    pppuVar6 = (undefined ***)FUN_140018980((longlong)puVar1);
    if (pppuVar6 != (undefined ***)0x0) goto LAB_14001ac57;
  }
  param_2 = (undefined ***)((longlong)param_2 + (longlong)pppuVar11);
  lVar12 = *(longlong *)(local_50 + 0x28);
  if (param_3 < (undefined ***)(*(longlong *)(local_50 + 0x18) - lVar12)) {
LAB_14001ac3c:
    lVar4 = local_50;
    memcpy((void *)(*(longlong *)(local_50 + 0x20) + lVar12),param_2,(size_t)param_3);
    *(longlong *)(lVar4 + 0x28) = lVar12 + (longlong)param_3;
    pppuVar6 = (undefined ***)0x0;
    local_50 = lVar4;
  }
  else {
    pppuVar6 = FUN_14001dee0(puVar1,param_2,param_3);
  }
LAB_14001ac57:
  *(longlong *)(local_50 + 0x10) = *(longlong *)(local_50 + 0x10) + 1;
  return pppuVar6;
}


// Function: FUN_14001af00

void FUN_14001af00(undefined8 *param_1)

{
  int *piVar1;
  char cVar2;
  
  piVar1 = (int *)(param_1 + 1);
  *piVar1 = *piVar1 + -1;
  if (*piVar1 == 0) {
    *param_1 = 0;
    LOCK();
    cVar2 = *(char *)((longlong)param_1 + 0xc);
    *(char *)((longlong)param_1 + 0xc) = '\0';
    UNLOCK();
    if (cVar2 == '\x02') {
                    /* WARNING: Could not recover jumptable at 0x00014001af1a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      WakeByAddressSingle((longlong)param_1 + 0xc);
      return;
    }
  }
  return;
}


// Function: FUN_14001b000

void FUN_14001b000(undefined8 param_1,longlong param_2)

{
  *(undefined8 *)(*(longlong *)(param_2 + 0x28) + 8) = *(undefined8 *)(param_2 + 0x20);
  return;
}


// Function: FUN_14001b170

void FUN_14001b170(undefined8 param_1,longlong param_2)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)(*(longlong *)(param_2 + 0x30) + 0x10);
  *plVar1 = *plVar1 + 1;
  return;
}


// Function: FUN_14001b190

void FUN_14001b190(undefined8 param_1,longlong param_2)

{
  *(undefined8 *)(*(longlong *)(param_2 + 0x30) + 8) = *(undefined8 *)(param_2 + 0x28);
  return;
}


// Function: FUN_14001b1e0

void FUN_14001b1e0(longlong *param_1)

{
  int *piVar1;
  char cVar2;
  int iVar3;
  longlong lVar4;
  code *pcVar5;
  longlong lVar6;
  longlong lVar7;
  undefined8 uVar8;
  HANDLE hHeap;
  longlong lVar9;
  char *pcVar10;
  longlong unaff_GS_OFFSET;
  bool bVar11;
  char *local_a8;
  undefined8 local_a0;
  undefined **local_98;
  undefined8 local_90;
  char ***local_88;
  undefined8 local_80;
  undefined8 uStack_78;
  char **local_68;
  char *local_60;
  char **local_58;
  undefined1 *local_50;
  char *local_48;
  LPVOID local_40;
  undefined8 *local_38;
  char *local_30;
  undefined8 local_28;
  
  local_28 = 0xfffffffffffffffe;
  local_a8 = "stdout";
  local_a0 = 6;
  if (DAT_1400291d0 != 3) goto LAB_14001b3e0;
  while( true ) {
    lVar4 = *(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x58) + (ulonglong)_tls_index * 8);
    lVar9 = *(longlong *)(lVar4 + 8);
    if (lVar9 != 0) break;
    lVar7 = DAT_140029238;
    while (lVar7 != -1) {
      lVar9 = lVar7 + 1;
      LOCK();
      bVar11 = lVar7 == DAT_140029238;
      lVar6 = lVar9;
      if (!bVar11) {
        lVar7 = DAT_140029238;
        lVar6 = DAT_140029238;
      }
      DAT_140029238 = lVar6;
      UNLOCK();
      if (bVar11) {
        *(longlong *)(lVar4 + 8) = lVar9;
        if (lVar9 != DAT_140029198) goto LAB_14001b298;
        goto LAB_14001b24b;
      }
    }
    FUN_14001dc30();
LAB_14001b3e0:
    FUN_14001dfd6();
  }
  if (lVar9 == DAT_140029198) {
LAB_14001b24b:
    if (DAT_1400291a0 == -1) {
      FUN_14001d560();
      goto LAB_14001b44e;
    }
    DAT_1400291a0 = DAT_1400291a0 + 1;
  }
  else {
LAB_14001b298:
    LOCK();
    bVar11 = DAT_1400291a4 == '\0';
    if (bVar11) {
      DAT_1400291a4 = '\x01';
    }
    UNLOCK();
    if (!bVar11) {
LAB_14001b44e:
      FUN_14001d7a0(&DAT_1400291a4);
    }
    DAT_1400291a0 = 1;
    DAT_140029198 = lVar9;
  }
  local_30 = (char *)&DAT_140029198;
  local_60 = (char *)0x0;
  local_68 = &local_30;
  uVar8 = FUN_140009150(&local_68,0x140021918,param_1);
  if ((char)uVar8 == '\0') {
    if (((uint)local_60 & 3) != 1) {
      pcVar10 = (char *)0x0;
      goto LAB_14001b34a;
    }
    local_48 = local_60 + -1;
    local_40 = *(LPVOID *)(local_60 + -1);
    local_38 = *(undefined8 **)(local_60 + 7);
    if ((code *)*local_38 != (code *)0x0) {
      (*(code *)*local_38)(local_40);
    }
    if (local_38[1] != 0) {
      FUN_14000b770(local_40,local_38[2]);
    }
    hHeap = GetProcessHeap();
    pcVar10 = (char *)0x0;
    HeapFree(hHeap,0,local_48);
    piVar1 = (int *)(local_30 + 8);
    *piVar1 = *piVar1 + -1;
    iVar3 = *piVar1;
  }
  else {
    pcVar10 = local_60;
    if (local_60 == (char *)0x0) {
      local_98 = &PTR_s_a_formatting_trait_implementatio_140022158;
      local_90 = 1;
      local_88 = (char ***)&DAT_00000008;
      local_80 = 0;
      uStack_78 = 0;
      FUN_14001d130(&local_98,&PTR_s_library_std_src_io_mod_rs_140022168);
      goto LAB_14001b447;
    }
LAB_14001b34a:
    piVar1 = (int *)(local_30 + 8);
    *piVar1 = *piVar1 + -1;
    iVar3 = *piVar1;
  }
  if (iVar3 == 0) {
    local_30[0] = '\0';
    local_30[1] = '\0';
    local_30[2] = '\0';
    local_30[3] = '\0';
    local_30[4] = '\0';
    local_30[5] = '\0';
    local_30[6] = '\0';
    local_30[7] = '\0';
    LOCK();
    cVar2 = local_30[0xc];
    local_30[0xc] = '\0';
    UNLOCK();
    if (cVar2 == '\x02') {
      WakeByAddressSingle(local_30 + 0xc);
    }
  }
  if (pcVar10 == (char *)0x0) {
    return;
  }
  local_68 = &local_a8;
  local_60 = &LAB_1400120d0;
  local_50 = &LAB_14001a2a0;
  local_98 = &PTR_s_failed_printing_to_140022050;
  local_90 = 2;
  uStack_78 = 0;
  local_80 = 2;
  local_88 = &local_68;
  local_58 = &local_30;
  local_30 = pcVar10;
  FUN_14001d130(&local_98,&PTR_s_library_std_src_io_stdio_rs_140022070);
LAB_14001b447:
                    /* WARNING: Does not return */
  pcVar5 = (code *)invalidInstructionException();
  (*pcVar5)();
}


// Function: FUN_14001b470

void FUN_14001b470(undefined8 param_1,longlong param_2)

{
  if (*(longlong *)(param_2 + 0x68) != 0) {
    FUN_1400122d0(*(longlong *)(param_2 + 0x68));
  }
  return;
}


// Function: FUN_14001b4f0

void FUN_14001b4f0(undefined8 param_1,longlong param_2)

{
  FUN_14001af00(*(undefined8 **)(param_2 + 0x98));
  return;
}


// Function: FUN_14001b550

void FUN_14001b550(void)

{
  code *pcVar1;
  
  FUN_14001b570();
  FUN_14001b5d0();
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001b570

void FUN_14001b570(void)

{
  undefined1 *local_18;
  undefined1 local_9;
  
  if (DAT_140029150 == 3) {
    return;
  }
  local_9 = 1;
  local_18 = &local_9;
  FUN_14001dc70((uint *)&DAT_140029150,'\0',&local_18,0x1400223b8,
                &PTR_s_library_std_src_rt_rs_1400219c8);
  return;
}


// Function: FUN_14001b5d0

void FUN_14001b5d0(void)

{
                    /* WARNING: Subroutine does not return */
  ExitProcess(1);
}


// Function: FUN_14001b5f0

undefined8 FUN_14001b5f0(undefined4 param_1,undefined8 param_2)

{
  HANDLE pvVar1;
  undefined8 uVar2;
  
  pvVar1 = GetProcessHeap();
  if (pvVar1 != (HANDLE)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00014001b61b. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = HeapAlloc(pvVar1,param_1,param_2);
    return uVar2;
  }
  return 0;
}


// Function: FUN_14001b630

void FUN_14001b630(undefined *********param_1)

{
  code *pcVar1;
  
  FUN_14001b640(param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001b640

void FUN_14001b640(undefined *********param_1)

{
  undefined *********pppppppppuVar1;
  undefined *********pppppppppuVar2;
  undefined ********ppppppppuVar3;
  code *pcVar4;
  undefined ********local_38;
  undefined ******local_30;
  undefined *********local_20;
  undefined8 local_18;
  
  local_18 = 0xfffffffffffffffe;
  ppppppppuVar3 = *param_1;
  if (ppppppppuVar3[1] == (undefined *******)0x1) {
    if (ppppppppuVar3[3] != (undefined *******)0x0) goto LAB_14001b6b3;
    local_38 = (undefined ********)**ppppppppuVar3;
    local_30 = (*ppppppppuVar3)[1];
  }
  else {
    if ((ppppppppuVar3[1] != (undefined *******)0x0) || (ppppppppuVar3[3] != (undefined *******)0x0)
       ) goto LAB_14001b6b3;
    local_38 = (undefined ********)0x1;
    local_30 = (undefined ******)0x0;
  }
  pppppppppuVar1 = param_1 + 1;
  pppppppppuVar2 = param_1 + 2;
  param_1 = &local_38;
  FUN_14001115f(param_1,(undefined *********)&DAT_140022918,(undefined *********)*pppppppppuVar1,
                (uint *)(ulonglong)*(byte *)(*pppppppppuVar2 + 2),
                *(char *)((longlong)*pppppppppuVar2 + 0x11));
LAB_14001b6b3:
  local_20 = param_1;
  local_38 = (undefined ********)0x8000000000000000;
  FUN_14001115f(&local_38,(undefined *********)&PTR_FUN_140022950,(undefined *********)param_1[1],
                (uint *)(ulonglong)*(byte *)(param_1[2] + 2),*(char *)((longlong)param_1[2] + 0x11))
  ;
                    /* WARNING: Does not return */
  pcVar4 = (code *)invalidInstructionException();
  (*pcVar4)();
}


// Function: FUN_14001b7d0

void FUN_14001b7d0(longlong param_1,undefined8 *param_2)

{
  longlong *plVar1;
  longlong local_38;
  longlong lStack_30;
  longlong local_28;
  longlong lStack_20;
  longlong local_18;
  longlong lStack_10;
  
  if (SBORROW8(0,*(longlong *)param_1)) {
    plVar1 = (longlong *)**(longlong **)(param_1 + 0x18);
    local_38 = *plVar1;
    lStack_30 = plVar1[1];
    local_28 = plVar1[2];
    lStack_20 = plVar1[3];
    local_18 = plVar1[4];
    lStack_10 = plVar1[5];
    FUN_140009150(*param_2,param_2[1],&local_38);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014001b83e. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(param_2[1] + 0x18))
            (*param_2,*(undefined8 *)(param_1 + 8),*(undefined8 *)(param_1 + 0x10),
             *(code **)(param_2[1] + 0x18));
  return;
}


// Function: FUN_14001bcd0

void FUN_14001bcd0(undefined8 param_1,undefined8 param_2)

{
  LPVOID lpMem;
  longlong lVar1;
  HANDLE pvVar2;
  LPVOID lpMem_00;
  undefined **local_88;
  undefined8 local_80;
  undefined8 **local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 *local_58;
  code *local_50;
  undefined8 local_48;
  LPVOID local_40;
  LPVOID local_38;
  undefined8 *local_30;
  undefined4 local_28;
  undefined1 local_24;
  undefined8 local_20;
  
  local_20 = 0xfffffffffffffffe;
  local_28 = 0;
  local_24 = 0;
  local_58 = &local_48;
  local_50 = FUN_1400083a0;
  local_88 = &PTR_s_memory_allocation_of_bytes_faile_1400226e0;
  local_80 = 2;
  local_68 = 0;
  local_78 = &local_58;
  local_70 = 1;
  local_48 = param_2;
  lVar1 = FUN_1400120f0(&local_28,(longlong *)&local_88);
  if (((uint)lVar1 & 3) == 1) {
    local_40 = (LPVOID)(lVar1 + -1);
    local_38 = *(LPVOID *)(lVar1 + -1);
    local_30 = *(undefined8 **)(lVar1 + 7);
    if ((code *)*local_30 != (code *)0x0) {
      (*(code *)*local_30)(local_38);
    }
    lpMem = local_40;
    if (local_30[1] != 0) {
      lpMem_00 = local_38;
      if (0x10 < (ulonglong)local_30[2]) {
        lpMem_00 = *(LPVOID *)((longlong)local_38 + -8);
      }
      pvVar2 = GetProcessHeap();
      HeapFree(pvVar2,0,lpMem_00);
    }
    pvVar2 = GetProcessHeap();
    HeapFree(pvVar2,0,lpMem);
  }
  return;
}


// Function: FUN_14001be20

void FUN_14001be20(void)

{
  code *pcVar1;
  longlong lVar2;
  HANDLE hHeap;
  undefined **local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 uStack_48;
  LPVOID local_38;
  LPVOID local_30;
  undefined8 *local_28;
  undefined4 local_20;
  undefined1 local_1c;
  undefined8 local_18;
  
  local_18 = 0xfffffffffffffffe;
  local_20 = 0;
  local_1c = 0;
  local_68 = &PTR_s_fatal_runtime_error__Rust_panics_140022740;
  local_60 = 1;
  local_58 = 8;
  local_50 = 0;
  uStack_48 = 0;
  lVar2 = FUN_1400120f0(&local_20,(longlong *)&local_68);
  if (((uint)lVar2 & 3) == 1) {
    local_38 = (LPVOID)(lVar2 + -1);
    local_30 = *(LPVOID *)(lVar2 + -1);
    local_28 = *(undefined8 **)(lVar2 + 7);
    if ((code *)*local_28 != (code *)0x0) {
      (*(code *)*local_28)(local_30);
    }
    if (local_28[1] != 0) {
      FUN_14000b770(local_30,local_28[2]);
    }
    hHeap = GetProcessHeap();
    HeapFree(hHeap,0,local_38);
  }
  pcVar1 = (code *)swi(0x29);
  (*pcVar1)(7);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_14001bf60

void FUN_14001bf60(void)

{
  code *pcVar1;
  longlong lVar2;
  HANDLE hHeap;
  undefined **local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 uStack_48;
  LPVOID local_38;
  LPVOID local_30;
  undefined8 *local_28;
  undefined4 local_20;
  undefined1 local_1c;
  undefined8 local_18;
  
  local_18 = 0xfffffffffffffffe;
  local_20 = 0;
  local_1c = 0;
  local_68 = &PTR_s_fatal_runtime_error__Rust_cannot_140022798;
  local_60 = 1;
  local_58 = 8;
  local_50 = 0;
  uStack_48 = 0;
  lVar2 = FUN_1400120f0(&local_20,(longlong *)&local_68);
  if (((uint)lVar2 & 3) == 1) {
    local_38 = (LPVOID)(lVar2 + -1);
    local_30 = *(LPVOID *)(lVar2 + -1);
    local_28 = *(undefined8 **)(lVar2 + 7);
    if ((code *)*local_28 != (code *)0x0) {
      (*(code *)*local_28)(local_30);
    }
    if (local_28[1] != 0) {
      FUN_14000b770(local_30,local_28[2]);
    }
    hHeap = GetProcessHeap();
    HeapFree(hHeap,0,local_38);
  }
  pcVar1 = (code *)swi(0x29);
  (*pcVar1)(7);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_14001c0a0

void FUN_14001c0a0(undefined8 *param_1)

{
  code *pcVar1;
  undefined ********local_20;
  undefined8 uStack_18;
  undefined8 *local_10;
  
  local_20 = (undefined ********)*param_1;
  uStack_18 = param_1[1];
  local_10 = param_1;
  FUN_14001b630(&local_20);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001c0c0

void FUN_14001c0c0(undefined8 param_1,undefined8 param_2)

{
  code *pcVar1;
  
  FUN_14001bcd0(param_1,param_2);
  pcVar1 = (code *)swi(0x29);
  (*pcVar1)(7);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_14001c0e0

void FUN_14001c0e0(undefined8 param_1,undefined8 param_2)

{
  code *pcVar1;
  
  FUN_14001c0c0(param_2,param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: __chkstk

/* WARNING: This is an inlined function */
/* Library Function - Single Match
    __chkstk
   
   Libraries: Visual Studio 2005, Visual Studio 2008, Visual Studio 2010, Visual Studio 2012 */

void __chkstk(void)

{
  undefined1 *in_RAX;
  undefined1 *puVar1;
  undefined1 *puVar2;
  longlong unaff_GS_OFFSET;
  undefined1 local_res8 [32];
  
  puVar1 = local_res8 + -(longlong)in_RAX;
  if (local_res8 < in_RAX) {
    puVar1 = (undefined1 *)0x0;
  }
  puVar2 = *(undefined1 **)(unaff_GS_OFFSET + 0x10);
  if (puVar1 < puVar2) {
    do {
      puVar2 = puVar2 + -0x1000;
      *puVar2 = 0;
    } while ((undefined1 *)((ulonglong)puVar1 & 0xfffffffffffff000) != puVar2);
  }
  return;
}


// Function: FUN_14001c160

undefined8 * FUN_14001c160(undefined8 *param_1,ulonglong param_2)

{
  *param_1 = &PTR_FUN_140024a80;
  if ((param_2 & 1) != 0) {
    free(param_1);
  }
  return param_1;
}


// Function: FUN_14001c18c

void FUN_14001c18c(void)

{
  code *pcVar1;
  bool bVar2;
  char cVar3;
  int iVar4;
  undefined8 uVar5;
  undefined4 *puVar6;
  ulonglong uVar7;
  undefined7 extraout_var;
  
  _set_app_type(1);
  uVar5 = FUN_14001c704();
  _set_fmode((int)uVar5);
  uVar5 = FUN_14001c6f8();
  puVar6 = (undefined4 *)__p__commode();
  *puVar6 = (int)uVar5;
  uVar5 = __scrt_initialize_onexit_tables(1);
  if ((char)uVar5 != '\0') {
    FUN_14001c994();
    atexit((_func_5014 *)&LAB_14001c9d0);
    uVar7 = FUN_14001c6fc();
    iVar4 = _configure_narrow_argv(uVar7 & 0xffffffff);
    if (iVar4 == 0) {
      FUN_14001c70c();
      bVar2 = FUN_14001c750();
      if ((int)CONCAT71(extraout_var,bVar2) != 0) {
        __setusermatherr(FUN_14001c6f8);
      }
      _guard_check_icall();
      _guard_check_icall();
      uVar5 = FUN_14001c6f8();
      _configthreadlocale((int)uVar5);
      cVar3 = FUN_14001c71c();
      if (cVar3 != '\0') {
        _initialize_narrow_environment();
      }
      FUN_14001c6f8();
      uVar5 = thunk_FUN_14001c6f8();
      if ((int)uVar5 == 0) {
        return;
      }
    }
  }
  FUN_14001c778(7);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001c244

undefined8 FUN_14001c244(void)

{
  FUN_14001c734();
  return 0;
}


// Function: __scrt_common_main_seh

/* Library Function - Single Match
    int __cdecl __scrt_common_main_seh(void)
   
   Library: Visual Studio 2019 Release */

int __cdecl __scrt_common_main_seh(void)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  undefined8 uVar4;
  longlong *plVar5;
  ulonglong uVar6;
  uint *puVar7;
  undefined8 unaff_RBX;
  undefined8 in_R9;
  undefined1 uVar8;
  
  iVar3 = (int)unaff_RBX;
  uVar4 = FUN_14001c444(1);
  if ((char)uVar4 == '\0') {
    FUN_14001c778(7);
  }
  else {
    bVar1 = false;
    uVar8 = 0;
    uVar4 = __scrt_acquire_startup_lock();
    iVar3 = (int)CONCAT71((int7)((ulonglong)unaff_RBX >> 8),(char)uVar4);
    if (DAT_1400292a8 != 1) {
      if (DAT_1400292a8 == 0) {
        DAT_1400292a8 = 1;
        iVar3 = _initterm_e(&DAT_14001f328,&DAT_14001f340);
        if (iVar3 != 0) {
          return 0xff;
        }
        _initterm(&DAT_14001f310,&DAT_14001f320);
        DAT_1400292a8 = 2;
      }
      else {
        bVar1 = true;
        uVar8 = 1;
      }
      __scrt_release_startup_lock((char)uVar4);
      plVar5 = (longlong *)FUN_14001c75c();
      if ((*plVar5 != 0) && (uVar6 = FUN_14001c50c((longlong)plVar5), (char)uVar6 != '\0')) {
        (*(code *)PTR__guard_dispatch_icall_14001f2e8)(0,2,0,in_R9,uVar8);
      }
      plVar5 = (longlong *)FUN_14001c764();
      if ((*plVar5 != 0) && (uVar6 = FUN_14001c50c((longlong)plVar5), (char)uVar6 != '\0')) {
        _register_thread_local_exe_atexit_callback(*plVar5);
      }
      _get_initial_narrow_environment();
      __p___argv();
      puVar7 = (uint *)__p___argc();
      uVar6 = (ulonglong)*puVar7;
      uVar4 = FUN_140007cd0();
      iVar3 = (int)uVar4;
      bVar2 = FUN_14001c8cc();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        __scrt_uninitialize_crt(CONCAT71((int7)(uVar6 >> 8),1),'\0');
        return iVar3;
      }
      goto LAB_14001c3dc;
    }
  }
  FUN_14001c778(7);
LAB_14001c3dc:
                    /* WARNING: Subroutine does not return */
  exit(iVar3);
}


// Function: entry

void entry(void)

{
  FUN_14001c648();
  __scrt_common_main_seh();
  return;
}


// Function: __scrt_acquire_startup_lock

/* Library Function - Single Match
    __scrt_acquire_startup_lock
   
   Library: Visual Studio 2019 Release */

ulonglong __scrt_acquire_startup_lock(void)

{
  ulonglong uVar1;
  ulonglong uVar2;
  bool bVar3;
  undefined7 extraout_var;
  longlong unaff_GS_OFFSET;
  ulonglong uVar4;
  
  bVar3 = __scrt_is_ucrt_dll_in_use();
  uVar4 = CONCAT71(extraout_var,bVar3);
  if ((int)uVar4 == 0) {
LAB_14001c436:
    uVar4 = uVar4 & 0xffffffffffffff00;
  }
  else {
    uVar1 = *(ulonglong *)(*(longlong *)(unaff_GS_OFFSET + 0x30) + 8);
    do {
      uVar4 = 0;
      LOCK();
      bVar3 = DAT_1400292b0 == 0;
      uVar2 = uVar1;
      if (!bVar3) {
        uVar4 = DAT_1400292b0;
        uVar2 = DAT_1400292b0;
      }
      DAT_1400292b0 = uVar2;
      UNLOCK();
      if (bVar3) goto LAB_14001c436;
    } while (uVar1 != uVar4);
    uVar4 = CONCAT71((int7)(uVar4 >> 8),1);
  }
  return uVar4;
}


// Function: FUN_14001c444

longlong FUN_14001c444(int param_1)

{
  char cVar1;
  uint7 extraout_var;
  uint7 uVar2;
  undefined7 extraout_var_00;
  uint7 extraout_var_01;
  
  if (param_1 == 0) {
    DAT_1400292b8 = 1;
  }
  FUN_14001ca14();
  cVar1 = FUN_14001c71c();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_14001c71c();
    if (cVar1 != '\0') {
      return CONCAT71(extraout_var_00,1);
    }
    FUN_14001c71c();
    uVar2 = extraout_var_01;
  }
  return (ulonglong)uVar2 << 8;
}


// Function: __scrt_initialize_onexit_tables

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* Library Function - Single Match
    __scrt_initialize_onexit_tables
   
   Library: Visual Studio 2019 Release */

undefined8 __scrt_initialize_onexit_tables(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  ulonglong in_RAX;
  undefined7 extraout_var;
  undefined8 uVar3;
  
  if (DAT_1400292b9 == '\0') {
    if (1 < param_1) {
      FUN_14001c778(5);
      pcVar1 = (code *)swi(3);
      uVar3 = (*pcVar1)();
      return uVar3;
    }
    bVar2 = __scrt_is_ucrt_dll_in_use();
    if (((int)CONCAT71(extraout_var,bVar2) == 0) || (param_1 != 0)) {
      in_RAX = 0xffffffffffffffff;
      DAT_1400292c0 = _DAT_140024a90;
      uRam00000001400292c8 = _UNK_140024a98;
      _DAT_1400292d0 = 0xffffffffffffffff;
      _DAT_1400292d8 = _DAT_140024a90;
      uRam00000001400292e0 = _UNK_140024a98;
      _DAT_1400292e8 = 0xffffffffffffffff;
    }
    else {
      in_RAX = _initialize_onexit_table(&DAT_1400292c0);
      if (((int)in_RAX != 0) ||
         (in_RAX = _initialize_onexit_table(&DAT_1400292d8), (int)in_RAX != 0)) {
        return in_RAX & 0xffffffffffffff00;
      }
    }
    DAT_1400292b9 = '\x01';
  }
  return CONCAT71((int7)(in_RAX >> 8),1);
}


// Function: FUN_14001c50c

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_14001c50c(longlong param_1)

{
  ulonglong uVar1;
  uint7 uVar2;
  longlong lVar3;
  longlong lVar4;
  
  uVar1 = 0x5a4d;
  if (s_MZ_140000000 == (char  [2])0x5a4d) {
    lVar3 = (longlong)_DAT_14000003c;
    if ((*(int *)("MZ" + lVar3) == 0x4550) &&
       (uVar1 = 0x20b, *(short *)(&UNK_140000018 + lVar3) == 0x20b)) {
      lVar4 = (ulonglong)*(ushort *)(&UNK_140000014 + lVar3) + 0x18 + (longlong)("MZ" + lVar3);
      uVar1 = (ulonglong)*(ushort *)(&UNK_140000006 + lVar3);
      lVar3 = lVar4 + uVar1 * 0x28;
      for (; lVar4 != lVar3; lVar4 = lVar4 + 0x28) {
        if (((ulonglong)*(uint *)(lVar4 + 0xc) <= param_1 - 0x140000000U) &&
           (uVar1 = (ulonglong)(*(int *)(lVar4 + 8) + *(uint *)(lVar4 + 0xc)),
           param_1 - 0x140000000U < uVar1)) goto LAB_14001c582;
      }
      lVar4 = 0;
LAB_14001c582:
      if (lVar4 == 0) {
        return uVar1 & 0xffffffffffffff00;
      }
      uVar2 = (uint7)(uVar1 >> 8);
      if (*(int *)(lVar4 + 0x24) < 0) {
        return (ulonglong)uVar2 << 8;
      }
      return CONCAT71(uVar2,1);
    }
  }
  return uVar1 & 0xffffffffffffff00;
}


// Function: __scrt_release_startup_lock

/* Library Function - Single Match
    __scrt_release_startup_lock
   
   Library: Visual Studio 2019 Release */

void __scrt_release_startup_lock(char param_1)

{
  bool bVar1;
  undefined3 extraout_var;
  
  bVar1 = __scrt_is_ucrt_dll_in_use();
  if ((CONCAT31(extraout_var,bVar1) != 0) && (param_1 == '\0')) {
    LOCK();
    DAT_1400292b0 = 0;
    UNLOCK();
  }
  return;
}


// Function: __scrt_uninitialize_crt

/* Library Function - Single Match
    __scrt_uninitialize_crt
   
   Library: Visual Studio 2019 Release */

undefined1 __scrt_uninitialize_crt(undefined8 param_1,char param_2)

{
  if ((DAT_1400292b8 == '\0') || (param_2 == '\0')) {
    FUN_14001c71c();
    FUN_14001c71c();
  }
  return 1;
}


// Function: _onexit

/* Library Function - Single Match
    _onexit
   
   Library: Visual Studio 2019 Release */

_onexit_t __cdecl _onexit(_onexit_t _Func)

{
  int iVar1;
  _onexit_t p_Var2;
  
  if (DAT_1400292c0 == -1) {
    iVar1 = _crt_atexit();
  }
  else {
    iVar1 = _register_onexit_function(&DAT_1400292c0);
  }
  p_Var2 = (_onexit_t)0x0;
  if (iVar1 == 0) {
    p_Var2 = _Func;
  }
  return p_Var2;
}


// Function: atexit

/* Library Function - Single Match
    atexit
   
   Library: Visual Studio 2019 Release */

int __cdecl atexit(_func_5014 *param_1)

{
  _onexit_t p_Var1;
  
  p_Var1 = _onexit((_onexit_t)param_1);
  return (p_Var1 != (_onexit_t)0x0) - 1;
}


// Function: FUN_14001c648

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_14001c648(void)

{
  DWORD DVar1;
  _FILETIME local_res8;
  LARGE_INTEGER local_res10;
  _FILETIME local_18 [2];
  
  if (DAT_1400290c0 == 0x2b992ddfa232) {
    local_res8.dwLowDateTime = 0;
    local_res8.dwHighDateTime = 0;
    GetSystemTimeAsFileTime(&local_res8);
    local_18[0] = local_res8;
    DVar1 = GetCurrentThreadId();
    local_18[0] = (_FILETIME)((ulonglong)local_18[0] ^ (ulonglong)DVar1);
    DVar1 = GetCurrentProcessId();
    local_18[0] = (_FILETIME)((ulonglong)local_18[0] ^ (ulonglong)DVar1);
    QueryPerformanceCounter(&local_res10);
    DAT_1400290c0 =
         ((ulonglong)local_res10.s.LowPart << 0x20 ^
          CONCAT44(local_res10.s.HighPart,local_res10.s.LowPart) ^ (ulonglong)local_18[0] ^
         (ulonglong)local_18) & 0xffffffffffff;
    if (DAT_1400290c0 == 0x2b992ddfa232) {
      DAT_1400290c0 = 0x2b992ddfa233;
    }
  }
  _DAT_140029100 = ~DAT_1400290c0;
  return;
}


// Function: FUN_14001c6f8

undefined8 FUN_14001c6f8(void)

{
  return 0;
}


// Function: FUN_14001c6fc

undefined8 FUN_14001c6fc(void)

{
  return 1;
}


// Function: FUN_14001c704

undefined8 FUN_14001c704(void)

{
  return 0x4000;
}


// Function: FUN_14001c70c

void FUN_14001c70c(void)

{
                    /* WARNING: Could not recover jumptable at 0x00014001c713. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  InitializeSListHead(&DAT_1400292f0);
  return;
}


// Function: FUN_14001c71c

undefined1 FUN_14001c71c(void)

{
  return 1;
}


// Function: _guard_check_icall

void _guard_check_icall(void)

{
  return;
}


// Function: FUN_14001c724

undefined * FUN_14001c724(void)

{
  return &DAT_140029300;
}


// Function: FUN_14001c72c

undefined * FUN_14001c72c(void)

{
  return &DAT_140029308;
}


// Function: FUN_14001c734

void FUN_14001c734(void)

{
  ulonglong *puVar1;
  
  puVar1 = (ulonglong *)FUN_14001c724();
  *puVar1 = *puVar1 | 0x24;
  puVar1 = (ulonglong *)FUN_14001c72c();
  *puVar1 = *puVar1 | 2;
  return;
}


// Function: FUN_14001c750

bool FUN_14001c750(void)

{
  return DAT_140029084 == 0;
}


// Function: FUN_14001c75c

undefined * FUN_14001c75c(void)

{
  return &DAT_140029328;
}


// Function: FUN_14001c764

undefined * FUN_14001c764(void)

{
  return &DAT_140029320;
}


// Function: FUN_14001c76c

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_14001c76c(void)

{
  _DAT_140029310 = 0;
  return;
}


// Function: FUN_14001c778

void FUN_14001c778(undefined4 param_1)

{
  code *pcVar1;
  BOOL BVar2;
  LONG LVar3;
  PRUNTIME_FUNCTION FunctionEntry;
  undefined1 *puVar4;
  undefined8 unaff_retaddr;
  DWORD64 local_res10;
  undefined1 local_res18 [8];
  undefined1 local_res20 [8];
  undefined1 auStack_5c8 [8];
  undefined1 auStack_5c0 [232];
  undefined1 local_4d8 [152];
  undefined1 *local_440;
  DWORD64 local_3e0;
  
  puVar4 = auStack_5c8;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(param_1);
    puVar4 = auStack_5c0;
  }
  *(undefined8 *)(puVar4 + -8) = 0x14001c7ac;
  FUN_14001c76c();
  *(undefined8 *)(puVar4 + -8) = 0x14001c7bd;
  memset(local_4d8,0,0x4d0);
  *(undefined8 *)(puVar4 + -8) = 0x14001c7c7;
  RtlCaptureContext(local_4d8);
  *(undefined8 *)(puVar4 + -8) = 0x14001c7e1;
  FunctionEntry = RtlLookupFunctionEntry(local_3e0,&local_res10,(PUNWIND_HISTORY_TABLE)0x0);
  if (FunctionEntry != (PRUNTIME_FUNCTION)0x0) {
    *(undefined8 *)(puVar4 + 0x38) = 0;
    *(undefined1 **)(puVar4 + 0x30) = local_res18;
    *(undefined1 **)(puVar4 + 0x28) = local_res20;
    *(undefined1 **)(puVar4 + 0x20) = local_4d8;
    *(undefined8 *)(puVar4 + -8) = 0x14001c825;
    RtlVirtualUnwind(0,local_res10,local_3e0,FunctionEntry,*(PCONTEXT *)(puVar4 + 0x20),
                     *(PVOID **)(puVar4 + 0x28),*(PDWORD64 *)(puVar4 + 0x30),
                     *(PKNONVOLATILE_CONTEXT_POINTERS *)(puVar4 + 0x38));
  }
  local_440 = &stack0x00000008;
  *(undefined8 *)(puVar4 + -8) = 0x14001c857;
  memset(puVar4 + 0x50,0,0x98);
  *(undefined8 *)(puVar4 + 0x60) = unaff_retaddr;
  *(undefined4 *)(puVar4 + 0x50) = 0x40000015;
  *(undefined4 *)(puVar4 + 0x54) = 1;
  *(undefined8 *)(puVar4 + -8) = 0x14001c879;
  BVar2 = IsDebuggerPresent();
  *(undefined1 **)(puVar4 + 0x40) = puVar4 + 0x50;
  *(undefined1 **)(puVar4 + 0x48) = local_4d8;
  *(undefined8 *)(puVar4 + -8) = 0x14001c896;
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)0x0);
  *(undefined8 *)(puVar4 + -8) = 0x14001c8a1;
  LVar3 = UnhandledExceptionFilter((_EXCEPTION_POINTERS *)(puVar4 + 0x40));
  if ((LVar3 == 0) && (BVar2 != 1)) {
    *(undefined8 *)(puVar4 + -8) = 0x14001c8b2;
    FUN_14001c76c();
  }
  return;
}


// Function: FUN_14001c8cc

bool FUN_14001c8cc(void)

{
  HMODULE pHVar1;
  longlong lVar2;
  bool bVar3;
  
  pHVar1 = GetModuleHandleW((LPCWSTR)0x0);
  if ((((pHVar1 == (HMODULE)0x0) || ((short)pHVar1->unused != 0x5a4d)) ||
      (lVar2 = (longlong)pHVar1[0xf].unused, *(int *)((longlong)&pHVar1->unused + lVar2) != 0x4550))
     || ((*(short *)((longlong)&pHVar1[6].unused + lVar2) != 0x20b ||
         (*(uint *)((longlong)&pHVar1[0x21].unused + lVar2) < 0xf)))) {
    bVar3 = false;
  }
  else {
    bVar3 = *(int *)((longlong)&pHVar1[0x3e].unused + lVar2) != 0;
  }
  return bVar3;
}


// Function: FUN_14001c920

void FUN_14001c920(void)

{
                    /* WARNING: Could not recover jumptable at 0x00014001c927. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)&LAB_14001c930);
  return;
}


// Function: FUN_14001c994

void FUN_14001c994(void)

{
  longlong *plVar1;
  
  for (plVar1 = &DAT_1400250d0; plVar1 < &DAT_1400250d0; plVar1 = plVar1 + 1) {
    if (*plVar1 != 0) {
      (*(code *)PTR__guard_dispatch_icall_14001f2e8)();
    }
  }
  return;
}


// Function: FUN_14001ca14

/* WARNING: Removing unreachable block (ram,0x00014001cb05) */
/* WARNING: Removing unreachable block (ram,0x00014001caf5) */
/* WARNING: Removing unreachable block (ram,0x00014001cad0) */
/* WARNING: Removing unreachable block (ram,0x00014001ca4e) */
/* WARNING: Removing unreachable block (ram,0x00014001ca2c) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_14001ca14(void)

{
  int *piVar1;
  uint *puVar2;
  int *piVar3;
  longlong lVar4;
  uint uVar5;
  byte bVar6;
  ulonglong uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar11;
  uint in_XCR0;
  
  piVar1 = (int *)cpuid_basic_info(0);
  puVar2 = (uint *)cpuid_Version_info(1);
  uVar5 = puVar2[3];
  if ((piVar1[2] == 0x49656e69 && piVar1[3] == 0x6c65746e) && piVar1[1] == 0x756e6547) {
    uVar8 = *puVar2 & 0xfff3ff0;
    _DAT_140029098 = 0x8000;
    _DAT_1400290a0 = 0xffffffffffffffff;
    if ((((uVar8 == 0x106c0) || (uVar8 == 0x20660)) || (uVar8 == 0x20670)) ||
       ((uVar8 - 0x30650 < 0x21 &&
        ((0x100010001U >> ((ulonglong)(uVar8 - 0x30650) & 0x3f) & 1) != 0)))) {
      DAT_140029318 = DAT_140029318 | 1;
    }
  }
  uVar8 = 0;
  uVar9 = 0;
  uVar10 = 0;
  uVar11 = 0;
  if (6 < *piVar1) {
    piVar3 = (int *)cpuid_Extended_Feature_Enumeration_info(7);
    uVar8 = piVar3[1];
    uVar9 = piVar3[2];
    if ((uVar8 >> 9 & 1) != 0) {
      DAT_140029318 = DAT_140029318 | 2;
    }
    if (0 < *piVar3) {
      lVar4 = cpuid_Extended_Feature_Enumeration_info(7);
      uVar10 = *(uint *)(lVar4 + 8);
    }
    if (0x23 < *piVar1) {
      lVar4 = cpuid(0x24);
      uVar11 = (ulonglong)*(uint *)(lVar4 + 4);
    }
  }
  _DAT_140029090 = 1;
  DAT_140029094 = 2;
  uVar7 = DAT_140029088 & 0xfffffffffffffffe;
  if ((uVar5 >> 0x14 & 1) != 0) {
    _DAT_140029090 = 2;
    DAT_140029094 = 6;
    uVar7 = DAT_140029088 & 0xffffffffffffffee;
  }
  DAT_140029088 = uVar7;
  if ((uVar5 >> 0x1b & 1) != 0) {
    if (((uVar5 >> 0x1c & 1) != 0) && (bVar6 = (byte)in_XCR0, (bVar6 & 6) == 6)) {
      _DAT_140029090 = 3;
      uVar7 = DAT_140029088;
      uVar5 = DAT_140029094 | 8;
      if ((uVar8 & 0x20) != 0) {
        _DAT_140029090 = 5;
        uVar7 = DAT_140029088 & 0xfffffffffffffffd;
        uVar5 = DAT_140029094 | 0x28;
        if (((uVar8 & 0xd0030000) == 0xd0030000) && ((bVar6 & 0xe0) == 0xe0)) {
          DAT_140029094 = DAT_140029094 | 0x68;
          _DAT_140029090 = 6;
          uVar7 = DAT_140029088 & 0xffffffffffffffd9;
          uVar5 = DAT_140029094;
        }
      }
      DAT_140029094 = uVar5;
      DAT_140029088 = uVar7;
      if ((uVar9 >> 0x17 & 1) != 0) {
        DAT_140029088 = DAT_140029088 & 0xfffffffffeffffff;
      }
      if (((uVar10 >> 0x13 & 1) != 0) && ((bVar6 & 0xe0) == 0xe0)) {
        _DAT_140029314 = (uint)uVar11 & 0x400ff;
        DAT_140029088 = ~((ulonglong)((uint)(uVar11 >> 0x10) & 6) | 0x1000029) & DAT_140029088;
        if (1 < (byte)_DAT_140029314) {
          DAT_140029088 = DAT_140029088 & 0xffffffffffffffbf;
        }
      }
    }
    if (((uVar10 >> 0x15 & 1) != 0) && ((in_XCR0 >> 0x13 & 1) != 0)) {
      DAT_140029088 = DAT_140029088 & 0xffffffffffffff7f;
    }
  }
  return 0;
}


// Function: __scrt_is_ucrt_dll_in_use

/* Library Function - Single Match
    __scrt_is_ucrt_dll_in_use
   
   Library: Visual Studio 2019 Release */

bool __scrt_is_ucrt_dll_in_use(void)

{
  return DAT_140029110 != 0;
}


// Function: _guard_dispatch_icall

/* WARNING: This is an inlined function */

void _guard_dispatch_icall(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x00014001cda0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_14001cdd0

void FUN_14001cdd0(ulonglong *param_1,SIZE_T param_2,undefined8 *param_3)

{
  LPVOID lpMem;
  HANDLE hHeap;
  undefined1 *puVar1;
  undefined1 *puVar2;
  
  if ((param_3[1] == 0) || (param_3[2] == 0)) {
    if (param_2 == 0) {
      puVar1 = &DAT_00000008;
    }
    else {
      puVar1 = (undefined1 *)FUN_14001b5f0(0,param_2);
    }
  }
  else {
    lpMem = (LPVOID)*param_3;
    hHeap = GetProcessHeap();
    puVar1 = HeapReAlloc(hHeap,0,lpMem,param_2);
  }
  puVar2 = &DAT_00000008;
  if (puVar1 != (undefined1 *)0x0) {
    puVar2 = puVar1;
  }
  param_1[1] = (ulonglong)puVar2;
  param_1[2] = param_2;
  *param_1 = (ulonglong)(puVar1 == (undefined1 *)0x0);
  return;
}


// Function: FUN_14001ce50

void FUN_14001ce50(ulonglong *param_1,ulonglong param_2,ulonglong param_3)

{
  ulonglong uVar1;
  code *pcVar2;
  undefined8 in_RAX;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  int local_40 [2];
  ulonglong local_38;
  undefined8 local_30;
  ulonglong local_28;
  undefined8 local_20;
  longlong local_18;
  
  if (CARRY8(param_2,param_3)) {
LAB_14001ceec:
    lVar4 = 0;
    uVar3 = FUN_14001cf9c(0,in_RAX,0x1400217d8);
  }
  else {
    uVar1 = *param_1;
    uVar3 = uVar1 * 2;
    if (uVar1 * 2 < param_2 + param_3) {
      uVar3 = param_2 + param_3;
    }
    uVar5 = 4;
    if (4 < uVar3) {
      uVar5 = uVar3;
    }
    lVar4 = 0;
    uVar3 = uVar3 >> 0x3d;
    if (uVar3 == 0) {
      in_RAX = 0;
      if (uVar5 * 8 < 0x7ffffffffffffff9) {
        if (uVar1 == 0) {
          local_20 = 0;
        }
        else {
          local_28 = param_1[1];
          local_18 = uVar1 << 3;
          local_20 = 8;
        }
        FUN_14001cdd0((ulonglong *)local_40,uVar5 * 8,&local_28);
        if (local_40[0] != 1) {
          param_1[1] = local_38;
          *param_1 = uVar5;
          return;
        }
        goto LAB_14001cf0a;
      }
      goto LAB_14001ceec;
    }
  }
  FUN_14001cf9c(lVar4,uVar3,0x1400217d8);
LAB_14001cf0a:
  FUN_14001cf9c(local_38,local_30,0x1400217d8);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_14001cf30

void FUN_14001cf30(ulonglong *param_1,SIZE_T param_2,undefined8 *param_3)

{
  HANDLE hHeap;
  LPVOID pvVar1;
  LPVOID pvVar2;
  
  if ((param_3[1] == 0) || (param_3[2] == 0)) {
    pvVar1 = (LPVOID)FUN_14001b5f0(0,param_2);
  }
  else {
    pvVar1 = (LPVOID)*param_3;
    hHeap = GetProcessHeap();
    pvVar1 = HeapReAlloc(hHeap,0,pvVar1,param_2);
  }
  pvVar2 = (LPVOID)0x1;
  if (pvVar1 != (LPVOID)0x0) {
    pvVar2 = pvVar1;
  }
  param_1[1] = (ulonglong)pvVar2;
  param_1[2] = param_2;
  *param_1 = (ulonglong)(pvVar1 == (LPVOID)0x0);
  return;
}


// Function: FUN_14001cf9c

void FUN_14001cf9c(longlong param_1,undefined8 param_2,longlong param_3)

{
  code *pcVar1;
  
  if (param_1 == 0) {
    FUN_14001cfe0(param_3);
    param_1 = param_3;
  }
  FUN_14001cfb9(param_1,param_2);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001cfb9

void FUN_14001cfb9(undefined8 param_1,undefined8 param_2)

{
  code *pcVar1;
  
  FUN_14000b7a0(param_2,param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001cfe0

void FUN_14001cfe0(undefined8 param_1)

{
  code *pcVar1;
  undefined **local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 uStack_18;
  
  local_38 = &PTR_s_capacity_overflow_14001fa70;
  local_30 = 1;
  local_28 = 8;
  local_20 = 0;
  uStack_18 = 0;
  FUN_14001d130(&local_38,param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d020

void FUN_14001d020(SIZE_T *param_1,ulonglong param_2,ulonglong param_3)

{
  SIZE_T SVar1;
  code *pcVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  SIZE_T SVar5;
  SIZE_T local_48;
  ulonglong local_40;
  SIZE_T local_38;
  int local_30 [2];
  SIZE_T local_28;
  undefined8 local_20;
  
  uVar4 = param_2 + param_3;
  if (!CARRY8(param_2,param_3)) {
    SVar1 = *param_1;
    uVar3 = SVar1 * 2;
    if (SVar1 * 2 < uVar4) {
      uVar3 = uVar4;
    }
    SVar5 = 8;
    if (8 < uVar3) {
      SVar5 = uVar3;
    }
    if (-1 < (longlong)SVar5) {
      if (SVar1 != 0) {
        local_48 = param_1[1];
        local_38 = SVar1;
      }
      local_40 = (ulonglong)(SVar1 != 0);
      FUN_14001cf30((ulonglong *)local_30,SVar5,&local_48);
      if (local_30[0] != 1) {
        param_1[1] = local_28;
        *param_1 = SVar5;
        return;
      }
      goto LAB_14001d0a9;
    }
  }
  FUN_14001cf9c(0,uVar4,0x14001faa8);
LAB_14001d0a9:
  FUN_14001cf9c(local_28,local_20,0x14001faa8);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_14001d0be

void FUN_14001d0be(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  undefined **local_68;
  undefined8 local_60;
  undefined8 **local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 *local_38;
  code *local_30;
  undefined8 *local_28;
  code *local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_28 = &local_10;
  local_38 = &local_18;
  local_58 = &local_38;
  local_30 = FUN_1400083a0;
  local_68 = &PTR_s_index_out_of_bounds__the_len_is_b_14001ff18;
  local_60 = 2;
  local_48 = 0;
  local_20 = FUN_1400083a0;
  local_50 = 2;
  local_18 = param_2;
  local_10 = param_1;
  FUN_14001d130(&local_68,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d130

void FUN_14001d130(undefined8 param_1,undefined8 param_2)

{
  code *pcVar1;
  undefined8 local_20;
  undefined8 local_18;
  undefined2 local_10;
  
  local_10 = 1;
  local_20 = param_1;
  local_18 = param_2;
  FUN_14001c0a0(&local_20);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d160

void FUN_14001d160(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  
  FUN_14001d170(param_1,param_2,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d170

void FUN_14001d170(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  undefined **local_68;
  undefined8 local_60;
  undefined8 **local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 *local_38;
  code *local_30;
  undefined8 *local_28;
  code *local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_38 = &local_10;
  local_30 = FUN_1400083a0;
  local_28 = &local_18;
  local_20 = FUN_1400083a0;
  local_68 = &PTR_s_range_start_index_out_of_range_f_140020a78;
  local_60 = 2;
  local_48 = 0;
  local_58 = &local_38;
  local_50 = 2;
  local_18 = param_2;
  local_10 = param_1;
  FUN_14001d130(&local_68,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d1e0

void FUN_14001d1e0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  
  FUN_14001d1f0(param_1,param_2,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d1f0

void FUN_14001d1f0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  undefined **local_68;
  undefined8 local_60;
  undefined8 **local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 *local_38;
  code *local_30;
  undefined8 *local_28;
  code *local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_38 = &local_10;
  local_30 = FUN_1400083a0;
  local_28 = &local_18;
  local_20 = FUN_1400083a0;
  local_68 = &PTR_DAT_140020aa8;
  local_60 = 2;
  local_48 = 0;
  local_58 = &local_38;
  local_50 = 2;
  local_18 = param_2;
  local_10 = param_1;
  FUN_14001d130(&local_68,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d260

void FUN_14001d260(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  undefined8 *local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 uStack_28;
  undefined8 local_18;
  undefined8 local_10;
  
  local_48 = &local_18;
  local_40 = 1;
  local_38 = 8;
  local_30 = 0;
  uStack_28 = 0;
  local_18 = param_1;
  local_10 = param_2;
  FUN_14001d130(&local_48,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d29e

void FUN_14001d29e(longlong param_1,longlong param_2,longlong *param_3,undefined8 param_4)

{
  code *pcVar1;
  longlong local_d8;
  longlong lStack_d0;
  longlong local_c8;
  longlong lStack_c0;
  longlong local_b8;
  longlong lStack_b0;
  char **local_a8;
  undefined1 *local_a0;
  longlong *local_98;
  undefined1 *local_90;
  undefined8 *local_88;
  undefined1 *local_80;
  undefined8 *local_78;
  undefined1 *local_70;
  undefined *local_68;
  undefined8 local_60;
  undefined8 **local_58;
  undefined8 local_50;
  undefined8 local_48;
  char *local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined *local_20;
  longlong local_18;
  undefined *local_10;
  
  local_10 = &DAT_14001ff60;
  local_20 = &DAT_14001ff60;
  local_38 = "==assertion `left  right` failed\n  left: \n right: ";
  local_30 = 2;
  if (*param_3 == 0) {
    local_98 = &local_18;
    local_90 = &LAB_140009130;
    local_88 = &local_28;
    local_68 = &DAT_14001ffb8;
    local_50 = 3;
    local_60 = 3;
  }
  else {
    local_d8 = *param_3;
    lStack_d0 = param_3[1];
    local_c8 = param_3[2];
    lStack_c0 = param_3[3];
    local_b8 = param_3[4];
    lStack_b0 = param_3[5];
    local_98 = &local_d8;
    local_90 = &LAB_140009120;
    local_88 = &local_18;
    local_78 = &local_28;
    local_68 = &DAT_140020008;
    local_50 = 4;
    local_60 = 4;
    local_70 = &LAB_140009130;
  }
  local_a8 = &local_38;
  local_48 = 0;
  local_80 = &LAB_140009130;
  local_a0 = &LAB_1400120d0;
  local_58 = &local_a8;
  local_28 = param_2;
  local_18 = param_1;
  FUN_14001d130(&local_68,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d3d0

void FUN_14001d3d0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  
  FUN_14001d400(param_1,param_2,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d3e0

void FUN_14001d3e0(undefined8 param_1)

{
  code *pcVar1;
  
  FUN_14001d260("called `Option::unwrap()` on a `None` valuelibrary\\core\\src\\panicking.rs",0x2b,
                param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d400

void FUN_14001d400(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  code *pcVar1;
  undefined **local_68;
  undefined8 local_60;
  undefined8 **local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 *local_38;
  code *local_30;
  undefined8 *local_28;
  code *local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_38 = &local_10;
  local_30 = FUN_1400083a0;
  local_28 = &local_18;
  local_20 = FUN_1400083a0;
  local_68 = &PTR_s_slice_index_starts_at_but_ends_a_140020af0;
  local_60 = 2;
  local_48 = 0;
  local_58 = &local_38;
  local_50 = 2;
  local_18 = param_2;
  local_10 = param_1;
  FUN_14001d130(&local_68,param_3);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d470

void FUN_14001d470(undefined8 param_1)

{
  code *pcVar1;
  undefined *local_50;
  undefined8 local_48;
  undefined1 **local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined1 *local_20;
  undefined1 *local_18;
  undefined1 local_9;
  
  local_20 = &local_9;
  local_18 = &LAB_140009c20;
  local_50 = &DAT_140021ba8;
  local_48 = 1;
  local_30 = 0;
  local_40 = &local_20;
  local_38 = 1;
  FUN_14001d130(&local_50,param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d4d0

void FUN_14001d4d0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined8 param_5)

{
  code *pcVar1;
  undefined *local_78;
  undefined8 local_70;
  undefined8 **local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 *local_48;
  undefined1 *local_40;
  undefined8 *local_38;
  undefined1 *local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_48 = &local_18;
  local_40 = &LAB_1400120d0;
  local_38 = &local_28;
  local_30 = &LAB_140009130;
  local_78 = &DAT_140022ad8;
  local_70 = 2;
  local_58 = 0;
  local_68 = &local_48;
  local_60 = 2;
  local_28 = param_3;
  local_20 = param_4;
  local_18 = param_1;
  local_10 = param_2;
  FUN_14001d130(&local_78,param_5);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d560

void FUN_14001d560(void)

{
  code *pcVar1;
  undefined *local_58;
  undefined8 local_50;
  undefined8 **local_48;
  undefined8 local_40;
  undefined8 local_38;
  char **local_28;
  undefined1 *local_20;
  char *local_18;
  undefined8 local_10;
  
  local_18 = "lock count overflow in reentrant mutexlibrary\\std\\src\\sync\\reentrant_lock.rs";
  local_10 = 0x26;
  local_28 = &local_18;
  local_20 = &LAB_1400120d0;
  local_58 = &DAT_140021ba8;
  local_50 = 1;
  local_38 = 0;
  local_48 = &local_28;
  local_40 = 1;
  FUN_14001d130(&local_58,&DAT_140022518);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d5d0

void FUN_14001d5d0(undefined ***param_1,undefined ***param_2,undefined ***param_3,
                  undefined ***param_4,undefined ***param_5)

{
  code *pcVar1;
  
  FUN_14000a6b0(param_1,param_2,param_3,param_4,param_5);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d5f0

void FUN_14001d5f0(undefined4 *param_1)

{
  code *pcVar1;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 *local_28;
  undefined *local_20;
  undefined2 local_18;
  undefined8 local_10;
  
  local_10 = 0xfffffffffffffffe;
  local_58 = *(undefined8 *)param_1;
  uStack_50 = *(undefined8 *)(param_1 + 2);
  local_48 = *(undefined8 *)(param_1 + 4);
  uStack_40 = *(undefined8 *)(param_1 + 6);
  local_38 = *(undefined8 *)(param_1 + 8);
  uStack_30 = *(undefined8 *)(param_1 + 10);
  local_28 = &local_58;
  local_20 = &DAT_14001fec8;
  local_18 = 0;
  FUN_14001c0a0(&local_28);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_14001d654

void FUN_14001d654(void)

{
  code *pcVar1;
  
  FUN_14001d670();
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d670

void FUN_14001d670(void)

{
  code *pcVar1;
  char **local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 uStack_28;
  char *local_18;
  undefined8 local_10;
  
  local_18 = "panic in a function that cannot unwind";
  local_10 = 0x26;
  local_48 = &local_18;
  local_40 = 1;
  local_38 = 8;
  local_30 = 0;
  uStack_28 = 0;
  FUN_14001d5f0((undefined4 *)&local_48);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d6b6

void FUN_14001d6b6(undefined8 param_1,undefined8 param_2,longlong *param_3,undefined8 param_4)

{
  code *pcVar1;
  undefined8 local_18;
  undefined8 local_10;
  
  local_18 = param_2;
  local_10 = param_1;
  FUN_14001d29e(&local_10,&local_18,param_3,param_4);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d6e0

void FUN_14001d6e0(void)

{
  code *pcVar1;
  undefined **local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 uStack_18;
  
  local_38 = &PTR_s_attempted_to_index_slice_up_to_m_140020220;
  local_30 = 1;
  local_28 = 8;
  local_20 = 0;
  uStack_18 = 0;
  FUN_14001d130(&local_38,&PTR_s_library_std_src_io_mod_rs_140022250);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d720

void FUN_14001d720(void)

{
  code *pcVar1;
  undefined **local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 uStack_18;
  
  local_38 = &PTR_s_attempt_to_calculate_the_remaind_14001fe50;
  local_30 = 1;
  local_28 = 8;
  local_20 = 0;
  uStack_18 = 0;
  FUN_14001d130(&local_38,&PTR_s_src_main_rs_14001f500);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d760

void FUN_14001d760(void)

{
  code *pcVar1;
  undefined **local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 uStack_18;
  
  local_38 = &PTR_s_Rust_panics_cannot_be_copied_140020bf0;
  local_30 = 1;
  local_28 = 8;
  local_20 = 0;
  uStack_18 = 0;
  FUN_14001d130(&local_38,&PTR_s_library_panic_unwind_src_seh_rs_140020c00);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001d7a0

void FUN_14001d7a0(char *param_1)

{
  char cVar1;
  int iVar2;
  bool bVar3;
  undefined1 local_29;
  
  cVar1 = *param_1;
  if (cVar1 == '\x01') {
    iVar2 = -99;
    do {
      cVar1 = *param_1;
      if (cVar1 != '\x01') break;
      bVar3 = iVar2 != 0;
      iVar2 = iVar2 + 1;
    } while (bVar3);
  }
  if (cVar1 == '\0') {
    LOCK();
    cVar1 = *param_1;
    bVar3 = cVar1 == '\0';
    if (bVar3) {
      *param_1 = '\x01';
      cVar1 = '\0';
    }
    UNLOCK();
    if (bVar3) {
      return;
    }
  }
  do {
    do {
      if (cVar1 != '\x02') {
        LOCK();
        cVar1 = *param_1;
        *param_1 = '\x02';
        UNLOCK();
        if (cVar1 == '\0') {
          return;
        }
      }
      local_29 = 2;
      iVar2 = WaitOnAddress(param_1,&local_29,1,0xffffffff);
      if (iVar2 != 1) {
        GetLastError();
      }
      cVar1 = *param_1;
    } while (cVar1 != '\x01');
    iVar2 = -99;
    do {
      cVar1 = *param_1;
      if (cVar1 != '\x01') break;
      bVar3 = iVar2 != 0;
      iVar2 = iVar2 + 1;
    } while (bVar3);
  } while( true );
}


// Function: FUN_14001d860

undefined8 FUN_14001d860(void)

{
  longlong lVar1;
  longlong unaff_GS_OFFSET;
  
  lVar1 = *(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x58) + (ulonglong)_tls_index * 8);
  return CONCAT71((int7)((ulonglong)lVar1 >> 8),*(longlong *)(lVar1 + 0x10) == 0);
}


// Function: FUN_14001d880

void FUN_14001d880(ulonglong *param_1,ulonglong param_2,ulonglong param_3,LPVOID param_4,
                  longlong param_5)

{
  ulonglong uVar1;
  code *pcVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ulonglong uVar5;
  ulonglong uVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  ulonglong local_48;
  LPVOID local_40;
  longlong local_38;
  int local_30 [2];
  ulonglong local_28;
  undefined8 local_20;
  
  uVar6 = param_2 + param_3;
  if (!CARRY8(param_2,param_3)) {
    uVar1 = *param_1;
    uVar8 = uVar1 * 2;
    if (uVar1 * 2 < uVar6) {
      uVar8 = uVar6;
    }
    uVar6 = (ulonglong)(param_5 == 1) * 4 + 4;
    if (uVar8 <= uVar6) {
      uVar8 = uVar6;
    }
    auVar3._8_8_ = 0;
    auVar3._0_8_ = -(longlong)param_4 & (longlong)param_4 + param_5 + -1;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar8;
    uVar6 = SUB168(auVar3 * auVar4,8);
    uVar5 = SUB168(auVar3 * auVar4,0);
    if (uVar6 == 0) {
      uVar6 = 0;
      uVar7 = 0;
      if (uVar5 <= 0x8000000000000000U - (longlong)param_4) {
        if (uVar1 == 0) {
          local_40 = (LPVOID)0x0;
        }
        else {
          local_48 = param_1[1];
          local_38 = uVar1 * param_5;
          local_40 = param_4;
        }
        FUN_14001d960((ulonglong *)local_30,param_4,uVar5,&local_48);
        uVar6 = local_28;
        uVar7 = local_20;
        if (local_30[0] != 1) {
          param_1[1] = local_28;
          *param_1 = uVar8;
          return;
        }
      }
      goto LAB_14001d950;
    }
  }
  FUN_14001cf9c(0,uVar6,0x1400217d8);
  uVar6 = local_28;
  uVar7 = local_20;
LAB_14001d950:
  FUN_14001cf9c(uVar6,uVar7,0x1400217d8);
  pcVar2 = (code *)swi(3);
  (*pcVar2)();
  return;
}


// Function: FUN_14001d960

void FUN_14001d960(ulonglong *param_1,LPVOID param_2,SIZE_T param_3,undefined8 *param_4)

{
  HANDLE hHeap;
  LPVOID pvVar1;
  
  if ((param_4[1] == 0) || (param_4[2] == 0)) {
    pvVar1 = param_2;
    if (param_3 != 0) {
      pvVar1 = (LPVOID)FUN_14001b5f0(0,param_3);
    }
  }
  else {
    pvVar1 = (LPVOID)*param_4;
    hHeap = GetProcessHeap();
    pvVar1 = HeapReAlloc(hHeap,0,pvVar1,param_3);
  }
  if (pvVar1 != (LPVOID)0x0) {
    param_2 = pvVar1;
  }
  param_1[1] = (ulonglong)param_2;
  param_1[2] = param_3;
  *param_1 = (ulonglong)(pvVar1 == (LPVOID)0x0);
  return;
}


// Function: FUN_14001d9e0

undefined8 FUN_14001d9e0(longlong *param_1,longlong param_2,uint param_3,char param_4)

{
  int iVar1;
  int *piVar2;
  ulonglong uVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  ushort uVar7;
  int *piVar8;
  undefined8 uVar10;
  ulonglong uVar11;
  longlong lVar12;
  int *piVar13;
  int *piVar14;
  longlong lVar9;
  
  if (param_4 == '\0') {
    lVar9 = *param_1;
    piVar2 = (int *)param_1[2];
    lVar12 = param_2 + lVar9;
    uVar3 = param_1[3];
    if (uVar3 < 4) {
      do {
        uVar10 = CONCAT71((int7)((ulonglong)lVar9 >> 8),1);
        if (uVar3 == 0) {
          return uVar10;
        }
        uVar5 = 0;
        for (uVar6 = param_3; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x80000000) {
          uVar5 = uVar5 + 1;
        }
        uVar11 = (ulonglong)uVar5;
        if (*(char *)(lVar12 + 1 + uVar11) == (char)*piVar2) {
          if (uVar3 == 1) {
            return uVar10;
          }
          if (*(char *)(lVar12 + 2 + uVar11) == *(char *)((longlong)piVar2 + 1)) {
            if (uVar3 == 2) {
              return uVar10;
            }
            if (*(char *)(lVar12 + 3 + uVar11) == *(char *)((longlong)piVar2 + 2) && uVar3 == 3) {
              return uVar10;
            }
          }
        }
        bVar4 = (byte)uVar5 & 0xf;
        uVar7 = -2 << bVar4 | 0xfffeU >> 0x10 - bVar4;
        lVar9 = CONCAT62((int6)((ulonglong)lVar9 >> 0x10),uVar7);
        uVar7 = (ushort)param_3 & uVar7;
        param_3 = CONCAT22((short)(param_3 >> 0x10),uVar7);
      } while (uVar7 != 0);
    }
    else {
      do {
        uVar5 = 0;
        for (uVar6 = param_3; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x80000000) {
          uVar5 = uVar5 + 1;
        }
        piVar14 = (int *)(lVar12 + 1 + (ulonglong)uVar5);
        piVar8 = (int *)((longlong)piVar14 + (uVar3 - 4));
        piVar13 = piVar2;
        for (; piVar14 < piVar8; piVar14 = piVar14 + 1) {
          if (*piVar14 != *piVar13) goto LAB_14001da1d;
          piVar13 = piVar13 + 1;
        }
        iVar1 = *piVar8;
        if (iVar1 == *(int *)((longlong)piVar2 + (uVar3 - 4))) {
          return CONCAT71((uint7)(uint3)((uint)iVar1 >> 8),1);
        }
LAB_14001da1d:
        bVar4 = (byte)uVar5 & 0xf;
        uVar7 = (ushort)param_3 & (-2 << bVar4 | 0xfffeU >> 0x10 - bVar4);
        param_3 = CONCAT22((short)(param_3 >> 0x10),uVar7);
      } while (uVar7 != 0);
    }
  }
  return 0;
}


// Function: FUN_14001dae0

ulonglong FUN_14001dae0(uint *param_1,uint param_2)

{
  uint uVar1;
  code *pcVar2;
  ulonglong uVar3;
  bool bVar4;
  
  if ((param_2 & 0x3fffffff) != 0) {
    FUN_14001d260("assertion failed: is_unlocked(state)",0x24,
                  &PTR_s_library_std_src_sys_sync_rwlock__1400236f8);
    pcVar2 = (code *)swi(3);
    uVar3 = (*pcVar2)();
    return uVar3;
  }
  uVar3 = (ulonglong)-param_2;
  if (SBORROW4(0,param_2)) {
    uVar3 = 0x80000000;
    LOCK();
    uVar1 = *param_1;
    if (uVar1 == 0x80000000) {
      *param_1 = 0;
    }
    else {
      uVar3 = (ulonglong)uVar1;
    }
    UNLOCK();
    if (uVar1 == 0x80000000) {
      LOCK();
      param_1[1] = param_1[1] + 1;
      UNLOCK();
                    /* WARNING: Could not recover jumptable at 0x00014001db18. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar3 = WakeByAddressSingle(param_1 + 1);
      return uVar3;
    }
    param_2 = (uint)uVar3;
  }
  if (param_2 == 0xc0000000) {
    uVar3 = 0xc0000000;
    LOCK();
    uVar1 = *param_1;
    if (uVar1 == 0xc0000000) {
      *param_1 = 0x40000000;
    }
    else {
      uVar3 = (ulonglong)uVar1;
    }
    UNLOCK();
    if (uVar1 != 0xc0000000) {
      return uVar3;
    }
    LOCK();
    param_1[1] = param_1[1] + 1;
    UNLOCK();
    WakeByAddressSingle(param_1 + 1);
    uVar3 = 0x40000000;
    LOCK();
    bVar4 = *param_1 == 0x40000000;
    if (bVar4) {
      *param_1 = 0;
    }
    else {
      uVar3 = (ulonglong)*param_1;
    }
    UNLOCK();
  }
  else {
    if (param_2 != 0x40000000) {
      return uVar3;
    }
    uVar3 = 0x40000000;
    LOCK();
    bVar4 = *param_1 == 0x40000000;
    if (bVar4) {
      *param_1 = 0;
    }
    else {
      uVar3 = (ulonglong)*param_1;
    }
    UNLOCK();
  }
  if (!bVar4) {
    return uVar3;
  }
                    /* WARNING: Could not recover jumptable at 0x00014001db7a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar3 = WakeByAddressAll();
  return uVar3;
}


// Function: FUN_14001dba2

void FUN_14001dba2(longlong *param_1)

{
  longlong *plVar1;
  longlong lVar2;
  code *pcVar3;
  longlong unaff_GS_OFFSET;
  
  if ((param_1 != (longlong *)0x0) && ((undefined **)*param_1 == &PTR_PTR_140029028)) {
    lVar2 = param_1[1];
    param_1[1] = 0;
    if (lVar2 != 0) {
      LOCK();
      DAT_140029220 = DAT_140029220 + -1;
      UNLOCK();
      lVar2 = *(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x58) + (ulonglong)_tls_index * 8);
      plVar1 = (longlong *)(lVar2 + 0x10);
      *plVar1 = *plVar1 + -1;
      *(undefined1 *)(lVar2 + 0x18) = 0;
      return;
    }
    FUN_14001d3e0(&PTR_s_library_panic_unwind_src_seh_rs_140020bb8);
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  FUN_14001bf60();
  pcVar3 = (code *)swi(3);
  (*pcVar3)();
  return;
}


// Function: FUN_14001dc30

void FUN_14001dc30(void)

{
  code *pcVar1;
  undefined **local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 uStack_18;
  
  local_38 = &PTR_s_failed_to_generate_unique_thread_140021a90;
  local_30 = 1;
  local_28 = 8;
  local_20 = 0;
  uStack_18 = 0;
  FUN_14001d130(&local_38,&PTR_s_library_std_src_thread_mod_rs_140021aa0);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_14001dc70

void FUN_14001dc70(uint *param_1,char param_2,undefined8 param_3,longlong param_4,undefined8 param_5
                  )

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  bool bVar7;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 uStack_60;
  uint *local_50;
  undefined8 local_48;
  
  local_48 = 0xfffffffffffffffe;
  uVar3 = *param_1;
  if (param_2 == '\0') {
LAB_14001dd8e:
    do {
      uVar4 = uVar3 & 4;
      uVar5 = uVar3;
      switch(uVar3 & 3) {
      case 1:
switchD_14001dda4_caseD_1:
        local_80 = &PTR_s_Once_instance_has_previously_bee_140023640;
        local_78 = 1;
        local_70 = 8;
        local_68 = 0;
        uStack_60 = 0;
        FUN_14001d130(&local_80,param_5);
        pcVar1 = (code *)swi(3);
        (*pcVar1)();
        return;
      case 2:
        do {
          if (uVar4 == 0) {
            uVar5 = uVar5 | 4;
            LOCK();
            uVar3 = *param_1;
            bVar6 = uVar3 == 2;
            if (bVar6) {
              *param_1 = uVar5;
              uVar3 = 2;
            }
            UNLOCK();
            if (!bVar6) goto LAB_14001dd8e;
          }
          local_80 = (undefined **)CONCAT44(local_80._4_4_,uVar5);
          iVar2 = WaitOnAddress(param_1,&local_80,4,0xffffffff);
          if (iVar2 != 1) {
            GetLastError();
          }
          uVar5 = *param_1;
          uVar4 = uVar5 & 4;
          switch(uVar5 & 3) {
          case 0:
            goto switchD_14001dda4_caseD_0;
          case 1:
            goto switchD_14001dda4_caseD_1;
          case 3:
            goto code_r0x00014001dd53;
          }
        } while( true );
      case 3:
        goto code_r0x00014001dd53;
      }
switchD_14001dda4_caseD_0:
      bVar6 = false;
      LOCK();
      uVar3 = *param_1;
      bVar7 = uVar5 == uVar3;
      if (bVar7) {
        *param_1 = uVar4 | 2;
        uVar3 = uVar5;
      }
      UNLOCK();
    } while (!bVar7);
  }
  else {
LAB_14001dcc9:
    do {
      uVar5 = uVar3 & 3;
      if (1 < uVar5) {
        if (uVar5 != 2) {
          return;
        }
        uVar5 = uVar3;
        if ((uVar3 & 4) == 0) {
          uVar5 = uVar3 | 4;
          LOCK();
          uVar3 = *param_1;
          bVar6 = uVar3 == 2;
          if (bVar6) {
            *param_1 = uVar5;
            uVar3 = 2;
          }
          UNLOCK();
          if (!bVar6) goto LAB_14001dcc9;
        }
        local_80 = (undefined **)CONCAT44(local_80._4_4_,uVar5);
        iVar2 = WaitOnAddress(param_1,&local_80,4,0xffffffff);
        if (iVar2 != 1) {
          GetLastError();
        }
        uVar3 = *param_1;
        goto LAB_14001dcc9;
      }
      LOCK();
      uVar4 = *param_1;
      bVar6 = uVar3 == uVar4;
      if (bVar6) {
        *param_1 = uVar3 & 4 | 2;
        uVar4 = uVar3;
      }
      uVar3 = uVar4;
      UNLOCK();
    } while (!bVar6);
    bVar6 = uVar5 == 1;
  }
  local_80._0_5_ = CONCAT14(bVar6,3);
  local_50 = param_1;
  (**(code **)(param_4 + 0x20))(param_3,&local_80);
  LOCK();
  uVar3 = *local_50;
  *local_50 = (uint)local_80;
  UNLOCK();
  if ((uVar3 & 4) != 0) {
    WakeByAddressAll();
  }
code_r0x00014001dd53:
  return;
}


// Function: FUN_14001de74

void FUN_14001de74(undefined8 param_1)

{
  undefined8 local_30;
  undefined8 *local_28;
  undefined1 *local_20;
  undefined8 *local_18;
  undefined1 local_9;
  
  if (DAT_1400291d0 != 3) {
    local_18 = &local_30;
    local_28 = &DAT_140029198;
    local_20 = &local_9;
    local_30 = param_1;
    FUN_14001dc70((uint *)&DAT_1400291d0,'\x01',&local_18,0x140022488,
                  &PTR_s_library_std_src_sync_poison_once_140022448);
  }
  return;
}


// Function: FUN_14001dee0

undefined *** FUN_14001dee0(ulonglong *param_1,undefined ***param_2,undefined ***param_3)

{
  ulonglong uVar1;
  undefined ***pppuVar2;
  undefined ***pppuVar3;
  
  pppuVar2 = (undefined ***)*param_1;
  if ((undefined ***)((longlong)pppuVar2 - param_1[2]) < param_3) {
    pppuVar2 = (undefined ***)FUN_140018980((longlong)param_1);
    if (pppuVar2 != (undefined ***)0x0) {
      return pppuVar2;
    }
    pppuVar2 = (undefined ***)*param_1;
  }
  if (param_3 < pppuVar2) {
    uVar1 = param_1[2];
    memcpy((void *)(param_1[1] + uVar1),param_2,(size_t)param_3);
    param_1[2] = uVar1 + (longlong)param_3;
    pppuVar2 = (undefined ***)0x0;
  }
  else {
    *(undefined1 *)(param_1 + 3) = 1;
    pppuVar3 = FUN_14001a490((undefined ***)((longlong)param_1 + 0x19),param_2,param_3);
    pppuVar2 = (undefined ***)0x0;
    if (((ulonglong)pppuVar3 & 0xffffffff00000003) != 0x600000002) {
      pppuVar2 = pppuVar3;
    }
    *(undefined1 *)(param_1 + 3) = 0;
  }
  return pppuVar2;
}


// Function: FUN_14001df7b

void FUN_14001df7b(void)

{
  undefined1 *local_28;
  undefined1 *local_20;
  undefined1 **local_18;
  undefined1 local_9;
  
  if (DAT_140029190 != 3) {
    local_18 = &local_28;
    local_28 = &DAT_140029158;
    local_20 = &local_9;
    FUN_14001dc70((uint *)&DAT_140029190,'\x01',&local_18,0x140022460,
                  &PTR_s_library_std_src_sync_poison_once_140022448);
  }
  return;
}


// Function: FUN_14001dfd6

void FUN_14001dfd6(void)

{
  undefined8 *local_28;
  undefined1 *local_20;
  undefined8 **local_18;
  undefined1 local_9;
  
  if (DAT_1400291d0 != 3) {
    local_18 = &local_28;
    local_28 = &DAT_140029198;
    local_20 = &local_9;
    FUN_14001dc70((uint *)&DAT_1400291d0,'\x01',&local_18,0x140022420,
                  &PTR_s_library_std_src_sync_poison_once_140022448);
  }
  return;
}


// Function: FUN_1400227a8

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Instruction at (ram,0x0001400228eb) overlaps instruction at (ram,0x0001400228ea)
    */

void FUN_1400227a8(byte *param_1,byte *param_2)

{
  byte *pbVar1;
  int iVar2;
  byte bVar3;
  char cVar4;
  byte bVar5;
  int iVar6;
  byte bVar9;
  char *in_RAX;
  byte *pbVar8;
  undefined2 uVar11;
  char unaff_BL;
  undefined1 *unaff_RSI;
  longlong unaff_RDI;
  int *piVar7;
  undefined7 uVar10;
  
  cVar4 = (char)in_RAX;
  *in_RAX = *in_RAX + cVar4;
  *in_RAX = *in_RAX + cVar4;
  *in_RAX = *in_RAX + cVar4;
  *in_RAX = *in_RAX + cVar4;
  iVar6 = (int)in_RAX;
  piVar7 = (int *)((ulonglong)in_RAX & 0xffffffff);
  cVar4 = (char)piVar7;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  *param_1 = *param_1 + cVar4;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  iVar2 = *piVar7;
  bVar9 = (byte)((ulonglong)piVar7 >> 8);
  *(byte *)piVar7 = (char)*piVar7 + bVar9;
  if (!SCARRY1((char)iVar2,bVar9)) {
    *piVar7 = *piVar7 + iVar6;
  }
  *piVar7 = *piVar7 + iVar6;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  bVar5 = (byte)((ulonglong)param_2 >> 8);
  param_1[1] = param_1[1] ^ bVar5;
  *piVar7 = *piVar7 + iVar6;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  param_1[1] = param_1[1] ^ 0x40;
  *piVar7 = *piVar7 + iVar6;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  param_1[1] = param_1[1] ^ 0x40;
  *piVar7 = *piVar7 + iVar6;
  iVar2 = *piVar7;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  if (!SCARRY1((char)iVar2,cVar4)) {
    *piVar7 = *piVar7 + iVar6;
  }
  *piVar7 = *piVar7 + iVar6;
  *(char *)piVar7 = (char)*piVar7 + cVar4;
  bVar3 = bRamf000000001400173;
  uVar10 = (undefined7)((ulonglong)piVar7 >> 8);
  pbVar8 = (byte *)CONCAT71(uVar10,bRamf000000001400173);
  *param_1 = *param_1 & bRamf000000001400173;
  *(int *)pbVar8 = *(int *)pbVar8 + (int)pbVar8;
  *pbVar8 = *pbVar8 + bVar3;
  uVar11 = SUB82(param_2,0);
  out(*unaff_RSI,uVar11);
  out(*(undefined4 *)(unaff_RSI + 1),uVar11);
  if (*pbVar8 == 0) {
    *pbVar8 = *pbVar8 + bVar3;
    *pbVar8 = *pbVar8 + bVar3;
    *pbVar8 = *pbVar8 + bVar3;
    unaff_RSI[0x19] = unaff_RSI[0x19] + bVar5;
    pbVar1 = pbVar8 + 1;
    pbVar8 = (byte *)CONCAT71(uVar10,bVar3 + *pbVar1);
    *pbVar8 = *pbVar8 + bVar3 + *pbVar1;
    UNK_140022875 = UNK_140022875 + unaff_BL;
  }
  else if (*pbVar8 <= bVar9) {
    out(unaff_RSI[5],uVar11);
    pbVar1 = (byte *)(unaff_RDI + 0x69);
    *pbVar1 = *pbVar1 & bVar5;
    if (*pbVar1 != 0) {
      pbVar8[0x52] = pbVar8[0x52] & bVar9;
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
    bVar9 = *pbVar8;
    *pbVar8 = *pbVar8 + bVar3;
    pbVar8 = (byte *)(ulonglong)((int)pbVar8 - (uint)CARRY1(bVar9,bVar3));
  }
  cVar4 = (char)pbVar8;
  *pbVar8 = *pbVar8 + cVar4;
  cRam000000016e02287e = cRam000000016e02287e + unaff_BL;
  *pbVar8 = *pbVar8 + cVar4;
  bVar9 = *param_2;
  *param_2 = *param_2 + (byte)param_1;
  if (*param_2 == 0) {
    *pbVar8 = *pbVar8 + cVar4;
    *pbVar8 = *pbVar8 + cVar4;
    pbVar8 = (byte *)CONCAT71((int7)((ulonglong)pbVar8 >> 8),cVar4 + (char)param_2);
    param_2 = (byte *)0x14001;
  }
  else if (!CARRY1(bVar9,(byte)param_1)) {
                    /* WARNING: Bad instruction - Truncating control flow here */
    halt_baddata();
  }
  bVar5 = (byte)pbVar8;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  param_2[0x14001] = (char)param_2[0x14001] >> 1;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  bVar9 = *pbVar8;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5 + CARRY1(bVar9,bVar5);
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 | bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
  *pbVar8 = *pbVar8 + bVar5;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

