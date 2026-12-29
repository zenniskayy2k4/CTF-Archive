
// Function: _abs_start

/* WARNING: This function may have set the stack pointer */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void _abs_start(void)

{
  _mie = 0;
  _mip = 0;
  tp = 0;
  gp = &__global_pointer_;
  if (mhartid != 0) {
    _x();
    return;
  }
  _start_rust();
  return;
}


// Function: _start_rust

/* WARNING: Removing unreachable block (ram,0x800000f6) */

undefined8 _start_rust(void)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  undefined1 local_50 [32];
  undefined8 uStack_30;
  
  gp = &__global_pointer_;
  uVar3 = default_mp_hook(mhartid);
  uVar2 = (undefined4)((ulonglong)uVar3 >> 0x20);
  if ((int)uVar3 != 0) {
    default_pre_init();
    puVar1 = &fromhost;
    do {
      *puVar1 = 0;
      puVar1 = puVar1 + 1;
    } while (puVar1 < &_ebss);
    uVar2 = 0;
  }
  default_setup_interrupts(0,uVar2);
  uStack_30 = main();
  _start_trap_rust(local_50);
  return uStack_30;
}


// Function: _start_trap_rust

void _start_trap_rust(undefined4 param_1)

{
  uint uVar1;
  
  gp = &__global_pointer_;
  uVar1 = mcause & 0x7fffffff;
  if (-1 < (int)mcause) {
    if ((uVar1 < 0x10) && (*(code **)(__EXCEPTIONS + uVar1 * 4) != (code *)0x0)) {
      (**(code **)(__EXCEPTIONS + uVar1 * 4))(param_1);
    }
    else {
      StorePageFault(param_1);
    }
    do {
                    /* WARNING: Do nothing block with infinite loop */
    } while( true );
  }
  if ((uVar1 < 0xc) && (*(code **)(__INTERRUPTS + uVar1 * 4) != (code *)0x0)) {
                    /* WARNING: Could not recover jumptable at 0x80000234. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(__INTERRUPTS + uVar1 * 4))();
    return;
  }
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: $x

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void _x(void)

{
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: HINT

code * HINT(undefined4 param_1)

{
  int iVar1;
  undefined **ppuStack_4c;
  undefined4 uStack_48;
  undefined4 uStack_44;
  undefined4 uStack_40;
  undefined4 uStack_3c;
  undefined1 uStack_31;
  undefined **ppuStack_1c;
  undefined4 uStack_18;
  undefined4 uStack_14;
  undefined4 uStack_10;
  undefined4 uStack_c;
  
  gp = &__global_pointer_;
  uStack_c = 0;
  ppuStack_1c = &_Lanon_8c4011d25cabbd13568ea025bbf6f359_1;
  uStack_18 = 1;
  uStack_14 = 4;
  uStack_10 = 0;
  iVar1 = core::fmt::write(param_1,_Lanon_8c4011d25cabbd13568ea025bbf6f359_29,&ppuStack_1c);
  if (iVar1 != 0) {
    core::result::unwrap_failed();
    uStack_3c = 0;
    ppuStack_4c = &_Lanon_8c4011d25cabbd13568ea025bbf6f359_5;
    uStack_48 = 1;
    uStack_44 = 4;
    uStack_40 = 0;
    core::fmt::write(&uStack_31,_Lanon_8c4011d25cabbd13568ea025bbf6f359_29,&ppuStack_4c);
    uStack_3c = 0;
    ppuStack_4c = &_Lanon_8c4011d25cabbd13568ea025bbf6f359_7;
    uStack_48 = 1;
    uStack_44 = 4;
    uStack_40 = 0;
    core::fmt::write(&uStack_31,_Lanon_8c4011d25cabbd13568ea025bbf6f359_29,&ppuStack_4c);
    if (DAT_ram_8400000c != 0 || tohost != 0) {
      do {
      } while (DAT_ram_8400000c != 0 || tohost != 0);
    }
    do {
                    /* WARNING: Do nothing block with infinite loop */
    } while( true );
  }
  return maybe_HINT;
}


// Function: rust_begin_unwind

/* __rustc[f541e44dacbffcd7]::rust_begin_unwind */

void __rustc[f541e44dacbffcd7]::rust_begin_unwind(void)

{
  undefined **ppuStack_2c;
  undefined4 uStack_28;
  undefined4 uStack_24;
  undefined4 uStack_20;
  undefined4 uStack_1c;
  undefined1 uStack_11;
  
  uStack_1c = 0;
  ppuStack_2c = &_Lanon_8c4011d25cabbd13568ea025bbf6f359_5;
  uStack_28 = 1;
  uStack_24 = 4;
  uStack_20 = 0;
  core::fmt::write(&uStack_11,_Lanon_8c4011d25cabbd13568ea025bbf6f359_29,&ppuStack_2c);
  uStack_1c = 0;
  ppuStack_2c = &_Lanon_8c4011d25cabbd13568ea025bbf6f359_7;
  uStack_28 = 1;
  uStack_24 = 4;
  uStack_20 = 0;
  core::fmt::write(&uStack_11,_Lanon_8c4011d25cabbd13568ea025bbf6f359_29,&ppuStack_2c);
  if (DAT_ram_8400000c != 0 || tohost != 0) {
    do {
    } while (DAT_ram_8400000c != 0 || tohost != 0);
  }
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: write_char

/* core::fmt::Write::write_char */

undefined4 core::fmt::Write::write_char(undefined4 param_1,uint param_2)

{
  byte bVar1;
  byte *pbVar2;
  char cVar3;
  char cVar4;
  byte *pbVar5;
  undefined4 local_4;
  
  gp = &__global_pointer_;
  if (param_2 < 0x80) {
    local_4 = param_2 & 0xff;
    pbVar5 = (byte *)((int)&local_4 + 1);
  }
  else {
    cVar3 = ((byte)param_2 & 0x3f) + 0x80;
    bVar1 = (byte)(param_2 >> 6);
    if (param_2 >> 0xb == 0) {
      local_4 = CONCAT11(cVar3,bVar1) | 0xc0;
      pbVar5 = (byte *)((int)&local_4 + 2);
    }
    else {
      cVar4 = (bVar1 & 0x3f) + 0x80;
      bVar1 = (byte)(param_2 >> 0xc);
      if (param_2 >> 0x10 == 0) {
        local_4 = (uint)(uint3)(CONCAT12(cVar3,CONCAT11(cVar4,bVar1)) | 0xe0);
        pbVar5 = (byte *)((int)&local_4 + 3);
      }
      else {
        local_4 = CONCAT13(cVar3,CONCAT12(cVar4,CONCAT11((bVar1 & 0x3f) + 0x80,
                                                         (char)(param_2 >> 0x12)))) | 0xf0;
        pbVar5 = (byte *)register0x00002008;
      }
    }
  }
  pbVar2 = (byte *)&local_4;
  do {
    bVar1 = *pbVar2;
    while (DAT_ram_8400000c != 0 || tohost != 0) {
      DAT_ram_84000004 = 0;
      fromhost = 0;
    }
    pbVar2 = pbVar2 + 1;
    DAT_ram_8400000c = 0x1010000;
    tohost = (uint)bVar1;
  } while (pbVar2 != pbVar5);
  return 0;
}


// Function: write_fmt

/* core::fmt::Write::write_fmt */

undefined4 core::fmt::Write::write_fmt(undefined4 param_1,int *param_2)

{
  undefined2 *puVar1;
  short sVar2;
  int iVar3;
  uint uVar4;
  undefined2 uVar5;
  undefined2 uVar6;
  undefined4 *puVar7;
  code *pcVar8;
  int iVar9;
  undefined4 *puVar10;
  int iVar11;
  int *piVar12;
  undefined4 uStack_38;
  undefined1 *puStack_34;
  undefined4 uStack_30;
  undefined4 uStack_2c;
  
  gp = &__global_pointer_;
  puStack_34 = _Lanon_8c4011d25cabbd13568ea025bbf6f359_29;
  uStack_30 = 0xe0000020;
  uStack_2c = 0;
  uStack_38 = param_1;
  if (param_2[4] == 0) {
    iVar3 = param_2[3];
    if (iVar3 == 0) goto _L0;
    puVar7 = (undefined4 *)param_2[2];
    uVar4 = iVar3 * 8 - 8;
    puVar10 = puVar7 + iVar3 * 2;
    piVar12 = (int *)(*param_2 + 4);
    do {
      if ((*piVar12 != 0) &&
         (iVar3 = (**(code **)(puStack_34 + 0xc))
                            (uStack_38,piVar12[-1],*piVar12,*(code **)(puStack_34 + 0xc)),
         iVar3 != 0)) {
        return 1;
      }
      iVar3 = (*(code *)puVar7[1])(*puVar7,&uStack_38,(code *)puVar7[1]);
      if (iVar3 != 0) {
        return 1;
      }
      puVar7 = puVar7 + 2;
      piVar12 = piVar12 + 2;
    } while (puVar7 != puVar10);
  }
  else {
    iVar3 = param_2[5];
    if (iVar3 == 0) {
_L0:
      uVar4 = 0;
      if (param_2[1] == 0) {
        return 0;
      }
      goto _L0;
    }
    iVar9 = param_2[2];
    puVar1 = (undefined2 *)(param_2[4] + 10);
    iVar11 = iVar3 * 0x18;
    uVar4 = (iVar3 + -1) * 8;
    piVar12 = (int *)(*param_2 + 4);
    do {
      if ((*piVar12 != 0) &&
         (iVar3 = (**(code **)(puStack_34 + 0xc))
                            (uStack_38,piVar12[-1],*piVar12,*(code **)(puStack_34 + 0xc)),
         iVar3 != 0)) {
        return 1;
      }
      if (puVar1[-1] == 0) {
        uVar5 = *puVar1;
        sVar2 = puVar1[-5];
joined_r0x80000906:
        if (sVar2 != 2) goto LAB_ram_800008ec;
_L0:
        uVar6 = 0;
      }
      else {
        if (puVar1[-1] != 1) {
          uVar5 = 0;
          sVar2 = puVar1[-5];
          goto joined_r0x80000906;
        }
        uVar5 = *(undefined2 *)(*(int *)(puVar1 + 1) * 8 + iVar9 + 4);
        sVar2 = puVar1[-5];
        if (sVar2 == 2) goto _L0;
LAB_ram_800008ec:
        if (sVar2 == 1) {
          uVar6 = *(undefined2 *)(*(int *)(puVar1 + -3) * 8 + iVar9 + 4);
        }
        else {
          uVar6 = puVar1[-4];
        }
      }
      uStack_30 = *(undefined4 *)(puVar1 + 5);
      puVar7 = (undefined4 *)(iVar9 + *(int *)(puVar1 + 3) * 8);
      pcVar8 = (code *)puVar7[1];
      uStack_2c = CONCAT22(uVar6,uVar5);
      iVar3 = (*pcVar8)(*puVar7,&uStack_38,uVar6,uStack_30,pcVar8);
      if (iVar3 != 0) {
        return 1;
      }
      piVar12 = piVar12 + 2;
      iVar11 = iVar11 + -0x18;
      puVar1 = puVar1 + 0xc;
    } while (iVar11 != 0);
  }
  uVar4 = (uVar4 >> 3) + 1;
  if ((uint)param_2[1] <= uVar4) {
    return 0;
  }
_L0:
  puVar7 = (undefined4 *)(uVar4 * 8 + *param_2);
  iVar3 = (**(code **)(puStack_34 + 0xc))(uStack_38,*puVar7,puVar7[1],*(code **)(puStack_34 + 0xc));
  if (iVar3 == 0) {
    return 0;
  }
  return 1;
}


// Function: write_str

/* <riscv_hint::htif::Bcd as core::fmt::Write>::write_str */

undefined4
<riscv_hint::htif::Bcd_as_core::fmt::Write>::write_str(undefined4 param_1,byte *param_2,int param_3)

{
  byte bVar1;
  byte *pbVar2;
  
  gp = &__global_pointer_;
  if (param_3 != 0) {
    pbVar2 = param_2 + param_3;
    do {
      bVar1 = *param_2;
      if (tohost != 0 || DAT_ram_8400000c != 0) {
        do {
          DAT_ram_84000004 = 0;
          fromhost = 0;
        } while (DAT_ram_8400000c != 0 || tohost != 0);
      }
      param_2 = param_2 + 1;
      DAT_ram_8400000c = 0x1010000;
      tohost = (uint)bVar1;
    } while (param_2 != pbVar2);
  }
  return 0;
}


// Function: main

void main(void)

{
  undefined1 auStack_5 [5];
  
  do {
    maybe_HINT(auStack_5);
  } while( true );
}


// Function: maybe_HINT

/* WARNING: Removing unreachable block (ram,0x8000053c) */
/* WARNING: Removing unreachable block (ram,0x8000056e) */
/* WARNING: Removing unreachable block (ram,0x8000057a) */
/* WARNING: Removing unreachable block (ram,0x800005c6) */
/* WARNING: Removing unreachable block (ram,0x80000550) */
/* WARNING: Removing unreachable block (ram,0x8000055a) */
/* WARNING: Removing unreachable block (ram,0x80000580) */
/* WARNING: Removing unreachable block (ram,0x80000586) */
/* WARNING: Removing unreachable block (ram,0x8000059c) */
/* WARNING: Removing unreachable block (ram,0x800005a6) */
/* WARNING: Removing unreachable block (ram,0x800005ca) */
/* WARNING: Removing unreachable block (ram,0x800005bc) */
/* WARNING: Removing unreachable block (ram,0x800005d2) */
/* WARNING: Removing unreachable block (ram,0x800005f8) */
/* WARNING: Removing unreachable block (ram,0x8000065a) */
/* WARNING: Removing unreachable block (ram,0x800006ae) */
/* WARNING: Removing unreachable block (ram,0x800006be) */
/* WARNING: Removing unreachable block (ram,0x800006ce) */
/* WARNING: Removing unreachable block (ram,0x800006d2) */
/* WARNING: Removing unreachable block (ram,0x80000720) */
/* WARNING: Removing unreachable block (ram,0x8000072c) */
/* WARNING: Removing unreachable block (ram,0x800006de) */
/* WARNING: Removing unreachable block (ram,0x800006e2) */
/* WARNING: Removing unreachable block (ram,0x800006ee) */
/* WARNING: Removing unreachable block (ram,0x8000073c) */
/* WARNING: Removing unreachable block (ram,0x80000788) */
/* WARNING: Removing unreachable block (ram,0x80000794) */
/* WARNING: Removing unreachable block (ram,0x8000079a) */
/* WARNING: Removing unreachable block (ram,0x80000748) */
/* WARNING: Removing unreachable block (ram,0x8000074e) */
/* WARNING: Removing unreachable block (ram,0x80000752) */
/* WARNING: Removing unreachable block (ram,0x8000079e) */
/* WARNING: Removing unreachable block (ram,0x800006c2) */
/* WARNING: Removing unreachable block (ram,0x800006c6) */
/* WARNING: Removing unreachable block (ram,0x800006ca) */
/* WARNING: Removing unreachable block (ram,0x800007a0) */
/* WARNING: Removing unreachable block (ram,0x800006f0) */
/* WARNING: Removing unreachable block (ram,0x800006f4) */
/* WARNING: Removing unreachable block (ram,0x8000072e) */
/* WARNING: Removing unreachable block (ram,0x8000073a) */
/* WARNING: Removing unreachable block (ram,0x80000700) */
/* WARNING: Removing unreachable block (ram,0x80000754) */
/* WARNING: Removing unreachable block (ram,0x8000075c) */
/* WARNING: Removing unreachable block (ram,0x80000764) */
/* WARNING: Removing unreachable block (ram,0x80000708) */
/* WARNING: Removing unreachable block (ram,0x80000714) */
/* WARNING: Removing unreachable block (ram,0x80000718) */
/* WARNING: Removing unreachable block (ram,0x80000768) */
/* WARNING: Removing unreachable block (ram,0x80000774) */
/* WARNING: Removing unreachable block (ram,0x80000778) */
/* WARNING: Removing unreachable block (ram,0x80000786) */
/* WARNING: Removing unreachable block (ram,0x80000666) */
/* WARNING: Removing unreachable block (ram,0x800007ac) */
/* WARNING: Removing unreachable block (ram,0x80000670) */
/* WARNING: Removing unreachable block (ram,0x80000674) */
/* WARNING: Removing unreachable block (ram,0x80000688) */
/* WARNING: Removing unreachable block (ram,0x80000690) */
/* WARNING: Removing unreachable block (ram,0x80000696) */
/* WARNING: Removing unreachable block (ram,0x8000069c) */
/* WARNING: Removing unreachable block (ram,0x800006a4) */
/* WARNING: Removing unreachable block (ram,0x800006ac) */
/* WARNING: Removing unreachable block (ram,0x8000071a) */
/* WARNING: Removing unreachable block (ram,0x800007ae) */
/* WARNING: Removing unreachable block (ram,0x800007b2) */
/* WARNING: Removing unreachable block (ram,0x800007c6) */
/* WARNING: Removing unreachable block (ram,0x800007c8) */
/* WARNING: Removing unreachable block (ram,0x800007d4) */
/* WARNING: Removing unreachable block (ram,0x800007e2) */
/* WARNING: Removing unreachable block (ram,0x800007dc) */
/* WARNING: Removing unreachable block (ram,0x800007ec) */
/* WARNING: Removing unreachable block (ram,0x800007f0) */
/* WARNING: Removing unreachable block (ram,0x800007f6) */
/* WARNING: Removing unreachable block (ram,0x80000800) */

undefined4 maybe_HINT(undefined4 param_1)

{
  undefined2 *puVar1;
  short sVar2;
  int iVar3;
  uint uVar4;
  undefined2 uVar5;
  undefined2 uVar6;
  int *extraout_a2;
  undefined4 *puVar7;
  code *pcVar8;
  int iVar9;
  undefined4 *puVar10;
  int iVar11;
  int *piVar12;
  undefined8 uVar13;
  undefined8 uStack_128;
  undefined4 uStack_120;
  undefined4 uStack_11c;
  undefined ***pppuStack_104;
  undefined4 uStack_100;
  undefined1 *puStack_f8;
  undefined1 *puStack_e8;
  undefined1 auStack_e0 [16];
  undefined1 auStack_d0 [4];
  undefined **local_cc;
  undefined4 local_c8;
  undefined4 uStack_c4;
  undefined4 uStack_c0;
  undefined4 local_bc;
  
  gp = &__global_pointer_;
  local_bc = 0;
  local_cc = &_Lanon_8c4011d25cabbd13568ea025bbf6f359_31;
  local_c8 = 1;
  uStack_c4 = 4;
  uStack_c0 = 0;
  iVar3 = core::fmt::write(param_1,_Lanon_8c4011d25cabbd13568ea025bbf6f359_29,&local_cc);
  if (iVar3 == 0) {
    memset(&local_cc,0,0x80);
    do {
    } while (DAT_ram_8400000c != 0 || tohost != 0);
    do {
    } while( true );
  }
  core::result::unwrap_failed();
  core::slice::index::slice_index_fail();
  __rustc[f541e44dacbffcd7]::rust_begin_unwind();
  puStack_e8 = auStack_d0;
  uVar13 = core::panicking::panic_fmt();
  uStack_120 = 0xe0000020;
  uStack_11c = 0;
  pppuStack_104 = &local_cc;
  uStack_100 = param_1;
  puStack_f8 = auStack_e0;
  if (extraout_a2[4] == 0) {
    iVar3 = extraout_a2[3];
    if (iVar3 != 0) {
      puVar7 = (undefined4 *)extraout_a2[2];
      uVar4 = iVar3 * 8 - 8;
      puVar10 = puVar7 + iVar3 * 2;
      piVar12 = (int *)(*extraout_a2 + 4);
      do {
        uStack_128._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
        uStack_128._0_4_ = (undefined4)uVar13;
        if (*piVar12 != 0) {
          iVar3 = (**(code **)(uStack_128._4_4_ + 0xc))
                            ((undefined4)uStack_128,piVar12[-1],*piVar12,
                             *(code **)(uStack_128._4_4_ + 0xc));
          uStack_128 = uVar13;
          uVar13 = uStack_128;
          if (iVar3 != 0) {
            return 1;
          }
        }
        uStack_128 = uVar13;
        iVar3 = (*(code *)puVar7[1])(*puVar7,&uStack_128,(code *)puVar7[1]);
        if (iVar3 != 0) {
          return 1;
        }
        puVar7 = puVar7 + 2;
        piVar12 = piVar12 + 2;
        uVar13 = uStack_128;
      } while (puVar7 != puVar10);
      goto _L0;
    }
  }
  else {
    iVar3 = extraout_a2[5];
    if (iVar3 != 0) {
      iVar9 = extraout_a2[2];
      puVar1 = (undefined2 *)(extraout_a2[4] + 10);
      iVar11 = iVar3 * 0x18;
      uVar4 = (iVar3 + -1) * 8;
      piVar12 = (int *)(*extraout_a2 + 4);
      do {
        uStack_128._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
        uStack_128._0_4_ = (undefined4)uVar13;
        if (*piVar12 != 0) {
          iVar3 = (**(code **)(uStack_128._4_4_ + 0xc))
                            ((undefined4)uStack_128,piVar12[-1],*piVar12,
                             *(code **)(uStack_128._4_4_ + 0xc));
          uStack_128 = uVar13;
          uVar13 = uStack_128;
          if (iVar3 != 0) {
            return 1;
          }
        }
        if (puVar1[-1] == 0) {
          uVar5 = *puVar1;
          sVar2 = puVar1[-5];
joined_r0x80000906:
          if (sVar2 == 2) goto _L0;
LAB_ram_800008ec:
          if (sVar2 == 1) {
            uVar6 = *(undefined2 *)(*(int *)(puVar1 + -3) * 8 + iVar9 + 4);
          }
          else {
            uVar6 = puVar1[-4];
          }
        }
        else {
          if (puVar1[-1] != 1) {
            uVar5 = 0;
            sVar2 = puVar1[-5];
            goto joined_r0x80000906;
          }
          uVar5 = *(undefined2 *)(*(int *)(puVar1 + 1) * 8 + iVar9 + 4);
          sVar2 = puVar1[-5];
          if (sVar2 != 2) goto LAB_ram_800008ec;
_L0:
          uVar6 = 0;
        }
        uStack_120 = *(undefined4 *)(puVar1 + 5);
        puVar7 = (undefined4 *)(iVar9 + *(int *)(puVar1 + 3) * 8);
        pcVar8 = (code *)puVar7[1];
        uStack_11c = CONCAT22(uVar6,uVar5);
        uStack_128 = uVar13;
        iVar3 = (*pcVar8)(*puVar7,&uStack_128,uVar6,uStack_120,pcVar8);
        if (iVar3 != 0) {
          return 1;
        }
        piVar12 = piVar12 + 2;
        iVar11 = iVar11 + -0x18;
        puVar1 = puVar1 + 0xc;
        uVar13 = uStack_128;
      } while (iVar11 != 0);
_L0:
      uVar4 = (uVar4 >> 3) + 1;
      uVar13 = uStack_128;
      if ((uint)extraout_a2[1] <= uVar4) {
        return 0;
      }
      goto _L0;
    }
  }
  uVar4 = 0;
  if (extraout_a2[1] == 0) {
    return 0;
  }
_L0:
  uStack_128._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
  uStack_128._0_4_ = (undefined4)uVar13;
  puVar7 = (undefined4 *)(uVar4 * 8 + *extraout_a2);
  iVar3 = (**(code **)(uStack_128._4_4_ + 0xc))
                    ((undefined4)uStack_128,*puVar7,puVar7[1],*(code **)(uStack_128._4_4_ + 0xc));
  uStack_128 = uVar13;
  if (iVar3 == 0) {
    return 0;
  }
  return 1;
}


// Function: panic_fmt

/* core::panicking::panic_fmt */

undefined4 core::panicking::panic_fmt(void)

{
  undefined2 *puVar1;
  short sVar2;
  int iVar3;
  uint uVar4;
  undefined2 uVar5;
  undefined2 uVar6;
  int *extraout_a2;
  undefined4 *puVar7;
  code *pcVar8;
  int iVar9;
  undefined4 *puVar10;
  int iVar11;
  int *piVar12;
  undefined8 uVar13;
  undefined8 uStack_58;
  undefined4 uStack_50;
  undefined4 uStack_4c;
  
  gp = &__global_pointer_;
  __rustc[f541e44dacbffcd7]::rust_begin_unwind();
  uVar13 = panic_fmt();
  uStack_50 = 0xe0000020;
  uStack_4c = 0;
  if (extraout_a2[4] == 0) {
    iVar3 = extraout_a2[3];
    if (iVar3 == 0) goto _L0;
    puVar7 = (undefined4 *)extraout_a2[2];
    uVar4 = iVar3 * 8 - 8;
    puVar10 = puVar7 + iVar3 * 2;
    piVar12 = (int *)(*extraout_a2 + 4);
    do {
      uStack_58._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
      uStack_58._0_4_ = (undefined4)uVar13;
      if (*piVar12 != 0) {
        iVar3 = (**(code **)(uStack_58._4_4_ + 0xc))
                          ((undefined4)uStack_58,piVar12[-1],*piVar12,
                           *(code **)(uStack_58._4_4_ + 0xc));
        uStack_58 = uVar13;
        uVar13 = uStack_58;
        if (iVar3 != 0) {
          return 1;
        }
      }
      uStack_58 = uVar13;
      iVar3 = (*(code *)puVar7[1])(*puVar7,&uStack_58,(code *)puVar7[1]);
      if (iVar3 != 0) {
        return 1;
      }
      puVar7 = puVar7 + 2;
      piVar12 = piVar12 + 2;
      uVar13 = uStack_58;
    } while (puVar7 != puVar10);
  }
  else {
    iVar3 = extraout_a2[5];
    if (iVar3 == 0) {
_L0:
      uVar4 = 0;
      if (extraout_a2[1] == 0) {
        return 0;
      }
      goto _L0;
    }
    iVar9 = extraout_a2[2];
    puVar1 = (undefined2 *)(extraout_a2[4] + 10);
    iVar11 = iVar3 * 0x18;
    uVar4 = (iVar3 + -1) * 8;
    piVar12 = (int *)(*extraout_a2 + 4);
    do {
      uStack_58._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
      uStack_58._0_4_ = (undefined4)uVar13;
      if (*piVar12 != 0) {
        iVar3 = (**(code **)(uStack_58._4_4_ + 0xc))
                          ((undefined4)uStack_58,piVar12[-1],*piVar12,
                           *(code **)(uStack_58._4_4_ + 0xc));
        uStack_58 = uVar13;
        uVar13 = uStack_58;
        if (iVar3 != 0) {
          return 1;
        }
      }
      if (puVar1[-1] == 0) {
        uVar5 = *puVar1;
        sVar2 = puVar1[-5];
joined_r0x80000906:
        if (sVar2 != 2) goto LAB_ram_800008ec;
_L0:
        uVar6 = 0;
      }
      else {
        if (puVar1[-1] != 1) {
          uVar5 = 0;
          sVar2 = puVar1[-5];
          goto joined_r0x80000906;
        }
        uVar5 = *(undefined2 *)(*(int *)(puVar1 + 1) * 8 + iVar9 + 4);
        sVar2 = puVar1[-5];
        if (sVar2 == 2) goto _L0;
LAB_ram_800008ec:
        if (sVar2 == 1) {
          uVar6 = *(undefined2 *)(*(int *)(puVar1 + -3) * 8 + iVar9 + 4);
        }
        else {
          uVar6 = puVar1[-4];
        }
      }
      uStack_50 = *(undefined4 *)(puVar1 + 5);
      puVar7 = (undefined4 *)(iVar9 + *(int *)(puVar1 + 3) * 8);
      pcVar8 = (code *)puVar7[1];
      uStack_4c = CONCAT22(uVar6,uVar5);
      uStack_58 = uVar13;
      iVar3 = (*pcVar8)(*puVar7,&uStack_58,uVar6,uStack_50,pcVar8);
      if (iVar3 != 0) {
        return 1;
      }
      piVar12 = piVar12 + 2;
      iVar11 = iVar11 + -0x18;
      puVar1 = puVar1 + 0xc;
      uVar13 = uStack_58;
    } while (iVar11 != 0);
  }
  uVar4 = (uVar4 >> 3) + 1;
  uVar13 = uStack_58;
  if ((uint)extraout_a2[1] <= uVar4) {
    return 0;
  }
_L0:
  uStack_58._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
  uStack_58._0_4_ = (undefined4)uVar13;
  puVar7 = (undefined4 *)(uVar4 * 8 + *extraout_a2);
  iVar3 = (**(code **)(uStack_58._4_4_ + 0xc))
                    ((undefined4)uStack_58,*puVar7,puVar7[1],*(code **)(uStack_58._4_4_ + 0xc));
  uStack_58 = uVar13;
  if (iVar3 == 0) {
    return 0;
  }
  return 1;
}


// Function: slice_index_fail

/* core::slice::index::slice_index_fail */

undefined4 core::slice::index::slice_index_fail(void)

{
  undefined2 *puVar1;
  short sVar2;
  int iVar3;
  uint uVar4;
  undefined2 uVar5;
  undefined2 uVar6;
  int *extraout_a2;
  undefined4 *puVar7;
  code *pcVar8;
  int iVar9;
  undefined4 *puVar10;
  int iVar11;
  int *piVar12;
  undefined8 uVar13;
  undefined8 uStack_48;
  undefined4 uStack_40;
  undefined4 uStack_3c;
  
  gp = &__global_pointer_;
  uVar13 = panicking::panic_fmt();
  uStack_40 = 0xe0000020;
  uStack_3c = 0;
  if (extraout_a2[4] == 0) {
    iVar3 = extraout_a2[3];
    if (iVar3 == 0) goto _L0;
    puVar7 = (undefined4 *)extraout_a2[2];
    uVar4 = iVar3 * 8 - 8;
    puVar10 = puVar7 + iVar3 * 2;
    piVar12 = (int *)(*extraout_a2 + 4);
    do {
      uStack_48._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
      uStack_48._0_4_ = (undefined4)uVar13;
      if (*piVar12 != 0) {
        iVar3 = (**(code **)(uStack_48._4_4_ + 0xc))
                          ((undefined4)uStack_48,piVar12[-1],*piVar12,
                           *(code **)(uStack_48._4_4_ + 0xc));
        uStack_48 = uVar13;
        uVar13 = uStack_48;
        if (iVar3 != 0) {
          return 1;
        }
      }
      uStack_48 = uVar13;
      iVar3 = (*(code *)puVar7[1])(*puVar7,&uStack_48,(code *)puVar7[1]);
      if (iVar3 != 0) {
        return 1;
      }
      puVar7 = puVar7 + 2;
      piVar12 = piVar12 + 2;
      uVar13 = uStack_48;
    } while (puVar7 != puVar10);
  }
  else {
    iVar3 = extraout_a2[5];
    if (iVar3 == 0) {
_L0:
      uVar4 = 0;
      if (extraout_a2[1] == 0) {
        return 0;
      }
      goto _L0;
    }
    iVar9 = extraout_a2[2];
    puVar1 = (undefined2 *)(extraout_a2[4] + 10);
    iVar11 = iVar3 * 0x18;
    uVar4 = (iVar3 + -1) * 8;
    piVar12 = (int *)(*extraout_a2 + 4);
    do {
      uStack_48._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
      uStack_48._0_4_ = (undefined4)uVar13;
      if (*piVar12 != 0) {
        iVar3 = (**(code **)(uStack_48._4_4_ + 0xc))
                          ((undefined4)uStack_48,piVar12[-1],*piVar12,
                           *(code **)(uStack_48._4_4_ + 0xc));
        uStack_48 = uVar13;
        uVar13 = uStack_48;
        if (iVar3 != 0) {
          return 1;
        }
      }
      if (puVar1[-1] == 0) {
        uVar5 = *puVar1;
        sVar2 = puVar1[-5];
joined_r0x80000906:
        if (sVar2 != 2) goto LAB_ram_800008ec;
_L0:
        uVar6 = 0;
      }
      else {
        if (puVar1[-1] != 1) {
          uVar5 = 0;
          sVar2 = puVar1[-5];
          goto joined_r0x80000906;
        }
        uVar5 = *(undefined2 *)(*(int *)(puVar1 + 1) * 8 + iVar9 + 4);
        sVar2 = puVar1[-5];
        if (sVar2 == 2) goto _L0;
LAB_ram_800008ec:
        if (sVar2 == 1) {
          uVar6 = *(undefined2 *)(*(int *)(puVar1 + -3) * 8 + iVar9 + 4);
        }
        else {
          uVar6 = puVar1[-4];
        }
      }
      uStack_40 = *(undefined4 *)(puVar1 + 5);
      puVar7 = (undefined4 *)(iVar9 + *(int *)(puVar1 + 3) * 8);
      pcVar8 = (code *)puVar7[1];
      uStack_3c = CONCAT22(uVar6,uVar5);
      uStack_48 = uVar13;
      iVar3 = (*pcVar8)(*puVar7,&uStack_48,uVar6,uStack_40,pcVar8);
      if (iVar3 != 0) {
        return 1;
      }
      piVar12 = piVar12 + 2;
      iVar11 = iVar11 + -0x18;
      puVar1 = puVar1 + 0xc;
      uVar13 = uStack_48;
    } while (iVar11 != 0);
  }
  uVar4 = (uVar4 >> 3) + 1;
  uVar13 = uStack_48;
  if ((uint)extraout_a2[1] <= uVar4) {
    return 0;
  }
_L0:
  uStack_48._4_4_ = (int)((ulonglong)uVar13 >> 0x20);
  uStack_48._0_4_ = (undefined4)uVar13;
  puVar7 = (undefined4 *)(uVar4 * 8 + *extraout_a2);
  iVar3 = (**(code **)(uStack_48._4_4_ + 0xc))
                    ((undefined4)uStack_48,*puVar7,puVar7[1],*(code **)(uStack_48._4_4_ + 0xc));
  uStack_48 = uVar13;
  if (iVar3 == 0) {
    return 0;
  }
  return 1;
}


// Function: write

/* core::fmt::write */

undefined4 core::fmt::write(undefined4 param_1,int param_2,int *param_3)

{
  undefined2 *puVar1;
  short sVar2;
  int iVar3;
  uint uVar4;
  undefined2 uVar5;
  undefined2 uVar6;
  undefined4 *puVar7;
  code *pcVar8;
  int iVar9;
  undefined4 *puVar10;
  int iVar11;
  int *piVar12;
  undefined4 local_38;
  int local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  local_30 = 0xe0000020;
  local_2c = 0;
  local_38 = param_1;
  local_34 = param_2;
  if (param_3[4] == 0) {
    iVar3 = param_3[3];
    if (iVar3 == 0) goto _L0;
    puVar7 = (undefined4 *)param_3[2];
    uVar4 = iVar3 * 8 - 8;
    puVar10 = puVar7 + iVar3 * 2;
    piVar12 = (int *)(*param_3 + 4);
    do {
      if ((*piVar12 != 0) &&
         (iVar3 = (**(code **)(local_34 + 0xc))
                            (local_38,piVar12[-1],*piVar12,*(code **)(local_34 + 0xc)), iVar3 != 0))
      {
        return 1;
      }
      iVar3 = (*(code *)puVar7[1])(*puVar7,&local_38,(code *)puVar7[1]);
      if (iVar3 != 0) {
        return 1;
      }
      puVar7 = puVar7 + 2;
      piVar12 = piVar12 + 2;
    } while (puVar7 != puVar10);
  }
  else {
    iVar3 = param_3[5];
    if (iVar3 == 0) {
_L0:
      uVar4 = 0;
      if (param_3[1] == 0) {
        return 0;
      }
      goto _L0;
    }
    iVar9 = param_3[2];
    puVar1 = (undefined2 *)(param_3[4] + 10);
    iVar11 = iVar3 * 0x18;
    uVar4 = (iVar3 + -1) * 8;
    piVar12 = (int *)(*param_3 + 4);
    do {
      if ((*piVar12 != 0) &&
         (iVar3 = (**(code **)(local_34 + 0xc))
                            (local_38,piVar12[-1],*piVar12,*(code **)(local_34 + 0xc)), iVar3 != 0))
      {
        return 1;
      }
      if (puVar1[-1] == 0) {
        uVar5 = *puVar1;
        sVar2 = puVar1[-5];
joined_r0x80000906:
        if (sVar2 != 2) goto LAB_ram_800008ec;
_L0:
        uVar6 = 0;
      }
      else {
        if (puVar1[-1] != 1) {
          uVar5 = 0;
          sVar2 = puVar1[-5];
          goto joined_r0x80000906;
        }
        uVar5 = *(undefined2 *)(*(int *)(puVar1 + 1) * 8 + iVar9 + 4);
        sVar2 = puVar1[-5];
        if (sVar2 == 2) goto _L0;
LAB_ram_800008ec:
        if (sVar2 == 1) {
          uVar6 = *(undefined2 *)(*(int *)(puVar1 + -3) * 8 + iVar9 + 4);
        }
        else {
          uVar6 = puVar1[-4];
        }
      }
      local_30 = *(undefined4 *)(puVar1 + 5);
      puVar7 = (undefined4 *)(iVar9 + *(int *)(puVar1 + 3) * 8);
      pcVar8 = (code *)puVar7[1];
      local_2c = CONCAT22(uVar6,uVar5);
      iVar3 = (*pcVar8)(*puVar7,&local_38,uVar6,local_30,pcVar8);
      if (iVar3 != 0) {
        return 1;
      }
      piVar12 = piVar12 + 2;
      iVar11 = iVar11 + -0x18;
      puVar1 = puVar1 + 0xc;
    } while (iVar11 != 0);
  }
  uVar4 = (uVar4 >> 3) + 1;
  if ((uint)param_3[1] <= uVar4) {
    return 0;
  }
_L0:
  puVar7 = (undefined4 *)(uVar4 * 8 + *param_3);
  iVar3 = (**(code **)(local_34 + 0xc))(local_38,*puVar7,puVar7[1],*(code **)(local_34 + 0xc));
  if (iVar3 == 0) {
    return 0;
  }
  return 1;
}


// Function: unwrap_failed

/* core::result::unwrap_failed */

void core::result::unwrap_failed(void)

{
  panicking::panic_fmt();
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: StorePageFault

void StorePageFault(void)

{
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: MachineExternal

void MachineExternal(void)

{
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: default_mp_hook

undefined4 default_mp_hook(int param_1)

{
  gp = &__global_pointer_;
  if (param_1 != 0) {
    do {
      wfi();
    } while( true );
  }
  return 1;
}


// Function: default_pre_init

void default_pre_init(void)

{
  gp = &__global_pointer_;
  return;
}


// Function: default_setup_interrupts

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void default_setup_interrupts(void)

{
  gp = &__global_pointer_;
  _mtvec = 0x80000138;
  return;
}


// Function: memcmp

int memcmp(void *__s1,void *__s2,size_t __n)

{
  gp = &__global_pointer_;
  while( true ) {
    if (__n == 0) {
      return 0;
    }
    if ((uint)*(byte *)__s1 != (uint)*(byte *)__s2) break;
    __n = __n - 1;
    __s2 = (void *)((int)__s2 + 1);
    __s1 = (void *)((int)__s1 + 1);
  }
  return (uint)*(byte *)__s1 - (uint)*(byte *)__s2;
}


// Function: memset

void * memset(void *__s,int __c,size_t __n)

{
  undefined1 *puVar1;
  int *piVar2;
  int *piVar3;
  uint uVar4;
  uint uVar5;
  
  gp = &__global_pointer_;
  if (__n < 0x10) {
    piVar2 = __s;
    if ((void *)((int)__s + __n) <= __s) {
      return __s;
    }
  }
  else {
    uVar5 = -(int)__s & 3;
    piVar3 = (int *)((int)__s + uVar5);
    puVar1 = __s;
    uVar4 = uVar5;
    if (__s < piVar3) {
      do {
        *puVar1 = (char)__c;
        uVar4 = uVar4 - 1;
        puVar1 = puVar1 + 1;
      } while (uVar4 != 0);
    }
    piVar2 = (int *)((__n - uVar5 & 0xfffffffc) + (int)piVar3);
    if (piVar3 < piVar2) {
      do {
        *piVar3 = (__c & 0xffU) * 0x1010101;
        piVar3 = piVar3 + 1;
      } while (piVar3 < piVar2);
    }
    __n = __n - uVar5 & 3;
    if ((int *)((int)piVar2 + __n) <= piVar2) {
      return __s;
    }
  }
  do {
    *(char *)piVar2 = (char)__c;
    __n = __n - 1;
    piVar2 = (int *)((int)piVar2 + 1);
  } while (__n != 0);
  return __s;
}

