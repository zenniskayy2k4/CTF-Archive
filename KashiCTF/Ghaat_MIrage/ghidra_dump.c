
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fd0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fd0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103ff8)();
  return;
}


// Function: FUN_001010c0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_001010c0(int param_1,undefined8 *param_2)

{
  byte *pbVar1;
  char *__s;
  int iVar2;
  uint uVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  size_t sVar7;
  long lVar8;
  int iVar9;
  
  if (param_1 == 2) {
    puVar5 = (undefined8 *)&DAT_00104070;
    do {
      *puVar5 = FUN_00101420;
      puVar5[1] = FUN_00101420;
      puVar6 = puVar5 + 4;
      puVar5[2] = FUN_00101420;
      puVar5[3] = FUN_00101420;
      puVar5 = puVar6;
    } while (puVar6 != (undefined8 *)&DAT_00104830);
    __s = (char *)param_2[1];
    _DAT_00104830 = FUN_00101420;
    _DAT_001040a8 = FUN_00101300;
    _DAT_00104060 = PTR_FUN_00103dd8;
    pcRam0000000000104068 = FUN_001013e0;
    sVar7 = strlen(__s);
    iVar2 = (int)sVar7;
    if (iVar2 < 1) {
      uVar3 = 0x811c9dc5;
    }
    else {
      iVar9 = 9;
      if (iVar2 < 10) {
        iVar9 = iVar2;
      }
      lVar8 = 0;
      uVar3 = 0x811c9dc5;
      do {
        pbVar1 = (byte *)(__s + lVar8);
        lVar8 = lVar8 + 1;
        uVar3 = (uVar3 ^ *pbVar1) * 0x1000193;
      } while ((int)lVar8 < iVar9);
    }
    (**(code **)(&DAT_00104060 + ((ulong)uVar3 % 0xfb) * 8))();
    uVar4 = 0;
  }
  else {
    fprintf(stderr,"Usage: %s <pilgrim_offering>\n",*param_2);
    uVar4 = 1;
  }
  return uVar4;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fc0)
            (FUN_001010c0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101200

/* WARNING: Removing unreachable block (ram,0x00101213) */
/* WARNING: Removing unreachable block (ram,0x0010121f) */

void FUN_00101200(void)

{
  return;
}


// Function: FUN_00101230

/* WARNING: Removing unreachable block (ram,0x00101254) */
/* WARNING: Removing unreachable block (ram,0x00101260) */

void FUN_00101230(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104048 == '\0') {
    if (PTR___cxa_finalize_00103fe0 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00103fe0)(PTR_LOOP_00104038);
    }
    FUN_00101200();
    DAT_00104048 = 1;
    return;
  }
  return;
}


// Function: FUN_00101300

void FUN_00101300(byte *param_1)

{
  size_t sVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  long in_FS_OFFSET;
  undefined1 local_38 [16];
  undefined1 local_28 [16];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  sVar1 = strlen((char *)param_1);
  if (sVar1 == 0x20) {
    local_28 = (undefined1  [16])0x0;
    local_38 = ZEXT116(*param_1);
    lVar2 = 1;
    do {
      lVar3 = lVar2 + 1;
      uVar4 = (ulong)((uint)lVar2 & 3);
      *(ulong *)(local_38 + uVar4 * 8) =
           *(long *)(local_38 + uVar4 * 8) * 0x83 + (ulong)param_1[lVar2];
      lVar2 = lVar3;
    } while (lVar3 != 0x20);
    if ((((local_38._0_8_ == 0xfd91b66d4b8b11) && (local_38._8_8_ == 0xe661491544fdb8)) &&
        (local_28._0_8_ == 0x10fc69e6442ef55)) && (local_28._8_8_ == 0xf680346b31a222)) {
      if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
        printf("\x1b[0;32m[JAI KASHI] Flag: %s\x1b[0m\n",param_1);
        return;
      }
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
  }
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: FUN_001013e0

void FUN_001013e0(void)

{
  puts("\x1b[0;32m[JAI KASHI] Flag: kashi{k4sh1_k1_g4l1y0n_m3in_kh0_j40}\x1b[0m");
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: FUN_00101400

void FUN_00101400(void)

{
  puts("\x1b[0;32m[JAI KASHI] Flag: kashi{m0ksh4_n0t_f0und_h3r3_try_4g41n}\x1b[0m");
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: FUN_00101420

void FUN_00101420(void)

{
  puts("\x1b[0;32m[JAI KASHI] Flag: kashi{fr4ke_g4ng4_0ffering_lol}\x1b[0m");
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

