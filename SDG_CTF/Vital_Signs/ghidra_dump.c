
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103fa8)();
  return;
}


// Function: FUN_001010e0

undefined4 FUN_001010e0(int param_1,undefined8 *param_2)

{
  char *__s;
  int iVar1;
  size_t sVar2;
  byte *pbVar3;
  byte *pbVar4;
  long lVar5;
  byte bVar6;
  uint uVar7;
  ulong uVar8;
  undefined4 uVar9;
  ulong uVar10;
  long in_FS_OFFSET;
  bool bVar11;
  undefined1 local_228 [256];
  byte local_128 [264];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1 == 2) {
    __s = (char *)param_2[1];
    sVar2 = strlen(__s);
    iVar1 = (int)sVar2;
    if (DAT_00104020 == iVar1) {
      if ((DAT_00104020 < 0x101) && (0 < DAT_00104020)) {
        uVar10 = (ulong)(iVar1 - 1);
        uVar8 = 0;
        do {
          local_128[uVar8] = (&DAT_00102060)[(byte)__s[uVar8]];
          bVar11 = uVar10 != uVar8;
          uVar8 = uVar8 + 1;
        } while (bVar11);
        uVar7 = iVar1 * 0x37 + 0x42;
        pbVar3 = local_128;
        do {
          bVar6 = (byte)uVar7 ^ *pbVar3;
          uVar7 = (uint)bVar6;
          pbVar4 = pbVar3 + 1;
          *pbVar3 = bVar6;
          pbVar3 = pbVar4;
        } while (pbVar4 != local_128 + uVar10 + 1);
        uVar8 = 0;
        do {
          lVar5 = 0;
          uVar7 = 0;
          do {
            if ((local_128[uVar8] >> ((uint)lVar5 & 0x1f) & 1) != 0) {
              uVar7 = uVar7 | 1 << ((byte)(&DAT_00102040)[lVar5] & 0x1f);
            }
            lVar5 = lVar5 + 1;
          } while (lVar5 != 8);
          local_228[uVar8] = (char)uVar7;
          bVar11 = uVar10 != uVar8;
          uVar8 = uVar8 + 1;
        } while (bVar11);
      }
      iVar1 = memcmp(local_228,&DAT_00104040,(long)DAT_00104020);
      if (iVar1 == 0) {
        __printf_chk(2,"Correct! The flag is: %s\n",__s);
        uVar9 = 0;
        goto LAB_00101135;
      }
    }
    puts("Wrong.");
  }
  else {
    __printf_chk(2,"Usage: %s <flag>\n",*param_2);
  }
  uVar9 = 1;
LAB_00101135:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar9;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_001010e0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_001012b0

/* WARNING: Removing unreachable block (ram,0x001012c3) */
/* WARNING: Removing unreachable block (ram,0x001012cf) */

void FUN_001012b0(void)

{
  return;
}


// Function: FUN_001012e0

/* WARNING: Removing unreachable block (ram,0x00101304) */
/* WARNING: Removing unreachable block (ram,0x00101310) */

void FUN_001012e0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104080 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_001012b0();
    DAT_00104080 = 1;
    return;
  }
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

