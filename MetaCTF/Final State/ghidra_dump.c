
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


// Function: FUN_001010a0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_001010a0(void)

{
  char cVar1;
  char *pcVar2;
  size_t sVar3;
  long lVar4;
  long lVar5;
  undefined8 uVar6;
  char *pcVar7;
  int iVar8;
  long lVar9;
  long in_FS_OFFSET;
  char local_a8 [136];
  long local_20;
  
  pcVar7 = local_a8;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  memset(&DAT_00104080,0,0x8000);
  _DAT_00104fb4 = 0xc;
  _DAT_00105a14 = 3;
  _DAT_00104850 = 0x2d;
  _DAT_00109c04 = 0x1d;
  _DAT_00107b8c = 0x12;
  _DAT_001065d0 = 0x37;
  _DAT_0010af98 = 0x3e;
  _DAT_0010be6c = 8;
  _DAT_0010524c = 0x22;
  _DAT_00108650 = 0x11;
  _DAT_00106350 = 0x29;
  _DAT_00109450 = 2;
  _DAT_0010454c = 0x3c;
  _DAT_0010ba4c = 0x19;
  _DAT_001073fc = 0xb;
  _DAT_00105750 = 0x2f;
  _DAT_0010a048 = 5;
  _DAT_00104b4c = 0x26;
  _DAT_00108dfc = 0x14;
  _DAT_00106a28 = 0x38;
  _DAT_0010b254 = 9;
  _DAT_0010544c = 0x21;
  _DAT_0010835c = 0x10;
  _DAT_001061fc = 0x2c;
  _DAT_00109a1c = 0x1b;
  _DAT_00107848 = 0x3f;
  _DAT_0010bf50 = 0xd;
  _DAT_00105c40 = 0x30;
  _DAT_0010a220 = 6;
  _DAT_00104e4c = 0x27;
  _DAT_00109074 = 0x33;
  printf("Token: ");
  fflush(stdout);
  pcVar2 = fgets(local_a8,0x80,stdin);
  if (pcVar2 == (char *)0x0) {
    uVar6 = 1;
    goto LAB_001012ab;
  }
  sVar3 = strlen(local_a8);
  if (sVar3 == 0) {
LAB_0010129d:
    puts("ACCESS DENIED");
  }
  else {
    iVar8 = (int)sVar3 + -1;
    lVar9 = (long)iVar8;
    if (local_a8[lVar9] == '\n') {
      local_a8[lVar9] = '\0';
      if (iVar8 == 0) goto LAB_0010129d;
    }
    else {
      lVar9 = (long)(int)sVar3;
    }
    lVar4 = 7;
    do {
      cVar1 = *pcVar7;
      if (cVar1 < '\0') goto LAB_0010129d;
      lVar5 = lVar4 * 0x80;
      pcVar7 = pcVar7 + 1;
      lVar4 = (long)*(int *)(&DAT_00104080 + (lVar5 + cVar1) * 4);
    } while (pcVar7 != local_a8 + lVar9);
    if (*(int *)(&DAT_00104080 + (lVar5 + cVar1) * 4) != 0x33) goto LAB_0010129d;
    puts("ACCESS GRANTED");
  }
  uVar6 = 0;
LAB_001012ab:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fc0)
            (FUN_001010a0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101330

/* WARNING: Removing unreachable block (ram,0x00101343) */
/* WARNING: Removing unreachable block (ram,0x0010134f) */

void FUN_00101330(void)

{
  return;
}


// Function: FUN_00101360

/* WARNING: Removing unreachable block (ram,0x00101384) */
/* WARNING: Removing unreachable block (ram,0x00101390) */

void FUN_00101360(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104078 == '\0') {
    if (PTR___cxa_finalize_00103fe0 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00103fe0)(PTR_LOOP_00104040);
    }
    FUN_00101330();
    DAT_00104078 = 1;
    return;
  }
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

