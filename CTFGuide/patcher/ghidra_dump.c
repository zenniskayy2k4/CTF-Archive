
//==================================================
// Function: _DT_INIT at 00401000
//==================================================

void _DT_INIT(void)

{
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403fe0)();
  }
  return;
}



//==================================================
// Function: FUN_00401020 at 00401020
//==================================================

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}



//==================================================
// Function: entry at 00401100
//==================================================

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)
            (FUN_00401741,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}



//==================================================
// Function: FUN_00401130 at 00401130
//==================================================

void FUN_00401130(void)

{
  return;
}



//==================================================
// Function: FUN_00401140 at 00401140
//==================================================

/* WARNING: Removing unreachable block (ram,0x0040114d) */
/* WARNING: Removing unreachable block (ram,0x00401157) */

void FUN_00401140(void)

{
  return;
}



//==================================================
// Function: FUN_00401170 at 00401170
//==================================================

/* WARNING: Removing unreachable block (ram,0x0040118f) */
/* WARNING: Removing unreachable block (ram,0x00401199) */

void FUN_00401170(void)

{
  return;
}



//==================================================
// Function: _FINI_0 at 004011b0
//==================================================

void _FINI_0(void)

{
  if (DAT_00404128 == '\0') {
    FUN_00401140();
    DAT_00404128 = 1;
    return;
  }
  return;
}



//==================================================
// Function: FUN_004011e6 at 004011e6
//==================================================

uint FUN_004011e6(int param_1)

{
  return (param_1 * 0xba + 0xccU) % 0x123;
}



//==================================================
// Function: FUN_00401218 at 00401218
//==================================================

char * FUN_00401218(char *param_1)

{
  char *pcVar1;
  size_t sVar2;
  ushort **ppuVar3;
  char *local_10;
  
  sVar2 = strlen(param_1);
  pcVar1 = param_1 + sVar2;
  do {
    local_10 = pcVar1;
    ppuVar3 = __ctype_b_loc();
    pcVar1 = local_10 + -1;
  } while (((*ppuVar3)[local_10[-1]] & 0x2000) != 0);
  *local_10 = '\0';
  return param_1;
}



//==================================================
// Function: FUN_0040127a at 0040127a
//==================================================

undefined8 FUN_0040127a(long param_1,ulong param_2)

{
  char local_38 [44];
  int local_c;
  
  alarm(1);
  builtin_strncpy(local_38,"\v9004\'2&?9z1[\x7f%>+45< *qz7Q1v%dm?(s\'53=U`[",0x2a);
  local_c = 0;
  while( true ) {
    if (param_2 <= (ulong)(long)local_c) {
      return 1;
    }
    if ((uint)(*(char *)(param_1 + local_c) != (&DAT_004040e0)[local_c]) != (int)local_38[local_c])
    break;
    local_c = local_c + 1;
  }
  return 0;
}



//==================================================
// Function: FUN_00401343 at 00401343
//==================================================

undefined4 FUN_00401343(char *param_1)

{
  ushort uVar1;
  uint uVar2;
  size_t sVar3;
  int local_20;
  int local_1c;
  
  alarm(1);
  local_1c = 0;
  for (local_20 = 0; (local_20 < 0x1f && (sVar3 = strlen(param_1), (ulong)(long)local_20 < sVar3));
      local_20 = local_20 + 1) {
    uVar1 = *(ushort *)(&DAT_004040a0 + (long)local_20 * 2);
    uVar2 = FUN_004011e6((int)param_1[local_20]);
    if (uVar1 == uVar2) {
      local_1c = local_1c + 1;
    }
  }
  if ((local_1c == 0x1f) && (sVar3 = strlen(param_1), sVar3 == 0x1f)) {
    return 1;
  }
  return 0;
}



//==================================================
// Function: FUN_00401400 at 00401400
//==================================================

void FUN_00401400(void)

{
  byte *pbVar1;
  byte local_17 [7];
  byte *local_10;
  
  local_17[0] = 0x79;
  local_17[1] = 0x58;
  local_17[2] = 0x47;
  local_17[3] = 0x52;
  local_17[4] = 0x16;
  local_17[5] = 0x3d;
  local_17[6] = 0;
  local_10 = local_17;
  while (*local_10 != 0) {
    pbVar1 = local_10 + 1;
    *local_10 = *local_10 ^ 0x37;
    local_10 = pbVar1;
  }
  printf((char *)local_17);
  return;
}



//==================================================
// Function: FUN_00401453 at 00401453
//==================================================

void FUN_00401453(void)

{
  byte *pbVar1;
  byte local_1a [10];
  byte *local_10;
  
  local_1a[0] = 4;
  local_1a[1] = 0x28;
  local_1a[2] = 0x35;
  local_1a[3] = 0x35;
  local_1a[4] = 0x22;
  local_1a[5] = 0x24;
  local_1a[6] = 0x33;
  local_1a[7] = 0x66;
  local_1a[8] = 0x4d;
  local_1a[9] = 0;
  local_10 = local_1a;
  while (*local_10 != 0) {
    pbVar1 = local_10 + 1;
    *local_10 = *local_10 ^ 0x47;
    local_10 = pbVar1;
  }
  printf((char *)local_1a);
  return;
}



//==================================================
// Function: _PREINIT_0 at 004014ac
//==================================================

void _PREINIT_0(void)

{
  int iVar1;
  
  iVar1 = mprotect(_DT_INIT,0x1000,7);
  if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  uRam0000000000401753 = 0xc9;
  uRam0000000000401754 = 0xc3;
  iVar1 = mprotect(_DT_INIT,0x1000,5);
  if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  return;
}



//==================================================
// Function: _INIT_1 at 00401532
//==================================================

void _INIT_1(void)

{
  int iVar1;
  
  iVar1 = mprotect(_DT_INIT,0x1000,7);
  if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  iRam00000000004016b9 = iRam00000000004016b9 + 0xc9;
  iVar1 = mprotect(_DT_INIT,0x1000,5);
  if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  return;
}



//==================================================
// Function: _FINI_1 at 004015c5
//==================================================

void _FINI_1(void)

{
  FUN_00401400();
  return;
}



//==================================================
// Function: _INIT_2 at 004015d6
//==================================================

void _INIT_2(void)

{
  byte *pbVar1;
  size_t __n;
  byte local_28 [24];
  byte *local_10;
  
  alarm(0x14);
  local_28[0] = 0x12;
  local_28[1] = 0x39;
  local_28[2] = 0x23;
  local_28[3] = 0x32;
  local_28[4] = 0x25;
  local_28[5] = 0x77;
  local_28[6] = 0x23;
  local_28[7] = 0x3f;
  local_28[8] = 0x32;
  local_28[9] = 0x77;
  local_28[10] = 0x31;
  local_28[0xb] = 0x3b;
  local_28[0xc] = 0x36;
  local_28[0xd] = 0x30;
  local_28[0xe] = 0x6d;
  local_28[0xf] = 0x77;
  local_28[0x10] = 0;
  local_10 = local_28;
  while (*local_10 != 0) {
    pbVar1 = local_10 + 1;
    *local_10 = *local_10 ^ 0x57;
    local_10 = pbVar1;
  }
  __n = strlen((char *)local_28);
  write(1,local_28,__n);
  read(0,&DAT_00404140,0x100);
  FUN_00401218(&DAT_00404140);
  return;
}



//==================================================
// Function: FUN_00401672 at 00401672
//==================================================

void FUN_00401672(void)

{
  char local_108 [256];
  
  snprintf(local_108,0x100,"nothing here...");
  return;
}



//==================================================
// Function: _FINI_2 at 0040169e
//==================================================

void _FINI_2(void)

{
  char cVar1;
  int iVar2;
  size_t sVar3;
  
  sVar3 = strlen(&DAT_00404140);
  cVar1 = FUN_0040127a(&DAT_00404140,sVar3);
  if (cVar1 != '\0') {
    iVar2 = mprotect(_DT_INIT,0x1000,7);
    if (iVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      exit(1);
    }
    iRam00000000004015cf = iRam00000000004015cf + 0x53;
    iVar2 = mprotect(_DT_INIT,0x1000,5);
    if (iVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      exit(1);
    }
  }
  return;
}



//==================================================
// Function: FUN_00401741 at 00401741
//==================================================

undefined8 FUN_00401741(void)

{
  int iVar1;
  size_t __n;
  byte *local_10;
  
  FUN_00401800(FUN_00401672);
  alarm(0x14);
  printf("Enter the flag: ");
  fflush(stdout);
  read(0,&DAT_00404140,0x100);
  local_10 = &DAT_00404140;
  while (*local_10 != 0) {
    *local_10 = *local_10 ^ 0x34;
    local_10 = local_10 + 1;
  }
  __n = strlen(&DAT_00404140);
  iVar1 = memcmp(&DAT_00404140,&DAT_004040e0,__n);
  if (iVar1 == 0) {
    puts("Correct!");
  }
  else {
    puts("Nope!");
  }
  return 0;
}



//==================================================
// Function: FUN_00401800 at 00401800
//==================================================

void FUN_00401800(undefined8 param_1)

{
  __cxa_atexit(param_1,0,DAT_00404088);
  return;
}



//==================================================
// Function: _DT_FINI at 00401810
//==================================================

void _DT_FINI(void)

{
  return;
}


